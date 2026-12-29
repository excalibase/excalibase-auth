package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/config"
	"github.com/excalibase/auth/internal/cors"
	"github.com/excalibase/auth/internal/email"
	"github.com/excalibase/auth/internal/endedsessions"
	"github.com/excalibase/auth/internal/handler"
	"github.com/excalibase/auth/internal/hooks"
	"github.com/excalibase/auth/internal/metrics"
	custommw "github.com/excalibase/auth/internal/middleware"
	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/projectid"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func main() {
	cfg := config.Load()

	// The token file is rotated in place without a restart, so the token is read
	// per call rather than captured here. When PROVISIONING_PAT_FILE is set it
	// wins over PROVISIONING_PAT (which then only seeds the value until the
	// first successful read); with neither set, Get fails fast below instead of
	// letting an empty token reach a request.
	tokens := token.NewFileSource(cfg.ProvisioningPATFile, cfg.ProvisioningPAT)
	if _, err := tokens.Get(); err != nil {
		log.Fatalf("provisioning token: %v (set PROVISIONING_PAT or PROVISIONING_PAT_FILE)", err)
	}

	// Fetch the signing keys from the vault, then keep them current: a rotation never restarts auth.
	keyLoader := newKeyLoader(cfg.ProvisioningURL, tokens)
	keySet, err := waitForKeySet(keyLoader, time.Sleep, log.Printf)
	if err != nil {
		log.Fatalf("Failed to fetch signing key from vault: %v", err)
	}

	jwtService, err := newSigner(keySet, cfg)
	if err != nil {
		log.Fatalf("Failed to init JWT service: %v", err)
	}
	// Keys not confirmed within the bound are refused, so a pod cut off from the control plane cannot keep
	// honouring a key an emergency rotation retired.
	jwtService.SetMaxKeyAge(keyMaxAge)
	keySignal := make(chan struct{}, 1)
	reloadEvery, err := keyReloadIntervalFrom(os.Getenv("SIGNING_KEY_RELOAD_SECONDS"))
	if err != nil {
		log.Fatal(err)
	}
	go watchKeySet(reloadEvery, keyLoader.reload,
		jwtService.SetKeys, log.Printf, keySignal, make(chan struct{}))

	// Pool manager (multi-tenant connection cache)
	poolMgr := pool.NewManager(cfg.ProvisioningURL, tokens, projectCacheTTL)
	poolMgr.SetSSLMode(cfg.TenantDBSSLMode)
	poolMgr.SetMigrator(migrate.Run)
	poolMgr.SetMySQLMigrator(migrate.RunMySQL)
	listEndedSessions(poolMgr, cfg, tokens)

	// A suspended project's cached info and pool are dropped when the control
	// plane announces it, not when their TTL runs out (EXC-845).
	projectOrigins := cors.NewProvisioningProvider(cfg.ProvisioningURL, tokens, cfg.ProjectCORSTTL)
	changes, err := startPolicyChanges(cfg.NatsURL, poolMgr, projectOrigins)
	if err != nil {
		log.Fatalf("policy-change subscriber: %v", err)
	}
	// A rotation reloads the keys at once; the timer is the fallback for a signal that never arrived.
	if err := changes.OnSigningKeysChanged(func() {
		select {
		case keySignal <- struct{}{}:
		default:
		}
	}); err != nil {
		log.Fatalf("signing-key signal: %v", err)
	}

	// Handler
	hasher, err := configureHashing(cfg.PasswordHashConcurrency, config.CgroupMemoryMax, runtime.GOMAXPROCS(0))
	if err != nil {
		log.Fatalf("password hashing: %v", err)
	}
	authHandler := handler.NewAuthHandler(poolMgr, jwtService, cfg.RefreshExpiration).
		WithTrustedProxies(cfg.RateLimit.TrustedProxyCIDRs).
		WithHasher(hasher).
		WithCORS(cfg.CORSOrigins, projectOrigins).
		WithGuestInactivity(cfg.GuestInactiveDays).
		WithHooks(hookClient(cfg.Hooks)).
		WithProjectOrgs(poolMgr)
	enableCanonicalDBIDs(authHandler, cfg, tokens)
	// Each project's idle guests go once a day, and only while its guest flag is on.
	authHandler.StartGuestSweeper(context.Background(), time.Hour)
	if cfg.RateLimit.Enabled {
		// The shared store lives as long as the process, so stop is not kept.
		limits, _, err := newRateLimits(context.Background(), cfg.RateLimit, log.Printf)
		if err != nil {
			log.Fatalf("rate limits: %v", err)
		}
		authHandler.WithRateLimits(limits)
	} else {
		log.Printf("rate limiting disabled (RATE_LIMIT_ENABLED=false)")
	}

	if recorder := requestMetricsRecorder(cfg.RequestMetrics, poolMgr.Serves); recorder != nil {
		authHandler.WithRequestMetrics(recorder)
		go serveRequestMetrics(newRequestMetricsServer(cfg.RequestMetrics, recorder))
	}

	// Transactional mail goes out through provisioning, which owns the provider
	// and the templates; auth carries no mail SDK of its own. email.Client
	// consults tokens on every Send, so it also survives a PROVISIONING_PAT_FILE
	// rotation without a restart, same as the vault fetch and pool manager above.
	authHandler.SetEmail(email.NewClient(cfg.ProvisioningURL, tokens), cfg.SiteURL)

	// Router
	r := chi.NewRouter()
	r.Use(custommw.AccessLog(log.Default()))
	r.Use(middleware.Recoverer)
	r.Use(custommw.SecurityHeaders)
	// Project routes answer CORS from the project's own allowlist (see Routes).
	r.Use(custommw.ExceptPathPrefix("/auth/", custommw.CORS(cfg.CORSOrigins)))
	r.Use(metrics.Middleware)

	r.Handle("/metrics", metrics.Handler())

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})

	r.Get("/.well-known/jwks.json", authHandler.JWKS)

	r.Route("/auth", authHandler.Routes)

	addr := fmt.Sprintf(":%s", cfg.Port)
	log.Printf("excalibase-auth starting on %s", addr)
	stop, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	server := &http.Server{Addr: addr, Handler: r,
		ReadHeaderTimeout: headerTimeout, ReadTimeout: requestTimeout, IdleTimeout: idleTimeout}
	if err := serve(stop, server, authHandler.DrainMail, log.Printf); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

// hookClient reaches projects' auth hooks only at public addresses outside cfg's ranges.
func hookClient(cfg config.Hooks) *hooks.Client {
	roots, err := hooks.RootsWith(cfg.CAFile)
	if err != nil {
		log.Fatalf("AUTH_HOOKS_CA_FILE: %v", err)
	}
	return hooks.NewClient(hooks.Options{Deny: cfg.DenyCIDRs, RootCAs: roots})
}

func newSigner(keys auth.KeySet, cfg config.Config) (*auth.JWTService, error) {
	signer, err := auth.NewJWTService(keys.Current.PrivatePEM, "excalibase", cfg.AccessTTL)
	if err != nil {
		return nil, err
	}
	if err := signer.SetKeys(keys); err != nil {
		return nil, err
	}
	signer.SetAudiencePrefix(cfg.AudiencePrefix)
	return signer, nil
}

// configureHashing sizes the password hasher (slots 0 = a share of the
// container) against the container's memory
// limit and, unless GOMEMLIMIT is set, keeps Go's heap below that limit so the
// collector runs before the kernel OOM-kills the pod.
func configureHashing(slots int, memoryMaxPath string, cpus int) (*auth.Hasher, error) {
	limit, err := config.MemoryLimitBytes(memoryMaxPath)
	if err != nil {
		return nil, err
	}
	if slots == 0 {
		slots = auth.HashSlots(limit, cpus)
	}
	if err := auth.CheckHashBudget(slots, limit); err != nil {
		return nil, fmt.Errorf("PASSWORD_HASH_CONCURRENCY: %w", err)
	}
	if limit > 0 && os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(limit * 9 / 10)
	}
	return auth.NewHasher(slots, auth.DefaultHashWait), nil
}

// listEndedSessions has every project database tell the platform of the
// sign-ins it ends, so their access tokens are refused there too.
func listEndedSessions(mgr *pool.Manager, cfg config.Config, tokens token.Source) {
	client := endedsessions.New(cfg.ProvisioningURL, tokens, time.Duration(cfg.AccessTTL)*time.Second)
	mgr.SetSessionListing(client.Lifetime(), client.List)
}

// enableCanonicalDBIDs lets project routes take db- ids when the switch is on.
func enableCanonicalDBIDs(h *handler.AuthHandler, cfg config.Config, tokens token.Source) {
	if err := cfg.CheckCanonicalDBIDs(); err != nil {
		log.Fatalf("config: %v", err)
	}
	if cfg.CanonicalDBIDs {
		h.WithProjectResolver(projectid.New(cfg.ProvisioningURL, tokens, cfg.DBIDCacheTTL))
	}
}
