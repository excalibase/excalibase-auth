package config

import (
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/ratelimit"
)

type Config struct {
	Port            string
	ProvisioningURL string
	ProvisioningPAT string
	// ProvisioningPATFile is the path the PAT is delivered at, re-read on each
	// provisioning call so in-place rotation needs no restart.
	ProvisioningPATFile string
	AccessTTL           int // seconds — signed lifetime of every access token
	RefreshExpiration   int // seconds
	CORSOrigins         []string
	// ProjectCORSTTL is how long a project's browser-origin allowlist is cached.
	ProjectCORSTTL time.Duration
	RateLimit      RateLimit
	// AudiencePrefix is prepended to the projectId to build the `aud` claim.
	AudiencePrefix string
	// SiteURL is the fallback base URL for links in transactional emails, used
	// when provisioning's project info carries no site URL of its own.
	SiteURL string
	// TenantDBSSLMode is the sslmode auth opens every tenant database with.
	TenantDBSSLMode string
	// PasswordHashConcurrency is how many argon2id hashes may run at once; 0
	// sizes it from the container's CPU and memory.
	PasswordHashConcurrency int
	RequestMetrics          RequestMetrics
	// NatsURL is the bus the control plane announces project changes on; blank
	// leaves the cache TTLs as the only bound on how long a suspended project is served.
	NatsURL string
	// GuestInactiveDays is how long a guest account may go unused before it is deleted.
	GuestInactiveDays int
	Hooks             Hooks
	// CanonicalDBIDs lets project routes take a public db- id, resolved to the
	// internal key through provisioning (EXC-947). Off by default.
	CanonicalDBIDs bool
	// DBIDCacheTTL is how long a db- id's answer is cached.
	DBIDCacheTTL time.Duration
	// provisioningURLSet records that PROVISIONING_URL was given, not defaulted.
	provisioningURLSet bool
}

// RequestMetrics is the per-project request counting provisioning scrapes for
// Studio's charts (EXC-656), served on its own internal port only when enabled.
type RequestMetrics struct {
	Enabled bool
	// Address is the one address the listener binds; empty is every
	// interface. A single host names the platform-only network (EXC-673).
	Address     string
	Port        string
	MaxProjects int
}

const defaultRequestMetricsMaxProjects = 1000

func loadRequestMetrics() RequestMetrics {
	maxProjects := envInt("REQUEST_METRICS_MAX_PROJECTS", defaultRequestMetricsMaxProjects)
	if maxProjects <= 0 {
		maxProjects = defaultRequestMetricsMaxProjects
	}
	return RequestMetrics{
		Enabled:     os.Getenv("REQUEST_METRICS_ENABLED") == "true",
		Address:     strings.TrimSpace(os.Getenv("REQUEST_METRICS_ADDRESS")),
		Port:        envOr("REQUEST_METRICS_PORT", "9465"),
		MaxProjects: maxProjects,
	}
}

// RateLimit holds the credential-endpoint throttling knobs. Per-IP and
// per-project budgets are "N requests per WindowSeconds"; the login failure
// lock is "LoginFailures failed attempts per LoginFailureWindowSeconds" keyed
// on the hashed identity. TrustedProxyCIDRs lists the proxies whose
// X-Forwarded-For header may be believed; empty means never.
type RateLimit struct {
	Enabled                   bool
	WindowSeconds             int
	RegisterPerIP             int
	LoginPerIP                int
	TokenPerIP                int
	RegisterPerProject        int
	LoginFailures             int
	LoginFailureWindowSeconds int
	TrustedProxyCIDRs         []*net.IPNet
	// OTPPerIP caps emailed sign-in links and codes asked for per client IP.
	OTPPerIP int
	// DatabaseURL is a Postgres holding the platform's shared_rate_limits
	// table, so every replica spends one budget. Empty keeps the limits in
	// process, per replica.
	DatabaseURL string
}

// patFileEnv names the env var holding the path of the rotatable token file.
const patFileEnv = "PROVISIONING_PAT_FILE"

func Load() Config {
	accessTTL := envInt("ACCESS_TTL", 3600)
	if accessTTL <= 0 {
		// Guard against ACCESS_TTL=0 / negative producing an immediately-expired JWT.
		accessTTL = 3600
	}
	return Config{
		Port:                envOr("PORT", "24000"),
		ProvisioningURL:     envOr("PROVISIONING_URL", "http://localhost:24005/api"),
		ProvisioningPAT:     os.Getenv("PROVISIONING_PAT"),
		ProvisioningPATFile: os.Getenv(patFileEnv),
		AccessTTL:           accessTTL,
		RefreshExpiration:   envInt("REFRESH_EXPIRATION", 604800),
		CORSOrigins:         parseCORSOrigins(envOr("CORS_ORIGINS", "https://app.excalibase.io")),
		ProjectCORSTTL:      projectCORSTTL(),
		RateLimit:           loadRateLimit(),
		AudiencePrefix:      envOr("AUTH_AUD_PREFIX", auth.DefaultAudiencePrefix),
		SiteURL:             strings.TrimRight(os.Getenv("AUTH_SITE_URL"), "/"),
		TenantDBSSLMode:     tenantDBSSLMode(),

		PasswordHashConcurrency: hashConcurrency(),
		RequestMetrics:          loadRequestMetrics(),
		NatsURL:                 strings.TrimSpace(os.Getenv("NATS_URL")),
		GuestInactiveDays:       guestInactiveDays(),
		Hooks:                   loadHooks(),
		CanonicalDBIDs:          envBool("CANONICAL_DB_IDS", false),
		DBIDCacheTTL:            dbIDCacheTTL(),
		provisioningURLSet:      os.Getenv("PROVISIONING_URL") != "",
	}
}

// CheckCanonicalDBIDs refuses a configuration that turns db- ids on without
// naming provisioning: the default URL is a development address, and an id that
// cannot be resolved must not be guessed.
func (c Config) CheckCanonicalDBIDs() error {
	if c.CanonicalDBIDs && !c.provisioningURLSet {
		return fmt.Errorf("CANONICAL_DB_IDS needs PROVISIONING_URL to be set")
	}
	return nil
}

// defaultDBIDCacheTTL keeps a re-pointed db- id from being served for long.
const (
	defaultDBIDCacheTTL = 30 * time.Second
	maxDBIDCacheTTL     = 300 * time.Second
)

func dbIDCacheTTL() time.Duration {
	seconds := envInt("DB_ID_CACHE_TTL_SECONDS", 0)
	if seconds <= 0 {
		return defaultDBIDCacheTTL
	}
	return min(time.Duration(seconds)*time.Second, maxDBIDCacheTTL)
}

// guestInactiveDays is 1 to 3650 days; anything else keeps the 30-day default.
func guestInactiveDays() int {
	days := envInt("GUEST_INACTIVE_DAYS", defaultGuestInactiveDays)
	switch {
	case days < 1:
		return defaultGuestInactiveDays
	case days > maxGuestInactiveDays:
		return maxGuestInactiveDays
	}
	return days
}

const (
	defaultGuestInactiveDays = 30
	maxGuestInactiveDays     = 3650
)

func tenantDBSSLMode() string {
	mode, err := parseTenantDBSSLMode(os.Getenv("TENANT_DB_SSLMODE"))
	if err != nil {
		log.Fatalf("TENANT_DB_SSLMODE: %v", err)
	}
	return mode
}

// parseTenantDBSSLMode yields disable or verify-full. Tenant logins are
// client-certificate only, and a certificate proves nothing to an unverified
// server, so require and verify-ca are accepted spellings of verify-full.
// prefer and allow are refused: both fall back to plaintext without saying so.
func parseTenantDBSSLMode(raw string) (string, error) {
	switch raw {
	case "disable":
		return raw, nil
	case "", "require", "verify-ca", "verify-full":
		return "verify-full", nil
	default:
		return "", fmt.Errorf("%q is not one of disable, require, verify-ca, verify-full", raw)
	}
}

func loadRateLimit() RateLimit {
	return RateLimit{
		Enabled:                   envBool("RATE_LIMIT_ENABLED", true),
		WindowSeconds:             envInt("RATE_LIMIT_WINDOW_SECONDS", 60),
		RegisterPerIP:             envInt("RATE_LIMIT_REGISTER_PER_IP", 5),
		LoginPerIP:                envInt("RATE_LIMIT_LOGIN_PER_IP", 100),
		TokenPerIP:                envInt("RATE_LIMIT_TOKEN_PER_IP", 30),
		RegisterPerProject:        envInt("RATE_LIMIT_REGISTER_PER_PROJECT", 60),
		LoginFailures:             envInt("RATE_LIMIT_LOGIN_FAILURES", 5),
		LoginFailureWindowSeconds: envInt("RATE_LIMIT_LOGIN_FAILURE_WINDOW_SECONDS", 900),
		OTPPerIP:                  envInt("RATE_LIMIT_OTP_PER_IP", 5),
		TrustedProxyCIDRs:         trustedProxyCIDRs(),
		DatabaseURL:               mustRateLimitDatabaseURL(),
	}
}

const (
	rateLimitDatabaseURLEnv     = "RATE_LIMIT_DATABASE_URL"
	rateLimitDatabaseURLFileEnv = rateLimitDatabaseURLEnv + "_FILE"
)

func mustRateLimitDatabaseURL() string {
	dsn, err := rateLimitDatabaseURL()
	if err != nil {
		log.Fatalf("%s: %v", rateLimitDatabaseURLFileEnv, err)
	}
	return dsn
}

// rateLimitDatabaseURL reads the shared limiter's DSN, the file winning over
// the env var. A named file that is missing or empty is an error: falling
// back to per-replica limits would quietly loosen every limit.
func rateLimitDatabaseURL() (string, error) {
	path := strings.TrimSpace(os.Getenv(rateLimitDatabaseURLFileEnv))
	if path == "" {
		return strings.TrimSpace(os.Getenv(rateLimitDatabaseURLEnv)), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	dsn := strings.TrimSpace(string(raw))
	if dsn == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return dsn, nil
}

// trustedProxyCIDRs fails fast on a malformed list: silently trusting nothing
// would collapse every client behind the ingress into one shared bucket.
func trustedProxyCIDRs() []*net.IPNet {
	nets, err := ratelimit.ParseCIDRs(os.Getenv("TRUSTED_PROXY_CIDRS"))
	if err != nil {
		log.Fatalf("TRUSTED_PROXY_CIDRS: %v", err)
	}
	return nets
}

func parseCORSOrigins(raw string) []string {
	if raw == "" {
		log.Fatal("CORS_ORIGINS must be set")
	}
	if raw == "*" {
		return []string{"*"}
	}
	parts := strings.Split(raw, ",")
	origins := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			origins = append(origins, p)
		}
	}
	if len(origins) == 0 {
		log.Fatal("CORS_ORIGINS contained only empty values")
	}
	return origins
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envBool accepts the strconv.ParseBool spellings (true/false/1/0/t/f/...);
// anything else keeps the fallback.
func envBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

// defaultProjectCORSTTL matches the engine, so an allowlist change reaches
// sign-in and data calls on the same schedule.
const defaultProjectCORSTTL = 30 * time.Second

func projectCORSTTL() time.Duration {
	seconds := envInt("PROJECT_CORS_TTL_SECONDS", 0)
	if seconds <= 0 {
		return defaultProjectCORSTTL
	}
	return time.Duration(seconds) * time.Second
}

func envInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			return i
		}
	}
	return fallback
}
