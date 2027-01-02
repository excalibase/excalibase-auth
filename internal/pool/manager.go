package pool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	neturl "net/url"
	"regexp"
	"sync"
	"time"

	"github.com/excalibase/auth/internal/projectstate"
	"github.com/excalibase/auth/internal/store"
	"github.com/excalibase/auth/internal/store/mysqlstore"
	"github.com/excalibase/auth/internal/store/pgstore"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/singleflight"
)

type poolEntry struct {
	store       store.Store
	createdAt   time.Time
	fingerprint string // detects rotated credentials and renewed certificates
}

// ProjectInfo mirrors the response of provisioning's
// `GET /api/projects/{projectId}/info` — display names alongside opaque ids.
// Cached per projectId for `infoTTL` so we don't hammer provisioning at every login.
type ProjectInfo struct {
	ProjectID   string `json:"projectId"`
	ProjectName string `json:"projectName"`
	OrgID       string `json:"orgId"`
	OrgSlug     string `json:"orgSlug"`
	OrgName     string `json:"orgName"`
	// RequireEmailVerification gates login on a proven email address. Absent
	// from older control planes, and false by default, so enabling it is always
	// an explicit per-project decision.
	RequireEmailVerification bool `json:"requireEmailVerification"`
	// SiteURL is the project's own front end, used as the base for links in
	// verification and reset emails. Falls back to AUTH_SITE_URL when empty.
	SiteURL string `json:"siteUrl"`
	// The sign-in settings below are sent only when the control plane's
	// sign-in flag is on (EXC-662); absent reads as no providers, sign-ups open.
	RedirectURLs   []string        `json:"redirectUrls,omitempty"`
	AllowNewUsers  *bool           `json:"allowNewUsers,omitempty"`
	OAuthProviders []OAuthProvider `json:"oauthProviders,omitempty"`
	// EmailOTPEnabled turns on sign-in by emailed link or code; sent only
	// while the control plane's authotp flag is on.
	EmailOTPEnabled bool `json:"emailOtpEnabled,omitempty"`
	// UserAPIEnabled lets end users read and change their own account; sent
	// only while the control plane's authuser flag is on.
	UserAPIEnabled bool `json:"userApiEnabled,omitempty"`
	// GuestSignInEnabled is the project's guest switch; nil while the control
	// plane's authguest flag is off. GuestCaptchaEnabled asks for a Turnstile token.
	GuestSignInEnabled  *bool `json:"guestSignInEnabled,omitempty"`
	GuestCaptchaEnabled bool  `json:"guestCaptchaEnabled,omitempty"`
	// StableSubject only adds the is_guest claim. A token's sub is always the
	// account id, so the control plane can stop sending this.
	StableSubject bool `json:"stableSubject,omitempty"`
	// AuthHooks is nil while the control plane's authhooks flag is off.
	AuthHooks *AuthHooks `json:"authHooks,omitempty"`
	// MFAEnabled turns on TOTP second factors and the aal/amr claims; sent
	// only while the control plane's authmfa flag is on.
	MFAEnabled bool `json:"mfaEnabled,omitempty"`
	// MFAKeyFingerprint is the SHA-256 of the key the project's factors were
	// sealed with, as the control plane recorded it.
	MFAKeyFingerprint string `json:"mfaKeyFingerprint,omitempty"`
}

type infoEntry struct {
	info      ProjectInfo
	createdAt time.Time
}

// authorizationHeader is the header carrying the provisioning service token.
const authorizationHeader = "Authorization"

// bearerPrefix prefixes the provisioning token in the Authorization header.
const bearerPrefix = "Bearer "

type Manager struct {
	provisioningURL string
	tokens          token.Source
	pools           map[string]*poolEntry
	infos           map[string]*infoEntry
	mu              sync.RWMutex
	ttl             time.Duration
	httpClient      *http.Client
	poolCreator     func(ctx context.Context, config *pgxpool.Config) (*pgxpool.Pool, error)
	migrator        func(ctx context.Context, pool *pgxpool.Pool) error // optional, runs on first connect
	mysqlMigrator   func(ctx context.Context, config *mysql.Config) error
	mysqlOpener     func(config *mysql.Config) (store.Store, error)
	sslMode         string
	reachable       func(ctx context.Context, pool *pgxpool.Pool) bool
	opening         singleflight.Group
	now             func() time.Time // clock for the project-info cache
	// listingFor tells the platform of a project's ended sign-ins; nil tells nobody.
	listingFor func(projectID string) store.SessionListing
	// evictions counts Evict and EvictAll calls: a read that began before one
	// must not be cached after it (see evict.go).
	evictions uint64

	// misses holds when a project was last answered "not found", so the same
	// unknown id is asked about once in missMemory (see rememberMiss).
	misses map[string]time.Time
}

// defaultTenantSSLMode: tenant logins are client-certificate only (EXC-410),
// and a certificate is only worth presenting to a verified server.
const defaultTenantSSLMode = "verify-full"

// maxCredentialAge bounds how long a vault record is trusted, so a renewed
// certificate or CA reaches new connections within the hour, restart-free.
const maxCredentialAge = time.Hour

// missMemory is how long a project answered "not found" is not asked about again.
const missMemory = 2 * time.Second

// maxMisses bounds how many such projects are held at once.
const maxMisses = 4096

// SetClock replaces the clock the project-info cache ages by, so a test can
// move a copy past its TTL without waiting.
func (m *Manager) SetClock(now func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = now
}

// SetSSLMode sets the sslmode every tenant connection is opened with:
// disable (password, docker AIO only) or any TLS mode (verify-full + client cert).
func (m *Manager) SetSSLMode(mode string) {
	m.sslMode = mode
}

// NewManager builds a pool manager. tokens is consulted at request time so a
// provisioning token rotated on disk takes effect without a restart.
func NewManager(provisioningURL string, tokens token.Source, ttl time.Duration) *Manager {
	if ttl <= 0 || ttl > maxCredentialAge {
		ttl = maxCredentialAge
	}
	return &Manager{
		provisioningURL: provisioningURL,
		tokens:          tokens,
		pools:           make(map[string]*poolEntry),
		infos:           make(map[string]*infoEntry),
		misses:          make(map[string]time.Time),
		ttl:             ttl,
		now:             time.Now,
		httpClient:      &http.Client{Timeout: 10 * time.Second},
		poolCreator:     defaultPoolCreator,
		mysqlOpener:     openMySQLStore,
		reachable:       poolAnswers,
		sslMode:         defaultTenantSSLMode,
	}
}

// SetSessionListing sets who is told of the sign-ins that end on any
// project's database; lifetime is store.SessionListing's. Set it before the
// first store is opened.
func (m *Manager) SetSessionListing(lifetime time.Duration, list func(ctx context.Context, projectID string, sessionIDs []uuid.UUID) error) {
	m.listingFor = func(projectID string) store.SessionListing {
		return store.SessionListing{Lifetime: lifetime, List: func(ctx context.Context, sessionIDs []uuid.UUID) error {
			return list(ctx, projectID, sessionIDs)
		}}
	}
}

// SetMigrator sets the migrations run on a Postgres project's first connect.
func (m *Manager) SetMigrator(fn func(ctx context.Context, pool *pgxpool.Pool) error) {
	m.migrator = fn
}

// SetMySQLMigrator sets the migrations run on a MySQL project's first connect.
func (m *Manager) SetMySQLMigrator(fn func(ctx context.Context, config *mysql.Config) error) {
	m.mysqlMigrator = fn
}

func openMySQLStore(config *mysql.Config) (store.Store, error) {
	return mysqlstore.Open(config)
}

// GetStore returns the end-user store of a project, on the engine its vault
// record names. Cache key is projectID alone since provisioning mints it
// globally unique.
func (m *Manager) GetStore(ctx context.Context, orgSlug, projectID string) (store.Store, error) {
	m.mu.RLock()
	entry, ok := m.pools[projectID]
	var age time.Duration
	if ok {
		age = m.now().Sub(entry.createdAt)
	}
	m.mu.RUnlock()

	if ok && age < m.ttl {
		return entry.store, nil
	}

	opened, err := m.open(ctx, orgSlug, projectID)
	if err != nil && ok && m.mayServeStale(projectID, entry, err) {
		log.Printf("WARN: provisioning is unavailable; keeping the open store of %s (last read %s ago): %v", projectID, age.Round(time.Second), err)
		return entry.store, nil
	}
	return opened, err
}

// Serves reports whether a store for the project is open: the vault knew it.
// OpenStores are the stores of every project whose pool is fresh, by project.
func (m *Manager) OpenStores() map[string]store.Store {
	m.mu.RLock()
	defer m.mu.RUnlock()
	open := make(map[string]store.Store, len(m.pools))
	for projectID, entry := range m.pools {
		if m.now().Sub(entry.createdAt) < m.ttl {
			open[projectID] = entry.store
		}
	}
	return open
}

func (m *Manager) Serves(projectID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.pools[projectID]
	return ok
}

func (m *Manager) createStore(ctx context.Context, orgSlug, projectID string) (store.Store, error) {
	for range maxEvictedReads {
		opened, evicted, err := m.createStoreOnce(ctx, orgSlug, projectID)
		if !evicted {
			return opened, err
		}
	}
	return nil, fmt.Errorf("create store for %s: %w", projectID, errEvictedWhileReading)
}

// createStoreOnce reports evicted when the project was evicted while its
// credentials were read: what it read may predate a suspension, so it is
// discarded and the caller reads again.
func (m *Manager) createStoreOnce(ctx context.Context, orgSlug, projectID string) (store.Store, bool, error) {
	seen := m.evictionCount()
	record, err := m.fetchCredentials(ctx, orgSlug, projectID)
	if err != nil {
		log.Printf("ERROR: fetch credentials for %s: %v", projectID, err)
		return nil, false, fmt.Errorf("fetch credentials: %w", err)
	}

	log.Printf("INFO: got credentials for %s: host=%s port=%s user=%s db=%s",
		projectID, record.Host, record.Port, record.Username, record.Database)

	fingerprint := record.fingerprint()
	if existing, ok := m.keepUnchanged(ctx, projectID, record); ok {
		return existing, false, nil
	}

	opened, err := m.openStore(ctx, projectID, record)
	if err != nil {
		return nil, false, err
	}
	if m.listingFor != nil {
		opened.SetSessionListing(m.listingFor(projectID))
	}

	m.mu.Lock()
	if m.evictions != seen {
		m.mu.Unlock()
		go opened.Close()
		return nil, true, nil
	}
	old, replaced := m.pools[projectID]
	m.pools[projectID] = &poolEntry{store: opened, createdAt: m.now(), fingerprint: fingerprint}
	m.mu.Unlock()

	// Close waits for borrowed connections, so it must not hold up the caller.
	if replaced && old.store != nil && old.store != opened {
		go old.store.Close()
	}
	return opened, false, nil
}

// engineMySQL is the vault record's engine for a MySQL project (ADR 0041); a
// record without an engine is Postgres.
const engineMySQL = "mysql"

func (m *Manager) openStore(ctx context.Context, projectID string, record credentialRecord) (store.Store, error) {
	switch record.Engine {
	case "":
		return m.openPostgres(ctx, projectID, record)
	case engineMySQL:
		return m.openMySQL(ctx, projectID, record)
	default:
		log.Printf("ERROR: tenant connection for %s: unsupported engine", projectID)
		return nil, errors.New("tenant connection: credential record names an unsupported engine")
	}
}

func (m *Manager) openPostgres(ctx context.Context, projectID string, record credentialRecord) (store.Store, error) {
	config, err := tenantPoolConfig(record, m.sslMode)
	if err != nil {
		log.Printf("ERROR: tenant connection for %s: %v", projectID, err)
		return nil, fmt.Errorf("tenant connection: %w", err)
	}
	pool, err := m.poolCreator(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	if pool != nil && m.migrator != nil {
		if err := m.migrator(ctx, pool); err != nil {
			log.Printf("WARN: migration failed for %s: %v", projectID, err)
			answers := func() bool { return m.reachable(ctx, pool) }
			if outage := migrationOutage(projectID, err, answers); outage != nil {
				// Close waits for borrowed connections.
				go pool.Close()
				return nil, outage
			}
		}
	}
	return store.GuardAddresses(pgstore.New(pool)), nil
}

// openMySQL reaches the project's auth database over TLS verified against the
// record's CA, whatever the Postgres sslmode: MySQL logins require TLS.
func (m *Manager) openMySQL(ctx context.Context, projectID string, record credentialRecord) (store.Store, error) {
	config, err := mysqlstore.Config(mysqlstore.Login{
		Host: record.Host, Port: record.Port, Database: record.Database,
		Username: record.Username, Password: record.Password, ServerCA: record.SSLRootCert,
	})
	if err != nil {
		log.Printf("ERROR: tenant connection for %s: %v", projectID, err)
		return nil, fmt.Errorf("tenant connection: %w", err)
	}
	if m.mysqlMigrator != nil {
		if err := m.mysqlMigrator(ctx, config); err != nil {
			log.Printf("WARN: migration failed for %s: %v", projectID, err)
			answers := func() bool { return mysqlAnswers(ctx, config) }
			if outage := migrationOutage(projectID, err, answers); outage != nil {
				return nil, outage
			}
		}
	}
	opened, err := m.mysqlOpener(config)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	return store.GuardAddresses(opened), nil
}

// ErrNoDatabase is returned for a project created without a database
// (EXC-426). It is not an outage: there is no database to connect to, and
// the handlers answer it as they answer a project that does not exist.
var ErrNoDatabase = errors.New("project has no database")

// ErrProjectNotFound is returned when the vault does not know the project.
// No connection is attempted for it, and it is never an outage.
var ErrProjectNotFound = errors.New("project not found")

// ErrInvalidProjectID refuses an id that could alter the vault path.
var ErrInvalidProjectID = errors.New("invalid project id")

// projectIDPattern is what provisioning mints (proj-<alnum>); anything else
// must not reach a vault path.
var projectIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// refreshUnchanged keeps the existing store when the vault record is identical.
func (m *Manager) refreshUnchanged(projectID, fingerprint string) (store.Store, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.pools[projectID]
	if !ok || existing.store == nil || existing.fingerprint != fingerprint {
		return nil, false
	}
	existing.createdAt = m.now()
	return existing.store, true
}

func (m *Manager) fetchCredentials(ctx context.Context, orgSlug, projectID string) (credentialRecord, error) {
	// Vault path: projects/{projectID}/credentials/auth_admin
	// orgSlug param kept for backward-compat with callers; vault paths are
	// project-scoped only (provisioning refactor 2026-05). Drop the org
	// dimension to match what provisioning writes.
	_ = orgSlug
	if !projectIDPattern.MatchString(projectID) {
		return credentialRecord{}, fmt.Errorf("%w: %q", ErrInvalidProjectID, projectID)
	}
	url := fmt.Sprintf("%s/vault/secrets/projects/%s/credentials/auth_admin", m.provisioningURL, neturl.PathEscape(projectID))
	debugf("fetching credentials from %s", url)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return credentialRecord{}, err
	}
	tok, err := m.tokens.Get()
	if err != nil {
		return credentialRecord{}, fmt.Errorf("provisioning token: %w", err)
	}
	req.Header.Set(authorizationHeader, bearerPrefix+tok)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return credentialRecord{}, transient(fmt.Errorf("vault request: %w", err))
	}
	defer resp.Body.Close()

	if down, ok := projectstate.From(resp); ok {
		return credentialRecord{}, down
	}
	if resp.StatusCode == http.StatusNotFound {
		return credentialRecord{}, fmt.Errorf("%w: %s", ErrProjectNotFound, projectID)
	}
	if resp.StatusCode == http.StatusConflict {
		// Provisioning's answer for a project created without a database.
		return credentialRecord{}, fmt.Errorf("%w: %s", ErrNoDatabase, projectID)
	}
	if resp.StatusCode != 200 {
		return credentialRecord{}, transientWhen(resp.StatusCode, fmt.Errorf("vault returned %d", resp.StatusCode))
	}

	var record credentialRecord
	if err := json.NewDecoder(resp.Body).Decode(&record); err != nil {
		return credentialRecord{}, fmt.Errorf("decode credentials: %w", err)
	}
	return record, nil
}

// GetProjectInfo returns display-name metadata for a project (org name, project
// name) by calling provisioning's /api/projects/{projectId}/info endpoint.
// Cached per projectId for the manager's TTL so login-flow latency stays low.
// Returns (zero value, error) on lookup failure — callers should treat info as
// optional and fall through to URL-derived values.
func (m *Manager) GetProjectInfo(ctx context.Context, projectID string) (ProjectInfo, error) {
	return m.projectInfo(ctx, projectID, m.ttl, true)
}

// OrgSlug is the org the project belongs to, from its info. A project provisioning does not know is not
// found; an info that names no org cannot be told, and is an error, never a guess.
func (m *Manager) OrgSlug(ctx context.Context, projectID string) (string, bool, error) {
	info, err := m.GetProjectInfo(ctx, projectID)
	var down *projectstate.Down
	if errors.As(err, &down) {
		return down.Org, true, err
	}
	if errors.Is(err, ErrProjectNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if info.OrgSlug == "" {
		return "", false, fmt.Errorf("project info of %s names no org", projectID)
	}
	return info.OrgSlug, true, nil
}

// GetProjectInfoWithin serves a cached copy younger than maxAge and otherwise
// asks provisioning; a failed ask is an error, never the older copy.
func (m *Manager) GetProjectInfoWithin(ctx context.Context, projectID string, maxAge time.Duration) (ProjectInfo, error) {
	return m.projectInfo(ctx, projectID, maxAge, false)
}

// projectInfo serves a copy younger than maxAge, and otherwise asks provisioning.
// With serveStale, an outage (a 5xx or no answer) falls back to the last good copy
// for up to maxStaleServe; an answer about the project never does.
func (m *Manager) projectInfo(ctx context.Context, projectID string, maxAge time.Duration, serveStale bool) (ProjectInfo, error) {
	m.mu.RLock()
	entry, held := m.infos[projectID]
	if held && m.now().Sub(entry.createdAt) < maxAge {
		info := entry.info
		m.mu.RUnlock()
		return info, nil
	}
	if at, missed := m.misses[projectID]; missed && m.now().Sub(at) < min(missMemory, maxAge) {
		m.mu.RUnlock()
		return ProjectInfo{}, fmt.Errorf("%w: %s", ErrProjectNotFound, projectID)
	}
	seen := m.evictions
	m.mu.RUnlock()

	var info ProjectInfo
	if err := m.getJSON(ctx, fmt.Sprintf("%s/projects/%s/info", m.provisioningURL, neturl.PathEscape(projectID)), "project info", &info); err != nil {
		if serveStale && held && m.mayServeStaleInfo(projectID, entry, err) {
			log.Printf("WARN: provisioning is unavailable; serving the last good info of %s: %v", projectID, err)
			return entry.info, nil
		}
		if errors.Is(err, ErrProjectNotFound) {
			m.mu.Lock()
			if m.evictions == seen {
				m.rememberMiss(projectID)
			}
			m.mu.Unlock()
		}
		return ProjectInfo{}, err
	}
	m.mu.Lock()
	// A copy read before an eviction answers this request, and is not kept.
	if m.evictions == seen {
		m.infos[projectID] = &infoEntry{info: info, createdAt: m.now()}
		delete(m.misses, projectID)
	}
	m.mu.Unlock()
	return info, nil
}

// rememberMiss notes that provisioning does not know the project. The caller
// holds m.mu. At the bound, expired notes go first; with none to drop, the
// project is simply asked about again next time.
func (m *Manager) rememberMiss(projectID string) {
	now := m.now()
	if _, held := m.misses[projectID]; !held && len(m.misses) >= maxMisses {
		for id, at := range m.misses {
			if now.Sub(at) >= missMemory {
				delete(m.misses, id)
			}
		}
		if len(m.misses) >= maxMisses {
			return
		}
	}
	m.misses[projectID] = now
}

// getJSON GETs a provisioning URL with the service token and decodes a 200.
func (m *Manager) getJSON(ctx context.Context, url, what string, out any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	tok, err := m.tokens.Get()
	if err != nil {
		return fmt.Errorf("provisioning token: %w", err)
	}
	req.Header.Set(authorizationHeader, bearerPrefix+tok)
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return transient(fmt.Errorf("%s request: %w", what, err))
	}
	defer resp.Body.Close()
	if down, ok := projectstate.From(resp); ok {
		return down
	}
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s returned 404", ErrProjectNotFound, what)
	}
	if resp.StatusCode != 200 {
		return transientWhen(resp.StatusCode, fmt.Errorf("%s returned %d", what, resp.StatusCode))
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", what, err)
	}
	return nil
}

func defaultPoolCreator(ctx context.Context, config *pgxpool.Config) (*pgxpool.Pool, error) {
	config.MinConns = 2
	config.MaxConns = 10
	config.MaxConnLifetime = 30 * time.Minute
	config.MaxConnIdleTime = 5 * time.Minute
	config.HealthCheckPeriod = 30 * time.Second
	config.PingTimeout = pingTimeout
	return pgxpool.NewWithConfig(ctx, config)
}
