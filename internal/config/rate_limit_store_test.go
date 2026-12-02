package config

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	rateLimitDSNEnv  = "RATE_LIMIT_DATABASE_URL"
	rateLimitDSNFile = "RATE_LIMIT_DATABASE_URL_FILE"
	envDSN           = "postgres://auth_ratelimit:env@platform-db/platform"
)

func TestRateLimitDatabaseURLIsOffByDefault(t *testing.T) {
	t.Setenv(rateLimitDSNEnv, "")
	t.Setenv(rateLimitDSNFile, "")
	if got := Load().RateLimit.DatabaseURL; got != "" {
		t.Fatalf("DatabaseURL = %q, want empty (in-memory limiter)", got)
	}
}

func TestRateLimitDatabaseURLFromEnv(t *testing.T) {
	t.Setenv(rateLimitDSNEnv, " "+envDSN+"\n")
	t.Setenv(rateLimitDSNFile, "")
	if got := Load().RateLimit.DatabaseURL; got != envDSN {
		t.Fatalf("DatabaseURL = %q", got)
	}
}

func TestRateLimitDatabaseURLFileWinsOverEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(path, []byte("postgres://auth_ratelimit:file@platform-db/platform\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(rateLimitDSNEnv, envDSN)
	t.Setenv(rateLimitDSNFile, path)
	got, err := rateLimitDatabaseURL()
	if err != nil || got != "postgres://auth_ratelimit:file@platform-db/platform" {
		t.Fatalf("rateLimitDatabaseURL = %q, %v", got, err)
	}
}

// A file that was named but cannot be used is a mistake, not "no shared store":
// silently falling back would loosen every limit N times.
func TestRateLimitDatabaseURLFileThatCannotBeUsedIsAnError(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"missing": filepath.Join(t.TempDir(), "absent"), "empty": empty} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(rateLimitDSNEnv, envDSN)
			t.Setenv(rateLimitDSNFile, path)
			if got, err := rateLimitDatabaseURL(); err == nil {
				t.Fatalf("rateLimitDatabaseURL = %q, want an error", got)
			}
		})
	}
}
