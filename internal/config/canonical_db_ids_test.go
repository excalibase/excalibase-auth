package config

import "testing"

func TestCanonicalDBIDsIsOffByDefault(t *testing.T) {
	t.Setenv("CANONICAL_DB_IDS", "")
	cfg := Load()
	if cfg.CanonicalDBIDs {
		t.Error("CANONICAL_DB_IDS must default to off")
	}
	if err := cfg.CheckCanonicalDBIDs(); err != nil {
		t.Errorf("off must need nothing: %v", err)
	}
}

func TestCanonicalDBIDsRefusesToStartWithoutTheProvisioningURL(t *testing.T) {
	t.Setenv("CANONICAL_DB_IDS", "true")
	t.Setenv("PROVISIONING_URL", "")
	if err := Load().CheckCanonicalDBIDs(); err == nil {
		t.Error("on without PROVISIONING_URL must be refused, not run against the default URL")
	}
}

func TestCanonicalDBIDsStartsWithTheProvisioningURL(t *testing.T) {
	t.Setenv("CANONICAL_DB_IDS", "true")
	t.Setenv("PROVISIONING_URL", "http://provisioning:24005/api")
	cfg := Load()
	if !cfg.CanonicalDBIDs {
		t.Fatal("CANONICAL_DB_IDS=true not read")
	}
	if err := cfg.CheckCanonicalDBIDs(); err != nil {
		t.Errorf("unexpected refusal: %v", err)
	}
}

func TestCanonicalDBIDsCacheTTLIsShortAndOverridable(t *testing.T) {
	t.Setenv("DB_ID_CACHE_TTL_SECONDS", "")
	if got := Load().DBIDCacheTTL.Seconds(); got != 30 {
		t.Errorf("default ttl = %v, want 30", got)
	}
	t.Setenv("DB_ID_CACHE_TTL_SECONDS", "5")
	if got := Load().DBIDCacheTTL.Seconds(); got != 5 {
		t.Errorf("ttl = %v, want 5", got)
	}
	t.Setenv("DB_ID_CACHE_TTL_SECONDS", "-1")
	if got := Load().DBIDCacheTTL.Seconds(); got != 30 {
		t.Errorf("invalid ttl = %v, want the 30 default", got)
	}
}

func TestDBIDCacheTTLIsCapped(t *testing.T) {
	t.Setenv("DB_ID_CACHE_TTL_SECONDS", "86400")
	if got := Load().DBIDCacheTTL.Seconds(); got != 300 {
		t.Errorf("ttl = %v, want the 300 cap", got)
	}
}
