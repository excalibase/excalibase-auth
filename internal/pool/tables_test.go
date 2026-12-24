package pool

import (
	"context"
	"errors"
	"testing"

	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

type versionedStore struct {
	store.Store
	version uint
	dirty   bool
	err     error
}

func (s versionedStore) SchemaVersion(context.Context) (uint, bool, error) {
	return s.version, s.dirty, s.err
}

func (s versionedStore) Close() {}

// Only tables that are behind this build are opened anew.
func TestAnUnchangedRecordKeepsTheStoreUnlessItsTablesAreBehind(t *testing.T) {
	latest := migrate.LatestPostgres()
	if latest < 15 || migrate.LatestMySQL() < 9 {
		t.Fatalf("latest versions %d and %d", latest, migrate.LatestMySQL())
	}
	for name, c := range map[string]struct {
		open versionedStore
		kept bool
	}{
		"current":                   {versionedStore{version: latest}, true},
		"moved on by a newer build": {versionedStore{version: latest + 1}, true},
		"older":                     {versionedStore{version: latest - 1}, false},
		"no tables":                 {versionedStore{}, false},
		"half migrated":             {versionedStore{version: 1, dirty: true}, true},
		"cannot tell":               {versionedStore{err: errors.New("down")}, true},
	} {
		t.Run(name, func(t *testing.T) {
			record := credentialRecord{Host: "h"}
			mgr := NewManager("", nil, 0)
			mgr.SetMigrator(func(context.Context, *pgxpool.Pool) error { return nil })
			mgr.pools["proj"] = &poolEntry{store: c.open, fingerprint: record.fingerprint()}
			if _, kept := mgr.keepUnchanged(context.Background(), "proj", record); kept != c.kept {
				t.Fatalf("kept = %v, want %v", kept, c.kept)
			}
		})
	}
}
