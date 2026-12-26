package pool

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/metrics"
	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/store"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type versionedStore struct {
	store.Store
	version uint
	dirty   bool
	err     error
	reads   *int
	during  func()
}

func (s versionedStore) SchemaVersion(context.Context) (uint, bool, error) {
	if s.reads != nil {
		*s.reads++
	}
	if s.during != nil {
		s.during()
	}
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

// A read that keeps failing is not repeated by every request.
func TestAFailedVersionReadIsNotRepeatedByTheNextRequest(t *testing.T) {
	reads := 0
	record := credentialRecord{Host: "h"}
	mgr := NewManager("", nil, 0)
	mgr.SetMigrator(func(context.Context, *pgxpool.Pool) error { return nil })
	now := time.Now()
	mgr.SetClock(func() time.Time { return now })
	mgr.pools["proj"] = &poolEntry{store: versionedStore{err: errors.New("down"), reads: &reads}, fingerprint: record.fingerprint()}

	mgr.keepUnchanged(context.Background(), "proj", record)
	if age := now.Sub(mgr.pools["proj"].createdAt); age >= mgr.ttl || age < mgr.ttl-tablesRetry {
		t.Fatalf("asks again after %v", mgr.ttl-age)
	}
}

// A project evicted while its version was read is opened anew, failed read or not.
func TestAStoreEvictedDuringAFailedReadIsNotHandedOut(t *testing.T) {
	record := credentialRecord{Host: "h"}
	mgr := NewManager("", nil, 0)
	mgr.SetMigrator(func(context.Context, *pgxpool.Pool) error { return nil })
	reads := 0
	mgr.pools["proj"] = &poolEntry{store: versionedStore{err: errors.New("down"), reads: &reads,
		during: func() { mgr.Evict("proj") }}, fingerprint: record.fingerprint()}

	if _, kept := mgr.keepUnchanged(context.Background(), "proj", record); kept {
		t.Fatal("kept a store that was evicted")
	}
}

// A half-finished migration stays visible to staff, once per cache time.
func TestAKeptHalfMigratedStoreIsReportedOncePerCacheTime(t *testing.T) {
	record := credentialRecord{Host: "h"}
	mgr := NewManager("", nil, 0)
	mgr.SetMigrator(func(context.Context, *pgxpool.Pool) error { return nil })
	mgr.pools["proj"] = &poolEntry{store: versionedStore{version: 3, dirty: true}, fingerprint: record.fingerprint()}
	before := testutil.ToFloat64(metrics.MigrationFailures.WithLabelValues("dirty"))

	if _, kept := mgr.keepUnchanged(context.Background(), "proj", record); !kept {
		t.Fatal("not kept")
	}

	if got := testutil.ToFloat64(metrics.MigrationFailures.WithLabelValues("dirty")) - before; got != 1 {
		t.Fatalf("counted %v", got)
	}
}

// A half-migrated MySQL project is opened again, which repairs it. The store
// counts as fresh meanwhile: one attempt per cache time, and nobody else waits.
func TestAKeptHalfMigratedMySQLStoreIsOpenedAgainOncePerCacheTime(t *testing.T) {
	record := credentialRecord{Host: "h", Engine: engineMySQL}
	mgr := NewManager("", nil, 0)
	mgr.SetMySQLMigrator(func(context.Context, *mysql.Config) error { return nil })
	now := time.Now()
	mgr.SetClock(func() time.Time { return now })
	mgr.pools["proj"] = &poolEntry{store: versionedStore{version: 3, dirty: true}, fingerprint: record.fingerprint()}

	if _, kept := mgr.keepUnchanged(context.Background(), "proj", record); kept {
		t.Fatal("kept without another attempt")
	}
	if age := now.Sub(mgr.pools["proj"].createdAt); age != 0 {
		t.Fatalf("the store is %v old: every request would try again", age)
	}
}
