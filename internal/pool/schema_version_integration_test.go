package pool

import (
	"bytes"
	"context"
	"log"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/metrics"
	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// versionProject is one manager over a real database, with a clock the test moves.
type versionProject struct {
	t     *testing.T
	mgr   *Manager
	admin *pgxpool.Pool
	now   time.Time
	runs  int
}

func newVersionProject(t *testing.T, record credentialRecord, admin *pgxpool.Pool) *versionProject {
	p := &versionProject{t: t, admin: admin, now: time.Now()}
	p.exec("DROP SCHEMA IF EXISTS auth CASCADE")
	p.mgr = scriptedManager(t, record, func(ctx context.Context, pool *pgxpool.Pool) error {
		p.runs++
		return migrate.Run(ctx, pool)
	})
	p.mgr.SetClock(func() time.Time { return p.now })
	return p
}

func (p *versionProject) exec(statement string) {
	p.t.Helper()
	if _, err := p.admin.Exec(context.Background(), statement); err != nil {
		p.t.Fatalf("%s: %v", statement, err)
	}
}

func (p *versionProject) open() store.Store {
	p.t.Helper()
	db, err := p.mgr.GetStore(context.Background(), "org", "proj")
	if err != nil {
		p.t.Fatal(err)
	}
	return db
}

// later asks again after the cache time of the store has passed.
func (p *versionProject) later() store.Store {
	p.now = p.now.Add(2 * time.Hour)
	return p.open()
}

func (p *versionProject) wantVersion(db store.Store, version uint, dirty bool) {
	p.t.Helper()
	got, gotDirty, err := db.SchemaVersion(context.Background())
	if err != nil || got != version || gotDirty != dirty {
		p.t.Fatalf("version %d dirty=%v err=%v, want %d dirty=%v", got, gotDirty, err, version, dirty)
	}
}

// otherTable is a table of the name the migrations do not write.
func (p *versionProject) otherTable() {
	p.exec("CREATE SCHEMA IF NOT EXISTS auth")
	p.exec("CREATE TABLE auth.schema_migrations (version bigint PRIMARY KEY, dirty boolean NOT NULL)")
	p.exec("INSERT INTO auth.schema_migrations VALUES (999, true)")
}

func TestIntegration_ThePostgresTableVersionIsReadWhereTheMigrationsWriteIt(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test")
	}
	host, port := startPostgres(t)
	record := credentialRecord{Host: host, Port: port, Database: "app", Username: "auth_admin", Password: "secret"}
	admin, err := pgxpool.New(context.Background(),
		"postgres://auth_admin:secret@"+net.JoinHostPort(host, port)+"/app?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)

	for _, c := range []struct {
		name string
		run  func(*versionProject)
	}{
		{"a prepared project is kept", preparedProjectIsKept},
		{"a project restored to before its first sign-in is prepared again", restoredProjectIsPreparedAgain},
		{"a table of the other name alone is not the version", otherNameAloneIsNotTheVersion},
		{"beside a table of the other name the migrations' one is read", migrationsTableIsReadBesideTheOther},
		{"a half migrated project is kept, reported, and picked up once repaired", halfMigratedIsKeptAndReported},
	} {
		t.Run(c.name, func(t *testing.T) { c.run(newVersionProject(t, record, admin)) })
	}
}

func preparedProjectIsKept(p *versionProject) {
	first := p.open()
	p.wantVersion(first, migrate.LatestPostgres(), false)
	if p.later() != first || p.runs != 1 {
		p.t.Fatalf("opened anew, migrated %d times", p.runs)
	}
}

func restoredProjectIsPreparedAgain(p *versionProject) {
	first := p.open()
	p.exec("DROP SCHEMA auth CASCADE")
	p.wantVersion(first, 0, false)
	again := p.later()
	if again == first || p.runs != 2 {
		p.t.Fatalf("kept, migrated %d times", p.runs)
	}
	p.wantVersion(again, migrate.LatestPostgres(), false)
}

func otherNameAloneIsNotTheVersion(p *versionProject) {
	p.otherTable()
	first := p.open()
	p.wantVersion(first, migrate.LatestPostgres(), false)
	if p.later() != first {
		p.t.Fatal("opened anew")
	}
}

func migrationsTableIsReadBesideTheOther(p *versionProject) {
	first := p.open()
	p.otherTable()
	p.wantVersion(first, migrate.LatestPostgres(), false)
	if p.later() != first {
		p.t.Fatal("opened anew")
	}
}

func halfMigratedIsKeptAndReported(p *versionProject) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	// A users table of another shape makes the first file fail halfway.
	p.exec("CREATE SCHEMA auth")
	p.exec("CREATE TABLE auth.users (id int)")
	dirty := testutil.ToFloat64(metrics.MigrationFailures.WithLabelValues("dirty"))

	first := p.open()
	p.wantVersion(first, 1, true)
	for range 2 {
		if p.later() != first {
			p.t.Fatal("opened anew")
		}
	}
	if got := testutil.ToFloat64(metrics.MigrationFailures.WithLabelValues("dirty")) - dirty; got != 2 || p.runs != 1 {
		p.t.Errorf("counted %v times in two cache times, migrated %d times", got, p.runs)
	}
	if got := strings.Count(logged.String(), "auth.migrate.dirty project=proj version=1\n"); got != 2 {
		p.t.Errorf("logged %d times:\n%s", got, logged.String())
	}

	p.exec("DROP TABLE auth.users")
	p.exec(`DELETE FROM auth."auth.schema_migrations"`)
	p.wantVersion(p.later(), migrate.LatestPostgres(), false)
}
