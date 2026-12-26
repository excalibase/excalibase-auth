package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/store/mysqlstore"
	"github.com/excalibase/auth/internal/testmysql"
	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
)

// lockedDriver records what a repair does with the migration driver.
type lockedDriver struct {
	database.Driver
	version int
	dirty   bool
	fail    error
	calls   []string
}

func (d *lockedDriver) Lock() error   { d.calls = append(d.calls, "lock"); return nil }
func (d *lockedDriver) Unlock() error { d.calls = append(d.calls, "unlock"); return nil }

func (d *lockedDriver) Version() (int, bool, error) {
	d.calls = append(d.calls, "version")
	return d.version, d.dirty, nil
}

func (d *lockedDriver) SetVersion(version int, dirty bool) error {
	d.calls = append(d.calls, fmt.Sprintf("set %d %v", version, dirty))
	return nil
}

func (d *lockedDriver) Run(io.Reader) error {
	d.calls = append(d.calls, "run")
	return d.fail
}

// answered is a statement error as the migration driver hands it on.
func answered(number uint16) error {
	return database.Error{OrigErr: &mysqldriver.MySQLError{Number: number}}
}

func TestRepairRunsTheFileUnderTheLock(t *testing.T) {
	repaired := []string{"lock", "version", "run", "set 3 false", "unlock"}
	for name, c := range map[string]struct {
		driver lockedDriver
		calls  []string
		dirty  bool
	}{
		"half applied":            {lockedDriver{version: 3, dirty: true}, repaired, false},
		"column already there":    {lockedDriver{version: 3, dirty: true, fail: answered(1060)}, repaired, false},
		"key already there":       {lockedDriver{version: 3, dirty: true, fail: answered(1061)}, repaired, false},
		"repaired meanwhile":      {lockedDriver{version: 3}, []string{"lock", "version", "unlock"}, false},
		"another answer":          {lockedDriver{version: 3, dirty: true, fail: answered(1062)}, []string{"lock", "version", "run", "unlock"}, true},
		"a newer build's version": {lockedDriver{version: 999, dirty: true}, []string{"lock", "version", "unlock"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			driver := c.driver
			err := repairDirty(&driver, "db:3306")
			var dirty migrate.ErrDirty
			if errors.As(err, &dirty) != c.dirty || (err != nil) != c.dirty {
				t.Fatalf("err = %v", err)
			}
			if !slices.Equal(driver.calls, c.calls) {
				t.Fatalf("calls %q, want %q", driver.calls, c.calls)
			}
		})
	}
}

// A statement that waits too long is not an outage by itself: whether the
// database answers decides that.
func TestAFailedRepairDoesNotCarryItsCause(t *testing.T) {
	driver := &lockedDriver{version: 3, dirty: true, fail: database.Error{OrigErr: &net.OpError{Op: "read", Err: errors.New("timeout")}}}
	err := repairDirty(driver, "db:3306")
	var network net.Error
	var failed database.Error
	if err == nil || errors.As(err, &network) || errors.As(err, &failed) {
		t.Fatalf("err = %#v", err)
	}
}

func TestTheMigrationConnectionHasItsOwnReadLimit(t *testing.T) {
	request := mysqldriver.NewConfig()
	request.ReadTimeout = 10 * time.Second
	got := migrationConfig(request)
	if got.ReadTimeout != time.Minute || !got.MultiStatements {
		t.Fatalf("read limit %v, multi statements %v", got.ReadTimeout, got.MultiStatements)
	}
	// The server gives up before we stop listening, in seconds.
	if wait := got.Params["lock_wait_timeout"]; wait != "50" {
		t.Fatalf("lock wait %q", wait)
	}
	if request.ReadTimeout != 10*time.Second || request.MultiStatements {
		t.Fatal("the request connection changed")
	}
}

// repairBed is one MySQL server every case of the test reuses.
type repairBed struct {
	t      *testing.T
	root   *sql.DB
	record map[string]string
}

func (b *repairBed) exec(statement string) {
	b.t.Helper()
	if _, err := b.root.ExecContext(context.Background(), statement); err != nil {
		b.t.Fatalf("%s: %v", statement, err)
	}
}

func (b *repairBed) config() *mysqldriver.Config {
	b.t.Helper()
	config, err := mysqlstore.Config(mysqlstore.Login{
		Host: b.record["host"], Port: b.record["port"], Database: b.record["database"],
		Username: b.record["username"], Password: b.record["password"], ServerCA: b.record["sslrootcert"],
	})
	if err != nil {
		b.t.Fatal(err)
	}
	return config
}

// at leaves an empty database migrated to version, with accounts and sessions.
func (b *repairBed) at(version uint) {
	b.t.Helper()
	b.exec("DROP DATABASE auth")
	b.exec("CREATE DATABASE auth")
	runner, _, err := openMySQL(b.config())
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _, _ = runner.Close() }()
	if version == 0 {
		return
	}
	if err := runner.Migrate(version); err != nil {
		b.t.Fatalf("migrate to %d: %v", version, err)
	}
	b.accounts()
}

// accounts are one with a redeemed link and one only marked verified, so that
// the data statements of the files have something to get wrong.
func (b *repairBed) accounts() {
	const at = "'2026-01-02 03:04:05'"
	b.exec("INSERT INTO auth.users (id, email, password, full_name, email_verified, created_at, updated_at) VALUES " +
		"(1, 'proven@repair.test', 'h', 'P', TRUE, " + at + ", " + at + "), " +
		"(2, 'marked@repair.test', 'h', 'M', TRUE, " + at + ", " + at + ")")
	b.exec("INSERT INTO auth.refresh_tokens (id, token_hash, family_id, user_id, expiry_date, created_at) VALUES " +
		"(1, REPEAT('a', 64), '11111111-1111-1111-1111-111111111111', 1, " + at + ", " + at + ")")
	b.exec("INSERT INTO auth.email_verification_tokens (id, token_hash, user_id, expires_at, consumed_at, created_at) VALUES " +
		"(1, REPEAT('b', 64), 1, " + at + ", " + at + ", " + at + ")")
}

// cutOff leaves what a migration to version leaves when it stops after done statements.
func (b *repairBed) cutOff(version uint, done int) {
	b.t.Helper()
	b.at(version - 1)
	conn, err := b.root.Conn(context.Background())
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for _, statement := range append([]string{"USE auth"}, statementsOf(b.t, version)[:done]...) {
		if _, err := conn.ExecContext(context.Background(), statement); err != nil {
			b.t.Fatalf("file %d: %v", version, err)
		}
	}
	b.exec("DELETE FROM auth.schema_migrations")
	b.exec(fmt.Sprintf("INSERT INTO auth.schema_migrations (version, dirty) VALUES (%d, TRUE)", version))
}

func statementsOf(t *testing.T, version uint) []string {
	t.Helper()
	names, err := fs.Glob(migrationsFS, fmt.Sprintf("%s/%06d_*.up.sql", mysqlMigrations, version))
	if err != nil || len(names) != 1 {
		t.Fatalf("file %d: %v %v", version, names, err)
	}
	script, err := migrationsFS.ReadFile(names[0])
	if err != nil {
		t.Fatal(err)
	}
	return splitStatements(string(script))
}

// shape is everything information_schema says of the tables, and their rows.
func (b *repairBed) shape() []string {
	b.t.Helper()
	var lines []string
	for _, query := range []string{
		`SELECT CONCAT_WS('|', table_name, engine, table_collation) FROM information_schema.tables WHERE table_schema = 'auth'`,
		`SELECT CONCAT_WS('|', table_name, ordinal_position, column_name, column_type, is_nullable, IFNULL(column_default, 'none'),
			extra, IFNULL(collation_name, '')) FROM information_schema.columns WHERE table_schema = 'auth'`,
		`SELECT CONCAT_WS('|', table_name, index_name, seq_in_index, non_unique, IFNULL(column_name, ''), IFNULL(expression, ''))
			FROM information_schema.statistics WHERE table_schema = 'auth'`,
		`SELECT CONCAT_WS('|', table_name, constraint_name, constraint_type) FROM information_schema.table_constraints
			WHERE table_schema = 'auth'`,
		`SELECT CONCAT_WS('|', constraint_name, table_name, referenced_table_name, delete_rule)
			FROM information_schema.referential_constraints WHERE constraint_schema = 'auth'`,
		`SELECT CONCAT_WS('|', constraint_name, check_clause) FROM information_schema.check_constraints WHERE constraint_schema = 'auth'`,
		`SELECT CONCAT_WS('|', 'user', id, email, password, email_verified, IFNULL(email_verified_at, 'unproven'), updated_at)
			FROM auth.users`,
		`SELECT CONCAT_WS('|', 'session', id, token_hash, family_id, user_id, revoked, expiry_date) FROM auth.refresh_tokens`,
		`SELECT CONCAT_WS('|', 'link', id, token_hash, user_id, consumed_at) FROM auth.email_verification_tokens`,
		`SELECT CONCAT_WS('|', 'version', version, dirty) FROM auth.schema_migrations`,
		`SELECT CONCAT_WS('|', 'otp lock', id) FROM auth.email_otp_lock`,
		`SELECT CONCAT_WS('|', 'guest lock', id) FROM auth.guest_lock`,
	} {
		lines = append(lines, b.rows(query)...)
	}
	slices.Sort(lines)
	return lines
}

func (b *repairBed) rows(query string) []string {
	b.t.Helper()
	rows, err := b.root.QueryContext(context.Background(), query)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			b.t.Fatal(err)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		b.t.Fatal(err)
	}
	return lines
}

func (b *repairBed) wantShape(want []string) {
	b.t.Helper()
	got := b.shape()
	if slices.Equal(got, want) {
		return
	}
	for _, line := range want {
		if !slices.Contains(got, line) {
			b.t.Errorf("missing: %s", line)
		}
	}
	for _, line := range got {
		if !slices.Contains(want, line) {
			b.t.Errorf("unexpected: %s", line)
		}
	}
	b.t.FailNow()
}

// undisturbed is the database a migration from version gives when nothing stops it.
func (b *repairBed) undisturbed(version uint) []string {
	b.t.Helper()
	b.at(version)
	if err := RunMySQL(context.Background(), b.config()); err != nil {
		b.t.Fatalf("undisturbed from %d: %v", version, err)
	}
	return b.shape()
}

func (b *repairBed) wantDirty(err error, version int) {
	b.t.Helper()
	var dirty migrate.ErrDirty
	if !errors.As(err, &dirty) || dirty.Version != version {
		b.t.Fatalf("err = %v, want dirty at %d", err, version)
	}
	got := b.rows("SELECT CONCAT_WS('|', version, dirty) FROM auth.schema_migrations")
	if !slices.Equal(got, []string{fmt.Sprintf("%d|1", version)}) {
		b.t.Fatalf("version table %v, want dirty at %d", got, version)
	}
}

func TestIntegration_ADirtyMySQLDatabaseIsRepaired(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	server := testmysql.Start(t)
	bed := &repairBed{root: server.Root(t), record: server.ProvisionAuth(t, "auth-admin-pw")}
	for _, c := range []struct {
		name string
		run  func(*testing.T, *repairBed)
	}{
		{"after every statement of every file", repairedAfterEveryStatement},
		{"a repair that is itself cut off is done again", cutOffRepairIsDoneAgain},
		{"another error stops it and the version stays dirty", otherErrorStaysDirty},
		{"two at once both succeed", twoRepairsAtOnce},
		{"a statement held longer than the request limit still runs", heldStatementStillRuns},
		{"a table held by a transaction is given up on and not left queued", heldTableIsGivenUp},
		{"a half-applied database another process has locked is named", lockedDirtyDatabaseIsNamed},
	} {
		t.Run(c.name, func(t *testing.T) {
			bed.t = t
			c.run(t, bed)
		})
	}
}

func repairedAfterEveryStatement(t *testing.T, bed *repairBed) {
	for version := uint(1); version <= LatestMySQL(); version++ {
		want := bed.undisturbed(version - 1)
		for done := range len(statementsOf(t, version)) + 1 {
			t.Logf("file %d cut after %d", version, done)
			bed.cutOff(version, done)
			if err := RunMySQL(context.Background(), bed.config()); err != nil {
				t.Fatalf("file %d cut after %d: %v", version, done, err)
			}
			bed.wantShape(want)
		}
	}
}

// A statement waiting behind an open transaction is killed with its connection.
func cutOffRepairIsDoneAgain(t *testing.T, bed *repairBed) {
	want := bed.undisturbed(4)
	bed.cutOff(5, 0)
	release := bed.holdTable("email_otps")
	defer release()
	done := make(chan error, 1)
	go func() { done <- RunMySQL(context.Background(), bed.config()) }()
	bed.kill(bed.waitFor("Waiting for table metadata lock"))
	if err := <-done; err == nil {
		t.Fatal("the cut-off repair reported success")
	}
	release()
	if got := bed.rows("SELECT CONCAT_WS('|', version, dirty) FROM auth.schema_migrations"); !slices.Equal(got, []string{"5|1"}) {
		t.Fatalf("version table %v", got)
	}
	if err := RunMySQL(context.Background(), bed.config()); err != nil {
		t.Fatalf("second repair: %v", err)
	}
	bed.wantShape(want)
}

func otherErrorStaysDirty(t *testing.T, bed *repairBed) {
	bed.cutOff(5, 0)
	bed.exec("RENAME TABLE auth.auth_codes TO auth.auth_codes_away")
	bed.wantDirty(RunMySQL(context.Background(), bed.config()), 5)
}

func twoRepairsAtOnce(t *testing.T, bed *repairBed) {
	want := bed.undisturbed(4)
	bed.cutOff(5, 1)
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- RunMySQL(context.Background(), bed.config()) }()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	bed.wantShape(want)
}

// A backup holds every schema statement back, here for longer than a request may wait.
func heldStatementStillRuns(t *testing.T, bed *repairBed) {
	bed.cutOff(3, 0)
	conn, err := bed.root.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(context.Background(), "LOCK INSTANCE FOR BACKUP"); err != nil {
		t.Fatal(err)
	}
	held := bed.config().ReadTimeout + 3*time.Second
	released := time.AfterFunc(held, func() { _, _ = conn.ExecContext(context.Background(), "UNLOCK INSTANCE") })
	defer released.Stop()
	if err := RunMySQL(context.Background(), bed.config()); err != nil {
		t.Fatal(err)
	}
}

// An ALTER the server still has queued would make every new read of the table wait.
func heldTableIsGivenUp(t *testing.T, bed *repairBed) {
	defer func(limit time.Duration) { mysqlReadTimeout = limit }(mysqlReadTimeout)
	mysqlReadTimeout = 15 * time.Second
	want := bed.undisturbed(5)
	bed.cutOff(6, 0)
	release := bed.holdTable("users")
	defer release()

	bed.wantDirty(RunMySQL(context.Background(), bed.config()), 6)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var accounts int
	if err := bed.root.QueryRowContext(ctx, "SELECT COUNT(*) FROM auth.users").Scan(&accounts); err != nil {
		t.Fatalf("a new read while the transaction is still open: %v", err)
	}
	release()
	if err := RunMySQL(context.Background(), bed.config()); err != nil {
		t.Fatalf("next attempt: %v", err)
	}
	bed.wantShape(want)
}

func lockedDirtyDatabaseIsNamed(t *testing.T, bed *repairBed) {
	bed.cutOff(5, 1)
	id, err := database.GenerateAdvisoryLockId("auth:" + mysqlMigrationsTable)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := bed.root.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	var held int
	if err := conn.QueryRowContext(context.Background(), "SELECT GET_LOCK(?, 0)", id).Scan(&held); err != nil || held != 1 {
		t.Fatalf("take the migration lock: %d %v", held, err)
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), "SELECT RELEASE_LOCK(?)", id) }()

	bed.wantDirty(RunMySQL(context.Background(), bed.config()), 5)

	// A locked database that is not half applied is not called that.
	bed.exec("UPDATE auth.schema_migrations SET dirty = FALSE")
	var dirty migrate.ErrDirty
	if err := dirtyWhileLocked(bed.config(), database.ErrLocked); errors.As(err, &dirty) || !errors.Is(err, database.ErrLocked) {
		t.Fatalf("clean: %v", err)
	}
}

// holdTable keeps a transaction on a table open, which blocks altering it.
func (b *repairBed) holdTable(table string) (release func()) {
	b.t.Helper()
	tx, err := b.root.Begin()
	if err != nil {
		b.t.Fatal(err)
	}
	rows, err := tx.Query("SELECT 1 FROM auth." + table)
	if err != nil {
		b.t.Fatal(err)
	}
	_ = rows.Close()
	return func() { _ = tx.Rollback() }
}

// waitFor is the id of the auth_admin connection that reaches state.
func (b *repairBed) waitFor(state string) string {
	b.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		ids := b.rows("SELECT CAST(id AS CHAR) FROM information_schema.processlist WHERE user = 'auth_admin' AND state = '" + state + "'")
		if len(ids) == 1 {
			return ids[0]
		}
	}
	b.t.Fatalf("no connection reached %q", state)
	return ""
}

func (b *repairBed) kill(id string) {
	b.exec("KILL " + strings.TrimSpace(id))
}
