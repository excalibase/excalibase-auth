package migrate

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"strconv"
	"strings"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
)

// MySQL commits every schema statement by itself, so a migration that stops
// halfway leaves part of a file applied and its version marked dirty. The file
// is then run again statement by statement; what is already there is passed
// over. Every MySQL file has to stay repairable this way.

// mysqlReadTimeout bounds one answer of the migration connection. A schema
// statement may wait for a backup or a transaction, longer than a request's.
var mysqlReadTimeout = 60 * time.Second

// mysqlLockMargin is how long before that the server itself gives up on a
// table or backup lock. A statement left queued there after we stopped
// listening would make every new read of the table wait behind it.
const mysqlLockMargin = 10 * time.Second

// The two answers that say a statement's work is already done. An ALTER is
// applied as a whole or not at all, so one column or key stands for all of it.
const (
	duplicateColumn  = 1060
	duplicateKeyName = 1061
)

func migrationConfig(config *mysqldriver.Config) *mysqldriver.Config {
	migration := config.Clone()
	migration.MultiStatements = true
	migration.ReadTimeout = mysqlReadTimeout
	if migration.Params == nil {
		migration.Params = map[string]string{}
	}
	migration.Params["lock_wait_timeout"] = strconv.Itoa(int((mysqlReadTimeout - mysqlLockMargin).Seconds()))
	return migration
}

// upMySQL applies the pending files, after repairing a half-applied one.
func upMySQL(runner *migrate.Migrate, driver database.Driver, address string) error {
	err := runner.Up()
	var dirty migrate.ErrDirty
	if errors.As(err, &dirty) {
		if err := repairDirty(driver, address); err != nil {
			return err
		}
		err = runner.Up()
	}
	if err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("migrate up: %w", err)
	}
	return nil
}

// repairDirty completes a half-applied file under the migration lock. The
// version is read again there: another process may have repaired it meanwhile.
func repairDirty(driver database.Driver, address string) error {
	if err := driver.Lock(); err != nil {
		return fmt.Errorf("lock for repair: %w", err)
	}
	// A lost connection releases the lock by itself.
	defer func() { _ = driver.Unlock() }()
	version, dirty, err := driver.Version()
	if err != nil {
		return fmt.Errorf("version for repair: %w", err)
	}
	if !dirty {
		return nil
	}
	if cause := rerun(driver, version); cause != nil {
		// Not wrapped: a statement that fails or waits too long on a database
		// that answers leaves the project served as any half-applied one.
		return fmt.Errorf("repair of version %d: %v: %w", version, cause, migrate.ErrDirty{Version: version})
	}
	if err := driver.SetVersion(version, false); err != nil {
		return fmt.Errorf("mark version %d repaired: %w", version, err)
	}
	log.Printf("auth.migrate.repaired address=%s version=%d", address, version)
	return nil
}

// rerun runs the statements of one file one after another.
func rerun(driver database.Driver, version int) error {
	script, err := upScript(version)
	if err != nil {
		return err
	}
	for i, statement := range splitStatements(script) {
		if err := driver.Run(strings.NewReader(statement)); err != nil && !alreadyDone(err) {
			return fmt.Errorf("statement %d: %w", i+1, err)
		}
	}
	return nil
}

// upScript is the file of a version; a newer build's version has none here.
func upScript(version int) (string, error) {
	names, err := fs.Glob(migrationsFS, fmt.Sprintf("%s/%06d_*.up.sql", mysqlMigrations, version))
	if err != nil || len(names) != 1 {
		return "", fmt.Errorf("no file for version %d", version)
	}
	script, err := migrationsFS.ReadFile(names[0])
	return string(script), err
}

func alreadyDone(err error) bool {
	// The driver keeps the server's answer where errors.As does not reach.
	var failed database.Error
	var answer *mysqldriver.MySQLError
	if !errors.As(err, &failed) || !errors.As(failed.OrigErr, &answer) {
		return false
	}
	return answer.Number == duplicateColumn || answer.Number == duplicateKeyName
}

// dirtyWhileLocked names a half-applied database whose migration lock another
// process holds, so that it is reported like any other. Other errors, and a
// database that cannot be read or is not half applied, stay as they are.
func dirtyWhileLocked(config *mysqldriver.Config, cause error) error {
	if !errors.Is(cause, database.ErrLocked) {
		return cause
	}
	connector, err := mysqldriver.NewConnector(config)
	if err != nil {
		return cause
	}
	db := sql.OpenDB(connector)
	defer func() { _ = db.Close() }()
	var version int
	var dirty bool
	err = db.QueryRow("SELECT version, dirty FROM schema_migrations LIMIT 1").Scan(&version, &dirty)
	if err != nil || !dirty {
		return cause
	}
	return fmt.Errorf("%w: %w", cause, migrate.ErrDirty{Version: version})
}
