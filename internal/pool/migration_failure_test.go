package pool

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/excalibase/auth/internal/metrics"
	"github.com/golang-migrate/migrate/v4"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// A migration that failed and was no outage leaves a project on old tables: an
// alert has to be able to see it, and a half-finished one is named.
func TestAFailedMigrationIsCountedByReason(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	dirty := testutil.ToFloat64(metrics.MigrationFailures.WithLabelValues("dirty"))
	other := testutil.ToFloat64(metrics.MigrationFailures.WithLabelValues("other"))
	up := func() bool { return true }

	err := errors.Join(fmt.Errorf("migrate up: %w", migrate.ErrDirty{Version: 7}), nil)
	if migrationOutage("proj-abc", err, up) != nil {
		t.Fatal("a dirty version is not an outage")
	}
	if migrationOutage("proj-abc", errors.New("permission denied"), up) != nil {
		t.Fatal("a refused statement is not an outage")
	}
	if migrationOutage("proj-abc", errors.New("gone"), func() bool { return false }) == nil {
		t.Fatal("no answer is an outage")
	}

	if got := testutil.ToFloat64(metrics.MigrationFailures.WithLabelValues("dirty")) - dirty; got != 1 {
		t.Errorf("dirty counted %v", got)
	}
	if got := testutil.ToFloat64(metrics.MigrationFailures.WithLabelValues("other")) - other; got != 1 {
		t.Errorf("other counted %v", got)
	}
	if !strings.Contains(logged.String(), "auth.migrate.dirty project=proj-abc version=7") {
		t.Errorf("log: %s", logged.String())
	}
}
