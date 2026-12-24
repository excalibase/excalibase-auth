package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/auth"
	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/pool"
	"github.com/excalibase/auth/internal/testmysql"
	"github.com/excalibase/auth/internal/token"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

// A restore in place can put back a database from before the project first
// used sign-in: no sign-in tables. They are made again without a restart.

func TestIntegration_SignInWorksAfterAPostgresRestoreToBeforeItsFirstUse(t *testing.T) {
	ctx := context.Background()
	container, err := postgres.Run(ctx, "postgres:16-alpine", postgres.WithDatabase("appdb"),
		postgres.WithUsername("testuser"), postgres.WithPassword("testpass"),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").
			WithOccurrence(2).WithStartupTimeout(2*time.Minute)))
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	admin, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(admin)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = "postgres"
	server, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close(context.Background()) })
	exec := func(statement string) {
		t.Helper()
		if _, err := server.Exec(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	exec("CREATE DATABASE backup TEMPLATE appdb")

	restoreScenario(t, map[string]any{
		"host": config.Host, "port": itoa(int64(config.Port)),
		"database": "appdb", "username": "testuser", "password": "testpass",
	}, func() {
		exec("DROP DATABASE appdb WITH (FORCE)")
		exec("CREATE DATABASE appdb TEMPLATE backup")
	})
}

func TestIntegration_SignInWorksAfterAMySQLRestoreToBeforeItsFirstUse(t *testing.T) {
	server := testmysql.Start(t)
	record := server.ProvisionAuth(t, "auth-admin-pw")
	root := server.Root(t)
	values := map[string]any{}
	for name, value := range record {
		values[name] = value
	}
	// The backup from before the first use holds an empty auth database.
	restoreScenario(t, values, func() {
		for _, statement := range []string{"DROP DATABASE auth", "CREATE DATABASE auth"} {
			if _, err := root.ExecContext(context.Background(), statement); err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
		}
	})
}

// restoreScenario signs up, restores, and signs up again: once told of the
// change, and once when the message never arrived.
func restoreScenario(t *testing.T, record map[string]any, restore func()) {
	t.Helper()
	provisioning := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(record)
	}))
	t.Cleanup(provisioning.Close)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(priv)
	jwtSvc, err := auth.NewJWTService(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), "excalibase", 3600)
	if err != nil {
		t.Fatal(err)
	}
	mgr := pool.NewManager(provisioning.URL, token.Literal("test-pat"), time.Hour)
	mgr.SetSSLMode("disable")
	mgr.SetMigrator(migrate.Run)
	mgr.SetMySQLMigrator(migrate.RunMySQL)
	now := time.Now()
	mgr.SetClock(func() time.Time { return now })
	r := chi.NewRouter()
	r.Route("/auth", NewAuthHandler(mgr, jwtSvc, 604800).Routes)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)

	signUp := func(address string) int {
		t.Helper()
		resp := postJSON(srv, "/auth/org/proj/register", map[string]string{
			"email": address, "password": "password123", "fullName": "A",
		})
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := signUp("first@restore.test"); got != http.StatusCreated {
		t.Fatalf("first use: %d", got)
	}

	// A restore takes minutes; a pool checks a connection that sat idle before using it.
	restoreAndWait := func() {
		restore()
		time.Sleep(1100 * time.Millisecond)
	}
	restoreAndWait()
	mgr.Evict("proj") // what the announcement does
	if got := signUp("told@restore.test"); got != http.StatusCreated {
		t.Errorf("after a restore auth was told of: %d", got)
	}

	restoreAndWait()
	now = now.Add(2 * time.Hour) // past the age at which the record is read again
	if got := signUp("untold@restore.test"); got != http.StatusCreated {
		t.Errorf("after a restore the message of which was lost: %d", got)
	}
}
