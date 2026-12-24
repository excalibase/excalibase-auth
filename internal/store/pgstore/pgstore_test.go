package pgstore_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/migrate"
	"github.com/excalibase/auth/internal/store/pgstore"
	"github.com/excalibase/auth/internal/store/storetest"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestIntegration_PostgresStoreKeepsTheStoreContract(t *testing.T) {
	if testing.Short() {
		t.Skip("integration")
	}
	ctx := context.Background()
	container, err := postgres.Run(ctx, "postgres:16-alpine",
		postgres.WithDatabase("testdb"), postgres.WithUsername("testuser"), postgres.WithPassword("testpass"),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").
			WithOccurrence(2).WithStartupTimeout(30*time.Second)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	host, _ := container.Host(ctx)
	port, _ := container.MappedPort(ctx, "5432/tcp")
	pool, err := pgxpool.New(ctx, fmt.Sprintf("postgres://testuser:testpass@%s:%s/testdb?sslmode=disable&search_path=auth", host, port.Port()))
	if err != nil {
		t.Fatal(err)
	}
	if err := migrate.Run(ctx, pool); err != nil {
		t.Fatal(err)
	}
	db := pgstore.New(pool)
	t.Cleanup(db.Close)
	storetest.Run(t, storetest.Fixture{
		Store: db,
		BreakAccountReads: func(t *testing.T) func() {
			rename := func(from, to string) {
				if _, err := pool.Exec(ctx, "ALTER TABLE auth.users RENAME COLUMN "+from+" TO "+to); err != nil {
					t.Fatal(err)
				}
			}
			rename("full_name", "full_name_away")
			return func() { rename("full_name_away", "full_name") }
		},
		HoldAccount: func(t *testing.T, id int64) func() {
			tx, err := pool.Begin(ctx)
			if err == nil {
				_, err = tx.Exec(ctx, "SELECT 1 FROM auth.users WHERE id = $1 FOR SHARE", id)
			}
			if err != nil {
				t.Fatal(err)
			}
			return func() { _ = tx.Rollback(ctx) }
		},
		SlowAccountWrite: func(t *testing.T) func() {
			exec := func(statement string) {
				if _, err := pool.Exec(ctx, statement); err != nil {
					t.Fatal(err)
				}
			}
			exec(`CREATE FUNCTION auth.slow_account() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(1); RETURN NEW; END $$`)
			exec(`CREATE TRIGGER slow_account BEFORE UPDATE ON auth.users FOR EACH ROW EXECUTE FUNCTION auth.slow_account()`)
			return func() { exec(`DROP FUNCTION auth.slow_account() CASCADE`) }
		},
		SlowSessionEnding: func(t *testing.T) func() {
			exec := func(statement string) {
				if _, err := pool.Exec(ctx, statement); err != nil {
					t.Fatal(err)
				}
			}
			exec(`CREATE FUNCTION auth.slow_ending() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(1); RETURN NULL; END $$`)
			exec(`CREATE TRIGGER slow_ending AFTER UPDATE ON auth.refresh_tokens FOR EACH STATEMENT EXECUTE FUNCTION auth.slow_ending()`)
			return func() { exec(`DROP FUNCTION auth.slow_ending() CASCADE`) }
		},
		Grandfather: func(t *testing.T, email string) {
			if _, err := pool.Exec(ctx, "UPDATE auth.users SET email_verified = true WHERE email = $1", email); err != nil {
				t.Fatal(err)
			}
		},
		Disable: func(t *testing.T, email string) {
			if _, err := pool.Exec(ctx, "UPDATE auth.users SET enabled = false WHERE email = $1", email); err != nil {
				t.Fatal(err)
			}
		},
		SetEmail: func(t *testing.T, id int64, email string) {
			if _, err := pool.Exec(ctx, "UPDATE auth.users SET email = $2 WHERE id = $1", id, email); err != nil {
				t.Fatal(err)
			}
		},
		Reference: func(t *testing.T, id int64) {
			for _, statement := range []string{
				"CREATE TABLE IF NOT EXISTS public.app_owners (user_id BIGINT REFERENCES auth.users(id))",
				fmt.Sprintf("INSERT INTO public.app_owners (user_id) VALUES (%d)", id),
			} {
				if _, err := pool.Exec(ctx, statement); err != nil {
					t.Fatal(err)
				}
			}
		},
		Backdate: func(t *testing.T, id int64, age time.Duration) {
			for _, statement := range []string{
				"UPDATE auth.users SET created_at = NOW() - make_interval(secs => $2), last_login_at = NOW() - make_interval(secs => $2) WHERE id = $1",
				"UPDATE auth.refresh_tokens SET created_at = NOW() - make_interval(secs => $2) WHERE user_id = $1",
			} {
				if _, err := pool.Exec(ctx, statement, id, age.Seconds()); err != nil {
					t.Fatal(err)
				}
			}
		},
		Count: func(t *testing.T, table string) int {
			var n int
			if err := pool.QueryRow(ctx, "SELECT count(*) FROM auth."+table).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		},
	})
	t.Run("users.password and users.email accept NULL", func(t *testing.T) {
		assertNullable(t, pool, "password", "email")
	})
}

func assertNullable(t *testing.T, pool *pgxpool.Pool, columns ...string) {
	t.Helper()
	for _, column := range columns {
		var nullable string
		if err := pool.QueryRow(context.Background(),
			`SELECT is_nullable FROM information_schema.columns WHERE table_schema = 'auth' AND table_name = 'users' AND column_name = $1`,
			column).Scan(&nullable); err != nil || nullable != "YES" {
			t.Fatalf("auth.users.%s nullable = %q err=%v", column, nullable, err)
		}
	}
}
