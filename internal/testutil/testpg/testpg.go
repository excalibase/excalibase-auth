// Package testpg gives each test its own empty database on one Postgres server
// that the whole test binary shares. A server per test made the suite wait for
// more than a hundred server starts. Only test files import it.
package testpg

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

const (
	image = "postgres:16-alpine"
	// User is a superuser of the server, Password its password.
	User     = "testuser"
	Password = "testpass"
	// maintenance is where databases are created and dropped from.
	maintenance = "postgres"
	// Pools a test leaves open end with their database; this covers one test's.
	maxConnections = "500"
	limit          = 30 * time.Second
)

// DB is one database on a test server.
type DB struct{ Host, Port, Name string }

// DSN is the key/value connection string of the database.
func (d DB) DSN() string {
	return fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
		d.Host, d.Port, User, Password, d.Name)
}

// Record is the vault record provisioning would file for the database.
func (d DB) Record() map[string]string {
	return map[string]string{"host": d.Host, "port": d.Port, "database": d.Name, "username": User, "password": Password}
}

type server struct {
	host, port string
	container  *postgres.PostgresContainer
}

// The testcontainers reaper removes the shared server when the binary ends.
var (
	shared    = sync.OnceValues(start)
	databases atomic.Int64
)

func start() (server, error) {
	ctx := context.Background()
	container, err := postgres.Run(ctx, image,
		postgres.WithDatabase(maintenance), postgres.WithUsername(User), postgres.WithPassword(Password),
		testcontainers.WithCmdArgs("-c", "max_connections="+maxConnections),
		postgres.BasicWaitStrategies())
	if err != nil {
		return server{}, err
	}
	host, err := container.Host(ctx)
	if err != nil {
		return server{}, err
	}
	port, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return server{}, err
	}
	return server{host: host, port: port.Port(), container: container}, nil
}

func (s server) exec(statement string) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	admin := DB{Host: s.host, Port: s.port, Name: maintenance}
	conn, err := pgx.Connect(ctx, admin.DSN())
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	_, err = conn.Exec(ctx, statement)
	return err
}

// New creates an empty database for the test and drops it afterwards.
func New(t testing.TB) DB {
	t.Helper()
	s, err := shared()
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	name := fmt.Sprintf("test_%d", databases.Add(1))
	if err := s.exec("CREATE DATABASE " + name); err != nil {
		t.Fatalf("create database %s: %v", name, err)
	}
	t.Cleanup(func() {
		if err := s.exec("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
			t.Errorf("drop database %s: %v", name, err)
		}
	})
	return DB{Host: s.host, Port: s.port, Name: name}
}

// Dedicated starts a server of the test's own, for a test that takes the whole
// server down. stop does that; the server is removed after the test.
func Dedicated(t testing.TB) (DB, func()) {
	t.Helper()
	s, err := start()
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	t.Cleanup(func() { _ = s.container.Terminate(context.Background()) })
	stop := func() {
		if err := s.container.Stop(context.Background(), nil); err != nil {
			t.Fatalf("stop postgres: %v", err)
		}
	}
	return DB{Host: s.host, Port: s.port, Name: maintenance}, stop
}
