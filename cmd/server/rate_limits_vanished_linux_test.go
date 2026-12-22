package main

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	tcnetwork "github.com/testcontainers/testcontainers-go/network"
)

// The pool goes on connecting after the request that asked has given up, and
// the connection keeps its slot meanwhile. A server that vanishes during the
// login must not hold it for the kernel's 16 minutes.
func TestRateLimitPool_GivesUpConnectingToAVanishedServer(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker")
	}
	ctx := context.Background()
	network, err := tcnetwork.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = network.Remove(context.Background()) })
	container, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("limits"),
		tcpostgres.WithUsername("limits"),
		tcpostgres.WithPassword("limits"),
		tcnetwork.WithNetwork(nil, network),
		tcpostgres.BasicWaitStrategies(),
	)
	testcontainers.CleanupContainer(t, container)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := container.ContainerIP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	docker, err := testcontainers.NewDockerClientWithOpts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = docker.Close() })

	poolConfig, err := rateLimitPoolConfig("postgres://limits:limits@" + net.JoinHostPort(ip, "5432") + "/limits?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	// Cut the network between the TCP handshake and the login, so the login
	// bytes are sent and never acknowledged.
	dial := poolConfig.ConnConfig.DialFunc
	poolConfig.ConnConfig.DialFunc = func(ctx context.Context, network_, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network_, addr)
		if err != nil {
			return nil, err
		}
		cut := client.NetworkDisconnectOptions{Container: container.GetContainerID(), Force: true}
		if _, err := docker.NetworkDisconnect(ctx, network.Name, cut); err != nil {
			t.Error(err)
		}
		return conn, nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}

	call, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	started := time.Now()
	if _, err := pool.Exec(call, "select 1"); err == nil {
		t.Fatal("a call to a vanished server succeeded")
	}
	for pool.Stat().ConstructingConns() > 0 {
		if time.Since(started) > 45*time.Second {
			// pool.Close would wait for the stuck login, so it is left behind.
			t.Fatal("still logging in to the vanished server after 45s")
		}
		time.Sleep(time.Second)
	}
	t.Logf("gave up after %s", time.Since(started).Round(time.Second))
	pool.Close()
}
