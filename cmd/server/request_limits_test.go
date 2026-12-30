package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	// lookupDelay is how long the fake control plane takes to answer for a project.
	lookupDelay = 8 * time.Second
	// proxyKeepsIdle is how long the proxy in front may keep an unused connection.
	proxyKeepsIdle = 60 * time.Second
)

// startMain runs the service's own main() on a free port against a fake control
// plane, so the limits under test are the shipped ones.
func startMain(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := json.Marshal(map[string]string{
		"key": string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})),
	})
	if err != nil {
		t.Fatal(err)
	}
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == ringPath:
			w.WriteHeader(http.StatusNotFound)
		case strings.Contains(r.URL.Path, "/pki/"):
			_, _ = w.Write(signing)
		default:
			time.Sleep(lookupDelay)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(platform.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_, port, _ := net.SplitHostPort(address)
	listener.Close()

	t.Setenv("PORT", port)
	t.Setenv("PROVISIONING_URL", platform.URL)
	t.Setenv("PROVISIONING_PAT", "test-token")
	for _, name := range []string{"PROVISIONING_PAT_FILE", "NATS_URL", "RATE_LIMIT_DATABASE_URL", "REQUEST_METRICS_ENABLED"} {
		t.Setenv(name, "")
	}

	stopped := make(chan struct{})
	go func() { defer close(stopped); main() }()
	t.Cleanup(func() {
		// main() listens for the same signal a pod stop sends.
		_ = syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
		select {
		case <-stopped:
		case <-time.After(shutdownTimeout + 2*time.Second):
			t.Error("the server did not stop")
		}
	})
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		conn, err := net.Dial("tcp", address)
		if err == nil {
			conn.Close()
			return address
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server did not start: %v", err)
		}
	}
}

func dial(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	// A server without a limit fails the test here instead of hanging it.
	if err := conn.SetDeadline(time.Now().Add(100 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func send(t *testing.T, conn net.Conn, text string) {
	t.Helper()
	if _, err := io.WriteString(conn, text); err != nil {
		t.Fatal(err)
	}
}

// closedAfter reads until the server closes and checks how long that took.
func closedAfter(t *testing.T, conn net.Conn, from, to time.Duration) {
	t.Helper()
	start := time.Now()
	_ = conn.SetReadDeadline(start.Add(to))
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatalf("still open after %s: %v", time.Since(start), err)
	}
	if took := time.Since(start); took < from {
		t.Fatalf("closed after %s, want at least %s", took, from)
	}
}

func answer(t *testing.T, reader *bufio.Reader) *http.Response {
	t.Helper()
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response
}

const (
	healthRequest = "GET /healthz HTTP/1.1\r\nHost: auth\r\n\r\n"
	loginBody     = `{"email":"a@example.com","password":"correct horse"}`
)

func postHead(path string, length int) string {
	return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: auth\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", path, length)
}

func expectStatus(t *testing.T, conn net.Conn, want int) {
	t.Helper()
	if got := answer(t, bufio.NewReader(conn)).StatusCode; got != want {
		t.Fatalf("status %d, want %d", got, want)
	}
}

func TestServerRequestLimits(t *testing.T) {
	address := startMain(t)
	// The request limit is 10 s; the margin is for a busy machine.
	const early, late = 8 * time.Second, 15 * time.Second
	run := func(name string, check func(t *testing.T, conn net.Conn)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			check(t, dial(t, address))
		})
	}
	unfinished := map[string]string{
		"unfinished_body_read_by_the_handler":    postHead("/auth/acme/one/login", 100) + `{"email":`,
		"unfinished_body_nobody_reads":           postHead("/healthz", 100) + "x",
		"unfinished_body_unknown_path":           postHead("/nothing-here", 100) + "x",
		"unfinished_body_refused_before_reading": postHead("/auth/acme/one/api-keys", 100) + "x",
		"unfinished_chunked_body":                "POST /auth/acme/one/validate HTTP/1.1\r\nHost: auth\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"tok\r\n",
		"huge_declared_body":                     postHead("/auth/acme/one/login", 1<<30) + "{",
	}
	for name, request := range unfinished {
		run(name, func(t *testing.T, conn net.Conn) {
			send(t, conn, request)
			from := early
			if name == "huge_declared_body" {
				from = 0
			}
			closedAfter(t, conn, from, late)
		})
	}

	run("unfinished_headers", func(t *testing.T, conn net.Conn) {
		send(t, conn, "GET /healthz HTTP/1.1\r\nHost: au")
		closedAfter(t, conn, 4*time.Second, 9*time.Second)
	})

	run("slow_body_that_finishes", func(t *testing.T, conn net.Conn) {
		send(t, conn, postHead("/auth/acme/one/validate", 2)+"{")
		time.Sleep(7 * time.Second)
		send(t, conn, "}")
		// An empty token is the handler's own answer, so it got the whole body.
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("no answer: %v", err)
		}
		defer response.Body.Close()
		if response.Close {
			t.Fatalf("status %d closed the connection", response.StatusCode)
		}
	})

	run("slow_work_after_the_body", func(t *testing.T, conn net.Conn) {
		start := time.Now()
		send(t, conn, postHead("/auth/acme/two/login", len(loginBody))+loginBody[:1])
		time.Sleep(6 * time.Second)
		send(t, conn, loginBody[1:])
		response := answer(t, bufio.NewReader(conn))
		if took := time.Since(start); response.StatusCode == http.StatusBadRequest || took < 11*time.Second {
			t.Fatalf("status %d after %s, want the lookup's answer", response.StatusCode, took)
		}
	})

	run("slow_work_without_a_body", func(t *testing.T, conn net.Conn) {
		start := time.Now()
		send(t, conn, "GET /auth/acme/three/verify-email?token=abc HTTP/1.1\r\n")
		time.Sleep(4 * time.Second)
		send(t, conn, "Host: auth\r\n\r\n")
		answer(t, bufio.NewReader(conn))
		if took := time.Since(start); took < 11*time.Second {
			t.Fatalf("answered after %s, the lookup did not run", took)
		}
	})

	run("normal_request", func(t *testing.T, conn net.Conn) {
		send(t, conn, healthRequest)
		expectStatus(t, conn, http.StatusOK)
	})

	run("empty_body", func(t *testing.T, conn net.Conn) {
		start := time.Now()
		send(t, conn, postHead("/auth/acme/one/login", 0))
		expectStatus(t, conn, http.StatusBadRequest)
		if took := time.Since(start); took > 3*time.Second {
			t.Fatalf("answered after %s", took)
		}
	})

	run("reuse_after_idle", func(t *testing.T, conn net.Conn) {
		reader := bufio.NewReader(conn)
		send(t, conn, healthRequest)
		answer(t, reader)
		time.Sleep(proxyKeepsIdle + 5*time.Second)
		send(t, conn, healthRequest)
		if got := answer(t, reader).StatusCode; got != http.StatusOK {
			t.Fatalf("status %d", got)
		}
	})

	run("client_leaves_half_way", func(t *testing.T, conn net.Conn) {
		send(t, conn, postHead("/auth/acme/one/login", 100)+"{")
		conn.Close()
		next := dial(t, address)
		send(t, next, healthRequest)
		expectStatus(t, next, http.StatusOK)
	})

	// Not beside the others: it takes every place this address has for a body.
	t.Run("many_at_once", func(t *testing.T) { heldPlacesComeBack(t, address, late) })
}

// bodiesPerAddress is how many requests with a body one address may have open.
const bodiesPerAddress = 200

// heldPlacesComeBack fills an address's places with bodies that never end: the
// next one is told to come back, and the time limit gives every place back.
func heldPlacesComeBack(t *testing.T, address string, late time.Duration) {
	const path = "/auth/acme/one/validate"
	var open []net.Conn
	for range bodiesPerAddress {
		conn := dial(t, address)
		// The server says 100 Continue when it starts to read the body, so
		// the place is taken.
		send(t, conn, strings.Replace(postHead(path, 100), "\r\n\r\n", "\r\nExpect: 100-continue\r\n\r\n", 1)+"{")
		expectStatus(t, conn, http.StatusContinue)
		open = append(open, conn)
	}
	normal := dial(t, address)
	send(t, normal, healthRequest)
	expectStatus(t, normal, http.StatusOK)
	over := dial(t, address)
	send(t, over, postHead(path, 2)+"{}")
	expectStatus(t, over, http.StatusServiceUnavailable)
	deadline := time.Now().Add(late)
	for _, conn := range open {
		_ = conn.SetReadDeadline(deadline)
		if _, err := io.ReadAll(conn); err != nil {
			t.Fatalf("still open: %v", err)
		}
	}
	after := dial(t, address)
	send(t, after, postHead(path, 2)+"{}")
	if got := answer(t, bufio.NewReader(after)).StatusCode; got == http.StatusServiceUnavailable {
		t.Fatal("the places were not given back")
	}
}
