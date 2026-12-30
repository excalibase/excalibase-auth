package handler

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/excalibase/auth/internal/middleware"
)

// held is endless once the server has started to read the body, so its place is
// taken: that is when the server says 100 Continue.
func held(t *testing.T, srv *httptest.Server, path string) net.Conn {
	t.Helper()
	conn := endless(t, srv, path, "Expect: 100-continue\r\n")
	if got := answeredWithin(conn, 20*time.Second); got != http.StatusContinue {
		t.Fatalf("%s did not start to read the body: %d", path, got)
	}
	return conn
}

// endless sends a request whose body never ends and returns the connection.
func endless(t *testing.T, srv *httptest.Server, path string, headers ...string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"+
		"%sContent-Length: 1000\r\n\r\n{\"token\":\"a", path, strings.Join(headers, "")); err != nil {
		t.Fatal(err)
	}
	return conn
}

// answeredWithin is the status the server answers on conn within limit, or 0.
func answeredWithin(conn net.Conn, limit time.Duration) int {
	_ = conn.SetReadDeadline(time.Now().Add(limit))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0
	}
	res.Body.Close()
	return res.StatusCode
}

// EXC-1419: on every project route, one address may hold only so many bodies
// that are still coming. TestServerRequestLimits holds how long each may take.
func TestBodiesThatNeverEndAreBounded(t *testing.T) {
	srv := httptest.NewServer(setupUnitRouter(t))
	// A cleanup, so it runs after the connections are closed: the server waits
	// for every body, and a failed test would hang instead.
	t.Cleanup(srv.Close)
	validate := "/auth/test-org/test-project/validate"
	open := []net.Conn{held(t, srv, validate)}
	for i := range signInsInProgressPerAddress - 1 {
		open = append(open, held(t, srv, []string{validate, rlLoginPath, rlTokenPath}[i%3]))
	}

	for _, path := range []string{validate, rlLoginPath, rlTokenPath} {
		refused := endless(t, srv, path)
		if got := answeredWithin(refused, 3*time.Second); got != http.StatusServiceUnavailable {
			t.Fatalf("%s past the address's share answered %d, want 503 before its body", path, got)
		}
	}
	keys, err := http.Get(srv.URL + "/auth/test-org/test-project/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	keys.Body.Close()
	if keys.StatusCode != http.StatusOK {
		t.Fatalf("a request with no body answered %d", keys.StatusCode)
	}
	for _, conn := range open {
		_ = conn.Close()
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		res, err := http.Post(srv.URL+validate, "application/json", strings.NewReader("not json"))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode == http.StatusBadRequest {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the address got no place back: %d", res.StatusCode)
		}
	}
}

// Two hundred bodies of one address must fit in the pod; the largest an auth
// route takes is an administrator's change to a user.
func TestASignInBodyHasASmallCeiling(t *testing.T) {
	if worst := signInsInProgressPerAddress * middleware.MaxCredentialBody; worst > 32<<20 {
		t.Fatalf("one address can make the server hold %d MiB", worst>>20)
	}
	if middleware.MaxCredentialBody < 2*maxUserBody {
		t.Fatal("the ceiling is below what a route takes")
	}
}
