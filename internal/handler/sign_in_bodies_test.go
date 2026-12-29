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

// endless sends a request whose body never ends and returns the connection.
func endless(t *testing.T, srv *httptest.Server, path string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"+
		"Content-Length: 1000\r\n\r\n{\"token\":\"a", path); err != nil {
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
// that are still coming, and each only for the time a body may take.
func TestBodiesThatNeverEndAreBounded(t *testing.T) {
	srv := httptest.NewServer(setupUnitRouter(t))
	defer srv.Close()
	validate := "/auth/test-org/test-project/validate"
	started := time.Now()
	first := endless(t, srv, validate)
	for i := range signInsInProgressPerAddress - 1 {
		endless(t, srv, []string{validate, rlLoginPath, rlTokenPath}[i%3])
	}
	time.Sleep(500 * time.Millisecond)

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
	if got := answeredWithin(first, signInBodyTime+3*time.Second); got != http.StatusBadRequest {
		t.Fatalf("an unfinished body answered %d, want 400", got)
	}
	if took := time.Since(started); took < signInBodyTime-time.Second {
		t.Fatalf("the body was ended after %s, before its time", took)
	}
	res, err := http.Post(srv.URL+validate, "application/json", strings.NewReader("not json"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("the address got no place back: %d", res.StatusCode)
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
