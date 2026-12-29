package middleware

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBodiesInProgressPerAddress(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	served := LimitBodiesInProgress(1, func(r *http.Request) string { return r.Header.Get("From") })(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/hold":
				close(entered)
				<-release
			case "/panic":
				panic("handler")
			}
		}))
	call := func(path, from, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("From", from)
		w := httptest.NewRecorder()
		served.ServeHTTP(w, req)
		return w
	}
	done := make(chan struct{})
	go func() { defer close(done); call("/hold", "a", "x") }()
	<-entered

	refused := call("/", "a", "x")
	if refused.Code != http.StatusServiceUnavailable || refused.Header().Get("Retry-After") == "" ||
		refused.Header().Get("Connection") != "close" {
		t.Fatalf("second of one address: %d %v", refused.Code, refused.Header())
	}
	if got := call("/", "b", "x").Code; got != http.StatusOK {
		t.Fatalf("another address: %d", got)
	}
	if got := call("/", "a", "").Code; got != http.StatusOK {
		t.Fatalf("a request with no body holds nothing, got %d", got)
	}
	close(release)
	<-done
	func() {
		defer func() { _ = recover() }()
		call("/panic", "a", "x")
	}()
	if got := call("/", "a", "x").Code; got != http.StatusOK {
		t.Fatalf("the place is given back after the request, even a panic: %d", got)
	}
}

// taken is a response writer that gives its connection away, as a server's does.
type taken struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (w taken) Hijack() (net.Conn, *bufio.ReadWriter, error) { return w.conn, nil, nil }

// A refused caller is dropped at once: what it sent stays in the server's memory
// for as long as the connection does, and a flood of them filled the pod.
func TestARefusedConnectionIsClosedAtOnce(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	served := LimitBodiesInProgress(0, func(*http.Request) string { return "a" })(http.NotFoundHandler())
	w := taken{httptest.NewRecorder(), server}
	served.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x")))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
		t.Fatalf("the answer is whole before the connection goes: %d %v %q", w.Code, w.Header(), w.Body.String())
	}
	if _, err := server.Write([]byte("x")); err == nil {
		t.Fatal("the connection is still open")
	}
}

// The refused caller gets the whole answer on a real connection, also while its
// own body is still to come.
func TestARefusedCallerGetsTheWholeAnswer(t *testing.T) {
	server := httptest.NewServer(LimitBodiesInProgress(0, func(*http.Request) string { return "a" })(http.NotFoundHandler()))
	defer server.Close()
	conn, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n{"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusServiceUnavailable || !json.Valid(body) {
		t.Fatalf("%d, %q, %v", res.StatusCode, body, err)
	}
}
