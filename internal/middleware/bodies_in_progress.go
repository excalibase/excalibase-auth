package middleware

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
)

// inProgress counts the requests with a body one address has open.
type inProgress struct {
	mu   sync.Mutex
	open map[string]int
}

func (p *inProgress) enter(address string, limit int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open[address] >= limit {
		return false
	}
	p.open[address]++
	return true
}

func (p *inProgress) leave(address string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open[address]--; p.open[address] <= 0 {
		delete(p.open, address)
	}
}

const busyRetrySeconds = 2

// LimitBodiesInProgress lets one address have at most limit requests with a body
// in progress. It answers the next one 503 before reading any of it, so what an
// address can make the server hold is bounded however slowly it sends (EXC-1419).
func LimitBodiesInProgress(limit int, address func(*http.Request) string) func(http.Handler) http.Handler {
	counted := &inProgress{open: map[string]int{}}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength == 0 {
				next.ServeHTTP(w, r)
				return
			}
			from := address(r)
			if !counted.enter(from, limit) {
				refuseBusy(w)
				return
			}
			defer counted.leave(from)
			next.ServeHTTP(w, r)
		})
	}
}

// refuseBusy answers 503 and drops the connection. Left to the server it would
// stay a while with the unread body in memory, and a flood of those filled the pod.
func refuseBusy(w http.ResponseWriter) {
	body, _ := json.Marshal(map[string]any{errorField: "server busy, retry shortly", statusField: http.StatusServiceUnavailable})
	writeAndDrop(w, body)
}

func writeAndDrop(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Connection", "close")
	w.Header().Set("Retry-After", strconv.Itoa(busyRetrySeconds))
	w.WriteHeader(http.StatusServiceUnavailable)
	// A client that left cannot be told more.
	_, _ = w.Write(body)
	// Sent first: taking the connection drops a body still buffered. Where it
	// cannot be taken, the server's request time limit still ends it.
	control := http.NewResponseController(w)
	_ = control.Flush()
	if conn, _, err := control.Hijack(); err == nil {
		_ = conn.Close()
	}
}
