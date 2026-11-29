// Package natsfake is a minimal NATS server for tests: enough of the wire
// protocol (INFO, CONNECT, PING/PONG, SUB, UNSUB, PUB and MSG) for the real
// client to connect, subscribe, lose the connection and reconnect, with no
// container to pull or server module to vendor.
package natsfake

import (
	"bufio"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Server accepts NATS clients on one address.
type Server struct {
	t    testing.TB
	addr string

	mu       sync.Mutex
	listener net.Listener
	conns    map[net.Conn]*client
}

type client struct {
	mu   sync.Mutex
	subs map[string]string // sid -> subject pattern
}

// Start listens on a free loopback port.
func Start(t testing.TB) *Server {
	t.Helper()
	server := &Server{t: t, conns: map[net.Conn]*client{}}
	server.listen("127.0.0.1:0")
	t.Cleanup(server.Stop)
	return server
}

// Reserve returns an address nothing listens on yet, for a server started later with StartOn.
func Reserve(t testing.TB) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a port: %v", err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("release the port: %v", err)
	}
	return addr
}

// StartOn listens on addr, which Reserve returned.
func StartOn(t testing.TB, addr string) *Server {
	t.Helper()
	server := &Server{t: t, conns: map[net.Conn]*client{}}
	server.listen(addr)
	t.Cleanup(server.Stop)
	return server
}

// URL is what a client dials.
func (s *Server) URL() string { return "nats://" + s.addr }

func (s *Server) listen(addr string) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		s.t.Fatalf("listen on %s: %v", addr, err)
	}
	s.mu.Lock()
	s.listener = listener
	s.addr = listener.Addr().String()
	s.mu.Unlock()
	go s.accept(listener)
}

func (s *Server) accept(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		peer := &client{subs: map[string]string{}}
		s.conns[conn] = peer
		s.mu.Unlock()
		go s.serve(conn, peer)
	}
}

func (s *Server) serve(conn net.Conn, peer *client) {
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "INFO {\"server_id\":\"fake\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576}\r\n"); err != nil {
		return
	}
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "PING":
			_, _ = conn.Write([]byte("PONG\r\n"))
		case "SUB":
			peer.mu.Lock()
			peer.subs[fields[len(fields)-1]] = fields[1]
			peer.mu.Unlock()
		case "UNSUB":
			peer.mu.Lock()
			delete(peer.subs, fields[1])
			peer.mu.Unlock()
		case "PUB":
			size, convErr := strconv.Atoi(fields[len(fields)-1])
			if convErr != nil {
				return
			}
			if _, err := reader.Discard(size + 2); err != nil {
				return
			}
		}
	}
}

// Subscribed reports whether any client holds a subscription matching subject.
func (s *Server) Subscribed(subject string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, peer := range s.conns {
		peer.mu.Lock()
		for _, pattern := range peer.subs {
			if matches(pattern, subject) {
				peer.mu.Unlock()
				return true
			}
		}
		peer.mu.Unlock()
	}
	return false
}

// WaitSubscribed blocks until a client subscribes to subject.
func (s *Server) WaitSubscribed(subject string) {
	s.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if s.Subscribed(subject) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.t.Fatalf("no client subscribed to %s", subject)
}

// Publish delivers payload to every matching subscription.
func (s *Server) Publish(subject string, payload []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn, peer := range s.conns {
		peer.mu.Lock()
		for sid, pattern := range peer.subs {
			if matches(pattern, subject) {
				_, _ = fmt.Fprintf(conn, "MSG %s %s %d\r\n%s\r\n", subject, sid, len(payload), payload)
			}
		}
		peer.mu.Unlock()
	}
}

// Restart drops every client and listens again on the same address, as a bus
// that was restarted does.
func (s *Server) Restart() {
	s.Stop()
	s.mu.Lock()
	addr := s.addr
	s.mu.Unlock()
	s.listen(addr)
}

// Stop closes the listener and every client.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}
	for conn := range s.conns {
		_ = conn.Close()
		delete(s.conns, conn)
	}
}

// matches applies NATS subject wildcards: * for one token, > for the rest.
func matches(pattern, subject string) bool {
	want, got := strings.Split(pattern, "."), strings.Split(subject, ".")
	for i, token := range want {
		if token == ">" {
			return len(got) > i
		}
		if i >= len(got) || (token != "*" && token != got[i]) {
			return false
		}
	}
	return len(want) == len(got)
}
