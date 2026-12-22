package main

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/excalibase/auth/internal/config"
)

// EXC-1043: the shared store's sockets must give up on a server that vanished
// instead of retransmitting to it for about 16 minutes.
func TestRateLimitPool_DialsWithUnackedTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	addr := ln.Addr().(*net.TCPAddr)
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	done := make(chan func(), 1)
	go func() {
		settings := config.RateLimit{DatabaseURL: "postgres://u@" + addr.String() + "/d?sslmode=disable"}
		_, stop, err := newRateLimits(context.Background(), settings, func(string, ...any) {
			// the start-up check's log line is not under test
		})
		if err != nil {
			stop = noStop
		}
		done <- stop
	}()
	// The server never answers, so the socket is open while it is read.
	server := <-accepted
	got := userTimeoutToPort(t, addr.Port)
	_ = server.Close()
	(<-done)()
	if got != 25000 {
		t.Errorf("TCP_USER_TIMEOUT = %d ms, want 25000", got)
	}
}

// userTimeoutToPort finds this process's socket connected to port.
func userTimeoutToPort(t *testing.T, port int) int {
	t.Helper()
	for fd := 3; fd < 1024; fd++ {
		peer, err := syscall.Getpeername(fd)
		if in4, ok := peer.(*syscall.SockaddrInet4); err == nil && ok && in4.Port == port {
			ms, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_TCP, tcpUserTimeout)
			if err != nil {
				t.Fatal(err)
			}
			return ms
		}
	}
	t.Fatalf("no socket connected to port %d", port)
	return 0
}

// Linux TCP_USER_TIMEOUT, which the frozen syscall package lacks.
const tcpUserTimeout = 0x12
