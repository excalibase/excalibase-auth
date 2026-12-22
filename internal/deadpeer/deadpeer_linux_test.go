package deadpeer

import (
	"context"
	"net"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDialContext_SetsBothLimits(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	conn, err := DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]int{}
	if err := raw.Control(func(fd uintptr) {
		for _, option := range []int{tcpUserTimeout, syscall.TCP_KEEPIDLE, syscall.TCP_KEEPINTVL, syscall.TCP_KEEPCNT} {
			got[option], _ = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, option)
		}
	}); err != nil {
		t.Fatal(err)
	}
	want := map[int]int{tcpUserTimeout: 25000, syscall.TCP_KEEPIDLE: 10, syscall.TCP_KEEPINTVL: 5, syscall.TCP_KEEPCNT: 3}
	for option, value := range want {
		if got[option] != value {
			t.Errorf("socket option %d = %d, want %d", option, got[option], value)
		}
	}
}

func TestDialContext_LeavesAUnixSocketAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	conn, err := DialContext(context.Background(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}
