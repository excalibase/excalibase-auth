package pool

import (
	"context"
	"net"
	"syscall"
	"testing"
)

// EXC-1043: the read and write deadlines bound a call; the socket itself must
// also give up on unacknowledged bytes.
func TestTenantPool_DialsWithUnackedTimeout(t *testing.T) {
	config, err := tenantPoolConfig(credentialRecord{Host: "db", Port: "5432", Database: "app", Username: "u"}, sslModeDisable)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	conn, err := config.ConnConfig.DialFunc(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	raw, err := conn.(*deadlineConn).Conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var ms int
	var getErr error
	if err := raw.Control(func(fd uintptr) {
		ms, getErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout)
	}); err != nil || getErr != nil {
		t.Fatal(err, getErr)
	}
	if ms != 25000 {
		t.Errorf("TCP_USER_TIMEOUT = %d ms, want 25000", ms)
	}
}

// Linux TCP_USER_TIMEOUT, which the frozen syscall package lacks.
const tcpUserTimeout = 0x12
