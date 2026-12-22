package deadpeer

import (
	"fmt"
	"strings"
	"syscall"
)

// tcpUserTimeout is Linux TCP_USER_TIMEOUT, which the frozen syscall package lacks.
const tcpUserTimeout = 0x12

// limitUnacked is the dialer's Control: it puts UnackedTimeout on a TCP socket
// before it connects, so the SYN is bounded too. A Unix socket has no network
// to lose and is left alone.
func limitUnacked(network, _ string, conn syscall.RawConn) error {
	if !strings.HasPrefix(network, "tcp") {
		return nil
	}
	var setErr error
	if err := conn.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, int(UnackedTimeout.Milliseconds()))
	}); err != nil {
		return err
	}
	if setErr != nil {
		return fmt.Errorf("set TCP_USER_TIMEOUT: %w", setErr)
	}
	return nil
}
