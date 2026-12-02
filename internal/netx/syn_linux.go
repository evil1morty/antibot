//go:build linux

package netx

import (
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ListenControl enables TCP_SAVE_SYN on the listening socket so the kernel
// keeps each client's SYN (IP + TCP headers) for fingerprinting. Use it as
// net.ListenConfig.Control.
func ListenControl(_, _ string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_SAVE_SYN, 1)
		// SO_REUSEPORT: a new binary can bind while the old one drains
		// (zero-downtime upgrade; the kernel only allows the same user).
		if serr == nil {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}
	}); err != nil {
		return err
	}
	return serr
}

// savedSYN returns the SYN headers the kernel saved for an accepted
// connection (nil if unavailable). The kernel hands it out only once.
func savedSYN(c net.Conn) []byte {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return nil
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return nil
	}
	var out []byte
	_ = rc.Control(func(fd uintptr) {
		buf := make([]byte, 512)
		n := uint32(len(buf))
		// Raw getsockopt: x/sys GetsockoptString would cut binary data at NUL.
		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, unix.TCP_SAVED_SYN,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)
		if e == 0 && n > 0 && int(n) <= len(buf) {
			out = buf[:n]
		}
	})
	return out
}

// SYNCaptureSupported reports whether this build can capture SYNs.
const SYNCaptureSupported = true

// tcpRTT is the kernel's smoothed round-trip time for c (TCP_INFO).
func tcpRTT(c net.Conn) time.Duration {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return 0
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return 0
	}
	var rtt time.Duration
	_ = rc.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			rtt = time.Duration(info.Rtt) * time.Microsecond
		}
	})
	return rtt
}
