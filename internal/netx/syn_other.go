//go:build !linux

package netx

import (
	"net"
	"syscall"
	"time"
)

// ListenControl is a no-op outside Linux (TCP_SAVED_SYN is Linux-only).
func ListenControl(_, _ string, _ syscall.RawConn) error { return nil }

func savedSYN(net.Conn) []byte { return nil }

// SYNCaptureSupported reports whether this build can capture SYNs.
const SYNCaptureSupported = false

func tcpRTT(net.Conn) time.Duration { return 0 }
