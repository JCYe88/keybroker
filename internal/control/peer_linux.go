//go:build linux

package control

import (
	"errors"
	"net"
	"syscall"
	"unsafe"
)

// PeerCheckAvailable reports whether PeerUID can read the connecting
// process's UID. True on linux (SO_PEERCRED); false elsewhere, where the
// control socket relies on its 0600 permissions inside the 0700 home
// directory.
func PeerCheckAvailable() bool { return true }

// PeerUID returns the UID of the process on the other end of conn, using
// the Linux SO_PEERCRED socket option. The kernel fills in the struct, so
// the value cannot be forged by the peer. Returns an error when the peer
// UID cannot be determined; the caller then falls back to the socket's
// 0600 permissions and the 0700 home directory.
func PeerUID(conn net.Conn) (int, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred syscall.Ucred
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		// syscall.GetsockoptUcred exists but its wrapper signature varies
		// across Go versions; the raw three-argument form is stable.
		var n uintptr
		_, _, opErr = syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.SOL_SOCKET),
			uintptr(syscall.SO_PEERCRED),
			uintptr(unsafe.Pointer(&cred)),
			uintptr(unsafe.Sizeof(cred)),
			uintptr(unsafe.Pointer(&n)),
		)
	}); err != nil {
		return 0, err
	}
	if opErr != nil {
		return 0, opErr
	}
	return int(cred.Uid), nil
}
