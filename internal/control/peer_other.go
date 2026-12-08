//go:build !linux

package control

import (
	"errors"
	"net"
)

// PeerCheckAvailable reports whether PeerUID can read the connecting
// process's UID on this platform. It is false on darwin and everywhere
// else: Go's standard library exposes no way to make the five-argument
// getsockopt call darwin needs for LOCAL_PEERCRED (syscall.Syscall takes
// at most three arguments there). keybroker's only dependency is
// golang.org/x/sys, used for Windows ACL and console calls (KB-017); it
// offers no peer-credential call for these platforms either. The control
// socket still refuses other users through its 0600 permissions inside the
// 0700 home directory; the README threat model says so.
func PeerCheckAvailable() bool { return false }

// PeerUID always fails on platforms without a standard-library way to read
// peer credentials. The caller falls back to the directory and socket
// permissions.
func PeerUID(_ net.Conn) (int, error) {
	return 0, errors.New("peer UID check not available on this platform")
}
