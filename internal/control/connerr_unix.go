//go:build !windows

package control

import (
	"errors"
	"syscall"
)

// isSocketRefused reports whether err is the kernel saying nothing is
// listening on the socket: the condition under which a socket file is
// stale and safe to remove. Any other error (timeout, permission) means
// the peer might still be alive, and clearStaleSocket refuses instead.
func isSocketRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
