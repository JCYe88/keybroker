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

// isDroppedWriteErr reports whether err from a write to the control socket
// means the peer already closed the connection: EPIPE or a reset. The
// control tests use it to accept "write failed because we were dropped"
// as a pass.
func isDroppedWriteErr(err error) bool {
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}
