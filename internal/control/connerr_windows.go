//go:build windows

package control

import (
	"errors"
	"io"
	"syscall"

	"golang.org/x/sys/windows"
)

// isSocketRefused reports whether err is the kernel saying nothing is
// listening on the socket: the condition under which a socket file is
// stale and safe to remove. Any other error (timeout, permission) means
// the peer might still be alive, and clearStaleSocket refuses instead.
//
// On Windows a refused AF_UNIX dial surfaces either as the synthetic
// syscall.ECONNREFUSED the net package invents or as the raw WSA code, so
// both are checked. Fail closed: anything else is "maybe live".
func isSocketRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, windows.WSAECONNREFUSED)
}

// isDroppedWriteErr reports whether err from a write to the control socket
// means the peer already closed the connection: a reset, a broken pipe or a
// closed pipe. The control tests use it to accept "write failed because we
// were dropped" as a pass.
//
// Windows reports a dropped write as one of the WSA reset/abort codes,
// ERROR_BROKEN_PIPE, or io.ErrClosedPipe; the synthetic syscall codes are
// checked too so the helper behaves the same wherever the net layer runs.
func isDroppedWriteErr(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, windows.WSAECONNRESET) ||
		errors.Is(err, windows.WSAECONNABORTED) ||
		errors.Is(err, windows.ERROR_BROKEN_PIPE)
}
