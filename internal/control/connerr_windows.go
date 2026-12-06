//go:build windows

package control

// isSocketRefused is never reached on Windows in practice: the control
// socket is a Unix socket and the broker's launchd job is macOS only. It
// reports false so the stale-socket path refuses rather than guesses.
func isSocketRefused(_ error) bool { return false }

// isDroppedWriteErr is never reached on Windows in practice (see
// isSocketRefused). It reports false; the control tests that use it do
// not run there.
func isDroppedWriteErr(_ error) bool { return false }
