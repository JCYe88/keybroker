//go:build !windows

package control

// socketPermsAre0600 reports whether TestSocketPermsAre0600 should assert the
// socket file's mode bits. True on Unix, where a 0600 socket is meaningful.
func socketPermsAre0600() bool { return true }
