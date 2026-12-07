//go:build windows

package control

// socketPermsAre0600 reports whether TestSocketPermsAre0600 should assert the
// socket file's mode bits. False on Windows: an AF_UNIX socket file carries no
// Unix 0600 mode, and the socket is protected by the private home directory
// ACL instead (decision D4). The socket-type assertion still runs there.
func socketPermsAre0600() bool { return false }
