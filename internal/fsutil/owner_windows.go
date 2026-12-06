//go:build windows

package fsutil

// checkOwnedByUser is a no-op on Windows: this prototype does not check
// Windows ACLs or ownership anywhere (see CheckPrivate). The control socket
// is a Unix socket and is not used on Windows.
func checkOwnedByUser(_ string) error { return nil }
