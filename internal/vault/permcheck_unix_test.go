//go:build !windows

package vault

import (
	"os"
	"testing"
)

// assertPrivate checks that path is private the Unix way: its mode bits must
// be 0600. The Windows build has its own assertPrivate that uses
// fsutil.CheckPrivate, because a Windows file carries no Unix mode bits.
func assertPrivate(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("vault perms %o, want 600", perm)
	}
}
