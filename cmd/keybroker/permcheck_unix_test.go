//go:build !windows

package main

import (
	"os"
	"testing"
)

// assertPrivate checks that path is private the Unix way: its mode bits must
// equal want (0600 for a secret file, 0700 for a home directory). The Windows
// build has its own assertPrivate that uses fsutil.CheckPrivate, because a
// Windows file carries no Unix mode bits.
func assertPrivate(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != want {
		t.Errorf("%s mode = %o, want %o", path, perm, want)
	}
}
