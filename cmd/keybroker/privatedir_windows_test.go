//go:build windows

package main

import (
	"testing"

	"keybroker/internal/fsutil"
)

// privateDir makes a test-created directory private the Windows way: an
// owner-only, protected DACL via fsutil.MakePrivate. os.Chmod does not set
// Windows ACLs, so the Unix chmod is not enough here.
func privateDir(t *testing.T, dir string) {
	t.Helper()
	if err := fsutil.MakePrivate(dir); err != nil {
		t.Fatal(err)
	}
}
