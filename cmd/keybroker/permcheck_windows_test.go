//go:build windows

package main

import (
	"os"
	"testing"

	"keybroker/internal/fsutil"
)

// assertPrivate checks that path is private the Windows way: fsutil.CheckPrivate
// must pass. A Windows file carries no Unix mode bits (os.Stat reports 0666 for
// a non-read-only file), so the Unix mode assertion does not apply; the ACL is
// the real check. The want argument is accepted for symmetry with the Unix
// helper and ignored.
func assertPrivate(t *testing.T, path string, _ os.FileMode) {
	t.Helper()
	if err := fsutil.CheckPrivate(path); err != nil {
		t.Errorf("%s is not private: %v", path, err)
	}
}
