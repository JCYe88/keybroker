//go:build windows

package vault

import (
	"testing"

	"keybroker/internal/fsutil"
)

// assertPrivate checks that path is private the Windows way: fsutil.CheckPrivate
// must pass. A Windows file carries no Unix mode bits (os.Stat reports 0666 for
// a non-read-only file), so the Unix 0600 assertion does not apply; the ACL is
// the real check.
func assertPrivate(t *testing.T, path string) {
	t.Helper()
	if err := fsutil.CheckPrivate(path); err != nil {
		t.Fatalf("vault is not private: %v", err)
	}
}
