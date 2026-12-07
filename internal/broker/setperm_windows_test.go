//go:build windows

package broker

import (
	"os"
	"testing"

	"keybroker/internal/fsutil"
)

// setPerm applies a permission to a lock or unlock file on Windows. os.Chmod
// does not change Windows ACLs, so 0644 (group/other readable) maps to an
// Everyone ACL via fsutil.MakeAccessible, and 0600 maps to the private DACL via
// fsutil.MakePrivate.
func setPerm(t *testing.T, path string, perm os.FileMode) {
	t.Helper()
	var err error
	if perm&0o077 != 0 {
		err = fsutil.MakeAccessible(path)
	} else {
		err = fsutil.MakePrivate(path)
	}
	if err != nil {
		t.Fatal(err)
	}
}
