//go:build windows

package vault

import (
	"testing"

	"keybroker/internal/fsutil"
)

// loosen makes path reachable by other users (an Everyone ACL) so the
// CheckPrivate attack test can prove an unsafe vault is refused. os.Chmod does
// not change Windows ACLs, so the test uses fsutil.MakeAccessible here.
func loosen(t *testing.T, path string) {
	t.Helper()
	if err := fsutil.MakeAccessible(path); err != nil {
		t.Fatal(err)
	}
}
