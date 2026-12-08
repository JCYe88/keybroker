//go:build !windows

package vault

import (
	"os"
	"testing"
)

// loosen makes path readable by group and other (chmod 0644) so the
// CheckPrivate attack test can prove an unsafe vault is refused. On Unix this
// is the whole story; the Windows build has its own loosen.
func loosen(_ *testing.T, path string) {
	if err := os.Chmod(path, 0o644); err != nil {
		panic(err) // test setup: a chmod failure is a test bug, not a skip
	}
}
