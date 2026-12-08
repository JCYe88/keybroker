//go:build !windows

package broker

import (
	"os"
	"testing"
)

// setPerm applies a Unix mode to a lock or unlock file so the permission
// attack tests can prove CheckPrivate refuses an unsafe file. 0644 makes the
// file readable by group and other; 0600 keeps it private.
func setPerm(_ *testing.T, path string, perm os.FileMode) {
	if err := os.Chmod(path, perm); err != nil {
		panic(err) // test setup: a chmod failure is a test bug, not a skip
	}
}
