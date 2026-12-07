//go:build !windows

package main

import (
	"os"
	"testing"
)

// privateDir makes a test-created directory private the Unix way: chmod 0700.
// The Windows build has its own privateDir that sets an owner-only ACL, so the
// test code that calls it stays the same on every OS.
func privateDir(_ *testing.T, dir string) {
	if err := os.Chmod(dir, 0o700); err != nil {
		panic(err) // test setup: a chmod failure is a test bug, not a skip
	}
}
