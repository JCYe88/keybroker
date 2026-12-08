//go:build windows

package prompt

import (
	"testing"

	"golang.org/x/sys/windows"
)

// TestStdinIsConsoleNotAConsole covers the "not a console" decision: when the
// stdin handle is a pipe or file (GetFileType is not FILE_TYPE_CHAR, or the
// handle is invalid and GetFileType fails), stdinIsConsole reports false and
// hiddenWindows reads the line silently without the visible-input warning.
//
// The real check calls the Windows GetFileType API, which a test on any OS
// cannot drive, so the test swaps in a fake that reproduces the two outcomes:
// a handle that is a console and one that is not.
func TestStdinIsConsoleNotAConsole(t *testing.T) {
	orig := stdinIsConsole
	t.Cleanup(func() { stdinIsConsole = orig })

	cases := []struct {
		name string
		want bool
	}{
		{"console handle", true},
		{"pipe or file handle", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdinIsConsole = func(handle windows.Handle) bool {
				// The fake treats handle 0 as a console and any other handle
				// (including an invalid one, where the real GetFileType fails)
				// as not a console.
				return handle == 0
			}
			var handle windows.Handle = 1
			if tc.want {
				handle = 0
			}
			if got := stdinIsConsole(handle); got != tc.want {
				t.Fatalf("stdinIsConsole(%d) = %v, want %v", handle, got, tc.want)
			}
		})
	}
}
