//go:build windows

package prompt

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// winConsole adapts the Windows console input handle to the consoleMode
// interface so the OS-independent hide/restore logic in prompt_echo.go can
// drive it, and a test fake can stand in for it.
type winConsole struct {
	handle windows.Handle
}

// GetMode returns the current console input mode.
func (c winConsole) GetMode() (uint32, error) {
	var mode uint32
	if err := windows.GetConsoleMode(c.handle, &mode); err != nil {
		return 0, err
	}
	return mode, nil
}

// SetMode writes a new console input mode.
func (c winConsole) SetMode(mode uint32) error {
	return windows.SetConsoleMode(c.handle, mode)
}

// stdinIsConsole reports whether a Windows handle is a console that can carry
// an input mode. GetFileType says FILE_TYPE_CHAR for a console; a pipe, file or
// other handle is not. The function variable exists so the "not a console"
// decision can be exercised by a test fake; production uses the real check.
var stdinIsConsole = func(handle windows.Handle) bool {
	n, err := windows.GetFileType(handle)
	return err == nil && n == windows.FILE_TYPE_CHAR
}

// hiddenWindows reads one line with console echo cleared, restoring the
// previous mode on every exit path.
//
// The "(warning: input may be visible)" line prints only when stdin really is a
// console whose echo could not be cleared. When stdin is not a console (a pipe
// or file from a script or test, where GetFileType is not FILE_TYPE_CHAR, or
// the handle is invalid) the input is not shown on screen, so the line is read
// silently without a warning.
func hiddenWindows() (string, error) {
	handle, err := windows.GetStdHandle(windows.STD_INPUT_HANDLE)
	if err != nil {
		// No handle at all: nothing is on screen, read silently.
		return readLine()
	}
	if !stdinIsConsole(handle) {
		// Not a console (pipe, file): the input is not echoed to a screen.
		return readLine()
	}
	// A real console: clear echo for the read. If the mode cannot be read or
	// changed the input would be visible, so warn and read in the clear.
	line, _, err := withHiddenInput(winConsole{handle: handle}, readLine, func(visible bool) {
		if visible {
			fmt.Fprint(os.Stderr, "(warning: input may be visible) ")
		}
	})
	return line, err
}
