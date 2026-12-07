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

// hiddenWindows reads one line with console echo cleared, restoring the
// previous mode on every exit path. When the console mode cannot be read or
// changed (stdin is not a console, or the calls fail) it reports the input as
// visible so the caller prints the warning, and reads it in the clear.
func hiddenWindows() (string, error) {
	handle, err := windows.GetStdHandle(windows.STD_INPUT_HANDLE)
	if err != nil {
		// No console handle to query: read in the clear and say so.
		fmt.Fprint(os.Stderr, "(warning: input may be visible) ")
		return readLine()
	}
	line, _, err := withHiddenInput(winConsole{handle: handle}, readLine, func(visible bool) {
		if visible {
			fmt.Fprint(os.Stderr, "(warning: input may be visible) ")
		}
	})
	return line, err
}
