package prompt

// echoBit is the Windows console input flag ENABLE_ECHO_INPUT. Clearing it
// stops the console from echoing typed characters, which is how the passphrase
// prompt hides input on Windows. The value is a plain constant, so the
// clear-and-restore logic below is OS-independent and unit-testable everywhere.
const echoBit = 0x0004

// consoleMode is the small surface Hidden needs from a terminal: read its mode
// and write it back. On Windows the implementation wraps GetConsoleMode and
// SetConsoleMode; tests supply a fake so the restore logic runs on any OS.
type consoleMode interface {
	GetMode() (uint32, error)
	SetMode(mode uint32) error
}

// hideEcho clears ENABLE_ECHO_INPUT on c and returns a function that restores
// the previous mode. It is the testable core of the Windows hidden prompt:
//
//   - If the mode cannot be read, or echo cannot be cleared, it returns an
//     error and a nil restore: the caller then knows input is visible and must
//     not pretend to have hidden it.
//   - The returned restore puts the original mode back. The caller must call it
//     on every exit path, including when the read fails, so the terminal is
//     never left with echo off.
//
// Threat this defends against: leaving the console in echo-off mode after the
// prompt would silently break the user's next terminal session, and failing to
// clear echo would show the passphrase on screen.
func hideEcho(c consoleMode) (restore func(), visible bool, err error) {
	mode, err := c.GetMode()
	if err != nil {
		return nil, true, err
	}
	if err := c.SetMode(mode &^ echoBit); err != nil {
		return nil, true, err
	}
	return func() { _ = c.SetMode(mode) }, false, nil
}

// withHiddenInput hides input on c, runs read, and restores the previous mode
// on every exit path, including a read error. It returns the line read and
// whether the input stayed visible because echo could not be cleared.
//
// afterHide, when non-nil, runs after echo is hidden (or after the hide
// attempt fails) and before the read; the Windows prompt uses it to print the
// "input may be visible" warning at the right moment, before the user types.
//
// The restore is deferred before the read runs, so a read error or panic still
// puts the terminal mode back. This is the OS-independent flow the Windows
// hidden prompt uses and the restore-logic test exercises with a fake console.
func withHiddenInput(c consoleMode, read func() (string, error), afterHide func(visible bool)) (line string, visible bool, err error) {
	restore, vis, herr := hideEcho(c)
	visible = vis
	if afterHide != nil {
		afterHide(visible)
	}
	if herr != nil {
		// Echo could not be cleared: read in the clear and report it.
		line, err = read()
		return line, true, err
	}
	defer func() { restore() }()
	line, err = read()
	return line, visible, err
}
