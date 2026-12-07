//go:build !windows

package prompt

import (
	"fmt"
	"os"
	"os/exec"
)

// hiddenUnix reads one line with terminal echo disabled via `stty`, restoring
// echo on every exit path. When stdin is not a terminal, or stty is not
// available, it reads the line in the clear without a warning: the original
// behavior is preserved so macOS and Linux are unchanged by KB-017.
func hiddenUnix() (string, error) {
	if !isTerminal() {
		return readLine()
	}
	if err := stty("-echo"); err != nil {
		return readLine()
	}
	defer func() {
		if err := stty("echo"); err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not re-enable terminal echo; run: stty echo")
		}
		fmt.Fprintln(os.Stderr)
	}()
	return readLine()
}

// isTerminal reports whether stdin is a character device (a terminal).
func isTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// stty runs the stty command with the given argument on stdin.
func stty(arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	return cmd.Run()
}
