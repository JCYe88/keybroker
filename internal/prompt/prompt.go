// Package prompt reads passphrases and secrets from the terminal without echo.
//
// Uses `stty` on macOS/Linux so the project has zero third-party
// dependencies. When stdin is not a terminal (scripts, tests) it reads a
// line from stdin instead.
package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// stdin tracks the os.Stdin the buffered reader below was built on, so a
// caller that swaps os.Stdin (the test suite feeding a passphrase) gets a
// fresh reader instead of one bound to the old file. On a real terminal it
// never changes, so sequential prompts keep their buffered behavior.
var (
	stdin     = bufio.NewReader(os.Stdin)
	stdinFile = os.Stdin
)

// Hidden prints label to stderr and reads one line without echoing it.
func Hidden(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	tty := isTerminal()
	if tty {
		if err := stty("-echo"); err == nil {
			defer func() {
				if err := stty("echo"); err != nil {
					fmt.Fprintln(os.Stderr, "warning: could not re-enable terminal echo; run: stty echo")
				}
				fmt.Fprintln(os.Stderr)
			}()
		}
	} else if runtime.GOOS == "windows" {
		fmt.Fprint(os.Stderr, "(warning: input may be visible) ")
	}
	return readLine()
}

// readLine reads one line from stdin, rebuilding the buffered reader when
// os.Stdin was replaced since the last call so sequential prompts share
// one buffer.
func readLine() (string, error) {
	if stdinFile != os.Stdin {
		stdin = bufio.NewReader(os.Stdin)
		stdinFile = os.Stdin
	}
	line, err := stdin.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", fmt.Errorf("read input: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// Line reads one visible line (for yes/no questions).
func Line(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	line, err := readLine()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func isTerminal() bool {
	if runtime.GOOS == "windows" {
		return false
	}
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func stty(arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	return cmd.Run()
}
