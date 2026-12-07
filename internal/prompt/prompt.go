// Package prompt reads passphrases and secrets from the terminal without echo.
//
// On macOS and Linux it uses `stty` so the project keeps zero third-party
// dependencies. On Windows it clears the console's ENABLE_ECHO_INPUT flag with
// GetConsoleMode/SetConsoleMode (golang.org/x/sys/windows, KB-017) and restores
// the previous mode on every exit path. When stdin is not a terminal (scripts,
// tests) it reads a line from stdin instead.
package prompt

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

var stdin = bufio.NewReader(os.Stdin)

// readLine reads one \n-terminated line from stdin and trims the newline. A
// bare EOF with no data is an empty line, not an error.
func readLine() (string, error) {
	line, err := stdin.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", fmt.Errorf("read input: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// Line reads one visible line (for yes/no questions).
func Line(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	line, err := stdin.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
