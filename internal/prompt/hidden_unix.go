//go:build !windows

package prompt

import (
	"fmt"
	"os"
)

// Hidden prints label to stderr and reads one line without echoing it.
//
// On macOS and Linux it disables terminal echo with `stty` for the read and
// restores it on every exit path. When stdin is not a terminal, or stty is not
// available, it reads the line in the clear without a warning (unchanged from
// before KB-017).
func Hidden(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	return hiddenUnix()
}
