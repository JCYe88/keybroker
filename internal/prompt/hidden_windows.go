//go:build windows

package prompt

import (
	"fmt"
	"os"
)

// Hidden prints label to stderr and reads one line without echoing it.
//
// On Windows it clears the console's ENABLE_ECHO_INPUT flag for the read and
// restores the previous mode on every exit path, including a read error. When
// the mode cannot be changed (stdin is not a console, or the calls fail) it
// prints "(warning: input may be visible)" and reads the line in the clear.
func Hidden(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	return hiddenWindows()
}
