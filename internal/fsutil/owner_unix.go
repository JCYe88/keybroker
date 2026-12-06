//go:build !windows

package fsutil

import (
	"fmt"
	"os"
	"syscall"
)

// checkOwnedByUser is the unix side of CheckOwnedByUser. Lstat, never Stat:
// a symlinked home directory must be judged by its own owner, not the
// target's.
func checkOwnedByUser(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is owned by uid %d, not by you (uid %d); fix the owner before continuing", path, st.Uid, os.Getuid())
	}
	return nil
}
