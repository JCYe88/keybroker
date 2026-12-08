//go:build !windows

package fsutil

import (
	"fmt"
	"os"
	"syscall"
)

// checkPrivate is the Unix side of CheckPrivate: the mode bits must not be
// readable, writable or executable by group or other. Threat: another local
// user reading or editing a secret-bearing file in the home directory.
func checkPrivate(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		want := "0600"
		if info.IsDir() {
			want = "0700"
		}
		return fmt.Errorf("%s has unsafe permissions %o (other users can access it); run: chmod %s %s",
			path, info.Mode().Perm(), want, path)
	}
	return nil
}

// checkOwnedByUser is the Unix side of CheckOwnedByUser. Lstat, never Stat:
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

// ensurePrivateDir is the Unix side of EnsurePrivateDir: create with 0700 and
// chmod to 0700 so the mode is exact regardless of umask. The callers already
// did MkdirAll+Chmod 0700, so this preserves the existing behaviour exactly.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// makePrivate is a no-op on Unix: WriteFileAtomic and OpenOrCreatePrivate
// already create their files 0600, and EnsurePrivateDir chmods 0700. There is
// no ACL to set.
func makePrivate(_ string) error { return nil }

// setPrivateOnOpenFile is a no-op on Unix: the file f was created 0600 by
// WriteFileAtomic's os.CreateTemp plus chmod, which is already private. There
// is no ACL to set and no second handle to open.
func setPrivateOnOpenFile(_ string, _ *os.File) error { return nil }

// makeAccessible is the Unix side of MakeAccessible: chmod 0644 so group and
// other can read, which CheckPrivate then refuses.
func makeAccessible(path string) error { return os.Chmod(path, 0o644) }
