// Package fsutil holds small helpers for writing secret-bearing files safely.
package fsutil

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// WriteFileAtomic writes data to path with 0600 permissions via a temp file
// and rename, so a crash never leaves a half-written vault or config.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// CheckPrivate refuses to continue if a file or directory can be read or
// written by other users. Windows ACLs are not checked by this prototype.
func CheckPrivate(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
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

// CheckOwnedByUser refuses to continue if path is not owned by the current
// user. Threat: a directory owned by another user could be swapped or
// pre-seeded by that user, so the control socket must only live in a home
// directory the broker's own user owns. Windows ownership is not checked by
// this prototype.
func CheckOwnedByUser(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return checkOwnedByUser(path)
}
