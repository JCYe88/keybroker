// Package fsutil holds small helpers for writing secret-bearing files safely.
package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// WriteFileAtomic writes data to path with 0600 permissions via a temp file
// and rename, so a crash never leaves a half-written vault or config.
//
// On Windows the temp file is given the private, protected DACL (owner, DACL
// and protection only for the current user, SYSTEM and Administrators) before
// any bytes are written to it, so the secret is never stored while the file
// still carries the directory's inherited ACL. The DACL is set on the new temp
// file, never on an existing path (decision D3). On Unix the 0600 mode is set
// at creation, which is already private.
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
	// Make the new file private before a single byte of the secret is written.
	// On Windows this sets the private DACL through a second handle, falling
	// back to the open handle; on Unix the 0600 chmod above already did this.
	if err := setPrivateOnOpenFile(tmpName, tmp); err != nil {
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
// written by users other than the current user, SYSTEM and Administrators.
//
// On Unix this is the 0700/0600 mode-bit check. On Windows it reads the ACL
// and refuses unless the owner is the current user, the DACL is protected (no
// inherited ACEs) and every ACCESS_ALLOWED ACE belongs to the current user,
// SYSTEM or BUILTIN\Administrators (decision D2). If the ACL cannot be read
// the check fails closed with an error rather than passing (fail closed).
func CheckPrivate(path string) error {
	return checkPrivate(path)
}

// CheckOwnedByUser refuses to continue if path is not owned by the current
// user. Threat: a directory owned by another user could be swapped or
// pre-seeded by that user, so the control socket must only live in a home
// directory the broker's own user owns.
//
// On Unix this compares the owner uid. On Windows it compares the owner SID
// with the current user's SID and refuses any other owner.
func CheckOwnedByUser(path string) error {
	return checkOwnedByUser(path)
}

// EnsurePrivateDir creates dir (and any missing parents) and makes it private:
// 0700 on Unix, and on Windows a private, protected DACL when the directory is
// newly created. It never rewrites the ACL of a directory that already exists;
// an existing directory is left as it is, and the caller's later CheckPrivate
// decides whether it is acceptable (decision D3: refuse, never mutate an
// existing path).
func EnsurePrivateDir(dir string) error {
	return ensurePrivateDir(dir)
}

// MakePrivate sets path's ACL to the private, protected DACL (current user,
// SYSTEM and Administrators only) on Windows, and chmods it 0600 on Unix.
//
// This is a test and setup helper for paths the caller owns and just created,
// such as a test's temporary home directory. Production code must not call it
// on a path it did not create: the create paths (WriteFileAtomic,
// EnsurePrivateDir, OpenOrCreatePrivate) apply the private DACL themselves and
// refuse to touch an existing path. MakePrivate overwrites an existing ACL.
func MakePrivate(path string) error {
	return makePrivate(path)
}

// MakeAccessible loosens path so CheckPrivate refuses it: on Windows it grants
// the Everyone group access, on Unix it chmods 0644.
//
// Test helper only. It exists so the attack tests can build a file or folder
// that other users can reach and prove CheckPrivate and CheckOwnedByUser block
// it. Production code must never call it.
func MakeAccessible(path string) error {
	return makeAccessible(path)
}

// OpenOrCreatePrivate opens the file at path for appending, creating it with
// private permissions (0600 on Unix, the private DACL on Windows) when it does
// not exist. When it already exists the file is opened unchanged, but only
// after CheckPrivate confirms it is private: an existing log with loose
// permissions is refused, never silently accepted and never re-permissioned
// (decision D3). The audit log uses this so a log keybroker creates is private
// from the first byte.
func OpenOrCreatePrivate(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		if mkErr := makePrivate(path); mkErr != nil {
			f.Close()
			return nil, mkErr
		}
		return f, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	// The file already exists. Refuse a log other users can read rather than
	// accepting or rewriting it.
	if err := CheckPrivate(path); err != nil {
		return nil, fmt.Errorf("audit log %w", err)
	}
	return os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
}

// checkPrivate and checkOwnedByUser are the platform implementations, in
// check_unix.go and the *_windows.go files. ensurePrivateDir, makePrivate and
// makeAccessible are likewise platform-specific.
