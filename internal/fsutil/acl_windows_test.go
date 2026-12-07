//go:build windows

package fsutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Well-known SIDs used by the ACL tests. S-1-5-32-545 is BUILTIN\Users.
const (
	sddlUsers    = "S-1-5-32-545"
	sddlEveryone = "S-1-1-0"
)

// applySDLSDDL builds a security descriptor from an SDDL string and applies it
// to path as a protected DACL. It is the test-side counterpart of makePrivate:
// it lets a test install an arbitrary, including unsafe, DACL.
func applySDLSDDL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("build SDDL %q: %v", sddl, err)
	}
	handle, err := windows.CreateFile(windows.StringToUTF16Ptr(path),
		windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer windows.CloseHandle(handle)
	if err := windows.SetKernelObjectSecurity(handle,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, sd); err != nil {
		t.Fatalf("set DACL on %s: %v", path, err)
	}
}

// allowACETrustee returns the SID string of the first ACCESS_ALLOWED ACE in
// path's DACL, or "" when there is none. It proves an inherited or added ACE
// is really present rather than assumed.
func allowACETrustee(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("read DACL of %s: %v", path, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return ""
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce %d: %v", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(uintptr(unsafe.Pointer(&ace.SidStart))))
		return sid.String()
	}
	return ""
}

// TestWriteFileAtomicPassesCheckPrivate is AC3/AC1: a secret file written by
// WriteFileAtomic is private with no user action.
func TestWriteFileAtomicPassesCheckPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := WriteFileAtomic(path, []byte("data")); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	if err := CheckPrivate(path); err != nil {
		t.Fatalf("CheckPrivate on a WriteFileAtomic file: %v", err)
	}
}

// TestCheckPrivateRefusesEveryone is AC1's attack: a file that grants Everyone
// is refused, and the error names the path and gives an icacls fix.
func TestCheckPrivateRefusesEveryone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.json")
	if err := WriteFileAtomic(path, []byte("data")); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	applySDLSDDL(t, path, "D:P(A;;GA;;;"+sddlEveryone+")")
	err := CheckPrivate(path)
	if err == nil {
		t.Fatal("CheckPrivate accepted a file that grants Everyone")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("error must name the path %q: %v", path, err)
	}
	if !strings.Contains(err.Error(), "icacls") {
		t.Errorf("error must give an icacls fix: %v", err)
	}
}

// TestCheckPrivateRefusesBuiltinUsers is AC1's attack: a file that grants
// BUILTIN\Users is refused.
func TestCheckPrivateRefusesBuiltinUsers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.json")
	if err := WriteFileAtomic(path, []byte("data")); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	applySDLSDDL(t, path, "D:P(A;;GA;;;"+sddlUsers+")")
	if err := CheckPrivate(path); err == nil {
		t.Fatal("CheckPrivate accepted a file that grants BUILTIN\\Users")
	}
}

// TestCheckPrivateRefusesInheritedUsersACE is AC1's inheritance attack: a file
// created inside a folder that grants Users with inheritance (not via
// keybroker) carries an inherited Users ACE and is refused.
func TestCheckPrivateRefusesInheritedUsersACE(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	// Grant BUILTIN\Users full control with object+container inheritance, so a
	// file created inside inherits a Users ACE.
	applySDLSDDL(t, dir, "D:P(A;OICI;GA;;;"+sddlUsers+")")
	file := filepath.Join(dir, "inherited.json")
	if err := os.WriteFile(file, []byte("data"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// The file really inherited a Users ACE.
	if got := allowACETrustee(t, file); got != sddlUsers {
		t.Fatalf("file trustee = %q, want %q", got, sddlUsers)
	}
	if err := CheckPrivate(file); err == nil {
		t.Fatal("CheckPrivate accepted a file with an inherited Users ACE")
	}
}

// TestEnsurePrivateDirPassesThenRefusesUsers is AC3/AC1: a folder keybroker
// creates passes CheckPrivate, and once Users is added to it the folder fails.
func TestEnsurePrivateDirPassesThenRefusesUsers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kbhome")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	if err := CheckPrivate(dir); err != nil {
		t.Fatalf("CheckPrivate on a keybroker-created home: %v", err)
	}
	applySDLSDDL(t, dir, "D:P(A;;GA;;;"+sddlUsers+")")
	if err := CheckPrivate(dir); err == nil {
		t.Fatal("CheckPrivate accepted a home folder that grants Users")
	}
}

// TestCheckPrivateReadFailureIsError is AC4: a path whose ACL cannot be read
// (here, one that does not exist) returns an error rather than passing. Fail
// closed.
func TestCheckPrivateReadFailureIsError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if err := CheckPrivate(missing); err == nil {
		t.Fatal("CheckPrivate on a missing path must fail closed, got nil")
	}
}

// TestCheckOwnedByUserRefusesOtherOwner is AC2: a path owned by another
// principal is refused. C:\Windows is owned by a service account, never the
// runner user.
func TestCheckOwnedByUserRefusesOtherOwner(t *testing.T) {
	if err := CheckOwnedByUser(`C:\Windows`); err == nil {
		t.Fatal("CheckOwnedByUser accepted C:\\Windows, which the runner does not own")
	}
}

// TestCheckOwnedByUserAcceptsOwnPath proves the check is not simply always
// failing: a path the test user created is owned by them and passes.
func TestCheckOwnedByUserAcceptsOwnPath(t *testing.T) {
	dir := t.TempDir()
	if err := CheckOwnedByUser(dir); err != nil {
		t.Fatalf("CheckOwnedByUser on the test's own temp dir: %v", err)
	}
}
