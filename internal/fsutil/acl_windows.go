//go:build windows

package fsutil

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// well-known SIDs that may hold an ACCESS_ALLOWED ACE on a private path
// (decision D2): the current user (checked separately), NT AUTHORITY\SYSTEM
// and BUILTIN\Administrators.
const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
	sidEveryone       = "S-1-1-0"
)

// privateSDDL is the DACL keybroker puts on paths it creates: protected (no
// inherited ACEs), full control for the current user, SYSTEM and
// Administrators, and nothing else.
func privateSDDL(userSID string) string {
	return "D:P(A;;GA;;;" + userSID + ")(A;;GA;;;SY)(A;;GA;;;BA)"
}

// currentUserSID returns the SID of the user running the broker. Threat:
// without it the ownership and DACL checks cannot tell "you" from "anyone
// else", so a path owned by or granted to another account would pass.
func currentUserSID() (*windows.SID, error) {
	proc, err := windows.GetCurrentProcess()
	if err != nil {
		return nil, fmt.Errorf("get current process: %w", err)
	}
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return nil, fmt.Errorf("open process token: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read token user: %w", err)
	}
	if user.User.Sid == nil {
		return nil, fmt.Errorf("token carries no user SID")
	}
	return user.User.Sid, nil
}

// checkPrivate is the Windows side of CheckPrivate. It reads the object's
// security descriptor and refuses unless all of decision D2 holds: the owner
// is the current user, the DACL is protected (no inherited ACEs), a DACL is
// present at all, and every ACCESS_ALLOWED ACE names the current user, SYSTEM
// or BUILTIN\Administrators. Any other allow ACE, a missing DACL, an
// unprotected DACL, or an ACL that cannot be read fails closed with an error
// naming the path and an icacls command that fixes it.
func checkPrivate(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read security descriptor of %s: %w (is the path present and accessible?)", path, err)
	}
	if sd == nil {
		// GetNamedSecurityInfo can return no descriptor without an error; treat
		// that as unreadable and fail closed rather than pass.
		return fmt.Errorf("%s has no readable security descriptor; run: icacls %q", path, path)
	}
	me, err := currentUserSID()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner of %s: %w", path, err)
	}
	if owner == nil || !owner.Equals(me) {
		return fmt.Errorf("%s is owned by %s, not by you; run: icacls %q /setowner \"%s\"", path, sidString(owner), path, username())
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("read DACL protection of %s: %w", path, err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("%s has an unprotected DACL (it inherits permissions); run: icacls %q /inheritance:r /grant:r \"%s:(F)\" \"SYSTEM:(F)\" \"Administrators:(F)\"", path, path, username())
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL of %s: %w", path, err)
	}
	if dacl == nil {
		// A NULL DACL grants everyone full control. Fail closed.
		return fmt.Errorf("%s has no DACL (everyone has full control); run: icacls %q /inheritance:r /grant:r \"%s:(F)\" \"SYSTEM:(F)\" \"Administrators:(F)\"", path, path, username())
	}
	system, err := windows.StringToSid(sidSystem)
	if err != nil {
		return fmt.Errorf("resolve the SYSTEM SID: %w", err)
	}
	admins, err := windows.StringToSid(sidAdministrators)
	if err != nil {
		return fmt.Errorf("resolve the Administrators SID: %w", err)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d of %s: %w", i, path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue // deny ACEs only restrict; they cannot widen access
		}
		trustee := (*windows.SID)(unsafe.Pointer(uintptr(unsafe.Pointer(&ace.SidStart))))
		if trustee.Equals(me) || trustee.Equals(system) || trustee.Equals(admins) {
			continue
		}
		return fmt.Errorf("%s grants access to %s, which is not you, SYSTEM or Administrators; run: icacls %q /inheritance:r /grant:r \"%s:(F)\" \"SYSTEM:(F)\" \"Administrators:(F)\"",
			path, sidString(trustee), path, username())
	}
	return nil
}

// checkOwnedByUser is the Windows side of CheckOwnedByUser: the owner SID must
// be the current user's. Threat: a path owned by another account could be
// swapped or pre-seeded by that account, so the control socket must live only
// in a home directory the broker's own user owns.
func checkOwnedByUser(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read owner of %s: %w", path, err)
	}
	if sd == nil {
		return fmt.Errorf("%s has no readable security descriptor; run: icacls %q", path, path)
	}
	me, err := currentUserSID()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read owner of %s: %w", path, err)
	}
	if owner == nil || !owner.Equals(me) {
		return fmt.Errorf("%s is owned by %s, not by you; run: icacls %q /setowner \"%s\"", path, sidString(owner), path, username())
	}
	return nil
}

// ensurePrivateDir is the Windows side of EnsurePrivateDir. It creates the
// directory only when it does not already exist and gives the new directory
// the private DACL. An existing directory is never re-permissioned (decision
// D3); the caller's CheckPrivate decides whether it is acceptable.
func ensurePrivateDir(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil // already there: leave its ACL alone
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return makePrivate(dir)
}

// makePrivate sets path's security descriptor to the private, protected DACL
// of decision D2. It is called only on a path keybroker just created (a new
// temp file, a new home directory, a new audit log), never on an existing one.
func makePrivate(path string) error {
	me, err := currentUserSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(privateSDDL(me.String()))
	if err != nil {
		return fmt.Errorf("build private DACL for %s: %w", path, err)
	}
	handle, err := windows.CreateFile(windows.StringToUTF16Ptr(path),
		windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return fmt.Errorf("open %s to set its DACL: %w", path, err)
	}
	defer windows.CloseHandle(handle)
	if err := windows.SetKernelObjectSecurity(handle,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, sd); err != nil {
		return fmt.Errorf("set private DACL on %s: %w", path, err)
	}
	return nil
}

// makeAccessible is the Windows side of MakeAccessible (test helper): grant
// the Everyone group full control so CheckPrivate refuses the path.
func makeAccessible(path string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + sidEveryone + ")")
	if err != nil {
		return fmt.Errorf("build Everyone DACL for %s: %w", path, err)
	}
	handle, err := windows.CreateFile(windows.StringToUTF16Ptr(path),
		windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return fmt.Errorf("open %s to loosen its DACL: %w", path, err)
	}
	defer windows.CloseHandle(handle)
	if err := windows.SetKernelObjectSecurity(handle,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, sd); err != nil {
		return fmt.Errorf("loosen DACL on %s: %w", path, err)
	}
	return nil
}

// sidString renders a SID for an error message, falling back to a placeholder
// when the SID is nil or cannot be rendered so the message never panics.
func sidString(sid *windows.SID) string {
	if sid == nil {
		return "<unknown>"
	}
	return sid.String()
}

// username returns the current user's account name for the icacls fix command
// in an error message, falling back to the current user's SID when the name
// cannot be resolved.
func username() string {
	proc, err := windows.GetCurrentProcess()
	if err != nil {
		return "%USERNAME%"
	}
	var token windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &token); err != nil {
		return "%USERNAME%"
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil || user.User.Sid == nil {
		return "%USERNAME%"
	}
	account, domain, _, err := user.User.Sid.LookupAccount("")
	if err != nil || account == "" {
		return "%USERNAME%"
	}
	if domain != "" && domain != "." {
		return domain + "\\" + account
	}
	return account
}
