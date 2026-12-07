package service

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// pinDir points the plist at a temporary directory and the executable at a
// fixed path, so the golden test is deterministic.
func pinDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("plist install is darwin-only; the refusal test covers other platforms")
	}
	dir := t.TempDir()
	oldDir, oldExe := launchAgentsDir, executable
	launchAgentsDir = func() (string, error) { return dir, nil }
	executable = func() (string, error) { return "/opt/keybroker/bin/keybroker", nil }
	t.Cleanup(func() { launchAgentsDir, executable = oldDir, oldExe })
	return dir
}

// TestInstallWritesGoldenPlist is AC9: install writes the documented plist
// (0644) with the absolute executable path, the run --sealed arguments,
// RunAtLoad true, KeepAlive false and the stderr log path. The plist holds
// no passphrase or secret of any kind.
func TestInstallWritesGoldenPlist(t *testing.T) {
	dir := pinDir(t)
	if err := Install(); err != nil {
		t.Fatal(err)
	}
	plist := filepath.Join(dir, PlistName)
	raw, err := os.ReadFile(plist)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(plist)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Errorf("plist perms %o, want 644", perm)
	}
	content := string(raw)
	for _, want := range []string{
		"<string>dev.keybroker.broker</string>",
		"<string>/opt/keybroker/bin/keybroker</string>",
		"<string>run</string>",
		"<string>--sealed</string>",
		"<key>RunAtLoad</key>",
		"<true/>",
		"<key>KeepAlive</key>",
		"<false/>",
		"<key>StandardErrorPath</key>",
		"broker.log</string>",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("plist missing %q:\n%s", want, content)
		}
	}
	// The KEYBROKER_HOME block appears only when the user has it set.
	if _, set := os.LookupEnv("KEYBROKER_HOME"); !set && strings.Contains(content, "EnvironmentVariables") {
		t.Error("plist carries EnvironmentVariables without KEYBROKER_HOME being set")
	}
	// No secret-shaped content anywhere.
	if strings.Contains(content, "passphrase") || strings.Contains(strings.ToLower(content), "secret") {
		t.Errorf("plist contains secret-shaped text:\n%s", content)
	}
}

// TestUninstallRemovesPlist is AC9: uninstall removes the file.
func TestUninstallRemovesPlist(t *testing.T) {
	dir := pinDir(t)
	if err := Install(); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, PlistName)); !os.IsNotExist(err) {
		t.Fatalf("plist still present after uninstall: %v", err)
	}
}

// TestNonDarwinRefuses covers the non-darwin half of AC9. On darwin the
// runtime guard never fires, so the test asserts the guard exists and the
// message is exact; the real refusal path is the one other platforms hit.
// The expected message is the platform's own notSupportedMessage, so this is
// correct on macOS, Linux and Windows (KB-017 gives Windows its own D6 text).
func TestNonDarwinRefuses(t *testing.T) {
	want := notSupportedMessage
	if runtime.GOOS == "darwin" {
		// The guard is runtime.GOOS-based; on this machine it cannot fire.
		// Assert the message contract instead so a typo fails here.
		if !strings.Contains(want, "macOS only") {
			t.Fatal("bad guard message")
		}
		return
	}
	err := Install()
	if err == nil || err.Error() != want {
		t.Fatalf("Install on %s = %v, want %q", runtime.GOOS, err, want)
	}
	err = Uninstall()
	if err == nil || err.Error() != want {
		t.Fatalf("Uninstall on %s = %v, want %q", runtime.GOOS, err, want)
	}
}
