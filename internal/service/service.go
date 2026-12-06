// Package service writes and removes the macOS LaunchAgents plist for
// `keybroker service install|uninstall` (KB-012).
//
// It never runs launchctl: install prints the exact bootstrap command and
// uninstall prints the bootout command, and the user runs them. Loading a
// job that starts a daemon at login is the user's decision, not a tool's.
package service

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// PlistName is the launchd label and file name. It is a contract string:
// bootout and bootstrap both address it, and the golden test pins it.
const PlistName = "dev.keybroker.broker.plist"

// plistLabel is the launchd job label, matching PlistName without ".plist".
const plistLabel = "dev.keybroker.broker"

// launchAgentsDir is where the plist goes. A variable so tests can point it
// at a temporary directory; production never changes it.
var launchAgentsDir = func() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents"), nil
}

// executable is os.Executable, a variable so the golden test can pin it.
var executable = os.Executable

// Install writes the LaunchAgents plist (0644) and prints the launchctl
// command for the user to run. Refuses on non-macOS platforms.
func Install() error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("start at login is macOS only for now")
	}
	exe, err := executable()
	if err != nil {
		return fmt.Errorf("find the keybroker executable: %w", err)
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return err
	}
	dir, err := launchAgentsDir()
	if err != nil {
		return err
	}
	home := os.Getenv("KEYBROKER_HOME")
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		home = filepath.Join(h, ".keybroker")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	content := buildPlist(exe, home, os.Getenv("KEYBROKER_HOME") != "")
	plist := filepath.Join(dir, PlistName)
	// 0644: launchd requires a plist the system can read. It holds no
	// secret, only paths.
	if err := os.WriteFile(plist, []byte(content), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", plist, err)
	}
	fmt.Printf("Wrote %s\n", plist)
	fmt.Printf("Start it now with:\n  launchctl bootstrap gui/%d %s\n", os.Getuid(), plist)
	fmt.Println("It will start again at your next login.")
	return nil
}

// Uninstall prints the launchctl command to stop the job and removes the
// plist. Like Install it does not run launchctl.
func Uninstall() error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("start at login is macOS only for now")
	}
	dir, err := launchAgentsDir()
	if err != nil {
		return err
	}
	plist := filepath.Join(dir, PlistName)
	fmt.Printf("Stop the job with:\n  launchctl bootout gui/%d/%s\n", os.Getuid(), plistLabel)
	if err := os.Remove(plist); err != nil {
		return fmt.Errorf("remove %s: %w", plist, err)
	}
	fmt.Printf("Removed %s\n", plist)
	return nil
}

// plistTemplate is the launchd job. RunAtLoad true, KeepAlive false: the
// broker starts at login and stays started until it exits or is booted
// out. It never carries a passphrase or any secret; KEYBROKER_HOME is
// inserted only when the user actually has it set, so a default install
// keeps the default home. StandardErrorPath captures the broker's stderr
// (the sealed line, the alerts) in a file the user can read; launchd
// creates it with the user's umask, which is why it must never gain
// secret output.
const plistTemplate = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>run</string>
		<string>--sealed</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<false/>
%s	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`

// buildPlist renders the plist. envBlock carries the EnvironmentVariables
// section (empty when the user has no KEYBROKER_HOME set).
func buildPlist(exe, home string, haveEnv bool) string {
	env := ""
	if haveEnv {
		env = "\t<key>EnvironmentVariables</key>\n\t<dict>\n\t\t<key>KEYBROKER_HOME</key>\n\t\t<string>" + xmlEscape(home) + "</string>\n\t</dict>\n"
	}
	return fmt.Sprintf(plistTemplate, plistLabel, xmlEscape(exe), env, xmlEscape(filepath.Join(home, "broker.log")))
}

// xmlEscape escapes the three XML special characters a path could contain.
// Threat: a home directory or install path with & or < would produce a
// malformed plist that launchd refuses, or worse, reinterpret.
func xmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}
