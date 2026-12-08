//go:build windows

package service

import (
	"strings"
	"testing"
)

// TestInstallRefusesOnWindows is AC6: `keybroker service install` on Windows
// returns the decision D6 refusal. The CLI turns any error from this into exit
// status 1, so a non-nil error here is the non-zero exit.
func TestInstallRefusesOnWindows(t *testing.T) {
	err := Install()
	if err == nil {
		t.Fatal("Install on Windows must refuse, got nil")
	}
	want := "start at login is not supported on Windows yet; run `keybroker run` in a terminal"
	if err.Error() != want {
		t.Fatalf("Install error = %q, want %q", err.Error(), want)
	}
}

// TestUninstallRefusesOnWindows is AC6 for uninstall: it returns the same D6
// refusal and writes nothing.
func TestUninstallRefusesOnWindows(t *testing.T) {
	err := Uninstall()
	if err == nil {
		t.Fatal("Uninstall on Windows must refuse, got nil")
	}
	if !strings.Contains(err.Error(), "not supported on Windows") {
		t.Fatalf("Uninstall error = %q, want the D6 refusal", err.Error())
	}
}
