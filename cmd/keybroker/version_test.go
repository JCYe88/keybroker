package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestVersionCommandDefault proves `keybroker version` prints the build
// version with a newline and no error. A plain build (no -ldflags injection)
// must print "keybroker dev"; the release workflow injects the tag with
// -X main.version (KB-013).
func TestVersionCommandDefault(t *testing.T) {
	out, err := captureStdout(t, func() error { return dispatch("version", nil) })
	if err != nil {
		t.Fatalf("version command failed: %v", err)
	}
	if want := "keybroker dev\n"; out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

// TestVersionCommandNoHome proves the version command touches nothing on
// disk: with KEYBROKER_HOME pointed at a directory that does not exist, it
// still succeeds and creates nothing there. It reads no config, vault or
// home directory and needs no passphrase.
func TestVersionCommandNoHome(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("KEYBROKER_HOME", missing)
	out, err := captureStdout(t, func() error { return dispatch("version", nil) })
	if err != nil {
		t.Fatalf("version command failed with a missing KEYBROKER_HOME: %v", err)
	}
	if want := "keybroker dev\n"; out != want {
		t.Errorf("got %q, want %q", out, want)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("version created %s (stat error: %v)", missing, err)
	}
}
