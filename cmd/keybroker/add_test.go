package main

import (
	"os"
	"strings"
	"testing"

	"keybroker/internal/config"
)

// TestAddRejectsFormatBeforeAnyPrompt proves a key typed into --format is
// refused before getPaths, loadAll or the hidden prompt run, so the command
// touches nothing under KEYBROKER_HOME. The key value is an obvious fake.
func TestAddRejectsFormatBeforeAnyPrompt(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYBROKER_HOME", dir)

	badFormat := "Bearer sk-EXAMPLE-0000000000000000000000"
	err := cmdAdd([]string{"custom", "--format", badFormat})
	if err == nil {
		t.Fatal("expected rejection, got nil")
	}
	want := config.CheckAuthFormat(badFormat).Error()
	if err.Error() != want {
		t.Errorf("expected the CheckAuthFormat error %q, got %q", want, err)
	}
	if strings.Contains(err.Error(), "not initialised yet") {
		t.Errorf("check ran after loadAll; got: %v", err)
	}
	if strings.Contains(err.Error(), "sk-EXAMPLE") {
		t.Errorf("error echoes the key: %v", err)
	}

	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatalf("read KEYBROKER_HOME: %v", rerr)
	}
	if len(entries) != 0 {
		t.Errorf("rejected add wrote %d entries under KEYBROKER_HOME", len(entries))
	}
}

// TestAddWithoutFormatStillReachesLoadAll checks the new check does not break
// the normal path: a preset with no --format runs on and fails on the missing
// vault, exactly as before.
func TestAddWithoutFormatStillReachesLoadAll(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYBROKER_HOME", dir)

	err := cmdAdd([]string{"openai"})
	if err == nil {
		t.Fatal("expected an error on an uninitialised home")
	}
	if !strings.Contains(err.Error(), "not initialised yet") {
		t.Errorf("expected the loadAll error, got: %v", err)
	}
}
