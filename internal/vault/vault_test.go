package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"keybroker/internal/fsutil"
)

const testIter = 100_000 // lower than production to keep tests fast, still above the floor

func TestRoundTripAndWrongPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	v, err := Create(path, "correct horse battery", testIter)
	if err != nil {
		t.Fatal(err)
	}
	v.Data.Secrets["openai"] = "sk-real-123456789"
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "sk-real") {
		t.Fatal("secret stored in plaintext")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("vault perms %o, want 600", info.Mode().Perm())
	}
	v2, err := Unlock(path, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if v2.Data.Secrets["openai"] != "sk-real-123456789" {
		t.Fatal("secret did not round-trip")
	}
	if _, err := Unlock(path, "wrong passphrase!!"); err != ErrWrongPassphrase {
		t.Fatalf("want ErrWrongPassphrase, got %v", err)
	}
}

func TestShortPassphraseRefused(t *testing.T) {
	if _, err := Create(filepath.Join(t.TempDir(), "v.json"), "short", testIter); err == nil {
		t.Fatal("short passphrase should be refused")
	}
}

func TestHeaderTamperingDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if _, err := Create(path, "correct horse battery", testIter); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var m map[string]any
	json.Unmarshal(raw, &m)
	m["iterations"] = 100_001 // still above the floor, but not what the vault was sealed with
	raw, _ = json.Marshal(m)
	// Write through the atomic writer so the file keeps its private DACL on
	// Windows; the test is about header authentication, not file permissions.
	if err := fsutil.WriteFileAtomic(path, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(path, "correct horse battery"); err == nil {
		t.Fatal("edited header should fail authentication")
	}
}

func TestWeakIterationsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if _, err := Create(path, "correct horse battery", testIter); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var m map[string]any
	json.Unmarshal(raw, &m)
	m["iterations"] = 1
	raw, _ = json.Marshal(m)
	if err := fsutil.WriteFileAtomic(path, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(path, "correct horse battery"); err == nil {
		t.Fatal("weakened KDF should be refused")
	}
}

func TestUnsafePermissionsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if _, err := Create(path, "correct horse battery", testIter); err != nil {
		t.Fatal(err)
	}
	loosen(t, path)
	if _, err := Unlock(path, "correct horse battery"); err == nil {
		t.Fatal("world-readable vault should be refused")
	}
}
