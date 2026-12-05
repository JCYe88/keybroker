package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReopenContinuesChainAndRefusesTamperedLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	key := []byte(strings.Repeat("k", 32))
	l, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	l.Append(Entry{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow", Status: 200})
	l.Close()

	l, err = Open(path, key) // reopening must continue the same chain
	if err != nil {
		t.Fatal(err)
	}
	l.Append(Entry{Service: "openai", Method: "DELETE", Path: "/v1/x", Decision: "deny"})
	l.Close()
	if n, err := Verify(path, key); err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}

	// A different key (attacker without the vault) cannot produce a valid log.
	if _, err := Verify(path, []byte(strings.Repeat("x", 32))); err == nil {
		t.Fatal("wrong key should fail")
	}

	raw, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(raw), "DELETE", "GET", 1)), 0o600)
	if _, err := Open(path, key); err == nil {
		t.Fatal("broker must refuse to start on a tampered log")
	}
}
