package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"keybroker/internal/broker"
	"keybroker/internal/config"
	"keybroker/internal/vault"
)

// lockTestHome returns a bare KEYBROKER_HOME directory for the lock tests.
func lockTestHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("KEYBROKER_HOME", dir)
	return dir
}

// TestCmdLockTwiceKeepsIDAndMode is AC1: lock needs no passphrase and works
// without a running broker; running it again keeps the existing id, and the
// file is 0600 with the D5 JSON shape.
func TestCmdLockTwiceKeepsIDAndMode(t *testing.T) {
	dir := lockTestHome(t)
	lockPath := filepath.Join(dir, "lock")

	var out strings.Builder
	if err := lockWithWriter(&out); err != nil {
		t.Fatal(err)
	}
	first := mustReadFile(t, lockPath)
	var rec broker.LockRecord
	if err := json.Unmarshal(first, &rec); err != nil {
		t.Fatalf("lock file is not the D5 JSON: %v\n%s", err, first)
	}
	if len(rec.ID) != 64 || strings.TrimLeft(rec.ID, "0123456789abcdef") != "" {
		t.Errorf("id = %q, want 64 hex characters", rec.ID)
	}
	if rec.Created == "" {
		t.Error("created is empty")
	}
	if !strings.Contains(out.String(), "keybroker is locked") {
		t.Errorf("output missing the locked line:\n%s", out.String())
	}

	// Second run: same id, and the checklist prints again.
	out.Reset()
	if err := lockWithWriter(&out); err != nil {
		t.Fatal(err)
	}
	second := mustReadFile(t, lockPath)
	if string(first) != string(second) {
		t.Error("lock file changed on the second run; the id must be kept")
	}

	info, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("lock file mode = %o, want 0600", perm)
	}
}

// lockFixtureHome writes config.json with the given services and a vault
// built with the test passphrase, so the unlock tests can call
// writeUnlockProof directly (like mintAgentToken) instead of swapping stdin.
func lockFixtureHome(t *testing.T, services map[string]*config.Service) (paths, string) {
	t.Helper()
	dir := lockTestHome(t)
	p := paths{
		dir:    dir,
		config: filepath.Join(dir, "config.json"),
		vault:  filepath.Join(dir, "vault.json"),
		audit:  filepath.Join(dir, "audit.log"),
		usage:  filepath.Join(dir, "usage.json"),
		lock:   filepath.Join(dir, "lock"),
		unlock: filepath.Join(dir, "unlock"),
	}
	if _, err := vault.Create(p.vault, "test-passphrase-12", 100_000); err != nil {
		t.Fatal(err)
	}
	cfg := config.New()
	cfg.Services = services
	if err := cfg.Save(p.config); err != nil {
		t.Fatal(err)
	}
	return p, dir
}

func testService(name, upstream string) *config.Service {
	_, hash, err := broker.NewPhantom()
	if err != nil {
		panic(err)
	}
	return &config.Service{
		Name:          name,
		Upstream:      upstream,
		AuthHeader:    "Authorization",
		AuthFormat:    "Bearer {secret}",
		PhantomSHA256: hash,
		Allow:         []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/v1/"}},
	}
}

// TestCmdUnlockWrongPassphraseWritesNothing is AC6: a wrong passphrase
// writes no proof and leaves the lock file untouched. The test calls
// writeUnlockProof directly, the same way the token tests call
// mintAgentToken, so no stdin swapping is needed.
func TestCmdUnlockWrongPassphraseWritesNothing(t *testing.T) {
	p, _ := lockFixtureHome(t, map[string]*config.Service{})
	id := strings.Repeat("a", 64)
	if err := broker.WriteLock(p.lock, broker.LockRecord{ID: id, Created: broker.NowRFC3339()}); err != nil {
		t.Fatal(err)
	}
	before := mustReadFile(t, p.lock)

	err := writeUnlockProof(p, "wrong-passphrase-12345")
	if err == nil {
		t.Fatal("expected a wrong-passphrase error, got nil")
	}
	if !strings.Contains(err.Error(), "passphrase") {
		t.Errorf("error = %q, want it to say the passphrase was wrong", err)
	}
	if got := mustReadFile(t, p.lock); string(got) != string(before) {
		t.Error("lock file changed after a failed unlock")
	}
	if _, err := os.Stat(p.unlock); !os.IsNotExist(err) {
		t.Error("unlock file exists after a failed unlock")
	}
}

// TestCmdUnlockWritesProofAndRemovesLock is AC6 and D8: the correct
// passphrase writes <home>/unlock (0600) with a MAC the broker would
// accept, and removes the lock file.
func TestCmdUnlockWritesProofAndRemovesLock(t *testing.T) {
	p, _ := lockFixtureHome(t, map[string]*config.Service{})
	id := strings.Repeat("f", 64)
	if err := broker.WriteLock(p.lock, broker.LockRecord{ID: id, Created: broker.NowRFC3339()}); err != nil {
		t.Fatal(err)
	}

	if err := writeUnlockProof(p, "test-passphrase-12"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.lock); !os.IsNotExist(err) {
		t.Error("lock file still present after unlock")
	}
	raw := mustReadFile(t, p.unlock)
	info, err := os.Stat(p.unlock)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("unlock file mode = %o, want 0600", perm)
	}
	// The proof must verify against the vault's audit key, the same key
	// the broker holds after it unlocks the vault with the passphrase.
	v, err := vault.Unlock(p.vault, "test-passphrase-12")
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	var rec broker.UnlockRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("unlock file is not the D5 JSON: %v\n%s", err, raw)
	}
	if rec.ID != id {
		t.Errorf("proof id = %q, want the lock id", rec.ID)
	}
	if rec.MAC != broker.UnlockMAC(v.Data.AuditKey, id) {
		t.Error("proof MAC does not verify against the vault audit key")
	}
}

// TestCmdUnlockNotLocked: with no lock file, unlock is a plain one-liner
// and writes nothing (the empty case, ANTI-SLOP section 5).
func TestCmdUnlockNotLocked(t *testing.T) {
	p, _ := lockFixtureHome(t, map[string]*config.Service{})
	if err := writeUnlockProof(p, "test-passphrase-12"); err != nil {
		t.Fatalf("unlock with no lock file should be a no-op, got %v", err)
	}
	if _, err := os.Stat(p.unlock); !os.IsNotExist(err) {
		t.Error("unlock file exists after unlocking nothing")
	}
}

// TestLockChecklist covers AC10 and D7: a preset on its default upstream
// prints its revocation link; the same preset name on a custom upstream
// prints the dashboard line instead; output carries no secret, token or
// hash; and every "keybroker <cmd>" the checklist prints has a handler in
// the dispatcher.
func TestLockChecklist(t *testing.T) {
	services := map[string]*config.Service{
		"openai":    testService("openai", "https://api.openai.com"),
		"myopenai":  testService("myopenai", "https://api.openai.com"), // preset name, custom service
		"myapi":     testService("myapi", "https://api.example.com"),
		"anthropic": testService("anthropic", "https://proxy.example.com"), // anthropic name, custom upstream
	}
	p, _ := lockFixtureHome(t, services)

	var out strings.Builder
	if err := printLockChecklist(&out, p); err != nil {
		t.Fatal(err)
	}
	text := out.String()

	// openai on the default upstream shows its link.
	if !strings.Contains(text, "openai (upstream api.openai.com)") ||
		!strings.Contains(text, "Revoke the key: https://platform.openai.com/api-keys") {
		t.Errorf("openai preset block wrong:\n%s", text)
	}
	// The anthropic-named service points at a custom host: dashboard line,
	// never the preset link.
	if !strings.Contains(text, "Revoke it in the dashboard of proxy.example.com") {
		t.Errorf("custom upstream missing the dashboard line:\n%s", text)
	}
	if strings.Contains(text, "platform.claude.com") {
		t.Errorf("custom-upstream service got the preset link:\n%s", text)
	}
	// Services print in sorted order.
	if strings.Index(text, "myapi") > strings.Index(text, "openai") {
		t.Errorf("services not in sorted order:\n%s", text)
	}
	// Every rotate command is the real rotation command for today's CLI.
	if !strings.Contains(text, "keybroker add openai --replace") {
		t.Errorf("missing the rotate command:\n%s", text)
	}
	if !strings.Contains(text, "keybroker verify-audit --show") || !strings.Contains(text, "keybroker unlock") {
		t.Errorf("missing verify-audit or unlock in the checklist:\n%s", text)
	}
	// No secret, token or hash in the output.
	for name, s := range services {
		if strings.Contains(text, s.PhantomSHA256) {
			t.Errorf("checklist leaked the phantom hash of %q", name)
		}
	}
	if strings.Contains(text, "sk-") || strings.Contains(text, "kb_") {
		t.Errorf("checklist contains key-like text:\n%s", text)
	}
	// Every printed subcommand has a handler in the dispatcher.
	cmdRE := regexp.MustCompile(`keybroker ([a-z][a-z-]*)`)
	seen := map[string]bool{}
	for _, m := range cmdRE.FindAllStringSubmatch(text, -1) {
		name := m[1]
		if seen[name] {
			continue
		}
		seen[name] = true
		if _, ok := commands[name]; !ok {
			t.Errorf("checklist prints keybroker %s but the dispatcher has no such command", name)
		}
	}
	for _, need := range []string{"add", "verify-audit", "unlock"} {
		if !seen[need] {
			t.Errorf("checklist never printed keybroker %s", need)
		}
	}
}

// TestLockChecklistNoConfig: lock works before `keybroker init` (D2), so a
// missing config prints the empty case, not an error.
func TestLockChecklistNoConfig(t *testing.T) {
	dir := lockTestHome(t)
	var out strings.Builder
	if err := printLockChecklist(&out, paths{config: filepath.Join(dir, "config.json")}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "No services configured") {
		t.Errorf("output = %q, want the empty case", out.String())
	}
}

// TestLockCreatesHomeDir: lock must work on a machine where the home
// directory does not exist yet (D2), creating it 0700 like init does.
func TestLockCreatesHomeDir(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "kb-home")
	t.Setenv("KEYBROKER_HOME", missing)
	var out strings.Builder
	if err := lockWithWriter(&out); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(missing)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("home dir mode = %o, want 0700", perm)
	}
	if _, err := os.Stat(filepath.Join(missing, "lock")); err != nil {
		t.Errorf("lock file not created: %v", err)
	}
}

// TestDispatchUnknownCommand keeps the error text stable for typos.
func TestDispatchUnknownCommand(t *testing.T) {
	err := dispatch("nope", nil)
	if err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Fatalf("err = %v, want an unknown-command error", err)
	}
	var target *os.PathError
	if errors.As(err, &target) {
		t.Fatal("dispatch must not reach the filesystem for unknown commands")
	}
}
