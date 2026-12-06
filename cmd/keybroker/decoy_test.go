package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"keybroker/internal/broker"
	"keybroker/internal/config"
)

// captureStdout runs fn with os.Stdout pointed at a pipe and returns what
// fn printed, so command output can be asserted without a subprocess.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	outC := make(chan string)
	go func() {
		var buf bytes.Buffer
		io.Copy(&buf, r)
		outC <- buf.String()
	}()
	runErr := fn()
	w.Close()
	os.Stdout = old
	return <-outC, runErr
}

// decoyTestConfig writes a config.json with the given decoy labels and
// returns the paths. No vault is involved: decoy commands only read and
// write config.json (KB-007 decision D6).
func decoyTestConfig(t *testing.T, labels ...string) paths {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := paths{
		dir:    dir,
		config: filepath.Join(dir, "config.json"),
		vault:  filepath.Join(dir, "vault.json"),
		audit:  filepath.Join(dir, "audit.log"),
		usage:  filepath.Join(dir, "usage.json"),
	}
	cfg := config.New()
	for _, label := range labels {
		_, hash, err := broker.NewPhantom()
		if err != nil {
			t.Fatal(err)
		}
		cfg.Decoys = append(cfg.Decoys, config.Decoy{
			Label:         label,
			PhantomSHA256: hash,
			Created:       "2026-01-02T03:04:05Z",
		})
	}
	if err := cfg.Save(p.config); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestDecoyCreatePrintsTokenOnceAndStoresOnlyHash is acceptance AC1: the
// token prints exactly once, and config.json holds the label and the hash
// of the token, never the token itself.
func TestDecoyCreatePrintsTokenOnceAndStoresOnlyHash(t *testing.T) {
	p := decoyTestConfig(t)
	t.Setenv("KEYBROKER_HOME", p.dir)

	out, err := captureStdout(t, func() error { return cmdDecoy([]string{"create", "--label", "old-env-file"}) })
	if err != nil {
		t.Fatal(err)
	}
	token := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "kb_") {
			if token != "" {
				t.Fatalf("output prints more than one kb_ token:\n%s", out)
			}
			token = line
		}
	}
	if token == "" {
		t.Fatalf("output prints no kb_ token:\n%s", out)
	}
	if !strings.Contains(out, restartLine) {
		t.Errorf("output missing the restart line (D7):\n%s", out)
	}

	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Decoys) != 1 {
		t.Fatalf("decoys = %+v, want 1", cfg.Decoys)
	}
	d := cfg.Decoys[0]
	if d.Label != "old-env-file" {
		t.Errorf("label = %q, want old-env-file", d.Label)
	}
	if d.PhantomSHA256 != broker.HashPhantom(token) {
		t.Error("stored hash does not match the printed token")
	}
	if d.Created == "" {
		t.Error("created is empty")
	}
	raw := string(mustReadFile(t, p.config))
	if strings.Contains(raw, token) {
		t.Error("config.json contains the token itself")
	}
}

// TestDecoyCreateRefusesBadLabelsBeforeSaving is acceptance AC2: a bad or
// duplicate label fails before anything is written, leaving config.json
// byte-for-byte unchanged.
func TestDecoyCreateRefusesBadLabelsBeforeSaving(t *testing.T) {
	p := decoyTestConfig(t, "existing-label")
	t.Setenv("KEYBROKER_HOME", p.dir)
	before := mustReadFile(t, p.config)

	bad := map[string]string{
		"empty label":     "",
		"65-byte label":   strings.Repeat("x", 65),
		"control byte":    "old\x1benv",
		"leading space":   " old-env",
		"duplicate label": "existing-label",
	}
	for name, label := range bad {
		_, err := captureStdout(t, func() error { return cmdDecoy([]string{"create", "--label", label}) })
		if err == nil {
			t.Errorf("%s: expected rejection, got nil", name)
			continue
		}
		after := mustReadFile(t, p.config)
		if !bytes.Equal(after, before) {
			t.Errorf("%s: config.json changed after a rejected create", name)
		}
	}
}

// TestDecoyCreateRejectsExtraArguments checks the usage discipline: a
// stray positional argument is refused with the usage line, like
// parseVerifyAuditFlags, and nothing is saved.
func TestDecoyCreateRejectsExtraArguments(t *testing.T) {
	p := decoyTestConfig(t)
	t.Setenv("KEYBROKER_HOME", p.dir)
	before := mustReadFile(t, p.config)

	_, err := captureStdout(t, func() error { return cmdDecoy([]string{"create", "--label", "ok-label", "stray"}) })
	if err == nil {
		t.Fatal("expected rejection, got nil")
	}
	for _, want := range []string{"unexpected argument", "keybroker decoy create --label"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if after := mustReadFile(t, p.config); !bytes.Equal(after, before) {
		t.Error("config.json changed after a rejected create")
	}
}

// TestDecoyListAndRemove is acceptance AC3 and AC4: list shows labels and
// creation dates and never a hash, remove deletes only the named decoy, and
// an unknown label is an error that suggests `keybroker decoy list`.
func TestDecoyListAndRemove(t *testing.T) {
	p := decoyTestConfig(t, "old-env-file", "scratch-pad")
	t.Setenv("KEYBROKER_HOME", p.dir)

	out, err := captureStdout(t, func() error { return cmdDecoy([]string{"list"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"old-env-file", "scratch-pad", "2026-01-02T03:04:05Z"} {
		if !strings.Contains(out, want) {
			t.Errorf("list output missing %q:\n%s", want, out)
		}
	}
	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range cfg.Decoys {
		if strings.Contains(out, d.PhantomSHA256) {
			t.Errorf("list output contains the hash of %q", d.Label)
		}
	}

	out, err = captureStdout(t, func() error { return cmdDecoy([]string{"remove", "old-env-file"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, restartLine) {
		t.Errorf("remove output missing the restart line (D7):\n%s", out)
	}
	cfg, err = config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Decoys) != 1 || cfg.Decoys[0].Label != "scratch-pad" {
		t.Fatalf("after remove, decoys = %+v, want only scratch-pad", cfg.Decoys)
	}

	_, err = captureStdout(t, func() error { return cmdDecoy([]string{"remove", "no-such-label"}) })
	if err == nil {
		t.Fatal("expected an error for an unknown label")
	}
	if !strings.Contains(err.Error(), "keybroker decoy list") {
		t.Errorf("unknown-label error does not suggest decoy list: %q", err)
	}
}

// TestDecoyListEmpty is the empty case for AC3.
func TestDecoyListEmpty(t *testing.T) {
	p := decoyTestConfig(t)
	t.Setenv("KEYBROKER_HOME", p.dir)

	out, err := captureStdout(t, func() error { return cmdDecoy([]string{"list"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "No decoys yet") {
		t.Errorf("empty list output = %q, want the no-decoys line", out)
	}
}
