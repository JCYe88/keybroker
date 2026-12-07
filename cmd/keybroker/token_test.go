package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"keybroker/internal/audit"
	"keybroker/internal/broker"
	"keybroker/internal/config"
	"keybroker/internal/vault"
)

// tokenTestConfig writes config.json with one service and returns the
// paths. The vault exists but stays locked: token add needs its passphrase
// prompt, token revoke never touches it (D6).
func tokenTestConfig(t *testing.T) paths {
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
	if _, err := vault.Create(p.vault, "test-passphrase-12", 100_000); err != nil {
		t.Fatal(err)
	}
	cfg := config.New()
	_, hash, err := broker.NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Services["openai"] = &config.Service{
		Name:            "openai",
		Upstream:        "https://api.openai.com",
		AuthHeader:      "Authorization",
		AuthFormat:      "Bearer {secret}",
		PhantomSHA256:   hash,
		Allow:           []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/v1/"}},
		DailyRequestCap: 100,
		EnvVar:          "OPENAI_API_KEY",
		BaseURLEnv:      "OPENAI_BASE_URL",
	}
	if err := cfg.Save(p.config); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestTokenAddRefusals is acceptance AC1: unknown service, bad name, a
// used name (including a revoked one), "default" and a negative cap each
// fail with config.json byte-unchanged.
func TestTokenAddRefusals(t *testing.T) {
	p := tokenTestConfig(t)
	t.Setenv("KEYBROKER_HOME", p.dir)

	// Seed a used name and a revoked name directly in the config.
	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Services["openai"].Agents = []config.AgentToken{
		{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"},
		{Name: "old", PhantomSHA256: strings.Repeat("c", 64), Created: "2026-01-02T03:04:05Z", Revoked: "2026-01-03T04:05:06Z"},
	}
	if err := cfg.Save(p.config); err != nil {
		t.Fatal(err)
	}
	afterSeed := mustReadFile(t, p.config)

	cases := []struct {
		name string
		args []string
	}{
		{"unknown service", []string{"add", "nope", "--agent", "pi"}},
		{"bad name", []string{"add", "openai", "--agent", "Pi!"}},
		{"used name", []string{"add", "openai", "--agent", "pi"}},
		{"revoked name", []string{"add", "openai", "--agent", "old"}},
		{"default is reserved", []string{"add", "openai", "--agent", "default"}},
		{"negative cap", []string{"add", "openai", "--agent", "fresh", "--cap", "-1"}},
		{"flag after positional still parses", []string{"add", "openai", "--agent", "fresh", "--cap", "not-a-number"}},
		{"extra positional refused", []string{"add", "openai", "codex", "--agent", "fresh"}},
		{"leading flag refused (service comes first)", []string{"add", "--agent", "pi", "openai"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := cmdToken(tc.args)
			if err == nil {
				t.Fatal("expected rejection, got nil")
			}
			// Refusals happen before the passphrase prompt, so stdin was
			// never read: the error is a validation error, not an input one.
			if strings.Contains(err.Error(), "read input") {
				t.Fatalf("command reached the passphrase prompt: %v", err)
			}
			if got := mustReadFile(t, p.config); string(got) != string(afterSeed) {
				t.Error("config.json changed after a rejected token add")
			}
		})
	}
}

// TestTokenAddSavesHashOnly is acceptance AC1: minting an agent token
// prints it once (via printAgentToken) with the env and base URL lines and
// the restart line, and config.json gains the agent with a 64-hex hash and
// no "kb_" text. It calls mintAgentToken directly (like storeService), so
// it needs no vault passphrase prompt.
func TestTokenAddSavesHashOnly(t *testing.T) {
	p := tokenTestConfig(t)
	t.Setenv("KEYBROKER_HOME", p.dir)

	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	svc := cfg.Services["openai"]
	token, err := mintAgentToken(cfg, p.config, "openai", "pi", 5, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	// printAgentToken writes the one-time token display; capture it.
	var out strings.Builder
	printAgentToken(&out, cfg, svc, "pi", token)
	printed := out.String()
	found := ""
	for _, line := range strings.Split(printed, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "OPENAI_API_KEY=kb_") {
			if found != "" {
				t.Fatalf("printAgentToken prints more than one token:\n%s", printed)
			}
			found = strings.TrimPrefix(line, "OPENAI_API_KEY=")
		}
	}
	if found == "" {
		t.Fatalf("printAgentToken prints no token:\n%s", printed)
	}
	for _, want := range []string{"OPENAI_BASE_URL="} {
		if !strings.Contains(printed, want) {
			t.Errorf("printAgentToken output missing %q:\n%s", want, printed)
		}
	}

	cfg, err = config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	svc = cfg.Services["openai"]
	if len(svc.Agents) != 1 {
		t.Fatalf("agents = %+v, want 1", svc.Agents)
	}
	a := svc.Agents[0]
	if a.Name != "pi" || a.DailyRequestCap != 5 {
		t.Errorf("agent = %+v, want pi with cap 5", a)
	}
	if len(a.PhantomSHA256) != 64 || a.PhantomSHA256 != broker.HashPhantom(token) {
		t.Error("stored hash is not the hash of the printed token")
	}
	if !sha256HexRE.MatchString(a.PhantomSHA256) {
		t.Errorf("stored hash %q is not 64 lowercase hex characters", a.PhantomSHA256)
	}
	if _, err := time.Parse(time.RFC3339, a.Created); err != nil {
		t.Errorf("created %q is not RFC 3339: %v", a.Created, err)
	}
	raw := string(mustReadFile(t, p.config))
	if strings.Contains(raw, "kb_") {
		t.Error("config.json contains kb_ text; only the hash may be stored")
	}
	if strings.Contains(raw, token) {
		t.Error("config.json contains the token itself")
	}
}

// TestTokenRevoke is acceptance AC2: revoke sets revoked without a
// passphrase, prints the restart line, fails for unknown service, unknown
// agent or a second revoke, and --agent default revokes the original
// token.
func TestTokenRevoke(t *testing.T) {
	p := tokenTestConfig(t)
	t.Setenv("KEYBROKER_HOME", p.dir)

	// Seed an agent token.
	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Services["openai"].Agents = []config.AgentToken{
		{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"},
	}
	if err := cfg.Save(p.config); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, func() error { return cmdToken([]string{"revoke", "openai", "--agent", "pi"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, restartLine) {
		t.Errorf("output missing the restart line:\n%s", out)
	}
	if !strings.Contains(out, "pi") {
		t.Errorf("output does not name the revoked agent:\n%s", out)
	}
	cfg, err = config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Services["openai"].Agents[0].Revoked == "" {
		t.Error("agent revoked timestamp is empty")
	}
	if _, err := time.Parse(time.RFC3339, cfg.Services["openai"].Agents[0].Revoked); err != nil {
		t.Errorf("revoked %q is not RFC 3339: %v", cfg.Services["openai"].Agents[0].Revoked, err)
	}

	// A second revoke fails.
	if _, err := captureStdout(t, func() error { return cmdToken([]string{"revoke", "openai", "--agent", "pi"}) }); err == nil {
		t.Error("second revoke: expected an error")
	}
	// Unknown agent fails.
	if _, err := captureStdout(t, func() error { return cmdToken([]string{"revoke", "openai", "--agent", "nobody"}) }); err == nil {
		t.Error("unknown agent: expected an error")
	}
	// Unknown service fails.
	if _, err := captureStdout(t, func() error { return cmdToken([]string{"revoke", "nope", "--agent", "pi"}) }); err == nil {
		t.Error("unknown service: expected an error")
	}

	// --agent default revokes the original token.
	out, err = captureStdout(t, func() error { return cmdToken([]string{"revoke", "openai", "--agent", "default"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, restartLine) {
		t.Errorf("default revoke output missing the restart line:\n%s", out)
	}
	cfg, err = config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Services["openai"].Revoked == "" {
		t.Error("default token revoked timestamp is empty")
	}
	if _, err := captureStdout(t, func() error { return cmdToken([]string{"revoke", "openai", "--agent", "default"}) }); err == nil {
		t.Error("second default revoke: expected an error")
	}
}

// TestListPerAgent is acceptance AC8: a service with agents prints one
// line per token with today's count, its cap or "service cap only", and
// revoked dates; a service without agents prints exactly as before.
func TestListPerAgent(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYBROKER_HOME", dir)
	p := paths{
		dir:    dir,
		config: filepath.Join(dir, "config.json"),
		vault:  filepath.Join(dir, "vault.json"),
		audit:  filepath.Join(dir, "audit.log"),
		usage:  filepath.Join(dir, "usage.json"),
	}
	now := time.Now()
	cfg := config.New()
	cfg.Timezone = ""
	// The fixture's day key must be built in the same zone the code under
	// test uses. cfg.Location() returns time.Local for the empty timezone;
	// anything else makes the fixture land on the wrong day whenever the
	// local date differs from the UTC date.
	loc, err := cfg.Location()
	if err != nil {
		t.Fatal(err)
	}
	_, openaiHash, err := broker.NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	_, ghHash, err := broker.NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Services["openai"] = &config.Service{
		Name:            "openai",
		Upstream:        "https://api.openai.com",
		AuthHeader:      "Authorization",
		AuthFormat:      "Bearer {secret}",
		PhantomSHA256:   openaiHash,
		Allow:           []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/v1/"}},
		DailyRequestCap: 100,
		Agents: []config.AgentToken{
			{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), DailyRequestCap: 2, Created: "2026-01-02T03:04:05Z"},
			{Name: "codex", PhantomSHA256: strings.Repeat("c", 64), Created: "2026-01-02T03:04:05Z"},
			{Name: "old", PhantomSHA256: strings.Repeat("d", 64), Created: "2026-01-02T03:04:05Z", Revoked: "2026-01-03T04:05:06Z"},
		},
	}
	cfg.Services["github"] = &config.Service{
		Name:            "github",
		Upstream:        "https://api.github.com",
		AuthHeader:      "Authorization",
		AuthFormat:      "Bearer {secret}",
		PhantomSHA256:   ghHash,
		Allow:           []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/"}},
		DailyRequestCap: 50,
	}
	if err := cfg.Save(p.config); err != nil {
		t.Fatal(err)
	}
	// usage.json with today's counts, written in the computer's zone (the
	// config leaves timezone empty).
	usage := `{"day":"` + now.In(loc).Format("2006-01-02") + `","counts":{"openai":3,"openai/pi":2,"openai/codex":1,"openai/old":4,"github":0}}`
	if err := os.WriteFile(p.usage, []byte(usage), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, cmdList)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"pi", "2 today, 2/day",
		"codex", "1 today, service cap only",
		"old", "4 today", "revoked 2026-01-03",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	// A service with agents always prints the default token line first, at
	// the service cap, before the named agents.
	if !strings.Contains(out, "default\t3 today, service cap only\n") {
		t.Errorf("output missing the default token line:\n%s", out)
	}
	defaultIdx := strings.Index(out, "default\t")
	piIdx := strings.Index(out, "pi\t")
	if defaultIdx < 0 || piIdx < 0 || defaultIdx > piIdx {
		t.Errorf("the default token line does not print before the named agents:\n%s", out)
	}
	// The service without agents prints no token lines: exactly the usage
	// line it printed before KB-008.
	if !strings.Contains(out, "github\n  upstream: https://api.github.com (key pinned to this host)\n  local:    http://127.0.0.1:8787/s/github\n  usage:    0 today, 50/day\n") {
		t.Errorf("github section changed or carries per-agent lines:\n%s", out)
	}
}

// sha256HexRE matches a stored token hash: exactly 64 lowercase hex chars.
var sha256HexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TestAuditShowAgentColumn is acceptance AC9: the AGENT column prints the
// agent name, and an entry with no agent (written before KB-008 or before
// the token matched) prints "-".
func TestAuditShowAgentColumn(t *testing.T) {
	path := newShowTestLog(t, []audit.Entry{
		{Service: "openai", Agent: "pi", Method: "GET", Path: "/v1/models", Decision: "allow"},
		{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "deny", Reason: "unknown service or bad token", Status: 401},
	})
	var w strings.Builder
	if err := showAuditLog(&w, path, showTestKey(), time.UTC); err != nil {
		t.Fatal(err)
	}
	out := w.String()
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if !strings.Contains(lines[0], "AGENT") {
		t.Fatalf("header has no AGENT column:\n%s", out)
	}
	// AGENT sits right after SERVICE in the header.
	headerCells := strings.Fields(lines[0])
	found := -1
	for i, c := range headerCells {
		if c == "AGENT" {
			found = i
		}
	}
	if found < 0 || headerCells[found-1] != "SERVICE" {
		t.Errorf("AGENT is not the column after SERVICE:\n%s", lines[0])
	}
	// The agent entry prints its name; the old entry prints "-" in the
	// AGENT cell (checked positionally through auditRow below and visually
	// here: the deny row holds "-" between the service and the method).
	if !strings.Contains(lines[1], "pi") {
		t.Errorf("agent row missing the agent name:\n%s", lines[1])
	}
	oldCells := strings.Split(auditRow(audit.Entry{Seq: 2, Time: "2026-01-02T03:04:06Z", Service: "openai", Method: "GET",
		Path: "/v1/models", Decision: "deny", Status: 401}, time.UTC), "\t")
	if oldCells[3] != "-" {
		t.Errorf("old entry AGENT cell = %q, want -", oldCells[3])
	}
	newCells := strings.Split(auditRow(audit.Entry{Seq: 1, Time: "2026-01-02T03:04:05Z", Service: "openai", Agent: "pi", Method: "GET",
		Path: "/v1/models", Decision: "allow"}, time.UTC), "\t")
	if newCells[3] != "pi" {
		t.Errorf("agent entry AGENT cell = %q, want pi", newCells[3])
	}
}
