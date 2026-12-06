package broker

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"keybroker/internal/audit"
	"keybroker/internal/config"
)

// addAgent registers a named agent token on the harness service and returns
// its token, so a test can present it. The config is revalidated so a rule
// violation fails the test at setup, not inside ServeHTTP.
func (h *harness) addAgent(name string, capN int) string {
	return h.addAgentSpend(name, capN, "")
}

// addAgentSpend registers a named agent token with an optional spend cap
// (KB-010) and returns its token. The service must already carry a cost
// format and prices for the config to validate.
func (h *harness) addAgentSpend(name string, capN int, spendCapUSD string) string {
	t := h.t
	t.Helper()
	token, hash, err := NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	svc := h.cfg.Services["openai"]
	svc.Agents = append(svc.Agents, config.AgentToken{
		Name:             name,
		PhantomSHA256:    hash,
		DailyRequestCap:  capN,
		DailySpendCapUSD: spendCapUSD,
		Created:          "2026-01-02T03:04:05Z",
	})
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return token
}

// revokeAgent marks one of the service's agent tokens revoked.
func (h *harness) revokeAgent(name string) {
	h.t.Helper()
	svc := h.cfg.Services["openai"]
	for i := range svc.Agents {
		if svc.Agents[i].Name == name {
			svc.Agents[i].Revoked = "2026-01-03T04:05:06Z"
			return
		}
	}
	h.t.Fatalf("no agent %q to revoke", name)
}

// auditEntries walks the harness audit log and returns every entry.
func (h *harness) auditEntries(t *testing.T) []audit.Entry {
	t.Helper()
	var got []audit.Entry
	if _, err := audit.Walk(h.audit, h.auditKey, func(e audit.Entry) error {
		got = append(got, e)
		return nil
	}); err != nil {
		t.Fatalf("audit walk: %v", err)
	}
	return got
}

// TestMatchToken covers the token lookup: the default token returns
// "default", agent tokens return their name, revoked tokens return the
// name with the revoked flag, and unknown, empty and cross-service tokens
// return no match.
func TestMatchToken(t *testing.T) {
	h := newHarness(t, nil, nil)
	svc := h.cfg.Services["openai"]
	agentTok := h.addAgent("pi", 0)
	revokedTok := h.addAgent("codex", 0)
	h.revokeAgent("codex")

	other := &config.Service{Name: "github", PhantomSHA256: strings.Repeat("b", 64)}
	otherTok := "kb_EXAMPLE-other-service-token"
	other.Agents = append(other.Agents, config.AgentToken{
		Name:          "pi",
		PhantomSHA256: strings.Repeat("c", 64),
		Created:       "2026-01-02T03:04:05Z",
	})

	cases := []struct {
		name        string
		tok         string
		svc         *config.Service
		wantAgent   string
		wantRevoked bool
		wantMatched bool
	}{
		{name: "default token", tok: h.phantom, svc: svc, wantAgent: "default", wantMatched: true},
		{name: "agent token", tok: agentTok, svc: svc, wantAgent: "pi", wantMatched: true},
		{name: "revoked agent token", tok: revokedTok, svc: svc, wantAgent: "codex", wantRevoked: true, wantMatched: true},
		{name: "unknown token", tok: "kb_EXAMPLE-unknown", svc: svc},
		{name: "empty token", tok: "", svc: svc},
		{name: "another service's token", tok: otherTok, svc: svc},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agent, revoked, matched := MatchToken(tc.tok, tc.svc)
			if matched != tc.wantMatched || agent != tc.wantAgent || revoked != tc.wantRevoked {
				t.Errorf("MatchToken = (%q, %v, %v), want (%q, %v, %v)", agent, revoked, matched, tc.wantAgent, tc.wantRevoked, tc.wantMatched)
			}
		})
	}

	// A revoked default token: the service revoked timestamp flips the flag.
	svc.Revoked = "2026-01-03T04:05:06Z"
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	agent, revoked, matched := MatchToken(h.phantom, svc)
	if !matched || agent != "default" || !revoked {
		t.Errorf("revoked default: MatchToken = (%q, %v, %v), want (default, true, true)", agent, revoked, matched)
	}
}

// TestAgentTokenForwarded proves an agent token is allowed exactly like the
// original token: same policy, upstream and real key, and the allow and
// upstream audit entries name the agent.
func TestAgentTokenForwarded(t *testing.T) {
	h := newHarness(t, nil, nil)
	tok := h.addAgent("pi", 0)
	rec := h.do("POST", "/s/openai/v1/chat/completions", map[string]string{"Authorization": "Bearer " + tok})
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if h.hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", h.hits.Load())
	}
	if got := h.lastAuth.Load(); got != "Bearer "+realKey {
		t.Fatalf("upstream got auth %q", got)
	}
	entries := h.auditEntries(t)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2 (allow + upstream)", len(entries))
	}
	for i, e := range entries {
		if e.Agent != "pi" {
			t.Errorf("entry %d agent = %q, want pi", i+1, e.Agent)
		}
	}
}

// TestAgentTokenWrongService is the attack test for D9: an agent token of
// one service presented to another must answer exactly what a random
// unknown kb_ token answers, and must never reach the upstream.
func TestAgentTokenWrongService(t *testing.T) {
	h := newHarness(t, nil, nil)
	agentTok := h.addAgent("pi", 0)
	randomTok, _, err := NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	// "pi" is an agent of openai; present it to github.
	h.cfg.Services["github"] = &config.Service{
		Name:            "github",
		Upstream:        h.upstream.URL,
		AuthHeader:      "Authorization",
		AuthFormat:      "Bearer {secret}",
		PhantomSHA256:   strings.Repeat("b", 64),
		Allow:           []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/"}},
		DailyRequestCap: 100,
	}
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	h.b = New(h.cfg, map[string]string{"openai": realKey, "github": realKey}, mustAudit(t, h), h.b.UsageNow(), h.upstream.Client().Transport)

	agentRec := h.do("GET", "/s/github/v1/models", map[string]string{"Authorization": "Bearer " + agentTok})
	unkRec := h.do("GET", "/s/github/v1/models", map[string]string{"Authorization": "Bearer " + randomTok})
	if agentRec.Code != http.StatusUnauthorized || agentRec.Body.String() != unkRec.Body.String() {
		t.Errorf("agent token on github answered %d %s, unknown token answered %d %s; must be identical",
			agentRec.Code, agentRec.Body, unkRec.Code, unkRec.Body)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
}

// mustAudit opens a fresh audit log for rebuilding a broker mid-test.
func mustAudit(t *testing.T, h *harness) *audit.Log {
	t.Helper()
	l, err := audit.Open(h.audit, h.auditKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// TestRevokedTokenDenied is the attack test for revocation: a revoked
// agent token and a revoked default token each answer exactly what a
// random unknown kb_ token answers, never reach the upstream, never charge
// usage, and are audited as deny with the D5 reason. Another agent of the
// same service still gets through.
func TestRevokedTokenDenied(t *testing.T) {
	h := newHarness(t, nil, nil)
	revokedTok := h.addAgent("pi", 0)
	h.revokeAgent("pi")
	workerTok := h.addAgent("codex", 0)
	origTok := h.phantom
	svc := h.cfg.Services["openai"]
	svc.Revoked = "2026-01-03T04:05:06Z"
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	randomTok, _, err := NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	before := h.b.UsageNow().Today("openai", time.Now())

	for _, tc := range []struct{ name, tok, reason, agent string }{
		{"revoked agent", revokedTok, `revoked token (agent "pi")`, "pi"},
		{"revoked default", origTok, `revoked token (agent "default")`, "default"},
	} {
		rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + tc.tok})
		unk := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + randomTok})
		if rec.Code != unk.Code || rec.Body.String() != unk.Body.String() {
			t.Errorf("%s answered %d %s, unknown token answered %d %s; must be identical",
				tc.name, rec.Code, rec.Body, unk.Code, unk.Body)
		}
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	if after := h.b.UsageNow().Today("openai", time.Now()); after != before {
		t.Errorf("usage counter moved from %d to %d, revoked requests must not charge the cap", before, after)
	}

	entries := h.auditEntries(t)
	denies := map[string]audit.Entry{}
	for _, e := range entries {
		if e.Decision == "deny" && strings.HasPrefix(e.Reason, "revoked token") {
			denies[e.Reason] = e
		}
	}
	for _, want := range []string{`revoked token (agent "pi")`, `revoked token (agent "default")`} {
		e, ok := denies[want]
		if !ok {
			t.Errorf("no deny entry with reason %q", want)
			continue
		}
		if e.Status != http.StatusUnauthorized {
			t.Errorf("reason %q: status = %d, want 401", want, e.Status)
		}
	}

	// The surviving agent still gets through with its name in the log.
	rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + workerTok})
	if rec.Code != 200 {
		t.Fatalf("worker agent: status %d body %s, want 200", rec.Code, rec.Body)
	}
	found := false
	for _, e := range h.auditEntries(t) {
		if e.Agent == "codex" && e.Decision == "allow" {
			found = true
		}
	}
	if !found {
		t.Error("no allow entry naming the surviving agent codex")
	}
}

// TestAgentCap proves D3: the agent cap refuses with its own 429 message,
// and the service count only moves for requests that passed both caps.
func TestAgentCap(t *testing.T) {
	h := newHarness(t, func(s *config.Service) { s.DailyRequestCap = 5 }, nil)
	tok := h.addAgent("pi", 2)
	hdr := map[string]string{"Authorization": "Bearer " + tok}
	for i := 0; i < 2; i++ {
		if rec := h.do("GET", "/s/openai/v1/models", hdr); rec.Code != 200 {
			t.Fatalf("request %d: got %d", i+1, rec.Code)
		}
	}
	rec := h.do("GET", "/s/openai/v1/models", hdr)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd request: want 429, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "daily request cap reached for this agent") {
		t.Errorf("body = %s, want the agent cap message", rec.Body)
	}
	if got := h.b.UsageNow().Today("openai", time.Now()); got != 2 {
		t.Errorf("service count = %d, want 2", got)
	}
	if got := h.b.UsageNow().TodayAgent("openai", "pi", time.Now()); got != 2 {
		t.Errorf("agent count = %d, want 2", got)
	}
	if h.hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want 2", h.hits.Load())
	}
}

// TestServiceCapCoversAgents proves D3: the service cap counts every
// token of the service, so two agents with no agent cap together hit the
// service cap.
func TestServiceCapCoversAgents(t *testing.T) {
	h := newHarness(t, func(s *config.Service) { s.DailyRequestCap = 3 }, nil)
	tokA := h.addAgent("pi", 0)
	tokB := h.addAgent("codex", 0)
	toks := []string{tokA, tokB, tokA, tokB}
	for i, tok := range toks[:3] {
		if rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + tok}); rec.Code != 200 {
			t.Fatalf("request %d: got %d", i+1, rec.Code)
		}
	}
	rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + toks[3]})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th request across both agents: want 429, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "daily request cap reached for this service") {
		t.Errorf("body = %s, want the service cap message", rec.Body)
	}
	if h.hits.Load() != 3 {
		t.Fatalf("upstream hits = %d, want 3", h.hits.Load())
	}
}

// TestUsageFileWithoutAgentKeys proves a usage.json written before KB-008
// loads and keeps its counts.
func TestUsageFileWithoutAgentKeys(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/usage.json"
	old := `{"day":"` + time.Now().Format("2006-01-02") + `","counts":{"openai":2}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := LoadUsage(path, time.Local)
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Today("openai", time.Now()); got != 2 {
		t.Errorf("Today = %d, want 2", got)
	}
	if got := u.TodayAgent("openai", "pi", time.Now()); got != 0 {
		t.Errorf("TodayAgent = %d, want 0", got)
	}
}

// TestDecoyWithAgentToken: a valid agent token in Authorization plus a
// decoy in X-Api-Key is audited as a decoy, never reaches the upstream,
// and charges no usage.
func TestDecoyWithAgentToken(t *testing.T) {
	h := newHarness(t, nil, nil)
	tok := h.addAgent("pi", 0)
	decoy := h.addDecoy("old-env-file")
	before := h.b.UsageNow().Today("openai", time.Now())

	rec := h.do("GET", "/s/openai/v1/models", map[string]string{
		"Authorization": "Bearer " + tok,
		"X-Api-Key":     decoy,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d body %s, want 401", rec.Code, rec.Body)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	if after := h.b.UsageNow().Today("openai", time.Now()); after != before {
		t.Errorf("usage counter moved from %d to %d, a decoy request must not charge the cap", before, after)
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 || entries[0].Decision != "decoy" {
		t.Fatalf("entries = %+v, want exactly one decoy entry", entries)
	}
	// The decoy check runs after the token match, so the entry names the
	// agent whose valid token came with the decoy.
	if entries[0].Agent != "pi" {
		t.Errorf("decoy entry agent = %q, want pi (the valid token's agent)", entries[0].Agent)
	}

	// A decoy on its own fails the token match: the entry is a plain deny
	// with no agent key.
	h2 := newHarness(t, nil, nil)
	lonelyDecoy := h2.addDecoy("old-env-file")
	rec2 := h2.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + lonelyDecoy})
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("lone decoy: status %d body %s, want 401", rec2.Code, rec2.Body)
	}
	if h2.hits.Load() != 0 {
		t.Fatalf("lone decoy: upstream hits = %d, want 0", h2.hits.Load())
	}
	entries2 := h2.auditEntries(t)
	if len(entries2) != 1 || entries2[0].Decision != "decoy" {
		t.Fatalf("lone decoy entries = %+v, want exactly one decoy entry", entries2)
	}
	if entries2[0].Agent != "" {
		t.Errorf("lone decoy entry agent = %q, want empty", entries2[0].Agent)
	}
	if raw := readAuditFile(t, h2.audit); strings.Contains(raw, `"agent"`) {
		t.Errorf("lone decoy line carries an agent key: %s", raw)
	}
}

// TestAuditAgentOnlyAfterMatch proves D4: entries written before a token
// matched carry no agent field, entries written after it name the agent.
func TestAuditAgentOnlyAfterMatch(t *testing.T) {
	h := newHarness(t, nil, nil)
	tok := h.addAgent("pi", 0)

	// Bad Host: denied before the token match.
	req := httptest.NewRequest("GET", "/s/openai/v1/models", nil)
	req.Host = "evil.example.com:8787"
	req.Header.Set("Authorization", "Bearer "+tok)
	h.b.ServeHTTP(httptest.NewRecorder(), req)
	// Unknown token: denied at the token match itself.
	h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer kb_EXAMPLE-unknown"})
	// Policy deny with an agent token: the token matched, so the entry names it.
	h.do("DELETE", "/s/openai/v1/files/x", map[string]string{"Authorization": "Bearer " + tok})

	entries := h.auditEntries(t)
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(entries))
	}
	if entries[0].Agent != "" {
		t.Errorf("bad-Host entry agent = %q, want empty", entries[0].Agent)
	}
	if entries[1].Agent != "" {
		t.Errorf("unknown-token entry agent = %q, want empty", entries[1].Agent)
	}
	if entries[2].Agent != "pi" || entries[2].Decision != "deny" {
		t.Errorf("policy-deny entry = %+v, want deny with agent pi", entries[2])
	}
	// The raw lines prove the wire shape: no "agent" key at all on the
	// early denials.
	raw := readAuditFile(t, h.audit)
	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	if strings.Contains(lines[0], `"agent"`) {
		t.Errorf("bad-Host line carries an agent key: %s", lines[0])
	}
	if strings.Contains(lines[1], `"agent"`) {
		t.Errorf("unknown-token line carries an agent key: %s", lines[1])
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["agent"] != "pi" {
		t.Errorf("policy-deny line agent = %v, want pi", parsed["agent"])
	}
}

func readAuditFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
