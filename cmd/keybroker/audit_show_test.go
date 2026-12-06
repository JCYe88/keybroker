package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"keybroker/internal/audit"
)

func showTestKey() []byte { return []byte(strings.Repeat("k", 32)) }

func newShowTestLog(t *testing.T, entries []audit.Entry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := audit.Open(path, showTestKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := l.Append(e); err != nil {
			l.Close()
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func firstVerifiedEntry(t *testing.T, path string) audit.Entry {
	t.Helper()
	var e audit.Entry
	if _, err := audit.Walk(path, showTestKey(), func(en audit.Entry) error {
		e = en
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAuditRowBrokerUpstreamRules(t *testing.T) {
	loc := time.UTC
	allow := audit.Entry{Seq: 1, Time: "2026-01-02T03:04:05Z", Service: "openai", Method: "POST",
		Path: "/v1/chat/completions", Decision: "allow", Status: 401}
	deny := audit.Entry{Seq: 2, Time: "2026-01-02T03:04:06Z", Service: "github", Method: "DELETE",
		Path: "/repos/x/y", Decision: "deny", Reason: "blocked by policy: DELETE /repos/x/y", Status: 403}
	noStatus := audit.Entry{Seq: 3, Time: "2026-01-02T03:04:07Z", Service: "github", Method: "GET",
		Path: "/rate_limit", Decision: "deny"}

	cells := func(e audit.Entry) []string { return strings.Split(auditRow(e, loc), "\t") }

	// Allow rows: the status is the upstream's answer.
	got := cells(allow)
	if got[7] != "-" || got[8] != "401" || got[9] != "-" {
		t.Errorf("allow row BROKER/UPSTREAM/REASON = %q/%q/%q, want -/401/-", got[7], got[8], got[9])
	}
	// Deny rows: keybroker returned the status itself, no upstream involved.
	got = cells(deny)
	if got[7] != "403" || got[8] != "-" || got[9] != "blocked by policy: DELETE /repos/x/y" {
		t.Errorf("deny row BROKER/UPSTREAM/REASON = %q/%q/%q, want 403/-/reason", got[7], got[8], got[9])
	}
	// Status 0 and empty reason both print "-".
	got = cells(noStatus)
	if got[7] != "-" || got[8] != "-" || got[9] != "-" {
		t.Errorf("deny row with status 0 = %q/%q/%q, want -/-/-", got[7], got[8], got[9])
	}
	// Only "allow" contacts the upstream. A future non-allow decision (KB-007
	// "decoy") is keybroker's own verdict, so its status prints under BROKER.
	decoy := audit.Entry{Seq: 4, Time: "2026-01-02T03:04:08Z", Service: "openai", Method: "GET",
		Path: "/v1/models", Decision: "decoy", Status: 401}
	got = cells(decoy)
	if got[7] != "401" || got[8] != "-" {
		t.Errorf("decoy row BROKER/UPSTREAM = %q/%q, want 401/-", got[7], got[8])
	}
}

// TestAuditRowUpstreamAndAllowRows pins how each decision prints: KB-006
// "upstream" rows show the upstream status under UPSTREAM, new "allow" rows
// (no status yet) show "-" in both status columns, and old pre-KB-006 logs
// keep their single allow row with the upstream status under UPSTREAM.
func TestAuditRowUpstreamAndAllowRows(t *testing.T) {
	loc := time.UTC
	upstream := audit.Entry{Seq: 1, Time: "2026-01-02T03:04:05Z", Service: "openai", Method: "GET",
		Path: "/v1/models", Decision: "upstream", Status: 200}
	allowNoStatus := audit.Entry{Seq: 2, Time: "2026-01-02T03:04:06Z", Service: "openai", Method: "GET",
		Path: "/v1/models", Decision: "allow"}
	allowOld := audit.Entry{Seq: 3, Time: "2026-01-02T03:04:07Z", Service: "openai", Method: "POST",
		Path: "/v1/chat/completions", Decision: "allow", Status: 401}
	upstreamFailed := audit.Entry{Seq: 4, Time: "2026-01-02T03:04:08Z", Service: "openai", Method: "GET",
		Path: "/v1/models", Decision: "upstream", Status: 502, Reason: "upstream request failed"}

	cells := func(e audit.Entry) []string { return strings.Split(auditRow(e, loc), "\t") }

	got := cells(upstream)
	if got[7] != "-" || got[8] != "200" || got[9] != "-" {
		t.Errorf("upstream row BROKER/UPSTREAM/REASON = %q/%q/%q, want -/200/-", got[7], got[8], got[9])
	}
	got = cells(allowNoStatus)
	if got[7] != "-" || got[8] != "-" || got[9] != "-" {
		t.Errorf("new allow row BROKER/UPSTREAM/REASON = %q/%q/%q, want -/-/-", got[7], got[8], got[9])
	}
	got = cells(allowOld)
	if got[7] != "-" || got[8] != "401" || got[9] != "-" {
		t.Errorf("old allow row BROKER/UPSTREAM/REASON = %q/%q/%q, want -/401/-", got[7], got[8], got[9])
	}
	got = cells(upstreamFailed)
	if got[7] != "-" || got[8] != "502" || got[9] != "upstream request failed" {
		t.Errorf("failed upstream row BROKER/UPSTREAM/REASON = %q/%q/%q, want -/502/upstream request failed", got[7], got[8], got[9])
	}
}

// TestShowAuditDecoyRow is the display check for KB-007: a decoy audit
// entry survives the Walk path and prints with its status under the BROKER
// column and "-" under UPSTREAM, because a decoy request is keybroker's
// own verdict and the upstream was never contacted.
func TestShowAuditDecoyRow(t *testing.T) {
	path := newShowTestLog(t, []audit.Entry{
		{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "decoy", Status: 401,
			Reason: `decoy token used (label "old-env-file"); unknown service or bad token`},
	})
	verified := firstVerifiedEntry(t, path)
	cells := strings.Split(auditRow(verified, time.UTC), "\t")
	if cells[6] != "decoy" {
		t.Errorf("DECISION cell = %q, want decoy", cells[6])
	}
	if cells[7] != "401" || cells[8] != "-" {
		t.Errorf("BROKER/UPSTREAM cells = %q/%q, want 401/-", cells[7], cells[8])
	}

	var buf bytes.Buffer
	if err := showAuditLog(&buf, path, showTestKey(), time.UTC); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"decoy", "401", "old-env-file"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestEscapeAuditFieldDoublesBackslashes(t *testing.T) {
	// A path carrying the literal text \x1b must print as \\x1b, so every
	// backslash in the output starts an escape and the literal text can
	// never be mistaken for a real ESC byte.
	if got, want := escapeAuditField(`literal \x1b text`), `literal \\x1b text`; got != want {
		t.Errorf("escapeAuditField(literal) = %q, want %q", got, want)
	}
	// A real ESC byte still prints as the single escape \x1b.
	if got, want := escapeAuditField("real \x1b text"), `real \x1b text`; got != want {
		t.Errorf("escapeAuditField(real ESC) = %q, want %q", got, want)
	}
}

func TestShowAuditTimeInConfiguredLocation(t *testing.T) {
	path := newShowTestLog(t, []audit.Entry{
		{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow", Status: 200},
	})
	stored := firstVerifiedEntry(t, path).Time
	stamp, err := time.Parse(time.RFC3339Nano, stored)
	if err != nil {
		t.Fatal(err)
	}
	la, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	for _, loc := range []*time.Location{
		time.FixedZone("KBTEST", 5*3600+1800),
		la,
	} {
		var buf bytes.Buffer
		if err := showAuditLog(&buf, path, showTestKey(), loc); err != nil {
			t.Fatal(err)
		}
		want := stamp.In(loc).Format("2006-01-02 15:04:05 MST")
		if !strings.Contains(buf.String(), want) {
			t.Errorf("output missing %q, got:\n%s", want, buf.String())
		}
	}
}

// TestShowAuditEscapesTerminalControlCharacters is the attack test: an
// agent-controlled path and reason carrying terminal escape sequences must
// come out escaped, never raw.
func TestShowAuditEscapesTerminalControlCharacters(t *testing.T) {
	nasty := "\x1b]52;c;ZXhhbXBsZQ==\a\t\n\r\u202e"
	path := newShowTestLog(t, []audit.Entry{
		{Service: "openai", Method: "GET", Path: "/v1/" + nasty, Decision: "allow", Status: 200, Reason: nasty},
	})
	var buf bytes.Buffer
	if err := showAuditLog(&buf, path, showTestKey(), time.UTC); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// No control byte survives except the row-ending newlines tabwriter writes.
	for i := 0; i < len(out); i++ {
		if out[i] < 0x20 && out[i] != '\n' {
			t.Fatalf("output has raw control byte 0x%02x at %d", out[i], i)
		}
	}
	if strings.Contains(out, "\u202e") {
		t.Error("output contains a raw U+202E override character")
	}
	for _, want := range []string{`\x1b`, `\a`, `\t`, `\n`, `\r`, `\u202e`} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing escaped form %s", want)
		}
	}
}

func TestEscapeAuditFieldInvalidUTF8(t *testing.T) {
	got := escapeAuditField("bad \xff\xfe path")
	if got != `bad \xff\xfe path` {
		t.Errorf("escapeAuditField = %q, want %q", got, `bad \xff\xfe path`)
	}
}

func TestTruncateEscapedShortCutsAt60Runes(t *testing.T) {
	long := escapeAuditField(strings.Repeat("a", 200))
	got := truncateEscaped(long, 60)
	if utf8.RuneCountInString(got) != 60 || !strings.HasSuffix(got, "…") {
		t.Errorf("truncated to %d runes %q, want 60 runes ending in …", utf8.RuneCountInString(got), got)
	}
	if got != strings.Repeat("a", 59)+"…" {
		t.Errorf("truncated = %q, want 59 a's and …", got)
	}
	// An escape straddling the cut is dropped whole, never split.
	withEscape := escapeAuditField(strings.Repeat("a", 58) + "\x1b" + strings.Repeat("b", 100))
	got = truncateEscaped(withEscape, 60)
	if got != strings.Repeat("a", 58)+"…" {
		t.Errorf("truncated = %q, want 58 a's and … with the split escape dropped", got)
	}
	// Complete escapes before the cut survive: "/" + 60 ESC bytes keeps the
	// 14 whole \x1b escapes that fit, not just "/…".
	manyEscapes := escapeAuditField("/" + strings.Repeat("\x1b", 60))
	got = truncateEscaped(manyEscapes, 60)
	if want := "/" + strings.Repeat(`\x1b`, 14) + "…"; got != want {
		t.Errorf("truncated = %q, want %q", got, want)
	}
	if utf8.RuneCountInString(got) > 60 || !strings.HasSuffix(got, "…") {
		t.Errorf("truncated = %q (%d runes), want at most 60 runes ending in …", got, utf8.RuneCountInString(got))
	}
	// An escape that ends exactly at the cut is kept.
	endsAtCut := escapeAuditField(strings.Repeat("a", 55) + "\x1b" + strings.Repeat("b", 100))
	got = truncateEscaped(endsAtCut, 60)
	if want := strings.Repeat("a", 55) + `\x1b` + "…"; got != want {
		t.Errorf("truncated = %q, want %q", got, want)
	}
	// Short strings are untouched.
	if truncateEscaped("/v1/models", 60) != "/v1/models" {
		t.Error("short path was modified")
	}
}

func TestShowAuditBrokenChainPrintsVerifiedRowsOnly(t *testing.T) {
	path := newShowTestLog(t, []audit.Entry{
		{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow", Status: 200},
		{Service: "openai", Method: "POST", Path: "/v1/chat/completions", Decision: "allow", Status: 200},
		{Service: "github", Method: "GET", Path: "/rate_limit", Decision: "allow", Status: 200},
	})
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	lines[2] = strings.Replace(lines[2], "GET", "DELETE", 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	err = showAuditLog(&buf, path, showTestKey(), time.UTC)
	if err == nil {
		t.Fatal("showAuditLog must fail on a tampered line")
	}
	out := buf.String()
	if !strings.Contains(err.Error(), "audit log FAILED after 2 good entries") {
		t.Errorf("error = %q, want the FAILED-after-2-good-entries message", err)
	}
	if strings.Count(out, "\n") != 3 { // header + 2 rows
		t.Errorf("output must hold header + 2 verified rows, got:\n%s", out)
	}
	if strings.Contains(out, "/rate_limit") || strings.Contains(out, "DELETE") {
		t.Errorf("tampered entry must not print, got:\n%s", out)
	}
	if strings.Contains(out, "Audit log OK") {
		t.Error("broken chain must not print the OK line")
	}
}

func TestShowAuditMissingLog(t *testing.T) {
	var buf bytes.Buffer
	if err := showAuditLog(&buf, filepath.Join(t.TempDir(), "absent.log"), showTestKey(), time.UTC); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "No audit log yet.\n" {
		t.Errorf("output = %q, want %q", buf.String(), "No audit log yet.\n")
	}
}

func TestShowAuditOKLine(t *testing.T) {
	path := newShowTestLog(t, []audit.Entry{
		{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow", Status: 200},
		{Service: "openai", Method: "POST", Path: "/v1/chat/completions", Decision: "allow", Status: 401},
	})
	var buf bytes.Buffer
	if err := showAuditLog(&buf, path, showTestKey(), time.UTC); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	firstLine, _, _ := strings.Cut(out, "\n")
	if want := "SEQ  TIME" + strings.Repeat(" ", 21) + "SERVICE  AGENT  METHOD  PATH" +
		strings.Repeat(" ", 18) + "DECISION  BROKER  UPSTREAM  REASON  COST"; firstLine != want {
		t.Errorf("header = %q, want %q", firstLine, want)
	}
	if !strings.Contains(out, "Audit log OK: 2 entries, chain intact.\n") {
		t.Errorf("output missing OK line, got:\n%s", out)
	}
}

func TestParseVerifyAuditFlags(t *testing.T) {
	show, err := parseVerifyAuditFlags(nil)
	if err != nil || show {
		t.Errorf("no args: show=%v err=%v, want false nil", show, err)
	}
	show, err = parseVerifyAuditFlags([]string{"--show"})
	if err != nil || !show {
		t.Errorf("--show: show=%v err=%v, want true nil", show, err)
	}
	_, err = parseVerifyAuditFlags([]string{"extra"})
	if err == nil || !strings.Contains(err.Error(), "unexpected argument") || !strings.Contains(err.Error(), "keybroker verify-audit [--show]") {
		t.Errorf("positional arg error = %v, want it to name the problem and show the usage", err)
	}
	_, err = parseVerifyAuditFlags([]string{"--json"})
	if err == nil || !strings.Contains(err.Error(), "flag provided but not defined") || !strings.Contains(err.Error(), "keybroker verify-audit [--show]") {
		t.Errorf("unknown flag error = %v, want it to name the problem and show the usage", err)
	}
}

// TestAuditRowCostColumn pins the KB-010 COST column: an entry carrying
// cost_micro_usd prints dollars with 6 decimals; every other entry prints
// "-". The cost is integer arithmetic, never a float.
func TestAuditRowCostColumn(t *testing.T) {
	loc := time.UTC
	withCost := audit.Entry{Seq: 1, Time: "2026-01-02T03:04:05Z", Service: "openai", Method: "POST",
		Path: "/v1/chat/completions", Decision: "upstream", Status: 200, CostMicroUSD: 2573}
	wholeDollar := audit.Entry{Seq: 2, Time: "2026-01-02T03:04:06Z", Service: "openai", Method: "POST",
		Path: "/v1/chat/completions", Decision: "upstream", Status: 200, CostMicroUSD: 5_000_000}
	noCost := audit.Entry{Seq: 3, Time: "2026-01-02T03:04:07Z", Service: "openai", Method: "GET",
		Path: "/v1/models", Decision: "upstream", Status: 200}

	cells := func(e audit.Entry) []string { return strings.Split(auditRow(e, loc), "\t") }
	if got := cells(withCost)[10]; got != "$0.002573" {
		t.Errorf("COST cell = %q, want $0.002573", got)
	}
	if got := cells(wholeDollar)[10]; got != "$5.000000" {
		t.Errorf("COST cell = %q, want $5.000000", got)
	}
	if got := cells(noCost)[10]; got != "-" {
		t.Errorf("COST cell = %q, want -", got)
	}

	// Through the table: the header carries COST and the row prints the value.
	path := newShowTestLog(t, []audit.Entry{withCost})
	var buf bytes.Buffer
	if err := showAuditLog(&buf, path, showTestKey(), time.UTC); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "COST") || !strings.Contains(out, "$0.002573") {
		t.Errorf("output missing the COST column or value:\n%s", out)
	}
}
