package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"keybroker/internal/broker"
	"keybroker/internal/config"
	"keybroker/internal/fsutil"
)

// fixedPST is a fixed zone for tests: never time.Local, never the real clock.
var fixedPST = time.FixedZone("PST", -8*3600)

func capsConfig(capN int) *config.Config {
	c := config.New()
	c.Services["openai"] = &config.Service{Name: "openai", DailyRequestCap: capN}
	return c
}

// resetTime computes the next local midnight the way cmdList does, through
// broker.Usage.ResetsAt.
func resetTime(t *testing.T, loc *time.Location, now time.Time) time.Time {
	t.Helper()
	u, err := broker.LoadUsage(filepath.Join(t.TempDir(), "usage.json"), loc)
	if err != nil {
		t.Fatal(err)
	}
	return u.ResetsAt(now)
}

// TestCapsResetLineNamedZone checks the D5 line when config.timezone is set.
func TestCapsResetLineNamedZone(t *testing.T) {
	la, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-12-06 17:48 PST; next local midnight is 6h 12m away.
	now := time.Date(2026, 12, 6, 17, 48, 0, 0, la)
	c := capsConfig(2)
	c.Timezone = "America/Los_Angeles"
	got := capsResetLine(c, now, resetTime(t, la, now))
	want := "Daily caps reset at 00:00 America/Los_Angeles (in 6h 12m)."
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestCapsResetLineEmptyTimezone checks the D5 line for the computer's zone:
// the line names the zone abbreviation, not the IANA name.
func TestCapsResetLineEmptyTimezone(t *testing.T) {
	now := time.Date(2026, 12, 6, 17, 48, 0, 0, fixedPST)
	c := capsConfig(2) // Timezone empty
	got := capsResetLine(c, now, resetTime(t, fixedPST, now))
	want := "Daily caps reset at 00:00 this computer's time (PST, in 6h 12m)."
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestCapsResetLineNoCap proves nothing prints when no service has a cap.
func TestCapsResetLineNoCap(t *testing.T) {
	now := time.Date(2026, 12, 6, 9, 48, 0, 0, fixedPST)
	reset := resetTime(t, fixedPST, now)
	if got := capsResetLine(capsConfig(0), now, reset); got != "" {
		t.Errorf("no-cap config: got %q, want empty", got)
	}
	c := config.New() // no services at all
	if got := capsResetLine(c, now, reset); got != "" {
		t.Errorf("no-services config: got %q, want empty", got)
	}
}

// TestLoadRejectsBadTimezone proves a bad timezone stops config.Load (and
// therefore cmdRun and cmdList) the same way other config errors do.
func TestLoadRejectsBadTimezone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := config.New()
	c.Timezone = "UTC"
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	// Swap in a bad zone after a valid save: Load must refuse the file.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(raw), "\"UTC\"", "\"Mars/Olympus\"", 1)
	// Write through the atomic writer so the file keeps its private DACL on
	// Windows; Load checks the file is private before it parses the timezone.
	if err := fsutil.WriteFileAtomic(path, []byte(bad)); err != nil {
		t.Fatal(err)
	}
	_, err = config.Load(path)
	if err == nil {
		t.Fatal("Load accepted a bad timezone")
	}
	if !strings.Contains(err.Error(), "Mars/Olympus") || !strings.Contains(err.Error(), "timezone") {
		t.Errorf("error does not name the value and the field: %q", err)
	}
}

// TestSpendLine proves the KB-010 `list` line: a service with a spend cap
// prints "spent $X.XX of $Y.YY today" from the usage file's micro-dollar
// totals, an agent with a spend cap prints the same on its token line, and
// a service without a cap prints no spend line at all.
func TestSpendLine(t *testing.T) {
	if got := spendLine("", 123_456); got != "" {
		t.Errorf("no cap: spendLine = %q, want empty", got)
	}
	if got, want := spendLine("5.00", 2_573), "spent $0.00 of $5.00 today"; got != want {
		t.Errorf("spendLine = %q, want %q", got, want)
	}
	if got, want := spendLine("12.50", 12_345_678), "spent $12.35 of $12.50 today"; got != want {
		t.Errorf("spendLine = %q, want %q", got, want)
	}
}

// TestListServicesShowsSpend runs listServices over a config with a
// spend-capped service and one without, with a usage file holding today's
// spend, and pins what prints.
func TestListServicesShowsSpend(t *testing.T) {
	dir := t.TempDir()
	c := config.New()
	capped := &config.Service{
		Name:             "openai",
		Upstream:         "https://api.openai.com",
		AuthHeader:       "Authorization",
		AuthFormat:       "Bearer {secret}",
		PhantomSHA256:    strings.Repeat("a", 64),
		Allow:            []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/v1/"}},
		DailyRequestCap:  100,
		CostFormat:       config.CostFormatOpenAI,
		DailySpendCapUSD: "5.00",
		Prices:           map[string]config.Price{"*": {InputPerMTok: "2.50", OutputPerMTok: "10.00"}},
		Agents: []config.AgentToken{{
			Name:             "pi",
			PhantomSHA256:    strings.Repeat("b", 64),
			DailyRequestCap:  50,
			DailySpendCapUSD: "1.00",
			Created:          "2026-01-02T03:04:05Z",
		}},
	}
	plain := &config.Service{
		Name:          "github",
		Upstream:      "https://api.github.com",
		AuthHeader:    "Authorization",
		AuthFormat:    "Bearer {secret}",
		PhantomSHA256: strings.Repeat("c", 64),
		Allow:         []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/"}},
	}
	c.Services["openai"] = capped
	c.Services["github"] = plain
	if err := c.Save(filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	// Write today's spend into the usage file: $2.573 for the service,
	// $1.00 for the agent pi.
	u := struct {
		Day    string           `json:"day"`
		Counts map[string]int   `json:"counts"`
		Spend  map[string]int64 `json:"spend"`
	}{Day: time.Now().Format("2006-01-02"), Counts: map[string]int{"openai": 3, "openai/pi": 1},
		Spend: map[string]int64{"openai": 2_573_000, "openai/pi": 1_000_000}}
	raw, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "usage.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	p := paths{dir: dir, config: filepath.Join(dir, "config.json"), usage: filepath.Join(dir, "usage.json")}
	if err := listServices(&buf, p); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"spent $2.57 of $5.00 today", "spent $1.00 of $1.00 today"} {
		if !strings.Contains(out, want) {
			t.Errorf("list output missing %q:\n%s", want, out)
		}
	}
	// The uncapped service prints no spend line: take the block from
	// "github" up to the next service name.
	start := strings.Index(out, "github\n")
	end := strings.Index(out[start:], "openai\n")
	githubBlock := out[start : start+end]
	if strings.Contains(githubBlock, "spent $") {
		t.Errorf("uncapped service printed a spend line:\n%s", githubBlock)
	}
}
