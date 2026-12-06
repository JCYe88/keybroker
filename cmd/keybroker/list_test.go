package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"keybroker/internal/broker"
	"keybroker/internal/config"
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
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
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
