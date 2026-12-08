package broker

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"testing"
	"time"
)

// TestOldUsageFileWithoutSpendLoads proves the KB-010 storage contract: a
// usage.json written before spend caps existed (no "spend" or
// "spend_blocked" keys) loads, and its counts still apply.
func TestOldUsageFileWithoutSpendLoads(t *testing.T) {
	la := mustLA(t)
	path := filepath.Join(t.TempDir(), "usage.json")
	old := `{"day":"2026-12-06","counts":{"openai":3,"openai/pi":1}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := LoadUsage(path, la)
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Today("openai", laTime(t, 2026, time.December, 6, 10, 0, 0)); got != 3 {
		t.Errorf("Today = %d, want 3", got)
	}
	if got := u.SpendToday("openai", laTime(t, 2026, time.December, 6, 10, 0, 0)); got != 0 {
		t.Errorf("SpendToday = %d, want 0", got)
	}
	if u.Spend == nil {
		t.Error("Spend map is nil; charging would panic")
	}
}

// TestSpendResetsAtLocalMidnight proves the spend counters and the
// unknown-cost block restart at 00:00 local, on the same day key as the
// request counts.
func TestSpendResetsAtLocalMidnight(t *testing.T) {
	la := mustLA(t)
	u := newUsage(t, la)
	day6 := laTime(t, 2026, time.December, 6, 12, 0, 0)
	if err := u.ChargeSpend("openai", "pi", 2_500_000, day6); err != nil {
		t.Fatal(err)
	}
	if err := u.MarkSpendBlocked("anthropic", day6); err != nil {
		t.Fatal(err)
	}
	if got := u.SpendToday("openai", day6); got != 2_500_000 {
		t.Fatalf("SpendToday = %d, want 2500000", got)
	}
	if got := u.SpendToday("openai/pi", day6); got != 2_500_000 {
		t.Fatalf("agent SpendToday = %d, want 2500000", got)
	}
	if !u.SpendBlockedToday("anthropic", day6) {
		t.Fatal("anthropic not blocked")
	}
	// 00:00:01 on the next local day: spend and the block are gone.
	day7 := laTime(t, 2026, time.December, 7, 0, 0, 1)
	if got := u.SpendToday("openai", day7); got != 0 {
		t.Errorf("SpendToday after midnight = %d, want 0", got)
	}
	if u.SpendBlockedToday("anthropic", day7) {
		t.Error("block survived local midnight")
	}
	// A write on the new day persists the reset: the file on disk holds
	// the new day and no stale block.
	if err := u.ChargeSpend("openai", "", 1, day7); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(u.path)
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		Day          string           `json:"day"`
		Spend        map[string]int64 `json:"spend"`
		SpendBlocked []string         `json:"spend_blocked"`
		Counts       map[string]int   `json:"counts"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Day != "2026-12-07" {
		t.Errorf("stored day = %q, want 2026-12-07", stored.Day)
	}
	if len(stored.SpendBlocked) != 0 {
		t.Errorf("stored spend_blocked = %v, want empty", stored.SpendBlocked)
	}
}

// TestChargeSpendZeroIsFree: charging 0 (a free local model, or a
// non-2xx without usage) moves nothing and still persists cleanly.
func TestChargeSpendZeroIsFree(t *testing.T) {
	la := mustLA(t)
	u := newUsage(t, la)
	now := laTime(t, 2026, time.December, 6, 12, 0, 0)
	if err := u.ChargeSpend("openai", "", 0, now); err != nil {
		t.Fatal(err)
	}
	if len(u.Spend) != 0 {
		t.Errorf("zero charge created spend keys: %v", u.Spend)
	}
}

// TestDirectoryAtUsagePathDeniesRequests is the fail-closed test for spend
// storage: with the usage path occupied by a directory (an unwritable
// target: a temp file cannot be renamed over it), the cap check and the
// request reservation return errors, and the broker denies the request
// instead of running uncapped.
//
// On Windows the failure shows up earlier: reading a directory gives
// "Incorrect function" instead of the Unix EISDIR-on-write, so LoadUsage
// itself returns an error. That is still fail closed (the broker will not
// serve uncapped), so the test asserts the error there and stops; the Unix
// continuation, where LoadUsage succeeds and later operations fail, lives in
// continueTestDirAtUsagePath.
func TestDirectoryAtUsagePathDeniesRequests(t *testing.T) {
	la := mustLA(t)
	path := mkDirPath(t) // a directory standing in for an unwritable file
	u, err := LoadUsage(path, la)
	if goruntime.GOOS == "windows" {
		if err == nil {
			t.Error("LoadUsage on a directory: want error on Windows, got nil")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	continueTestDirAtUsagePath(t, la, u)
}

// continueTestDirAtUsagePath is the Unix continuation: LoadUsage on the
// directory succeeded, and the later operations must fail closed.
func continueTestDirAtUsagePath(t *testing.T, la *time.Location, u *Usage) {
	t.Helper()
	now := laTime(t, 2026, time.December, 6, 12, 0, 0)
	if _, err := u.TakeBoth("openai", 100, "", 0, now); err == nil {
		t.Error("TakeBoth on an unwritable usage file: want error, got nil")
	}
	// A fresh Usage whose first operation is a day reset also fails closed:
	// the reset must persist before the request may run.
	u2, err := LoadUsage(mkDirPath(t), la)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u2.CheckSpend("openai", 5_000_000, "", 0, now); err == nil {
		t.Error("CheckSpend day reset on an unwritable usage file: want error, got nil")
	}
	// Through the broker: with the usage file unwritable the request is
	// denied with 500 ("could not record usage"), never forwarded uncapped.
	h := newHarness(t, nil, nil)
	hu, err := LoadUsage(mkDirPath(t), la)
	if err != nil {
		t.Fatal(err)
	}
	hu.path = mkDirPath(t) // writes into this path fail: it is a directory
	h.b.setUsage(hu)
	rec := h.do("GET", "/s/openai/v1/models", h.bearer())
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d body %s, want 500 (fail closed)", rec.Code, rec.Body)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
}

// mkDirPath creates and returns the path of a fresh empty directory, used
// as an unwritable usage-file target.
func mkDirPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "usage.json")
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}
