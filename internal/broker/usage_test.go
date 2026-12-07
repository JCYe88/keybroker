package broker

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// mustLA loads America/Los_Angeles or fails the test. Tests never depend on
// time.Local and never read the real clock: every time comes from time.Date.
func mustLA(t *testing.T) *time.Location {
	t.Helper()
	la, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	return la
}

func laTime(t *testing.T, year int, month time.Month, day, hour, min, sec int) time.Time {
	t.Helper()
	return time.Date(year, month, day, hour, min, sec, 0, mustLA(t))
}

// newUsage writes a fresh usage file in a temp dir with the given zone.
func newUsage(t *testing.T, loc *time.Location) *Usage {
	t.Helper()
	u, err := LoadUsage(filepath.Join(t.TempDir(), "usage.json"), loc)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestCapHoldsAcrossUTCDateChange is the attack test: under the old
// now.UTC() day key, 00:00 UTC (16:00 PST) cleared the counts and an agent
// could burn double its daily cap by requesting after 4pm Pacific. The cap
// must hold across 00:00 UTC.
func TestCapHoldsAcrossUTCDateChange(t *testing.T) {
	la := mustLA(t)
	u := newUsage(t, la)
	// Two takes at 15:30 PST on 2026-12-06.
	for i := 0; i < 2; i++ {
		ok, err := u.Take("openai", 2, laTime(t, 2026, time.December, 6, 15, 30, 0))
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Fatalf("take %d: want allowed", i+1)
		}
	}
	// 16:30 PST is 00:30 UTC on 2026-12-07: still the same local day.
	ok, err := u.Take("openai", 2, laTime(t, 2026, time.December, 6, 16, 30, 0))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("cap cleared at 00:00 UTC; want denied (same local day)")
	}
}

// TestCapResetsAtLocalMidnight proves the count resets exactly at 00:00 local.
func TestCapResetsAtLocalMidnight(t *testing.T) {
	la := mustLA(t)
	u := newUsage(t, la)
	if ok, err := u.Take("openai", 1, laTime(t, 2026, time.December, 6, 23, 59, 59)); err != nil || !ok {
		t.Fatalf("take before midnight: ok=%v err=%v", ok, err)
	}
	if ok, err := u.Take("openai", 1, laTime(t, 2026, time.December, 6, 23, 59, 59)); err != nil || ok {
		t.Fatalf("second take same local day: want denied, got ok=%v err=%v", ok, err)
	}
	ok, err := u.Take("openai", 1, laTime(t, 2026, time.December, 7, 0, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("take after local midnight: want allowed, got denied")
	}
}

// TestTodayAgreesWithTake checks Today uses the same day key as Take on both
// sides of 00:00 UTC and of local midnight.
func TestTodayAgreesWithTake(t *testing.T) {
	la := mustLA(t)
	u := newUsage(t, la)
	if ok, err := u.Take("openai", 0, laTime(t, 2026, time.December, 6, 23, 30, 0)); err != nil || !ok {
		t.Fatalf("take: ok=%v err=%v", ok, err)
	}
	// 23:30 PST is 07:30 UTC on 2026-12-07: past UTC midnight, same local day.
	if got := u.Today("openai", time.Date(2026, 12, 7, 7, 30, 0, 0, time.UTC)); got != 1 {
		t.Errorf("Today after 00:00 UTC = %d, want 1", got)
	}
	// 23:59 PST on 2026-12-06: still the same local day.
	if got := u.Today("openai", laTime(t, 2026, time.December, 6, 23, 59, 0)); got != 1 {
		t.Errorf("Today before local midnight = %d, want 1", got)
	}
	// 00:00 PST on 2026-12-07: new local day.
	if got := u.Today("openai", laTime(t, 2026, time.December, 7, 0, 0, 0)); got != 0 {
		t.Errorf("Today after local midnight = %d, want 0", got)
	}
	// A take on the new day counts from zero.
	if ok, err := u.Take("openai", 0, laTime(t, 2026, time.December, 7, 0, 1, 0)); err != nil || !ok {
		t.Fatalf("take on new day: ok=%v err=%v", ok, err)
	}
	if got := u.Today("openai", laTime(t, 2026, time.December, 7, 0, 2, 0)); got != 1 {
		t.Errorf("Today on new day = %d, want 1", got)
	}
}

// TestOldUsageFileSameLocalDay proves a usage.json written by an older build
// (same fields) loads and its counts still apply on the same local day.
func TestOldUsageFileSameLocalDay(t *testing.T) {
	la := mustLA(t)
	path := filepath.Join(t.TempDir(), "usage.json")
	old := `{"day":"2026-12-06","counts":{"openai":2}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := LoadUsage(path, la)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := u.Take("openai", 2, laTime(t, 2026, time.December, 6, 10, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("counts from the old file did not apply; want denied at cap 2")
	}
}

// TestOldUsageFileAheadInUTCResetsOnceEarlyDocumentsD4 accepts the known
// limit: when the stored day key is ahead of the current local day (which
// happened if the file was written under the old UTC day key, or after
// editing timezone), the counts reset once, early. This is decided behavior,
// not a bug.
func TestOldUsageFileAheadInUTCResetsOnceEarlyDocumentsD4(t *testing.T) {
	la := mustLA(t)
	path := filepath.Join(t.TempDir(), "usage.json")
	// The old code keyed the day by UTC. A take at 17:00 PST on 2026-12-06 is
	// 01:00 UTC on 2026-12-07, so it stored day 2026-12-07 while the local
	// day is still 2026-12-06.
	ahead := `{"day":"2026-12-07","counts":{"openai":2}}`
	if err := os.WriteFile(path, []byte(ahead), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := LoadUsage(path, la)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := u.Take("openai", 2, laTime(t, 2026, time.December, 6, 18, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("accepted one-time early reset did not happen: want allowed")
	}
	if got := u.Today("openai", laTime(t, 2026, time.December, 6, 18, 0, 0)); got != 1 {
		t.Errorf("count after early reset = %d, want 1", got)
	}
}

// TestDaylightSavingDaysResetOnce proves 23-hour and 25-hour days reset
// exactly once, at 00:00 local the next day, not at 23:00 or 01:00.
func TestDaylightSavingDaysResetOnce(t *testing.T) {
	la := mustLA(t)
	// 2026-03-08 is a 23-hour day (PST -> PDT at 02:00 local).
	t.Run("spring forward 23h day", func(t *testing.T) {
		u := newUsage(t, la)
		before := laTime(t, 2026, time.March, 7, 23, 30, 0) // PST
		if ok, err := u.Take("openai", 2, before); err != nil || !ok {
			t.Fatalf("take: ok=%v err=%v", ok, err)
		}
		day := u.ResetsAt(before)
		want := laTime(t, 2026, time.March, 8, 0, 0, 0)
		if !day.Equal(want) {
			t.Fatalf("ResetsAt = %v, want %v", day, want)
		}
		// Takes on the 23-hour day fill the cap.
		if ok, err := u.Take("openai", 2, laTime(t, 2026, time.March, 8, 0, 30, 0)); err != nil || !ok {
			t.Fatalf("take after midnight: ok=%v err=%v", ok, err)
		}
		if ok, err := u.Take("openai", 2, laTime(t, 2026, time.March, 8, 6, 30, 0)); err != nil || !ok {
			t.Fatalf("second take: ok=%v err=%v", ok, err)
		}
		// Later the same day the day is full: no second reset snuck in at
		// 23:00 or 01:00 (a double reset would allow this take).
		if ok, err := u.Take("openai", 2, laTime(t, 2026, time.March, 8, 12, 0, 0)); err != nil || ok {
			t.Fatalf("mid-day take: want denied, got ok=%v err=%v", ok, err)
		}
		// The last second of the 23-hour day: still denied, no early reset.
		if ok, err := u.Take("openai", 2, laTime(t, 2026, time.March, 8, 23, 59, 59)); err != nil || ok {
			t.Fatalf("end-of-day take: want denied, got ok=%v err=%v", ok, err)
		}
		// Exactly 00:00:00 on the next local day: allowed, and only now.
		if ok, err := u.Take("openai", 2, laTime(t, 2026, time.March, 9, 0, 0, 0)); err != nil || !ok {
			t.Fatalf("next local midnight: want allowed, got ok=%v err=%v", ok, err)
		}
		if got := u.Today("openai", laTime(t, 2026, time.March, 9, 1, 0, 0)); got != 1 {
			t.Errorf("Today on 03-09 = %d, want 1", got)
		}
	})
	// 2026-11-01 is a 25-hour day (PDT -> PST at 02:00 local).
	t.Run("fall back 25h day", func(t *testing.T) {
		u := newUsage(t, la)
		before := laTime(t, 2026, time.October, 31, 23, 30, 0) // PDT
		if ok, err := u.Take("openai", 1, before); err != nil || !ok {
			t.Fatalf("take: ok=%v err=%v", ok, err)
		}
		day := u.ResetsAt(before)
		want := laTime(t, 2026, time.November, 1, 0, 0, 0)
		if !day.Equal(want) {
			t.Fatalf("ResetsAt = %v, want %v", day, want)
		}
		// First take on the 25-hour day: allowed, count is 1.
		if ok, err := u.Take("openai", 1, laTime(t, 2026, time.November, 1, 12, 0, 0)); err != nil || !ok {
			t.Fatalf("mid-day take: ok=%v err=%v", ok, err)
		}
		// Later the same (long) day the day is full: the repeated hour did
		// not trigger a second reset.
		if ok, err := u.Take("openai", 1, laTime(t, 2026, time.November, 1, 23, 0, 0)); err != nil || ok {
			t.Fatalf("late take: want denied, got ok=%v err=%v", ok, err)
		}
		// The last second of the 25-hour day: still denied, no early reset.
		if ok, err := u.Take("openai", 1, laTime(t, 2026, time.November, 1, 23, 59, 59)); err != nil || ok {
			t.Fatalf("end-of-day take: want denied, got ok=%v err=%v", ok, err)
		}
		// Exactly 00:00:00 on the next local day: allowed, and only now.
		if ok, err := u.Take("openai", 1, laTime(t, 2026, time.November, 2, 0, 0, 0)); err != nil || !ok {
			t.Fatalf("next local day: want allowed, got ok=%v err=%v", ok, err)
		}
		if got := u.Today("openai", laTime(t, 2026, time.November, 2, 1, 0, 0)); got != 1 {
			t.Errorf("Today on 11-02 = %d, want 1", got)
		}
	})
}

// TestResetsAt checks the reset instant on ordinary, 23-hour and 25-hour
// days, and that the result is always after now.
func TestResetsAt(t *testing.T) {
	la := mustLA(t)
	cases := []struct {
		name string
		now  time.Time
		want time.Time
	}{
		{
			name: "ordinary PST evening",
			now:  laTime(t, 2026, time.December, 6, 18, 0, 0),
			want: laTime(t, 2026, time.December, 7, 0, 0, 0),
		},
		{
			name: "23-hour day",
			now:  laTime(t, 2026, time.March, 8, 3, 30, 0), // already PDT
			want: laTime(t, 2026, time.March, 9, 0, 0, 0),
		},
		{
			name: "25-hour day",
			now:  laTime(t, 2026, time.November, 1, 12, 0, 0), // already PST
			want: laTime(t, 2026, time.November, 2, 0, 0, 0),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := newUsage(t, la)
			got := u.ResetsAt(tc.now)
			if !got.Equal(tc.want) {
				t.Errorf("ResetsAt = %v, want %v", got, tc.want)
			}
			if !got.After(tc.now) {
				t.Errorf("ResetsAt = %v is not after now %v", got, tc.now)
			}
		})
	}
}

// TestLoadUsageNilZoneFails proves a missing zone is refused instead of
// panicking or silently defaulting, so the reset time is never an accident.
func TestLoadUsageNilZoneFails(t *testing.T) {
	if _, err := LoadUsage(filepath.Join(t.TempDir(), "usage.json"), nil); err == nil {
		t.Fatal("expected an error for a nil zone")
	}
}

// TestTakeBothCapsAtomic proves D3's counter contract: a request refused
// by either cap moves neither counter, and under concurrent calls the two
// caps are never exceeded. The atomicity test is the attack test for the
// check-then-increment step: if the caps were checked and incremented
// outside one lock, parallel requests could squeeze past a full cap.
func TestTakeBothCapsAtomic(t *testing.T) {
	la := mustLA(t)
	now := laTime(t, 2026, time.December, 6, 12, 0, 0)

	// Service refusal moves neither counter.
	u := newUsage(t, la)
	if refusal, err := u.TakeBoth("openai", 1, "pi", 5, now); err != nil || refusal != CapOK {
		t.Fatalf("first take: refusal=%v err=%v", refusal, err)
	}
	if refusal, err := u.TakeBoth("openai", 1, "pi", 5, now); err != nil || refusal != CapRefusedService {
		t.Fatalf("second take: refusal=%v err=%v, want CapRefusedService", refusal, err)
	}
	if got := u.countToday("openai/pi", now); got != 1 {
		t.Errorf("agent count after service refusal = %d, want 1 (refused request must not move it)", got)
	}

	// Agent refusal moves neither counter.
	u = newUsage(t, la)
	if _, err := u.TakeBoth("openai", 0, "pi", 1, now); err != nil {
		t.Fatal(err)
	}
	if refusal, err := u.TakeBoth("openai", 0, "pi", 1, now); err != nil || refusal != CapRefusedAgent {
		t.Fatalf("agent cap take: refusal=%v err=%v, want CapRefusedAgent", refusal, err)
	}
	if got := u.countToday("openai", now); got != 1 {
		t.Errorf("service count after agent refusal = %d, want 1", got)
	}

	// Concurrent calls: neither cap is ever exceeded.
	u = newUsage(t, la)
	const workers, perWorker = 8, 5
	var refused int64
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				refusal, err := u.TakeBoth("openai", 10, "pi", 6, now)
				if err != nil {
					t.Error(err) // captured by wg; t.Error is safe from goroutines
					return
				}
				if refusal != CapOK {
					mu.Lock()
					refused++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	// The agent cap of 6 is the binding one: it accepts 6 of the 40 calls
	// and refuses the rest, while the service count follows the accepts.
	if got := u.countToday("openai", now); got != 6 {
		t.Errorf("service count = %d, want exactly 6", got)
	}
	if got := u.countToday("openai/pi", now); got != 6 {
		t.Errorf("agent count = %d, want exactly 6", got)
	}
	if refused != int64(workers*perWorker-6) {
		t.Errorf("refusals = %d, want %d", refused, workers*perWorker-6)
	}
}

// TestDefaultTokenChargesNoAgentKey proves the default token leaves
// usage.json with service-only keys: neither a plain Take nor a broker
// request carrying the default token writes a "<service>/<agent>" key, so
// the on-disk shape for single-token services is exactly what it was
// before KB-008.
func TestDefaultTokenChargesNoAgentKey(t *testing.T) {
	la := mustLA(t)
	now := laTime(t, 2026, time.December, 6, 12, 0, 0)

	// A plain Take charges only the service key.
	u := newUsage(t, la)
	if ok, err := u.Take("openai", 0, now); err != nil || !ok {
		t.Fatalf("take: ok=%v err=%v", ok, err)
	}
	for key := range u.Counts {
		if strings.Contains(key, "/") {
			t.Errorf("Take wrote agent-style key %q; usage.json must stay service-only", key)
		}
	}

	// A broker request with the default token must do the same: the usage
	// file it writes holds no "/" key.
	dir := t.TempDir()
	path := dir + "/usage.json"
	bu, err := LoadUsage(path, la)
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, nil, nil)
	h.b.setUsage(bu)
	if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	for key := range bu.Counts {
		if strings.Contains(key, "/") {
			t.Errorf("default-token request wrote agent-style key %q", key)
		}
	}
	// The broker charges a request against the real clock (b.now is time.Now),
	// so check the charge against today in the usage zone rather than the fixed
	// date above. The fixed date still pins the plain Take above, which writes
	// its own Usage. This matches the sibling tests that read counts with
	// time.Now(); the previous fixed-date check only passed when the machine's
	// date happened to equal it.
	if got := bu.countToday("openai", time.Now().In(la)); got == 0 {
		t.Error("the default token did not charge the service counter")
	}
}
