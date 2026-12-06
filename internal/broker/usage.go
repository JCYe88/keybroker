package broker

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"keybroker/internal/fsutil"
)

// Usage tracks per-service request counts per local day and persists them,
// so restarting the broker does not reset a cap. "Local day" means the day in
// the time zone passed to LoadUsage; the day key is written to usage.json in
// the on-disk format, which has not changed.
//
// Known limit (decided in KB-004): if the day key changes for a reason other
// than midnight (an upgrade day, or a config timezone edit), today's counts
// reset once, early. This is accepted; the day key cannot tell those apart.
type Usage struct {
	mu     sync.Mutex
	path   string
	loc    *time.Location
	Day    string         `json:"day"`
	Counts map[string]int `json:"counts"`
}

// LoadUsage reads usage state, starting fresh if the file does not exist.
// The zone decides when caps reset and must not be nil; callers get the zone
// from config.Location(). The zone is runtime-only and never written to
// usage.json.
func LoadUsage(path string, loc *time.Location) (*Usage, error) {
	if loc == nil {
		return nil, errors.New("usage: time zone must not be nil")
	}
	u := &Usage{path: path, loc: loc, Counts: map[string]int{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return u, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, u); err != nil {
		return nil, err
	}
	if u.Counts == nil {
		u.Counts = map[string]int{}
	}
	return u, nil
}

// dayKey is the day a request counts toward, in the Usage's zone.
func (u *Usage) dayKey(now time.Time) string {
	return now.In(u.loc).Format("2006-01-02")
}

// Take reserves one request for service under cap (0 = unlimited).
// It returns false when the daily cap is reached. An unwritable usage file
// fails closed: Take returns the error and the request is denied, so a cap
// cannot be bypassed by making the file unwritable.
func (u *Usage) Take(service string, limit int, now time.Time) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	day := u.dayKey(now)
	if u.Day != day {
		u.Day = day
		u.Counts = map[string]int{}
	}
	if limit > 0 && u.Counts[service] >= limit {
		return false, nil
	}
	u.Counts[service]++
	return true, u.saveLocked()
}

// Today returns today's count for a service, in the Usage's zone.
func (u *Usage) Today(service string, now time.Time) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Day != u.dayKey(now) {
		return 0
	}
	return u.Counts[service]
}

// ResetsAt returns the next 00:00 in the Usage's zone: the moment the daily
// caps reset. Cap enforcement does not use this function: Take and Today
// compare the "2006-01-02" day-key string, so ResetsAt only feeds the
// `list` countdown. When a daylight saving transition skips local midnight,
// per the time.Date docs the result is "a time that is correct in one of the
// two zones involved in the transition, but it does not guarantee which".
func (u *Usage) ResetsAt(now time.Time) time.Time {
	local := now.In(u.loc)
	y, m, d := local.Date()
	return time.Date(y, m, d+1, 0, 0, 0, 0, u.loc)
}

func (u *Usage) saveLocked() error {
	if u.path == "" {
		return nil
	}
	raw, err := json.Marshal(u)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(u.path, raw)
}
