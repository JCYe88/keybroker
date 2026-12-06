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

// CapRefusal says which cap refused a request.
type CapRefusal int

const (
	// CapOK means a slot was reserved under every cap that applies.
	CapOK CapRefusal = iota
	// CapRefusedService means the service's daily cap is full. The count
	// covers every token of the service (KB-008 D3).
	CapRefusedService
	// CapRefusedAgent means the matched agent's own daily cap is full.
	CapRefusedAgent
)

// TakeBoth reserves one request for one token of a service, checking the
// service cap and the agent cap under one lock, then increments the
// counters. It returns the cap that refused, or CapOK. An agent cap of 0
// means no agent cap. An empty agent string means no agent counter exists
// (the broker passes it only for the default token, which has no agent
// cap): in that case no "<service>/<agent>" key is built or charged, so a
// default-token request leaves usage.json with the same service-only keys
// it had before KB-008. When an agent is named, its count lives in the
// same counts map under "<service>/<agent>" (service names cannot contain
// "/"). A refused request moves neither counter, so a cap check can never
// charge a request that was denied. An unwritable usage file fails closed:
// TakeBoth returns the error and the request is denied, so a cap cannot be
// bypassed by making the file unwritable.
func (u *Usage) TakeBoth(service string, serviceCap int, agent string, agentCap int, now time.Time) (CapRefusal, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	day := u.dayKey(now)
	if u.Day != day {
		u.Day = day
		u.Counts = map[string]int{}
	}
	agentKey := ""
	if agent != "" {
		agentKey = service + "/" + agent
	}
	if serviceCap > 0 && u.Counts[service] >= serviceCap {
		return CapRefusedService, nil
	}
	if agentCap > 0 && u.Counts[agentKey] >= agentCap {
		return CapRefusedAgent, nil
	}
	u.Counts[service]++
	if agentKey != "" {
		u.Counts[agentKey]++
	}
	return CapOK, u.saveLocked()
}

// Take reserves one request for a service under its cap (0 = unlimited),
// with no agent cap. It returns false when the daily cap is reached.
// An unwritable usage file fails closed, like TakeBoth.
func (u *Usage) Take(service string, limit int, now time.Time) (bool, error) {
	ok, err := u.TakeBoth(service, limit, "", 0, now)
	if err != nil || ok != CapOK {
		return false, err
	}
	return true, nil
}

// Today returns today's count for a service, in the Usage's zone.
func (u *Usage) Today(service string, now time.Time) int {
	return u.countToday(service, now)
}

// TodayAgent returns today's count for one agent token of a service, in
// the Usage's zone. It backs the per-agent lines in `list`.
func (u *Usage) TodayAgent(service, agent string, now time.Time) int {
	return u.countToday(service+"/"+agent, now)
}

// countToday returns today's count for a counts-map key, or 0 when the
// stored day is not the current local day.
func (u *Usage) countToday(key string, now time.Time) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Day != u.dayKey(now) {
		return 0
	}
	return u.Counts[key]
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
