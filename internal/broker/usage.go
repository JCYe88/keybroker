package broker

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"

	"keybroker/internal/fsutil"
)

// Usage tracks per-service request counts and spend per local day and
// persists them, so restarting the broker does not reset a cap. "Local day"
// means the day in the time zone passed to LoadUsage; the day key is written
// to usage.json in the on-disk format, which has not changed.
//
// Spend (KB-010) is tracked in the Spend map in micro-dollars (1 USD =
// 1,000,000), under the same keys as Counts ("<service>" and
// "<service>/<agent>") and reset on the same day key.
//
// The spend-full marker for a service whose response cost keybroker could
// not read is the SpendBlocked list: a service name in that list means the
// broker could not price today's usage and treats the service's spend as
// full (every request refused with 429) until the day key changes, exactly
// like the counts. It is stored as a separate list rather than a cap value
// so a crash can never leave a bogus micro-dollar number behind that would
// look like real spend.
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
	// Spend holds today's charged cost per key in micro-dollars.
	Spend map[string]int64 `json:"spend,omitempty"`
	// SpendBlocked lists the services whose usage cost keybroker could not
	// read today; their spend counts as full until the local day changes.
	SpendBlocked []string `json:"spend_blocked,omitempty"`
}

// LoadUsage reads usage state, starting fresh if the file does not exist.
// The zone decides when caps reset and must not be nil; callers get the zone
// from config.Location(). The zone is runtime-only and never written to
// usage.json.
func LoadUsage(path string, loc *time.Location) (*Usage, error) {
	if loc == nil {
		return nil, errors.New("usage: time zone must not be nil")
	}
	u := &Usage{path: path, loc: loc, Counts: map[string]int{}, Spend: map[string]int64{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return u, nil
	}
	if err != nil {
		if errors.Is(err, syscall.EISDIR) {
			// The path is a directory, not a file: treat it as no state yet.
			// The first write to this path fails (a temp file cannot be
			// renamed over a directory), and every cap check fails closed on
			// that error, so a directory parked at the usage path denies
			// requests instead of silently running uncapped.
			return u, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, u); err != nil {
		return nil, err
	}
	if u.Counts == nil {
		u.Counts = map[string]int{}
	}
	if u.Spend == nil {
		u.Spend = map[string]int64{}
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

// SpendRefusal says what refused a spend-capped request (KB-010).
type SpendRefusal int

const (
	// SpendOK means the spend caps leave room under every cap that applies.
	SpendOK SpendRefusal = iota
	// SpendRefusedService means the service's daily spend is at or over its
	// cap, or the service is blocked because its cost could not be read.
	SpendRefusedService
	// SpendRefusedAgent means the matched agent's own daily spend is at or
	// over its cap.
	SpendRefusedAgent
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
		u.Spend = map[string]int64{}
		u.SpendBlocked = nil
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

// DayKey returns the local-day key ("2006-01-02") for a moment in the
// Usage's configured zone. Callers that must match the cap day (the
// once-per-day stderr line, for example) use this instead of formatting
// b.now() in the machine's zone: the two dates differ for most of the day
// outside UTC.
func (u *Usage) DayKey(now time.Time) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.dayKey(now)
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

// CheckSpend reports whether a spend-capped request fits under the service
// and agent spend caps, under the same mutex the counters use. An agent
// spend cap of 0 means no agent cap. A service in the blocked list (its
// cost could not be read today) refuses as SpendRefusedService, so an
// unknown cost fails closed. An unwritable usage file fails closed: the
// error is returned and the request is denied, so a cap cannot be bypassed
// by making the file unwritable.
//
// CheckSpend only reads: the cost of the request being forwarded is not
// known until the response arrives, so charging happens later in
// ChargeSpend. That is the accepted overshoot limit: a request that starts
// under the cap can push spend past it (documented in README).
func (u *Usage) CheckSpend(service string, serviceCapMicro int64, agent string, agentCapMicro int64, now time.Time) (SpendRefusal, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := u.resetDayLocked(now); err != nil {
		return SpendOK, err
	}
	if u.spendBlockedLocked(service) {
		return SpendRefusedService, nil
	}
	if serviceCapMicro > 0 && u.Spend[service] >= serviceCapMicro {
		return SpendRefusedService, nil
	}
	if agent != "" {
		// The unknown-cost block only ever names a service (the broker
		// marks the whole service), so the agent branch checks the cap only.
		if agentCapMicro > 0 && u.Spend[service+"/"+agent] >= agentCapMicro {
			return SpendRefusedAgent, nil
		}
	}
	return SpendOK, nil
}

// ChargeSpend adds costMicro (micro-dollars) to today's spend for a
// service and, when an agent is named, its agent key, then persists the
// result. Overshoot is expected and allowed: a request that started under
// the cap is charged whatever it actually cost, and the next request is
// refused. An unwritable usage file returns the error; the broker prints it
// to stderr and keeps serving, because the response has already been
// delivered by the time a charge lands and refusing later requests over an
// unwritable file would deny what the caps alone would allow. The next
// TakeBoth still fails closed on the same file.
func (u *Usage) ChargeSpend(service, agent string, costMicro int64, now time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := u.resetDayLocked(now); err != nil {
		return err
	}
	if costMicro > 0 {
		u.Spend[service] += costMicro
		if agent != "" {
			u.Spend[service+"/"+agent] += costMicro
		}
	}
	return u.saveLocked()
}

// MarkSpendBlocked records that keybroker could not read the cost of a
// response, so the service's spend counts as full for the rest of the local
// day (fail closed). It persists the marker; the same unwritable-file
// contract as ChargeSpend applies.
func (u *Usage) MarkSpendBlocked(service string, now time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := u.resetDayLocked(now); err != nil {
		return err
	}
	for _, s := range u.SpendBlocked {
		if s == service {
			return nil // already marked today; nothing to persist
		}
	}
	u.SpendBlocked = append(u.SpendBlocked, service)
	return u.saveLocked()
}

// SpendToday returns today's charged spend for a counts-map key in
// micro-dollars, or 0 when the stored day is not the current local day.
// It backs the spend lines in `list`.
func (u *Usage) SpendToday(key string, now time.Time) int64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Day != u.dayKey(now) {
		return 0
	}
	return u.Spend[key]
}

// SpendBlockedToday reports whether a service's spend counts as full today
// because keybroker could not read a response's cost. It backs the
// `list` output and the tests.
func (u *Usage) SpendBlockedToday(service string, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Day != u.dayKey(now) {
		return false
	}
	return u.spendBlockedLocked(service)
}

// spendBlockedLocked reports whether a key is in the blocked list.
// Callers hold the mutex.
func (u *Usage) spendBlockedLocked(key string) bool {
	for _, s := range u.SpendBlocked {
		if s == key {
			return true
		}
	}
	return false
}

// resetDayLocked clears the counters and spend when the stored day is not
// the current local day. Callers hold the mutex.
func (u *Usage) resetDayLocked(now time.Time) error {
	day := u.dayKey(now)
	if u.Day == day {
		return nil
	}
	u.Day = day
	u.Counts = map[string]int{}
	u.Spend = map[string]int64{}
	u.SpendBlocked = nil
	return u.saveLocked()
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
