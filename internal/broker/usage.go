package broker

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"keybroker/internal/fsutil"
)

// Usage tracks per-service request counts per UTC day and persists them,
// so restarting the broker does not reset a cap.
type Usage struct {
	mu     sync.Mutex
	path   string
	Day    string         `json:"day"`
	Counts map[string]int `json:"counts"`
}

// LoadUsage reads usage state, starting fresh if the file does not exist.
func LoadUsage(path string) (*Usage, error) {
	u := &Usage{path: path, Counts: map[string]int{}}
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

// Take reserves one request for service under cap (0 = unlimited).
// It returns false when the daily cap is reached.
func (u *Usage) Take(service string, limit int, now time.Time) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	day := now.UTC().Format("2006-01-02")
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

// Today returns today's count for a service.
func (u *Usage) Today(service string, now time.Time) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Day != now.UTC().Format("2006-01-02") {
		return 0
	}
	return u.Counts[service]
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
