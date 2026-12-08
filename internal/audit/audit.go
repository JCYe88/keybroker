// Package audit writes a tamper-evident log of every request decision.
//
// Each line is JSON. Every entry carries the MAC of the previous entry and
// its own HMAC-SHA256, keyed with a secret held inside the encrypted vault.
// Editing, deleting or reordering lines breaks the chain, and without the
// vault an attacker cannot forge new valid entries.
package audit

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"keybroker/internal/fsutil"
)

const genesis = "genesis"

// Entry is one logged decision. Query strings and bodies are never logged.
type Entry struct {
	Seq     int64  `json:"seq"`
	Time    string `json:"time"`
	Service string `json:"service"`
	// Agent names which per-agent token matched the request (KB-008). It
	// is empty on entries written before a token matched (bad Host, Origin,
	// path, unknown service, bad token) and on logs written before KB-008,
	// so the key is omitted entirely when empty (omitempty). The field
	// never carries a token, only the agent name from the config.
	Agent string `json:"agent,omitempty"`
	// CostMicroUSD is the price of the request in micro-dollars (1 USD =
	// 1,000,000), set only on "upstream" entries of spend-capped requests
	// (KB-010) whose cost keybroker could read. Logs written before KB-010
	// have no such key, and the omitempty tag keeps it out of every other
	// entry, so old logs still verify and new ones carry the same shape.
	CostMicroUSD int64  `json:"cost_micro_usd,omitempty"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	Decision     string `json:"decision"` // "allow", "deny" or "decoy"
	Reason       string `json:"reason,omitempty"`
	Status       int    `json:"status,omitempty"`
	Prev         string `json:"prev"`
	MAC          string `json:"mac"`
}

// Log appends entries to a file.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	key  []byte
	prev string
	seq  int64
	// err holds the first write failure. Once set it is never cleared:
	// the chain cannot resume safely from a failed append, so the log
	// stays failed until the process restarts.
	err error
}

// Open verifies the existing chain and opens the file for appending.
// It refuses to continue if the existing log has been tampered with.
//
// The log file is created private (0600 on Unix, the private DACL on Windows)
// so a log keybroker creates is never briefly readable by other users; an
// existing log with loose permissions is refused rather than accepted or
// re-permissioned (decision D3).
func Open(path string, key []byte) (*Log, error) {
	n, last, err := verifyChain(path, key, nil)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("audit log failed verification (possible tampering): %w", err)
	}
	f, err := fsutil.OpenOrCreatePrivate(path)
	if err != nil {
		return nil, err
	}
	if last == "" {
		last = genesis
	}
	return &Log{f: f, key: key, prev: last, seq: int64(n)}, nil
}

// Append writes one entry, filling in Seq, Time, Prev and MAC.
//
// Failures are sticky: the first error from signing, marshalling or writing
// is kept, and every later Append returns an error wrapping it and writes
// nothing. A failed Append never advances Seq or Prev, so the in-memory
// chain state still matches the last entry the file holds. The broker reads
// Err to refuse requests after a failure: an unlogged decision must never
// let a real key leave the machine (fail closed).
func (l *Log) Append(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return fmt.Errorf("audit log failed earlier: %w", l.err)
	}
	fail := func(err error) error {
		l.err = err
		return err
	}
	seq := l.seq + 1
	e.Seq = seq
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	if len(e.Path) > 512 {
		e.Path = e.Path[:512] + "…"
	}
	e.Prev = l.prev
	e.MAC = ""
	mac, err := sign(l.key, e)
	if err != nil {
		return fail(fmt.Errorf("sign audit entry: %w", err))
	}
	e.MAC = mac
	line, err := json.Marshal(e)
	if err != nil {
		return fail(fmt.Errorf("marshal audit entry: %w", err))
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return fail(fmt.Errorf("write audit entry: %w", err))
	}
	l.seq = seq
	l.prev = mac
	return nil
}

// Err returns the first failure Append hit, or nil while the log is
// healthy. The broker calls it before serving a request and refuses with
// 503 when it is non-nil: without a writable audit log it cannot record
// decisions, and an unlogged decision must never let a real key go
// upstream (fail closed).
func (l *Log) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

// Close closes the file.
func (l *Log) Close() error { return l.f.Close() }

// Verify checks the whole chain and returns the number of valid entries.
func Verify(path string, key []byte) (int, error) {
	n, _, err := verifyChain(path, key, nil)
	return n, err
}

// Walk checks the whole chain and calls fn for every entry that passes all
// of the checks Verify runs (JSON parse, sequence order, prev chain and
// HMAC), in file order. It never passes an unverified entry to fn: a forged
// or edited line must never reach display code, or an attacker's line would
// show up next to real decisions as if it were one.
//
// Walk stops at the first failed check or the first error fn returns and
// returns the number of entries that verified, along with that error. When
// fn errors, the count includes the entry fn was called on, because that
// entry passed the checks; fn's error is not a verification failure. A
// missing file returns an error where errors.Is(err, os.ErrNotExist) is true.
func Walk(path string, key []byte, fn func(Entry) error) (int, error) {
	n, _, err := verifyChain(path, key, fn)
	return n, err
}

// verifyChain runs the audit chain checks over path. For every entry that
// passes all of them, in file order, it calls fn before moving on; fn may
// be nil for callers that only need the count. It returns the number of
// entries that verified, the MAC of the last verified entry ("genesis" when
// none verified, "" when the file cannot be opened), and the first error
// found. Callers rely on its counts and error messages, so keep them stable.
func verifyChain(path string, key []byte, fn func(Entry) error) (int, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	prev := genesis
	var n int
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		n++
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return n - 1, prev, fmt.Errorf("line %d: not valid JSON", n)
		}
		if e.Seq != int64(n) {
			return n - 1, prev, fmt.Errorf("line %d: sequence number %d out of order", n, e.Seq)
		}
		if e.Prev != prev {
			return n - 1, prev, fmt.Errorf("line %d: chain broken (entry missing, edited or reordered)", n)
		}
		got := e.MAC
		verified := e // fn gets the entry as stored, MAC included; e.MAC is blanked below for signing
		e.MAC = ""
		want, err := sign(key, e)
		if err != nil {
			return n - 1, prev, err
		}
		if !hmac.Equal([]byte(got), []byte(want)) {
			return n - 1, prev, fmt.Errorf("line %d: MAC mismatch (entry was edited)", n)
		}
		prev = got
		if fn != nil {
			if err := fn(verified); err != nil {
				return n, prev, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return n, prev, err
	}
	return n, prev, nil
}

func sign(key []byte, e Entry) (string, error) {
	raw, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	m.Write(raw)
	return hex.EncodeToString(m.Sum(nil)), nil
}
