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
)

const genesis = "genesis"

// Entry is one logged decision. Query strings and bodies are never logged.
type Entry struct {
	Seq      int64  `json:"seq"`
	Time     string `json:"time"`
	Service  string `json:"service"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Decision string `json:"decision"` // "allow" or "deny"
	Reason   string `json:"reason,omitempty"`
	Status   int    `json:"status,omitempty"`
	Prev     string `json:"prev"`
	MAC      string `json:"mac"`
}

// Log appends entries to a file.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	key  []byte
	prev string
	seq  int64
}

// Open verifies the existing chain and opens the file for appending.
// It refuses to continue if the existing log has been tampered with.
func Open(path string, key []byte) (*Log, error) {
	n, last, err := verify(path, key)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("audit log failed verification (possible tampering): %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if last == "" {
		last = genesis
	}
	return &Log{f: f, key: key, prev: last, seq: int64(n)}, nil
}

// Append writes one entry, filling in Seq, Time, Prev and MAC.
func (l *Log) Append(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.Seq = l.seq
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	if len(e.Path) > 512 {
		e.Path = e.Path[:512] + "…"
	}
	e.Prev = l.prev
	e.MAC = ""
	mac, err := sign(l.key, e)
	if err != nil {
		return err
	}
	e.MAC = mac
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return err
	}
	l.prev = mac
	return nil
}

// Close closes the file.
func (l *Log) Close() error { return l.f.Close() }

// Verify checks the whole chain and returns the number of valid entries.
func Verify(path string, key []byte) (int, error) {
	n, _, err := verify(path, key)
	return n, err
}

func verify(path string, key []byte) (int, string, error) {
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
		e.MAC = ""
		want, err := sign(key, e)
		if err != nil {
			return n - 1, prev, err
		}
		if !hmac.Equal([]byte(got), []byte(want)) {
			return n - 1, prev, fmt.Errorf("line %d: MAC mismatch (entry was edited)", n)
		}
		prev = got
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
