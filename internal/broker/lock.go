package broker

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"keybroker/internal/fsutil"
)

// The panic button: `keybroker lock` writes a lock file the broker checks
// on every request. Once the broker has seen the lock it latches the state
// in memory, so deleting the lock file does not unlock a running broker;
// only a valid unlock proof (the lock id plus an HMAC over it, keyed with
// the vault's audit key) clears the latch. Threat: a hijacked agent with
// shell access to the home directory cannot unlock by touching files; it
// still needs the passphrase, because the proof MAC is keyed with a value
// only the unlocked vault holds in memory.

// unlockMACPrefix domain-separates the unlock MAC so it can never equal an
// audit-chain MAC or any other HMAC keybroker computes with the same key.
const unlockMACPrefix = "keybroker-unlock-v1\n"

// LockRecord is the JSON format of <home>/lock (decision D5). Exported so
// `keybroker lock` writes exactly what the broker reads; the format is a
// contract, not an implementation detail.
type LockRecord struct {
	ID      string `json:"id"`      // 64 hex chars from 32 crypto/rand bytes
	Created string `json:"created"` // RFC3339 UTC
}

// UnlockRecord is the JSON format of <home>/unlock (decision D5): the lock
// id plus a MAC over "keybroker-unlock-v1\n" + id, keyed with the vault's
// audit key. Exported so `keybroker unlock` writes exactly what the broker
// verifies.
type UnlockRecord struct {
	ID  string `json:"id"`
	MAC string `json:"mac"`
}

// ReadLock reads and parses a lock file. It returns an error for a missing
// file and for anything unparsable, including an id that is not 64 hex
// characters: the caller treats every non-not-exist error as locked
// (decision D4, fail closed).
func ReadLock(path string) (*LockRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rec LockRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("parse lock file: %w", err)
	}
	// The id must be 64 hex characters that decode to 32 bytes: a valid
	// id comes from crypto/rand and nothing else may latch a broker.
	idBytes, err := hex.DecodeString(rec.ID)
	if err != nil || len(idBytes) != 32 {
		return nil, errors.New("lock file id is not 64 hex characters")
	}
	return &rec, nil
}

// WriteLock writes a lock file atomically with 0600 permissions.
func WriteLock(path string, rec LockRecord) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, append(raw, '\n'))
}

// WriteUnlock writes an unlock proof atomically with 0600 permissions.
func WriteUnlock(path string, rec UnlockRecord) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, append(raw, '\n'))
}

// UnlockMAC returns the hex MAC that proves the holder of auditKey asked
// to unlock the given lock id. `keybroker unlock` computes it after the
// vault opens; the broker recomputes it and compares with hmac.Equal.
func UnlockMAC(auditKey []byte, id string) string {
	m := hmac.New(sha256.New, auditKey)
	m.Write([]byte(unlockMACPrefix + id))
	return hex.EncodeToString(m.Sum(nil))
}

// NewLockID returns 64 hex characters from 32 crypto/rand bytes.
func NewLockID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate lock id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// NowRFC3339 stamps the lock file's created field, UTC for one format on
// every machine.
func NowRFC3339() string { return time.Now().UTC().Format(time.RFC3339) }

// Lock is the broker's view of the panic button. The latch, once set,
// survives deletion of the lock file: only a valid unlock proof clears it.
// The mutex guards the latch because ServeHTTP runs on many goroutines.
type Lock struct {
	lockPath   string
	unlockPath string
	auditKey   []byte
	stderr     io.Writer

	mu    sync.Mutex
	latch bool // seen the lock; deleting the file does not undo this
	id    string
}

// NewLock builds the panic-button check for a broker. auditKey is the
// vault's audit key: only the passphrase holder can produce a proof the
// broker accepts, so file edits alone cannot unlock. stderr receives the
// one latch line and the one unlock line; nil means os.Stderr.
func NewLock(lockPath, unlockPath string, auditKey []byte, stderr io.Writer) *Lock {
	if stderr == nil {
		stderr = os.Stderr
	}
	return &Lock{
		lockPath:   lockPath,
		unlockPath: unlockPath,
		auditKey:   auditKey,
		stderr:     stderr,
	}
}

// Locked reports whether the broker must deny every request right now. It
// re-reads the lock file on every call, so a lock created while the broker
// runs takes effect on the next request (decision D2). Fail closed on
// every error except "the lock file does not exist": an unreadable,
// wrongly permissioned or unparsable lock file latches the lock with an
// empty id, which no proof can name, so the owner must fix or delete the
// file and restart the broker (decision D4).
func (l *Lock) Locked() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.latch {
		return l.checkUnlockProof()
	}
	// The lock file gets the same permission check as every other home
	// file: a file readable by other users is not trusted (D4).
	if err := fsutil.CheckPrivate(l.lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		l.latch, l.id = true, ""
		fmt.Fprintln(l.stderr, "keybroker: broker is locked; run keybroker unlock")
		return true
	}
	rec, err := ReadLock(l.lockPath)
	switch {
	case err == nil:
		l.latch, l.id = true, rec.ID
		fmt.Fprintln(l.stderr, "keybroker: broker is locked; run keybroker unlock")
		return true
	case errors.Is(err, os.ErrNotExist):
		// No lock: drop an unlock file left over from an earlier
		// lock/unlock cycle so a stale proof is never consumed later
		// (decision D8). Best effort: a stale file cannot unlock
		// anything by itself.
		_ = os.Remove(l.unlockPath) // stale-proof cleanup; failure is harmless
		return false
	default:
		// Unreadable, unsafe permissions or unparsable: latch with an
		// empty id, which stays locked until a restart (decision D4).
		l.latch, l.id = true, ""
		fmt.Fprintln(l.stderr, "keybroker: broker is locked; run keybroker unlock")
		return true
	}
}

// checkUnlockProof decides whether an unlock proof clears the latch. The
// caller holds mu. A missing file, malformed JSON, a wrong id, a bad MAC or
// unsafe file permissions all leave the broker locked: the file stays on
// disk so the owner can inspect it. Threat: anyone who can write into the
// home directory can drop a proof file, but only the passphrase holder can
// produce one whose MAC verifies.
func (l *Lock) checkUnlockProof() bool {
	if err := fsutil.CheckPrivate(l.unlockPath); err != nil {
		// Not-exist is the normal waiting state; any other error
		// (unsafe permissions, stat failure) means ignore the file
		// and stay locked.
		return true
	}
	raw, err := os.ReadFile(l.unlockPath)
	if err != nil {
		return true // vanished or unreadable since the check: stay locked
	}
	var rec UnlockRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return true
	}
	if rec.ID == "" || rec.ID != l.id {
		// An empty id never matches, including the empty id a corrupted
		// lock file latches with: that broker stays locked until the
		// owner deletes the file and restarts.
		return true
	}
	// Constant-time comparison: the MAC is secret-derived.
	if !hmac.Equal([]byte(rec.MAC), []byte(UnlockMAC(l.auditKey, rec.ID))) {
		return true
	}
	// A valid proof is the one thing that may clear the latch (D1).
	l.latch = false
	_ = os.Remove(l.unlockPath) // proof consumed; a failed remove is cleaned up when the next lock cycle sees no lock file
	fmt.Fprintln(l.stderr, "keybroker: broker is unlocked")
	return false
}
