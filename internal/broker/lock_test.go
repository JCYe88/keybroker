package broker

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"keybroker/internal/audit"
)

// lockHarness returns a harness whose broker has the panic button attached,
// plus the lock and unlock file paths inside its temp dir and a stderr
// buffer that captures the latch and unlock lines.
func lockHarness(t *testing.T) (*harness, *bytes.Buffer, string, string) {
	t.Helper()
	h := newHarness(t, nil, nil)
	lockPath := filepath.Join(h.dir, "lock")
	unlockPath := filepath.Join(h.dir, "unlock")
	var stderr bytes.Buffer
	h.b.stderr = &stderr // latch, unlock and decoy-alert lines all land here
	h.b.SetLock(NewLock(lockPath, unlockPath, h.auditKey, &stderr))
	return h, &stderr, lockPath, unlockPath
}

// writeLockFile places a valid lock file with a known id.
func writeLockFile(t *testing.T, path, id string) {
	t.Helper()
	if err := WriteLock(path, LockRecord{ID: id, Created: "2026-01-02T03:04:05Z"}); err != nil {
		t.Fatal(err)
	}
}

// writeUnlockProof places an unlock proof with the given id, MAC computed
// with the harness audit key unless mac is set (a test may pass a wrong MAC
// or an empty one to mean "use the given id's MAC").
func writeUnlockProof(t *testing.T, path, id, mac string) {
	t.Helper()
	if err := WriteUnlock(path, UnlockRecord{ID: id, MAC: mac}); err != nil {
		t.Fatal(err)
	}
}

const wantLockedMessage = "keybroker is locked; the owner must run keybroker unlock"

func wantLockedResponse(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusLocked {
		t.Fatalf("status %d body %s, want 423", rec.Code, rec.Body)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %s is not JSON: %v", rec.Body, err)
	}
	errObj, _ := body["error"].(map[string]any)
	if got := errObj["message"]; got != wantLockedMessage {
		t.Errorf("message = %v, want %q", got, wantLockedMessage)
	}
}

// TestLockedBrokerDeniesEverything is AC2: with the lock file present, the
// first request after it appears gets 423 with the D3 message, even with a
// valid phantom token; the transport is never called and the daily cap is
// not charged.
func TestLockedBrokerDeniesEverything(t *testing.T) {
	h, _, lockPath, _ := lockHarness(t)
	writeLockFile(t, lockPath, strings.Repeat("a", 64))
	before := h.b.UsageNow().Today("openai", time.Now())

	rec := h.do("GET", "/s/openai/v1/models", h.bearer())
	wantLockedResponse(t, rec)
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	if after := h.b.UsageNow().Today("openai", time.Now()); after != before {
		t.Errorf("usage counter moved from %d to %d, locked requests must not charge the cap", before, after)
	}
}

// TestLockedDenialAuditEntry is AC3: the locked denial is audited as deny /
// "broker locked" / 423 and the chain verifies over it.
func TestLockedDenialAuditEntry(t *testing.T) {
	h, _, lockPath, _ := lockHarness(t)
	writeLockFile(t, lockPath, strings.Repeat("a", 64))
	h.do("GET", "/s/openai/v1/models", h.bearer())

	var got []audit.Entry
	n, err := audit.Walk(h.audit, h.auditKey, func(e audit.Entry) error {
		got = append(got, e)
		return nil
	})
	if err != nil {
		t.Fatalf("audit chain must verify over a locked denial: %v", err)
	}
	if n != 1 || len(got) != 1 {
		t.Fatalf("entries = %d, want exactly 1", n)
	}
	e := got[0]
	if e.Decision != "deny" || e.Reason != "broker locked" || e.Status != http.StatusLocked {
		t.Errorf("entry = %+v, want deny / broker locked / 423", e)
	}
	if _, err := audit.Verify(h.audit, h.auditKey); err != nil {
		t.Fatalf("audit.Verify failed: %v", err)
	}
}

// TestDecoyWhileLocked is AC4: a decoy request while locked still alerts on
// stderr, is audited as a decoy, and gets the same 423 through the deny()
// path.
func TestDecoyWhileLocked(t *testing.T) {
	h, stderr, lockPath, _ := lockHarness(t)
	decoy := h.addDecoy("old-env-file")
	writeLockFile(t, lockPath, strings.Repeat("a", 64))

	rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + decoy})
	wantLockedResponse(t, rec)
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	if out := stderr.String(); !strings.Contains(out, "keybroker ALERT:") || !strings.Contains(out, "old-env-file") {
		t.Errorf("stderr = %q, want the decoy alert naming the label", out)
	}
	var got []audit.Entry
	n, err := audit.Walk(h.audit, h.auditKey, func(e audit.Entry) error {
		got = append(got, e)
		return nil
	})
	if err != nil || n != 1 || len(got) != 1 {
		t.Fatalf("walk: n=%d err=%v", n, err)
	}
	e := got[0]
	if e.Decision != "decoy" || e.Status != http.StatusLocked {
		t.Errorf("entry = %+v, want decoy / 423", e)
	}
	if !strings.Contains(e.Reason, "old-env-file") || !strings.Contains(e.Reason, "broker locked") {
		t.Errorf("reason = %q, want the label plus the locked reason", e.Reason)
	}
}

// TestLockFileDeletedAfterLatchStillLocked is AC5: deleting the lock file
// does not unlock a latched broker; only a valid proof does.
func TestLockFileDeletedAfterLatchStillLocked(t *testing.T) {
	h, _, lockPath, _ := lockHarness(t)
	writeLockFile(t, lockPath, strings.Repeat("a", 64))
	wantLockedResponse(t, h.do("GET", "/s/openai/v1/models", h.bearer())) // latches

	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	wantLockedResponse(t, h.do("GET", "/s/openai/v1/models", h.bearer()))
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
}

// TestValidUnlockProofUnlocks is AC7: a proof with the matching id and a
// correct MAC clears the latch on the next request, the broker removes the
// proof file, prints exactly one unlock line, and the request proceeds.
func TestValidUnlockProofUnlocks(t *testing.T) {
	h, stderr, lockPath, unlockPath := lockHarness(t)
	id := strings.Repeat("a", 64)
	writeLockFile(t, lockPath, id)
	wantLockedResponse(t, h.do("GET", "/s/openai/v1/models", h.bearer())) // latches

	writeUnlockProof(t, unlockPath, id, UnlockMAC(h.auditKey, id))
	rec := h.do("GET", "/s/openai/v1/models", h.bearer())
	if rec.Code != 200 {
		t.Fatalf("after unlock: status %d body %s, want 200", rec.Code, rec.Body)
	}
	if _, err := os.Stat(unlockPath); !os.IsNotExist(err) {
		t.Errorf("unlock file still present after consumption (stat err %v)", err)
	}
	unlocks := 0
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.Contains(line, "unlocked") {
			unlocks++
		}
	}
	if unlocks != 1 {
		t.Errorf("stderr has %d unlock lines, want exactly 1:\n%s", unlocks, stderr.String())
	}
	// The id and the MAC must never appear in stderr (D6).
	if strings.Contains(stderr.String(), id) || strings.Contains(stderr.String(), UnlockMAC(h.auditKey, id)) {
		t.Errorf("stderr leaked the lock id or the proof MAC:\n%s", stderr.String())
	}
}

// TestUnlockOrderRemovesLockBeforeProof pins the order `unlock` performs:
// lock file gone, then proof present. A request landing between the two
// file operations must not leave the broker locked with no proof: with the
// lock file already removed, the latched broker waits for the proof and
// clears on it, and stays cleared.
func TestUnlockOrderRemovesLockBeforeProof(t *testing.T) {
	h, _, lockPath, unlockPath := lockHarness(t)
	id := strings.Repeat("a", 64)
	writeLockFile(t, lockPath, id)

	if !h.b.LockNow().Locked() {
		t.Fatal("want locked with the lock file present")
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	// The latch survives the file's deletion (AC5); no proof exists yet.
	if !h.b.LockNow().Locked() {
		t.Fatal("a latched broker must stay locked after the lock file is deleted")
	}
	writeUnlockProof(t, unlockPath, id, UnlockMAC(h.auditKey, id))
	if h.b.LockNow().Locked() {
		t.Fatal("want unlocked once the valid proof appears")
	}
	if h.b.LockNow().Locked() {
		t.Fatal("want still unlocked on the next check")
	}
	// The request path agrees: the next request proceeds.
	if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != 200 {
		t.Fatalf("status %d body %s, want 200", rec.Code, rec.Body)
	}
}

// TestBadUnlockProofsStayLocked is AC7's attack side: a proof with a wrong
// id, a bad MAC, malformed JSON or unsafe file permissions keeps the broker
// locked.
func TestBadUnlockProofsStayLocked(t *testing.T) {
	id := strings.Repeat("a", 64)
	cases := []struct {
		name  string
		proof UnlockRecord
		perm  os.FileMode
		raw   string // when set, written verbatim instead of marshalling proof
	}{
		{name: "proof for another lock's id", proof: UnlockRecord{ID: strings.Repeat("b", 64), MAC: UnlockMAC(nil, strings.Repeat("b", 64))}, perm: 0o600},
		{name: "empty id", proof: UnlockRecord{ID: "", MAC: strings.Repeat("0", 64)}, perm: 0o600},
		{name: "bad MAC", proof: UnlockRecord{ID: id, MAC: strings.Repeat("0", 64)}, perm: 0o600},
		{name: "MAC keyed with another key", proof: UnlockRecord{ID: id, MAC: UnlockMAC([]byte(strings.Repeat("x", 32)), id)}, perm: 0o600},
		{name: "malformed JSON", raw: `{"id":`, perm: 0o600},
		{name: "unsafe permissions", proof: UnlockRecord{ID: id, MAC: UnlockMAC(nil, "")}, perm: 0o644},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, stderr, lockPath, unlockPath := lockHarness(t)
			writeLockFile(t, lockPath, id)
			wantLockedResponse(t, h.do("GET", "/s/openai/v1/models", h.bearer())) // latches

			if tc.raw != "" {
				if err := os.WriteFile(unlockPath, []byte(tc.raw), tc.perm); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := WriteUnlock(unlockPath, tc.proof); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(unlockPath, tc.perm); err != nil {
					t.Fatal(err)
				}
			}
			stderr.Reset()
			wantLockedResponse(t, h.do("GET", "/s/openai/v1/models", h.bearer()))
			if h.hits.Load() != 0 {
				t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
			}
			if strings.Contains(stderr.String(), "unlocked") {
				t.Errorf("broker reported an unlock for a bad proof:\n%s", stderr.String())
			}
		})
	}
}

// TestUnparsableAndUnreadableLockFilesStayLocked is AC9 and D4: a lock file
// that cannot be read or parsed latches the broker with an empty id, which
// no proof can clear; the broker stays at 423 until it restarts.
func TestUnparsableAndUnreadableLockFilesStayLocked(t *testing.T) {
	id := strings.Repeat("a", 64)
	cases := []struct {
		name  string
		write func(t *testing.T, path string)
	}{
		{name: "garbage content", write: func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "id too short", write: func(t *testing.T, path string) {
			if err := WriteLock(path, LockRecord{ID: "abc", Created: "2026-01-02T03:04:05Z"}); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "id not hex", write: func(t *testing.T, path string) {
			if err := WriteLock(path, LockRecord{ID: strings.Repeat("z", 64), Created: "2026-01-02T03:04:05Z"}); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "unsafe permissions", write: func(t *testing.T, path string) {
			writeLockFile(t, path, id)
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _, lockPath, unlockPath := lockHarness(t)
			tc.write(t, lockPath)
			// A perfectly valid proof for the well-formed id must not help:
			// the broker latched with an empty id. Neither may a proof for
			// the empty id itself: empty ids are refused outright.
			writeUnlockProof(t, unlockPath, id, UnlockMAC(h.auditKey, id))
			wantLockedResponse(t, h.do("GET", "/s/openai/v1/models", h.bearer()))
			writeUnlockProof(t, unlockPath, "", UnlockMAC(h.auditKey, ""))
			wantLockedResponse(t, h.do("GET", "/s/openai/v1/models", h.bearer()))
			wantLockedResponse(t, h.do("GET", "/s/openai/v1/models", h.bearer()))
			if h.hits.Load() != 0 {
				t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
			}
		})
	}
}

// TestBrokenAuditWhileLockedGives503 pins the check order from D3: the
// audit-log check runs before the lock check, so a broken audit log still
// answers 503 while locked.
func TestBrokenAuditWhileLockedGives503(t *testing.T) {
	h, _, lockPath, _ := lockHarness(t)
	writeLockFile(t, lockPath, strings.Repeat("a", 64))
	h.b.setAudit(closingLog(t))

	// The first request still passes the audit check (nothing has failed
	// yet) and answers 423; its own deny entry fails to write and trips the
	// stop. From the next request on, the audit check comes first (D3) and
	// the answer is 503.
	wantLockedResponse(t, h.do("GET", "/s/openai/v1/models", h.bearer()))
	rec := h.do("GET", "/s/openai/v1/models", h.bearer())
	wantAuditRefusal(t, rec)
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
}

// TestBrokerBuiltWithLockFileStartsLocked is AC8: a broker that starts with
// the lock file present answers 423 from the first request and says so on
// stderr, without printing the id (D6).
func TestBrokerBuiltWithLockFileStartsLocked(t *testing.T) {
	h, stderr, lockPath, _ := lockHarness(t)
	id := strings.Repeat("c", 64)
	writeLockFile(t, lockPath, id)

	wantLockedResponse(t, h.do("GET", "/s/openai/v1/models", h.bearer()))
	out := stderr.String()
	if !strings.Contains(out, "locked") {
		t.Errorf("stderr = %q, want a line saying the broker is locked", out)
	}
	if strings.Contains(out, id) {
		t.Errorf("stderr leaked the lock id:\n%s", out)
	}
	// The latch line prints once, not once per request.
	h.do("GET", "/s/openai/v1/models", h.bearer())
	if lines := strings.Count(stderr.String(), "broker is locked"); lines != 1 {
		t.Errorf("latch line printed %d times, want 1:\n%s", lines, stderr.String())
	}
}

// TestStaleUnlockFileRemovedWithNoLock is D8: a broker that starts with no
// lock file removes an unlock file left over from an earlier cycle and runs
// unlocked.
func TestStaleUnlockFileRemovedWithNoLock(t *testing.T) {
	h, _, _, unlockPath := lockHarness(t)
	writeUnlockProof(t, unlockPath, strings.Repeat("d", 64), strings.Repeat("e", 64))

	rec := h.do("GET", "/s/openai/v1/models", h.bearer())
	if rec.Code != 200 {
		t.Fatalf("status %d body %s, want 200 (unlocked)", rec.Code, rec.Body)
	}
	if _, err := os.Stat(unlockPath); !os.IsNotExist(err) {
		t.Errorf("stale unlock file not removed (stat err %v)", err)
	}
}
