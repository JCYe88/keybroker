package broker

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"keybroker/internal/config"
)

// newSealedHarness builds a sealed broker over the same fake-upstream
// harness as newHarness, then marks it sealed. The audit log stays on
// disk unused: a sealed request must never write to it (AC1).
func newSealedHarness(t *testing.T) (*harness, *Broker) {
	t.Helper()
	h := newHarness(t, nil, nil)
	b := NewSealed(h.cfg, h.upstream.Client().Transport)
	b.SetLock(nil)
	return h, b
}

func sealedRequest(t *testing.T, b *Broker, h *harness) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", "/s/openai/v1/models", nil)
	req.Host = config.DefaultListen
	req.Header.Set("Authorization", "Bearer "+h.phantom)
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, req)
	return rec
}

// TestSealedRefusesWith423AndNoAudit is AC1: a sealed broker refuses every
// proxy request with 423 "broker sealed: run keybroker unlock", the
// upstream is never contacted, and no audit entry is written. Threat: a
// broker started at login must not serve, and its denies must not depend
// on the vault state that is not loaded yet.
func TestSealedRefusesWith423AndNoAudit(t *testing.T) {
	h, b := newSealedHarness(t)
	if !b.Sealed() {
		t.Fatal("fresh NewSealed broker must report sealed")
	}
	rec := sealedRequest(t, b, h)
	if rec.Code != http.StatusLocked {
		t.Fatalf("status %d, want 423", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	errObj, _ := body["error"].(map[string]any)
	if msg := errObj["message"]; msg != SealedMessage {
		t.Fatalf("message = %v, want %q", msg, SealedMessage)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0: a sealed broker must never forward", h.hits.Load())
	}
	// No audit entry: the harness audit file must not exist or stay empty.
	raw, err := os.ReadFile(h.audit)
	if err == nil && len(bytes.TrimSpace(raw)) != 0 {
		t.Fatalf("audit file has content while sealed:\n%s", raw)
	}
	// Status says sealed.
	if got := b.Status(filepath.Join(h.dir, "lock")); got != "sealed" {
		t.Fatalf("status = %q, want sealed", got)
	}
}

// TestUnsealSwapsInServingState is AC3's broker side: after Unseal the next
// request is forwarded with the real key, and the audit log records it.
func TestUnsealSwapsInServingState(t *testing.T) {
	h, b := newSealedHarness(t)
	// Simulate what the control handler does: validated config, secrets,
	// audit log and usage in one swap.
	b.Unseal(h.cfg, map[string]string{"openai": realKey}, h.b.AuditNow(), h.b.UsageNow(), nil)
	if b.Sealed() {
		t.Fatal("broker must not be sealed after Unseal")
	}
	rec := sealedRequest(t, b, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s, want 200", rec.Code, rec.Body)
	}
	if h.hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", h.hits.Load())
	}
	if got := h.lastAuth.Load(); got != "Bearer "+realKey {
		t.Fatalf("upstream got auth %q", got)
	}
	if got := b.Status(filepath.Join(h.dir, "lock")); got != "running" {
		t.Fatalf("status = %q, want running", got)
	}
}

// TestReloadRuntimeSwapsConfigAtomically is AC7's broker side: after
// ReloadRuntime the new config serves and the removed service's token gets
// the bad-token 401, while the usage counters carry over.
func TestReloadRuntimeSwapsConfigAtomically(t *testing.T) {
	h, b := newSealedHarness(t)
	b.Unseal(h.cfg, map[string]string{"openai": realKey}, h.b.AuditNow(), h.b.UsageNow(), nil)

	// One request first so the usage counter moves.
	if rec := sealedRequest(t, b, h); rec.Code != http.StatusOK {
		t.Fatalf("warm-up request: %d", rec.Code)
	}
	before := h.b.UsageNow().Today("openai", time.Now())

	// Build a config without the openai service.
	newCfg := config.New()
	newCfg.Listen = h.cfg.Listen
	tokenB, hashB, err := NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	svcB := &config.Service{
		Name:          "second",
		Upstream:      h.upstream.URL,
		AuthHeader:    "Authorization",
		AuthFormat:    "Bearer {secret}",
		PhantomSHA256: hashB,
		Allow:         []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/v1/"}},
	}
	newCfg.Services[svcB.Name] = svcB
	if err := newCfg.Validate(); err != nil {
		t.Fatal(err)
	}

	b.ReloadRuntime(newCfg, map[string]string{"second": realKey})

	// The old service's token now gets the bad-token 401.
	req := httptest.NewRequest("GET", "/s/openai/v1/models", nil)
	req.Host = config.DefaultListen
	req.Header.Set("Authorization", "Bearer "+h.phantom)
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("removed service token: status %d, want 401", rec.Code)
	}

	// The new service works with its token.
	req2 := httptest.NewRequest("GET", "/s/second/v1/models", nil)
	req2.Host = config.DefaultListen
	req2.Header.Set("Authorization", "Bearer "+tokenB)
	rec2 := httptest.NewRecorder()
	b.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("new service: status %d body %s, want 200", rec2.Code, rec2.Body)
	}

	// The usage counter for the old service survived the reload untouched.
	if after := h.b.UsageNow().Today("openai", time.Now()); after != before {
		t.Fatalf("usage moved %d -> %d across reload; counters must carry over", before, after)
	}
}

// TestStatusReportsLockedFromLockFile is AC6's status side: with the lock
// file present and the broker unsealed, status answers "locked" and the
// request path answers 423 locked. Status is a pure read: it must not trip
// the latch or create the lock's in-memory state.
func TestStatusReportsLockedFromLockFile(t *testing.T) {
	h, b := newSealedHarness(t)
	lockPath := filepath.Join(h.dir, "lock")
	lockID := repeat("a", 64)
	if err := WriteLock(lockPath, LockRecord{ID: lockID, Created: NowRFC3339()}); err != nil {
		t.Fatal(err)
	}
	b.Unseal(h.cfg, map[string]string{"openai": realKey}, h.b.AuditNow(), h.b.UsageNow(), NewLock(lockPath, filepath.Join(h.dir, "unlock"), h.auditKey, &bytes.Buffer{}))
	if got := b.Status(filepath.Join(h.dir, "lock")); got != "locked" {
		t.Fatalf("status = %q, want locked", got)
	}
	rec := sealedRequest(t, b, h)
	if rec.Code != http.StatusLocked {
		t.Fatalf("locked broker: status %d, want 423", rec.Code)
	}
	var body map[string]any
	json.Unmarshal(rec.Body.Bytes(), &body)
	errObj, _ := body["error"].(map[string]any)
	if msg := errObj["message"]; msg == SealedMessage {
		t.Fatal("a locked (not sealed) broker must not answer with the sealed message")
	}
	if h.hits.Load() != 0 {
		t.Fatal("locked broker forwarded a request")
	}
}

func repeat(s string, n int) string {
	out := make([]byte, 0, n*len(s))
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}
