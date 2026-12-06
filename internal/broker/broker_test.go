package broker

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"keybroker/internal/audit"
	"keybroker/internal/config"
)

// errFailingTransport fails every request so tests can trigger the transport
// error path without touching the network.
type errFailingTransport struct{}

func (errFailingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("dial failed in test")
}

const realKey = "sk-real-SECRET-1234567890abcdef"

type harness struct {
	t        *testing.T
	b        *Broker
	cfg      *config.Config
	upstream *httptest.Server
	phantom  string
	hits     atomic.Int32
	lastAuth atomic.Value
	lastHdrs atomic.Value
	audit    string
	auditKey []byte
	dir      string // t.TempDir holding audit.log, usage.json and the lock files
}

func newHarness(t *testing.T, mutate func(*config.Service), handler http.HandlerFunc) *harness {
	t.Helper()
	h := &harness{t: t}
	if handler == nil {
		handler = func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"ok":true}`)
		}
	}
	h.upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits.Add(1)
		h.lastAuth.Store(r.Header.Get("Authorization"))
		h.lastHdrs.Store(r.Header.Clone())
		handler(w, r)
	}))
	t.Cleanup(h.upstream.Close)

	token, hash, err := NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	h.phantom = token
	svc := &config.Service{
		Name:            "openai",
		Upstream:        h.upstream.URL,
		AuthHeader:      "Authorization",
		AuthFormat:      "Bearer {secret}",
		PhantomSHA256:   hash,
		Allow:           []config.Rule{{Methods: []string{"GET", "POST"}, PathPrefix: "/v1/"}},
		DailyRequestCap: 100,
	}
	if mutate != nil {
		mutate(svc)
	}
	cfg := config.New()
	cfg.Services[svc.Name] = svc
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	h.dir = dir
	h.audit = filepath.Join(dir, "audit.log")
	h.auditKey = []byte(strings.Repeat("k", 32))
	log, err := audit.Open(h.audit, h.auditKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	u, err := LoadUsage(filepath.Join(dir, "usage.json"), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	h.b = New(cfg, map[string]string{svc.Name: realKey}, log, u, h.upstream.Client().Transport)
	h.cfg = cfg
	return h
}

// addDecoy registers a decoy in the harness config and returns the decoy
// token so a test can present it. The config is revalidated so a decoy
// rule violation fails the test at setup, not inside ServeHTTP.
func (h *harness) addDecoy(label string) string {
	t := h.t
	t.Helper()
	token, hash, err := NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	h.cfg.Decoys = append(h.cfg.Decoys, config.Decoy{
		Label:         label,
		PhantomSHA256: hash,
		Created:       "2026-01-02T03:04:05Z",
	})
	if err := h.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return token
}

func (h *harness) do(method, target string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = config.DefaultListen
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.b.ServeHTTP(rec, req)
	return rec
}

func (h *harness) bearer() map[string]string {
	return map[string]string{"Authorization": "Bearer " + h.phantom}
}

func TestInjectsRealKeyAndStripsPhantom(t *testing.T) {
	h := newHarness(t, nil, nil)
	rec := h.do("POST", "/s/openai/v1/chat/completions?x=1", h.bearer())
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if got := h.lastAuth.Load(); got != "Bearer "+realKey {
		t.Fatalf("upstream got auth %q", got)
	}
	hdrs := h.lastHdrs.Load().(http.Header)
	for k, vals := range hdrs {
		for _, v := range vals {
			if strings.Contains(v, h.phantom) {
				t.Fatalf("phantom leaked upstream in header %s", k)
			}
		}
	}
}

func TestWrongOrMissingPhantomIsRejected(t *testing.T) {
	h := newHarness(t, nil, nil)
	for _, hdr := range []map[string]string{
		nil,
		{"Authorization": "Bearer kb_wrongtoken"},
		{"Authorization": "Bearer " + realKey}, // the real key itself must not work as a token
	} {
		rec := h.do("GET", "/s/openai/v1/models", hdr)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("hdr %v: want 401, got %d", hdr, rec.Code)
		}
	}
	if h.hits.Load() != 0 {
		t.Fatal("upstream must not be called for rejected requests")
	}
}

func TestUnknownServiceLooksLikeBadToken(t *testing.T) {
	h := newHarness(t, nil, nil)
	rec := h.do("GET", "/s/nope/v1/models", h.bearer())
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
}

func TestPolicyBlocksMethodAndPath(t *testing.T) {
	h := newHarness(t, nil, nil)
	if rec := h.do("DELETE", "/s/openai/v1/files/abc", h.bearer()); rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE: want 403, got %d", rec.Code)
	}
	if rec := h.do("GET", "/s/openai/admin/keys", h.bearer()); rec.Code != http.StatusForbidden {
		t.Fatalf("path outside /v1/: want 403, got %d", rec.Code)
	}
	if h.hits.Load() != 0 {
		t.Fatal("upstream must not be called when policy denies")
	}
}

func TestPathTricksAreRejected(t *testing.T) {
	h := newHarness(t, nil, nil)
	for _, p := range []string{
		"/s/openai/v1/../admin",
		"/s/openai/v1/./models",
		"/s/openai/v1//models",
		"/s/openai/v1%2F..%2Fadmin",
		"/x/openai/v1/models",
	} {
		rec := h.do("GET", p, h.bearer())
		if rec.Code == 200 {
			t.Fatalf("%s: should be rejected, got 200", p)
		}
	}
	if h.hits.Load() != 0 {
		t.Fatal("upstream must not be called for path tricks")
	}
}

func TestDNSRebindingAndBrowserRequestsBlocked(t *testing.T) {
	h := newHarness(t, nil, nil)
	req := httptest.NewRequest("GET", "/s/openai/v1/models", nil)
	req.Host = "evil.example.com:8787"
	req.Header.Set("Authorization", "Bearer "+h.phantom)
	rec := httptest.NewRecorder()
	h.b.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad host: want 403, got %d", rec.Code)
	}
	hdr := h.bearer()
	hdr["Origin"] = "https://evil.example.com"
	if rec := h.do("GET", "/s/openai/v1/models", hdr); rec.Code != http.StatusForbidden {
		t.Fatalf("origin: want 403, got %d", rec.Code)
	}
	hdr = h.bearer()
	hdr["Sec-Fetch-Site"] = "cross-site"
	if rec := h.do("GET", "/s/openai/v1/models", hdr); rec.Code != http.StatusForbidden {
		t.Fatalf("sec-fetch-site: want 403, got %d", rec.Code)
	}
}

func TestDailyCap(t *testing.T) {
	h := newHarness(t, func(s *config.Service) { s.DailyRequestCap = 2 }, nil)
	for i := 0; i < 2; i++ {
		if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != 200 {
			t.Fatalf("request %d: got %d", i, rec.Code)
		}
	}
	if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd request: want 429, got %d", rec.Code)
	}
	if h.hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want 2", h.hits.Load())
	}
}

// TestDailyCapHoldsAcrossUTCDateChange proves the cap counts the local day,
// not the UTC day: a service at its cap in Los_Angeles keeps returning 429
// after 00:00 UTC (16:00 PST, still the same local day) and the upstream
// receives no extra request.
func TestDailyCapHoldsAcrossUTCDateChange(t *testing.T) {
	h := newHarness(t, func(s *config.Service) { s.DailyRequestCap = 2 }, nil)
	// Build a Usage in Los Angeles directly, like the harness does, but with
	// the zone caps must reset in.
	la, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	u, err := LoadUsage(filepath.Join(h.t.TempDir(), "usage-la.json"), la)
	if err != nil {
		t.Fatal(err)
	}
	h.b.setUsage(u)
	h.b.now = func() time.Time { return time.Date(2026, 12, 6, 15, 30, 0, 0, la) }

	for i := 0; i < 2; i++ {
		if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != 200 {
			t.Fatalf("request %d: got %d", i, rec.Code)
		}
	}
	// 16:30 PST on 2026-12-06 is 00:30 UTC on 2026-12-07.
	h.b.now = func() time.Time { return time.Date(2026, 12, 6, 16, 30, 0, 0, la) }
	if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("after 00:00 UTC: want 429, got %d", rec.Code)
	}
	if h.hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want 2", h.hits.Load())
	}
}

func TestEchoedSecretIsRedactedEvenAcrossChunks(t *testing.T) {
	// A malicious or buggy upstream echoes the key, split across two flushes,
	// and also in a header.
	h := newHarness(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Debug", "key="+realKey)
		f := w.(http.Flusher)
		half := len(realKey) / 2
		io.WriteString(w, "data: your key is "+realKey[:half])
		f.Flush()
		io.WriteString(w, realKey[half:]+" ok\n\n")
		f.Flush()
	})
	srv := httptest.NewServer(h.b)
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/s/openai/v1/stream", nil)
	req.Host = config.DefaultListen
	req.Header.Set("Authorization", "Bearer "+h.phantom)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), realKey) || strings.Contains(resp.Header.Get("X-Debug"), realKey) {
		t.Fatalf("secret leaked to client: body=%q hdr=%q", body, resp.Header.Get("X-Debug"))
	}
	if !strings.Contains(string(body), string(redactedMarker)) {
		t.Fatalf("expected redaction marker, got %q", body)
	}
}

func TestAnthropicStyleHeader(t *testing.T) {
	var gotKey atomic.Value
	h := newHarness(t, func(s *config.Service) {
		s.Name = "anthropic"
		s.AuthHeader = "x-api-key"
		s.AuthFormat = "{secret}"
	}, func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("X-Api-Key"))
		io.WriteString(w, "{}")
	})
	rec := h.do("POST", "/s/anthropic/v1/messages", map[string]string{"x-api-key": h.phantom})
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if gotKey.Load() != realKey {
		t.Fatalf("upstream got x-api-key %q", gotKey.Load())
	}
}

func TestAuditLogRecordsAndDetectsTampering(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.do("GET", "/s/openai/v1/models", h.bearer())
	h.do("DELETE", "/s/openai/v1/files/x", h.bearer())
	// KB-006 logs allowed requests before forwarding, so one good request
	// writes an "allow" entry and the upstream result writes an "upstream"
	// entry; the denied request adds a third entry.
	n, err := audit.Verify(h.audit, h.auditKey)
	if err != nil || n != 3 {
		t.Fatalf("verify: n=%d err=%v", n, err)
	}
	raw, _ := os.ReadFile(h.audit)
	if strings.Contains(string(raw), realKey) || strings.Contains(string(raw), h.phantom) {
		t.Fatal("audit log must never contain secrets or tokens")
	}
	// Change "allow" to "deny" on the first line: verification must fail.
	tampered := strings.Replace(string(raw), `"decision":"allow"`, `"decision":"deny"`, 1)
	if err := os.WriteFile(h.audit, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(h.audit, h.auditKey); err == nil {
		t.Fatal("tampered log should fail verification")
	}
	// Deleting a line must also fail.
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Scan()
	sc.Scan()
	if err := os.WriteFile(h.audit, []byte(sc.Text()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(h.audit, h.auditKey); err == nil {
		t.Fatal("log with a deleted entry should fail verification")
	}
}

// closingLog simulates a broken audit writer (full disk, deleted file):
// the log is real but its file is closed, so every Append fails.
func closingLog(t *testing.T) *audit.Log {
	t.Helper()
	l, err := audit.Open(filepath.Join(t.TempDir(), "audit.log"), []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return l
}

func wantAuditRefusal(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d body %s, want 503", rec.Code, rec.Body)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %s is not JSON: %v", rec.Body, err)
	}
	err, _ := body["error"].(map[string]any)
	if got := err["message"]; got != auditUnavailable {
		t.Errorf("message = %v, want %q", got, auditUnavailable)
	}
}

// TestAuditFailureBlocksForwarding is the fail-closed attack test: with a
// broken audit log a valid, fully authorized request must be refused with
// 503 and must never reach the upstream, or a full disk would let unlimited
// unlogged calls through with real keys.
func TestAuditFailureBlocksForwarding(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.b.setAudit(closingLog(t))
	var stderr bytes.Buffer
	h.b.stderr = &stderr

	rec := h.do("GET", "/s/openai/v1/models", h.bearer())
	wantAuditRefusal(t, rec)
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	for name, vals := range rec.Header() {
		for _, v := range vals {
			if strings.Contains(v, realKey) || strings.Contains(v, h.phantom) {
				t.Fatalf("secret leaked in response header %s", name)
			}
		}
	}
	if strings.Contains(rec.Body.String(), realKey) || strings.Contains(rec.Body.String(), h.phantom) {
		t.Fatalf("secret leaked in response body %s", rec.Body)
	}
	if out := stderr.String(); out == "" || !strings.Contains(out, "refused") {
		t.Fatalf("stderr = %q, want one line saying requests are refused", out)
	}
}

// TestAuditFailureStopsLaterRequests proves the stop applies to every
// request, not just allowed ones: after the trip even a bad-token or
// over-cap request gets 503 and no check runs, so no cap charge lands.
func TestAuditFailureStopsLaterRequests(t *testing.T) {
	h := newHarness(t, func(s *config.Service) { s.DailyRequestCap = 1 }, nil)
	h.b.setAudit(closingLog(t))

	if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != 503 {
		t.Fatalf("trip request: want 503, got %d", rec.Code)
	}
	before := h.b.UsageNow().Today("openai", time.Now())
	if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); !strings.Contains(rec.Body.String(), auditUnavailable) || rec.Code != 503 {
		t.Fatalf("valid request after trip: want 503, got %d", rec.Code)
	}
	if rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer kb_EXAMPLE"}); rec.Code != 503 {
		t.Fatalf("bad-token request after trip: want 503, got %d", rec.Code)
	}
	if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != 503 {
		t.Fatalf("over-cap request after trip: want 503, got %d", rec.Code)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	if after := h.b.UsageNow().Today("openai", time.Now()); after != before {
		t.Errorf("usage counter moved from %d to %d, refused requests must not charge the cap", before, after)
	}
}

// TestDenyEntryFailureKeepsDenyStatus: the request whose own deny entry
// fails still gets its original deny status; the stop starts with the next
// request.
func TestDenyEntryFailureKeepsDenyStatus(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.b.setAudit(closingLog(t))

	rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer kb_EXAMPLE"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad-token request with broken log: want 401, got %d", rec.Code)
	}
	if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("next request: want 503, got %d", rec.Code)
	}
}

// TestNilAuditLogFailsClosed: a broker built without an audit log refuses
// everything, because nothing it forwards would be recorded.
func TestNilAuditLogFailsClosed(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.b.setAudit(nil)

	rec := h.do("GET", "/s/openai/v1/models", h.bearer())
	wantAuditRefusal(t, rec)
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
}

// TestAllowThenUpstreamEntries pins the KB-006 log shape: one allowed
// request writes an "allow" entry (status 0, written before forwarding) and
// then an "upstream" entry with the upstream's status.
func TestAllowThenUpstreamEntries(t *testing.T) {
	h := newHarness(t, nil, nil)
	rec := h.do("GET", "/s/openai/v1/models", h.bearer())
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	var got []audit.Entry
	n, err := audit.Walk(h.audit, h.auditKey, func(e audit.Entry) error {
		got = append(got, e)
		return nil
	})
	if err != nil || n != 2 || len(got) != 2 {
		t.Fatalf("walk: n=%d err=%v", n, err)
	}
	if got[0].Decision != "allow" || got[0].Status != 0 {
		t.Errorf("entry 1 = %+v, want allow with status 0", got[0])
	}
	if got[1].Decision != "upstream" || got[1].Status != 200 {
		t.Errorf("entry 2 = %+v, want upstream with status 200", got[1])
	}
}

// TestUpstreamFailureEntry: a transport error still answers 502, and the
// log records it as an upstream entry rather than a deny, matching what
// actually happened.
func TestUpstreamFailureEntry(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.b.transport = errFailingTransport{}

	rec := h.do("GET", "/s/openai/v1/models", h.bearer())
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status %d body %s, want 502", rec.Code, rec.Body)
	}
	var got []audit.Entry
	n, err := audit.Walk(h.audit, h.auditKey, func(e audit.Entry) error {
		got = append(got, e)
		return nil
	})
	if err != nil || n != 2 || len(got) != 2 {
		t.Fatalf("walk: n=%d err=%v", n, err)
	}
	last := got[1]
	if last.Decision != "upstream" || last.Status != 502 || last.Reason != "upstream request failed" {
		t.Errorf("last entry = %+v, want upstream/502/upstream request failed", last)
	}
}

// TestAuditFailureStderrOnce: the user sees exactly one line no matter how
// many requests arrive after the stop, so the terminal is not flooded.
func TestAuditFailureStderrOnce(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.b.setAudit(closingLog(t))
	var stderr bytes.Buffer
	h.b.stderr = &stderr

	h.do("GET", "/s/openai/v1/models", h.bearer())
	for i := 0; i < 3; i++ {
		h.do("GET", "/s/openai/v1/models", h.bearer())
	}
	lines := strings.Split(strings.TrimRight(stderr.String(), "\n"), "\n")
	if stderr.String() == "" || len(lines) != 1 {
		t.Fatalf("stderr = %q, want exactly one line", stderr.String())
	}
	for _, want := range []string{"refused", "restart"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("stderr line %q missing %q", lines[0], want)
		}
	}
}

// TestLogNilFailsClosed covers the direct path: log with a nil audit log
// returns an error instead of pretending the entry was written.
func TestLogNilFailsClosed(t *testing.T) {
	h := newHarness(t, nil, nil)
	h.b.setAudit(nil)
	if err := h.b.snapshot().log(h.b, audit.Entry{Decision: "allow"}); err == nil {
		t.Fatal("log with nil audit must return an error")
	}
}

func TestRedactorUnit(t *testing.T) {
	var out strings.Builder
	r := newRedactor(&out, "SECRET", nil)
	for _, chunk := range []string{"aaSE", "C", "RETbb", "SECR", "ET"} {
		r.Write([]byte(chunk))
	}
	r.Close()
	want := "aa" + string(redactedMarker) + "bb" + string(redactedMarker)
	if out.String() != want {
		t.Fatalf("got %q want %q", out.String(), want)
	}
}

// TestDecoyNeverForwarded is the attack test for the tripwire: a decoy on
// an allowed path with an allowed method must be denied with the same 401 a
// wrong token gets, must never reach the upstream, and must not charge the
// daily cap.
func TestDecoyNeverForwarded(t *testing.T) {
	h := newHarness(t, nil, nil)
	decoy := h.addDecoy("old-env-file")
	before := h.b.UsageNow().Today("openai", time.Now())

	rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + decoy})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d body %s, want 401", rec.Code, rec.Body)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	if after := h.b.UsageNow().Today("openai", time.Now()); after != before {
		t.Errorf("usage counter moved from %d to %d, a decoy request must not charge the cap", before, after)
	}
}

// TestDecoyResponseMatchesUnknownToken proves D2: at every point of the
// check chain a decoy request answers exactly what a random unknown kb_
// token answers (same status, same body), so the caller learns nothing.
func TestDecoyResponseMatchesUnknownToken(t *testing.T) {
	h := newHarness(t, nil, nil)
	decoy := h.addDecoy("old-env-file")
	randomToken, _, err := NewPhantom()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		method string
		target string
		host   string
		hdr    map[string]string
	}{
		{name: "bad Host header", method: "GET", target: "/s/openai/v1/models", host: "evil.example.com:8787"},
		{name: "Origin header set", method: "GET", target: "/s/openai/v1/models", hdr: map[string]string{"Origin": "https://evil.example.com"}},
		{name: "bad path", method: "GET", target: "/s/openai/v1/../admin"},
		{name: "unknown service", method: "GET", target: "/s/nope/v1/models"},
		{name: "valid service", method: "GET", target: "/s/openai/v1/models"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decoyHdr := map[string]string{"Authorization": "Bearer " + decoy}
			for k, v := range tc.hdr {
				decoyHdr[k] = v
			}
			decRec := h.request(tc.method, tc.target, tc.host, decoyHdr)

			unkHdr := map[string]string{"Authorization": "Bearer " + randomToken}
			for k, v := range tc.hdr {
				unkHdr[k] = v
			}
			unkRec := h.request(tc.method, tc.target, tc.host, unkHdr)

			if decRec.Code != unkRec.Code || decRec.Body.String() != unkRec.Body.String() {
				t.Errorf("decoy answered %d %s, unknown token answered %d %s; they must be identical",
					decRec.Code, decRec.Body, unkRec.Code, unkRec.Body)
			}
		})
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
}

// TestDecoyInAnyHeader proves D3: a decoy in any scanned header marks the
// whole request, even when another header carries a valid phantom token.
// Every variant must be denied, never forwarded, and audited as a decoy.
func TestDecoyInAnyHeader(t *testing.T) {
	decoyLabel := "old-env-file"
	cases := []struct {
		name    string
		authH   string // service auth header used by this case
		headers func(t *testing.T, h *harness, decoy string) map[string]string
	}{
		{
			name:  "valid phantom in Authorization, decoy in X-Api-Key",
			authH: "Authorization",
			headers: func(t *testing.T, h *harness, decoy string) map[string]string {
				return map[string]string{"Authorization": "Bearer " + h.phantom, "X-Api-Key": decoy}
			},
		},
		{
			name:  "valid phantom in X-Api-Key, decoy in Authorization",
			authH: "Authorization",
			headers: func(t *testing.T, h *harness, decoy string) map[string]string {
				return map[string]string{"Authorization": "Bearer " + decoy, "X-Api-Key": h.phantom}
			},
		},
		{
			name:  "decoy in the service auth_header",
			authH: "X-Custom-Auth",
			headers: func(t *testing.T, h *harness, decoy string) map[string]string {
				return map[string]string{"X-Custom-Auth": "Bearer " + decoy}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			authH := tc.authH
			h := newHarness(t, func(s *config.Service) {
				s.AuthHeader = authH
				s.AuthFormat = "Bearer {secret}"
			}, nil)
			decoy := h.addDecoy(decoyLabel)
			before := h.b.UsageNow().Today("openai", time.Now())

			rec := h.do("GET", "/s/openai/v1/models", tc.headers(t, h, decoy))
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status %d body %s, want 401", rec.Code, rec.Body)
			}
			if h.hits.Load() != 0 {
				t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
			}
			if after := h.b.UsageNow().Today("openai", time.Now()); after != before {
				t.Errorf("usage counter moved from %d to %d, a decoy request must not charge the cap", before, after)
			}

			var got []audit.Entry
			n, err := audit.Walk(h.audit, h.auditKey, func(e audit.Entry) error {
				got = append(got, e)
				return nil
			})
			if err != nil || n != 1 || len(got) != 1 {
				t.Fatalf("walk: n=%d err=%v", n, err)
			}
			if got[0].Decision != "decoy" {
				t.Errorf("decision = %q, want decoy", got[0].Decision)
			}
			if !strings.Contains(got[0].Reason, decoyLabel) {
				t.Errorf("reason %q does not name the decoy label", got[0].Reason)
			}
		})
	}
}

// TestDecoyInSecondHeaderValue proves the decoy scan checks every value of
// a header, not only the first: a decoy sent as the second X-Api-Key value
// next to a valid phantom in the first is still denied, audited as a decoy,
// never forwarded and never charged.
func TestDecoyInSecondHeaderValue(t *testing.T) {
	h := newHarness(t, nil, nil)
	decoy := h.addDecoy("old-env-file")
	before := h.b.UsageNow().Today("openai", time.Now())

	req := httptest.NewRequest("GET", "/s/openai/v1/models", nil)
	req.Host = config.DefaultListen
	req.Header.Add("X-Api-Key", h.phantom) // first value: a valid phantom token
	req.Header.Add("X-Api-Key", decoy)     // second value: the decoy
	rec := httptest.NewRecorder()
	h.b.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d body %s, want 401", rec.Code, rec.Body)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	if after := h.b.UsageNow().Today("openai", time.Now()); after != before {
		t.Errorf("usage counter moved from %d to %d, a decoy request must not charge the cap", before, after)
	}

	var got []audit.Entry
	n, err := audit.Walk(h.audit, h.auditKey, func(e audit.Entry) error {
		got = append(got, e)
		return nil
	})
	if err != nil || n != 1 || len(got) != 1 {
		t.Fatalf("walk: n=%d err=%v", n, err)
	}
	if got[0].Decision != "decoy" {
		t.Errorf("decision = %q, want decoy", got[0].Decision)
	}
}

// TestDecoyAuditEntry pins the D9 audit shape: exactly one entry per
// decoy request, decision "decoy", the status sent to the client, and the
// reason that names the label plus the normal deny reason. The chain must
// verify over the entry.
func TestDecoyAuditEntry(t *testing.T) {
	h := newHarness(t, nil, nil)
	decoy := h.addDecoy("old-env-file")

	rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + decoy})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d body %s, want 401", rec.Code, rec.Body)
	}

	var got []audit.Entry
	n, err := audit.Walk(h.audit, h.auditKey, func(e audit.Entry) error {
		got = append(got, e)
		return nil
	})
	if err != nil {
		t.Fatalf("audit chain must verify over a decoy entry: %v", err)
	}
	if n != 1 || len(got) != 1 {
		t.Fatalf("entries = %d, want exactly 1", n)
	}
	e := got[0]
	if e.Decision != "decoy" {
		t.Errorf("decision = %q, want decoy", e.Decision)
	}
	if e.Status != rec.Code {
		t.Errorf("status = %d, want the %d sent to the client", e.Status, rec.Code)
	}
	wantReason := `decoy token used (label "old-env-file"); unknown service or bad token`
	if e.Reason != wantReason {
		t.Errorf("reason = %q, want %q", e.Reason, wantReason)
	}
}

// TestDecoyAlertEveryHit proves D4: every decoy request prints one
// "keybroker ALERT:" line naming the label, and control bytes coming from
// the request path never reach stderr raw (a path carrying %1B prints
// escaped, never the 0x1B byte itself).
func TestDecoyAlertEveryHit(t *testing.T) {
	h := newHarness(t, nil, nil)
	decoy := h.addDecoy("old-env-file")
	var stderr bytes.Buffer
	h.b.stderr = &stderr

	for i := 0; i < 3; i++ {
		if rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + decoy}); rec.Code != 401 {
			t.Fatalf("request %d: want 401, got %d", i, rec.Code)
		}
	}
	// A path whose service segment decodes to a control byte (percent-1B on
	// the wire). splitPath accepts it: the segment is non-empty and holds no
	// dot segments, so the request dies as an unknown service. The alert
	// still prints, and the service name inside must come out escaped.
	raw := httptest.NewRequest("GET", "/s/oi%1B/v1/models", nil)
	raw.Host = config.DefaultListen
	raw.Header.Set("Authorization", "Bearer "+decoy)
	h.b.ServeHTTP(httptest.NewRecorder(), raw)

	out := stderr.String()
	alerts := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "keybroker ALERT:") {
			alerts++
			if !strings.Contains(line, "old-env-file") {
				t.Errorf("alert line %q does not contain the label", line)
			}
		}
	}
	if alerts != 4 {
		t.Fatalf("%d alert lines in stderr, want 4:\n%s", alerts, out)
	}
	for i := 0; i < len(out); i++ {
		if out[i] == 0x1B {
			t.Fatalf("raw 0x1B byte in stderr at offset %d:\n%q", i, out)
		}
	}
	if !strings.Contains(out, "oi\\x1b") {
		t.Errorf("stderr missing the escaped service name oi\\x1b:\n%s", out)
	}
}

// TestDecoyAlertWhenAuditFailed proves D5: the decoy scan runs before the
// audit-failure check. With a broken audit log the decoy request still
// gets the normal 503, and the alert still prints.
func TestDecoyAlertWhenAuditFailed(t *testing.T) {
	h := newHarness(t, nil, nil)
	decoy := h.addDecoy("old-env-file")
	h.b.setAudit(closingLog(t))
	var stderr bytes.Buffer
	h.b.stderr = &stderr

	// A failed append sets the sticky error only after it happens, so trip
	// it with one normal request first; that request gets the 503 and
	// prints the one-time audit-failure line.
	if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != 503 {
		t.Fatalf("trip request: want 503, got %d", rec.Code)
	}
	stderr.Reset()

	rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer " + decoy})
	wantAuditRefusal(t, rec)
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	if !strings.Contains(stderr.String(), "keybroker ALERT:") || !strings.Contains(stderr.String(), "old-env-file") {
		t.Fatalf("stderr = %q, want the decoy alert naming the label", stderr.String())
	}
}

// request sends one request through the broker with an explicit Host, the
// variant h.do does not allow.
func (h *harness) request(method, target, host string, hdr map[string]string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if host != "" {
		req.Host = host
	} else {
		req.Host = config.DefaultListen
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.b.ServeHTTP(rec, req)
	return rec
}
