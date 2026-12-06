package broker

import (
	"bufio"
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

const realKey = "sk-real-SECRET-1234567890abcdef"

type harness struct {
	t        *testing.T
	b        *Broker
	upstream *httptest.Server
	phantom  string
	hits     atomic.Int32
	lastAuth atomic.Value
	lastHdrs atomic.Value
	audit    string
	auditKey []byte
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
	return h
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
	h.b.usage = u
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
