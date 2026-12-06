package broker

// KB-011: the openai-compatible preset's four narrow rules must be the only
// requests that reach a self-hosted server. Threat: a hijacked agent calling
// file upload, fine-tune or admin routes with the real key; those calls are
// denied at the broker and never carry the secret upstream.

import (
	"net/http"
	"strings"
	"testing"

	"keybroker/internal/config"
)

// TestOpenAICompatiblePresetRulesEnforced runs the broker against a TLS
// upstream with the openai-compatible preset's exact rules. The four allowed
// method/path pairs are forwarded with the real key; a POST to /v1/files, a
// GET on a completions path and a DELETE under /v1/models are denied and
// never reach the upstream handler.
func TestOpenAICompatiblePresetRulesEnforced(t *testing.T) {
	preset := config.Presets()["openai-compatible"]
	h := newHarness(t, func(s *config.Service) {
		s.Allow = preset.Allow
		s.CostFormat = preset.CostFormat
	}, nil)

	type req struct {
		method, path string
		allowed      bool
	}
	for _, r := range []req{
		{"GET", "/v1/models", true},
		{"POST", "/v1/chat/completions", true},
		{"POST", "/v1/completions", true},
		{"POST", "/v1/embeddings", true},
		{"POST", "/v1/files", false},
		{"GET", "/v1/chat/completions", false},
		{"DELETE", "/v1/models/x", false},
		{"GET", "/v1/fine_tunes", false},
		{"POST", "/v1/fine_tuning/jobs", false},
	} {
		before := h.hits.Load()
		rec := h.do(r.method, "/s/openai"+r.path, h.bearer())
		if r.allowed {
			if rec.Code != http.StatusOK {
				t.Errorf("%s %s: status %d, want 200 (body %s)", r.method, r.path, rec.Code, rec.Body)
			}
			if h.hits.Load() != before+1 {
				t.Errorf("%s %s: upstream saw %d calls, want 1", r.method, r.path, h.hits.Load()-before)
			}
			if got := h.lastAuth.Load(); got != "Bearer "+realKey {
				t.Errorf("%s %s: upstream got auth %q, want the real key", r.method, r.path, got)
			}
			continue
		}
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s: status %d, want 403 (body %s)", r.method, r.path, rec.Code, rec.Body)
		}
		if h.hits.Load() != before {
			t.Errorf("%s %s: denied request reached the upstream (%d extra calls)", r.method, r.path, h.hits.Load()-before)
		}
		if !strings.Contains(rec.Body.String(), "blocked by policy") {
			t.Errorf("%s %s: deny body does not say the request is blocked by policy: %s", r.method, r.path, rec.Body)
		}
	}
}
