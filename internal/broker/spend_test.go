package broker

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"keybroker/internal/audit"
	"keybroker/internal/config"
)

// spendMutate turns the harness service into a spend-capped openai-format
// service: a $5.00 daily cap, the wildcard price and an exact gpt-4o price.
// The numbers are chosen so ceil division matters: 1001 tokens at 2.50
// per million is 0.0025025 USD, which must charge 2503 micro-dollars.
func spendMutate(s *config.Service) {
	s.CostFormat = config.CostFormatOpenAI
	s.DailySpendCapUSD = "5.00"
	s.Prices = map[string]config.Price{
		"*":      {InputPerMTok: "1.00", OutputPerMTok: "2.00"},
		"gpt-4o": {InputPerMTok: "2.50", OutputPerMTok: "10.00"},
	}
}

// anthropicMutate turns the harness service into a spend-capped anthropic
// service priced on the wildcard. The service is renamed because the
// harness registers it under svc.Name and the tests address it by path.
func anthropicMutate(s *config.Service) {
	s.Name = "anthropic"
	s.CostFormat = config.CostFormatAnthropic
	s.DailySpendCapUSD = "5.00"
	s.Prices = map[string]config.Price{"*": {InputPerMTok: "3.00", OutputPerMTok: "15.00"}}
}

// openAIUsageJSON is a fake OpenAI non-streaming completion response.
func openAIUsageJSON(prompt, completion int) string {
	return fmt.Sprintf(`{"id":"chatcmpl-EXAMPLE","choices":[],"usage":{"prompt_tokens":%d,"completion_tokens":%d,"total_tokens":%d}}`,
		prompt, completion, prompt+completion)
}

// doBody posts a JSON body through the broker with the bearer token.
func (h *harness) doBody(target, body string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	req.Host = config.DefaultListen
	req.Header.Set("Authorization", "Bearer "+h.phantom)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.b.ServeHTTP(rec, req)
	return rec
}

// spendUpstream builds a handler that answers with the given body and
// Content-Type, counting hits through the harness.
func spendUpstream(status int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}
}

// TestUnpricedModelOnSpendCappedServiceDenied is the attack test for the
// price requirement: a model with no price entry and no "*" fallback must
// be refused with 403, audited as a deny, and must never reach the
// upstream. Threat: an unpriced model would bill nothing against the cap.
func TestUnpricedModelOnSpendCappedServiceDenied(t *testing.T) {
	h := newHarness(t, func(s *config.Service) {
		spendMutate(s)
		delete(s.Prices, "*") // no fallback: only gpt-4o is priced
	}, spendUpstream(200, "application/json", openAIUsageJSON(10, 10)))
	rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-5-turbo-unlisted","messages":[]}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d body %s, want 403", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "spend cap set: model has no price in config") {
		t.Errorf("body = %s, want the no-price message", rec.Body)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 || entries[0].Decision != "deny" || entries[0].Status != 403 {
		t.Errorf("audit entries = %+v, want one deny entry with 403", entries)
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 0 {
		t.Errorf("spend charged = %d, want 0 for a denied request", got)
	}
}

// TestWildcardPriceAppliesAndExactPriceWins: the "*" entry prices an
// unlisted model, and an exact model key prices its own model instead.
func TestWildcardPriceAppliesAndExactPriceWins(t *testing.T) {
	h := newHarness(t, spendMutate, spendUpstream(200, "application/json", openAIUsageJSON(1_000_000, 0)))
	// Unlisted model falls back to "*": 1M input at 1.00/MTok = $1.00.
	rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"some-new-model","messages":[]}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 1_000_000 {
		t.Errorf("* price: spend = %d micro-dollars, want 1000000", got)
	}
	// Listed model uses its own price: 1M input at 2.50/MTok = $2.50.
	rec = h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 3_500_000 {
		t.Errorf("exact price: spend = %d micro-dollars, want 3500000 (1.00 + 2.50)", got)
	}
}

// TestUnpriceablePathDeniedOnSpendCappedService: a POST to an endpoint the
// broker cannot price is denied 403 without an upstream call, while GET
// requests (which carry no model to price) stay allowed and cost 0.
func TestUnpriceablePathDeniedOnSpendCappedService(t *testing.T) {
	h := newHarness(t, spendMutate, spendUpstream(200, "application/json", `{}`))
	rec := h.doBody("/s/openai/v1/files", `{"anything":true}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d body %s, want 403", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "spend cap set: keybroker cannot price this endpoint") {
		t.Errorf("body = %s, want the cannot-price message", rec.Body)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	// GET /v1/models on the same spend-capped service is allowed, costs 0.
	if rec := h.do("GET", "/s/openai/v1/models", h.bearer()); rec.Code != 200 {
		t.Fatalf("GET /v1/models: status %d body %s, want 200", rec.Code, rec.Body)
	}
	if h.hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1 (only the GET)", h.hits.Load())
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 0 {
		t.Errorf("spend = %d after a free GET, want 0", got)
	}
}

// TestNoSpendCapSkipsAllPricing proves the opt-in contract: a service
// without a spend cap behaves exactly as before KB-010. An unknown model,
// an endpoint the broker cannot price, and a stream without
// stream_options.include_usage all pass through untouched, with no body
// parse and no 403.
func TestNoSpendCapSkipsAllPricing(t *testing.T) {
	h := newHarness(t, nil, spendUpstream(200, "application/json", `{"ok":true}`))
	// Unknown model (no prices configured at all): still forwarded.
	rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"whatever","messages":[]}`)
	if rec.Code != 200 {
		t.Fatalf("unknown model without a cap: status %d body %s, want 200", rec.Code, rec.Body)
	}
	// Unpriceable path: still forwarded when policy allows it.
	rec = h.doBody("/s/openai/v1/files", `{"x":1}`)
	if rec.Code != 200 {
		t.Fatalf("unpriceable path without a cap: status %d body %s, want 200", rec.Code, rec.Body)
	}
	// Stream without include_usage: still forwarded.
	rec = h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","stream":true}`)
	if rec.Code != 200 {
		t.Fatalf("stream without include_usage: status %d body %s, want 200", rec.Code, rec.Body)
	}
	if h.hits.Load() != 3 {
		t.Fatalf("upstream hits = %d, want 3", h.hits.Load())
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 0 {
		t.Errorf("spend = %d without a cap, want 0", got)
	}
}

// TestOpenAINonStreamChargesExactCost pins the arithmetic: 1001 input
// tokens at 2.50/MTok ceil to 2503 micro-dollars, 7 output tokens at
// 10.00/MTok ceil to 70; the total charges exactly 2573.
func TestOpenAINonStreamChargesExactCost(t *testing.T) {
	h := newHarness(t, spendMutate, spendUpstream(200, "application/json", openAIUsageJSON(1001, 7)))
	rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 2573 {
		t.Errorf("spend = %d micro-dollars, want 2573", got)
	}
	entries := h.auditEntries(t)
	last := entries[len(entries)-1]
	if last.CostMicroUSD != 2573 {
		t.Errorf("audit cost_micro_usd = %d, want 2573", last.CostMicroUSD)
	}
	if last.Decision != "upstream" {
		t.Errorf("last entry decision = %q, want upstream", last.Decision)
	}
}

// TestOpenAIStreamChargesFinalUsageChunk: the cost comes from the last
// chunk carrying usage, and every byte reaches the client unchanged and
// in order.
func TestOpenAIStreamChargesFinalUsageChunk(t *testing.T) {
	sse := "data: {\"choices\":[{\"delta\":{}}]}\n\n" +
		"data: {\"choices\":[],\"usage\":null}\n\n" +
		"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":500,\"completion_tokens\":25}}\n\n" +
		"data: [DONE]\n\n"
	h := newHarness(t, spendMutate, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		f := w.(http.Flusher)
		for _, chunk := range strings.SplitAfter(sse, "\n\n") {
			fmt.Fprint(w, chunk)
			f.Flush()
		}
	})
	// 500 * 2.50 + 25 * 10.00 per MTok = 1250 + 250 = 1500 micro-dollars.
	rec := h.doBody("/s/openai/v1/chat/completions",
		`{"model":"gpt-4o","stream":true,"stream_options":{"include_usage":true}}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if got := rec.Body.String(); got != sse {
		t.Errorf("client received %q, want the stream bytes unchanged", got)
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 1500 {
		t.Errorf("spend = %d micro-dollars, want 1500", got)
	}
}

// TestOpenAIStreamWithoutIncludeUsageDenied: on a spend-capped service a
// stream that never asks for usage is refused 400 before the upstream is
// contacted, because the response could not be priced.
func TestOpenAIStreamWithoutIncludeUsageDenied(t *testing.T) {
	h := newHarness(t, spendMutate, spendUpstream(200, "text/event-stream", "data: [DONE]\n\n"))
	rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","stream":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d body %s, want 400", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "spend cap set: streaming requests must set stream_options.include_usage") {
		t.Errorf("body = %s, want the include_usage message", rec.Body)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
}

// TestEmbeddingsWithoutCompletionTokensChargesInput: embeddings responses
// carry no completion_tokens; they charge the input price only.
func TestEmbeddingsWithoutCompletionTokensChargesInput(t *testing.T) {
	body := `{"model":"gpt-4o","usage":{"prompt_tokens":1000}}`
	h := newHarness(t, spendMutate, spendUpstream(200, "application/json", body))
	rec := h.doBody("/s/openai/v1/embeddings", `{"model":"gpt-4o","input":"hi"}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	// 1000 * 2.50 / MTok = 2500 micro-dollars.
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 2500 {
		t.Errorf("spend = %d micro-dollars, want 2500", got)
	}
}

// TestAnthropicNonStreamChargesCacheAsInput: input tokens include both
// cache fields at the input price (over-counting cache reads, the safe
// side); output comes from usage.output_tokens.
func TestAnthropicNonStreamChargesCacheAsInput(t *testing.T) {
	body := `{"usage":{"input_tokens":100,"cache_creation_input_tokens":50,"cache_read_input_tokens":25,"output_tokens":10}}`
	h := newHarness(t, anthropicMutate, spendUpstream(200, "application/json", body))
	rec := h.doBody("/s/anthropic/v1/messages", `{"model":"claude-EXAMPLE","messages":[]}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	// input 100+50+25=175 at 3.00/MTok = 525; output 10 at 15.00/MTok = 150.
	if got := h.b.UsageNow().SpendToday("anthropic", time.Now()); got != 675 {
		t.Errorf("spend = %d micro-dollars, want 675", got)
	}
}

// TestAnthropicStreamTakesInputFromMessageStartOutputFromLastDelta: the
// input counts come from message_start (both cache fields included) and
// the output count from the last message_delta, which reports it
// cumulatively.
func TestAnthropicStreamTakesInputFromMessageStartOutputFromLastDelta(t *testing.T) {
	sse := "event: message_start\n" +
		"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"cache_creation_input_tokens\":40,\"cache_read_input_tokens\":10,\"output_tokens\":1}}}\n\n" +
		"event: content_block_delta\n" +
		"data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hi\"}}\n\n" +
		"event: message_delta\n" +
		"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}\n\n" +
		"event: message_delta\n" +
		"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":12}}\n\n" +
		"data: [DONE]\n\n"
	h := newHarness(t, anthropicMutate, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, sse)
	})
	rec := h.doBody("/s/anthropic/v1/messages", `{"model":"claude-EXAMPLE","stream":true}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	// input 100+40+10=150 at 3.00 = 450; last delta output 12 at 15.00 = 180.
	if got := h.b.UsageNow().SpendToday("anthropic", time.Now()); got != 630 {
		t.Errorf("spend = %d micro-dollars, want 630", got)
	}
	if got := rec.Body.String(); got != sse {
		t.Errorf("client received modified stream bytes")
	}
}

// TestSpendCapReachedDeniesWithoutUpstreamCall: once today's service spend
// is at or over the cap, the next request gets 429 and the upstream is not
// called. An agent cap refuses only that agent; a service cap refuses all
// agents.
func TestSpendCapReachedDeniesWithoutUpstreamCall(t *testing.T) {
	t.Run("service cap refuses everyone", func(t *testing.T) {
		h := newHarness(t, func(s *config.Service) {
			spendMutate(s)
			s.DailySpendCapUSD = "0.003000" // 3000 micro-dollars; each request costs 1000
		}, spendUpstream(200, "application/json", openAIUsageJSON(1000, 0))) // "*" = 1000 micro-dollars
		tok := h.addAgentSpend("pi", 0, "")
		for i := 0; i < 3; i++ {
			tok2 := h.phantom
			if i == 2 {
				tok2 = tok
			}
			rec := h.doBodyWithToken("/s/openai/v1/chat/completions", `{"model":"m","messages":[]}`, tok2)
			if rec.Code != 200 {
				t.Fatalf("request %d: status %d body %s", i, rec.Code, rec.Body)
			}
		}
		// Spend is now exactly at the cap: the service cap is reached for
		// the default token AND for the agent.
		for _, tok3 := range []string{h.phantom, tok} {
			rec := h.doBodyWithToken("/s/openai/v1/chat/completions", `{"model":"m","messages":[]}`, tok3)
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("token: status %d body %s, want 429", rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), "daily spend cap reached for this service") {
				t.Errorf("body = %s, want the service cap message", rec.Body)
			}
		}
		if h.hits.Load() != 3 {
			t.Fatalf("upstream hits = %d, want 3", h.hits.Load())
		}
	})
	t.Run("agent cap refuses that agent only", func(t *testing.T) {
		h := newHarness(t, func(s *config.Service) { spendMutate(s) },
			spendUpstream(200, "application/json", openAIUsageJSON(1000, 0)))
		tok := h.addAgentSpend("pi", 0, "0.001000") // 1000 micro-dollars
		if rec := h.doBodyWithToken("/s/openai/v1/chat/completions", `{"model":"m","messages":[]}`, tok); rec.Code != 200 {
			t.Fatalf("first agent request: status %d body %s", rec.Code, rec.Body)
		}
		rec := h.doBodyWithToken("/s/openai/v1/chat/completions", `{"model":"m","messages":[]}`, tok)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("agent at cap: status %d body %s, want 429", rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), "daily spend cap reached for this agent") {
			t.Errorf("body = %s, want the agent cap message", rec.Body)
		}
		// The default token is untouched: the service cap is still free.
		if rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"m","messages":[]}`); rec.Code != 200 {
			t.Fatalf("default token: status %d body %s, want 200", rec.Code, rec.Body)
		}
		// The agent charge landed on its own key, the default's on the service key.
		if got := h.b.UsageNow().SpendToday("openai/pi", time.Now()); got != 1000 {
			t.Errorf("agent spend = %d, want 1000", got)
		}
	})
}

// doBodyWithToken posts a JSON body with an explicit bearer token.
func (h *harness) doBodyWithToken(target, body, token string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	req.Host = config.DefaultListen
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.b.ServeHTTP(rec, req)
	return rec
}

// TestSpendCapOvershootStillDeliversAndCharges pins the accepted limit: a
// request that starts under the cap is delivered and charged whatever it
// cost, even past the cap; the NEXT request is refused.
func TestSpendCapOvershootStillDeliversAndCharges(t *testing.T) {
	h := newHarness(t, func(s *config.Service) {
		spendMutate(s)
		s.DailySpendCapUSD = "0.002000" // 2000 micro-dollars
	}, spendUpstream(200, "application/json", openAIUsageJSON(1001, 7))) // costs 2573
	rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 2573 {
		t.Errorf("overshoot request not charged: spend = %d, want 2573", got)
	}
	if rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("request after overshoot: status %d body %s, want 429", rec.Code, rec.Body)
	}
	if h.hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", h.hits.Load())
	}
}

// TestUnknownUsageBlocksServiceUntilLocalMidnight is the fail-closed test:
// a 2xx response whose usage cannot be read (missing, oversized, or a cut
// stream) marks the service's spend full for the rest of the local day.
// Every later request gets 429, one stderr line names the service, the
// upstream audit entry says "cost unknown", and at local midnight the
// service works again.
func TestUnknownUsageBlocksServiceUntilLocalMidnight(t *testing.T) {
	la := mustLA(t)
	cases := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{name: "2xx without usage", handler: spendUpstream(200, "application/json", `{"choices":[]}`)},
		{name: "oversized JSON body", handler: spendUpstream(200, "application/json", `{"usage":{"prompt_tokens":1,`+strings.Repeat(`"pad":"xxxxxxxx",`, maxJSONUsageBody/8)+`"completion_tokens":1}}`)},
		{name: "stream cut before usage", handler: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{}}]}\n\n")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, spendMutate, tc.handler)
			h.b.now = func() time.Time { return time.Date(2026, 12, 6, 10, 0, 0, 0, la) }
			u, err := LoadUsage(harnessUsagePath(t), la)
			if err != nil {
				t.Fatal(err)
			}
			h.b.setUsage(u)
			var stderr strings.Builder
			h.b.stderr = &stderr

			rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`)
			if rec.Code != 200 {
				t.Fatalf("first request: status %d body %s, want 200 (delivered, cost unknown)", rec.Code, rec.Body)
			}
			// Every later request is refused until local midnight.
			for _, when := range []time.Time{
				time.Date(2026, 12, 6, 23, 59, 59, 0, la),
			} {
				h.b.now = func() time.Time { return when }
				rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`)
				if rec.Code != http.StatusTooManyRequests {
					t.Fatalf("after unknown cost: status %d body %s, want 429", rec.Code, rec.Body)
				}
				if !strings.Contains(rec.Body.String(), "daily spend cap reached for this service") {
					t.Errorf("body = %s, want the spend cap message", rec.Body)
				}
			}
			if h.hits.Load() != 1 {
				t.Fatalf("upstream hits = %d, want 1", h.hits.Load())
			}
			// Exactly one stderr line, naming the service and the way to see it.
			out := stderr.String()
			if strings.Count(out, "\n") != 1 || !strings.Contains(out, "openai") || !strings.Contains(out, "verify-audit --show") {
				t.Errorf("stderr = %q, want one line naming openai and verify-audit --show", out)
			}
			// The upstream entry for the first request carries reason "cost
			// unknown" and no cost; the later denials are deny entries.
			entries := h.auditEntries(t)
			var upstreamEntry *audit.Entry
			for i := range entries {
				if entries[i].Decision == "upstream" {
					upstreamEntry = &entries[i]
					break
				}
			}
			if upstreamEntry == nil || upstreamEntry.Reason != "cost unknown" || upstreamEntry.CostMicroUSD != 0 {
				t.Errorf("upstream entry = %+v, want reason \"cost unknown\" and no cost", upstreamEntry)
			}
			// Local midnight: the day key changes and the service works again.
			h.b.now = func() time.Time { return time.Date(2026, 12, 7, 0, 0, 1, 0, la) }
			if rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`); rec.Code != 200 {
				t.Fatalf("next day: status %d body %s, want 200", rec.Code, rec.Body)
			}
		})
	}
}

// harnessUsagePath is a fresh usage file path per call, so tests can attach
// a Usage in a chosen zone without clashing with the harness's own file.
func harnessUsagePath(t *testing.T) string {
	t.Helper()
	return t.TempDir() + "/usage.json"
}

// TestNon2xxWithoutUsageChargesZeroAndDoesNotBlock: a rejected upstream
// response with no usage charges 0 and never blocks the service.
func TestNon2xxWithoutUsageChargesZeroAndDoesNotBlock(t *testing.T) {
	h := newHarness(t, spendMutate, spendUpstream(401, "application/json", `{"error":{"message":"bad key"}}`))
	rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`)
	if rec.Code != 401 {
		t.Fatalf("status %d, want the upstream 401 passed through", rec.Code)
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 0 {
		t.Errorf("spend = %d, want 0", got)
	}
	if got := h.b.UsageNow().SpendBlockedToday("openai", time.Now()); got {
		t.Error("service blocked after a non-2xx without usage, want not blocked")
	}
	// The next request still goes through.
	if rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`); rec.Code != 401 {
		t.Fatalf("second request: status %d, want 401 (not blocked)", rec.Code)
	}
	if h.hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want 2", h.hits.Load())
	}
}

// TestUsageReaderSeesRawBytesClientSeesRedacted proves the tee order: the
// usage accumulator reads the RAW upstream body while the client gets the
// redacted bytes. An upstream echoing the secret inside the usage JSON is
// still redacted to the client, and the usage still counts.
func TestUsageReaderSeesRawBytesClientSeesRedacted(t *testing.T) {
	body := `{"usage":{"prompt_tokens":10,"completion_tokens":0,"note":"key ` + realKey + `"}}`
	h := newHarness(t, spendMutate, spendUpstream(200, "application/json", body))
	rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), realKey) {
		t.Fatal("secret leaked to the client")
	}
	if !strings.Contains(rec.Body.String(), string(redactedMarker)) {
		t.Errorf("client body missing the redaction marker: %q", rec.Body)
	}
	// 10 tokens at 2.50/MTok = 25 micro-dollars: the accumulator parsed
	// the raw bytes, redaction did not eat the usage.
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 25 {
		t.Errorf("spend = %d micro-dollars, want 25", got)
	}
}

// TestCostOverflowTreatsUsageUnknown is the fail-closed math test: a cost
// product that would overflow int64 is unknown, and the broker blocks the
// service instead of charging a wrapped number.
func TestCostOverflowTreatsUsageUnknown(t *testing.T) {
	huge := tokenUsage{input: 1 << 62, inputOK: true, output: 1 << 62, outputOK: true}
	if _, known := costMicroUSD(huge, 1_000_000, 1_000_000); known {
		t.Fatal("overflowing cost reported as known")
	}
	// Through the broker: a response claiming absurd tokens blocks the
	// service (unknown cost) instead of charging garbage.
	body := `{"usage":{"prompt_tokens":` + fmt.Sprint(int64(1)<<62) + `,"completion_tokens":1}}`
	h := newHarness(t, spendMutate, spendUpstream(200, "application/json", body))
	var stderr strings.Builder
	h.b.stderr = &stderr
	rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s, want 200 delivered", rec.Code, rec.Body)
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 0 {
		t.Errorf("spend = %d after overflow, want 0 (unknown, not charged)", got)
	}
	if !h.b.UsageNow().SpendBlockedToday("openai", time.Now()) {
		t.Error("service not blocked after an overflowing cost")
	}
}

// TestSpendCapCheckOrderIsAfterDecoyAndToken: a spend-capped request that
// fails the token match never reaches the pricing checks (no 403 body) and
// charges nothing.
func TestSpendCapDeniedRequestsStayAuditedAndUnpriced(t *testing.T) {
	h := newHarness(t, spendMutate, spendUpstream(200, "application/json", openAIUsageJSON(10, 0)))
	rec := h.do("GET", "/s/openai/v1/models", map[string]string{"Authorization": "Bearer kb_EXAMPLE-wrong"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad token on spend-capped service: status %d, want 401", rec.Code)
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", h.hits.Load())
	}
	entries := h.auditEntries(t)
	if len(entries) != 1 || entries[0].Decision != "deny" {
		t.Errorf("entries = %+v, want one deny", entries)
	}
}

// TestUpstreamEntryCarriesCostForSpendCappedRequest pins the audit shape:
// the allow entry has no cost, the upstream entry carries cost_micro_usd.
func TestUpstreamEntryCarriesCostForSpendCappedRequest(t *testing.T) {
	h := newHarness(t, spendMutate, spendUpstream(200, "application/json", openAIUsageJSON(1_000_000, 0)))
	rec := h.doBody("/s/openai/v1/chat/completions", `{"model":"some-new-model","messages":[]}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	entries := h.auditEntries(t)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	if entries[0].CostMicroUSD != 0 {
		t.Errorf("allow entry carries cost %d, want none", entries[0].CostMicroUSD)
	}
	if entries[1].Decision != "upstream" || entries[1].CostMicroUSD != 1_000_000 {
		t.Errorf("upstream entry = %+v, want cost 1000000", entries[1])
	}
}

// writeByteByByte writes s one byte at a time, flushing after each, so the
// broker's usage accumulator sees every byte boundary a hostile or lazy
// upstream could produce.
func writeByteByByte(w http.ResponseWriter, s string) {
	f := w.(http.Flusher)
	for i := 0; i < len(s); i++ {
		w.Write([]byte(s[i : i+1]))
		f.Flush()
	}
}

// openAIStreamSSE is the whole-event stream used by the split-write tests:
// one delta chunk, one null-usage chunk, the final usage chunk, [DONE].
const openAIStreamSSE = "data: {\"choices\":[{\"delta\":{}}]}\n\n" +
	"data: {\"choices\":[],\"usage\":null}\n\n" +
	"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":500,\"completion_tokens\":25}}\n\n" +
	"data: [DONE]\n\n"

// TestOpenAIStreamBytePerWriteChargesExactly proves the usage accumulator
// reassembles lines split at arbitrary Write boundaries: the stream is
// written to the client one byte per flush, and the charge matches the
// whole-event version (500*2.50 + 25*10.00 per MTok = 1500 micro-dollars).
func TestOpenAIStreamBytePerWriteChargesExactly(t *testing.T) {
	h := newHarness(t, spendMutate, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeByteByByte(w, openAIStreamSSE)
	})
	rec := h.doBody("/s/openai/v1/chat/completions",
		`{"model":"gpt-4o","stream":true,"stream_options":{"include_usage":true}}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if got := rec.Body.String(); got != openAIStreamSSE {
		t.Errorf("client received %q, want the stream bytes unchanged", got)
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 1500 {
		t.Errorf("spend = %d micro-dollars, want 1500", got)
	}
}

// TestAnthropicStreamBytePerWriteChargesExactly: the same byte-by-byte
// write against the Anthropic stream shape; input from message_start
// (100+40+10=150 at 3.00 = 450) plus the last message_delta output (12 at
// 15.00 = 180) = 630 micro-dollars.
func TestAnthropicStreamBytePerWriteChargesExactly(t *testing.T) {
	sse := "event: message_start\n" +
		"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"cache_creation_input_tokens\":40,\"cache_read_input_tokens\":10,\"output_tokens\":1}}}\n\n" +
		"event: message_delta\n" +
		"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":12}}\n\n" +
		"data: [DONE]\n\n"
	h := newHarness(t, anthropicMutate, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeByteByByte(w, sse)
	})
	rec := h.doBody("/s/anthropic/v1/messages", `{"model":"claude-EXAMPLE","stream":true}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if got := h.b.UsageNow().SpendToday("anthropic", time.Now()); got != 630 {
		t.Errorf("spend = %d micro-dollars, want 630", got)
	}
}

// TestOpenAIStreamFinalLineSplitAcrossWrites: the final usage line arrives
// split in the middle of its JSON, across two Writes. The accumulator must
// hold the partial line, complete it with the next Write, and charge the
// cost; the service must not be blocked.
func TestOpenAIStreamFinalLineSplitAcrossWrites(t *testing.T) {
	split := "data: {\"choices\":[{\"delta\":{}}]}\n\n" +
		"data: {\"choices\":[],\"us" + // partial line, mid-JSON
		"age\":{\"prompt_tokens\":500,\"completion_tokens\":25}}\n\n" +
		"data: [DONE]\n\n"
	h := newHarness(t, spendMutate, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		f := w.(http.Flusher)
		fmt.Fprint(w, split)
		f.Flush()
	})
	rec := h.doBody("/s/openai/v1/chat/completions",
		`{"model":"gpt-4o","stream":true,"stream_options":{"include_usage":true}}`)
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 1500 {
		t.Errorf("spend = %d micro-dollars, want 1500", got)
	}
	if h.b.UsageNow().SpendBlockedToday("openai", time.Now()) {
		t.Error("service blocked after a split-line stream; want charged and unblocked")
	}
}

// TestOpenAIStreamOversizedLineInSmallWrites: one data line over the 1 MiB
// cap, delivered in several small Writes with no newline between them. The
// pending buffer must count the partial line toward the cap: usage stays
// unknown and the service is blocked.
func TestOpenAIStreamOversizedLineInSmallWrites(t *testing.T) {
	h := newHarness(t, spendMutate, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		f := w.(http.Flusher)
		chunk := "x"
		for i := 0; i < (maxSSELine+4096)/len(chunk); i++ {
			fmt.Fprint(w, chunk)
			if i%64 == 0 {
				f.Flush()
			}
		}
		f.Flush()
	})
	rec := h.doBody("/s/openai/v1/chat/completions",
		`{"model":"gpt-4o","stream":true,"stream_options":{"include_usage":true}}`)
	if rec.Code != 200 {
		t.Fatalf("first request: status %d body %s, want 200 delivered", rec.Code, rec.Body)
	}
	if !h.b.UsageNow().SpendBlockedToday("openai", time.Now()) {
		t.Error("service not blocked after an oversized SSE line")
	}
	if got := h.b.UsageNow().SpendToday("openai", time.Now()); got != 0 {
		t.Errorf("spend = %d, want 0 (unknown, not charged)", got)
	}
	rec = h.doBody("/s/openai/v1/chat/completions",
		`{"model":"gpt-4o","stream":true,"stream_options":{"include_usage":true}}`)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second request: status %d body %s, want 429", rec.Code, rec.Body)
	}
}

// TestUsageAccumulatorPendingLineUnit pins the reassembly at the unit
// level: a line split at every possible byte offset still yields the same
// counts as the single-Write version, and a pending line left unterminated
// at the end of the stream is parsed by finish.
func TestUsageAccumulatorPendingLineUnit(t *testing.T) {
	whole := newUsageAccumulator("text/event-stream", costFormatOpenAI)
	whole.Write([]byte(openAIStreamSSE))
	wantUsage, wantKnown := whole.finish()

	for split := 1; split < len(openAIStreamSSE); split++ {
		a := newUsageAccumulator("text/event-stream", costFormatOpenAI)
		a.Write([]byte(openAIStreamSSE[:split]))
		a.Write([]byte(openAIStreamSSE[split:]))
		got, known := a.finish()
		if known != wantKnown || got != wantUsage {
			t.Fatalf("split at %d: got %+v/%v, want %+v/%v", split, got, known, wantUsage, wantKnown)
		}
	}
	// A final usage line with no trailing newline: finish must parse it.
	a := newUsageAccumulator("text/event-stream", costFormatOpenAI)
	a.Write([]byte("data: {\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}"))
	got, known := a.finish()
	if !known || got.input != 7 || got.output != 3 {
		t.Fatalf("unterminated final line: got %+v/%v", got, known)
	}
}

// TestWarnCostUnknownUsesConfiguredZone proves the once-per-day stderr key
// comes from the Usage's configured zone, not the machine's. The test runs
// with time.Local forced to UTC and the config in Los Angeles: 23:00 UTC
// on 2026-12-06 is 15:00 PST, the same LA day, while the machine-local
// dates differ across the two calls. A machine-zone key would print a
// second line; the configured-zone key prints exactly one.
func TestWarnCostUnknownUsesConfiguredZone(t *testing.T) {
	oldLocal := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = oldLocal })

	la := mustLA(t)
	path := filepath.Join(t.TempDir(), "usage.json")
	u, err := LoadUsage(path, la)
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	b := &Broker{
		rt: runtime{
			usage: u,
		},
		stderr:      &stderr,
		spendWarned: map[string]bool{},
		now:         func() time.Time { return time.Date(2026, 12, 6, 23, 0, 0, 0, time.UTC) },
	}
	b.warnCostUnknown("openai")
	b.now = func() time.Time { return time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC) } // 17:00 PST, still 2026-12-06 in LA
	b.warnCostUnknown("openai")
	if lines := strings.Count(stderr.String(), "keybroker:"); lines != 1 {
		t.Errorf("stderr = %q, want exactly one line for one configured-zone day", stderr.String())
	}
	// One minute past local midnight: the next configured day prints again.
	b.now = func() time.Time { return time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC) } // 17:00 PST on 2026-12-07
	b.warnCostUnknown("openai")
	if lines := strings.Count(stderr.String(), "keybroker:"); lines != 2 {
		t.Errorf("stderr = %q, want a second line on the next configured-zone day", stderr.String())
	}
}
