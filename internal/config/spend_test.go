package config

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"keybroker/internal/fsutil"
)

// TestParseDecimalMicroUSD pins the money parser: valid decimal strings
// become exact int64 micro-dollars, and every rejected shape (sign,
// exponent, extra decimals, spaces, NaN, empty, too many integer digits)
// fails instead of becoming a cap the broker misreads.
func TestParseDecimalMicroUSD(t *testing.T) {
	valid := []struct {
		in   string
		want int64
	}{
		{"0", 0},
		{"5.00", 5_000_000},
		{"2.50", 2_500_000},
		{"0.000001", 1},
		{"9999999.999999", 9_999_999_999_999},
		{"12", 12_000_000},
		{"1.5", 1_500_000},
	}
	for _, tc := range valid {
		got, err := ParseDecimalMicroUSD(tc.in)
		if err != nil {
			t.Errorf("ParseDecimalMicroUSD(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseDecimalMicroUSD(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
	rejected := []string{
		"-1", "1e3", "1.1234567", " 1", "", "NaN", "12345678",
		"+1", "1.", ".5", "1 000", "0x10", "Infinity", "１", "5.00\n",
	}
	for _, in := range rejected {
		if got, err := ParseDecimalMicroUSD(in); err == nil {
			t.Errorf("ParseDecimalMicroUSD(%q) = %d, want rejection", in, got)
		}
	}
}

// pricedService returns a valid service with a spend cap, a cost format
// and a price table, so a test can break exactly one rule at a time.
func pricedService() *Service {
	s := validService()
	s.CostFormat = CostFormatOpenAI
	s.DailySpendCapUSD = "5.00"
	s.Prices = map[string]Price{"*": {InputPerMTok: "0", OutputPerMTok: "0"}}
	return s
}

// TestServiceSpendValidation covers the KB-010 config rules: a spend cap
// without cost_format fails, without prices fails, a bad cost_format
// fails, a cap of "0" fails, an agent cap on a service with no prices
// fails, and the fully specified shape passes. A cap the broker cannot
// price is a cap that never trips, so each of these refusals is the
// check doing its job.
func TestServiceSpendValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Service)
		ok     bool
	}{
		{name: "fully specified", mutate: nil, ok: true},
		{name: "agent cap too", mutate: func(s *Service) {
			s.Agents = append(s.Agents, AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z", DailySpendCapUSD: "1.00"})
		}, ok: true},
		{name: "prices without any cap still validate", mutate: func(s *Service) {
			s.DailySpendCapUSD = ""
		}, ok: true},
		{name: "cap without cost_format", mutate: func(s *Service) {
			s.CostFormat = ""
		}},
		{name: "cap without prices", mutate: func(s *Service) {
			s.Prices = nil
		}},
		{name: "empty prices map with cap", mutate: func(s *Service) {
			s.Prices = map[string]Price{}
		}},
		{name: "agent cap with no prices on the service", mutate: func(s *Service) {
			s.DailySpendCapUSD = ""
			s.CostFormat = ""
			s.Prices = nil
			s.Agents = append(s.Agents, AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z", DailySpendCapUSD: "1.00"})
		}},
		{name: "bad cost_format", mutate: func(s *Service) { s.CostFormat = "gemini" }},
		{name: "cost_format set without cap still refuses a bad value", mutate: func(s *Service) {
			s.DailySpendCapUSD = ""
			s.CostFormat = "OpenAI"
		}},
		{name: "cap of zero", mutate: func(s *Service) { s.DailySpendCapUSD = "0" }},
		{name: "cap of zero point zero zero zero", mutate: func(s *Service) { s.DailySpendCapUSD = "0.000000" }},
		{name: "negative cap", mutate: func(s *Service) { s.DailySpendCapUSD = "-1" }},
		{name: "agent cap of zero", mutate: func(s *Service) {
			s.Agents = append(s.Agents, AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z", DailySpendCapUSD: "0"})
		}},
		{name: "model key with a space", mutate: func(s *Service) {
			s.Prices["gpt-4 o"] = Price{InputPerMTok: "1", OutputPerMTok: "2"}
		}},
		{name: "model key with a control byte", mutate: func(s *Service) {
			s.Prices["mod\x1bels"] = Price{InputPerMTok: "1", OutputPerMTok: "2"}
		}},
		{name: "model key too long", mutate: func(s *Service) {
			s.Prices[strings.Repeat("m", 129)] = Price{InputPerMTok: "1", OutputPerMTok: "2"}
		}},
		{name: "empty input price", mutate: func(s *Service) {
			s.Prices["gpt-4o"] = Price{InputPerMTok: "", OutputPerMTok: "2"}
		}},
		{name: "empty output price", mutate: func(s *Service) {
			s.Prices["gpt-4o"] = Price{InputPerMTok: "1", OutputPerMTok: ""}
		}},
		{name: "non-decimal price", mutate: func(s *Service) {
			s.Prices["gpt-4o"] = Price{InputPerMTok: "1e3", OutputPerMTok: "2"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := pricedService()
			if tc.mutate != nil {
				tc.mutate(s)
			}
			err := s.Validate()
			if tc.ok {
				if err != nil {
					t.Fatalf("expected acceptance, got error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected rejection, got nil")
			}
		})
	}

	// The cap-without-cost_format error names the field the user must add.
	s := pricedService()
	s.CostFormat = ""
	err := s.Validate()
	if err == nil || !strings.Contains(err.Error(), "cost_format") {
		t.Fatalf("error must name cost_format, got: %v", err)
	}
	// The cap-without-prices error names the prices table.
	s2 := pricedService()
	s2.Prices = nil
	err = s2.Validate()
	if err == nil || !strings.Contains(err.Error(), "prices") {
		t.Fatalf("error must name prices, got: %v", err)
	}
	// Config-level errors carry the service name too.
	c := New()
	c.Services["openai"] = s
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "openai") {
		t.Fatalf("config error must name the service, got: %v", err)
	}
}

// preKB010ConfigJSON is a config file exactly as a pre-KB-010 keybroker
// wrote it: no cost_format, prices, daily_spend_cap_usd anywhere.
func preKB010ConfigJSON() string {
	return `{
  "version": 1,
  "listen": "127.0.0.1:8787",
  "services": {
    "openai": {
      "name": "openai",
      "upstream": "https://api.openai.com",
      "auth_header": "Authorization",
      "auth_format": "Bearer {secret}",
      "phantom_sha256": "` + strings.Repeat("a", 64) + `",
      "allow": [{"methods": ["GET", "POST"], "path_prefix": "/v1/"}],
      "daily_request_cap": 1000,
      "env_var": "OPENAI_API_KEY",
      "base_url_env": "OPENAI_BASE_URL",
      "base_url_suffix": "/v1",
      "agents": [
        {
          "name": "pi",
          "phantom_sha256": "` + strings.Repeat("b", 64) + `",
          "daily_request_cap": 100,
          "created": "2026-01-02T03:04:05Z"
        }
      ]
    }
  }
}`
}

// TestLoadPreKB010ConfigUnchanged proves the on-disk contract: a config
// written before KB-010 loads and validates without these fields, saves
// back without any of the new keys, and round-trips byte-identical. A
// spend cap is opt-in; an old config behaves exactly as before.
func TestLoadPreKB010ConfigUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	// Write through the atomic writer so the file keeps its private DACL on
	// Windows; Load checks the file is private.
	if err := fsutil.WriteFileAtomic(path, []byte(preKB010ConfigJSON())); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("a pre-KB-010 config must load: %v", err)
	}
	svc := loaded.Services["openai"]
	if svc.CostFormat != "" || svc.DailySpendCapUSD != "" || len(svc.Prices) != 0 {
		t.Errorf("old service gained spend fields: %+v", svc)
	}
	if len(svc.Agents) != 1 || svc.Agents[0].DailySpendCapUSD != "" {
		t.Errorf("old agent gained a spend field: %+v", svc.Agents)
	}
	// Saving the loaded old config must introduce none of the new keys.
	if err := loaded.Save(path); err != nil {
		t.Fatal(err)
	}
	raw := mustRead(t, path)
	for _, key := range []string{`"cost_format"`, `"prices"`, `"daily_spend_cap_usd"`} {
		if strings.Contains(string(raw), key) {
			t.Errorf("round-tripped config.json contains a %s key:\n%s", key, raw)
		}
	}
	// And the save is stable: loading and saving again writes the same bytes.
	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Save(path); err != nil {
		t.Fatal(err)
	}
	if string(mustRead(t, path)) != string(raw) {
		t.Error("save of the loaded old config is not stable")
	}
}

// TestSavedSpendConfigRoundTrips proves the new fields serialize under
// their contract names and survive a save/load cycle.
func TestSavedSpendConfigRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := New()
	s := pricedService()
	s.Agents = append(s.Agents, AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z", DailySpendCapUSD: "1.25"})
	c.Services[s.Name] = s
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	raw := mustRead(t, path)
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	svc := wire["services"].(map[string]any)["openai"].(map[string]any)
	if svc["cost_format"] != "openai" || svc["daily_spend_cap_usd"] != "5.00" {
		t.Errorf("wire shape wrong: %v", svc)
	}
	prices := svc["prices"].(map[string]any)["*"].(map[string]any)
	if prices["input_per_mtok"] != "0" || prices["output_per_mtok"] != "0" {
		t.Errorf("price wire shape wrong: %v", prices)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got := loaded.Services["openai"]
	if got.CostFormat != "openai" || got.DailySpendCapUSD != "5.00" || got.Prices["*"].InputPerMTok != "0" {
		t.Errorf("reload lost spend fields: %+v", got)
	}
	if got.Agents[0].DailySpendCapUSD != "1.25" {
		t.Errorf("agent spend cap lost on reload: %+v", got.Agents[0])
	}
}

// TestPresetsCarryCostFormat pins the preset cost formats: openai and
// anthropic set theirs, github (not an LLM API) sets none.
func TestPresetsCarryCostFormat(t *testing.T) {
	want := map[string]string{
		"openai":    CostFormatOpenAI,
		"anthropic": CostFormatAnthropic,
		"github":    "",
	}
	for name, format := range want {
		if got := Presets()[name].CostFormat; got != format {
			t.Errorf("preset %s CostFormat = %q, want %q", name, got, format)
		}
	}
}
