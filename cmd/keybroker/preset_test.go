package main

// KB-011 tests for the --preset flag and the openai-compatible preset.
// Early-refusal cases call cmdAdd with KEYBROKER_HOME pinned to a temp dir:
// every check under test must fire before getPaths, loadAll or any prompt,
// so the temp dir stays empty. The save cases use the same construction
// cmdAdd performs (preset base, service name override, upstream override)
// and storeService, matching the existing add tests.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"keybroker/internal/config"
)

// emptyHome pins KEYBROKER_HOME to a fresh 0700 temp dir and returns it with
// a check that nothing was written under it.
func emptyHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYBROKER_HOME", dir)
	t.Cleanup(func() {
		entries, rerr := os.ReadDir(dir)
		if rerr != nil {
			t.Fatalf("read KEYBROKER_HOME: %v", rerr)
		}
		if len(entries) != 0 {
			t.Errorf("rejected add wrote %d entries under KEYBROKER_HOME", len(entries))
		}
	})
	return dir
}

// TestAddPresetWithoutUpstreamFailsEarly proves a preset whose upstream the
// user must supply (openai-compatible, both as service name and via
// --preset) fails before the vault opens or any prompt runs: the error
// names --upstream and says nothing was saved, and KEYBROKER_HOME stays
// empty.
func TestAddPresetWithoutUpstreamFailsEarly(t *testing.T) {
	cases := map[string][]string{
		"preset as service name": {"openai-compatible"},
		"preset via --preset":    {"litellm", "--preset", "openai-compatible"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			emptyHome(t)
			err := cmdAdd(args)
			if err == nil {
				t.Fatal("expected rejection, got nil")
			}
			for _, want := range []string{"--upstream https://<your server>", "Nothing was saved"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error does not mention %q: %v", want, err)
				}
			}
			if strings.Contains(err.Error(), "not initialised yet") {
				t.Errorf("check ran after loadAll; got: %v", err)
			}
		})
	}
}

// TestAddUnknownPresetFailsEarly proves an unknown --preset value fails
// before the vault opens or any prompt runs, the error lists every preset
// name, and nothing is written under KEYBROKER_HOME.
func TestAddUnknownPresetFailsEarly(t *testing.T) {
	emptyHome(t)
	err := cmdAdd([]string{"litellm", "--preset", "nosuch"})
	if err == nil {
		t.Fatal("expected rejection, got nil")
	}
	for _, presetName := range config.PresetNames() {
		if !strings.Contains(err.Error(), presetName) {
			t.Errorf("error does not list preset %q: %v", presetName, err)
		}
	}
	if strings.Contains(err.Error(), "not initialised yet") {
		t.Errorf("check ran after loadAll; got: %v", err)
	}
}

// TestAddPresetFlagOnPresetNameFailsEarly proves --preset cannot turn one
// preset's name into another preset's rules (token confusion between preset
// identities): the command fails before the vault opens, lists the preset
// names, and writes nothing.
func TestAddPresetFlagOnPresetNameFailsEarly(t *testing.T) {
	emptyHome(t)
	err := cmdAdd([]string{"openai", "--preset", "anthropic"})
	if err == nil {
		t.Fatal("expected rejection, got nil")
	}
	for _, want := range []string{"anthropic", "openai"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "not initialised yet") {
		t.Errorf("check ran after loadAll; got: %v", err)
	}
}

// TestAddPresetWithUpstreamReachesLoadAll proves the early checks do not
// block the working path: with --upstream, both spellings of the preset get
// past every pre-vault check and fail only on the missing vault.
func TestAddPresetWithUpstreamReachesLoadAll(t *testing.T) {
	for name, args := range map[string][]string{
		"preset as service name": {"openai-compatible", "--upstream", "https://api.example.com"},
		"preset via --preset":    {"litellm", "--preset", "openai-compatible", "--upstream", "https://api.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			emptyHome(t)
			err := cmdAdd(args)
			if err == nil || !strings.Contains(err.Error(), "not initialised yet") {
				t.Errorf("expected the loadAll error, got: %v", err)
			}
		})
	}
}

// presetRulePairs renders a service's allow rules as "METHOD /path" strings
// for comparison, ignoring rule order.
func presetRulePairs(s *config.Service) map[string]bool {
	pairs := map[string]bool{}
	for _, r := range s.Allow {
		for _, m := range r.Methods {
			pairs[m+" "+r.PathPrefix] = true
		}
	}
	return pairs
}

// TestStoreServiceSavesPresetRules proves the full save path for the KB-011
// setup: a service named "litellm" built from the openai-compatible preset
// (the same construction cmdAdd performs for
// add litellm --preset openai-compatible --upstream ...) verifies with
// GET /v1/models on the given upstream and saves the preset's four rules,
// header, cost format, cap and that upstream.
func TestStoreServiceSavesPresetRules(t *testing.T) {
	var (
		mu         sync.Mutex
		gotMethod  string
		gotPath    string
		gotAuthSet bool
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotMethod, gotPath = r.Method, r.URL.Path
		_, gotAuthSet = r.Header["Authorization"]
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	svc := config.Presets()["openai-compatible"]
	svc.Name = "litellm"
	svc.Upstream = srv.URL

	p, v := testHome(t)
	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storeService(cfg, v, svc, addTestKey, p, srv.Client().Transport, true); err != nil {
		t.Fatalf("expected success, got: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotMethod != "GET" || gotPath != "/v1/models" {
		t.Errorf("verify request was %s %s, want GET /v1/models on the given upstream", gotMethod, gotPath)
	}
	if !gotAuthSet {
		t.Error("verify request carried no Authorization header")
	}

	reloaded, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := reloaded.Services["litellm"]
	if !ok {
		t.Fatal("service litellm was not saved")
	}
	if s.Upstream != srv.URL {
		t.Errorf("saved upstream = %q, want %q", s.Upstream, srv.URL)
	}
	want := map[string]bool{
		"GET /v1/models":            true,
		"POST /v1/chat/completions": true,
		"POST /v1/completions":      true,
		"POST /v1/embeddings":       true,
	}
	got := presetRulePairs(s)
	if len(got) != len(want) {
		t.Errorf("saved rules = %v, want exactly %v", got, want)
	}
	for pair := range want {
		if !got[pair] {
			t.Errorf("saved rules miss %q", pair)
		}
	}
	if s.AuthHeader != "Authorization" || s.AuthFormat != "Bearer {secret}" {
		t.Errorf("saved auth = %q %q, want Authorization / Bearer {secret}", s.AuthHeader, s.AuthFormat)
	}
	if s.CostFormat != config.CostFormatOpenAI {
		t.Errorf("saved cost_format = %q, want %q", s.CostFormat, config.CostFormatOpenAI)
	}
	if s.DailyRequestCap != 1000 {
		t.Errorf("saved daily_request_cap = %d, want 1000", s.DailyRequestCap)
	}
	if s.EnvVar != "" || s.BaseURLEnv != "" {
		t.Errorf("saved env vars = %q %q, want both empty", s.EnvVar, s.BaseURLEnv)
	}
}

// TestStoreServiceRefusesHTTPUpstreamForPreset proves the Validate upstream
// rule is untouched: a preset service whose --upstream is plain http is
// refused before anything is written, and the key never reaches the
// transport.
func TestStoreServiceRefusesHTTPUpstreamForPreset(t *testing.T) {
	svc := config.Presets()["openai-compatible"]
	svc.Name = "litellm"
	svc.Upstream = "http://llm.example.invalid"

	p, v := testHome(t)
	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	vaultBefore := mustReadFile(t, p.vault)
	cfgBefore := mustReadFile(t, p.config)
	_, err = storeService(cfg, v, svc, addTestKey, p, failIfCalled{t}, true)
	if err == nil {
		t.Fatal("expected rejection, got nil")
	}
	if !strings.Contains(err.Error(), "https") {
		t.Errorf("error does not mention https: %v", err)
	}
	if after := mustReadFile(t, p.vault); string(after) != string(vaultBefore) {
		t.Error("vault.json changed after an http-upstream rejection")
	}
	if after := mustReadFile(t, p.config); string(after) != string(cfgBefore) {
		t.Error("config.json changed after an http-upstream rejection")
	}
}
