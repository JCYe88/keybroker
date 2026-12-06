package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func validService() *Service {
	return &Service{
		Name:          "openai",
		Upstream:      "https://api.openai.com",
		AuthHeader:    "Authorization",
		AuthFormat:    "Bearer {secret}",
		PhantomSHA256: strings.Repeat("a", 64),
		Allow:         []Rule{{Methods: []string{"GET"}, PathPrefix: "/v1/"}},
	}
}

func TestValidServicePasses(t *testing.T) {
	if err := validService().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestUnsafeServicesRejected(t *testing.T) {
	cases := map[string]func(*Service){
		"plain http":       func(s *Service) { s.Upstream = "http://api.openai.com" },
		"upstream path":    func(s *Service) { s.Upstream = "https://api.openai.com/v1" },
		"userinfo":         func(s *Service) { s.Upstream = "https://user:pw@api.openai.com" },
		"no allow rules":   func(s *Service) { s.Allow = nil },
		"cookie header":    func(s *Service) { s.AuthHeader = "Cookie" },
		"host header":      func(s *Service) { s.AuthHeader = "Host" },
		"no placeholder":   func(s *Service) { s.AuthFormat = "Bearer" },
		"header injection": func(s *Service) { s.AuthFormat = "{secret}\r\nX-Evil: 1" },
		"bad method":       func(s *Service) { s.Allow[0].Methods = []string{"CONNECT"} },
		"relative prefix":  func(s *Service) { s.Allow[0].PathPrefix = "v1/" },
		"bad name":         func(s *Service) { s.Name = "../etc" },
		"missing phantom":  func(s *Service) { s.PhantomSHA256 = "" },
		"negative cap":     func(s *Service) { s.DailyRequestCap = -1 },
	}
	for name, mutate := range cases {
		s := validService()
		mutate(s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestListenMustBeLoopback(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8787", "192.168.1.5:8787", "localhost:8787", "[::]:8787", "127.0.0.1:0"} {
		c := New()
		c.Listen = addr
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected rejection", addr)
		}
	}
	c := New()
	c.Listen = "[::1]:8787"
	if err := c.Validate(); err != nil {
		t.Errorf("::1 should be allowed: %v", err)
	}
}

func TestPresetsAreValid(t *testing.T) {
	for name, p := range Presets() {
		p.Name = name
		p.PhantomSHA256 = strings.Repeat("b", 64)
		if p.Upstream == "" {
			// Presets that require the user to supply the upstream (for example
			// openai-compatible) are not valid services until --upstream fills
			// it in; validate them with a stand-in so the remaining fields stay
			// checked. The empty upstream itself is pinned by
			// TestOpenAICompatiblePreset.
			p.Upstream = "https://preset.example.invalid"
		}
		if err := p.Validate(); err != nil {
			t.Errorf("preset %s invalid: %v", name, err)
		}
	}
	gh := Presets()["github"]
	for _, r := range gh.Allow {
		for _, m := range r.Methods {
			if m != "GET" && m != "HEAD" {
				t.Errorf("github preset should be read-only, found %s", m)
			}
		}
	}
}

// fakeKey is an obvious test value, never a real key.
const fakeKey = "sk-EXAMPLE-0000000000000000000000"

// TestCheckAuthFormat proves CheckAuthFormat blocks a key typed into
// --format (which lands in shell history) and that its error never echoes the
// rejected value.
func TestCheckAuthFormat(t *testing.T) {
	run19 := strings.Repeat("a", 19)
	run20 := strings.Repeat("b", 20)
	cases := []struct {
		name   string
		format string
		ok     bool
	}{
		{name: "bearer template", format: "Bearer {secret}", ok: true},
		{name: "bare placeholder", format: "{secret}", ok: true},
		{name: "custom template", format: "Token token={secret}", ok: true},
		{name: "basic template", format: "Basic {secret}", ok: true},
		{name: "19-char run passes", format: run19 + " {secret}", ok: true},
		{name: "missing placeholder", format: "Bearer"},
		{name: "wrong case placeholder", format: "{SECRET}"},
		{name: "empty format", format: ""},
		{name: "placeholder twice", format: "{secret} {secret}"},
		{name: "crlf injection", format: "Bearer {secret}\r\nX-Evil: 1"},
		{name: "trailing newline", format: "Bearer {secret}\n"},
		{name: "key without placeholder", format: "Bearer " + fakeKey},
		{name: "key with placeholder", format: "{secret} " + fakeKey},
		{name: "phantom token with placeholder", format: "Bearer {secret}kb_EXAMPLE00000000000000000000"},
		{name: "20-char run fails", format: "x {secret} " + run20},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckAuthFormat(tc.format)
			if tc.ok {
				if err != nil {
					t.Fatalf("expected acceptance, got error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected rejection, got nil")
			}
			msg := err.Error()
			// The mandated error text quotes the example template
			// --format "Bearer {secret}", so an input that is only part of that
			// fixed sentence ("", "Bearer") would false-positive. Compare
			// against the message with the fixed example phrase removed.
			msgNoExample := strings.ReplaceAll(msg, `--format "Bearer {secret}"`, "")
			if tc.format != "" && strings.Contains(msgNoExample, tc.format) {
				t.Errorf("error echoes the rejected value: %q", msg)
			}
			if strings.Contains(msg, "sk-EXAMPLE") || strings.Contains(msg, "kb_EXAMPLE") {
				t.Errorf("error echoes a fake key fragment: %q", msg)
			}
			if !strings.Contains(strings.ToLower(msg), "shell history") {
				t.Errorf("error does not mention shell history: %q", msg)
			}
			if !strings.Contains(strings.ToLower(msg), "rotate") {
				t.Errorf("error does not say to rotate: %q", msg)
			}
			if !strings.Contains(msg, "Nothing was saved") {
				t.Errorf("error does not say nothing was saved: %q", msg)
			}
		})
	}
}

// TestCheckVerifyPath proves CheckVerifyPath accepts only the allowed path
// shape and refuses values that could change the host or reach a different
// resource.
func TestCheckVerifyPath(t *testing.T) {
	cases := []struct {
		name string
		path string
		ok   bool
	}{
		{name: "models path", path: "/v1/models", ok: true},
		{name: "underscore path", path: "/rate_limit", ok: true},
		{name: "trailing slash", path: "/v1/models/", ok: true},
		{name: "empty"},
		{name: "no leading slash", path: "v1/models"},
		{name: "protocol-relative host", path: "//evil.example/x"},
		{name: "parent segment", path: "/v1/../admin"},
		{name: "current segment", path: "/v1/./models"},
		{name: "empty middle segment", path: "/a//b"},
		{name: "query", path: "/v1/models?x=1"},
		{name: "fragment", path: "/v1/models#a"},
		{name: "space", path: "/a b"},
		{name: "backslash", path: `/a\b`},
		{name: "absolute url", path: "http://evil.example/"},
		{name: "too long", path: "/" + strings.Repeat("a", 256)},
		{name: "nul byte", path: "/v1/models\x00"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckVerifyPath(tc.path)
			if tc.ok {
				if err != nil {
					t.Fatalf("expected acceptance, got error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected rejection, got nil")
			}
			if !strings.Contains(err.Error(), "Nothing was saved") {
				t.Errorf("error does not say nothing was saved: %q", err)
			}
		})
	}
}

// TestPresetVerifyPaths proves every preset names the verify endpoint
// `add` checks a pasted key against.
func TestPresetVerifyPaths(t *testing.T) {
	want := map[string]string{
		"openai":    "/v1/models",
		"anthropic": "/v1/models",
		"github":    "/rate_limit",
	}
	for name, path := range want {
		if got := Presets()[name].VerifyPath; got != path {
			t.Errorf("preset %s VerifyPath = %q, want %q", name, got, path)
		}
	}
}

// TestSavedConfigHasNoVerifyPath proves the verify path is runtime-only and
// never written to config.json, so the on-disk format stays a contract.
func TestSavedConfigHasNoVerifyPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	c := New()
	s := *validService()
	s.VerifyPath = "/v1/models"
	c.Services[s.Name] = &s
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "verify_path") {
		t.Errorf("config.json contains a verify_path key:\n%s", raw)
	}
}

// TestConfigTimezoneValidation proves an unknown, path-like or control-
// carrying timezone refuses to load, and that a bad value stops the broker
// from starting with an unexpected reset time.
func TestConfigTimezoneValidation(t *testing.T) {
	cases := []struct {
		name string
		tz   string
		ok   bool
	}{
		{name: "empty means computer's zone", tz: "", ok: true},
		{name: "IANA name", tz: "America/Los_Angeles", ok: true},
		{name: "UTC", tz: "UTC", ok: true},
		{name: "unknown zone", tz: "Mars/Olympus"},
		{name: "Local", tz: "Local"},
		{name: "parent segment", tz: "../../etc/passwd"},
		{name: "mid-name parent segment", tz: "America/../../etc/passwd"},
		{name: "absolute path", tz: "/etc/localtime"},
		{name: "trailing newline", tz: "America/Los_Angeles\n"},
		{name: "escape byte", tz: "America/Los_Angeles\x1b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := New()
			c.Timezone = tc.tz
			err := c.Validate()
			if tc.ok {
				if err != nil {
					t.Fatalf("expected acceptance, got error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected rejection, got nil")
			}
			if !strings.Contains(err.Error(), "timezone") {
				t.Errorf("error does not mention timezone: %q", err)
			}
		})
	}
	// "Local" gets its own actionable message.
	c := New()
	c.Timezone = "Local"
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "remove the timezone field") {
		t.Fatalf("error for Local should say to remove the field, got: %v", err)
	}
}

// TestLocation proves Location returns time.Local for an empty field and the
// named zone otherwise.
func TestLocation(t *testing.T) {
	c := New()
	loc, err := c.Location()
	if err != nil {
		t.Fatal(err)
	}
	if loc != time.Local {
		t.Errorf("empty timezone: Location = %v, want time.Local", loc)
	}
	c.Timezone = "America/Los_Angeles"
	loc, err = c.Location()
	if err != nil {
		t.Fatal(err)
	}
	if loc.String() != "America/Los_Angeles" {
		t.Errorf("named zone: Location = %v, want America/Los_Angeles", loc)
	}
}

// TestDecoyValidate proves the decoy rules in Validate: label shape (1 to
// 64 bytes, printable ASCII, no edge spaces), unique labels, 64-lowercase-
// hex hashes, unique hashes, and no collision with a service token hash.
// A collision would let a decoy unlock a real service, so it must be
// refused at load.
func TestDecoyValidate(t *testing.T) {
	withDecoy := func(d ...Decoy) *Config {
		c := New()
		s := *validService()
		c.Services[s.Name] = &s
		c.Decoys = d
		return c
	}
	good := Decoy{Label: "old-env-file", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}
	good2 := Decoy{Label: "scratch-pad", PhantomSHA256: strings.Repeat("c", 64), Created: "2026-01-02T03:04:05Z"}
	// validService uses strings.Repeat("a", 64) as its PhantomSHA256.
	serviceCollision := Decoy{Label: "collides", PhantomSHA256: strings.Repeat("a", 64), Created: "2026-01-02T03:04:05Z"}

	cases := []struct {
		name   string
		decoys []Decoy
		ok     bool
	}{
		{name: "good label", decoys: []Decoy{good}, ok: true},
		{name: "64-byte label", decoys: []Decoy{{Label: strings.Repeat("x", 64), PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}}, ok: true},
		{name: "two distinct decoys", decoys: []Decoy{good, good2}, ok: true},
		{name: "empty label", decoys: []Decoy{{Label: "", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}}},
		{name: "65-byte label", decoys: []Decoy{{Label: strings.Repeat("x", 65), PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}}},
		{name: "control byte", decoys: []Decoy{{Label: "old\x1benv", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}}},
		{name: "tab byte", decoys: []Decoy{{Label: "old\tenv", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}}},
		{name: "leading space", decoys: []Decoy{{Label: " old-env", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}}},
		{name: "trailing space", decoys: []Decoy{{Label: "old-env ", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}}},
		{name: "duplicate label", decoys: []Decoy{good, {Label: "old-env-file", PhantomSHA256: strings.Repeat("c", 64), Created: "2026-01-02T03:04:05Z"}}},
		{name: "short hash", decoys: []Decoy{{Label: "old-env-file", PhantomSHA256: strings.Repeat("b", 63), Created: "2026-01-02T03:04:05Z"}}},
		{name: "uppercase hash", decoys: []Decoy{{Label: "old-env-file", PhantomSHA256: strings.Repeat("B", 64), Created: "2026-01-02T03:04:05Z"}}},
		{name: "duplicate hash", decoys: []Decoy{good, {Label: "other-place", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}}},
		{name: "decoy hash equals service hash", decoys: []Decoy{serviceCollision}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := withDecoy(tc.decoys...).Validate()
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
}

// TestConfigWithoutDecoysUnchanged proves the on-disk contract for configs
// that have no decoys: the "decoys" key is omitted entirely, and a save
// after a load writes the same bytes, so an old config round-trips and an
// old keybroker binary reads the file.
func TestConfigWithoutDecoysUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := New()
	s := *validService()
	c.Services[s.Name] = &s
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	first := mustRead(t, path)
	if strings.Contains(string(first), "\"decoys\"") {
		t.Errorf("config.json contains a decoys key:\n%s", first)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Decoys) != 0 {
		t.Errorf("reloaded Decoys = %+v, want empty", loaded.Decoys)
	}
	if err := loaded.Save(path); err != nil {
		t.Fatal(err)
	}
	second := mustRead(t, path)
	if string(second) != string(first) {
		t.Errorf("round-tripped config differs:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestSavedConfigWithoutTimezoneHasNoKey proves a config without a timezone
// survives Save then Load, and the saved file has no "timezone" key, so the
// on-disk format stays a contract for old builds.
func TestSavedConfigWithoutTimezoneHasNoKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := New()
	s := *validService()
	c.Services[s.Name] = &s
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "\"timezone\"") {
		t.Errorf("config.json contains a timezone key:\n%s", raw)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Timezone != "" {
		t.Errorf("reloaded Timezone = %q, want empty", loaded.Timezone)
	}
}

// TestAgentValidate proves the per-agent token rules in Validate: the name
// shape, uniqueness (revoked names included), the reserved "default" name,
// the hash shape, the non-negative cap, RFC 3339 timestamps, and hash
// uniqueness against the service default, other services and decoys.
// Every collision case is the token-confusion attack: a shared hash would
// let one token unlock two identities.
func TestAgentValidate(t *testing.T) {
	base := func() *Config {
		c := New()
		s := validService() // PhantomSHA256 is 64 a's
		c.Services[s.Name] = s
		return c
	}
	withAgent := func(c *Config, a AgentToken) *Config {
		s := c.Services["openai"]
		s.Agents = append(s.Agents, a)
		return c
	}
	twoServices := func() *Config {
		c := base()
		g := validService()
		g.Name = "github"
		g.Upstream = "https://api.github.com"
		c.Services[g.Name] = g
		return c
	}
	dupAcrossServices := func() *Config {
		good := AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}
		c := withAgent(twoServices(), good)
		g := c.Services["github"]
		g.Agents = append(g.Agents, good) // same hash, different service
		return c
	}
	dupWithDecoy := func() *Config {
		good := AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}
		c := withAgent(base(), good)
		c.Decoys = []Decoy{{Label: "old-env-file", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}}
		return c
	}
	agentEqualsOtherServiceDefault := func() *Config {
		// openai's agent hash equals github's default hash.
		c := twoServices()
		c.Services["github"].PhantomSHA256 = strings.Repeat("b", 64)
		s := c.Services["openai"]
		s.Agents = append(s.Agents, AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"})
		return c
	}
	twoServicesShareDefault := func() *Config {
		c := twoServices()
		c.Services["github"].PhantomSHA256 = c.Services["openai"].PhantomSHA256
		return c
	}
	revokedNameReuse := func() *Config {
		revoked := AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z", Revoked: "2026-01-03T04:05:06Z"}
		fresh := AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("c", 64), Created: "2026-01-02T03:04:05Z"}
		return withAgent(withAgent(base(), revoked), fresh)
	}
	revokedDefault := func() *Config {
		good := AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}
		x := base()
		x.Services["openai"].Revoked = "2026-01-03T04:05:06Z"
		x.Services["openai"].Agents = append(x.Services["openai"].Agents, good)
		return x
	}

	good := AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}
	badRevoked := base()
	badRevoked.Services["openai"].Revoked = "not-a-time"
	badRevoked.Services["openai"].Agents = append(badRevoked.Services["openai"].Agents, good)

	cases := []struct {
		name string
		cfg  *Config
		ok   bool
	}{
		{name: "good agent", cfg: withAgent(base(), good), ok: true},
		{name: "good agent with cap and revoked", cfg: withAgent(base(), AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), DailyRequestCap: 10, Created: "2026-01-02T03:04:05Z", Revoked: "2026-01-03T04:05:06Z"}), ok: true},
		{name: "zero cap means no agent cap", cfg: withAgent(base(), AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"}), ok: true},
		{name: "service with revoked default", cfg: revokedDefault(), ok: true},
		{name: "bad service revoked time", cfg: badRevoked},
		{name: "bad name", cfg: withAgent(base(), AgentToken{Name: "Pi!", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"})},
		{name: "duplicate name", cfg: withAgent(withAgent(base(), good), AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("c", 64), Created: "2026-01-02T03:04:05Z"})},
		{name: "duplicate name across a revoked entry", cfg: revokedNameReuse()},
		{name: "default is reserved", cfg: withAgent(base(), AgentToken{Name: "default", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z"})},
		{name: "short hash", cfg: withAgent(base(), AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 63), Created: "2026-01-02T03:04:05Z"})},
		{name: "uppercase hash", cfg: withAgent(base(), AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("B", 64), Created: "2026-01-02T03:04:05Z"})},
		{name: "negative cap", cfg: withAgent(base(), AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), DailyRequestCap: -1, Created: "2026-01-02T03:04:05Z"})},
		{name: "bad created time", cfg: withAgent(base(), AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "01/02/2026"})},
		{name: "bad revoked time", cfg: withAgent(base(), AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("b", 64), Created: "2026-01-02T03:04:05Z", Revoked: "yesterday"})},
		{name: "agent hash equals its service hash", cfg: withAgent(base(), AgentToken{Name: "pi", PhantomSHA256: strings.Repeat("a", 64), Created: "2026-01-02T03:04:05Z"})},
		{name: "agent hash equals another service's agent hash", cfg: dupAcrossServices()},
		{name: "agent hash equals a decoy hash", cfg: dupWithDecoy()},
		{name: "agent hash equals another service's default hash", cfg: agentEqualsOtherServiceDefault()},
		{name: "two services share a default hash", cfg: twoServicesShareDefault()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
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
}

// TestConfigWithoutAgentsUnchanged proves the on-disk contract for configs
// without per-agent tokens: a pre-KB-008 config loads, saves back
// byte-identical, and gains no "agents" or "revoked" key.
func TestConfigWithoutAgentsUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := New()
	s := *validService()
	c.Services[s.Name] = &s
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	first := mustRead(t, path)
	for _, key := range []string{`"agents"`, `"revoked"`} {
		if strings.Contains(string(first), key) {
			t.Errorf("config.json contains a %s key:\n%s", key, first)
		}
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Services["openai"].Agents) != 0 {
		t.Error("reloaded service has agents, want none")
	}
	if loaded.Services["openai"].Revoked != "" {
		t.Error("reloaded service has a revoked timestamp, want empty")
	}
	if err := loaded.Save(path); err != nil {
		t.Fatal(err)
	}
	second := mustRead(t, path)
	if string(second) != string(first) {
		t.Errorf("round-tripped config differs:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
}

// TestOpenAICompatiblePreset pins the KB-011 preset field by field. The
// threat the narrow rules defend against is a hijacked agent calling file
// upload, fine-tune or admin routes with the real key: any method/path pair
// outside the four pinned rules is denied by the broker for a service built
// from this preset (see the broker test). The empty Upstream is the point of
// the preset: the user must pass --upstream, so a key can never be pinned to
// a host keybroker guessed.
func TestOpenAICompatiblePreset(t *testing.T) {
	p, ok := Presets()["openai-compatible"]
	if !ok {
		t.Fatal("preset openai-compatible is missing")
	}
	if p.Upstream != "" {
		t.Errorf("Upstream = %q, want empty: the user must pass --upstream", p.Upstream)
	}
	if p.AuthHeader != "Authorization" {
		t.Errorf("AuthHeader = %q, want %q", p.AuthHeader, "Authorization")
	}
	if p.AuthFormat != "Bearer {secret}" {
		t.Errorf("AuthFormat = %q, want %q", p.AuthFormat, "Bearer {secret}")
	}
	if p.DailyRequestCap != 1000 {
		t.Errorf("DailyRequestCap = %d, want 1000", p.DailyRequestCap)
	}
	if p.CostFormat != CostFormatOpenAI {
		t.Errorf("CostFormat = %q, want %q", p.CostFormat, CostFormatOpenAI)
	}
	if p.VerifyPath != "/v1/models" {
		t.Errorf("VerifyPath = %q, want %q", p.VerifyPath, "/v1/models")
	}
	// EnvVar and BaseURLEnv must stay empty so PresetForEnvVar and
	// migrate-env can never map a key onto this preset.
	if p.EnvVar != "" {
		t.Errorf("EnvVar = %q, want empty", p.EnvVar)
	}
	if p.BaseURLEnv != "" {
		t.Errorf("BaseURLEnv = %q, want empty", p.BaseURLEnv)
	}
	// The suffix must match the allow rules' /v1 prefix: BaseURL builds the
	// URL `list` and `add` print, and a client pointed at it must land on an
	// allowed path.
	if p.BaseURLSuffix != "/v1" {
		t.Errorf("BaseURLSuffix = %q, want %q", p.BaseURLSuffix, "/v1")
	}
	// Exactly four rules, one method each.
	got := map[string]bool{}
	for _, r := range p.Allow {
		if len(r.Methods) != 1 {
			t.Errorf("rule for %q names %d methods, want exactly 1", r.PathPrefix, len(r.Methods))
		}
		for _, m := range r.Methods {
			got[m+" "+r.PathPrefix] = true
		}
	}
	want := map[string]bool{
		"GET /v1/models":            true,
		"POST /v1/chat/completions": true,
		"POST /v1/completions":      true,
		"POST /v1/embeddings":       true,
	}
	if len(got) != len(want) {
		t.Errorf("preset has %d rule pairs, want %d: %v", len(got), len(want), got)
	}
	for pair := range want {
		if !got[pair] {
			t.Errorf("missing allowed pair %q", pair)
		}
	}
	for pair := range got {
		if !want[pair] {
			t.Errorf("unexpected allowed pair %q", pair)
		}
	}
	// With the upstream supplied, the preset must be a valid service.
	p.Name = "openai-compatible"
	p.PhantomSHA256 = strings.Repeat("b", 64)
	p.Upstream = "https://llm.example.invalid"
	if err := p.Validate(); err != nil {
		t.Errorf("preset with upstream supplied is invalid: %v", err)
	}
}

// TestOpenAICompatibleBaseURL proves the printed local URL for a service
// from the openai-compatible preset ends in /v1, so a client pointed at it
// appends its paths (like /chat/completions) onto an allowed rule instead
// of a 403.
func TestOpenAICompatibleBaseURL(t *testing.T) {
	p := Presets()["openai-compatible"]
	p.Name = "litellm"
	c := New()
	got := c.BaseURL(&p)
	wantSuffix := "/s/litellm/v1"
	if !strings.HasSuffix(got, wantSuffix) {
		t.Errorf("BaseURL = %q, want it to end in %q", got, wantSuffix)
	}
	if !strings.HasPrefix(got, "http://"+DefaultListen) {
		t.Errorf("BaseURL = %q, want it to start with %q", got, "http://"+DefaultListen)
	}
}

// TestPresetForEnvVarNeverYieldsOpenAICompatible proves migrate-env can never
// map a key onto the openai-compatible preset: no preset's env var resolves
// to it, and an empty env var matches nothing (the preset ships an empty
// EnvVar).
func TestPresetForEnvVarNeverYieldsOpenAICompatible(t *testing.T) {
	for name, p := range Presets() {
		if p.EnvVar == "" {
			continue
		}
		got, ok := PresetForEnvVar(p.EnvVar)
		if !ok {
			t.Errorf("preset %s env var %q does not resolve", name, p.EnvVar)
			continue
		}
		if got == "openai-compatible" {
			t.Errorf("PresetForEnvVar(%q) = openai-compatible; migrate-env must never map a key onto it", p.EnvVar)
		}
		if got != name {
			t.Errorf("PresetForEnvVar(%q) = %q, want %q", p.EnvVar, got, name)
		}
	}
	if _, ok := PresetForEnvVar(""); ok {
		t.Error(`PresetForEnvVar("") matched a preset; an empty env var must match nothing`)
	}
}
