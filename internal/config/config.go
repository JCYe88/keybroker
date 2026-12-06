// Package config defines keybroker's services, policies and presets.
//
// The config file never contains real secrets. It holds only the SHA-256
// hash of each service's phantom token, so a leaked config reveals nothing
// an attacker can use.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"keybroker/internal/fsutil"
)

// Rule allows requests whose method is listed and whose path starts with PathPrefix.
type Rule struct {
	Methods    []string `json:"methods"`
	PathPrefix string   `json:"path_prefix"`
}

// Service is one upstream API the broker can sign requests for.
type Service struct {
	Name            string `json:"name"`
	Upstream        string `json:"upstream"`          // https://host only; keys are pinned to this host
	AuthHeader      string `json:"auth_header"`       // header the real secret is sent in
	AuthFormat      string `json:"auth_format"`       // e.g. "Bearer {secret}"
	PhantomSHA256   string `json:"phantom_sha256"`    // hash of the placeholder token agents use
	Allow           []Rule `json:"allow"`             // default deny: anything not matched is refused
	DailyRequestCap int    `json:"daily_request_cap"` // 0 = no cap (not recommended)
	EnvVar          string `json:"env_var,omitempty"`
	BaseURLEnv      string `json:"base_url_env,omitempty"`
	BaseURLSuffix   string `json:"base_url_suffix,omitempty"`
	// VerifyPath is the endpoint `add` checks a pasted key against, e.g.
	// "/v1/models". It is runtime-only and must never reach config.json.
	VerifyPath string `json:"-"`
}

// Decoy is a phantom token planted where an attacker or a hijacked agent
// would look, for example an old .env file. It unlocks nothing: the broker
// denies any request that carries it, answers exactly like a wrong token so
// the caller learns nothing, and prints an alert naming the label.
// Only the SHA-256 hash of the token is stored, never the token, so a
// leaked config.json reveals nothing usable.
type Decoy struct {
	// Label names where the decoy is planted (for example "old-env-file").
	// It is not a secret: alert and error messages quote it. Validate
	// enforces 1 to 64 bytes of printable ASCII, no leading or trailing
	// space, and uniqueness across decoys.
	Label string `json:"label"`
	// PhantomSHA256 is the hex SHA-256 hash of the decoy token, exactly 64
	// lowercase hex characters. The token itself is never stored.
	PhantomSHA256 string `json:"phantom_sha256"`
	// Created is the RFC 3339 UTC timestamp of when the decoy was made.
	Created string `json:"created"`
}

// Config is the on-disk configuration.
type Config struct {
	Version  int                 `json:"version"`
	Listen   string              `json:"listen"`
	Services map[string]*Service `json:"services"`
	// Timezone is the IANA time zone name (for example "America/Los_Angeles")
	// that decides when daily request caps reset. Empty means the computer's
	// local zone. See Validate and Location.
	Timezone string `json:"timezone,omitempty"`
	// Decoys are tokens planted as tripwires. Empty for configs without
	// decoys, which omits the key entirely (see the omitempty tag).
	Decoys []Decoy `json:"decoys,omitempty"`
}

// DefaultListen is loopback-only on purpose.
const DefaultListen = "127.0.0.1:8787"

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	headerRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	methods  = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}
	// Headers that must never carry the injected secret.
	forbiddenAuthHeaders = map[string]bool{"host": true, "cookie": true, "content-length": true, "transfer-encoding": true, "connection": true}
)

// Presets are safe starting points. Note GitHub defaults to read-only.
func Presets() map[string]Service {
	return map[string]Service{
		"openai": {
			Upstream:        "https://api.openai.com",
			AuthHeader:      "Authorization",
			AuthFormat:      "Bearer {secret}",
			Allow:           []Rule{{Methods: []string{"GET", "POST"}, PathPrefix: "/v1/"}},
			DailyRequestCap: 1000,
			EnvVar:          "OPENAI_API_KEY",
			BaseURLEnv:      "OPENAI_BASE_URL",
			BaseURLSuffix:   "/v1",
			VerifyPath:      "/v1/models",
		},
		"anthropic": {
			Upstream:        "https://api.anthropic.com",
			AuthHeader:      "x-api-key",
			AuthFormat:      "{secret}",
			Allow:           []Rule{{Methods: []string{"GET", "POST"}, PathPrefix: "/v1/"}},
			DailyRequestCap: 1000,
			EnvVar:          "ANTHROPIC_API_KEY",
			BaseURLEnv:      "ANTHROPIC_BASE_URL",
			VerifyPath:      "/v1/models",
		},
		"github": {
			Upstream:        "https://api.github.com",
			AuthHeader:      "Authorization",
			AuthFormat:      "Bearer {secret}",
			Allow:           []Rule{{Methods: []string{"GET", "HEAD"}, PathPrefix: "/"}},
			DailyRequestCap: 2000,
			EnvVar:          "GITHUB_TOKEN",
			VerifyPath:      "/rate_limit",
		},
	}
}

// PresetForEnvVar finds the preset whose env var matches, for .env migration.
func PresetForEnvVar(envVar string) (string, bool) {
	for name, p := range Presets() {
		if p.EnvVar == envVar {
			return name, true
		}
	}
	return "", false
}

// CheckAuthFormat validates a --format template given to `keybroker add`
// before any prompt appears. It rejects a value that does not contain the
// {secret} placeholder exactly once, a value carrying CR or LF bytes (which
// would allow header injection), and a value whose leftover text (the format
// with {secret} removed) contains a run of 20 or more token-like characters
// ([A-Za-z0-9_.+/=-]), because that run is the shape of a real API key.
//
// Threat: a key typed on the command line is written to the user's shell
// history file in plain text. keybroker cannot remove it from history, so the
// check stops the command early, saves nothing, and tells the user to rotate
// the key at the provider and clean up their history.
//
// The returned error never quotes f or any part of it: the value itself may
// hold the leaked key, and errors end up in terminals and logs.
func CheckAuthFormat(f string) error {
	if strings.Count(f, "{secret}") != 1 || strings.ContainsAny(f, "\r\n") {
		return errBadAuthFormat
	}
	rest := strings.Replace(f, "{secret}", "", 1)
	if tokenRunRE.MatchString(rest) {
		return errBadAuthFormat
	}
	return nil
}

// errBadAuthFormat is the single rejection message for CheckAuthFormat. It is
// identical for every rejected value so the message itself leaks nothing.
var errBadAuthFormat = errors.New(`--format must contain {secret} exactly once and no key, for example --format "Bearer {secret}". Nothing was saved. If you typed a real key here, it is now in your shell history. Rotate it at the provider and delete that line from your history file.`)

// tokenRunRE matches a run of 20 or more key-shaped characters, the shape of
// most provider API keys and phantom tokens.
var tokenRunRE = regexp.MustCompile(`[A-Za-z0-9_.+/=-]{20,}`)

// CheckVerifyPath validates a verify path given to `keybroker add` with
// --verify-path before any request is built.
//
// It accepts a path that starts with exactly one "/", is at most 256 bytes,
// contains only the characters A-Z a-z 0-9 / . _ ~ -, has no "." or ".."
// segment, and has no empty segment except possibly a trailing one. It
// refuses everything else, including "//host/x", absolute URLs such as
// "http://...", queries ("?"), fragments ("#"), backslashes, spaces and
// control bytes.
//
// Threat: a crafted path must not change the host of the verify request or
// reach a different resource than intended. A value like "//evil.example/x"
// or "http://evil.example/" would send the key to an attacker's server, and
// a dot segment could reach an admin endpoint instead of the verify path.
//
// The returned error never quotes p: the value could hold a key the user
// pasted into the flag by mistake.
func CheckVerifyPath(p string) error {
	if len(p) == 0 || len(p) > 256 || p[0] != '/' || strings.HasPrefix(p, "//") {
		return errBadVerifyPath
	}
	for i := 0; i < len(p); i++ {
		if !verifyPathByteOK(p[i]) {
			return errBadVerifyPath
		}
	}
	segs := strings.Split(p, "/")
	// segs[0] is empty: the path starts with "/".
	for i, s := range segs[1:] {
		if s == "." || s == ".." {
			return errBadVerifyPath
		}
		if s == "" && i != len(segs)-2 {
			return errBadVerifyPath
		}
	}
	return nil
}

func verifyPathByteOK(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	case c == '/' || c == '.' || c == '_' || c == '~' || c == '-':
		return true
	}
	return false
}

// errBadVerifyPath is the single rejection message for CheckVerifyPath. It is
// identical for every rejected value so the message itself leaks nothing.
var errBadVerifyPath = errors.New(`--verify-path must be a path like /v1/models: one leading "/", at most 256 bytes, only letters, digits, / . _ ~ -, no "." or ".." segments, and no query, fragment or spaces. Nothing was saved.`)

// New returns an empty config.
func New() *Config {
	return &Config{Version: 1, Listen: DefaultListen, Services: map[string]*Service{}}
}

// Load reads and validates the config, refusing files other users can access.
func Load(path string) (*Config, error) {
	if err := fsutil.CheckPrivate(path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if c.Services == nil {
		c.Services = map[string]*Service{}
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Save validates and writes the config atomically with 0600 permissions.
func (c *Config) Save(path string) error {
	if err := c.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, append(raw, '\n'))
}

// checkTimezone validates the optional timezone field so the broker refuses
// to start on a bad value instead of running with an unexpected reset time.
// The checks run in order:
//   - "" passes: the computer's zone is the default (see Location).
//   - "Local" is refused because its meaning depends on TZ and other
//     environment state; removing the field selects the computer's zone.
//   - A leading "/" and any ".." segment are refused before LoadLocation runs.
//     Go's time.LoadLocation also rejects those shapes, but keybroker does not
//     depend on that: the value must never reach code that resolves file
//     paths, whatever a future Go version does with them.
//   - Every byte must be a letter, digit or one of / _ + - . :, which rejects
//     control bytes (a newline would let a config edit hide what zone is set)
//     and any character that cannot appear in an IANA name.
//   - Anything time.LoadLocation cannot load as an IANA zone name is refused.
func checkTimezone(tz string) error {
	if tz == "" {
		return nil
	}
	if tz == "Local" {
		return errors.New(`timezone "Local" is not a time zone name; remove the timezone field to use this computer's time zone`)
	}
	if tz[0] == '/' {
		return errBadTimezone(tz)
	}
	for _, seg := range strings.Split(tz, "/") {
		if seg == ".." {
			return errBadTimezone(tz)
		}
	}
	for i := 0; i < len(tz); i++ {
		if !tzByteOK(tz[i]) {
			return errBadTimezone(tz)
		}
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return errBadTimezone(tz)
	}
	return nil
}

// errBadTimezone is the single rejection message for checkTimezone. Unlike
// the CheckAuthFormat errors it quotes the rejected value: a timezone name
// cannot hold a secret, and the user needs to see which field value failed.
func errBadTimezone(tz string) error {
	return fmt.Errorf("timezone %q is not a known IANA time zone name such as \"America/Los_Angeles\"; fix it or remove the field to use this computer's time zone", tz)
}

// tzByteOK reports whether c can appear in an IANA time zone name.
func tzByteOK(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	case c == '/' || c == '_' || c == '+' || c == '-' || c == '.' || c == ':':
		return true
	}
	return false
}

// Location returns the time zone daily caps reset in: time.Local when the
// Timezone field is empty, otherwise the named zone. Callers must have run
// Validate first (Load and Save do); Validate guarantees a non-empty Timezone
// loads, so the only error path is an unvalidated Config built in code.
func (c *Config) Location() (*time.Location, error) {
	if c.Timezone == "" {
		return time.Local, nil
	}
	loc, err := time.LoadLocation(c.Timezone)
	if err != nil {
		return nil, fmt.Errorf("timezone %q: %w", c.Timezone, err)
	}
	return loc, nil
}

// Validate enforces the safety rules. The broker refuses to start on any failure.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d", c.Version)
	}
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", c.Listen, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen address must be a loopback IP like 127.0.0.1, got %q (never expose the broker to the network)", host)
	}
	if port == "" || port == "0" {
		return errors.New("listen address needs a fixed port")
	}
	for name, s := range c.Services {
		if s == nil {
			return fmt.Errorf("service %q is empty", name)
		}
		if s.Name != name {
			return fmt.Errorf("service key %q does not match name %q", name, s.Name)
		}
		if err := s.Validate(); err != nil {
			return fmt.Errorf("service %q: %w", name, err)
		}
	}
	if err := checkTimezone(c.Timezone); err != nil {
		return err
	}
	if err := c.validateDecoys(); err != nil {
		return err
	}
	return nil
}

// MaxDecoyLabelLen is the largest byte length a decoy label may have.
const MaxDecoyLabelLen = 64

// validateDecoys checks every decoy in the config. The broker refuses to
// start on any failure, so a malformed or conflicting decoy can never reach
// the request path.
//
// Checks and the threat each defends against:
//   - Label: 1 to 64 bytes, printable ASCII only (0x20 to 0x7E), no leading
//     or trailing space. Threat: control bytes in a label would ride into
//     the terminal alert (escape-sequence injection) and into audit reason
//     fields; a label with edge spaces could be duplicated invisibly.
//   - Labels are unique. Threat: two decoys with one label would make the
//     alert ambiguous, and `decoy remove` could not tell which to delete.
//   - phantom_sha256 is exactly 64 lowercase hex characters. Threat: the
//     broker compares this hash with subtle.ConstantTimeCompare against a
//     hex SHA-256 of a presented token; any other shape could never match
//     and would silently turn the decoy into a dead tripwire, so it is
//     refused at load instead.
//   - Hashes are unique. Threat: duplicate entries serve no purpose and
//     would double-count an alert in the log review.
//   - No decoy hash may equal any service's PhantomSHA256. Threat: token
//     confusion. If a decoy hash equalled a real service's token hash, a
//     request carrying the decoy would also match that service's token
//     check, and the tripwire would unlock a real key.
func (c *Config) validateDecoys() error {
	seenLabel := map[string]bool{}
	seenHash := map[string]bool{}
	for i, d := range c.Decoys {
		if err := checkDecoyLabel(d.Label); err != nil {
			return fmt.Errorf("decoys[%d]: %w", i, err)
		}
		if seenLabel[d.Label] {
			return fmt.Errorf("decoy label %q is used more than once (labels must be unique; each decoy marks one planted place)", d.Label)
		}
		seenLabel[d.Label] = true
		if !sha256RE.MatchString(d.PhantomSHA256) {
			return fmt.Errorf("decoy %q: phantom_sha256 must be exactly 64 lowercase hex characters (run keybroker decoy create to make a decoy)", d.Label)
		}
		if seenHash[d.PhantomSHA256] {
			return fmt.Errorf("decoy %q repeats another decoy's phantom_sha256 (remove the duplicate)", d.Label)
		}
		seenHash[d.PhantomSHA256] = true
		for name, s := range c.Services {
			if s != nil && s.PhantomSHA256 == d.PhantomSHA256 {
				return fmt.Errorf("decoy %q has the same phantom_sha256 as service %q (a decoy must never match a real token; remove one of them)", d.Label, name)
			}
		}
	}
	return nil
}

// CheckDecoyLabel validates a decoy label before `decoy create` writes
// anything. Same rules as the check Validate runs on load, so a bad label
// fails at the command line instead of turning into a config the broker
// refuses to start with. See checkDecoyLabel for the threat.
func CheckDecoyLabel(label string) error {
	return checkDecoyLabel(label)
}

// checkDecoyLabel validates one decoy label against the KB-007 rules: 1 to
// 64 bytes, printable ASCII only (0x20 to 0x7E), no leading or trailing
// space. Threat: a label reaches the terminal alert and the audit log
// reason, so control bytes must never pass; edge spaces would make two
// visually identical labels distinct on disk. The error may quote the label:
// a label is chosen by the user, never secret.
func checkDecoyLabel(label string) error {
	if len(label) == 0 {
		return errors.New("label must not be empty (use the place you plant the decoy, for example \"old-env-file\")")
	}
	if len(label) > MaxDecoyLabelLen {
		return fmt.Errorf("label %q is %d bytes; maximum is %d", label, len(label), MaxDecoyLabelLen)
	}
	if label[0] == ' ' || label[len(label)-1] == ' ' {
		return fmt.Errorf("label %q must not start or end with a space", label)
	}
	for i := 0; i < len(label); i++ {
		if label[i] < 0x20 || label[i] > 0x7E {
			return fmt.Errorf("label %q must be printable ASCII (0x20 to 0x7E) only", label)
		}
	}
	return nil
}

// Validate checks one service.
func (s *Service) Validate() error {
	if !nameRE.MatchString(s.Name) {
		return errors.New("name must be lowercase letters, digits or dashes (max 32)")
	}
	u, err := url.Parse(s.Upstream)
	if err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("upstream must use https (secrets are never sent over plain http)")
	}
	if u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("upstream must be just https://host[:port] with no path, query or credentials")
	}
	s.Upstream = strings.TrimSuffix(s.Upstream, "/")
	if !headerRE.MatchString(s.AuthHeader) || forbiddenAuthHeaders[strings.ToLower(s.AuthHeader)] {
		return fmt.Errorf("auth_header %q is not allowed", s.AuthHeader)
	}
	if strings.Count(s.AuthFormat, "{secret}") != 1 || strings.ContainsAny(s.AuthFormat, "\r\n") {
		return errors.New(`auth_format must contain "{secret}" exactly once and no newlines`)
	}
	if len(s.PhantomSHA256) != 64 {
		return errors.New("missing phantom token hash")
	}
	if len(s.Allow) == 0 {
		return errors.New("at least one allow rule is required (default is deny)")
	}
	for i, r := range s.Allow {
		if !strings.HasPrefix(r.PathPrefix, "/") {
			return fmt.Errorf("allow[%d]: path_prefix must start with /", i)
		}
		if len(r.Methods) == 0 {
			return fmt.Errorf("allow[%d]: needs at least one method", i)
		}
		for _, m := range r.Methods {
			if !methods[m] {
				return fmt.Errorf("allow[%d]: unsupported method %q", i, m)
			}
		}
	}
	if s.DailyRequestCap < 0 {
		return errors.New("daily_request_cap cannot be negative")
	}
	return nil
}

// Names returns service names sorted, for stable output.
func (c *Config) Names() []string {
	out := make([]string, 0, len(c.Services))
	for n := range c.Services {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// BaseURL is the local URL an SDK should use instead of the real API.
func (c *Config) BaseURL(s *Service) string {
	return "http://" + c.Listen + "/s/" + s.Name + s.BaseURLSuffix
}
