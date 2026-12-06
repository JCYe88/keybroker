package main

// migrate-env planning: decide which known keys move into the vault and
// which stay in the .env file, before anything is written.

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"keybroker/internal/broker"
	"keybroker/internal/config"
	"keybroker/internal/envfile"
)

// plannedMove is one preset key migrate-env will move into the vault.
type plannedMove struct {
	Key    string // env var holding the real key, e.g. OPENAI_API_KEY
	Preset string // preset name, used as the service name
	Value  string // the real key value read from the file
	// RewritesBaseURL is true when the file already has the preset's
	// base-URL variable pointing at the default host, so the line gets
	// rewritten to the broker URL instead of appended.
	RewritesBaseURL bool
}

// plannedSkip is one key migrate-env leaves in the .env file. Reason is
// safe to print: it never contains the key, URL user info, path or query.
type plannedSkip struct {
	Key    string
	Reason string
}

// migratePlan is the full decision for one .env file.
type migratePlan struct {
	Moves []plannedMove
	Skips []plannedSkip
}

// planMigrate decides which known keys can move into the vault. A key moves
// only when its preset has no base-URL variable in the file, or the file
// points that variable at the preset's own upstream host. Any other base URL
// means the app is configured to talk to a different server, so moving the
// key would pin it to the wrong upstream. planMigrate skips those keys
// instead: an unrecognised base URL fails closed. A key defined more than
// once with a real value is skipped too (see duplicateKeySkipReason). Each
// key appears at most once across Moves and Skips, ordered by the line where
// its first real definition sits. file is the path the user gave, used only
// in skip messages.
func planMigrate(file string, lines []envfile.Line) migratePlan {
	var plan migratePlan
	seen := map[string]bool{}
	for _, l := range lines {
		if l.Key == "" || l.Value == "" || broker.IsPhantom(l.Value) {
			continue
		}
		preset, ok := config.PresetForEnvVar(l.Key)
		if !ok {
			continue
		}
		if seen[l.Key] {
			continue
		}
		seen[l.Key] = true
		if reason := duplicateKeySkipReason(l.Key, file, lines); reason != "" {
			plan.Skips = append(plan.Skips, plannedSkip{Key: l.Key, Reason: reason})
			continue
		}
		p := config.Presets()[preset]
		reason := ""
		rewrite := false
		if p.BaseURLEnv != "" {
			reason = baseURLSkipReason(file, lines, preset, p)
			if reason == "" {
				rewrite = envfile.Has(lines, p.BaseURLEnv)
			}
		}
		if reason != "" {
			plan.Skips = append(plan.Skips, plannedSkip{Key: l.Key, Reason: reason})
			continue
		}
		plan.Moves = append(plan.Moves, plannedMove{Key: l.Key, Preset: preset, Value: l.Value, RewritesBaseURL: rewrite})
	}
	return plan
}

// duplicateKeySkipReason checks how many times a preset key variable is
// defined in the file. It returns a printable reason when the variable is
// defined two or more times and at least one definition holds a real key
// (neither empty nor a phantom token); otherwise it returns "".
//
// This defends against leaving a real key readable in the .env file while
// migrate-env reports the key as moved. envfile.Set rewrites only the first
// matching line, so a duplicated key would keep its real value on later
// lines. With more than one definition keybroker cannot know which value the
// app reads, so the key fails closed and stays untouched.
//
// Every line that defines the variable counts, whatever the value: empty
// values, phantom tokens, export prefixes and comments shift the line
// numbers but not the definition count. The reason names the variable, the
// count, the 1-based line numbers and the file, and never echoes any value
// from the file.
func duplicateKeySkipReason(key, file string, lines []envfile.Line) string {
	defs := 0
	real := false
	var lineNums []int
	for i, l := range lines {
		if l.Key != key {
			continue
		}
		defs++
		lineNums = append(lineNums, i+1)
		if l.Value != "" && !broker.IsPhantom(l.Value) {
			real = true
		}
	}
	if defs < 2 || !real {
		return ""
	}
	nums := make([]string, len(lineNums))
	for i, n := range lineNums {
		nums[i] = strconv.Itoa(n)
	}
	var where string
	switch len(nums) {
	case 2:
		where = fmt.Sprintf("lines %s and %s", nums[0], nums[1])
	default:
		where = "lines " + strings.Join(nums[:len(nums)-1], ", ") + " and " + nums[len(nums)-1]
	}
	return fmt.Sprintf("%s is defined %d times (%s), so keybroker cannot tell which value your app reads. The key is still in %s. Keep one line, then run migrate-env again.",
		key, defs, where, file)
}

// baseURLSkipReason checks the preset's base-URL variable in the file. It
// returns "" when the variable is absent or names the preset's own upstream
// host, and a printable reason when the key must stay in the file. It
// defends against moving a key into a service pinned to the preset upstream
// while the file says the app talks to a different host, which would send
// the key to the wrong upstream. Reasons never echo the base-URL value.
// A variable defined more than once is skipped even when all definitions
// carry the same value: which line the app reads is ambiguous, so the key
// fails closed.
func baseURLSkipReason(file string, lines []envfile.Line, preset string, p config.Service) string {
	defs := 0
	value := ""
	for _, l := range lines {
		if l.Key == p.BaseURLEnv {
			defs++
			value = l.Value
		}
	}
	if defs == 0 {
		return ""
	}
	if defs > 1 {
		return fmt.Sprintf("%s is defined %d times, so keybroker cannot tell which host it names. The key is still in %s.", p.BaseURLEnv, defs, file)
	}
	upstream, err := url.Parse(p.Upstream)
	if err != nil {
		// Preset upstreams are constants; this is a fail-closed guard.
		return notValidHTTPS(p.BaseURLEnv, file)
	}
	if strings.Contains(value, "$") || hasNonPrintable(value) {
		return notValidHTTPS(p.BaseURLEnv, file)
	}
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" {
		return notValidHTTPS(p.BaseURLEnv, file)
	}
	if u.Scheme != "https" {
		if u.Scheme == "http" {
			return fmt.Sprintf("keybroker only sends keys over https, so %s is left as it is. The key is still in %s.", p.BaseURLEnv, file)
		}
		return notValidHTTPS(p.BaseURLEnv, file)
	}
	if u.User != nil {
		// User info hides the real host behind the @; never echo it back.
		return notValidHTTPS(p.BaseURLEnv, file)
	}
	host := u.Hostname()
	// url.Parse decodes percent-escapes in hosts, so a value of plain
	// printable ASCII can still yield a hostname with control characters or
	// bidi overrides. Only print hostnames made of safe bytes.
	if !safeHostname(host) {
		return notValidHTTPS(p.BaseURLEnv, file)
	}
	port := u.Port()
	defPort := "443"
	if upstream.Port() != "" {
		defPort = upstream.Port()
	}
	// Hostname() lowercases, so the comparison is case-insensitive and
	// exact: prefix, suffix and substring look-alikes do not match.
	if !strings.EqualFold(host, upstream.Hostname()) || (port != "" && port != defPort) {
		shown := host
		if port != "" {
			shown = net.JoinHostPort(host, port)
		}
		return fmt.Sprintf("%s points to %s, not %s. The key is still in %s. To broker it, run: keybroker add %s --upstream https://%s",
			p.BaseURLEnv, shown, upstream.Hostname(), file, preset, shown)
	}
	return ""
}

// applyMigratePlan rewrites file lines: each moved key becomes its phantom
// token, and each preset's base-URL variable is pointed at the local broker.
// Moves without an entry in tokens were not saved (for example the service
// already existed) and leave the file untouched. Skipped keys and unknown
// lines keep their original bytes.
func applyMigratePlan(lines []envfile.Line, moves []plannedMove, tokens map[string]string, brokerBaseURLs map[string]string) []envfile.Line {
	presets := config.Presets()
	for _, m := range moves {
		token, ok := tokens[m.Preset]
		if !ok {
			continue
		}
		lines = envfile.Set(lines, m.Key, token)
		if p := presets[m.Preset]; p.BaseURLEnv != "" {
			if brokerURL, ok := brokerBaseURLs[m.Preset]; ok {
				lines = envfile.Set(lines, p.BaseURLEnv, brokerURL)
			}
		}
	}
	return lines
}

func notValidHTTPS(baseURLEnv, file string) string {
	return fmt.Sprintf("%s is not a valid https URL. The key is still in %s.", baseURLEnv, file)
}

// hasNonPrintable reports whether s contains a byte outside printable ASCII
// (0x21-0x7E). A base URL carrying control characters, non-ASCII bytes or
// whitespace is not a usable https URL, and printing it back could corrupt
// the terminal or smuggle escape sequences, so such values are skipped
// without being echoed.
func hasNonPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return true
		}
	}
	return false
}

// safeHostname reports whether every byte of host is an ASCII letter, digit,
// dot, dash, or one of the IPv6 bracket and colon characters. It defends
// against printing a hostname that carries escape or bidi characters:
// url.Parse decodes percent-escapes in hosts, so a value can be printable
// ASCII in the file and still parse to a hostname with unusual bytes.
func safeHostname(host string) bool {
	for i := 0; i < len(host); i++ {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '-', c == '[', c == ']', c == ':':
		default:
			return false
		}
	}
	return true
}
