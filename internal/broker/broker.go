// Package broker is the localhost proxy that swaps phantom tokens for real
// secrets, only for the one upstream host each secret belongs to.
//
// Request path:  http://127.0.0.1:8787/s/<service>/<api path>
// Forwarded to:  <service upstream>/<api path>  with the real secret injected.
package broker

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"keybroker/internal/audit"
	"keybroker/internal/config"
)

const maxRequestBody = 32 << 20 // 32 MiB

// auditUnavailable is the only audit failure text a client ever sees. The
// OS error text (for example "no space left on device") stays on stderr;
// putting it in an HTTP response would echo host state back to the agent.
const auditUnavailable = "audit log unavailable; keybroker is refusing requests until it is restarted"

// Headers never forwarded upstream. Auth-like headers are stripped so the
// phantom token never leaves the machine.
var dropRequestHeaders = []string{
	"Authorization", "X-Api-Key", "Proxy-Authorization", "Cookie", "Host",
	"Origin", "Referer", "Accept-Encoding",
	"Connection", "Proxy-Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// Headers never returned to the client.
var dropResponseHeaders = []string{
	"Set-Cookie", "Content-Length", "Connection", "Keep-Alive", "Proxy-Authenticate",
	"Trailer", "Transfer-Encoding", "Upgrade",
}

// Broker implements http.Handler.
type Broker struct {
	cfg       *config.Config
	secrets   map[string]string
	audit     *audit.Log
	usage     *Usage
	transport http.RoundTripper
	allowHost map[string]bool
	now       func() time.Time
	lock      *Lock // panic button; nil skips the check (tests only; cmdRun always sets one)

	stderr   io.Writer // where the one-time audit failure line goes; defaults to os.Stderr
	failOnce sync.Once // prints the audit failure line only on the first failure
}

// New builds a broker. transport may be nil to use a hardened default.
func New(cfg *config.Config, secrets map[string]string, log *audit.Log, usage *Usage, transport http.RoundTripper) *Broker {
	if transport == nil {
		transport = DefaultTransport()
	}
	_, port, _ := net.SplitHostPort(cfg.Listen) // cfg.Listen passed config.Validate, which requires host:port
	return &Broker{
		cfg:       cfg,
		secrets:   secrets,
		audit:     log,
		usage:     usage,
		transport: transport,
		// Only exact loopback Host headers are accepted. This blocks DNS
		// rebinding, where a malicious web page points its own domain at 127.0.0.1.
		allowHost: map[string]bool{cfg.Listen: true, "localhost:" + port: true},
		now:       time.Now,
		stderr:    os.Stderr,
	}
}

// SetLock attaches the panic-button lock check (KB-009). Threat: a hijacked
// agent or leaked token must stop working the moment the owner runs
// `keybroker lock`, without a broker restart. Production always calls this;
// a nil lock skips the check so existing unit tests keep compiling.
func (b *Broker) SetLock(l *Lock) { b.lock = l }

// DefaultTransport ignores proxy environment variables on purpose, so a
// tampered HTTPS_PROXY cannot reroute requests that carry real secrets.
func DefaultTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = tlsConfig()
	t.ResponseHeaderTimeout = 120 * time.Second
	return t
}

func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Scan for decoy tokens before anything else, so a decoy request is
	// always marked even when a later check refuses the request first (a
	// bad Host header, a failed audit log). Threat: a decoy planted where
	// an attacker looks must be recognized no matter which check fires
	// first, so every use reaches the alert and the audit entry.
	decoyHit := b.scanDecoy(r)

	// Fail closed before anything else: with no usable audit log the broker
	// cannot record this decision, and a decision it cannot record must
	// never let a real key leave the machine. This defends against a full
	// disk, a deleted or unrewritable log file, or any write failure: the
	// broker keeps serving only while every decision is logged.
	if b.audit == nil || b.audit.Err() != nil {
		if decoyHit != nil {
			// The alert is the point of a decoy: the user must learn the
			// planted token was read even while the log is broken and the
			// entry below cannot be written.
			b.alertDecoy(r.Method, decoyHit.Label, serviceFromPath(r))
		}
		writeError(w, http.StatusServiceUnavailable, auditUnavailable)
		return
	}

	entry := audit.Entry{Method: r.Method}

	// A denied request answers its original deny status even when the deny
	// entry fails to write (the entry failure trips the stop for later
	// requests); the 503 applies to requests that would be allowed and forwarded.
	//
	// denyAuditReason, when set, replaces the audited reason while the
	// client still sees the deny message: the revoked-token deny answers
	// exactly what a random unknown token gets, but the log records why.
	var denyAuditReason string
	deny := func(status int, reason string) {
		auditReason := reason
		if denyAuditReason != "" {
			auditReason = denyAuditReason
		}
		if decoyHit != nil {
			// A decoy request gets exactly what a wrong token gets (same
			// status and message), so the caller learns nothing new; the
			// decoy decision and the alert go to the log and stderr only.
			entry.Decision, entry.Reason, entry.Status = "decoy", fmt.Sprintf("decoy token used (label %q); %s", decoyHit.Label, auditReason), status
			if err := b.log(entry); err != nil {
				b.noteAuditFailure(err)
			}
			b.alertDecoy(r.Method, decoyHit.Label, serviceFromPath(r))
			writeError(w, status, reason)
			return
		}
		entry.Decision, entry.Reason, entry.Status = "deny", auditReason, status
		if err := b.log(entry); err != nil {
			b.noteAuditFailure(err)
		}
		writeError(w, status, reason)
	}

	if b.lock != nil && b.lock.Locked() {
		// Panic button (KB-009): the owner locked the broker. Every
		// request is refused, before any other check runs, so a stolen
		// phantom token stops working without a restart. The audit log
		// records the short reason; the client sees the actionable
		// message. A decoy request still alerts and is audited as a
		// decoy through the same deny path.
		denyAuditReason = "broker locked"
		deny(http.StatusLocked, "keybroker is locked; the owner must run keybroker unlock")
		return
	}

	if !b.allowHost[r.Host] {
		deny(http.StatusForbidden, "bad Host header")
		return
	}
	// Browsers always send Origin or Sec-Fetch-Site on cross-site requests.
	// CLI tools and SDKs do not, so refusing them stops web pages from using the broker.
	if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" {
		deny(http.StatusForbidden, "browser requests are not allowed")
		return
	}

	name, rest, ok := splitPath(r)
	entry.Service, entry.Path = name, rest
	if !ok {
		deny(http.StatusBadRequest, "path must look like /s/<service>/<path> with no encoded slashes, dot segments or empty segments")
		return
	}
	svc, exists := b.cfg.Services[name]
	secret := b.secrets[name]
	if !exists || secret == "" {
		deny(http.StatusUnauthorized, "unknown service or bad token")
		return
	}
	// Every token of the service (the default and each named agent) is
	// compared here, constant-time, so the log can attribute the request
	// to an agent. No match gets the same deny as an unknown service,
	// unchanged: callers cannot probe names or token identities.
	agent, revoked, matched := MatchToken(presentedToken(r, svc), svc)
	if !matched {
		// Same message as an unknown service, so callers cannot probe names.
		deny(http.StatusUnauthorized, "unknown service or bad token")
		return
	}
	// The token matched, so every entry from here names the agent, the
	// "default" token included. A decoy mixed with a valid token logs the
	// agent whose token came with it; a decoy on its own fails the match
	// above and names no agent.
	entry.Agent = agent
	if revoked {
		// A revoked token answers exactly what a random unknown token gets,
		// so the caller learns nothing; the log records the real reason.
		denyAuditReason = fmt.Sprintf("revoked token (agent %q)", agent)
		deny(http.StatusUnauthorized, "unknown service or bad token")
		return
	}
	// Defense in depth: no decoy request may ever reach the transport, and
	// none may charge the daily cap. A decoy already fails the token-match
	// check above on its own; a request mixing a valid agent token in one
	// header with a decoy in another passes the token-match check, so this
	// check must run before allowed() and usage.Take to keep the decoy
	// request from consuming a cap slot.
	if decoyHit != nil {
		deny(http.StatusUnauthorized, "unknown service or bad token")
		return
	}
	if !allowed(svc, r.Method, rest) {
		deny(http.StatusForbidden, "blocked by policy: "+r.Method+" "+rest+" is not in this service's allow list")
		return
	}
	// The service cap counts every token of the service; the agent cap is
	// the matched token's own cap (0 = none). The default token has no
	// agent cap and no agent counter (empty agent string), so its usage
	// shape in usage.json is exactly what it was before KB-008.
	usageAgent, agentCap := "", 0
	if agent != config.AgentNameDefault {
		usageAgent = agent
		for _, a := range svc.Agents {
			if a.Name == agent {
				agentCap = a.DailyRequestCap
				break
			}
		}
	}
	refusal, err := b.usage.TakeBoth(name, svc.DailyRequestCap, usageAgent, agentCap, b.now())
	if err != nil {
		deny(http.StatusInternalServerError, "could not record usage")
		return
	}
	switch refusal {
	case CapRefusedAgent:
		deny(http.StatusTooManyRequests, "daily request cap reached for this agent")
		return
	case CapRefusedService:
		deny(http.StatusTooManyRequests, "daily request cap reached for this service")
		return
	}

	target := svc.Upstream + rest
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	var body io.Reader = http.NoBody
	if r.ContentLength != 0 { // known length or chunked (-1)
		body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
	if err != nil {
		deny(http.StatusBadRequest, "could not build upstream request")
		return
	}
	if r.ContentLength > 0 {
		out.ContentLength = r.ContentLength
	}
	out.Header = r.Header.Clone()
	for _, h := range strings.Split(r.Header.Get("Connection"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			out.Header.Del(h)
		}
	}
	for _, h := range dropRequestHeaders {
		out.Header.Del(h)
	}
	out.Header.Del(svc.AuthHeader)
	out.Header.Set(svc.AuthHeader, strings.Replace(svc.AuthFormat, "{secret}", secret, 1))

	// Log the allow decision BEFORE contacting the upstream: a request whose
	// entry cannot be written must never send the real key, or a full disk
	// would let unlimited unlogged calls through. This sits after the request
	// is built so a request that fails to build logs only a deny.
	entry.Decision = "allow"
	if err := b.log(entry); err != nil {
		b.noteAuditFailure(err)
		writeError(w, http.StatusServiceUnavailable, auditUnavailable)
		return
	}

	resp, err := b.transport.RoundTrip(out)
	if err != nil {
		// The upstream call failed (DNS, dial, TLS or no response): record it
		// as an upstream entry, not a deny, so the log matches what happened.
		upstream := entry
		upstream.Decision = "upstream"
		upstream.Status, upstream.Reason = http.StatusBadGateway, "upstream request failed"
		if lerr := b.log(upstream); lerr != nil {
			b.noteAuditFailure(lerr)
		}
		writeError(w, http.StatusBadGateway, "upstream request failed")
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, redactString(v, secret))
		}
	}
	for _, h := range dropResponseHeaders {
		w.Header().Del(h)
	}
	if resp.Uncompressed {
		w.Header().Del("Content-Encoding")
	}
	w.WriteHeader(resp.StatusCode)

	var flush func()
	if f, ok := w.(http.Flusher); ok {
		flush = f.Flush
	}
	red := newRedactor(w, secret, flush)
	_, copyErr := io.Copy(red, resp.Body)
	if cerr := red.Close(); cerr != nil && copyErr == nil {
		copyErr = cerr
	}

	entry.Decision = "upstream"
	entry.Status = resp.StatusCode
	if copyErr != nil {
		entry.Reason = "response stream interrupted"
	}
	// Post-response write: a failure here cannot change what the client
	// already received, it only trips the stop for later requests.
	if lerr := b.log(entry); lerr != nil {
		b.noteAuditFailure(lerr)
	}
}

// log appends one entry to the audit log and returns the write error, or
// nil. ServeHTTP refuses every request before this point when the audit log
// is nil or has failed, so a nil log here is unreachable; the error keeps
// that call fail closed instead of panicking.
func (b *Broker) log(e audit.Entry) error {
	if b.audit == nil {
		return fmt.Errorf("audit log unavailable: no audit log configured")
	}
	if err := b.audit.Append(e); err != nil {
		return fmt.Errorf("audit log unavailable: %w", err)
	}
	return nil
}

// noteAuditFailure prints one line to stderr on the first audit write
// failure and nothing on later ones: every refused request printing its own
// line would flood the terminal the agent's user watches.
func (b *Broker) noteAuditFailure(err error) {
	b.failOnce.Do(func() {
		fmt.Fprintf(b.stderr, "keybroker: audit log failed: %v. All requests are refused now. Free disk space or fix permissions on the file, then restart keybroker.\n", err)
	})
}

// alertDecoy prints one line to stderr on every decoy request. Threat: the
// user planted a token to find out whether something reads the place it is
// hidden; the alert is the detection signal, so it must print on every use
// and never stay silent. label, method and service come from the decoy
// record and the request path; %q on every one of them escapes control
// bytes (a crafted path such as one carrying %1B), so no escape sequence
// reaches the terminal.
func (b *Broker) alertDecoy(method, label, service string) {
	fmt.Fprintf(b.stderr, "keybroker ALERT: decoy token %q was used (%q service %q). Something read the place you planted it. Check what can read it, then run keybroker verify-audit --show.\n", label, method, service)
}

// splitPath extracts the service name and the upstream path, rejecting
// anything that could confuse prefix matching.
func splitPath(r *http.Request) (name, rest string, ok bool) {
	if r.URL.RawPath != "" { // contains encoded characters such as %2F
		return "", "", false
	}
	p := r.URL.Path
	if !strings.HasPrefix(p, "/s/") {
		return "", "", false
	}
	p = strings.TrimPrefix(p, "/s/")
	name, rest, _ = strings.Cut(p, "/")
	rest = "/" + rest
	if name == "" {
		return "", "", false
	}
	segs := strings.Split(rest, "/")
	for i, s := range segs {
		if s == "." || s == ".." {
			return name, rest, false
		}
		if s == "" && i != 0 && i != len(segs)-1 {
			return name, rest, false
		}
	}
	return name, rest, true
}

// serviceFromPath pulls the service name out of the request path for the
// decoy alert, without the strict checks splitPath runs: the alert must
// name the service even on a path the router would refuse. It returns ""
// when the path does not start with "/s/<name>". The result goes through
// %q before printing, so a crafted name cannot inject terminal escapes.
func serviceFromPath(r *http.Request) string {
	p := r.URL.Path
	if !strings.HasPrefix(p, "/s/") {
		return ""
	}
	name, _, _ := strings.Cut(strings.TrimPrefix(p, "/s/"), "/")
	return name
}

func presentedToken(r *http.Request, svc *config.Service) string {
	for _, h := range []string{svc.AuthHeader, "Authorization", "X-Api-Key"} {
		v := trimBearer(strings.TrimSpace(r.Header.Get(h)))
		if v == "" {
			continue
		}
		if IsPhantom(v) {
			return v
		}
	}
	return ""
}

// trimBearer removes one leading "Bearer " prefix (any case) and surrounding
// spaces, so the token scan sees the same value the token check sees.
func trimBearer(v string) string {
	if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		v = strings.TrimSpace(v[7:])
	}
	return v
}

// scanDecoy returns the decoy whose hash equals the hash of a token
// presented in Authorization, X-Api-Key or any configured service's
// auth_header, or nil when no presented token is a decoy.
//
// It scans every value of every one of those headers, even after a match:
// a decoy in ANY of them marks the whole request, so a caller cannot hide
// the decoy in a second value of a header that already carries a valid
// phantom token. Threat: an attacker or a hijacked agent that sends a
// planted token must trip the tripwire whichever header or value it lands
// in.
func (b *Broker) scanDecoy(r *http.Request) *config.Decoy {
	if len(b.cfg.Decoys) == 0 {
		return nil
	}
	headers := []string{"Authorization", "X-Api-Key"}
	for _, s := range b.cfg.Services {
		if s != nil {
			headers = append(headers, s.AuthHeader)
		}
	}
	var match *config.Decoy
	for _, h := range headers {
		for _, raw := range r.Header.Values(h) {
			v := trimBearer(strings.TrimSpace(raw))
			if v == "" {
				continue
			}
			if m := MatchDecoy(v, b.cfg.Decoys); m != nil {
				match = m // keep scanning: the last match wins, so nothing later can hide a decoy
			}
		}
	}
	return match
}

func allowed(svc *config.Service, method, path string) bool {
	for _, rule := range svc.Allow {
		if !strings.HasPrefix(path, rule.PathPrefix) {
			continue
		}
		for _, m := range rule.Methods {
			if m == method {
				return true
			}
		}
	}
	return false
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{ // client gone after the status line; nothing left to report it to
		"error": map[string]string{"type": "keybroker", "message": msg},
	})
}
