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
	// Fail closed before anything else: with no usable audit log the broker
	// cannot record this decision, and a decision it cannot record must
	// never let a real key leave the machine. This defends against a full
	// disk, a deleted or unrewritable log file, or any write failure: the
	// broker keeps serving only while every decision is logged.
	if b.audit == nil || b.audit.Err() != nil {
		writeError(w, http.StatusServiceUnavailable, auditUnavailable)
		return
	}

	entry := audit.Entry{Method: r.Method}

	// A denied request answers its original deny status even when the deny
	// entry fails to write (the entry failure trips the stop for later
	// requests); the 503 applies to requests that would be allowed and forwarded.
	deny := func(status int, reason string) {
		entry.Decision, entry.Reason, entry.Status = "deny", reason, status
		if err := b.log(entry); err != nil {
			b.noteAuditFailure(err)
		}
		writeError(w, status, reason)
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
	if !phantomMatches(presentedToken(r, svc), svc.PhantomSHA256) {
		// Same message as an unknown service, so callers cannot probe names.
		deny(http.StatusUnauthorized, "unknown service or bad token")
		return
	}
	if !allowed(svc, r.Method, rest) {
		deny(http.StatusForbidden, "blocked by policy: "+r.Method+" "+rest+" is not in this service's allow list")
		return
	}
	okCap, err := b.usage.Take(name, svc.DailyRequestCap, b.now())
	if err != nil {
		deny(http.StatusInternalServerError, "could not record usage")
		return
	}
	if !okCap {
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

func presentedToken(r *http.Request, svc *config.Service) string {
	for _, h := range []string{svc.AuthHeader, "Authorization", "X-Api-Key"} {
		v := strings.TrimSpace(r.Header.Get(h))
		if v == "" {
			continue
		}
		if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
			v = strings.TrimSpace(v[7:])
		}
		if IsPhantom(v) {
			return v
		}
	}
	return ""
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
