// Package broker is the localhost proxy that swaps phantom tokens for real
// secrets, only for the one upstream host each secret belongs to.
//
// Request path:  http://127.0.0.1:8787/s/<service>/<api path>
// Forwarded to:  <service upstream>/<api path>  with the real secret injected.
package broker

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"keybroker/internal/audit"
	"keybroker/internal/config"
)

const maxRequestBody = 32 << 20 // 32 MiB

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
}

// New builds a broker. transport may be nil to use a hardened default.
func New(cfg *config.Config, secrets map[string]string, log *audit.Log, usage *Usage, transport http.RoundTripper) *Broker {
	if transport == nil {
		transport = DefaultTransport()
	}
	_, port, _ := net.SplitHostPort(cfg.Listen)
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
	entry := audit.Entry{Method: r.Method}

	deny := func(status int, reason string) {
		entry.Decision, entry.Reason, entry.Status = "deny", reason, status
		b.log(entry)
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

	resp, err := b.transport.RoundTrip(out)
	if err != nil {
		deny(http.StatusBadGateway, "upstream request failed")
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
	_ = red.Close()

	entry.Decision, entry.Status = "allow", resp.StatusCode
	if copyErr != nil {
		entry.Reason = "response stream interrupted"
	}
	b.log(entry)
}

func (b *Broker) log(e audit.Entry) {
	if b.audit != nil {
		_ = b.audit.Append(e)
	}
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
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{"type": "keybroker", "message": msg},
	})
}
