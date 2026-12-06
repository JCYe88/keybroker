// Package broker is the localhost proxy that swaps phantom tokens for real
// secrets, only for the one upstream host each secret belongs to.
//
// Request path:  http://127.0.0.1:8787/s/<service>/<api path>
// Forwarded to:  <service upstream>/<api path>  with the real secret injected.
package broker

import (
	"bytes"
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

// setLock replaces the panic-button lock under the runtime mutex (KB-012).
func (b *Broker) setLock(l *Lock) {
	b.mu.Lock()
	b.rt.lock = l
	b.mu.Unlock()
}

// setAudit replaces the audit log under the runtime mutex. Tests use it to
// swap in a deliberately broken log.
func (b *Broker) setAudit(l *audit.Log) {
	b.mu.Lock()
	b.rt.audit = l
	b.mu.Unlock()
}

// setUsage replaces the usage counters under the runtime mutex. Tests only.
func (b *Broker) setUsage(u *Usage) {
	b.mu.Lock()
	b.rt.usage = u
	b.mu.Unlock()
}

// snapshot returns the request-path state as one consistent copy. The
// caller uses it for the whole request, so a concurrent unseal or reload
// cannot change what a decision sees halfway through.
func (b *Broker) snapshot() runtime {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rt
}

// SealedMessage is the one 423 body a sealed broker returns, and the error
// text a reload answers on a sealed broker. It is a contract string: the
// control CLI, the README and the tests match on it.
const SealedMessage = "broker sealed: run keybroker unlock"

// runtime is the request-path state that unseal and reload replace as one
// unit (KB-012). A request takes one snapshot at the top of ServeHTTP and
// uses it for its whole life, so a reload landing mid-request cannot mix
// old and new config inside one decision: requests in flight finish on the
// state they started with, and new requests see the new one.
type runtime struct {
	cfg     *config.Config
	secrets map[string]string
	audit   *audit.Log
	usage   *Usage
	lock    *Lock // panic button; nil skips the check (tests only; cmdRun always sets one)
	sealed  bool  // started with `run --sealed` and not yet unsealed (KB-012)
}

// Broker implements http.Handler. Everything a request decision reads lives
// in rt under mu; the remaining fields are fixed at construction.
type Broker struct {
	mu        sync.Mutex
	rt        runtime
	transport http.RoundTripper
	allowHost map[string]bool
	now       func() time.Time

	stderr   io.Writer // where the one-time audit failure line goes; defaults to os.Stderr
	failOnce sync.Once // prints the audit failure line only on the first failure

	// spendWarned records which (service, day) pairs already printed the
	// "could not read the cost" line, so a blocked service prints it once
	// per day (KB-010). spendWarnMu guards it.
	spendWarned map[string]bool
	spendWarnMu sync.Mutex
}

// New builds a broker. transport may be nil to use a hardened default.
func New(cfg *config.Config, secrets map[string]string, log *audit.Log, usage *Usage, transport http.RoundTripper) *Broker {
	if transport == nil {
		transport = DefaultTransport()
	}
	_, port, _ := net.SplitHostPort(cfg.Listen) // cfg.Listen passed config.Validate, which requires host:port
	return &Broker{
		rt: runtime{
			cfg:     cfg,
			secrets: secrets,
			audit:   log,
			usage:   usage,
		},
		transport: transport,
		// Only exact loopback Host headers are accepted. This blocks DNS
		// rebinding, where a malicious web page points its own domain at 127.0.0.1.
		allowHost:   map[string]bool{cfg.Listen: true, "localhost:" + port: true},
		spendWarned: map[string]bool{},
		now:         time.Now,
		stderr:      os.Stderr,
	}
}

// SetLock attaches the panic-button lock check (KB-009). Threat: a hijacked
// agent or leaked token must stop working the moment the owner runs
// `keybroker lock`, without a broker restart. Production always calls this;
// a nil lock skips the check so existing unit tests keep compiling.
func (b *Broker) SetLock(l *Lock) { b.setLock(l) }

// NewSealed builds a broker that starts sealed (KB-012): the listener is
// open, but no vault, audit log or usage is loaded, and every request is
// refused with 423 until Unseal swaps a validated runtime in. Threat: a
// broker started at login by launchd has no terminal to ask for the
// passphrase; it must deny everything until the owner proves they know it
// over the control socket.
func NewSealed(cfg *config.Config, transport http.RoundTripper) *Broker {
	if transport == nil {
		transport = DefaultTransport()
	}
	_, port, _ := net.SplitHostPort(cfg.Listen)
	return &Broker{
		rt:        runtime{cfg: cfg, sealed: true},
		transport: transport,
		// Same loopback-only Host allow list as New.
		allowHost:   map[string]bool{cfg.Listen: true, "localhost:" + port: true},
		spendWarned: map[string]bool{},
		now:         time.Now,
		stderr:      os.Stderr,
	}
}

// Unseal swaps a fully validated runtime in and clears the sealed state
// (KB-012). The caller must have run every startup check before calling:
// the sealed state stays until then, and a failed unseal changes nothing.
// The swap is one assignment under the mutex, so no request ever sees half
// of the new state.
func (b *Broker) Unseal(cfg *config.Config, secrets map[string]string, log *audit.Log, u *Usage, l *Lock) {
	b.mu.Lock()
	b.rt = runtime{cfg: cfg, secrets: secrets, audit: log, usage: u, lock: l}
	b.mu.Unlock()
}

// ReloadRuntime atomically replaces the config and secrets, carrying the
// audit log, usage counters and panic-button lock over unchanged (KB-012).
// A failed reload never calls this, so the old state keeps serving. Threat:
// config.json can be edited by anything with write access to the home
// directory; only a reload that opens the vault with the right passphrase
// puts the edited config into service.
func (b *Broker) ReloadRuntime(cfg *config.Config, secrets map[string]string) {
	b.mu.Lock()
	b.rt.cfg = cfg
	b.rt.secrets = secrets
	b.mu.Unlock()
}

// Sealed reports whether the broker is still sealed. The control CLI and
// tests use it; ServeHTTP reads the flag from its own snapshot.
func (b *Broker) Sealed() bool { return b.snapshot().sealed }

// Status reports the broker state for the control socket's status op,
// which needs no passphrase and returns one word: "sealed", "running" or
// "locked". The locked check only looks at whether the KB-009 lock file
// exists: status is a pure read and must not trip the in-memory latch or
// print anything.
func (b *Broker) Status(lockPath string) string {
	snap := b.snapshot()
	if snap.sealed {
		return "sealed"
	}
	if _, err := os.Stat(lockPath); err == nil {
		return "locked"
	}
	return "running"
}

// AuditNow returns the current audit log so a reload can carry it over.
func (b *Broker) AuditNow() *audit.Log { return b.snapshot().audit }

// ListenAddr returns the listen address of the current config. The reload
// op compares it against the new config's address: the HTTP listener is
// already bound, so it cannot move without a restart.
func (b *Broker) ListenAddr() string { return b.snapshot().cfg.Listen }

// ConfigNow returns the current config so the control handler can compare
// fields a reload must not change (listen address, timezone).
func (b *Broker) ConfigNow() *config.Config { return b.snapshot().cfg }

// SecretsNow returns the current secrets map so tests can assert what a
// reload or unseal put into service.
func (b *Broker) SecretsNow() map[string]string { return b.snapshot().secrets }

// UsageNow returns the current usage counters so a reload can carry them
// over, and so tests can read a counter after a request.
func (b *Broker) UsageNow() *Usage { return b.snapshot().usage }

// LockNow returns the current panic-button lock, or nil.
func (b *Broker) LockNow() *Lock { return b.snapshot().lock }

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
	st := b.snapshot()

	// Sealed check first, before the decoy scan (KB-012). A sealed broker
	// holds no vault and no audit key, so it writes no audit entry at all:
	// the refusal leaves no trace in the log until the owner unlocks.
	// Threat: a broker started at login must deny everything until the
	// passphrase arrives over the control socket.
	if st.sealed {
		writeError(w, http.StatusLocked, SealedMessage)
		return
	}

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
	if st.audit == nil || st.audit.Err() != nil {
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
			if err := st.log(b, entry); err != nil {
				b.noteAuditFailure(err)
			}
			b.alertDecoy(r.Method, decoyHit.Label, serviceFromPath(r))
			writeError(w, status, reason)
			return
		}
		entry.Decision, entry.Reason, entry.Status = "deny", auditReason, status
		if err := st.log(b, entry); err != nil {
			b.noteAuditFailure(err)
		}
		writeError(w, status, reason)
	}

	if st.lock != nil && st.lock.Locked() {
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
	svc, exists := st.cfg.Services[name]
	secret := st.secrets[name]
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
	// Spend caps (KB-010) are opt-in: a request whose service and agent
	// both lack a spend cap skips every check below and behaves exactly as
	// it did before. A spend-capped request gets the priceability checks
	// before the caps, so an unpriceable request is denied without even
	// consuming a request slot. The spend cap check runs under the usage
	// mutex in the same step as the request cap, keeping the order:
	// audit -> lock -> host -> ... -> token -> decoy -> request cap and
	// spend cap -> forward.
	var spendCap priceCap
	if svc.DailySpendCapUSD != "" || agentSpendCap(svc, agent) != "" {
		serviceCapMicro, agentCapMicro, err := spendCaps(svc, agent)
		if err != nil {
			// Config passed Validate, so an unparseable cap here means the
			// config changed shape under a running broker. Fail closed.
			deny(http.StatusInternalServerError, "could not evaluate spend caps")
			return
		}
		var priced *pricedModel
		var denyStatus int
		var denyMsg string
		priced, denyStatus, denyMsg, spendCap.raw = b.checkSpendCappedRequest(svc, r, rest)
		if denyStatus != 0 {
			deny(denyStatus, denyMsg)
			return
		}
		refusal, err := st.usage.CheckSpend(name, serviceCapMicro, usageAgent, agentCapMicro, b.now())
		if err != nil {
			deny(http.StatusInternalServerError, "could not record usage")
			return
		}
		switch refusal {
		case SpendRefusedService:
			deny(http.StatusTooManyRequests, "daily spend cap reached for this service")
			return
		case SpendRefusedAgent:
			deny(http.StatusTooManyRequests, "daily spend cap reached for this agent")
			return
		}
		spendCap = priceCap{priced: priced}
	}
	refusal, err := st.usage.TakeBoth(name, svc.DailyRequestCap, usageAgent, agentCap, b.now())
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
	if spendCap.priced != nil {
		// A spend-capped POST: the body was read and parsed above to find
		// the model; forward the same bytes unchanged.
		body = bytes.NewReader(spendCap.raw)
	} else if r.ContentLength != 0 { // known length or chunked (-1)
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
	if err := st.log(b, entry); err != nil {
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
		if lerr := st.log(b, upstream); lerr != nil {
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
	// Feed the RAW upstream body to the usage accumulator (KB-010) while
	// it streams to the client through the redactor: the client gets the
	// bytes as they arrive, and the accumulator never sees a redacted byte.
	var acc *usageAccumulator
	if spendCap.priced != nil {
		acc = newUsageAccumulator(resp.Header.Get("Content-Type"), svc.CostFormat)
	}
	var bodyReader io.Reader = resp.Body
	if acc != nil {
		bodyReader = io.TeeReader(resp.Body, acc)
	}
	red := newRedactor(w, secret, flush)
	_, copyErr := io.Copy(red, bodyReader)
	if cerr := red.Close(); cerr != nil && copyErr == nil {
		copyErr = cerr
	}

	entry.Decision = "upstream"
	entry.Status = resp.StatusCode
	if copyErr != nil {
		entry.Reason = "response stream interrupted"
	}
	if spendCap.priced != nil {
		b.chargeResponse(name, usageAgent, spendCap.priced, acc, resp.StatusCode, copyErr == nil, &entry)
	}
	// Post-response write: a failure here cannot change what the client
	// already received, it only trips the stop for later requests.
	if lerr := st.log(b, entry); lerr != nil {
		b.noteAuditFailure(lerr)
	}
}

// priceCap carries everything the response-time charge needs for one
// spend-capped request: the resolved price of the request's model and the
// raw request body to forward unchanged. A nil priced means the request
// was not spend-capped (or was a GET, which costs 0 and needs no price).
type priceCap struct {
	priced *pricedModel
	raw    []byte
}

// pricedModel is a config.Price with both amounts already parsed into
// micro-dollars per million tokens.
type pricedModel struct {
	inputMicro  int64
	outputMicro int64
}

// agentSpendCap returns the matched agent's spend cap string, or "" for
// the default token or an agent without one.
func agentSpendCap(svc *config.Service, agent string) string {
	if agent == "" || agent == config.AgentNameDefault {
		return ""
	}
	for _, a := range svc.Agents {
		if a.Name == agent {
			return a.DailySpendCapUSD
		}
	}
	return ""
}

// spendCaps parses the service and agent spend caps into micro-dollars.
// A cap of "" is 0 (no cap). The config passed Validate, so a parse error
// here means the running config changed shape; the caller fails closed.
func spendCaps(svc *config.Service, agent string) (serviceMicro, agentMicro int64, err error) {
	if svc.DailySpendCapUSD != "" {
		if serviceMicro, err = config.ParseDecimalMicroUSD(svc.DailySpendCapUSD); err != nil {
			return 0, 0, err
		}
	}
	if cap := agentSpendCap(svc, agent); cap != "" {
		if agentMicro, err = config.ParseDecimalMicroUSD(cap); err != nil {
			return 0, 0, err
		}
	}
	return serviceMicro, agentMicro, nil
}

// checkSpendCappedRequest runs the pre-forward checks for a spend-capped
// request (KB-010) and returns the resolved price of the request's model
// plus the raw body to forward unchanged, or a deny status and message.
// Every denial happens before any upstream contact, and is audited through
// the caller's deny path.
//
//   - A GET is allowed and costs 0: it carries no priced request body, so
//     it never counts against a spend cap.
//   - Any other method must hit an endpoint the broker knows how to price
//     for the service's cost format. Threat: a request to an endpoint the
//     broker cannot read usage from would spend money with no cap counting
//     it, so it is denied instead.
//   - The request body must parse as JSON and name a "model" that has a
//     price entry (exact key, or "*"). Threat: an unpriced model would
//     bill nothing against the cap.
//   - An OpenAI streaming request must set stream_options.include_usage,
//     or the response carries no usage at all. The body is never rewritten.
func (b *Broker) checkSpendCappedRequest(svc *config.Service, r *http.Request, rest string) (priced *pricedModel, denyStatus int, denyMsg string, raw []byte) {
	if r.Method == http.MethodGet {
		return nil, 0, "", nil
	}
	if !priceablePath(svc.CostFormat, r.Method, rest) {
		return nil, http.StatusForbidden, "spend cap set: keybroker cannot price this endpoint", nil
	}
	// Read the whole body (the same 32 MiB limit as the forwarding path)
	// so the same bytes can be parsed for the model and forwarded unchanged.
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if err != nil || len(raw) > maxRequestBody {
		// Over the body limit or a broken client body: the model cannot be
		// read, so the request cannot be priced.
		return nil, http.StatusForbidden, "spend cap set: model has no price in config", nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, http.StatusForbidden, "spend cap set: model has no price in config", nil
	}
	modelRaw, ok := m["model"]
	if !ok {
		return nil, http.StatusForbidden, "spend cap set: model has no price in config", nil
	}
	var model string
	if json.Unmarshal(modelRaw, &model) != nil || model == "" {
		return nil, http.StatusForbidden, "spend cap set: model has no price in config", nil
	}
	if svc.CostFormat == config.CostFormatOpenAI && isStreamingRequest(m) && !streamUsageRequested(m) {
		return nil, http.StatusBadRequest, "spend cap set: streaming requests must set stream_options.include_usage", nil
	}
	price, ok := svc.Prices[model]
	if !ok {
		price, ok = svc.Prices["*"]
	}
	if !ok {
		return nil, http.StatusForbidden, "spend cap set: model has no price in config", nil
	}
	inMicro, err := config.ParseDecimalMicroUSD(price.InputPerMTok)
	if err != nil {
		return nil, http.StatusInternalServerError, "could not evaluate spend caps", nil
	}
	outMicro, err := config.ParseDecimalMicroUSD(price.OutputPerMTok)
	if err != nil {
		return nil, http.StatusInternalServerError, "could not evaluate spend caps", nil
	}
	return &pricedModel{inputMicro: inMicro, outputMicro: outMicro}, 0, "", raw
}

// priceablePath reports whether the broker can read usage from this
// method and path under the service's cost format: OpenAI prices
// POST /v1/chat/completions, /v1/completions and /v1/embeddings; Anthropic
// prices POST /v1/messages.
func priceablePath(costFormat, method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	switch costFormat {
	case config.CostFormatOpenAI:
		return path == "/v1/chat/completions" || path == "/v1/completions" || path == "/v1/embeddings"
	case config.CostFormatAnthropic:
		return path == "/v1/messages"
	}
	return false
}

// isStreamingRequest reports whether the request body sets "stream": true.
func isStreamingRequest(m map[string]json.RawMessage) bool {
	raw, ok := m["stream"]
	if !ok {
		return false
	}
	var v bool
	return json.Unmarshal(raw, &v) == nil && v
}

// streamUsageRequested reports whether the body sets
// "stream_options": {"include_usage": true}, the only way an OpenAI
// streaming response carries token usage.
func streamUsageRequested(m map[string]json.RawMessage) bool {
	raw, ok := m["stream_options"]
	if !ok {
		return false
	}
	var so struct {
		IncludeUsage bool `json:"include_usage"`
	}
	if json.Unmarshal(raw, &so) != nil {
		return false
	}
	return so.IncludeUsage
}

// chargeResponse prices one spend-capped response and charges it (KB-010).
//
//   - 2xx with unknown usage (missing, oversized, unparseable, stream cut):
//     fail closed. The service's spend is marked full for the rest of the
//     local day, the audit entry carries reason "cost unknown", and one
//     stderr line per service per day tells the user what happened.
//   - 2xx with readable usage: charge the cost to the service and the
//     agent (if any) and record cost_micro_usd on the audit entry.
//   - non-2xx: charge whatever usage is present, else 0. A rejected
//     request that still reported tokens is charged for them; an unknown
//     usage on a rejection charges nothing and blocks nothing.
//
// A usage-file write failure prints to stderr and changes nothing else:
// the response was already delivered, and the next request's cap check
// fails closed on the same file anyway.
func (b *Broker) chargeResponse(service, agent string, priced *pricedModel, acc *usageAccumulator, status int, copyOK bool, entry *audit.Entry) {
	usage, known := tokenUsage{}, false
	if acc != nil {
		usage, known = acc.finish()
	}
	if !copyOK {
		known = false // a stream cut mid-response never carried its last usage
	}
	cost, costKnown := int64(0), known // unknown usage means unknown cost
	if known {
		cost, costKnown = costMicroUSD(usage, priced.inputMicro, priced.outputMicro)
	}
	twoXx := status >= 200 && status < 300
	usageTracker := b.UsageNow()
	switch {
	case twoXx && !costKnown:
		if err := usageTracker.MarkSpendBlocked(service, b.now()); err != nil {
			fmt.Fprintf(b.stderr, "keybroker: could not persist the spend block for service %q: %v. Requests to this service are refused until the usage file is writable again.\n", service, err)
		}
		entry.Reason = "cost unknown"
		b.warnCostUnknown(service)
	case costKnown && cost > 0:
		if err := usageTracker.ChargeSpend(service, agent, cost, b.now()); err != nil {
			fmt.Fprintf(b.stderr, "keybroker: could not persist today's spend for service %q: %v. Later requests are refused until the usage file is writable again; check its permissions.\n", service, err)
		}
		entry.CostMicroUSD = cost
	}
}

// warnCostUnknown prints the "could not read the cost" line once per
// service per local day. The day key comes from the Usage's configured
// zone, the same one the caps reset in, so the line cannot print twice on
// one cap day or vanish across a zone boundary. Threat: a blocked service
// must be visible, but a runaway agent hammering it must not flood the
// terminal.
func (b *Broker) warnCostUnknown(service string) {
	key := service + "|" + b.UsageNow().DayKey(b.now())
	b.spendWarnMu.Lock()
	defer b.spendWarnMu.Unlock()
	if b.spendWarned[key] {
		return
	}
	b.spendWarned[key] = true
	fmt.Fprintf(b.stderr, "keybroker: could not read the cost of a response for service %q; its spend counts as full until midnight local. Run keybroker verify-audit --show to see what ran.\n", service)
}

// log appends one entry to the audit log and returns the write error, or
// nil. ServeHTTP refuses every request before this point when the audit log
// is nil or has failed, so a nil log here is unreachable; the error keeps
// that call fail closed instead of panicking.
func (st runtime) log(b *Broker, e audit.Entry) error {
	if st.audit == nil {
		return fmt.Errorf("audit log unavailable: no audit log configured")
	}
	if err := st.audit.Append(e); err != nil {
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
	st := b.snapshot()
	if len(st.cfg.Decoys) == 0 {
		return nil
	}
	headers := []string{"Authorization", "X-Api-Key"}
	for _, s := range st.cfg.Services {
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
			if m := MatchDecoy(v, st.cfg.Decoys); m != nil {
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
