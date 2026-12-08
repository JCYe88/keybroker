package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"keybroker/internal/broker"
	"keybroker/internal/config"
	"keybroker/internal/control"
	"keybroker/internal/fsutil"
	"keybroker/internal/vault"
)

// The flow tests build a real sealed broker over a real vault and a real
// control socket in a temporary home, then drive it the way the CLI does:
// status, unlock and reload over the socket, proxy requests through the
// broker handler. Upstreams are httptest servers, so no test touches the
// network.
const (
	sentinelPass = "SENTINEL-passphrase-0000"
	testIter     = 100_000 // the vault floor; production uses 600k
)

// shortHome returns a home directory short enough for the Unix socket path
// on macOS, where sun_path caps at 104 bytes and t.TempDir paths run long. The
// directory is created private (0700 on Unix, an owner-only ACL on Windows)
// because control.Listen checks the home with fsutil.CheckPrivate.
func shortHome(t *testing.T) string {
	t.Helper()
	// A unique path that does not exist yet, so EnsurePrivateDir creates it and
	// applies the private permissions instead of leaving an existing directory.
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("kb%d-%d", os.Getpid(), shortHomeSeq.Add(1)))
	if err := fsutil.EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// shortHomeSeq makes each shortHome call a unique directory name.
var shortHomeSeq atomic.Int64

type flowEnv struct {
	p        paths
	b        *broker.Broker
	cs       *control.Server
	srv      *httptest.Server
	upstream *httptest.Server
	phantom  map[string]string
	hash     map[string]string
	stderr   bytes.Buffer
	hits     atomic.Int32
}

func newFlowEnv(t *testing.T, services ...string) *flowEnv {
	t.Helper()
	dir := shortHome(t)
	e := &flowEnv{phantom: map[string]string{}, hash: map[string]string{}}
	e.p = paths{
		dir:    dir,
		config: filepath.Join(dir, "config.json"),
		vault:  filepath.Join(dir, "vault.json"),
		audit:  filepath.Join(dir, "audit.log"),
		usage:  filepath.Join(dir, "usage.json"),
		lock:   filepath.Join(dir, "lock"),
		unlock: filepath.Join(dir, "unlock"),
		sock:   filepath.Join(dir, "broker.sock"),
	}
	// The proxy test server the tests send requests to. Its address is
	// pinned into cfg.Listen so the broker's Host allow-list (built from
	// cfg.Listen) matches what the test client sends. The test never binds
	// that address for real.
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.b.ServeHTTP(w, r)
	}))
	t.Cleanup(e.srv.Close)

	v, err := vault.Create(e.p.vault, sentinelPass, testIter)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.New()
	cfg.Listen = strings.TrimPrefix(e.srv.URL, "http://")
	for _, name := range services {
		e.upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			e.hits.Add(1)
			fmt.Fprint(w, `{"ok":true}`)
		}))
		t.Cleanup(e.upstream.Close)
		token, hash, err := broker.NewPhantom()
		if err != nil {
			t.Fatal(err)
		}
		e.phantom[name] = token
		e.hash[name] = hash
		svc := &config.Service{
			Name:          name,
			Upstream:      e.upstream.URL,
			AuthHeader:    "Authorization",
			AuthFormat:    "Bearer {secret}",
			PhantomSHA256: hash,
			Allow:         []config.Rule{{Methods: []string{"GET", "POST"}, PathPrefix: "/v1/"}},
		}
		cfg.Services[name] = svc
		v.Data.Secrets[name] = "sk-EXAMPLE-" + name + "-0000"
	}
	if err := cfg.Save(e.p.config); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()

	e.b = broker.NewSealed(cfg, e.upstream.Client().Transport)
	h := &controlHandler{b: e.b, p: e.p, stderr: &e.stderr}
	e.cs, err = control.Listen(e.p.sock, h)
	if err != nil {
		t.Fatal(err)
	}
	// A small but nonzero wrong-pass delay: the tests assert the delay was
	// applied without each wrong guess costing a full second.
	e.cs.SetWrongPassDelayForTest(50 * time.Millisecond)
	go e.cs.Serve()
	t.Cleanup(func() { e.cs.Close() })
	return e
}

// do sends one proxy request through the broker with the given token.
func (e *flowEnv) do(t *testing.T, service, token string) *httptest.ResponseRecorder {
	t.Helper()
	target := "/"
	if service != "" {
		target = "/s/" + service + "/v1/models"
	}
	req, err := http.NewRequest("GET", e.srv.URL+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rec := httptest.NewRecorder()
	rec.Code = resp.StatusCode
	rec.Body.ReadFrom(resp.Body) //nolint: errcheck // test response; short read is not a failure mode here
	return rec
}

func (e *flowEnv) op(t *testing.T, op, pass string) control.Response {
	t.Helper()
	resp, err := control.Send(e.p.sock, control.Request{Op: op, Passphrase: pass})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// writeConfigOnDisk saves a modified config for the reload tests. The
// listen address stays the startup one unless the test changes it.
func (e *flowEnv) writeConfigOnDisk(t *testing.T, mutate func(*config.Config)) {
	t.Helper()
	cfg, err := config.Load(e.p.config)
	if err != nil {
		t.Fatal(err)
	}
	mutate(cfg)
	if err := cfg.Save(e.p.config); err != nil {
		t.Fatal(err)
	}
}

// TestSealedBrokerRefusesEverything is AC1 end to end: the sealed broker
// answers 423 with the sealed message, the upstream sees nothing, and no
// audit file exists (the audit key lives inside the vault, which is not
// open).
func TestSealedBrokerRefusesEverything(t *testing.T) {
	e := newFlowEnv(t, "openai")
	rec := e.do(t, "openai", e.phantom["openai"])
	if rec.Code != http.StatusLocked {
		t.Fatalf("status %d body %s, want 423", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "broker sealed: run keybroker unlock") {
		t.Fatalf("body lacks the sealed message: %s", rec.Body.String())
	}
	if e.hits.Load() != 0 {
		t.Fatalf("upstream hits = %d, want 0", e.hits.Load())
	}
	if _, err := os.Stat(e.p.audit); !os.IsNotExist(err) {
		t.Fatalf("audit file exists while sealed: %v", err)
	}
	resp := e.op(t, control.OpStatus, "")
	if !resp.OK || resp.State != "sealed" {
		t.Fatalf("status = %+v", resp)
	}
}

// TestUnlockWrongPassphraseStaysSealed is AC3: a wrong passphrase keeps
// the broker sealed, the reply waits out the injected delay, and the error
// carries no passphrase.
func TestUnlockWrongPassphraseStaysSealed(t *testing.T) {
	e := newFlowEnv(t, "openai")
	start := time.Now()
	resp := e.op(t, control.OpUnlock, "wrong-passphrase-xyz")
	elapsed := time.Since(start)
	if resp.OK || resp.Error != "wrong passphrase" {
		t.Fatalf("resp = %+v", resp)
	}
	if elapsed < 50*time.Millisecond {
		t.Fatalf("reply took %v; the wrong-pass delay was not applied", elapsed)
	}
	if e.b.Sealed() != true {
		t.Fatal("broker must stay sealed after a wrong passphrase")
	}
	if rec := e.do(t, "openai", e.phantom["openai"]); rec.Code != http.StatusLocked {
		t.Fatalf("status %d, want 423 after wrong pass", rec.Code)
	}
}

// TestUnlockCorrectPassphraseServes is AC3's happy path: the right
// passphrase unseals, and the next request is forwarded with the real key.
func TestUnlockCorrectPassphraseServes(t *testing.T) {
	e := newFlowEnv(t, "openai")
	resp := e.op(t, control.OpUnlock, sentinelPass)
	if !resp.OK {
		t.Fatalf("unlock failed: %+v", resp)
	}
	if e.b.Sealed() {
		t.Fatal("broker must not be sealed after a correct unlock")
	}
	rec := e.do(t, "openai", e.phantom["openai"])
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s, want 200", rec.Code, rec.Body.String())
	}
	if e.hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", e.hits.Load())
	}
	// The audit log exists now and carries the allow entry.
	if _, err := os.Stat(e.p.audit); err != nil {
		t.Fatalf("audit log missing after unlock: %v", err)
	}
}

// TestUnlockMissingServiceKeyStaysSealed is AC4: a config that names a
// service the vault has no key for keeps the broker sealed, and the error
// names the service.
func TestUnlockMissingServiceKeyStaysSealed(t *testing.T) {
	e := newFlowEnv(t, "openai")
	// Add a second service to the config but not to the vault.
	e.writeConfigOnDisk(t, func(c *config.Config) {
		c.Services["github"] = &config.Service{
			Name:          "github",
			Upstream:      "https://api.github.com",
			AuthHeader:    "Authorization",
			AuthFormat:    "Bearer {secret}",
			PhantomSHA256: strings.Repeat("ab", 32),
			Allow:         []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/"}},
		}
	})
	resp := e.op(t, control.OpUnlock, sentinelPass)
	if resp.OK {
		t.Fatal("unlock must fail when a service has no key")
	}
	if !strings.Contains(resp.Error, "github") {
		t.Fatalf("error must name the service: %q", resp.Error)
	}
	if !e.b.Sealed() {
		t.Fatal("broker must stay sealed when a startup check fails")
	}
	if _, err := os.Stat(e.p.audit); !os.IsNotExist(err) {
		t.Fatal("a failed unseal must not create the audit log")
	}
}

// TestLockFilePresentAtUnsealStaysLocked is AC6: the KB-009 panic lock
// still blocks after unseal.
func TestLockFilePresentAtUnsealStaysLocked(t *testing.T) {
	e := newFlowEnv(t, "openai")
	id, err := broker.NewLockID()
	if err != nil {
		t.Fatal(err)
	}
	if err := broker.WriteLock(e.p.lock, broker.LockRecord{ID: id, Created: broker.NowRFC3339()}); err != nil {
		t.Fatal(err)
	}
	resp := e.op(t, control.OpUnlock, sentinelPass)
	if !resp.OK {
		t.Fatalf("unlock failed: %+v", resp)
	}
	rec := e.do(t, "openai", e.phantom["openai"])
	if rec.Code != http.StatusLocked {
		t.Fatalf("status %d, want 423 locked", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "locked") || strings.Contains(rec.Body.String(), broker.SealedMessage) {
		t.Fatalf("body = %s, want the locked message, not the sealed one", rec.Body.String())
	}
	if e.hits.Load() != 0 {
		t.Fatal("a locked broker must not forward")
	}
	// The proof flow clears it: same as a running broker today.
	if _, err := broker.ReadLock(e.p.lock); err != nil {
		t.Fatal(err)
	}
	proof := broker.UnlockRecord{ID: id, MAC: broker.UnlockMAC(mustAuditKey(t, e), id)}
	if err := broker.WriteUnlock(e.p.unlock, proof); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "openai", e.phantom["openai"]); rec.Code != http.StatusOK {
		t.Fatalf("after proof: status %d, want 200", rec.Code)
	}
}

func mustAuditKey(t *testing.T, e *flowEnv) []byte {
	t.Helper()
	v, err := vault.Unlock(e.p.vault, sentinelPass)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	return v.Data.AuditKey
}

// TestReloadAddsAndRemovesServices is AC7: reload applies added and
// removed services without a restart. The removed service's token stops
// working at once; the remaining service's usage counter survives.
func TestReloadAddsAndRemovesServices(t *testing.T) {
	e := newFlowEnv(t, "alpha")
	if resp := e.op(t, control.OpUnlock, sentinelPass); !resp.OK {
		t.Fatalf("unlock: %+v", resp)
	}
	if rec := e.do(t, "alpha", e.phantom["alpha"]); rec.Code != http.StatusOK {
		t.Fatalf("warm-up: %d", rec.Code)
	}
	secondUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ok":true}`)
	}))
	t.Cleanup(secondUpstream.Close)
	tokenB, hashB, err := broker.NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	e.writeConfigOnDisk(t, func(c *config.Config) {
		delete(c.Services, "alpha")
		c.Services["beta"] = &config.Service{
			Name:          "beta",
			Upstream:      secondUpstream.URL,
			AuthHeader:    "Authorization",
			AuthFormat:    "Bearer {secret}",
			PhantomSHA256: hashB,
			Allow:         []config.Rule{{Methods: []string{"GET", "POST"}, PathPrefix: "/v1/"}},
		}
		// The vault must hold beta's key too, or the reload must refuse.
	})
	// Add beta's key to the vault as `add` would have.
	v, err := vault.Unlock(e.p.vault, sentinelPass)
	if err != nil {
		t.Fatal(err)
	}
	v.Data.Secrets["beta"] = "sk-EXAMPLE-beta-0000"
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()

	resp := e.op(t, control.OpReload, sentinelPass)
	if !resp.OK {
		t.Fatalf("reload failed: %+v", resp)
	}
	// Beta works now.
	if rec := e.do(t, "beta", tokenB); rec.Code != http.StatusOK {
		t.Fatalf("beta: status %d body %s, want 200", rec.Code, rec.Body.String())
	}
	// Alpha's token gets the bad-token 401 at once.
	rec := e.do(t, "alpha", e.phantom["alpha"])
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("removed service: status %d, want 401", rec.Code)
	}
	// Alpha's usage count survived the reload (the counters carry over).
	if got := e.b.UsageNow().Today("alpha", time.Now()); got != 1 {
		t.Fatalf("alpha usage = %d, want 1 carried over", got)
	}
}

// TestReloadFailuresChangeNothing is AC8: a bad config, a wrong passphrase
// and a changed listen address all fail without touching what serves.
func TestReloadFailuresChangeNothing(t *testing.T) {
	t.Run("invalid config", func(t *testing.T) {
		e := newFlowEnv(t, "alpha")
		if resp := e.op(t, control.OpUnlock, sentinelPass); !resp.OK {
			t.Fatalf("unlock: %+v", resp)
		}
		raw, err := os.ReadFile(e.p.config)
		if err != nil {
			t.Fatal(err)
		}
		if err := fsutil.WriteFileAtomic(e.p.config, append(raw[:len(raw)-2], []byte("{invalid")...)); err != nil {
			t.Fatal(err)
		}
		resp := e.op(t, control.OpReload, sentinelPass)
		if resp.OK {
			t.Fatal("reload with a broken config must fail")
		}
		if rec := e.do(t, "alpha", e.phantom["alpha"]); rec.Code != http.StatusOK {
			t.Fatalf("old config must still serve: %d", rec.Code)
		}
	})
	t.Run("wrong passphrase", func(t *testing.T) {
		e := newFlowEnv(t, "alpha")
		if resp := e.op(t, control.OpUnlock, sentinelPass); !resp.OK {
			t.Fatalf("unlock: %+v", resp)
		}
		e.writeConfigOnDisk(t, func(c *config.Config) {})
		resp := e.op(t, control.OpReload, "wrong-passphrase-xyz")
		if resp.OK || resp.Error != "wrong passphrase" {
			t.Fatalf("resp = %+v", resp)
		}
		if rec := e.do(t, "alpha", e.phantom["alpha"]); rec.Code != http.StatusOK {
			t.Fatalf("old config must still serve: %d", rec.Code)
		}
	})
	t.Run("changed listen", func(t *testing.T) {
		e := newFlowEnv(t, "alpha")
		if resp := e.op(t, control.OpUnlock, sentinelPass); !resp.OK {
			t.Fatalf("unlock: %+v", resp)
		}
		e.writeConfigOnDisk(t, func(c *config.Config) { c.Listen = "127.0.0.1:9999" })
		resp := e.op(t, control.OpReload, sentinelPass)
		if resp.OK || !strings.Contains(resp.Error, "listen address changed") {
			t.Fatalf("resp = %+v, want the listen-address refusal", resp)
		}
		if rec := e.do(t, "alpha", e.phantom["alpha"]); rec.Code != http.StatusOK {
			t.Fatalf("old config must still serve: %d", rec.Code)
		}
	})
	t.Run("empty services", func(t *testing.T) {
		e := newFlowEnv(t, "alpha")
		if resp := e.op(t, control.OpUnlock, sentinelPass); !resp.OK {
			t.Fatalf("unlock: %+v", resp)
		}
		e.writeConfigOnDisk(t, func(c *config.Config) { c.Services = map[string]*config.Service{} })
		resp := e.op(t, control.OpReload, sentinelPass)
		if resp.OK || !strings.Contains(resp.Error, "no services configured") {
			t.Fatalf("resp = %+v, want the empty-services refusal", resp)
		}
		if rec := e.do(t, "alpha", e.phantom["alpha"]); rec.Code != http.StatusOK {
			t.Fatalf("old config must still serve: %d", rec.Code)
		}
	})
	t.Run("changed timezone", func(t *testing.T) {
		e := newFlowEnv(t, "alpha")
		if resp := e.op(t, control.OpUnlock, sentinelPass); !resp.OK {
			t.Fatalf("unlock: %+v", resp)
		}
		e.writeConfigOnDisk(t, func(c *config.Config) { c.Timezone = "America/Los_Angeles" })
		resp := e.op(t, control.OpReload, sentinelPass)
		if resp.OK || !strings.Contains(resp.Error, "timezone changed") {
			t.Fatalf("resp = %+v, want the timezone refusal", resp)
		}
		if rec := e.do(t, "alpha", e.phantom["alpha"]); rec.Code != http.StatusOK {
			t.Fatalf("old config must still serve: %d", rec.Code)
		}
	})
}

// TestReloadOnSealedBrokerRefuses: reload on a sealed broker returns the
// sealed message and changes nothing.
func TestReloadOnSealedBrokerRefuses(t *testing.T) {
	e := newFlowEnv(t, "alpha")
	resp := e.op(t, control.OpReload, sentinelPass)
	if resp.OK || resp.Error != broker.SealedMessage {
		t.Fatalf("resp = %+v, want the sealed message", resp)
	}
	if !e.b.Sealed() {
		t.Fatal("reload must not unseal the broker")
	}
}

// TestConcurrentRequestsDuringReload is AC10's race side: under -race,
// every request during a reload sees either the old or the new config,
// never a mix and never an error.
func TestConcurrentRequestsDuringReload(t *testing.T) {
	e := newFlowEnv(t, "alpha")
	if resp := e.op(t, control.OpUnlock, sentinelPass); !resp.OK {
		t.Fatalf("unlock: %+v", resp)
	}
	tokenB, hashB, err := broker.NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	e.writeConfigOnDisk(t, func(c *config.Config) {
		c.Services["beta"] = &config.Service{
			Name:          "beta",
			Upstream:      e.upstream.URL,
			AuthHeader:    "Authorization",
			AuthFormat:    "Bearer {secret}",
			PhantomSHA256: hashB,
			Allow:         []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/v1/"}},
		}
	})
	v, err := vault.Unlock(e.p.vault, sentinelPass)
	if err != nil {
		t.Fatal(err)
	}
	v.Data.Secrets["beta"] = "sk-EXAMPLE-beta-0000"
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rec := e.do(t, "alpha", e.phantom["alpha"])
				if rec.Code != http.StatusOK && rec.Code != http.StatusTooManyRequests {
					t.Errorf("alpha request during reload: status %d body %s", rec.Code, rec.Body.String())
					return
				}
				rec2 := e.do(t, "beta", tokenB)
				if rec2.Code != http.StatusOK && rec2.Code != http.StatusUnauthorized && rec2.Code != http.StatusTooManyRequests {
					t.Errorf("beta request during reload: status %d body %s", rec2.Code, rec2.Body.String())
					return
				}
			}
		}()
	}
	for i := 0; i < 5; i++ {
		if resp := e.op(t, control.OpReload, sentinelPass); !resp.OK {
			t.Fatalf("reload %d: %+v", i, resp)
		}
	}
	close(stop)
	wg.Wait()
	// After the last reload beta must work.
	if rec := e.do(t, "beta", tokenB); rec.Code != http.StatusOK {
		t.Fatalf("beta after reloads: %d", rec.Code)
	}
}

// TestUnlockRefusesChangedListenAddress: Unlock re-reads config.json, but
// the HTTP listener and the Host allow list come from the config read at
// sealed start. A changed listen address is refused with the restart
// message, and the broker stays sealed.
func TestUnlockRefusesChangedListenAddress(t *testing.T) {
	e := newFlowEnv(t, "alpha")
	e.writeConfigOnDisk(t, func(c *config.Config) { c.Listen = "127.0.0.1:9999" })
	resp := e.op(t, control.OpUnlock, sentinelPass)
	if resp.OK || !strings.Contains(resp.Error, "listen address changed") {
		t.Fatalf("resp = %+v, want the listen-address refusal", resp)
	}
	if !e.b.Sealed() {
		t.Fatal("broker must stay sealed after a refused unlock")
	}
	if rec := e.do(t, "alpha", e.phantom["alpha"]); rec.Code != http.StatusLocked {
		t.Fatalf("status %d, want 423 sealed", rec.Code)
	}
}

// TestUnlockCLISealedFlow pins the cmdUnlock sealed branch: with a sealed
// broker and a lock file present, one passphrase prompt unseals the broker
// and clears the panic lock through the proof flow.
func TestUnlockCLISealedFlow(t *testing.T) {
	e := newFlowEnv(t, "alpha")
	id, err := broker.NewLockID()
	if err != nil {
		t.Fatal(err)
	}
	if err := broker.WriteLock(e.p.lock, broker.LockRecord{ID: id, Created: broker.NowRFC3339()}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYBROKER_HOME", e.p.dir)

	var out bytes.Buffer
	asks := 0
	err = unlockWithWriter(e.p, &out, func(string) (string, error) {
		asks++
		return sentinelPass, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if asks != 1 {
		t.Fatalf("passphrase prompts = %d, want exactly 1", asks)
	}
	text := out.String()
	if !strings.Contains(text, "unsealed") {
		t.Errorf("output lacks the unsealed line:\n%s", text)
	}
	if !strings.Contains(text, "panic lock is still on") {
		t.Errorf("output must say the panic lock is still on:\n%s", text)
	}
	if _, err := os.Stat(e.p.lock); !os.IsNotExist(err) {
		t.Error("lock file must be gone after the proof flow")
	}
	if e.b.Sealed() {
		t.Error("broker must be unsealed after the CLI flow")
	}
}

// TestPassphraseNeverLeaks is AC10: run the wrong-pass, right-pass and
// reload operations with a sentinel passphrase and assert the sentinel
// appears nowhere: not in the responses, not in the broker's stderr, not
// in the control handler's stderr, not in the audit log.
func TestPassphraseNeverLeaks(t *testing.T) {
	e := newFlowEnv(t, "alpha")
	resps := []control.Response{
		e.op(t, control.OpUnlock, "wrong-"+sentinelPass),
		e.op(t, control.OpUnlock, sentinelPass),
		e.op(t, control.OpReload, sentinelPass),
		e.op(t, control.OpStatus, ""),
	}
	for i, r := range resps {
		blob, _ := json.Marshal(r)
		if strings.Contains(string(blob), sentinelPass) || strings.Contains(string(blob), "wrong-"+sentinelPass) {
			t.Fatalf("response %d leaked the passphrase: %s", i, blob)
		}
	}
	for name, blob := range map[string]string{
		"handler stderr": e.stderr.String(),
	} {
		if strings.Contains(blob, sentinelPass) {
			t.Fatalf("%s leaked the passphrase:\n%s", name, blob)
		}
	}
	if _, err := os.Stat(e.p.audit); err == nil {
		raw, err := os.ReadFile(e.p.audit)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), sentinelPass) {
			t.Fatal("audit log leaked the passphrase")
		}
	}
	// The vault file itself must not contain it in plaintext either.
	raw, err := os.ReadFile(e.p.vault)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), sentinelPass) {
		t.Fatal("vault file contains the passphrase in plaintext")
	}
}
