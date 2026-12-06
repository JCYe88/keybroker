package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"keybroker/internal/config"
	"keybroker/internal/vault"
)

// TestAddRejectsFormatBeforeAnyPrompt proves a key typed into --format is
// refused before getPaths, loadAll or the hidden prompt run, so the command
// touches nothing under KEYBROKER_HOME. The key value is an obvious fake.
func TestAddRejectsFormatBeforeAnyPrompt(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYBROKER_HOME", dir)

	badFormat := "Bearer sk-EXAMPLE-0000000000000000000000"
	err := cmdAdd([]string{"custom", "--format", badFormat})
	if err == nil {
		t.Fatal("expected rejection, got nil")
	}
	want := config.CheckAuthFormat(badFormat).Error()
	if err.Error() != want {
		t.Errorf("expected the CheckAuthFormat error %q, got %q", want, err)
	}
	if strings.Contains(err.Error(), "not initialised yet") {
		t.Errorf("check ran after loadAll; got: %v", err)
	}
	if strings.Contains(err.Error(), "sk-EXAMPLE") {
		t.Errorf("error echoes the key: %v", err)
	}

	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatalf("read KEYBROKER_HOME: %v", rerr)
	}
	if len(entries) != 0 {
		t.Errorf("rejected add wrote %d entries under KEYBROKER_HOME", len(entries))
	}
}

// TestAddWithoutFormatStillReachesLoadAll checks the new check does not break
// the normal path: a preset with no --format runs on and fails on the missing
// vault, exactly as before.
func TestAddWithoutFormatStillReachesLoadAll(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYBROKER_HOME", dir)

	err := cmdAdd([]string{"openai"})
	if err == nil {
		t.Fatal("expected an error on an uninitialised home")
	}
	if !strings.Contains(err.Error(), "not initialised yet") {
		t.Errorf("expected the loadAll error, got: %v", err)
	}
}

// TestAddRejectsBadVerifyPathBeforeAnyPrompt proves a malformed --verify-path
// is refused before getPaths, loadAll or any prompt runs, so the command
// writes nothing under KEYBROKER_HOME.
func TestAddRejectsBadVerifyPathBeforeAnyPrompt(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYBROKER_HOME", dir)

	err := cmdAdd([]string{"openai", "--verify-path", "//evil.example/x"})
	if err == nil {
		t.Fatal("expected rejection, got nil")
	}
	want := config.CheckVerifyPath("//evil.example/x").Error()
	if err.Error() != want {
		t.Errorf("expected the CheckVerifyPath error %q, got %q", want, err)
	}
	if strings.Contains(err.Error(), "not initialised yet") {
		t.Errorf("check ran after loadAll; got: %v", err)
	}
	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatalf("read KEYBROKER_HOME: %v", rerr)
	}
	if len(entries) != 0 {
		t.Errorf("rejected add wrote %d entries under KEYBROKER_HOME", len(entries))
	}
}

// TestAddCustomServiceNeedsVerifyDecision proves a custom service with
// neither --verify-path nor --no-verify fails before any prompt and writes
// nothing, and that --no-verify lets the command reach loadAll.
func TestAddCustomServiceNeedsVerifyDecision(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYBROKER_HOME", dir)

	err := cmdAdd([]string{"custom", "--upstream", "https://api.example.com", "--header", "Authorization", "--format", "Bearer {secret}", "--allow", "GET:/v1/"})
	if err == nil {
		t.Fatal("expected rejection, got nil")
	}
	for _, want := range []string{"--verify-path", "--no-verify"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s: %q", want, err)
		}
	}
	if strings.Contains(err.Error(), "not initialised yet") {
		t.Errorf("check ran after loadAll; got: %v", err)
	}
	entries, rerr := os.ReadDir(dir)
	if rerr != nil {
		t.Fatalf("read KEYBROKER_HOME: %v", rerr)
	}
	if len(entries) != 0 {
		t.Errorf("rejected add wrote %d entries under KEYBROKER_HOME", len(entries))
	}

	withNoVerify := cmdAdd([]string{"custom", "--upstream", "https://api.example.com", "--header", "Authorization", "--format", "Bearer {secret}", "--allow", "GET:/v1/", "--no-verify"})
	if withNoVerify == nil || !strings.Contains(withNoVerify.Error(), "not initialised yet") {
		t.Errorf("expected the loadAll error with --no-verify, got: %v", withNoVerify)
	}
}

// testHome creates an initialised KEYBROKER_HOME in a temp dir with a vault
// created at the minimum iterations Unlock accepts, and returns the paths
// and the open vault.
func testHome(t *testing.T) (paths, *vault.Vault) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := paths{
		dir:    dir,
		config: filepath.Join(dir, "config.json"),
		vault:  filepath.Join(dir, "vault.json"),
		audit:  filepath.Join(dir, "audit.log"),
		usage:  filepath.Join(dir, "usage.json"),
	}
	v, err := vault.Create(p.vault, "test-passphrase-12", 100_000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	if err := config.New().Save(p.config); err != nil {
		t.Fatal(err)
	}
	return p, v
}

func testAddService(upstream string) config.Service {
	return config.Service{
		Name:       "fake",
		Upstream:   upstream,
		AuthHeader: "Authorization",
		AuthFormat: "Bearer {secret}",
		Allow:      []config.Rule{{Methods: []string{"GET"}, PathPrefix: "/v1/"}},
		VerifyPath: "/v1/models",
	}
}

const addTestKey = "sk-EXAMPLE-0000000000000000000000"

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestStoreServiceRejectedWritesNothing proves a 401 from the fake provider
// leaves the vault file and config.json byte-for-byte unchanged.
func TestStoreServiceRejectedWritesNothing(t *testing.T) {
	var count int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&count, 1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)

	p, v := testHome(t)
	before := mustReadFile(t, p.vault)
	cfgBefore := mustReadFile(t, p.config)

	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	_, err = storeService(cfg, v, testAddService(srv.URL), addTestKey, p, srv.Client().Transport, true)
	if err == nil {
		t.Fatal("expected rejection, got nil")
	}
	if !strings.Contains(err.Error(), "Nothing was saved") {
		t.Errorf("error does not say nothing was saved: %q", err)
	}
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Errorf("handler ran %d times, want 1", got)
	}
	if after := mustReadFile(t, p.vault); string(after) != string(before) {
		t.Error("vault.json changed after a rejected key")
	}
	if after := mustReadFile(t, p.config); string(after) != string(cfgBefore) {
		t.Error("config.json changed after a rejected key")
	}
}

// TestStoreServiceSuccessSaves proves a 200 from the fake provider saves the
// key to the vault and the service to the config.
func TestStoreServiceSuccessSaves(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	p, v := testHome(t)
	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storeService(cfg, v, testAddService(srv.URL), addTestKey, p, srv.Client().Transport, true); err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
	unlocked, err := vault.Unlock(p.vault, "test-passphrase-12")
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Close()
	if unlocked.Data.Secrets["fake"] != addTestKey {
		t.Error("the key was not saved to the vault")
	}
	reloaded, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := reloaded.Services["fake"]
	if !ok {
		t.Fatal("the service was not saved to the config")
	}
	if s.Upstream != srv.URL {
		t.Errorf("saved upstream = %q, want %q", s.Upstream, srv.URL)
	}
}

// failIfCalled is a RoundTripper that fails the test if it is ever called.
type failIfCalled struct{ t *testing.T }

func (f failIfCalled) RoundTrip(*http.Request) (*http.Response, error) {
	f.t.Error("RoundTrip was called with --no-verify")
	return nil, errors.New("must not be called")
}

// TestStoreServiceNoVerifySkipsRequest proves verify=false never touches the
// transport and still saves the key.
func TestStoreServiceNoVerifySkipsRequest(t *testing.T) {
	p, v := testHome(t)
	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storeService(cfg, v, testAddService("https://api.example.invalid"), addTestKey, p, failIfCalled{t}, false); err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
	unlocked, err := vault.Unlock(p.vault, "test-passphrase-12")
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Close()
	if unlocked.Data.Secrets["fake"] != addTestKey {
		t.Error("the key was not saved to the vault")
	}
}

// TestStoreServiceBadKeyNeverReachesTransport proves keys failing the length
// or phantom check are refused before the transport is touched.
func TestStoreServiceBadKeyNeverReachesTransport(t *testing.T) {
	p, v := testHome(t)
	cfg, err := config.Load(p.config)
	if err != nil {
		t.Fatal(err)
	}
	for name, secret := range map[string]string{
		"too short": "abc",
		"phantom":   "kb_EXAMPLE00000000000000000000",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := storeService(cfg, v, testAddService("https://api.example.invalid"), secret, p, failIfCalled{t}, true)
			if err == nil {
				t.Fatal("expected rejection, got nil")
			}
		})
	}
}
