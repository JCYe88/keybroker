package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReopenContinuesChainAndRefusesTamperedLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	key := []byte(strings.Repeat("k", 32))
	l, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	l.Append(Entry{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow", Status: 200})
	l.Close()

	l, err = Open(path, key) // reopening must continue the same chain
	if err != nil {
		t.Fatal(err)
	}
	l.Append(Entry{Service: "openai", Method: "DELETE", Path: "/v1/x", Decision: "deny"})
	l.Close()
	if n, err := Verify(path, key); err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}

	// A different key (attacker without the vault) cannot produce a valid log.
	if _, err := Verify(path, []byte(strings.Repeat("x", 32))); err == nil {
		t.Fatal("wrong key should fail")
	}

	raw, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(raw), "DELETE", "GET", 1)), 0o600)
	if _, err := Open(path, key); err == nil {
		t.Fatal("broker must refuse to start on a tampered log")
	}
}

func TestWalkVisitsVerifiedEntriesInOrder(t *testing.T) {
	path := newTestLog(t, []Entry{
		{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow", Status: 200},
		{Service: "openai", Method: "POST", Path: "/v1/chat/completions", Decision: "allow", Status: 401},
		{Service: "github", Method: "DELETE", Path: "/repos/x/y", Decision: "deny", Reason: "blocked by policy", Status: 403},
	})
	key := testKey()

	var got []Entry
	n, err := Walk(path, key, func(e Entry) error {
		got = append(got, e)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("Walk verified %d entries, want 3", n)
	}
	if len(got) != 3 {
		t.Fatalf("Walk called fn %d times, want 3", len(got))
	}
	want := []Entry{
		{Seq: 1, Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow", Status: 200, Prev: "genesis"},
		{Seq: 2, Service: "openai", Method: "POST", Path: "/v1/chat/completions", Decision: "allow", Status: 401},
		{Seq: 3, Service: "github", Method: "DELETE", Path: "/repos/x/y", Decision: "deny", Reason: "blocked by policy", Status: 403},
	}
	for i, e := range got {
		if e.Seq != want[i].Seq || e.Service != want[i].Service || e.Method != want[i].Method ||
			e.Path != want[i].Path || e.Decision != want[i].Decision || e.Reason != want[i].Reason ||
			e.Status != want[i].Status || e.Time == "" || e.MAC == "" {
			t.Errorf("entry %d = %+v, want %+v", i+1, e, want[i])
		}
	}
	for i := 1; i < len(got); i++ {
		if got[i].Prev != got[i-1].MAC {
			t.Errorf("entry %d prev does not chain to the previous MAC", i+1)
		}
	}
}

func TestWalkStopsBeforeTamperedEntry(t *testing.T) {
	path := newTestLog(t, []Entry{
		{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow", Status: 200},
		{Service: "openai", Method: "POST", Path: "/v1/chat/completions", Decision: "allow", Status: 401},
		{Service: "github", Method: "GET", Path: "/rate_limit", Decision: "allow", Status: 200},
	})
	key := testKey()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	lines[1] = strings.Replace(lines[1], "POST", "GET", 1) // edited on disk
	os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)

	var calls int
	n, err := Walk(path, key, func(e Entry) error {
		calls++
		return nil
	})
	if err == nil {
		t.Fatal("Walk must fail on a tampered line")
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Errorf("error %q must name line 2", err)
	}
	if calls != 1 {
		t.Errorf("fn ran for %d entries, want only entry 1", calls)
	}
	if n != 1 {
		t.Errorf("Walk verified %d entries, want 1", n)
	}
}

func TestWalkWrongKeyCallsNothing(t *testing.T) {
	path := newTestLog(t, []Entry{
		{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow", Status: 200},
	})
	calls := 0
	n, err := Walk(path, []byte(strings.Repeat("x", 32)), func(e Entry) error {
		calls++
		return nil
	})
	if err == nil {
		t.Fatal("wrong key must fail verification")
	}
	if calls != 0 {
		t.Errorf("fn ran %d times with the wrong key, want 0", calls)
	}
	if n != 0 {
		t.Errorf("Walk verified %d entries with the wrong key, want 0", n)
	}
}

func TestWalkStopsOnCallbackError(t *testing.T) {
	path := newTestLog(t, []Entry{
		{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow", Status: 200},
		{Service: "openai", Method: "POST", Path: "/v1/chat/completions", Decision: "allow", Status: 200},
		{Service: "github", Method: "GET", Path: "/rate_limit", Decision: "allow", Status: 200},
	})
	boom := errors.New("boom")
	var seen []int64
	n, err := Walk(path, testKey(), func(e Entry) error {
		seen = append(seen, e.Seq)
		if e.Seq == 2 {
			return boom
		}
		return nil
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Walk returned %v, want the fn error", err)
	}
	if len(seen) != 2 || seen[0] != 1 || seen[1] != 2 {
		t.Errorf("fn saw seq %v, want [1 2] (must stop before entry 3)", seen)
	}
	if n != 2 {
		t.Errorf("Walk verified %d entries, want 2 (entry 2 passed the checks)", n)
	}
}

func TestWalkMissingFile(t *testing.T) {
	_, err := Walk(filepath.Join(t.TempDir(), "nope.log"), testKey(), func(e Entry) error { return nil })
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Walk error %v, want os.ErrNotExist", err)
	}
}

// TestEntryJSONFieldsUnchanged pins the audit JSON contract: exact field
// names and order. Old logs must keep verifying and other tools must keep
// parsing them, so renaming or reordering a field needs a migration plan
// (AGENTS.md rule 10).
func TestEntryJSONFieldsUnchanged(t *testing.T) {
	e := Entry{
		Seq: 7, Time: "2026-01-02T03:04:05.000000000Z", Service: "openai", Method: "GET",
		Path: "/v1/models", Decision: "deny", Reason: "blocked by policy", Status: 403,
		Prev: "aabb", MAC: "ccdd",
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"seq", "time", "service", "method", "path", "decision", "reason", "status", "prev", "mac"}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not a JSON object: %v %v", tok, err)
	}
	var gotKeys []string
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		gotKeys = append(gotKeys, key.(string))
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
	}
	if fmt.Sprint(gotKeys) != fmt.Sprint(want) {
		t.Errorf("JSON key order = %v, want %v", gotKeys, want)
	}
}

// TestVerifiesLogWrittenBeforeKB005 proves the KB-005 changes keep old logs
// verifiable: this fixture was written by the pre-chunk audit code.
func TestVerifiesLogWrittenBeforeKB005(t *testing.T) {
	path := filepath.Join("testdata", "pre-kb005.log")
	key := testKey()
	n, err := Verify(path, key)
	if err != nil || n != 3 {
		t.Fatalf("Verify: n=%d err=%v", n, err)
	}
	wn := 0
	n, err = Walk(path, key, func(e Entry) error {
		wn++
		return nil
	})
	if err != nil || n != 3 || wn != 3 {
		t.Fatalf("Walk: n=%d calls=%d err=%v", n, wn, err)
	}
}

// TestAppendFailureIsSticky is the fail-closed contract for the broker: the
// first Append failure is kept, every later Append fails with an error that
// wraps it, and nothing more is written to the file. It defends against a
// full disk or an unrewritable log letting requests through unlogged.
func TestAppendFailureIsSticky(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	if l.Err() != nil {
		t.Fatalf("fresh log reports Err() = %v, want nil", l.Err())
	}
	if err := l.Append(Entry{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow"}); err != nil {
		t.Fatal(err)
	}
	if l.Err() != nil {
		t.Fatalf("healthy log reports Err() = %v, want nil", l.Err())
	}
	// Close the file to force a write failure.
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	first := l.Append(Entry{Service: "openai", Method: "GET", Path: "/v1/x", Decision: "allow"})
	if first == nil {
		t.Fatal("Append on a closed log must fail")
	}
	if l.Err() == nil {
		t.Fatal("Err() must be non-nil after a failed Append")
	}
	second := l.Append(Entry{Service: "openai", Method: "GET", Path: "/v1/y", Decision: "allow"})
	if second == nil {
		t.Fatal("Append after a failure must fail")
	}
	if !errors.Is(second, first) {
		t.Errorf("second error %v does not wrap the first %v", second, first)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(strings.TrimRight(string(raw), "\n"), "\n") + 1; lines != 1 {
		t.Errorf("file holds %d lines, want 1 (failed appends must write nothing)", lines)
	}
}

// TestAppendFailureKeepsChainState proves a failed Append leaves Seq and the
// chain state untouched: the file still verifies with exactly the entries
// written before the failure, so restarting on a recovered disk continues
// the chain instead of corrupting it.
func TestAppendFailureKeepsChainState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	good := []Entry{
		{Service: "openai", Method: "GET", Path: "/v1/models", Decision: "allow"},
		{Service: "openai", Method: "POST", Path: "/v1/chat/completions", Decision: "allow"},
	}
	for _, e := range good {
		if err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Append(Entry{Service: "openai", Method: "GET", Path: "/v1/boom", Decision: "allow"}); err == nil {
		t.Fatal("Append on a closed log must fail")
	}
	n, err := Verify(path, testKey())
	if err != nil || n != 2 {
		t.Fatalf("Verify: n=%d err=%v, want 2 entries with a nil error", n, err)
	}
}

func testKey() []byte { return []byte(strings.Repeat("k", 32)) }

func newTestLog(t *testing.T, entries []Entry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path, testKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := l.Append(e); err != nil {
			l.Close()
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestEntryAgentFieldPlacement pins the KB-008 field contract: with Agent
// set, the JSON keys are seq, time, service, agent, method, path, decision,
// reason, status, prev, mac in that order; with Agent empty, the "agent"
// key is absent entirely (omitempty), so pre-KB-008 entries keep their
// exact shape.
func TestEntryAgentFieldPlacement(t *testing.T) {
	withAgent := Entry{
		Seq: 1, Time: "2026-01-02T03:04:05Z", Service: "openai", Agent: "pi",
		Method: "GET", Path: "/v1/models", Decision: "deny", Reason: "blocked", Status: 403,
		Prev: "aabb", MAC: "ccdd",
	}
	raw, err := json.Marshal(withAgent)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"seq", "time", "service", "agent", "method", "path", "decision", "reason", "status", "prev", "mac"}
	if got := jsonKeyOrder(t, raw); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("JSON key order = %v, want %v", got, want)
	}

	withoutAgent := withAgent
	withoutAgent.Agent = ""
	raw, err = json.Marshal(withoutAgent)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"seq", "time", "service", "method", "path", "decision", "reason", "status", "prev", "mac"}
	if got := jsonKeyOrder(t, raw); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("empty-agent JSON key order = %v, want %v (no agent key)", got, want)
	}
	if strings.Contains(string(raw), `"agent"`) {
		t.Errorf("empty agent must omit the key: %s", raw)
	}
}

// jsonKeyOrder returns the JSON object's key names in document order.
func jsonKeyOrder(t *testing.T, raw []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not a JSON object: %v %v", tok, err)
	}
	var keys []string
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key.(string))
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}
