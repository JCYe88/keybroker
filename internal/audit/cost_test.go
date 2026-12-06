package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVerifiesLogWrittenBeforeKB010 proves the KB-010 changes keep old logs
// verifiable: the pre-KB-005 fixture was written before the agent field and
// before cost_micro_usd existed, and both are omitted-empty, so the chain
// still verifies over it unchanged.
func TestVerifiesLogWrittenBeforeKB010(t *testing.T) {
	path := filepath.Join("testdata", "pre-kb005.log")
	key := testKey()
	n, err := Verify(path, key)
	if err != nil || n != 3 {
		t.Fatalf("Verify: n=%d err=%v", n, err)
	}
}

// TestCostMicroUSDEntriesVerifyAndOmitWhenEmpty pins the KB-010 audit
// contract: an entry carrying cost_micro_usd writes the key, verifies, and
// reads back the exact value; an entry without a cost omits the key
// entirely, so old and new logs mix in one file and both verify.
func TestCostMicroUSDEntriesVerifyAndOmitWhenEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	key := testKey()
	l, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	withCost := Entry{Service: "openai", Method: "POST", Path: "/v1/chat/completions",
		Decision: "upstream", Status: 200, CostMicroUSD: 2573}
	withoutCost := Entry{Service: "openai", Method: "GET", Path: "/v1/models",
		Decision: "upstream", Status: 200}
	if err := l.Append(withCost); err != nil {
		t.Fatal(err)
	}
	if err := l.Append(withoutCost); err != nil {
		t.Fatal(err)
	}
	if n, err := Verify(path, key); err != nil || n != 2 {
		t.Fatalf("Verify after new-style entries: n=%d err=%v", n, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if !strings.Contains(lines[0], `"cost_micro_usd":2573`) {
		t.Errorf("cost entry missing the cost key: %s", lines[0])
	}
	if strings.Contains(lines[1], "cost_micro_usd") {
		t.Errorf("cost-free entry carries a cost key: %s", lines[1])
	}
	var got []Entry
	if _, err := Walk(path, key, func(e Entry) error {
		got = append(got, e)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].CostMicroUSD != 2573 || got[1].CostMicroUSD != 0 {
		t.Errorf("walked entries = %+v, want costs 2573 and 0", got)
	}
}
