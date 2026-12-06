package broker

import (
	"testing"

	"keybroker/internal/config"
)

// TestDecoyMatchChecksAllHashes proves MatchDecoy finds the decoy at the
// first, middle and last position of the list, and that a random token and
// an empty token match nothing. The empty-token case matters: a request
// with no token must never be flagged as a decoy hit.
func TestDecoyMatchChecksAllHashes(t *testing.T) {
	labels := []string{"first-place", "middle-place", "last-place"}
	var decoys []config.Decoy
	var tokens []string
	for _, label := range labels {
		token, hash, err := NewPhantom()
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, token)
		decoys = append(decoys, config.Decoy{Label: label, PhantomSHA256: hash})
	}

	for i, want := range labels {
		got := MatchDecoy(tokens[i], decoys)
		if got == nil || got.Label != want {
			t.Fatalf("token %d: got %v, want decoy %q", i, got, want)
		}
	}

		randomToken, _, err := NewPhantom()
	if err != nil {
		t.Fatal(err)
	}
	if got := MatchDecoy(randomToken, decoys); got != nil {
		t.Errorf("random token matched decoy %q", got.Label)
	}
	if got := MatchDecoy("", decoys); got != nil {
		t.Errorf("empty token matched decoy %q", got.Label)
	}
}
