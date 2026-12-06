package broker

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"keybroker/internal/config"
)

// PhantomPrefix marks placeholder tokens so they are easy to recognise in .env files.
const PhantomPrefix = "kb_"

// NewPhantom returns a random placeholder token and its SHA-256 hash.
// Only the hash is stored; the token itself is shown to the user once.
func NewPhantom() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	token = PhantomPrefix + base64.RawURLEncoding.EncodeToString(b)
	return token, HashPhantom(token), nil
}

// HashPhantom hashes a token for storage and comparison.
func HashPhantom(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// IsPhantom reports whether a value looks like a phantom token.
func IsPhantom(v string) bool { return strings.HasPrefix(v, PhantomPrefix) }

// MatchToken reports which agent token a presented token belongs to: its
// name and whether that token has been revoked, or no match when the
// presented token is not one of the service's tokens. An empty token never
// matches.
//
// The hash is computed once and compared against the service's default
// hash and EVERY agent hash (revoked ones too) with
// subtle.ConstantTimeCompare, without returning early on a match, so the
// comparison cannot leak through response timing which token in the
// service matched. Config validation guarantees the hashes are unique, so
// at most one comparison can hit.
//
// Threat: token confusion. Comparing every token of the service, revoked
// ones included, keeps the match total: a revoked token resolves to its
// own name and revoked flag instead of falling through as an unknown token
// that the audit log could not attribute.
func MatchToken(presented string, svc *config.Service) (agent string, revoked bool, matched bool) {
	if presented == "" {
		return "", false, false
	}
	got := HashPhantom(presented)
	eq := func(hash string) bool {
		return subtle.ConstantTimeCompare([]byte(got), []byte(hash)) == 1
	}
	if eq(svc.PhantomSHA256) {
		// The default token: named "default", revoked when the service's
		// revoked timestamp is set. The loop below still runs, so the
		// default match does not return early either.
		agent, revoked, matched = config.AgentNameDefault, svc.Revoked != "", true
	}
	for _, a := range svc.Agents {
		if eq(a.PhantomSHA256) {
			agent, revoked, matched = a.Name, a.Revoked != "", true
		}
	}
	return agent, revoked, matched
}

// MatchDecoy reports which decoy's hash equals the hash of presented, or
// nil when presented is not a decoy. An empty presented never matches: a
// request without a token must never be flagged as a decoy hit.
//
// The hash is computed once and compared against EVERY stored decoy hash
// with subtle.ConstantTimeCompare, without returning early on a match, so
// comparing tokens cannot leak through response timing which decoy in the
// list matched.
func MatchDecoy(presented string, decoys []config.Decoy) *config.Decoy {
	if presented == "" {
		return nil
	}
	got := HashPhantom(presented)
	var match *config.Decoy
	for i := range decoys {
		if subtle.ConstantTimeCompare([]byte(got), []byte(decoys[i].PhantomSHA256)) == 1 {
			match = &decoys[i]
		}
	}
	return match
}
