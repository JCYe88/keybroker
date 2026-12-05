package broker

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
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

func phantomMatches(presented, wantHash string) bool {
	if presented == "" {
		return false
	}
	got := HashPhantom(presented)
	return subtle.ConstantTimeCompare([]byte(got), []byte(wantHash)) == 1
}
