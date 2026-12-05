// Package vault stores real secrets encrypted at rest.
//
// Format: AES-256-GCM, with the key derived from a passphrase using
// PBKDF2-HMAC-SHA256 (600,000 iterations, the OWASP 2023 guidance) and a
// random 16-byte salt. The header is bound to the ciphertext as additional
// authenticated data, so tampering with the KDF settings is detected.
//
// The passphrase is never read from an environment variable or a file:
// an AI agent running shell commands could read those.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"keybroker/internal/fsutil"
)

const (
	formatVersion = 1
	kdfName       = "pbkdf2-sha256"
	// Iterations is exported so tests can lower it; never lower it in production.
	DefaultIterations = 600_000
	MinPassphraseLen  = 12
)

// Data is what lives inside the encrypted vault.
type Data struct {
	Secrets  map[string]string `json:"secrets"`
	AuditKey []byte            `json:"audit_key"` // HMAC key for the tamper-evident audit log
}

type header struct {
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
}

type fileFormat struct {
	header
	Ciphertext []byte `json:"ciphertext"`
}

// Vault is an unlocked vault held in memory.
type Vault struct {
	path string
	key  []byte
	hdr  header
	Data Data
}

// ErrWrongPassphrase is returned when decryption fails.
var ErrWrongPassphrase = errors.New("wrong passphrase or corrupted vault")

// Create makes a new empty vault. It refuses to overwrite an existing one.
func Create(path, passphrase string, iterations int) (*Vault, error) {
	if len(passphrase) < MinPassphraseLen {
		return nil, fmt.Errorf("passphrase must be at least %d characters", MinPassphraseLen)
	}
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("vault already exists at %s", path)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	auditKey := make([]byte, 32)
	if _, err := rand.Read(auditKey); err != nil {
		return nil, err
	}
	key, err := deriveKey(passphrase, salt, iterations)
	if err != nil {
		return nil, err
	}
	v := &Vault{
		path: path,
		key:  key,
		hdr:  header{Version: formatVersion, KDF: kdfName, Iterations: iterations, Salt: salt},
		Data: Data{Secrets: map[string]string{}, AuditKey: auditKey},
	}
	return v, v.Save()
}

// Unlock opens an existing vault with the passphrase.
func Unlock(path, passphrase string) (*Vault, error) {
	if err := fsutil.CheckPrivate(path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ff fileFormat
	if err := json.Unmarshal(raw, &ff); err != nil {
		return nil, fmt.Errorf("parse vault: %w", err)
	}
	if ff.Version != formatVersion || ff.KDF != kdfName {
		return nil, errors.New("unsupported vault format")
	}
	if ff.Iterations < 100_000 || len(ff.Salt) < 16 || len(ff.Nonce) != 12 {
		// Refuse weakened settings even though the AAD would also catch edits.
		return nil, errors.New("vault header has unsafe parameters")
	}
	key, err := deriveKey(passphrase, ff.Salt, ff.Iterations)
	if err != nil {
		return nil, err
	}
	aad, err := json.Marshal(ff.header)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, ff.Nonce, ff.Ciphertext, aad)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	defer wipe(plain)
	var d Data
	if err := json.Unmarshal(plain, &d); err != nil {
		return nil, fmt.Errorf("parse vault contents: %w", err)
	}
	if d.Secrets == nil {
		d.Secrets = map[string]string{}
	}
	if len(d.AuditKey) != 32 {
		return nil, errors.New("vault is missing its audit key")
	}
	return &Vault{path: path, key: key, hdr: ff.header, Data: d}, nil
}

// Save re-encrypts with a fresh nonce and writes atomically.
func (v *Vault) Save() error {
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	v.hdr.Nonce = nonce
	aad, err := json.Marshal(v.hdr)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(v.Data)
	if err != nil {
		return err
	}
	defer wipe(plain)
	gcm, err := newGCM(v.key)
	if err != nil {
		return err
	}
	ff := fileFormat{header: v.hdr, Ciphertext: gcm.Seal(nil, nonce, plain, aad)}
	raw, err := json.MarshalIndent(ff, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(v.path, append(raw, '\n'))
}

// Close wipes the derived key from memory (best effort; Go may have copies).
func (v *Vault) Close() { wipe(v.key) }

func deriveKey(passphrase string, salt []byte, iterations int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, passphrase, salt, iterations, 32)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
