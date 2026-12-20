// Package signing implements ed25519 publisher keys and manifest signatures.
package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/verkstaddev/skillguard/internal/manifest"
)

const (
	// Algorithm is the only signature algorithm SkillGuard accepts.
	Algorithm = "ed25519"
	// KeyFileNameSuffix is the conventional key file suffix.
	KeyFileNameSuffix = ".key.json"
)

// Key is the on-disk publisher key format. PrivateKey is empty for public keys.
type Key struct {
	Algorithm  string `json:"algorithm"`
	KeyID      string `json:"keyId"`
	Publisher  string `json:"publisher,omitempty"`
	PublicKey  string `json:"publicKey"`
	PrivateKey string `json:"privateKey,omitempty"`
	CreatedAt  string `json:"createdAt,omitempty"`
}

// PublicKey is the registry's trusted key record. It never contains private
// key material.
type PublicKey struct {
	KeyID     string    `json:"keyId"`
	Name      string    `json:"name"`
	Algorithm string    `json:"algorithm"`
	PublicKey string    `json:"publicKey"`
	AddedAt   time.Time `json:"addedAt"`
	AddedBy   string    `json:"addedBy,omitempty"`
}

var (
	keyIDRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	publisherRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
)

// KeyIDFromPublic returns the hex SHA-256 fingerprint of a raw ed25519 public key.
func KeyIDFromPublic(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// GenerateKey creates a new ed25519 publisher key.
func GenerateKey(publisher string) (*Key, error) {
	publisher = strings.TrimSpace(publisher)
	if publisher != "" && !ValidPublisher(publisher) {
		return nil, errors.New("publisher name must be 1-64 characters of letters, digits, spaces, dots, underscores and hyphens")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return &Key{
		Algorithm:  Algorithm,
		KeyID:      KeyIDFromPublic(pub),
		Publisher:  publisher,
		PublicKey:  base64.StdEncoding.EncodeToString(pub),
		PrivateKey: base64.StdEncoding.EncodeToString(priv),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// ValidPublisher reports whether a publisher label is acceptable.
func ValidPublisher(name string) bool {
	if !publisherRE.MatchString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ParsePrivateKey decodes a Key and validates its key material.
func (k *Key) Private() (ed25519.PrivateKey, error) {
	if k == nil {
		return nil, errors.New("key is nil")
	}
	if k.Algorithm != Algorithm {
		return nil, fmt.Errorf("unsupported key algorithm %q", k.Algorithm)
	}
	if k.PrivateKey == "" {
		return nil, errors.New("key file has no private key; use a private publisher key to sign")
	}
	raw, err := base64.StdEncoding.DecodeString(k.PrivateKey)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("privateKey must be base64-encoded 64-byte ed25519 key material")
	}
	priv := ed25519.PrivateKey(raw)
	pub := priv.Public().(ed25519.PublicKey)
	if k.PublicKey != "" {
		p, err := k.Public()
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(p, pub) != 1 {
			return nil, errors.New("key file is inconsistent: private key does not match public key")
		}
	}
	if k.KeyID != "" && k.KeyID != KeyIDFromPublic(pub) {
		return nil, errors.New("key file is inconsistent: keyId does not match public key")
	}
	return priv, nil
}

// Public decodes and validates the public key.
func (k *Key) Public() (ed25519.PublicKey, error) {
	if k == nil {
		return nil, errors.New("key is nil")
	}
	if k.Algorithm != Algorithm {
		return nil, fmt.Errorf("unsupported key algorithm %q", k.Algorithm)
	}
	raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("publicKey must be base64-encoded 32-byte ed25519 key material")
	}
	pub := ed25519.PublicKey(raw)
	if k.KeyID != "" && k.KeyID != KeyIDFromPublic(pub) {
		return nil, errors.New("public key does not match its keyId")
	}
	return pub, nil
}

// PublicKeyRecord returns the public-only record for a key.
func (k *Key) PublicKeyRecord(name string, now time.Time, actor string) (*PublicKey, error) {
	pub, err := k.Public()
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = k.Publisher
	}
	name = strings.TrimSpace(name)
	if !ValidPublisher(name) {
		return nil, errors.New("trusted key name must be 1-64 characters of letters, digits, spaces, dots, underscores and hyphens")
	}
	return &PublicKey{
		KeyID:     KeyIDFromPublic(pub),
		Name:      name,
		Algorithm: Algorithm,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		AddedAt:   now.UTC(),
		AddedBy:   actor,
	}, nil
}

// LoadKeyFile reads a key JSON file and validates it. Private keys must be
// mode 0600 or stricter when loaded from disk.
func LoadKeyFile(path string) (*Key, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("key file %q is a directory", path)
	}
	if info.Size() > 64<<10 {
		return nil, errors.New("key file is too large")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	var k Key
	if err := dec.Decode(&k); err != nil {
		return nil, fmt.Errorf("parse key file: %w", err)
	}
	if k.PrivateKey != "" {
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("private key file %q is readable by other users (mode %o); run: chmod 600 %s", path, info.Mode().Perm(), path)
		}
		if _, err := k.Private(); err != nil {
			return nil, err
		}
	} else if _, err := k.Public(); err != nil {
		return nil, err
	}
	return &k, nil
}

// WriteKeyFile writes a key to disk atomically with mode 0600.
func WriteKeyFile(path string, k *Key) error {
	if k == nil {
		return errors.New("key is nil")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create key directory: %w", err)
	}
	data, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return fmt.Errorf("encode key: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".key-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary key file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("write key file: %w", err)
	}
	return nil
}

// SignBytes signs data with a publisher private key and returns base64.
func SignBytes(data []byte, k *Key) (string, error) {
	priv, err := k.Private()
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, data)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyBytes verifies a base64 signature over data with a base64 public key.
func VerifyBytes(data []byte, signatureB64, publicKeyB64 string) error {
	pubRaw, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return errors.New("invalid public key encoding")
	}
	sig, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature encoding")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), data, sig) {
		return errors.New("signature does not match manifest content")
	}
	return nil
}

// SignManifest signs m in place with k and sets the signature block.
func SignManifest(m *manifest.Manifest, k *Key) error {
	if m == nil {
		return errors.New("manifest is nil")
	}
	priv, err := k.Private()
	if err != nil {
		return err
	}
	clone := *m
	clone.Signature = nil
	if err := clone.Validate(); err != nil {
		return fmt.Errorf("manifest is not valid: %w", err)
	}
	data, err := clone.CanonicalBytes()
	if err != nil {
		return err
	}
	m.Signature = &manifest.Signature{
		Algorithm: Algorithm,
		KeyID:     k.KeyID,
		Value:     base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)),
	}
	return nil
}

// VerifyManifestWithKey verifies a manifest signature against a base64 ed25519
// public key. It does not decide whether that key is trusted; callers must
// look up the key ID in their trust store first. It returns the signing key ID
// on success.
func VerifyManifestWithKey(m *manifest.Manifest, publicKeyB64 string) (string, error) {
	if m == nil {
		return "", errors.New("manifest is nil")
	}
	if m.Signature == nil {
		return "", errors.New("manifest is not signed")
	}
	if m.Signature.Algorithm != Algorithm {
		return "", fmt.Errorf("unsupported signature algorithm %q", m.Signature.Algorithm)
	}
	if !keyIDRE.MatchString(m.Signature.KeyID) {
		return "", errors.New("signature keyId is malformed")
	}
	pubRaw, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return "", errors.New("invalid public key encoding")
	}
	pub := ed25519.PublicKey(pubRaw)
	if KeyIDFromPublic(pub) != m.Signature.KeyID {
		return "", errors.New("signature keyId does not match the trusted public key")
	}
	data, err := m.CanonicalBytes()
	if err != nil {
		return "", err
	}
	if err := VerifyBytes(data, m.Signature.Value, publicKeyB64); err != nil {
		return "", err
	}
	return m.Signature.KeyID, nil
}
