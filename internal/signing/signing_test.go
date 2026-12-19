package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/auzzybuilds/skillguard/internal/manifest"
)

func testManifest() *manifest.Manifest {
	return &manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion,
		Name:          "demo-skill",
		Version:       "1.0.0",
		Description:   "Demo skill for signing tests.",
		License:       "MIT",
		Permissions: manifest.Permissions{
			Filesystem: manifest.FilesystemPermissions{Read: []string{"data/**"}},
		},
		Entrypoint: "skill.sh",
		Files: []manifest.File{
			{Path: "skill.sh", SHA256: manifest.SHA256Hex([]byte("#!/bin/sh\necho hi\n")), Size: int64(len("#!/bin/sh\necho hi\n"))},
		},
	}
}

func testKey(t *testing.T) *Key {
	t.Helper()
	k, err := GenerateKey("Test Publisher")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return k
}

func TestGenerateKey(t *testing.T) {
	k1 := testKey(t)
	k2 := testKey(t)
	if k1.Algorithm != Algorithm || Algorithm != "ed25519" {
		t.Errorf("algorithm = %q", k1.Algorithm)
	}
	if k1.Publisher != "Test Publisher" {
		t.Errorf("publisher = %q", k1.Publisher)
	}
	if k1.KeyID == k2.KeyID || k1.PrivateKey == k2.PrivateKey || k1.PublicKey == k2.PublicKey {
		t.Error("two generated keys must be distinct")
	}
	pub, err := k1.Public()
	if err != nil {
		t.Fatalf("Public: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key length = %d", len(pub))
	}
	if got := KeyIDFromPublic(pub); got != k1.KeyID || len(got) != 64 {
		t.Errorf("KeyID = %q, want %q", k1.KeyID, got)
	}
	sum := sha256.Sum256(pub)
	if hex.EncodeToString(sum[:]) != k1.KeyID {
		t.Error("key id is not sha256 of public key")
	}
	priv, err := k1.Private()
	if err != nil {
		t.Fatalf("Private: %v", err)
	}
	if len(priv) != ed25519.PrivateKeySize {
		t.Fatalf("private key length = %d", len(priv))
	}
	if _, err := k1.Private(); err != nil {
		t.Errorf("Private() second call: %v", err)
	}
}

func TestGenerateKeyPublisherRules(t *testing.T) {
	k, err := GenerateKey("")
	if err != nil {
		t.Fatalf("empty publisher should be allowed: %v", err)
	}
	if k.Publisher != "" {
		t.Errorf("publisher = %q, want empty", k.Publisher)
	}
	for _, bad := range []string{"-lead", "bad/path", "bad:name", "bad@name", strings.Repeat("a", 65), "bad\tname", "bad\nname", "emoji😀"} {
		if _, err := GenerateKey(bad); err == nil {
			t.Errorf("GenerateKey(%q) succeeded, want error", bad)
		}
	}
	trimmed, err := GenerateKey("  padded  ")
	if err != nil || trimmed.Publisher != "padded" {
		t.Errorf("GenerateKey should trim surrounding spaces: %+v, %v", trimmed, err)
	}
}

func TestValidPublisher(t *testing.T) {
	valid := []string{"Auzzy", "a", "a-b_c.d", "Auzzy 2", "Org.Name_1-x", strings.Repeat("a", 64), "0start"}
	for _, p := range valid {
		if !ValidPublisher(p) {
			t.Errorf("ValidPublisher(%q) = false, want true", p)
		}
	}
	invalid := []string{"", " lead", "-lead", "_lead", ".lead", "bad/path", "bad:name", "bad@name", strings.Repeat("a", 65), "tab\tname", "line\nname", "emoji😀", "nul\x00x"}
	for _, p := range invalid {
		if ValidPublisher(p) {
			t.Errorf("ValidPublisher(%q) = true, want false", p)
		}
	}
}

func TestKeyDecodeErrors(t *testing.T) {
	good := testKey(t)
	other := testKey(t)

	var nilKey *Key
	if _, err := nilKey.Private(); err == nil {
		t.Error("nil.Private() should error")
	}
	if _, err := nilKey.Public(); err == nil {
		t.Error("nil.Public() should error")
	}

	cases := []struct {
		name    string
		mutate  func(k *Key)
		private bool
		want    string
	}{
		{"nil private", func(k *Key) { k.PrivateKey = "" }, true, "no private key"},
		{"bad algorithm private", func(k *Key) { k.Algorithm = "rsa" }, true, "unsupported key algorithm"},
		{"bad algorithm public", func(k *Key) { k.Algorithm = "rsa" }, false, "unsupported key algorithm"},
		{"private bad base64", func(k *Key) { k.PrivateKey = "!!!" }, true, "privateKey"},
		{"private wrong length", func(k *Key) { k.PrivateKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) }, true, "privateKey"},
		{"private from other key", func(k *Key) { k.PrivateKey = other.PrivateKey }, true, "inconsistent"},
		{"wrong key id", func(k *Key) { k.KeyID = strings.Repeat("0", 64) }, true, "keyId"},
		{"public bad base64", func(k *Key) { k.PublicKey = "!!!" }, false, "publicKey"},
		{"public wrong length", func(k *Key) { k.PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 31)) }, false, "publicKey"},
		{"public key id mismatch", func(k *Key) { k.KeyID = strings.Repeat("1", 64) }, false, "keyId"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := *good
			tc.mutate(&k)
			var err error
			if tc.private {
				_, err = k.Private()
			} else {
				_, err = k.Public()
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}

	// Public decoding must not require a key id.
	k := *good
	k.KeyID = ""
	if _, err := k.Public(); err != nil {
		t.Errorf("Public() without keyId should work: %v", err)
	}
	// Private decoding must not require a key id or public key.
	k = *good
	k.KeyID, k.PublicKey = "", ""
	if _, err := k.Private(); err != nil {
		t.Errorf("Private() without keyId/publicKey should work: %v", err)
	}
}

func TestPublicKeyRecord(t *testing.T) {
	k := testKey(t)
	zone := time.FixedZone("X", 3600)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, zone)
	rec, err := k.PublicKeyRecord("", now, "admin")
	if err != nil {
		t.Fatalf("PublicKeyRecord: %v", err)
	}
	if rec.Name != k.Publisher || rec.KeyID != k.KeyID || rec.Algorithm != Algorithm || rec.AddedBy != "admin" {
		t.Errorf("unexpected record: %+v", rec)
	}
	if !rec.AddedAt.Equal(now) || rec.AddedAt.Location() != time.UTC {
		t.Errorf("AddedAt = %v, want UTC instant of %v", rec.AddedAt, now)
	}
	if rec.PublicKey != k.PublicKey {
		t.Error("public key mismatch")
	}
	if strings.Contains(rec.PublicKey, k.PrivateKey) || k.PrivateKey == "" {
		t.Error("private key must never leak into the public record")
	}
	rec2, err := k.PublicKeyRecord("  Renamed  ", now, "")
	if err != nil || rec2.Name != "Renamed" {
		t.Errorf("override name failed: %+v, %v", rec2, err)
	}
	if _, err := k.PublicKeyRecord("bad/name", now, ""); err == nil {
		t.Error("invalid record name should fail")
	}
	noPub := *k
	noPub.PublicKey = "!!!"
	if _, err := noPub.PublicKeyRecord("Valid", now, ""); err == nil {
		t.Error("record with invalid public key should fail")
	}
}

func TestWriteAndLoadKeyFile(t *testing.T) {
	dir := t.TempDir()
	k := testKey(t)
	path := filepath.Join(dir, "nested", "keys", "test.key.json")
	if err := WriteKeyFile(path, k); err != nil {
		t.Fatalf("WriteKeyFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %o, want 600", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Errorf("key dir mode = %o, want 700", dirInfo.Mode().Perm())
	}
	loaded, err := LoadKeyFile(path)
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}
	if loaded.KeyID != k.KeyID || loaded.PrivateKey != k.PrivateKey || loaded.PublicKey != k.PublicKey || loaded.Publisher != k.Publisher {
		t.Errorf("loaded key differs: %+v", loaded)
	}
	// Overwriting an existing key is atomic and keeps 0600.
	if err := WriteKeyFile(path, k); err != nil {
		t.Fatalf("overwrite WriteKeyFile: %v", err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".key-*.tmp"))
	if len(leftovers) != 0 {
		t.Errorf("temporary key files left behind: %v", leftovers)
	}
}

func TestLoadKeyFileErrors(t *testing.T) {
	dir := t.TempDir()
	k := testKey(t)

	if err := WriteKeyFile(filepath.Join(dir, "missing-parent"), nil); err == nil {
		t.Error("WriteKeyFile(nil) should error")
	}
	if _, err := LoadKeyFile(filepath.Join(dir, "does-not-exist.json")); err == nil {
		t.Error("missing file should error")
	}
	if _, err := LoadKeyFile(dir); err == nil {
		t.Error("directory should error")
	}

	write := func(name string, data []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keyJSON, _ := json.Marshal(k)
	loose := write("loose.key.json", keyJSON, 0o640)
	if _, err := LoadKeyFile(loose); err == nil || !strings.Contains(err.Error(), "readable by other users") {
		t.Errorf("group-readable private key error = %v", err)
	}
	world := write("world.key.json", keyJSON, 0o604)
	if _, err := LoadKeyFile(world); err == nil {
		t.Error("world-readable private key should be rejected")
	}

	var m map[string]any
	_ = json.Unmarshal(keyJSON, &m)
	m["extra"] = true
	withExtra, _ := json.Marshal(m)
	if _, err := LoadKeyFile(write("extra.key.json", withExtra, 0o600)); err == nil {
		t.Error("unknown JSON field should be rejected")
	}
	if _, err := LoadKeyFile(write("bad.key.json", []byte("{"), 0o600)); err == nil {
		t.Error("malformed JSON should be rejected")
	}
	if _, err := LoadKeyFile(write("empty.key.json", []byte(`{}`), 0o600)); err == nil {
		t.Error("empty key object should be rejected")
	}
	large := write("large.key.json", []byte(strings.Repeat(" ", 65*1024)), 0o600)
	if _, err := LoadKeyFile(large); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("large key file error = %v", err)
	}

	// Public-only key files may be world-readable.
	pubOnly := *k
	pubOnly.PrivateKey = ""
	pubJSON, _ := json.Marshal(pubOnly)
	pubPath := write("public.key.json", pubJSON, 0o644)
	loaded, err := LoadKeyFile(pubPath)
	if err != nil {
		t.Fatalf("public-only key file should load: %v", err)
	}
	if loaded.PrivateKey != "" {
		t.Error("public-only key must not contain private material")
	}
	if _, err := loaded.Private(); err == nil {
		t.Error("Private() on public-only key should fail")
	}
}

func TestSignAndVerifyManifest(t *testing.T) {
	k := testKey(t)
	m := testManifest()
	if err := SignManifest(m, k); err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	if m.Signature == nil {
		t.Fatal("signature not set")
	}
	if m.Signature.Algorithm != Algorithm || m.Signature.KeyID != k.KeyID {
		t.Errorf("unexpected signature block: %+v", m.Signature)
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("signed manifest should validate: %v", err)
	}
	if err := m.ValidateForPublish(); err != nil {
		t.Fatalf("signed manifest should pass publish validation: %v", err)
	}
	kid, err := VerifyManifestWithKey(m, k.PublicKey)
	if err != nil {
		t.Fatalf("VerifyManifestWithKey: %v", err)
	}
	if kid != k.KeyID {
		t.Errorf("returned key id = %q, want %q", kid, k.KeyID)
	}
	// Signing is deterministic for ed25519.
	sig := m.Signature.Value
	if err := SignManifest(m, k); err != nil {
		t.Fatal(err)
	}
	if m.Signature.Value != sig {
		t.Error("ed25519 signatures should be deterministic")
	}
}

func TestSignManifestErrors(t *testing.T) {
	k := testKey(t)
	if err := SignManifest(nil, k); err == nil {
		t.Error("nil manifest should fail")
	}
	if err := SignManifest(testManifest(), nil); err == nil {
		t.Error("nil key should fail")
	}
	pubOnly := *k
	pubOnly.PrivateKey = ""
	if err := SignManifest(testManifest(), &pubOnly); err == nil {
		t.Error("public-only key should not sign")
	}
	bad := testManifest()
	bad.Name = "INVALID"
	if err := SignManifest(bad, k); err == nil {
		t.Error("invalid manifest should not be signed")
	}
	if bad.Signature != nil {
		t.Error("failed signing must not leave a signature behind")
	}
	// A signed manifest can be re-signed after a field changes.
	m := testManifest()
	if err := SignManifest(m, k); err != nil {
		t.Fatal(err)
	}
	m.Version = "1.0.1"
	if _, err := VerifyManifestWithKey(m, k.PublicKey); err == nil {
		t.Fatal("modified manifest must fail verification")
	}
	if err := SignManifest(m, k); err != nil {
		t.Fatalf("re-sign: %v", err)
	}
	if _, err := VerifyManifestWithKey(m, k.PublicKey); err != nil {
		t.Fatalf("re-signed manifest should verify: %v", err)
	}
}

func TestVerifyManifestTamperDetection(t *testing.T) {
	k := testKey(t)
	sign := func(t *testing.T) *manifest.Manifest {
		t.Helper()
		m := testManifest()
		if err := SignManifest(m, k); err != nil {
			t.Fatal(err)
		}
		return m
	}
	cases := []struct {
		name   string
		mutate func(m *manifest.Manifest)
	}{
		{"name", func(m *manifest.Manifest) { m.Name = "other-skill" }},
		{"version", func(m *manifest.Manifest) { m.Version = "1.0.1" }},
		{"description", func(m *manifest.Manifest) { m.Description = "Changed description." }},
		{"license", func(m *manifest.Manifest) { m.License = "Apache-2.0" }},
		{"author added", func(m *manifest.Manifest) { m.Author = "Someone" }},
		{"shell enabled", func(m *manifest.Manifest) { m.Permissions.Shell = true }},
		{"network added", func(m *manifest.Manifest) { m.Permissions.Network = []string{"api.example.com"} }},
		{"read permission changed", func(m *manifest.Manifest) { m.Permissions.Filesystem.Read = []string{"**"} }},
		{"write added", func(m *manifest.Manifest) { m.Permissions.Filesystem.Write = []string{"out/**"} }},
		{"env added", func(m *manifest.Manifest) { m.Permissions.Env = []string{"TOKEN"} }},
		{"entrypoint", func(m *manifest.Manifest) {
			m.Entrypoint = "main.py"
			m.Files = append(m.Files, manifest.File{Path: "main.py", SHA256: manifest.SHA256Hex([]byte("x")), Size: 1})
		}},
		{"file hash", func(m *manifest.Manifest) { m.Files[0].SHA256 = strings.Repeat("0", 64) }},
		{"file size", func(m *manifest.Manifest) { m.Files[0].Size++ }},
		{"file added", func(m *manifest.Manifest) {
			m.Files = append(m.Files, manifest.File{Path: "zz.txt", SHA256: manifest.SHA256Hex([]byte("z")), Size: 1})
		}},
		{"signature bit flip", func(m *manifest.Manifest) {
			raw, _ := base64.StdEncoding.DecodeString(m.Signature.Value)
			raw[0] ^= 1
			m.Signature.Value = base64.StdEncoding.EncodeToString(raw)
		}},
		{"signature truncated", func(m *manifest.Manifest) { m.Signature.Value = base64.StdEncoding.EncodeToString([]byte("short")) }},
		{"signature algorithm", func(m *manifest.Manifest) { m.Signature.Algorithm = "rsa" }},
		{"signature key id changed", func(m *manifest.Manifest) { m.Signature.KeyID = strings.Repeat("0", 64) }},
		{"signature key id malformed", func(m *manifest.Manifest) { m.Signature.KeyID = "not-hex" }},
		{"signature removed", func(m *manifest.Manifest) { m.Signature = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := sign(t)
			if _, err := VerifyManifestWithKey(m, k.PublicKey); err != nil {
				t.Fatalf("baseline verification failed: %v", err)
			}
			tc.mutate(m)
			if _, err := VerifyManifestWithKey(m, k.PublicKey); err == nil {
				t.Errorf("tampered manifest (%s) verified, want error", tc.name)
			}
		})
	}
}

func TestVerifyManifestWithKeyErrors(t *testing.T) {
	k := testKey(t)
	other := testKey(t)
	m := testManifest()
	if err := SignManifest(m, k); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifestWithKey(nil, k.PublicKey); err == nil {
		t.Error("nil manifest should fail")
	}
	if _, err := VerifyManifestWithKey(m, other.PublicKey); err == nil {
		t.Error("wrong public key should fail")
	}
	raw, _ := base64.StdEncoding.DecodeString(k.PublicKey)
	otherPub := append([]byte(nil), raw...)
	otherPub[0] ^= 0xff
	if _, err := VerifyManifestWithKey(m, base64.StdEncoding.EncodeToString(otherPub)); err == nil {
		t.Error("public key with same key id semantics but different bytes should fail")
	}
	for _, badPub := range []string{"", "!!!", base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.StdEncoding.EncodeToString(make([]byte, 33))} {
		if _, err := VerifyManifestWithKey(m, badPub); err == nil {
			t.Errorf("invalid public key %q should fail", badPub)
		}
	}
	// Signature block that claims another key id cannot be verified with this key.
	tampered := *m
	sig := *m.Signature
	sig.KeyID = other.KeyID
	tampered.Signature = &sig
	if _, err := VerifyManifestWithKey(&tampered, k.PublicKey); err == nil {
		t.Error("key id mismatch should fail")
	}
}

func TestSignBytesAndVerifyBytes(t *testing.T) {
	k := testKey(t)
	data := []byte("hello skillguard")
	sig, err := SignBytes(data, k)
	if err != nil {
		t.Fatalf("SignBytes: %v", err)
	}
	if err := VerifyBytes(data, sig, k.PublicKey); err != nil {
		t.Fatalf("VerifyBytes: %v", err)
	}
	if err := VerifyBytes([]byte("tampered"), sig, k.PublicKey); err == nil {
		t.Error("verification of different data should fail")
	}
	other := testKey(t)
	if err := VerifyBytes(data, sig, other.PublicKey); err == nil {
		t.Error("verification with wrong key should fail")
	}
	for _, badSig := range []string{"", "!!!", base64.StdEncoding.EncodeToString(make([]byte, 63))} {
		if err := VerifyBytes(data, badSig, k.PublicKey); err == nil {
			t.Errorf("invalid signature %q should fail", badSig)
		}
	}
	for _, badPub := range []string{"", "!!!", base64.StdEncoding.EncodeToString(make([]byte, 16))} {
		if err := VerifyBytes(data, sig, badPub); err == nil {
			t.Errorf("invalid public key %q should fail", badPub)
		}
	}
	if _, err := SignBytes(data, nil); err == nil {
		t.Error("SignBytes with nil key should fail")
	}
}
