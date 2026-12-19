// Package manifest defines the SkillGuard skill manifest format, its strict
// parser and its validation rules.
package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/auzzybuilds/skillguard/internal/glob"
	"github.com/auzzybuilds/skillguard/internal/semver"
)

const (
	// SchemaVersion is the only manifest schema this build accepts.
	SchemaVersion = 1
	// FileName is the manifest file name inside a skill directory.
	FileName = "skillguard.json"
	// PolicyFileName is the per-project policy file at the project root.
	PolicyFileName = "skillguard.policy.json"
	// IgnoreFileName lists extra glob patterns excluded by "pack".
	IgnoreFileName = ".skillguardignore"

	MaxFiles            = 500
	MaxFileSize         = 16 << 20
	MaxTotalSize        = 32 << 20
	MaxDescriptionLen   = 500
	MaxAuthorLen        = 100
	MaxLicenseLen       = 50
	MaxFileHashLen      = 64
	MaxPathLen          = 200
	MaxNetworkEntries   = 64
	MaxFilesystemRules  = 64
	MaxEnvEntries       = 64
	MaxPermissionLength = 256
)

var (
	nameRE      = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)
	envRE       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	hashRE      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	keyIDRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	pathSegRE   = regexp.MustCompile(`^[A-Za-z0-9._@+-]+$`)
	hostLabelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// FilesystemPermissions lists relative glob patterns a skill may read and write.
type FilesystemPermissions struct {
	Read  []string `json:"read,omitempty"`
	Write []string `json:"write,omitempty"`
}

// Permissions is the capability set a skill declares. The registry scanner
// scores it and the sandbox runner enforces it.
type Permissions struct {
	Network    []string              `json:"network,omitempty"`
	Filesystem FilesystemPermissions `json:"filesystem"`
	Shell      bool                  `json:"shell"`
	Env        []string              `json:"env,omitempty"`
}

// File describes one payload file by relative path, size and SHA-256 digest.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Signature is a detached-style ed25519 signature embedded in the manifest.
// It covers the canonical manifest bytes with the signature field removed.
type Signature struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"keyId"`
	Value     string `json:"value"`
}

// Manifest is a skill manifest. Field order is part of the canonical byte
// representation that publishers sign, so do not reorder fields casually.
type Manifest struct {
	SchemaVersion int         `json:"schemaVersion"`
	Name          string      `json:"name"`
	Version       string      `json:"version"`
	Description   string      `json:"description"`
	Author        string      `json:"author,omitempty"`
	License       string      `json:"license,omitempty"`
	Permissions   Permissions `json:"permissions"`
	Entrypoint    string      `json:"entrypoint"`
	Files         []File      `json:"files"`
	Signature     *Signature  `json:"signature,omitempty"`
}

// Parse decodes a manifest strictly: unknown fields, trailing data and
// malformed JSON are rejected. Call Validate after Parse.
func Parse(data []byte) (*Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("parse manifest: unexpected trailing data")
	}
	return &m, nil
}

// ParseFile is like Parse but wraps the error with a source label.
func ParseFile(data []byte, source string) (*Manifest, error) {
	m, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return m, nil
}

// CanonicalBytes returns the deterministic JSON that is signed. The signature
// field is omitted. encoding/json emits struct fields in declaration order and
// uses no insignificant whitespace, so the result is stable across processes.
func (m *Manifest) CanonicalBytes() ([]byte, error) {
	if m == nil {
		return nil, errors.New("nil manifest")
	}
	clone := *m
	clone.Signature = nil
	b, err := json.Marshal(&clone)
	if err != nil {
		return nil, fmt.Errorf("canonicalize manifest: %w", err)
	}
	return b, nil
}

// Digest returns the SHA-256 of the canonical manifest bytes. The signature is
// excluded, so the digest identifies the signed content and not the signer.
func (m *Manifest) Digest() (string, error) {
	b, err := m.CanonicalBytes()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// ValidName reports whether name is an acceptable skill name.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Validate checks the manifest structure. A manifest with no files is a valid
// draft for "pack"; use ValidateForPublish before publishing.
func (m *Manifest) Validate() error {
	if m == nil {
		return errors.New("manifest is nil")
	}
	if m.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schemaVersion must be %d, got %d", SchemaVersion, m.SchemaVersion)
	}
	if !nameRE.MatchString(m.Name) {
		return errors.New("name must be 1-64 characters of lowercase letters, digits and single hyphens, and must start and end with a letter or digit")
	}
	if _, err := semver.Parse(m.Version); err != nil {
		return fmt.Errorf("version: %w", err)
	}
	if err := validateText("description", m.Description, 1, MaxDescriptionLen, true); err != nil {
		return err
	}
	if err := validateText("author", m.Author, 0, MaxAuthorLen, false); err != nil {
		return err
	}
	if err := validateText("license", m.License, 0, MaxLicenseLen, false); err != nil {
		return err
	}
	if err := ValidateFilePath(m.Entrypoint); err != nil {
		return fmt.Errorf("entrypoint: %w", err)
	}
	if err := m.Permissions.Validate(); err != nil {
		return err
	}
	if len(m.Files) > MaxFiles {
		return fmt.Errorf("too many files: %d (max %d)", len(m.Files), MaxFiles)
	}
	var total int64
	for i, f := range m.Files {
		if err := ValidateFilePath(f.Path); err != nil {
			return fmt.Errorf("files[%d].path: %w", i, err)
		}
		if f.Path == FileName {
			return fmt.Errorf("files[%d].path: %q is reserved for the manifest", i, FileName)
		}
		if !hashRE.MatchString(f.SHA256) {
			return fmt.Errorf("files[%d].sha256 must be 64 lowercase hex characters", i)
		}
		if f.Size < 0 || f.Size > MaxFileSize {
			return fmt.Errorf("files[%d].size must be between 0 and %d", i, MaxFileSize)
		}
		if i > 0 && m.Files[i-1].Path == f.Path {
			return fmt.Errorf("duplicate file path %q", f.Path)
		}
		if i > 0 && m.Files[i-1].Path > f.Path {
			return errors.New("files must be sorted by path in ascending order")
		}
		total += f.Size
	}
	if total > MaxTotalSize {
		return fmt.Errorf("total payload size %d exceeds %d bytes", total, MaxTotalSize)
	}
	if len(m.Files) > 0 && m.File(m.Entrypoint) == nil {
		return fmt.Errorf("entrypoint %q is not listed in files", m.Entrypoint)
	}
	if m.Signature != nil {
		if m.Signature.Algorithm != "ed25519" {
			return fmt.Errorf("unsupported signature algorithm %q", m.Signature.Algorithm)
		}
		if !keyIDRE.MatchString(m.Signature.KeyID) {
			return errors.New("signature.keyId must be 64 lowercase hex characters")
		}
		raw, err := base64.StdEncoding.DecodeString(m.Signature.Value)
		if err != nil || len(raw) != 64 {
			return errors.New("signature.value must be base64-encoded 64-byte ed25519 signature")
		}
	}
	return nil
}

// ValidateForPublish performs all structural checks plus the checks that only
// make sense for a packaged, immutable version.
func (m *Manifest) ValidateForPublish() error {
	if err := m.Validate(); err != nil {
		return err
	}
	if len(m.Files) == 0 {
		return errors.New("manifest has no files; run pack first")
	}
	if m.File(m.Entrypoint) == nil {
		return fmt.Errorf("entrypoint %q is not listed in files", m.Entrypoint)
	}
	if m.Signature == nil {
		return errors.New("manifest is not signed")
	}
	return nil
}

// Validate checks permission declarations.
func (p *Permissions) Validate() error {
	if len(p.Network) > MaxNetworkEntries {
		return fmt.Errorf("too many network permissions: %d (max %d)", len(p.Network), MaxNetworkEntries)
	}
	seen := map[string]bool{}
	for _, n := range p.Network {
		if err := ValidateNetworkEntry(n); err != nil {
			return fmt.Errorf("permissions.network: %w", err)
		}
		if seen[n] {
			return fmt.Errorf("permissions.network: duplicate entry %q", n)
		}
		seen[n] = true
	}
	if err := validatePatternList("permissions.filesystem.read", p.Filesystem.Read); err != nil {
		return err
	}
	if err := validatePatternList("permissions.filesystem.write", p.Filesystem.Write); err != nil {
		return err
	}
	if len(p.Env) > MaxEnvEntries {
		return fmt.Errorf("too many env permissions: %d (max %d)", len(p.Env), MaxEnvEntries)
	}
	seenEnv := map[string]bool{}
	for _, e := range p.Env {
		if !envRE.MatchString(e) || len(e) > 128 {
			return fmt.Errorf("permissions.env: %q is not a valid environment variable name", e)
		}
		if seenEnv[e] {
			return fmt.Errorf("permissions.env: duplicate variable %q", e)
		}
		seenEnv[e] = true
	}
	return nil
}

func validatePatternList(field string, list []string) error {
	if len(list) > MaxFilesystemRules {
		return fmt.Errorf("%s: too many patterns (%d, max %d)", field, len(list), MaxFilesystemRules)
	}
	seen := map[string]bool{}
	for _, pat := range list {
		if err := glob.Validate(pat); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		if seen[pat] {
			return fmt.Errorf("%s: duplicate pattern %q", field, pat)
		}
		seen[pat] = true
	}
	return nil
}

// ValidateNetworkEntry checks a host, host:port, [ipv6]:port, wildcard host or
// "*" entry. Ports are 1-65535. When omitted, the runner uses port 443.
func ValidateNetworkEntry(entry string) error {
	if entry == "" || len(entry) > MaxPermissionLength {
		return fmt.Errorf("network entry %q must be 1-%d characters", entry, MaxPermissionLength)
	}
	for _, r := range entry {
		if r <= 0x20 || r >= 0x7f {
			return fmt.Errorf("network entry %q contains whitespace, control or non-ASCII characters", entry)
		}
	}
	host, port, err := SplitNetworkEntry(entry)
	if err != nil {
		return err
	}
	if port != "" {
		p, perr := strconv.Atoi(port)
		if perr != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
			return fmt.Errorf("network entry %q has invalid port %q", entry, port)
		}
	}
	if host == "*" {
		return nil
	}
	if strings.HasPrefix(host, "*.") {
		host = host[2:]
	}
	if host == "" || len(host) > 253 {
		return fmt.Errorf("network entry %q has an invalid host", entry)
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !hostLabelRE.MatchString(label) {
			return fmt.Errorf("network entry %q has an invalid host label %q", entry, label)
		}
	}
	return nil
}

// SplitNetworkEntry splits "host", "host:port", "[ipv6]" or "[ipv6]:port".
// The returned port is empty when the entry did not specify one.
func SplitNetworkEntry(entry string) (host, port string, err error) {
	if entry == "" {
		return "", "", errors.New("network entry is empty")
	}
	if strings.HasPrefix(entry, "[") {
		end := strings.IndexByte(entry, ']')
		if end < 0 {
			return "", "", fmt.Errorf("network entry %q has an unclosed IPv6 bracket", entry)
		}
		host = entry[1:end]
		if net.ParseIP(host) == nil {
			return "", "", fmt.Errorf("network entry %q has an invalid IPv6 address", entry)
		}
		rest := entry[end+1:]
		if rest == "" {
			return host, "", nil
		}
		if !strings.HasPrefix(rest, ":") {
			return "", "", fmt.Errorf("network entry %q has unexpected characters after the IPv6 address", entry)
		}
		port = rest[1:]
		if port == "" {
			return "", "", fmt.Errorf("network entry %q has an empty port", entry)
		}
		return host, port, nil
	}
	switch strings.Count(entry, ":") {
	case 0:
		return entry, "", nil
	case 1:
		i := strings.IndexByte(entry, ':')
		host, port = entry[:i], entry[i+1:]
		if host == "" || port == "" {
			return "", "", fmt.Errorf("network entry %q must be host or host:port", entry)
		}
		return host, port, nil
	default:
		// An unbracketed IPv6 literal is accepted only without a port.
		if ip := net.ParseIP(entry); ip != nil && ip.To4() == nil {
			return entry, "", nil
		}
		return "", "", fmt.Errorf("network entry %q is ambiguous; bracket IPv6 addresses and add a single :port", entry)
	}
}

// ValidateFilePath checks that p is a clean, relative, portable payload path.
func ValidateFilePath(p string) error {
	if p == "" {
		return errors.New("path is empty")
	}
	if len(p) > MaxPathLen {
		return fmt.Errorf("path is longer than %d bytes", MaxPathLen)
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("path %q must be relative", p)
	}
	if strings.ContainsAny(p, "\\\x00") {
		return fmt.Errorf("path %q contains a forbidden character", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("path %q contains a control character", p)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("path %q contains an empty or dot segment", p)
		}
		if !pathSegRE.MatchString(seg) {
			return fmt.Errorf("path %q has a segment with unsupported characters", p)
		}
	}
	return nil
}

func validateText(field, value string, minLen, maxLen int, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("%s must not have leading or trailing whitespace", field)
	}
	if len(value) < minLen || len(value) > maxLen {
		return fmt.Errorf("%s must be %d-%d bytes", field, minLen, maxLen)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s must not contain control characters or newlines", field)
		}
	}
	return nil
}

// File returns a pointer to the listed file entry, or nil.
func (m *Manifest) File(path string) *File {
	i := sort.Search(len(m.Files), func(i int) bool { return m.Files[i].Path >= path })
	if i < len(m.Files) && m.Files[i].Path == path {
		return &m.Files[i]
	}
	return nil
}

// TotalSize returns the sum of declared file sizes.
func (m *Manifest) TotalSize() int64 {
	var n int64
	for _, f := range m.Files {
		n += f.Size
	}
	return n
}

// String returns a short human-readable identity: name@version.
func (m *Manifest) String() string { return m.Name + "@" + m.Version }

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
