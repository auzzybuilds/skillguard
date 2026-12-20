// Package policy implements per-project install rules: maximum risk score,
// allowed permissions, signature requirements and skill allow/deny lists.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"

	"github.com/verkstaddev/skillguard/internal/glob"
	"github.com/verkstaddev/skillguard/internal/manifest"
	"github.com/verkstaddev/skillguard/internal/scanner"
)

// Version of the policy file format.
const Version = 1

// DefaultMaxRiskScore is used when a policy file omits maxRiskScore.
const DefaultMaxRiskScore = 40

// AllowedPermissions is the upper bound of permissions a project accepts.
type AllowedPermissions struct {
	Network    []string                       `json:"network"`
	Filesystem manifest.FilesystemPermissions `json:"filesystem"`
	Shell      bool                           `json:"shell"`
	Env        []string                       `json:"env"`
}

// Policy is a project security policy. The zero value is restrictive: no
// permissions, no shell, risk limit 40 and signature required.
type Policy struct {
	Version            int                `json:"version"`
	Description        string             `json:"description,omitempty"`
	MaxRiskScore       int                `json:"maxRiskScore"`
	RequireSignature   bool               `json:"requireSignature"`
	AllowedPermissions AllowedPermissions `json:"allowedPermissions"`
	AllowSkills        []string           `json:"allowSkills,omitempty"`
	DenySkills         []string           `json:"denySkills,omitempty"`
}

// Violation is one reason a package fails a policy.
type Violation struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Decision is the result of evaluating a manifest against a policy.
type Decision struct {
	Allowed    bool        `json:"allowed"`
	RiskScore  int         `json:"riskScore"`
	Violations []Violation `json:"violations"`
}

// DefaultPolicy returns the standard project policy used by "skillguard init".
// It allows ordinary skills with explicit permissions and a risk score up to 40.
func DefaultPolicy() Policy {
	return Policy{
		Version:          Version,
		Description:      "Default SkillGuard project policy. Narrow it for your project.",
		MaxRiskScore:     DefaultMaxRiskScore,
		RequireSignature: true,
		AllowedPermissions: AllowedPermissions{
			Network: []string{"*"},
			Filesystem: manifest.FilesystemPermissions{
				Read:  []string{"**"},
				Write: []string{"**"},
			},
			Shell: true,
			Env:   []string{"*"},
		},
	}
}

// StrictPolicy returns a policy that allows only low-risk, network-free skills
// with no shell, no environment access and narrow filesystem paths.
func StrictPolicy() Policy {
	return Policy{
		Version:          Version,
		Description:      "Strict policy: signed, low-risk, no shell, no network, explicit paths.",
		MaxRiskScore:     20,
		RequireSignature: true,
		AllowedPermissions: AllowedPermissions{
			Network: []string{},
			Filesystem: manifest.FilesystemPermissions{
				Read:  []string{"data/**"},
				Write: []string{"out/**"},
			},
			Shell: false,
			Env:   []string{},
		},
	}
}

// UnmarshalJSON applies defaults for omitted fields so that a minimal policy
// such as {"maxRiskScore": 10} is valid and restrictive.
func (p *Policy) UnmarshalJSON(data []byte) error {
	type raw struct {
		Version            int                 `json:"version"`
		Description        string              `json:"description"`
		MaxRiskScore       *int                `json:"maxRiskScore"`
		RequireSignature   *bool               `json:"requireSignature"`
		AllowedPermissions *AllowedPermissions `json:"allowedPermissions"`
		AllowSkills        []string            `json:"allowSkills"`
		DenySkills         []string            `json:"denySkills"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r raw
	if err := dec.Decode(&r); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data")
	}
	out := Policy{
		Version:          r.Version,
		Description:      r.Description,
		MaxRiskScore:     DefaultMaxRiskScore,
		RequireSignature: true,
		AllowSkills:      r.AllowSkills,
		DenySkills:       r.DenySkills,
	}
	if out.Version == 0 {
		out.Version = Version
	}
	if r.MaxRiskScore != nil {
		out.MaxRiskScore = *r.MaxRiskScore
	}
	if r.RequireSignature != nil {
		out.RequireSignature = *r.RequireSignature
	}
	if r.AllowedPermissions != nil {
		out.AllowedPermissions = *r.AllowedPermissions
	}
	*p = out
	return nil
}

// Load reads and validates a policy file.
func Load(path string) (*Policy, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("policy path %q is a directory", path)
	}
	if info.Size() > 1<<20 {
		return nil, errors.New("policy file is larger than 1 MiB")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse policy %s: %w", path, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse policy %s: unexpected trailing data", path)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("invalid policy %s: %w", path, err)
	}
	return &p, nil
}

// MarshalIndent renders the policy as stable, human-friendly JSON.
func (p Policy) MarshalIndent() ([]byte, error) {
	if p.AllowedPermissions.Network == nil {
		p.AllowedPermissions.Network = []string{}
	}
	if p.AllowedPermissions.Filesystem.Read == nil {
		p.AllowedPermissions.Filesystem.Read = []string{}
	}
	if p.AllowedPermissions.Filesystem.Write == nil {
		p.AllowedPermissions.Filesystem.Write = []string{}
	}
	if p.AllowedPermissions.Env == nil {
		p.AllowedPermissions.Env = []string{}
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Validate checks policy values and patterns.
func (p *Policy) Validate() error {
	if p.Version != Version {
		return fmt.Errorf("version must be %d", Version)
	}
	if p.MaxRiskScore < 0 || p.MaxRiskScore > 100 {
		return errors.New("maxRiskScore must be between 0 and 100")
	}
	if len(p.Description) > 500 {
		return errors.New("description must be at most 500 bytes")
	}
	for _, r := range p.Description {
		if unicode.IsControl(r) {
			return errors.New("description must not contain control characters")
		}
	}
	if len(p.AllowedPermissions.Network) > manifest.MaxNetworkEntries {
		return errors.New("allowedPermissions.network has too many entries")
	}
	for _, n := range p.AllowedPermissions.Network {
		if err := validateAllowedNetwork(n); err != nil {
			return fmt.Errorf("allowedPermissions.network: %w", err)
		}
	}
	if err := validatePatterns("allowedPermissions.filesystem.read", p.AllowedPermissions.Filesystem.Read); err != nil {
		return err
	}
	if err := validatePatterns("allowedPermissions.filesystem.write", p.AllowedPermissions.Filesystem.Write); err != nil {
		return err
	}
	if len(p.AllowedPermissions.Env) > 128 {
		return errors.New("allowedPermissions.env has too many entries")
	}
	for _, e := range p.AllowedPermissions.Env {
		if e != "*" && !validEnvName(e) {
			return fmt.Errorf("allowedPermissions.env: %q is not a valid environment variable name or *", e)
		}
	}
	if err := validateSkillPatterns("allowSkills", p.AllowSkills); err != nil {
		return err
	}
	if err := validateSkillPatterns("denySkills", p.DenySkills); err != nil {
		return err
	}
	return nil
}

func validateAllowedNetwork(n string) error {
	if n == "*" {
		return nil
	}
	if n == "**" {
		return errors.New(`"**" is not valid here; use "*" to allow every host`)
	}
	if strings.HasPrefix(n, "*.") {
		return manifest.ValidateNetworkEntry(n)
	}
	return manifest.ValidateNetworkEntry(n)
}

func validatePatterns(field string, list []string) error {
	if len(list) > 64 {
		return fmt.Errorf("%s has too many patterns", field)
	}
	for _, p := range list {
		if err := glob.Validate(p); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
	}
	return nil
}

func validateSkillPatterns(field string, list []string) error {
	if len(list) > 256 {
		return fmt.Errorf("%s has too many patterns", field)
	}
	for _, p := range list {
		if err := glob.Validate(p); err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		if strings.Contains(p, "/") {
			return fmt.Errorf("%s: skill name pattern %q must not contain a slash", field, p)
		}
	}
	return nil
}

func validEnvName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

// Check evaluates a manifest and its registry risk score against the policy.
// signatureVerified must be true only when the signature was checked against a
// trusted publisher key.
func (p *Policy) Check(m *manifest.Manifest, riskScore int, signatureVerified bool) Decision {
	d := Decision{Allowed: true, RiskScore: riskScore, Violations: []Violation{}}
	add := func(code, msg string) {
		d.Allowed = false
		d.Violations = append(d.Violations, Violation{Code: code, Message: msg})
	}
	if m == nil {
		add("manifest.missing", "No manifest was provided.")
		return d
	}
	if err := p.Validate(); err != nil {
		add("policy.invalid", "Policy is invalid: "+err.Error())
		return d
	}
	if p.RequireSignature && !signatureVerified {
		add("signature.required", "Policy requires a valid signature from a trusted publisher key.")
	}
	if riskScore > p.MaxRiskScore {
		add("risk.max", fmt.Sprintf("Risk score %d exceeds the policy limit of %d (%s).", riskScore, p.MaxRiskScore, scanner.RiskLevel(riskScore)))
	}
	denied := matchesAny(p.DenySkills, m.Name)
	if denied {
		add("skill.denied", fmt.Sprintf("Skill %q is on the project deny list.", m.Name))
	}
	// A name on the deny list reports only the deny violation, even when it is
	// also missing from the allow list.
	if len(p.AllowSkills) > 0 && !denied && !matchesAny(p.AllowSkills, m.Name) {
		add("skill.not_allowed", fmt.Sprintf("Skill %q is not on the project allow list.", m.Name))
	}

	// Network permissions.
	for _, n := range m.Permissions.Network {
		if !networkAllowed(n, p.AllowedPermissions.Network) {
			add("permission.network", fmt.Sprintf("Network access to %q is not allowed by policy.", n))
		}
	}
	// Filesystem read and write permissions.
	for _, pat := range m.Permissions.Filesystem.Read {
		if !patternAllowed(pat, p.AllowedPermissions.Filesystem.Read) {
			add("permission.filesystem.read", fmt.Sprintf("Read pattern %q is not covered by policy.", pat))
		}
	}
	for _, pat := range m.Permissions.Filesystem.Write {
		if !patternAllowed(pat, p.AllowedPermissions.Filesystem.Write) {
			add("permission.filesystem.write", fmt.Sprintf("Write pattern %q is not covered by policy.", pat))
		}
	}
	if m.Permissions.Shell && !p.AllowedPermissions.Shell {
		add("permission.shell", "Shell access is not allowed by policy.")
	}
	for _, e := range m.Permissions.Env {
		if !envAllowed(e, p.AllowedPermissions.Env) {
			add("permission.env", fmt.Sprintf("Environment variable %q is not allowed by policy.", e))
		}
	}
	return d
}

func matchesAny(patterns []string, value string) bool {
	for _, pat := range patterns {
		if glob.Match(pat, value) {
			return true
		}
	}
	return false
}

func networkAllowed(entry string, allowed []string) bool {
	host, _, err := manifest.SplitNetworkEntry(entry)
	if err != nil {
		return false
	}
	host = strings.ToLower(host)
	for _, a := range allowed {
		if a == "*" {
			return true
		}
		ah, _, aerr := manifest.SplitNetworkEntry(a)
		if aerr != nil {
			continue
		}
		ah = strings.ToLower(ah)
		if ah == host {
			return true
		}
		if strings.HasPrefix(ah, "*.") {
			base := ah[2:]
			if host == base || strings.HasSuffix(host, "."+base) {
				return true
			}
		}
	}
	return false
}

// patternAllowed reports whether every path matched by declared is also matched
// by at least one allowed pattern. It is conservative: when unsure it denies.
func patternAllowed(declared string, allowed []string) bool {
	for _, a := range allowed {
		if a == "**" || a == "**/*" || a == declared {
			return true
		}
		if strings.HasSuffix(a, "/**") {
			prefix := strings.TrimSuffix(a, "/**")
			base := glob.Base(declared)
			if base == prefix || strings.HasPrefix(base, prefix+"/") {
				return true
			}
			// An exact allowed directory path inside the allowed subtree.
			if !strings.ContainsAny(declared, "*?") && (declared == prefix || strings.HasPrefix(declared, prefix+"/")) {
				return true
			}
		}
		if !strings.Contains(declared, "**") && glob.Match(a, glob.Base(declared)) {
			return true
		}
	}
	return false
}

func envAllowed(name string, allowed []string) bool {
	for _, a := range allowed {
		if a == "*" || a == name {
			return true
		}
	}
	return false
}
