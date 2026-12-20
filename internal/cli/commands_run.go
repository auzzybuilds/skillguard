package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/verkstaddev/skillguard/internal/bundle"
	"github.com/verkstaddev/skillguard/internal/manifest"
	"github.com/verkstaddev/skillguard/internal/policy"
	"github.com/verkstaddev/skillguard/internal/runner"
	"github.com/verkstaddev/skillguard/internal/scanner"
	"github.com/verkstaddev/skillguard/internal/semver"
	"github.com/verkstaddev/skillguard/internal/signing"
	"github.com/verkstaddev/skillguard/internal/skillfs"
	"github.com/verkstaddev/skillguard/internal/store"
)

// ---- install ----

type installOutput struct {
	Name       string             `json:"name"`
	Version    string             `json:"version"`
	Path       string             `json:"path,omitempty"`
	Allowed    bool               `json:"allowed"`
	Blocked    bool               `json:"blocked"`
	RiskScore  int                `json:"riskScore"`
	RiskLevel  string             `json:"riskLevel"`
	Policy     string             `json:"policy"`
	Violations []policy.Violation `json:"violations"`
	Files      int                `json:"files,omitempty"`
}

func (a *App) resolvePolicy(flagValue string) (*policy.Policy, string, error) {
	if flagValue != "" {
		p, err := policy.Load(a.cleanPath(flagValue))
		if err != nil {
			return nil, flagValue, err
		}
		return p, flagValue, nil
	}
	defaultPath := filepath.Join(a.absDir(), manifest.PolicyFileName)
	if _, err := os.Stat(defaultPath); err == nil {
		p, err := policy.Load(defaultPath)
		if err != nil {
			return nil, manifest.PolicyFileName, err
		}
		return p, manifest.PolicyFileName, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, manifest.PolicyFileName, err
	}
	p := policy.DefaultPolicy()
	return &p, "built-in default", nil
}

func (a *App) cmdInstall(args []string) error {
	fs := a.newFlagSet("install", "Fetch, verify, policy-check and install a skill into this project.",
		"  skillguard install release-notes\n  skillguard install release-notes@1.2.0 --dir .skillguard/skills\n  skillguard install release-notes --policy ./strict.policy.json")
	dirFlag := fs.String("dir", filepath.Join(".skillguard", "skills"), "directory where installed skills are stored")
	policyFlag := fs.String("policy", "", "policy file (default: ./skillguard.policy.json, or the built-in default policy)")
	force := fs.Bool("force", false, "replace an existing installation of the same version")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("install", err)
		}
		return nil
	}
	if fs.NArg() != 1 {
		return fail(1, "usage: skillguard install [flags] <name>[@<version>]")
	}
	name, version, _ := strings.Cut(strings.TrimSpace(fs.Arg(0)), "@")
	if !manifest.ValidName(name) {
		return fail(1, "invalid skill name %q", name)
	}
	if version != "" && !semver.Valid(version) {
		return fail(1, "invalid semantic version %q in %q", version, fs.Arg(0))
	}
	c, server := a.client()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	if version == "" {
		detail, err := c.getSkill(ctx, name)
		if err != nil {
			if ae := (*apiError)(nil); errors.As(err, &ae) && ae.Status == http.StatusNotFound {
				return fail(1, "skill %q was not found in %s", name, server)
			}
			return err
		}
		version = detail.Summary.Latest
		if version == "" {
			return fail(1, "every version of %q is yanked; specify a version only if you know it was not yanked", name)
		}
	}
	rec, err := c.getVersion(ctx, name, version)
	if err != nil {
		if ae := (*apiError)(nil); errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			return fail(1, "%s@%s was not found in %s", name, version, server)
		}
		return err
	}
	if rec.Yanked {
		reason := rec.YankReason
		if reason == "" {
			reason = "no reason recorded"
		}
		return fail(3, "%s@%s was yanked and cannot be installed (%s)", name, version, reason)
	}

	// Verify the publisher key against the registry trust store before policy.
	var trustedKey *signing.PublicKey
	sigVerified := false
	sigDetail := ""
	if rec.Manifest.Signature == nil {
		sigDetail = "manifest is not signed"
	} else {
		keys, kerr := c.listKeys(ctx)
		if kerr != nil {
			return fmt.Errorf("fetch trusted publisher keys: %w", kerr)
		}
		for i := range keys {
			if keys[i].KeyID == rec.Manifest.Signature.KeyID {
				k := keys[i]
				trustedKey = &k
				break
			}
		}
		if trustedKey == nil {
			sigDetail = fmt.Sprintf("signing key %s is not trusted by the registry", rec.KeyID)
		} else if _, verr := signing.VerifyManifestWithKey(&rec.Manifest, trustedKey.PublicKey); verr != nil {
			sigDetail = "signature verification failed: " + verr.Error()
		} else {
			sigVerified = true
		}
	}

	pol, policySource, err := a.resolvePolicy(*policyFlag)
	if err != nil {
		return err
	}
	decision := pol.Check(&rec.Manifest, rec.Scan.RiskScore, sigVerified)
	if !sigVerified {
		code := "signature.invalid"
		if trustedKey == nil && rec.Manifest.Signature != nil {
			code = "signature.untrusted"
		}
		decision.Allowed = false
		decision.Violations = append(decision.Violations, policy.Violation{Code: code, Message: sigDetail})
	}
	out := installOutput{
		Name: name, Version: version, Allowed: decision.Allowed, Blocked: !decision.Allowed,
		RiskScore: rec.Scan.RiskScore, RiskLevel: rec.Scan.RiskLevel, Policy: policySource,
		Violations: decision.Violations, Files: len(rec.Manifest.Files),
	}
	if !decision.Allowed {
		detail := "blocked by policy"
		if len(decision.Violations) > 0 {
			detail += ": " + decision.Violations[0].Message
		}
		a.auditBestEffort(map[string]any{
			"action": "install", "skill": name, "version": version, "outcome": "denied", "detail": detail,
			"metadata": map[string]any{"riskScore": rec.Scan.RiskScore, "riskLevel": rec.Scan.RiskLevel, "policy": policySource, "violations": len(decision.Violations)},
		})
		if a.JSON {
			_ = a.emitJSON(out)
		} else {
			a.outf("%s %s\n", a.red("Install blocked"), a.bold(name+"@"+version))
			a.outf("  Risk    %s %s\n", a.riskBadge(rec.Scan.RiskLevel, rec.Scan.RiskScore), a.dim("("+rec.Scan.Summary+")"))
			a.outf("  Policy  %s\n", policySource)
			for _, v := range decision.Violations {
				a.outf("  %s  %s  %s\n", a.red("DENY"), a.cyan(v.Code), v.Message)
			}
		}
		return silentExit(3)
	}

	// Download and independently verify the bundle before touching the target.
	data, headers, err := c.getBundle(ctx, name, version)
	if err != nil {
		return err
	}
	if expected := headers.Get("X-SkillGuard-Bundle-SHA256"); expected != "" && expected != manifest.SHA256Hex(data) {
		a.auditBestEffort(map[string]any{"action": "install", "skill": name, "version": version, "outcome": "error", "detail": "bundle digest does not match the X-SkillGuard-Bundle-SHA256 header"})
		return fail(2, "bundle digest mismatch for %s@%s: server header and downloaded bytes disagree", name, version)
	}
	b, err := bundle.ReadBytes(data)
	if err != nil {
		a.auditBestEffort(map[string]any{"action": "install", "skill": name, "version": version, "outcome": "error", "detail": "bundle verification failed: " + err.Error()})
		return fail(2, "downloaded bundle is invalid: %v", err)
	}
	if _, err := signing.VerifyManifestWithKey(b.Manifest, trustedKey.PublicKey); err != nil {
		a.auditBestEffort(map[string]any{"action": "install", "skill": name, "version": version, "outcome": "error", "detail": "bundle signature verification failed"})
		return fail(2, "downloaded bundle signature is invalid: %v", err)
	}
	bDigest, _ := b.Manifest.Digest()
	rDigest, _ := rec.Manifest.Digest()
	if bDigest != rDigest || b.Manifest.Signature == nil || rec.Manifest.Signature == nil || *b.Manifest.Signature != *rec.Manifest.Signature {
		a.auditBestEffort(map[string]any{"action": "install", "skill": name, "version": version, "outcome": "error", "detail": "downloaded bundle manifest differs from the registry metadata"})
		return fail(2, "downloaded bundle manifest does not match the registry version record for %s@%s", name, version)
	}

	skillsDir := a.cleanPath(*dirFlag)
	target := filepath.Join(skillsDir, name, version)
	if _, err := os.Stat(target); err == nil && !*force {
		return fail(1, "%s@%s is already installed at %s (use --force to reinstall)", name, version, target)
	}
	if err := extractBundle(b, skillsDir, name, version, *force); err != nil {
		a.auditBestEffort(map[string]any{"action": "install", "skill": name, "version": version, "outcome": "error", "detail": "extract failed: " + err.Error()})
		return err
	}
	out.Path = target
	if a.JSON {
		return a.emitJSON(out)
	}
	a.outf("%s %s\n", a.green("Installed"), a.bold(name+"@"+version))
	a.outf("  Path      %s\n", target)
	a.outf("  Risk      %s %s\n", a.riskBadge(rec.Scan.RiskLevel, rec.Scan.RiskScore), a.dim("("+rec.Scan.Summary+")"))
	a.outf("  Signature %s %s\n", a.green("verified"), a.dim("key "+store.HexPrefix(trustedKey.KeyID, 8)))
	a.outf("  Policy    %s %s\n", a.green("passed"), a.dim("("+policySource+", max risk "+fmt.Sprintf("%d", pol.MaxRiskScore)+")"))
	a.outf("  Files     %d extracted\n", len(b.Files))
	rel, rerr := filepath.Rel(a.absDir(), target)
	if rerr != nil || strings.HasPrefix(rel, "..") {
		rel = target
	}
	a.outf("\nRun it with: %s\n", a.cyan("skillguard run "+rel))
	return nil
}

// extractBundle writes a verified bundle to a temporary directory and renames
// it into place, so a failed install never leaves a partial skill behind.
func extractBundle(b *bundle.Bundle, skillsDir, name, version string, force bool) error {
	if err := os.MkdirAll(skillsDir, 0o755); err != nil {
		return fmt.Errorf("create skills directory: %w", err)
	}
	tmp, err := os.MkdirTemp(skillsDir, ".install-*")
	if err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	defer os.RemoveAll(tmp)
	paths := make([]string, 0, len(b.Files))
	for p := range b.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if err := manifest.ValidateFilePath(p); err != nil {
			return fmt.Errorf("refusing unsafe bundle path %q: %w", p, err)
		}
		dst := filepath.Join(tmp, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return fmt.Errorf("create directory for %q: %w", p, err)
		}
		if err := os.WriteFile(dst, b.Files[p], 0o644); err != nil {
			return fmt.Errorf("write %q: %w", p, err)
		}
	}
	mdata, err := json.MarshalIndent(b.Manifest, "", "  ")
	if err != nil {
		return err
	}
	mdata = append(mdata, '\n')
	if err := os.WriteFile(filepath.Join(tmp, manifest.FileName), mdata, 0o644); err != nil {
		return fmt.Errorf("write manifest: %w", err)
	}
	target := filepath.Join(skillsDir, name, version)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	if force {
		_ = os.RemoveAll(target)
	}
	if err := os.Rename(tmp, target); err != nil {
		return fmt.Errorf("activate installed skill: %w", err)
	}
	return nil
}

// ---- verify ----

type verifyCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

type verifyReport struct {
	Subject   string        `json:"subject"`
	Name      string        `json:"name,omitempty"`
	Version   string        `json:"version,omitempty"`
	Passed    bool          `json:"passed"`
	Checks    []verifyCheck `json:"checks"`
	RiskScore int           `json:"riskScore,omitempty"`
	RiskLevel string        `json:"riskLevel,omitempty"`
}

func buildVerifyReport(ctx context.Context, path, keyFlag, policyFlag string, c *apiClient) (*verifyReport, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	report := &verifyReport{Subject: path, Checks: []verifyCheck{}}
	var (
		m     *manifest.Manifest
		files map[string][]byte
	)
	add := func(name string, passed bool, detail string) {
		report.Checks = append(report.Checks, verifyCheck{Name: name, Passed: passed, Detail: detail})
	}
	if info.IsDir() {
		loaded, _, lerr := skillfs.LoadManifest(path)
		if lerr != nil {
			add("Manifest structure", false, lerr.Error())
			add("Payload files", false, "not checked because the manifest could not be loaded")
			report.Passed = false
			return report, nil
		}
		m = loaded
		report.Name, report.Version = m.Name, m.Version
		if verr := m.Validate(); verr != nil {
			add("Manifest structure", false, verr.Error())
		} else {
			add("Manifest structure", true, "skillguard.json is valid")
		}
		paths, derr := skillfs.Discover(path)
		if derr != nil {
			add("Payload files", false, derr.Error())
		} else if read, rerr := skillfs.ReadFiles(path, paths); rerr != nil {
			add("Payload files", false, rerr.Error())
		} else {
			files = read
			if ferr := bundle.VerifyFiles(m, files); ferr != nil {
				add("Payload files", false, ferr.Error())
			} else {
				add("Payload files", true, fmt.Sprintf("%d file(s), %s match manifest SHA-256 digests", len(files), humanBytes(m.TotalSize())))
			}
		}
	} else {
		b, berr := bundle.ReadFile(path)
		if berr != nil {
			add("Bundle structure", false, berr.Error())
			add("Manifest structure", false, "not checked because the bundle could not be read")
			add("Payload files", false, "not checked because the bundle could not be read")
			report.Passed = false
			return report, nil
		}
		m, files = b.Manifest, b.Files
		report.Name, report.Version = m.Name, m.Version
		add("Bundle structure", true, "tar.gz entries are safe and within limits")
		add("Manifest structure", true, "skillguard.json is valid")
		add("Payload files", true, fmt.Sprintf("%d file(s), %s match manifest SHA-256 digests", len(files), humanBytes(m.TotalSize())))
	}

	// Signature check.
	sigOK := false
	sigDetail := ""
	if m.Signature == nil {
		sigDetail = "manifest is not signed"
	} else if keyFlag != "" {
		k, kerr := signing.LoadKeyFile(aClean(keyFlag))
		if kerr != nil {
			sigDetail = "cannot load verification key: " + kerr.Error()
		} else if _, verr := signing.VerifyManifestWithKey(m, k.PublicKey); verr != nil {
			sigDetail = "signature invalid: " + verr.Error()
		} else {
			sigOK = true
			sigDetail = fmt.Sprintf("ed25519 signature valid (key %s, supplied with --key)", store.HexPrefix(k.KeyID, 8))
		}
	} else {
		keys, kerr := c.listKeys(ctx)
		if kerr != nil {
			sigDetail = "cannot fetch trusted keys: " + kerr.Error()
		} else {
			var trusted *signing.PublicKey
			for i := range keys {
				if keys[i].KeyID == m.Signature.KeyID {
					trusted = &keys[i]
					break
				}
			}
			if trusted == nil {
				sigDetail = fmt.Sprintf("signing key %s is not in the registry trust store", m.Signature.KeyID)
			} else if _, verr := signing.VerifyManifestWithKey(m, trusted.PublicKey); verr != nil {
				sigDetail = "signature invalid: " + verr.Error()
			} else {
				sigOK = true
				sigDetail = fmt.Sprintf("ed25519 signature valid (key %s, trusted by registry)", store.HexPrefix(trusted.KeyID, 8))
			}
		}
	}
	add("Signature", sigOK, sigDetail)

	// Optional policy check.
	if policyFlag != "" {
		pol, perr := policy.Load(aClean(policyFlag))
		if perr != nil {
			add("Policy", false, "cannot load policy: "+perr.Error())
		} else {
			scan := scanner.ScanManifest(m, files)
			report.RiskScore, report.RiskLevel = scan.RiskScore, scan.RiskLevel
			dec := pol.Check(m, scan.RiskScore, sigOK)
			if dec.Allowed {
				add("Policy", true, fmt.Sprintf("risk %d <= %d; permissions are within policy (%s)", scan.RiskScore, pol.MaxRiskScore, policyFlag))
			} else {
				msgs := make([]string, 0, len(dec.Violations))
				for _, v := range dec.Violations {
					msgs = append(msgs, v.Code+": "+v.Message)
				}
				add("Policy", false, strings.Join(msgs, "; "))
			}
		}
	}
	report.Passed = len(report.Checks) > 0
	for _, ck := range report.Checks {
		if !ck.Passed {
			report.Passed = false
		}
	}
	return report, nil
}

// aClean resolves a path relative to the current App directory without needing
// an App receiver in helpers.
var aClean = func(p string) string {
	if p == "" {
		return "."
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	wd, err := os.Getwd()
	if err != nil {
		return p
	}
	return filepath.Join(wd, p)
}

func (a *App) cmdVerify(args []string) error {
	fs := a.newFlagSet("verify", "Verify manifest structure, file hashes and the ed25519 signature of a skill directory or .sguard bundle. Optionally evaluate a policy too.",
		"  skillguard verify .\n  skillguard verify dist/release-notes-1.2.0.sguard --key keys/auzzy.key.json\n  skillguard verify . --policy skillguard.policy.json")
	keyFlag := fs.String("key", "", "public or private key file to verify the signature (default: trusted keys from the registry)")
	policyFlag := fs.String("policy", "", "also evaluate this policy file against the skill")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("verify", err)
		}
		return nil
	}
	if fs.NArg() > 1 {
		return fail(1, "verify accepts at most one path argument")
	}
	target := "."
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	}
	targetPath := a.cleanPath(target)
	keyPath := ""
	if *keyFlag != "" {
		keyPath = a.cleanPath(*keyFlag)
	}
	policyPath := ""
	if *policyFlag != "" {
		policyPath = a.cleanPath(*policyFlag)
	}
	c, _ := a.client()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	report, err := buildVerifyReport(ctx, targetPath, keyPath, policyPath, c)
	if err != nil {
		return err
	}
	report.Subject = target
	outcome := "ok"
	if !report.Passed {
		outcome = "error"
	}
	detail := "verification passed"
	if !report.Passed {
		for _, ck := range report.Checks {
			if !ck.Passed {
				detail = "verification failed: " + ck.Name + ": " + ck.Detail
				break
			}
		}
	}
	a.auditBestEffort(map[string]any{"action": "verify", "skill": report.Name, "version": report.Version, "outcome": outcome, "detail": truncate(detail, 240)})
	if a.JSON {
		if err := a.emitJSON(report); err != nil {
			return err
		}
	} else {
		title := target
		if report.Name != "" {
			title = fmt.Sprintf("%s (%s@%s)", target, report.Name, report.Version)
		}
		a.outf("%s\n", a.bold("Verification: "+title))
		for _, ck := range report.Checks {
			detailText := ck.Detail
			if !ck.Passed {
				detailText = a.red(detailText)
			}
			a.outf("  [%s] %-20s %s\n", a.okMark(ck.Passed), ck.Name, detailText)
		}
		if report.Passed {
			a.outf("\n%s\n", a.green("Result: PASS — package is intact and signed by a trusted key."))
		} else {
			a.outf("\n%s\n", a.red("Result: FAIL — do not install or run this package."))
		}
	}
	if !report.Passed {
		return silentExit(2)
	}
	return nil
}

// ---- scan ----

func riskBar(score int, color func(string, string) string) string {
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	filled := int((score*24 + 50) / 100)
	code := ansiGreen
	switch scanner.RiskLevel(score) {
	case scanner.RiskMinimal:
		code = ansiGray
	case scanner.RiskMedium:
		code = ansiYellow
	case scanner.RiskHigh:
		code = ansiRed
	case scanner.RiskCritical:
		code = "\x1b[1;31m"
	}
	return color(code, strings.Repeat("█", filled)) + color(ansiGray, strings.Repeat("░", 24-filled))
}

func formatScanPretty(res scanner.Result, subject string, colorize func(code, s string) string, bold func(string) string, dim func(string) string, badge func(string, int) string, sev func(string) string) string {
	var b strings.Builder
	if subject != "" {
		fmt.Fprintf(&b, "%s\n", bold("SkillGuard trust report: "+subject))
	} else {
		fmt.Fprintf(&b, "%s\n", bold("SkillGuard trust report"))
	}
	fmt.Fprintf(&b, "  Risk  %s  %s  %s\n", badge(res.RiskLevel, res.RiskScore), riskBar(res.RiskScore, colorize), res.Summary)
	p := res.Permissions
	fmt.Fprintf(&b, "  Perms network=%s read=%s write=%s shell=%t env=%s\n", listOrNone(p.Network), listOrNone(p.FilesystemRead), listOrNone(p.FilesystemWrite), p.Shell, listOrNone(p.Env))
	if len(res.Findings) > 0 {
		fmt.Fprintf(&b, "\n%s (%d)\n", bold("Findings"), len(res.Findings))
		for _, f := range res.Findings {
			loc := f.File
			if f.Line > 0 {
				loc += fmt.Sprintf(":%d", f.Line)
			}
			if len(f.AdditionalLines) > 0 {
				loc += fmt.Sprintf(" (+%d more line(s))", len(f.AdditionalLines))
			}
			fmt.Fprintf(&b, "\n  [%s] %s  %s  %s\n", sev(string(f.Severity)), colorize(ansiCyan, f.RuleID), bold(f.Title), dim(fmt.Sprintf("+%d risk · %s", f.RiskPoints, loc)))
			fmt.Fprintf(&b, "    %s\n", f.Message)
			if f.Evidence != "" {
				fmt.Fprintf(&b, "    %s\n", dim("↳ "+f.Evidence))
			}
			if f.Remediation != "" {
				fmt.Fprintf(&b, "    %s %s\n", dim("Fix:"), f.Remediation)
			}
		}
	} else {
		fmt.Fprintf(&b, "\n  %s\n", colorize(ansiGreen, "No findings: no known injection, hidden content, dangerous instruction or permission concern."))
	}
	fmt.Fprintf(&b, "\n  Scanned %d file(s), %s in %d ms · %d checks · scanner v%s", res.FilesScanned, humanBytes(res.BytesScanned), res.DurationMS, res.RulesEvaluated, res.ScannerVersion)
	if res.Truncated {
		b.WriteString(" · input was truncated")
	}
	b.WriteByte('\n')
	return b.String()
}

func listOrNone(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	return "[" + strings.Join(items, ", ") + "]"
}

func parseFailOn(value string) (func(scanner.Result) bool, string, error) {
	v := strings.TrimSpace(strings.ToLower(value))
	if v == "" {
		return nil, "", nil
	}
	if strings.HasPrefix(v, "score:") {
		n, err := strconvAtoi(strings.TrimPrefix(v, "score:"))
		if err != nil || n < 0 || n > 100 {
			return nil, "", fmt.Errorf("--fail-on score:N needs N between 0 and 100")
		}
		return func(r scanner.Result) bool { return r.RiskScore >= n }, fmt.Sprintf("risk score >= %d", n), nil
	}
	rank := map[string]int{"minimal": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	want, ok := rank[v]
	if !ok {
		return nil, "", fmt.Errorf("--fail-on must be minimal, low, medium, high, critical or score:N")
	}
	return func(r scanner.Result) bool { return rank[r.RiskLevel] >= want }, "risk level >= " + v, nil
}

func (a *App) cmdScan(args []string) error {
	fs := a.newFlagSet("scan", "Scan a skill directory, .sguard bundle or single file for trust and safety risks.",
		"  skillguard scan examples/malicious/prompt-override\n  skillguard scan --format sarif --output scan.sarif .\n  skillguard scan --format json --fail-on high .")
	format := fs.String("format", "pretty", "output format: pretty, json or sarif")
	output := fs.String("output", "", "write the report to this file instead of stdout")
	failOn := fs.String("fail-on", "", "exit 2 when risk reaches this level: minimal, low, medium, high, critical, or score:N")
	if shown, err := parseFlags(fs, args); err != nil || shown {
		if err != nil {
			return flagError("scan", err)
		}
		return nil
	}
	fmtName := strings.ToLower(strings.TrimSpace(*format))
	formatSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "format" {
			formatSet = true
		}
	})
	if a.JSON && !formatSet {
		fmtName = "json"
	}
	if fmtName != "pretty" && fmtName != "json" && fmtName != "sarif" {
		return fail(1, "--format must be pretty, json or sarif")
	}
	shouldFail, failDesc, err := parseFailOn(*failOn)
	if err != nil {
		return fail(1, "%v", err)
	}
	if fs.NArg() > 1 {
		return fail(1, "scan accepts at most one path argument")
	}
	target := "."
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	}
	targetPath := a.cleanPath(target)
	info, err := os.Stat(targetPath)
	if err != nil {
		return fmt.Errorf("open %q: %w", target, err)
	}
	var res scanner.Result
	if info.IsDir() {
		res, err = scanner.ScanDirectory(targetPath)
		if err != nil {
			return err
		}
	} else {
		if strings.HasSuffix(strings.ToLower(targetPath), bundle.Extension) {
			b, berr := bundle.ReadFile(targetPath)
			if berr != nil {
				return berr
			}
			res = scanner.ScanManifest(b.Manifest, b.Files)
		} else {
			if info.Size() > manifest.MaxFileSize {
				return fail(1, "%q is %d bytes (max %d)", target, info.Size(), manifest.MaxFileSize)
			}
			data, rerr := os.ReadFile(targetPath)
			if rerr != nil {
				return fmt.Errorf("read %q: %w", target, rerr)
			}
			display := filepath.Base(targetPath)
			if rel, rerr := filepath.Rel(a.absDir(), targetPath); rerr == nil && !strings.HasPrefix(rel, "..") {
				display = filepath.ToSlash(rel)
			}
			res = scanner.ScanFiles([]scanner.FileInput{{Path: display, Data: data}}, nil)
		}
	}

	var rendered []byte
	switch fmtName {
	case "json":
		rendered, err = json.MarshalIndent(res, "", "  ")
		rendered = append(rendered, '\n')
	case "sarif":
		rendered, err = scanner.SARIF(res)
		rendered = append(rendered, '\n')
	default:
		subject := target
		if res.FilesScanned > 0 {
			subject = fmt.Sprintf("%s  (%d files)", target, res.FilesScanned)
		}
		rendered = []byte(formatScanPretty(res, subject, a.color, a.bold, a.dim, a.riskBadge, a.sevLabel))
	}
	if err != nil {
		return err
	}
	if *output != "" {
		outPath := a.cleanPath(*output)
		if err := writeFileAtomic(outPath, rendered, 0o644); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
		if !a.JSON {
			a.outf("Wrote %s report to %s\n", fmtName, outPath)
		}
	} else {
		if _, err := a.Out.Write(rendered); err != nil {
			return err
		}
	}
	if shouldFail != nil && shouldFail(res) {
		a.errf("%s risk %d/100 (%s) meets the failure threshold (%s)\n", a.red("scan gate failed:"), res.RiskScore, res.RiskLevel, failDesc)
		return silentExit(2)
	}
	return nil
}

func strconvAtoi(s string) (int, error) {
	n := 0
	if s == "" {
		return 0, errors.New("empty number")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errors.New("not a number")
		}
		n = n*10 + int(r-'0')
		if n > 1<<30 {
			return 0, errors.New("number too large")
		}
	}
	return n, nil
}

// ---- run ----

func (a *App) resolveRunSkillDir(input string) (string, error) {
	if input == "" {
		input = "."
	}
	base := filepath.Join(a.absDir(), ".skillguard", "skills")
	if st, err := os.Stat(a.cleanPath(input)); err == nil {
		if !st.IsDir() {
			return "", fmt.Errorf("%q is not a directory", input)
		}
		return a.cleanPath(input), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	// Try an installed skill: name or name@version.
	name, version, hasVersion := strings.Cut(input, "@")
	if !manifest.ValidName(name) {
		return "", fmt.Errorf("skill directory %q does not exist and %q is not a valid installed skill name", input, input)
	}
	if hasVersion {
		if !semver.Valid(version) {
			return "", fmt.Errorf("invalid version %q in %q", version, input)
		}
		dir := filepath.Join(base, name, version)
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir, nil
		}
		return "", fmt.Errorf("installed skill %s@%s was not found at %s", name, version, dir)
	}
	entries, err := os.ReadDir(filepath.Join(base, name))
	if err != nil {
		return "", fmt.Errorf("%q is not a directory and no installed skill named %q exists (run 'skillguard install %s' first)", input, name, name)
	}
	best := ""
	for _, e := range entries {
		if !e.IsDir() || !semver.Valid(e.Name()) {
			continue
		}
		if _, err := os.Stat(filepath.Join(base, name, e.Name(), manifest.FileName)); err != nil {
			continue
		}
		if best == "" || semver.CompareStrings(e.Name(), best) > 0 {
			best = e.Name()
		}
	}
	if best == "" {
		return "", fmt.Errorf("no installed versions of %q were found at %s", name, filepath.Join(base, name))
	}
	return filepath.Join(base, name, best), nil
}

func (a *App) cmdRun(args []string) error {
	// Split at "--" so arguments after it go to the skill untouched.
	flagArgs, skillArgsAfterDash := args, []string(nil)
	for i, arg := range args {
		if arg == "--" {
			flagArgs, skillArgsAfterDash = args[:i], args[i+1:]
			break
		}
	}
	fs := a.newFlagSet("run", "Run a skill with its declared permissions enforced by a Linux sandbox. In auto mode, falls back to a dry-run plan when the sandbox is unavailable. Arguments after -- are passed to the skill.",
		"  skillguard run .\n  skillguard run release-notes@1.2.0 --output ./out --work ./workspace\n  skillguard run --mode dry-run . -- --verbose")
	mode := fs.String("mode", "auto", "execution mode: auto, sandbox or dry-run")
	output := fs.String("output", filepath.Join(".skillguard", "output"), "host directory that receives declared writable paths")
	work := fs.String("work", ".", "work directory whose declared filesystem.read files are copied into the sandbox")
	timeout := fs.Duration("timeout", 10*time.Second, "wall-clock limit (100ms-10m)")
	memory := fs.Int("memory", 256, "address-space limit in MB (16-8192)")
	cpus := fs.Int("cpus", 5, "CPU time limit in seconds (1-600)")
	outputLimit := fs.Int("output-limit", 256, "captured stdout/stderr limit per stream in KB (4-10240)")
	processes := fs.Int("processes", 64, "process limit (1-4096)")
	if shown, err := parseFlags(fs, flagArgs); err != nil || shown {
		if err != nil {
			return flagError("run", err)
		}
		return nil
	}
	pos := fs.Args()
	dirArg := "."
	if len(pos) > 0 {
		dirArg = pos[0]
	}
	skillArgs := append(append([]string{}, pos[1:]...), skillArgsAfterDash...)
	skillDir, err := a.resolveRunSkillDir(dirArg)
	if err != nil {
		return err
	}
	outputDir := a.cleanPath(*output)
	workDir := a.cleanPath(*work)
	res, err := runner.Run(runner.Request{
		SkillDir: skillDir, Args: skillArgs, WorkDir: workDir, OutputDir: outputDir,
		Mode: runner.Mode(*mode), Env: a.Env,
		Limits: runner.Limits{Timeout: *timeout, MemoryMB: *memory, CPUSeconds: *cpus, MaxOutputKB: *outputLimit, MaxProcesses: *processes},
	})
	if err != nil {
		return err
	}

	exitCode := 0
	outcome := "ok"
	if res.TimedOut {
		exitCode = 124
		outcome = "error"
	} else if res.ExitCode != 0 {
		exitCode = res.ExitCode
		if exitCode < 1 || exitCode > 125 {
			exitCode = 1
		}
		outcome = "error"
	}
	detail := ""
	if res.DryRun {
		detail = "dry-run plan generated; no code executed"
	} else {
		detail = fmt.Sprintf("run in %s exited %d in %d ms", res.Mode, res.ExitCode, res.DurationMS)
	}
	a.auditBestEffort(map[string]any{
		"action": "run", "skill": res.Name, "version": res.Version, "outcome": outcome, "detail": detail,
		"metadata": map[string]any{"mode": res.Mode, "dryRun": res.DryRun, "sandboxed": res.Sandboxed, "exitCode": res.ExitCode, "durationMs": res.DurationMS},
	})

	if a.JSON {
		if err := a.emitJSON(res); err != nil {
			return err
		}
	} else if res.DryRun {
		a.outf("%s %s — no code was executed\n", a.bold("Dry run:"), res.Name+"@"+res.Version)
		for _, w := range res.Warnings {
			a.outf("  %s %s\n", a.yellow("warning:"), w)
		}
		if res.Plan != nil {
			p := res.Plan
			a.outf("  Command   %s\n", strings.Join(p.Command, " "))
			a.outf("  Skill dir %s (read-only in sandbox)\n", p.SkillDir)
			a.outf("  Work dir  %s\n", p.WorkDir)
			a.outf("  Reads     %s\n", listOrNone(p.ReadFiles))
			a.outf("  Writes    %s %s\n", listOrNone(p.WritePaths), a.dim("→ "+p.OutputDir))
			a.outf("  Network   %s\n", listOrNone(p.NetworkHosts))
			a.outf("  Env       %s\n", listOrNone(p.Environment))
			a.outf("  Limits    %d ms wall · %d MB memory · %d s CPU · %d KB output · %d processes\n", p.TimeoutMS, p.MemoryMB, p.CPUSeconds, p.MaxOutputKB, p.MaxProcesses)
		}
	} else {
		exitLabel := a.green(fmt.Sprintf("exit %d", res.ExitCode))
		if res.ExitCode != 0 {
			exitLabel = a.red(fmt.Sprintf("exit %d", res.ExitCode))
		}
		a.outf("%s %s %s\n", a.green("Ran"), a.bold(res.Name+"@"+res.Version), a.dim("in "+res.Mode+" sandbox"))
		a.outf("  Result   %s · %d ms%s\n", exitLabel, res.DurationMS, map[bool]string{true: " · " + a.red("output truncated"), false: ""}[res.Truncated])
		if res.Stdout != "" {
			a.outf("\n%s\n%s", a.dim("stdout"), ensureTrailingNewline(res.Stdout))
		}
		if res.Stderr != "" {
			a.outf("\n%s\n%s", a.dim("stderr"), ensureTrailingNewline(res.Stderr))
		}
		if len(res.OutputFiles) > 0 {
			a.outf("\n%s\n", a.dim("Output files"))
			for _, f := range res.OutputFiles {
				a.outf("  %s\n", filepath.Join(outputDir, filepath.FromSlash(f)))
			}
		}
		if len(res.NetworkAllowed) > 0 {
			a.outf("\nNetwork allowed: %s\n", strings.Join(res.NetworkAllowed, ", "))
		}
		for _, w := range res.Warnings {
			a.outf("%s %s\n", a.yellow("warning:"), w)
		}
	}
	if exitCode != 0 {
		return silentExit(exitCode)
	}
	return nil
}

func ensureTrailingNewline(s string) string {
	if strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}
