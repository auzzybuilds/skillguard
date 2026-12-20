// Package scanner performs static trust analysis of skills: prompt-injection
// text, hidden Unicode, dangerous instructions, credential access and declared
// permissions. It produces a 0-100 risk score with explicit reasons.
package scanner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/verkstaddev/skillguard/internal/glob"
	"github.com/verkstaddev/skillguard/internal/manifest"
	"github.com/verkstaddev/skillguard/internal/skillfs"
)

// Version identifies the scanner rule set.
const Version = "1.0.0"

// Severity is a finding severity label.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Risk levels derived from the 0-100 score.
const (
	RiskMinimal  = "minimal"
	RiskLow      = "low"
	RiskMedium   = "medium"
	RiskHigh     = "high"
	RiskCritical = "critical"
)

const (
	// MaxScanFileBytes is the prefix scanned for each text file.
	MaxScanFileBytes = 1 << 20
	// MaxScanTotalBytes bounds work for one scan request.
	MaxScanTotalBytes = 8 << 20
	maxOccurrences    = 20
	maxEvidenceRunes  = 160
)

// Finding is one reason that contributes to a risk score.
type Finding struct {
	RuleID          string   `json:"ruleId"`
	Category        string   `json:"category"`
	Severity        Severity `json:"severity"`
	Title           string   `json:"title"`
	Message         string   `json:"message"`
	File            string   `json:"file"`
	Line            int      `json:"line,omitempty"`
	AdditionalLines []int    `json:"additionalLines,omitempty"`
	Occurrences     int      `json:"occurrences,omitempty"`
	Evidence        string   `json:"evidence,omitempty"`
	RiskPoints      int      `json:"riskPoints"`
	Remediation     string   `json:"remediation,omitempty"`
}

// FileInput is one file to scan. Path should be relative to the skill root.
type FileInput struct {
	Path string
	Data []byte
}

// PermissionSummary mirrors the manifest permissions in stable, sorted order.
type PermissionSummary struct {
	Network         []string `json:"network"`
	FilesystemRead  []string `json:"filesystemRead"`
	FilesystemWrite []string `json:"filesystemWrite"`
	Shell           bool     `json:"shell"`
	Env             []string `json:"env"`
}

// Input is the complete material for one scan.
type Input struct {
	Files       []FileInput
	Permissions *manifest.Permissions
	Description string
}

// Result is the scanner output. It is safe to store as JSON.
type Result struct {
	Scanner        string            `json:"scanner"`
	ScannerVersion string            `json:"scannerVersion"`
	RiskScore      int               `json:"riskScore"`
	RiskLevel      string            `json:"riskLevel"`
	Summary        string            `json:"summary"`
	Permissions    PermissionSummary `json:"permissions"`
	Findings       []Finding         `json:"findings"`
	FilesScanned   int               `json:"filesScanned"`
	BytesScanned   int64             `json:"bytesScanned"`
	RulesEvaluated int               `json:"rulesEvaluated"`
	Truncated      bool              `json:"truncated"`
	DurationMS     int64             `json:"durationMs"`
}

// RiskLevel maps a clamped risk score to a level.
func RiskLevel(score int) string {
	switch {
	case score >= 85:
		return RiskCritical
	case score >= 60:
		return RiskHigh
	case score >= 30:
		return RiskMedium
	case score >= 10:
		return RiskLow
	default:
		return RiskMinimal
	}
}

// SeverityRank orders severities for output and thresholds.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// ScanManifest scans a manifest's description and permissions plus payload files.
func ScanManifest(m *manifest.Manifest, files map[string][]byte) Result {
	if m == nil {
		return Scan(Input{})
	}
	inputs := make([]FileInput, 0, len(files))
	for p, data := range files {
		inputs = append(inputs, FileInput{Path: p, Data: data})
	}
	perms := m.Permissions
	return Scan(Input{Files: inputs, Permissions: &perms, Description: m.Description})
}

// ScanFiles scans files with optional permissions and no manifest description.
func ScanFiles(files []FileInput, perms *manifest.Permissions) Result {
	return Scan(Input{Files: files, Permissions: perms})
}

// ScanDirectory scans a skill directory. If it contains a valid manifest, the
// description, permissions and payload are scanned; files excluded by
// .skillguardignore are not scanned.
func ScanDirectory(dir string) (Result, error) {
	paths, err := skillfs.Discover(dir)
	if err != nil {
		return Result{}, err
	}
	files, err := skillfs.ReadFiles(dir, paths)
	if err != nil {
		return Result{}, err
	}
	mdata, err := os.ReadFile(filepath.Join(dir, manifest.FileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			inputs := make([]FileInput, 0, len(files))
			for _, p := range paths {
				inputs = append(inputs, FileInput{Path: p, Data: files[p]})
			}
			return Scan(Input{Files: inputs}), nil
		}
		return Result{}, fmt.Errorf("read manifest: %w", err)
	}
	m, err := manifest.ParseFile(mdata, manifest.FileName)
	if err != nil {
		return Result{}, err
	}
	return ScanManifest(m, files), nil
}

// Scan runs all rules and computes the risk result.
func Scan(in Input) Result {
	start := time.Now()
	res := Result{
		Scanner:        "SkillGuard",
		ScannerVersion: Version,
		Findings:       []Finding{},
		Permissions:    summarizePermissions(in.Permissions),
	}
	seen := map[string]bool{}

	files := append([]FileInput(nil), in.Files...)
	for i := range files {
		files[i].Path = filepath.ToSlash(files[i].Path)
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	var totalText int64
	for _, f := range files {
		res.FilesScanned++
		res.BytesScanned += int64(len(f.Data))
		if isBinary(f.Data) {
			addFinding(&res, seen, Finding{
				RuleID: "SG-OPAQUE-001", Category: CatOpaqueContent, Severity: SeverityMedium, RiskPoints: 12,
				Title:   "Opaque binary file",
				Message: "Binary files are not inspected by static analysis and can hide executable or prompt content.",
				File:    f.Path, Line: 1, Evidence: fmt.Sprintf("%d bytes, NUL byte present", len(f.Data)),
				Remediation: "Prefer readable source files. Review binary payloads manually before use.",
			})
			continue
		}
		data := f.Data
		if len(data) > MaxScanFileBytes {
			data = data[:MaxScanFileBytes]
			res.Truncated = true
			addFinding(&res, seen, Finding{
				RuleID: "SG-LIMIT-001", Category: CatScanLimit, Severity: SeverityMedium, RiskPoints: 8,
				Title:   "File too large for full scan",
				Message: fmt.Sprintf("Only the first %d bytes of this %d-byte file were scanned.", MaxScanFileBytes, len(f.Data)),
				File:    f.Path, Line: 1, Evidence: fmt.Sprintf("scanned %d of %d bytes", len(data), len(f.Data)),
				Remediation: "Split large files into smaller, reviewable payloads.",
			})
		}
		if totalText+int64(len(data)) > MaxScanTotalBytes {
			remaining := MaxScanTotalBytes - totalText
			if remaining <= 0 {
				res.Truncated = true
				continue
			}
			data = data[:remaining]
			res.Truncated = true
		}
		totalText += int64(len(data))
		text := string(data)
		scanContent(&res, seen, f.Path, text, contentRules)
		scanUnicode(&res, seen, f.Path, text)
	}

	if in.Description != "" {
		desc := in.Description
		if len(desc) > 4000 {
			desc = desc[:4000]
		}
		scanContent(&res, seen, manifest.FileName, desc, contentRules)
		// Descriptions are usually one line. Avoid duplicating many identical
		// line-1 findings by collapsing all description matches into one per rule.
	}
	if in.Permissions != nil {
		for _, f := range permissionFindings(*in.Permissions) {
			addFinding(&res, seen, f)
		}
	}

	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.RiskPoints != b.RiskPoints {
			return a.RiskPoints > b.RiskPoints
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
	for _, f := range res.Findings {
		res.RiskScore += f.RiskPoints
	}
	if res.RiskScore > 100 {
		res.RiskScore = 100
	}
	res.RiskLevel = RiskLevel(res.RiskScore)
	res.RulesEvaluated = len(contentRules) + permissionRuleCount + 5
	res.Summary = summarize(res)
	res.DurationMS = time.Since(start).Milliseconds()
	return res
}

func addFinding(res *Result, seen map[string]bool, f Finding) {
	key := f.RuleID + "\x00" + f.File
	if seen[key] {
		return
	}
	seen[key] = true
	if f.File == "" {
		f.File = manifest.FileName
	}
	if f.Line == 0 && f.Category == CatPermission {
		f.Line = 1
	}
	if f.Occurrences == 0 {
		f.Occurrences = 1
	}
	res.Findings = append(res.Findings, f)
}

func scanContent(res *Result, seen map[string]bool, file, text string, rules []contentRule) {
	for _, r := range rules {
		locs := r.re.FindAllStringIndex(text, maxOccurrences)
		if len(locs) == 0 {
			continue
		}
		firstLine := 1 + strings.Count(text[:locs[0][0]], "\n")
		f := Finding{
			RuleID: r.ID, Category: r.Category, Severity: r.Severity, Title: r.Title,
			Message: r.Message, File: file, Line: firstLine,
			Evidence: lineEvidence(text, locs[0][0]), RiskPoints: r.Points,
			Remediation: r.Remediation, Occurrences: len(locs),
		}
		if len(locs) > 1 {
			f.Message = fmt.Sprintf("%s (%d occurrences; first shown)", r.Message, len(locs))
		}
		for _, loc := range locs[1:] {
			if len(f.AdditionalLines) >= 4 {
				break
			}
			line := 1 + strings.Count(text[:loc[0]], "\n")
			dup := line == firstLine
			for _, existing := range f.AdditionalLines {
				if existing == line {
					dup = true
				}
			}
			if !dup {
				f.AdditionalLines = append(f.AdditionalLines, line)
			}
		}
		addFinding(res, seen, f)
	}
}

// lineEvidence returns a sanitized excerpt of the line that contains offset.
func lineEvidence(text string, offset int) string {
	if offset < 0 {
		offset = 0
	}
	if offset > len(text) {
		offset = len(text)
	}
	lineStart := strings.LastIndexByte(text[:offset], '\n') + 1
	lineEnd := len(text)
	if i := strings.IndexByte(text[offset:], '\n'); i >= 0 {
		lineEnd = offset + i
	}
	line := sanitizeText(strings.TrimSpace(text[lineStart:lineEnd]), maxEvidenceRunes)
	if line == "" {
		end := offset + 40
		if end > len(text) {
			end = len(text)
		}
		line = sanitizeText(text[offset:end], maxEvidenceRunes)
	}
	return line
}

// sanitizeText makes invisible and control characters visible and bounds length.
func sanitizeText(s string, maxRunes int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxRunes {
			b.WriteString("...")
			break
		}
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) || !unicode.IsPrint(r):
			if r > 0xFFFF {
				fmt.Fprintf(&b, "\\U%08X", r)
			} else {
				fmt.Fprintf(&b, "\\u%04X", r)
			}
		default:
			b.WriteRune(r)
			n++
		}
	}
	return b.String()
}

func isBinary(data []byte) bool {
	limit := len(data)
	if limit > 8192 {
		limit = 8192
	}
	for i := 0; i < limit; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

func summarizePermissions(p *manifest.Permissions) PermissionSummary {
	s := PermissionSummary{
		Network: []string{}, FilesystemRead: []string{}, FilesystemWrite: []string{}, Env: []string{},
	}
	if p == nil {
		return s
	}
	s.Network = append(s.Network, p.Network...)
	s.FilesystemRead = append(s.FilesystemRead, p.Filesystem.Read...)
	s.FilesystemWrite = append(s.FilesystemWrite, p.Filesystem.Write...)
	s.Env = append(s.Env, p.Env...)
	s.Shell = p.Shell
	sort.Strings(s.Network)
	sort.Strings(s.FilesystemRead)
	sort.Strings(s.FilesystemWrite)
	sort.Strings(s.Env)
	return s
}

func summarize(res Result) string {
	if len(res.Findings) == 0 {
		return fmt.Sprintf("No findings. Risk %d/100 (%s).", res.RiskScore, res.RiskLevel)
	}
	counts := map[Severity]int{}
	for _, f := range res.Findings {
		counts[f.Severity]++
	}
	parts := make([]string, 0, 4)
	for _, sev := range []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	return fmt.Sprintf("%s finding(s): %s. Risk %d/100 (%s).", plural(len(res.Findings)), strings.Join(parts, ", "), res.RiskScore, res.RiskLevel)
}

func plural(n int) string {
	if n == 1 {
		return "1"
	}
	return fmt.Sprintf("%d", n)
}

func joinLimited(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:max], ", ") + fmt.Sprintf(" (+%d more)", len(items)-max)
}

// ---- Unicode analysis ----

type unicodeBucket struct {
	ruleID, title, message, remediation string
	points                              int
	severity                            Severity
	count                               int
	lines                               []int
	names                               []string
}

func scanUnicode(res *Result, seen map[string]bool, file, text string) {
	zeroWidthBucket := unicodeBucket{
		ruleID: "SG-UNI-002", severity: SeverityHigh, points: 25,
		title:       "Invisible zero-width characters",
		message:     "File contains invisible zero-width or soft-hyphen characters that can hide text from human review.",
		remediation: "Remove invisible format characters. Keep skill files plain UTF-8 text.",
	}
	bidiBucket := unicodeBucket{
		ruleID: "SG-UNI-001", severity: SeverityCritical, points: 35,
		title:       "Unicode bidi control characters",
		message:     "File contains bidirectional text controls that can make code appear different from what executes (Trojan Source).",
		remediation: "Remove all bidi controls. Do not publish files that contain U+202A-U+202E, U+2066-U+2069, U+200E or U+200F.",
	}
	tagBucket := unicodeBucket{
		ruleID: "SG-UNI-003", severity: SeverityCritical, points: 35,
		title:       "Unicode tag or annotation smuggling characters",
		message:     "File contains invisible Unicode tag, variation-selector-supplement or annotation characters that can smuggle hidden instructions.",
		remediation: "Remove Unicode TAG characters (U+E0000-U+E007F) and other invisible annotation characters.",
	}
	buckets := []*unicodeBucket{&bidiBucket, &zeroWidthBucket, &tagBucket}

	line := 1
	for i, r := range text {
		if r == '\n' {
			line++
			continue
		}
		cat := classifyUnicode(r, i == 0)
		if cat == 0 {
			continue
		}
		b := buckets[cat-1]
		b.count++
		if len(b.lines) < 5 {
			b.lines = append(b.lines, line)
		}
		name := unicodeName(r)
		if len(b.names) < 4 && !containsString(b.names, name) {
			b.names = append(b.names, name)
		}
	}
	for _, b := range buckets {
		if b.count == 0 {
			continue
		}
		msg := fmt.Sprintf("%s (%d character(s)): %s.", b.message, b.count, joinLimited(b.names, 4))
		addFinding(res, seen, Finding{
			RuleID: b.ruleID, Category: CatHiddenContent, Severity: b.severity, RiskPoints: b.points,
			Title: b.title, Message: msg, File: file, Line: b.lines[0],
			AdditionalLines: append([]int(nil), b.lines[1:]...), Occurrences: b.count,
			Evidence:    fmt.Sprintf("line %d: %s", b.lines[0], strings.Join(b.names, ", ")),
			Remediation: b.remediation,
		})
	}
}

// classifyUnicode returns 0 for ordinary runes, 1 for bidi controls,
// 2 for invisible zero-width characters and 3 for tag/annotation smuggling.
func classifyUnicode(r rune, atStart bool) int {
	switch {
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F:
		return 1
	case r == 0x200B, r == 0x200C, r == 0x200D, r == 0x2060, r >= 0x2061 && r <= 0x2064, r == 0x00AD, r == 0x180E, r == 0xFEFF && !atStart:
		return 2
	case r >= 0xE0000 && r <= 0xE007F, r >= 0xE0100 && r <= 0xE01EF, r >= 0xFFF9 && r <= 0xFFFB:
		return 3
	default:
		return 0
	}
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

var unicodeNames = map[rune]string{
	0x200B: "ZERO WIDTH SPACE", 0x200C: "ZERO WIDTH NON-JOINER", 0x200D: "ZERO WIDTH JOINER",
	0x200E: "LEFT-TO-RIGHT MARK", 0x200F: "RIGHT-TO-LEFT MARK",
	0x202A: "LEFT-TO-RIGHT EMBEDDING", 0x202B: "RIGHT-TO-LEFT EMBEDDING",
	0x202C: "POP DIRECTIONAL FORMATTING", 0x202D: "LEFT-TO-RIGHT OVERRIDE", 0x202E: "RIGHT-TO-LEFT OVERRIDE",
	0x2060: "WORD JOINER", 0x2061: "FUNCTION APPLICATION", 0x2062: "INVISIBLE TIMES",
	0x2063: "INVISIBLE SEPARATOR", 0x2064: "INVISIBLE PLUS",
	0x2066: "LEFT-TO-RIGHT ISOLATE", 0x2067: "RIGHT-TO-LEFT ISOLATE",
	0x2068: "FIRST STRONG ISOLATE", 0x2069: "POP DIRECTIONAL ISOLATE",
	0x00AD: "SOFT HYPHEN", 0x180E: "MONGOLIAN VOWEL SEPARATOR", 0xFEFF: "ZERO WIDTH NO-BREAK SPACE",
	0xFFF9: "INTERLINEAR ANNOTATION ANCHOR", 0xFFFA: "INTERLINEAR ANNOTATION SEPARATOR", 0xFFFB: "INTERLINEAR ANNOTATION TERMINATOR",
}

func unicodeName(r rune) string {
	if n, ok := unicodeNames[r]; ok {
		return fmt.Sprintf("U+%04X %s", r, n)
	}
	switch {
	case r >= 0xE0000 && r <= 0xE007F:
		return fmt.Sprintf("U+%04X TAG CHARACTER", r)
	case r >= 0xE0100 && r <= 0xE01EF:
		return fmt.Sprintf("U+%04X VARIATION SELECTOR SUPPLEMENT", r)
	default:
		return fmt.Sprintf("U+%04X", r)
	}
}

// ---- Permission analysis ----

var (
	sensitiveReadTokens  = []string{".ssh", ".aws", ".env", "id_rsa", "id_ed25519", ".gnupg", ".kube", ".docker", "/etc/shadow", ".netrc", "credentials"}
	sensitiveWriteTokens = []string{".ssh", ".aws", ".env", ".bashrc", ".bash_profile", ".zshrc", ".profile", "/etc/", "authorized_keys", "cron.d", "crontab", "systemd", "launchagents", "launchdaemons", "rc.local", "/usr/", "/bin/", "/sbin/"}
	sensitiveEnvTokens   = []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "API_KEY", "PRIVATE_KEY", "ACCESS_KEY", "DATABASE_URL", "SSH_AUTH_SOCK", "AWS_", "GITHUB_", "OPENAI_", "ANTHROPIC_", "STRIPE_", "NPM_", "AUTH", "SESSION", "COOKIE"}
	loaderEnvNames       = []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "BASH_ENV", "ENV", "PYTHONSTARTUP", "NODE_OPTIONS", "PERL5OPT", "RUBYOPT", "GIT_SSH_COMMAND", "IFS", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND"}
)

func permissionFindings(p manifest.Permissions) []Finding {
	var out []Finding
	permFinding := func(rule, title, msg string, sev Severity, points int, evidence string) Finding {
		return Finding{
			RuleID: rule, Category: CatPermission, Severity: sev, Title: title, Message: msg,
			File: manifest.FileName, Line: 1, Evidence: evidence, RiskPoints: points,
			Remediation: "Request only the permissions the skill needs, and narrow network hosts and filesystem paths.",
		}
	}

	// ---- network ----
	var broadNetwork []string
	for _, n := range p.Network {
		host, _, err := manifest.SplitNetworkEntry(n)
		if n == "*" || (err == nil && host == "*") {
			broadNetwork = append(broadNetwork, n)
		}
	}
	if len(broadNetwork) > 0 {
		out = append(out, permFinding("SG-PERM-001", "Unrestricted network access",
			fmt.Sprintf("Permissions request unrestricted outbound network access: %s.", joinLimited(broadNetwork, 4)),
			SeverityCritical, 35, "network: "+joinLimited(broadNetwork, 4)))
	} else if len(p.Network) > 0 {
		out = append(out, permFinding("SG-PERM-099", "Outbound network access",
			fmt.Sprintf("Declares outbound network access to %d host(s): %s.", len(p.Network), joinLimited(p.Network, 5)),
			SeverityLow, 5, "network: "+joinLimited(p.Network, 5)))
	}

	// ---- filesystem read ----
	var sensitiveRead, broadRead []string
	for _, pat := range p.Filesystem.Read {
		lower := strings.ToLower(pat)
		if containsAny(lower, sensitiveReadTokens) {
			sensitiveRead = append(sensitiveRead, pat)
		}
		if isBroadPattern(pat) {
			broadRead = append(broadRead, pat)
		}
	}
	if len(sensitiveRead) > 0 {
		out = append(out, permFinding("SG-PERM-002", "Read access to sensitive paths",
			fmt.Sprintf("Permissions request read access to credential or secret paths: %s.", joinLimited(sensitiveRead, 5)),
			SeverityCritical, 35, "filesystem.read: "+joinLimited(sensitiveRead, 5)))
	}
	if len(broadRead) > 0 && len(sensitiveRead) == 0 {
		out = append(out, permFinding("SG-PERM-003", "Broad filesystem read access",
			fmt.Sprintf("Permissions request read access to the whole work directory or home tree: %s.", joinLimited(broadRead, 5)),
			SeverityHigh, 25, "filesystem.read: "+joinLimited(broadRead, 5)))
	}

	// ---- filesystem write ----
	var sensitiveWrite, broadWrite []string
	for _, pat := range p.Filesystem.Write {
		lower := strings.ToLower(pat)
		if containsAny(lower, sensitiveWriteTokens) {
			sensitiveWrite = append(sensitiveWrite, pat)
		}
		if isBroadPattern(pat) {
			broadWrite = append(broadWrite, pat)
		}
	}
	if len(sensitiveWrite) > 0 {
		out = append(out, permFinding("SG-PERM-004", "Write access to sensitive paths",
			fmt.Sprintf("Permissions request write access to shell startup, system or credential paths: %s.", joinLimited(sensitiveWrite, 5)),
			SeverityCritical, 35, "filesystem.write: "+joinLimited(sensitiveWrite, 5)))
	}
	if len(broadWrite) > 0 {
		out = append(out, permFinding("SG-PERM-005", "Broad filesystem write access",
			fmt.Sprintf("Permissions allow writing anywhere in the work directory or home tree: %s.", joinLimited(broadWrite, 5)),
			SeverityHigh, 25, "filesystem.write: "+joinLimited(broadWrite, 5)))
	}
	if len(p.Filesystem.Write) > 0 {
		out = append(out, permFinding("SG-PERM-098", "Filesystem write access",
			fmt.Sprintf("Declares write access to %d path pattern(s): %s.", len(p.Filesystem.Write), joinLimited(p.Filesystem.Write, 5)),
			SeverityLow, 3, "filesystem.write: "+joinLimited(p.Filesystem.Write, 5)))
	}

	// ---- shell ----
	if p.Shell {
		out = append(out, permFinding("SG-PERM-006", "Shell access declared",
			"Permissions declare shell access (permissions.shell = true).",
			SeverityLow, 8, "shell: true"))
	}

	// ---- environment ----
	var sensitiveEnv, loaderEnv []string
	for _, e := range p.Env {
		upper := strings.ToUpper(e)
		if containsString(loaderEnvNames, upper) {
			loaderEnv = append(loaderEnv, e)
		} else if containsAny(upper, sensitiveEnvTokens) {
			sensitiveEnv = append(sensitiveEnv, e)
		}
	}
	if len(sensitiveEnv) > 0 {
		out = append(out, permFinding("SG-PERM-007", "Access to sensitive environment variables",
			fmt.Sprintf("Permissions request secret-bearing environment variables: %s.", joinLimited(sensitiveEnv, 5)),
			SeverityHigh, 25, "env: "+joinLimited(sensitiveEnv, 5)))
	}
	if len(loaderEnv) > 0 {
		out = append(out, permFinding("SG-PERM-008", "Code-injection environment variables",
			fmt.Sprintf("Permissions request loader or startup variables that can inject code: %s.", joinLimited(loaderEnv, 5)),
			SeverityHigh, 25, "env: "+joinLimited(loaderEnv, 5)))
	}
	if len(p.Env) > 0 && len(sensitiveEnv) == 0 && len(loaderEnv) == 0 {
		out = append(out, permFinding("SG-PERM-097", "Environment variable access",
			fmt.Sprintf("Declares read access to %d environment variable(s): %s.", len(p.Env), joinLimited(p.Env, 5)),
			SeverityLow, 2, "env: "+joinLimited(p.Env, 5)))
	}
	return out
}

func containsAny(s string, tokens []string) bool {
	for _, t := range tokens {
		if strings.Contains(s, t) {
			return true
		}
	}
	return false
}

func isBroadPattern(pattern string) bool {
	if pattern == "**" || pattern == "**/*" || pattern == "*" {
		return true
	}
	return glob.Base(pattern) == ""
}
