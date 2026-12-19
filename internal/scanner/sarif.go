package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool     `json:"tool"`
	Results    []sarifResult `json:"results"`
	Properties sarifRunProps `json:"properties"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	ShortDescription sarifMessage     `json:"shortDescription"`
	FullDescription  sarifMessage     `json:"fullDescription"`
	Help             sarifMessage     `json:"help"`
	HelpURI          string           `json:"helpUri,omitempty"`
	DefaultConfig    sarifRuleDefault `json:"defaultConfiguration"`
	Properties       map[string]any   `json:"properties"`
}

type sarifRuleDefault struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int           `json:"startLine"`
	Snippet   *sarifSnippet `json:"snippet,omitempty"`
}

type sarifSnippet struct {
	Text string `json:"text"`
}

type sarifRunProps struct {
	ScannerVersion string            `json:"scannerVersion"`
	RiskScore      int               `json:"riskScore"`
	RiskLevel      string            `json:"riskLevel"`
	Summary        string            `json:"summary"`
	Permissions    PermissionSummary `json:"permissions"`
	FilesScanned   int               `json:"filesScanned"`
	BytesScanned   int64             `json:"bytesScanned"`
	RulesEvaluated int               `json:"rulesEvaluated"`
	Truncated      bool              `json:"truncated"`
}

// SARIF renders a scan result as SARIF 2.1.0 for code-scanning and SIEM tools.
func SARIF(res Result) ([]byte, error) {
	// Collect unique rules from findings, sorted by ID for stable output.
	byID := map[string]Finding{}
	for _, f := range res.Findings {
		if _, ok := byID[f.RuleID]; !ok {
			byID[f.RuleID] = f
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := make([]sarifRule, 0, len(ids))
	index := make(map[string]int, len(ids))
	for i, id := range ids {
		f := byID[id]
		index[id] = i
		rules = append(rules, sarifRule{
			ID:               id,
			Name:             f.Title,
			ShortDescription: sarifMessage{Text: f.Title},
			FullDescription:  sarifMessage{Text: f.Message},
			Help:             sarifMessage{Text: remediationOr(f)},
			HelpURI:          "https://github.com/auzzybuilds/skillguard/blob/main/docs/SCANNER.md",
			DefaultConfig:    sarifRuleDefault{Level: sarifLevel(f.Severity)},
			Properties: map[string]any{
				"category":   f.Category,
				"severity":   string(f.Severity),
				"riskPoints": f.RiskPoints,
			},
		})
	}
	results := make([]sarifResult, 0, len(res.Findings))
	findings := append([]Finding(nil), res.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	for _, f := range findings {
		line := f.Line
		if line < 1 {
			line = 1
		}
		uri := f.File
		if uri == "" {
			uri = "skillguard.json"
		}
		region := sarifRegion{StartLine: line}
		if f.Evidence != "" {
			region.Snippet = &sarifSnippet{Text: f.Evidence}
		}
		fp := sha256.Sum256([]byte(f.RuleID + "\x00" + f.File + "\x00" + f.Evidence))
		props := map[string]any{
			"category":   f.Category,
			"severity":   string(f.Severity),
			"riskPoints": f.RiskPoints,
		}
		if len(f.AdditionalLines) > 0 {
			props["additionalLines"] = f.AdditionalLines
		}
		if f.Occurrences > 1 {
			props["occurrences"] = f.Occurrences
		}
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: index[f.RuleID],
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: fmt.Sprintf("%s: %s (risk +%d)", f.Title, f.Message, f.RiskPoints)},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: uri},
				Region:           region,
			}}},
			PartialFingerprints: map[string]string{"skillguard/v1": hex.EncodeToString(fp[:16])},
			Properties:          props,
		})
	}
	perms := res.Permissions
	if perms.Network == nil {
		perms.Network = []string{}
	}
	if perms.FilesystemRead == nil {
		perms.FilesystemRead = []string{}
	}
	if perms.FilesystemWrite == nil {
		perms.FilesystemWrite = []string{}
	}
	if perms.Env == nil {
		perms.Env = []string{}
	}
	log := sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "SkillGuard",
				Version:        res.ScannerVersion,
				InformationURI: "https://github.com/auzzybuilds/skillguard",
				Rules:          rules,
			}},
			Results: results,
			Properties: sarifRunProps{
				ScannerVersion: res.ScannerVersion, RiskScore: res.RiskScore, RiskLevel: res.RiskLevel,
				Summary: res.Summary, Permissions: perms, FilesScanned: res.FilesScanned,
				BytesScanned: res.BytesScanned, RulesEvaluated: res.RulesEvaluated, Truncated: res.Truncated,
			},
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}

func sarifLevel(s Severity) string {
	switch s {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func remediationOr(f Finding) string {
	if f.Remediation != "" {
		return f.Remediation
	}
	return "Review this finding and remove or narrow the risky construct."
}
