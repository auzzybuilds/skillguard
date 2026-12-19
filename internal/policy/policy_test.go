package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/auzzybuilds/skillguard/internal/manifest"
)

func testManifest(name string, perms manifest.Permissions) *manifest.Manifest {
	return &manifest.Manifest{
		SchemaVersion: 1, Name: name, Version: "1.0.0", Description: "policy test skill",
		Permissions: perms, Entrypoint: "skill.sh",
	}
}

func decisionCodes(d Decision) []string {
	out := make([]string, 0, len(d.Violations))
	for _, v := range d.Violations {
		out = append(out, v.Code)
	}
	return out
}

func hasCode(d Decision, code string) bool {
	for _, v := range d.Violations {
		if v.Code == code {
			return true
		}
	}
	return false
}

func permissivePolicy() Policy {
	p := DefaultPolicy()
	return p
}

func TestDefaultPolicy(t *testing.T) {
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("DefaultPolicy invalid: %v", err)
	}
	if p.Version != Version || p.MaxRiskScore != 40 || !p.RequireSignature {
		t.Errorf("unexpected default policy header: %+v", p)
	}
	if !reflect.DeepEqual(p.AllowedPermissions.Network, []string{"*"}) ||
		!reflect.DeepEqual(p.AllowedPermissions.Filesystem.Read, []string{"**"}) ||
		!reflect.DeepEqual(p.AllowedPermissions.Filesystem.Write, []string{"**"}) ||
		!p.AllowedPermissions.Shell ||
		!reflect.DeepEqual(p.AllowedPermissions.Env, []string{"*"}) {
		t.Errorf("unexpected default allowed permissions: %+v", p.AllowedPermissions)
	}
	if len(p.AllowSkills) != 0 || len(p.DenySkills) != 0 {
		t.Error("default policy should not restrict skill names")
	}
}

func TestStrictPolicy(t *testing.T) {
	p := StrictPolicy()
	if err := p.Validate(); err != nil {
		t.Fatalf("StrictPolicy invalid: %v", err)
	}
	if p.MaxRiskScore != 20 || !p.RequireSignature || p.AllowedPermissions.Shell {
		t.Errorf("unexpected strict policy: %+v", p)
	}
	if len(p.AllowedPermissions.Network) != 0 || len(p.AllowedPermissions.Env) != 0 {
		t.Error("strict policy must not allow network or env")
	}
	clean := testManifest("demo-skill", manifest.Permissions{
		Filesystem: manifest.FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}},
	})
	if d := p.Check(clean, 20, true); !d.Allowed {
		t.Errorf("strict policy rejected a clean skill: %v", d.Violations)
	}
	shell := testManifest("demo-skill", manifest.Permissions{Shell: true, Filesystem: manifest.FilesystemPermissions{Read: []string{"data/**"}}})
	if d := p.Check(shell, 10, true); d.Allowed || !hasCode(d, "permission.shell") {
		t.Errorf("strict policy should deny shell: %+v", d)
	}
	net := testManifest("demo-skill", manifest.Permissions{Network: []string{"api.example.com"}})
	if d := p.Check(net, 10, true); d.Allowed || !hasCode(d, "permission.network") {
		t.Errorf("strict policy should deny network: %+v", d)
	}
	risky := testManifest("demo-skill", manifest.Permissions{})
	if d := p.Check(risky, 21, true); d.Allowed || !hasCode(d, "risk.max") {
		t.Errorf("strict policy should deny risk 21: %+v", d)
	}
	if d := p.Check(risky, 10, false); d.Allowed || !hasCode(d, "signature.required") {
		t.Errorf("strict policy should require signature: %+v", d)
	}
}

func TestUnmarshalJSONDefaults(t *testing.T) {
	var p Policy
	if err := p.UnmarshalJSON([]byte(`{}`)); err != nil {
		t.Fatalf("empty object: %v", err)
	}
	if p.Version != Version || p.MaxRiskScore != DefaultMaxRiskScore || !p.RequireSignature {
		t.Errorf("defaults not applied: %+v", p)
	}
	if len(p.AllowedPermissions.Network) != 0 || len(p.AllowedPermissions.Filesystem.Read) != 0 || p.AllowedPermissions.Shell || len(p.AllowedPermissions.Env) != 0 {
		t.Errorf("omitted allowedPermissions must be restrictive: %+v", p.AllowedPermissions)
	}
	if err := p.Validate(); err != nil {
		t.Errorf("minimal policy should validate: %v", err)
	}

	var p2 Policy
	if err := p2.UnmarshalJSON([]byte(`{"version":1,"description":"custom","maxRiskScore":10,"requireSignature":false,"allowedPermissions":{"network":["api.example.com"],"filesystem":{"read":["data/**"]},"shell":true,"env":["CI"]},"allowSkills":["demo-*"],"denySkills":["bad-*"]}`)); err != nil {
		t.Fatalf("full object: %v", err)
	}
	if p2.Version != 1 || p2.Description != "custom" || p2.MaxRiskScore != 10 || p2.RequireSignature {
		t.Errorf("explicit values not applied: %+v", p2)
	}
	if !reflect.DeepEqual(p2.AllowedPermissions.Network, []string{"api.example.com"}) || !p2.AllowedPermissions.Shell ||
		!reflect.DeepEqual(p2.AllowedPermissions.Env, []string{"CI"}) || !reflect.DeepEqual(p2.AllowedPermissions.Filesystem.Read, []string{"data/**"}) {
		t.Errorf("allowedPermissions not applied: %+v", p2.AllowedPermissions)
	}
	if !reflect.DeepEqual(p2.AllowSkills, []string{"demo-*"}) || !reflect.DeepEqual(p2.DenySkills, []string{"bad-*"}) {
		t.Errorf("skill lists not applied: %+v", p2)
	}
	if err := p2.Validate(); err != nil {
		t.Errorf("full policy should validate: %v", err)
	}

	var p3 Policy
	if err := p3.UnmarshalJSON([]byte(`{"maxRiskScore":0,"requireSignature":false,"allowedPermissions":{"shell":true}}`)); err != nil {
		t.Fatalf("explicit zero values: %v", err)
	}
	if p3.MaxRiskScore != 0 || p3.RequireSignature || !p3.AllowedPermissions.Shell {
		t.Errorf("explicit zero/false values were not preserved: %+v", p3)
	}

	if err := p3.UnmarshalJSON([]byte(`{"unknownField":true}`)); err == nil {
		t.Error("unknown field should be rejected")
	}
	if err := p3.UnmarshalJSON([]byte(`{"maxRiskScore":5} {}`)); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Errorf("trailing data error = %v", err)
	}
	if err := p3.UnmarshalJSON([]byte(`{"maxRiskScore":"high"}`)); err == nil {
		t.Error("wrong type should be rejected")
	}
}

func writePolicyFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), manifest.PolicyFileName)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	path := writePolicyFile(t, `{"maxRiskScore": 10}`)
	p, err := Load(path)
	if err != nil {
		t.Fatalf("Load minimal policy: %v", err)
	}
	if p.MaxRiskScore != 10 || !p.RequireSignature || p.Version != Version {
		t.Errorf("loaded policy = %+v", p)
	}
	path = writePolicyFile(t, `{"allowedPermissions":{"shell":true,"network":["*.example.com"],"filesystem":{"read":["src/**"],"write":["out/**"]},"env":["*"]},"allowSkills":["release-*"]}`)
	if _, err := Load(path); err != nil {
		t.Fatalf("Load custom policy: %v", err)
	}
	// Files written by MarshalIndent must load again.
	written, err := DefaultPolicy().MarshalIndent()
	if err != nil {
		t.Fatal(err)
	}
	path = writePolicyFile(t, string(written))
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load marshaled policy: %v", err)
	}
	if !reflect.DeepEqual(*loaded, DefaultPolicy()) {
		t.Errorf("round trip changed policy:\n got %+v\nwant %+v", *loaded, DefaultPolicy())
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file should error")
	}
	if _, err := Load(t.TempDir()); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("directory error = %v", err)
	}
	large := writePolicyFile(t, strings.Repeat(" ", 1<<20+1))
	if _, err := Load(large); err == nil || !strings.Contains(err.Error(), "larger than 1 MiB") {
		t.Errorf("large file error = %v", err)
	}
	cases := map[string]string{
		"malformed":      `{"maxRiskScore":`,
		"unknown field":  `{"maxRiskScore":10,"surprise":1}`,
		"trailing data":  `{"maxRiskScore":10} extra`,
		"wrong version":  `{"version":2,"maxRiskScore":10}`,
		"risk too high":  `{"maxRiskScore":101}`,
		"risk negative":  `{"maxRiskScore":-1}`,
		"bad network":    `{"allowedPermissions":{"network":["http://example.com"]}}`,
		"bad shell type": `{"allowedPermissions":{"shell":"yes"}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(writePolicyFile(t, body)); err == nil {
				t.Errorf("Load(%s) succeeded, want error", name)
			}
		})
	}
}

func TestMarshalIndent(t *testing.T) {
	p := Policy{Version: Version}
	data, err := p.MarshalIndent()
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.HasSuffix(s, "\n") {
		t.Error("marshaled policy should end with newline")
	}
	for _, needle := range []string{`"network": []`, `"env": []`} {
		if !strings.Contains(s, needle) {
			t.Errorf("marshaled policy missing %s:\n%s", needle, s)
		}
	}
	if strings.Contains(s, "null") {
		t.Errorf("marshaled policy contains null: %s", s)
	}
	all, err := DefaultPolicy().MarshalIndent()
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{`"maxRiskScore": 40`, `"requireSignature": true`, `"shell": true`, `"*"`} {
		if !strings.Contains(string(all), needle) {
			t.Errorf("marshaled default policy missing %s", needle)
		}
	}
}

func TestValidate(t *testing.T) {
	valid := []struct {
		name   string
		mutate func(p *Policy)
	}{
		{"zero value with version", func(p *Policy) { *p = Policy{Version: Version} }},
		{"default", func(p *Policy) {}},
		{"risk 0", func(p *Policy) { p.MaxRiskScore = 0 }},
		{"risk 100", func(p *Policy) { p.MaxRiskScore = 100 }},
		{"description 500", func(p *Policy) { p.Description = strings.Repeat("a", 500) }},
		{"wildcard network", func(p *Policy) {
			p.AllowedPermissions.Network = []string{"*", "*.example.com", "api.example.com:443", "[::1]:443"}
		}},
		{"env wildcard and names", func(p *Policy) { p.AllowedPermissions.Env = []string{"*", "MY_VAR", "_X1"} }},
		{"skill patterns", func(p *Policy) {
			p.AllowSkills = []string{"release-*", "my-skill", "a?c"}
			p.DenySkills = []string{"bad-*"}
		}},
		{"64 network entries", func(p *Policy) { p.AllowedPermissions.Network = makeHosts(64) }},
		{"64 read patterns", func(p *Policy) { p.AllowedPermissions.Filesystem.Read = makePatterns("r", 64) }},
		{"128 env entries", func(p *Policy) { p.AllowedPermissions.Env = makeEnv("V", 128) }},
		{"256 allow skills", func(p *Policy) { p.AllowSkills = makeEnv("s", 256) }},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			p := DefaultPolicy()
			tc.mutate(&p)
			if err := p.Validate(); err != nil {
				t.Errorf("Validate() = %v, want nil", err)
			}
		})
	}

	invalid := []struct {
		name   string
		mutate func(p *Policy)
		want   string
	}{
		{"version zero", func(p *Policy) { p.Version = 0 }, "version"},
		{"version two", func(p *Policy) { p.Version = 2 }, "version"},
		{"risk negative", func(p *Policy) { p.MaxRiskScore = -1 }, "maxRiskScore"},
		{"risk 101", func(p *Policy) { p.MaxRiskScore = 101 }, "maxRiskScore"},
		{"description too long", func(p *Policy) { p.Description = strings.Repeat("a", 501) }, "description"},
		{"description newline", func(p *Policy) { p.Description = "line\nbreak" }, "control"},
		{"description tab", func(p *Policy) { p.Description = "tab\there" }, "control"},
		{"too many network", func(p *Policy) { p.AllowedPermissions.Network = makeHosts(65) }, "too many"},
		{"double star network", func(p *Policy) { p.AllowedPermissions.Network = []string{"**"} }, "not valid"},
		{"bad network host", func(p *Policy) { p.AllowedPermissions.Network = []string{"bad host"} }, "network"},
		{"network url", func(p *Policy) { p.AllowedPermissions.Network = []string{"https://example.com"} }, "network"},
		{"too many read", func(p *Policy) { p.AllowedPermissions.Filesystem.Read = makePatterns("r", 65) }, "too many patterns"},
		{"bad read glob", func(p *Policy) { p.AllowedPermissions.Filesystem.Read = []string{"/abs/**"} }, "filesystem.read"},
		{"too many write", func(p *Policy) { p.AllowedPermissions.Filesystem.Write = makePatterns("w", 65) }, "too many patterns"},
		{"bad write glob", func(p *Policy) { p.AllowedPermissions.Filesystem.Write = []string{"out/"} }, "filesystem.write"},
		{"too many env", func(p *Policy) { p.AllowedPermissions.Env = makeEnv("V", 129) }, "too many"},
		{"env digit start", func(p *Policy) { p.AllowedPermissions.Env = []string{"1BAD"} }, "environment variable"},
		{"env dash", func(p *Policy) { p.AllowedPermissions.Env = []string{"BAD-NAME"} }, "environment variable"},
		{"env empty", func(p *Policy) { p.AllowedPermissions.Env = []string{""} }, "environment variable"},
		{"env space", func(p *Policy) { p.AllowedPermissions.Env = []string{"BAD NAME"} }, "environment variable"},
		{"too many allow", func(p *Policy) { p.AllowSkills = makeEnv("s", 257) }, "too many"},
		{"allow skill slash", func(p *Policy) { p.AllowSkills = []string{"org/skill"} }, "slash"},
		{"allow skill bad glob", func(p *Policy) { p.AllowSkills = []string{"a//b"} }, "allowSkills"},
		{"deny skill slash", func(p *Policy) { p.DenySkills = []string{"org/*"} }, "slash"},
		{"deny skill invalid", func(p *Policy) { p.DenySkills = []string{"../x"} }, "denySkills"},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			p := DefaultPolicy()
			tc.mutate(&p)
			err := p.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func makeHosts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "h" + itoa(i) + ".example.com"
	}
	return out
}

func makePatterns(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = prefix + itoa(i) + "/**"
	}
	return out
}

func makeEnv(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = prefix + "_" + itoa(i)
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestCheckDefaultPolicy(t *testing.T) {
	p := DefaultPolicy()
	if p.Check(nil, 0, true).Allowed {
		t.Fatal("nil manifest must be denied")
	}
	m := testManifest("normal-skill", manifest.Permissions{
		Network:    []string{"api.example.com"},
		Filesystem: manifest.FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}},
		Shell:      true,
		Env:        []string{"RELEASE_TAG"},
	})
	d := p.Check(m, 40, true)
	if !d.Allowed || len(d.Violations) != 0 {
		t.Errorf("default policy should allow an ordinary signed skill: %+v", d)
	}
	if d.RiskScore != 40 || d.Violations == nil {
		t.Errorf("decision metadata missing: %+v", d)
	}
	// Risk boundary.
	if d := p.Check(m, 41, true); d.Allowed || !hasCode(d, "risk.max") {
		t.Errorf("risk 41 should be denied: %+v", d)
	}
	// Signature requirement.
	d = p.Check(m, 10, false)
	if d.Allowed || !hasCode(d, "signature.required") {
		t.Errorf("missing signature should be denied: %+v", d)
	}
	if got, want := decisionCodes(d), []string{"signature.required"}; !reflect.DeepEqual(got, want) {
		t.Errorf("codes = %v, want %v", got, want)
	}
	// Signature optional.
	p.RequireSignature = false
	if d := p.Check(m, 10, false); !d.Allowed {
		t.Errorf("signature-optional policy should allow unsigned skill: %+v", d)
	}
}

func TestCheckSkillAllowAndDenyLists(t *testing.T) {
	p := DefaultPolicy()
	p.DenySkills = []string{"evil-*", "exact-bad"}
	p.AllowSkills = []string{"release-*", "exact-bad", "exact-good"}

	cases := []struct {
		name string
		want []string
	}{
		{"evil-skill", []string{"skill.denied"}},
		{"exact-bad", []string{"skill.denied"}}, // deny wins even when also allowed
		{"release-notes", nil},
		{"exact-good", nil},
		{"other-skill", []string{"skill.not_allowed"}},
		{"Evil-Skill", []string{"skill.not_allowed"}}, // patterns are case-sensitive
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := p.Check(testManifest(tc.name, manifest.Permissions{}), 0, true)
			got := decisionCodes(d)
			if len(got) == 0 && len(tc.want) == 0 {
				if !d.Allowed {
					t.Errorf("expected allowed, got %+v", d)
				}
				return
			}
			if d.Allowed {
				t.Fatalf("expected denial with codes %v", tc.want)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("codes = %v, want %v", got, tc.want)
			}
		})
	}

	// Only deny list: everything else allowed.
	p2 := DefaultPolicy()
	p2.DenySkills = []string{"bad-*"}
	if d := p2.Check(testManifest("good-skill", manifest.Permissions{}), 0, true); !d.Allowed {
		t.Errorf("skill outside deny list should be allowed: %v", d.Violations)
	}
	if d := p2.Check(testManifest("bad-skill", manifest.Permissions{}), 0, true); d.Allowed {
		t.Error("denied skill must not be allowed")
	}
	// Allow list with wildcard "*".
	p3 := DefaultPolicy()
	p3.AllowSkills = []string{"*"}
	if d := p3.Check(testManifest("anything", manifest.Permissions{}), 0, true); !d.Allowed {
		t.Errorf("wildcard allow list should allow anything: %v", d.Violations)
	}
}

func TestCheckNetworkRules(t *testing.T) {
	cases := []struct {
		name       string
		allowed    []string
		declared   []string
		wantDenied int
	}{
		{"wildcard allows all", []string{"*"}, []string{"api.example.com", "cdn.example.com:443", "[::1]:8443"}, 0},
		{"exact host ignores port and case", []string{"api.example.com"}, []string{"api.example.com:443", "API.EXAMPLE.COM", "Api.Example.Com:8443"}, 0},
		{"wildcard subdomains", []string{"*.example.com"}, []string{"api.example.com", "example.com", "a.b.example.com"}, 0},
		{"wildcard does not match lookalikes", []string{"*.example.com"}, []string{"notexample.com", "example.com.evil.org"}, 2},
		{"outside allowed hosts", []string{"api.example.com"}, []string{"evil.com", "api.example.com.evil.com"}, 2},
		{"empty allow list denies", []string{}, []string{"api.example.com"}, 1},
		{"nil allow list denies", nil, []string{"api.example.com:443"}, 1},
		{"wildcard subdomain suffix needs dot boundary", []string{"*.example.com"}, []string{"badexample.com"}, 1},
		{"ip and ipv6 exact", []string{"127.0.0.1:8080", "[::1]:443"}, []string{"127.0.0.1", "::1"}, 0},
		{"different hosts with same port denied", []string{"api.example.com:443"}, []string{"evil.example.com:443"}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultPolicy()
			p.AllowedPermissions.Network = tc.allowed
			if err := p.Validate(); err != nil {
				t.Fatalf("test policy invalid: %v", err)
			}
			m := testManifest("net-skill", manifest.Permissions{Network: tc.declared})
			d := p.Check(m, 0, true)
			denied := 0
			for _, v := range d.Violations {
				if v.Code == "permission.network" {
					denied++
				} else {
					t.Errorf("unexpected violation %+v", v)
				}
			}
			if denied != tc.wantDenied {
				t.Errorf("denied network entries = %d, want %d (violations: %v)", denied, tc.wantDenied, d.Violations)
			}
			if d.Allowed != (tc.wantDenied == 0) {
				t.Errorf("Allowed = %v, want %v", d.Allowed, tc.wantDenied == 0)
			}
		})
	}
}

func TestCheckFilesystemRules(t *testing.T) {
	cases := []struct {
		name      string
		allowed   manifest.FilesystemPermissions
		read      []string
		write     []string
		wantRead  int
		wantWrite int
	}{
		{
			"data and out subtrees",
			manifest.FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}},
			[]string{"data/**", "data/sub/**", "data/file.txt", "data", "data/a/b/*.txt"},
			[]string{"out/**", "out/report.md", "out/a/b/**"},
			0, 0,
		},
		{
			"outside trees denied",
			manifest.FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}},
			[]string{"**", "database/x", "other/**", "src/main.go"},
			[]string{"**", "output/**", "secret.txt"},
			4, 3,
		},
		{
			"exact file allowed only itself",
			manifest.FilesystemPermissions{Read: []string{"data/input.txt"}, Write: []string{"out/result.txt"}},
			[]string{"data/input.txt"},
			[]string{"out/result.txt"},
			0, 0,
		},
		{
			"exact file does not allow broader pattern",
			manifest.FilesystemPermissions{Read: []string{"data/input.txt"}, Write: nil},
			[]string{"data/**", "data/input.txt.bak", "data/other.txt", "*.txt"},
			nil,
			4, 0,
		},
		{
			"double star allows everything",
			manifest.FilesystemPermissions{Read: []string{"**"}, Write: []string{"**"}},
			[]string{"**", "anything/at/all.txt"},
			[]string{"**", "src/**"},
			0, 0,
		},
		{
			"glob pattern helper is not a blanket allow",
			manifest.FilesystemPermissions{Read: []string{"src/*.go"}, Write: nil},
			[]string{"src/main.go", "src/deep/nested.go", "src/main.py"},
			nil,
			2, 0,
		},
		{
			"no allowed read denies any read",
			manifest.FilesystemPermissions{Read: nil, Write: nil},
			[]string{"data/input.txt", "data/**"},
			[]string{"out/result.txt"},
			2, 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultPolicy()
			p.AllowedPermissions.Filesystem = tc.allowed
			if err := p.Validate(); err != nil {
				t.Fatalf("test policy invalid: %v", err)
			}
			m := testManifest("fs-skill", manifest.Permissions{Filesystem: manifest.FilesystemPermissions{Read: tc.read, Write: tc.write}})
			d := p.Check(m, 0, true)
			gotRead, gotWrite := 0, 0
			for _, v := range d.Violations {
				switch v.Code {
				case "permission.filesystem.read":
					gotRead++
				case "permission.filesystem.write":
					gotWrite++
				default:
					t.Errorf("unexpected violation %+v", v)
				}
			}
			if gotRead != tc.wantRead || gotWrite != tc.wantWrite {
				t.Errorf("violations read=%d write=%d, want read=%d write=%d; %v", gotRead, gotWrite, tc.wantRead, tc.wantWrite, d.Violations)
			}
			if d.Allowed != (tc.wantRead+tc.wantWrite == 0) {
				t.Errorf("Allowed = %v, want %v", d.Allowed, tc.wantRead+tc.wantWrite == 0)
			}
		})
	}
}

func TestCheckShellAndEnv(t *testing.T) {
	// Shell.
	p := DefaultPolicy()
	p.AllowedPermissions.Shell = false
	d := p.Check(testManifest("shell-skill", manifest.Permissions{Shell: true}), 0, true)
	if d.Allowed || !hasCode(d, "permission.shell") || len(d.Violations) != 1 {
		t.Errorf("shell should be denied with one violation: %+v", d)
	}
	p.AllowedPermissions.Shell = true
	if d := p.Check(testManifest("shell-skill", manifest.Permissions{Shell: true}), 0, true); !d.Allowed {
		t.Errorf("shell should be allowed: %v", d.Violations)
	}

	// Env.
	p = DefaultPolicy()
	p.AllowedPermissions.Env = []string{"RELEASE_TAG", "CI"}
	d = p.Check(testManifest("env-skill", manifest.Permissions{Env: []string{"RELEASE_TAG", "CI"}}), 0, true)
	if !d.Allowed {
		t.Errorf("allowed env vars rejected: %v", d.Violations)
	}
	d = p.Check(testManifest("env-skill", manifest.Permissions{Env: []string{"RELEASE_TAG", "GITHUB_TOKEN", "HOME"}}), 0, true)
	if d.Allowed || len(d.Violations) != 2 || !hasCode(d, "permission.env") {
		t.Errorf("disallowed env vars not reported correctly: %+v", d)
	}
	p.AllowedPermissions.Env = []string{"*"}
	if d := p.Check(testManifest("env-skill", manifest.Permissions{Env: []string{"ANYTHING", "GITHUB_TOKEN"}}), 0, true); !d.Allowed {
		t.Errorf("wildcard env should allow all: %v", d.Violations)
	}
	// Env matching is exact and case-sensitive.
	p.AllowedPermissions.Env = []string{"RELEASE_TAG"}
	if d := p.Check(testManifest("env-skill", manifest.Permissions{Env: []string{"release_tag"}}), 0, true); d.Allowed {
		t.Error("env matching must be exact and case-sensitive")
	}
}

func TestCheckAggregatesAllViolations(t *testing.T) {
	p := DefaultPolicy()
	p.AllowedPermissions.Network = []string{"api.example.com"}
	p.AllowedPermissions.Filesystem = manifest.FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}}
	p.AllowedPermissions.Shell = false
	p.AllowedPermissions.Env = []string{"RELEASE_TAG"}
	p.AllowSkills = []string{"release-*"}
	p.DenySkills = []string{"evil-*"}

	m := testManifest("other-skill", manifest.Permissions{
		Network:    []string{"evil.example.com", "second.example.com"},
		Filesystem: manifest.FilesystemPermissions{Read: []string{"secrets/**"}, Write: []string{"src/**"}},
		Shell:      true,
		Env:        []string{"GITHUB_TOKEN"},
	})
	d := p.Check(m, 80, false)
	if d.Allowed {
		t.Fatal("expected denial")
	}
	if d.RiskScore != 80 {
		t.Errorf("RiskScore = %d, want 80", d.RiskScore)
	}
	want := []string{
		"signature.required", "risk.max", "skill.not_allowed",
		"permission.network", "permission.network",
		"permission.filesystem.read", "permission.filesystem.write",
		"permission.shell", "permission.env",
	}
	if !reflect.DeepEqual(decisionCodes(d), want) {
		t.Errorf("codes = %v\nwant    %v", decisionCodes(d), want)
	}
	for _, v := range d.Violations {
		if v.Message == "" {
			t.Errorf("violation %s has empty message", v.Code)
		}
	}

	// A denied skill reports only skill.denied, not also skill.not_allowed.
	m2 := testManifest("evil-and-other", manifest.Permissions{})
	d2 := p.Check(m2, 0, true)
	if d2.Allowed || !hasCode(d2, "skill.denied") || hasCode(d2, "skill.not_allowed") {
		t.Errorf("expected only denied: %+v", d2)
	}
}

func TestCheckInvalidPolicyAndBoundaries(t *testing.T) {
	m := testManifest("demo", manifest.Permissions{})
	bad := DefaultPolicy()
	bad.MaxRiskScore = 101
	d := bad.Check(m, 0, true)
	if d.Allowed || !hasCode(d, "policy.invalid") || len(d.Violations) != 1 {
		t.Errorf("invalid policy should produce one policy.invalid violation: %+v", d)
	}
	// Invalid policy must not also run permission checks.
	badPerms := DefaultPolicy()
	badPerms.AllowedPermissions.Shell = false
	badPerms.Version = 3
	d = badPerms.Check(testManifest("demo", manifest.Permissions{Shell: true}), 0, true)
	if d.Allowed || !hasCode(d, "policy.invalid") || len(d.Violations) != 1 {
		t.Errorf("invalid policy should short-circuit: %+v", d)
	}

	p := DefaultPolicy()
	if d := p.Check(m, 40, true); !d.Allowed {
		t.Errorf("risk equal to limit must be allowed: %+v", d)
	}
	if d := p.Check(m, 0, true); !d.Allowed {
		t.Errorf("risk 0 must be allowed: %+v", d)
	}
	p.MaxRiskScore = 0
	if d := p.Check(m, 0, true); !d.Allowed {
		t.Errorf("risk 0 with limit 0 must be allowed: %+v", d)
	}
	if d := p.Check(m, 1, true); d.Allowed || !hasCode(d, "risk.max") {
		t.Errorf("risk 1 with limit 0 must be denied: %+v", d)
	}
	p.MaxRiskScore = 100
	if d := p.Check(m, 100, true); !d.Allowed {
		t.Errorf("risk 100 with limit 100 must be allowed: %+v", d)
	}
	p.MaxRiskScore = 101
	if d := p.Check(m, 100, true); d.Allowed {
		t.Errorf("policy risk above 100 must be invalid: %+v", d)
	}
}
