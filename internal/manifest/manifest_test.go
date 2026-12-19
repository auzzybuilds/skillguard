package manifest

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func validPublishManifest() *Manifest {
	skill := []byte("#!/bin/sh\necho hello\n")
	input := []byte("hello world\n")
	return &Manifest{
		SchemaVersion: SchemaVersion,
		Name:          "demo-skill",
		Version:       "1.2.3",
		Description:   "A small demo skill for tests.",
		Author:        "Auzzy",
		License:       "MIT",
		Permissions: Permissions{
			Network:    []string{"api.example.com"},
			Filesystem: FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}},
			Shell:      true,
			Env:        []string{"RELEASE_TAG"},
		},
		Entrypoint: "skill.sh",
		Files: []File{
			{Path: "data/input.txt", SHA256: SHA256Hex(input), Size: int64(len(input))},
			{Path: "skill.sh", SHA256: SHA256Hex(skill), Size: int64(len(skill))},
		},
	}
}

func signedTestManifest() *Manifest {
	m := validPublishManifest()
	m.Signature = &Signature{
		Algorithm: "ed25519",
		KeyID:     strings.Repeat("ab", 32),
		Value:     base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}
	return m
}

func TestValidManifestPassesValidate(t *testing.T) {
	m := signedTestManifest()
	if err := m.Validate(); err != nil {
		t.Fatalf("Validate() failed for valid manifest: %v", err)
	}
	if err := m.ValidateForPublish(); err != nil {
		t.Fatalf("ValidateForPublish() failed: %v", err)
	}
	unsigned := validPublishManifest()
	if err := unsigned.Validate(); err != nil {
		t.Fatalf("unsigned Validate() failed: %v", err)
	}
	if err := unsigned.ValidateForPublish(); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("unsigned ValidateForPublish() = %v, want not signed error", err)
	}
}

func TestDraftManifest(t *testing.T) {
	m := validPublishManifest()
	m.Files = nil
	if err := m.Validate(); err != nil {
		t.Fatalf("draft Validate() should pass: %v", err)
	}
	if err := m.ValidateForPublish(); err == nil || !strings.Contains(err.Error(), "no files") {
		t.Fatalf("draft ValidateForPublish() = %v, want no files error", err)
	}
}

func TestValidateNilManifest(t *testing.T) {
	var m *Manifest
	if err := m.Validate(); err == nil {
		t.Error("nil manifest must be invalid")
	}
}

func TestParseStrict(t *testing.T) {
	t.Run("valid round trip", func(t *testing.T) {
		in := validPublishManifest()
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Parse(data)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("parsed manifest invalid: %v", err)
		}
		if got.Name != in.Name || got.Version != in.Version || len(got.Files) != len(in.Files) {
			t.Errorf("parsed manifest differs: %+v", got)
		}
	})
	bad := map[string]string{
		"malformed":            `{"schemaVersion":1,`,
		"empty":                ``,
		"unknown top field":    `{"schemaVersion":1,"name":"a","version":"1.0.0","description":"d","permissions":{},"entrypoint":"a.sh","files":[],"surprise":true}`,
		"unknown nested field": `{"schemaVersion":1,"name":"a","version":"1.0.0","description":"d","permissions":{"shell":true,"bogus":1},"entrypoint":"a.sh","files":[]}`,
		"trailing data":        `{"schemaVersion":1,"name":"a","version":"1.0.0","description":"d","permissions":{},"entrypoint":"a.sh","files":[]} {}`,
		"trailing garbage":     `{"schemaVersion":1,"name":"a","version":"1.0.0","description":"d","permissions":{},"entrypoint":"a.sh","files":[]} x`,
		"wrong type":           `{"schemaVersion":"one"}`,
	}
	for name, body := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(body)); err == nil {
				t.Errorf("Parse(%s) succeeded, want error", name)
			}
		})
	}
}

func TestParseFileErrorMessageIncludesSource(t *testing.T) {
	_, err := ParseFile([]byte("{"), "custom.json")
	if err == nil || !strings.Contains(err.Error(), "custom.json") {
		t.Fatalf("ParseFile error = %v, want source label", err)
	}
}

func TestCanonicalBytesAndDigestStability(t *testing.T) {
	m := validPublishManifest()
	b1, err := m.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	// Changing the signature must not change canonical bytes or digest.
	d1, err := m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	m.Signature = &Signature{Algorithm: "ed25519", KeyID: strings.Repeat("cd", 32), Value: base64.StdEncoding.EncodeToString(make([]byte, 64))}
	b2, err := m.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	d2, err := m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if string(b1) != string(b2) || d1 != d2 {
		t.Error("canonical bytes/digest must ignore the signature block")
	}
	if strings.Contains(string(b1), `"signature"`) {
		t.Error("canonical bytes must not contain signature field")
	}
	if !strings.HasPrefix(string(b1), `{"schemaVersion":1,"name":"demo-skill","version":"1.2.3"`) {
		t.Errorf("unexpected canonical prefix: %s", string(b1)[:min(80, len(b1))])
	}
	if d1 != SHA256Hex(b1) {
		t.Error("digest must be SHA-256 of canonical bytes")
	}
	for i := 0; i < 10; i++ {
		again, _ := m.CanonicalBytes()
		if string(again) != string(b1) {
			t.Fatal("CanonicalBytes is not deterministic")
		}
	}
	// Round-trip through pretty JSON gives the same canonical form.
	pretty, _ := json.MarshalIndent(m, "", "  ")
	parsed, err := Parse(pretty)
	if err != nil {
		t.Fatal(err)
	}
	dp, _ := parsed.Digest()
	if dp != d1 {
		t.Error("digest changed after pretty-print round trip")
	}
	var nilM *Manifest
	if _, err := nilM.CanonicalBytes(); err == nil {
		t.Error("nil manifest canonical bytes should error")
	}
	if _, err := nilM.Digest(); err == nil {
		t.Error("nil manifest digest should error")
	}
}

func TestValidateInvalidManifests(t *testing.T) {
	longStr := func(n int) string { return strings.Repeat("a", n) }
	cases := []struct {
		name   string
		mutate func(m *Manifest)
		want   string
	}{
		{"schema zero", func(m *Manifest) { m.SchemaVersion = 0 }, "schemaVersion"},
		{"schema two", func(m *Manifest) { m.SchemaVersion = 2 }, "schemaVersion"},
		{"name uppercase", func(m *Manifest) { m.Name = "Demo-Skill" }, "name"},
		{"name leading hyphen", func(m *Manifest) { m.Name = "-demo" }, "name"},
		{"name trailing hyphen", func(m *Manifest) { m.Name = "demo-" }, "name"},
		{"name underscore", func(m *Manifest) { m.Name = "demo_skill" }, "name"},
		{"name space", func(m *Manifest) { m.Name = "demo skill" }, "name"},
		{"name dot", func(m *Manifest) { m.Name = "demo.skill" }, "name"},
		{"name too long", func(m *Manifest) { m.Name = "a" + strings.Repeat("b", 64) }, "name"},
		{"name unicode", func(m *Manifest) { m.Name = "démo" }, "name"},
		{"name one char", func(m *Manifest) { m.Name = "a" }, ""},
		{"version invalid", func(m *Manifest) { m.Version = "1.2" }, "version"},
		{"version leading v", func(m *Manifest) { m.Version = "v1.2.3" }, "version"},
		{"version empty", func(m *Manifest) { m.Version = "" }, "version"},
		{"description empty", func(m *Manifest) { m.Description = "" }, "description"},
		{"description spaces only", func(m *Manifest) { m.Description = "   " }, "description"},
		{"description leading space", func(m *Manifest) { m.Description = " padded" }, "description"},
		{"description newline", func(m *Manifest) { m.Description = "line one\nline two" }, "description"},
		{"description too long", func(m *Manifest) { m.Description = longStr(MaxDescriptionLen + 1) }, "description"},
		{"author too long", func(m *Manifest) { m.Author = longStr(MaxAuthorLen + 1) }, "author"},
		{"author control", func(m *Manifest) { m.Author = "bad\x01name" }, "author"},
		{"license too long", func(m *Manifest) { m.License = longStr(MaxLicenseLen + 1) }, "license"},
		{"entrypoint absolute", func(m *Manifest) { m.Entrypoint = "/bin/sh" }, "entrypoint"},
		{"entrypoint traversal", func(m *Manifest) { m.Entrypoint = "../skill.sh" }, "entrypoint"},
		{"entrypoint missing from files", func(m *Manifest) { m.Entrypoint = "missing.sh" }, "not listed"},
		{"too many files", func(m *Manifest) {
			m.Files = make([]File, MaxFiles+1)
			for i := range m.Files {
				m.Files[i] = File{Path: "f" + longStr(3) + string(rune('a'+i%26)) + "-" + longStr(4) + "-" + itoa(i), SHA256: SHA256Hex(nil), Size: 0}
			}
		}, "too many files"},
		{"file unsorted", func(m *Manifest) { m.Files[0], m.Files[1] = m.Files[1], m.Files[0] }, "sorted"},
		{"duplicate file", func(m *Manifest) { m.Files = []File{m.Files[1], m.Files[1]} }, "duplicate"},
		{"reserved manifest file", func(m *Manifest) {
			m.Files = []File{{Path: FileName, SHA256: SHA256Hex(nil), Size: 0}, m.Files[1]}
		}, "reserved"},
		{"file abs path", func(m *Manifest) { m.Files[1].Path = "/skill.sh" }, "relative"},
		{"file traversal", func(m *Manifest) { m.Files[1].Path = "../skill.sh" }, "dot segment"},
		{"file bad hash", func(m *Manifest) { m.Files[1].SHA256 = strings.Repeat("A", 64) }, "sha256"},
		{"file short hash", func(m *Manifest) { m.Files[1].SHA256 = "abc" }, "sha256"},
		{"file negative size", func(m *Manifest) { m.Files[1].Size = -1 }, "size"},
		{"file size too large", func(m *Manifest) { m.Files[1].Size = MaxFileSize + 1 }, "size"},
		{"total size too large", func(m *Manifest) {
			m.Files = []File{
				{Path: "a.bin", SHA256: SHA256Hex(nil), Size: MaxFileSize},
				{Path: "b.bin", SHA256: SHA256Hex(nil), Size: MaxFileSize},
				{Path: "skill.sh", SHA256: SHA256Hex(nil), Size: MaxFileSize},
			}
		}, "total payload size"},
		{"signature bad algorithm", func(m *Manifest) { m.Signature.Algorithm = "rsa" }, "algorithm"},
		{"signature short key id", func(m *Manifest) { m.Signature.KeyID = "abcd" }, "keyId"},
		{"signature uppercase key id", func(m *Manifest) { m.Signature.KeyID = strings.Repeat("AB", 32) }, "keyId"},
		{"signature bad base64", func(m *Manifest) { m.Signature.Value = "!!!not-base64!!!" }, "signature.value"},
		{"signature short value", func(m *Manifest) {
			m.Signature.Value = base64.StdEncoding.EncodeToString(make([]byte, 63))
		}, "signature.value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := signedTestManifest()
			tc.mutate(m)
			err := m.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() = nil, want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() = %q, want substring %q", err, tc.want)
			}
		})
	}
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

func TestPermissionsValidate(t *testing.T) {
	valid := []Permissions{
		{},
		{Network: []string{"*", "api.example.com", "cdn.example.com:443", "[::1]:8443"}, Filesystem: FilesystemPermissions{Read: []string{"**"}, Write: []string{"out/**"}}, Shell: true, Env: []string{"HOME_TEST", "_X1"}},
	}
	for i, p := range valid {
		if err := p.Validate(); err != nil {
			t.Errorf("valid[%d] failed: %v", i, err)
		}
	}
	tooMany := make([]string, MaxNetworkEntries+1)
	for i := range tooMany {
		tooMany[i] = "h" + itoa(i) + ".example.com"
	}
	tooManyPatterns := make([]string, MaxFilesystemRules+1)
	for i := range tooManyPatterns {
		tooManyPatterns[i] = "d" + itoa(i) + "/**"
	}
	tooManyEnv := make([]string, MaxEnvEntries+1)
	for i := range tooManyEnv {
		tooManyEnv[i] = "VAR_" + itoa(i)
	}
	cases := []struct {
		name string
		p    Permissions
		want string
	}{
		{"too many network", Permissions{Network: tooMany}, "too many network"},
		{"invalid network", Permissions{Network: []string{"bad host"}}, "permissions.network"},
		{"duplicate network", Permissions{Network: []string{"api.example.com", "api.example.com"}}, "duplicate"},
		{"too many read patterns", Permissions{Filesystem: FilesystemPermissions{Read: tooManyPatterns}}, "too many patterns"},
		{"invalid read pattern", Permissions{Filesystem: FilesystemPermissions{Read: []string{"../etc"}}}, "filesystem.read"},
		{"duplicate read pattern", Permissions{Filesystem: FilesystemPermissions{Read: []string{"data/**", "data/**"}}}, "duplicate"},
		{"invalid write pattern", Permissions{Filesystem: FilesystemPermissions{Write: []string{"/tmp/**"}}}, "filesystem.write"},
		{"duplicate write pattern", Permissions{Filesystem: FilesystemPermissions{Write: []string{"out/**", "out/**"}}}, "duplicate"},
		{"too many env", Permissions{Env: tooManyEnv}, "too many env"},
		{"env starts with digit", Permissions{Env: []string{"1TOKEN"}}, "permissions.env"},
		{"env has dash", Permissions{Env: []string{"MY-VAR"}}, "permissions.env"},
		{"env has equals", Permissions{Env: []string{"A=B"}}, "permissions.env"},
		{"env empty", Permissions{Env: []string{""}}, "permissions.env"},
		{"duplicate env", Permissions{Env: []string{"TOKEN", "TOKEN"}}, "duplicate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.p.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestValidateNetworkEntry(t *testing.T) {
	valid := []string{
		"api.example.com", "api.example.com:443", "localhost:8080", "127.0.0.1", "127.0.0.1:8443",
		"[::1]", "[::1]:443", "::1", "2001:db8::1", "*.example.com", "*.example.com:443", "a-b.co",
		"xn--bcher-kva.example", "example.com:1", "example.com:65535", "*", "*:443", "example.com",
		"sub.domain.example.co.uk", "a", "1.2.3.4:80",
	}
	for _, e := range valid {
		if err := ValidateNetworkEntry(e); err != nil {
			t.Errorf("ValidateNetworkEntry(%q) = %v, want nil", e, err)
		}
	}
	invalid := []string{
		"", " ", "api.example.com ", " api.example.com", "api.example.com\n", "https://example.com",
		"user@example.com", "example.com/path", "example.com:0", "example.com:65536", "example.com:abc",
		"example.com:0443", "example.com:", ":443", "*.", "*example.com", "a..b", "-a.com", "a-.com",
		"under_score.com", "exa mple.com", "[::1", "[bad]:443", "[::1]x", "[::1]:", "example.com:80:90",
		"a:b:c", "*.example.com:0", "*.example.com:99999", "exämple.com", strings.Repeat("a", 250) + ".com",
		"a_b.example.com", "host..example.com",
	}
	for _, e := range invalid {
		if err := ValidateNetworkEntry(e); err == nil {
			t.Errorf("ValidateNetworkEntry(%q) = nil, want error", e)
		}
	}
}

func TestSplitNetworkEntry(t *testing.T) {
	cases := []struct {
		entry, host, port string
		ok                bool
	}{
		{"api.example.com", "api.example.com", "", true},
		{"api.example.com:443", "api.example.com", "443", true},
		{"[::1]", "::1", "", true},
		{"[::1]:8443", "::1", "8443", true},
		{"[2001:db8::1]:443", "2001:db8::1", "443", true},
		{"::1", "::1", "", true},
		{"2001:db8::1", "2001:db8::1", "", true},
		{"*", "*", "", true},
		{"*:443", "*", "443", true},
		{"", "", "", false},
		{"[::1", "", "", false},
		{"[not-ip]:443", "", "", false},
		{"[::1]extra", "", "", false},
		{"[::1]:", "", "", false},
		{"host:", "", "", false},
		{":443", "", "", false},
		{"a:b:c", "", "", false},
		{"1:2:3:4:5:6:7:8:9", "", "", false},
	}
	for _, tc := range cases {
		host, port, err := SplitNetworkEntry(tc.entry)
		if tc.ok {
			if err != nil {
				t.Errorf("SplitNetworkEntry(%q) error: %v", tc.entry, err)
				continue
			}
			if host != tc.host || port != tc.port {
				t.Errorf("SplitNetworkEntry(%q) = (%q, %q), want (%q, %q)", tc.entry, host, port, tc.host, tc.port)
			}
		} else if err == nil {
			t.Errorf("SplitNetworkEntry(%q) succeeded, want error", tc.entry)
		}
	}
}

func TestValidateFilePath(t *testing.T) {
	valid := []string{
		"skill.sh", "a", "data/input.txt", "a/b/c.txt", "file@2+x_v-1.name", "UPPER/Case.TXT",
		"a..b", "..hidden", "dir.with.dots/file", strings.Repeat("a", 200),
	}
	for _, p := range valid {
		if err := ValidateFilePath(p); err != nil {
			t.Errorf("ValidateFilePath(%q) = %v, want nil", p, err)
		}
	}
	invalid := []string{
		"", "/abs", "a\\b", "a\x00b", "a\nb", "a\tb", "a//b", "a/./b", "a/../b", "..", ".", "a/", "/",
		strings.Repeat("a", 201), "a b", "a:b", "café.txt", "a/b/..", "a/b/.", "a*b", "a?b", "a[b]",
		"a;b", "a|b", "a\"b", "a'b",
	}
	for _, p := range invalid {
		if err := ValidateFilePath(p); err == nil {
			t.Errorf("ValidateFilePath(%q) = nil, want error", p)
		}
	}
}

func TestFileLookupAndTotals(t *testing.T) {
	m := validPublishManifest()
	if f := m.File("skill.sh"); f == nil || f.Size != int64(len("#!/bin/sh\necho hello\n")) {
		t.Fatalf("File(skill.sh) = %+v", f)
	}
	for _, p := range []string{"", "a", "data", "data/input.txt/", "skill.sh/x", "zzz"} {
		if f := m.File(p); f != nil {
			t.Errorf("File(%q) = %+v, want nil", p, f)
		}
	}
	if got, want := m.TotalSize(), int64(len("hello world\n")+len("#!/bin/sh\necho hello\n")); got != want {
		t.Errorf("TotalSize() = %d, want %d", got, want)
	}
	if got, want := m.String(), "demo-skill@1.2.3"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	var empty Manifest
	if empty.TotalSize() != 0 {
		t.Error("empty TotalSize should be 0")
	}
}

func TestSHA256Hex(t *testing.T) {
	if got, want := SHA256Hex([]byte("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"; got != want {
		t.Errorf("SHA256Hex(abc) = %s, want %s", got, want)
	}
	if got := SHA256Hex(nil); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("SHA256Hex(nil) = %s", got)
	}
}

func FuzzManifestParse(f *testing.F) {
	valid, _ := json.Marshal(signedTestManifest())
	draft := validPublishManifest()
	draft.Files = nil
	draftJSON, _ := json.Marshal(draft)
	f.Add(valid)
	f.Add(draftJSON)
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"schemaVersion":1,"name":"a","version":"1.0.0","description":"d","permissions":{"network":["*"]},"entrypoint":"a.sh","files":[]}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		m, err := Parse(data)
		if err != nil {
			return
		}
		if err := m.Validate(); err != nil {
			return
		}
		c1, err := m.CanonicalBytes()
		if err != nil {
			t.Fatalf("valid manifest failed canonicalization: %v", err)
		}
		c2, _ := m.CanonicalBytes()
		if string(c1) != string(c2) {
			t.Fatal("CanonicalBytes not deterministic")
		}
		d1, err := m.Digest()
		if err != nil || d1 != SHA256Hex(c1) {
			t.Fatalf("digest mismatch: %v", err)
		}
		if _, err := Parse(c1); err != nil {
			t.Fatalf("canonical bytes are not parseable: %v", err)
		}
	})
}
