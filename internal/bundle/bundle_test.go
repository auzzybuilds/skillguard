package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/verkstaddev/skillguard/internal/manifest"
)

func testFiles() map[string][]byte {
	return map[string][]byte{
		"skill.sh":       []byte("#!/bin/sh\necho hello\n"),
		"data/input.txt": []byte("input data\n"),
	}
}

func manifestFor(files map[string][]byte) *manifest.Manifest {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	m := &manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion,
		Name:          "bundle-demo",
		Version:       "1.0.0",
		Description:   "Bundle test skill.",
		License:       "MIT",
		Entrypoint:    "skill.sh",
		Files:         make([]manifest.File, 0, len(paths)),
	}
	for _, p := range paths {
		m.Files = append(m.Files, manifest.File{Path: p, SHA256: manifest.SHA256Hex(files[p]), Size: int64(len(files[p]))})
	}
	return m
}

func manifestJSON(t *testing.T, m *manifest.Manifest) []byte {
	t.Helper()
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func mustBuild(t *testing.T, files map[string][]byte) (*manifest.Manifest, []byte) {
	t.Helper()
	m := manifestFor(files)
	data, err := Build(m, files)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return m, data
}

type tarEntry struct {
	name     string
	typ      byte
	body     []byte
	linkname string
}

func rawBundle(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Typeflag: typ, Linkname: e.linkname, ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatPAX}
		if typ == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header %q: %v", e.name, err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("write body %q: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

func entriesFor(t *testing.T, files map[string][]byte) []tarEntry {
	t.Helper()
	m := manifestFor(files)
	entries := []tarEntry{{name: manifest.FileName, body: manifestJSON(t, m)}}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		entries = append(entries, tarEntry{name: "files/" + p, body: files[p]})
	}
	return entries
}

func TestBuildIsDeterministic(t *testing.T) {
	files := testFiles()
	m, b1 := mustBuild(t, files)
	b2, err := Build(m, files)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("Build is not deterministic for the same inputs")
	}
	// Rebuild with a freshly parsed manifest and a map populated in another order.
	parsed, err := manifest.Parse(manifestJSON(t, m))
	if err != nil {
		t.Fatal(err)
	}
	reordered := map[string][]byte{}
	reordered["data/input.txt"] = files["data/input.txt"]
	reordered["skill.sh"] = files["skill.sh"]
	b3, err := Build(parsed, reordered)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b3) {
		t.Fatal("Build output depends on map iteration order")
	}
	changed := testFiles()
	changed["skill.sh"] = []byte("#!/bin/sh\necho changed\n")
	m2 := manifestFor(changed)
	b4, err := Build(m2, changed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(b1, b4) {
		t.Fatal("different content produced identical bundle bytes")
	}
	// Gzip header must not leak the current time.
	if b1[4] != 0 || b1[5] != 0 || b1[6] != 0 || b1[7] != 0 {
		t.Errorf("gzip mtime is not zero: %v", b1[4:8])
	}
}

func TestBuildErrors(t *testing.T) {
	files := testFiles()
	if _, err := Build(nil, files); err == nil {
		t.Error("nil manifest should fail")
	}
	bad := manifestFor(files)
	bad.Name = "INVALID"
	if _, err := Build(bad, files); err == nil {
		t.Error("invalid manifest should fail")
	}
	if _, err := Build(manifestFor(files), nil); err == nil {
		t.Error("missing files should fail")
	}
	extra := testFiles()
	extra["extra.txt"] = []byte("extra")
	if _, err := Build(manifestFor(files), extra); err == nil {
		t.Error("unlisted extra file should fail")
	}
	missing := testFiles()
	delete(missing, "data/input.txt")
	if _, err := Build(manifestFor(testFiles()), missing); err == nil {
		t.Error("missing listed file should fail")
	}
	tampered := testFiles()
	tampered["skill.sh"] = []byte("#!/bin/sh\necho tampered\n")
	if _, err := Build(manifestFor(testFiles()), tampered); err == nil {
		t.Error("tampered file content should fail hash verification")
	}
}

func TestWriteAndReadFile(t *testing.T) {
	files := testFiles()
	m, built := mustBuild(t, files)
	path := filepath.Join(t.TempDir(), "nested", "dir", "bundle-demo-1.0.0.sguard")
	if err := Write(path, m, files); err != nil {
		t.Fatalf("Write: %v", err)
	}
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(disk, built) {
		t.Error("written bundle differs from Build output")
	}
	b, err := ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if b.Manifest.Name != m.Name || b.Manifest.Version != m.Version {
		t.Errorf("manifest mismatch: %+v", b.Manifest)
	}
	if !bytes.Equal(b.Files["skill.sh"], files["skill.sh"]) || !bytes.Equal(b.Files["data/input.txt"], files["data/input.txt"]) {
		t.Error("file contents changed during round trip")
	}
	if len(b.Files) != len(files) {
		t.Errorf("file count = %d, want %d", len(b.Files), len(files))
	}
	// Tampering with one byte of the bundle must be detected.
	corrupt := append([]byte(nil), disk...)
	corrupt[len(corrupt)-1] ^= 0xff
	if err := os.WriteFile(path, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path); err == nil {
		t.Error("corrupt bundle should fail to read")
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".bundle-*.tmp"))
	if len(leftovers) != 0 {
		t.Errorf("temporary bundle files left behind: %v", leftovers)
	}
}

func TestWriteErrors(t *testing.T) {
	files := testFiles()
	m := manifestFor(files)
	if err := Write(filepath.Join(t.TempDir(), "x.sguard"), nil, files); err == nil {
		t.Error("Write with nil manifest should fail")
	}
	if err := Write(t.TempDir(), m, files); err == nil {
		t.Error("Write onto a directory path should fail")
	}
}

func TestReadFileErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadFile(filepath.Join(dir, "missing.sguard")); err == nil {
		t.Error("missing file should fail")
	}
	if _, err := ReadFile(dir); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Errorf("directory path error = %v", err)
	}
	bad := filepath.Join(dir, "bad.sguard")
	if err := os.WriteFile(bad, []byte("not a bundle"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(bad); err == nil || !strings.Contains(err.Error(), bad) {
		t.Errorf("invalid bundle error should name the file: %v", err)
	}
}

func TestReadBytesRejectsBadContainers(t *testing.T) {
	_, valid := mustBuild(t, testFiles())
	truncated := valid[:len(valid)-6]
	var notTar bytes.Buffer
	gz := gzip.NewWriter(&notTar)
	_, _ = gz.Write([]byte("this is gzip but not a tar archive"))
	_ = gz.Close()
	var rawTar bytes.Buffer
	tw := tar.NewWriter(&rawTar)
	_ = tw.Close()

	cases := map[string][]byte{
		"empty":             nil,
		"plain text":        []byte("hello"),
		"json":              []byte(`{"name":"x"}`),
		"gzip garbage":      {0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff},
		"truncated gzip":    truncated,
		"gzip not tar":      notTar.Bytes(),
		"tar not gzipped":   rawTar.Bytes(),
		"valid header only": valid[:10],
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadBytes(data); err == nil {
				t.Errorf("ReadBytes(%s) succeeded, want error", name)
			}
		})
	}
}

func TestReadBytesSizeLimit(t *testing.T) {
	huge := make([]byte, MaxBundleSize+1)
	if _, err := ReadBytes(huge); err == nil || !strings.Contains(err.Error(), "max") {
		t.Errorf("oversized bundle error = %v, want size limit error", err)
	}
}

func TestReadBytesRejectsUnsafeEntries(t *testing.T) {
	files := testFiles()
	m := manifestFor(files)
	mdata := manifestJSON(t, m)
	mOther := manifestFor(files)
	mOther.Entrypoint = "missing.sh"
	otherData := manifestJSON(t, mOther)

	base := func(extra ...tarEntry) []tarEntry {
		return append(entriesFor(t, files), extra...)
	}
	withManifest := func(mf []byte, entries ...tarEntry) []tarEntry {
		return append([]tarEntry{{name: manifest.FileName, body: mf}}, entries...)
	}
	badJSONManifest := []tarEntry{{name: manifest.FileName, body: []byte("{not json")}}
	unknownField := []tarEntry{{name: manifest.FileName, body: []byte(`{"schemaVersion":1,"name":"x","version":"1.0.0","description":"d","permissions":{},"entrypoint":"a.sh","files":[],"extra":1}`)}}

	cases := []struct {
		name    string
		entries []tarEntry
		want    string
	}{
		{"symlink", withManifest(mdata, tarEntry{name: "files/link", typ: tar.TypeSymlink, linkname: "/etc/passwd"}), "unsupported type"},
		{"hardlink", withManifest(mdata, tarEntry{name: "files/hard", typ: tar.TypeLink, linkname: "files/skill.sh"}), "unsupported type"},
		{"directory entry", withManifest(mdata, tarEntry{name: "files", typ: tar.TypeDir}), "unsupported type"},
		{"fifo entry", withManifest(mdata, tarEntry{name: "files/fifo", typ: tar.TypeFifo}), "unsupported type"},
		{"parent traversal", withManifest(mdata, tarEntry{name: "files/../evil.txt", body: []byte("x")}), "invalid bundle entry"},
		{"nested traversal", withManifest(mdata, tarEntry{name: "files/a/../../evil.txt", body: []byte("x")}), "invalid bundle entry"},
		{"absolute path", withManifest(mdata, tarEntry{name: "files//etc/passwd", body: []byte("x")}), "invalid bundle entry"},
		{"dot segment", withManifest(mdata, tarEntry{name: "files/./skill.sh", body: files["skill.sh"]}), "invalid bundle entry"},
		{"backslash path", withManifest(mdata, tarEntry{name: `files/a\b`, body: []byte("x")}), "invalid bundle entry"},
		{"unexpected top level entry", withManifest(mdata, tarEntry{name: "evil.txt", body: []byte("x")}), "unexpected bundle entry"},
		{"duplicate file", withManifest(mdata, tarEntry{name: "files/skill.sh", body: files["skill.sh"]}, tarEntry{name: "files/skill.sh", body: files["skill.sh"]}), "duplicate file"},
		{"duplicate manifest", []tarEntry{{name: manifest.FileName, body: mdata}, {name: manifest.FileName, body: mdata}}, "more than one manifest"},
		{"no manifest", entriesFor(t, files)[1:], "no skillguard.json"},
		{"malformed manifest", badJSONManifest, "parse manifest"},
		{"unknown manifest field", unknownField, "parse manifest"},
		{"semantically invalid manifest", withManifest([]byte(`{"schemaVersion":2,"name":"x","version":"1.0.0","description":"d","permissions":{},"entrypoint":"a.sh","files":[]}`)), "invalid manifest"},
		{"manifest hash mismatch", withManifest(mdata, tarEntry{name: "files/skill.sh", body: []byte("#!/bin/sh\necho HELLO\n")}, tarEntry{name: "files/data/input.txt", body: files["data/input.txt"]}), "hash mismatch"},
		{"manifest size mismatch", []tarEntry{{name: manifest.FileName, body: func() []byte {
			mm := manifestFor(files)
			mm.Files[1].Size++ // skill.sh is the second sorted path: data/input.txt, skill.sh
			return manifestJSON(t, mm)
		}()}, {name: "files/skill.sh", body: files["skill.sh"]}, {name: "files/data/input.txt", body: files["data/input.txt"]}}, "size mismatch"},
		{"missing listed file", withManifest(mdata, tarEntry{name: "files/skill.sh", body: files["skill.sh"]}), "missing"},
		{"unlisted extra file", base(tarEntry{name: "files/extra.txt", body: []byte("x")}), "not listed"},
		{"entrypoint missing", withManifest(otherData, tarEntry{name: "files/skill.sh", body: files["skill.sh"]}, tarEntry{name: "files/data/input.txt", body: files["data/input.txt"]}), "entrypoint"},
		{"entrypoint file not in manifest", base(tarEntry{name: "files/other.txt", body: []byte("other")}), "not listed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadBytes(rawBundle(t, tc.entries))
			if err == nil {
				t.Fatalf("ReadBytes(%s) succeeded, want error containing %q", tc.name, tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ReadBytes(%s) error = %q, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestReadBytesRejectsOversizedFileEntry(t *testing.T) {
	big := make([]byte, manifest.MaxFileSize+1)
	entries := []tarEntry{
		{name: manifest.FileName, body: manifestJSON(t, manifestFor(testFiles()))},
		{name: "files/big.bin", body: big},
	}
	_, err := ReadBytes(rawBundle(t, entries))
	if err == nil || !strings.Contains(err.Error(), "max") {
		t.Fatalf("oversized file entry error = %v, want max-size error", err)
	}
}

func TestReadBytesRejectsTooManyEntries(t *testing.T) {
	entries := make([]tarEntry, 0, manifest.MaxFiles+2)
	for i := 0; i < manifest.MaxFiles+2; i++ {
		entries = append(entries, tarEntry{name: "files/f" + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + "-" + itoa(i)})
	}
	_, err := ReadBytes(rawBundle(t, entries))
	if err == nil || !strings.Contains(err.Error(), "too many entries") {
		t.Fatalf("too many entries error = %v", err)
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

func TestReadBytesAcceptsExternallyCraftedBundle(t *testing.T) {
	files := testFiles()
	data := rawBundle(t, entriesFor(t, files))
	b, err := ReadBytes(data)
	if err != nil {
		t.Fatalf("ReadBytes on crafted valid bundle: %v", err)
	}
	if err := VerifyFiles(b.Manifest, b.Files); err != nil {
		t.Errorf("VerifyFiles on parsed bundle: %v", err)
	}
	if len(b.Files) != 2 {
		t.Errorf("files = %d, want 2", len(b.Files))
	}
	// An entry order with files before the manifest must also be accepted.
	entries := entriesFor(t, files)
	reordered := append([]tarEntry{entries[2], entries[1]}, entries[0])
	if _, err := ReadBytes(rawBundle(t, reordered)); err != nil {
		t.Errorf("bundle with reordered entries should be accepted: %v", err)
	}
}

func TestVerifyFiles(t *testing.T) {
	files := testFiles()
	base := func() *manifest.Manifest { return manifestFor(testFiles()) }

	if err := VerifyFiles(base(), files); err != nil {
		t.Fatalf("valid files rejected: %v", err)
	}
	if err := VerifyFiles(nil, files); err == nil {
		t.Error("nil manifest should fail")
	}
	empty := base()
	empty.Files = nil
	if err := VerifyFiles(empty, files); err == nil {
		t.Error("manifest without files should fail")
	}

	dup := base()
	dup.Files[1] = dup.Files[0]
	if err := VerifyFiles(dup, files); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Errorf("duplicate manifest entry error = %v", err)
	}
	missing := map[string][]byte{"skill.sh": files["skill.sh"]}
	if err := VerifyFiles(base(), missing); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("missing file error = %v", err)
	}
	extra := testFiles()
	extra["extra.txt"] = []byte("x")
	if err := VerifyFiles(base(), extra); err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Errorf("extra file error = %v", err)
	}
	sizeBad := map[string][]byte{"skill.sh": files["skill.sh"], "data/input.txt": []byte("short")}
	if err := VerifyFiles(base(), sizeBad); err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Errorf("size mismatch error = %v", err)
	}
	hashBad := map[string][]byte{"skill.sh": []byte("#!/bin/sh\necho HELLO\n"), "data/input.txt": files["data/input.txt"]}
	if err := VerifyFiles(base(), hashBad); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Errorf("hash mismatch error = %v", err)
	}
	noEntry := base()
	noEntry.Entrypoint = "other.sh"
	if err := VerifyFiles(noEntry, files); err == nil || !strings.Contains(err.Error(), "entrypoint") {
		t.Errorf("missing entrypoint error = %v", err)
	}
}

func FuzzBundleRead(f *testing.F) {
	files := testFiles()
	var valid bytes.Buffer
	{
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		m := manifestFor(files)
		mb, _ := json.MarshalIndent(m, "", "  ")
		_ = tw.WriteHeader(&tar.Header{Name: manifest.FileName, Mode: 0o644, Size: int64(len(mb) + 1), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)})
		_, _ = tw.Write(append(mb, '\n'))
		for _, p := range []string{"data/input.txt", "skill.sh"} {
			_ = tw.WriteHeader(&tar.Header{Name: "files/" + p, Mode: 0o644, Size: int64(len(files[p])), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)})
			_, _ = tw.Write(files[p])
		}
		_ = tw.Close()
		_ = gz.Close()
		valid.Write(buf.Bytes())
	}
	f.Add(valid.Bytes())
	f.Add([]byte{})
	f.Add([]byte("not a bundle"))
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	var symlink bytes.Buffer
	{
		gz := gzip.NewWriter(&symlink)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: "files/link", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
		_ = tw.Close()
		_ = gz.Close()
	}
	f.Add(symlink.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<14 {
			return
		}
		b, err := ReadBytes(data)
		if err != nil {
			return
		}
		if b.Manifest == nil {
			t.Fatal("successful ReadBytes returned nil manifest")
		}
		if err := VerifyFiles(b.Manifest, b.Files); err != nil {
			t.Fatalf("successful ReadBytes returned inconsistent files: %v", err)
		}
		if _, ok := b.Files[b.Manifest.Entrypoint]; !ok {
			t.Fatal("entrypoint missing after successful read")
		}
	})
}

func TestReadBytesRecoversFromRandomMutations(t *testing.T) {
	_, valid := mustBuild(t, testFiles())
	// Deterministic byte mutations at many offsets should return errors, not panic.
	for _, off := range []int{0, 1, 9, 10, 20, len(valid) / 2, len(valid) - 10, len(valid) - 1} {
		if off < 0 || off >= len(valid) {
			continue
		}
		mutated := append([]byte(nil), valid...)
		mutated[off] ^= 0x5a
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic at offset %d: %v", off, r)
				}
			}()
			_, _ = ReadBytes(mutated)
		}()
	}
}

func TestVerifyFilesSameSizeDifferentContent(t *testing.T) {
	files := map[string][]byte{"skill.sh": []byte("echo aaaa")}
	m := &manifest.Manifest{
		SchemaVersion: 1, Name: "same-size", Version: "1.0.0", Description: "d", Entrypoint: "skill.sh",
		Files: []manifest.File{{Path: "skill.sh", SHA256: manifest.SHA256Hex(files["skill.sh"]), Size: int64(len(files["skill.sh"]))}},
	}
	if err := VerifyFiles(m, files); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	files["skill.sh"] = []byte("echo bbbb")
	err := VerifyFiles(m, files)
	if err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("same-size change error = %v, want hash mismatch", err)
	}
	if errors.Is(err, nil) {
		t.Fatal("unreachable")
	}
}
