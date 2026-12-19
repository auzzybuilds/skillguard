package skillfs

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/auzzybuilds/skillguard/internal/manifest"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDiscoverSortsAndAppliesIgnores(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"skillguard.json":               "{}",
		"skillguard.policy.json":        "{}",
		".skillguardignore":             "# comment\n\n*.log\nkeys/**\n./scratch.tmp\n/notes/**\n*.bak\n",
		"README.md":                     "readme",
		"skill.sh":                      "#!/bin/sh\n",
		"data/input.txt":                "input",
		"src/a.py":                      "print(1)",
		"src/b.py":                      "print(2)",
		"keys/auzzy.key.json":           "{}",
		"root.key.json":                 "{}",
		"nested/other.key.json":         "{}",
		"debug.log":                     "log",
		"src/nested/debug.log":          "log",
		"scratch.tmp":                   "tmp",
		"old.bak":                       "bak",
		"notes/todo.txt":                "todo",
		"dist/ignored.bin":              "dist",
		".git/HEAD":                     "ref",
		".git/objects/ab/cdef":          "obj",
		".skillguard/skills/x/file.txt": "state",
		"node_modules/pkg/index.js":     "module",
		"src/node_modules/pkg/index.js": "nested module is payload",
	})
	got, err := Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	want := []string{
		"README.md",
		"data/input.txt",
		"skill.sh",
		"src/a.py",
		"src/b.py",
		"src/nested/debug.log", // *.log does not cross a slash
		"src/node_modules/pkg/index.js",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Discover = %v\nwant         %v", got, want)
	}
}

func TestDiscoverWithoutIgnoreFile(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"skill.sh":              "x",
		"private.key.json":      "{}",
		"sub/private.key.json":  "{}",
		"dist/bundle.sguard":    "b",
		"dist/nested/thing.txt": "b",
		".git/config":           "git",
		"node_modules/a/b.js":   "js",
		"data/input.txt":        "in",
		".skillguardignore":     "",
		"skillguard.json":       "{}",
	})
	got, err := Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	want := []string{"data/input.txt", "skill.sh"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Discover = %v, want %v", got, want)
	}
}

func TestDiscoverErrors(t *testing.T) {
	t.Run("missing directory", func(t *testing.T) {
		if _, err := Discover(filepath.Join(t.TempDir(), "missing")); err == nil {
			t.Error("missing root should fail")
		}
	})
	t.Run("root is file", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "file.txt")
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Discover(p); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Errorf("error = %v, want not a directory", err)
		}
	})
	t.Run("invalid ignore pattern", func(t *testing.T) {
		for _, pat := range []string{"data/", "a\\b", "a//b", "../x", "bad\x01char"} {
			root := t.TempDir()
			writeTree(t, root, map[string]string{".skillguardignore": pat + "\n", "skill.sh": "x"})
			if _, err := Discover(root); err == nil || !strings.Contains(err.Error(), ".skillguardignore") {
				t.Errorf("ignore pattern %q error = %v", pat, err)
			}
		}
	})
	t.Run("symlink file", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string]string{"real.txt": "data"})
		outside := filepath.Join(t.TempDir(), "secret.txt")
		if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "link.txt")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		if _, err := Discover(root); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("symlink file error = %v", err)
		}
	})
	t.Run("symlink directory", func(t *testing.T) {
		root := t.TempDir()
		writeTree(t, root, map[string]string{"real/a.txt": "data"})
		if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "linkdir")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		if _, err := Discover(root); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("symlink directory error = %v", err)
		}
	})
	t.Run("irregular fifo file", func(t *testing.T) {
		root := t.TempDir()
		if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
			t.Skipf("mkfifo unsupported: %v", err)
		}
		if _, err := Discover(root); err == nil || !strings.Contains(err.Error(), "irregular") {
			t.Errorf("fifo error = %v", err)
		}
	})
	t.Run("unsupported filename", func(t *testing.T) {
		for _, name := range []string{"has space.txt", "café.txt", "colon:name.txt"} {
			root := t.TempDir()
			writeTree(t, root, map[string]string{name: "x"})
			if _, err := Discover(root); err == nil || !strings.Contains(err.Error(), "unsupported payload path") {
				t.Errorf("filename %q error = %v", name, err)
			}
		}
	})
	t.Run("too many files", func(t *testing.T) {
		root := t.TempDir()
		for i := 0; i < manifest.MaxFiles+1; i++ {
			name := "f" + leftPad(i, 5) + ".txt"
			if err := os.WriteFile(filepath.Join(root, name), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := Discover(root); err == nil || !strings.Contains(err.Error(), "too many payload files") {
			t.Errorf("too many files error = %v", err)
		}
	})
}

func leftPad(n, width int) string {
	s := []byte(strings.Repeat("0", width))
	for i := width - 1; i >= 0 && n > 0; i-- {
		s[i] = byte('0' + n%10)
		n /= 10
	}
	return string(s)
}

func TestIgnored(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{".skillguardignore": "keys/**\n*.log\n"})
	cases := []struct {
		rel  string
		want bool
	}{
		{"keys/a.key.json", true},
		{"keys/nested/b.txt", true},
		{"debug.log", true},
		{"sub/debug.log", false}, // *.log is single-segment
		{"README.md", false},
		{"dist/file", true}, // default ignore
		{"node_modules/x/index.js", true},
		{"a/b/thing.key.json", true}, // default **/*.key.json
		{".git/HEAD", true},
		{".skillguard/skills/x", true},
	}
	for _, tc := range cases {
		got, err := Ignored(root, tc.rel)
		if err != nil {
			t.Fatalf("Ignored(%q): %v", tc.rel, err)
		}
		if got != tc.want {
			t.Errorf("Ignored(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
	bad := t.TempDir()
	writeTree(t, bad, map[string]string{".skillguardignore": "../bad\n"})
	if _, err := Ignored(bad, "x"); err == nil {
		t.Error("invalid ignore file should error")
	}
}

func TestReadFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"a.txt": "alpha", "sub/b.txt": "beta"})
	files, err := ReadFiles(root, []string{"a.txt", "sub/b.txt"})
	if err != nil {
		t.Fatalf("ReadFiles: %v", err)
	}
	if string(files["a.txt"]) != "alpha" || string(files["sub/b.txt"]) != "beta" || len(files) != 2 {
		t.Errorf("unexpected files: %v", files)
	}
	empty, err := ReadFiles(root, nil)
	if err != nil || len(empty) != 0 {
		t.Errorf("ReadFiles(nil) = %v, %v", empty, err)
	}
	if _, err := ReadFiles(root, []string{"missing.txt"}); err == nil {
		t.Error("missing file should error")
	}
	if _, err := ReadFiles(root, []string{"sub"}); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory path error = %v", err)
	}
	if _, err := ReadFiles(root, []string{"../escape.txt"}); err == nil {
		t.Error("unsafe path should error")
	}
	// Symlink target must not be followed.
	if err := os.Symlink(filepath.Join(root, "a.txt"), filepath.Join(root, "link.txt")); err == nil {
		if _, err := ReadFiles(root, []string{"link.txt"}); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("symlink read error = %v", err)
		}
	}
}

func TestReadFilesSizeLimits(t *testing.T) {
	root := t.TempDir()
	big := filepath.Join(root, "big.bin")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(manifest.MaxFileSize + 1); err != nil {
		f.Close()
		t.Skipf("sparse files unsupported: %v", err)
	}
	f.Close()
	if _, err := ReadFiles(root, []string{"big.bin"}); err == nil || !strings.Contains(err.Error(), "max") {
		t.Errorf("oversized file error = %v", err)
	}

	root2 := t.TempDir()
	for _, name := range []string{"a.bin", "b.bin"} {
		f, err := os.Create(filepath.Join(root2, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(manifest.MaxFileSize); err != nil {
			f.Close()
			t.Fatal(err)
		}
		f.Close()
	}
	if err := os.WriteFile(filepath.Join(root2, "c.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFiles(root2, []string{"a.bin", "b.bin", "c.txt"}); err == nil || !strings.Contains(err.Error(), "payload exceeds") {
		t.Errorf("total size error = %v", err)
	}
}

func TestLoadManifest(t *testing.T) {
	root := t.TempDir()
	if _, _, err := LoadManifest(root); err == nil || !strings.Contains(err.Error(), "no skillguard.json") {
		t.Errorf("missing manifest error = %v", err)
	}
	writeTree(t, root, map[string]string{"skillguard.json": "{}"})
	m, data, err := LoadManifest(root)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if m == nil || len(data) == 0 {
		t.Error("empty expected values")
	}
	writeTree(t, root, map[string]string{"skillguard.json": `{"schemaVersion":1,"unknown":true}`})
	if _, _, err := LoadManifest(root); err == nil || !strings.Contains(err.Error(), "skillguard.json") {
		t.Errorf("unknown field error = %v", err)
	}
	writeTree(t, root, map[string]string{"skillguard.json": "{"})
	if _, _, err := LoadManifest(root); err == nil {
		t.Error("malformed manifest should error")
	}
	huge := "{" + strings.Repeat(" ", 1<<20) + "}"
	writeTree(t, root, map[string]string{"skillguard.json": huge})
	if _, _, err := LoadManifest(root); err == nil || !strings.Contains(err.Error(), "larger than 1 MiB") {
		t.Errorf("huge manifest error = %v", err)
	}
}

func TestLoadManifestDoesNotValidateSemantics(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"skillguard.json": `{"schemaVersion":99,"name":"BAD NAME","version":"nope","description":"","permissions":{},"entrypoint":"a.sh","files":[]}`})
	m, _, err := LoadManifest(root)
	if err != nil {
		t.Fatalf("LoadManifest should only parse: %v", err)
	}
	if err := m.Validate(); err == nil {
		t.Error("loaded manifest should fail semantic validation")
	}
}

func TestCleanRel(t *testing.T) {
	cases := map[string]string{
		"./data//input.txt": "data/input.txt",
		"a/./b/../c":        "a/c",
		"a/b/c.txt":         "a/b/c.txt",
		"":                  ".",
	}
	for in, want := range cases {
		if got := CleanRel(in); got != want {
			t.Errorf("CleanRel(%q) = %q, want %q", in, got, want)
		}
	}
}
