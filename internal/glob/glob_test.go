package glob

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestValidateValid(t *testing.T) {
	cases := []string{
		"*", "**", "**/*", "data/**", "out/*.json", "a?c.txt", "src/**/*.go", "docs/**/img/*.png",
		"skillguard.json", "a/b/c", "*.key.json", "**/*.key.json", "src/**/test/**", "file[1].txt",
		"a b/c d.txt", "..hidden", "x..y",
	}
	for _, p := range cases {
		if err := Validate(p); err != nil {
			t.Errorf("Validate(%q) = %v, want nil", p, err)
		}
	}
}

func TestValidateInvalid(t *testing.T) {
	cases := map[string]string{
		"":                       "empty",
		"/etc/passwd":            "relative",
		"data/":                  "slash",
		"data\\input":            "forward",
		"data//input":            "empty",
		"./data":                 "dot",
		"../secret":              "dot",
		"data/../secret":         "dot",
		"data/./input":           "dot",
		"bad\x00name":            "control",
		"bad\nname":              "control",
		"bad\x7fname":            "control",
		strings.Repeat("a", 257): "longer",
	}
	for p, want := range cases {
		err := Validate(p)
		if err == nil {
			t.Errorf("Validate(%q) = nil, want error containing %q", p, want)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Validate(%q) = %q, want substring %q", p, err, want)
		}
	}
}

func TestMatch(t *testing.T) {
	cases := []struct {
		pattern string
		name    string
		want    bool
	}{
		{"*", "README.md", true},
		{"*", "data/input.txt", false},
		{"*.md", "README.md", true},
		{"*.md", "docs/README.md", false},
		{"*.key.json", "auzzy.key.json", true},
		{"*.key.json", "keys/auzzy.key.json", false},
		{"**/*.key.json", "auzzy.key.json", true},
		{"**/*.key.json", "keys/sub/auzzy.key.json", true},
		{"**/*.key.json", "keys/auzzy.txt", false},
		{"**", "anything/at/all.txt", true},
		{"**/*", "a", true},
		{"**/*", "a/b/c", true},
		{"data/**", "data/input.txt", true},
		{"data/**", "data/sub/deep/input.txt", true},
		{"data/**", "data", false},
		{"data/**", "database/input.txt", false},
		{"data/**", "x/data/input.txt", false},
		{"data/**/*.json", "data/a.json", true},
		{"data/**/*.json", "data/x/y/a.json", true},
		{"data/**/*.json", "data/a.txt", false},
		{"**/test/**", "test/a", true},
		{"**/test/**", "src/test/a/b", true},
		{"**/test/**", "src/mytest/a", false},
		{"keys/**", "keys/auzzy.key.json", true},
		{"keys/**", "keys", false},
		{"a?c.txt", "abc.txt", true},
		{"a?c.txt", "a/c.txt", false},
		{"a?c.txt", "ac.txt", false},
		{"file[1].txt", "file[1].txt", true}, // brackets are literal
		{"file[1].txt", "file1.txt", false},
		{"a.b", "axb", false}, // dot is literal
		{"a+b", "a+b", true},
		{"UPPER/*", "UPPER/file", true},
		{"UPPER/*", "upper/file", false},
		{"**/*.key.json", "a/b/c/d/e/f.key.json", true},
	}
	for _, tc := range cases {
		if got := Match(tc.pattern, tc.name); got != tc.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tc.pattern, tc.name, got, tc.want)
		}
	}
}

func TestMatchInvalidPatternNeverMatches(t *testing.T) {
	for _, p := range []string{"", "/abs", "data/", "../x", "a//b", "a\\b", "bad\nname"} {
		for _, name := range []string{"", "abs", "data/x", "../x", "a/b", "a\\b", "bad\nname"} {
			if Match(p, name) {
				t.Errorf("Match(invalid %q, %q) = true, want false", p, name)
			}
		}
	}
}

func TestBase(t *testing.T) {
	cases := []struct{ pattern, want string }{
		{"out/**", "out"},
		{"out/*.json", "out"},
		{"out", "out"},
		{"a/b/c/**", "a/b/c"},
		{"**", ""},
		{"*.txt", ""},
		{"*", ""},
		{"a*/b", ""},
		{"a/b*/c", "a"},
		{"a/b/c?", "a/b"},
		{"data/input.txt", "data/input.txt"},
		{"**/x", ""},
	}
	for _, tc := range cases {
		if got := Base(tc.pattern); got != tc.want {
			t.Errorf("Base(%q) = %q, want %q", tc.pattern, got, tc.want)
		}
	}
}

func TestCacheAndConcurrency(t *testing.T) {
	patterns := []string{"data/**", "out/*.json", "**/*.key.json", "src/**/a?c.txt", "keys/**"}
	names := []string{"data/a/b", "out/x.json", "keys/k.key.json", "src/x/abc.txt", "nope"}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				p := patterns[(g+i)%len(patterns)]
				n := names[(g*3+i)%len(names)]
				first := Match(p, n)
				second := Match(p, n)
				if first != second {
					t.Errorf("non-deterministic match for %q %q", p, n)
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzGlobMatch(f *testing.F) {
	f.Add("data/**", "data/input.txt")
	f.Add("**/*.key.json", "keys/auzzy.key.json")
	f.Add("a?c", "abc")
	f.Add("", "")
	f.Add("../x", "/abs")
	f.Add("a/b/c/**", "a/b/c/d")
	f.Fuzz(func(t *testing.T, pattern, name string) {
		if len(pattern) > 1024 || len(name) > 1024 {
			return
		}
		err := Validate(pattern)
		got := Match(pattern, name)
		if err != nil && got {
			t.Fatalf("invalid pattern %q matched %q", pattern, name)
		}
		if got != Match(pattern, name) {
			t.Fatalf("Match not deterministic for %q %q", pattern, name)
		}
	})
}

func BenchmarkMatch(b *testing.B) {
	patterns := []string{"data/**", "**/*.key.json", "out/*.json", "src/**/test/**/*.go", "**"}
	for i := 0; i < b.N; i++ {
		Match(patterns[i%len(patterns)], "src/app/test/unit/main_test.go")
	}
}

func ExampleMatch() {
	fmt.Println(Match("data/**", "data/input.txt"), Match("data/**", "src/data/input.txt"))
	// Output: true false
}
