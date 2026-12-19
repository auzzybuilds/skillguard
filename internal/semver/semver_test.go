package semver

import (
	"sort"
	"strings"
	"testing"
)

func TestParseValid(t *testing.T) {
	cases := []struct {
		in    string
		major uint64
		minor uint64
		patch uint64
		pre   []string
		build []string
		preR  bool
	}{
		{"0.0.0", 0, 0, 0, nil, nil, false},
		{"1.2.3", 1, 2, 3, nil, nil, false},
		{"10.20.30", 10, 20, 30, nil, nil, false},
		{"1.0.0-alpha", 1, 0, 0, []string{"alpha"}, nil, true},
		{"1.0.0-alpha.1", 1, 0, 0, []string{"alpha", "1"}, nil, true},
		{"1.0.0-0.3.7", 1, 0, 0, []string{"0", "3", "7"}, nil, true},
		{"1.0.0-x.7.z.92", 1, 0, 0, []string{"x", "7", "z", "92"}, nil, true},
		{"1.0.0-x-y-z.--", 1, 0, 0, []string{"x-y-z", "--"}, nil, true},
		{"1.0.0+20130313144700", 1, 0, 0, nil, []string{"20130313144700"}, false},
		{"1.0.0-beta+exp.sha.5114f85", 1, 0, 0, []string{"beta"}, []string{"exp", "sha", "5114f85"}, true},
		{"1.0.0+21AF26D3----117B344092BD", 1, 0, 0, nil, []string{"21AF26D3----117B344092BD"}, false},
		{"1.0.0-01a", 1, 0, 0, []string{"01a"}, nil, true}, // alphanumeric identifiers may start with zero
		{"18446744073709551615.0.0", ^uint64(0), 0, 0, nil, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			v, err := Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse(%q) failed: %v", tc.in, err)
			}
			if v.Major != tc.major || v.Minor != tc.minor || v.Patch != tc.patch {
				t.Errorf("core = %d.%d.%d, want %d.%d.%d", v.Major, v.Minor, v.Patch, tc.major, tc.minor, tc.patch)
			}
			if strings.Join(v.Pre, ".") != strings.Join(tc.pre, ".") {
				t.Errorf("pre = %v, want %v", v.Pre, tc.pre)
			}
			if strings.Join(v.Build, ".") != strings.Join(tc.build, ".") {
				t.Errorf("build = %v, want %v", v.Build, tc.build)
			}
			if v.IsPrerelease() != tc.preR {
				t.Errorf("IsPrerelease() = %v, want %v", v.IsPrerelease(), tc.preR)
			}
			if got := v.String(); got != tc.in {
				t.Errorf("String() = %q, want %q", got, tc.in)
			}
			if !Valid(tc.in) {
				t.Errorf("Valid(%q) = false, want true", tc.in)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	cases := []string{
		"", " ", "1", "1.2", "1.2.3.4", "v1.2.3", "V1.2.3", " 1.2.3", "1.2.3 ", "1.2.3\n",
		"01.2.3", "1.02.3", "1.2.03", "a.b.c", "1.2.x", "1.2.3-", "1.2.3+", "1.2.3-+",
		"1.2.3-a..b", "1.2.3-a.", "1.2.3-.a", "1.2.3+a..b", "1.2.3-a_b", "1.2.3+a_b",
		"1.2.3-01", "1.2.3-alpha.01", "1.2.3-alpha.00", "1.2.3-00", "1.2.3-α",
		"18446744073709551616.0.0", "0.18446744073709551616.0", "0.0.18446744073709551616",
		"-1.2.3", "1.-2.3", "1.2.-3", "1.2.3-ä", "1.2.3-alpha beta",
	}
	for _, in := range cases {
		t.Run(in, func(t *testing.T) {
			if _, err := Parse(in); err == nil {
				t.Errorf("Parse(%q) succeeded, want error", in)
			}
			if Valid(in) {
				t.Errorf("Valid(%q) = true, want false", in)
			}
		})
	}
}

func TestParseHugeNumbers(t *testing.T) {
	v, err := Parse("18446744073709551615.18446744073709551615.18446744073709551615")
	if err != nil {
		t.Fatalf("max uint64 version should parse: %v", err)
	}
	if v.Major != ^uint64(0) || v.Minor != ^uint64(0) || v.Patch != ^uint64(0) {
		t.Fatalf("unexpected max version: %+v", v)
	}
	v2, err := Parse("18446744073709551614.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if v.Compare(v2) != 1 {
		t.Errorf("max version should sort after max-1")
	}
}

func TestStringRoundTrip(t *testing.T) {
	inputs := []string{"1.2.3", "0.0.0-0", "2.0.0-rc.1+build.5", "9.9.9+meta"}
	for _, in := range inputs {
		v, err := Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Parse(v.String())
		if err != nil {
			t.Fatalf("re-parse %q: %v", v.String(), err)
		}
		if again.Compare(v) != 0 || again.String() != v.String() {
			t.Errorf("round trip mismatch for %q: %+v vs %+v", in, v, again)
		}
	}
}

func TestVersionStringPreservesBuildMetadata(t *testing.T) {
	v := Version{Major: 1, Minor: 2, Patch: 3, Pre: []string{"rc", "1"}, Build: []string{"sha", "abc"}}
	if got, want := v.String(), "1.2.3-rc.1+sha.abc"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
	if !v.IsPrerelease() {
		t.Error("expected prerelease")
	}
	plain := Version{Major: 1, Minor: 2, Patch: 3}
	if plain.IsPrerelease() {
		t.Error("plain version must not be a prerelease")
	}
}

func TestCompare(t *testing.T) {
	// Ordered from lowest to highest precedence (SemVer 2.0.0 section 11).
	ordered := []string{
		"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
		"1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
		"1.0.1", "1.1.0", "1.2.0", "2.0.0-rc.1", "2.0.0", "10.0.0",
	}
	parsed := make([]Version, len(ordered))
	for i, s := range ordered {
		v, err := Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		parsed[i] = v
	}
	for i := 0; i < len(parsed); i++ {
		for j := 0; j < len(parsed); j++ {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := parsed[i].Compare(parsed[j]); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", ordered[i], ordered[j], got, want)
			}
			if got := parsed[j].Compare(parsed[i]); got != -want {
				t.Errorf("antisymmetry failed for %s and %s: got %d", ordered[i], ordered[j], got)
			}
		}
	}
}

func TestCompareBuildMetadataIgnored(t *testing.T) {
	a, _ := Parse("1.0.0+build.1")
	b, _ := Parse("1.0.0+build.2")
	if a.Compare(b) != 0 || b.Compare(a) != 0 {
		t.Error("build metadata must not affect precedence")
	}
	c, _ := Parse("1.0.0-rc.1+zzz")
	d, _ := Parse("1.0.0-rc.1+aaa")
	if c.Compare(d) != 0 {
		t.Error("build metadata must not affect prerelease precedence")
	}
}

func TestComparePrereleaseIdentifierRules(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0-1", "1.0.0-2", -1},
		{"1.0.0-2", "1.0.0-10", -1}, // numeric, not lexical
		{"1.0.0-10", "1.0.0-alpha", -1},
		{"1.0.0-alpha", "1.0.0-beta", -1},
		{"1.0.0-beta", "1.0.0-beta.2", -1}, // shorter set sorts first
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0", "1.0.0-rc.99", 1}, // release beats any prerelease
		{"1.0.0-x.7.z.92", "1.0.0-x.7.z.93", -1},
		{"1.0.0-a-b", "1.0.0-a-c", -1},
		{"2.0.0", "1.999.999", 1},
		{"1.2.3", "1.2.3", 0},
	}
	for _, tc := range cases {
		a, err := Parse(tc.a)
		if err != nil {
			t.Fatal(err)
		}
		b, err := Parse(tc.b)
		if err != nil {
			t.Fatal(err)
		}
		if got := a.Compare(b); got != tc.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCompareStrings(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.1", -1},
		{"1.0.0+1", "1.0.0+2", 0},
		{"2.0.0-rc.1", "2.0.0", -1},
		{"bad", "1.0.0", -1}, // invalid sorts first
		{"1.0.0", "bad", 1},
		{"bad-a", "bad-b", -1}, // both invalid: lexical
		{"bad-b", "bad-a", 1},
		{"bad", "bad", 0},
	}
	for _, tc := range cases {
		if got := CompareStrings(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareStrings(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestSortVersions(t *testing.T) {
	versions := []string{"2.0.0", "1.0.0-alpha", "1.10.0", "1.2.0", "1.0.0", "bad", "1.0.0-beta.2", "1.0.0-beta.11"}
	sort.Slice(versions, func(i, j int) bool { return CompareStrings(versions[i], versions[j]) < 0 })
	want := []string{"bad", "1.0.0-alpha", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0", "1.2.0", "1.10.0", "2.0.0"}
	for i := range want {
		if versions[i] != want[i] {
			t.Fatalf("sorted = %v, want %v", versions, want)
		}
	}
}

func TestErrInvalidExists(t *testing.T) {
	if ErrInvalid == nil || !strings.Contains(ErrInvalid.Error(), "semantic version") {
		t.Errorf("ErrInvalid should describe an invalid semantic version")
	}
}
