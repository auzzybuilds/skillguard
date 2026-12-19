// Package semver implements the parts of Semantic Versioning 2.0.0 that
// SkillGuard needs for validation, ordering and latest-version selection.
package semver

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Version is a parsed semantic version.
type Version struct {
	Major uint64
	Minor uint64
	Patch uint64
	Pre   []string
	Build []string
}

var versionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

// Parse parses a strict MAJOR.MINOR.PATCH version with optional pre-release
// and build metadata. Leading "v" prefixes and leading zeroes are rejected.
func Parse(s string) (Version, error) {
	var v Version
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return v, fmt.Errorf("invalid semantic version %q (want MAJOR.MINOR.PATCH)", s)
	}
	var err error
	if v.Major, err = strconv.ParseUint(m[1], 10, 64); err != nil {
		return v, fmt.Errorf("invalid major version: %w", err)
	}
	if v.Minor, err = strconv.ParseUint(m[2], 10, 64); err != nil {
		return v, fmt.Errorf("invalid minor version: %w", err)
	}
	if v.Patch, err = strconv.ParseUint(m[3], 10, 64); err != nil {
		return v, fmt.Errorf("invalid patch version: %w", err)
	}
	if m[4] != "" {
		v.Pre = strings.Split(m[4], ".")
		for _, id := range v.Pre {
			if isNumeric(id) && len(id) > 1 && id[0] == '0' {
				return Version{}, fmt.Errorf("invalid semantic version %q: numeric pre-release identifier %q has a leading zero", s, id)
			}
		}
	}
	if m[5] != "" {
		v.Build = strings.Split(m[5], ".")
	}
	return v, nil
}

// Valid reports whether s is a valid semantic version.
func Valid(s string) bool {
	_, err := Parse(s)
	return err == nil
}

// IsPrerelease reports whether the version has a pre-release suffix.
func (v Version) IsPrerelease() bool { return len(v.Pre) > 0 }

// String returns the canonical string form of v.
func (v Version) String() string {
	s := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if len(v.Pre) > 0 {
		s += "-" + strings.Join(v.Pre, ".")
	}
	if len(v.Build) > 0 {
		s += "+" + strings.Join(v.Build, ".")
	}
	return s
}

// Compare returns -1, 0 or 1 when v has lower, equal or higher precedence than o.
// Build metadata is ignored, as required by SemVer 2.0.0.
func (v Version) Compare(o Version) int {
	if c := cmpUint(v.Major, o.Major); c != 0 {
		return c
	}
	if c := cmpUint(v.Minor, o.Minor); c != 0 {
		return c
	}
	if c := cmpUint(v.Patch, o.Patch); c != 0 {
		return c
	}
	switch {
	case len(v.Pre) == 0 && len(o.Pre) == 0:
		return 0
	case len(v.Pre) == 0:
		return 1
	case len(o.Pre) == 0:
		return -1
	}
	for i := 0; i < len(v.Pre) && i < len(o.Pre); i++ {
		a, b := v.Pre[i], o.Pre[i]
		if a == b {
			continue
		}
		an, bn := isNumeric(a), isNumeric(b)
		switch {
		case an && bn:
			ai, _ := strconv.ParseUint(a, 10, 64)
			bi, _ := strconv.ParseUint(b, 10, 64)
			if ai < bi {
				return -1
			}
			if ai > bi {
				return 1
			}
		case an:
			return -1
		case bn:
			return 1
		default:
			if a < b {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(v.Pre) < len(o.Pre):
		return -1
	case len(v.Pre) > len(o.Pre):
		return 1
	}
	return 0
}

// CompareStrings compares two semantic versions. Invalid versions sort first.
func CompareStrings(a, b string) int {
	av, ae := Parse(a)
	bv, be := Parse(b)
	if ae != nil || be != nil {
		if ae != nil && be != nil {
			return strings.Compare(a, b)
		}
		if ae != nil {
			return -1
		}
		return 1
	}
	return av.Compare(bv)
}

func cmpUint(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ErrInvalid is returned by helper functions when a version cannot be parsed.
var ErrInvalid = errors.New("invalid semantic version")
