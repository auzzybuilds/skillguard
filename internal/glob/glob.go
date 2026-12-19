// Package glob implements the small, predictable glob language used by
// SkillGuard filesystem permissions and ignore files.
//
// Syntax:
//
//   - matches any run of characters inside one path segment
//     ?    matches one character inside one path segment
//     **   matches any run of characters, including "/"
//     **/  matches zero or more whole path segments
//
// Patterns and names always use forward slashes and are relative.
package glob

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

const maxPatternLength = 256

// Validate checks that pattern is a safe relative glob.
func Validate(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("pattern is empty")
	}
	if len(pattern) > maxPatternLength {
		return fmt.Errorf("pattern is longer than %d bytes", maxPatternLength)
	}
	if strings.HasPrefix(pattern, "/") {
		return fmt.Errorf("pattern %q must be relative", pattern)
	}
	if strings.HasSuffix(pattern, "/") {
		return fmt.Errorf("pattern %q must not end with a slash", pattern)
	}
	if strings.Contains(pattern, "\\") {
		return fmt.Errorf("pattern %q must use forward slashes", pattern)
	}
	for _, r := range pattern {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("pattern contains a control character")
		}
	}
	for _, seg := range strings.Split(pattern, "/") {
		switch seg {
		case "":
			return fmt.Errorf("pattern %q contains an empty path segment", pattern)
		case ".", "..":
			return fmt.Errorf("pattern %q must not contain dot segments (\".\" or \"..\")", pattern)
		}
	}
	return nil
}

var (
	cache sync.Map // pattern -> *regexp.Regexp
)

// Match reports whether the relative slash-separated name matches pattern.
// Invalid patterns never match.
func Match(pattern, name string) bool {
	re := compile(pattern)
	if re == nil {
		return false
	}
	return re.MatchString(name)
}

// Base returns the top-level directory that a write pattern covers. The
// runner mounts this directory read-write in the sandbox. A pattern with a
// wildcard in its first segment covers the whole work directory and returns "".
func Base(pattern string) string {
	idx := strings.IndexAny(pattern, "*?")
	if idx < 0 {
		return pattern
	}
	prefix := pattern[:idx]
	if slash := strings.LastIndex(prefix, "/"); slash >= 0 {
		return prefix[:slash]
	}
	return ""
}

func compile(pattern string) *regexp.Regexp {
	if v, ok := cache.Load(pattern); ok {
		return v.(*regexp.Regexp)
	}
	if Validate(pattern) != nil {
		return nil
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); {
		switch pattern[i] {
		case '*':
			j := i
			for j < len(pattern) && pattern[j] == '*' {
				j++
			}
			if j-i >= 2 {
				if j < len(pattern) && pattern[j] == '/' {
					b.WriteString("(?:.*/)?")
					j++
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
			i = j
		case '?':
			b.WriteString("[^/]")
			i++
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
			i++
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	cache.Store(pattern, re)
	return re
}
