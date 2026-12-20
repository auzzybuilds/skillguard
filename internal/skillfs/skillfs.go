// Package skillfs discovers the payload files of a skill directory using the
// same rules for packing, scanning and local verification.
package skillfs

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/verkstaddev/skillguard/internal/glob"
	"github.com/verkstaddev/skillguard/internal/manifest"
)

// defaultIgnores are always excluded from a skill payload.
var defaultIgnores = []string{
	".git/**",
	".skillguard/**",
	"dist/**",
	"node_modules/**",
	"*.key.json",
	"**/*.key.json",
}

// Discover returns the sorted relative slash-separated paths of payload files
// under root. It skips metadata files, default ignore patterns and patterns in
// .skillguardignore. Symlinks and irregular files are rejected.
func Discover(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("open skill directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%q is not a directory", root)
	}
	patterns, err := loadIgnore(root)
	if err != nil {
		return nil, err
	}
	patterns = append(append([]string{}, defaultIgnores...), patterns...)

	var paths []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relFS, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if relFS == "." {
			return nil
		}
		rel := filepath.ToSlash(relFS)
		if d.IsDir() {
			// Skip ignored directories early, but only when they are not the root.
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlinks are not allowed in skill payloads: %s", rel)
			}
			return nil
		}
		switch rel {
		case manifest.FileName, manifest.PolicyFileName, manifest.IgnoreFileName:
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlinks are not allowed in skill payloads: %s", rel)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("irregular file is not allowed in skill payloads: %s", rel)
		}
		for _, pat := range patterns {
			if glob.Match(pat, rel) {
				return nil
			}
		}
		if err := manifest.ValidateFilePath(rel); err != nil {
			return fmt.Errorf("unsupported payload path %q: %w", rel, err)
		}
		paths = append(paths, rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	if len(paths) > manifest.MaxFiles {
		return nil, fmt.Errorf("too many payload files: %d (max %d)", len(paths), manifest.MaxFiles)
	}
	return paths, nil
}

// Ignored reports whether a relative path would be excluded by default rules
// or by the directory's .skillguardignore file.
func Ignored(root, rel string) (bool, error) {
	extra, err := loadIgnore(root)
	if err != nil {
		return false, err
	}
	for _, pat := range append(append([]string{}, defaultIgnores...), extra...) {
		if glob.Match(pat, rel) {
			return true, nil
		}
	}
	return false, nil
}

// ReadFiles reads the listed relative paths from root, enforcing size limits.
func ReadFiles(root string, paths []string) (map[string][]byte, error) {
	files := make(map[string][]byte, len(paths))
	var total int64
	for _, rel := range paths {
		if err := manifest.ValidateFilePath(rel); err != nil {
			return nil, err
		}
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return nil, fmt.Errorf("read %q: %w", rel, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%q is not a regular file", rel)
		}
		if info.Size() > manifest.MaxFileSize {
			return nil, fmt.Errorf("file %q is %d bytes (max %d)", rel, info.Size(), manifest.MaxFileSize)
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return nil, fmt.Errorf("read %q: %w", rel, err)
		}
		total += int64(len(data))
		if total > manifest.MaxTotalSize {
			return nil, fmt.Errorf("payload exceeds %d bytes", manifest.MaxTotalSize)
		}
		files[rel] = data
	}
	return files, nil
}

// LoadManifest reads and parses root/skillguard.json.
func LoadManifest(root string) (*manifest.Manifest, []byte, error) {
	p := filepath.Join(root, manifest.FileName)
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("no %s found in %s (run: skillguard init)", manifest.FileName, root)
		}
		return nil, nil, fmt.Errorf("read manifest: %w", err)
	}
	if len(data) > 1<<20 {
		return nil, nil, errors.New("manifest is larger than 1 MiB")
	}
	m, err := manifest.ParseFile(data, manifest.FileName)
	if err != nil {
		return nil, nil, err
	}
	return m, data, nil
}

func loadIgnore(root string) ([]string, error) {
	f, err := os.Open(filepath.Join(root, manifest.IgnoreFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", manifest.IgnoreFileName, err)
	}
	defer f.Close()
	var patterns []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Normalise a leading "./" and a leading "/" for convenience.
		line = strings.TrimPrefix(line, "./")
		line = strings.TrimPrefix(line, "/")
		if err := glob.Validate(line); err != nil {
			return nil, fmt.Errorf("%s: %w", manifest.IgnoreFileName, err)
		}
		patterns = append(patterns, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", manifest.IgnoreFileName, err)
	}
	return patterns, nil
}

// CleanRel normalises a relative slash path for display.
func CleanRel(p string) string { return path.Clean(filepath.ToSlash(p)) }
