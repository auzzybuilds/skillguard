// Package bundle builds and reads SkillGuard package bundles: deterministic
// tar.gz archives that contain skillguard.json and the payload files.
package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/auzzybuilds/skillguard/internal/manifest"
)

const (
	// MaxBundleSize is the compressed and uncompressed bundle size limit.
	MaxBundleSize = 64 << 20
	// Extension is the conventional bundle file suffix.
	Extension = ".sguard"
)

// Bundle is a parsed package: its manifest plus payload keyed by relative path.
type Bundle struct {
	Manifest *manifest.Manifest
	Files    map[string][]byte
}

// VerifyFiles checks that files is exactly the set listed in the manifest and
// that every size and SHA-256 digest matches. It does not verify signatures.
func VerifyFiles(m *manifest.Manifest, files map[string][]byte) error {
	if m == nil {
		return errors.New("nil manifest")
	}
	if len(m.Files) == 0 {
		return errors.New("manifest lists no files")
	}
	listed := make(map[string]struct{}, len(m.Files))
	var total int64
	for _, f := range m.Files {
		if _, dup := listed[f.Path]; dup {
			return fmt.Errorf("manifest lists %q more than once", f.Path)
		}
		listed[f.Path] = struct{}{}
		data, ok := files[f.Path]
		if !ok {
			return fmt.Errorf("file %q is listed in the manifest but missing from the package", f.Path)
		}
		if int64(len(data)) != f.Size {
			return fmt.Errorf("file %q size mismatch: manifest says %d, package has %d", f.Path, f.Size, len(data))
		}
		if got := manifest.SHA256Hex(data); got != f.SHA256 {
			return fmt.Errorf("file %q hash mismatch: manifest says %s, package has %s", f.Path, f.SHA256, got)
		}
		total += int64(len(data))
		if total > manifest.MaxTotalSize {
			return fmt.Errorf("package payload exceeds %d bytes", manifest.MaxTotalSize)
		}
	}
	for path := range files {
		if _, ok := listed[path]; !ok {
			return fmt.Errorf("file %q is present in the package but not listed in the manifest", path)
		}
	}
	if _, ok := files[m.Entrypoint]; !ok {
		return fmt.Errorf("entrypoint %q is not present in the package", m.Entrypoint)
	}
	return nil
}

// Build creates a deterministic .sguard bundle. The same manifest and files
// always produce identical bytes.
func Build(m *manifest.Manifest, files map[string][]byte) ([]byte, error) {
	if m == nil {
		return nil, errors.New("nil manifest")
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}
	if err := VerifyFiles(m, files); err != nil {
		return nil, err
	}
	mdata, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode manifest: %w", err)
	}
	mdata = append(mdata, '\n')

	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	gz.Header.ModTime = time.Unix(0, 0).UTC()
	gz.Header.OS = 255
	tw := tar.NewWriter(gz)

	writeEntry := func(name string, data []byte) error {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(data)),
			ModTime:  time.Unix(0, 0).UTC(),
			Typeflag: tar.TypeReg,
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := writeEntry(manifest.FileName, mdata); err != nil {
		return nil, fmt.Errorf("write manifest entry: %w", err)
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if err := writeEntry("files/"+p, files[p]); err != nil {
			return nil, fmt.Errorf("write %q: %w", p, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("close gzip: %w", err)
	}
	if buf.Len() > MaxBundleSize {
		return nil, fmt.Errorf("bundle is %d bytes (max %d)", buf.Len(), MaxBundleSize)
	}
	return buf.Bytes(), nil
}

// Write builds a bundle and writes it atomically to path.
func Write(path string, m *manifest.Manifest, files map[string][]byte) error {
	data, err := Build(m, files)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dirOf(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dirOf(path), ".bundle-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// ReadBytes parses and validates a bundle from memory. It enforces entry
// limits, rejects links and unknown entries, and verifies file hashes.
func ReadBytes(data []byte) (*Bundle, error) {
	if len(data) == 0 {
		return nil, errors.New("bundle is empty")
	}
	if len(data) > MaxBundleSize {
		return nil, fmt.Errorf("bundle is %d bytes (max %d)", len(data), MaxBundleSize)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()
	lr := &io.LimitedReader{R: gz, N: MaxBundleSize + 1}
	tr := tar.NewReader(lr)

	var (
		manifestData []byte
		files        = map[string][]byte{}
		entries      int
		total        int64
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		entries++
		if entries > manifest.MaxFiles+1 {
			return nil, fmt.Errorf("bundle has too many entries (max %d)", manifest.MaxFiles+1)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("bundle entry %q has unsupported type %d; only regular files are allowed", hdr.Name, hdr.Typeflag)
		}
		if hdr.Size < 0 || hdr.Size > MaxBundleSize {
			return nil, fmt.Errorf("bundle entry %q has invalid size %d", hdr.Name, hdr.Size)
		}
		if hdr.Name == manifest.FileName {
			if manifestData != nil {
				return nil, errors.New("bundle contains more than one manifest")
			}
			b, err := readLimited(tr, hdr.Size)
			if err != nil {
				return nil, fmt.Errorf("read manifest: %w", err)
			}
			manifestData = b
			continue
		}
		if !strings.HasPrefix(hdr.Name, "files/") {
			return nil, fmt.Errorf("unexpected bundle entry %q; only skillguard.json and files/* are allowed", hdr.Name)
		}
		rel := strings.TrimPrefix(hdr.Name, "files/")
		if err := manifest.ValidateFilePath(rel); err != nil {
			return nil, fmt.Errorf("invalid bundle entry %q: %w", hdr.Name, err)
		}
		if _, dup := files[rel]; dup {
			return nil, fmt.Errorf("bundle contains duplicate file %q", rel)
		}
		if hdr.Size > manifest.MaxFileSize {
			return nil, fmt.Errorf("file %q is %d bytes (max %d)", rel, hdr.Size, manifest.MaxFileSize)
		}
		b, err := readLimited(tr, hdr.Size)
		if err != nil {
			return nil, fmt.Errorf("read %q: %w", rel, err)
		}
		total += int64(len(b))
		if total > MaxBundleSize {
			return nil, fmt.Errorf("bundle payload exceeds %d bytes", MaxBundleSize)
		}
		files[rel] = b
	}
	// Drain the remaining tar stream through the limited reader so that the
	// gzip checksum and length trailer are verified. Without this, corruption at
	// the end of a bundle would go unnoticed.
	if _, err := io.Copy(io.Discard, lr); err != nil {
		return nil, fmt.Errorf("finish bundle stream: %w", err)
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("bundle expands beyond the %d byte limit", MaxBundleSize)
	}
	if manifestData == nil {
		return nil, errors.New("bundle has no skillguard.json manifest")
	}
	m, err := manifest.Parse(manifestData)
	if err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}
	if m.File(m.Entrypoint) == nil {
		return nil, fmt.Errorf("manifest entrypoint %q is not listed in manifest files", m.Entrypoint)
	}
	if len(files) > manifest.MaxFiles {
		return nil, fmt.Errorf("bundle has too many files (%d, max %d)", len(files), manifest.MaxFiles)
	}
	if err := VerifyFiles(m, files); err != nil {
		return nil, err
	}
	return &Bundle{Manifest: m, Files: files}, nil
}

// ReadFile reads and validates a bundle from disk.
func ReadFile(path string) (*Bundle, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("open bundle: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%q is a directory, not a bundle", path)
	}
	if info.Size() > MaxBundleSize {
		return nil, fmt.Errorf("bundle is %d bytes (max %d)", info.Size(), MaxBundleSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read bundle: %w", err)
	}
	b, err := ReadBytes(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

func readLimited(r io.Reader, size int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, size+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != size {
		return nil, fmt.Errorf("size mismatch: expected %d bytes, read %d", size, len(b))
	}
	return b, nil
}

func dirOf(path string) string {
	i := strings.LastIndexAny(path, `/\`)
	if i < 0 {
		return "."
	}
	if i == 0 {
		return path[:1]
	}
	return path[:i]
}
