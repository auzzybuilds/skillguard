package bundle_test

import (
	"sort"
	"testing"

	"github.com/auzzybuilds/skillguard/internal/bundle"
	"github.com/auzzybuilds/skillguard/internal/manifest"
	"github.com/auzzybuilds/skillguard/internal/signing"
)

func benchFixture(b *testing.B) (*manifest.Manifest, map[string][]byte) {
	b.Helper()
	files := map[string][]byte{
		"skill.sh":       []byte("#!/bin/sh\nset -eu\ncat data/input.txt\nmkdir -p out\ncp data/input.txt out/result.txt\n"),
		"data/input.txt": []byte("release 1.2.0\n- fixed a bug\n- added a feature\n"),
		"SKILL.md":       []byte("# Release notes\n\nSummarises release data from data/ into out/.\n"),
	}
	m := &manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion, Name: "bundle-bench", Version: "1.0.0",
		Description: "Bundle benchmark skill.", License: "MIT", Entrypoint: "skill.sh",
		Permissions: manifest.Permissions{Shell: true, Filesystem: manifest.FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}}},
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		m.Files = append(m.Files, manifest.File{Path: p, SHA256: manifest.SHA256Hex(files[p]), Size: int64(len(files[p]))})
	}
	key, err := signing.GenerateKey("Bench")
	if err != nil {
		b.Fatal(err)
	}
	if err := signing.SignManifest(m, key); err != nil {
		b.Fatal(err)
	}
	return m, files
}

func BenchmarkBundleBuild(b *testing.B) {
	m, files := benchFixture(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		data, err := bundle.Build(m, files)
		if err != nil {
			b.Fatal(err)
		}
		if len(data) == 0 {
			b.Fatal("empty bundle")
		}
	}
}

func BenchmarkBundleReadBytes(b *testing.B) {
	m, files := benchFixture(b)
	data, err := bundle.Build(m, files)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := bundle.ReadBytes(data); err != nil {
			b.Fatal(err)
		}
	}
}
