package store_test

import (
	"encoding/json"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/auzzybuilds/skillguard/internal/manifest"
	"github.com/auzzybuilds/skillguard/internal/scanner"
	"github.com/auzzybuilds/skillguard/internal/signing"
	"github.com/auzzybuilds/skillguard/internal/store"
)

func benchKey(b *testing.B) *signing.Key {
	b.Helper()
	k, err := signing.GenerateKey("Bench")
	if err != nil {
		b.Fatal(err)
	}
	return k
}

func benchRecord(b *testing.B, key *signing.Key, name, version string, payload map[string][]byte, bundle []byte) store.VersionRecord {
	b.Helper()
	m := manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion, Name: name, Version: version,
		Description: "Benchmark skill", Entrypoint: "skill.sh",
		Permissions: manifest.Permissions{Shell: true, Filesystem: manifest.FilesystemPermissions{Write: []string{"out/**"}}},
		Files:       []manifest.File{},
	}
	paths := make([]string, 0, len(payload))
	for p := range payload {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		data := payload[p]
		m.Files = append(m.Files, manifest.File{Path: p, SHA256: manifest.SHA256Hex(data), Size: int64(len(data))})
	}
	if err := signing.SignManifest(&m, key); err != nil {
		b.Fatal(err)
	}
	now := time.Now().UTC()
	return store.VersionRecord{
		Manifest: m, PublishedAt: now, PublishedBy: "admin", KeyID: key.KeyID,
		BundleSHA256: manifest.SHA256Hex(bundle), BundleSize: int64(len(bundle)),
		Scan: scanner.Result{Scanner: "SkillGuard", ScannerVersion: scanner.Version, RiskScore: 13, RiskLevel: scanner.RiskLevel(13), Findings: []scanner.Finding{}},
	}
}

func BenchmarkStoreCreateVersion(b *testing.B) {
	st, err := store.Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	key := benchKey(b)
	payload := map[string][]byte{"skill.sh": []byte("#!/bin/sh\necho hello\n"), "data/input.txt": []byte("hello world\n")}
	bundle := []byte("benchmark bundle bytes")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := benchRecord(b, key, "bench-skill", fmt.Sprintf("1.0.%d", i), payload, bundle)
		if _, err := st.CreateVersion(rec, payload, bundle, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStoreCreateVersionParallel(b *testing.B) {
	st, err := store.Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	key := benchKey(b)
	payload := map[string][]byte{"skill.sh": []byte("#!/bin/sh\necho hello\n"), "data/input.txt": []byte("hello world\n")}
	bundle := []byte("benchmark bundle bytes")
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			i++
			// Parallel writers publish different skills to model real usage.
			rec := benchRecord(b, key, fmt.Sprintf("bench-skill-%d", i%16), "1.0.0", payload, bundle)
			_, _ = st.CreateVersion(rec, payload, bundle, nil)
		}
	})
}

func BenchmarkStoreListSkills(b *testing.B) {
	st, err := store.Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	key := benchKey(b)
	payload := map[string][]byte{"skill.sh": []byte("#!/bin/sh\necho hello\n")}
	for i := 0; i < 200; i++ {
		rec := benchRecord(b, key, fmt.Sprintf("skill-%03d", i), "1.0.0", payload, []byte("bundle"))
		if _, err := st.CreateVersion(rec, payload, []byte("bundle"), nil); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := st.ListSkills(store.ListOptions{MaxRisk: -1, Limit: 50, Sort: "name"}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuditEventJSON(b *testing.B) {
	ev := store.AuditEvent{ID: 42, Time: time.Now().UTC(), Actor: "admin", Action: "install", Skill: "demo-skill", Version: "1.0.0", Outcome: "ok", Detail: "installed demo-skill@1.0.0", Metadata: map[string]any{"riskScore": 13}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := json.Marshal(ev); err != nil {
			b.Fatal(err)
		}
	}
}
