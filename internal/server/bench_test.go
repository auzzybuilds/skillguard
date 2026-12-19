package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"

	"github.com/auzzybuilds/skillguard/internal/bundle"
	"github.com/auzzybuilds/skillguard/internal/manifest"
	"github.com/auzzybuilds/skillguard/internal/server"
	"github.com/auzzybuilds/skillguard/internal/signing"
	"github.com/auzzybuilds/skillguard/internal/store"
)

const benchToken = "bench-admin-token-0123456789abcdef"

type benchRegistry struct {
	url    string
	client *http.Client
	key    *signing.Key
}

func newBenchRegistry(b *testing.B) *benchRegistry {
	b.Helper()
	st, err := store.Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	srv, err := server.New(server.Config{Store: st, DataDir: b.TempDir(), AdminToken: benchToken, Version: "bench", Quiet: true})
	if err != nil {
		st.Close()
		b.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	b.Cleanup(func() {
		ts.Close()
		_ = st.Close()
	})
	key, err := signing.GenerateKey("Auzzy")
	if err != nil {
		b.Fatal(err)
	}
	reg := &benchRegistry{url: ts.URL, client: ts.Client(), key: key}
	body, _ := json.Marshal(map[string]string{"name": "Auzzy", "publicKey": key.PublicKey})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/keys", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+benchToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := reg.client.Do(req)
	if err != nil {
		b.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b.Fatalf("add key: HTTP %d", resp.StatusCode)
	}
	return reg
}

func (r *benchRegistry) makeBundle(b *testing.B, name, version string) []byte {
	b.Helper()
	files := map[string][]byte{
		"skill.sh":       []byte("#!/bin/sh\nset -eu\ncat data/input.txt > out/result.txt\n"),
		"data/input.txt": []byte("hello benchmark\n"),
	}
	m := &manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion, Name: name, Version: version,
		Description: "API benchmark skill.", Entrypoint: "skill.sh",
		Permissions: manifest.Permissions{Shell: true, Filesystem: manifest.FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}}},
		Files:       []manifest.File{},
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		m.Files = append(m.Files, manifest.File{Path: p, SHA256: manifest.SHA256Hex(files[p]), Size: int64(len(files[p]))})
	}
	if err := signing.SignManifest(m, r.key); err != nil {
		b.Fatal(err)
	}
	data, err := bundle.Build(m, files)
	if err != nil {
		b.Fatal(err)
	}
	return data
}

func (r *benchRegistry) publish(b *testing.B, data []byte) {
	b.Helper()
	req, _ := http.NewRequest(http.MethodPost, r.url+"/api/v1/skills", bytes.NewReader(data))
	req.Header.Set("Authorization", "Bearer "+benchToken)
	req.Header.Set("Content-Type", "application/gzip")
	resp, err := r.client.Do(req)
	if err != nil {
		b.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b.Fatalf("publish: HTTP %d: %s", resp.StatusCode, body)
	}
}

func (r *benchRegistry) getRaw(b *testing.B, path string) int {
	req, _ := http.NewRequest(http.MethodGet, r.url+path, nil)
	resp, err := r.client.Do(req)
	if err != nil {
		b.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// BenchmarkAPIPublish measures a full signed publish (verify, scan, store).
func BenchmarkAPIPublish(b *testing.B) {
	reg := newBenchRegistry(b)
	// Published versions are immutable, so every iteration needs a fresh
	// signed bundle. Bundles are prepared in small batches and reused only
	// after a new name is assigned; a batch is 64 publishes, so the setup
	// cost amortises to a few microseconds per operation.
	queue := make([][]byte, 0, 64)
	published := 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if len(queue) == 0 {
			for j := 0; j < 64; j++ {
				queue = append(queue, reg.makeBundle(b, fmt.Sprintf("bench-publish-%03d", published), "1.0.0"))
				published++
			}
		}
		reg.publish(b, queue[0])
		queue = queue[1:]
	}
}

// BenchmarkAPIListAndDetail measures read latency on a seeded registry.
func BenchmarkAPIListAndDetail(b *testing.B) {
	reg := newBenchRegistry(b)
	for i := 0; i < 40; i++ {
		reg.publish(b, reg.makeBundle(b, fmt.Sprintf("bench-skill-%02d", i), "1.0.0"))
	}
	paths := []string{"/api/v1/skills?limit=20", "/api/v1/skills?q=bench&sort=risk", "/api/v1/skills/bench-skill-07", "/api/v1/skills/bench-skill-07/versions/1.0.0", "/api/v1/skills/bench-skill-07/versions/1.0.0/bundle", "/api/v1/stats", "/api/v1/health"}
	for _, p := range paths {
		path := p
		b.Run(path, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if code := reg.getRaw(b, path); code != http.StatusOK {
					b.Fatalf("GET %s: HTTP %d", path, code)
				}
			}
		})
	}
}
