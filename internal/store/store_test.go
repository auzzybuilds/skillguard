package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/verkstaddev/skillguard/internal/bundle"
	"github.com/verkstaddev/skillguard/internal/manifest"
	"github.com/verkstaddev/skillguard/internal/scanner"
	"github.com/verkstaddev/skillguard/internal/signing"
)

func testKey(t *testing.T, publisher string) *signing.Key {
	t.Helper()
	k, err := signing.GenerateKey(publisher)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

type versionFixture struct {
	rec   VersionRecord
	files map[string][]byte
	data  []byte
}

// makeVersion builds a signed, packable version fixture. The files always
// include skill.sh, plus any extra files passed by the caller.
func makeVersion(t *testing.T, k *signing.Key, name, version, desc string, perms manifest.Permissions, risk int, extra map[string]string) versionFixture {
	t.Helper()
	files := map[string][]byte{"skill.sh": []byte("#!/bin/sh\necho " + name + " " + version + "\n")}
	for p, content := range extra {
		files[p] = []byte(content)
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sortStrings(paths)
	m := &manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion,
		Name:          name,
		Version:       version,
		Description:   desc,
		License:       "MIT",
		Permissions:   perms,
		Entrypoint:    "skill.sh",
	}
	for _, p := range paths {
		m.Files = append(m.Files, manifest.File{Path: p, SHA256: manifest.SHA256Hex(files[p]), Size: int64(len(files[p]))})
	}
	if err := m.Validate(); err != nil {
		t.Fatalf("fixture manifest invalid: %v", err)
	}
	if k != nil {
		if err := signing.SignManifest(m, k); err != nil {
			t.Fatalf("sign fixture: %v", err)
		}
	}
	data, err := bundle.Build(m, files)
	if err != nil {
		t.Fatalf("build fixture bundle: %v", err)
	}
	keyID := ""
	if m.Signature != nil {
		keyID = m.Signature.KeyID
	}
	rec := VersionRecord{
		Manifest:    *m,
		PublishedBy: "tester",
		KeyID:       keyID,
		Scan:        scanner.Result{RiskScore: risk, RiskLevel: scanner.RiskLevel(risk)},
	}
	return versionFixture{rec: rec, files: files, data: data}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustCreate(t *testing.T, s *Store, k *signing.Key, name, version, desc string, perms manifest.Permissions, risk int, at time.Time, audit *AuditEvent) *VersionRecord {
	t.Helper()
	fx := makeVersion(t, k, name, version, desc, perms, risk, nil)
	fx.rec.PublishedAt = at
	created, err := s.CreateVersion(fx.rec, fx.files, fx.data, audit)
	if err != nil {
		t.Fatalf("create %s@%s: %v", name, version, err)
	}
	return created
}

func TestOpenCloseReopenAndReadOnly(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	k := testKey(t, "Auzzy")
	rec := mustCreate(t, s, k, "persist", "1.0.0", "Persists across reopen", manifest.Permissions{Shell: true}, 5, time.Now(), nil)
	blob, err := s.PutBlob([]byte("blob payload"))
	if err != nil {
		t.Fatalf("put blob: %v", err)
	}
	if _, err := s.AppendAudit(AuditEvent{Actor: "tester", Action: "run", Skill: "persist", Version: "1.0.0", Outcome: "ok"}); err != nil {
		t.Fatalf("append audit: %v", err)
	}
	pk, err := k.PublicKeyRecord("Auzzy", time.Now(), "tester")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutKey(*pk, nil); err != nil {
		t.Fatalf("put key: %v", err)
	}
	bundleData, err := s.GetBlob(rec.BundleSHA256)
	if err != nil || len(bundleData) == 0 {
		t.Fatalf("get bundle blob before close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Read-only reopen sees everything and rejects every write path.
	ro, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	got, err := ro.GetVersion("persist", "1.0.0")
	if err != nil || got.Manifest.Version != "1.0.0" || got.Scan.RiskScore != 5 {
		t.Fatalf("get version after reopen: %+v, %v", got, err)
	}
	if data, err := ro.GetBlob(blob); err != nil || string(data) != "blob payload" {
		t.Fatalf("get blob after reopen: %q, %v", data, err)
	}
	if _, err := ro.ListVersions("persist"); err != nil {
		t.Fatalf("list versions read-only: %v", err)
	}
	if keys, err := ro.ListKeys(); err != nil || len(keys) != 1 {
		t.Fatalf("list keys read-only: %v, %v", keys, err)
	}
	if audits, err := ro.ListAudits(AuditFilter{}); err != nil || len(audits) != 1 {
		t.Fatalf("list audits read-only: %v, %v", audits, err)
	}
	if _, err := ro.PutBlob([]byte("x")); err == nil {
		t.Error("read-only PutBlob should fail")
	}
	if _, err := ro.CreateVersion(*rec, nil, nil, nil); err == nil {
		t.Error("read-only CreateVersion should fail")
	}
	if _, err := ro.Yank("persist", "1.0.0", "reason", "tester", time.Now(), nil); err == nil {
		t.Error("read-only Yank should fail")
	}
	if _, err := ro.AppendAudit(AuditEvent{Action: "run", Outcome: "ok"}); err == nil {
		t.Error("read-only AppendAudit should fail")
	}
	if err := ro.PutKey(*pk, nil); err == nil {
		t.Error("read-only PutKey should fail")
	}
	if err := ro.Close(); err != nil {
		t.Fatalf("close read-only: %v", err)
	}

	if _, err := OpenReadOnly(t.TempDir()); err == nil {
		t.Error("OpenReadOnly on an empty directory should fail")
	}
	if _, err := Open(""); err == nil {
		t.Error("Open with empty directory should fail")
	}

	// Writable reopen keeps data and continues the audit sequence.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	ev, err := s2.AppendAudit(AuditEvent{Actor: "tester", Action: "run", Outcome: "ok"})
	if err != nil {
		t.Fatalf("append audit after reopen: %v", err)
	}
	if ev.ID != 2 {
		t.Errorf("audit sequence did not continue after reopen: id=%d, want 2", ev.ID)
	}
	if sum, err := s2.GetSkill("persist"); err != nil || sum.Latest != "1.0.0" {
		t.Errorf("summary after reopen: %+v, %v", sum, err)
	}
	if !s2.HasBlob(blob) {
		t.Errorf("blob missing after reopen")
	}
}

func TestBlobStoreContentAddressedAndCorruptionDetected(t *testing.T) {
	s := newTestStore(t)
	payload := []byte("content addressed payload")
	sha, err := s.PutBlob(payload)
	if err != nil {
		t.Fatalf("put blob: %v", err)
	}
	if sha != manifest.SHA256Hex(payload) || len(sha) != 64 {
		t.Fatalf("sha = %q", sha)
	}
	if !s.HasBlob(sha) {
		t.Fatal("HasBlob false after PutBlob")
	}
	path := filepath.Join(s.Dir(), "blobs", "sha256", sha[:2], sha)
	if info, err := os.Stat(path); err != nil || info.Size() != int64(len(payload)) {
		t.Fatalf("blob file at %s: %v", path, err)
	}
	// Storing the same content again is deduplicated and returns the same digest.
	sha2, err := s.PutBlob(payload)
	if err != nil || sha2 != sha {
		t.Fatalf("second PutBlob = %q, %v", sha2, err)
	}
	got, err := s.GetBlob(sha)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("GetBlob = %q, %v", got, err)
	}
	if _, err := s.GetBlob("not-a-digest"); err == nil {
		t.Error("GetBlob should reject malformed digests")
	}
	missing := manifest.SHA256Hex([]byte("never stored"))
	if s.HasBlob(missing) {
		t.Error("HasBlob should be false for a missing blob")
	}
	if s.HasBlob("../escape") {
		t.Error("HasBlob should be false for invalid digest")
	}
	if _, err := s.GetBlob(missing); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetBlob missing error = %v, want ErrNotFound", err)
	}
	// Corrupt the blob on disk: GetBlob must verify the digest.
	if err := os.WriteFile(path, []byte("tampered payload!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetBlob(sha); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("expected corruption error, got %v", err)
	}
	// PutBlob must not "repair" an existing corrupt blob by overwriting it silently.
	// (The write path checks existence first, which is intentional to keep blobs immutable.)
}

func TestCreateVersionImmutabilityAndValidation(t *testing.T) {
	s := newTestStore(t)
	k := testKey(t, "Auzzy")
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	created := mustCreate(t, s, k, "immutable", "1.0.0", "First", manifest.Permissions{Shell: true}, 12, now, nil)
	if !created.PublishedAt.Equal(now) {
		t.Errorf("PublishedAt = %v, want %v", created.PublishedAt, now)
	}
	if created.BundleSHA256 == "" || created.BundleSize == 0 || created.KeyID != k.KeyID {
		t.Errorf("record not populated: %+v", created)
	}

	fx := makeVersion(t, k, "immutable", "1.0.0", "Changed content", manifest.Permissions{}, 1, nil)
	if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate version error = %v, want ErrConflict", err)
	}
	got, err := s.GetVersion("immutable", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if got.Manifest.Description != "First" || got.Scan.RiskScore != 12 {
		t.Errorf("original version changed after conflict: %+v", got)
	}

	t.Run("unsigned manifest rejected", func(t *testing.T) {
		fx := makeVersion(t, nil, "unsigned", "1.0.0", "No signature", manifest.Permissions{}, 0, nil)
		if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, nil); err == nil || !strings.Contains(err.Error(), "not signed") {
			t.Fatalf("expected not-signed error, got %v", err)
		}
	})
	t.Run("key id mismatch rejected", func(t *testing.T) {
		fx := makeVersion(t, k, "mismatch", "1.0.0", "Bad key id", manifest.Permissions{}, 0, nil)
		fx.rec.KeyID = testKey(t, "Other").KeyID
		if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, nil); err == nil || !strings.Contains(err.Error(), "keyId") {
			t.Fatalf("expected keyId error, got %v", err)
		}
	})
	t.Run("tampered file content rejected", func(t *testing.T) {
		fx := makeVersion(t, k, "tampered", "1.0.0", "Tampered", manifest.Permissions{}, 0, nil)
		fx.files["skill.sh"] = []byte("#!/bin/sh\necho tampered\n")
		if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, nil); err == nil {
			t.Fatal("expected file mismatch error")
		}
	})
	t.Run("missing file rejected", func(t *testing.T) {
		fx := makeVersion(t, k, "missing-file", "1.0.0", "Missing", manifest.Permissions{}, 0, nil)
		delete(fx.files, "skill.sh")
		if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, nil); err == nil {
			t.Fatal("expected missing file error")
		}
	})
	t.Run("unlisted file rejected", func(t *testing.T) {
		fx := makeVersion(t, k, "extra-file", "1.0.0", "Extra", manifest.Permissions{}, 0, nil)
		fx.files["extra.txt"] = []byte("surprise")
		if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, nil); err == nil {
			t.Fatal("expected unlisted file error")
		}
	})
	t.Run("empty bundle rejected", func(t *testing.T) {
		fx := makeVersion(t, k, "empty-bundle", "1.0.0", "Empty bundle", manifest.Permissions{}, 0, nil)
		if _, err := s.CreateVersion(fx.rec, fx.files, nil, nil); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("expected empty bundle error, got %v", err)
		}
	})
	t.Run("pre-yanked record rejected", func(t *testing.T) {
		fx := makeVersion(t, k, "preyanked", "1.0.0", "Preyanked", manifest.Permissions{}, 0, nil)
		fx.rec.Yanked = true
		if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, nil); err == nil || !strings.Contains(err.Error(), "yanked") {
			t.Fatalf("expected yanked error, got %v", err)
		}
	})
	t.Run("invalid manifest rejected", func(t *testing.T) {
		fx := makeVersion(t, k, "invalid", "1.0.0", "Invalid", manifest.Permissions{}, 0, nil)
		fx.rec.Manifest.Version = "not-semver"
		if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, nil); err == nil {
			t.Fatal("expected invalid manifest error")
		}
	})
}

func TestCreateVersionAuditIsAtomicWithConflict(t *testing.T) {
	s := newTestStore(t)
	k := testKey(t, "Auzzy")
	ev := &AuditEvent{Actor: "tester", Action: "publish", Skill: "atomic", Version: "1.0.0", Outcome: "ok"}
	mustCreate(t, s, k, "atomic", "1.0.0", "First", manifest.Permissions{}, 0, time.Now(), ev)
	if ev.ID != 1 {
		t.Errorf("audit event ID = %d, want 1", ev.ID)
	}
	dup := &AuditEvent{Actor: "tester", Action: "publish", Skill: "atomic", Version: "1.0.0", Outcome: "ok"}
	fx := makeVersion(t, k, "atomic", "1.0.0", "Duplicate", manifest.Permissions{}, 0, nil)
	if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, dup); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate error = %v", err)
	}
	if dup.ID != 0 {
		t.Errorf("audit event from failed CreateVersion got an ID: %d", dup.ID)
	}
	audits, err := s.ListAudits(AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) != 1 {
		t.Fatalf("audit count = %d, want 1 (conflict must roll back audit)", len(audits))
	}
}

func TestListVersionsSemverOrdering(t *testing.T) {
	s := newTestStore(t)
	k := testKey(t, "Auzzy")
	versions := []string{"1.0.0-alpha.1", "1.0.0", "1.10.0", "1.0.0-alpha.2", "1.2.0", "1.0.0-beta.1", "1.0.1"}
	for i, v := range versions {
		mustCreate(t, s, k, "ordered", v, "Version "+v, manifest.Permissions{}, i, time.Now().Add(time.Duration(i)*time.Minute), nil)
	}
	got, err := s.ListVersions("ordered")
	if err != nil {
		t.Fatalf("list versions: %v", err)
	}
	want := []string{"1.10.0", "1.2.0", "1.0.1", "1.0.0", "1.0.0-beta.1", "1.0.0-alpha.2", "1.0.0-alpha.1"}
	if len(got) != len(want) {
		t.Fatalf("got %d versions, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Manifest.Version != want[i] {
			t.Errorf("version[%d] = %s, want %s", i, got[i].Manifest.Version, want[i])
		}
	}
	if _, err := s.ListVersions("no-such-skill"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ListVersions missing error = %v, want ErrNotFound", err)
	}
	if _, err := s.ListVersions("Bad_Name"); err == nil {
		t.Error("ListVersions should reject invalid names")
	}
	if _, err := s.GetVersion("ordered", "9.9.9"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetVersion missing error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetSkill("no-such-skill"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetSkill missing error = %v, want ErrNotFound", err)
	}
	if _, err := s.GetSkill("Bad_Name"); err == nil {
		t.Error("GetSkill should reject invalid names")
	}
}

func TestYankLifecycle(t *testing.T) {
	s := newTestStore(t)
	k := testKey(t, "Auzzy")
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	mustCreate(t, s, k, "tool", "1.0.0", "v1", manifest.Permissions{}, 10, base, nil)
	mustCreate(t, s, k, "tool", "1.1.0", "v1.1", manifest.Permissions{Shell: true}, 22, base.Add(time.Hour), nil)
	mustCreate(t, s, k, "tool", "2.0.0", "v2", manifest.Permissions{Network: []string{"api.example.com:443"}}, 70, base.Add(2*time.Hour), nil)

	sum, err := s.GetSkill("tool")
	if err != nil {
		t.Fatal(err)
	}
	if sum.Latest != "2.0.0" || sum.Versions != 3 || sum.ActiveVersions != 3 || sum.YankedVersions != 0 || sum.LatestRisk != 70 {
		t.Fatalf("initial summary = %+v", sum)
	}

	audit := &AuditEvent{Actor: "admin", Action: "yank", Skill: "tool", Version: "2.0.0", Outcome: "ok"}
	yanked, err := s.Yank("tool", "2.0.0", "Leaked endpoint", "admin", base.Add(3*time.Hour), audit)
	if err != nil {
		t.Fatalf("yank 2.0.0: %v", err)
	}
	if !yanked.Yanked || yanked.YankReason != "Leaked endpoint" || yanked.YankedBy != "admin" || yanked.YankedAt == nil {
		t.Errorf("yank fields not set: %+v", yanked)
	}
	if audit.ID == 0 {
		t.Error("yank audit was not stored")
	}
	sum, _ = s.GetSkill("tool")
	if sum.Latest != "1.1.0" || sum.ActiveVersions != 2 || sum.YankedVersions != 1 || sum.LatestRisk != 22 || sum.Description != "v1.1" {
		t.Errorf("summary after yank = %+v", sum)
	}
	if _, err := s.Yank("tool", "2.0.0", "again", "admin", time.Now(), nil); !errors.Is(err, ErrAlreadyYanked) {
		t.Errorf("second yank error = %v, want ErrAlreadyYanked", err)
	}
	if _, err := s.Yank("tool", "9.9.9", "missing", "admin", time.Now(), nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("yank missing error = %v, want ErrNotFound", err)
	}
	// Yanked versions stay immutable and reserved.
	fx := makeVersion(t, k, "tool", "2.0.0", "replacement", manifest.Permissions{}, 0, nil)
	if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, nil); !errors.Is(err, ErrConflict) {
		t.Errorf("republishing yanked version error = %v, want ErrConflict", err)
	}
	// Yank remaining versions.
	if _, err := s.Yank("tool", "1.1.0", "also bad", "admin", base.Add(4*time.Hour), nil); err != nil {
		t.Fatalf("yank 1.1.0: %v", err)
	}
	sum, _ = s.GetSkill("tool")
	if sum.Latest != "1.0.0" {
		t.Errorf("latest after second yank = %q, want 1.0.0", sum.Latest)
	}
	if _, err := s.Yank("tool", "1.0.0", "cleanup", "admin", base.Add(5*time.Hour), nil); err != nil {
		t.Fatalf("yank 1.0.0: %v", err)
	}
	sum, err = s.GetSkill("tool")
	if err != nil {
		t.Fatalf("skill record should remain after all versions are yanked: %v", err)
	}
	if sum.Latest != "" || sum.ActiveVersions != 0 || sum.YankedVersions != 3 || sum.Versions != 3 {
		t.Errorf("summary with all versions yanked = %+v", sum)
	}
	if sum.Description != "v2" || sum.LatestRisk != 70 {
		t.Errorf("all-yanked summary should describe the highest version: %+v", sum)
	}
	versions, err := s.ListVersions("tool")
	if err != nil || len(versions) != 3 {
		t.Errorf("ListVersions after yank: %d, %v", len(versions), err)
	}
	items, total, err := s.ListSkills(ListOptions{MaxRisk: -1})
	if err != nil || total != 0 || len(items) != 0 {
		t.Errorf("fully yanked skill should be hidden from ListSkills: %d/%d, %v", len(items), total, err)
	}
	// GetSkill for an unknown skill must not resurrect deleted summaries.
	if _, err := s.GetSkill("never-existed"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown skill error = %v", err)
	}
}

func TestListSkillsFiltersSortsAndPagination(t *testing.T) {
	s := newTestStore(t)
	k := testKey(t, "Auzzy")
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	// alpha: 2 versions, shell, risk of latest 15
	mustCreate(t, s, k, "alpha", "1.0.0", "Formats release notes", manifest.Permissions{Shell: true}, 20, base, nil)
	mustCreate(t, s, k, "alpha", "1.2.0", "Formats release notes", manifest.Permissions{Shell: true}, 15, base.Add(2*time.Hour), nil)
	// beta: network + env, risk 70
	mustCreate(t, s, k, "beta", "1.0.0", "Fetches weather forecasts", manifest.Permissions{Network: []string{"api.weather.example:443"}, Env: []string{"WEATHER_KEY"}}, 70, base.Add(time.Hour), nil)
	// gamma: filesystem, risk 25
	mustCreate(t, s, k, "gamma", "1.0.0", "Release helper for docs", manifest.Permissions{Filesystem: manifest.FilesystemPermissions{Read: []string{"docs/**"}, Write: []string{"out/**"}}}, 25, base.Add(3*time.Hour), nil)
	// delta: all versions yanked -> hidden
	mustCreate(t, s, k, "delta", "1.0.0", "Old release tool", manifest.Permissions{Shell: true}, 5, base.Add(4*time.Hour), nil)
	if _, err := s.Yank("delta", "1.0.0", "retired", "admin", base.Add(5*time.Hour), nil); err != nil {
		t.Fatal(err)
	}

	names := func(items []SkillSummary) []string {
		out := make([]string, len(items))
		for i, it := range items {
			out[i] = it.Name
		}
		return out
	}
	assertNames := func(t *testing.T, items []SkillSummary, total int, wantNames []string, wantTotal int) {
		t.Helper()
		got := names(items)
		if strings.Join(got, ",") != strings.Join(wantNames, ",") {
			t.Errorf("names = %v, want %v", got, wantNames)
		}
		if total != wantTotal {
			t.Errorf("total = %d, want %d", total, wantTotal)
		}
	}

	all, total, err := s.ListSkills(ListOptions{MaxRisk: -1})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	assertNames(t, all, total, []string{"alpha", "beta", "gamma"}, 3)

	t.Run("query terms", func(t *testing.T) {
		items, total, err := s.ListSkills(ListOptions{Query: "release", MaxRisk: -1})
		if err != nil {
			t.Fatal(err)
		}
		assertNames(t, items, total, []string{"alpha", "gamma"}, 2)
		items, total, _ = s.ListSkills(ListOptions{Query: "RELEASE helper", MaxRisk: -1})
		assertNames(t, items, total, []string{"gamma"}, 1)
		items, total, _ = s.ListSkills(ListOptions{Query: "no-such-term", MaxRisk: -1})
		assertNames(t, items, total, nil, 0)
	})
	t.Run("permission filters", func(t *testing.T) {
		for perm, want := range map[string][]string{
			"network":    {"beta"},
			"shell":      {"alpha"},
			"env":        {"beta"},
			"filesystem": {"gamma"},
			"any":        {"alpha", "beta", "gamma"},
		} {
			items, total, err := s.ListSkills(ListOptions{Permission: perm, MaxRisk: -1})
			if err != nil {
				t.Fatalf("permission %s: %v", perm, err)
			}
			assertNames(t, items, total, want, len(want))
		}
	})
	t.Run("max risk", func(t *testing.T) {
		items, total, _ := s.ListSkills(ListOptions{MaxRisk: 20})
		assertNames(t, items, total, []string{"alpha"}, 1)
		items, total, _ = s.ListSkills(ListOptions{MaxRisk: 25})
		assertNames(t, items, total, []string{"alpha", "gamma"}, 2)
		items, total, _ = s.ListSkills(ListOptions{MaxRisk: 0})
		assertNames(t, items, total, nil, 0)
	})
	t.Run("sort orders", func(t *testing.T) {
		items, _, _ := s.ListSkills(ListOptions{Sort: "risk", MaxRisk: -1})
		assertNames(t, items, 3, []string{"beta", "gamma", "alpha"}, 3)
		items, _, _ = s.ListSkills(ListOptions{Sort: "updated", MaxRisk: -1})
		assertNames(t, items, 3, []string{"gamma", "alpha", "beta"}, 3)
		items, _, _ = s.ListSkills(ListOptions{Sort: "versions", MaxRisk: -1})
		assertNames(t, items, 3, []string{"alpha", "beta", "gamma"}, 3)
		items, _, _ = s.ListSkills(ListOptions{Sort: "name", MaxRisk: -1})
		assertNames(t, items, 3, []string{"alpha", "beta", "gamma"}, 3)
	})
	t.Run("pagination", func(t *testing.T) {
		items, total, _ := s.ListSkills(ListOptions{Limit: 1, Offset: 1, MaxRisk: -1})
		assertNames(t, items, total, []string{"beta"}, 3)
		items, total, _ = s.ListSkills(ListOptions{Limit: 2, Offset: 2, MaxRisk: -1})
		assertNames(t, items, total, []string{"gamma"}, 3)
		items, total, err := s.ListSkills(ListOptions{Limit: 5, Offset: 10, MaxRisk: -1})
		if err != nil {
			t.Fatal(err)
		}
		assertNames(t, items, total, []string{}, 3)
		if items == nil {
			t.Error("empty page should be a non-nil slice so JSON encodes []")
		}
		items, total, _ = s.ListSkills(ListOptions{Limit: 0, Offset: 0, MaxRisk: -1})
		assertNames(t, items, total, []string{"alpha", "beta", "gamma"}, 3)
		items, total, _ = s.ListSkills(ListOptions{Limit: 500, Offset: -5, MaxRisk: -1})
		assertNames(t, items, total, []string{"alpha", "beta", "gamma"}, 3)
	})
	t.Run("summary projection", func(t *testing.T) {
		items, _, _ := s.ListSkills(ListOptions{Query: "alpha", MaxRisk: -1})
		if len(items) != 1 {
			t.Fatalf("alpha missing")
		}
		sum := items[0]
		if sum.Latest != "1.2.0" || sum.Versions != 2 || sum.ActiveVersions != 2 || sum.LatestKeyID != k.KeyID || sum.LatestRiskLevel != "low" {
			t.Errorf("alpha summary = %+v", sum)
		}
		if sum.LatestPublished.IsZero() || sum.UpdatedAt.IsZero() {
			t.Errorf("timestamps missing: %+v", sum)
		}
	})
	t.Run("invalid options", func(t *testing.T) {
		if _, _, err := s.ListSkills(ListOptions{Permission: "bogus", MaxRisk: -1}); err == nil {
			t.Error("expected unknown permission error")
		}
		if _, _, err := s.ListSkills(ListOptions{Sort: "bogus", MaxRisk: -1}); err == nil {
			t.Error("expected unknown sort error")
		}
	})
}

func TestKeysLifecycle(t *testing.T) {
	s := newTestStore(t)
	k1 := testKey(t, "Zeta")
	k2 := testKey(t, "Alpha")
	now := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	r1, err := k1.PublicKeyRecord("Zeta", now, "admin")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := k2.PublicKeyRecord("Alpha", now.Add(time.Minute), "admin")
	if err != nil {
		t.Fatal(err)
	}
	audit := &AuditEvent{Actor: "admin", Action: "key.add", Outcome: "ok", Detail: "trusted Alpha"}
	if err := s.PutKey(*r2, nil); err != nil {
		t.Fatalf("put key 2: %v", err)
	}
	if err := s.PutKey(*r1, audit); err != nil {
		t.Fatalf("put key 1: %v", err)
	}
	if audit.ID == 0 {
		t.Error("key audit was not stored")
	}
	if err := s.PutKey(*r1, nil); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate key error = %v, want ErrConflict", err)
	}
	got, err := s.GetKey(r1.KeyID)
	if err != nil || got.Name != "Zeta" || got.PublicKey != k1.PublicKey || got.Algorithm != signing.Algorithm {
		t.Fatalf("GetKey = %+v, %v", got, err)
	}
	if _, err := s.GetKey("not-hex"); err == nil {
		t.Error("GetKey should reject malformed key IDs")
	}
	if _, err := s.GetKey(manifest.SHA256Hex([]byte("unknown"))); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetKey missing error = %v, want ErrNotFound", err)
	}
	keys, err := s.ListKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0].Name != "Alpha" || keys[1].Name != "Zeta" {
		t.Errorf("ListKeys order = %+v", keys)
	}
	// Invalid records are rejected.
	if err := s.PutKey(signing.PublicKey{}, nil); err == nil {
		t.Error("empty key record should be rejected")
	}
	bad := *r1
	bad.KeyID = "short"
	if err := s.PutKey(bad, nil); err == nil {
		t.Error("bad key ID should be rejected")
	}
	bad = *r1
	bad.Algorithm = "rsa"
	if err := s.PutKey(bad, nil); err == nil {
		t.Error("bad algorithm should be rejected")
	}
	if keys, _ := s.ListKeys(); len(keys) != 2 {
		t.Errorf("invalid PutKey calls changed the key list: %d", len(keys))
	}
}

func TestAuditSequenceFiltersAndLimits(t *testing.T) {
	s := newTestStore(t)
	events := []AuditEvent{
		{Actor: "alice", Action: "publish", Skill: "alpha", Version: "1.0.0", Outcome: "ok", Detail: "published"},
		{Actor: "alice", Action: "install", Skill: "alpha", Version: "1.0.0", Outcome: "ok"},
		{Actor: "bob", Action: "install", Skill: "alpha", Version: "1.0.0", Outcome: "denied", Detail: "policy"},
		{Actor: "bob", Action: "verify", Skill: "beta", Version: "0.1.0", Outcome: "error"},
		{Actor: "alice", Action: "run", Skill: "alpha", Version: "1.0.0", Outcome: "ok"},
	}
	var ids []uint64
	for i, ev := range events {
		out, err := s.AppendAudit(ev)
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
		ids = append(ids, out.ID)
		if out.ID != uint64(i+1) {
			t.Errorf("event %d got ID %d, want %d", i, out.ID, i+1)
		}
		if out.Time.IsZero() {
			t.Errorf("event %d has zero time", i)
		}
	}
	if ids[4] != 5 {
		t.Fatalf("unexpected IDs: %v", ids)
	}

	// Default values.
	out, err := s.AppendAudit(AuditEvent{Action: "scan", Outcome: "ok", Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if out.Actor != "unknown" || out.ID != 6 {
		t.Errorf("audit defaults: %+v", out)
	}
	if !out.Time.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("explicit time not preserved: %v", out.Time)
	}

	all, err := s.ListAudits(AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 6 || all[0].ID != 6 || all[5].ID != 1 {
		t.Fatalf("audit order/count wrong: %d first=%d last=%d", len(all), all[0].ID, all[len(all)-1].ID)
	}
	check := func(name string, f AuditFilter, wantIDs ...uint64) {
		t.Helper()
		got, err := s.ListAudits(f)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != len(wantIDs) {
			t.Fatalf("%s: got %d events, want %d (%+v)", name, len(got), len(wantIDs), got)
		}
		for i, id := range wantIDs {
			if got[i].ID != id {
				t.Errorf("%s: event[%d].ID = %d, want %d", name, i, got[i].ID, id)
			}
		}
	}
	check("action", AuditFilter{Action: "install"}, 3, 2)
	check("skill", AuditFilter{Skill: "beta"}, 4)
	check("outcome", AuditFilter{Outcome: "error"}, 4)
	check("denied", AuditFilter{Outcome: "denied"}, 3)
	check("before", AuditFilter{BeforeID: 4}, 3, 2, 1)
	check("limit", AuditFilter{Limit: 2}, 6, 5)
	check("combined", AuditFilter{Action: "install", Skill: "alpha", Outcome: "ok", Limit: 10}, 2)
	check("no match", AuditFilter{Action: "yank"})
	check("zero limit defaults", AuditFilter{Limit: 0}, 6, 5, 4, 3, 2, 1)
	got, _ := s.ListAudits(AuditFilter{Limit: 1000})
	if len(got) != 6 {
		t.Errorf("limit clamp should not drop events below 500: %d", len(got))
	}

	// Invalid events must be rejected and must not consume a sequence ID.
	if _, err := s.AppendAudit(AuditEvent{Action: "bogus", Outcome: "ok"}); err == nil {
		t.Error("invalid action should be rejected")
	}
	if _, err := s.AppendAudit(AuditEvent{Action: "run", Outcome: "maybe"}); err == nil {
		t.Error("invalid outcome should be rejected")
	}
	next, err := s.AppendAudit(AuditEvent{Action: "scan", Outcome: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	if next.ID != 7 {
		t.Errorf("failed audits consumed sequence IDs: next ID = %d, want 7", next.ID)
	}
}

func TestStatsAggregates(t *testing.T) {
	s := newTestStore(t)
	k := testKey(t, "Auzzy")
	base := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	mustCreate(t, s, k, "alpha", "1.0.0", "Alpha", manifest.Permissions{Shell: true}, 10, base, nil)
	mustCreate(t, s, k, "alpha", "2.0.0", "Alpha", manifest.Permissions{
		Shell: true, Network: []string{"api.example.com:443"}, Env: []string{"API_KEY"},
		Filesystem: manifest.FilesystemPermissions{Read: []string{"data/**"}, Write: []string{"out/**"}},
	}, 65, base.Add(time.Hour), nil)
	mustCreate(t, s, k, "beta", "1.0.0", "Beta", manifest.Permissions{Shell: true}, 90, base, nil)
	if _, err := s.Yank("beta", "1.0.0", "bad", "admin", base.Add(2*time.Hour), nil); err != nil {
		t.Fatal(err)
	}
	mustCreate(t, s, k, "gamma", "0.1.0", "Gamma", manifest.Permissions{}, 0, base.Add(3*time.Hour), nil)

	for _, ev := range []AuditEvent{
		{Actor: "a", Action: "install", Skill: "alpha", Version: "2.0.0", Outcome: "ok"},
		{Actor: "a", Action: "install", Skill: "gamma", Version: "0.1.0", Outcome: "ok"},
		{Actor: "a", Action: "run", Skill: "alpha", Version: "2.0.0", Outcome: "ok"},
		{Actor: "a", Action: "install", Skill: "alpha", Version: "1.0.0", Outcome: "denied"},
		{Actor: "a", Action: "verify", Skill: "alpha", Version: "2.0.0", Outcome: "error"},
	} {
		if _, err := s.AppendAudit(ev); err != nil {
			t.Fatal(err)
		}
	}
	st, err := s.Stats()
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if st.Skills != 2 || st.Versions != 4 || st.ActiveVersions != 3 || st.YankedVersions != 1 {
		t.Errorf("counts wrong: %+v", st)
	}
	if st.Installs != 2 || st.Runs != 1 || st.Denied != 1 || st.AuditEvents != 5 {
		t.Errorf("audit aggregates wrong: %+v", st)
	}
	if st.HighRisk != 1 || st.CriticalRisk != 0 {
		t.Errorf("risk aggregates wrong: high=%d critical=%d", st.HighRisk, st.CriticalRisk)
	}
	for level, want := range map[string]int{"minimal": 1, "low": 1, "medium": 0, "high": 1, "critical": 0} {
		if st.RiskBuckets[level] != want {
			t.Errorf("risk bucket %s = %d, want %d", level, st.RiskBuckets[level], want)
		}
	}
	for _, perm := range []string{"network", "filesystem", "shell", "env"} {
		if st.PermissionExposure[perm] != 1 {
			t.Errorf("permission exposure %s = %d, want 1", perm, st.PermissionExposure[perm])
		}
	}

	empty, err := newTestStore(t).Stats()
	if err != nil {
		t.Fatal(err)
	}
	if empty.Skills != 0 || empty.Versions != 0 || empty.AuditEvents != 0 {
		t.Errorf("empty stats = %+v", empty)
	}
	if len(empty.RiskBuckets) != 5 || len(empty.PermissionExposure) != 4 {
		t.Errorf("empty maps should still contain all keys: %+v", empty)
	}
}

func TestConcurrentCreateVersion(t *testing.T) {
	s := newTestStore(t)
	k := testKey(t, "Auzzy")
	const workers = 8
	// Different versions in parallel: all must succeed with unique audit IDs.
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	ids := make(chan uint64, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			fx := makeVersion(t, k, "parallel", fmt.Sprintf("1.0.%d", i), "Parallel", manifest.Permissions{}, i, nil)
			audit := &AuditEvent{Actor: "tester", Action: "publish", Skill: "parallel", Version: fx.rec.Manifest.Version, Outcome: "ok"}
			if _, err := s.CreateVersion(fx.rec, fx.files, fx.data, audit); err != nil {
				errs <- err
				return
			}
			ids <- audit.ID
		}(i)
	}
	wg.Wait()
	close(errs)
	close(ids)
	for err := range errs {
		t.Errorf("parallel create failed: %v", err)
	}
	seen := map[uint64]bool{}
	for id := range ids {
		if id == 0 || seen[id] {
			t.Errorf("bad or duplicate audit ID in concurrent create: %d", id)
		}
		seen[id] = true
	}
	versions, err := s.ListVersions("parallel")
	if err != nil || len(versions) != workers {
		t.Fatalf("versions after parallel creates = %d, %v", len(versions), err)
	}
	sum, _ := s.GetSkill("parallel")
	if sum.Latest != "1.0.7" || sum.Versions != workers {
		t.Errorf("summary after parallel creates = %+v", sum)
	}

	// Same version in parallel: exactly one writer wins.
	fx := makeVersion(t, k, "race", "1.0.0", "Race", manifest.Permissions{}, 0, nil)
	var wins, conflicts int32
	var wg2 sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			_, err := s.CreateVersion(fx.rec, fx.files, fx.data, nil)
			switch {
			case err == nil:
				atomic.AddInt32(&wins, 1)
			case errors.Is(err, ErrConflict):
				atomic.AddInt32(&conflicts, 1)
			default:
				t.Errorf("unexpected concurrent create error: %v", err)
			}
		}()
	}
	wg2.Wait()
	if wins != 1 || conflicts != workers-1 {
		t.Errorf("same-version race: wins=%d conflicts=%d, want 1/%d", wins, conflicts, workers-1)
	}

	// Concurrent appends keep audit IDs dense and unique.
	var wg3 sync.WaitGroup
	const appends = 20
	for i := 0; i < appends; i++ {
		wg3.Add(1)
		go func() {
			defer wg3.Done()
			if _, err := s.AppendAudit(AuditEvent{Actor: "tester", Action: "scan", Outcome: "ok"}); err != nil {
				t.Errorf("concurrent append: %v", err)
			}
		}()
	}
	wg3.Wait()
	events, err := s.ListAudits(AuditFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	expected := workers + appends
	if len(events) != expected {
		t.Fatalf("audit count = %d, want %d", len(events), expected)
	}
	seenIDs := map[uint64]bool{}
	for _, ev := range events {
		if seenIDs[ev.ID] || ev.ID == 0 || ev.ID > uint64(expected) {
			t.Errorf("invalid audit ID %d (expected dense 1..%d)", ev.ID, expected)
		}
		seenIDs[ev.ID] = true
	}
}

func TestVersionRecordJSONRoundTrip(t *testing.T) {
	fx := makeVersion(t, testKey(t, "Auzzy"), "json", "1.0.0", "Round trip", manifest.Permissions{Shell: true}, 5, nil)
	data, err := json.Marshal(fx.rec)
	if err != nil {
		t.Fatal(err)
	}
	var got VersionRecord
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	d1, _ := fx.rec.Manifest.Digest()
	d2, _ := got.Manifest.Digest()
	if d1 != d2 || got.Manifest.Signature == nil || got.Manifest.Signature.Value != fx.rec.Manifest.Signature.Value {
		t.Errorf("manifest signature/digest changed in JSON round trip")
	}
	if HexPrefix("0123456789abcdef", 4) != "01234567" || HexPrefix("abc", 4) != "abc" || HexPrefix("abc", 0) != "abc" {
		t.Errorf("HexPrefix edge cases failed")
	}
}
