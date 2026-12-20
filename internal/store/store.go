// Package store is SkillGuard's embedded persistence layer. Metadata lives in
// bbolt (a B+tree key-value store) and file content lives in a content-addressed
// SHA-256 blob directory.
package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/verkstaddev/skillguard/internal/bundle"
	"github.com/verkstaddev/skillguard/internal/manifest"
	"github.com/verkstaddev/skillguard/internal/scanner"
	"github.com/verkstaddev/skillguard/internal/semver"
	"github.com/verkstaddev/skillguard/internal/signing"
)

// Sentinel errors returned by Store methods.
var (
	ErrNotFound      = errors.New("not found")
	ErrConflict      = errors.New("already exists")
	ErrAlreadyYanked = errors.New("version is already yanked")
)

var (
	bucketMeta     = []byte("meta")
	bucketSkills   = []byte("skills")
	bucketVersions = []byte("versions")
	bucketAudits   = []byte("audits")
	bucketKeys     = []byte("keys")

	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// VersionRecord is one immutable published version plus its scan and yank state.
type VersionRecord struct {
	Manifest     manifest.Manifest `json:"manifest"`
	PublishedAt  time.Time         `json:"publishedAt"`
	PublishedBy  string            `json:"publishedBy"`
	KeyID        string            `json:"keyId"`
	BundleSHA256 string            `json:"bundleSha256"`
	BundleSize   int64             `json:"bundleSize"`
	Scan         scanner.Result    `json:"scan"`
	Yanked       bool              `json:"yanked"`
	YankReason   string            `json:"yankReason,omitempty"`
	YankedAt     *time.Time        `json:"yankedAt,omitempty"`
	YankedBy     string            `json:"yankedBy,omitempty"`
}

// SkillSummary is the searchable projection of a skill's active versions.
type SkillSummary struct {
	Name            string    `json:"name"`
	Description     string    `json:"description"`
	Latest          string    `json:"latest"`
	Versions        int       `json:"versions"`
	ActiveVersions  int       `json:"activeVersions"`
	YankedVersions  int       `json:"yankedVersions"`
	LatestRisk      int       `json:"latestRisk"`
	LatestRiskLevel string    `json:"latestRiskLevel"`
	LatestKeyID     string    `json:"latestKeyId"`
	LatestPublished time.Time `json:"latestPublishedAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

// AuditEvent is one entry in the tamper-evident-by-sequence audit log.
type AuditEvent struct {
	ID       uint64         `json:"id"`
	Time     time.Time      `json:"time"`
	Actor    string         `json:"actor"`
	Action   string         `json:"action"`
	Skill    string         `json:"skill,omitempty"`
	Version  string         `json:"version,omitempty"`
	Outcome  string         `json:"outcome"`
	Detail   string         `json:"detail,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// AuditFilter selects audit events. Zero values mean "no filter".
type AuditFilter struct {
	Action   string
	Skill    string
	Outcome  string
	BeforeID uint64
	Limit    int
}

// ListOptions selects registry entries.
type ListOptions struct {
	Query      string
	Permission string
	MaxRisk    int // -1 disables the filter
	Sort       string
	Limit      int
	Offset     int
}

// Stats is the dashboard overview aggregate.
type Stats struct {
	Skills             int            `json:"skills"`
	Versions           int            `json:"versions"`
	ActiveVersions     int            `json:"activeVersions"`
	YankedVersions     int            `json:"yankedVersions"`
	Installs           int            `json:"installs"`
	Runs               int            `json:"runs"`
	Denied             int            `json:"denied"`
	AuditEvents        int            `json:"auditEvents"`
	HighRisk           int            `json:"highRisk"`
	CriticalRisk       int            `json:"criticalRisk"`
	RiskBuckets        map[string]int `json:"riskBuckets"`
	PermissionExposure map[string]int `json:"permissionExposure"`
}

// Store owns the bbolt database and blob directory.
type Store struct {
	dir      string
	blobs    string
	db       *bolt.DB
	readOnly bool
}

// Open opens or creates a registry data directory.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("data directory is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	return open(dir, false)
}

// OpenReadOnly opens an existing registry without creating files.
func OpenReadOnly(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("data directory is empty")
	}
	info, err := os.Stat(filepath.Join(dir, "skillguard.db"))
	if err != nil {
		return nil, fmt.Errorf("open registry: %w", err)
	}
	if info.IsDir() {
		return nil, errors.New("registry database path is a directory")
	}
	return open(dir, true)
}

func open(dir string, readOnly bool) (*Store, error) {
	blobs := filepath.Join(dir, "blobs", "sha256")
	if !readOnly {
		if err := os.MkdirAll(blobs, 0o700); err != nil {
			return nil, fmt.Errorf("create blob directory: %w", err)
		}
	}
	dbPath := filepath.Join(dir, "skillguard.db")
	opts := &bolt.Options{Timeout: 2 * time.Second, ReadOnly: readOnly}
	db, err := bolt.Open(dbPath, 0o600, opts)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	s := &Store{dir: dir, blobs: blobs, db: db, readOnly: readOnly}
	if !readOnly {
		err = db.Update(func(tx *bolt.Tx) error {
			for _, name := range [][]byte{bucketMeta, bucketSkills, bucketVersions, bucketAudits, bucketKeys} {
				if _, err := tx.CreateBucketIfNotExists(name); err != nil {
					return err
				}
			}
			meta := tx.Bucket(bucketMeta)
			if meta.Get([]byte("schema")) == nil {
				if err := meta.Put([]byte("schema"), []byte("1")); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("initialize database: %w", err)
		}
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Dir returns the registry data directory.
func (s *Store) Dir() string { return s.dir }

// ---- blobs ----

func (s *Store) blobPath(sha string) string {
	return filepath.Join(s.blobs, sha[:2], sha)
}

// PutBlob stores data by SHA-256 and returns the hex digest. Writes are atomic
// and deduplicated.
func (s *Store) PutBlob(data []byte) (string, error) {
	if s.readOnly {
		return "", errors.New("store is read-only")
	}
	sum := manifest.SHA256Hex(data)
	p := s.blobPath(sum)
	if _, err := os.Stat(p); err == nil {
		return sum, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat blob: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", fmt.Errorf("create blob prefix directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".blob-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temporary blob: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, p); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("commit blob: %w", err)
	}
	return sum, nil
}

// GetBlob returns blob content and verifies its digest before returning it.
func (s *Store) GetBlob(sha string) ([]byte, error) {
	if !sha256RE.MatchString(sha) {
		return nil, fmt.Errorf("invalid blob digest %q", sha)
	}
	data, err := os.ReadFile(s.blobPath(sha))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("blob %s: %w", sha, ErrNotFound)
		}
		return nil, fmt.Errorf("read blob: %w", err)
	}
	if got := manifest.SHA256Hex(data); got != sha {
		return nil, fmt.Errorf("blob %s is corrupt: content hashes to %s", sha, got)
	}
	return data, nil
}

// HasBlob reports whether a blob exists.
func (s *Store) HasBlob(sha string) bool {
	if !sha256RE.MatchString(sha) {
		return false
	}
	_, err := os.Stat(s.blobPath(sha))
	return err == nil
}

// ---- versions and skills ----

func versionKey(name, version string) []byte { return []byte(name + "\x00" + version) }
func versionPrefix(name string) []byte       { return []byte(name + "\x00") }

// CreateVersion atomically checks immutability, stores a new version, updates
// the skill summary and appends an optional audit event in one transaction.
// Blobs are written before the metadata transaction; orphaned blobs are harmless.
func (s *Store) CreateVersion(rec VersionRecord, files map[string][]byte, bundleData []byte, audit *AuditEvent) (*VersionRecord, error) {
	if s.readOnly {
		return nil, errors.New("store is read-only")
	}
	if err := rec.Manifest.ValidateForPublish(); err != nil {
		return nil, fmt.Errorf("invalid manifest: %w", err)
	}
	if err := bundle.VerifyFiles(&rec.Manifest, files); err != nil {
		return nil, err
	}
	if rec.Manifest.Signature.KeyID != rec.KeyID {
		return nil, errors.New("record keyId does not match manifest signature keyId")
	}
	if len(bundleData) == 0 {
		return nil, errors.New("bundle data is empty")
	}
	// Store each payload file and the bundle itself in the blob store.
	for _, f := range rec.Manifest.Files {
		if _, err := s.PutBlob(files[f.Path]); err != nil {
			return nil, err
		}
	}
	if _, err := s.PutBlob(bundleData); err != nil {
		return nil, err
	}
	rec.BundleSHA256 = manifest.SHA256Hex(bundleData)
	rec.BundleSize = int64(len(bundleData))
	if rec.PublishedAt.IsZero() {
		rec.PublishedAt = time.Now().UTC()
	}
	if rec.PublishedBy == "" {
		rec.PublishedBy = "unknown"
	}
	if rec.Yanked {
		return nil, errors.New("new versions cannot be yanked")
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("encode version record: %w", err)
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		vb := tx.Bucket(bucketVersions)
		key := versionKey(rec.Manifest.Name, rec.Manifest.Version)
		if vb.Get(key) != nil {
			return ErrConflict
		}
		if err := vb.Put(key, data); err != nil {
			return err
		}
		if err := recomputeSummary(tx, rec.Manifest.Name); err != nil {
			return err
		}
		if audit != nil {
			if _, err := appendAuditTx(tx, audit); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrConflict) {
			return nil, fmt.Errorf("%s@%s: versions are immutable and %w", rec.Manifest.Name, rec.Manifest.Version, ErrConflict)
		}
		return nil, fmt.Errorf("store version: %w", err)
	}
	out := rec
	return &out, nil
}

// GetVersion returns one version record, including yanked versions.
func (s *Store) GetVersion(name, version string) (*VersionRecord, error) {
	var rec VersionRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketVersions).Get(versionKey(name, version))
		if v == nil {
			return ErrNotFound
		}
		return json.Unmarshal(v, &rec)
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("%s@%s: %w", name, version, ErrNotFound)
		}
		return nil, fmt.Errorf("read version: %w", err)
	}
	return &rec, nil
}

// ListVersions returns all versions of a skill, newest semantic version first.
func (s *Store) ListVersions(name string) ([]VersionRecord, error) {
	if !manifest.ValidName(name) {
		return nil, fmt.Errorf("invalid skill name %q", name)
	}
	var out []VersionRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketVersions).Cursor()
		prefix := versionPrefix(name)
		for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
			var rec VersionRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			out = append(out, rec)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list versions: %w", err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return semver.CompareStrings(out[i].Manifest.Version, out[j].Manifest.Version) > 0
	})
	return out, nil
}

// GetSkill returns the summary for one skill.
func (s *Store) GetSkill(name string) (*SkillSummary, error) {
	if !manifest.ValidName(name) {
		return nil, fmt.Errorf("invalid skill name %q", name)
	}
	var sum SkillSummary
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketSkills).Get([]byte(name))
		if v == nil {
			return ErrNotFound
		}
		return json.Unmarshal(v, &sum)
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("%s: %w", name, ErrNotFound)
		}
		return nil, fmt.Errorf("read skill: %w", err)
	}
	return &sum, nil
}

// recomputeSummary rebuilds the summary for name from its versions. The latest
// version is the highest semantic version that is not yanked.
func recomputeSummary(tx *bolt.Tx, name string) error {
	vb := tx.Bucket(bucketVersions)
	sb := tx.Bucket(bucketSkills)
	c := vb.Cursor()
	prefix := versionPrefix(name)
	var (
		sum      SkillSummary
		latest   *VersionRecord
		latestV  semver.Version
		updated  time.Time
		found    bool
		anyCount int
	)
	sum.Name = name
	for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
		var rec VersionRecord
		if err := json.Unmarshal(v, &rec); err != nil {
			return err
		}
		found = true
		anyCount++
		sum.Versions = anyCount
		if rec.Yanked {
			sum.YankedVersions++
		} else {
			sum.ActiveVersions++
			sv, err := semver.Parse(rec.Manifest.Version)
			if err != nil {
				return err
			}
			if latest == nil || sv.Compare(latestV) > 0 {
				cp := rec
				latest = &cp
				latestV = sv
			}
		}
		if rec.PublishedAt.After(updated) {
			updated = rec.PublishedAt
		}
	}
	if !found {
		return sb.Delete([]byte(name))
	}
	sum.UpdatedAt = updated
	if latest != nil {
		sum.Description = latest.Manifest.Description
		sum.Latest = latest.Manifest.Version
		sum.LatestRisk = latest.Scan.RiskScore
		sum.LatestRiskLevel = latest.Scan.RiskLevel
		sum.LatestKeyID = latest.KeyID
		sum.LatestPublished = latest.PublishedAt
	} else {
		// All versions are yanked. Keep the skill record so history and versions
		// stay addressable, but leave Latest empty so search hides it.
		var last VersionRecord
		c2 := vb.Cursor()
		for k, v := c2.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c2.Next() {
			var rec VersionRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if last.Manifest.Name == "" || semver.CompareStrings(rec.Manifest.Version, last.Manifest.Version) > 0 {
				last = rec
			}
		}
		sum.Description = last.Manifest.Description
		sum.LatestKeyID = last.KeyID
		sum.LatestRisk = last.Scan.RiskScore
		sum.LatestRiskLevel = last.Scan.RiskLevel
		sum.LatestPublished = last.PublishedAt
	}
	data, err := json.Marshal(sum)
	if err != nil {
		return err
	}
	return sb.Put([]byte(name), data)
}

// Yank marks a version as yanked and recomputes the skill summary.
func (s *Store) Yank(name, version, reason, actor string, at time.Time, audit *AuditEvent) (*VersionRecord, error) {
	if s.readOnly {
		return nil, errors.New("store is read-only")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	var out VersionRecord
	err := s.db.Update(func(tx *bolt.Tx) error {
		vb := tx.Bucket(bucketVersions)
		key := versionKey(name, version)
		v := vb.Get(key)
		if v == nil {
			return ErrNotFound
		}
		if err := json.Unmarshal(v, &out); err != nil {
			return err
		}
		if out.Yanked {
			return ErrAlreadyYanked
		}
		out.Yanked = true
		out.YankReason = reason
		out.YankedBy = actor
		t := at.UTC()
		out.YankedAt = &t
		data, err := json.Marshal(out)
		if err != nil {
			return err
		}
		if err := vb.Put(key, data); err != nil {
			return err
		}
		if err := recomputeSummary(tx, name); err != nil {
			return err
		}
		if audit != nil {
			if _, err := appendAuditTx(tx, audit); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			return nil, fmt.Errorf("%s@%s: %w", name, version, ErrNotFound)
		case errors.Is(err, ErrAlreadyYanked):
			return nil, fmt.Errorf("%s@%s: %w", name, version, ErrAlreadyYanked)
		default:
			return nil, fmt.Errorf("yank version: %w", err)
		}
	}
	return &out, nil
}

// ListSkills filters, sorts and paginates active skills (skills with at least
// one non-yanked version). MaxRisk < 0 disables the risk filter.
func (s *Store) ListSkills(opt ListOptions) ([]SkillSummary, int, error) {
	perm := strings.ToLower(strings.TrimSpace(opt.Permission))
	switch perm {
	case "", "any", "network", "filesystem", "shell", "env":
	default:
		return nil, 0, fmt.Errorf("unknown permission filter %q", opt.Permission)
	}
	sortKey := strings.ToLower(strings.TrimSpace(opt.Sort))
	switch sortKey {
	case "", "name", "updated", "risk", "versions":
	default:
		return nil, 0, fmt.Errorf("unknown sort %q", opt.Sort)
	}
	terms := strings.Fields(strings.ToLower(strings.TrimSpace(opt.Query)))
	if len(terms) > 8 {
		terms = terms[:8]
	}

	var all []SkillSummary
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketSkills).ForEach(func(k, v []byte) error {
			var sum SkillSummary
			if err := json.Unmarshal(v, &sum); err != nil {
				return err
			}
			if sum.Latest == "" {
				return nil
			}
			if opt.MaxRisk >= 0 && sum.LatestRisk > opt.MaxRisk {
				return nil
			}
			hay := strings.ToLower(sum.Name + " " + sum.Description)
			for _, t := range terms {
				if !strings.Contains(hay, t) {
					return nil
				}
			}
			if perm != "" && perm != "any" {
				rec, err := getVersionTx(tx, sum.Name, sum.Latest)
				if err != nil {
					return err
				}
				if !hasPermission(&rec.Manifest.Permissions, perm) {
					return nil
				}
			}
			all = append(all, sum)
			return nil
		})
	})
	if err != nil {
		return nil, 0, fmt.Errorf("list skills: %w", err)
	}
	switch sortKey {
	case "updated":
		sort.SliceStable(all, func(i, j int) bool {
			if !all[i].UpdatedAt.Equal(all[j].UpdatedAt) {
				return all[i].UpdatedAt.After(all[j].UpdatedAt)
			}
			return all[i].Name < all[j].Name
		})
	case "risk":
		sort.SliceStable(all, func(i, j int) bool {
			if all[i].LatestRisk != all[j].LatestRisk {
				return all[i].LatestRisk > all[j].LatestRisk
			}
			return all[i].Name < all[j].Name
		})
	case "versions":
		sort.SliceStable(all, func(i, j int) bool {
			if all[i].Versions != all[j].Versions {
				return all[i].Versions > all[j].Versions
			}
			return all[i].Name < all[j].Name
		})
	default:
		sort.SliceStable(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	}
	total := len(all)
	if opt.Offset < 0 {
		opt.Offset = 0
	}
	if opt.Offset >= total {
		return []SkillSummary{}, total, nil
	}
	if opt.Limit <= 0 {
		opt.Limit = 50
	}
	if opt.Limit > 200 {
		opt.Limit = 200
	}
	end := opt.Offset + opt.Limit
	if end > total {
		end = total
	}
	return all[opt.Offset:end], total, nil
}

func getVersionTx(tx *bolt.Tx, name, version string) (*VersionRecord, error) {
	v := tx.Bucket(bucketVersions).Get(versionKey(name, version))
	if v == nil {
		return nil, ErrNotFound
	}
	var rec VersionRecord
	if err := json.Unmarshal(v, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func hasPermission(p *manifest.Permissions, perm string) bool {
	switch perm {
	case "network":
		return len(p.Network) > 0
	case "filesystem":
		return len(p.Filesystem.Read) > 0 || len(p.Filesystem.Write) > 0
	case "shell":
		return p.Shell
	case "env":
		return len(p.Env) > 0
	}
	return false
}

// ---- publisher keys ----

// PutKey adds a trusted publisher key. Existing keys are never replaced.
func (s *Store) PutKey(k signing.PublicKey, audit *AuditEvent) error {
	if s.readOnly {
		return errors.New("store is read-only")
	}
	if !sha256RE.MatchString(k.KeyID) || k.Algorithm != signing.Algorithm || k.Name == "" || k.PublicKey == "" {
		return errors.New("invalid publisher key record")
	}
	data, err := json.Marshal(k)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		kb := tx.Bucket(bucketKeys)
		if kb.Get([]byte(k.KeyID)) != nil {
			return ErrConflict
		}
		if err := kb.Put([]byte(k.KeyID), data); err != nil {
			return err
		}
		if audit != nil {
			if _, err := appendAuditTx(tx, audit); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetKey returns a trusted publisher key by key ID.
func (s *Store) GetKey(keyID string) (*signing.PublicKey, error) {
	if !sha256RE.MatchString(keyID) {
		return nil, fmt.Errorf("invalid key id %q", keyID)
	}
	var k signing.PublicKey
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketKeys).Get([]byte(keyID))
		if v == nil {
			return ErrNotFound
		}
		return json.Unmarshal(v, &k)
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("key %s: %w", keyID, ErrNotFound)
		}
		return nil, fmt.Errorf("read key: %w", err)
	}
	return &k, nil
}

// ListKeys returns all trusted publisher keys sorted by name then key ID.
func (s *Store) ListKeys() ([]signing.PublicKey, error) {
	var out []signing.PublicKey
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketKeys).ForEach(func(k, v []byte) error {
			var key signing.PublicKey
			if err := json.Unmarshal(v, &key); err != nil {
				return err
			}
			out = append(out, key)
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("list keys: %w", err)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].KeyID < out[j].KeyID
	})
	if out == nil {
		out = []signing.PublicKey{}
	}
	return out, nil
}

// ---- audit log ----

// ValidActions is the closed set of audit actions.
var ValidActions = map[string]bool{
	"publish": true, "install": true, "verify": true, "run": true, "scan": true,
	"yank": true, "key.add": true,
}

// ValidOutcomes is the closed set of audit outcomes.
var ValidOutcomes = map[string]bool{"ok": true, "denied": true, "error": true}

func auditKey(id uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], id)
	return b[:]
}

func appendAuditTx(tx *bolt.Tx, ev *AuditEvent) (AuditEvent, error) {
	if ev == nil {
		return AuditEvent{}, errors.New("audit event is nil")
	}
	if !ValidActions[ev.Action] {
		return AuditEvent{}, fmt.Errorf("invalid audit action %q", ev.Action)
	}
	if !ValidOutcomes[ev.Outcome] {
		return AuditEvent{}, fmt.Errorf("invalid audit outcome %q", ev.Outcome)
	}
	if ev.Actor == "" {
		ev.Actor = "unknown"
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	} else {
		ev.Time = ev.Time.UTC()
	}
	meta := tx.Bucket(bucketMeta)
	seq := uint64(0)
	if v := meta.Get([]byte("auditSeq")); len(v) == 8 {
		seq = binary.BigEndian.Uint64(v)
	}
	seq++
	if err := meta.Put([]byte("auditSeq"), auditKey(seq)); err != nil {
		return AuditEvent{}, err
	}
	ev.ID = seq
	data, err := json.Marshal(ev)
	if err != nil {
		return AuditEvent{}, err
	}
	if err := tx.Bucket(bucketAudits).Put(auditKey(seq), data); err != nil {
		return AuditEvent{}, err
	}
	out := *ev
	return out, nil
}

// AppendAudit assigns a sequence ID and appends one audit event.
func (s *Store) AppendAudit(ev AuditEvent) (AuditEvent, error) {
	if s.readOnly {
		return AuditEvent{}, errors.New("store is read-only")
	}
	var out AuditEvent
	err := s.db.Update(func(tx *bolt.Tx) error {
		var err error
		out, err = appendAuditTx(tx, &ev)
		return err
	})
	if err != nil {
		return AuditEvent{}, fmt.Errorf("append audit: %w", err)
	}
	return out, nil
}

// ListAudits returns audit events newest first.
func (s *Store) ListAudits(f AuditFilter) ([]AuditEvent, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Limit > 500 {
		f.Limit = 500
	}
	out := []AuditEvent{}
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketAudits).Cursor()
		for k, v := c.Last(); k != nil && len(out) < f.Limit; k, v = c.Prev() {
			var ev AuditEvent
			if err := json.Unmarshal(v, &ev); err != nil {
				return err
			}
			if f.BeforeID > 0 && ev.ID >= f.BeforeID {
				continue
			}
			if f.Action != "" && ev.Action != f.Action {
				continue
			}
			if f.Skill != "" && ev.Skill != f.Skill {
				continue
			}
			if f.Outcome != "" && ev.Outcome != f.Outcome {
				continue
			}
			out = append(out, ev)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list audits: %w", err)
	}
	return out, nil
}

// ---- stats ----

// Stats computes registry aggregates for the dashboard.
func (s *Store) Stats() (Stats, error) {
	st := Stats{
		RiskBuckets:        map[string]int{scanner.RiskMinimal: 0, scanner.RiskLow: 0, scanner.RiskMedium: 0, scanner.RiskHigh: 0, scanner.RiskCritical: 0},
		PermissionExposure: map[string]int{"network": 0, "filesystem": 0, "shell": 0, "env": 0},
	}
	err := s.db.View(func(tx *bolt.Tx) error {
		if err := tx.Bucket(bucketVersions).ForEach(func(k, v []byte) error {
			var rec VersionRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			st.Versions++
			if rec.Yanked {
				st.YankedVersions++
				return nil
			}
			st.ActiveVersions++
			lvl := rec.Scan.RiskLevel
			if lvl == "" {
				lvl = scanner.RiskLevel(rec.Scan.RiskScore)
			}
			st.RiskBuckets[lvl]++
			if rec.Scan.RiskScore >= 60 {
				st.HighRisk++
			}
			if rec.Scan.RiskScore >= 85 {
				st.CriticalRisk++
			}
			return nil
		}); err != nil {
			return err
		}
		if err := tx.Bucket(bucketSkills).ForEach(func(k, v []byte) error {
			var sum SkillSummary
			if err := json.Unmarshal(v, &sum); err != nil {
				return err
			}
			if sum.Latest == "" {
				return nil
			}
			st.Skills++
			rec, err := getVersionTx(tx, sum.Name, sum.Latest)
			if err != nil {
				return err
			}
			if hasPermission(&rec.Manifest.Permissions, "network") {
				st.PermissionExposure["network"]++
			}
			if hasPermission(&rec.Manifest.Permissions, "filesystem") {
				st.PermissionExposure["filesystem"]++
			}
			if hasPermission(&rec.Manifest.Permissions, "shell") {
				st.PermissionExposure["shell"]++
			}
			if hasPermission(&rec.Manifest.Permissions, "env") {
				st.PermissionExposure["env"]++
			}
			return nil
		}); err != nil {
			return err
		}
		return tx.Bucket(bucketAudits).ForEach(func(k, v []byte) error {
			var ev AuditEvent
			if err := json.Unmarshal(v, &ev); err != nil {
				return err
			}
			st.AuditEvents++
			switch {
			case ev.Outcome == "denied":
				st.Denied++
			case ev.Action == "install" && ev.Outcome == "ok":
				st.Installs++
			case ev.Action == "run" && ev.Outcome == "ok":
				st.Runs++
			}
			return nil
		})
	})
	if err != nil {
		return Stats{}, fmt.Errorf("compute stats: %w", err)
	}
	return st, nil
}

// HexPrefix is a helper for logs and tests that want a short key fingerprint.
func HexPrefix(keyID string, n int) string {
	if n <= 0 || n*2 > len(keyID) {
		return keyID
	}
	return keyID[:n*2]
}
