// Package server implements SkillGuard's HTTP API and embedded dashboard.
package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/verkstaddev/skillguard/internal/bundle"
	"github.com/verkstaddev/skillguard/internal/manifest"
	"github.com/verkstaddev/skillguard/internal/scanner"
	"github.com/verkstaddev/skillguard/internal/semver"
	"github.com/verkstaddev/skillguard/internal/signing"
	"github.com/verkstaddev/skillguard/internal/store"
)

const (
	defaultPublishLimit = 64 << 20
	defaultJSONLimit    = 1 << 20
	defaultTokenFile    = "admin.token"
)

// Config configures a Server.
type Config struct {
	Store          *store.Store
	DataDir        string
	Version        string
	AdminToken     string            // optional; when empty a token file is loaded or generated
	Tokens         map[string]string // actor -> bearer token (all have admin rights)
	PublishLimit   int64
	MaxPublishRisk int  // optional server-side publish limit; 0 disables it
	Quiet          bool // disable per-request access logs (tests and benchmarks)
}

// Server is the SkillGuard HTTP API.
type Server struct {
	store             *store.Store
	version           string
	tokens            map[string]string
	publishLimit      int64
	maxPublishRiskVal int
	quiet             bool
	startedAt         time.Time
	handler           http.Handler
}

// New creates a Server and prepares its bearer tokens.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("server requires a store")
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	if cfg.PublishLimit <= 0 || cfg.PublishLimit > defaultPublishLimit {
		cfg.PublishLimit = defaultPublishLimit
	}
	if cfg.MaxPublishRisk < 0 || cfg.MaxPublishRisk > 100 {
		return nil, errors.New("MaxPublishRisk must be between 0 (disabled) and 100")
	}
	s := &Server{
		store: cfg.Store, version: cfg.Version, tokens: map[string]string{},
		publishLimit: cfg.PublishLimit, maxPublishRiskVal: cfg.MaxPublishRisk, quiet: cfg.Quiet, startedAt: time.Now().UTC(),
	}
	for actor, token := range cfg.Tokens {
		actor = strings.TrimSpace(actor)
		if actor == "" || token == "" {
			return nil, errors.New("token entries need a non-empty actor and token")
		}
		s.tokens[actor] = token
	}
	admin := cfg.AdminToken
	if admin == "" {
		if cfg.DataDir == "" {
			return nil, errors.New("server requires an admin token or a data directory")
		}
		path := filepath.Join(cfg.DataDir, defaultTokenFile)
		data, err := os.ReadFile(path)
		switch {
		case err == nil:
			admin = strings.TrimSpace(string(data))
			if len(admin) < 24 {
				return nil, fmt.Errorf("admin token file %s is too short", path)
			}
		case errors.Is(err, os.ErrNotExist):
			buf := make([]byte, 32)
			if _, err := rand.Read(buf); err != nil {
				return nil, fmt.Errorf("generate admin token: %w", err)
			}
			admin = hex.EncodeToString(buf)
			if err := os.WriteFile(path, []byte(admin+"\n"), 0o600); err != nil {
				return nil, fmt.Errorf("write admin token file: %w", err)
			}
		default:
			return nil, fmt.Errorf("read admin token file: %w", err)
		}
	}
	if len(admin) < 16 {
		return nil, errors.New("admin token must be at least 16 characters")
	}
	if _, exists := s.tokens["admin"]; !exists {
		s.tokens["admin"] = admin
	}
	s.handler = s.routes()
	return s, nil
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

// ---- routing ----

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/stats", s.handleStats)
	mux.HandleFunc("GET /api/v1/skills", s.handleListSkills)
	mux.HandleFunc("POST /api/v1/skills", s.handlePublish)
	mux.HandleFunc("GET /api/v1/skills/{name}", s.handleGetSkill)
	mux.HandleFunc("GET /api/v1/skills/{name}/versions/{version}", s.handleGetVersion)
	mux.HandleFunc("GET /api/v1/skills/{name}/versions/{version}/bundle", s.handleBundle)
	mux.HandleFunc("POST /api/v1/skills/{name}/versions/{version}/yank", s.handleYank)
	mux.HandleFunc("GET /api/v1/keys", s.handleListKeys)
	mux.HandleFunc("POST /api/v1/keys", s.handleAddKey)
	mux.HandleFunc("GET /api/v1/audit", s.handleListAudit)
	mux.HandleFunc("POST /api/v1/audit", s.handlePostAudit)
	mux.HandleFunc("POST /api/v1/scan", s.handleScan)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "API endpoint not found")
	})
	mux.Handle("/", s.staticHandler())
	return s.middleware(mux)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-SkillGuard-Version", s.version)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			if rec := recover(); rec != nil {
				if sw.status == 0 {
					log.Printf("panic serving %s %s: %v", r.Method, r.URL.Path, rec)
					if strings.HasPrefix(r.URL.Path, "/api/") {
						writeError(sw, http.StatusInternalServerError, "internal_error", "An internal error occurred")
					} else {
						http.Error(sw, "internal server error", http.StatusInternalServerError)
					}
				}
			}
			if sw.status == 0 {
				sw.status = http.StatusOK
			}
			if !s.quiet && r.URL.Path != "/api/v1/health" {
				log.Printf("%s %s %d %s", r.Method, r.URL.Path, sw.status, time.Since(start).Round(time.Millisecond))
			}
		}()
		next.ServeHTTP(sw, r)
	})
}

// ---- auth ----

func (s *Server) authenticate(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", false
	}
	parts := strings.SplitN(h, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	presented := strings.TrimSpace(parts[1])
	if presented == "" {
		return "", false
	}
	sum := sha256.Sum256([]byte(presented))
	actor := ""
	ok := false
	for name, token := range s.tokens {
		tsum := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare(sum[:], tsum[:]) == 1 {
			actor, ok = name, true
		}
	}
	return actor, ok
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) (string, bool) {
	actor, ok := s.authenticate(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="skillguard"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "A valid bearer token is required")
		return "", false
	}
	return actor, true
}

func (s *Server) optionalAuth(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.Header.Get("Authorization") == "" {
		return "anonymous", true
	}
	actor, ok := s.authenticate(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="skillguard"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "The bearer token is invalid")
		return "", false
	}
	return actor, true
}

// ---- JSON helpers ----

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": apiError{Code: code, Message: message}})
}

type decodeError struct {
	status int
	code   string
	msg    string
}

func (e *decodeError) Error() string { return e.msg }

func decodeBody(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		media := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
		if media != "application/json" {
			return &decodeError{http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json"}
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &decodeError{http.StatusRequestEntityTooLarge, "body_too_large", fmt.Sprintf("Request body exceeds %d bytes", maxBytes)}
		}
		return &decodeError{http.StatusBadRequest, "invalid_body", "Could not read request body"}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return &decodeError{http.StatusBadRequest, "invalid_json", "Invalid JSON body: " + jsonErrorSummary(err)}
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return &decodeError{http.StatusBadRequest, "invalid_json", "Body must contain exactly one JSON value"}
	}
	return nil
}

func jsonErrorSummary(err error) string {
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

func handleDecodeError(w http.ResponseWriter, err error) {
	var de *decodeError
	if errors.As(err, &de) {
		writeError(w, de.status, de.code, de.msg)
		return
	}
	writeError(w, http.StatusBadRequest, "invalid_request", "Invalid request")
}

func cleanText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// ---- health and stats ----

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "version": s.version, "time": time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.store.Stats()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "stats_failed", "Could not compute registry statistics")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"stats": st, "version": s.version, "generatedAt": time.Now().UTC().Format(time.RFC3339),
	})
}

// ---- registry reads ----

type skillListItem struct {
	store.SkillSummary
	Entrypoint  string               `json:"entrypoint"`
	Permissions manifest.Permissions `json:"permissions"`
	Files       int                  `json:"files"`
}

type skillDetail struct {
	Name     string                `json:"name"`
	Summary  store.SkillSummary    `json:"summary"`
	Versions []store.VersionRecord `json:"versions"`
}

func (s *Server) handleListSkills(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opt := store.ListOptions{Query: q.Get("q"), Permission: q.Get("permission"), Sort: q.Get("sort"), MaxRisk: -1}
	if v := q.Get("maxRisk"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 100 {
			writeError(w, http.StatusBadRequest, "invalid_parameter", "maxRisk must be an integer from 0 to 100")
			return
		}
		opt.MaxRisk = n
	}
	limit, offset, err := parseLimitOffset(q, 50, 200)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_parameter", err.Error())
		return
	}
	opt.Limit, opt.Offset = limit, offset
	items, total, err := s.store.ListSkills(opt)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_query", err.Error())
		return
	}
	out := make([]skillListItem, 0, len(items))
	for _, sum := range items {
		rec, err := s.store.GetVersion(sum.Name, sum.Latest)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "registry_inconsistent", "Skill summary points to a missing version")
			return
		}
		out = append(out, skillListItem{SkillSummary: sum, Entrypoint: rec.Manifest.Entrypoint, Permissions: rec.Manifest.Permissions, Files: len(rec.Manifest.Files)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "total": total, "limit": limit, "offset": offset})
}

func parseLimitOffset(q map[string][]string, defLimit, maxLimit int) (int, int, error) {
	get := func(k string) string {
		if v, ok := q[k]; ok && len(v) > 0 {
			return v[0]
		}
		return ""
	}
	limit, offset := defLimit, 0
	if v := get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit {
			return 0, 0, fmt.Errorf("limit must be an integer from 1 to %d", maxLimit)
		}
		limit = n
	}
	if v := get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, 0, errors.New("offset must be a non-negative integer")
		}
		offset = n
	}
	return limit, offset, nil
}

func (s *Server) handleGetSkill(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !manifest.ValidName(name) {
		writeError(w, http.StatusBadRequest, "invalid_name", "Invalid skill name")
		return
	}
	sum, err := s.store.GetSkill(name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "Skill not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "read_failed", "Could not read skill")
		return
	}
	versions, err := s.store.ListVersions(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_failed", "Could not read skill versions")
		return
	}
	writeJSON(w, http.StatusOK, skillDetail{Name: name, Summary: *sum, Versions: versions})
}

func (s *Server) handleGetVersion(w http.ResponseWriter, r *http.Request) {
	name, version := r.PathValue("name"), r.PathValue("version")
	if !manifest.ValidName(name) || !semver.Valid(version) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid skill name or semantic version")
		return
	}
	rec, err := s.store.GetVersion(name, version)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "Version not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "read_failed", "Could not read version")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleBundle(w http.ResponseWriter, r *http.Request) {
	name, version := r.PathValue("name"), r.PathValue("version")
	if !manifest.ValidName(name) || !semver.Valid(version) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid skill name or semantic version")
		return
	}
	actor, ok := s.optionalAuth(w, r)
	if !ok {
		return
	}
	rec, err := s.store.GetVersion(name, version)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "Version not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "read_failed", "Could not read version")
		return
	}
	if rec.Yanked {
		writeError(w, http.StatusGone, "version_yanked", "This version was yanked and cannot be installed")
		return
	}
	data, err := s.store.GetBlob(rec.BundleSHA256)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "bundle_missing", "Stored bundle is missing or corrupt")
		return
	}
	// Log the install before releasing bytes: if the audit write fails, the
	// install fails closed and no bundle is served.
	if _, err := s.store.AppendAudit(store.AuditEvent{
		Actor: actor, Action: "install", Skill: name, Version: version, Outcome: "ok",
		Detail:   fmt.Sprintf("downloaded %s@%s", name, version),
		Metadata: map[string]any{"riskScore": rec.Scan.RiskScore, "riskLevel": rec.Scan.RiskLevel, "bundleSha256": rec.BundleSHA256, "size": rec.BundleSize},
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_failed", "Could not record install audit event")
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name+"-"+version+bundle.Extension))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("X-SkillGuard-Bundle-SHA256", rec.BundleSHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// ---- publish and yank ----

func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	switch ct {
	case "application/gzip", "application/x-gzip", "application/octet-stream":
	case "":
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Publish body must be a .sguard tar.gz bundle")
		return
	default:
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Publish body must be a .sguard tar.gz bundle")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.publishLimit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "bundle_too_large", fmt.Sprintf("Bundle exceeds %d bytes", s.publishLimit))
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_body", "Could not read bundle body")
		return
	}
	b, err := bundle.ReadBytes(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_bundle", err.Error())
		return
	}
	m := b.Manifest
	if m.Signature == nil {
		writeError(w, http.StatusBadRequest, "signature_missing", "Manifest is not signed; run pack --key before publishing")
		return
	}
	key, err := s.store.GetKey(m.Signature.KeyID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusForbidden, "untrusted_key", fmt.Sprintf("Signing key %s is not trusted by this registry", m.Signature.KeyID))
			return
		}
		writeError(w, http.StatusInternalServerError, "key_lookup_failed", "Could not look up signing key")
		return
	}
	if _, err := signing.VerifyManifestWithKey(m, key.PublicKey); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_signature", "Manifest signature verification failed: "+err.Error())
		return
	}
	scan := scanner.ScanManifest(m, b.Files)
	if s.maxPublishRiskSet() && scan.RiskScore > s.maxPublishRisk() {
		_ = s.audit(store.AuditEvent{Actor: actor, Action: "publish", Skill: m.Name, Version: m.Version, Outcome: "denied", Detail: fmt.Sprintf("risk score %d exceeds server publish limit %d", scan.RiskScore, s.maxPublishRisk())})
		writeError(w, http.StatusUnprocessableEntity, "risk_limit", fmt.Sprintf("Risk score %d exceeds the server publish limit of %d", scan.RiskScore, s.maxPublishRisk()))
		return
	}
	bundleSHA := manifest.SHA256Hex(body)
	audit := store.AuditEvent{
		Actor: actor, Action: "publish", Skill: m.Name, Version: m.Version, Outcome: "ok",
		Detail:   fmt.Sprintf("published %s@%s", m.Name, m.Version),
		Metadata: map[string]any{"riskScore": scan.RiskScore, "riskLevel": scan.RiskLevel, "bundleSha256": bundleSHA, "keyId": key.KeyID},
	}
	rec := store.VersionRecord{
		Manifest: *m, PublishedBy: actor, KeyID: key.KeyID, Scan: scan, PublishedAt: time.Now().UTC(),
	}
	created, err := s.store.CreateVersion(rec, b.Files, body, &audit)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			_ = s.audit(store.AuditEvent{Actor: actor, Action: "publish", Skill: m.Name, Version: m.Version, Outcome: "denied", Detail: "version already exists; published versions are immutable"})
			writeError(w, http.StatusConflict, "version_exists", fmt.Sprintf("%s@%s already exists; published versions are immutable", m.Name, m.Version))
			return
		}
		writeError(w, http.StatusInternalServerError, "publish_failed", "Could not store version: "+err.Error())
		return
	}
	w.Header().Set("Location", fmt.Sprintf("/api/v1/skills/%s/versions/%s", m.Name, m.Version))
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) maxPublishRiskSet() bool { return s.maxPublishRiskVal > 0 }
func (s *Server) maxPublishRisk() int     { return s.maxPublishRiskVal }

func (s *Server) handleYank(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	name, version := r.PathValue("name"), r.PathValue("version")
	if !manifest.ValidName(name) || !semver.Valid(version) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid skill name or semantic version")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeBody(w, r, &req, 16<<10); err != nil {
		handleDecodeError(w, err)
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if len(req.Reason) < 3 || len(req.Reason) > 500 || hasControl(req.Reason) {
		writeError(w, http.StatusBadRequest, "invalid_reason", "Yank reason must be 3-500 characters without control characters")
		return
	}
	audit := store.AuditEvent{
		Actor: actor, Action: "yank", Skill: name, Version: version, Outcome: "ok",
		Detail: "yanked: " + req.Reason,
	}
	rec, err := s.store.Yank(name, version, req.Reason, actor, time.Now().UTC(), &audit)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "Version not found")
		case errors.Is(err, store.ErrAlreadyYanked):
			writeError(w, http.StatusConflict, "already_yanked", "Version is already yanked")
		default:
			writeError(w, http.StatusInternalServerError, "yank_failed", "Could not yank version")
		}
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// ---- publisher keys ----

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.store.ListKeys()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_failed", "Could not list trusted keys")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": keys})
}

func (s *Server) handleAddKey(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Name      string `json:"name"`
		PublicKey string `json:"publicKey"`
	}
	if err := decodeBody(w, r, &req, 16<<10); err != nil {
		handleDecodeError(w, err)
		return
	}
	req.PublicKey = strings.TrimSpace(req.PublicKey)
	if _, err := base64.StdEncoding.DecodeString(req.PublicKey); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_public_key", "publicKey must be base64-encoded ed25519 key material")
		return
	}
	k := &signing.Key{Algorithm: signing.Algorithm, PublicKey: req.PublicKey}
	now := time.Now().UTC()
	rec, err := k.PublicKeyRecord(req.Name, now, actor)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_key", err.Error())
		return
	}
	audit := store.AuditEvent{
		Actor: actor, Action: "key.add", Outcome: "ok", Detail: fmt.Sprintf("trusted publisher key %q (%s)", rec.Name, store.HexPrefix(rec.KeyID, 8)),
		Metadata: map[string]any{"keyId": rec.KeyID, "name": rec.Name},
	}
	if err := s.store.PutKey(*rec, &audit); err != nil {
		if errors.Is(err, store.ErrConflict) {
			_ = s.audit(store.AuditEvent{Actor: actor, Action: "key.add", Outcome: "denied", Detail: fmt.Sprintf("key %s is already trusted", store.HexPrefix(rec.KeyID, 8)), Metadata: map[string]any{"keyId": rec.KeyID}})
			writeError(w, http.StatusConflict, "key_exists", "This public key is already trusted")
			return
		}
		writeError(w, http.StatusInternalServerError, "key_add_failed", "Could not store trusted key")
		return
	}
	w.Header().Set("Location", "/api/v1/keys")
	writeJSON(w, http.StatusCreated, rec)
}

// ---- audit ----

func (s *Server) audit(ev store.AuditEvent) error {
	_, err := s.store.AppendAudit(ev)
	return err
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAuth(w, r); !ok {
		return
	}
	q := r.URL.Query()
	limit, offset, err := parseLimitOffset(q, 100, 500)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_parameter", err.Error())
		return
	}
	f := store.AuditFilter{Action: q.Get("action"), Skill: q.Get("skill"), Outcome: q.Get("outcome"), Limit: limit + offset}
	if f.Action != "" && !store.ValidActions[f.Action] {
		writeError(w, http.StatusBadRequest, "invalid_parameter", "Unknown audit action")
		return
	}
	if f.Outcome != "" && !store.ValidOutcomes[f.Outcome] {
		writeError(w, http.StatusBadRequest, "invalid_parameter", "Unknown audit outcome")
		return
	}
	if f.Skill != "" && !manifest.ValidName(f.Skill) {
		writeError(w, http.StatusBadRequest, "invalid_parameter", "Invalid skill name for audit filter")
		return
	}
	if v := q.Get("before"); v != "" {
		n, perr := strconv.ParseUint(v, 10, 64)
		if perr != nil {
			writeError(w, http.StatusBadRequest, "invalid_parameter", "before must be an unsigned integer")
			return
		}
		f.BeforeID = n
	}
	events, err := s.store.ListAudits(f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_read_failed", "Could not read audit log")
		return
	}
	if offset > len(events) {
		offset = len(events)
	}
	events = events[offset:]
	if len(events) > limit {
		events = events[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": events, "count": len(events)})
}

func (s *Server) handlePostAudit(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	var req struct {
		Action   string         `json:"action"`
		Skill    string         `json:"skill"`
		Version  string         `json:"version"`
		Outcome  string         `json:"outcome"`
		Detail   string         `json:"detail"`
		Metadata map[string]any `json:"metadata"`
	}
	if err := decodeBody(w, r, &req, 64<<10); err != nil {
		handleDecodeError(w, err)
		return
	}
	switch req.Action {
	case "verify", "run", "scan", "install":
	default:
		writeError(w, http.StatusBadRequest, "invalid_action", "Clients may record verify, run, scan or install events; other actions are recorded by their own endpoints")
		return
	}
	if !store.ValidOutcomes[req.Outcome] {
		writeError(w, http.StatusBadRequest, "invalid_outcome", "outcome must be ok, denied or error")
		return
	}
	req.Skill = strings.TrimSpace(req.Skill)
	if req.Skill != "" && !manifest.ValidName(req.Skill) {
		writeError(w, http.StatusBadRequest, "invalid_skill", "Invalid skill name")
		return
	}
	req.Version = strings.TrimSpace(req.Version)
	if req.Version != "" && !semver.Valid(req.Version) {
		writeError(w, http.StatusBadRequest, "invalid_version", "Invalid semantic version")
		return
	}
	req.Detail = strings.TrimSpace(req.Detail)
	if len(req.Detail) > 1000 || hasControl(req.Detail) {
		writeError(w, http.StatusBadRequest, "invalid_detail", "detail must be at most 1000 characters without control characters")
		return
	}
	if len(req.Metadata) > 32 {
		writeError(w, http.StatusBadRequest, "invalid_metadata", "metadata may contain at most 32 keys")
		return
	}
	if req.Metadata != nil {
		if b, err := json.Marshal(req.Metadata); err != nil || len(b) > 4096 {
			writeError(w, http.StatusBadRequest, "invalid_metadata", "metadata must be JSON-serializable and at most 4096 bytes")
			return
		}
	}
	ev, err := s.store.AppendAudit(store.AuditEvent{
		Actor: actor, Action: req.Action, Skill: req.Skill, Version: req.Version, Outcome: req.Outcome,
		Detail: req.Detail, Metadata: req.Metadata,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_failed", "Could not record audit event")
		return
	}
	writeJSON(w, http.StatusCreated, ev)
}

// ---- scan ----

const maxScanRequestBytes = 768 << 10

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxScanRequestBytes))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", fmt.Sprintf("Scan request exceeds %d bytes", maxScanRequestBytes))
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_body", "Could not read scan request")
		return
	}
	var res scanner.Result
	skill, version := "", ""
	switch ct {
	case "application/gzip", "application/x-gzip":
		b, berr := bundle.ReadBytes(body)
		if berr != nil {
			writeError(w, http.StatusBadRequest, "invalid_bundle", berr.Error())
			return
		}
		res = scanner.ScanManifest(b.Manifest, b.Files)
		skill, version = b.Manifest.Name, b.Manifest.Version
	default:
		var req struct {
			Skill       string                `json:"skill"`
			Description string                `json:"description"`
			Permissions *manifest.Permissions `json:"permissions"`
			Files       []struct {
				Path    string `json:"path"`
				Content string `json:"content"`
			} `json:"files"`
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", "Invalid JSON body: "+jsonErrorSummary(err))
			return
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", "Body must contain exactly one JSON value")
			return
		}
		if len(req.Files) > 100 {
			writeError(w, http.StatusBadRequest, "too_many_files", "At most 100 files can be scanned in one request")
			return
		}
		if len(req.Description) > 4000 || len(req.Skill) > 64 {
			writeError(w, http.StatusBadRequest, "input_too_large", "description is limited to 4000 bytes and skill to 64 bytes")
			return
		}
		if req.Skill != "" {
			if !manifest.ValidName(req.Skill) {
				writeError(w, http.StatusBadRequest, "invalid_skill", "Invalid skill name")
				return
			}
			skill = req.Skill
		}
		if req.Permissions != nil {
			if err := req.Permissions.Validate(); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_permissions", err.Error())
				return
			}
		}
		inputs := make([]scanner.FileInput, 0, len(req.Files))
		for i, f := range req.Files {
			p := strings.TrimSpace(strings.ReplaceAll(f.Path, "\\", "/"))
			if p == "" || len(p) > 200 || strings.HasPrefix(p, "/") || hasControl(p) {
				writeError(w, http.StatusBadRequest, "invalid_path", fmt.Sprintf("files[%d].path is not a valid relative path", i))
				return
			}
			for _, seg := range strings.Split(p, "/") {
				if seg == ".." || seg == "" || seg == "." {
					writeError(w, http.StatusBadRequest, "invalid_path", fmt.Sprintf("files[%d].path is not a valid relative path", i))
					return
				}
			}
			inputs = append(inputs, scanner.FileInput{Path: p, Data: []byte(f.Content)})
		}
		res = scanner.Scan(scanner.Input{Files: inputs, Permissions: req.Permissions, Description: req.Description})
	}
	_ = s.audit(store.AuditEvent{
		Actor: actor, Action: "scan", Skill: skill, Version: version, Outcome: "ok",
		Detail:   fmt.Sprintf("scanner risk %d/100 (%s)", res.RiskScore, res.RiskLevel),
		Metadata: map[string]any{"riskScore": res.RiskScore, "riskLevel": res.RiskLevel, "filesScanned": res.FilesScanned, "findings": len(res.Findings)},
	})
	writeJSON(w, http.StatusOK, res)
}

// ResolveAdminToken reads dataDir/admin.token if present; it is used by main to
// report the local token path without exposing the token value in logs.
func ResolveAdminToken(dataDir string) string {
	return filepath.Join(dataDir, defaultTokenFile)
}
