package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/auzzybuilds/skillguard/internal/scanner"
	"github.com/auzzybuilds/skillguard/internal/signing"
	"github.com/auzzybuilds/skillguard/internal/store"
)

// apiClient is a small typed client for the SkillGuard HTTP API.
type apiClient struct {
	base  string
	token string
	http  *http.Client
}

type apiError struct {
	Status  int
	Code    string
	Message string
}

func (e *apiError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("%s (%s, HTTP %d)", e.Message, e.Code, e.Status)
	}
	return fmt.Sprintf("%s (HTTP %d)", e.Message, e.Status)
}

type apiErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func newAPIClient(base, token string, hc *http.Client) *apiClient {
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	return &apiClient{base: strings.TrimRight(base, "/"), token: token, http: hc}
}

func (c *apiClient) request(ctx context.Context, method, path string, body io.Reader, contentType string) (*http.Response, error) {
	if c.base == "" {
		return nil, errors.New("registry URL is empty")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "skillguard-cli")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach registry at %s: %w", c.base, err)
	}
	return resp, nil
}

func apiErrorFromResponse(resp *http.Response) error {
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var env apiErrorEnvelope
	_ = json.Unmarshal(data, &env)
	ae := &apiError{Status: resp.StatusCode, Code: env.Error.Code, Message: env.Error.Message}
	if ae.Message == "" {
		ae.Message = strings.TrimSpace(string(data))
	}
	if ae.Message == "" {
		ae.Message = resp.Status
	}
	return ae
}

func (c *apiClient) getJSON(ctx context.Context, path string, out any) error {
	resp, err := c.request(ctx, http.MethodGet, path, nil, "")
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiErrorFromResponse(resp)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out); err != nil {
		return fmt.Errorf("decode registry response: %w", err)
	}
	return nil
}

func (c *apiClient) postJSON(ctx context.Context, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(data)
	}
	resp, err := c.request(ctx, http.MethodPost, path, body, "application/json")
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiErrorFromResponse(resp)
	}
	defer resp.Body.Close()
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out); err != nil {
			return fmt.Errorf("decode registry response: %w", err)
		}
	} else {
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	return nil
}

func (c *apiClient) getBundle(ctx context.Context, name, version string) ([]byte, http.Header, error) {
	path := fmt.Sprintf("/api/v1/skills/%s/versions/%s/bundle", url.PathEscape(name), url.PathEscape(version))
	resp, err := c.request(ctx, http.MethodGet, path, nil, "")
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, apiErrorFromResponse(resp)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (64<<20)+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read bundle: %w", err)
	}
	if len(data) > 64<<20 {
		return nil, nil, errors.New("bundle from registry exceeds 64 MiB")
	}
	return data, resp.Header.Clone(), nil
}

func (c *apiClient) publish(ctx context.Context, bundleData []byte) (*store.VersionRecord, error) {
	resp, err := c.request(ctx, http.MethodPost, "/api/v1/skills", bytes.NewReader(bundleData), "application/gzip")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, apiErrorFromResponse(resp)
	}
	defer resp.Body.Close()
	var rec store.VersionRecord
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&rec); err != nil {
		return nil, fmt.Errorf("decode publish response: %w", err)
	}
	return &rec, nil
}

type skillListItem struct {
	store.SkillSummary
	Entrypoint  string `json:"entrypoint"`
	Permissions struct {
		Network    []string `json:"network"`
		Filesystem struct {
			Read  []string `json:"read"`
			Write []string `json:"write"`
		} `json:"filesystem"`
		Shell bool     `json:"shell"`
		Env   []string `json:"env"`
	} `json:"permissions"`
	Files int `json:"files"`
}

type listSkillsResponse struct {
	Items  []skillListItem `json:"items"`
	Total  int             `json:"total"`
	Limit  int             `json:"limit"`
	Offset int             `json:"offset"`
}

func (c *apiClient) listSkills(ctx context.Context, q url.Values) (*listSkillsResponse, error) {
	var out listSkillsResponse
	if err := c.getJSON(ctx, "/api/v1/skills?"+q.Encode(), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *apiClient) getSkill(ctx context.Context, name string) (*skillDetailResponse, error) {
	var out skillDetailResponse
	if err := c.getJSON(ctx, "/api/v1/skills/"+url.PathEscape(name), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type skillDetailResponse struct {
	Name     string                `json:"name"`
	Summary  store.SkillSummary    `json:"summary"`
	Versions []store.VersionRecord `json:"versions"`
}

func (c *apiClient) getVersion(ctx context.Context, name, version string) (*store.VersionRecord, error) {
	var out store.VersionRecord
	path := fmt.Sprintf("/api/v1/skills/%s/versions/%s", url.PathEscape(name), url.PathEscape(version))
	if err := c.getJSON(ctx, path, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *apiClient) listKeys(ctx context.Context) ([]signing.PublicKey, error) {
	var out struct {
		Items []signing.PublicKey `json:"items"`
	}
	if err := c.getJSON(ctx, "/api/v1/keys", &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

func (c *apiClient) addKey(ctx context.Context, name, publicKey string) (*signing.PublicKey, error) {
	var out signing.PublicKey
	if err := c.postJSON(ctx, "/api/v1/keys", map[string]string{"name": name, "publicKey": publicKey}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *apiClient) yank(ctx context.Context, name, version, reason string) (*store.VersionRecord, error) {
	var out store.VersionRecord
	path := fmt.Sprintf("/api/v1/skills/%s/versions/%s/yank", url.PathEscape(name), url.PathEscape(version))
	if err := c.postJSON(ctx, path, map[string]string{"reason": reason}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type auditListResponse struct {
	Items []store.AuditEvent `json:"items"`
	Count int                `json:"count"`
}

func (c *apiClient) listAudit(ctx context.Context, q url.Values) (*auditListResponse, error) {
	var out auditListResponse
	if err := c.getJSON(ctx, "/api/v1/audit?"+q.Encode(), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *apiClient) postAudit(ctx context.Context, ev store.AuditEvent) error {
	return c.postJSON(ctx, "/api/v1/audit", ev, nil)
}

func (c *apiClient) scan(ctx context.Context, body any) (*scanner.Result, error) {
	var out scanner.Result
	if err := c.postJSON(ctx, "/api/v1/scan", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
