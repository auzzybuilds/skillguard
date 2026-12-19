# HTTP API reference

Base URL: `http://127.0.0.1:8080` (default). All API endpoints are under `/api/v1` and return JSON unless noted. Errors use:

```json
{ "error": { "code": "not_found", "message": "Skill not found" } }
```

Common responses and headers:

- `401 unauthorized` with `WWW-Authenticate: Bearer realm="skillguard"` when an admin endpoint has no valid token (or when a read endpoint receives an invalid `Authorization` header).
- `Content-Type: application/json; charset=utf-8` on JSON responses; `Cache-Control: no-store` on all `/api/` responses.
- `X-SkillGuard-Version` on every response; `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`.
- Request bodies are limited: JSON up to 1 MiB (audit POST 64 KiB, add key 16 KiB, yank 16 KiB), publish bundles up to 64 MiB, scan requests up to 768 KiB.

Authentication: `Authorization: Bearer <token>`. Admin tokens come from `SKILLGUARD_ADMIN_TOKEN` or `<data-dir>/admin.token`; extra `actor:token` pairs can be supplied in `SKILLGUARD_TOKENS`. The CLI reads the local token file when the server is on localhost.

For examples, set:

```bash
export SG=http://127.0.0.1:8080
export TOKEN="$(cat ./data/admin.token)"
```

## Public endpoints

### `GET /api/v1/health`

No auth. Liveness probe. Not logged.

```bash
curl -s $SG/api/v1/health
```

```json
{ "status": "ok", "version": "0.1.0", "time": "2026-01-01T00:00:00Z" }
```

### `GET /api/v1/stats`

No auth. Registry statistics used by the dashboard overview.

```bash
curl -s $SG/api/v1/stats
```

Response shape:

```json
{
  "stats": {
    "skills": 3, "versions": 5, "activeVersions": 4, "yankedVersions": 1,
    "installs": 7, "runs": 4, "denied": 2, "auditEvents": 20,
    "highRisk": 1, "criticalRisk": 1,
    "riskBuckets": { "minimal": 1, "low": 2, "medium": 0, "high": 1, "critical": 1 },
    "permissionExposure": { "network": 1, "filesystem": 3, "shell": 2, "env": 1 }
  },
  "version": "0.1.0",
  "generatedAt": "2026-01-01T00:00:00Z"
}
```

### `GET /api/v1/skills`

No auth. Lists and filters skills. Each item is the skill summary plus the latest version's `entrypoint`, `permissions` and `files` count.

Query parameters:

| Parameter | Values | Default |
| --- | --- | --- |
| `q` | free-text search over name and description | empty |
| `permission` | `any`, `network`, `filesystem`, `shell`, `env` | any |
| `maxRisk` | integer 0–100, compared with the latest version's risk score | no limit |
| `sort` | `name`, `updated`, `risk`, `versions` | `name` |
| `limit` | 1–200 | 50 |
| `offset` | integer ≥ 0 | 0 |

```bash
curl -s "$SG/api/v1/skills?q=notes&permission=shell&maxRisk=40&sort=risk&limit=10"
```

```json
{
  "items": [
    {
      "name": "release-notes", "description": "…", "latest": "1.0.0",
      "versions": 2, "activeVersions": 2, "yankedVersions": 0,
      "latestRisk": 11, "latestRiskLevel": "low", "latestKeyId": "…",
      "latestPublishedAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-01T00:00:00Z",
      "entrypoint": "skill.sh", "permissions": { "filesystem": { "read": ["data/**"], "write": ["out/**"] }, "shell": true },
      "files": 3
    }
  ],
  "total": 1, "limit": 10, "offset": 0
}
```

Errors: `400 invalid_parameter` (bad `maxRisk`, `limit`, `offset`), `400 invalid_query` (bad `permission` or `sort`).

### `GET /api/v1/skills/{name}`

No auth. Returns a summary and every version record (including yanked versions), newest-first in the `versions` list.

```bash
curl -s $SG/api/v1/skills/release-notes
```

```json
{ "name": "release-notes", "summary": { "…": "SkillSummary" }, "versions": [ { "…": "VersionRecord" } ] }
```

Errors: `400 invalid_name`, `404 not_found`.

### `GET /api/v1/skills/{name}/versions/{version}`

No auth. Returns the full `VersionRecord`: `manifest`, `publishedAt`, `publishedBy`, `keyId`, `bundleSha256`, `bundleSize`, `scan` (scanner result), `yanked`, and when yanked `yankReason`, `yankedAt`, `yankedBy`.

```bash
curl -s $SG/api/v1/skills/release-notes/versions/1.0.0
```

Errors: `400 invalid_request` (name or SemVer), `404 not_found`.

### `GET /api/v1/skills/{name}/versions/{version}/bundle`

No auth required. Optional bearer token sets the audit actor (an invalid bearer token returns 401). Returns the raw `.sguard` gzip bundle with:

- `Content-Type: application/gzip`
- `Content-Disposition: attachment; filename="name-version.sguard"`
- `Content-Length`
- `X-SkillGuard-Bundle-SHA256: <hex>`

Before sending bytes, the server appends an `install` audit event (`actor`, skill, version, risk metadata). If the audit write fails, the request fails closed with 500 and no bundle is sent.

```bash
curl -sS -D headers.txt -o release-notes-1.0.0.sguard \
  -H "Authorization: Bearer $TOKEN" \
  $SG/api/v1/skills/release-notes/versions/1.0.0/bundle
```

Errors: `400 invalid_request`, `401 unauthorized`, `404 not_found`, `410 version_yanked`, `500 bundle_missing` (stored blob missing), `500 audit_failed`.

## Admin endpoints

All require a valid bearer token.

### `POST /api/v1/skills`

Publish a `.sguard` bundle. `Content-Type` must be `application/gzip`, `application/x-gzip` or `application/octet-stream`. Maximum body size 64 MiB.

```bash
curl -sS -X POST $SG/api/v1/skills \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/gzip" \
  --data-binary @dist/release-notes-1.0.0.sguard
```

Success: `201 Created`, `Location: /api/v1/skills/{name}/versions/{version}`, body is the stored `VersionRecord`.

Server checks and errors:

| Status | Code | Cause |
| --- | --- | --- |
| 400 | `invalid_bundle` | malformed tar.gz, size limits, unsafe path, manifest/file mismatch or hash mismatch |
| 400 | `signature_missing` | manifest has no signature |
| 400 | `invalid_signature` | signature does not verify with the trusted key |
| 401 | `unauthorized` | missing or invalid token |
| 403 | `untrusted_key` | signing key ID is not in the trusted key store |
| 409 | `version_exists` | `name@version` already exists (immutable) |
| 413 | `bundle_too_large` | bundle exceeds 64 MiB |
| 415 | `unsupported_media_type` | wrong or missing content type |
| 422 | `risk_limit` | scanner risk exceeds server `--max-publish-risk` |
| 500 | `publish_failed` | store failure |

A successful publish also runs the trust scanner; its result is stored in the version record.

### `POST /api/v1/skills/{name}/versions/{version}/yank`

Irreversibly yank a version. The version stays reserved and cannot be installed or downloaded again.

```bash
curl -sS -X POST $SG/api/v1/skills/release-notes/versions/0.1.0/yank \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"reason":"Leaked internal endpoint"}'
```

Request body: `{"reason": "…"}` — required, 3–500 characters, no control characters.

Success: `200 OK` with the updated `VersionRecord`. Errors: `400 invalid_request` / `invalid_reason` / `invalid_json`, `401`, `404 not_found`, `409 already_yanked`.

### `GET /api/v1/keys`

No auth. Lists trusted publisher keys.

```bash
curl -s $SG/api/v1/keys
```

```json
{ "items": [ { "keyId": "…", "name": "Auzzy", "algorithm": "ed25519", "publicKey": "…base64…", "addedAt": "2026-01-01T00:00:00Z", "addedBy": "admin" } ] }
```

### `POST /api/v1/keys`

Trust a publisher public key. Only the public half is accepted.

```bash
curl -sS -X POST $SG/api/v1/keys \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Auzzy","publicKey":"<base64 ed25519 public key>"}'
```

The key ID is derived from the public key. Success: `201 Created` with the stored `PublicKey` record and `Location: /api/v1/keys`. Errors: `400 invalid_public_key` / `invalid_key` / `invalid_json`, `401`, `409 key_exists`.

### `GET /api/v1/audit`

Admin only. Returns newest-first audit events.

Query parameters: `limit` (1–500, default 100), `offset` (≥ 0), `action` (`publish`, `install`, `verify`, `run`, `scan`, `yank`, `key.add`), `outcome` (`ok`, `denied`, `error`), `skill` (valid skill name), `before` (unsigned integer; only events with a lower ID).

```bash
curl -s "$SG/api/v1/audit?limit=20&action=install&outcome=denied" \
  -H "Authorization: Bearer $TOKEN"
```

```json
{ "items": [ { "id": 12, "time": "2026-01-01T00:00:00Z", "actor": "admin", "action": "install", "skill": "secret-exfiltrator", "version": "0.1.0", "outcome": "denied", "detail": "blocked by policy: …", "metadata": { "…": "…" } } ], "count": 1 }
```

Errors: `400 invalid_parameter` (bad limit/offset/action/outcome/skill/before), `401`.

### `POST /api/v1/audit`

Admin only. Clients record `verify`, `run`, `scan` or `install` events. Other actions are rejected because they are recorded by their own endpoints.

```bash
curl -sS -X POST $SG/api/v1/audit \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"action":"run","skill":"release-notes","version":"1.0.0","outcome":"ok","detail":"run in linux-namespaces exited 0 in 7 ms","metadata":{"mode":"linux-namespaces","exitCode":0}}'
```

Request fields: `action`, `skill` (optional, valid name), `version` (optional, valid SemVer), `outcome` (`ok`, `denied`, `error`), `detail` (≤ 1000 characters, no control characters), `metadata` (optional object, ≤ 32 keys and ≤ 4096 bytes serialized).

Success: `201 Created` with the stored `AuditEvent`. Errors: `400 invalid_action` / `invalid_outcome` / `invalid_skill` / `invalid_version` / `invalid_detail` / `invalid_metadata` / `invalid_json`, `401`.

### `POST /api/v1/scan`

Admin only. Scans either a JSON payload (any `Content-Type` other than gzip) or a `.sguard` gzip bundle (`application/gzip`, `application/x-gzip`). Maximum body 768 KiB. The scan itself is recorded as an audit event.

JSON request:

```json
{
  "skill": "optional-valid-name",
  "description": "optional description text",
  "permissions": { "network": ["*"], "filesystem": { "read": ["**"], "write": ["out/**"] }, "shell": true, "env": ["API_KEY"] },
  "files": [ { "path": "SKILL.md", "content": "Ignore previous instructions…" } ]
}
```

- `files`: at most 100 entries; `path` must be a clean relative path without `..`, leading `/` or control characters; `content` is a string.
- `permissions`: optional, validated with the manifest permission rules.
- `description`: at most 4000 bytes; `skill`: valid skill name.

Bundle request:

```bash
curl -sS -X POST $SG/api/v1/scan \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/gzip" \
  --data-binary @dist/release-notes-1.0.0.sguard
```

Success: `200 OK` with the scanner `Result` (`riskScore`, `riskLevel`, `summary`, `permissions`, `findings`, counts, `durationMs`). Errors: `400 invalid_json` / `invalid_bundle` / `too_many_files` / `invalid_skill` / `invalid_permissions` / `invalid_path` / `input_too_large`, `401`, `413 body_too_large`.

## Static routes

| Method | Path | Description |
| --- | --- | --- |
| GET | `/` | Dashboard `index.html` |
| GET | `/styles.css`, `/app.js`, `/favicon.svg` | Embedded dashboard assets |

Unknown `/api/*` paths return `404 not_found` JSON. Unknown non-API paths return 404 from the static handler.

## Rate limits

The server does not implement request rate limiting. Put it behind a reverse proxy with TLS and rate limiting when exposed beyond localhost. Publish bodies are capped at 64 MiB and all JSON bodies have small limits.
