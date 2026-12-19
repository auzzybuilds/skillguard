# Architecture

SkillGuard is one Go binary with three roles: an HTTP registry server, a CLI client, and the parent process for the Linux sandbox helper. All persistent state lives under a data directory (default `./data`).

## Components

| Package | Responsibility |
| --- | --- |
| `cmd/skillguard` | Entry point. Runs the sandbox helper first when invoked as a helper, then the CLI. |
| `internal/cli` | Argument parsing, commands, API client, formatting, exit codes. |
| `internal/server` | HTTP handlers, routing, bearer auth, security headers, optional live-scan routes, static dashboard via `go:embed`, optional audit log. |
| `internal/manifest` | Manifest schema, strict JSON decoding, validation, canonical bytes and digest, path and permission validation, SHA-256 helper. |
| `internal/semver` | Strict SemVer 2.0.0 parser, precedence ordering and validation. |
| `internal/glob` | Relative glob matching (`*`, `?`, `**`), pattern validation and static base extraction for permission ceilings. |
| `internal/signing` | ed25519 key generation, key file load/write (0600), public key records, manifest signing and verification. |
| `internal/bundle` | Deterministic `.sguard` tar.gz writer and hardened reader. |
| `internal/skillfs` | Payload discovery with default and `.skillguardignore` patterns, size-capped reads, manifest loading. |
| `internal/scanner` | Content, Unicode and permission rules, dedupe, scoring, summary, JSON result and SARIF 2.1.0. |
| `internal/policy` | Policy load/validate and install-time decision. |
| `internal/store` | bbolt buckets, immutable version records, SHA-256 blob store, trusted keys, audit log, stats. |
| `internal/runner` | Run planning, read staging, input validation, sandbox probe, Linux sandbox and network broker, output collection, dry-run result. |
| `internal/server/web` | Plain HTML/CSS/JS dashboard embedded into the binary. |

## Data flows

### Publish

```text
publisher                    skillguard CLI                    registry server
   |  pack --key                  |                                  |
   |----------------------------->| discover files, hash, sign      |
   |                              | write skillguard.json + .sguard |
   |  publish                     |                                  |
   |----------------------------->| POST /api/v1/skills (gzip)      |
   |                              |--------------------------------->| require admin token
   |                              |                                  | parse bundle strictly
   |                              |                                  | key trusted? verify signature
   |                              |                                  | scan manifest + files
   |                              |                                  | optional max publish risk
   |                              |                                  | write blob, commit tx + audit
   |                              |<---------------------------------| 201 VersionRecord
```

A version is immutable and unique by `(name, version)`. Re-publishing the same version returns HTTP 409 and records a denied audit event.

### Install

```text
skillguard install name[@version]
  1. GET /api/v1/skills/{name}                       (resolve latest version)
  2. GET /api/v1/skills/{name}/versions/{version}    (manifest, scan, yank state)
     - yanked -> exit 3, no download
  3. GET /api/v1/keys                                (trusted publisher keys)
     - verify manifest signature against the trusted key
  4. load policy: --policy | ./skillguard.policy.json | built-in default
     - policy.Check + mandatory signature check
     - denied -> record audit event, exit 3, no download
  5. GET /api/v1/skills/{name}/versions/{version}/bundle
     - compare X-SkillGuard-Bundle-SHA256 with received bytes
     - parse bundle strictly; re-verify signature and manifest digest/signature match
  6. extract into <dir>/.install-* then rename to <dir>/<name>/<version>
```

The pack policy decision happens before any bundle bytes are requested, so a blocked install cannot execute or extract untrusted code.

### Verify

`verify` accepts a skill directory or a `.sguard` bundle. It checks manifest structure, payload file digests, the ed25519 signature (against `--key` or the registry's trusted keys), and optionally a policy. Directory checks use the same file discovery rules as `pack`, so untracked extra files are ignored but modified payload files fail. A tampered `.sguard` bundle fails the bundle or manifest check.

### Scan

The scanner walks payload files in sorted order, caps each file at 1 MiB and the total at 8 MiB, marks binary files as opaque, runs content regex rules, Unicode bucket checks and permission rules, de-duplicates findings per rule and file, sorts by risk points, sums points and clamps the score to 100. The manifest description is scanned as a synthetic `skillguard.json` finding source. No network access or code execution occurs.

### Run

```text
skillguard run <skill> [-- args]
  1. resolve skill directory (path, installed name@version, or latest installed version)
  2. load manifest; Validate(); require files and entrypoint present
  3. validate limits, arguments, build command from entrypoint type
  4. plan work: resolve filesystem.read from work dir, write bases, network IP:port, env
  5. mode dry-run -> return plan; probe sandbox:
       auto     -> dry-run plan with warning when unavailable
       sandbox  -> error when unavailable
       auto/sandbox + probe OK -> execute
  6. stage read files + create writable dirs in a per-run temp work dir
  7. run helper; collect stdout/stderr, timeout, truncation, exit code
  8. copy declared output trees to the output directory; return Result
```

## Storage layout

```text
data/
├── admin.token              random admin bearer token, mode 0600 (unless provided by env)
├── skillguard.db            bbolt database, mode 0600
└── blobs/
    └── sha256/
        ├── ab/
        │   └── ab…64 hex…   payload files and .sguard bundles, content addressed
        └── …
```

bbolt buckets:

| Bucket | Key | Value |
| --- | --- | --- |
| `meta` | `schema`, `auditSeq`, counters | schema version and audit sequence |
| `skills` | skill name | JSON skill summary (latest version, counts, risk, timestamps) |
| `versions` | `name\x00version` | JSON `VersionRecord`: manifest, publisher, key ID, bundle SHA-256/size, scan result, publish time, yank state |
| `audits` | big-endian sequence ID | JSON `AuditEvent` |
| `keys` | 64-hex key ID | JSON trusted `PublicKey` record |

Writes use explicit bbolt transactions. On publish, each payload file and the bundle are written as content-addressed blobs (temporary file + rename) *before* the metadata transaction; a failed metadata transaction can leave unreferenced blobs, which are harmless and never served. Version creation, skill summary update and the publish audit event are committed in one transaction. Yank updates the version and appends an audit event atomically. Audit events are append-only; no API deletes or edits them.

Blob files are served only through a version record that references their SHA-256. `GET .../bundle` checks the referenced blob exists and returns an internal error if the blob is missing or corrupt rather than serving something else.

## Canonical manifest and signing

`Manifest.CanonicalBytes()` marshals a copy of the manifest with `signature` set to `nil`, using Go struct field order and no insignificant whitespace. The signature value is the ed25519 signature over those bytes, base64 encoded; `keyId` is the SHA-256 of the raw 32-byte public key. Verification recomputes the canonical bytes from the parsed manifest, so any change to signed fields (name, version, description, permissions, entrypoint, file list) invalidates the signature. The pack flow rejects unknown JSON fields and validates structure before signing.

The manifest digest (`m.Digest()`) is the SHA-256 of the canonical bytes. It identifies the signed content and excludes the signature itself.

## Bundle format

A `.sguard` file is a gzip-compressed tar archive with deterministic metadata:

- first entry: `skillguard.json` (the exact manifest file bytes)
- payload entries: `files/<relative/path>` in sorted order, mode and ownership normalised, timestamps fixed
- no directories, symlinks, hard links or special entries

The reader enforces a compressed size limit of 64 MiB, an uncompressed total limit of 64 MiB, at most `MaxFiles+1` entries, safe relative paths, and rejects duplicate, unknown or traversal paths. It then parses the manifest strictly, checks declared files against payload entries, and verifies sizes and SHA-256 digests (`bundle.VerifyFiles`). Deterministic output means the same manifest and files always produce the same bytes, which is what makes the content-addressed store work.

## Sandbox lifecycle

The sandbox lives in `internal/runner/sandbox_linux.go` (Linux/amd64) with a stub for other platforms. When the CLI starts a run, `runner.Run` builds a `sandboxConfig`, re-executes the same binary with `__sandbox-helper` and `SKILLGUARD_SANDBOX_HELPER=1`, and passes the configuration as JSON on stdin.

Helper steps:

1. Re-exec and read config from stdin. Parent and helper communicate over a socketpair.
2. Create user, mount, PID, IPC and UTS namespaces (plus network when no hosts are allowed) using `clone`/`unshare` flags.
3. Map the current UID/GID into the new user namespace.
4. Make mount propagation private; construct a new root under the run temp directory, bind-mount read-only host system directories (`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/lib32`, `/etc`, `/opt` where present), mount private tmpfs on `/tmp`, `/dev` and `/dev/shm`, bind-mount `/skill` read-only, bind-mount staged `/work` read-only with declared write bases remounted read-write, and generate `/etc/hosts` from pinned resolver results.
5. `pivot_root` into the new root, detach the old root, and change into `/work`.
6. Install rlimits: CPU seconds, address space (`--memory` MB), open files, processes and file size; set `no_new_privs`; drop capabilities; install the seccomp filter.
7. For skills with allowed network hosts, install a seccomp user-notification filter on socket syscalls. The parent supervisor reads each notification, inspects the requested address and port, and either allows it through `SECCOMP_USER_NOTIF_FLAG_CONTINUE` only when it matches the resolved allowlist or denies it. The parent also receives the helper's listener fd with `pidfd_getfd`.
8. Execute the entrypoint command with the scrubbed environment.
9. Parent reads stdout/stderr with byte caps, enforces the wall-clock timeout with process-group kill, waits for exit and forwards the outcome to the CLI.

Output collection walks only the declared write bases in the host-side temp work directory after the helper exits, skipping symlinks and non-regular files, rejecting unsafe paths, capping total bytes and file count, and writing into the output directory.

## HTTP server

- Routing uses Go 1.22+ method and path patterns on `http.ServeMux`.
- Middleware adds `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, version header, `Cache-Control: no-store` for API responses, panic recovery, and request logging (health check excluded).
- Bearer tokens are compared in constant time using SHA-256 digests. The admin token comes from `SKILLGUARD_ADMIN_TOKEN`, or `data/admin.token` (loaded or generated with mode 0600). `SKILLGUARD_TOKENS` adds `actor:token` pairs; all tokens are admin-level, and the actor name appears in audit events.
- JSON bodies are decoded strictly with unknown-field rejection and size limits. Errors have the shape `{"error":{"code":"…","message":"…"}}`.
- Response hardening: JSON HTML escaping on, `Content-Length` set for bundles, auth challenge header on 401.
- Publish accepts only gzip media types; scan accepts JSON or gzip; bundle downloads set `X-SkillGuard-Bundle-SHA256`.

## Dashboard embedding

`internal/server/web` holds `index.html`, `styles.css`, `app.js` and `favicon.svg`. They are embedded with `go:embed` and served at `/` by a static handler with correct content types and no-store caching for HTML. The app is a dependency-free single-page dashboard: it stores the admin token in `sessionStorage`, sends it only as an `Authorization` header, and renders with DOM APIs and escaped text (no `innerHTML` with untrusted data). It has no build step and no Node dependency.

## Concurrency and atomicity

- bbolt allows one writer and many readers; all multi-step mutations happen in a single `Update` transaction.
- Blobs are immutable and content-addressed; concurrent publishes of the same blob write identical bytes, and rename is atomic on the same filesystem.
- File extraction on install happens in a unique temp directory next to the target and is renamed into place, so readers never see a half-installed skill.
- Sandbox runs use unique temp directories and do not share state with each other.
- Audit IDs are allocated inside the write transaction, so IDs are unique and gap-free in commit order.
