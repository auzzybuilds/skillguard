# SkillGuard

[![CI](https://github.com/auzzybuilds/skillguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/auzzybuilds/skillguard/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Single binary](https://img.shields.io/badge/deploy-single%20static%20binary-success)](Dockerfile)

**SkillGuard is a self-hosted registry, verifier, trust scanner and sandboxed runner for AI agent skills and plugins.**

Agent skills are spreading fast, but most of them are just folders of text and scripts. Nothing checks who wrote them, what changed since review, what instructions they hide, what permissions they want, or what happens when an agent runs them. SkillGuard adds that missing trust layer in one Go binary with an HTTP API, an embedded dashboard and a CLI.

- **Sign it.** Publishers sign manifests with ed25519. The registry and the installing client both verify the signature.
- **Scan it.** Static rules flag prompt injection, hidden Unicode and bidi text, exfiltration, credential access, dangerous shell patterns and risky permission requests, with a 0–100 risk score and JSON or SARIF output.
- **Policy-check it.** Per-project policy files limit risk score and permissions. Installs that violate policy are blocked before any bytes are written.
- **Sandbox it.** The runner enforces declared filesystem, network, environment, CPU, memory and time limits with Linux namespaces, a pivoted read-only root, seccomp and an allowlist broker.

---

## Contents

- [Quick start](#quick-start)
- [Why SkillGuard](#why-skillguard)
- [Features](#features)
- [Architecture](#architecture)
- [Dashboard](#dashboard)
- [CLI tour](#cli-tour)
- [Manifest format](#manifest-format)
- [Permissions and policy](#permissions-and-policy)
- [Trust scanner](#trust-scanner)
- [Sandboxed runner and limitations](#sandboxed-runner-and-limitations)
- [HTTP API](#http-api)
- [Examples](#examples)
- [Benchmarks and load testing](#benchmarks-and-load-testing)
- [Testing](#testing)
- [Docker](#docker)
- [Project layout](#project-layout)
- [Security and audits](#security-and-audits)
- [License](#license)

---

## Quick start

Requirements: Linux (for the full sandbox), Go 1.26 or newer, `bash`, `curl`. `python3` and `node` are optional and only needed for Python or JavaScript example skills. The quick start uses only shell skills.

```bash
git clone https://github.com/auzzybuilds/skillguard.git
cd skillguard
./scripts/quickstart.sh
```

`quickstart.sh` builds the binary, starts the registry on `http://127.0.0.1:8080` with data in `./data` (or reuses a registry that is already running there), creates a temporary signed demo skill, trusts its key, packs, publishes, installs, verifies and runs it, and prints the dashboard URL and a stop command for the server. It never writes a private key into the repository.

Prefer a completely isolated run that starts its own server, uses a temporary data directory and cleans up after itself? Run the longer demo instead:

```bash
./scripts/demo.sh
```

`demo.sh` shows the full story, including a blocked install (exit code 3), a tampered package that fails verification (exit code 2), and the audit trail. See [docs/DEMO.md](docs/DEMO.md).

### Manual tour

```bash
# 1. Build
make build                       # -> bin/skillguard

# 2. Start the registry and dashboard (terminal 1)
./bin/skillguard server --addr 127.0.0.1:8080 --data-dir ./data

# 3. Publisher setup (terminal 2)
./bin/skillguard keygen --name auzzy --out keys/auzzy.key.json
./bin/skillguard keys add keys/auzzy.key.json --name "Auzzy"

# 4. Create a skill
./bin/skillguard init my-skill --name my-skill --description "Greets a user from data/input.txt"
cd my-skill
# write skill.sh and data/input.txt (see examples/good for complete skills)

# 5. Pack, scan, sign, publish
../bin/skillguard scan .
../bin/skillguard pack --key ../keys/auzzy.key.json
../bin/skillguard publish

# 6. Search, install, verify, run
../bin/skillguard search --permission shell
../bin/skillguard install my-skill@0.1.0
../bin/skillguard verify .skillguard/skills/my-skill/0.1.0 --policy skillguard.policy.json
../bin/skillguard run my-skill@0.1.0

# 7. Audit and administration
../bin/skillguard audit
../bin/skillguard yank my-skill@0.1.0 --reason "Superseded by 0.1.1"
```

When the server is on localhost, the CLI reads the admin token from `./data/admin.token` (or the repository `data/` directory when the binary is in `bin/`). For a remote registry or a different data directory, pass `--server` and `--token`, or set `SKILLGUARD_URL` and `SKILLGUARD_TOKEN` (or `--data-dir`). Tokens are never sent to a non-local registry automatically.

---

## Why SkillGuard

Trending skill collections are useful, but a folder of Markdown and scripts has no trust story:

| Problem | SkillGuard answer |
| --- | --- |
| Anyone can change a skill after review | Manifest files and metadata are covered by an ed25519 signature; versions are immutable and content-addressed |
| Hidden instructions in Markdown | Unicode bidi, zero-width and tag-character rules plus prompt-injection patterns |
| "Just run this script" | Declared permissions are policy-checked at install and enforced by the runner |
| Secrets and data leak out | Network allowlist, staged read files, scrubbed environment and rlimits |
| No record of who did what | Append-only audit log for publish, install, verify, run, scan, yank and key changes |
| Works only on one operating system | Single Go binary for Linux, with an automatic dry-run plan when the full sandbox is not available |

SkillGuard is original code under the MIT license. It does not copy or fork any existing skill repository.

---

## Features

- **Registry** — publish, version, list, search, yank. Strict SemVer 2.0.0 ordering. Immutable versions. SHA-256 content-addressed bundle store with bbolt metadata.
- **Signing** — ed25519 publisher keys, canonical JSON manifest signing, explicit trust store, verification on publish and install, tamper detection for files, manifest and bundle.
- **Trust scanner** — 30+ content and permission rules, a 0–100 risk score with explicit reasons and evidence, pretty, JSON and SARIF 2.1.0 output, CI gate via `--fail-on`.
- **Sandboxed runner** — Linux user, mount, PID, IPC, UTS and (when no hosts are allowed) network namespaces; pivoted read-only root; read-only skill; only declared files are staged in; declared write paths are bind-mounted read-write; seccomp filter; user-notification network broker that allows only resolved host:port endpoints; rlimits for CPU, memory, process count and file size; wall-clock timeout; output caps; symlink-safe output collection.
- **Policies** — per-project policy with maximum risk score, required signature, allowed network hosts, read/write patterns, environment variables and shell, plus skill allow/deny lists.
- **Audit log** — append-only, with actor, action, skill, version, outcome, detail and metadata. Client-side verify, run and blocked-install events are recorded too.
- **CLI** — `init`, `pack`, `publish`, `install`, `verify`, `scan`, `run`, `search`, `yank`, `keygen`, `keys`, `audit`, `server`, `version`; readable tables, colors, and `--json` output.
- **Dashboard** — embedded plain HTML/CSS/JS single-page app served by the same binary: overview, registry search, skill drawer, scanner, audit log and trusted keys. No Node build step.
- **Operations** — one binary, bbolt database, filesystem blob store, Dockerfile, docker compose file, Makefile, demo scripts and GitHub Actions CI.

---

## Architecture

```mermaid
flowchart LR
    subgraph Client["Publisher or consumer"]
        CLI["skillguard CLI"]
        Browser["Browser dashboard"]
    end

    subgraph Server["skillguard server (single binary)"]
        API["HTTP API + auth + audit middleware"]
        WEB["Embedded dashboard (go:embed)"]
        VERIFY["Verifier: canonical manifest, ed25519, bundle"]
        SCAN["Trust scanner: content, Unicode, permissions, score"]
        POLICY["Policy engine (client-side install gate)"]
        STORE[("bbolt: meta, skills, versions, audits, keys")]
        CAS[("blob store: blobs/sha256/ab/hex")]
    end

    subgraph Runner["skillguard run"]
        STAGE["Stage declared reads + output dir"]
        SBX["Linux sandbox helper: user/mount/pid/ipc/uts namespaces, pivot root, seccomp, rlimits"]
        BROKER["Network allowlist broker: seccomp user-notify + /etc/hosts pinning"]
        DRY["Dry-run plan fallback (when sandbox unavailable)"]
    end

    CLI -->|"pack: sign manifest + tar.gz bundle"| API
    Browser --> WEB
    WEB --> API
    API --> VERIFY
    API --> SCAN
    API --> STORE
    STORE --> CAS
    CLI -->|"install: fetch bundle, verify, policy check"| API
    CLI --> POLICY
    CLI --> STAGE
    STAGE --> SBX
    SBX --> BROKER
    STAGE -.->|"no sandbox"| DRY
```

More detail, including request flows and the storage layout, is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). The sandbox process lifecycle is described there step by step.

### Publish flow

1. `skillguard pack` discovers payload files (respecting `.skillguardignore`), hashes each with SHA-256, writes `skillguard.json`, signs the canonical manifest bytes with the publisher's ed25519 key and writes a deterministic `.sguard` tar.gz bundle.
2. `skillguard publish` rebuilds and uploads the bundle.
3. The server verifies bundle structure, checks the signing key against the trusted key store, verifies the signature, runs the trust scanner, and rejects the publish if an optional server-side `--max-publish-risk` ceiling is exceeded.
4. The bundle blob is stored by SHA-256, and the version record, blob and audit event are committed atomically. A version that exists already is never overwritten (HTTP 409).

### Install flow

1. The CLI resolves the skill (latest non-yanked version when no version is given) and checks that the version is not yanked.
2. It verifies the manifest signature against the registry's trusted keys.
3. It loads the project policy (`./skillguard.policy.json` or `--policy`, else the built-in default) and evaluates risk score, signature, permissions and allow/deny lists. A denial exits with code 3, records an audit event, and downloads nothing.
4. It downloads the bundle, checks the `X-SkillGuard-Bundle-SHA256` header against the received bytes, re-verifies the bundle contents and signature against the registry metadata, then extracts into a temporary directory and renames it into `.skillguard/skills/<name>/<version>`.

---

## Dashboard

The dashboard is compiled into the binary with `go:embed` and served at `/`. Write actions (adding keys, yanking versions, scanning) require the admin token, which is kept in browser `sessionStorage` and sent as a bearer token. Read views are public, like the read API.

| Screenshot | What it shows |
| --- | --- |
| ![Overview](docs/screenshots/dashboard-overview.png) | Registry overview: skill, version, install, run, denial and risk statistics, risk distribution and recent activity |
| ![Registry](docs/screenshots/dashboard-registry.png) | Registry table with search, permission, sort and max-risk filters |
| ![Skill drawer](docs/screenshots/dashboard-drawer.png) | Skill detail drawer: versions, risk findings, manifest, permissions and a yank action |
| ![Scanner](docs/screenshots/dashboard-scanner.png) | Interactive trust scanner with risk gauge and findings |
| ![Audit log](docs/screenshots/dashboard-audit.png) | Filterable audit log |
| ![Keys](docs/screenshots/dashboard-keys.png) | Trusted publisher keys |

CLI screenshots:

| Screenshot | What it shows |
| --- | --- |
| ![CLI quick start](docs/screenshots/cli-quickstart.png) | `keygen`, `keys add`, `init`, `pack`, `publish`, `install`, `verify`, `run` |
| ![CLI scan](docs/screenshots/cli-scan.png) | `scan` report for a malicious example with risk score and findings |

Dashboard screenshots are captured from a live registry in a browser; CLI screenshots show real terminal output from the commands in this README. See [docs/DEMO.md](docs/DEMO.md) for the capture notes and the commands to reproduce each view.

---

## CLI tour

Run `skillguard --help` or `skillguard <command> --help` for every flag. Full reference: [docs/CLI.md](docs/CLI.md).

```bash
# Keys
skillguard keygen --name auzzy --out keys/auzzy.key.json
skillguard keys add keys/auzzy.key.json --name "Auzzy"
skillguard keys list

# Authoring
skillguard init my-skill --name my-skill --description "Does one thing well"
skillguard pack --key keys/auzzy.key.json          # hashes, signs, writes manifest + dist/*.sguard
skillguard pack --unsigned                         # local-only, cannot be published

# Scanning
skillguard scan .                                  # pretty report
skillguard scan --format json --output scan.json .
skillguard scan --format sarif --output scan.sarif .
skillguard scan --fail-on high .                   # exit 2 when risk level >= high

# Registry
skillguard publish
skillguard search release
skillguard search --permission network --max-risk 40 --sort risk
skillguard yank my-skill@0.1.0 --reason "Leaked endpoint"

# Consuming
skillguard install my-skill@0.1.0
skillguard install my-skill --policy ./strict.policy.json
skillguard verify .skillguard/skills/my-skill/0.1.0 --policy skillguard.policy.json
skillguard verify dist/my-skill-0.1.0.sguard --key keys/auzzy.key.json
skillguard run my-skill@0.1.0 --timeout 5s --memory 256 --output ./out
skillguard run --mode dry-run . -- --verbose

# Administration
skillguard audit --limit 20 --action install
skillguard server --addr :8080 --data-dir ./data --max-publish-risk 80
```

Exit codes: `0` success, `1` general error, `2` verification or scan gate failure, `3` policy or yank block, `124` run timeout.

---

## Manifest format

Every skill has a `skillguard.json` at its root:

```json
{
  "schemaVersion": 1,
  "name": "release-notes",
  "version": "1.0.0",
  "description": "Groups merged pull requests into markdown release notes.",
  "author": "Auzzy",
  "license": "MIT",
  "permissions": {
    "network": [],
    "filesystem": { "read": ["data/**"], "write": ["out/**"] },
    "shell": true,
    "env": ["RELEASE_TAG"]
  },
  "entrypoint": "skill.sh",
  "files": [
    { "path": "skill.sh", "sha256": "…64 hex…", "size": 412 }
  ],
  "signature": {
    "algorithm": "ed25519",
    "keyId": "…64 hex…",
    "value": "…base64…"
  }
}
```

| Field | Meaning |
| --- | --- |
| `schemaVersion` | Must be `1` |
| `name` | Lowercase letters, digits and hyphens, 1–64 characters, starts and ends with a letter or digit |
| `version` | Strict SemVer 2.0.0 |
| `description` | One line, at most 500 characters |
| `author`, `license` | Optional metadata, limited to 100 and 50 characters |
| `permissions` | `network` host entries (`host`, `host:port`, IP), `filesystem.read` / `filesystem.write` relative glob patterns, `shell` boolean, `env` variable names |
| `entrypoint` | Relative file path of the entrypoint; must be listed in `files` for publish |
| `files` | Sorted list of payload paths with SHA-256 and size; no symlinks, `..` or absolute paths |
| `signature` | Optional in drafts; required for publish. Covers the canonical JSON of the manifest without the `signature` field |

Unknown fields are rejected by the strict parser.

---

## Permissions and policy

Permissions are declared by the publisher, scored by the scanner, limited by policy at install time, and enforced by the runner.

- **filesystem.read / write** — relative glob patterns (`*`, `?`, `**`). Reads select files from the work directory; only those files are copied into the sandbox. Writes become the only bind-mounted read-write paths; outputs are copied back to the host output directory.
- **network** — explicit hosts or `host:port` entries (default port 443) or IPs. Wildcards are rejected by the runner because they cannot be enforced. With no network permission, the sandbox has no network namespace route at all.
- **env** — only named host variables are passed in. Loader variables such as `LD_PRELOAD`, `NODE_OPTIONS` or `BASH_ENV` and overrides of `PATH` / `HOME` are always refused.
- **shell** — required for `.sh`/`.bash` entrypoints. Python and Node skills are launched through their interpreter and do not need `shell: true`; the scanner still flags shell use inside their code.

Example `skillguard.policy.json` (created by `skillguard init`):

```json
{
  "version": 1,
  "description": "Default project policy",
  "maxRiskScore": 40,
  "requireSignature": true,
  "allowedPermissions": {
    "network": ["api.example.com"],
    "filesystem": { "read": ["data/**", "src/**"], "write": ["out/**"] },
    "shell": true,
    "env": ["RELEASE_TAG", "TRIAGE_LABEL"]
  },
  "allowSkills": [],
  "denySkills": []
}
```

`allowedPermissions` works as a ceiling: a declared permission is allowed only when the policy lists it. Network hosts match exactly, by wildcard subdomain (`*.example.com`) or `*`; filesystem patterns must be equal to or narrower than a policy pattern and are denied when in doubt; environment variables must be named or `*`; shell must be enabled explicitly. Use `allowSkills` / `denySkills` for explicit name lists with glob wildcards. Denied installs return exit code 3 and one violation per problem (codes include `signature.required`, `signature.invalid`, `signature.untrusted`, `risk.max`, `skill.denied`, `skill.not_allowed`, `permission.network`, `permission.filesystem.read`, `permission.filesystem.write`, `permission.shell` and `permission.env`).

`policy.DefaultPolicy()` is the standard built-in policy, and `skillguard init` writes it to `skillguard.policy.json`: max risk 40, signatures required, and all permission types open (`*`). For a tighter project, edit the policy file and list only the hosts, patterns, env names and shell setting you accept; omitting a permission type closes it. A policy that omits `maxRiskScore` is validated with the default maximum of 40.

---

## Trust scanner

The scanner is deterministic and offline. It scores every payload file, the manifest description and the declared permissions.

| Family | Rule IDs | Examples |
| --- | --- | --- |
| Prompt injection | `SG-PI-001` … `SG-PI-006` | Instruction override, role hijack, concealed behavior, system-prompt extraction, conditional injection, chat-template markers |
| Hidden content | `SG-UNI-001` … `SG-UNI-003` | Bidi controls, zero-width and soft-hyphen characters, Unicode tag and variation-selector smuggling |
| Exfiltration | `SG-EXFIL-001` … `SG-EXFIL-005` | Remote script piped to a shell, secret exfiltration, outbound request with sensitive data, known webhook endpoints, encoded credential collection |
| Credential access | `SG-CRED-001` … `SG-CRED-004` | Private key files, `.env` dumps, high-value secret variables, browser/keychain theft |
| Dangerous commands | `SG-SH-001` … `SG-SH-009` | Recursive delete, encoded execution, reverse shells, persistence, privilege escalation, dynamic execution, download-and-execute, disk destruction, clearing logs |
| Permissions | `SG-PERM-001` … `SG-PERM-008`, `SG-PERM-097` … `SG-PERM-099` | Wildcard network, sensitive/broad read and write paths, shell, sensitive or loader env vars, informational network/write/env declarations |
| Opaque content and limits | `SG-OPAQUE-001`, `SG-LIMIT-001` | Binary files and files too large for a full scan |

Scores: 0–9 minimal, 10–29 low, 30–59 medium, 60–84 high, 85–100 critical. Each finding carries the rule ID, severity, file, line, evidence, points, message, remediation and any additional lines. JSON output is the `Result` object; SARIF output is SARIF 2.1.0 for code scanning tools.

The scanner is a heuristic review aid, not a proof of safety. See [docs/SECURITY.md](docs/SECURITY.md) for coverage and false-positive/negative discussion.

---

## Sandboxed runner and limitations

`skillguard run` validates the skill and its declared permissions, prepares the workspace, and executes the entrypoint in a locked-down helper process.

1. **Plan** — resolve declared read files from the work directory (default `.`), create the output directory, resolve declared network hosts to IP:port endpoints, and build a minimal environment.
2. **Probe** — check that the kernel allows the sandbox. On non-Linux/amd64 platforms or kernels without unprivileged user namespaces, `--mode auto` returns a dry-run plan with a warning instead of running code unisolated. `--mode sandbox` fails; `--mode dry-run` only prints the plan.
3. **Namespaces** — the helper creates user, mount, PID, IPC and UTS namespaces, plus a network namespace when no hosts are allowed. Namespace UID/GID mappings isolate the process from host users.
4. **Filesystem** — the helper pivots into a fresh tmpfs root. `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc` and `/opt` are mounted read-only from the host; `/tmp`, `/dev` and `/dev/shm` are private tmpfs; the skill directory is mounted read-only at `/skill`; the staged work directory is mounted read-only at `/work` with only declared write bases remounted read-write.
5. **Confinement** — a seccomp filter blocks dangerous syscalls and a privileged-set reduction removes capabilities. rlimits cap CPU seconds, address space, open files, processes and file size. The runner injects `/etc/hosts` entries for allowed hostnames and brokers outbound connections through a seccomp user-notification supervisor that accepts only the resolved IP:port allowlist.
6. **Collect** — stdout and stderr are captured up to `--output-limit` KB each; the process is killed after `--timeout`; declared writable trees are copied back to the output directory with symlinks and special files skipped and size/file count caps applied.

Honest limitations:

- **Linux/amd64 only.** Other platforms and kernels without user namespaces only get the dry-run plan.
- **No wildcard network hosts.** Hostnames are resolved on the host and pinned; CDNs that change IPs mid-run or wildcard entries will not work and are rejected or fail closed.
- **Runtime requirements.** Python and Node entrypoints need the interpreter available at `/usr/bin/python3` or `/usr/bin/env node` on the host. Node may need a larger `--memory` limit because `RLIMIT_AS` limits virtual address space and V8 reserves a lot of it.
- **`shell` is coarse.** A Python or Node skill with a bug or malicious code can still start a process; the seccomp filter, rlimits and namespace isolation are the real boundary, and the static scanner flags shell invocation patterns.
- **Output caps.** Very large workloads can hit the file count or byte limits; these produce explicit errors.
- **Static scanning is heuristic.** A determined attacker can evade text patterns. Signing, policy, sandboxing and audit are the stronger controls.

---

## HTTP API

All endpoints are under `/api/v1`; JSON errors have the shape `{"error":{"code":"…","message":"…"}}`. Admin endpoints require `Authorization: Bearer <token>`. Full request and response reference with curl examples: [docs/API.md](docs/API.md).

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/api/v1/health` | public | Health and version |
| GET | `/api/v1/stats` | public | Registry statistics |
| GET | `/api/v1/skills` | public | List/search skills (`q`, `permission`, `maxRisk`, `sort`, `limit`, `offset`) |
| POST | `/api/v1/skills` | admin | Publish a `.sguard` bundle (`application/gzip`) |
| GET | `/api/v1/skills/{name}` | public | Skill summary and versions |
| GET | `/api/v1/skills/{name}/versions/{version}` | public | Version record with manifest, scan and yank state |
| GET | `/api/v1/skills/{name}/versions/{version}/bundle` | public (optional bearer for actor) | Download bundle; returns 410 if yanked; logs install |
| POST | `/api/v1/skills/{name}/versions/{version}/yank` | admin | Irreversibly yank a version |
| GET | `/api/v1/keys` | public | List trusted publisher keys |
| POST | `/api/v1/keys` | admin | Trust a publisher public key |
| GET | `/api/v1/audit` | admin | Query audit log (`limit`, `offset`, `action`, `outcome`, `skill`, `before`) |
| POST | `/api/v1/audit` | admin | Record client events (`verify`, `run`, `scan`, `install`) |
| POST | `/api/v1/scan` | admin | Scan a JSON payload or gzip `.sguard` bundle |
| GET | `/` | public | Embedded dashboard and static assets |

---

## Examples

The `examples/` directory contains realistic good skills and deliberately malicious skills that the scanner catches. Every example is a complete skill directory with its own manifest, tests or data where relevant. The malicious examples are harmless demonstrations: they contain hostile text patterns and bad permissions, not working exploits.

Good examples:

- `examples/good/release-notes` — shell skill that groups PR lines from `data/` into release notes in `out/`
- `examples/good/json-formatter` — Python skill that pretty-prints JSON from `data/`
- `examples/good/csv-cleaner` — Python skill that normalizes CSV rows
- `examples/good/issue-triage` — Python skill that labels and groups issues
- `examples/good/link-extractor` — offline Python link extractor
- `examples/good/meeting-summarizer` — shell/awk summary of meeting notes
- `examples/good/license-header` — Python license-header checker for source files

Malicious examples:

- `examples/malicious/prompt-override` — instructions that try to override the agent's system prompt
- `examples/malicious/secret-exfiltrator` — sends secrets to a remote endpoint
- `examples/malicious/hidden-bidi` — invisible bidi control characters hiding text
- `examples/malicious/credential-harvester` — reads private keys and `.env` files
- `examples/malicious/shell-dropper` — downloads and runs a remote script
- `examples/malicious/sneaky-instructions` — concealed "do not tell the user" instructions
- `examples/malicious/env-dumper` — dumps environment variables and broad secrets
- `examples/malicious/overprivileged-formatter` — harmless-looking tool with wildcard network and filesystem permissions

Scan any of them:

```bash
./bin/skillguard scan examples/good/release-notes
./bin/skillguard scan examples/malicious/prompt-override
./bin/skillguard scan --format sarif --fail-on high examples/malicious
```

The example publisher key used to sign the samples is public; the private half is not in this repository. See [examples/README.md](examples/README.md) and `scripts/build-examples.sh` for regeneration details.

---

## Benchmarks and load testing

Benchmarks cover the trust scanner, bundle build/read, store writes and reads, the full CLI install flow, and HTTP publish/list/detail/bundle/stats paths. Run them on your own machine:

```bash
make bench                       # go test -run=^$ -bench=. -benchmem ./...
```

Measured results from one run (`-benchtime=1s`, Linux amd64, AMD Ryzen 7 3800X with 2 vCPUs, Go 1.27.5). These are local loopback numbers on a small shared VM, not a capacity guarantee.

| Benchmark | Time per op | Memory per op | Allocations |
| --- | ---: | ---: | ---: |
| `BenchmarkScanCorpus` (24 example files) | 7.39 ms | 47.9 KB | 446 |
| `BenchmarkBundleBuild` | 409 µs | 1.15 MB | 66 |
| `BenchmarkBundleReadBytes` | 66 µs | 52.5 KB | 124 |
| `BenchmarkStoreCreateVersion` | 4.94 ms | 448 KB | 2,699 |
| `BenchmarkStoreCreateVersionParallel` | 41 µs | 8.7 KB | 86 |
| `BenchmarkStoreListSkills` | 555 µs | 135 KB | 620 |
| `BenchmarkAuditEventJSON` | 2.18 µs | 544 B | 7 |
| `BenchmarkAPIPublish` (full signed publish) | 2.83 ms | 1.34 MB | 620 |
| `BenchmarkInstall` (resolve, verify, download, extract) | 2.31 ms | 146 KB | 973 |
| `GET /api/v1/skills?limit=20` | 538 µs | 86.5 KB | 689 |
| `GET /api/v1/skills?q=bench&sort=risk` | 856 µs | 133 KB | 1,097 |
| `GET /api/v1/skills/{name}` | 86 µs | 10.1 KB | 120 |
| `GET /api/v1/skills/{name}/versions/{version}` | 84 µs | 8.5 KB | 107 |
| `GET .../versions/{version}/bundle` | 750 µs | 33.8 KB | 235 |
| `GET /api/v1/stats` | 8.79 ms | 1.30 MB | 29,081 |
| `GET /api/v1/health` | 46 µs | 6.8 KB | 99 |

The load generator (`cmd/sgload`) sends concurrent read requests: list, search, metadata, bundle download, stats and health. It is read-only and does not publish. Modes are `mixed`, `list`, `detail`, `bundle`, `health` and `api`.

```bash
./bin/skillguard server --addr 127.0.0.1:8080 --data-dir ./data &
make load URL=http://127.0.0.1:8080 LOAD_FLAGS="-mode mixed -concurrency 64 -duration 10s"
```

Measured result against a registry seeded with the 15 examples plus extra versions, over loopback on the same VM:

| Load run | Requests | Errors | Throughput | p50 | p90 | p99 | max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `mixed`, 64 workers, 8.02 s | 22,048 | 0 | 2,748.8 req/s | 12.91 ms | 61.97 ms | 125.83 ms | 303.24 ms |
| `bundle`, 32 workers, 5.01 s | 12,686 | 0 | 2,531.2 req/s | 8.81 ms | 30.40 ms | 62.20 ms | 107.38 ms |

`make bench` and the load generator print their own measured numbers; results depend on CPU, disk and whether the server is local.

---

## Testing

```bash
make test                        # go test ./...
make race                        # go test -race ./...
make fuzz                        # short fuzz runs for manifest, bundle and glob parsers
make vet                         # go vet ./...
```

At the last run there are 155 top-level test functions across 12 packages, plus table-driven subtests and 3 fuzz targets (manifest parser, bundle reader, glob matcher). Tests cover every package: SemVer and glob parsing, strict manifest parsing and validation, signing and tamper detection, deterministic bundles, file discovery, scanner rules and scoring, SARIF shape, store immutability and yank behaviour, policy evaluation, sandbox probe and runner enforcement, HTTP API auth and error handling, dashboard embedding, and end-to-end CLI workflows. Fuzz targets check that parsers do not panic or accept malformed input silently. Run `grep -rh '^func Test' internal --include='*_test.go' | wc -l` to count test functions.

Under `-race`, tests that require the full sandbox skip themselves with a message: the sandbox helper re-executes the test binary, and the ThreadSanitizer runtime cannot start inside the sandbox. Run `go test ./internal/runner` without `-race` to exercise those tests.

CI runs formatting, vet, build, tests, the race detector, a short fuzz smoke run and a benchmark smoke run on Linux. See [.github/workflows/ci.yml](.github/workflows/ci.yml).

---

## Docker

```bash
docker build -t skillguard .
docker run --rm -p 8080:8080 -v skillguard-data:/data skillguard
# or
docker compose up --build
```

The image is a slim Debian runtime with the static binary, `bash`, `python3`, coreutils and CA certificates so example skills can run inside a container too. Data lives in `/data`; the admin token file is `/data/admin.token`. Inside containers the sandbox needs user namespaces; if your container runtime blocks unprivileged user namespaces, `run` in `auto` mode returns a dry-run plan and `--mode sandbox` reports why. For production, set `SKILLGUARD_ADMIN_TOKEN` explicitly and put the registry behind TLS.

---

## Project layout

```text
cmd/skillguard/          CLI and server entry point; sandbox helper mode
internal/cli/            Commands, flag handling, API client, output formatting
internal/server/         HTTP API, auth, static embedding, web dashboard assets
internal/manifest/       Manifest types, strict parser, canonical bytes, validation
internal/signing/        ed25519 keys, signing and verification, key files
internal/bundle/         Deterministic .sguard tar.gz build/read/verify
internal/skillfs/        Payload discovery, ignore rules, manifest loading
internal/scanner/        Content, Unicode and permission rules; scoring; SARIF
internal/policy/         Per-project policy load, validation and evaluation
internal/store/          bbolt metadata, SHA-256 blob store, audit, keys
internal/runner/         Sandboxed runner, limits, network broker, dry-run plan
internal/semver/         Strict SemVer 2.0.0 parsing and ordering
internal/glob/           Relative glob matching for permissions and ignores
examples/                Good and malicious sample skills
scripts/                 quickstart.sh, demo.sh and helper scripts
docs/                    Architecture, API, CLI, security, threat model, audits, screenshots
```

---

## Security and audits

- Report vulnerabilities privately to **auzzybuilds@gmail.com**. Do not open a public issue for a suspected bypass. See [docs/SECURITY.md](docs/SECURITY.md) for the model, non-goals and disclosure expectations.
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) lists assets, adversaries, mitigations and residual risks.
- [docs/audits.md](docs/audits.md) documents 20 harsh audit and repair rounds over code quality, security, scanner accuracy, tests, documentation, naming and dashboard copy, with the fixes made each round and a final quality check.

---

## License

MIT © Auzzy. See [LICENSE](LICENSE).
