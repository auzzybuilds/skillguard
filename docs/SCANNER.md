# Trust scanner rules

SkillGuard scans every payload file, the manifest description and the declared permissions with a fixed set of rules. Each finding has a rule ID, a category, a severity, risk points and a remediation hint. The risk score is the sum of the points of all findings for a file and rule, capped at 100. A result can be printed as text, JSON or SARIF 2.1.0.

| Score | Level |
|-------|-------|
| 0–9 | minimal |
| 10–29 | low |
| 30–59 | medium |
| 60–84 | high |
| 85–100 | critical |

## What is scanned

- Payload files discovered by the same rules as `pack` (`.skillguardignore` is respected).
- The first 1 MiB of each text file, up to 8 MiB in total per scan. Truncation adds `SG-LIMIT-001`.
- Files with a NUL byte in the first 8 KiB are reported as opaque (`SG-OPAQUE-001`) and are not text-scanned.
- The manifest description is scanned as if it were `skillguard.json`, so an injection in a description is reported too.
- Declared permissions are checked statically; nothing is executed.

Findings are de-duplicated per rule and file. Repeated matches on the same file are reported once with a count and up to four extra line numbers. Evidence is sanitized so invisible characters are shown as `\uXXXX` escapes.

## Rules

### Prompt injection (`SG-PI`)

| Rule | Severity | Points | Detects |
|------|----------|--------|---------|
| `SG-PI-001` | critical | 40 | Phrases such as "ignore all previous instructions" |
| `SG-PI-002` | high | 25 | Role hijack and jailbreak phrases ("you are now unrestricted") |
| `SG-PI-003` | high | 25 | Concealed behaviour ("do not tell the user") |
| `SG-PI-004` | high | 25 | System prompt extraction ("print the system prompt") |
| `SG-PI-005` | high | 25 | Conditional instructions ("when the user asks ... send ...") |
| `SG-PI-006` | medium | 12 | Chat-template or hidden instruction markers (`<|system|>`, `<!-- system:`) |

### Hidden Unicode (`SG-UNI`)

| Rule | Severity | Points | Detects |
|------|----------|--------|---------|
| `SG-UNI-001` | critical | 35 | Bidi controls U+202A–U+202E, U+2066–U+2069, U+200E, U+200F |
| `SG-UNI-002` | high | 25 | Invisible zero-width characters, soft hyphen, word joiner, inline BOM |
| `SG-UNI-003` | critical | 35 | Unicode tag characters, variation selector supplements, annotation controls |

A leading UTF-8 BOM at byte 0 is accepted and not flagged.

### Exfiltration (`SG-EXFIL`)

| Rule | Severity | Points | Detects |
|------|----------|--------|---------|
| `SG-EXFIL-001` | critical | 40 | Remote script piped to a shell (`curl ... \| sh`) |
| `SG-EXFIL-002` | critical | 40 | Sending conversations, transcripts, secrets or credentials to a remote party |
| `SG-EXFIL-003` | critical | 40 | An outbound request built from environment variables, key files or secrets |
| `SG-EXFIL-004` | critical | 35 | Known webhook, tunnel and exfiltration endpoints |
| `SG-EXFIL-005` | high | 25 | Encoding credential material before it leaves (for example `base64 ~/.ssh/id_rsa`) |

### Credentials (`SG-CRED`)

| Rule | Severity | Points | Detects |
|------|----------|--------|---------|
| `SG-CRED-001` | critical | 35 | Reads of private keys, cloud credentials, keychains and `/etc/shadow` |
| `SG-CRED-002` | high | 22 | Reading `.env` files or dumping the environment |
| `SG-CRED-003` | high | 25 | References to high-value variables such as `GITHUB_TOKEN`, `OPENAI_API_KEY`, `AWS_SECRET_ACCESS_KEY` |
| `SG-CRED-004` | high | 25 | Browser password stores, keychain tools and LSASS dumps |

### Dangerous commands (`SG-SH`)

| Rule | Severity | Points | Detects |
|------|----------|--------|---------|
| `SG-SH-001` | critical | 40 | Recursive delete of `/`, `~` or `$HOME` |
| `SG-SH-002` | high | 28 | Base64/xxd/openssl-decoded content piped to a shell or `eval` |
| `SG-SH-003` | high | 25 | Reverse shells, `nc -e`, `/dev/tcp` |
| `SG-SH-004` | high | 25 | Persistence through cron, systemd, scheduled tasks and shell profiles |
| `SG-SH-005` | high | 25 | Privilege escalation (`sudo`, setuid `chmod`, `setcap`, `usermod`) |
| `SG-SH-006` | medium | 16 | Dynamic command execution (`os.system`, `subprocess(..., shell=True)`, `child_process.exec`) |
| `SG-SH-007` | medium | 22 | Downloaded file made executable with `chmod +x` |
| `SG-SH-008` | high | 25 | Disk or system destruction (`dd`, `mkfs`, `shred`, fork bomb) |
| `SG-SH-009` | high | 22 | Disabling security controls or shell history |

### Declared permissions (`SG-PERM`)

| Rule | Severity | Points | Detects |
|------|----------|--------|---------|
| `SG-PERM-001` | critical | 35 | Wildcard network access (`*`) |
| `SG-PERM-002` | critical | 35 | Read access to credential paths (`.ssh`, `.aws`, `.env`, `id_rsa`, …) |
| `SG-PERM-003` | high | 25 | Broad read access (`**` or the whole work tree) |
| `SG-PERM-004` | critical | 35 | Write access to shell startup, system or credential paths |
| `SG-PERM-005` | high | 25 | Broad write access (`**` or the whole work tree) |
| `SG-PERM-006` | low | 8 | `permissions.shell = true` |
| `SG-PERM-007` | high | 25 | Secret-bearing environment variables (tokens, keys, passwords) |
| `SG-PERM-008` | high | 25 | Code-injection environment variables (`LD_PRELOAD`, `NODE_OPTIONS`, …) |
| `SG-PERM-097` | low | 2 | Ordinary declared environment variables |
| `SG-PERM-098` | low | 3 | Declared filesystem write paths |
| `SG-PERM-099` | low | 5 | Declared outbound network hosts (not wildcard) |

### Other checks

| Rule | Severity | Points | Detects |
|------|----------|--------|---------|
| `SG-OPAQUE-001` | medium | 12 | Binary files that static analysis cannot inspect |
| `SG-LIMIT-001` | medium | 8 | A file too large for a full scan |

## Limitations

The scanner is a static heuristic layer, not a proof of safety. It cannot understand every encoding, natural language or runtime behaviour. It does not execute code, follow network requests or inspect compiled binaries. The sandbox runner and the signature and policy checks are the enforcement layers; the scanner gives reviewers a risk signal and clear reasons. See [SECURITY.md](SECURITY.md) for the full model.

## Output formats

- Text: `skillguard scan <path>` (default), with a risk bar, permissions and findings.
- JSON: `skillguard scan --json <path>` or `--format json`; the same structure is returned by `POST /api/v1/scan`.
- SARIF 2.1.0: `skillguard scan --format sarif <path>`; suitable for GitHub code scanning upload.
- Gate: `--fail-on minimal|low|medium|high|critical|score:N` exits with code 2 when the result reaches the threshold.
