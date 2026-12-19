# CLI reference

```text
skillguard [global flags] <command> [flags] [arguments]
```

Flags may be written before or after positional arguments (`skillguard install my-skill --force` and `skillguard install --force my-skill` both work). Arguments after `--` are passed to the skill in `run`. Global flags are also accepted by every command.

## Global flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--server URL` | `http://127.0.0.1:8080` | Registry URL |
| `--token TOKEN` | none | Admin bearer token |
| `--data-dir DIR` | `./data` | Local data directory (server data, local token lookup) |
| `--json` | off | Print machine-readable JSON where supported |
| `--no-color` | off | Disable ANSI colors (also `NO_COLOR=1`) |
| `--version`, `-V` | | Print version and platform |
| `--help`, `-h` | | Print help; `skillguard help <command>` also works |

## Environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `SKILLGUARD_URL` | CLI client | Registry URL when `--server` is not given |
| `SKILLGUARD_TOKEN` | CLI client | Admin bearer token when `--token` is not given |
| `SKILLGUARD_DATA_DIR` | CLI, server | Data directory when `--data-dir` is not given |
| `SKILLGUARD_ADDR` | `server` | Listen address default when `--addr` is not given |
| `SKILLGUARD_ADMIN_TOKEN` | `server` | Admin token value; when set, no token file is generated |
| `SKILLGUARD_TOKENS` | `server` | Extra `actor:token` pairs separated by commas (tokens ≥ 16 characters) |
| `NO_COLOR` | CLI | Any non-empty value disables colors when stdout is a terminal |

Server resolution order: `--server`, `SKILLGUARD_URL`, `.skillguard/config.json` (`{"server":"https://…"}` in the current project directory), then `http://127.0.0.1:8080`.

Token resolution order: `--token`, `SKILLGUARD_TOKEN`, then for a localhost registry only, `<data-dir>/admin.token` (also `<repo>/data/admin.token` when the binary is in `<repo>/bin`). Tokens are never read from disk or attached automatically for a non-local registry.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (including `run` dry-run, and `scan` without a triggered gate) |
| `1` | General error: bad flags, invalid manifest, network failure, missing skill, server error |
| `2` | Verification failed, or `scan --fail-on` threshold reached |
| `3` | Blocked by policy, untrusted/invalid signature at install, or version yanked |
| `124` | `run` hit its wall-clock timeout |
| other | `run` uses the skill's own exit code when it is between 1 and 125 (otherwise 1) |

## `init`

Create a draft `skillguard.json`, `.skillguardignore` and `skillguard.policy.json` (default policy) in a directory.

```bash
skillguard init [flags] [directory]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--name` | directory name | Skill name (lowercase letters, digits, hyphens) |
| `--description` | placeholder | One-line description (≤ 500 characters) |
| `--entrypoint` | `skill.sh` | Entrypoint path |
| `--license` | `MIT` | License identifier |
| `--force` | off | Overwrite existing manifest and starter files |

`permissions.shell` is set to `true` automatically when the entrypoint ends in `.sh` or `.bash`. Read permission defaults to `data/**`, write to `out/**`. Existing manifest is not overwritten without `--force`; an existing policy file is kept unless `--force` is given.

## `keygen`

```bash
skillguard keygen [flags] [publisher]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--name` | first positional argument | Publisher name (1–64 characters: letters, digits, spaces, dots, underscores, hyphens) |
| `--out` | `keys/<slug>.key.json` | Private key file; written with mode 0600 |
| `--force` | off | Overwrite an existing key file |

The file contains the ed25519 private key, public key, key ID (`SHA-256(public key)`), publisher name and creation time. Never commit it (`*.key.json` is gitignored).

## `keys`

```bash
skillguard keys add [flags] <key-file>
skillguard keys list
skillguard trust <key-file> [--name NAME]      # alias for keys add
```

`keys add` reads a private or public key file and sends only the public half to the registry.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--name` | publisher in key file, else file name | Label stored with the trusted key |

Requires an admin token. Adding the same public key twice returns an error (HTTP 409). `keys list` prints name, key ID, algorithm, added date and actor; with `--json` it prints `{"items":[…]}`.

## `pack`

```bash
skillguard pack [flags] [directory]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--key FILE` | none | Private key used to sign the manifest |
| `--unsigned` | off | Build without a signature (local testing only; publish rejects it) |
| `--out DIR` | `dist` | Directory for `<name>-<version>.sguard` (relative to the skill directory) |

Exactly one of `--key` or `--unsigned` is required. `pack`:

1. Loads and validates `skillguard.json`.
2. Discovers payload files (ignores `.git/**`, `.skillguard/**`, `dist/**`, `node_modules/**`, `*.key.json`, metadata files and `.skillguardignore` patterns). Symlinks and irregular files are rejected.
3. Hashes every payload file, writes `files` into the manifest and checks that the entrypoint is included.
4. Signs the canonical manifest (unless `--unsigned`) and writes it back, pretty-printed. Signing replaces any previous signature.
5. Builds the deterministic bundle and writes it to the output directory.
6. Runs the scanner locally and prints file count, size, digest, signature status, risk level/score and bundle path.

With `--json`: `{name, version, files, size, digest, signed, keyId, riskScore, riskLevel, bundle}`.

## `publish`

```bash
skillguard publish [flags] [directory]
```

No command-specific flags. Requires an admin token. The CLI verifies that local files still match the signed manifest, rebuilds the bundle, and uploads it. On success it prints risk, bundle SHA-256/size, signature, publisher and the top findings, and suggests the install command. `--json` prints the stored `VersionRecord`.

Common failures: unsigned manifest, files changed since `pack` (exit 1 with advice to re-pack), untrusted key (HTTP 403), version already exists (HTTP 409), risk above server publish limit (HTTP 422), missing admin token (exit 1).

## `install`

```bash
skillguard install [flags] <name>[@<version>]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--dir DIR` | `.skillguard/skills` | Installation directory; skills go to `<dir>/<name>/<version>` |
| `--policy FILE` | `./skillguard.policy.json`, else built-in default | Policy to evaluate |
| `--force` | off | Replace an existing installation of the same version |

Without a version, the latest non-yanked version is chosen. The order of checks is: version exists → not yanked → trusted signature → policy → bundle download and verification → extraction. A blocked install exits `3`, prints every violation (`DENY  <code>  <message>`) and downloads nothing. `--json` prints `{name, version, path, allowed, blocked, riskScore, riskLevel, policy, violations, files}`.

## `verify`

```bash
skillguard verify [flags] [path]
```

`path` defaults to `.` and may be a skill directory or a `.sguard` bundle.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--key FILE` | trusted keys from the registry | Public or private key file used to verify the signature |
| `--policy FILE` | none | Also evaluate this policy (adds a `Policy` check and risk score) |

Checks: manifest structure, payload files against manifest SHA-256 digests, signature, and optional policy. With a bundle, the checks are bundle structure, manifest structure, payload files and signature. Text output prints `[  OK  ]` or `[ FAIL ]` per check and a final PASS/FAIL. Exit `2` on any failed check. `--json` prints `{subject, name, version, passed, checks:[{name,passed,detail}], riskScore, riskLevel}`. Verification events are sent to the registry audit log when the token is available (best effort).

## `scan`

```bash
skillguard scan [flags] [path]
```

`path` defaults to `.` and may be a skill directory, a `.sguard` bundle or a single text file.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--format` | `pretty` | `pretty`, `json` or `sarif` |
| `--output FILE` | stdout | Write the rendered report to a file |
| `--fail-on` | none | `minimal`, `low`, `medium`, `high`, `critical`, or `score:N` (0–100); exit `2` when reached |

Directories with a valid manifest are scanned with manifest description and permissions (files excluded by ignore rules are skipped). Directories without a manifest are scanned as plain files. Bundles are parsed with the hardened bundle reader. Single files larger than 16 MiB are rejected.

Pretty output shows target, risk badge, score bar, summary, permissions, findings (severity, rule ID, title, points, file:line, message, evidence, fix) and totals (files, bytes, duration, rules evaluated, scanner version). JSON is the scanner `Result`; SARIF is SARIF 2.1.0 with rules, results, locations and partial fingerprints. When `--output` is used, the report bytes go to the file instead of stdout and a single confirmation line is printed, unless `--json` is set (then nothing is printed to stdout).

## `run`

```bash
skillguard run [flags] [skill] [-- skill-args...]
```

`skill` may be a directory, an installed skill name (latest installed version), or `name@version`. Default is `.`. Arguments after `--`, and any positional arguments after the skill, are passed to the skill.

| Flag | Default | Range | Meaning |
| --- | --- | --- | --- |
| `--mode` | `auto` | `auto`, `sandbox`, `dry-run` | `auto` falls back to dry-run when the sandbox is unavailable; `sandbox` fails instead; `dry-run` never executes code |
| `--output` | `.skillguard/output` | | Host directory receiving declared writable paths |
| `--work` | `.` | | Work directory whose files matching `filesystem.read` are staged into the sandbox |
| `--timeout` | `10s` | 100ms–10m | Wall-clock limit |
| `--memory` | `256` | 16–8192 MB | Address-space limit (`RLIMIT_AS`) |
| `--cpus` | `5` | 1–600 s | CPU time limit |
| `--output-limit` | `256` | 4–10240 KB | Captured bytes per stream (stdout and stderr separately) |
| `--processes` | `64` | 1–4096 | Process limit (`RLIMIT_NPROC`) |

`--json` prints the full runner `Result` (`name`, `version`, `entrypoint`, `mode`, `dryRun`, `sandboxed`, `exitCode`, `stdout`, `stderr`, `truncated`, `timedOut`, `durationMs`, `outputFiles`, `networkAllowed`, `warnings`, `plan`). For dry-run, `plan` describes the command, skill/work/output directories, staged read files, write paths, resolved network hosts, environment names and limits.

Behaviour worth knowing:

- Shell entrypoints (`.sh`, `.bash`, or shebang) require `permissions.shell: true`. Python (`.py`) and JavaScript (`.js`, `.mjs`, `.cjs`) entrypoints run via `/usr/bin/python3` or `/usr/bin/env node`. Other extensions are rejected.
- Each `run` records a best-effort `run` audit event when an admin token is available.
- On non-Linux/amd64 hosts or kernels without unprivileged user namespaces, `auto` prints a dry-run plan with a warning. `sandbox` exits 1 with the reason.
- Outputs are copied from the sandbox's writable bases to the output directory; symlinks and special files are skipped with a warning.

## `search`

```bash
skillguard search [flags] [query...]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--permission` | none | `any`, `network`, `filesystem`, `shell`, `env` |
| `--max-risk` | `-1` (off) | 0–100; filter on latest version risk |
| `--sort` | `name` | `name`, `updated`, `risk`, `versions` |
| `--limit` | `50` | 1–200 |

Prints a table: name, latest version, risk badge, permission summary (`net:N fs:NR/NW shell env:N`), truncated description, updated date. `--json` prints the API list response.

## `yank`

```bash
skillguard yank [flags] <name>@<version>
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--reason` | required | 3–500 characters |

Requires an admin token. Irreversible. The version stays reserved; installs and bundle downloads are refused.

## `audit`

```bash
skillguard audit [flags]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--limit` | `50` | 1–500 |
| `--action` | none | `publish`, `install`, `verify`, `run`, `scan`, `yank`, `key.add` |
| `--outcome` | none | `ok`, `denied`, `error` |
| `--skill` | none | Skill name |
| `--before` | none | Only events with ID lower than N |

Requires an admin token. Prints newest-first events with ID, local time, actor, action, skill@version, outcome (`allowed` for `ok`, `denied`, `error`) and truncated detail. `--json` prints `{items, count}`.

## `server`

```bash
skillguard server [flags]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--addr` | `:8080` or `SKILLGUARD_ADDR` | Listen address |
| `--max-publish-risk` | `0` (off) | Reject publishes whose risk score exceeds this value (1–100) |

Uses `--data-dir` (or `SKILLGUARD_DATA_DIR`; default `./data`) for `skillguard.db`, `blobs/` and `admin.token`. Prints URL, dashboard URL, data directory, admin token file path (or that the token came from `SKILLGUARD_ADMIN_TOKEN`), and any publish risk cap. Handles `SIGINT`/`SIGTERM` with a graceful 10-second shutdown. HTTP timeouts: 10s header read, 2m read/write/idle, 1 MiB max headers.

## `version`

```bash
skillguard version
```

Prints `skillguard <version> (go<version>, os/arch)`. Set at build time with `-ldflags "-X main.version=…"`. `--json` prints version, Go version, OS and architecture.
