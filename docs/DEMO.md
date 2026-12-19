# Demo and screenshots

## `scripts/demo.sh`

The demo starts an isolated registry with a temporary data directory on a free port, runs a complete author → publish → install → verify → run flow, then shows the security controls blocking bad cases. It needs `bash`, `curl`, Go 1.26+ (or an existing `bin/skillguard`) and Linux for the real sandbox. Nothing is written into the repository.

```bash
./scripts/demo.sh
# or use another port
SKILLGUARD_DEMO_PORT=18081 ./scripts/demo.sh
# keep the temp directory and stop before cleanup for inspection
SKILLGUARD_KEEP=1 ./scripts/demo.sh
```

What it does:

1. **Build** — builds `bin/skillguard` with the version from `VERSION` (default `0.1.0`) when missing, or always when `SKILLGUARD_REBUILD=1`.
2. **Start server** — starts `skillguard server --addr 127.0.0.1:<port> --data-dir <tmp>/data` in the background, waits for `/api/v1/health`, and stops it on exit (via an `EXIT` trap). Server logs go to `<tmp>/server.log`.
3. **Publisher setup** — `keygen` writes an ed25519 key under the temp directory (never in the repository); `keys add` trusts only the public half on the demo registry.
4. **Authoring** — `init` creates the project, the script writes `skill.sh` and `data/input.txt`, and `pack --key` hashes, signs and signs-off the bundle.
5. **Scan, publish, search** — prints the scanner report and risk, publishes the signed version, and lists it with `search`.
6. **Install, verify, run** — installs into the project `.skillguard/skills`, runs `verify --policy skillguard.policy.json`, runs the skill in the Linux sandbox (or prints a dry-run plan if the sandbox is unavailable) and shows the produced output file.
7. **Blocked install** — creates a second, harmless-looking skill that declares wildcard network, broad filesystem and secret environment permissions. It is signed and published, then `install` is attempted and must exit `3` with policy violations before any download. The script checks the exit code.
8. **Tampered install** — appends a line to an installed payload file and runs `verify`; it must exit `2`. The script checks the exit code.
9. **Yank** — yanks a demo version and confirms that installing it is refused with exit `3` (the script creates and publishes a throwaway version for this).
10. **Audit** — prints the audit table, which includes key add, publish, install (including the denied one), verify, run and yank events. (Client-side `scan` and `verify` run locally; only `verify` and `run` events are sent to the registry audit log, and local `scan` is not.)
11. **Summary** — prints the data directory used and exits 0 if every check passed. On failure, a non-zero status and a pointer to the log are printed.

Expected output is a sequence of clear section headers (`== Publisher key ==`, `== Pack and publish ==`, `== Blocked install ==`, and so on) with each CLI result underneath, followed by `Blocked install returned exit 3 as expected`, `Tampered install returned exit 2 as expected`, `Yank blocked install returned exit 3 as expected`, and `Demo finished successfully`. Exact timings, risk scores and IDs differ per run.

## `scripts/quickstart.sh`

The shortest path for a first look:

```bash
./scripts/quickstart.sh
```

It builds the binary, starts the registry on `http://127.0.0.1:8080` with data in `./data` if a healthy registry is not already running there, creates a throwaway signed demo skill in a temp project, trusts its key, packs, publishes, installs, verifies, runs it, and prints the dashboard URL, the server PID (when it started one) and a stop command. If a registry is already running on the port, the script reuses it and only needs the matching admin token (`./data/admin.token` or `SKILLGUARD_TOKEN`). Set `SKILLGUARD_QUICKSTART_STOP=1` to stop a server that the script started when it finishes.

## Screenshots

Screenshots are stored in `docs/screenshots/`:

| File | View |
| --- | --- |
| `dashboard-overview.png` | Dashboard overview: stats, risk distribution and recent activity |
| `dashboard-registry.png` | Registry table with filters |
| `dashboard-drawer.png` | Skill detail drawer with versions, scan findings, permissions and actions |
| `dashboard-scanner.png` | Scanner view |
| `dashboard-audit.png` | Audit log view |
| `dashboard-keys.png` | Trusted keys view |
| `cli-quickstart.png` | Terminal capture of the quick-start flow |
| `cli-scan.png` | Terminal capture of scanning a malicious example |

The dashboard screenshots are captured from a live registry in a browser at a 1024 px wide viewport; the CLI screenshots render real terminal output (captured with `script` from the commands in the README) in an xterm.js page. To reproduce them, start a registry populated with the examples, open the dashboard and capture each view with your browser or a Playwright script. The README references these files directly; keep the same names when you recapture them.

## Demo talking points

- **The gap**: agent skills are plain folders; a skill can carry hidden instructions, ask for broad permissions and execute shell code with no signing, policy or isolation.
- **One binary, four jobs**: registry, verifier, trust scanner and sandboxed runner. `go build` gives a CLI plus an HTTP API plus the embedded dashboard.
- **Signing is explicit**: show `keygen`, `keys add`, `pack`, and the tampered-file `verify` failure. Untrusted keys cannot publish and unsigned manifests cannot be installed.
- **The scanner is explainable**: every risk point maps to a rule ID, file, line, evidence and remediation; JSON and SARIF make it CI-friendly.
- **Policy blocks before bytes**: the blocked install exits 3 with violation codes and never downloads the bundle; the audit log records the denial.
- **The sandbox is real**: show the run output, the staged files and the permission plan; mention dry-run fallback on unsupported hosts instead of running unisolated.
- **Operational honesty**: show the limitations (Linux/amd64, hostname pinning, heuristic scanner) and the audit log. Production-grade means knowing where the boundaries are.
