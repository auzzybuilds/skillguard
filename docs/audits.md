# Audit and repair log

This page records 20 rounds of criticism, audit and repair on SkillGuard. Each
round names a real problem that was found in the code, docs, tests or
screenshots, and the change that fixed it. The final section lists the last
independent review and the quality checks run after all repairs.

The rounds are ordered by topic, not by calendar date. Every fix below is in
the published tree, and the checks in the last section were run on that tree.

| Round | Area | Finding | Repair |
| ---: | --- | --- | --- |
| 1 | CLI | Flags placed after a positional argument were rejected, and `--no-color` only worked in some positions. | `parseFlags` now accepts interspersed flags and arguments; global flags such as `--no-color` are stripped from any position before command parsing. |
| 2 | CLI | `scan --json` still printed colored text unless `--format json` was given, and `--json` together with a conflicting `--format` was ambiguous. | `--json` now selects JSON output; an explicit `--format` overrides it, and a conflict is reported instead of guessed. |
| 3 | Security | The CLI could read a local `admin.token` and attach it to requests sent to a non-local `--server` URL. | Tokens from disk are read only for localhost registries; remote registries need `--token` or `SKILLGUARD_TOKEN`. The rule is stated in `docs/CLI.md` and covered by tests. |
| 4 | Runner | Extra arguments after `--` were accepted but never passed to the skill command. | The runner appends the skill arguments to the inner command and a test checks that the skill sees them. |
| 5 | Runner | Dry-run mode created the output directory, so a plan-only run changed the caller's tree. | Dry-run returns the plan without creating output directories; a test asserts that no files appear. |
| 6 | Runner | Sandbox runs failed with a bind-mount error when the project lived under a shared mount such as `/workspace`. | The runner stages the declared payload into a private temporary run directory before mounting it, so the checkout location no longer matters. |
| 7 | Bundle | A gzip bundle with corruption after the trailer could be accepted because the reader stopped early, and an entrypoint missing from the file list was not rejected. | `bundle.ReadBytes` drains the gzip stream through a limited reader, checks the trailer and requires the entrypoint to be listed. Fuzz target `FuzzBundleRead` covers the reader. |
| 8 | Policy | The network permission parser accepted an empty host or an empty port for entries containing `:`. | `SplitNetworkEntry` rejects empty host, empty port and malformed entries before a policy is evaluated. |
| 9 | Policy | A denied install listed `skill.denied` plus the individual rule codes, which made one decision look like several separate problems. | Only `skill.denied` is reported for a policy denial; the reasons stay in the human-readable message. |
| 10 | Glob | The error for a pattern that climbs out of the root used confusing wording. | The error now names the `..` dot segment explicitly, and `FuzzGlobMatch` exercises matcher inputs. |
| 11 | Dashboard | Recent-activity descriptions overlapped the next row because the description span was rendered inline next to a block layout. | `.recent-desc` is a block element and the rows have clean spacing at 1024 px and wider. |
| 12 | Dashboard | The audit table overflowed the card at a 1024 px viewport, hiding the right-hand columns. | The table uses flexible layout with `min-width: 0`, compact padding and wrapping cells; the audit screenshot was retaken after the fix. |
| 13 | Dashboard | Skill card metadata (risk, version, permissions) wrapped into awkward stacks on narrower cards. | `.skill-meta` wraps as a group while each badge stays on one line; the registry screenshot was retaken. |
| 14 | CLI workflow | The first quick-start capture failed at `publish` with HTTP 409 because the script reused a skill name that was already published. | The capture now uses a fresh skill name (`changelog-digest`). The 409 is correct behaviour: published versions are immutable. The script also exports `RELEASE_TAG`, which the starter manifest does not declare, so the run honestly shows `unreleased` under permission enforcement. |
| 15 | Screenshots | The terminal screenshot clipped the first prompt line: long command lines wrapped, but the row count did not include the wrapped rows. | The renderer counts wrapped rows from the visible line width and sizes the terminal to fit; both CLI screenshots show the full transcript. |
| 16 | Benchmarks | `BenchmarkAPIPublish` failed with HTTP 409 after 64 iterations because it reused a fixed pool of bundle names. | The benchmark prepares fresh signed bundles in batches of 64 with new names, so immutable versions never collide and setup cost is amortised. |
| 17 | Tests | `go test -race ./...` failed in the two real sandbox tests: the sandbox helper re-executes the test binary, and the ThreadSanitizer runtime cannot allocate memory inside the sandbox. | `internal/runner` has `race` and `!race` build-tag files; tests that need the full sandbox skip under `-race` with an explicit message, and the README explains this. The tests still run and pass without `-race`. |
| 18 | Benchmarks | Server access logs flooded benchmark output and added noise to latency measurements. | `server.Config` has a `Quiet` option used by benchmarks and benchmark servers; production logging is unchanged. |
| 19 | Documentation | The README said the load generator exercises publish and audit workloads, but `cmd/sgload` is read-only. The benchmarks section had a placeholder, and the drawer caption promised verify and run actions that the drawer does not have. | The README now lists the real read-only load modes, gives measured benchmark and load-test tables from this tree, and describes the drawer as versions, risk findings, manifest, permissions and a yank action. |
| 20 | Repo hygiene | The CLI screenshots and this audit page were missing; the Makefile had a `screenshots` target for a script that did not exist; `scripts/benchmarks.sh` contained a fallback path to a directory on the build VM; `examples/README.md` said "on this machine". | Both CLI screenshots were added. The dead Makefile target was removed and the README and `docs/DEMO.md` explain how screenshots are captured. The script uses `GO` or `go` from `PATH` only. The examples README now says "when the host supports user namespaces". |

## Final independent review

A separate reviewer audited the tree without editing it. It re-ran the CLI
end to end on a fresh registry, checked scan JSON and SARIF, verified all 15
examples, checked authentication on write endpoints, ran the test and race
suites, and inspected the docs, CI workflow, Makefile and repository hygiene.
It scored the tree SPEC 7/10, DESIGN 7/10, CORRECTNESS 8/10, QUALITY 7/10 and
named these gaps:

1. **`docs/audits.md` was missing and the README linked to it.** Fixed by this
   page, which also removed the broken link.
2. **There was no install benchmark.** Added `BenchmarkInstall` in
   `internal/cli/bench_test.go`: it publishes a signed skill to a local test
   registry, then measures a full `install` (resolve latest, trust check,
   default policy, bundle download, digest and signature verification,
   extraction with `--force`). Measured result: 2.31 ms/op, 146 KB/op,
   973 allocs/op. It is listed in the README table, in
   `scripts/benchmarks.sh` and in the CI benchmark smoke job.
3. **The README drawer caption was wrong.** Fixed (round 19 above).
4. **`examples/README.md` had VM-specific wording.** Fixed (round 20 above).
5. **The dashboard write paths (scanner POST, key add, yank, token modal) were
   not clicked through in the reviewer's browser pass.** They are covered by
   server tests and were exercised while producing the dashboard screenshots;
   no separate browser automation script is shipped.

The reviewer also noted design trade-offs that were left as they are:

- Scanner metadata for permission, Unicode, opaque-content and size-limit rules
  lives partly in `internal/scanner/scanner.go` and partly in `rules.go`.
  Moving all rules into one table would be cleaner, but the current split is
  covered by tests and documented in `docs/SCANNER.md`.
- `internal/server/web/app.js`, `internal/cli/commands_core.go`,
  `internal/cli/commands_run.go` and `internal/server/server.go` are large
  single files. They are readable and tested; splitting them is future work,
  not a correctness issue.
- `internal/server/bench_test.go` and `internal/cli/bench_test.go` set up
  their own keys and bundles instead of sharing a helper with the tests.

## Final quality check

Run on the published tree (Linux amd64, 2 vCPUs, Go 1.27.5):

| Check | Result |
| --- | --- |
| `gofmt -l .` | no output |
| `go vet ./...` | clean |
| `go test ./... -count=1` | 12 packages ok; 155 top-level test functions pass |
| `go test -race ./... -count=1` | 12 packages ok; sandbox-only tests skip with a message (round 17) |
| Fuzz smoke (5 s each) | `FuzzManifestParse`, `FuzzBundleRead`, `FuzzGlobMatch` pass, no crashers |
| Benchmarks (`-benchtime=1s`) | all pass; numbers in README |
| Load test (`sgload`) | `mixed` 64 workers: 22,048 requests, 0 errors, 2,748.8 req/s; `bundle` 32 workers: 12,686 requests, 0 errors, 2,531.2 req/s |
| `scripts/demo.sh` | exits 0; audit log contains the expected events |
| `scripts/quickstart.sh` | exits 0; registry, publish, install, verify and run succeed |
| Examples | 15/15 verify PASS against `examples/trust/auzzy.pub.json` |
| Screenshots | 6 dashboard views and 2 CLI captures in `docs/screenshots/` |
| Relative Markdown links | all exist |
| Repository hygiene | no private keys, tokens, VM paths or placeholder markers in tracked text files |
| GitHub Actions CI | run on `main`; see the Actions tab and the README badge |

Not verified here: `docker build` (no Docker daemon on the build machine), and
the full sandbox on hosts without unprivileged user namespaces (the runner
falls back to a dry-run plan there by design).
