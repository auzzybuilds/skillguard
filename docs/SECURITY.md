# Security model

SkillGuard reduces the risk of installing and running third-party agent skills. It is a defence-in-depth tool, not a formal verification system. This page describes what each layer guarantees, what it does not guarantee, and how to report problems.

Report vulnerabilities privately to **auzzybuilds@gmail.com**. Include reproduction steps and the affected version or commit. Please do not open a public issue for a suspected sandbox escape, signature bypass or policy bypass.

## Trust model

- **Publishers** hold ed25519 private keys outside the repository. The public key is trusted on a registry by an admin (or a client verifies against a key supplied with `--key`). There is no implicit trust on first use: a key that is not in the trust store is rejected on publish and install.
- **Admins** hold bearer tokens. Tokens grant publish, key-add, yank, audit-read and server-side scan rights. There are no read-only accounts; anyone who can read the registry can read skill metadata, bundles and trusted public keys by design.
- **Skill consumers** decide policy locally. The policy check happens on the client with the manifest from the registry and the risk score computed by the registry, and the signature is verified against the registry's trusted keys before policy evaluation. The client then verifies the downloaded bundle independently.
- **Registry operators** can withhold or delete data (availability), and can refuse publishes or return different metadata. They cannot forge a publisher signature. A malicious registry could serve a different *trusted* key list; clients that need to resist this should verify with `--key <local public key file>` instead of registry keys.
- **Skills** are untrusted code and text. They are scanned statically, constrained by policy, and expected to run only inside the sandbox.

## Signing and verification

- Keys: ed25519. Key ID is the hex SHA-256 of the 32-byte public key.
- Signed bytes: canonical JSON of the manifest with `signature` omitted. Field order is the Go struct order; there is no insignificant whitespace. Signing and verification both derive canonical bytes from the parsed manifest, so structural changes invalidate the signature.
- Covered fields: name, version, description, author, license, permissions, entrypoint and the full file list (path, SHA-256, size). The `signature` field itself is excluded.
- Verification checks: signature with the trusted key; bundle structure; manifest digests of payload files; in the install client, that the downloaded bundle's manifest digest and signature equal the registry's version record.
- Private keys are generated with 32 random bytes from `crypto/rand`, written with mode 0600 using atomic rename, and never sent over the API. Only the public half is sent by `keys add`.
- Published versions are immutable. Yanking is irreversible and refuses downloads with HTTP 410.
- Bundle digests: the server stores bundles under `blobs/sha256/<ab>/<hex>`, and serves `X-SkillGuard-Bundle-SHA256`. The install CLI compares the header with the received bytes and also re-parses and verifies the bundle, so a corrupted download or mismatched blob is rejected.

Not covered by signatures: the registry's own metadata around the manifest (publish time, actor, scan result stored in the registry record). A client that needs an independent risk score can run `skillguard scan` locally on the downloaded skill; the scanner is deterministic and offline.

## Scanner coverage

The scanner (`internal/scanner`) evaluates 30+ rules across these families:

- **Prompt injection (`SG-PI-001`–`006`)**: instruction override, role hijack/jailbreak phrases, concealed behavior, system-prompt extraction, conditional injection, chat-template markers.
- **Hidden Unicode (`SG-UNI-001`–`003`)**: bidi controls and directional marks, invisible zero-width/soft-hyphen characters, Unicode tag and variation-selector/annotation smuggling.
- **Exfiltration (`SG-EXFIL-001`–`005`)**: remote script piped to a shell, secret/conversation exfiltration, outbound requests carrying sensitive data, known webhook endpoints, encoded credential collection.
- **Credential access (`SG-CRED-001`–`004`)**: credential files and private keys, `.env` and environment dumps, high-value secret environment variable names, browser/keychain theft.
- **Dangerous commands (`SG-SH-001`–`009`)**: destructive recursive delete, obfuscated/encoded execution, reverse shells, persistence, privilege escalation, dynamic execution, download-and-execute, disk/system destruction, disabling security controls or clearing history.
- **Permissions (`SG-PERM-001`–`008`, `SG-PERM-097`–`099`)**: unrestricted network, sensitive or broad read/write paths, shell access, sensitive or loader environment variables, and low-weight informational findings for scoped network, write and env declarations.
- **Opaque content and limits (`SG-OPAQUE-001`, `SG-LIMIT-001`)**: binary files and files truncated by scan limits.

Findings are de-duplicated per rule and file within a scan. Risk points are summed and clamped to 100: minimal 0–9, low 10–29, medium 30–59, high 60–84, critical 85–100.

Limits and expectations:

- Rules are regular-expression and heuristic checks over text. Obfuscation, non-English text, base64 blobs without obvious decoding, image or binary payloads, and novel wording can evade them. Binary files are flagged as opaque rather than inspected.
- Legitimate skills that mention shell commands, credentials or "ignore previous instructions" in documentation can trigger findings. Treat findings as review prompts, not verdicts; adjust the policy ceiling with care.
- Scanning is capped at 1 MiB per file and 8 MiB total per scan; truncation adds `SG-LIMIT-001` and sets `truncated: true`.
- Manifest permission findings are attributed to `skillguard.json` line 1 because permissions are structural data, not text lines.

## Policy enforcement

`policy.Check` is evaluated client-side during `install` before the bundle is downloaded, and locally by `verify --policy`. It rejects when:

- the policy file is invalid or missing when explicitly requested;
- the signature is not valid against a trusted key (always required at install, regardless of the policy flag);
- `requireSignature` is true and the signature is unverified;
- the risk score exceeds `maxRiskScore`;
- the skill matches `denySkills`, or `allowSkills` is non-empty and does not match;
- a declared network host, read/write pattern, shell flag or environment variable is not allowed.

Pattern checks fail closed: a filesystem pattern is allowed only when a policy pattern provably covers it. Network wildcard policies (`*.example.com`) allow subdomains; a declared wildcard host is only allowed by `*` and is rejected by the runner anyway. A policy file that omits a permission type allows none of it; `maxRiskScore` omitted defaults to 40 during validation.

The registry does not enforce project policy — policy belongs to the consumer. A server operator can additionally cap publish risk with `--max-publish-risk`.

## Sandbox isolation

Details are in [ARCHITECTURE.md](ARCHITECTURE.md#sandbox-lifecycle). Security-relevant properties:

- Separate user, mount, PID, IPC and UTS namespaces; network namespace when no hosts are allowed.
- Read-only host system directories; private `/tmp`, `/dev`, `/dev/shm`; read-only skill; read-only work tree with only declared write bases remounted read-write.
- `pivot_root` followed by detaching the old root, so host paths are not reachable by absolute path.
- `no_new_privs`, capability drop, rlimits (CPU, address space, processes, open files, file size) and a seccomp filter blocking dangerous syscalls.
- Network allowlist: declared hosts are resolved on the host, pinned in the sandbox's `/etc/hosts`, and enforced by a seccomp user-notification supervisor in the parent process that only continues connections to resolved IP:port endpoints. With no declared hosts, there is no usable network namespace route.
- Environment is rebuilt from a fixed base; only declared, non-reserved, non-loader host variables are added.
- Only files matching `filesystem.read` are copied into the sandbox work directory; reads from the host work tree are not bind-mounted.
- Outputs are collected from the temp work directory after exit, skipping symlinks and special files, with path validation and file count/byte caps.
- Stdout/stderr are capped; timeout kills the process group.

### Sandbox limitations

- **Linux/amd64 only.** Other platforms always use dry-run. Kernels without unprivileged user namespaces (or with restrictive `kernel.unprivileged_userns_clone` settings) only get dry-run in `auto` mode.
- **No wildcard network hosts.** Internet access depends on host-side DNS resolution at start time; IP pinning breaks CDNs that rotate addresses. This fails closed.
- **Kernel trust.** The sandbox depends on the host kernel's namespace, seccomp and user-notification implementation. Kernel exploits are out of scope. Running untrusted code in shared-kernel containers always carries some residual risk.
- **`shell` is not a syscall boundary.** Non-shell entrypoints (Python, Node) can still spawn processes; isolation relies on the sandbox, rlimits and seccomp, not on the shell flag. The static scanner still flags shell-invocation patterns.
- **Resource side channels.** Shared host resources (CPU scheduling, memory pressure, disk I/O) are limited by rlimits but not fully partitioned.
- **`RLIMIT_AS`.** Node/V8 and some JVM-like runtimes reserve large virtual address space and may need a higher `--memory` or may fail; this is a compatibility limitation, not a sandbox weakness.
- **Dry-run is not execution.** A dry-run plan does not run code, so a passing dry-run says nothing about the skill's runtime behaviour.
- **Output collection.** Files written outside declared write bases stay inside the sandbox and are discarded; writes to read-only mounts fail.

## Registry and API hardening

- Constant-time token comparison using SHA-256 digests; bearer tokens are never logged. The auto-generated admin token is 32 random bytes in hex, stored 0600.
- Strict JSON decoding (unknown fields rejected, single value required), body size limits, method+path routing, unknown `/api/*` → JSON 404, panic recovery, security headers, `no-store` on API responses.
- Bundle parsing enforces compressed/decompressed size caps, entry count caps, path validation and member consistency before anything is stored or extracted.
- Audit writes are part of the mutating transaction where possible; bundle downloads record the install event before sending bytes and fail closed if the audit write fails.
- The dashboard keeps the admin token only in `sessionStorage`, sends it as a bearer header, and avoids injecting untrusted content as HTML. Static assets are embedded; there is no third-party script or CDN.
- The server has no TLS and no rate limiting. Put it behind a TLS-terminating reverse proxy with rate limiting for any non-local deployment.

## Secret handling

- Scanner output redacts or normalises evidence to short single-line excerpts with invisible/control characters escaped; it does not attempt to scrub arbitrary secrets from evidence beyond that. Do not publish real secrets in test skills.
- The runner never passes blocked loader variables or reserved variables from the host, even if declared. Declared values are passed only by name from the host environment.
- Audit metadata never contains bearer tokens. CLI output prints key IDs and public keys, not private keys or tokens.
- Example malicious skills in `examples/` contain only harmless patterns and placeholder hosts; they are not working exploits.

## Non-goals

- Being an operating-system sandbox for arbitrary binaries on every platform.
- Replacing antivirus, EDR, code review or runtime monitoring.
- Proving a skill is safe. Signing proves origin and integrity; scanning estimates textual risk; policy limits exposure; the sandbox limits impact.
- Multi-tenant user management, role-based access control beyond admin tokens, SSO, TLS termination or high-availability consensus. SkillGuard is a self-hosted single-node registry.

## Disclosure

Email **auzzybuilds@gmail.com** with a description, affected component, reproduction and impact. Please allow time for a fix before public disclosure. There is no bug bounty.
