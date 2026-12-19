# Threat model

## Assets

- **Integrity of published skills** — users must get the exact files a trusted publisher signed.
- **User data and secrets** — work-directory files, host environment variables, credentials and output files.
- **Host and network** — the machine running a skill, other services on its network, and remote destinations.
- **Registry state** — version records, trusted keys, blobs and the audit log.
- **Publisher keys** — private ed25519 keys held by publishers.
- **Admin tokens** — bearer tokens that can publish, trust keys, yank versions and read the audit log.

## Adversaries

| Adversary | Capability | Goal |
| --- | --- | --- |
| **Malicious publisher** | Can upload signed bundles, choose names/descriptions/permissions, may use a trusted key or trick an admin into trusting one | Get harmful content installed or executed, impersonate another skill |
| **Malicious skill** | Runs with whatever the sandbox allows after the user starts it; controls its files, text and (within limits) its runtime behavior | Read local secrets, exfiltrate data, damage the host, persist, pivot on the network |
| **Compromised publisher key** | Can sign arbitrary new bundles until the key is removed from trust | Publish backdoored versions under a trusted name |
| **Tampering on the wire or at rest** | Modify bundles, metadata, blobs or downloads | Alter code that gets installed |
| **Tampered local install** | Modify an installed skill directory after install | Get altered code executed or pass a bogus policy check |
| **Malicious or curious dependency** | A skill invokes another tool or system binary; or a skill tries to escalate via declared features | Escape the intended permission grant |
| **Registry operator (semi-trusted)** | Controls the server and its data | Forge metadata, withhold or replace data (not signatures) |
| **Malicious client input** | Sends oversized, malformed, slow or hostile HTTP requests | Crash or compromise the server, bypass limits, pollute state |

## Mitigations by threat

### Malicious publisher / tampered packages

- Publishing requires a valid signature from a key in the trusted key store; untrusted keys get HTTP 403.
- Versions are immutable; re-publishing a version returns 409. Yanking is irreversible and blocks downloads (410).
- The install client re-verifies the signature, the bundle SHA-256 header against the downloaded bytes, the manifest digest and signature against the registry version record, and the payload hashes before extraction.
- The trust scanner records findings and risk for every version and embeds them in the version record and dashboard. Server-side `--max-publish-risk` can reject high-risk publishes.
- `verify` detects modified payload files in an installed directory or a bundle, and signature failures.

Residual risk: a trusted publisher can publish malware that scores below the policy limit. Signing proves origin, not intent. Review findings and use conservative policy and sandbox limits for new publishers.

### Malicious skill at runtime

- The runner stages only files matching `filesystem.read`; everything else in the work directory is absent.
- Declared write bases are the only writable locations; host system directories are read-only; `/tmp` is private.
- The network namespace is isolated unless hosts are declared, and the allowlist supervisor permits only resolved IP:port destinations. Wildcards are rejected.
- Environment variables are rebuilt; declared secret-bearing variables are flagged by the scanner and can be denied by policy; loader variables are always blocked.
- rlimits cap CPU, address space, process count, open files and file size; wall-clock timeout kills the process group; output and output-file caps apply.
- `no_new_privs`, dropped capabilities and a seccomp filter reduce kernel attack surface.
- Output collection skips symlinks and special files and rejects unsafe paths, so a skill cannot trick the host into copying or linking host files into the output directory.
- Scanner rules flag exfiltration, credential access, shell abuse, hidden Unicode and prompt injection in skill text (for the agent reading the skill) and code.

Residual risk: a determined skill may still find a kernel or seccomp escape, exploit a shared kernel bug, consume allowed resources within limits, or leak data through declared hosts or declared files. Coarse side channels (timing, resource contention) remain. Python/Node skills can spawn processes within the sandbox even without `permissions.shell`. `--memory` can break Node before it starts or allow more than intended for other runtimes.

### Prompt injection and hidden instructions

- The scanner detects common override, role-hijack, concealment, prompt-extraction, conditional-injection and chat-template patterns, plus bidi controls, zero-width characters and tag/annotation smuggling.
- Findings include file, line, evidence with invisible characters escaped, points and remediation; SARIF output integrates with code scanning.
- Non-obvious obfuscation, other languages, encodings, images and binaries can evade rules. Binary files are flagged opaque rather than inspected. Treat scan results as a review prompt.

### Compromised publisher key

- There is no API to remove a trusted key in this version; recovery requires stopping the server, removing the key from the `keys` bucket or rebuilding the trust store, and yanking affected versions. Plan for key rotation and protection of private keys (mode 0600, outside repositories).
- Clients can verify with `--key` against a locally pinned public key, which does not depend on the registry trust store.
- Yanked versions remain blocked for future installs.

Residual risk: versions published with a compromised key before detection look valid until yanked. Audit events record the actor and key ID for each publish.

### Tampering and registry compromise

- Blobs are content-addressed; version records store the bundle SHA-256 and size. Tampering with a blob makes the digest header or bundle verification fail.
- Signatures cannot be forged by the registry, but a malicious registry can return HTTP errors, withhold updates, lie in the risk score shown in metadata, or refuse to serve a bundle.
- Clients that need protection from a malicious *trusted-key list* must use `--key` locally. Clients that need an independent scan must run `skillguard scan` locally.

Residual risk: the registry does not sign its own metadata and has no transparency log or replication. Rollback of the whole data directory is possible for an operator. Availability depends on a single node.

### Hostile HTTP clients

- Maximum body sizes: 64 MiB publish, 768 KiB scan, 1 MiB default JSON, 16 KiB keys/yank, 64 KiB audit. Request timeouts and header limits are configured on the HTTP server.
- Strict JSON decoding with unknown-field rejection and single-value enforcement; bundle parser caps compressed/decompressed size, entry count, path validity and hash consistency; tar entries are created only from verified files.
- Auth uses constant-time comparison; unauthorized admin requests return 401 without detail; request logs exclude the health endpoint and never log tokens or bodies.
- Panic recovery returns JSON errors for API paths.
- The embedded dashboard is static, dependency-free and uses text-only DOM APIs for untrusted data.

Residual risk: no rate limiting, TLS or WAF is built in. Exposing the server without a reverse proxy allows password/token brute force and traffic observation.

### Audit and accountability

- Append-only audit events cover publish, install (download), verify, run, scan, yank and key add, with actors derived from bearer tokens.
- Client-side events are best effort: a client without an admin token or with a modified CLI can skip sending `verify`/`run` audit events, and a modified client can send fabricated ones. The server records installs at bundle download and publishes only through authenticated endpoints.
- Audit log reads require an admin token. There is no retention limit or external shipping built in.

Residual risk: an operator with filesystem access can edit or delete the database and audit log. Audit records are not tamper-evident to the host operator.

## Assumptions

- The host kernel implements user namespaces, seccomp and seccomp user notification correctly, and the kernel is kept patched.
- The `skillguard` binary and its data directory are controlled by the operator and not writable by untrusted local users (data directory files are 0600/0700).
- Publishers protect their private keys; admins protect bearer tokens and run the server behind TLS when not on localhost.
- Python and Node interpreters in the read-only host directories are trusted system packages.

## Out-of-scope threats

- Kernel zero-days and hardware side channels.
- Compromise of the machine before SkillGuard starts (root-level malware, modified binary, modified Go toolchain).
- Denial of service by an operator or by a user who can already publish or hold an admin token (publishes consume disk up to the blob store's capacity; there is no garbage collection of yanked or orphaned blobs yet).
- Malicious content that is never scanned (for example binary payloads) and social engineering of an admin to trust an attacker key.
- Supply-chain compromise of Go module dependencies beyond the pinned versions in `go.mod` (`bbolt` and `golang.org/x/sys`).
