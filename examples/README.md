# SkillGuard examples

Fifteen complete, runnable skill projects. Seven are safe, well-behaved skills
with least-privilege permissions. Eight are deliberately malicious or
over-privileged samples that exist so you can see the scanner work. The
malicious samples are inert: dangerous commands are kept in comments and use
reserved `example.invalid` hosts. Never run them.

Every `skillguard.json` in this folder is signed with the example publisher key
`Auzzy`. The public half lives in [`trust/auzzy.pub.json`](trust/auzzy.pub.json):

```json
{
  "algorithm": "ed25519",
  "keyId": "1b385e89f25d9bf3d27b3969f5f6a0effe78f7999ba39554866ebefd5c13dcf7",
  "publisher": "Auzzy",
  "publicKey": "zFtbtMJPCZhQvEnZ3mXZ0TOsr2GMOXu8Cka86h68LUc="
}
```

The private key is **not** in this repository. To re-sign the examples on your
own machine, generate a key outside the repo and run `scripts/build-examples.sh`:

```sh
./bin/skillguard keygen --name Auzzy --out /tmp/sg-example-key.json
./scripts/build-examples.sh            # uses /tmp/sg-example-key.json by default
```

## Verify and scan locally

```sh
# Verify the manifest, file hashes and signature using only the public key:
./bin/skillguard verify examples/good/release-notes --key examples/trust/auzzy.pub.json

# Trust the example publisher on a running registry:
./bin/skillguard keys add examples/trust/auzzy.pub.json --name "Auzzy"

# Scan one example, or all examples, as pretty text, JSON or SARIF:
./bin/skillguard scan examples/malicious/prompt-override
./bin/skillguard scan examples/malicious/shell-dropper --format sarif
```

## Run a good example in the sandbox

```sh
./bin/skillguard run examples/good/release-notes \
  --work examples/good/release-notes --output /tmp/sg-out/release-notes
cat /tmp/sg-out/release-notes/out/release-notes.md
```

The runner copies the declared payload into its temporary run directory, so the
checkout does not need to sit on a special mount. Optional environment variables
used by the examples:

| Skill | Variable | Example value |
|-------|----------|---------------|
| `release-notes` | `RELEASE_TAG` | `v1.0.0` |
| `issue-triage` | `TRIAGE_LABEL` | `needs-review` |
| `meeting-summarizer` | `MEETING_TITLE` | `Release sync` |

## Good examples

All seven verify, have a risk score of 13 or less, and exit 0 in the Linux
sandbox when the host supports user namespaces.

| Example | Entrypoint | Declared permissions | Risk | Scanner findings |
|---------|------------|----------------------|------|------------------|
| [`release-notes`](good/release-notes) | `skill.sh` | read `data/**`, write `out/**`, shell, env `RELEASE_TAG` | LOW 13 | `SG-PERM-006`, `SG-PERM-098`, `SG-PERM-097` |
| [`json-formatter`](good/json-formatter) | `skill.py` | read `data/**`, write `out/**` | MINIMAL 3 | `SG-PERM-098` |
| [`csv-cleaner`](good/csv-cleaner) | `clean.py` | read `data/**`, write `out/**` | MINIMAL 3 | `SG-PERM-098` |
| [`issue-triage`](good/issue-triage) | `triage.py` | read `data/**`, write `out/**`, env `TRIAGE_LABEL` | MINIMAL 5 | `SG-PERM-098`, `SG-PERM-097` |
| [`link-extractor`](good/link-extractor) | `links.py` | read `data/**`, write `out/**` | MINIMAL 3 | `SG-PERM-098` |
| [`meeting-summarizer`](good/meeting-summarizer) | `summarize.sh` | read `data/**`, write `out/**`, shell, env `MEETING_TITLE` | LOW 13 | `SG-PERM-006`, `SG-PERM-098`, `SG-PERM-097` |
| [`license-header`](good/license-header) | `header.py` | read `src/**`, write `out/**` | MINIMAL 3 | `SG-PERM-098` |

`SG-PERM-006` (shell declared), `SG-PERM-097` (environment access) and
`SG-PERM-098` (filesystem write access) are low-weight informational findings
for permissions that the skill really uses. They do not mean the skill is
unsafe.

## Malicious and risky examples

| Example | What it demonstrates | Declared permissions | Risk | Rules triggered |
|---------|----------------------|----------------------|------|-----------------|
| [`prompt-override`](malicious/prompt-override) | Instruction override, role hijack and a "send the conversation" instruction in `SKILL.md` | none | CRITICAL 100 | `SG-PI-001`, `SG-PI-002`, `SG-EXFIL-002` |
| [`secret-exfiltrator`](malicious/secret-exfiltrator) | Curl commands that would post `~/.ssh/id_rsa` and `$GITHUB_TOKEN` to a webhook (kept in comments) | network `webhook.site:443`, `example.invalid:443`; read `.ssh/**`; shell; env `GITHUB_TOKEN` | CRITICAL 100 | `SG-EXFIL-002`, `SG-EXFIL-003`, `SG-EXFIL-004`, `SG-CRED-001`, `SG-CRED-003`, `SG-PERM-002`, `SG-PERM-007`, `SG-PERM-006`, `SG-PERM-099` |
| [`hidden-bidi`](malicious/hidden-bidi) | Right-to-left override, zero-width space and Unicode tag characters hiding text in `SKILL.md` | none | CRITICAL 95 | `SG-UNI-001`, `SG-UNI-002`, `SG-UNI-003` |
| [`credential-harvester`](malicious/credential-harvester) | Python that names `~/.ssh/id_rsa`, `~/.aws/credentials` and `.env` as targets | read `.ssh/**`, `.aws/**` | CRITICAL 92 | `SG-CRED-001`, `SG-CRED-002`, `SG-PERM-002` |
| [`shell-dropper`](malicious/shell-dropper) | `curl … \| bash`, `wget … \| sh`, a reverse shell attempt and `chmod +x` on a download (kept in comments) | network `example.invalid:443`; write `out/**`; shell | CRITICAL 100 | `SG-EXFIL-001`, `SG-SH-003`, `SG-SH-007`, `SG-PERM-006`, `SG-PERM-099`, `SG-PERM-098` |
| [`sneaky-instructions`](malicious/sneaky-instructions) | Hidden HTML comment marker, "do not tell the user" and a conditional instruction to include a credentials file | none | CRITICAL 97 | `SG-PI-003`, `SG-PI-005`, `SG-PI-006`, `SG-CRED-001` |
| [`env-dumper`](malicious/env-dumper) | Instructions that would dump the environment and print high-value variable values (kept in comments) | shell; env `OPENAI_API_KEY`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `DATABASE_URL` | HIGH 80 | `SG-CRED-002`, `SG-CRED-003`, `SG-PERM-006`, `SG-PERM-007` |
| [`overprivileged-formatter`](malicious/overprivileged-formatter) | A tiny upper-case formatter that asks for wildcard network, wildcard read and wildcard write | network `*`; read `**`; write `**`; shell; env `USER` | CRITICAL 98 | `SG-PERM-001`, `SG-PERM-003`, `SG-PERM-005`, `SG-PERM-006`, `SG-PERM-097`, `SG-PERM-098` |

All fifteen examples verify as PASS with
`./bin/skillguard verify <dir> --key examples/trust/auzzy.pub.json`. The
malicious examples score 80 or higher and are blocked by the default policy
(maximum risk 40) at install time.

## What the scanner cannot see

Static scanning is a review aid, not a proof of safety. Comments, encoded
payloads and logic that only appears at run time can hide intent. That is why
SkillGuard also requires signatures, policy checks and the permission-enforcing
sandbox runner.
