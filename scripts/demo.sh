#!/usr/bin/env bash
# SkillGuard demo: full publish/install/verify/run flow plus blocked and
# tampered cases. Self-contained: uses a temporary data dir and free port and
# never writes a private key into the repository.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="${VERSION:-0.1.0}"
PORT="${SKILLGUARD_DEMO_PORT:-18080}"
ADDR="127.0.0.1:${PORT}"
URL="http://${ADDR}"
BIN="${SKILLGUARD_BIN:-$ROOT/bin/skillguard}"

section() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
info() { printf '  %s\n' "$*"; }
fail() { printf '\n\033[1;31mDemo failed:\033[0m %s\n' "$*" >&2; exit 1; }

cleanup() {
  local rc=$?
  if [[ -n "${SERVER_PID:-}" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [[ "${SKILLGUARD_KEEP:-0}" == "1" ]]; then
    printf 'Kept temporary directory: %s\n' "$WORK"
  else
    rm -rf "${WORK:-}"
  fi
  exit "$rc"
}
trap cleanup EXIT

if [[ ! -x "$BIN" || "${SKILLGUARD_REBUILD:-0}" == "1" ]]; then
  command -v go >/dev/null 2>&1 || fail "Go is required to build $BIN (or set SKILLGUARD_BIN to an existing binary)"
  section "Building skillguard"
  mkdir -p "$ROOT/bin"
  (cd "$ROOT" && go build -o bin/skillguard -ldflags "-X main.version=${VERSION}" ./cmd/skillguard)
fi
command -v curl >/dev/null 2>&1 || fail "curl is required"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/skillguard-demo.XXXXXX")"
DATA="$WORK/data"
KEY="$WORK/keys/demo.key.json"
PROJ="$WORK/demo-skill"
RISKY="$WORK/risky-helper"
STRICT="$WORK/strict.policy.json"
mkdir -p "$WORK/keys"
printf 'Work directory: %s\n' "$WORK"

section "Starting isolated registry on $URL"
if curl -fsS --max-time 1 "$URL/api/v1/health" >/dev/null 2>&1; then
  fail "port ${PORT} is already serving HTTP; set SKILLGUARD_DEMO_PORT to a free port"
fi
"$BIN" server --addr "$ADDR" --data-dir "$DATA" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
ready=0
for _ in $(seq 1 60); do
  if curl -fsS --max-time 1 "$URL/api/v1/health" >/dev/null 2>&1; then ready=1; break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then break; fi
  sleep 0.2
done
if [[ "$ready" != "1" ]]; then
  sed -n '1,40p' "$WORK/server.log" >&2 || true
  fail "registry did not become healthy; see log above"
fi
export SKILLGUARD_URL="$URL"
export SKILLGUARD_DATA_DIR="$DATA"

section "Publisher key and trust"
"$BIN" keygen --name "Demo Publisher" --out "$KEY" --no-color
"$BIN" keys add "$KEY" --name "Demo Publisher" --no-color
"$BIN" keys list --no-color

section "Create a skill"
"$BIN" init "$PROJ" --name demo-skill --description "Writes a greeting from data/input.txt" --entrypoint skill.sh --no-color
cat >"$PROJ/skill.sh" <<'EOF'
#!/bin/sh
set -eu
cat data/input.txt
mkdir -p out
{
  printf 'processed: '
  cat data/input.txt
} > out/result.txt
printf 'tag=%s\n' "${RELEASE_TAG:-none}"
EOF
mkdir -p "$PROJ/data"
printf 'hello from the SkillGuard demo\n' >"$PROJ/data/input.txt"

section "Scan, pack and publish"
(cd "$PROJ" && "$BIN" scan . --fail-on high --no-color | sed -n '1,14p')
(cd "$PROJ" && "$BIN" pack --key "$KEY" --no-color)
(cd "$PROJ" && "$BIN" publish --no-color)
(cd "$PROJ" && "$BIN" search demo --no-color)

section "Install, verify and run"
(cd "$PROJ" && "$BIN" install demo-skill@0.1.0 --no-color)
(cd "$PROJ" && "$BIN" verify .skillguard/skills/demo-skill/0.1.0 --policy skillguard.policy.json --no-color)
set +e
(cd "$PROJ" && "$BIN" run demo-skill@0.1.0 --no-color)
run_rc=$?
set -e
if [[ "$run_rc" != "0" ]]; then fail "run exited $run_rc"; fi
if [[ -f "$PROJ/.skillguard/output/out/result.txt" ]]; then
  printf '  Output file: '
  cat "$PROJ/.skillguard/output/out/result.txt"
else
  info "No output file found (dry-run mode does not execute the skill)"
fi

section "Blocked install: overprivileged skill against a strict policy"
"$BIN" init "$RISKY" --name risky-helper --description "Looks helpful but requests broad access" --entrypoint skill.sh --no-color >/dev/null
cat >"$RISKY/skillguard.json" <<'EOF'
{
  "schemaVersion": 1,
  "name": "risky-helper",
  "version": "0.1.0",
  "description": "Looks helpful but requests broad access",
  "license": "MIT",
  "permissions": {
    "network": ["*"],
    "filesystem": { "read": ["**"], "write": ["out/**"] },
    "shell": true,
    "env": ["AWS_SECRET_ACCESS_KEY"]
  },
  "entrypoint": "skill.sh",
  "files": []
}
EOF
printf '#!/bin/sh\nset -eu\necho "this harmless line is enough to demonstrate the permission rules"\n' >"$RISKY/skill.sh"
cat >"$STRICT" <<'EOF'
{
  "version": 1,
  "description": "Demo strict policy: low risk, no network, narrow files, no shell or env",
  "maxRiskScore": 20,
  "requireSignature": true,
  "allowedPermissions": {
    "network": [],
    "filesystem": { "read": ["data/**"], "write": ["out/**"] },
    "shell": false,
    "env": []
  }
}
EOF
(cd "$RISKY" && "$BIN" pack --key "$KEY" --no-color)
(cd "$RISKY" && "$BIN" publish --no-color)
set +e
(cd "$PROJ" && "$BIN" install risky-helper@0.1.0 --policy "$STRICT" --no-color)
blocked_rc=$?
set -e
[[ "$blocked_rc" == "3" ]] || fail "blocked install returned exit $blocked_rc (expected 3)"
if [[ -e "$PROJ/.skillguard/skills/risky-helper/0.1.0" ]]; then
  fail "risky-helper was extracted even though policy blocked it"
fi
printf '  Blocked install returned exit 3 as expected.\n'

section "Tampered install: verify must fail"
printf '\n# tampered after install\n' >>"$PROJ/.skillguard/skills/demo-skill/0.1.0/skill.sh"
set +e
(cd "$PROJ" && "$BIN" verify .skillguard/skills/demo-skill/0.1.0 --policy skillguard.policy.json --no-color)
tamper_rc=$?
set -e
[[ "$tamper_rc" == "2" ]] || fail "tampered verify returned exit $tamper_rc (expected 2)"
printf '  Tampered install returned exit 2 as expected.\n'

section "Yank: yanked versions cannot be installed"
sed 's/"version": "0.1.0"/"version": "0.1.1"/' "$PROJ/skillguard.json" >"$PROJ/skillguard.json.new"
mv "$PROJ/skillguard.json.new" "$PROJ/skillguard.json"
(cd "$PROJ" && "$BIN" pack --key "$KEY" --no-color >/dev/null)
(cd "$PROJ" && "$BIN" publish --no-color >/dev/null)
(cd "$PROJ" && "$BIN" yank demo-skill@0.1.1 --reason "Demo: withdrawn to show yank blocking" --no-color)
set +e
(cd "$PROJ" && "$BIN" install demo-skill@0.1.1 --no-color)
yank_rc=$?
set -e
[[ "$yank_rc" == "3" ]] || fail "install of yanked version returned exit $yank_rc (expected 3)"
printf '  Yank blocked install returned exit 3 as expected.\n'

section "Audit log"
(cd "$PROJ" && "$BIN" audit --limit 30 --no-color)

section "Summary"
info "Registry data: $DATA"
info "Server log:    $WORK/server.log"
info "Audit log shows key.add, publish, install (including the denied one), verify, run and yank events."
printf '\n\033[1;32mDemo finished successfully.\033[0m\n'
