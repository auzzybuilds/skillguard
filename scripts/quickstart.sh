#!/usr/bin/env bash
# SkillGuard quick start: build, start (or reuse) the registry on port 8080,
# publish a signed demo skill, install, verify and run it, then point you at
# the dashboard. Private keys stay in a temporary directory.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="${VERSION:-0.1.0}"
URL="${SKILLGUARD_URL:-http://127.0.0.1:8080}"
DATA="${SKILLGUARD_DATA_DIR:-$ROOT/data}"
BIN="${SKILLGUARD_BIN:-$ROOT/bin/skillguard}"
PORT="${SKILLGUARD_QUICKSTART_PORT:-8080}"
if [[ "$PORT" != "8080" ]]; then
  URL="http://127.0.0.1:${PORT}"
fi

section() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
info() { printf '  %s\n' "$*"; }
fail() { printf '\n\033[1;31mQuick start failed:\033[0m %s\n' "$*" >&2; exit 1; }

started_server=0
SERVER_PID=""
cleanup() {
  local rc=$?
  if [[ -n "${WORK:-}" && "${SKILLGUARD_KEEP:-0}" != "1" ]]; then rm -rf "$WORK"; fi
  if [[ "$started_server" == "1" && "${SKILLGUARD_QUICKSTART_STOP:-0}" == "1" && -n "$SERVER_PID" ]]; then
    if kill -0 "$SERVER_PID" 2>/dev/null; then
      kill "$SERVER_PID" 2>/dev/null || true
      wait "$SERVER_PID" 2>/dev/null || true
    fi
  fi
  exit "$rc"
}
trap cleanup EXIT

# ---- build ----
if [[ ! -x "$BIN" || "${SKILLGUARD_REBUILD:-0}" == "1" ]]; then
  command -v go >/dev/null 2>&1 || fail "Go 1.26+ is required to build SkillGuard, or set SKILLGUARD_BIN to an existing binary"
  section "Building skillguard"
  mkdir -p "$ROOT/bin"
  go build -o bin/skillguard -ldflags "-X main.version=${VERSION}" ./cmd/skillguard
fi
command -v curl >/dev/null 2>&1 || fail "curl is required"

# ---- server ----
if curl -fsS --max-time 1 "$URL/api/v1/health" >/dev/null 2>&1; then
  info "Reusing the registry already running at $URL"
else
  section "Starting the registry at $URL"
  mkdir -p "$DATA"
  "$BIN" server --addr "127.0.0.1:${PORT}" --data-dir "$DATA" >>"$DATA/server.log" 2>&1 &
  SERVER_PID=$!
  started_server=1
  ready=0
  for _ in $(seq 1 60); do
    if curl -fsS --max-time 1 "$URL/api/v1/health" >/dev/null 2>&1; then ready=1; break; fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then break; fi
    sleep 0.2
  done
  if [[ "$ready" != "1" ]]; then
    sed -n '1,40p' "$DATA/server.log" >&2 || true
    fail "the registry did not become healthy on $URL (see $DATA/server.log)"
  fi
fi
export SKILLGUARD_URL="$URL"
export SKILLGUARD_DATA_DIR="$DATA"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/skillguard-quickstart.XXXXXX")"
PROJ="$WORK/quickstart-demo"
KEY="$WORK/keys/quickstart.key.json"
VERSION="0.1.$(( $(date +%s) % 100000 ))"

section "Creating a signed demo skill"
"$BIN" init "$PROJ" --name quickstart-demo --description "Creates a greeting summary from data/input.txt" --entrypoint skill.sh --no-color | sed -n '1,6p'
mkdir -p "$WORK/keys"
"$BIN" keygen --name "Quickstart Publisher" --out "$KEY" --no-color | sed -n '1,7p'
cat >"$PROJ/skill.sh" <<'EOF'
#!/bin/sh
set -eu
cat data/input.txt
mkdir -p out
{
  printf 'greeting: '
  cat data/input.txt
} > out/summary.txt
printf 'quickstart-demo ran with %s\n' "${QUICKSTART_TAG:-default}"
EOF
mkdir -p "$PROJ/data"
printf 'hello from SkillGuard quickstart\n' >"$PROJ/data/input.txt"

section "Trusting the publisher key (public half only)"
"$BIN" keys add "$KEY" --name "Quickstart Publisher" --no-color

section "Packing, publishing, installing, verifying, running"
sed "s/\"version\": \"0.1.0\"/\"version\": \"${VERSION}\"/" "$PROJ/skillguard.json" >"$PROJ/skillguard.json.new"
mv "$PROJ/skillguard.json.new" "$PROJ/skillguard.json"
(cd "$PROJ" && "$BIN" scan . --fail-on high --no-color | sed -n '1,5p')
(cd "$PROJ" && "$BIN" pack --key "$KEY" --no-color)
(cd "$PROJ" && "$BIN" publish --no-color)
(cd "$PROJ" && "$BIN" search quickstart --no-color)
(cd "$PROJ" && "$BIN" install "quickstart-demo@${VERSION}" --no-color)
(cd "$PROJ" && "$BIN" verify ".skillguard/skills/quickstart-demo/${VERSION}" --policy skillguard.policy.json --no-color)
set +e
(cd "$PROJ" && QUICKSTART_TAG=ok "$BIN" run "quickstart-demo@${VERSION}" --no-color)
run_rc=$?
set -e
if [[ "$run_rc" != "0" ]]; then fail "run exited $run_rc"; fi
if [[ -f "$PROJ/.skillguard/output/out/summary.txt" ]]; then
  printf '  Output file: '
  cat "$PROJ/.skillguard/output/out/summary.txt"
else
  info "No output file was produced (the sandbox may be unavailable, so a dry-run plan was printed)."
fi

section "Done"
info "Dashboard:  $URL/"
info "Registry:   $URL/api/v1/health"
info "Data dir:   $DATA"
if [[ "$started_server" == "1" ]]; then
  info "Registry PID: $SERVER_PID (log: $DATA/server.log)"
  if [[ "${SKILLGUARD_QUICKSTART_STOP:-0}" == "1" ]]; then
    info "The registry will be stopped when this script exits."
  else
    info "The registry is still running in the background. Stop it with: kill $SERVER_PID"
  fi
else
  info "The registry was already running and was left untouched."
fi
info "Try: ./bin/skillguard search quickstart-demo --no-color"
info "     ./bin/skillguard audit --limit 10 --no-color"
info "Re-run with the same project? Set SKILLGUARD_KEEP=1 to keep the temporary project directory."
