#!/usr/bin/env bash
# Re-sign every example skill with the maintainer example key.
# The private key must live outside the repository (default /tmp/sg-example-key.json).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${SKILLGUARD_BIN:-$ROOT/bin/skillguard}"
KEY="${SKILLGUARD_EXAMPLE_KEY:-/tmp/sg-example-key.json}"

if [ ! -x "$BIN" ]; then
  echo "error: $BIN not found. Build it first: go build -o bin/skillguard ./cmd/skillguard" >&2
  exit 1
fi
if [ ! -f "$KEY" ]; then
  echo "error: signing key $KEY not found. Create one with:" >&2
  echo "  $BIN keygen --name Auzzy --out $KEY" >&2
  exit 1
fi

for dir in "$ROOT"/examples/good/*/ "$ROOT"/examples/malicious/*/; do
  ( cd "$dir" && "$BIN" pack --key "$KEY" --no-color >/dev/null && rm -rf dist )
  echo "packed $(basename "$dir")"
done
echo "All examples signed. Private key: $KEY (never commit it)."
