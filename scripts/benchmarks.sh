#!/usr/bin/env bash
# Run the benchmark suite and print a summary. Usage: scripts/benchmarks.sh [benchtime]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GO_BIN="${GO:-go}"
if ! command -v "$GO_BIN" >/dev/null 2>&1; then
  echo "Go toolchain not found; set GO=/path/to/go" >&2
  exit 1
fi

BENCHTIME="${1:-1s}"

echo "== Scanner =="
"$GO_BIN" test -run='^$' -bench='BenchmarkScan' -benchmem -benchtime="$BENCHTIME" ./internal/scanner

echo
echo "== Bundle =="
"$GO_BIN" test -run='^$' -bench='Benchmark' -benchmem -benchtime="$BENCHTIME" ./internal/bundle

echo
echo "== Store =="
"$GO_BIN" test -run='^$' -bench='Benchmark' -benchmem -benchtime="$BENCHTIME" ./internal/store

echo
echo "== Glob =="
"$GO_BIN" test -run='^$' -bench='Benchmark' -benchmem -benchtime="$BENCHTIME" ./internal/glob

echo
echo "== CLI install (end to end against a local test registry) =="
"$GO_BIN" test -run='^$' -bench='BenchmarkInstall' -benchmem -benchtime="$BENCHTIME" ./internal/cli

echo
echo "== API server =="
"$GO_BIN" test -run='^$' -bench='Benchmark' -benchmem -benchtime="$BENCHTIME" ./internal/server

echo
echo "== HTTP load test =="
echo "Start the server, seed skills, then run:"
echo "  go run ./cmd/sgload -url http://127.0.0.1:8080 -concurrency 64 -duration 10s -mode mixed"
echo "  go run ./cmd/sgload -url http://127.0.0.1:8080 -concurrency 64 -duration 10s -mode bundle"
