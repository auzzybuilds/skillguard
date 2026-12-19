#!/bin/sh
set -eu
tag="${RELEASE_TAG:-unreleased}"
input="data/commits.txt"
mkdir -p out
out="out/release-notes.md"
{
  echo "# Release ${tag}"
  echo
  echo "## Features"
  grep '^feat:' "$input" | sed 's/^feat: */- /' || true
  echo
  echo "## Fixes"
  grep '^fix:' "$input" | sed 's/^fix: */- /' || true
  echo
  echo "## Maintenance"
  grep -v -e '^feat:' -e '^fix:' -e '^$' "$input" | sed 's/^/- /' || true
} > "$out"
echo "Wrote ${out} for tag ${tag}"
