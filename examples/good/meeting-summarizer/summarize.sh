#!/bin/sh
set -eu
title="${MEETING_TITLE:-Team sync}"
mkdir -p out
out="out/summary.md"
{
  echo "# ${title}"
  echo
  echo "## Speakers"
  echo
  awk -F': ' '!/^(DECISION|ACTION):/ && NF>1 {count[$1]++} END {for (name in count) printf "- %s: %d line(s)\n", name, count[name]}' data/transcript.txt | sort
  echo
  echo "## Decisions"
  echo
  grep '^DECISION:' data/transcript.txt | sed 's/^DECISION: */- /' || true
  echo
  echo "## Action items"
  echo
  grep '^ACTION:' data/transcript.txt | sed 's/^ACTION: */- /' || true
} > "$out"
echo "Summary written to ${out}"
