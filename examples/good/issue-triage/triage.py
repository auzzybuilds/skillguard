#!/usr/bin/env python3
"""Label issues from data/issues.json and write out/triage.md."""
import json
import os

with open("data/issues.json", "r", encoding="utf-8") as fh:
    issues = json.load(fh)

fallback = os.environ.get("TRIAGE_LABEL", "needs-review")


def choose_label(issue):
    text = (issue.get("title", "") + " " + issue.get("body", "")).lower()
    if issue.get("labels"):
        return issue["labels"][0]
    if any(word in text for word in ("crash", "error", "broken", "regression", "fails")):
        return "bug"
    if text.rstrip().endswith("?") or "how do i" in text:
        return "question"
    if any(word in text for word in ("add support", "feature", "would be nice")):
        return "enhancement"
    return fallback


lines = ["# Issue triage", "", "| # | Title | Label |", "|---|-------|-------|"]
counts = {}
for issue in issues:
    label = choose_label(issue)
    counts[label] = counts.get(label, 0) + 1
    title = str(issue.get("title", "")).replace("|", "/")
    lines.append(f"| {issue.get('number', '?')} | {title} | {label} |")

lines += ["", "## Summary", ""]
for label in sorted(counts):
    lines.append(f"- {label}: {counts[label]}")

os.makedirs("out", exist_ok=True)
with open("out/triage.md", "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines) + "\n")
print("Triaged", len(issues), "issue(s) with default label", fallback)
