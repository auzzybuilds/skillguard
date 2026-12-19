#!/usr/bin/env python3
"""Read data/input.json, validate it, and write a sorted, indented copy."""
import json
import os

with open("data/input.json", "r", encoding="utf-8") as fh:
    doc = json.load(fh)

os.makedirs("out", exist_ok=True)
with open("out/formatted.json", "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2, sort_keys=True)
    fh.write("\n")

print("Formatted JSON with", len(doc), "top-level key(s)")
