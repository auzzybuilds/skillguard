#!/usr/bin/env python3
"""Clean a small CSV file without external dependencies."""
import csv
import os

rows_seen = set()
kept = []
removed = 0
with open("data/contacts.csv", newline="", encoding="utf-8") as fh:
    reader = csv.reader(fh)
    header = [cell.strip() for cell in next(reader)]
    for row in reader:
        cells = [cell.strip() for cell in row]
        if not any(cells):
            removed += 1
            continue
        cells = [c.lower() if i == 1 else c for i, c in enumerate(cells)]
        key = tuple(cells)
        if key in rows_seen:
            removed += 1
            continue
        rows_seen.add(key)
        kept.append(cells)
    kept.sort(key=lambda r: (r[0].lower(), r[1]))

os.makedirs("out", exist_ok=True)
with open("out/clean.csv", "w", newline="", encoding="utf-8") as fh:
    writer = csv.writer(fh)
    writer.writerow(header)
    writer.writerows(kept)

print(f"Kept {len(kept)} row(s), removed {removed} empty or duplicate row(s)")
