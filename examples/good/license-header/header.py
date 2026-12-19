#!/usr/bin/env python3
"""Add a license header to Python files without touching the originals."""
import os

HEADER = "# Copyright (c) 2026 Example Contributors\n# SPDX-License-Identifier: MIT\n"

count = 0
for dirpath, _dirnames, filenames in os.walk("src"):
    for name in sorted(filenames):
        if not name.endswith(".py"):
            continue
        source = os.path.join(dirpath, name)
        with open(source, "r", encoding="utf-8") as fh:
            body = fh.read()
        dest = os.path.join("out", os.path.relpath(source, "src"))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as fh:
            if "SPDX-License-Identifier" not in body:
                fh.write(HEADER + "\n")
            fh.write(body)
        count += 1

print(f"Wrote {count} file(s) under out/")
