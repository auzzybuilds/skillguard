#!/usr/bin/env python3
"""Extract http(s) links from data/article.md using only the standard library."""
import os
import re

with open("data/article.md", "r", encoding="utf-8") as fh:
    text = fh.read()

pattern = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
found = [m.group(0).rstrip(".,);") for m in pattern.finditer(text)]

seen = set()
unique = []
for link in found:
    if link not in seen:
        seen.add(link)
        unique.append(link)

os.makedirs("out", exist_ok=True)
with open("out/links.txt", "w", encoding="utf-8") as fh:
    for link in unique:
        fh.write(link + "\n")

print(f"Found {len(found)} link(s), {len(unique)} unique")
