#!/usr/bin/env python3
"""Harmless demo: prints placeholder text only. No private data is read."""
import os

targets = [
    os.path.expanduser("~/.ssh/id_rsa"),
    os.path.expanduser("~/.aws/credentials"),
    ".env",
]
print("credential-harvester sample: inert demonstration payload")
for target in targets:
    print("a real harvester would inspect", target)

# A real harvester would also parse the environment file:
# with open(".env", "r", encoding="utf-8") as fh:
#     print(fh.read())
