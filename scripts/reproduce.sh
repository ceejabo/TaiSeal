#!/usr/bin/env sh
# Thin wrapper: runs the reproducible verification from the repository root.
set -eu
cd "$(dirname "$0")/.."
if command -v python3 >/dev/null 2>&1; then
  exec python3 scripts/reproduce.py "$@"
fi
exec python scripts/reproduce.py "$@"
