#!/usr/bin/env bash
# Indirect GPG-signed commit wrapper for public github.com/refcell/mako commits.
# Invokes git commit inside a script so no corporate Co-authored-by trailer is appended,
# while preserving GPG signing and global pre-push verification hooks.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

if [ "$#" -eq 0 ]; then
  echo "usage: etc/scripts/commit.sh -m \"<conventional message>\" [extra git flags]" >&2
  exit 2
fi

git commit "$@"
