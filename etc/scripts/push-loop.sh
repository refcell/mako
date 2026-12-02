#!/usr/bin/env bash
# Atomic fetch -> rebase -> tidy -> verify -> test -> push loop for origin/main.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

for attempt in 1 2 3 4 5 6; do
  git fetch -q origin main
  if ! git rebase -q origin/main; then
    echo "push-loop: rebase conflict against origin/main" >&2
    exit 1
  fi
  just tidy
  just verify
  just test
  for quick in 1 2 3 4 5; do
    git fetch -q origin main
    git rebase -q origin/main || { echo "push-loop: rebase conflict" >&2; exit 1; }
    just build >/dev/null
    if git push -q origin HEAD:main 2>/dev/null; then
      echo "push-loop: pushed $(git rev-parse --short HEAD) to origin/main"
      just verify >/dev/null
      just test >/dev/null
      echo "push-loop: postcheck ok"
      exit 0
    fi
  done
  echo "push-loop: retry $attempt"
done

echo "push-loop: failed after retries" >&2
exit 1
