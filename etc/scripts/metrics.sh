#!/usr/bin/env bash
# Honest LOC, symbol count, and proof coverage metrics for mako.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

asm_lib_files=$(find src bin include -name '*.S' -o -name '*.inc' | grep -v '_test\.S$' | sort)
asm_test_files=$(find src -name '*_test.S' | sort)

asm_lib_loc=0
if [ -n "$asm_lib_files" ]; then
  asm_lib_loc=$(echo "$asm_lib_files" | xargs awk '
    { l=$0; sub(/\/\/.*/, "", l); sub(/\/\*.*\*\//, "", l); if (l ~ /[^[:space:]]/) n++ }
    END { print n+0 }
  ')
fi

asm_test_loc=0
if [ -n "$asm_test_files" ]; then
  asm_test_loc=$(echo "$asm_test_files" | xargs awk '
    { l=$0; sub(/\/\/.*/, "", l); sub(/\/\*.*\*\//, "", l); if (l ~ /[^[:space:]]/) n++ }
    END { print n+0 }
  ')
fi

spec_files=$(find proofs/specs -name '*_spec.py' 2>/dev/null | sort || true)
spec_loc=0
if [ -n "$spec_files" ]; then
  spec_loc=$(echo "$spec_files" | xargs wc -l | tail -1 | awk '{print $1}')
fi

echo "asm_lib_nonblank_loc=${asm_lib_loc}"
echo "asm_test_nonblank_loc=${asm_test_loc}"
echo "proof_spec_loc=${spec_loc}"
