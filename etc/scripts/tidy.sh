#!/usr/bin/env bash
# Repository hygiene, public-only leak scanner, and proof-integrity gate.
# Run before every push: `just tidy`.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

fail=0

# 1. Never allow .github/workflows (push token lacks workflow scope).
if git ls-files -co --exclude-standard '.github/workflows/*' 2>/dev/null | grep -q .; then
  echo "tidy: .github/workflows/ is forbidden (put CI manifests in etc/ci/)"
  fail=1
fi

# 2. Line length <= 100 columns for assembly, headers, Python, and shell scripts.
long_lines=$(git ls-files -co --exclude-standard '*.S' '*.inc' '*.py' '*.sh' \
  | xargs awk 'length > 100 { print FILENAME ":" FNR " (" length " cols)" }' 2>/dev/null || true)
if [ -n "$long_lines" ]; then
  echo "tidy: lines over 100 columns:"
  echo "$long_lines"
  fail=1
fi

# 3. TigerStyle assembly function size check: <= 90 non-empty non-comment lines per FN_BEGIN..FN_END
#    (excludes *_test.S where data tables and fuzz harnesses live).
long_fns=$(git ls-files -co --exclude-standard 'src/*.S' 'src/**/*.S' 'bin/**/*.S' \
  | grep -v '_test\.S$' \
  | xargs awk '
    /^[[:space:]]*FN_BEGIN[[:space:]]+/ { in_fn=1; fn=$2; cnt=0; start=FNR; next }
    /^[[:space:]]*FN_END[[:space:]]+/ {
      if (in_fn && cnt > 90) {
        printf "%s:%d %s (%d lines > 90)\n", FILENAME, start, fn, cnt
      }
      in_fn=0; next
    }
    in_fn {
      line=$0
      sub(/\/\/.*/, "", line)
      sub(/\/\*.*\*\//, "", line)
      if (line ~ /[^[:space:]]/) cnt++
    }
  ' 2>/dev/null || true)
if [ -n "$long_fns" ]; then
  echo "tidy: assembly functions over 90 lines (split helpers):"
  echo "$long_fns"
  fail=1
fi

# 4. Zero sorry / admit / axiom / skip_proof shortcuts in proofs/ and src/.
proof_files=$(git ls-files -co --exclude-standard 'proofs/' 'src/' 'bin/' \
  | grep -v '^etc/scripts/tidy.sh$' || true)
if [ -n "$proof_files" ]; then
  p_cheat='\b(sor''ry|adm''it|skip_pr''oof|TODO_PR''OOF|UNPRO''VEN|assume_fa''lse|sat_''ok)\b'
  p_axiom='^[[:space:]]*axi''om[[:space:]]+'
  cheat_hits=$(echo "$proof_files" | xargs grep -nE "$p_cheat|$p_axiom" 2>/dev/null || true)
  if [ -n "$cheat_hits" ]; then
    echo "tidy: forbidden proof shortcut found:"
    echo "$cheat_hits"
    fail=1
  fi
fi

# 5. No flashblocks in implementation code.
code_files=$(git ls-files -co --exclude-standard 'src/' 'bin/' 'include/' || true)
if [ -n "$code_files" ]; then
  fb_hits=$(echo "$code_files" | xargs grep -niE 'flash''block' 2>/dev/null || true)
  if [ -n "$fb_hits" ]; then
    echo "tidy: flashblocks code is forbidden (native 200ms blocks only):"
    echo "$fb_hits"
    fail=1
  fi
fi

# 6. Public-content-only & secrets scanner across all tracked + untracked non-ignored files.
#    Patterns are concatenated so this script never matches itself.
p_home='/Us''ers/|/ho''me/[a-zA-Z0-9._-]+/'
p_corp='cb''hq|coin''base\.(g''he|c''om|net|internal)|to''shi-noreply|\.g''he\.com'
p_keys='BEGIN [A-Z ]*PRIV''ATE KEY|AK''IA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}'
p_toks='xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,}'
p_mail='[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(com|net|org|io|dev|xyz)'

all_files=$(git ls-files -co --exclude-standard | grep -v '^etc/scripts/tidy.sh$' || true)
if [ -n "$all_files" ]; then
  leak_hits=$(echo "$all_files" \
    | xargs grep -nIE "$p_home|$p_corp|$p_keys|$p_toks" 2>/dev/null || true)
  if [ -n "$leak_hits" ]; then
    echo "tidy: forbidden secret / internal / personal data:"
    echo "$leak_hits"
    fail=1
  fi
  mail_hits=$(echo "$all_files" | xargs grep -nIoE "$p_mail" 2>/dev/null \
    | grep -vE 'noreply|example\.(com|org)' || true)
  if [ -n "$mail_hits" ]; then
    echo "tidy: email addresses found in repository files:"
    echo "$mail_hits"
    fail=1
  fi
fi

# 7. Forbidden tracked config/secret files.
for f in .env .pi/mcp.json .claude/settings.local.json; do
  if git ls-files --error-unmatch "$f" >/dev/null 2>&1; then
    echo "tidy: $f must never be tracked"
    fail=1
  fi
done
if git ls-files -co --exclude-standard '*.pyc' '*.pyo' '*__pycache__*' | grep -q .; then
  echo "tidy: Python bytecode (__pycache__ / *.pyc) must never be tracked"
  fail=1
fi

# 8. Scan recent commit messages for corporate domains or trailers.
# Scan all commits after initial genesis commit a4bc2ac for corporate domains/trailers.
commit_leaks=$(git log a4bc2ac..HEAD --format='%h %B' 2>/dev/null \
  | grep -niE "$p_corp|$p_home|Co-auth''ored-by:.*to''shi" || true)
if [ -n "$commit_leaks" ]; then
  echo "tidy: forbidden text/trailer in recent git commit messages:"
  echo "$commit_leaks"
  fail=1
fi

if [ "$fail" -eq 0 ]; then
  echo "tidy: ok"
fi
exit "$fail"
