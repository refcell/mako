#!/usr/bin/env bash
# Fetch official public Ethereum Foundation RLP and MPT test vectors into .cache/vectors/
# (git-ignored) and execute them against compiled AArch64 mako machine code.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

VEC_DIR=".cache/vectors"
mkdir -p "$VEC_DIR"

BASE_URL="https://raw.githubusercontent.com/ethereum/tests/develop"
FILES=(
  "RLPTests/rlptest.json:rlptest.json"
  "RLPTests/invalidRLPTest.json:invalidRLPTest.json"
  "TrieTests/trietest.json:trietest.json"
  "TrieTests/trieanyorder.json:trieanyorder.json"
  "TrieTests/trietest_secureTrie.json:trietest_secureTrie.json"
  "TransactionTests/ttSignature/Vitalik_1.json:tx_vitalik_1.json"
  "TransactionTests/ttSignature/Vitalik_2.json:tx_vitalik_2.json"
  "TransactionTests/ttSignature/Vitalik_3.json:tx_vitalik_3.json"
  "TransactionTests/ttSignature/Vitalik_4.json:tx_vitalik_4.json"
  "TransactionTests/ttSignature/Vitalik_5.json:tx_vitalik_5.json"
  "TransactionTests/ttEIP1559/maxFeePerGas00prefix.json:tx_eip1559_bad_canon.json"
  "TransactionTests/ttEIP1559/maxPriorityFeePerGas00prefix.json:tx_eip1559_bad_prio.json"
)

for entry in "${FILES[@]}"; do
  remote="${entry%%:*}"
  local_name="${entry##*:}"
  dest="${VEC_DIR}/${local_name}"
  if [ ! -s "$dest" ]; then
    echo "vectors: fetching ${remote} -> ${dest}"
    curl -fsSL --retry 3 --retry-delay 1 "${BASE_URL}/${remote}" -o "${dest}.tmp"
    mv "${dest}.tmp" "$dest"
  fi
done

PY="${MAKO_PYTHON:-$HOME/.cache/mako/venv/bin/python}"
if [ ! -x "$PY" ]; then
  PY="$(command -v python3)"
fi
PYTHONDONTWRITEBYTECODE=1 "$PY" etc/scripts/verify-vectors.py "$VEC_DIR"
