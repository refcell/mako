# mako — 100% formally verified Base L2 stack in AArch64 assembly.
set positional-arguments := true

mod devnet 'etc/devnet/devnet.just'

alias b := build
alias t := test
alias v := verify

default:
    @just --list

# Assemble all AArch64 sources and link binaries into build/bin/
build:
    etc/scripts/build.sh

# Run native assembly unit tests, vectors, and seeded fuzz tests
test filter='': build
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -n "{{ filter }}" ]; then
      build/bin/mako-test "{{ filter }}"
    else
      build/bin/mako-test
      if [ -f .cache/vectors/rlptest.json ]; then
        PY="${MAKO_PYTHON:-$HOME/.cache/mako/venv/bin/python}"
        [ -x "$PY" ] || PY="$(command -v python3)"
        PYTHONDONTWRITEBYTECODE=1 "$PY" etc/scripts/verify-vectors.py .cache/vectors
      fi
    fi

# Run 100% machine-checked formal verification directly over assembled .o files
verify *args: build
    #!/usr/bin/env bash
    set -euo pipefail
    PY="${MAKO_PYTHON:-$HOME/.cache/mako/venv/bin/python}"
    if [ ! -x "$PY" ]; then
      PY="$(command -v python3)"
    fi
    PYTHONDONTWRITEBYTECODE=1 "$PY" proofs/verifier/verify.py "$@"

# Run concrete-vs-symbolic CPU semantics self-check against real hardware
verify-selftest: build
    #!/usr/bin/env bash
    set -euo pipefail
    PY="${MAKO_PYTHON:-$HOME/.cache/mako/venv/bin/python}"
    if [ ! -x "$PY" ]; then
      PY="$(command -v python3)"
    fi
    PYTHONDONTWRITEBYTECODE=1 "$PY" proofs/verifier/selftest_cpu.py

# Cross-assemble and verify Linux AArch64 ELF64 objects (or --parity-only)
verify-elf *args: build
    #!/usr/bin/env bash
    set -euo pipefail
    PY="${MAKO_PYTHON:-$HOME/.cache/mako/venv/bin/python}"
    [ -x "$PY" ] || PY="$(command -v python3)"
    PYTHONDONTWRITEBYTECODE=1 "$PY" proofs/verifier/cross_elf.py "$@"

# Full-repo call-graph contract soundness & stack-bound audit
verify-audit: build
    #!/usr/bin/env bash
    set -euo pipefail
    PY="${MAKO_PYTHON:-$HOME/.cache/mako/venv/bin/python}"
    [ -x "$PY" ] || PY="$(command -v python3)"
    PYTHONDONTWRITEBYTECODE=1 "$PY" proofs/verifier/gen_contract.py --audit

# Verify interprocedural @contract Z3 behavioral subtyping & call_handler ABI soundness
verify-contracts *args: build
    #!/usr/bin/env bash
    set -euo pipefail
    PY="${MAKO_PYTHON:-$HOME/.cache/mako/venv/bin/python}"
    [ -x "$PY" ] || PY="$(command -v python3)"
    PYTHONDONTWRITEBYTECODE=1 "$PY" proofs/verifier/check_contracts.py "$@"

# Z3 SAT-check every ProofSpec precondition and LoopInvariant for vacuous assumptions
verify-vacuity *args: build
    #!/usr/bin/env bash
    set -euo pipefail
    PY="${MAKO_PYTHON:-$HOME/.cache/mako/venv/bin/python}"
    [ -x "$PY" ] || PY="$(command -v python3)"
    PYTHONDONTWRITEBYTECODE=1 "$PY" proofs/verifier/check_vacuity.py "$@"

# Emit, pack, and verify tamper-evident SMT-LIB2 proof-certificate archives
verify-cert *args: build
    #!/usr/bin/env bash
    set -euo pipefail
    PY="${MAKO_PYTHON:-$HOME/.cache/mako/venv/bin/python}"
    [ -x "$PY" ] || PY="$(command -v python3)"
    PYTHONDONTWRITEBYTECODE=1 "$PY" proofs/verifier/verify.py "$@"

# Generate proof-coverage, ISA usage, call-graph, and TCB audit report
verify-report *args: build
    #!/usr/bin/env bash
    set -euo pipefail
    PY="${MAKO_PYTHON:-$HOME/.cache/mako/venv/bin/python}"
    [ -x "$PY" ] || PY="$(command -v python3)"
    PYTHONDONTWRITEBYTECODE=1 "$PY" proofs/verifier/audit_report.py "$@"

# Deterministic simulation testing
sim seed='1': build
    build/bin/mako-sim "{{ seed }}"

# Native microbenchmarks
bench *args: build
    #!/usr/bin/env bash
    set -euo pipefail
    exec build/bin/mako-bench "$@"

# Fetch and execute official public Ethereum / OP Stack test vectors (.cache/vectors/)
vectors: build
    etc/scripts/fetch-vectors.sh

# Hygiene, line/fn limits, leak/secret scanner, zero sorry/admit, no workflows
tidy:
    etc/scripts/tidy.sh

# GPG-signed public commit (no corporate trailers)
commit *args:
    #!/usr/bin/env bash
    set -euo pipefail
    exec etc/scripts/commit.sh "$@"

# Atomic rebase + tidy + verify + test + push to origin/main
push:
    etc/scripts/push-loop.sh

# Print LOC and proof coverage metrics
metrics:
    etc/scripts/metrics.sh

# Full local CI gate
ci: tidy verify test

# Clean build artifacts
clean:
    rm -rf build .cache/verify
