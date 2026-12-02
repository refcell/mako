# mako

**Assembly all the way down — a minimal-LOC, maximally performant, 100% formally verified
AArch64 assembly rewrite of the public [base/base](https://github.com/base/base) Base L2
node stack.**

- **Pure AArch64 assembly** (`.S` + `include/mako/*.inc`), zero external runtime
  dependencies (links only the kernel OS boundary).
- **100% machine-checked formal verification (`just verify`):** every compiled function in
  `src/` and `bin/` is decoded directly from its assembled 32-bit ARMv8 machine words in
  `.o` object files and formally proven over Z3 bit-vector operational semantics
  (`QF_AUFBV`) for functional correctness, AAPCS64 ABI preservation, memory bounds safety,
  stack alignment, and loop termination — with zero `sorry` or `admit`.
- **Hardware-validated TCB (`just verify-selftest`):** the verifier's AArch64 operational
  semantics are differentially checked against native Apple Silicon hardware execution.
- **Native 200 ms Base L2 blocks:** regular subsecond block builder (200 ms slots, 150 ms
  seal); no flashblocks.
- **Deterministic simulation & seeded fuzzing:** all I/O routes through an injected vtable
  (`src/utilities/io`) with deterministic PRNG (`xoshiro256**`), unit tests, vectors, and
  microbenchmarks.

## Quickstart

Prerequisites: macOS Apple Silicon (or Linux AArch64) with `clang`, `nm`, `objdump`, `just`,
and Python 3 + `z3-solver` (default venv: `~/.cache/mako/venv`).

```sh
just build           # Assemble all AArch64 sources and link binaries in build/bin/
just verify          # 100% coverage machine-checked formal verification over .o machine code
just verify-selftest # Differential check of verifier semantics against native CPU hardware
just test            # Native assembly unit tests, vectors, and deterministic seeded fuzzing
just sim 1           # Deterministic simulation run
just bench           # Native monotonic-clock microbenchmarks
just tidy            # Hygiene, LOC/column limits, zero sorry/admit, public-only leak scan
just ci              # Full local verification gate (tidy + verify + test)
```

## Architecture

`mako` mirrors the public `base/base` architecture in a flat, auto-discovered AArch64
assembly tree with co-located tests and mirrored formal proofs:

| `base/base` layer | `mako` assembly | Formal specs |
| --- | --- | --- |
| `crates/common/*` | `src/common/{primitives,rlp,crypto,consensus,genesis,chains}` | `proofs/specs/common/` |
| `crates/utilities/*` | `src/utilities/{io,time,net,http,json,rpc,jwt,metrics,cli,fmt}` | `proofs/specs/utilities/` |
| `crates/execution/*` | `src/execution/{evm,trie,db,chainspec,txpool,payload,engine,rpc,node}` | `proofs/specs/execution/` |
| `crates/consensus/*` | `src/consensus/{protocol,derive,engine,sequencer,p2p,rpc}` | `proofs/specs/consensus/` |
| `crates/batcher/*` | `src/batcher/*` | `proofs/specs/batcher/` |
| `crates/proof/*` | `src/proof/*` | `proofs/specs/proof/` |
| `bin/*` | `bin/{mako,mako-test,mako-sim,mako-bench}` | `proofs/specs/bin/` |

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md),
[`docs/VERIFICATION.md`](docs/VERIFICATION.md),
[`docs/TIGER_STYLE.md`](docs/TIGER_STYLE.md),
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md), and
[`docs/lanes/README.md`](docs/lanes/README.md).

## License

MIT — see [`LICENSE`](LICENSE).
