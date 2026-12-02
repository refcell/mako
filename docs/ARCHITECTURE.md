# Architecture

`mako` reimplements the public `base/base` Base L2 node stack in pure AArch64 assembly with
zero external runtime dependencies and 100% machine-checked formal verification.

## Core Design Principles

1. **Zero-gap machine-code verification:**
   Every `.S` file is assembled by the real platform assembler into a Mach-O/ELF `.o` object
   file. `proofs/verifier/verify.py` reads the compiled `.o` symbols and raw 32-bit ARMv8
   instruction words directly, proving functional correctness, AAPCS64 register preservation,
   memory safety, and loop termination on the exact machine code that links into binaries.
2. **Zero external runtime dependencies:**
   All cryptography, RLP, EVM, MPT, JSON, HTTP, JWT, compression, derivation, and batching
   code is pure AArch64 assembly. Only `src/arch/aarch64/os_darwin.S` (Darwin `libSystem`
   tail-call shims) and `src/arch/aarch64/os_linux.S` (direct Linux `svc #0` syscalls) touch
   the host OS.
3. **Injected I/O for Deterministic Simulation Testing (DST):**
   Every networking, disk, clock, and randomness operation flows through the 64-byte
   `IoVtable` (`include/mako/layout.inc`, `src/utilities/io`). Production binaries inject the
   OS kqueue/io_uring backend; `mako-sim` injects a deterministic discrete-event simulator
   driven by `mako_prng_next` (`xoshiro256**`).
4. **Static / arena memory allocation:**
   Pools, EVM stacks/memory arenas, trie node slabs, txpool slots, and channel banks are
   allocated from bounded arenas at startup. Hot paths perform zero dynamic allocation and
   zero unbounded recursion.
5. **Native 200 ms L2 blocks (no flashblocks):**
   Base L2 blocks are full blocks built by a regular payload builder on a 200 ms slot clock
   (150 ms seal deadline). No flashblocks streams or RPC extensions exist anywhere in `mako`.
6. **Zero-conflict auto-discovery:**
   `etc/scripts/build.sh` automatically compiles all `src/**/*.S` files and generates
   `build/test_registry.S` from all `mako_test_*` symbols in `*_test.o`. Likewise,
   `proofs/verifier/verify.py` auto-discovers every `proofs/specs/**/*_spec.py` file and
   enforces 100% function coverage across all library and binary `.o` files.

## Devnet Data Flow (200 ms L2 Cadence)

```
            deposits / batches (calldata, EIP-4844 blobs)
 L1 dev node <──────────── batcher ◄────── L2 sequencer EL (mako node)
      │                                         ▲ Engine API (JWT HS256)
      │ L1 blocks, receipts, blobs              │
      ├────────────────► consensus (sequencer) ─┘ (200 ms blocks, 150 ms seal)
      │
      └────────────────► consensus (verifier) ──► L2 verifier EL (mako node)
```
