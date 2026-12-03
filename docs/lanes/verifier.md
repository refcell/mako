# Lane: `verifier`

**Owns:** `proofs/verifier/*`, `docs/VERIFICATION.md`
**Goal:** Expand the AArch64 machine-code formal verifier to cover every ISA extension used
by `mako` (integer, NEON/SIMD, SHA3, SHA2, AES, atomics), make verification blazingly fast
across hundreds of functions, and continuously strengthen TCB hardware validation.

## Decisions
- Direct machine-word decoding from compiled Mach-O/ELF `.o` files (`obj_loader.py` +
  `aarch64_decode.py`) backed by Z3 `QF_AUFBV` bit-vector semantics (`aarch64_sem.py`).
- Sound `QF_BV`-proven mod-$2^{64}$ interval disjointness in `SymMem` keeps proofs fast
  without sacrificing soundness.

## Backlog
- [x] Core AArch64 integer decoder + Z3 operational semantics + 100% coverage gate (`verify.py`)
- [x] Inductive `LoopInvariant` + strictly decreasing ranking variant + compositional `BL` contracts
- [x] Initial Apple Silicon hardware differential self-test (`selftest_cpu.py`, 64 checks)
- [x] Parallelize `verify.py` across CPU cores (`ProcessPoolExecutor`) + incremental `.o`/spec hash cache
- [x] Add `CCMP`/`CCMN`, `LDR` literal, `ADR`/`ADRP` constant-pool loads from `__TEXT,__const` rodata tables
- [x] Add AArch64 128-bit NEON/SIMD registers (`V0..V31`, `Q0..Q31`), `LDR/STR/LDP/STP` Q-regs, `EOR/AND/ORR/BIC/EXT/TBL` vector semantics
- [x] Add ARMv8.2 Crypto/SHA3 instructions (`EOR3`, `RAX1`, `XAR`, `BCAX`, `SHA256H`, `SHA256H2`, `SHA256SU0`, `SHA256SU1`) so `crypto` lane gets hardware-accelerated verified Keccak/SHA256
- [x] Add automatic compositional contract registry (`@contract("fn_name")`) so callers reuse proven callee contracts without repeating hand-written `call_handler` boilerplate
- [x] Add Z3 proof-certificate verification mode (`--check-smt2` re-verifying emitted `.smt2` files cleanly) and automatic `just verify-selftest` instruction-level random fuzzing covering every decoded opcode on real Apple Silicon hardware
- [x] Add frame-condition helper (`assert_only_modified(regions)`) and array/slice quantifier helpers for RLP, EVM, MPT, and derivation proofs
- [ ] Add Linux ELF `R_AARCH64_*` relocation support in `obj_loader.py` and verify cross-assembled Linux ELF objects

## Log
- 2026-12-02: Bootstrap landed — 22/22 functions (100.0%), 202 SMT obligations UNSAT, 64 CPU differential checks passing.
- 2026-12-02: Parallelized `verify.py` (ProcessPoolExecutor + pipe-worker sandbox fallback, LPT scheduling) and added SHA-256 incremental `.o`/spec/engine proof cache (cold 12.76s -> 2.16s, warm 0.11s).
- 2026-12-02: Added `CCMP`/`CCMN` (reg/imm), `LDR`/`LDRSW`/`PRFM` literal, `ARM64_RELOC_ADDEND`, and verified `__TEXT,__const`/`.rodata`/literal-pool loading with `QF_AUFBV` `_is_sat` optimization (selftest: 159 checks).
- 2026-12-02: Added 128-bit NEON/SIMD registers (`V0..V31`, AAPCS64 `D8..D15` preservation), `LDR/STR/LDP/STP` Q/D/S/H/B + literal + `LDNP/STNP`, bitwise/`EXT`/`TBL`/`TBX`/`REV`/`FMOV`/`INS`/`UMOV`/`DUP`/`MOVI` (selftest: 177 checks).
- 2026-12-02: Added ARMv8.2 SHA3 (`EOR3`, `BCAX`, `RAX1`, `XAR`), SHA-256 (`SHA256H`, `SHA256H2`, `SHA256SU0`, `SHA256SU1`), and vector `VADD`/`VSUB` semantics, all verified on Apple Silicon hardware (selftest: 210 checks).
- 2026-12-02: Added `@contract("fn_name")` automatic compositional contract registry, `contract_return` helper, unproved-contract gate, acyclic DAG cycle detection, and contract-aware incremental cache invalidation (selftest: 214 checks).
- 2026-12-02: Added `--check-smt2` Z3 proof-object certificate checker, unique SMT2 emission (`(set-logic QF_AUFBV)` + `manifest.json`), and 100%-opcode Apple Silicon hardware differential fuzzer (`fuzz_isa_cpu.py`, 100 opcodes, 254 checks; caught and fixed real 32-bit `REV` decoder bug).
- 2026-12-02: Added `assert_only_modified`, `mem_frame_forall`, `slice_eq`/`slice_zero`/`slice_forall`/`slice_exists`, `regions_disjoint`, `mem_unchanged`, `load_be`/`load_u256_be`, and automatic `AUFBV` logic selection + conjunct splitting (selftest: 291 checks, 100 opcodes).
- 2026-12-02: Added sound interval-disjointness deduction + incremental `QF_BV` solver cache in `SymMem` and bit-exact simplified `ADD`/`SUB` flags (`mako_addr_from_hex`: 89.1s -> 1.03s, 86x faster; 263/263 functions, 4,811 obligations UNSAT).
