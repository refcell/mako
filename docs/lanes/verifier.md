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
- [x] Add Linux ELF `R_AARCH64_*` relocation support in `obj_loader.py` and verify cross-assembled Linux ELF objects
- [x] Phase 2: Verifier speed & scalability (`QF_BV`-only obligation fast-path, `SymMem` base-canceled disjointness, live cache checkpointing, `--profile` slowest-function report, adaptive auto-jobs)
- [x] Phase 2: Pure-Python Mach-O & ELF64 object reader in `obj_loader.py` (eliminate `nm`/`objdump` subprocess overhead and TCB formatting dependence)
- [x] Phase 2: ARMv8 integer multiply-accumulate & extra ops (`UMULL`/`SMULL`/`UMADDL`/`SMADDL`/`UMSUBL`/`SMSUBL`/`CLS`), plus verified bounded jump-table `BR` dispatch for O(1) EVM opcode tables
- [x] Phase 2: ARMv8.1/v8.2 Crypto & Checksum ISA (`CRC32B/H/W/X`, `CRC32CB/H/W/X`, `AESE`/`AESD`/`AESMC`/`AESIMC`, `PMULL`/`PMULL2`, `SHA512H`/`SHA512H2`/`SHA512SU0`/`SHA512SU1`) + Apple Silicon hardware differential tests
- [x] Phase 2: Extended NEON/SIMD ALU & shuffles (`SHL`/`USHR`/`SSHR`, `CMEQ`/`CMGT`/`CMHI`, `UZP1`/`UZP2`/`ZIP1`/`ZIP2`/`TRN1`/`TRN2`, `LD1`/`ST1`, `SMOV`, `INS` elem-to-elem) + hardware fuzzer coverage
- [x] Phase 2: ARMv8.1 LSE atomics & memory barriers (`DMB`/`DSB`/`ISB`, `LDAR`/`STLR`, `CAS`/`LDADD`/`SWP`/`LDCLR`/`LDSET`) for lock-free ring buffers and concurrent RPC/sequencer state
- [x] Phase 3: ARMv8.0 Exclusive load/store (`LDXR`/`STXR`/`LDAXR`/`STLXR`/`CLREX`) + `BTI` / PAC hints (`PACIASP`/`AUTIASP`/`XPACI`) for ARMv8.0 Linux & hardened ABI compatibility
- [x] Phase 3: Vector population-count & integer math plugin (`CNT`/`VCNT`, `VCLZ`, `VRBIT`, `VABS`, `VNEG`, `VUMAX`/`VUMIN`/`VSMAX`/`VSMIN`, `USHL`/`SSHL` reg-shift, `SDOT`/`UDOT`) + hardware fuzzer coverage
- [x] Phase 3: Cross-architecture full-repo Linux ELF formal verification mode (`verify.py --cross-elf`) assembling and verifying every `src/**/*.S` and `bin/**/*.S` as Linux AArch64 ELF64 objects
- [x] Phase 3: Per-obligation Z3 solver diagnostic profiler (`verify.py --profile-fn <name>`) printing per-obligation logic, AST size, solve latency, and `SymMem` disjointness hit rate
- [x] Phase 4: ARMv8.2 Scalar/Vector FP (`FADD`/`FSUB`/`FMUL`/`FDIV`/`FMADD`/`FCMP`/`SCVTF`/`UCVTF`/`FCVTZS`/`FCVTZU`) + hardware differential fuzzing
- [x] Phase 4: Multi-function call-graph contract soundness checker & auto-generated `@contract` templates (`proofs/verifier/gen_contract.py`)
- [x] Phase 4: Full-repo Linux ELF64 formal verification sweep + Mach-O vs ELF64 obligation-count parity check (`cross_elf.py --parity-only` / `verify.py --elf-parity` / `just verify-elf`)
- [x] Phase 5: ARMv8.2 Vector Floating-Point SIMD (`FADD`/`FSUB`/`FMUL`/`FDIV`/`FMLA`/`FMLS`/`FMAX`/`FMIN`/`FABS`/`FNEG`/`FSQRT`/`FCMEQ`/`FCMGT`/`FCMGE`/`FCVTZS`/`FCVTZU`/`SCVTF`/`UCVTF` `.2S`/`.4S`/`.2D`) + hardware differential fuzzing
- [x] Phase 5: Standalone SMT-LIB2 proof-certificate archive & fast regression suite (`smt2_cert.py`, tamper-evident v2 SHA-256 Merkle `manifest.json`, bit-reproducible `.tar.gz` `--pack-smt2` / `--check-archive`)
- [x] Phase 5: ARMv8.4/v8.5 Flag-ops, 128-bit Pair Atomics & Scalar FP Rounding/MinMax (`CFINV`/`SETF8`/`SETF16`/`RMIF`/`AXFLAG`/`XAFLAG`/`CASP*`/`LDXP`/`LDAXP`/`STXP`/`STLXP`/`FMAX`/`FMIN`/`FMAXNM`/`FMINNM`/`FRINTN`/`FRINTP`/`FRINTM`/`FRINTZ`/`FRINTA`) + hardware differential fuzzing
- [ ] Phase 5: Verifier cold-speed pass #3 — profile and optimize top remaining cold functions (`mako_syscfg_check_log_hdr`, `mako_rlp_encode_bytes`, `mako_evm_stack_swap`, `mako_u256_sdivmod`)
- [x] Phase 2: Dedicated fail-closed soundness regression suite (`proofs/verifier/test_soundness.py`) covering every safety, ABI, loop, frame, contract, relocation, and SMT2 tamper vector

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
- 2026-12-02: Added full Linux ELF `R_AARCH64_*` relocation support (`CALL26`, `JUMP26`, `ADR_PREL_*`, `ADD/LDST*_ABS_LO12_NC`, `GOT`, `MOVW_UABS_G0..G3`, `sym±addend`), ELF format detection, post-`SVC` `BRK` in Linux OS shims, and 23 cross-assembled Linux ELF formal proofs (selftest: 314 checks, 100 opcodes). Extended Phase 2 backlog.
- 2026-12-02: Added `QF_BV` pure bit-vector logic fast-path, flattened `And` + base-canceled `SymMem` disjointness index, live cache checkpointing, `--profile`, and adaptive auto-jobs (386/386 cold verify >540s -> 167.94s, 8,987 obligations UNSAT).
- 2026-12-02: Replaced `nm`/`objdump` subprocesses in `obj_loader.py` with a pure-Python Mach-O 64-bit + ELF64 binary parser (60 `.o` files / 534 funcs loaded in 36.9 ms with 100% bit-exact parity).
- 2026-12-02: Added `SMADDL`/`SMSUBL`/`UMADDL`/`UMSUBL` (`SMULL`/`UMULL`), `CLS` (32/64-bit), CFI-verified bounded jump-table `BR` dispatch with Mach-O `SUBTRACTOR`+`UNSIGNED` jump-table patching, and excluded test-only scripts from engine cache hash (selftest: 311 checks, 106 opcodes fuzzed on hardware).
- 2026-12-02: Added standalone fail-closed soundness regression suite (`proofs/verifier/test_soundness.py`, 24 attack vectors: OOB, rodata write, stack overflow, ABI/D8 clobber, SP alignment, BRK, loop base/step/variant, frame leak, contract cycles, BR CFI, bad words/objects, SMT2 tamper; selftest: 335 checks, 106 opcodes).
- 2026-12-02: Added cache-preserving modular ISA extension framework (`isa_ext.py`) + `isa_crypto.py` (`CRC32*`, `CRC32C*`, `AESE`/`AESD`/`AESMC`/`AESIMC`, `PMULL`/`PMULL2`, `SHA512H`/`H2`/`SU0`/`SU1`) with symbolic `AESIMC(AESMC(x)) == x` proof and 124-opcode Apple Silicon differential fuzzing (caught & fixed `SHA512H2` lane order on real hardware).
- 2026-12-02: Added `isa_neon_ext.py` plugin with 24 extended NEON opcodes (`SHL`/`USHR`/`SSHR`, `CMEQ`/`CMGT`/`CMHI`/`CMHS`/`CMTST`, `MUL`, `UZP1/2`/`ZIP1/2`/`TRN1/2`, `SMOV`/`INS`/`DUP`, `UMAXV`/`UMINV`/`ADDV`, `LD1`/`ST1`), symbolic `ZIP`/`UZP` bijection proof, and 148-opcode Apple Silicon differential fuzzing (zero cache invalidation on existing 821 functions).
- 2026-12-02: Added `isa_atomics.py` plugin with 15 barrier/acquire-release/LSE atomic opcodes (`DMB`/`DSB`/`ISB`, `LDAR`/`STLR`, `CAS*`, `SWP*`, `LDADD*`/`LDCLR*`/`LDEOR*`/`LDSET*`/`LDSMAX*`/`LDSMIN*`/`LDUMAX*`/`LDUMIN*`), symbolic CAS+LDADD proof, and 163-opcode Apple Silicon differential fuzzing. Extended Phase 3 backlog.
- 2026-12-02: Added ARMv8.0 LL/SC (`LDXR`/`LDAXR`/`STXR`/`STLXR`/`CLREX`, branching nondeterministically on success/spurious-fail), `BTI`, `HINT`, and `PACIASP`/`AUTIASP`/`XPACLRI` (enforcing paired `SP`-matched `X30` auth) to `isa_atomics.py` (selftest: 365 checks, 173 opcodes fuzzed on hardware).
- 2026-12-02: Added 13 NEON math/bit/dot-product opcodes (`VCNT`, `VCLZ`, `VRBIT`, `VABS`, `VNEG`, `VSMAX`/`VSMIN`/`VUMAX`/`VUMIN`, `VUSHL`/`VSSHL`, `SDOT`/`UDOT`) to `isa_neon_ext.py` with symbolic 64-bit hardware `POPCNT` proof and 186-opcode Apple Silicon differential fuzzing.
- 2026-12-02: Added symbolic-length `SymMem` disjointness + pointer-free `s_idx` (`mako_ring_push_byte` 125s -> 0.55s, 227x; `mako_ring_push` 165s -> 10.4s, 16x; `mako_evm_stack_swap` 223s -> 38s, 6x), Linux ELF `svc` wrapper formal verification (`mako_os_clock_ns`), `verify.py --cross-elf` (`cross_elf.py`, 108/108 ELF64 objs, 1,068/1,068 100% symbol parity), and `verify.py --profile-fn <name>` (`profile_fn.py`). Extended Phase 4 backlog.
- 2026-12-02: Added `isa_fp.py` IEEE-754 scalar FP plugin (20 opcodes: `FADD`/`FSUB`/`FMUL`/`FDIV`, `FMADD`/`FMSUB`/`FNMADD`/`FNMSUB`, `FMOV_V`/`FABS`/`FNEG`/`FSQRT`/`FCVT`, `FCMP`/`FCMP_Z`/`FCSEL`, `SCVTF`/`UCVTF`/`FCVTZS`/`FCVTZU` with exact ARMv8 NaN/overflow saturation), symbolic FP proofs, and 206-opcode Apple Silicon differential fuzzing.
- 2026-12-03: Fixed `_is_sat` soundness (`!= unsat` + 250ms timeout) and added sound monotonicity hypothesis slicing + array-extensionality Lambda beta-reduction in `spec_api.py` (`mako_bfp_fake_exp` >360s -> 3.8s, `mako_trie_nibbles_to_key` 451s -> 14.4s).
- 2026-12-03: Added `proofs/verifier/gen_contract.py` (`verify.py --audit-contracts` & `--gen-contract <name>`): audited all 1,366 compiled functions / 2,315 direct BL edges (0 cycles, 0 orphans, 0 unhandled calls, max DAG depth=17, max transitive stack=9,264B) + 4 new fail-closed checks in `test_soundness.py` (28 checks total).
- 2026-12-03: Added Mach-O vs Linux ELF64 parity gate (`cross_elf.py --parity-only` / `verify.py --elf-parity` / `just verify-elf` & `just verify-audit` recipes): verified 100.0% symbol parity (1,366/1,366), 100% insn-count & call-target parity across all 1,346 platform-independent non-shim funcs (explicitly distinguishing Darwin/Linux `sockaddr_in` helpers), and obligation-count parity on ELF64 proofs. Extended Phase 5 backlog.
- 2026-12-03: Implemented 18 ARMv8.2 Vector Floating-Point SIMD opcodes (`.2S`/`.4S`/`.2D`: `VFADD`, `VFSUB`, `VFMUL`, `VFDIV`, `VFMLA`, `VFMLS`, `VFMAX`, `VFMIN`, `VFABS`, `VFNEG`, `VFSQRT`, `VFCMEQ`, `VFCMGT`, `VFCMGE`, `VSCVTF`, `VUCVTF`, `VFCVTZS`, `VFCVTZU`) in `proofs/verifier/isa_fp.py`, added symbolic 128-bit vector FP proof `selftest_vfp_abs_neg_2d`, and expanded Apple Silicon hardware fuzzing to 224 opcodes.
- 2026-12-03: Built `proofs/verifier/smt2_cert.py` — tamper-evident v2 SHA-256 Merkle `manifest.json` (`bundle_sha256`), bit-reproducible `.tar.gz` proof-certificate archiver (`--pack-smt2`), and fail-closed archive checker (`--check-archive`, `just verify-cert`); expanded `test_soundness.py` to 33 fail-closed checks (including 1-byte tamper, missing/extra file, `(assert false)` shortcut rejection, and bit-reproducibility).
- 2026-12-03: Added `proofs/verifier/isa_v85.py` (11 opcodes: `CFINV`, `SETF8`, `SETF16`, `RMIF`, `AXFLAG`, `XAFLAG`, `CASP*`, `LDXP`, `LDAXP`, `STXP`, `STLXP`) + 9 scalar FP minmax/rounding opcodes (`FMAX`, `FMIN`, `FMAXNM`, `FMINNM`, `FRINTN`/`P`/`M`/`Z`/`A`) in `isa_fp.py`, symbolic 128-bit `CASPAL`+`CFINV` proof `selftest_v85_flags_casp`, expanding Apple Silicon hardware differential fuzzing to **244 opcodes**.
