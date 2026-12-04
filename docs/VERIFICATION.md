# Formal Verification in mako

Every compiled assembly function in `mako` is machine-checked by `just verify` directly
over its assembled 32-bit AArch64 machine instruction words. Zero unproven functions, zero
`sorry`, and zero `admit` shortcuts are permitted on `main`.

## How Verification Works

1. **Object Extraction (`proofs/verifier/obj_loader.py`):**
   Pure-Python binary Mach-O 64-bit (`MH_MAGIC_64`) and ELF64 (`EM_AARCH64`) object reader
   with zero external `nm`/`objdump` subprocess dependencies: reads every `.o` under
   `build/obj/lib/` and `build/obj/bin/` directly from raw bytes, recovering global text symbol
   bounds, local branch labels (`-Wa,-L` on ELF), Mach-O (`ARM64_RELOC_*`) and Linux ELF
   (`R_AARCH64_*`, incl. `CALL26`, `JUMP26`, `ADR_PREL_PG_HI21`, `ADD_ABS_LO12_NC`,
   `LDST{8,16,32,64,128}_ABS_LO12_NC`, `ADR_GOT_PAGE`, `LD64_GOT_LO12_NC`, `MOVW_UABS_G0..G3`,
   and `sym±addend`), raw 32-bit instruction words (skipping ELF `$d` data pools), and immutable
   read-only section bytes (`__TEXT,__const`, `.rodata`, text literal pools). Unknown relocation
   kinds fail closed.
2. **Bit-Level ARMv8 Decoding (`proofs/verifier/aarch64_decode.py`):**
   Decodes each 32-bit machine word from ARMv8-A encoding bitfields directly (never via
   fragile text disassembly regexes). Unmodeled encodings fail closed immediately.
3. **Exact Bit-Vector Operational Semantics (`proofs/verifier/aarch64_sem.py`):**
   Models `X0..X30`, `XZR`, `SP` (64-bit) and NEON/SIMD `V0..V31` / `Q0..Q31` (128-bit) as Z3
   bit-vectors, `N/Z/C/V` flags per ARMv8 `AddWithCarry` (including `CCMP`/`CCMN`), integer
   widening multiply-accumulate (`SMADDL`/`SMSUBL`/`UMADDL`/`UMSUBL`/`SMULL`/`UMULL`, `CLS`),
   verified bounded jump-table `BR` dispatch (with exhaustive Z3 Control-Flow Integrity proof
   obligation `cfi_br_0x...`), `LDR`/`LDRSW`/`VLDR` literals, `ADR`/`ADRP`+`PAGEOFF` constant-pool
   loads from immutable rodata tables, NEON vector ops (`VLDR`/`VSTR`/`VLDP`/`VSTP`, `VAND`/
   `VBIC`/`VORR`/`VORN`/`VEOR`/`VBSL`/`VBIT`/`VBIF`/`VNOT`, `VADD`/`VSUB`, `VEXT`, `VTBL`/`VTBX`,
   `VREV*`, `FMOV`/`INS`/`UMOV`/`DUP`/`MOVI`), ARMv8.2 Crypto/SHA3 (`EOR3`, `BCAX`, `RAX1`, `XAR`,
   `SHA256H`, `SHA256H2`, `SHA256SU0`, `SHA256SU1`), modular ISA extensions (`isa_ext.py` +
   `isa_crypto.py`: `CRC32*`, `AESE`/`AESD`/`AESMC`/`AESIMC`, `PMULL`/`PMULL2`, `SHA512*`;
   `isa_neon_ext.py`: `SHL`/`USHR`/`SSHR`, `USHL`/`SSHL`, `CMEQ`/`CMGT`/`CMHI`/`CMHS`/`CMTST`,
   `MUL`, `UZP1/2`, `ZIP1/2`, `TRN1/2`, `SMOV`, `INS` elem, `DUP` elem, `UMAXV`/`UMINV`/`ADDV`,
   `VCNT`, `VCLZ`, `VRBIT`, `VABS`, `VNEG`, `S/UMAX`/`S/UMIN`, `SDOT`/`UDOT`, `LD1`/`ST1`;
   `isa_atomics.py`: `DMB`/`DSB`/`ISB`/`CLREX`, `BTI`/`HINT`, `PACIASP`/`AUTIASP`/`XPACLRI`,
   `LDAR`/`STLR`, `LDXR`/`LDAXR`/`STXR`/`STLXR`, `CAS*`, `SWP*`, `LDADD*`/`LDCLR*`/`LDEOR*`/
   `LDSET*`/`LDSMAX*`/`LDSMIN*`/`LDUMAX*`/`LDUMIN*`; `isa_v85.py`: ARMv8.4/v8.5 flag manipulation
   (`CFINV`/`SETF8`/`SETF16`/`RMIF`/`AXFLAG`/`XAFLAG`) and 128-bit pair atomics (`CASP*`/
   `LDXP`/`LDAXP`/`STXP`/`STLXP`); `isa_fp.py` + `isa_fp16.py`: IEEE-754 scalar FP16/FP32/FP64 &
   SIMD vector `.4H`/`.8H`/`.2S`/`.4S`/`.2D` `FADD`/`FSUB`/`FMUL`/`FDIV`/`FMADD`/`FMSUB`/
   `FNMADD`/`FNMSUB`/`FMLA`/`FMLS`/`FMAX`/`FMIN`/`FMAXNM`/`FMINNM`/`FRINTN`/`FRINTP`/`FRINTM`/
   `FRINTZ`/`FRINTA`/`FABS`/`FNEG`/`FSQRT`/`FMOV`/`FCVT`/`FCMP`/`FCMEQ`/`FCMGT`/`FCMGE`/`FCSEL`/
   `SCVTF`/`UCVTF`/`FCVTZS`/`FCVTZU`, plus NEON `SLI`/`SRI`/`SSRA`/`USRA`/`SHRN`/`SSHLL`/`USHLL`;
   `isa_neon_struct.py`: multi-register NEON structure `LD2`/`ST2`/`LD3`/`ST3`/`LD4`/`ST4`,
   `LD1R`/`LD2R`/`LD3R`/`LD4R`, saturating `SQADD`/`UQADD`/`SQSUB`/`UQSUB`/`SQXTN`/`UQXTN`/`SQXTUN`/
   `XTN`, halving `SHADD`/`UHADD`/`SRHADD`/`URHADD`/`SHSUB`/`UHSUB`, and `SABD`/`UABD`/`SABA`/`UABA`;
   `isa_neon_wide.py`: widening long/wide `SADDL`/`UADDL`/`SADDW`/`UADDW`/`SSUBL`/`USUBL`/`SSUBW`/
   `USUBW`/`SMULL`/`UMULL`/`SMLAL`/`UMLAL`/`SMLSL`/`UMLSL`/`SABDL`/`UABDL` (`*2`), pairwise `ADDP`/
   `SMAXP`/`SMINP`/`UMAXP`/`UMINP`/`SADDLP`/`UADDLP`/`SADALP`/`UADALP`, across-vector `SADDLV`/
   `UADDLV`, and signed zero-compares `CMEQ`/`CMGT`/`CMGE`/`CMLT`/`CMLE #0`; `isa_vfp_ext.py`:
   vector FP rounding/minmax/pairwise/zero-cmp/convert `VFMAXNM`/`VFMINNM`/`VFADDP`/`VFMAXP`/
   `VFMINP`/`VFMAXNMP`/`VFMINNMP`/`VFACGT`/`VFACGE`/`VFMULX`/`VFRINT*`/`VFCM*_Z`/`VFMAXV`/
   `VFMINV`/`VFMAXNMV`/`VFMINNMV`/`VFCVTN`/`VFCVTL` and integer `VMLA`/`VMLS`/`VPMUL`/
   `VSQDMULH`/`VSQRDMULH`; `isa_neon_idx.py`: indexed-element `VFMLA`/`VFMLS`/`VFMUL`/`VFMULX`/
   `VMUL`/`VMLA`/`VMLS`/`VSQDMULH`/`VSQRDMULH`, widening indexed `VSMULL`/`VUMULL`/`VSMLAL`/
   `VUMLAL`/`VSMLSL`/`VUMLSL`/`VSQDMULL`/`VSQDMLAL`/`VSQDMLSL` (`*2`), and rounding/saturating shifts
   `VSRSHR`/`VURSHR`/`VSRSRA`/`VURSRA`/`VSQSHL`/`VUQSHL`/`VSQSHLU`/`VRSHRN`/`VSQSHRN`/`VUQSHRN`/
   `VSQSHRUN`/`VSQRSHRN`/`VUQRSHRN`/`VSQRSHRUN`; `isa_fp_cvt.py`: directed FP-to-int
   `FCVT{A,M,N,P}{S,U}` scalar/vector FP16/32/64, `FRINTI`/`FRINTX`, and ARMv8.5 `FRINT32{Z,X}`/
   `FRINT64{Z,X}` scalar/vector, plus bit-exact sNaN parity on `FMAXNM`/`FMINNM`;
   `isa_neon_scalar.py`: ARMv8.3 `FJCVTZS`, scalar/vector/GPR fixed-point `SCVTF`/`UCVTF`/`FCVTZS`/
   `FCVTZU #fbits` across FP16/32/64, and AdvSIMD scalar 3-same, 2-reg misc, pairwise, and shift-imm),
   with sound `QF_BV`-proven mod-$2^{64}$ read-over-write simplification.
4. **Universal Safety + Functional Refinement (`proofs/verifier/spec_api.py`):**
   For every function `f`, Z3 proves `UNSAT` on the negation of:
   - **Memory safety:** every `LDR`/`STR`/`LDP`/`STP` address lies within the stack frame
     `[sp_0 - stack_limit, sp_0)` or an explicitly declared readable/writable `MemRegion`.
   - **AAPCS64 ABI preservation:** `X19..X30`, `SP`, and callee-saved SIMD `D8..D15` equal their
     entry values on every return path, and `SP` is 16-byte aligned at every `BL`/`BLR`.
   - **Trap unreachability:** any `BRK` trap instruction is proven unreachable under `precond`.
   - **Total loop correctness:** unbounded or large loops supply a `LoopInvariant` with:
     - Base case (`entry -> I`),
     - Inductive preservation (`I ∧ guard -> I'`), and
     - Strictly decreasing unsigned ranking variant (`I ∧ guard -> variant' < variant`),
       guaranteeing termination with zero infinite loops.
   - **Compositional calls:** calling an already-proved function via `@contract("fn_name")` (or
     a per-spec `call_handler`) checks its precondition at the call site and applies its proven
     postcondition + AAPCS64 caller-saved clobbering (`contract_return`). `verify.py` enforces
     that every `@contract` has a matching verified `ProofSpec` and that `@contract` call graphs
     form an acyclic DAG (rejecting circular self-calls or mutual recursion).
   - **Functional postcondition:** exact equivalence to the mathematical / protocol spec for
     all possible bit-vector inputs.
   - **Frame & slice/quantifier helpers (`spec_api.py`):** `assert_only_modified(e, r, regions)`
     (quantifier-free Skolemized `QF_AUFBV` frame condition), `mem_frame_forall` (quantified
     `AUFBV` frame invariant for loops), `slice_eq`, `slice_zero`, `slice_forall`, `slice_exists`,
     `regions_disjoint`, `mem_unchanged`, and `load_be`/`load_u256_be`. Obligations containing
     quantifiers automatically select `AUFBV` with `expand_select_store` and conjunct splitting.
5. **100% Coverage Gate (`proofs/verifier/verify.py`):**
   Fails if ANY compiled global text symbol lacks a spec, or if any spec has no matching
   compiled symbol. Passing `--emit-smt2` lowers non-portable Z3 rotate ops into pure SMT-LIB 2.6
   `QF_BV` (`smt2_cert.lower_portable_smt2`), selects the tightest SMT-LIB 2.6 logic (`QF_BV`,
   `QF_UFBV`, `QF_AUFBV`, `AUFBV`, `QF_BVFP`, `QF_UFBVFP`, `QF_AUFBVFP`, `AUFBVFP`), and exports
   standalone obligations into `.cache/verify/smt2/` with a tamper-evident v2 SHA-256 Merkle
   `manifest.json` (`smt2_cert.py`) binding every certificate, logic, symbol digest, and Z3 version
   (`bundle_sha256`). `--pack-smt2 <file.tar.gz>` packs a bit-reproducible archive, `--audit-smt2`
   runs the comment/string-aware SMT-LIB 2.6 S-expression hygiene & solver-portability auditor, and
   `--check-smt2` / `--check-archive <file.tar.gz>` enforce fail-closed manifest/version/archive
   integrity (rejecting missing manifests, version downgrades, duplicate tar entries, forbidden
   meta-commands, and vacuous `(assert false)` / `(assert (not true))` shortcuts) and independently
   re-check every `.smt2` certificate in isolated `z3.Context("proof", True)` workers while auditing
   the Z3 proof DAG (`verify_z3_proof_object`) to confirm `false` is derived solely from the script's
   non-trivial assertions with zero `PR_UNDEF` steps.
   Verification runs in parallel across CPU cores (`ProcessPoolExecutor` with an automatic
   stdio pipe-worker fallback for restricted sandboxes) using Longest-Processing-Time (LPT)
   scheduling and a sound SHA-256 incremental proof cache (`.cache/verify/cache.json`) keyed
   on the verifier source, Z3 version, `.o` binary, and spec files (`--no-cache` / `-j N`).
   Passing `--profile` prints the top 15 slowest functions, `--profile-fn <name>` runs a detailed
   per-obligation Z3 & `SymMem` diagnostic profile, and `--cross-elf` cross-assembles all `src/`
   and `bin/` sources to Linux AArch64 ELF64 objects (`-Wa,-L`), verifies them under the same
   100% coverage gate, and checks Mach-O vs ELF64 symbol, instruction-count, call-target, and
   obligation-count parity (`--elf-parity` / `just verify-elf --parity-only`).
   `--audit-contracts` (`proofs/verifier/gen_contract.py`) audits full-repo call-graph contract
   soundness (0 orphans, 0 recursive cycles, 100% BL coverage, transitive stack bounds),
   `--check-contracts` / `just verify-contracts` (`proofs/verifier/check_contracts.py`) Z3-proves
   behavioral-subtyping soundness (`Pre_contract => Pre_callee`, `Pre && Post => Post_contract`,
   memory frame, and ABI preservation) for every `@contract` and probes every `call_handler` edge,
   `--gen-contract <name>` emits ready-to-use `@contract` templates from decoded machine words,
   `--check-vacuity` / `just verify-vacuity` (`proofs/verifier/check_vacuity.py`) Z3 SAT-verifies
   every entry precondition, memory region layout, and `LoopInvariant` against vacuous contradictions
   (emitting minimal Z3 unsat cores on any failure; `verify_function` itself also fails closed at
   `steps == 0` on any UNSAT entry or `LoopInvariant`, and `LoopInvariant` rejects non-int register
   indices at construction), and `--report` / `just verify-report`
   (`proofs/verifier/audit_report.py`) emits a complete JSON/Markdown proof-coverage, ISA-plugin
   histogram, call-graph, and TCB SHA-256 audit report.

## Trusted Computing Base (TCB) & Hardware Self-Test

The TCB consists of:
- `proofs/verifier/aarch64_decode.py` + `aarch64_sem.py` (ARMv8 ISA semantics),
- `z3` SMT solver (5.4.x),
- The minimal OS syscall shims (`src/arch/aarch64/os_darwin.S`, `os_linux.S`), which are
  verified to contain at most 8 instructions of pure constant setup + OS branch/syscall.

To shrink the ISA-modeling risk, `just verify-selftest` (`proofs/verifier/selftest_cpu.py` +
`fuzz_isa_cpu.py`) links compiled assembly into a native shared library and differentially tests
our formal AArch64 operational semantics directly against real Apple Silicon hardware execution
across randomized + boundary inputs covering 100% of executable decoded opcodes (531 opcodes,
GPRs, NZCV flags, memory, jump-table `BR`, rodata, NEON, structure LD2-4/ST2-4/LD1R-4R, Crypto, LSE,
LL/SC, CASP/LDXP/STXP, v8.5 flag-ops, PAC/BTI, scalar & SIMD FP16/32/64, directed FCVT/FRINT32/64,
scalar-SIMD, fixed-point `#fbits`, and `FJCVTZS`).
`proofs/verifier/test_soundness.py` (invoked by `just verify-selftest`) runs 78 fail-closed checks
verifying that memory OOB, rodata writes, stack overflow, callee-saved GPR/SIMD clobbers, misaligned
`SP` at `BL`, reachable `BRK`, broken loop base/step/variant, frame leaks, circular `@contract`s,
OOB `BR` CFI, unmodeled words, invalid objects, cross-target ABI mismatches (`SymState.obj_format`),
tampered/shortcut `.smt2` certificates & archives, and unsound `QF_LIA`/array-abstraction wraparound
or aliasing fallacies are all rejected.
