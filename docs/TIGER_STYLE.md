# Assembly TigerStyle in mako

Design goals in strict priority order: **verified safety, minimal LOC, maximal performance**.

## Safety & Verification

- **Prove every function:** no assembly function merges without a passing spec in
  `proofs/specs/` verified by `just verify`.
- **Keep proofs compositional:** decompose complex algorithms (Keccak rounds, secp256k1
  field ops, EVM opcodes, MPT node encoding) into small, pure, verified leaf routines called
  via `BL`. Small functions give both minimal LOC and millisecond Z3 verification times.
- **Explicit bounds everywhere:** every buffer pointer takes an explicit length register;
  every loop carries an explicit upper bound and ranking variant; zero unbounded recursion.
- **Static / arena memory:** pass caller-owned buffers or arena pointers. Never allocate on
  hot paths.
- **TigerStyle assertions:** use `MAKO_TRAP` (`brk #0x1`) for defensive invariants; the
  verifier proves traps are unreachable under valid preconditions while native tests verify
  runtime safety.
- **Size limits (`just tidy`):** lines <= 100 columns; non-test functions <= 90 non-blank
  lines between `FN_BEGIN` and `FN_END`.

## Performance

- **Register-resident hot loops:** keep accumulators in `X0..X15` (and `X19..X28` only when
  spilled once outside the hot loop). Avoid redundant loads/stores.
- **Branchless primitives:** prefer `CSEL`/`CSET`/`CSINC` and bitwise trees for constant-time
  comparisons, hex/RLP classification, and crypto primitives.
- **Hardware acceleration:** use AArch64 `ADDS`/`ADCS`, `UMULH`, `REV`, `CLZ`, `ROR`, and
  ARMv8 NEON/SHA3/AES instructions (once modeled and hardware-tested in `proofs/verifier/`).
- **Measure honestly:** every claimed speedup is backed by `just bench` numbers recorded in
  `docs/BENCHMARKS.md`.

## Naming & Conventions

- Symbols: `mako_<module>_<verb>` (e.g., `mako_u256_add`, `mako_rlp_decode_u64`,
  `mako_evm_step`). Tests: `mako_test_<module>_<case>` in `<module>_test.S`.
- Local labels: `.L<short_unique_name>` (unique per object file for clean loop-invariant
  symbol resolution).
- Always use `include/mako/abi.inc` macros (`FN_BEGIN`, `FN_END`, `SYM`, `ADR_PAGE`,
  `ADD_PAGEOFF`) so code stays portable between macOS ARM64 Mach-O and Linux AArch64 ELF.
- Every `.S` file begins with a short header comment explaining purpose and register ABI.
