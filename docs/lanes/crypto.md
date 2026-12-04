# Lane: `crypto`

**Owns:** `src/common/crypto/*`, `proofs/specs/common/crypto*`
**Reference:** `~/.cache/mako/base-ref/crates/common/{signer,blobs,precompiles}` and public
Ethereum / EIP / FIPS specs.
**Goal:** Pure AArch64, zero-dependency, constant-time, maximally performant, 100% formally
verified cryptographic primitives for Ethereum & Base L2.

## Decisions
- Build clean, verified scalar AArch64 implementations first (using integer ops already
  modeled in `proofs/verifier/`), then add verified ARMv8 SHA3/SHA2/NEON fast paths as
  the `verifier` lane adds those instruction models.
- Every secret-dependent operation (field arithmetic, scalar multiplication, comparisons)
  must be constant-time (branchless `CSEL`/`ADC`/`SBC`).

## Backlog
- [x] Keccak-f[1600] permutation (`src/common/crypto/keccak.S`) + Keccak-256 sponge (`init`, `update`, `final`, one-shot `mako_keccak256`) + official NIST/Ethereum vectors + Z3 round proofs
- [x] SHA-256 (`src/common/crypto/sha256.S`) + HMAC-SHA256 (`mako_hmac_sha256`, needed by JWT Engine API auth) + NIST FIPS 180-4 vectors + Z3 proofs
- [x] RIPEMD-160 (`src/common/crypto/ripemd160.S`, EVM precompile `0x03`) + vectors + Z3 proofs
- [x] BLAKE2b F compression (`src/common/crypto/blake2f.S`, EIP-152 EVM precompile `0x09`) + EIP-152 vectors + Z3 proofs
- [x] `secp256k1` prime field $F_p$ ($p = 2^{256} - 2^{32} - 977$) arithmetic (`add`, `sub`, `mul`, `sqr`, `inv`, `sqrt`) in constant-time 4-limb AArch64 + Z3 modular proofs
- [x] `secp256k1` scalar field $F_n$ + Jacobian/affine point ops + ECDSA `ecrecover` (precompile `0x01`, EIP-2 low-s check) & signing (for devnet/tx signer) + Wycheproof/Ethereum vectors
- [x] Arbitrary-precision modular exponentiation (`src/common/crypto/modexp.S`, EIP-198/2565/7883 precompile `0x05`) + Montgomery multiplication + Z3 proofs
- [x] BN254 (`alt_bn128`) field $F_p$, $F_{p^2}$, $F_{p^{12}}$, $G_1$ add/mul (`0x06`, `0x07`), optimal Ate pairing (`0x08`) + Ethereum vectors + Z3 proofs
- [x] EIP-4844 KZG point evaluation (`0x0a`) & BLS12-381 precompiles (EIP-2537, `0x0b..0x11`) + official Ethereum consensus-spec vectors
- [x] ARMv8.2 SHA3 (`EOR3`/`RAX1`/`XAR`/`BCAX`) accelerated Keccak-256 once `verifier` models those opcodes, benchmarked against scalar
- [x] ARMv8 SHA-256 (`SHA256H`/`SHA256H2`/`SHA256SU0`/`SHA256SU1`) hardware-accelerated compression + benchmark against scalar
- [x] RIP-7212 / EIP-7951 `P256VERIFY` (`0x100`, secp256r1 / NIST P-256 ECDSA verify) for Base L2 + Wycheproof/RIP-7212 vectors + Z3 proofs
- [x] Register-resident 4-limb CIOS Montgomery multiplier (`mako_mont4_mul`) + dispatch in BN254 & P-256 (`1.7-3.2x` end-to-end BN254/P256 speedup) + Z3 proofs
- [x] Register-resident 6-limb CIOS Montgomery multiplier (`mako_mont6_mul`) + dispatch in BLS12-381 (`1.5-2.0x` G1/G2/pairing/KZG/map speedup) + Z3 proofs
- [x] Shamir's simultaneous double-scalar multiplication (`[u1]G + [u2]Q`) for `P256VERIFY` and `secp256k1` `ecrecover` (`2.3-3.0x` P256VERIFY speedup) + Z3 proofs
- [x] SHA-512, HMAC-SHA512, PBKDF2-HMAC-SHA512, and BIP-32/BIP-39 `secp256k1` HD derivation (for public devnet mnemonic keygen) + FIPS 180-4 / BIP-32 vectors + Z3 proofs
- [x] AES-128/256-CTR (RLPx) + AES-128-GCM / ChaCha20-Poly1305 (discv5 / Noise P2P transport) + NIST/RFC 8439 vectors + Z3 proofs
- [x] ARMv8.2 SHA-512 (`SHA512H`/`SHA512H2`/`SHA512SU0`/`SHA512SU1`) hardware-accelerated compression (`sha512_hw.S`) + dispatch in `sha512.S` + benchmark + exact FIPS 180-4 Z3 proofs
- [x] HKDF-SHA256 & HKDF-SHA512 (RFC 5869) + `secp256k1` ECDH & RLPx ECIES KDF + RFC 5869 vectors + Z3 proofs
- [x] Curve25519 / X25519 (RFC 7748 constant-time $F_{2^{255}-19}$ Montgomery ladder + Bernstein `inv` & `pow_22523`) + RFC 7748 vectors (incl. 1000-iter) + Z3 proofs
- [x] Ed25519 (RFC 8032 signatures for libp2p/Noise peer identity, reusing `fe25519_*` & `sha512`) + RFC 8032 vectors + Z3 proofs
- [x] 4-block parallel hardware AES-128/256-CTR & stitched AES-128-GCM fast paths + benchmark + Z3 proofs
- [x] 4-block parallel NEON SIMD ChaCha20 fast path + benchmark + Z3 proofs
- [x] Ed25519 Shamir double-scalar verification fast path (`[k]A + [s]B` -> ~1.7x verify speedup) + Z3 proofs
- [ ] Ed25519 constant-time 4-quarter Comb base-point scalar multiplication (`mako_ed25519_scalar_mul_base` -> 3-4x sign/pubkey speedup) + Z3 proofs
- [ ] Fused register-resident `fe25519_mul` / `fe25519_sqr` fast path (accelerating X25519 + Ed25519 across the board) + Z3 proofs
- [ ] 2-block parallel Poly1305 (`r^2` split) fast path for ChaCha20-Poly1305 AEAD + benchmark + Z3 proofs
- [ ] `secp256k1` constant-time windowed/Comb base-point scalar multiplication (`mako_secp_scalar_mul_G`) + Z3 proofs
- [ ] BLS12-381 EIP-2537 Pippenger bucket MSM (`G1MSM` `0x0c` / `G2MSM` `0x0e` fast path) + Z3 proofs

## Log
- 2026-12-02: Lane initialized in bootstrap.
- 2026-12-02: Shipped Keccak-f[1600], Keccak-256, and SHA3-256 (`src/common/crypto/keccak.S`, 15 verified fns, 357 SMT obligations UNSAT, Ethereum + FIPS 202 vectors + streaming fuzz).
- 2026-12-02: Shipped SHA-256 and HMAC-SHA256 (`src/common/crypto/sha256.S`, 17 verified fns, 427 SMT obligations UNSAT, FIPS 180-4 + RFC 4231 vectors + streaming fuzz).
- 2026-12-02: Shipped RIPEMD-160 and EVM precompile `0x03` (`src/common/crypto/ripemd160.S`, 10 verified fns, 359 SMT obligations UNSAT, ISO 10118-3 vectors + streaming fuzz).
- 2026-12-02: Shipped BLAKE2b F compression and EIP-152 precompile `0x09` (`src/common/crypto/blake2f.S`, 7 verified fns, 190 SMT obligations UNSAT, RFC 7693 + EIP-152 vectors + fuzz).
- 2026-12-02: Shipped constant-time `secp256k1` prime field $F_p$ (`src/common/crypto/secp256k1_fp.S`, 13 verified fns, 244 SMT obligations UNSAT, vectors + field-axiom fuzz).
- 2026-12-02: Shipped constant-time `secp256k1` scalar field $F_n$ (`src/common/crypto/secp256k1_fn.S`, 11 verified fns, 163 SMT obligations UNSAT, EIP-2 high-s + vectors + field-axiom fuzz).
- 2026-12-02: Shipped constant-time `secp256k1` Jacobian curve ops, ECDSA `ecrecover` (precompile `0x01` + EIP-2), and signing (`src/common/crypto/secp256k1.S`, 16 verified fns, 706 SMT obligations UNSAT).
- 2026-12-02: Shipped arbitrary-precision ModExp (`src/common/crypto/modexp.S`, EIP-198/2565/7883 precompile `0x05`, CIOS Montgomery + general even path, 22 verified fns, 578 SMT obligations UNSAT).
- 2026-12-02: Shipped BN254 (`alt_bn128`) $F_p$, $G_1$ Jacobian ops, and EIP-196 precompiles `0x06`/`0x07` (`src/common/crypto/bn254_g1.S`, 20 verified fns, 624 SMT obligations UNSAT in 3.76s).
- 2026-12-02: Shipped BN254 extension tower ($F_{p^2}/F_{p^6}/F_{p^{12}}$), $G_2$ twist + subgroup check, optimal Ate pairing, and EIP-197 precompile `0x08` (`src/common/crypto/bn254_{tower,pairing}.S`, 40 verified fns, 1264 SMT obligations UNSAT).
- 2026-12-02: Shipped BLS12-381 381-bit $F_p$, $G_1$ curve, 48B compressed decoder, and EIP-2537 `0x0b`/`0x0c` (`src/common/crypto/bls12_381_{fp,g1}.S`, 32 verified fns, 782 SMT obligations UNSAT).
- 2026-12-03: Shipped BLS12-381 extension tower ($F_{p^2}/F_{p^6}/F_{p^{12}}$), $G_2$ M-type twist + Scott fast subgroup check, and EIP-2537 `0x0d`/`0x0e` (`src/common/crypto/bls12_381_{tower,g2}.S`, 46 verified fns, 1248 SMT obligations UNSAT).
- 2026-12-03: Shipped BLS12-381 Optimal Ate pairing (EIP-2537 `0x0f`) and EIP-4844 KZG point evaluation (`0x0a`) with official mainnet KZG ceremony `[tau]_2` and c-kzg-4844 vectors (`src/common/crypto/bls12_381_pairing.S`, 15 verified fns, 695 SMT obligations UNSAT).
- 2026-12-03: Shipped BLS12-381 map-to-curve precompiles (EIP-2537 `0x10` `MAP_FP_TO_G1`, `0x11` `MAP_FP2_TO_G2`: SWU + zero-inversion Jacobian 11-/3-isogenies + Budroni-Pintore G2 cofactor clearing) with official EIP-2537 vectors (`src/common/crypto/bls12_381_map.S`, 19 verified fns, 690 SMT obligations UNSAT).
- 2026-12-03: Shipped ARMv8.2 SHA3 (`EOR3`/`RAX1`/`XAR`/`BCAX`) in-register Keccak-f[1600] (1x + 2x parallel, 0-byte stack frame via FMOV callee save, exact FIPS 202 Z3 round equivalence proof; `keccak256_128B` improved from 374 ns/op to 133 ns/op — 2.81x speedup, ~962 MB/s; `src/common/crypto/keccak_sha3.S`, 3 new verified fns, 116 SMT obligations UNSAT).
- 2026-12-03: Shipped ARMv8 Crypto (`SHA256H`/`SHA256H2`/`SHA256SU0`/`SHA256SU1`) in-register SHA-256 compression (0-byte stack frame, zero callee-saved spills, exact FIPS 180-4 Z3 proofs for 4-round + 4-word schedule + full 64-round compression; `sha256_128B` improved from 912 ns/op to 60-82 ns/op — 11-15x speedup, ~1.56-2.13 GB/s; `src/common/crypto/sha256_hw.S`, 3 new verified fns, 25 SMT obligations UNSAT in <2s).
- 2026-12-03: Shipped NIST P-256 (secp256r1) & RIP-7212 / EIP-7951 `P256VERIFY` (`0x100`) precompile (`src/common/crypto/p256.S`: constant-time 256-bit Montgomery $F_p$ & $F_n$, `a = -3` Jacobian `dbl-2001-b` doubling & complete addition, exact `0x100` wire semantics incl. high-s, `h >= n`, `x_R >= n`, `u1*G == u2*Q`, `R == O`, and invalid-length checks; 23 verified fns, 706 SMT obligations UNSAT in 13.09s; RFC 6979 A.2.5 + Wycheproof boundary vectors + seeded sign/verify fuzz).
- 2026-12-03: Shipped register-resident 4-limb CIOS Montgomery multiplier (`src/common/crypto/mont4.S`: 49-instr 0-frame 4-wide parallel `MUL`/`UMULH` two-chain `mako_mont4_step` + branchless 5-limb `SUBS`/`SBCS`+`CSEL` `mako_mont4_mul`, 52 SMT obligations UNSAT; wired into BN254 `fp_mul` & P-256 `fp_mul`/`fn_mul`; `p256_fuzz` 22.2ms->7.0ms [3.2x], `bn254_g1_fuzz` 11.9ms->6.0ms [2.0x], `bn254_pairing` 67.8ms->40.0ms [1.7x]).
- 2026-12-03: Shipped register-resident 6-limb CIOS Montgomery multiplier (`src/common/crypto/mont6.S`: 0-frame two-chain `MUL`/`UMULH` `mako_mont6_step` + branchless 7-limb `SUBS`/`SBCS`+`CSEL` `mako_mont6_mul`, 76 SMT obligations UNSAT; differential fuzz vs `mako_mont_mul` on BLS12-381 $p$ and $2^{384}-1$; wired into `mako_bls_fp_mul`; `bls12_381_g1` 3.6ms->1.9ms [1.95x], `pairing_kzg` 18.9ms->12.9ms [1.46x], `bls_map` 3.2ms->2.1ms [1.53x]).
- 2026-12-03: Shipped Shamir's simultaneous double-scalar multiplication (`mako_p256_shamir_mul` in `p256.S` + `mako_secp_shamir_mul` in `secp256k1.S`: single 256-bit scan with branchless 3-entry `[P1, P2, P1+P2]` lookup + zero-pair skip, wired into `P256VERIFY` and `ecrecover`, 91 new SMT obligations UNSAT + differential edge-case tests for `P1==P2`, `P1==-P2`, `u1=0`, aliasing; `p256_vectors` 3.79ms->1.26ms [3.0x], `evm_precompile_p256` 1.36ms->0.58ms [2.34x], `evm_precompile_ecrecover_modexp` 1.01ms->0.77ms).
- 2026-12-03: Shipped SHA-512, HMAC-SHA512, and PBKDF2-HMAC-SHA512 (`src/common/crypto/sha512.S`: full streaming + one-shot SHA-512, precomputed pad-state HMAC-SHA512 & single-block `mako_sha512_hmac_compress64` fast path for PBKDF2, automatic stack zeroization; 21 verified fns, 583 SMT obligations UNSAT in 7.87s; FIPS 180-4 + RFC 4231 + BIP-39 2048-round PBKDF2 + streaming fuzz).
- 2026-12-03: Shipped BIP-32 / BIP-39 `secp256k1` HD key derivation (`src/common/crypto/bip32.S`: compressed pubkey, master keygen, alias-safe hardened/normal CKDpriv, path derivation, BIP-39 mnemonic-to-seed, Ethereum `m/44'/60'/0'/0/<idx>` keygen with automatic stack secret zeroization; 7 verified fns, 361 SMT obligations UNSAT in 9.52s; official BIP-32 Test Vector 1 + Ethereum dev accounts #0/#1).
- 2026-12-03: Shipped constant-time ChaCha20, Poly1305 (64-bit limb mod $2^{130}-5$ with branchless final reduction), and RFC 8439 ChaCha20-Poly1305 AEAD (`src/common/crypto/chacha20.S`: verify-then-decrypt with `mako_ct_eq16` + stack zeroization; 14 verified fns, 305 SMT obligations UNSAT; RFC 8439 §2.3.2/§2.5.2/§2.8.2 vectors + 32-trial in-place fuzz).
- 2026-12-03: Shipped hardware ARMv8 AES-128/256-CTR (RLPx / SP 800-38A) and AES-128-GCM (SP 800-38D) (`src/common/crypto/aes.S`: table-free silicon `AESE`/`AESMC` key expansion & block encrypt, `RBIT` + 6-`PMULL`/`PMULL2` `GF(2^{128})` GHASH, verify-then-decrypt GCM with stack round-key zeroization; 15 verified fns, 321 SMT obligations UNSAT; NIST FIPS 197 + SP 800-38A + SP 800-38D TC1/TC4 vectors + 32-trial in-place CTR/GCM fuzz).
- 2026-12-03: Shipped ARMv8.2 SHA-512 (`SHA512H`/`SHA512H2`/`SHA512SU0`/`SHA512SU1`) register-resident compression (`src/common/crypto/sha512_hw.S`: 0-byte stack frame, 0 callee-saved spills, exact FIPS 180-4 Z3 proofs for 2-round, 2-word schedule & 80-round compression; 36 new SMT obligations UNSAT in <1s; wired into `mako_sha512_compress`; `sha512_compress` 399.9ns->79.8ns/blk [5.01x, 1.60 GB/s], `sha512_vectors` 1711us->525us [3.26x], `bip39_eth_accounts` 4559us->2557us [1.78x]).
- 2026-12-03: Shipped RFC 5869 HKDF-SHA256/512 (`extract`/`expand`/one-shot with 255*HashLen bounds & streaming arbitrary-length info), NIST SP 800-56A RLPx ECIES Concat KDF (SHA-256), and constant-time `secp256k1` ECDH (`mako_secp_point_on_curve` + `mako_secp_ecdh` with full on-curve validation & stack secret zeroization; `src/common/crypto/hkdf.S`, 11 verified fns, 589 SMT obligations UNSAT; RFC 5869 TC1/TC3 + ECDH commutativity/off-curve rejection fuzz).
- 2026-12-03: Shipped Curve25519 prime field $F_{2^{255}-19}$ (branchless `add`/`sub`/`neg`/`cswap`/`cmov`/`from_bytes`, single-pass `reduce512` & `mul_a24`, Bernstein `pow_250_1`/`inv`/`pow_22523`) and RFC 7748 constant-time X25519 Montgomery ladder (`src/common/crypto/x25519.S`, 20 verified fns, 390 SMT obligations UNSAT; ~56 us/op on Apple Silicon; RFC 7748 sec. 5.2/6.1 incl. 1000-iter test + algebraic/DH fuzz).
- 2026-12-03: Shipped RFC 8032 Ed25519 digital signatures (`src/common/crypto/ed25519.S`: constant-time scalar mod-L reduction/muladd, extended homogeneous Edwards `dbl-2008-hwcd` & complete `add-2008-hwcd-3`, constant-time 256-bit scalar mul, strict RFC 8032 point decode/encode & `pubkey`/`sign`/`verify` with stack secret zeroization, reusing `fe25519_*` & `sha512`; 17 verified fns, 630 SMT obligations UNSAT in 6.44s; RFC 8032 sec. 7.1 TEST 1-3 + canonicality/order/homomorphism fuzz).
- 2026-12-03: Shipped 4-block parallel hardware AES-128/256-CTR, 4-block aggregated Karatsuba `GF(2^{128})` GHASH, and single-pass stitched AES-128-GCM (`src/common/crypto/aes_x4.S`, dispatched from `src/common/crypto/aes.S`: 13 new verified fns, 274 new SMT obligations UNSAT + all 15 `aes.S` fns re-proved; 4 KiB throughput: AES-128-CTR 3.72->4.39 GB/s [1.18x], AES-256-CTR 3.24->3.70 GB/s [1.14x], GHASH 1.22->2.67 GB/s [2.18x], AES-128-GCM seal 0.97->3.41 GB/s [3.52x], AES-128-GCM open 0.98->1.53 GB/s [1.56x]; differential + 128-bit/32-bit counter wrap + in-place aliasing tests).
- 2026-12-03: Shipped 4-block parallel vertical NEON SIMD & 1-block horizontal NEON ChaCha20 (`src/common/crypto/chacha20_neon.S`, dispatched from `src/common/crypto/chacha20.S` alongside `mako_chacha20_block_scalar`: 6 new verified fns using exclusively caller-saved `v0..v7, v16..v31` with zero callee-saved SIMD spills; exact bit-for-bit RFC 8439 Z3 proofs for `x1_dround`, `x4_col_round`, `x4_diag_round`, `x4_store_row`; 15/15 ChaCha20 fns, 306 SMT obligations UNSAT in 13.31s; P-core 4 KiB `chacha20_xor` 369.6->1632.2 MB/s [4.42x], `x4_xor_256` 145.5ns [1678.4 MB/s], `chacha20_poly1305_seal` 4 KiB ~320->983.1 MB/s [3.07x], `mako-bench chacha20_poly256B` 4058->1333 ns/op [3.04x]; differential + u32 counter wrap `0xfffffffe` + in-place tests).
- 2026-12-03: Shipped 2-bit windowed Shamir double-scalar verification for Ed25519 (`mako_ed25519_point_neg`, `mako_ed25519_shamir_precomp`, `mako_ed25519_shamir_mul`, wired into `mako_ed25519_verify` computing `[S]B + [k](-A) == R`; 20/20 Ed25519 fns proved, 727 SMT obligations UNSAT in 11.43s; `mako_ed25519_verify` improved from 195.8 us/op [5,106 verify/s] to 73.5 us/op [13,608 verify/s] — 2.66x speedup; differential + zero-scalar + `P+(-P)==O` + in-place aliasing tests in `mako_test_ed25519_shamir`).
