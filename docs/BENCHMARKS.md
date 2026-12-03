# Benchmarks & Proof Coverage

All numbers below are measured directly on native Apple Silicon AArch64 (`just bench`,
`just verify`, `just metrics`, `otool -L`). Never extrapolate or fabricate figures.

## Measured Snapshot (v0.5.0 — 2026-12-03)

### Proof Coverage & Binary Footprint

| Metric | Measured Value |
| --- | --- |
| Target architecture | AArch64 (`arm64-apple-darwin`) |
| Runtime dependencies (`otool -L`) | `/usr/lib/libSystem.B.dylib` only (zero third-party deps) |
| Stripped/linked binary sizes | `mako` `35.2 KB`, `mako-sim` `82.9 KB`, `mako-bench` `227.3 KB` |
| Verified function coverage | `2,708 / 2,708` (`100.0%`) |
| Machine-checked SMT-LIB2 obligations | `78,213` UNSAT (`0 sorry`, `0 admit`, `230` spec modules) |
| Native assembly tests (`just test`) | `349 / 349` PASS + `258 / 258` official Ethereum/OP/RFC vectors PASS |
| Library assembly LOC (`just metrics`) | `111,142` non-blank lines |
| Test assembly LOC (`just metrics`) | `62,244` non-blank lines |
| Formal proof spec LOC (`just metrics`) | `109,235` lines |

### Native AArch64 Microbenchmarks (`just bench`, 32 verified benchmarks, median of 3 runs)

| Benchmark | Iterations | Elapsed Time | Latency / Op | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `u256_add` (`mako_u256_add`) | `1,048,576` | `0.90 ms` | `0.85 ns/op` | `1,170M ops/s` |
| `u256_mul` (`mako_u256_mul`) | `1,048,576` | `21.26 ms` | `20.28 ns/op` | `49.3M ops/s` |
| `u256_udivmod` (`mako_u256_udivmod`) | `65,536` | `81.53 ms` | `1,244 ns/op` | `803.8K ops/s` |
| `keccak256_128B` (`mako_keccak256`, ARMv8 SHA3) | `65,536` | `11.17 ms` | `170.5 ns/op` | `750.8 MB/s` |
| `sha256_128B` (`mako_sha256`, ARMv8 SHA2) | `65,536` | `4.82 ms` | `73.5 ns/op` | `1,741 MB/s` |
| `secp256k1_fp_mul` (`mako_secp_fp_mul`) | `262,144` | `6.77 ms` | `25.84 ns/op` | `38.7M ops/s` |
| `secp256k1_fp_inv` (`mako_secp_fp_inv`) | `4,096` | `33.62 ms` | `8.21 us/op` | `121.8K ops/s` |
| `secp256k1_ecrecover` (precompile `0x01`) | `64` | `15.01 ms` | `234.6 us/op` | `4,262 ops/s` |
| `bn254_ecpairing_2p` (EIP-197 2-pair identity) | `4` | `53.34 ms` | `13.34 ms/op` | `75.0 pairings/s` |
| `bls12_381_g1_add` (EIP-2537 G1 add + subchk) | `256` | `7.90 ms` | `30.86 us/op` | `32.4K ops/s` |
| `bls12_381_pairing` (EIP-2537 1-pair full check) | `4` | `7.16 ms` | `1.79 ms/op` | `558.6 pairings/s` |
| `kzg_point_eval_0a` (EIP-4844 mainnet proof) | `4` | `14.49 ms` | `3.62 ms/op` | `276.0 proofs/s` |
| `modexp_rsa2048` (EIP-198/7883 RSA-2048 e=65537) | `256` | `33.84 ms` | `132.2 us/op` | `7,565 ops/s` |
| `blake2f_12rounds` (EIP-152 BLAKE2b compress) | `65,536` | `15.33 ms` | `233.9 ns/op` | `4.28M ops/s` |
| `chacha20_poly256B` (RFC 8439 AEAD 256B+32B) | `65,536` | `71.85 ms` | `1,096 ns/op` | `233.5 MB/s` |
| `blob_vhash_sha256` (EIP-4844 48B->32B vhash) | `65,536` | `1.33 ms` | `20.3 ns/op` | `49.2M hashes/s` |
| `p256_verify_0x100` (RIP-7212 / EIP-7951) | `16` | `4.23 ms` | `264.5 us/op` | `3,781 ops/s` |
| `rlp_decode_hdr` (`mako_rlp_decode_header`) | `1,048,576` | `1.16 ms` | `1.10 ns/op` | `905.9M ops/s` |
| `mpt_hp_decode` (`mako_mpt_hp_decode`, 33 B) | `1,048,576` | `16.78 ms` | `16.01 ns/op` | `62.5M ops/s` |
| `evm_stack_push_pop` (push+pop pair) | `1,048,576` | `4.99 ms` | `4.76 ns/pair` | `210.3M pairs/s` |
| `http_parse_req` (Engine API POST + JWT) | `262,144` | `30.27 ms` | `115.5 ns/req` | `8.66M req/s` |
| `json_obj_get` (JSON-RPC 2.0 lookup) | `262,144` | `28.29 ms` | `107.9 ns/op` | `9.27M ops/s` |
| `zlib_decompress` (RFC 1950 + Adler-32) | `65,536` | `18.60 ms` | `283.8 ns/op` | `3.52M frames/s` |
| `flz_compress_256B` (OP Stack Fjord FastLZ) | `4,096` | `42.41 ms` | `10.35 us/op` | `24.7 MB/s` |
| `deflate_ht_256B` (O(N) 32 KiB DEFLATE HT) | `2,048` | `6.22 ms` | `3.04 us/op` | `84.3 MB/s` |
| `tx_decode_eip1559` (RLP + Keccak-256 hash) | `65,536` | `20.18 ms` | `308.0 ns/tx` | `3.25M tx/s` |
| `eip2935_ring_slot` (`block_num % 8191`) | `1,048,576` | `1.16 ms` | `1.10 ns/op` | `905.8M ops/s` |
| `dst_l2_slot_200ms` (4-node DST + Keccak) | `64` | `31.8 us` | `496.1 ns/slot` | `403,100x` real-time |
| `proof_dispute_round` (DST + OutputV0 + FDG) | `32` | `97.1 us` | `3.04 us/game` | `329.5K games/s` |
| `dst_l1_reorg_4n` (4-node L1 reorg + rollback) | `16` | `241.0 us` | `15.06 us/run` | `66.4K runs/s` |
| `dst_partition_wal` (asym partition + WAL) | `16` | `209.5 us` | `13.09 us/run` | `76.4K runs/s` |
| `dst_challenge_16e` (16-epoch bond/slash DST) | `16` | `42.8 us` | `2.68 us/run` | `373.5K runs/s` |

## Previous Snapshots

### v0.4.0 (2026-12-03)
- Verified coverage: `1,914 / 1,914` (`100.0%`), `53,839` SMT obligations UNSAT, `263` tests PASS + `202` EF/OP vectors.
- `asm_lib_nonblank_loc=75,256`, `asm_test_nonblank_loc=40,085`, `proof_spec_loc=72,359`.

### v0.3.0 (2026-12-02)
- Verified coverage: `1,075 / 1,075` (`100.0%`), `30,082` SMT obligations UNSAT, `162` tests PASS + `69` EF vectors.
- `asm_lib_nonblank_loc=40,771`, `asm_test_nonblank_loc=20,281`, `proof_spec_loc=43,657`.

### v0.2.0 (2026-12-02)
- Verified coverage: `644 / 644` (`100.0%`), `16,707` SMT obligations UNSAT, `109` tests PASS.
- `asm_lib_nonblank_loc=23,272`, `asm_test_nonblank_loc=13,176`, `proof_spec_loc=26,779`.

### Bootstrap Baseline (v0.1.0)
- Verified coverage: `22 / 22` (`100.0%`), `202` SMT obligations UNSAT (`0 sorry`, `0 admit`).
- `mako_u256_add` throughput (`1,048,576` ops): `1.31 ms` (`~1.25 ns/op`, `~800M ops/s`).
