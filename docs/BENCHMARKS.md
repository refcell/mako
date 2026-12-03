# Benchmarks & Proof Coverage

All numbers below are measured directly on native Apple Silicon AArch64 (`just bench`,
`just verify`, `just metrics`, `otool -L`). Never extrapolate or fabricate figures.

## Measured Snapshot (v0.4.0 — 2026-12-03)

### Proof Coverage & Binary Footprint

| Metric | Measured Value |
| --- | --- |
| Target architecture | AArch64 (`arm64-apple-darwin`) |
| Runtime dependencies (`otool -L`) | `/usr/lib/libSystem.B.dylib` only (zero third-party deps) |
| Stripped/linked binary sizes | `mako` `35.2 KB`, `mako-sim` `77.5 KB`, `mako-bench` `198.1 KB` |
| Verified function coverage | `1,914 / 1,914` (`100.0%`) |
| Machine-checked SMT-LIB2 obligations | `53,839` UNSAT (`0 sorry`, `0 admit`, `168` spec modules) |
| Native assembly tests (`just test`) | `259 / 259` PASS + `145 / 145` official Ethereum/OP vectors PASS |
| Library assembly LOC (`just metrics`) | `75,256` non-blank lines |
| Test assembly LOC (`just metrics`) | `40,085` non-blank lines |
| Formal proof spec LOC (`just metrics`) | `72,359` lines |

### Native AArch64 Microbenchmarks (`just bench`, median of 3 runs)

| Benchmark | Iterations | Elapsed Time | Latency / Op | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `u256_add` (`mako_u256_add`) | `1,048,576` | `1.69 ms` | `1.62 ns/op` | `619M ops/s` |
| `u256_mul` (`mako_u256_mul`) | `1,048,576` | `26.70 ms` | `25.46 ns/op` | `39.3M ops/s` |
| `u256_udivmod` (`mako_u256_udivmod`) | `65,536` | `88.20 ms` | `1,346 ns/op` | `743.0K ops/s` |
| `keccak256_128B` (`mako_keccak256`, ARMv8 SHA3) | `65,536` | `9.82 ms` | `149.8 ns/op` | `854.5 MB/s` |
| `sha256_128B` (`mako_sha256`, ARMv8 SHA2) | `65,536` | `4.16 ms` | `63.5 ns/op` | `2,016 MB/s` |
| `secp256k1_fp_mul` (`mako_secp_fp_mul`) | `262,144` | `5.66 ms` | `21.59 ns/op` | `46.3M ops/s` |
| `secp256k1_fp_inv` (`mako_secp_fp_inv`) | `4,096` | `40.89 ms` | `9.98 us/op` | `100.2K ops/s` |
| `secp256k1_ecrecover` (precompile `0x01`) | `64` | `31.66 ms` | `494.7 us/op` | `2,021 ops/s` |
| `bn254_ecpairing_2p` (EIP-197 2-pair identity) | `4` | `104.08 ms` | `26.02 ms/op` | `38.4 pairings/s` |
| `bls12_381_g1_add` (EIP-2537 G1 add + subchk) | `256` | `15.59 ms` | `60.90 us/op` | `16.4K ops/s` |
| `p256_verify_0x100` (RIP-7212 / EIP-7951) | `16` | `16.26 ms` | `1.02 ms/op` | `984 ops/s` |
| `rlp_decode_hdr` (`mako_rlp_decode_header`) | `1,048,576` | `1.21 ms` | `1.15 ns/op` | `866.9M ops/s` |
| `mpt_hp_decode` (`mako_mpt_hp_decode`, 33 B) | `1,048,576` | `16.35 ms` | `15.59 ns/op` | `64.1M ops/s` |
| `evm_stack_push_pop` (push+pop pair) | `1,048,576` | `4.36 ms` | `4.16 ns/pair` | `240.3M pairs/s` |
| `http_parse_req` (Engine API POST + JWT) | `262,144` | `29.83 ms` | `113.8 ns/req` | `8.79M req/s` |
| `json_obj_get` (JSON-RPC 2.0 lookup) | `262,144` | `28.25 ms` | `107.8 ns/op` | `9.28M ops/s` |
| `zlib_decompress` (RFC 1950 + Adler-32) | `65,536` | `21.58 ms` | `329.3 ns/op` | `3.04M frames/s` |
| `flz_compress_256B` (OP Stack Fjord FastLZ) | `4,096` | `40.15 ms` | `9.80 us/op` | `26.1 MB/s` |
| `deflate_ht_256B` (O(N) 32 KiB DEFLATE HT) | `2,048` | `9.87 ms` | `4.82 us/op` | `53.1 MB/s` |
| `tx_decode_eip1559` (RLP + Keccak-256 hash) | `65,536` | `26.54 ms` | `405.0 ns/tx` | `2.47M tx/s` |
| `eip2935_ring_slot` (`block_num % 8191`) | `1,048,576` | `1.21 ms` | `1.15 ns/op` | `866.9M ops/s` |
| `dst_l2_slot_200ms` (4-node DST + Keccak) | `64` | `33.1 us` | `517.6 ns/slot` | `386,400x` real-time |
| `proof_dispute_round` (DST + OutputV0 + FDG) | `32` | `99.5 us` | `3.11 us/game` | `321.7K games/s` |
| `dst_l1_reorg_4n` (4-node L1 reorg + rollback) | `16` | `247.3 us` | `15.46 us/run` | `64.7K runs/s` |
| `dst_partition_wal` (asym partition + WAL) | `16` | `219.4 us` | `13.71 us/run` | `72.9K runs/s` |

## Previous Snapshots

### v0.3.0 (2026-12-02)
- Verified coverage: `1,075 / 1,075` (`100.0%`), `30,082` SMT obligations UNSAT, `162` tests PASS + `69` EF vectors.
- `asm_lib_nonblank_loc=40,771`, `asm_test_nonblank_loc=20,281`, `proof_spec_loc=43,657`.
### v0.2.0 (2026-12-02)
- Verified coverage: `644 / 644` (`100.0%`), `16,707` SMT obligations UNSAT, `109` tests PASS.
- `asm_lib_nonblank_loc=23,272`, `asm_test_nonblank_loc=13,176`, `proof_spec_loc=26,779`.

### Bootstrap Baseline (v0.1.0)
- Verified coverage: `22 / 22` (`100.0%`), `202` SMT obligations UNSAT (`0 sorry`, `0 admit`).
- `mako_u256_add` throughput (`1,048,576` ops): `1.31 ms` (`~1.25 ns/op`, `~800M ops/s`).
