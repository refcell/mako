# Benchmarks & Proof Coverage

All numbers below are measured directly on native Apple Silicon AArch64 (`just bench`,
`just verify`, `just metrics`, `otool -L`). Never extrapolate or fabricate figures.

## Measured Snapshot (v0.3.0 — 2026-12-02)

### Proof Coverage & Binary Footprint

| Metric | Measured Value |
| --- | --- |
| Target architecture | AArch64 (`arm64-apple-darwin`) |
| Runtime dependencies (`otool -L`) | `/usr/lib/libSystem.B.dylib` only (zero third-party deps) |
| Verified function coverage | `1,075 / 1,075` (`100.0%`) |
| Machine-checked SMT-LIB2 obligations | `30,082` UNSAT (`0 sorry`, `0 admit`, `98` spec modules) |
| Native assembly tests (`just test`) | `162 / 162` PASS + `69 / 69` Ethereum Foundation vectors PASS |
| Library assembly LOC (`just metrics`) | `40,771` non-blank lines |
| Test assembly LOC (`just metrics`) | `20,281` non-blank lines |
| Formal proof spec LOC (`just metrics`) | `43,657` lines |

### Native AArch64 Microbenchmarks (`just bench`)

| Benchmark | Iterations | Elapsed Time | Latency / Op | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `u256_add` (`mako_u256_add`) | `1,048,576` | `0.82 ms` | `0.78 ns/op` | `1.28B ops/s` |
| `u256_mul` (`mako_u256_mul`) | `1,048,576` | `15.99 ms` | `15.25 ns/op` | `65.6M ops/s` |
| `u256_udivmod` (`mako_u256_udivmod`) | `65,536` | `78.86 ms` | `1,203 ns/op` | `831.1K ops/s` |
| `keccak256_128B` (`mako_keccak256`, 128 B) | `65,536` | `28.03 ms` | `427.7 ns/op` | `299.3 MB/s` |
| `sha256_128B` (`mako_sha256`, 128 B) | `65,536` | `59.92 ms` | `914.2 ns/op` | `140.0 MB/s` |
| `secp256k1_fp_mul` (`mako_secp_fp_mul`) | `262,144` | `7.57 ms` | `28.89 ns/op` | `34.6M ops/s` |
| `secp256k1_fp_inv` (`mako_secp_fp_inv`) | `4,096` | `33.39 ms` | `8.15 us/op` | `122.7K ops/s` |
| `secp256k1_ecrecover` (precompile `0x01`) | `64` | `28.48 ms` | `445.0 us/op` | `2,247 ops/s` |
| `rlp_decode_hdr` (`mako_rlp_decode_header`) | `1,048,576` | `1.38 ms` | `1.31 ns/op` | `761.4M ops/s` |
| `mpt_hp_decode` (`mako_mpt_hp_decode`, 33 B) | `1,048,576` | `12.93 ms` | `12.33 ns/op` | `81.1M ops/s` |
| `evm_stack_push_pop` (push+pop pair) | `1,048,576` | `3.93 ms` | `3.75 ns/pair` | `266.8M pairs/s` |
| `http_parse_req` (Engine API POST + JWT) | `262,144` | `29.84 ms` | `113.8 ns/req` | `8.79M req/s` |
| `json_obj_get` (JSON-RPC 2.0 lookup) | `262,144` | `23.96 ms` | `91.4 ns/op` | `10.9M ops/s` |
| `zlib_decompress` (RFC 1950 + Adler-32) | `65,536` | `15.04 ms` | `229.5 ns/op` | `4.36M frames/s` |
| `tx_decode_eip1559` (RLP + Keccak-256 hash) | `65,536` | `36.39 ms` | `555.2 ns/tx` | `1.80M tx/s` |
| `dst_l2_slot_200ms` (4-node DST + Keccak) | `64` | `45.7 us` | `713.5 ns/slot` | `280,300x` real-time (vs 200 ms slot) |
| `proof_dispute_round` (DST + OutputV0 + FDG + Bonds) | `32` | `162.3 us` | `5.07 us/game` | `197.2K games/s` |

## Previous Snapshots

### v0.2.0 (2026-12-02)
- Verified coverage: `644 / 644` (`100.0%`), `16,707` SMT obligations UNSAT, `109` tests PASS.
- `asm_lib_nonblank_loc=23,272`, `asm_test_nonblank_loc=13,176`, `proof_spec_loc=26,779`.

### Bootstrap Baseline (v0.1.0)
- Verified coverage: `22 / 22` (`100.0%`), `202` SMT obligations UNSAT (`0 sorry`, `0 admit`).
- `mako_u256_add` throughput (`1,048,576` ops): `1.31 ms` (`~1.25 ns/op`, `~800M ops/s`).
