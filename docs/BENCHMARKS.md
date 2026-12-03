# Benchmarks & Proof Coverage

All numbers below are measured directly on native Apple Silicon AArch64 (`just bench`,
`just verify`, `just metrics`, `otool -L`). Never extrapolate or fabricate figures.

## Measured Snapshot (v0.2.0 — 2026-12-02)

### Proof Coverage & Binary Footprint

| Metric | Measured Value |
| --- | --- |
| Target architecture | AArch64 (`arm64-apple-darwin`) |
| Runtime dependencies (`otool -L`) | `/usr/lib/libSystem.B.dylib` only (zero third-party deps) |
| Verified function coverage | `644 / 644` (`100.0%`) |
| Machine-checked SMT-LIB2 obligations | `16,707` UNSAT (`0 sorry`, `0 admit`, `63` spec modules) |
| Native assembly tests (`just test`) | `109 / 109` PASS |
| Library assembly LOC (`just metrics`) | `23,272` non-blank lines |
| Test assembly LOC (`just metrics`) | `13,176` non-blank lines |
| Formal proof spec LOC (`just metrics`) | `26,779` lines |

### Native AArch64 Microbenchmarks (`just bench`)

| Benchmark | Iterations | Elapsed Time | Latency / Op | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `u256_add` (`mako_u256_add`) | `1,048,576` | `1.90 ms` | `1.81 ns/op` | `552.1M ops/s` |
| `u256_mul` (`mako_u256_mul`) | `1,048,576` | `20.14 ms` | `19.20 ns/op` | `52.1M ops/s` |
| `u256_udivmod` (`mako_u256_udivmod`) | `65,536` | `228.57 ms` | `3,487.7 ns/op` | `286.7K ops/s` |
| `keccak256_128B` (`mako_keccak256`, 128 B) | `65,536` | `25.76 ms` | `393.0 ns/op` | `325.7 MB/s` |
| `sha256_128B` (`mako_sha256`, 128 B) | `65,536` | `238.98 ms` | `3,646.5 ns/op` | `35.1 MB/s` |
| `secp256k1_fp_mul` (`mako_secp_fp_mul`) | `262,144` | `180.07 ms` | `686.9 ns/op` | `1.46M ops/s` |
| `secp256k1_fp_inv` (`mako_secp_fp_inv`) | `4,096` | `156.28 ms` | `38.16 us/op` | `26.2K ops/s` |
| `rlp_decode_hdr` (`mako_rlp_decode_header`) | `1,048,576` | `3.01 ms` | `2.87 ns/op` | `348.5M ops/s` |
| `mpt_hp_decode` (`mako_mpt_hp_decode`, 33 B) | `1,048,576` | `120.20 ms` | `114.6 ns/op` | `8.72M ops/s` |
| `evm_stack_push_pop` (push+pop pair) | `1,048,576` | `38.55 ms` | `36.77 ns/pair` | `27.2M pairs/s` |
| `dst_l2_slot_200ms` (4-node DST + Keccak) | `64` | `47.0 us` | `734.4 ns/slot` | `272,300x` real-time (vs 200 ms slot / 150 ms seal) |

## Bootstrap Baseline (v0.1.0)

| Metric | Measured Value |
| --- | --- |
| Verified function coverage | `22 / 22` (`100.0%`) |
| Machine-checked SMT-LIB2 obligations | `202` UNSAT (`0 sorry`, `0 admit`) |
| `mako_u256_add` throughput (`1,048,576` ops) | `1.31 ms` (`~1.25 ns/op`, `~800M ops/s`) |
