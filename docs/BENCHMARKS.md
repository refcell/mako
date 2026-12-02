# Benchmarks & Proof Coverage

All numbers below are measured directly on native Apple Silicon AArch64 (`just bench`,
`just verify`, `just metrics`). Never extrapolate or fabricate figures.

## Bootstrap Baseline (v0.1.0)

| Metric | Measured Value |
| --- | --- |
| Target architecture | AArch64 (`arm64-apple-darwin`) |
| Runtime dependencies (`otool -L`) | `/usr/lib/libSystem.B.dylib` only (zero third-party deps) |
| Verified function coverage | `22 / 22` (`100.0%`) |
| Machine-checked SMT-LIB2 obligations | `202` UNSAT (`0 sorry`, `0 admit`) |
| Verifier hardware CPU differential checks | `64 / 64` PASS |
| Full `just verify` wall time | `~9.4 s` |
| `mako_u256_add` throughput (`1,048,576` ops) | `1.31 ms` (`~1.25 ns/op`, `~800M ops/s`) |

## Upcoming Benchmarks (Owned by `proof-dst-bench` lane)
- U256 mul/div/mod/mulmod vs reference implementations
- Keccak-256 MB/s (scalar vs ARMv8 SHA3/NEON)
- RLP block/tx decode MB/s
- secp256k1 ecrecover ops/sec
- MPT state root updates/sec
- EVM opcode Mgas/s & Base mainnet block replay ms/block
- Full L2 block build latency vs 200 ms slot / 150 ms seal budget
