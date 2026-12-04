# Benchmarks & Proof Coverage

All numbers below are measured directly on native Apple Silicon AArch64 (`just bench`,
`just verify`, `just metrics`, `otool -L`). Never extrapolate or fabricate figures.

## Measured Snapshot (v0.6.0 — 2026-12-03)

### Proof Coverage & Binary Footprint

| Metric | Measured Value |
| --- | --- |
| Target architecture | AArch64 (`arm64-apple-darwin`) |
| Runtime dependencies (`otool -L`) | `/usr/lib/libSystem.B.dylib` only (zero third-party deps) |
| Linked binary sizes | `mako` `377.3 KB`, `mako-sim` `114.9 KB`, `mako-bench` `290.2 KB`, `mako-test` `1.52 MB` |
| Verified function coverage | `3,378 / 3,378` (`100.0%`) |
| Machine-checked SMT-LIB2 obligations | `103,254` UNSAT (`0 sorry`, `0 admit`, `271` spec modules) |
| Native assembly tests (`just test`) | `421 / 421` PASS + `320 / 320` official Ethereum/OP/RFC vectors PASS |
| Library assembly LOC (`just metrics`) | `142,541` non-blank lines |
| Test assembly LOC (`just metrics`) | `78,909` non-blank lines |
| Formal proof spec LOC (`just metrics`) | `141,786` lines |

### Native AArch64 Microbenchmarks (`just bench`, 40 verified benchmarks, median of 3 runs)

| Benchmark | Iterations | Elapsed Time | Latency / Op | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `u256_add` (`mako_u256_add`) | `1,048,576` | `0.87 ms` | `0.83 ns/op` | `1,205M ops/s` |
| `u256_mul` (`mako_u256_mul`) | `1,048,576` | `23.01 ms` | `21.94 ns/op` | `45.6M ops/s` |
| `u256_udivmod` (`mako_u256_udivmod`) | `65,536` | `116.72 ms` | `1,781 ns/op` | `561.5K ops/s` |
| `keccak256_128B` (`mako_keccak256`, ARMv8 SHA3) | `65,536` | `14.16 ms` | `216.1 ns/op` | `592.4 MB/s` |
| `sha256_128B` (`mako_sha256`, ARMv8 SHA2) | `65,536` | `3.84 ms` | `58.56 ns/op` | `2,186 MB/s` |
| `secp256k1_fp_mul` (`mako_secp_fp_mul`) | `262,144` | `5.30 ms` | `20.22 ns/op` | `49.5M ops/s` |
| `secp256k1_fp_inv` (`mako_secp_fp_inv`) | `4,096` | `104.98 ms` | `25.63 us/op` | `39.0K ops/s` |
| `secp256k1_ecrecover` (precompile `0x01`) | `64` | `19.11 ms` | `298.6 us/op` | `3,349 ops/s` |
| `bn254_ecpairing_2p` (EIP-197 2-pair identity) | `4` | `180.00 ms` | `45.00 ms/op` | `22.2 pairings/s` |
| `bls12_381_g1_add` (EIP-2537 G1 add + subchk) | `256` | `7.18 ms` | `28.05 us/op` | `35.7K ops/s` |
| `bls12_381_pairing` (EIP-2537 1-pair full check) | `4` | `6.23 ms` | `1.56 ms/op` | `641.9 pairings/s` |
| `kzg_point_eval_0a` (EIP-4844 mainnet proof) | `4` | `76.87 ms` | `19.22 ms/op` | `52.0 proofs/s` |
| `modexp_rsa2048` (EIP-198/7883 RSA-2048 e=65537) | `256` | `83.59 ms` | `326.5 us/op` | `3,062 ops/s` |
| `blake2f_12rounds` (EIP-152 BLAKE2b compress) | `65,536` | `29.38 ms` | `448.3 ns/op` | `2.23M ops/s` |
| `chacha20_poly256B` (RFC 8439 AEAD 256B+32B) | `65,536` | `23.56 ms` | `359.5 ns/op` | `712.1 MB/s` |
| `blob_vhash_sha256` (EIP-4844 48B->32B vhash) | `65,536` | `1.33 ms` | `20.28 ns/op` | `49.3M hashes/s` |
| `p256_verify_0x100` (RIP-7212 / EIP-7951) | `16` | `3.10 ms` | `193.5 us/op` | `5,167 ops/s` |
| `tee_pcr0_hash` (AWS Nitro PCR0 image hash) | `65,536` | `8.89 ms` | `135.6 ns/op` | `7.37M hashes/s` |
| `kv_journal_rec` (128B checksummed KV enc+dec) | `65,536` | `129.17 ms` | `1.97 us/op` | `507.4K recs/s` |
| `l1_head_walk_8` (8-hop verified L1 chain walk) | `65,536` | `0.71 ms` | `10.77 ns/op` | `92.9M walks/s` |
| `schedule_id_pin` (12-upgrade ScheduleId chain) | `65,536` | `383.86 ms` | `5.86 us/op` | `170.7K pins/s` |
| `rlp_decode_hdr` (`mako_rlp_decode_header`) | `1,048,576` | `1.16 ms` | `1.10 ns/op` | `905.7M ops/s` |
| `mpt_hp_decode` (`mako_mpt_hp_decode`, 33 B) | `1,048,576` | `48.31 ms` | `46.07 ns/op` | `21.7M ops/s` |
| `evm_stack_push_pop` (push+pop pair) | `1,048,576` | `4.18 ms` | `3.99 ns/pair` | `250.9M pairs/s` |
| `http_parse_req` (Engine API POST + JWT) | `262,144` | `46.24 ms` | `176.4 ns/req` | `5.67M req/s` |
| `json_obj_get` (JSON-RPC 2.0 lookup) | `262,144` | `72.65 ms` | `277.1 ns/op` | `3.61M ops/s` |
| `zlib_decompress` (RFC 1950 + Adler-32) | `65,536` | `75.63 ms` | `1,154 ns/op` | `866.6K frames/s` |
| `flz_compress_256B` (OP Stack Fjord FastLZ) | `4,096` | `80.96 ms` | `19.77 us/op` | `13.0 MB/s` |
| `deflate_ht_256B` (O(N) 32 KiB DEFLATE HT) | `2,048` | `66.71 ms` | `32.58 us/op` | `7.9 MB/s` |
| `tx_decode_eip1559` (RLP + Keccak-256 hash) | `65,536` | `29.98 ms` | `457.4 ns/tx` | `2.19M tx/s` |
| `eip2935_ring_slot` (`block_num % 8191`) | `1,048,576` | `1.18 ms` | `1.13 ns/op` | `888.2M ops/s` |
| `eip4788_root_rw` (StateDB journaled R+W) | `65,536` | `2.35 ms` | `35.88 ns/op` | `27.9M ops/s` |
| `eip7702_codec` (23B delegation encode+parse) | `1,048,576` | `1.74 ms` | `1.66 ns/op` | `603.9M ops/s` |
| `dst_l2_slot_200ms` (4-node DST + Keccak) | `64` | `32.5 us` | `508.5 ns/slot` | `393,300x` real-time |
| `proof_dispute_round` (DST + OutputV0 + FDG) | `32` | `96.7 us` | `3.02 us/game` | `330.9K games/s` |
| `dst_l1_reorg_4n` (4-node L1 reorg + rollback) | `16` | `241.2 us` | `15.08 us/run` | `66.3K runs/s` |
| `dst_partition_wal` (asym partition + WAL) | `16` | `209.2 us` | `13.07 us/run` | `76.5K runs/s` |
| `dst_challenge_16e` (16-epoch bond/slash DST) | `16` | `44.6 us` | `2.79 us/run` | `358.9K runs/s` |
| `dst_equivoc_16r` (16-round equivocation DST) | `16` | `11.5 us` | `718.8 ns/run` | `1.39M runs/s` |
| `dst_l2_e2e_16e` (16-epoch full L2 E2E DST) | `16` | `29.1 us` | `1.82 us/run` | `550.1K runs/s` |

## Previous Snapshots

### v0.5.0 (2026-12-03)
- Verified coverage: `2,708 / 2,708` (`100.0%`), `78,213` SMT obligations UNSAT, `349` tests PASS + `258` EF/OP vectors.
- `asm_lib_nonblank_loc=111,142`, `asm_test_nonblank_loc=62,244`, `proof_spec_loc=109,235`.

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
