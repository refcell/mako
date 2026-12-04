# Benchmarks & Proof Coverage

All numbers below are measured directly on native Apple Silicon AArch64 (`just bench`,
`just verify`, `just metrics`, `otool -L`). Never extrapolate or fabricate figures.

## Measured Snapshot (v0.7.0 — 2026-12-04)

### Proof Coverage & Binary Footprint

| Metric | Measured Value |
| --- | --- |
| Target architecture | AArch64 (`arm64-apple-darwin`) |
| Runtime dependencies (`otool -L`) | `/usr/lib/libSystem.B.dylib` only (zero third-party deps) |
| Linked binary sizes | `mako` `523.7 KB`, `mako-sim` `163.3 KB`, `mako-bench` `371.3 KB`, `mako-test` `1.95 MB` |
| Verified function coverage | `4,183 / 4,183` (`100.0%`) |
| Machine-checked SMT-LIB2 obligations | `130,342` UNSAT (`0 sorry`, `0 admit`, `315` spec modules) |
| Native assembly tests (`just test`) | `506 / 506` PASS + `385 / 385` official Ethereum/OP/RFC vectors PASS |
| Library assembly LOC (`just metrics`) | `178,765` non-blank lines |
| Test assembly LOC (`just metrics`) | `101,658` non-blank lines |
| Formal proof spec LOC (`just metrics`) | `179,304` lines |

### Native AArch64 Microbenchmarks (`just bench`, 51 verified benchmarks, median of 3 runs)

| Benchmark | Iterations | Elapsed Time | Latency / Op | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `u256_add` (`mako_u256_add`) | `1,048,576` | `821.8 us` | `0.78 ns/op` | `1,275.9M ops/s` |
| `u256_mul` (`mako_u256_mul`) | `1,048,576` | `15.38 ms` | `14.67 ns/op` | `68.2M ops/s` |
| `u256_udivmod` (`mako_u256_udivmod`) | `65,536` | `72.80 ms` | `1.11 us/op` | `900.2K ops/s` |
| `keccak256_128B` (`mako_keccak256`, ARMv8 SHA3) | `65,536` | `8.82 ms` | `134.5 ns/op` | `951.4 MB/s` |
| `sha256_128B` (`mako_sha256`, ARMv8 SHA2) | `65,536` | `3.66 ms` | `55.91 ns/op` | `2,289.3 MB/s` |
| `secp256k1_fp_mul` (`mako_secp_fp_mul`) | `262,144` | `4.87 ms` | `18.59 ns/op` | `53.8M ops/s` |
| `secp256k1_fp_inv` (`mako_secp_fp_inv`) | `4,096` | `27.19 ms` | `6.64 us/op` | `150.6K ops/s` |
| `secp256k1_ecrecover` (precompile `0x01`) | `64` | `13.24 ms` | `206.85 us/op` | `4.8K ops/s` |
| `bn254_ecpairing_2p` (EIP-197 2-pair identity) | `4` | `48.64 ms` | `12.16 ms/op` | `82.2 pairings/s` |
| `bls12_381_g1_add` (EIP-2537 G1 add + subchk) | `256` | `6.57 ms` | `25.67 us/op` | `39.0K ops/s` |
| `bls12_381_pairing` (EIP-2537 1-pair full check) | `4` | `4.88 ms` | `1.22 ms/op` | `819.6 pairings/s` |
| `kzg_point_eval_0a` (EIP-4844 mainnet proof) | `4` | `9.79 ms` | `2.45 ms/op` | `408.6 proofs/s` |
| `modexp_rsa2048` (EIP-198/7883 RSA-2048 e=65537) | `256` | `29.39 ms` | `114.81 us/op` | `8.7K ops/s` |
| `blake2f_12rounds` (EIP-152 BLAKE2b compress) | `65,536` | `10.81 ms` | `165.0 ns/op` | `6.1M ops/s` |
| `chacha20_poly256B` (RFC 8439 AEAD 256B+32B) | `65,536` | `20.57 ms` | `313.8 ns/op` | `815.8 MB/s` |
| `blob_vhash_sha256` (EIP-4844 48B->32B vhash) | `65,536` | `1.22 ms` | `18.58 ns/op` | `53.8M hashes/s` |
| `p256_verify_0x100` (RIP-7212 / EIP-7951) | `16` | `2.83 ms` | `177.10 us/op` | `5.6K ops/s` |
| `tee_pcr0_hash` (AWS Nitro PCR0 image hash) | `65,536` | `8.21 ms` | `125.3 ns/op` | `8.0M hashes/s` |
| `tee_cose_parse` (Nitro COSE_Sign1 + CRL allow) | `65,536` | `480.2 us` | `7.33 ns/op` | `136.5M ops/s` |
| `psrv_session_id` (Keccak-256 ProverSession ID) | `65,536` | `9.20 ms` | `140.3 ns/op` | `7.1M ids/s` |
| `zk_plonk_seal` (SP1 PLONK on-chain seal enc) | `65,536` | `1.22 ms` | `18.63 ns/op` | `53.7M seals/s` |
| `kv_journal_rec` (128B checksummed KV enc+dec) | `65,536` | `36.12 ms` | `551.1 ns/op` | `1.8M recs/s` |
| `l1_head_walk_8` (8-hop verified L1 chain walk) | `65,536` | `632.0 us` | `9.64 ns/op` | `103.7M walks/s` |
| `schedule_id_pin` (12-upgrade ScheduleId chain) | `65,536` | `107.43 ms` | `1.64 us/op` | `610.0K pins/s` |
| `rlp_decode_hdr` (`mako_rlp_decode_header`) | `1,048,576` | `1.09 ms` | `1.04 ns/op` | `958.0M ops/s` |
| `mpt_hp_decode` (`mako_mpt_hp_decode`, 33 B) | `1,048,576` | `11.41 ms` | `10.88 ns/op` | `91.9M ops/s` |
| `list_walker_idx` (MPT ListWalker RLP idx+reord) | `262,144` | `797.6 us` | `3.04 ns/op` | `328.7M ops/s` |
| `hsvc_hint_parse` (Host 13-HintType inline parse) | `262,144` | `459.6 us` | `1.75 ns/op` | `570.3M ops/s` |
| `cdrv_attempt_step` (Challenger attempt init+need) | `262,144` | `467.7 us` | `1.78 ns/op` | `560.5M ops/s` |
| `triedb_holocene` (Holocene 9B extra_data R+W) | `262,144` | `400.2 us` | `1.53 ns/op` | `655.1M ops/s` |
| `wrpc_req_build` (`debug_executionWitness` JSON) | `65,536` | `2.54 ms` | `38.81 ns/req` | `25.8M reqs/s` |
| `rcache_lru_get` (Reorg-checked LRU put+get) | `65,536` | `6.11 ms` | `93.27 ns/op` | `10.7M ops/s` |
| `evm_stack_push_pop` (push+pop pair) | `1,048,576` | `3.84 ms` | `3.66 ns/pair` | `273.2M pairs/s` |
| `http_parse_req` (Engine API POST + JWT) | `262,144` | `26.38 ms` | `100.6 ns/req` | `9.9M reqs/s` |
| `json_obj_get` (JSON-RPC 2.0 lookup) | `262,144` | `23.02 ms` | `87.81 ns/op` | `11.4M ops/s` |
| `zlib_decompress` (RFC 1950 + Adler-32) | `65,536` | `14.53 ms` | `221.7 ns/op` | `4.5M frames/s` |
| `flz_compress_256B` (OP Stack Fjord FastLZ) | `4,096` | `35.51 ms` | `8.67 us/op` | `29.5 MB/s` |
| `deflate_ht_256B` (O(N) 32 KiB DEFLATE HT) | `2,048` | `5.67 ms` | `2.77 us/op` | `92.4 MB/s` |
| `tx_decode_eip1559` (RLP + Keccak-256 hash) | `65,536` | `18.74 ms` | `286.0 ns/tx` | `3.5M tx/s` |
| `eip2935_ring_slot` (`block_num % 8191`) | `1,048,576` | `819.5 us` | `0.78 ns/op` | `1,279.6M ops/s` |
| `eip4788_root_rw` (StateDB journaled R+W) | `65,536` | `2.16 ms` | `32.91 ns/op` | `30.4M ops/s` |
| `eip7702_codec` (23B delegation encode+parse) | `1,048,576` | `1.60 ms` | `1.53 ns/op` | `653.9M ops/s` |
| `dst_l2_slot_200ms` (4-node DST + Keccak) | `64` | `30.4 us` | `474.6 ns/slot` | `421,399x real-time` |
| `proof_dispute_round` (DST + OutputV0 + FDG) | `32` | `95.0 us` | `2.97 us/game` | `336.7K games/s` |
| `dst_l1_reorg_4n` (4-node L1 reorg + rollback) | `16` | `219.6 us` | `13.72 us/run` | `72.9K runs/s` |
| `dst_partition_wal` (asym partition + WAL) | `16` | `196.0 us` | `12.25 us/run` | `81.6K runs/s` |
| `dst_challenge_16e` (16-epoch bond/slash DST) | `16` | `42.0 us` | `2.62 us/run` | `381.3K runs/s` |
| `dst_equivoc_16r` (16-round equivocation DST) | `16` | `11.0 us` | `687.5 ns/run` | `1.5M runs/s` |
| `dst_l2_e2e_16e` (16-epoch full L2 E2E DST) | `16` | `27.6 us` | `1.72 us/run` | `580.0K runs/s` |
| `dst_zkworker_16s` (16-seed ZK prover pool DST) | `16` | `8.8 us` | `552.1 ns/seed` | `1.8M seeds/s` |
| `dst_registrar_16s` (16-seed Nitro CRL+RPC DST) | `16` | `70.8 us` | `4.43 us/seed` | `225.9K seeds/s` |

## Previous Snapshots

### v0.6.0 (2026-12-03)
- Verified coverage: `3,378 / 3,378` (`100.0%`), `103,254` SMT obligations UNSAT, `421` tests PASS + `320` EF/OP vectors.
- `asm_lib_nonblank_loc=142,541`, `asm_test_nonblank_loc=78,909`, `proof_spec_loc=141,786`.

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
