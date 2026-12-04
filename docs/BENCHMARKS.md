# Benchmarks & Proof Coverage

All numbers below are measured directly on native Apple Silicon AArch64 (`just bench`,
`just verify`, `just metrics`, `otool -L`). Never extrapolate or fabricate figures.

## Measured Snapshot (v0.8.0 — 2026-12-04)

### Proof Coverage & Binary Footprint

| Metric | Measured Value |
| --- | --- |
| Target architecture | AArch64 (`arm64-apple-darwin`) |
| Runtime dependencies (`otool -L`) | `/usr/lib/libSystem.B.dylib` only (zero third-party deps) |
| Linked binary sizes | `mako` `570.6 KB`, `mako-sim` `200.5 KB`, `mako-bench` `437.4 KB`, `mako-test` `2.43 MB` |
| Verified function coverage | `5,021 / 5,021` (`100.0%`) |
| Machine-checked SMT-LIB2 obligations | `160,031` UNSAT (`0 sorry`, `0 admit`, `359` spec modules) |
| Native assembly tests (`just test`) | `592 / 592` PASS + `466 / 466` official Ethereum/OP/RFC vectors PASS |
| Library assembly LOC (`just metrics`) | `218,016` non-blank lines |
| Test assembly LOC (`just metrics`) | `125,199` non-blank lines |
| Formal proof spec LOC (`just metrics`) | `220,184` lines |

### Native AArch64 Microbenchmarks (`just bench`, 63 verified benchmarks, median of 3 runs)

| Benchmark | Iterations | Elapsed Time | Latency / Op | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `u256_add` (`mako_u256_add`) | `1,048,576` | `869.6 us` | `0.83 ns/op` | `1,205.8M ops/s` |
| `u256_mul` (`mako_u256_mul`) | `1,048,576` | `16.79 ms` | `16.01 ns/op` | `62.5M ops/s` |
| `u256_udivmod` (`mako_u256_udivmod`) | `65,536` | `80.78 ms` | `1.23 us/op` | `811.3K ops/s` |
| `keccak256_128B` (`mako_keccak256`, ARMv8 SHA3) | `65,536` | `9.12 ms` | `139.2 ns/op` | `919.6 MB/s` |
| `sha256_128B` (`mako_sha256`, ARMv8 SHA2) | `65,536` | `3.83 ms` | `58.43 ns/op` | `2,190.6 MB/s` |
| `secp256k1_fp_mul` (`mako_secp_fp_mul`) | `262,144` | `1.44 ms` | `5.51 ns/op` | `181.6M ops/s` |
| `secp256k1_fp_inv` (`mako_secp_fp_inv`) | `4,096` | `11.97 ms` | `2.92 us/op` | `342.2K ops/s` |
| `secp256k1_ecrecover` (precompile `0x01`) | `64` | `2.55 ms` | `39.79 us/op` | `25.1K ops/s` |
| `bn254_ecpairing_2p` (EIP-197 2-pair identity) | `4` | `60.80 ms` | `15.20 ms/op` | `65.8 pairings/s` |
| `bls12_381_g1_add` (EIP-2537 G1 add + subchk) | `256` | `5.19 ms` | `20.28 us/op` | `49.3K ops/s` |
| `bls12_381_pairing` (EIP-2537 1-pair full check) | `4` | `4.21 ms` | `1.05 ms/op` | `949.5 pairings/s` |
| `kzg_point_eval_0a` (EIP-4844 mainnet proof) | `4` | `8.28 ms` | `2.07 ms/op` | `483.0 proofs/s` |
| `modexp_rsa2048` (EIP-198/7883 RSA-2048 e=65537) | `256` | `74.53 ms` | `291.13 us/op` | `3.4K ops/s` |
| `blake2f_12rounds` (EIP-152 BLAKE2b compress) | `65,536` | `13.72 ms` | `209.3 ns/op` | `4.8M ops/s` |
| `chacha20_poly256B` (RFC 8439 AEAD 256B+32B) | `65,536` | `60.90 ms` | `929.2 ns/op` | `275.5 MB/s` |
| `blob_vhash_sha256` (EIP-4844 48B->32B vhash) | `65,536` | `1.32 ms` | `20.19 ns/op` | `49.5M hashes/s` |
| `p256_verify_0x100` (RIP-7212 / EIP-7951) | `16` | `895.8 us` | `55.98 us/op` | `17.9K ops/s` |
| `tee_pcr0_hash` (AWS Nitro PCR0 image hash) | `65,536` | `36.57 ms` | `558.1 ns/op` | `1.8M hashes/s` |
| `tee_cose_parse` (Nitro COSE_Sign1 + CRL allow) | `65,536` | `527.3 us` | `8.05 ns/op` | `124.3M ops/s` |
| `nitro_vsock_rw` (Nitro vsock 64B frame R+W) | `65,536` | `1.40 ms` | `21.29 ns/op` | `47.0M frames/s` |
| `nitro_pool_sched` (Nitro enclave pool acq+rel) | `65,536` | `126.8 us` | `1.93 ns/op` | `516.9M leases/s` |
| `psrv_session_id` (Keccak-256 ProverSession ID) | `65,536` | `11.31 ms` | `172.6 ns/op` | `5.8M ids/s` |
| `zk_plonk_seal` (SP1 PLONK on-chain seal enc) | `65,536` | `4.21 ms` | `64.18 ns/op` | `15.6M seals/s` |
| `zkagg_vkey_cont` (SP1 vkey + 2-range continuity) | `65,536` | `2.49 ms` | `37.96 ns/op` | `26.3M checks/s` |
| `zkagg_commit` (SP1 292B packed agg commit) | `65,536` | `68.78 ms` | `1.05 us/op` | `952.8K commits/s` |
| `pcc_rollup_hash` (Base Mainnet 212B config hash) | `65,536` | `38.12 ms` | `581.7 ns/op` | `1.7M hashes/s` |
| `adm_rpc_disp` (Admin RPC parse+disp+encode) | `65,536` | `1.52 ms` | `23.17 ns/req` | `43.2M reqs/s` |
| `dgf_create_cd` (DGF createWithInitData 356B) | `65,536` | `9.86 ms` | `150.5 ns/op` | `6.6M calls/s` |
| `l2p_hint_hash` (L2 oracle hint + 64-hex fmt) | `65,536` | `1.39 ms` | `21.26 ns/op` | `47.0M hints/s` |
| `cadp_sess_id` (Challenger v2 proof session ID) | `65,536` | `9.34 ms` | `142.5 ns/op` | `7.0M ids/s` |
| `cadp_bond_plan` (Challenger 4-game bond planner) | `65,536` | `1.26 ms` | `19.18 ns/op` | `52.1M plans/s` |
| `kv_journal_rec` (128B checksummed KV enc+dec) | `65,536` | `89.01 ms` | `1.36 us/op` | `736.3K recs/s` |
| `l1_head_walk_8` (8-hop verified L1 chain walk) | `65,536` | `1.47 ms` | `22.44 ns/op` | `44.6M walks/s` |
| `schedule_id_pin` (12-upgrade ScheduleId chain) | `65,536` | `245.77 ms` | `3.75 us/op` | `266.7K pins/s` |
| `rlp_decode_hdr` (`mako_rlp_decode_header`) | `1,048,576` | `1.12 ms` | `1.07 ns/op` | `937.2M ops/s` |
| `mpt_hp_decode` (`mako_mpt_hp_decode`, 33 B) | `1,048,576` | `11.94 ms` | `11.38 ns/op` | `87.8M ops/s` |
| `list_walker_idx` (MPT ListWalker RLP idx+reord) | `262,144` | `977.5 us` | `3.73 ns/op` | `268.2M ops/s` |
| `hsvc_hint_parse` (Host 13-HintType inline parse) | `262,144` | `489.6 us` | `1.87 ns/op` | `535.4M ops/s` |
| `cdrv_attempt_step` (Challenger attempt init+need) | `262,144` | `488.8 us` | `1.86 ns/op` | `536.4M ops/s` |
| `triedb_holocene` (Holocene 9B extra_data R+W) | `262,144` | `1.07 ms` | `4.06 ns/op` | `246.1M ops/s` |
| `wrpc_req_build` (`debug_executionWitness` JSON) | `65,536` | `3.50 ms` | `53.34 ns/req` | `18.7M reqs/s` |
| `rcache_lru_get` (Reorg-checked LRU put+get) | `65,536` | `10.04 ms` | `153.3 ns/op` | `6.5M ops/s` |
| `evm_stack_push_pop` (push+pop pair) | `1,048,576` | `4.18 ms` | `3.98 ns/pair` | `251.1M pairs/s` |
| `http_parse_req` (Engine API POST + JWT) | `262,144` | `29.94 ms` | `114.2 ns/req` | `8.8M reqs/s` |
| `json_obj_get` (JSON-RPC 2.0 lookup) | `262,144` | `31.92 ms` | `121.8 ns/op` | `8.2M ops/s` |
| `zlib_decompress` (RFC 1950 + Adler-32) | `65,536` | `27.15 ms` | `414.3 ns/op` | `2.4M frames/s` |
| `flz_compress_256B` (OP Stack Fjord FastLZ) | `4,096` | `69.42 ms` | `16.95 us/op` | `15.1 MB/s` |
| `deflate_ht_256B` (O(N) 32 KiB DEFLATE HT) | `2,048` | `3.03 ms` | `1.48 us/op` | `173.1 MB/s` |
| `tx_decode_eip1559` (RLP + Keccak-256 hash) | `65,536` | `34.52 ms` | `526.7 ns/tx` | `1.9M tx/s` |
| `eip2935_ring_slot` (`block_num % 8191`) | `1,048,576` | `1.16 ms` | `1.10 ns/op` | `905.8M ops/s` |
| `eip4788_root_rw` (StateDB journaled R+W) | `65,536` | `2.29 ms` | `34.88 ns/op` | `28.7M ops/s` |
| `eip7702_codec` (23B delegation encode+parse) | `1,048,576` | `1.74 ms` | `1.66 ns/op` | `603.9M ops/s` |
| `dst_l2_slot_200ms` (4-node DST + Keccak) | `64` | `31.6 us` | `494.1 ns/slot` | `404,743x real-time` |
| `proof_dispute_round` (DST + OutputV0 + FDG) | `32` | `101.2 us` | `3.16 us/game` | `316.0K games/s` |
| `dst_l1_reorg_4n` (4-node L1 reorg + rollback) | `16` | `237.2 us` | `14.83 us/run` | `67.5K runs/s` |
| `dst_partition_wal` (asym partition + WAL) | `16` | `210.3 us` | `13.14 us/run` | `76.1K runs/s` |
| `dst_challenge_16e` (16-epoch bond/slash DST) | `16` | `43.1 us` | `2.69 us/run` | `371.4K runs/s` |
| `dst_equivoc_16r` (16-round equivocation DST) | `16` | `10.9 us` | `682.3 ns/run` | `1.5M runs/s` |
| `dst_l2_e2e_16e` (16-epoch full L2 E2E DST) | `16` | `28.1 us` | `1.76 us/run` | `568.9K runs/s` |
| `dst_zkworker_16s` (16-seed ZK prover pool DST) | `16` | `10.1 us` | `632.8 ns/seed` | `1.6M seeds/s` |
| `dst_registrar_16s` (16-seed Nitro CRL+RPC DST) | `16` | `75.0 us` | `4.69 us/seed` | `213.2K seeds/s` |
| `dst_pipeline_16s` (16-seed Proposer+Bond DST) | `16` | `50.8 us` | `3.18 us/seed` | `314.8K seeds/s` |
| `dst_agg_16s` (16-seed Nitro+ZK-Agg+Admin DST) | `16` | `197.7 us` | `12.35 us/seed` | `80.9K seeds/s` |

## Previous Snapshots

### v0.7.0 (2026-12-04)
- Verified coverage: `4,183 / 4,183` (`100.0%`), `130,342` SMT obligations UNSAT, `506` tests PASS + `385` EF/OP vectors.
- `asm_lib_nonblank_loc=178,765`, `asm_test_nonblank_loc=101,658`, `proof_spec_loc=179,304`.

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
