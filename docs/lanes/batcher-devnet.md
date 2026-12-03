# Lane: `batcher-devnet`

**Owns:** `src/batcher/*`, `etc/devnet/*`, `docs/DEVNET.md`, `proofs/specs/batcher/*`
**Reference:** `~/.cache/mako/base-ref/crates/batcher/*` and public OP Stack batcher /
devnet specs.
**Goal:** Pure AArch64, 100% formally verified OP Stack batcher (channel builder, pure-ASM
compression, frame splitter, EIP-4844 blob/calldata encoder, submission loop) AND a working
native local 200 ms L2 devnet (`just devnet up && just devnet smoke && just devnet down`).

## Decisions
- Pure assembly compression (zlib/DEFLATE and Brotli framing) with zero external C libraries.
- Devnet uses ONLY the well-known public Ethereum dev mnemonic
  (`test test test test test test test test test test test junk`) and generates runtime
  JWT secrets into git-ignored `.devnet/`.
- Native 200 ms L2 blocks (150 ms seal), zero flashblocks.

## Backlog
- [x] `src/batcher/compress/`: Pure-ASM RFC 1950/1951 zlib/DEFLATE encoder & decoder (stored + fixed Huffman + Adler-32 checksum) + Z3 Adler-32 & round-trip decompression proofs + seeded fuzz
- [x] `src/batcher/compress/`: Pure-ASM Brotli channel byte (`0x01`) framing + uncompressed/static-LZ77 encoder & decoder + Z3 round-trip proofs
- [x] `src/batcher/channel/`: `ChannelBuilder` state machine (accumulates L2 blocks into Singular/SpanBatch, tracks `max_channel_duration`, `target_frame_size`, `sub_safety_margin`, outputs ordered OP Stack frames) + Z3 frame-size bound proofs
- [x] `src/batcher/blob/`: EIP-4844 blob encoder/decoder (4096 field elements x 32 bytes, 31-byte payload packing per field element respecting BLS12-381 modulus `< r` with version byte `0x00`) + Z3 exact bijection & field-bound proofs!
- [x] `src/batcher/submit/`: Batcher L1 submission state machine (tracks pending L1 txs, handles receipt confirmation, gas-price bump on stall, requeue on L1 reorg, safe-head progression) over `IoVtable`
- [x] `etc/devnet/genesis.json` & `rollup.json`: clean public-only devnet genesis (chain ID 901 L2, 900 L1, 200 ms L2 block time, well-known test-junk prefunded accounts)
- [x] `etc/devnet/devnet.just` + `docs/DEVNET.md`: `just devnet up` launches native `mako` L1 dev node + L2 sequencer EL + L2 sequencer CL (200 ms blocks) + batcher + L2 verifier EL/CL
- [x] `just devnet smoke`: verifies L2 produces 200 ms blocks, processes deposits from L1, accepts user txs, batcher submits batches to L1, and verifier derives identical safe L2 block hashes & state roots from L1!

## Phase 2 Backlog (`base/base` Parity, Economics & Deep Devnet)
- [x] `src/batcher/throttle/`: DA backlog throttle controller (matches `base/base/crates/batcher/core/src/throttle.rs`: step, linear, and quadratic DA limit curves + hysteresis bounds) + Z3 monotonicity & bound proofs + seeded fuzz
- [x] `src/batcher/encoder/`: Multi-blob EIP-4844 DA egress packer & calldata-vs-blob fee-economic selector (up to 6 blobs/tx, matches `base/base/crates/batcher/encoder/src/egress.rs`) + Z3 fee-comparison & blob-count bound proofs + fuzz
- [x] `src/batcher/channel/`: Pure-ASM Delta+ `SpanBatch` (`0x01`) encoder (`rel_timestamp`, `l1_origin_num`, `parent_check[20]`, `l1_origin_check[20]`, bitlists, `tx_counts`, uvarints) cross-verified with `src/consensus/protocol/batch.S` + Z3 proofs
- [x] `src/batcher/devnet/`: Upgrade live 200 ms devnet & `just devnet smoke` to use pure-ASM `mako_trie_builder_*` Ethereum MPT state roots, `mako_l1_info_encode` `0x7e` deposit txs, and an L1 reorg + batcher requeue + verifier recovery smoke scenario

## Phase 3 Backlog (Performance, Composer Parity & External Codec Interop)
- [x] `src/batcher/encoder/`: Pure-ASM `BatchComposer` (`SingleBatch 0x00` encoder filtering `0x7e` deposits, matching `base/base/crates/batcher/encoder/src/composer.rs`) cross-verified directly with `src/consensus/protocol/batch.S` `mako_single_batch_decode` + Z3 proofs + fuzz
- [x] `src/batcher/compress/`: O(1) 3-byte hash-table LZ77 full-32KiB-window DEFLATE match finder + Z3 bounds & termination proofs + compression-ratio regression tests
- [x] `src/batcher/submit/`: EIP-4844 blob base fee `fake_exponential` calculator & replacement fee-floor / nonce-resync policy (matches `base/base/crates/utilities/tx-manager/src/blob_fee_policy.rs`) + Z3 overflow & monotonicity proofs
- [x] `etc/devnet/`: External codec interop gate (`brotli -d` + Python `zlib.decompress` on live pure-ASM channel outputs) + multi-blob (`>130KB`) live devnet derivation test in `just devnet smoke`

## Phase 4 Backlog (Full RFC 1951 Dynamic Huffman, Multi-Channel FIFO & Full Stress Parity)
- [x] `src/batcher/encoder/`: Bounded zero-heap `ChannelManager` FIFO queue (up to 8 channels, soft-target/deadline auto-close, frame egress dispatch, safe-head pruning, reorg reset — matches `base/base/crates/batcher/encoder/src/encoder.rs`) + Z3 invariant proofs + seeded fuzz
- [x] `src/batcher/compress/`: Pure-ASM canonical Huffman code-length table builder & RFC 1951 Dynamic Huffman (`BTYPE=2`) decoder support so `mako_zlib_decompress` decodes arbitrary `zlib.compress(level=6)` streams + Z3 bounds & termination proofs
- [x] `src/batcher/devnet/`: Full 100-block 200ms end-to-end pure-ASM stress & parity suite (BatchComposer + SpanBatch + 32KiB-HT DEFLATE + Brotli 0x01 + ChannelBuilder + Multi-Blob DaEgress + ThrottleController + BlobFeePolicy + Consensus Derivation)

## Phase 5 Backlog (`base/base` Core Driver, Admin RPC & Dynamic Huffman Encoder)
- [x] `src/batcher/driver/`: Pure-ASM `BatchDriver` orchestration state machine (matches `base/base/crates/batcher/core/src/{driver.rs,derivation_status.rs,submissions.rs}`: coordinates `ChannelManager`, `ThrottleController`, `BlobFeePolicy`, `DaEgress`, `BatcherSubmitter`, tracks `unsafe`/`safe`/`finalized` L2 heads, pause/resume/flush controls, and atomic L1 reorg recovery) + Z3 invariant proofs + deterministic stress fuzz
- [x] `src/batcher/admin/`: Pure-ASM Batcher Admin JSON-RPC handler (`admin_startBatcher`, `admin_stopBatcher`, `admin_flushBatcher`, `admin_setThrottle`, `admin_setDaType`, `admin_getStatus` — matches `base/base/crates/batcher/admin/src/api.rs`) + Z3 bounds & state-transition proofs
- [ ] `src/batcher/compress/`: Pure-ASM RFC 1951 Dynamic Huffman (`BTYPE=2`) encoder (frequency histogram, <=15-bit canonical code-length builder, RLE `16/17/18` header emitter, optimal Stored/Fixed/Dynamic selector) + Z3 Kraft-inequality & round-trip proofs + ratio benchmark vs Python `zlib`
- [ ] `etc/devnet/`: Wire live batcher admin RPC (`admin_stopBatcher`/`admin_startBatcher`/`admin_flushBatcher`) + `mako_zlib_compress_ht`/`mako_devnet_unpack_channel_auto` checks into `just devnet smoke`

## Log
- 2026-12-02: Bootstrap landed — initial `etc/devnet/devnet.just` scaffold.
- 2026-12-02: Added verified pure-ASM Adler-32 (`src/batcher/compress/adler32.S`) and RFC 1950/1951 table-free DEFLATE Fixed Huffman / LZ77 length+distance bijection codecs (`src/batcher/compress/deflate_codec.S`, 11 Z3-proved functions).
- 2026-12-02: Completed RFC 1950/1951 pure-ASM zlib/DEFLATE stack (`bitstream.S`, `zlib.S`, `zlib_dec.S`, `zlib_test.S`, 27 new Z3-proved functions, Python zlib RFC interop + 160-iter seeded PRNG fuzz).
- 2026-12-02: Completed pure-ASM RFC 7932 Brotli (`brotli_codec.S`, `brotli.S`, `brotli_test.S`, 23 Z3-proved functions, uncompressed + static-LZ77/RLE + OP Stack `0x01` framing, base/base & RFC 7932 vectors + 160-iter seeded fuzz).
- 2026-12-02: Completed verified OP Stack `ChannelBuilder` (`src/batcher/channel/channel.{inc,S}`, `channel_test.S`, 14 Z3-proved functions incl. frame-size bounds `23 <= len <= target <= 1MB`, cross-lane `mako_frame_parse_v0` interop + 64-channel fuzz).
- 2026-12-02: Completed verified EIP-4844 blob codec (`src/batcher/blob/blob.S`, `blob_test.S`, 10 Z3-proved functions in 10.5s incl. exact 24-bit<->4x6-bit bijection & 256-bit BLS12-381 `< r` field proofs, 130,044B max-size & 256-round fuzz).
- 2026-12-02: Completed verified `BatcherSubmitter` state machine over `IoVtable` (`src/batcher/submit/submit.{inc,S}`, `submit_test.S`, 12 Z3-proved functions in 19.4s covering send, receipt confirm, safe-head advance, stall +12.5% fee bump, L1 reorg requeue, finalized GC).
- 2026-12-02: Added clean public-only devnet configs (`etc/devnet/l1-genesis.json`, `genesis.json`, `rollup.json`: L1 900 / L2 901, 200 ms blocks / 150 ms seal, test-junk dev accounts).
- 2026-12-02: Completed live 5-service native 200ms devnet & verified pipeline (`src/batcher/devnet/pipeline.S`, `etc/devnet/{devnet.just,devnet_runtime.py,smoke.py}`, `docs/DEVNET.md`): 3 new Z3-proved functions, live smoke proved ~201ms block cadence, HS256 JWT Engine API, L1 deposit + L2 tx, 43 BLS12-381-checked EIP-4844 blobs, and 81 safe L2 blocks with 100% identical sequencer/verifier hashes & state roots.
- 2026-12-02: Completed verified Q15 fixed-point DA backlog `ThrottleController` (`src/batcher/throttle/throttle.{inc,S}`, `throttle_test.S`, 8 Z3-proved functions in 7.1s covering Off/Step/Linear/Quadratic curves, `quad <= linear`, and `[lower, upper]` limit safety + 256-iter fuzz).
- 2026-12-02: Completed verified multi-blob EIP-4844 DA egress packer & 128-bit fee-economic selector (`src/batcher/encoder/egress.S`, `egress_test.S`, 7 Z3-proved functions in 40s, 3-blob 270KB cross-lane consensus round-trip + 256-iter ceiling fuzz).
- 2026-12-02: Completed verified Delta+ `SpanBatch` (`0x01`) encoder (`src/batcher/channel/span_batch.S`, `span_batch_test.S`, 6 Z3-proved functions, cross-verified byte-for-byte against consensus `mako_span_parse_meta` + `mako_span_derive_origins` + `mako_span_decode_tx_counts`).
- 2026-12-02: Upgraded live 200ms devnet & `just devnet smoke` with pure-ASM Ethereum MPT roots (`mako_trie_root_sorted`), Jovian `0x7e` L1BlockInfo system deposit txs (`mako_l1info_build_deposit_tx`), and live L1 reorg -> batcher requeue -> verifier recovery (91 safe blocks verified + `mako_test_devnet_mpt_and_l1info`).
- 2026-12-02: Completed verified `BatchComposer` (`src/batcher/encoder/composer.S`, `composer_test.S`, 3 Z3-proved functions in 16.9s filtering `0x7e` deposits and encoding canonical `SingleBatch 0x00` cross-verified with consensus `mako_single_batch_decode`).
- 2026-12-02: Completed verified O(1) 16384-bucket hash-table full-32KiB-window LZ77 DEFLATE encoder (`src/batcher/compress/lz77_ht.S`, `lz77_ht_test.S`, 5 Z3-proved functions, 16KB 8192B-distance compress+decode round-trip in 200 us).
- 2026-12-02: Completed verified EIP-4844 `fake_exponential` & Base `BlobFeePolicy` (`src/batcher/submit/fee_policy.S`, `fee_policy_test.S`, 9 Z3-proved functions covering overflow-free Taylor series, 2x replacement floors, 90% landed decay, `[lower, upper]` clamping, and nonce resync).
- 2026-12-02: Completed 9-step live devnet smoke gate (`etc/devnet/{devnet_runtime.py,smoke.py,devnet.just}`, `docs/DEVNET.md`): verified external Python `zlib` & `brotli -d` interop on pure-ASM channel outputs, 180KB 2-blob (8192 FEs < r) round-trip, and deterministic `dev_shutdown` + `.devnet/stop` cleanup.
- 2026-12-03: Completed verified bounded zero-heap OP Stack `ChannelManager` FIFO queue (`src/batcher/encoder/manager.{inc,S}`, `manager_test.S`, 14 Z3-proved functions / 532 SMT obligations UNSAT in 35s covering 8-channel ring, soft-target & hard-RLP rollover, L1 timeout closure, FIFO frame dispatch + consensus `mako_frame_parse_v0` interop, safe-head pruning, reorg reset, and 256-op seeded fuzz).
- 2026-12-03: Completed verified pure-ASM RFC 1951 Section 3.2.7 Dynamic Huffman (`BTYPE=2`) decoder (`src/batcher/compress/deflate_dyn.{inc,S}`, `deflate_dyn_test.S`, `proofs/specs/batcher/deflate_dyn_spec.py`, wired into `mako_deflate_decode` & `etc/devnet/smoke.py`): zero-heap 1200B stack workspace, 16 new Z3-proved functions / 619 new SMT obligations UNSAT in 17s, decodes arbitrary Python `zlib.compress(level=1..9)` & multi-block `Z_FULL_FLUSH` streams, exhaustive truncation + 64-mutation fuzz, and live devnet smoke passing.
- 2026-12-03: Completed Phase 4 Item 3 — added verified `mako_zlib_compress_ht` (`lz77_ht.S`), `mako_devnet_pack_zlib_blob` & `mako_devnet_unpack_channel_auto` (`pipeline.S`, auto-detecting Brotli `0x01` vs RFC 1950 zlib including `BTYPE=2`), Z3 specs (`lz77_ht_spec.py`, `devnet_pipeline_spec.py`), and full 100-block 200ms pure-ASM stress & parity suite (`src/batcher/devnet/stress_test.S`, 1.5 ms for all 100 blocks exercising 200ms slot clock, Jovian `0x7e` deposits, `BatchComposer`, `SpanBatch`, 32KiB-HT zlib + Brotli `0x01` blobs, `ChannelManager` ring wrap-around, `ThrottleController`, `BlobFeePolicy`, 2-blob `DaEgress` with 8192 FEs < r, `BatcherSubmitter` reorg requeue, consensus derivation, and MPT root parity).
- 2026-12-03: Completed Phase 5 Item 1 — pure-ASM `BatchDriver` orchestration state machine (`src/batcher/driver/driver.{inc,S}`, `driver_test.S`, `proofs/specs/batcher/driver_spec.py`): 18 Z3-proved functions (622 SMT obligations UNSAT in 5.3s) implementing `base/base` `driver.rs` / `derivation_status.rs` / `admin.rs` lifecycle (in-flight `can_submit` guard, DA-throttle `force_blobs_when_throttling` override, stale-vs-reorg derivation reconciliation, discontinuity reset, idempotent admin stop/start/flush/set_throttle/get_status, and 128-step seeded PRNG fuzz passing in 38 us).
- 2026-12-03: Completed Phase 5 Item 2 — pure-ASM Batcher Admin JSON-RPC 2.0 handler (`src/batcher/admin/admin.{inc,S}`, `admin_test.S`, `proofs/specs/batcher/admin_spec.py`): 12 Z3-proved functions (586 SMT obligations UNSAT in 32s) built over verified `mako_rpc_*`, `mako_json_*`, `mako_dec_to_u64`, and `mako_drv_*`, supporting `admin_startBatcher`, `admin_stopBatcher`, `admin_flushBatcher` (`-32002` when stopped), `admin_getBatcherStatus`/`admin_getStatus`, `admin_getThrottleController`, `admin_setThrottleController`/`admin_setThrottle`, `admin_setDaType` (string or numeric mode), and `admin_setLogLevel` (`-32601` NotSupported) + 64-round PRNG fuzz.
