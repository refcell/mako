# Lane: `consensus`

**Owns:** `src/consensus/*`, `proofs/specs/consensus/*`
**Reference:** `~/.cache/mako/base-ref/crates/consensus/*` and public OP Stack specs
(Bedrock through Isthmus/Jovian/Denim).
**Goal:** Pure AArch64, 100% formally verified Base / OP Stack Consensus Layer (CL):
protocol types, full L1-to-L2 derivation pipeline, Engine API driver, 200 ms subsecond
sequencer, P2P unsafe block gossip, and `optimism_*` RPC.

## Decisions
- Derivation pipeline is implemented as a pull-based, bounded-memory state machine over
  injected `IoVtable` so the entire CL runs identically in production and in `mako-sim` DST.
- Sequencer builds regular full L2 blocks at 200 ms cadence (150 ms seal deadline, zero
  flashblocks).
- Consensus struct layouts and protocol constants live in `src/consensus/consensus.inc`
  (zero-copy `FrameView`, `MAKO_FORK_NEVER = -1` for unscheduled forks) to stay strictly
  disjoint from other lanes.

## Backlog
- [x] `src/consensus/protocol/`: `L2BlockInfo`, `L1BlockInfo`, `SystemConfig`, `RollupConfig`, `Epoch`, and OP Stack `Frame` binary wire parser/serializer (channel_id[16], frame_number[2], frame_data_len[4], data, is_last[1]) + Z3 round-trip & bounds proofs
- [x] `src/consensus/protocol/`: `SingularBatch` & `SpanBatch` (Delta+) binary codec (varints, bitlists, origin bits, tx type/data reconstruction) + Z3 bounds proofs + seeded fuzz
- [x] `src/consensus/protocol/`: L1BlockInfo system deposit tx (`0x7e`) builder (Bedrock, Ecotone, Isthmus, Jovian calldata layouts) + Z3 byte-exact spec proofs
- [x] `src/consensus/derive/`: Stage 1–3 (`L1Traversal`, `L1Retrieval` calldata + EIP-4844 blob decoding, `FrameQueue` version-0 derivation byte parser) + Z3 state-machine invariant proofs
- [x] `src/consensus/derive/`: Stage 4 (`ChannelBank` — bounded static channel map, frame ordering, duplicate rejection, timeout pruning, max-channel-bank-size FIFO eviction, Holocene strict FIFO mode) + Z3 memory-bound & eviction invariant proofs
- [x] `src/consensus/derive/`: Stage 5–7 (`ChannelReader` zlib/brotli decompression dispatch, `BatchQueue` / `BatchMux` validation: `drop`/`accept`/`future`/`undecided` rules, `AttributesQueue` depositing L1BlockInfo + L1 receipt deposits)
- [x] `src/consensus/engine/`: Engine driver state machine (unsafe/safe/finalized head tracking, `forkchoiceUpdated` + `newPayload` + `getPayload` orchestration, L1 reorg reset & recovery) + Z3 head-monotonicity (`finalized <= safe <= unsafe`) invariant proofs!
- [x] `src/consensus/sequencer/`: 200 ms subsecond sequencer loop (150 ms seal timer, L1 origin drift bounds `max_sequencer_drift`, unsafe head publishing, clean handover to Engine driver)
- [x] `src/consensus/p2p/`: P2P unsafe L2 block envelope signing/verification (secp256k1 domain `0x00..0x00` + chain_id + payload_hash), snappy framing, bounded peer table & scoring
- [x] `src/consensus/rpc/`: `optimism_syncStatus`, `optimism_rollupConfig`, `optimism_outputAtBlock`, `optimism_safeHeadAtL1Block`

## Phase 2 Backlog (Full Parity, Crypto Wiring, & E2E Pipeline)
- [x] `src/consensus/p2p/`: Real constant-time secp256k1 ECDSA P2P envelope signing & ecrecover verification (`src/common/crypto/secp256k1`) + bounded seen-hash LRU anti-replay cache (max 5 blocks/height) + Z3 proofs
- [x] `src/consensus/protocol/`: `SystemConfig` L1 `ConfigUpdate` log decoder & updater (batcher, gasConfig, gasLimit, EIP-1559 Holocene, operatorFee Isthmus, minBaseFee/DAFootprint Jovian) + Holocene/Jovian `extra_data` codec + Z3 proofs
- [x] `src/consensus/protocol/`: `SingleBatch` canonical RLP encoder + `SpanBatch` full `SpanBatchTransactions` column decoder (contract creation bits, sigs, `to` addresses, tx_data, nonces, gases, protected bits) + Z3 proofs & fuzz
- [x] `src/consensus/derive/`: Unified 7-stage `DerivePipeline` driver + `mako_ch_assemble` zero-alloc channel byte reassembler + full E2E L1-to-L2 derivation & reorg recovery DST tests + Z3 proofs
- [x] `src/consensus/rpc/`: Full JSON-RPC 2.0 request parser & response router for `optimism_*` and `admin_*Sequencer` methods with RFC 8259 error envelopes + Z3 proofs

## Phase 3 Backlog (SpanBatch Derivation, Engine API Wire, Upgrades, & Unified CL Node)
- [x] `src/consensus/derive/`: `SpanBatch` derivation validator (`Drop`/`Accept`/`Future`/`Undecided` rules, L1 origin checks, drift/overlap checks) & zero-alloc `SpanBatch` -> `SingleBatch` expander + Z3 proofs & fuzz
- [x] `src/consensus/derive/`: Stateful `BatchQueue` / `BatchMux` ring buffer (`FUTURE` buffering, sequencing-window empty-block auto-generation, Holocene strict in-order discard mode) + Z3 proofs
- [x] `src/consensus/protocol/`: Hardfork network upgrade activation predicates & upgrade deposit tx builders (Ecotone, Fjord, Isthmus, Jovian) matching `crates/consensus/upgrades/` + Z3 proofs
- [x] `src/consensus/engine/`: Engine API JSON-RPC wire codec (`engine_forkchoiceUpdatedV2/V3`, `engine_newPayloadV2/V3/V4`, `engine_getPayloadV2/V3/V4` request builders + `PayloadStatusV1` parser) + Z3 proofs
- [x] `src/consensus/service/`: Unified `ConsensusNode` step loop wiring `DerivePipeline`, `EngineDriver`, 200 ms `Sequencer`, P2P gossip auth, `SafeDb`, and JSON-RPC 2.0 server over `IoVtable` + DST E2E test + Z3 proofs

## Phase 4 Backlog (Full Base Consensus Parity: Gossip Codec, DA Providers, Consolidation, & Multi-Node DST)
- [x] `src/consensus/p2p/`: OP Stack P2P gossip `ExecutionPayloadEnvelope` V1–V4 wire codec, full `BlockValidity` checks, bounded Peer/Subnet Gater (block/unblock/protect), & ENR `opstack` (`chain_id`/`version`) uvarint codec + Z3 proofs & fuzz
- [x] `src/consensus/derive/`: Confirmation-depth L1 filter (`ConfDepth`), EIP-4844 Beacon blob sidecar KZG versioned-hash validator (`0x01 || sha256(commit)[1..32]`), & complete `AttributesBuilder` wiring L1BlockInfo + receipt deposits + hardfork upgrade txs + batch txs into `EnginePayloadAttrs` + Z3 proofs
- [x] `src/consensus/engine/`: Safe/unsafe attribute consolidation comparator (`mako_engine_consolidate_attrs`), bounded priority Engine Task Queue (`Reset`/`Finalize`/`Consolidate`/`InsertUnsafe`/`Build`), & JWT-authenticated HTTP Engine API request framer (`Authorization: Bearer <HS256>`) + Z3 proofs
- [x] `src/consensus/rpc/`: Extended OP Stack `opp2p_*` (`self`/`peers`/`peerStats`/`blockPeer`/`unblockPeer`/`listBlockedPeers`/`protectPeer`/`unprotectPeer`), `admin_*` (`overrideLeader`/`conductorEnabled`/`setRecoverMode`), & `healthz` RPC handlers wired into `ConsensusNode` + Z3 proofs
- [x] `src/consensus/service/`: Sequencer Conductor & Recovery-Mode state machine + multi-node deterministic `mako-sim` network DST suite (Sequencer + 2 Validators under packet loss, partitions, L1 reorgs, and consolidation convergence) + Z3 proofs

## Phase 5 Backlog (Discovery, Chainspecs, SafeDB/L1Watcher, DA Caches, & Full Standalone Driver)
- [x] `src/consensus/p2p/`: Discovery (`disc`) Kademlia 256-bit XOR distance & bucket table, bounded ENR bootnode store w/ chain-id filtering, & `PeerMonitoring` score decay / automatic ban-duration manager + Z3 proofs & fuzz
- [ ] `src/consensus/protocol/`: Canonical Base Mainnet (8453) & Base Sepolia (84532) `RollupConfig` presets, `L2BlockInfo::from_block_and_genesis` header + L1-deposit extractor, & OP Stack `SyncStatus` / epoch timing utilities + Z3 proofs
- [ ] `src/consensus/rpc/`: Persistent `SafeDB` binary KV codec (append/reset/prune/binary-search), `L1Watcher` head/safe/finalized tracker w/ reorg detection, & `admin_postUnsafePayload` RPC wire handler + Z3 proofs & fuzz
- [ ] `src/consensus/derive/`: Bounded L1/L2 chain provider LRU caches (`L1BlockInfo` / `L2BlockInfo` / `SystemConfig`), Beacon blob primary-to-fallback DA selector, & L1 JSON-RPC block/receipt response parsers + Z3 proofs
- [ ] `src/consensus/service/`: End-to-end `EngineTaskQueue` + HTTP/JWT transport executor over `IoVtable`, bounded `L1OriginSelector` prefetch cache, & unified standalone `ConsensusNode` driver w/ multi-node E2E DST stress test + Z3 proofs

## Log
- 2026-12-02: Lane initialized in bootstrap.
- 2026-12-02: Shipped `src/consensus/consensus.inc` and verified `protocol/{types,frame}.S` (15 functions, 100% Z3 proofs incl. universal Skolem byte-copy + v0 framing, 4 native/fuzz tests).
- 2026-12-02: Shipped verified `protocol/{varint_bits,batch}.S` (21 functions: LEB128 uvarint, BE SpanBatchBits, SWAR popcount, canonical RLP hdr/u64, SingularBatch, SpanBatch prefix/header/tx_data/origins, 4 vector+fuzz tests).
- 2026-12-02: Shipped verified `protocol/l1_info.S` (12 functions: Bedrock/Ecotone/Isthmus/Jovian calldata codecs, double-Keccak256 deposit sourceHash, full 0x7e system deposit tx builder, base-ref golden vectors + 512-iter fuzz).
- 2026-12-02: Shipped verified `derive/{blob,stages1_3}.S` (19 functions: EIP-4844 blob 1024-round codec, L1Traversal with reorg+Holocene reset, L1Retrieval batcher filter, FrameQueue with O(N) Holocene strict pruning).
- 2026-12-02: Shipped verified `derive/channel_bank.S` (15 functions: 16x64 static ChannelBank, O(1) bitmask frame ordering/dup rejection, overflow-safe timeout pruning, FIFO size eviction, Holocene strict FIFO mode + memory-bound Z3 proofs).
- 2026-12-02: Shipped verified `derive/stages5_7.S` (9 functions: ChannelReader zlib/Fjord-brotli dispatch + RLP batch stream, BatchQueue/SingleBatch exact validator, TransactionDeposited v0 log parser, AttributesQueue + E2E tests).
- 2026-12-02: Shipped verified `engine/driver.S` (11 functions: EngineDriver head state machine, FCU/newPayload/getPayload lifecycle, V2/V3/V4 version selection, L1 reorg reset + Z3 finalized<=safe<=local_safe<=unsafe proofs + 1024-step fuzz).
- 2026-12-02: Shipped verified `sequencer/sequencer.S` (8 functions: native 200ms slot / 150ms seal sequencer over IoVtable, Denim same-second origin pinning & max_sequencer_drift bounds, clean Engine handover + DST tests).
- 2026-12-02: Shipped verified `p2p/gossip.S` (15 functions: OP Stack P2P signing hash via sha256+keccak256, secp256k1 canonical low-S check, Snappy raw codec w/ 10MiB zip-bomb guard, 32-peer fixed-point scoring + fuzz).
- 2026-12-02: Shipped verified `rpc/optimism_rpc.S` (14 functions: OutputRoot V0 w/ golden vector, 64-entry SafeDB, method router, and RFC 8259 JSON encoders for all 4 `optimism_*` endpoints); completed all 10 original backlog items and opened Phase 2.
- 2026-12-02: Shipped verified `p2p/auth.S` (5 functions: real constant-time secp256k1 P2P envelope sign & low-S ecrecover verification + 64-entry SeenCache anti-replay / max-5-per-height guard + E2E test).
- 2026-12-02: Shipped verified `protocol/sysconfig.S` (8 functions: all 8 L1 `ConfigUpdate` log kinds incl. Ecotone scalar validation & Jovian DA footprint default, plus Holocene/Jovian `extra_data` codecs).
- 2026-12-02: Shipped verified `protocol/batch_codec.S` (9 functions: branchless canonical RLP u64/hdr encoders, SingleBatch RLP encoder w/ 512-iter encode->decode fuzz, full 7-column SpanBatchTransactions zero-copy decoder).
- 2026-12-03: Shipped verified `derive/pipeline.S` (9 functions: `mako_ch_assemble` frame payload reassembler + unified 7-stage `DerivePipeline` driver + full cross-lane E2E EIP-4844 blob -> Brotli -> 2 frames -> DerivePipeline -> Stage 6 drop/accept -> 0x7e L1BlockInfo deposit tx + L1 reorg reset test).
- 2026-12-03: Shipped verified `rpc/server.S` (8 functions, 591 SMT obligations: strict Ethereum hex QUANTITY & B256 param decoders, 1-element array extractor, 7-method `optimism_*` + `admin_*Sequencer` router, admin-gate & unsafe-tip guard, full JSON-RPC 2.0 RFC 8259 request handler + 256-iter hex fuzz); completed all Phase 2 items and opened Phase 3.
- 2026-12-03: Shipped verified `derive/span_queue.S` (14 functions, 332 SMT obligations: SpanBatch timing/Denim/Holocene/overlap-parent checks, Delta+ prefix validator, per-block origin/drift validator, Isthmus EIP-7702 tx-byte guard, and zero-alloc `SpanBatch` -> `SingleBatch` expander + 128-iter fuzz).
- 2026-12-03: Shipped verified `derive/batch_queue.S` (20 functions, 579 SMT obligations: unified 7040B static `BatchQueue`/`BatchMux` with 16-entry L1 window + 32-entry `BatchEntry` buffer, `FUTURE` buffering & compaction mask, sequencing-window empty-block generation + Denim same-second guard, Holocene strict flush/drop mode + 128-iter fuzz).
- 2026-12-03: Shipped verified `protocol/{upgrades,upgrades_tables,upgrades_bytecode}.S` (26 functions, 100% Z3 proofs: hardfork activation-block predicates & bitmask, domain-2 upgrade sourceHash, `upgradeTo(address)` calldata, all 10 deployment bytecodes + 22 EIP-2718 `0x7e` upgrade deposit txs for Ecotone/Fjord/Isthmus/Jovian verified byte-exact via keccak256 against all 17 base-ref `.hex` goldens + 5 Jovian vectors in 85 us).
- 2026-12-03: Shipped verified `engine/{wire,wire_strings}.S` (27 functions, 100% Z3 proofs: Engine API V2/V3/V4 version dispatch, RFC 8259 JSON-RPC 2.0 request builders for `engine_forkchoiceUpdatedV2/V3`, `engine_newPayloadV2/V3/V4`, `engine_getPayloadV2/V3/V4`, full `BasePayloadAttributes` & `ExecutionPayloadV2/V3/V4` serializers verified byte-exact against `base-ref` `envelope.rs` golden vector, `PayloadStatusV1` & `ForkchoiceUpdatedV1` response parsers + 64-iter fuzz).
- 2026-12-03: Shipped verified `service/node.S` (18 functions, 513 SMT obligations UNSAT, 100% Z3 proofs: unified zero-heap `ConsensusNode` wiring `DerivePipeline`, `BatchQueue`, `EngineDriver`, 200 ms `Sequencer` over `IoVtable`, secp256k1 P2P gossip auth/dedup/scoring, `SafeDb`, L1 finality monotonicity guard, atomic L1 reorg reset, and JSON-RPC 2.0 router + full DST E2E & 128-step PRNG fuzz in 1.09 ms); completed all Phase 3 items and opened Phase 4.
- 2026-12-03: Shipped verified `p2p/{gater_enr,envelope}.S` (47 functions total, 100% Z3 proofs: ENR `opstack` uvarint/RLP codec w/ Base Mainnet `83854200` golden, IPv4/IPv6 CIDR & bounded Peer/Subnet Gater, full V1–V4 SSZ+Snappy `ExecutionPayloadEnvelope` codec, GossipSub topic selection & 60s retirement, Ethereum RLP header hash check across Bedrock/Canyon/Ecotone/Isthmus/Jovian DaFootprint, and full 5-stage `BlockValidity` pipeline w/ secp256k1 + SeenCache + 128-iter fuzz).
- 2026-12-03: Shipped verified `derive/{da_providers,attr_builder}.S` (49 functions total — 14 in `da_providers.S` + 35 in `attr_builder.S`, 1680 SMT obligations UNSAT, 100% Z3 proofs: `ConfDepth` L1 filter, EIP-4844 Beacon blob sidecar KZG versioned-hash validator, and full `StatefulAttributesBuilder` wiring L1BlockInfo Bedrock/Ecotone/Isthmus/Jovian + Denim BaseTime `0x7e` deposit + SystemConfig log updater + user deposit RLP encoder + hardfork upgrade txs + batch tx RLP decoder + atomic `EnginePayloadAttrs` assembly w/ 10 native & 200ms slot fuzz tests).
- 2026-12-03: Shipped verified `engine/{consolidate,task_queue}.S` (21 functions total — 7 in `consolidate.S` + 14 in `task_queue.S`, 678 SMT obligations UNSAT, 100% Z3 proofs: full Bedrock..Jovian safe/unsafe attribute consolidation comparator w/ all 19 mismatch codes & safe promotion step, bounded 64-slot static binary-heap `EngineTaskQueue` w/ strict `(priority DESC, seq ASC)` ordering & `EngineTaskErrorSeverity` recovery, and HS256 JWT HTTP/1.1 Engine API framers for FCU/newPayload/getPayload + 5 native & fuzz tests).
- 2026-12-03: Shipped verified `rpc/{extended,ext_strings}.S` (23 functions, 1214 SMT obligations UNSAT, 100% Z3 proofs: signed `i64`/bool/`peer16` JSON codecs, unified 20-method JSON-RPC 2.0 router covering `healthz`, `admin_{conductorEnabled,recoverMode,setRecoverMode,overrideLeader}`, and all 8 `opp2p_*` methods wired directly to `ConsensusNode` `PeerTable` + `MakoPeerGater` + 200 ms `Sequencer` w/ RFC 8259 schema validation, `INT64_MIN` vector, and 64-iter peer16 fuzz).
- 2026-12-03: Shipped verified `service/conductor.S` (21 functions, 630 SMT obligations UNSAT, 100% Z3 proofs: HA Sequencer Conductor w/ monotonic Raft term fencing, lease timeout degradation, overrideLeader/active gating, `OpRpcExtCtx` mirror sync, `PoolActivation` / recovery mode & drift/hardfork empty-block rules, `PayloadSealer` state machine w/ idempotent retries & `pending_stop` drain, conductor-gated `ConsensusNode` step, and 88-byte `MakoSimWorld` consensus DST wire bridge w/ 3-node partition/reorg/failover/64-round chaos fuzz tests in 199 us); completed all Phase 4 items and opened Phase 5.
- 2026-12-03: Shipped verified `p2p/disc.S` (20 functions, 488 SMT obligations UNSAT, 100% Z3 proofs: 256-bit big-endian Kademlia XOR distance, `CLZ`-based `log2_dist` bucket index [0..256], lexicographic distance comparison, secp256k1 pubkey-to-node-ID keccak256, ENR advertised-vs-observed IP verification, bounded 32-entry FIFO `BootStore` w/ opstack ENR chain-id validation, monotonic `enr_seq` updates & closest-k selection, and Q16.16 fixed-point `PeerMonitor` score decay w/ automatic timed peer bans, `ConnGater` peer-protection respect, expiry unblocking & graylist recount + 128-round fuzz).
