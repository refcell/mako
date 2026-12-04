# Lane: `trie-db`

**Owns:** `src/execution/{trie,db}/*`, `proofs/specs/execution/{trie,db}*`
**Reference:** `~/.cache/mako/base-ref/crates/execution/trie` and public Ethereum Yellow Paper
Appendix D (Modified Merkle Patricia Trie).
**Goal:** Pure AArch64, arena-allocated, zero-recursion, 100% formally verified Modified
Merkle Patricia Trie (MPT), inclusion/exclusion proof generator & verifier, journaled
in-memory StateDB with nested revert/commit snapshots, and mmap persistent flat KV store.

## Decisions
- Explicit bounded traversal stack (depth <= 65 nibbles for 32-byte Keccak keys) — zero
  recursion, guaranteed termination verified by Z3 ranking variants.
- Fixed node slab allocator sized from config at startup; hot trie updates perform zero
  syscalls.

## Backlog
- [x] Nibble unpacking (`mako_trie_key_to_nibbles`), common prefix length (`mako_trie_common_prefix`), and Hex-Prefix (HP) compact encoding/decoding (`src/execution/trie/nibbles.S`) + Z3 bijection proofs
- [x] MPT node types (Empty, Leaf, Extension, Branch-16+value) RLP node hashing (`>= 32` bytes hashed via Keccak-256, `< 32` bytes inlined) (`src/execution/trie/node.S`) + Z3 proofs
- [x] Ordered MPT root builder from sorted `(key, value)` pairs (`mako_trie_root_sorted`) — computes exact tx root, receipt root, withdrawal root, storage root, and state root + Ethereum trie test vectors
- [x] Dynamic mutable MPT (`insert`, `get`, `delete`, `root`) over fixed node arena (`src/execution/trie/mpt_{core,mut}.S`) + Z3 structural & bounds proofs + seeded fuzzing against naive sorted-root oracle
- [x] MPT Merkle inclusion & exclusion proof verification (`mako_trie_verify_proof`) and proof generation (`src/execution/trie/proof.S`) — shared with `proof` lane
- [x] Static-arena journaled `StateDB` (`src/execution/db/statedb.S`): accounts (nonce, balance, storage_root, code_hash), contract bytecode store, storage slots, warm/cold access lists (EIP-2929), transient storage (EIP-1153)
- [x] `StateDB` nested `snapshot()` / `revert(snap_id)` / `commit()` journal ring buffer + Z3 snapshot-rollback exact restoration proofs!
- [x] `StateDB` state-root computation (updates dirty storage tries -> account RLP -> account state trie root) matching Ethereum & Base mainnet rules (EIP-161 empty-account pruning)
- [x] Append-only / mmap flat KV persistence (`src/execution/db/kv.S`) routing all disk I/O through `IoVtable` (DST-compatible, crash-safe checksummed WAL)

### Phase 2 — Base L2 Historical Proof Storage, EVM Bridge & Compaction
- [x] Base Proof History versioned store (`src/execution/db/history.S`): `VersionedValue` + `MaybeDeleted` tombstones, historical reads (`max block_number <= target_block`), `ProofWindow` bounds, and `BlockChangeSet` range pruning matching `base/base` `crates/execution/trie/src/db/schema.md` + Z3 proofs + fuzz
- [x] `StateDB` <-> `EvmHostVtable` bridge (`src/execution/db/evm_host.S`): wire journaled `StateDB` directly to EVM host callbacks (`sload`/`sstore`/`tload`/`tstore`/account/balance/code/transfer/selfdestruct) + end-to-end EVM-to-state-root tests + Z3 proofs
- [x] Crash-safe WAL compaction (`src/execution/db/kv_compact.S`): compact live non-tombstoned `MakoKvStore` entries into clean WAL reclaiming overwrite/delete dead space + DST fuzz + Z3 proofs
- [x] EIP-1186 `eth_getProof` bundle generator & verifier (`src/execution/trie/eth_proof.S`): end-to-end account proof + multi-slot storage proofs verified against `state_root` + Z3 proofs
- [x] `StateDB` <-> `MakoKvStore` checkpoint persistence (`src/execution/db/persist.S`): persist & reload full `StateDB` across DST crash/restart preserving exact Ethereum `state_root` + Z3 proofs

### Phase 3 — Base L2 Execution-Trie Production Readiness
- [x] Canonical Ethereum RLP-index ordered trie roots (`src/execution/trie/block_roots.S`): `rlp(i)`-keyed `transactionsRoot`, `receiptsRoot`, and EIP-4895 `withdrawalsRoot` (exact `rlp(0)=0x80` ordering) + Ethereum vectors + Z3 proofs
- [x] Per-tx & per-block `StateDB` lifecycle (`src/execution/db/block_lifecycle.S`): EIP-1153 transient clear, EIP-2929 warm-list clear, EIP-2200 `orig_value` sync, EIP-161/6780 destroyed-account & zero-slot compaction + Z3 proofs
- [x] Reorg-safe `StateDB` -> `ProofHistory` archival & unwind (`src/execution/db/diff_archive.S`): archive per-block dirty account/storage diffs into `MakoProofHistory`, historical state queries at arbitrary blocks, and L2 reorg unwind + Z3 proofs
- [x] Full EIP-170 (up to 24 KiB) chunked bytecode WAL persistence (`src/execution/db/code_chunks.S`): 4 KiB WAL chunk writer/reassembler with full-code Keccak-256 verification + DST crash tests + Z3 proofs
- [x] Stateless MPT state-transition witness verifier (`src/execution/trie/witness_diff.S`): verify `pre_state_root -> post_state_root` over proof-populated sparse MPT updates + differential fuzz + Z3 proofs

### Phase 4 — Base Proofs-History & Incremental Trie Engine
- [x] Incremental dirty-delta `StateDB` state-root engine (`src/execution/db/incr_root.S`): maintain persistent account & per-account storage `MakoMpt`s across 200ms blocks updating only dirty accounts/slots + differential fuzz against full `mako_db_compute_state_root` + Z3 proofs
- [x] Historical EIP-1186 `eth_getProof` at arbitrary past block (`src/execution/trie/hist_proof.S`): materialize point-in-time account & multi-slot storage proofs at any `target_block` inside `MakoProofHistory`'s `ProofWindow` and verify against historical `state_root` + Z3 proofs
- [x] Persistent `MakoProofHistory` <-> `MakoKvStore` WAL backing & pruner (`src/execution/db/hist_persist.S`): persist/reload versioned history entries and `ProofWindow` metadata across DST crashes with disk-level range pruning + Z3 proofs
- [x] `BranchNodeCompact` intermediate trie-node cache & nibble cursor (`src/execution/trie/branch_cache.S`): compact `(state_mask, tree_mask, hash_mask, hashes[])` codec + sorted nibble prefix cursor matching `base/base` `AccountTrieHistory`/`StorageTrieHistory` + Z3 proofs
- [x] Base L2 block-start system-contract state transitions (`src/execution/db/sys_state.S`): EIP-2935 parent-hash ring (`slot = (num-1) % 8191`), EIP-4788 beacon-root ring, and L2 fee-vault crediting over journaled `StateDB` + Z3 proofs

### Phase 5 — Base Proofs-History Full Production Parity
- [x] Versioned `BranchNodeCompact` trie history (`src/execution/trie/trie_history.S`): `AccountTrieHistory` & `StorageTrieHistory` diff archival, point-in-time `MakoBranchCache` materialization, and reorg unwind over `MakoProofHistory` + Z3 proofs
- [x] Merged `HashedPostState` overlay & `HashedAccount`/`HashedStorage` cursors (`src/execution/trie/hashed_cursor.S`): sorted hashed-state tables, two-way base+overlay shadowing/deletion cursor, and direct cursor-driven `state_root` + Z3 proofs
- [ ] `LiveTrieCollector` block-stream driver (`src/execution/db/live_collector.S`): end-to-end canonical block ingestion, reorg `replace_updates`, and retention-window pruner/compactor over `StateDB` + `IncrStateTrie` + `ProofHistory` + `KvStore` + Z3 proofs
- [ ] Deduplicated MPT `MultiProof` generator & verifier (`src/execution/trie/multiproof.S`): shared-prefix node deduplication across multi-account & multi-slot `MultiProofTargets` verified against `state_root` + Z3 proofs
- [ ] Resumable `InitialStateAnchor` snapshot importer (`src/execution/db/init_anchor.S`): chunked crash-resumable initial-state bootstrap with persistent `"INIT"` anchor (`NotStarted | InProgress | Completed`) and `ProofWindow` seal + Z3 proofs

## Log
- 2026-12-02: Lane initialized in bootstrap.
- 2026-12-02: Shipped `src/execution/trie/nibbles.S` (5 functions, 82 Z3 obligations incl. HP & nibble bijections, Yellow Paper Appendix C vectors + 1024-iter fuzz).
- 2026-12-02: Shipped `src/execution/trie/node.S` + `trie.inc` (15 functions, 326 Z3 obligations for RLP codec, Empty/Leaf/Ext/Branch-16+val encoders, `<32` inline vs `>=32` Keccak ref rule, Ethereum vectors + 512-iter fuzz).
- 2026-12-02: Shipped `src/execution/trie/root_sorted.S` (16 functions, 453 Z3 obligations for zero-recursion depth-indexed HashBuilder + `mako_trie_root_sorted`, official Ethereum `trietest.json` vectors + 128-trial fuzz).
- 2026-12-02: Shipped `src/execution/trie/mpt_{core,mut}.S` (41 functions, 100% Z3 structural/bounds/termination proofs over 512B slab arena with O(1) freelist, incremental dirty-bit hashing, unordered Ethereum vectors + 256-op differential fuzz matching `mako_trie_root_sorted` bit-for-bit).
- 2026-12-02: Shipped `src/execution/trie/proof.S` (17 functions, 674 Z3 obligations for EIP-1186 Merkle inclusion/exclusion proof verification + generation over inline/hashed nodes, tamper rejection vectors + 2048-proof fuzz).
- 2026-12-02: Shipped `src/execution/db/statedb.S` + `db.inc` (23 functions, 474 Z3 obligations in 25s for static-arena accounts, EIP-170 bytecode store, storage, EIP-2929 warm/cold lists, EIP-1153 transient storage + 256-op fuzz).
- 2026-12-02: Shipped `src/execution/db/journal.S` (18 functions, 383 Z3 obligations in 15s incl. exact bit-for-bit restoration proofs for all 10 undo kinds, nested snapshot/revert/commit tests + 512-mutation rollback fuzz).
- 2026-12-02: Shipped `src/execution/db/stateroot.S` (6 functions, 167 Z3 obligations in 3.4s for storage trie roots -> canonical account RLP -> EIP-161/6780 pruning -> Ethereum state root, verified against Python Yellow Paper oracle vectors + selfdestruct revert).
- 2026-12-02: Shipped `src/execution/db/kv.S` (13 functions, 346 Z3 obligations in 31s for crash-safe Keccak-256 checksummed WAL flat KV store over `IoVtable`, torn-tail & bitflip survival + 64-op DST crash-replay fuzz). Completed all 9 Phase 1 items and extended backlog with Phase 2!
- 2026-12-02: Shipped `src/execution/db/history.S` (8 functions, 230 Z3 obligations in 17.6s for Base Proof History `VersionedValue` BE bijection, `MaybeDeleted` tombstones, `ProofWindow` historical reads, and baseline-preserving range pruning + seeded fuzz).
- 2026-12-03: Shipped `src/execution/db/evm_host.S` (18 functions, 526 Z3 obligations in 69s wiring journaled `StateDB` directly to all 16 `EvmHostVtable` callbacks with exact EIP-2929/EIP-1052/EIP-1153/EIP-6780 semantics + real EVM bytecode-to-`state_root` & snapshot-revert E2E tests).
- 2026-12-03: Shipped `src/execution/db/kv_compact.S` (7 functions, 219 Z3 obligations in 18s for crash-safe read-only-src WAL compaction, exact dead-byte reclamation accounting, and bidirectional store equivalence verifier + torn-tail recovery & 120-op DST fuzz).
- 2026-12-03: Shipped `src/execution/trie/eth_proof.S` (9 functions, 252 Z3 obligations in <7s for EIP-1186 `eth_getProof` account + multi-slot storage proof generation & verification, canonical 4-item account RLP & non-zero storage RLP decoding, EIP-161 non-existent account defaults, tamper rejection & 12-account StateDB-to-proof fuzz).
- 2026-12-03: Shipped `src/execution/db/persist.S` (14 functions, 363 Z3 obligations in 8.5s for crash-safe `StateDB` <-> `MakoKvStore` checkpoint save/reload with `'A'`/`'S'`/`'C'`/`"META"` schema, destroyed-account & zero-slot deletion, Keccak-256 bytecode tamper rejection, torn-tail crash recovery, compacted-WAL reload & 6-block multi-checkpoint DST fuzz). Completed all Phase 2 items and added Phase 3 backlog!
- 2026-12-03: Shipped `src/execution/trie/block_roots.S` (6 functions, 99 Z3 obligations in 7.5s for O(N) streaming `mako_trie_ordered_root` with exact `adjust_index_for_rlp` bijection + `MakoMpt` ordered-proof generation/verification; tested across all RLP boundaries 0..260 & 24-block differential fuzz).
- 2026-12-03: Shipped `src/execution/db/block_lifecycle.S` (9 functions, 164 Z3 obligations for EIP-1153 transient clear, EIP-2929 warm clear, EIP-2200 `orig_value` sync, EIP-161/6780 pruning, in-place stable account/slot compaction & `mako_db_finalize_block`; tested with EIP vectors + 32-block bounded-arena fuzz preserving exact `state_root`).
- 2026-12-03: Shipped `src/execution/db/diff_archive.S` (8 functions, 251 Z3 obligations in 7.5s for reorg-safe `StateDB` -> `MakoProofHistory` baseline/dirty-diff archival, point-in-time historical account/slot queries, and in-place `mako_db_hist_unwind_above` reorg truncation; tested with multi-block reorg resurrection + 12-block shadow-oracle fuzz).
- 2026-12-03: Shipped `src/execution/db/code_chunks.S` (9 functions, 289 Z3 obligations in 13s for full EIP-170 24 KiB chunked bytecode WAL persistence with chunks-before-header atomic commit ordering, fail-closed full-code Keccak-256 tamper verification, header-first delete, and StateDB reload; tested across 0..24576B boundaries, crash-before-commit, 1-bit tamper & 12-contract DST fuzz).
- 2026-12-03: Shipped `src/execution/trie/witness_diff.S` (17 functions, 985 Z3 obligations in 22s for sparse blinded `TRIE_NODE_HASH` MPT hydration from Keccak-verified witness nodes, fail-closed branch-collapse sibling revelation checks, sparse reads/upserts/deletes, and `pre_root -> post_root` transition verification; tested with negative tamper/missing-sibling vectors & 32-round blinded-bucket differential fuzz). Completed all Phase 3 items and added Phase 4 backlog!
- 2026-12-03: Shipped `src/execution/db/incr_root.S` (13 functions, 567 Z3 obligations for persistent account + pre-partitioned per-account storage `MakoMpt` dirty-delta sync, O(1) dead storage header reuse, and cold resync; differential 24-block multi-tx fuzzing also caught & fixed missing `LIVE` flag guards in `statedb.S`/`stateroot.S` after mid-block `mako_db_end_tx` deletions).
- 2026-12-03: Shipped `src/execution/trie/hist_proof.S` (10 functions, 453 Z3 obligations in 21.8s for point-in-time historical EIP-1186 `eth_getProof` over `MakoProofHistory` with `ProofWindow` enforcement, post-`SELFDESTRUCT` tombstone-aware storage materialization, EIP-161 pruning, baseline-preserving `prune_before` + `unwind_above` L2 reorg vectors, and 12-block / 36-query differential fuzz).
- 2026-12-03: Shipped `src/execution/db/hist_persist.S` (15 functions, 612 Z3 obligations in 4.2s for crash-safe `MakoProofHistory` <-> `MakoKvStore` WAL persistence with `'V'`/`"HWIN"` atomic commit-last schema, co-located StateDB checkpoint compatibility, fail-closed Keccak key verification, stable monotonic block-sort on reload, baseline-preserving disk-level `persist_prune_before` + `mako_kv_compact` byte reclamation, and floor-clamped L2 reorg `persist_unwind_above` + DST crash/prune/reorg vectors & 12-block fuzz).
- 2026-12-03: Shipped `src/execution/trie/branch_cache.S` (23 functions, 838 Z3 obligations for branchless SWAR `popcount16` exact bit-sum proof, Reth `BranchNodeCompact` canonical BE16 wire codec & O(1) child hash lookup, live `MakoMpt` bounded iterative DFS extractor, sorted `(is_storage, addr_hash, StoredNibbles)` cache with O(log N) binary search, and scope-isolated `MakoTrieCursor` `seek_exact`/`seek`/`next` + Reth wire vectors, multi-trie cursor tests & 64-round PRNG codec fuzz).
- 2026-12-03: Shipped `src/execution/db/sys_state.S` (14 functions, 516 Z3 obligations in 8.3s for exact 20B rodata address table, EIP-2935 genesis no-op + 8191-slot ring & serving window, EIP-4788 ts=0 rejection + dual-slot ring, EIP-161 zero-skip + fail-closed 256-bit overflow + atomic journal rollback across all 4 Base L2 fee vaults and block-start transitions + 64-block Wei-conservation fuzz). Completed all Phase 4 items and added Phase 5 backlog!
- 2026-12-03: Shipped `src/execution/trie/trie_history.S` (17 functions, 788 Z3 obligations in 35s for Reth `VersionedValue<BranchNodeCompact>` BE64+MaybeDeleted wire codec, structural `BranchNodeCompact` equality, monotonic `ProofWindow` append/tombstone archival, minimal `store_cache_diff` diffing, point-in-time `MakoBranchCache` materialization, reorg `unwind_above`, and baseline-preserving `prune_before` + vectors & 16-block PRNG fuzz).
- 2026-12-03: Shipped `src/execution/trie/hashed_cursor.S` (26 functions, 975 Z3 obligations for sorted `MakoHashedState` overlay tables, exact 256-bit BE lexicographical ordering, two-way merged `HashedAccount`/`HashedStorage` cursors with overlay shadowing, `DELETED`/`WIPED` storage-wipe & zero-slot suppression, EIP-161 empty-account pruning, and direct ping-pong streaming `mako_trie_hcur_state_root` + vectors & 24-round differential fuzz matching `StateDB` bit-for-bit).
