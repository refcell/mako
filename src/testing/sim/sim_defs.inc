/* Deterministic Simulation Testing (DST) world, network queue, and node struct layouts. */
#ifndef MAKO_TESTING_SIM_DEFS_INC
#define MAKO_TESTING_SIM_DEFS_INC

#define SIM_MAX_NODES       8
#define SIM_MAX_PAYLOAD     88
#define SIM_PPM_DENOM       1000000
#define SIM_SLOT_NS         200000000

/* MakoSimFaults (48 bytes, embedded in MakoSimWorld at offset 48). */
#define SIMF_MIN_LATENCY    0
#define SIMF_MAX_JITTER     8
#define SIMF_DROP_PPM       16
#define SIMF_REORDER_PPM    24
#define SIMF_PART_MASK      32
#define SIMF_CRASH_PPM      40

/* MakoSimMsg (128 bytes = 1 << 7, cache-aligned). */
#define SIMM_SIZE           128
#define SIMM_DELIVER_NS     0
#define SIMM_SRC            8
#define SIMM_DST            16
#define SIMM_LEN            24
#define SIMM_IN_USE         32
#define SIMM_PAYLOAD        40

/* MakoSimNode (128 bytes = 1 << 7, cache-aligned). */
#define SIMN_SIZE           128
#define SIMN_ID             0
#define SIMN_ALIVE          8
#define SIMN_UNSAFE         16
#define SIMN_SAFE           24
#define SIMN_FINALIZED      32
#define SIMN_PERSISTED      40
#define SIMN_RESTARTS       48
#define SIMN_RX_COUNT       56
#define SIMN_STATE_ROOT     64
#define SIMN_DISK_ROOT      96

/* MakoSimWorld (160 bytes). */
#define SIMW_SIZE           160
#define SIMW_NOW_NS         0
#define SIMW_SEED           8
#define SIMW_PRNG           16
#define SIMW_FAULTS         48
#define SIMW_NODES          96
#define SIMW_NODE_CNT       104
#define SIMW_QUEUE          112
#define SIMW_QUEUE_CAP      120
#define SIMW_SENT_TOT       128
#define SIMW_DROP_TOT       136
#define SIMW_DELIV_TOT      144
#define SIMW_DIGEST         152

/* MakoSimNodeIo (80 bytes): IoVtable (64B) + world_ptr (8B) + node_id (8B). */
#define SIMIO_SIZE          80
#define SIMIO_VT            0
#define SIMIO_WORLD         64
#define SIMIO_NODE_ID       72

/* MakoChallengeEpoch (64 bytes): multi-game Proposer/Challenger/DelayedWETH DST state.
 *  [0]  seed (u64)
 *  [8]  l1_now (u64 L1 timestamp seconds)
 *  [16] hold_delay (u64 DelayedWETH hold period seconds)
 *  [24] anchor_l2 (u64 finalized anchor L2 block number)
 *  [32] games_proposed (u64)
 *  [40] bad_challenged (u64)
 *  [48] bonds_settled (u64)
 *  [56] bad_finalized (u64 — safety invariant: MUST stay 0) */
#define CHEP_SIZE           64
#define CHEP_SEED           0
#define CHEP_L1_NOW         8
#define CHEP_HOLD_DELAY     16
#define CHEP_ANCHOR_L2      24
#define CHEP_PROPOSED       32
#define CHEP_CHALLENGED     40
#define CHEP_SETTLED        48
#define CHEP_BAD_FINAL      56


/* MakoEquivProposal (64 bytes = 1 << 6): one sequencer/proposer output claim.
 *  [0..31]  output_root[32]
 *  [32]     l2_block (u64)
 *  [40]     proposer_id (u64)
 *  [48]     tee_valid (u64, 0 or 1)
 *  [56]     zk_valid (u64, 0 or 1) */
#define EQPR_SIZE           64
#define EQPR_ROOT           0
#define EQPR_L2_BLOCK       32
#define EQPR_PROPOSER       40
#define EQPR_TEE_VALID      48
#define EQPR_ZK_VALID       56

/* Equivocation conflict classification codes. */
#define EQ_NONE             0
#define EQ_EQUIVOCATION     1       /* same proposer, same l2_block, differing roots */
#define EQ_COMPETING        2       /* distinct proposers, same l2_block, differing roots */

/* MakoEquivState (64 bytes): multi-sequencer equivocation + TEE/ZK arbiter DST state.
 *  [0]  seed (u64)
 *  [8]  proposals_seen (u64)
 *  [16] equivocations (u64)
 *  [24] slashed_bonds (u64)
 *  [32] dual_disagreements (u64)
 *  [40] dual_verified (u64)
 *  [48] bad_finalized (u64 — safety invariant: MUST stay 0)
 *  [56] digest (u64) */
#define EQST_SIZE           64
#define EQST_SEED           0
#define EQST_SEEN           8
#define EQST_EQUIV          16
#define EQST_SLASHED        24
#define EQST_DISAGREE       32
#define EQST_VERIFIED       40
#define EQST_BAD_FINAL      48
#define EQST_DIGEST         56

/* MakoE2eState (128 bytes = 1 << 7): L1->Derivation->L2->Proposer->Challenger->Bond DST.
 *  [0]   seed            (u64)
 *  [8]   l1_block        (u64 current L1 head number)
 *  [16]  l1_timestamp    (u64 current L1 timestamp seconds)
 *  [24]  l2_safe_head    (u64 latest derived & executed L2 block)
 *  [32]  anchor_l2       (u64 finalized anchor L2 block — MUST be monotonic)
 *  [40]  epochs_run      (u64)
 *  [48]  l1_reorgs       (u64 injected L1 reorgs recovered cleanly)
 *  [56]  proposals_ok    (u64 honest proposals finalized & settled)
 *  [64]  proposals_bad   (u64 Byzantine proposals injected & caught)
 *  [72]  zk_fallbacks    (u64 TEE prover failures caught via ZK fallback)
 *  [80]  bonds_settled   (u64 DelayedWETH bond claims matured & settled)
 *  [88]  bad_finalized   (u64 — safety invariant: MUST stay 0)
 *  [96]  digest          (u64 deterministic state commitment)
 *  [104..127] reserved */
#define E2E_SIZE            128
#define E2E_SEED            0
#define E2E_L1_BLOCK        8
#define E2E_L1_TS           16
#define E2E_L2_SAFE         24
#define E2E_ANCHOR_L2       32
#define E2E_EPOCHS          40
#define E2E_REORGS          48
#define E2E_PROP_OK         56
#define E2E_PROP_BAD        64
#define E2E_ZK_FB           72
#define E2E_SETTLED         80
#define E2E_BAD_FINAL       88
#define E2E_DIGEST          96

/* MakoZkPoolState (128 bytes = 1 << 7): multi-worker TEE+ZK prover pool + fee-bump DST.
 *  [0]   seed            (u64)
 *  [8]   jobs_run        (u64)
 *  [16]  jobs_ok         (u64)
 *  [24]  worker_crashes  (u64)
 *  [32]  timeout_retries (u64)
 *  [40]  fee_bumps       (u64)
 *  [48]  rev_advance     (u64)
 *  [56]  bad_receipts    (u64)
 *  [64]  bonds_settled   (u64)
 *  [72]  bad_accepted    (u64 — safety invariant: MUST stay 0)
 *  [80]  digest          (u64)
 *  [88..127] reserved */
#define ZKP_SIZE            128
#define ZKP_SEED            0
#define ZKP_JOBS_RUN        8
#define ZKP_JOBS_OK         16
#define ZKP_CRASHES         24
#define ZKP_TIMEOUTS        32
#define ZKP_FEE_BUMPS       40
#define ZKP_REV_ADV         48
#define ZKP_BAD_RCPT        56
#define ZKP_BONDS           64
#define ZKP_BAD_ACC         72
#define ZKP_DIGEST          80

/* MakoRegDstState (128 bytes = 1 << 7): Nitro TEE registrar, CRL revocation,
 * idempotent prover-service, and RPC cache reorg DST.
 *  [0]   seed            (u64)
 *  [8]   rounds_run      (u64)
 *  [16]  registered      (u64 enclaves registered with clean CRL)
 *  [24]  deregistered    (u64 enclaves deregistered on CRL revocation/orphan)
 *  [32]  crl_revocations (u64 injected CRL cert revocations)
 *  [40]  proofs_created  (u64 prover-service sessions created)
 *  [48]  proofs_replayed (u64 idempotent replays + collision guards)
 *  [56]  proofs_purged   (u64 revoked-signer TEE sessions purged)
 *  [64]  cache_reorgs    (u64 L2 RPC cache reorg invalidations)
 *  [72]  revoked_final   (u64 — safety invariant: MUST stay 0)
 *  [80]  digest          (u64 deterministic state commitment)
 *  [88..127] reserved */
#define REGD_SIZE           128
#define REGD_SEED           0
#define REGD_ROUNDS         8
#define REGD_REGISTERED     16
#define REGD_DEREGISTERED   24
#define REGD_CRL_REVOKES    32
#define REGD_PROOFS_NEW     40
#define REGD_PROOFS_REPLAY  48
#define REGD_PROOFS_PURGED  56
#define REGD_CACHE_REORGS   64
#define REGD_REVOKED_FINAL  72
#define REGD_DIGEST         80

/* MakoPipeDstState (128 bytes): end-to-end Proposer Dispatcher -> Collector ->
 * L1 Anchor-Lag -> Challenger ProofAdapter + DelayedWETH batch-claim DST state:
 *  [0]   seed            (u64 deterministic PRNG seed)
 *  [8]   rounds          (u64 total intervals executed)
 *  [16]  dispatched      (u64 intervals dispatched through MakoPropWindow)
 *  [24]  collected       (u64 intervals collected & submitted)
 *  [32]  lag_paused      (u64 intervals paused by anchor-lag or L1 drift)
 *  [40]  disputes_won    (u64 Byzantine proposals challenged via ProofAdapter)
 *  [48]  bonds_resolved  (u64 DelayedWETH resolve() calls planned)
 *  [56]  bonds_unlocked  (u64 DelayedWETH unlock claimCredit() calls planned)
 *  [64]  bonds_withdrawn (u64 DelayedWETH withdraw claimCredit() calls planned)
 *  [72]  last_checkpoint (u64 last submitted L2 block — strictly monotonic)
 *  [80]  skipped_count   (u64 — safety invariant: MUST stay 0)
 *  [88]  bond_leak       (u64 — safety invariant: MUST stay 0)
 *  [96]  digest          (u64 deterministic state commitment)
 *  [104..127] reserved */
#define PIPED_SIZE            128
#define PIPED_SEED            0
#define PIPED_ROUNDS          8
#define PIPED_DISPATCHED      16
#define PIPED_COLLECTED       24
#define PIPED_LAG_PAUSED      32
#define PIPED_DISPUTES_WON    40
#define PIPED_BONDS_RESOLVED  48
#define PIPED_BONDS_UNLOCKED  56
#define PIPED_BONDS_WITHDRAWN 64
#define PIPED_LAST_CHECKPOINT 72
#define PIPED_SKIPPED_COUNT   80
#define PIPED_BOND_LEAK       88
#define PIPED_DIGEST          96
#define PIPED_INTERVAL_STEP   100

/* MakoAggDstState (128 bytes): end-to-end Nitro Enclave Pool + SP1 Range/Agg
 * continuity + Admin pause/resume + Anchor updater multi-epoch DST state:
 *  [0]   seed              (u64 deterministic PRNG seed)
 *  [8]   epochs            (u64 total epochs executed)
 *  [16]  enclave_leases    (u64 healthy on-chain Nitro enclave leases)
 *  [24]  enclave_cooldowns (u64 Nitro enclave failures tripping circuit breaker)
 *  [32]  ranges_aggregated (u64 contiguous SP1 range proofs verified & committed)
 *  [40]  admin_pauses      (u64 admin_stopProposer / admin_startProposer cycles)
 *  [48]  anchors_updated   (u64 monotonic AnchorStateRegistry updates committed)
 *  [56]  last_anchor_blk   (u64 last anchored L2 block — strictly monotonic)
 *  [64]  range_gaps        (u64 — safety invariant: MUST stay 0)
 *  [72]  unhealthy_accepts (u64 — safety invariant: MUST stay 0)
 *  [80]  anchor_regress    (u64 — safety invariant: MUST stay 0)
 *  [88]  digest            (u64 deterministic state commitment)
 *  [96..127] reserved */
#define AGGD_SIZE              128
#define AGGD_SEED              0
#define AGGD_EPOCHS            8
#define AGGD_ENCLAVE_LEASES    16
#define AGGD_ENCLAVE_COOLDOWNS 24
#define AGGD_RANGES_AGG        32
#define AGGD_ADMIN_PAUSES      40
#define AGGD_ANCHORS_UPDATED   48
#define AGGD_LAST_ANCHOR_BLK   56
#define AGGD_RANGE_GAPS        64
#define AGGD_UNHEALTHY_ACCEPTS 72
#define AGGD_ANCHOR_REGRESS    80
#define AGGD_DIGEST            88
#define AGGD_RANGE_STEP        100

#endif /* MAKO_TESTING_SIM_DEFS_INC */
