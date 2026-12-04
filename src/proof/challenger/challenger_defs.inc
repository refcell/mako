/* OP Stack Fault Dispute Game (FDG) claim tree and challenger constants. */
#ifndef MAKO_PROOF_CHALLENGER_DEFS_INC
#define MAKO_PROOF_CHALLENGER_DEFS_INC

/* Game status codes (matches OP Stack GameStatus). */
#define FDG_IN_PROGRESS     0
#define FDG_CHALLENGER_WINS 1
#define FDG_DEFENDER_WINS   2

/* Claim flags bitmask. */
#define CLAIM_FLAG_COUNTERED 1
#define CLAIM_FLAG_DISPROVED 2
#define CLAIM_FLAG_ATTACK    4

/* MakoClaim (64 bytes, cache-line aligned: index << 6):
 *  [0..31]  claim_hash[32]
 *  [32]     position (u64 generalized index >= 1)
 *  [40]     parent_idx (u64; ~0 for root)
 *  [48]     clock_accum (u64 chess-clock seconds)
 *  [56]     flags (u64 bitmask) */
#define CLAIM_SIZE        64
#define CLAIM_HASH        0
#define CLAIM_POSITION    32
#define CLAIM_PARENT_IDX  40
#define CLAIM_CLOCK       48
#define CLAIM_FLAGS       56

/* MakoDisputeGame (64 bytes):
 *  [0]  claims_ptr (MakoClaim*)
 *  [8]  claims_cap (u64)
 *  [16] claims_len (u64)
 *  [24] max_depth  (u64 in 1..62)
 *  [32] max_clock  (u64 seconds)
 *  [40] created_at (u64 timestamp)
 *  [48] status     (u64: 0..2)
 *  [56] reserved */
#define FDG_SIZE          64
#define FDG_CLAIMS        0
#define FDG_CLAIMS_CAP    8
#define FDG_CLAIMS_LEN    16
#define FDG_MAX_DEPTH     24
#define FDG_MAX_CLOCK     32
#define FDG_CREATED_AT    40
#define FDG_STATUS        48

/* MakoBondEntry (32 bytes = 1 << 5): one escrowed claim bond. */
#define BENT_SIZE        32
#define BENT_CLAIMANT    0
#define BENT_AMOUNT      8
#define BENT_RECIPIENT   16
#define BENT_PAID        24

/* MakoBondLedger (40 bytes): escrowed bond accounting with conservation invariant. */
#define BLED_SIZE        40
#define BLED_ENTRIES     0
#define BLED_CAP         8
#define BLED_LEN         16
#define BLED_ESCROWED    24
#define BLED_CREDITED    32

/* Challenger scanner categories (base-proof-challenge/src/scanner.rs parity). */
#define SCAN_CAT_SKIP               0
#define SCAN_CAT_INVALID_TEE        1
#define SCAN_CAT_FRAUD_ZK_CHALLENGE 2
#define SCAN_CAT_INVALID_ZK         3
#define SCAN_CAT_INVALID_DUAL       4

/* MakoScanGame (128 bytes = 1 << 7): on-chain dispute game snapshot for scanner/anchor.
 *  [0..31]   claimed_root[32]
 *  [32]      game_type (u64)
 *  [40]      status (u64: FDG_IN_PROGRESS..FDG_DEFENDER_WINS)
 *  [48]      starting_block (u64)
 *  [56]      l2_block (u64)
 *  [64]      interval (u64)
 *  [72]      tee_present (u64: 0|1)
 *  [80]      zk_present (u64: 0|1)
 *  [88]      countered_idx_p1 (u64: 1-based challenged index, 0 if unchallenged)
 *  [96]      flags (u64: ANCHOR_FLG_* bitmask)
 *  [104]     created_at (u64)
 *  [112..127] reserved */
#define SGAM_SIZE             128
#define SGAM_CLAIMED_ROOT     0
#define SGAM_GAME_TYPE        32
#define SGAM_STATUS           40
#define SGAM_START_BLOCK      48
#define SGAM_L2_BLOCK         56
#define SGAM_INTERVAL         64
#define SGAM_TEE_PRESENT      72
#define SGAM_ZK_PRESENT       80
#define SGAM_COUNTERED_P1     88
#define SGAM_FLAGS            96
#define SGAM_CREATED_AT       104

/* MakoScanAction (32 bytes = 1 << 5): challenger action emitted by mako_scan_window.
 *  [0]  game_index (u64)
 *  [8]  category (u64: SCAN_CAT_INVALID_TEE..SCAN_CAT_INVALID_DUAL)
 *  [16] checkpoint_idx (u64: 0-based challenged index or 0 for full root)
 *  [24] target_l2_block (u64) */
#define SACT_SIZE             32
#define SACT_GAME_IDX         0
#define SACT_CATEGORY         8
#define SACT_CHECKPOINT_IDX   16
#define SACT_TARGET_BLOCK     24


/* Dispute attempt lifecycle constants (base-proof-challenge/src/dispute_attempt.rs parity). */
#define DINT_CHALLENGE          0
#define DINT_NULLIFY            1

#define DSRC_TEE                0
#define DSRC_ZK                 1

#define DPH_AWAITING_PROVER     0
#define DPH_READY               1
#define DPH_NEEDS_REPROVE       2
#define DPH_DROPPED             3
#define DPH_IGNORED             4

#define DACT_IDLE               0
#define DACT_POLL_PROVER        1
#define DACT_CHECK_CHAIN        2
#define DACT_SUBMIT             3
#define DACT_REPROVE            4
#define DACT_DROP               5
#define DACT_IGNORE             6

#define DA_FLG_HAS_ZK_FALLBACK  1
#define DA_FLG_FB_CHALLENGE     2
#define DA_FLG_PROVER_POLLED    4
#define DA_FLG_CHAIN_CHECKED    8

/* Revert codes (compatible with pipeline.S SUBM_REV_* 0..6 + generic transient=7). */
#define DREV_NONE               0
#define DREV_ALREADY_PROVEN     2
#define DREV_L1_TOO_OLD         3
#define DREV_INVALID_PARENT     4
#define DREV_INVALID_SIGNER     5
#define DREV_INVALID_PROOF      6
#define DREV_TRANSIENT          7

/* Bond claiming actions (base-proof-challenge/src/bond.rs parity). */
#define BCLAIM_NONE             0
#define BCLAIM_RESOLVE          1
#define BCLAIM_UNLOCK           2
#define BCLAIM_WITHDRAW         3

/* MakoDisputeAttempt (64 bytes = 1 << 6): one active challenger dispute attempt.
 *  [0]  game_id            (u64)
 *  [8]  phase              (u64: DPH_*)
 *  [16] source             (u64: DSRC_TEE|DSRC_ZK)
 *  [24] intent             (u64: DINT_CHALLENGE|DINT_NULLIFY)
 *  [32] started_at         (u64 monotonic timestamp)
 *  [40] proof_retries      (u64 prover failures / timeouts)
 *  [48] tee_submit_retries (u64 generic TEE tx failures)
 *  [56] flags              (u64 DA_FLG_* bitmask) */
#define DATT_SIZE               64
#define DATT_GAME_ID            0
#define DATT_PHASE              8
#define DATT_SOURCE             16
#define DATT_INTENT             24
#define DATT_STARTED_AT         32
#define DATT_PROOF_RETRIES      40
#define DATT_TEE_RETRIES        48
#define DATT_FLAGS              56

/* Challenger proof adapter, dispute submitter, and batch bond-claim planner
 * (base-proof-challenge proof_adapter.rs / submitter.rs / bond.rs parity). */
#define CADP_PROOF_TEE          0
#define CADP_PROOF_ZK_PLONK     1
#define CADP_PROOF_ZK_COMP      2

#define CADP_ADDR_STRIDE        32      /* 1 << 5: 20B address + 12B pad */
#define CADP_ADDR_MAX           16
#define CADP_BOND_MAX_BATCH     64

/* IAggregateVerifier 0-arg ABI selectors (verified via mako_keccak256). */
#define CADP_SEL_RESOLVE        0x2810e1d6  /* resolve() */
#define CADP_SEL_CLAIM_CREDIT   0x1333db2e  /* claimCredit() */

/* MakoBondGameState (128 bytes = 1 << 7): on-chain game snapshot for BondManager.
 *  [0..19]    game_addr[20]
 *  [24..31]   game_index (u64)
 *  [32..51]   bond_recipient[20]
 *  [56..63]   resolved_at (u64; 0 = unresolved)
 *  [64..83]   zk_prover[20] (zero if none)
 *  [88..95]   game_over (u64: 0|1)
 *  [96..103]  bond_unlocked (u64: 0|1)
 *  [104..111] bond_claimed (u64: 0|1)
 *  [112..119] unlock_ts (u64; DelayedWETH unlock timestamp)
 *  [120..127] bond_wei (u64; escrowed credit in wei) */
#define BGAM_SIZE               128
#define BGAM_GAME_ADDR          0
#define BGAM_GAME_INDEX         24
#define BGAM_BOND_RECIPIENT     32
#define BGAM_RESOLVED_AT        56
#define BGAM_ZK_PROVER          64
#define BGAM_GAME_OVER          88
#define BGAM_BOND_UNLOCKED      96
#define BGAM_BOND_CLAIMED       104
#define BGAM_UNLOCK_TS          112
#define BGAM_BOND_WEI           120

/* MakoBondPlanItem (64 bytes = 1 << 6): one planned bond-claim tx.
 *  [0..19]   game_addr[20]
 *  [24..31]  game_index (u64)
 *  [32..51]  recipient[20]
 *  [56..63]  action (u64: BCLAIM_RESOLVE..BCLAIM_WITHDRAW) */
#define BPLN_SIZE               64
#define BPLN_GAME_ADDR          0
#define BPLN_GAME_INDEX         24
#define BPLN_RECIPIENT          32
#define BPLN_ACTION             56

#endif /* MAKO_PROOF_CHALLENGER_DEFS_INC */
