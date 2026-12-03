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


#endif /* MAKO_TESTING_SIM_DEFS_INC */
