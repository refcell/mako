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

#endif /* MAKO_TESTING_SIM_DEFS_INC */
