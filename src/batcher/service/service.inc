/* Canonical layouts for Batcher Service Parity Monitor and Multi-Sequencer Selector.
 * Matches base/base crates/batcher/service/src/{l2_block_parity.rs,sequencers.rs}. */
#ifndef MAKO_BATCHER_SERVICE_INC
#define MAKO_BATCHER_SERVICE_INC

/* L2BlockSnap (96 bytes, 8-byte aligned) */
#define BSNP_NUMBER             0
#define BSNP_TIMESTAMP          8
#define BSNP_TX_PTR             16
#define BSNP_TX_COUNT           24
#define BSNP_HASH               32
#define BSNP_PARENT_HASH        64
#define BSNP_SIZE               96

/* ParityCompareOut (32 bytes, 8-byte aligned) */
#define PCO_KIND                0
#define PCO_MISMATCH_FLAGS      8
#define PCO_FIRST_TX_IDX        16
#define PCO_NUMBER              24
#define PCO_SIZE                32

/* Parity comparison kinds */
#define PCO_MATCH               0
#define PCO_MISMATCH            1
#define PCO_MISSING_SEQ         2
#define PCO_MISSING_VAL         3
#define PCO_MISSING_BOTH        4

/* Parity mismatch diagnostic bitmask */
#define PCO_DIFF_HASH           1
#define PCO_DIFF_PARENT         2
#define PCO_DIFF_TS             4
#define PCO_DIFF_TX_CNT         8
#define PCO_DIFF_TX_HASH        16

/* ParityMonitor (128 bytes, 8-byte aligned) */
#define PMON_START_BLOCK        0
#define PMON_NEXT_BLOCK         8
#define PMON_MAX_PER_TICK       16
#define PMON_SEQ_UNSAFE         24
#define PMON_SEQ_SAFE           32
#define PMON_VAL_UNSAFE         40
#define PMON_VAL_SAFE           48
#define PMON_CHECKED            56
#define PMON_MATCHES            64
#define PMON_MISMATCHES         72
#define PMON_MISSING            80
#define PMON_DIVERGENCE         88
#define PMON_LAST_CHECKED       96
#define PMON_LAST_MATCH         104
#define PMON_LAST_MISMATCH      112
#define PMON_FETCH_ERRORS       120
#define PMON_SIZE               128

/* SequencerSet (192 bytes, 8-byte aligned, up to 16 endpoints) */
#define BSEQ_MAX                16

#define BSEQ_ST_UNKNOWN         0
#define BSEQ_ST_ACTIVE          1
#define BSEQ_ST_STOPPED         2
#define BSEQ_ST_NOT_LEADER      3
#define BSEQ_ST_RPC_ERR         4
#define BSEQ_ST_TIMEOUT         5

#define BSEQ_COUNT              0
#define BSEQ_LEADER             8
#define BSEQ_ACTIVE_MASK        16
#define BSEQ_SPLIT_BRAIN_CNT    24
#define BSEQ_FAILOVER_CNT       32
#define BSEQ_NO_LEADER_CNT      40
#define BSEQ_REFRESH_CNT        48
#define BSEQ_HEALTH_STATES      56
#define BSEQ_SIZE               192


/* RecentTxSearch (64 bytes, 8-byte aligned) — matches batcher/service/recent_txs.rs */
#define BRTX_MAX_DEPTH          128
#define BRTX_ST_NEED_OLDEST     0
#define BRTX_ST_SEARCHING       1
#define BRTX_ST_DONE_FOUND      2
#define BRTX_ST_DONE_NO_RECENT  3
#define BRTX_ST_DONE_INCONSIST  4

#define BRTX_OLDEST_L1          0
#define BRTX_CURRENT_L1         8
#define BRTX_CURRENT_NONCE      16
#define BRTX_LOW                24
#define BRTX_HIGH               32
#define BRTX_RESULT_L1          40
#define BRTX_STATE              48
#define BRTX_PROBES             56
#define BRTX_SIZE               64

/* RecentTxRing (1056 bytes, 32-entry bounded confirmation ring) */
#define BRTR_CAP                32
#define BRTE_NONCE              0
#define BRTE_L1_BLOCK           8
#define BRTE_DA_BYTES           16
#define BRTE_FLAGS              24
#define BRTE_SIZE               32

#define BRTR_HEAD               0
#define BRTR_COUNT              8
#define BRTR_MAX_L1             16
#define BRTR_TOTAL_RECORDED     24
#define BRTR_ENTRIES            32
#define BRTR_SIZE               1056

/* BatcherSysCfg (128 bytes, 8-byte aligned) — matches batcher/service/system_config.rs */
#define BSYC_SEL_B0             0xe8
#define BSYC_SEL_B1             0x1b
#define BSYC_SEL_B2             0x2c
#define BSYC_SEL_B3             0x6d

#define BSYC_BATCHER_ADDR       0
#define BSYC_SIGNER_ADDR        24
#define BSYC_GAS_LIMIT          48
#define BSYC_MAX_DA_TX_SIZE     56
#define BSYC_MAX_DA_BLOCK_SIZE  64
#define BSYC_SCALAR_BASE        72
#define BSYC_SCALAR_BLOB        80
#define BSYC_L1_EPOCH           88
#define BSYC_AUTH_OK            96
#define BSYC_ROTATIONS          104
#define BSYC_UPDATES            112
#define BSYC_RESERVED           120
#define BSYC_SIZE               128

/* ThrottlePusherState (80 bytes, 8-byte aligned) — matches batcher/service/throttle.rs */
#define BTP_DEFAULT_REFRESH_MS  10000
#define BTP_RES_APPLIED         1
#define BTP_RES_REFUSED         2
#define BTP_RES_FATAL_UNSUP     3
#define BTP_RES_TRANSIENT       4

#define BTP_MAX_TX_SIZE         0
#define BTP_MAX_BLK_SIZE        8
#define BTP_REFRESH_INT         16
#define BTP_NEXT_PUSH           24
#define BTP_DIRTY               32
#define BTP_FATAL               40
#define BTP_APPLIED             48
#define BTP_REFUSED             56
#define BTP_TRANSIENT           64
#define BTP_SEQ_ID              72
#define BTP_SIZE                80

/* RollupNodeState (40 bytes, 8-byte aligned) — matches batcher/service/rollup_node.rs */
#define BRN_MODE_LEADER         0
#define BRN_MODE_VALIDATOR      1
#define BRN_TARGET_VALIDATOR    0xFFFFFFFFFFFFFFFF

#define BRN_MODE                0
#define BRN_ACTIVE_IDX          8
#define BRN_POLLS_OK            16
#define BRN_POLLS_ERR           24
#define BRN_SEQ_ID              32
#define BRN_SIZE                40

#endif
