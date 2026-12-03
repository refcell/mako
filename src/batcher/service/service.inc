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

#endif
