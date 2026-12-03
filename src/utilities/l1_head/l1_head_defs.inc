/* L1 head calculator & tracker layout mirroring base/base/crates/utilities/l1-head. */
#ifndef MAKO_L1_HEAD_DEFS_INC
#define MAKO_L1_HEAD_DEFS_INC

/* MakoL1Head: 64 bytes */
#define L1H_NUMBER              0   /* u64: latest observed L1 block number */
#define L1H_HASH                8   /* u8[32]: latest observed L1 block hash (B256) */
#define L1H_TIMESTAMP           40  /* u64: L1 block header timestamp (seconds) */
#define L1H_SEEN_NS             48  /* u64: local monotonic clock when observed (ns) */
#define L1H_FLAGS               56  /* u64: bitmask of L1H_FLAG_* */
#define L1H_SIZE                64

#define L1H_FLAG_INIT           1
#define L1H_FLAG_REORGED        2

/* Return codes for mako_l1_head_observe */
#define L1H_OBS_INIT            0   /* first block recorded */
#define L1H_OBS_ADVANCE         1   /* strictly newer L1 block number */
#define L1H_OBS_SAME            2   /* duplicate head (same number & hash) */
#define L1H_OBS_REORG           3   /* same height hash mismatch or lower block number */

/* Default Base mainnet parameters */
#define L1H_DEFAULT_SEQ_WINDOW  3600

#endif /* MAKO_L1_HEAD_DEFS_INC */
