/* L1 tx-manager layouts & constants mirroring base/base/crates/utilities/tx-manager. */
#ifndef MAKO_TXMGR_DEFS_INC
#define MAKO_TXMGR_DEFS_INC

/* Maximum recycled nonces tracked in MakoNonceState (sorted ascending) */
#define TXM_MAX_RETURNED        16

/* MakoNonceState (168 bytes) */
#define TXM_NC_HAS_NONCE        0   /* u64: 0 = unset, 1 = cached */
#define TXM_NC_NONCE            8   /* u64: next cached nonce */
#define TXM_NC_GEN              16  /* u64: reset generation counter */
#define TXM_NC_HIGH_WATER       24  /* u64: highest reserved nonce + 1 */
#define TXM_NC_RET_LEN          32  /* u64: active count in returned[0..16] */
#define TXM_NC_RET_BUF          40  /* u64[16]: sorted ascending recycled nonces */
#define TXM_NC_SIZE             168

/* Critical send-loop error codes */
#define TXM_CRIT_NONE               0
#define TXM_CRIT_NONCE_TOO_LOW      1
#define TXM_CRIT_MEMPOOL_EXPIRED    2

/* Maximum mined transaction hashes tracked per SendState */
#define TXM_MAX_MINED           8

/* MakoSendState (328 bytes) */
#define TXM_SS_ABORT_THRESH     0   /* u64: safe_abort_nonce_too_low_count (>= 1) */
#define TXM_SS_HAS_PUB          8   /* u64: 0/1 has_published */
#define TXM_SS_NTL_CNT          16  /* u64: nonce_too_low_count */
#define TXM_SS_BUMP_CNT         24  /* u64: fee bump counter */
#define TXM_SS_HAS_DEADLINE     32  /* u64: 0/1 mempool_deadline set */
#define TXM_SS_DEADLINE_NS      40  /* u64: runtime-relative mempool deadline (ns) */
#define TXM_SS_MINED_LEN        48  /* u64: count of hashes in TXM_SS_MINED[0..8] */
#define TXM_SS_HAS_NONCE        56  /* u64: 0/1 assigned_nonce set */
#define TXM_SS_NONCE            64  /* u64: assigned_nonce */
#define TXM_SS_MINED            72  /* B256[8]: 256 bytes */
#define TXM_SS_SIZE             328

#endif /* MAKO_TXMGR_DEFS_INC */
