/* Canonical struct layouts and constants for pure-ASM batcher sources & pollers.
 *
 * Mirrors base/base:
 *   - crates/batcher/source/src/polling.rs               (PollingBlockSource)
 *   - crates/batcher/source/src/l1_hybrid.rs             (HybridL1HeadSource)
 *   - crates/batcher/service/src/derivation_status_poller.rs (DerivationStatusPoller)
 */

#ifndef MAKO_BATCHER_SOURCE_INC
#define MAKO_BATCHER_SOURCE_INC

/* Compact BlockInfo (48 bytes, 8-byte aligned) */
#define BSRC_BLK_HASH           0       /* u8[32]: block hash */
#define BSRC_BLK_NUM            32      /* u64: block number */
#define BSRC_BLK_TS             40      /* u64: block timestamp */
#define BSRC_BLK_SIZE           48

/* Incoming PolledBlock header summary (80 bytes, 8-byte aligned) */
#define BSRC_PB_HASH            0       /* u8[32]: block hash */
#define BSRC_PB_PARENT          32      /* u8[32]: parent hash */
#define BSRC_PB_NUM             64      /* u64: block number */
#define BSRC_PB_TS              72      /* u64: block timestamp */
#define BSRC_PB_SIZE            80

/* PollingBlockSource state (104 bytes, 8-byte aligned) */
#define BSRC_L2_TIP             0       /* BlockInfo[48]: trusted tip */
#define BSRC_L2_TIP_NUM         32      /* BSRC_L2_TIP + BSRC_BLK_NUM */
#define BSRC_L2_TIP_TS          40      /* BSRC_L2_TIP + BSRC_BLK_TS */
#define BSRC_L2_POLL_INT        48      /* u64: poll_interval (ms) */
#define BSRC_L2_NEXT_POLL       56      /* u64: next_poll_at (ms) */
#define BSRC_L2_BLOCKS          64      /* u64: consecutive blocks delivered */
#define BSRC_L2_REORGS          72      /* u64: parent-hash mismatch reorgs */
#define BSRC_L2_ERRORS          80      /* u64: provider poll errors */
#define BSRC_L2_UNEXP           88      /* u64: unexpected block-number replies */
#define BSRC_L2_RESETS          96      /* u64: catchup resets */
#define BSRC_L2_SIZE            104

/* L2BlockEvent / poll step result codes */
#define BSRC_EVT_WAIT           0
#define BSRC_EVT_BLOCK          1
#define BSRC_EVT_REORG          2
#define BSRC_EVT_UNEXPECTED_NUM 3
#define BSRC_EVT_RETRY          4

/* HybridL1HeadSource state (72 bytes, 8-byte aligned) */
#define BSRC_L1_HAS_HEAD        0       /* u64: 0 = None, 1 = Some(last_head) */
#define BSRC_L1_LAST_HEAD       8       /* u64: last emitted L1 head number */
#define BSRC_L1_SUB_ACTIVE      16      /* u64: 1 = subscription live, 0 = poll fallback */
#define BSRC_L1_POLL_INT        24      /* u64: poll_interval (ms) */
#define BSRC_L1_NEXT_POLL       32      /* u64: next_poll_at (ms) */
#define BSRC_L1_EMITTED         40      /* u64: strictly advancing heads emitted */
#define BSRC_L1_SKIPPED         48      /* u64: stale or duplicate heads skipped */
#define BSRC_L1_POLL_ERRS       56      /* u64: poll error count */
#define BSRC_L1_SUB_DROPS       64      /* u64: subscription EOF drop count */
#define BSRC_L1_SIZE            72

/* DerivationStatusSnapshot (96 bytes, 8-byte aligned) */
#define BSRC_SNAP_SAFE_L2       0       /* BlockInfo[48]: safe L2 head */
#define BSRC_SNAP_CURR_L1       48      /* BlockInfo[48]: current L1 block */
#define BSRC_SNAP_SIZE          96

/* DerivationStatusPoller state (144 bytes, 8-byte aligned) */
#define BSRC_DS_LAST            0       /* DerivationStatusSnapshot[96] */
#define BSRC_DS_POLL_INT        96      /* u64: poll_interval (ms) */
#define BSRC_DS_NEXT_POLL       104     /* u64: next_poll_at (ms) */
#define BSRC_DS_EMITTED         112     /* u64: changed statuses emitted */
#define BSRC_DS_SKIPPED_EMPTY   120     /* u64: empty safe_l2/current_l1 skipped */
#define BSRC_DS_SKIPPED_DUP     128     /* u64: identical unchanged statuses skipped */
#define BSRC_DS_ERRORS          136     /* u64: provider poll errors */
#define BSRC_DS_SIZE            144

/* DerivationStatusPoller poll result codes */
#define BSRC_DS_SKIP_DUP        0
#define BSRC_DS_EMIT            1
#define BSRC_DS_SKIP_EMPTY      2

#endif /* MAKO_BATCHER_SOURCE_INC */
