/* Bounded zero-heap OP Stack ChannelManager FIFO queue layout (AArch64 LE). */
#ifndef MAKO_BATCHER_MANAGER_INC
#define MAKO_BATCHER_MANAGER_INC

#include "../channel/channel.inc"

/* Ring capacity: power of two for branchless bitmask wraparound. */
#define CM_MAX_CHANNELS     8
#define CM_INDEX_MASK       7

/* ChannelManagerConfig struct (72 bytes, 8-byte aligned). */
#define CM_CFG_TARGET_FRAME 0    /* u64: frame size in [24, 1_000_000] */
#define CM_CFG_MAX_RLP      8    /* u64: hard uncompressed RLP limit per channel (> 0) */
#define CM_CFG_SOFT_TARGET  16   /* u64: soft target raw bytes (0 => max_rlp; <= max_rlp) */
#define CM_CFG_MAX_DUR      24   /* u64: max channel duration in L1 blocks */
#define CM_CFG_MARGIN       32   /* u64: sub safety margin in L1 blocks */
#define CM_CFG_FLAGS        40   /* u64: channel flags (CH_FLAG_BROTLI | CH_FLAG_SPAN_BATCH) */
#define CM_CFG_PRNG_SEED    48   /* u64: deterministic ChannelId PRNG seed */
#define CM_CFG_SLOT_RAW_CAP 56   /* u64: per-slot raw arena stride (> 0) */
#define CM_CFG_SLOT_COMP_CAP 64  /* u64: per-slot comp arena stride (>= 32) */
#define CM_CFG_SIZE         72

/* ChannelManager header layout (128 bytes, 8-byte aligned). */
#define CM_HEAD             0    /* u64: oldest active slot index in [0, 7] */
#define CM_COUNT            8    /* u64: active channel count in [0, 8] */
#define CM_L1_HEAD          16   /* u64: current observed L1 head block */
#define CM_SAFE_L2          24   /* u64: highest observed safe L2 block */
#define CM_TARGET_FRAME     32   /* u64: configured target frame size */
#define CM_MAX_RLP_BYTES    40   /* u64: configured hard uncompressed RLP cap */
#define CM_SOFT_TARGET      48   /* u64: configured soft target raw bytes */
#define CM_MAX_DURATION     56   /* u64: configured max L1 duration */
#define CM_SAFETY_MARGIN    64   /* u64: configured sub safety margin */
#define CM_CHANNEL_FLAGS    72   /* u64: configured channel mode flags */
#define CM_PRNG_STATE       80   /* u64: deterministic PRNG state */
#define CM_SLOT_RAW_CAP     88   /* u64: per-slot raw arena stride */
#define CM_SLOT_COMP_CAP    96   /* u64: per-slot comp arena stride */
#define CM_RAW_ARENA        104  /* u8*: caller raw arena (8 * slot_raw_cap) */
#define CM_COMP_ARENA       112  /* u8*: caller comp arena (8 * slot_comp_cap) */
#define CM_REORG_COUNT      120  /* u64: monotonic L1/L2 reorg reset counter */
#define CM_HDR_SIZE         128

/* Per-slot layout (160 bytes = ChannelBuilder(144) + l2_start + l2_end). */
#define CMS_CH              0    /* ChannelBuilder[144] */
#define CMS_L2_START        144  /* u64: first L2 block number in this channel */
#define CMS_L2_END          152  /* u64: last L2 block number in this channel */
#define CM_SLOT_SIZE        160

#define CM_SLOTS_OFF        128
#define CM_TOTAL_SIZE       (CM_HDR_SIZE + CM_MAX_CHANNELS * CM_SLOT_SIZE) /* 1408 */

#endif /* MAKO_BATCHER_MANAGER_INC */
