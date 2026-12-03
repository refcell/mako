/* Bounded DaArtifactLedger & adaptive ShadowEstimator layouts (AArch64 LE).
 * Matches base/base crates/batcher/encoder/src/{artifact.rs,buffered_block.rs}.
 */
#ifndef MAKO_BATCHER_LEASE_SHADOW_INC
#define MAKO_BATCHER_LEASE_SHADOW_INC

/* DaArtifactLedger (1584 bytes, 8-byte aligned, 32 artifact slots) */
#define BLEA_CAP                32
#define BLEA_MAX_LEASE          6

#define BLEA_ST_READY           0
#define BLEA_ST_PENDING         1
#define BLEA_ST_CONFIRMED       2
#define BLEA_ST_MASK            3
#define BLEA_FLAG_CALLDATA      0x100
#define BLEA_FLAG_HAS_LAST      0x200
#define BLEA_FLAGS_MASK         0x300

#define BLEA_COUNT              0
#define BLEA_NEXT_ID            8
#define BLEA_NEXT_SUB_ID        16
#define BLEA_READY_BLOBS        24
#define BLEA_PENDING            32
#define BLEA_CONFIRMED          40
#define BLEA_ENTRIES            48

#define BLEE_ID                 0
#define BLEE_SUB_ID             8
#define BLEE_CHAN_TAG           16
#define BLEE_KIND_STATE         24
#define BLEE_FRAME_CNT          32
#define BLEE_BYTES              40
#define BLEE_SIZE               48

#define BLEA_SIZE               (BLEA_ENTRIES + BLEA_CAP * BLEE_SIZE) /* 1584 */

/* ShadowEstimator (64 bytes, 8-byte aligned) */
#define BSHD_BATCH_OVERHEAD     70
#define BSHD_RATIO_ONE          32768
#define BSHD_RATIO_MIN          3277
#define BSHD_RATIO_MAX          39322
#define BSHD_DEFAULT_RATIO      19661

#define BSHD_RATIO_Q15          0
#define BSHD_TARGET_OUT         8
#define BSHD_ACCUM_RAW          16
#define BSHD_ACCUM_EST_DA       24
#define BSHD_LAST_ACTUAL_RAW    32
#define BSHD_LAST_ACTUAL_COMP   40
#define BSHD_SAMPLES            48
#define BSHD_BLOCKS             56
#define BSHD_SIZE               64

#endif
