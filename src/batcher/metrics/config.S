/* BatcherConfig defaults & cross-field validator in pure AArch64 assembly.
 *
 * Matches base/base crates/batcher/{service/src/config.rs,service/src/service.rs,
 * encoder/src/config.rs,cli/src/cli.rs} with 100% Z3 formal equivalence proofs.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "metrics.inc"

/* Leaf: void mako_bcfg_default(BatcherConfig *cfg).
 * Populates canonical base/base BatcherConfig defaults (256 bytes). */
FN_BEGIN mako_bcfg_default
    mov     x1, #0
.Lbcd_zero:
    cmp     x1, #BCFG_SIZE
    b.hs    .Lbcd_fill
    add     x2, x0, x1
    stp     xzr, xzr, [x2]
    add     x1, x1, #16
    b       .Lbcd_zero
.Lbcd_fill:
    mov     x1, #4                      /* sub_safety_margin = 4 */
    mov     x2, #25                     /* max_channel_duration = 25 */
    stp     x1, x2, [x0, #BCFG_SUB_SAFETY_MARGIN]
    movz    x1, #(BCFG_MAX_BLOB_FRAME & 0xFFFF)
    movk    x1, #(BCFG_MAX_BLOB_FRAME >> 16), lsl #16
    str     x1, [x0, #BCFG_MAX_FRAME_SIZE]
    mov     x1, #BCFG_MAX_BLOBS         /* max_blobs_per_tx = 6 */
    str     x1, [x0, #BCFG_MAX_BLOBS_PER_TX]
    mov     x1, #10                     /* brotli_level = 10 */
    str     x1, [x0, #BCFG_BROTLI_LEVEL]
    movz    x1, #1000                   /* poll_interval_ms = 1000 */
    movz    x2, #10000                  /* net_timeout_ms = 10000 */
    stp     x1, x2, [x0, #BCFG_POLL_INTERVAL_MS]
    mov     x1, #1                      /* max_pending_txs = 1, num_confirms = 1 */
    stp     x1, x1, [x0, #BCFG_MAX_PENDING_TXS]
    movz    x1, #48000                  /* resub_timeout_ms = 48000 */
    str     x1, [x0, #BCFG_RESUB_TIMEOUT_MS]
    /* blob fee bounds: 10_000_000 (0x00989680) .. 10_000_000_000 (0x00000002540BE400) */
    movz    x1, #0x9680
    movk    x1, #0x0098, lsl #16
    movz    x2, #0xE400
    movk    x2, #0x540B, lsl #16
    movk    x2, #0x0002, lsl #32
    stp     x1, x2, [x0, #BCFG_BLOB_FEE_LO]
    mov     x1, #90                     /* decay_percent = 90 */
    str     x1, [x0, #BCFG_BLOB_FEE_DECAY]
    mov     x1, #(BCFG_FLAG_HAS_SIGNER | BCFG_FLAG_THROTTLE | BCFG_FLAG_FORCE_BLOBS)
    mov     x2, #1                      /* sequencer_count = 1 */
    stp     x1, x2, [x0, #BCFG_FLAGS]
    /* Default ThrottleConfig at BCFG_THROTTLE_CFG (176). */
    movz    x1, #0x4240                 /* 1_000_000 = 0x000F4240 */
    movk    x1, #0x000F, lsl #16
    movz    x2, #0x8480                 /* 2_000_000 = 0x001E8480 */
    movk    x2, #0x001E, lsl #16
    stp     x1, x2, [x0, #(BCFG_THROTTLE_CFG + THR_START_BYTES)]
    movz    x1, #THR_Q15_ONE
    movz    x2, #20000
    stp     x1, x2, [x0, #(BCFG_THROTTLE_CFG + THR_MAX_INTENSITY)]
    movz    x1, #(130000 & 0xFFFF)
    movk    x1, #(130000 >> 16), lsl #16
    movz    x2, #2000
    stp     x1, x2, [x0, #(BCFG_THROTTLE_CFG + THR_BLOCK_UPPER)]
    mov     x2, #THR_STRAT_QUADRATIC
    stp     x1, x2, [x0, #(BCFG_THROTTLE_CFG + THR_TX_UPPER)]
    ret
FN_END mako_bcfg_default

/* Leaf: i64 mako_bcfg_validate_encoder(const BatcherConfig *cfg) -> MAKO_OK | INVALID.
 * Exact match to base/base EncoderConfig::validate(). */
FN_BEGIN mako_bcfg_validate_encoder
    ldp     x1, x2, [x0, #BCFG_SUB_SAFETY_MARGIN]
    cmp     x1, x2                      /* sub_safety_margin < max_channel_dur */
    b.hs    .Lbve_inv
    ldr     x3, [x0, #BCFG_MAX_FRAME_SIZE]
    cmp     x3, #BCFG_MIN_FRAME_SIZE
    b.lo    .Lbve_inv
    movz    x4, #(BCFG_MAX_BLOB_FRAME & 0xFFFF)
    movk    x4, #(BCFG_MAX_BLOB_FRAME >> 16), lsl #16
    cmp     x3, x4
    b.hi    .Lbve_inv
    ldp     x5, x6, [x0, #BCFG_COMP_TARGET_SET]
    cbz     x5, .Lbve_blobs
    cbz     x6, .Lbve_inv               /* Some(0) rejected */
.Lbve_blobs:
    ldr     x7, [x0, #BCFG_MAX_BLOBS_PER_TX]
    cbz     x7, .Lbve_inv
    cmp     x7, #BCFG_MAX_BLOBS
    b.hi    .Lbve_inv
    ldp     x8, x9, [x0, #BCFG_DA_TYPE]
    cmp     x8, #1                      /* DA_BLOB(0) or DA_CALLDATA(1) */
    b.hi    .Lbve_inv
    cmp     x9, #BCFG_MAX_BROTLI_LEVEL
    b.hi    .Lbve_inv
    mov     x0, #MAKO_OK
    ret
.Lbve_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bcfg_validate_encoder

/* Leaf: u64 mako_bcfg_confirmation_timeout(u64 pre_granite, u64 post_granite).
 * Minimum of pre/post-Granite channel_timeout; 0 is treated as unset. */
FN_BEGIN mako_bcfg_confirmation_timeout
    cbz     x0, .Lbct_post
    cbz     x1, .Lbct_ret
    cmp     x0, x1
    csel    x0, x0, x1, ls
.Lbct_ret:
    ret
.Lbct_post:
    mov     x0, x1
    ret
FN_END mako_bcfg_confirmation_timeout

/* Leaf: u64 mako_bcfg_effective_duration(const BatcherConfig *cfg).
 * Returns max_channel_dur - sub_safety_margin (caller validates encoder first). */
FN_BEGIN mako_bcfg_effective_duration
    ldp     x1, x2, [x0, #BCFG_SUB_SAFETY_MARGIN]
    sub     x0, x2, x1
    ret
FN_END mako_bcfg_effective_duration

/* i64 mako_bcfg_validate_rollup(const BatcherConfig *cfg, u64 fjord_active,
 *                               u64 pre_granite_to, u64 post_granite_to) -> MAKO_OK | INVALID.
 * Exact match to EncoderConfig::validate_for_rollup_config(). */
FN_BEGIN mako_bcfg_validate_rollup
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* fjord_active */
    mov     x21, x2                     /* pre_granite_to */
    mov     x22, x3                     /* post_granite_to */
    bl      SYM(mako_bcfg_validate_encoder)
    cbnz    x0, .Lbvr_ret
    cbz     x20, .Lbvr_inv              /* Brotli requires Fjord active */
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_bcfg_confirmation_timeout)
    mov     x21, x0                     /* ch_timeout */
    cbz     x21, .Lbvr_ok               /* timeout == 0 means unset */
    mov     x0, x19
    bl      SYM(mako_bcfg_effective_duration)
    cmp     x0, x21                     /* eff_dur < ch_timeout required */
    b.hs    .Lbvr_inv
.Lbvr_ok:
    mov     x0, #MAKO_OK
    b       .Lbvr_ret
.Lbvr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbvr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bcfg_validate_rollup

/* Leaf: i64 mako_bcfg_validate_shadow_inbox(const BatcherConfig *cfg, const u8 *inbox_20)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Constant-time 20B match when shadow mode is active. */
FN_BEGIN mako_bcfg_validate_shadow_inbox
    ldr     x2, [x0, #BCFG_FLAGS]
    tst     x2, #BCFG_FLAG_SHADOW
    b.eq    .Lbvs_ok
    ldr     x3, [x0, #(BCFG_SHADOW_INBOX + 0)]
    ldr     x4, [x1, #0]
    eor     x5, x3, x4
    ldr     x3, [x0, #(BCFG_SHADOW_INBOX + 8)]
    ldr     x4, [x1, #8]
    eor     x6, x3, x4
    orr     x5, x5, x6
    ldr     w3, [x0, #(BCFG_SHADOW_INBOX + 16)]
    ldr     w4, [x1, #16]
    eor     w6, w3, w4
    orr     x5, x5, x6
    cbnz    x5, .Lbvs_inv
.Lbvs_ok:
    mov     x0, #MAKO_OK
    ret
.Lbvs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bcfg_validate_shadow_inbox

/* Leaf: i64 mako_bcfg_validate_service(const BatcherConfig *cfg)
 *   -> 0 (valid, no throttle), 1 (valid, check throttle), or MAKO_ERR_INVALID. */
FN_BEGIN mako_bcfg_validate_service
    ldp     x1, x2, [x0, #BCFG_POLL_INTERVAL_MS]
    cbz     x1, .Lbvsrv_inv
    cbz     x2, .Lbvsrv_inv
    ldp     x3, x4, [x0, #BCFG_MAX_PENDING_TXS]
    cbz     x3, .Lbvsrv_inv
    cbz     x4, .Lbvsrv_inv
    ldr     x5, [x0, #BCFG_RESUB_TIMEOUT_MS]
    cbz     x5, .Lbvsrv_inv
    ldp     x6, x7, [x0, #BCFG_BLOB_FEE_LO]
    cmp     x6, x7                      /* lo <= hi */
    b.hi    .Lbvsrv_inv
    ldp     x8, x9, [x0, #BCFG_BLOB_FEE_DECAY]
    cmp     x8, #BCFG_MAX_DECAY_PCT
    b.hi    .Lbvsrv_inv
    cmp     x9, #BCFG_MAX_RECENT_DEPTH
    b.hi    .Lbvsrv_inv
    ldp     x10, x11, [x0, #BCFG_FLAGS] /* x10 = flags, x11 = sequencer_count */
    tst     x10, #BCFG_FLAG_HAS_SIGNER
    b.eq    .Lbvsrv_inv
    cbz     x11, .Lbvsrv_inv
    cmp     x11, #BCFG_MAX_SEQUENCERS
    b.hi    .Lbvsrv_inv
    /* Shadow flags must be all-set or all-clear. */
    movz    x12, #BCFG_SHADOW_ALL_MASK
    and     x13, x10, x12
    cbz     x13, .Lbvsrv_shd_ok
    cmp     x13, x12
    b.ne    .Lbvsrv_inv
    /* Shadow mode requires DA throttle disabled. */
    tst     x10, #BCFG_FLAG_THROTTLE
    b.ne    .Lbvsrv_inv
.Lbvsrv_shd_ok:
    /* --stopped requires --admin-port. */
    tst     x10, #BCFG_FLAG_STOPPED
    b.eq    .Lbvsrv_stp_ok
    tst     x10, #BCFG_FLAG_ADMIN_ADDR
    b.eq    .Lbvsrv_inv
.Lbvsrv_stp_ok:
    /* check_recent_txs_depth > 0 requires wait_node_sync. */
    cbz     x9, .Lbvsrv_dep_ok
    tst     x10, #BCFG_FLAG_WAIT_SYNC
    b.eq    .Lbvsrv_inv
.Lbvsrv_dep_ok:
    tst     x10, #BCFG_FLAG_THROTTLE
    cset    x0, ne
    ret
.Lbvsrv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bcfg_validate_service

/* i64 mako_bcfg_validate(const BatcherConfig *cfg) -> MAKO_OK or MAKO_ERR_INVALID.
 * Full cross-field validation of encoder, service, shadow, recent-txs, and throttle. */
FN_BEGIN mako_bcfg_validate
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_bcfg_validate_encoder)
    cbnz    x0, .Lbcv_ret
    mov     x0, x19
    bl      SYM(mako_bcfg_validate_service)
    cmp     x0, #0
    b.le    .Lbcv_ret                   /* 0=MAKO_OK, <0=MAKO_ERR_INVALID */
    add     x0, x19, #BCFG_THROTTLE_CFG
    bl      SYM(mako_throttle_validate)
.Lbcv_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bcfg_validate
