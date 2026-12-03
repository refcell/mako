/* Bounded zero-heap OP Stack ChannelManager FIFO queue in pure AArch64 assembly.
 * Mirrors base/base crates/batcher/encoder/src/encoder.rs (open, soft/hard auto-close,
 * L1 timeout, FIFO frame egress, safe-head pruning, and L1/L2 reorg reset). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "manager.inc"

    .text

/* void *mako_cm_slot_ptr(void *mgr, u64 head, u64 logical_idx). Pure leaf. */
FN_BEGIN mako_cm_slot_ptr
    add     x1, x1, x2
    and     x1, x1, #CM_INDEX_MASK
    lsl     x2, x1, #5                  /* phys * 32 */
    add     x2, x2, x2, lsl #2          /* phys * 160 = phys * 32 * 5 */
    add     x0, x0, #CM_SLOTS_OFF
    add     x0, x0, x2
    ret
FN_END mako_cm_slot_ptr

/* void *mako_cm_slot_arena_ptr(void *arena, u64 phys_idx, u64 stride). Pure leaf. */
FN_BEGIN mako_cm_slot_arena_ptr
    and     x1, x1, #CM_INDEX_MASK
    mul     x1, x1, x2
    add     x0, x0, x1
    ret
FN_END mako_cm_slot_arena_ptr

/* void mako_cm_gen_id(void *mgr, u8 *id16_out). Deterministic xorshift64* ChannelId. */
FN_BEGIN mako_cm_gen_id
    ldr     x2, [x0, #CM_PRNG_STATE]
    cbnz    x2, .Lcm_gid_s1
    movz    x2, #0x7c15
    movk    x2, #0x7f4a, lsl #16
    movk    x2, #0x79b9, lsl #32
    movk    x2, #0x9e37, lsl #48
.Lcm_gid_s1:
    eor     x2, x2, x2, lsr #12
    eor     x2, x2, x2, lsl #25
    eor     x2, x2, x2, lsr #27
    mov     x3, x2
    eor     x2, x2, x2, lsr #12
    eor     x2, x2, x2, lsl #25
    eor     x2, x2, x2, lsr #27
    str     x2, [x0, #CM_PRNG_STATE]
    stp     x3, x2, [x1, #0]
    ret
FN_END mako_cm_gen_id

/* i64 mako_cm_init(void *mgr, const void *cfg, void *raw_arena, void *comp_arena). */
FN_BEGIN mako_cm_init
    cbz     x2, .Lcm_init_inv
    cbz     x3, .Lcm_init_inv
    ldr     x4, [x1, #CM_CFG_TARGET_FRAME]
    cmp     x4, #(CH_FRAME_OVERHEAD + 1)
    b.lo    .Lcm_init_inv
    movz    x5, #0x4240
    movk    x5, #0x000f, lsl #16        /* 1_000_000 */
    cmp     x4, x5
    b.hi    .Lcm_init_inv
    ldr     x5, [x1, #CM_CFG_MAX_RLP]
    cbz     x5, .Lcm_init_inv
    ldr     x6, [x1, #CM_CFG_SOFT_TARGET]
    cbnz    x6, .Lcm_init_chk_soft
    mov     x6, x5                      /* soft_target == 0 -> max_rlp */
.Lcm_init_chk_soft:
    cmp     x6, x5
    b.hi    .Lcm_init_inv
    ldr     x7, [x1, #CM_CFG_SLOT_RAW_CAP]
    cbz     x7, .Lcm_init_inv
    ldr     x8, [x1, #CM_CFG_SLOT_COMP_CAP]
    cmp     x8, #32
    b.lo    .Lcm_init_inv
    stp     xzr, xzr, [x0, #CM_HEAD]
    stp     xzr, xzr, [x0, #CM_L1_HEAD]
    stp     x4, x5, [x0, #CM_TARGET_FRAME]
    str     x6, [x0, #CM_SOFT_TARGET]
    ldr     x9, [x1, #CM_CFG_MAX_DUR]
    str     x9, [x0, #CM_MAX_DURATION]
    ldr     x10, [x1, #CM_CFG_MARGIN]
    str     x10, [x0, #CM_SAFETY_MARGIN]
    ldr     x11, [x1, #CM_CFG_FLAGS]
    and     x11, x11, #(CH_FLAG_BROTLI | CH_FLAG_SPAN_BATCH)
    str     x11, [x0, #CM_CHANNEL_FLAGS]
    ldr     x12, [x1, #CM_CFG_PRNG_SEED]
    str     x12, [x0, #CM_PRNG_STATE]
    stp     x7, x8, [x0, #CM_SLOT_RAW_CAP]
    stp     x2, x3, [x0, #CM_RAW_ARENA]
    str     xzr, [x0, #CM_REORG_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lcm_init_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cm_init

/* i64 mako_cm_init_slot_ch(void *mgr, void *slot, u64 phys) -> 0 | err. */
FN_BEGIN mako_cm_init_slot_ch
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* mgr */
    mov     x20, x1                     /* slot (ChannelBuilder*) */
    mov     x21, x2                     /* phys idx */
    bl      SYM(mako_cm_gen_id)         /* writes id16 into slot[0..16) */
    mov     x0, x19
    mov     x1, #CM_RAW_ARENA
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    mov     x0, x19
    mov     x1, #CM_SLOT_RAW_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* raw_cap */
    mov     x0, x22
    mov     x1, x21
    mov     x2, x23
    bl      SYM(mako_cm_slot_arena_ptr)
    mov     x22, x0                     /* slot raw_buf */
    mov     x0, x19
    mov     x1, #CM_COMP_ARENA
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0
    mov     x0, x19
    mov     x1, #CM_SLOT_COMP_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0                     /* comp_cap */
    mov     x0, x24
    mov     x1, x21
    mov     x2, x25
    bl      SYM(mako_cm_slot_arena_ptr)
    mov     x24, x0                     /* slot comp_buf */
    mov     x0, x19
    mov     x1, #CM_TARGET_FRAME
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0                     /* target_frame */
    mov     x0, x19
    mov     x1, #CM_CHANNEL_FLAGS
    bl      SYM(mako_channel_load_u64)
    mov     x7, x0                      /* flags */
    mov     x0, x20
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     x5, x25
    mov     x6, x26
    bl      SYM(mako_channel_init)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_cm_init_slot_ch

/* i64 mako_cm_open_tail(void *mgr, u64 l1_block, u64 l2_block_num) -> 0 | err. */
FN_BEGIN mako_cm_open_tail
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* mgr */
    mov     x20, x1                     /* l1_block */
    mov     x21, x2                     /* l2_block_num */
    mov     x1, #CM_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* count */
    cmp     x22, #CM_MAX_CHANNELS
    b.hs    .Lcm_ot_full
    mov     x0, x19
    mov     x1, #CM_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* head */
    add     x24, x23, x22
    and     x24, x24, #CM_INDEX_MASK    /* phys tail idx */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x22
    bl      SYM(mako_cm_slot_ptr)
    mov     x25, x0                     /* slot ptr */
    mov     x0, x19
    mov     x1, x25
    mov     x2, x24
    bl      SYM(mako_cm_init_slot_ch)
    cmp     x0, #0
    b.lt    .Lcm_ot_ret
    mov     x0, x19
    mov     x1, #CM_MAX_DURATION
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #CM_SAFETY_MARGIN
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0
    mov     x0, x19
    mov     x1, #CM_MAX_RLP_BYTES
    bl      SYM(mako_channel_load_u64)
    mov     x4, x0
    mov     x0, x25
    mov     x1, x20
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_channel_set_timing)
    mov     x0, x25
    mov     x1, #CMS_L2_START
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x25
    mov     x1, #CMS_L2_END
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    add     x2, x22, #1
    mov     x0, x19
    mov     x1, #CM_COUNT
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
    b       .Lcm_ot_ret
.Lcm_ot_full:
    mov     x0, #MAKO_ERR_FULL
.Lcm_ot_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_cm_open_tail

/* i64 mako_cm_check_timeout(void *mgr, u64 l1_head) -> 1(closed) | 0 | err. */
FN_BEGIN mako_cm_check_timeout
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* mgr */
    mov     x20, x1                     /* l1_head */
    mov     x1, #CM_L1_HEAD
    bl      SYM(mako_channel_load_u64)
    cmp     x20, x0
    csel    x20, x20, x0, hi            /* monotonic l1_head */
    mov     x0, x19
    mov     x1, #CM_L1_HEAD
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #CM_COUNT
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lcm_ct_no
    sub     x21, x0, #1                 /* tail logical idx */
    mov     x0, x19
    mov     x1, #CM_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x21
    bl      SYM(mako_cm_slot_ptr)
    mov     x22, x0                     /* tail slot */
    mov     x1, #CH_FLAGS
    bl      SYM(mako_channel_load_u64)
    tbnz    x0, #0, .Lcm_ct_no          /* already closed */
    mov     x0, x22
    mov     x1, #CH_BLOCKS_ADDED
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lcm_ct_no              /* empty channel stays open */
    mov     x0, x22
    mov     x1, #CH_DEADLINE_L1
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #CM_MAX_DURATION
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x20
    mov     x1, x23
    bl      SYM(mako_channel_is_timed_out)
    cbz     x0, .Lcm_ct_no
    mov     x0, x22
    bl      SYM(mako_channel_close)
    cmp     x0, #0
    b.lt    .Lcm_ct_ret
    mov     x0, #1
    b       .Lcm_ct_ret
.Lcm_ct_no:
    mov     x0, #0
.Lcm_ct_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cm_check_timeout

/* i64 mako_cm_ensure_open_tail(void *mgr, u64 l2_block_num) -> 0 | err. */
FN_BEGIN mako_cm_ensure_open_tail
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #CM_COUNT
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lcm_eot_open
    sub     x21, x0, #1
    mov     x0, x19
    mov     x1, #CM_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x21
    bl      SYM(mako_cm_slot_ptr)
    mov     x1, #CH_FLAGS
    bl      SYM(mako_channel_load_u64)
    tbz     x0, #0, .Lcm_eot_ok         /* tail is already open */
.Lcm_eot_open:
    mov     x0, x19
    mov     x1, #CM_L1_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    bl      SYM(mako_cm_open_tail)
    b       .Lcm_eot_ret
.Lcm_eot_ok:
    mov     x0, #MAKO_OK
.Lcm_eot_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cm_ensure_open_tail

/* void *mako_cm_tail_slot(void *mgr). Helper assuming count > 0. */
FN_BEGIN mako_cm_tail_slot
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x1, #CM_COUNT
    bl      SYM(mako_channel_load_u64)
    sub     x20, x0, #1
    mov     x0, x19
    mov     x1, #CM_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    bl      SYM(mako_cm_slot_ptr)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_cm_tail_slot

/* i64 mako_cm_add_batch(mgr, batch_type, rlp, len, l2_num, l2_time) -> raw_len | err. */
FN_BEGIN mako_cm_add_batch
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* mgr */
    mov     x20, x1                     /* batch_type */
    mov     x21, x2                     /* batch_rlp */
    mov     x22, x3                     /* batch_len */
    mov     x23, x4                     /* l2_block_num */
    mov     x24, x5                     /* l2_time */
    mov     x1, x23
    bl      SYM(mako_cm_ensure_open_tail)
    cmp     x0, #0
    b.lt    .Lcm_ab_ret
    mov     x0, x19
    bl      SYM(mako_cm_tail_slot)
    mov     x25, x0                     /* tail slot */
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    bl      SYM(mako_channel_add_batch)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lcm_ab_post
    /* Tail hit hard RLP/buffer cap: if non-empty, auto-close and roll over to fresh tail. */
    mov     x0, x25
    mov     x1, #CH_BLOCKS_ADDED
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lcm_ab_full
    mov     x0, x25
    bl      SYM(mako_channel_close)
    cmp     x0, #0
    b.lt    .Lcm_ab_ret
    mov     x0, x19
    mov     x1, #CM_L1_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x23
    bl      SYM(mako_cm_open_tail)
    cmp     x0, #0
    b.lt    .Lcm_ab_ret
    mov     x0, x19
    bl      SYM(mako_cm_tail_slot)
    mov     x25, x0
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    bl      SYM(mako_channel_add_batch)
.Lcm_ab_post:
    cmp     x0, #0
    b.lt    .Lcm_ab_ret
    mov     x26, x0                     /* raw_len */
    mov     x0, x25
    mov     x1, #CMS_L2_END
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #CM_SOFT_TARGET
    bl      SYM(mako_channel_load_u64)
    cmp     x26, x0
    b.lo    .Lcm_ab_done
    mov     x0, x25
    bl      SYM(mako_channel_close)
    cmp     x0, #0
    b.lt    .Lcm_ab_ret
.Lcm_ab_done:
    mov     x0, x26
    b       .Lcm_ab_ret
.Lcm_ab_full:
    mov     x0, #MAKO_ERR_FULL
.Lcm_ab_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_cm_add_batch

/* i64 mako_cm_flush(void *mgr) -> 1(closed) | 0(noop) | err. */
FN_BEGIN mako_cm_flush
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x1, #CM_COUNT
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lcm_fl_no
    mov     x0, x19
    bl      SYM(mako_cm_tail_slot)
    mov     x20, x0
    mov     x1, #CH_FLAGS
    bl      SYM(mako_channel_load_u64)
    tbnz    x0, #0, .Lcm_fl_no          /* already closed */
    mov     x0, x20
    mov     x1, #CH_BLOCKS_ADDED
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lcm_fl_no              /* empty channel */
    mov     x0, x20
    bl      SYM(mako_channel_close)
    cmp     x0, #0
    b.lt    .Lcm_fl_ret
    mov     x0, #1
    b       .Lcm_fl_ret
.Lcm_fl_no:
    mov     x0, #0
.Lcm_fl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cm_flush

/* i64 mako_cm_next_frame(void *mgr, u8 *out_buf, u64 out_cap) -> wire_len | 0 | err. */
FN_BEGIN mako_cm_next_frame
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* mgr */
    mov     x20, x1                     /* out_buf */
    mov     x21, x2                     /* out_cap */
    mov     x1, #CM_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* count */
    mov     x0, x19
    mov     x1, #CM_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* head */
    mov     x24, #0                     /* i = 0 */
.Lcm_nf_loop:
    cmp     x24, x22
    b.hs    .Lcm_nf_none
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_cm_slot_ptr)
    mov     x25, x0                     /* slot */
    mov     x1, #CH_FLAGS
    bl      SYM(mako_channel_load_u64)
    tbz     x0, #0, .Lcm_nf_next        /* skip open channels */
    tbnz    x0, #1, .Lcm_nf_next        /* skip terminal channels */
    mov     x0, x25
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_channel_next_frame)
    cbnz    x0, .Lcm_nf_ret
.Lcm_nf_next:
    add     x24, x24, #1
    b       .Lcm_nf_loop
.Lcm_nf_none:
    mov     x0, #0
.Lcm_nf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_cm_next_frame

/* u64 mako_cm_prune_safe(void *mgr, u64 safe_l2_num) -> pruned_channels. */
FN_BEGIN mako_cm_prune_safe
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* mgr */
    mov     x20, x1                     /* safe_l2_num */
    mov     x1, #CM_SAFE_L2
    bl      SYM(mako_channel_load_u64)
    cmp     x20, x0
    csel    x20, x20, x0, hi
    mov     x0, x19
    mov     x1, #CM_SAFE_L2
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #CM_HEAD
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                     /* head */
    mov     x0, x19
    mov     x1, #CM_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* count */
    mov     x23, #0                     /* pruned */
.Lcm_ps_loop:
    cbz     x22, .Lcm_ps_done
    mov     x0, x19
    mov     x1, x21
    mov     x2, #0
    bl      SYM(mako_cm_slot_ptr)
    mov     x24, x0                     /* oldest slot */
    mov     x1, #CH_FLAGS
    bl      SYM(mako_channel_load_u64)
    tbz     x0, #1, .Lcm_ps_done        /* must be terminal (all frames emitted) */
    mov     x0, x24
    mov     x1, #CMS_L2_END
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x20
    b.hi    .Lcm_ps_done                /* l2_end > safe_l2 -> stop FIFO prune */
    add     x21, x21, #1
    and     x21, x21, #CM_INDEX_MASK
    sub     x22, x22, #1
    add     x23, x23, #1
    b       .Lcm_ps_loop
.Lcm_ps_done:
    mov     x0, x19
    mov     x1, #CM_HEAD
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #CM_COUNT
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_cm_prune_safe

/* u64 mako_cm_reorg_reset(void *mgr, u64 new_l1_head, u64 new_safe_l2) -> reorg_count. */
FN_BEGIN mako_cm_reorg_reset
    stp     xzr, xzr, [x0, #CM_HEAD]
    stp     x1, x2, [x0, #CM_L1_HEAD]
    ldr     x3, [x0, #CM_REORG_COUNT]
    add     x3, x3, #1
    str     x3, [x0, #CM_REORG_COUNT]
    mov     x0, x3
    ret
FN_END mako_cm_reorg_reset
