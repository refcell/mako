/* OP Stack Derivation Stages 1-3: L1Traversal, L1Retrieval, and FrameQueue (incl. Holocene). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* u64 mako_binfo_copy80(BlockInfo *dst, const BlockInfo *src) -> 0 (zero-spill, alias-safe). */
FN_BEGIN mako_binfo_copy80
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    ldp     x10, x11, [x1, #64]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    stp     x10, x11, [x0, #64]
    mov     x0, #0
    ret
FN_END mako_binfo_copy80

/* u64 mako_l1trav_reset(L1Traversal *st, const BlockInfo *origin, const RollupConfig *cfg) -> 0. */
FN_BEGIN mako_l1trav_reset
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_binfo_copy80)
    mov     x0, x21
    mov     x1, #MAKO_FORK_HOLOCENE
    ldr     x2, [x20, #BINFO_TIMESTAMP]
    bl      SYM(mako_rollup_fork_active)
    mov     x3, x19
    mov     x4, x0
    mov     x5, #1
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     xzr, x5, [x3, #L1TRAV_DONE]
    str     x4, [x3, #L1TRAV_HOLOCENE_ACTIVE]
    mov     x0, #MAKO_OK
    ret
FN_END mako_l1trav_reset

/* i64 mako_l1trav_next_block(L1Traversal *st, BlockInfo *out) -> MAKO_OK or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_l1trav_next_block
    ldp     x2, x3, [x0, #L1TRAV_DONE]
    cbz     x3, .Ll1tn_eof
    cbnz    x2, .Ll1tn_eof
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x2, x0
    mov     x0, x1
    mov     x1, x2
    bl      SYM(mako_binfo_copy80)
    mov     x3, x19
    mov     x4, #1
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x4, [x3, #L1TRAV_DONE]
    mov     x0, #MAKO_OK
    ret
.Ll1tn_eof:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_l1trav_next_block

/* i64 mako_l1trav_advance(L1Traversal *st, const BlockInfo *next_l1, const RollupConfig *cfg).
 * Enforces chain continuity (reorg -> MAKO_ERR_INVALID without mutating state) and signals
 * MAKO_DERIVE_RESET_HOLOCENE (1) on the first Holocene-active L1 block. */
FN_BEGIN mako_l1trav_advance
    ldr     x3, [x0, #L1TRAV_HAS_BLOCK]
    cbz     x3, .Ll1ta_eof
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_binfo_is_parent_of)
    cbz     x0, .Ll1ta_reorg
    ldr     x22, [x19, #L1TRAV_HOLOCENE_ACTIVE]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    mov     x0, x21
    mov     x1, #MAKO_FORK_HOLOCENE
    ldr     x2, [x20, #BINFO_TIMESTAMP]
    bl      SYM(mako_rollup_fork_active)
    mov     x3, x19
    mov     x4, x22
    mov     x5, x0
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     xzr, [x3, #L1TRAV_DONE]
    str     x5, [x3, #L1TRAV_HOLOCENE_ACTIVE]
    cmp     x4, #0
    cset    x6, eq
    and     x0, x6, x5
    ret
.Ll1ta_reorg:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ll1ta_eof:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_l1trav_advance

/* u64 mako_l1ret_filter_tx(const u8 from[20], const u8 to[20], u64 has_to,
 *                          const u8 batcher[20], const u8 inbox[20]) -> 0 or 1.
 * Constant-time batcher tx filter: has_to != 0 && from == batcher && to == inbox. */
FN_BEGIN mako_l1ret_filter_tx
    cbz     x2, .Ll1rf_no
    ldp     x5, x6, [x0, #0]
    ldr     w7, [x0, #16]
    ldp     x8, x9, [x3, #0]
    ldr     w10, [x3, #16]
    eor     x5, x5, x8
    eor     x6, x6, x9
    eor     x7, x7, x10
    orr     x11, x5, x6
    orr     x11, x11, x7
    ldp     x5, x6, [x1, #0]
    ldr     w7, [x1, #16]
    ldp     x8, x9, [x4, #0]
    ldr     w10, [x4, #16]
    eor     x5, x5, x8
    eor     x6, x6, x9
    eor     x7, x7, x10
    orr     x11, x11, x5
    orr     x11, x11, x6
    orr     x11, x11, x7
    cmp     x11, #0
    cset    x0, eq
    ret
.Ll1rf_no:
    mov     x0, #0
    ret
FN_END mako_l1ret_filter_tx

/* u64 mako_l1ret_open_block(L1Retrieval *st, const BlockInfo *blk) -> 0. */
FN_BEGIN mako_l1ret_open_block
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_binfo_copy80)
    mov     x2, x19
    mov     x3, #1
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    stp     x3, xzr, [x2, #L1RET_HAS_BLOCK]
    stp     xzr, xzr, [x2, #L1RET_BLOB_INDEX]
    mov     x0, #MAKO_OK
    ret
FN_END mako_l1ret_open_block

/* u64 mako_l1ret_clear(L1Retrieval *st) -> 0. */
FN_BEGIN mako_l1ret_clear
    stp     xzr, xzr, [x0, #L1RET_HAS_BLOCK]
    stp     xzr, xzr, [x0, #L1RET_BLOB_INDEX]
    mov     x0, #MAKO_OK
    ret
FN_END mako_l1ret_clear

/* u64 mako_fq_init(FrameQueue *fq) -> 0. */
FN_BEGIN mako_fq_init
    stp     xzr, xzr, [x0, #FQ_HEAD]
    mov     x0, #MAKO_OK
    ret
FN_END mako_fq_init

/* i64 mako_fq_pop(FrameQueue *fq, FrameView *out) -> MAKO_OK or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_fq_pop
    ldp     x2, x3, [x0, #FQ_HEAD]
    cmp     x2, x3
    b.hs    .Lfqp_empty
    cmp     x2, #MAKO_FQ_CAP
    b.hs    .Lfqp_empty
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    mov     x4, #FRAME_SIZE
    mul     x5, x2, x4
    add     x4, x0, #FQ_FRAMES
    add     x4, x4, x5
    mov     x0, x1
    mov     x1, x4
    bl      SYM(mako_batch_copy40)
    mov     x3, x19
    add     x4, x20, #1
    mov     x5, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    cmp     x4, x5
    csel    x4, xzr, x4, hs
    csel    x5, xzr, x5, hs
    stp     x4, x5, [x3, #FQ_HEAD]
    mov     x0, #MAKO_OK
    ret
.Lfqp_empty:
    stp     xzr, xzr, [x0, #FQ_HEAD]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_fq_pop

/* u64 mako_fq_drop_tail_ch(const FrameView *frames, u64 w, u64 id_lo, u64 id_hi) -> new_w <= w.
 * Zero-spill leaf dropping trailing frames matching (id_lo, id_hi) for Holocene rule 4. */
FN_BEGIN mako_fq_drop_tail_ch
    mov     x4, #FRAME_SIZE
.Lfqdt_loop:
    cbz     x1, .Lfqdt_done
    sub     x5, x1, #1
    mul     x6, x5, x4
    add     x6, x0, x6
    ldp     x7, x8, [x6, #FRAME_CHANNEL_ID]
    eor     x7, x7, x2
    eor     x8, x8, x3
    orr     x7, x7, x8
    cbnz    x7, .Lfqdt_done
    mov     x1, x5
    b       .Lfqdt_loop
.Lfqdt_done:
    mov     x0, x1
    ret
FN_END mako_fq_drop_tail_ch

/* u64 mako_fq_prune_holocene(FrameQueue *fq) -> pruned_len <= len.
 * O(N) in-place Holocene strict frame ordering pruner over fq->frames[0..len]. */
FN_BEGIN mako_fq_prune_holocene
    ldr     x1, [x0, #FQ_LEN]
    cmp     x1, #2
    b.lo    .Lfqph_noop
    cmp     x1, #MAKO_FQ_CAP
    b.hi    .Lfqph_noop
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* fq */
    add     x20, x0, #FQ_FRAMES         /* frames base */
    mov     x21, x1                     /* len (2..64) */
    mov     x22, #1                     /* w = 1 (frame 0 kept initially) */
    mov     x23, #1                     /* r = 1 */
.Lfqph_loop:
    cmp     x23, x21
    b.hs    .Lfqph_done
    mov     x4, #FRAME_SIZE
    mul     x24, x23, x4
    add     x24, x20, x24               /* cur_ptr = &frames[r] */
    cbz     x22, .Lfqph_keep
    sub     x5, x22, #1
    mul     x5, x5, x4
    add     x5, x20, x5                 /* prev_ptr = &frames[w - 1] */
    ldp     x6, x7, [x5, #FRAME_CHANNEL_ID]
    ldp     x8, x9, [x24, #FRAME_CHANNEL_ID]
    ldrh    w10, [x5, #FRAME_NUMBER]
    ldrb    w11, [x5, #FRAME_IS_LAST]
    ldrh    w12, [x24, #FRAME_NUMBER]
    eor     x8, x8, x6
    eor     x9, x9, x7
    orr     x8, x8, x9
    cbnz    x8, .Lfqph_diff_ch
    /* Same channel: drop if prev.is_last != 0 or prev.number + 1 != cur.number. */
    cbnz    w11, .Lfqph_next
    add     x10, x10, #1
    cmp     x10, x12
    b.ne    .Lfqph_next
    b       .Lfqph_keep
.Lfqph_diff_ch:
    /* Different channel: drop if cur.number != 0. */
    cbnz    w12, .Lfqph_next
    /* If prev.is_last == 0, drop entire incomplete previous channel first. */
    cbnz    w11, .Lfqph_keep
    mov     x0, x20
    mov     x1, x22
    mov     x2, x6
    mov     x3, x7
    bl      SYM(mako_fq_drop_tail_ch)
    mov     x22, x0
.Lfqph_keep:
    mov     x4, #FRAME_SIZE
    mul     x0, x22, x4
    add     x0, x20, x0
    mov     x1, x24
    bl      SYM(mako_batch_copy40)
    add     x22, x22, #1
.Lfqph_next:
    add     x23, x23, #1
    b       .Lfqph_loop
.Lfqph_done:
    mov     x3, x19
    mov     x0, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     xzr, x0, [x3, #FQ_HEAD]
    ret
.Lfqph_noop:
    mov     x0, x1
    ret
FN_END mako_fq_prune_holocene

/* u64 mako_fq_load_v0(FrameQueue *fq, const u8 *data, u64 data_len,
 *                     const RollupConfig *cfg, u64 origin_ts) -> queue_len. */
FN_BEGIN mako_fq_load_v0
    ldp     x5, x6, [x0, #FQ_HEAD]
    cmp     x5, x6
    b.lo    .Lfql_nonempty
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    add     x0, x19, #FQ_FRAMES
    mov     x3, x2
    mov     x2, x1
    mov     x1, #MAKO_FQ_CAP
    bl      SYM(mako_frame_parse_v0)
    tbnz    x0, #63, .Lfql_ignore
    stp     xzr, x0, [x19, #FQ_HEAD]
    mov     x0, x20
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x21
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lfql_ret_len
    mov     x0, x19
    bl      SYM(mako_fq_prune_holocene)
    b       .Lfql_ret
.Lfql_ignore:
    stp     xzr, xzr, [x19, #FQ_HEAD]
    mov     x0, #0
    b       .Lfql_ret
.Lfql_ret_len:
    ldr     x0, [x19, #FQ_LEN]
.Lfql_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lfql_nonempty:
    sub     x0, x6, x5
    ret
FN_END mako_fq_load_v0
