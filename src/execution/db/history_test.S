/* Native AArch64 tests & seeded fuzzing for Base Proof History versioned store & pruner. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

#define HTEST_CAP 256

SECTION_BSS
.p2align 4
L_ht_store:    .space HIST_STORE_SIZE
L_ht_entries:  .space (HTEST_CAP * HIST_ENT_SIZE)
/* Oracle table: 8 keys x 16 blocks -> { u64 state (0=absent,1=val,2=del), u64 val } = 16B */
L_ht_oracle:   .space (8 * 16 * 16)

SECTION_RODATA
L_hk_a:  .ascii "acct_a"
L_hv_1:  .ascii "v_blk0"
L_hv_2:  .ascii "v_blk5"
L_hv_3:  .ascii "v_blk12"

/* Test 1: VersionedValue BE wire bijection, tombstones, ProofWindow bounds, baseline pruning. */
FN_BEGIN mako_test_db_history_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#95]: wire_buf[64], [sp,#96]: dec_blk, [sp,#104]: dec_ptr, [sp,#112..#143]: val */

    /* 1. VersionedValue wire encode/decode bijection (BE block_num + payload + tombstone) */
    add     x0, sp, #32
    mov     x1, #64
    movz    x2, #0x1234
    movk    x2, #0x5678, lsl #16
    ADR_PAGE(x3, L_hv_1)
    ADD_PAGEOFF(x3, L_hv_1)
    mov     x4, #6
    bl      SYM(mako_hist_encode_versioned)
    cmp     x0, #14
    b.ne    .Lhtv_fail
    /* Check BE byte order: byte 4 == 0x56, byte 5 == 0x78, byte 6 == 0x12, byte 7 == 0x34 */
    ldrb    w9, [sp, #36]
    cmp     w9, #0x56
    b.ne    .Lhtv_fail
    ldrb    w9, [sp, #39]
    cmp     w9, #0x34
    b.ne    .Lhtv_fail

    add     x0, sp, #32
    mov     x1, #14
    add     x2, sp, #96
    add     x3, sp, #104
    bl      SYM(mako_hist_decode_versioned)
    cmp     x0, #6
    b.ne    .Lhtv_fail
    ldr     x9, [sp, #96]
    movz    x10, #0x1234
    movk    x10, #0x5678, lsl #16
    cmp     x9, x10
    b.ne    .Lhtv_fail

    /* 2. Init history store & append block 0 (genesis), block 5, block 8 (tombstone), block 12 */
    ADR_PAGE(x19, L_ht_store)
    ADD_PAGEOFF(x19, L_ht_store)
    mov     x0, x19
    ADR_PAGE(x1, L_ht_entries)
    ADD_PAGEOFF(x1, L_ht_entries)
    mov     x2, #HTEST_CAP
    bl      SYM(mako_hist_init)

    mov     x0, x19
    mov     x1, #0
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    ADR_PAGE(x4, L_hv_1)
    ADD_PAGEOFF(x4, L_hv_1)
    mov     x5, #6
    bl      SYM(mako_hist_append)
    cbnz    x0, .Lhtv_fail

    mov     x0, x19
    mov     x1, #5
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    ADR_PAGE(x4, L_hv_2)
    ADD_PAGEOFF(x4, L_hv_2)
    mov     x5, #6
    bl      SYM(mako_hist_append)
    cbnz    x0, .Lhtv_fail

    /* Block 8: tombstone (val_len = 0) */
    mov     x0, x19
    mov     x1, #8
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    ADR_PAGE(x4, L_hv_2)
    ADD_PAGEOFF(x4, L_hv_2)
    mov     x5, #0
    bl      SYM(mako_hist_append)
    cbnz    x0, .Lhtv_fail

    mov     x0, x19
    mov     x1, #12
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    ADR_PAGE(x4, L_hv_3)
    ADD_PAGEOFF(x4, L_hv_3)
    mov     x5, #7
    bl      SYM(mako_hist_append)
    cbnz    x0, .Lhtv_fail

    /* Non-monotonic block 11 must fail with MAKO_ERR_INVALID (-1)! */
    mov     x0, x19
    mov     x1, #11
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    ADR_PAGE(x4, L_hv_3)
    ADD_PAGEOFF(x4, L_hv_3)
    mov     x5, #7
    bl      SYM(mako_hist_append)
    cmn     x0, #1
    b.ne    .Lhtv_fail

    /* Historical reads: blk 3->v_blk0, blk 7->v_blk5, blk 10->tombstone, blk 12->v_blk12 */
    mov     x0, x19
    mov     x1, #3
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    add     x4, sp, #112
    mov     x5, #32
    bl      SYM(mako_hist_get_at)
    cmp     x0, #6
    b.ne    .Lhtv_fail
    add     x0, sp, #112
    ADR_PAGE(x1, L_hv_1)
    ADD_PAGEOFF(x1, L_hv_1)
    mov     x2, #6
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lhtv_fail

    mov     x0, x19
    mov     x1, #7
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    add     x4, sp, #112
    mov     x5, #32
    bl      SYM(mako_hist_get_at)
    cmp     x0, #6
    b.ne    .Lhtv_fail
    add     x0, sp, #112
    ADR_PAGE(x1, L_hv_2)
    ADD_PAGEOFF(x1, L_hv_2)
    mov     x2, #6
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lhtv_fail

    mov     x0, x19
    mov     x1, #10
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    add     x4, sp, #112
    mov     x5, #32
    bl      SYM(mako_hist_get_at)
    cbnz    x0, .Lhtv_fail           /* tombstone == 0! */

    /* 3. Prune before block 6 -> blk 0 superseded by blk 5 (pruned!), blk 5 KEPT as baseline! */
    mov     x0, x19
    mov     x1, #6
    bl      SYM(mako_hist_prune_before)
    cmp     x0, #1                   /* exactly 1 entry (blk 0) pruned! */
    b.ne    .Lhtv_fail

    /* Block 5 now out of ProofWindow -> MAKO_ERR_BOUNDS (-4)! */
    mov     x0, x19
    mov     x1, #5
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    add     x4, sp, #112
    mov     x5, #32
    bl      SYM(mako_hist_get_at)
    cmn     x0, #4
    b.ne    .Lhtv_fail

    /* Block 6 MUST still read v_blk5 (baseline preserved!), blk 8 -> 0, blk 12 -> v_blk12! */
    mov     x0, x19
    mov     x1, #6
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    add     x4, sp, #112
    mov     x5, #32
    bl      SYM(mako_hist_get_at)
    cmp     x0, #6
    b.ne    .Lhtv_fail
    add     x0, sp, #112
    ADR_PAGE(x1, L_hv_2)
    ADD_PAGEOFF(x1, L_hv_2)
    mov     x2, #6
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lhtv_fail

    mov     x0, x19
    mov     x1, #12
    ADR_PAGE(x2, L_hk_a)
    ADD_PAGEOFF(x2, L_hk_a)
    mov     x3, #6
    add     x4, sp, #112
    mov     x5, #32
    bl      SYM(mako_hist_get_at)
    cmp     x0, #7
    b.ne    .Lhtv_fail

    mov     x0, #0
    b       .Lhtv_ret
.Lhtv_fail:
    mov     x0, #1
.Lhtv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_db_history_vectors

/* Test 2: Seeded fuzz over 8 keys x 16 blocks verifying reads BEFORE & AFTER pruning. */
FN_BEGIN mako_test_db_history_prune_fuzz
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: prng, [sp,#96]: key(8B), [sp,#104]: val(8B), [sp,#112]: out(8B) */
    add     x0, sp, #64
    movz    x1, #0x4849
    movk    x1, #0x5354, lsl #16
    bl      SYM(mako_prng_seed)

    ADR_PAGE(x19, L_ht_store)
    ADD_PAGEOFF(x19, L_ht_store)
    ADR_PAGE(x20, L_ht_oracle)
    ADD_PAGEOFF(x20, L_ht_oracle)

    mov     x0, x19
    ADR_PAGE(x1, L_ht_entries)
    ADD_PAGEOFF(x1, L_ht_entries)
    mov     x2, #HTEST_CAP
    bl      SYM(mako_hist_init)

    /* Zero oracle (8 * 16 * 16 = 2048B) */
    mov     x0, #0
.Lhtf_zo:
    str     xzr, [x20, x0]
    add     x0, x0, #8
    cmp     x0, #2048
    b.lo    .Lhtf_zo

    /* Populate blocks b = 0..15 with random writes & tombstones across 8 keys. */
    mov     x21, #0                  /* blk = 0..15 */
.Lhtf_blk:
    cmp     x21, #16
    b.hs    .Lhtf_prune_loop
    /* Copy previous block's oracle state to blk (when blk > 0). */
    cbz     x21, .Lhtf_gen_k
    sub     x9, x21, #1
    mov     x10, #0
.Lhtf_copy_prev:
    cmp     x10, #8
    b.hs    .Lhtf_gen_k
    add     x11, x20, x10, lsl #8    /* oracle + k * 256 */
    add     x12, x11, x9, lsl #4     /* prev cell */
    add     x13, x11, x21, lsl #4    /* cur cell */
    ldp     x14, x15, [x12, #0]
    stp     x14, x15, [x13, #0]
    add     x10, x10, #1
    b       .Lhtf_copy_prev

.Lhtf_gen_k:
    mov     x22, #3                  /* 3 random key updates per block */
.Lhtf_upd:
    cbz     x22, .Lhtf_blk_next
    sub     x22, x22, #1
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x23, x0, #7              /* k in 0..7 */
    lsr     x24, x0, #3
    and     x24, x24, #3             /* 3 -> tombstone, 0..2 -> write val */
    str     x23, [sp, #96]
    str     x0, [sp, #104]
    add     x11, x20, x23, lsl #8
    add     x13, x11, x21, lsl #4
    cmp     x24, #3
    b.eq    .Lhtf_del
    mov     x14, #1
    stp     x14, x0, [x13, #0]
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #96
    mov     x3, #8
    add     x4, sp, #104
    mov     x5, #8
    bl      SYM(mako_hist_append)
    cbnz    x0, .Lhtf_fail
    b       .Lhtf_upd
.Lhtf_del:
    mov     x14, #2
    stp     x14, xzr, [x13, #0]
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #96
    mov     x3, #8
    add     x4, sp, #104
    mov     x5, #0
    bl      SYM(mako_hist_append)
    cbnz    x0, .Lhtf_fail
    b       .Lhtf_upd
.Lhtf_blk_next:
    add     x21, x21, #1
    b       .Lhtf_blk

.Lhtf_prune_loop:
    /* Progressively prune min_block = 0, 2, 5, 9, 13, 15 and verify EVERY (k, blk >= min)! */
    mov     x21, #0                  /* min_block */
.Lhtf_pr:
    cmp     x21, #16
    b.hs    .Lhtf_ok
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_hist_prune_before)
    tbnz    x0, #63, .Lhtf_fail

    /* Verify all target blocks b in [min_block .. 15] across all 8 keys! */
    mov     x22, x21
.Lhtf_chk_b:
    cmp     x22, #16
    b.hs    .Lhtf_pr_next
    mov     x23, #0
.Lhtf_chk_k:
    cmp     x23, #8
    b.hs    .Lhtf_chk_b_next
    str     x23, [sp, #96]
    mov     x0, x19
    mov     x1, x22
    add     x2, sp, #96
    mov     x3, #8
    add     x4, sp, #112
    mov     x5, #8
    bl      SYM(mako_hist_get_at)
    add     x11, x20, x23, lsl #8
    add     x13, x11, x22, lsl #4
    ldp     x14, x15, [x13, #0]      /* state, exp_val */
    cbz     x14, .Lhtf_exp_nf
    cmp     x14, #2
    b.eq    .Lhtf_exp_del
    cmp     x0, #8
    b.ne    .Lhtf_fail
    ldr     x9, [sp, #112]
    cmp     x9, x15
    b.ne    .Lhtf_fail
    b       .Lhtf_chk_k_next
.Lhtf_exp_nf:
    cmn     x0, #13
    b.ne    .Lhtf_fail
    b       .Lhtf_chk_k_next
.Lhtf_exp_del:
    cbnz    x0, .Lhtf_fail
.Lhtf_chk_k_next:
    add     x23, x23, #1
    b       .Lhtf_chk_k
.Lhtf_chk_b_next:
    add     x22, x22, #1
    b       .Lhtf_chk_b
.Lhtf_pr_next:
    add     x21, x21, #3
    b       .Lhtf_pr

.Lhtf_ok:
    mov     x0, #0
    b       .Lhtf_ret
.Lhtf_fail:
    mov     x0, #1
.Lhtf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_db_history_prune_fuzz
