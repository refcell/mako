/* Tests and seeded fuzz for OP Stack SpanBatch derivation validator & SingleBatch expander. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* Test helper: zero memory range. */
FN_BEGIN _sq_zero
    cbz     x1, .Lsqz_done
.Lsqz_loop:
    strb    wzr, [x0], #1
    subs    x1, x1, #1
    b.ne    .Lsqz_loop
.Lsqz_done:
    ret
FN_END _sq_zero

/* i64 mako_test_consensus_span_queue(void) -> 0 on pass. */
FN_BEGIN mako_test_consensus_span_queue
    sub     sp, sp, #1056
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* Stack layout (all 8-byte aligned):
     *   [sp,#64..383]   RollupConfig (320)
     *   [sp,#384..511]  safe_head L2BlockInfo (128)
     *   [sp,#512..639]  parent_block L2BlockInfo (128)
     *   [sp,#640..879]  l1s[3] BlockInfo (3 * 80 = 240)
     *   [sp,#880..991]  SpanBatchView (112)
     *   [sp,#992..1023] scratch: out_u64=[992], origins[2]=[1000..1015], prng=[1016]
     */
    add     x0, sp, #64
    mov     x1, #960
    bl      SYM(_sq_zero)

    /* Configure RollupConfig: genesis_l2_time=1000, block_time=2, max_seq_drift=600,
     * seq_window_size=3600, Delta active at 0, Holocene at 5000, Isthmus at 6000, Denim=-1. */
    add     x19, sp, #64                /* cfg */
    mov     x0, #1000
    str     x0, [x19, #RCFG_GENESIS_L2_TIME]
    mov     x0, #2
    str     x0, [x19, #RCFG_BLOCK_TIME]
    mov     x0, #600
    str     x0, [x19, #RCFG_MAX_SEQ_DRIFT]
    mov     x0, #3600
    str     x0, [x19, #RCFG_SEQ_WINDOW_SIZE]
    mvn     x0, xzr                     /* MAKO_FORK_NEVER = -1 */
    str     x0, [x19, #RCFG_REGOLITH_TIME]
    str     x0, [x19, #RCFG_CANYON_TIME]
    str     xzr, [x19, #RCFG_DELTA_TIME]
    str     x0, [x19, #RCFG_ECOTONE_TIME]
    str     x0, [x19, #RCFG_FJORD_TIME]
    str     x0, [x19, #RCFG_GRANITE_TIME]
    mov     x1, #5000
    str     x1, [x19, #RCFG_HOLOCENE_TIME]
    mov     x1, #6000
    str     x1, [x19, #RCFG_ISTHMUS_TIME]
    str     x0, [x19, #RCFG_JOVIAN_TIME]
    str     x0, [x19, #RCFG_DENIM_TIME]

    /* Populate L1 origins: l1s[0] = (#100, ts=1000, hash=0x11..), l1s[1] = (#101, ts=1012, 0x22..),
     * l1s[2] = (#102, ts=1024, 0x33..) (also used as inclusion block). */
    add     x20, sp, #640               /* l1s */
    mov     x0, #100
    mov     x1, #1000
    stp     x0, x1, [x20, #BINFO_NUMBER]
    mov     x2, #0x11
    strb    w2, [x20, #BINFO_HASH]
    strb    w2, [x20, #(BINFO_HASH + 19)]
    add     x3, x20, #BINFO_SIZE
    mov     x0, #101
    mov     x1, #1012
    stp     x0, x1, [x3, #BINFO_NUMBER]
    mov     x2, #0x22
    strb    w2, [x3, #BINFO_HASH]
    strb    w2, [x3, #(BINFO_HASH + 19)]
    add     x3, x3, #BINFO_SIZE
    mov     x0, #102
    mov     x1, #1024
    stp     x0, x1, [x3, #BINFO_NUMBER]
    mov     x2, #0x33
    strb    w2, [x3, #BINFO_HASH]

    /* safe_head = L2 #5, ts=1010, l1_num=100, hash=0xaa..; parent_block = same (non-overlap). */
    add     x21, sp, #384               /* safe_head */
    mov     x0, #5
    mov     x1, #1010
    stp     x0, x1, [x21, #L2BINFO_NUMBER]
    mov     x0, #100
    str     x0, [x21, #L2BINFO_L1_NUMBER]
    mov     x0, #0xaa
    strb    w0, [x21, #L2BINFO_HASH]
    strb    w0, [x21, #(L2BINFO_HASH + 19)]
    add     x22, sp, #512               /* parent_block */
    mov     x0, x22
    mov     x1, x21
    bl      SYM(mako_l2binfo_copy128)

    /* Build valid SpanBatchView starting at ts=1012 (rel_ts=12), 2 blocks (ts 1012, 1014),
     * end_epoch=101 (hash 0x22..), parent_check=0xaa.. */
    add     x23, sp, #880               /* span */
    mov     x0, #12
    mov     x1, #101
    stp     x0, x1, [x23, #(SPAN_PREFIX + SPFX_REL_TIMESTAMP)]
    mov     x0, #0xaa
    strb    w0, [x23, #(SPAN_PREFIX + SPFX_PARENT_CHECK)]
    strb    w0, [x23, #(SPAN_PREFIX + SPFX_PARENT_CHECK + 19)]
    mov     x0, #0x22
    strb    w0, [x23, #(SPAN_PREFIX + SPFX_L1_ORIGIN_CHECK)]
    strb    w0, [x23, #(SPAN_PREFIX + SPFX_L1_ORIGIN_CHECK + 19)]
    mov     x0, #2
    str     x0, [x23, #SPAN_BLOCK_COUNT]

    /* 1. Valid prefix -> ACCEPT (1). */
    mov     x0, x23
    mov     x1, x19
    mov     x2, x20
    mov     x3, #3
    mov     x4, x21
    add     x5, x20, #(2 * BINFO_SIZE)  /* incl = l1s[2] */
    mov     x6, #100                    /* start_epoch_num */
    mov     x7, x22
    bl      SYM(mako_span_validate_prefix)
    cmp     x0, #MAKO_BATCH_ACCEPT
    b.ne    .Lsqt_fail1

    /* 2. Wrong parent_check -> DROP (0). */
    mov     x0, #0xbb
    strb    w0, [x23, #(SPAN_PREFIX + SPFX_PARENT_CHECK)]
    mov     x0, x23
    mov     x1, x19
    mov     x2, x20
    mov     x3, #3
    mov     x4, x21
    add     x5, x20, #(2 * BINFO_SIZE)
    mov     x6, #100
    mov     x7, x22
    bl      SYM(mako_span_validate_prefix)
    cmp     x0, #MAKO_BATCH_DROP
    b.ne    .Lsqt_fail2
    mov     x0, #0xaa
    strb    w0, [x23, #(SPAN_PREFIX + SPFX_PARENT_CHECK)]

    /* 3. Future span pre-Holocene -> FUTURE (3); post-Holocene -> DROP (0). */
    mov     x0, #20
    str     x0, [x23, #(SPAN_PREFIX + SPFX_REL_TIMESTAMP)]
    mov     x0, x23
    mov     x1, x19
    mov     x2, x20
    mov     x3, #3
    mov     x4, x21
    add     x5, x20, #(2 * BINFO_SIZE)  /* incl.ts=1024 < 5000 */
    mov     x6, #100
    mov     x7, x22
    bl      SYM(mako_span_validate_prefix)
    cmp     x0, #MAKO_BATCH_FUTURE
    b.ne    .Lsqt_fail3
    mov     x0, #5000
    str     x0, [x20, #(2 * BINFO_SIZE + BINFO_TIMESTAMP)]
    mov     x0, x23
    mov     x1, x19
    mov     x2, x20
    mov     x3, #3
    mov     x4, x21
    add     x5, x20, #(2 * BINFO_SIZE)  /* incl.ts=5000 >= Holocene */
    mov     x6, #100
    mov     x7, x22
    bl      SYM(mako_span_validate_prefix)
    cmp     x0, #MAKO_BATCH_DROP
    b.ne    .Lsqt_fail4

    /* 4. Past span (final_ts < next_ts) post-Holocene -> PAST (4); pre-Holocene -> DROP (0). */
    mov     x0, #4
    str     x0, [x23, #(SPAN_PREFIX + SPFX_REL_TIMESTAMP)] /* start=1004, final=1006 < 1012 */
    mov     x0, x23
    mov     x1, x19
    mov     x2, x20
    mov     x3, #3
    mov     x4, x21
    add     x5, x20, #(2 * BINFO_SIZE)
    mov     x6, #100
    mov     x7, x22
    bl      SYM(mako_span_validate_prefix)
    cmp     x0, #MAKO_BATCH_PAST
    b.ne    .Lsqt_fail5
    mov     x0, #1024
    str     x0, [x20, #(2 * BINFO_SIZE + BINFO_TIMESTAMP)]
    mov     x0, x23
    mov     x1, x19
    mov     x2, x20
    mov     x3, #3
    mov     x4, x21
    add     x5, x20, #(2 * BINFO_SIZE)
    mov     x6, #100
    mov     x7, x22
    bl      SYM(mako_span_validate_prefix)
    cmp     x0, #MAKO_BATCH_DROP
    b.ne    .Lsqt_fail6

    /* 5. Denim active at next_ts -> DROP (SingularBatchesOnly). */
    mov     x0, #12
    str     x0, [x23, #(SPAN_PREFIX + SPFX_REL_TIMESTAMP)]
    str     xzr, [x19, #RCFG_DENIM_TIME]
    mov     x0, x23
    mov     x1, x19
    mov     x2, x20
    mov     x3, #3
    mov     x4, x21
    add     x5, x20, #(2 * BINFO_SIZE)
    mov     x6, #100
    mov     x7, x22
    bl      SYM(mako_span_validate_prefix)
    cmp     x0, #MAKO_BATCH_DROP
    b.ne    .Lsqt_fail7
    mvn     x0, xzr
    str     x0, [x19, #RCFG_DENIM_TIME]

    /* 6. Overlap parent calculation: safe=(#5,ts=1010), block_time=2, start_ts=1008 -> #3. */
    mov     x0, #1008
    ldp     x1, x2, [x21, #L2BINFO_NUMBER]
    mov     x3, #2
    bl      SYM(mako_span_calc_parent_num)
    cbnz    x0, .Lsqt_fail8
    cmp     x1, #3
    b.ne    .Lsqt_fail8
    /* Misaligned start_ts=1009 -> MAKO_ERR_INVALID. */
    mov     x0, #1009
    ldp     x1, x2, [x21, #L2BINFO_NUMBER]
    mov     x3, #2
    bl      SYM(mako_span_calc_parent_num)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lsqt_fail9

    /* 7. Per-block validation: block_ts=1014, epoch=101, tx_count=1, origin_adv=1 -> ACCEPT. */
    str     xzr, [sp, #992]             /* io_origin_idx = 0 */
    mov     x0, #1014
    mov     x1, #101
    mov     x2, #1
    mov     x3, #1
    mov     x4, x19
    mov     x5, x20
    mov     x6, #3
    add     x7, sp, #992
    bl      SYM(mako_span_validate_block)
    cmp     x0, #MAKO_BATCH_ACCEPT
    b.ne    .Lsqt_fail10
    ldr     x0, [sp, #992]
    cmp     x0, #1                      /* advanced origin_idx from 0 -> 1 */
    b.ne    .Lsqt_fail10
    /* Drift exceeded with non-empty txs -> DROP. */
    mov     x0, #2000                   /* > 1012 + 600 */
    mov     x1, #101
    mov     x2, #1
    mov     x3, #0
    mov     x4, x19
    mov     x5, x20
    mov     x6, #3
    add     x7, sp, #992
    bl      SYM(mako_span_validate_block)
    cmp     x0, #MAKO_BATCH_DROP
    b.ne    .Lsqt_fail11

    /* 8. Tx first-byte checks: deposit (0x7e) DROP, empty DROP, 7702 pre-Isthmus DROP,
     * 7702 post-Isthmus ACCEPT, EIP-1559 (0x02) ACCEPT. */
    mov     x0, #0x7e
    mov     x1, #10
    mov     x2, x19
    mov     x3, #7000
    bl      SYM(mako_span_validate_tx_byte)
    cmp     x0, #MAKO_BATCH_DROP
    b.ne    .Lsqt_fail12
    mov     x0, #0x04
    mov     x1, #10
    mov     x2, x19
    mov     x3, #5999
    bl      SYM(mako_span_validate_tx_byte)
    cmp     x0, #MAKO_BATCH_DROP
    b.ne    .Lsqt_fail12
    mov     x0, #0x04
    mov     x1, #10
    mov     x2, x19
    mov     x3, #6000
    bl      SYM(mako_span_validate_tx_byte)
    cmp     x0, #MAKO_BATCH_ACCEPT
    b.ne    .Lsqt_fail12
    mov     x0, #0x02
    mov     x1, #10
    mov     x2, x19
    mov     x3, #1000
    bl      SYM(mako_span_validate_tx_byte)
    cmp     x0, #MAKO_BATCH_ACCEPT
    b.ne    .Lsqt_fail12

    /* 9. SpanBatch -> SingleBatch expansion: block 0 (ts=1010 <= safe) skipped (0);
     * block 1 (ts=1012 > safe, epoch=101) emitted (1) with epoch_hash=0x22... */
    mov     x0, #100
    mov     x1, #101
    str     x0, [sp, #1000]             /* origins[0] */
    str     x1, [sp, #1008]             /* origins[1] */
    sub     sp, sp, #112                /* SingleBatchView (96B) at [sp,#0] */
    mov     x0, sp
    mov     x1, #0
    mov     x2, #1010
    mov     x3, #2
    add     x4, sp, #(112 + 1000)
    mov     x5, x20
    mov     x6, #3
    mov     x7, x21
    bl      SYM(mako_span_expand_block)
    cbnz    x0, .Lsqt_fail13_pop
    mov     x0, sp
    mov     x1, #1
    mov     x2, #1010
    mov     x3, #2
    add     x4, sp, #(112 + 1000)
    mov     x5, x20
    mov     x6, #3
    mov     x7, x21
    bl      SYM(mako_span_expand_block)
    cmp     x0, #1
    b.ne    .Lsqt_fail14_pop
    ldr     x0, [sp, #SBATCH_EPOCH_NUM]
    cmp     x0, #101
    b.ne    .Lsqt_fail14_pop
    ldr     x0, [sp, #SBATCH_TIMESTAMP]
    cmp     x0, #1012
    b.ne    .Lsqt_fail14_pop
    ldrb    w0, [sp, #SBATCH_EPOCH_HASH]
    cmp     w0, #0x22
    b.ne    .Lsqt_fail14_pop
    add     sp, sp, #112

    /* 10. Seeded 256-iteration fuzz: checked_ts & calc_parent_num round-trip consistency. */
    add     x0, sp, #1016
    movz    x1, #0x51a7
    bl      SYM(mako_prng_seed)
    mov     x24, #256
.Lsqt_fuzz:
    add     x0, sp, #1016
    bl      SYM(mako_prng_next)
    and     x2, x0, #15
    add     x2, x2, #1                  /* block_time in 1..16 */
    lsr     x3, x0, #8
    and     x3, x3, #63                 /* k in 0..63 */
    mov     x1, #100
    str     x1, [x21, #L2BINFO_NUMBER]
    mov     x1, #10000
    str     x1, [x21, #L2BINFO_TIMESTAMP]
    /* start_ts = 10000 - k * block_time -> expected parent_num = 100 - (k + 1). */
    mul     x4, x3, x2
    sub     x0, x1, x4
    mov     x22, x3                     /* save k */
    mov     x3, x2                      /* block_time */
    mov     x2, x1                      /* safe_ts = 10000 */
    mov     x1, #100                    /* safe_num = 100 */
    bl      SYM(mako_span_calc_parent_num)
    cbnz    x0, .Lsqt_fail15
    mov     x0, #99
    sub     x0, x0, x22
    cmp     x1, x0
    b.ne    .Lsqt_fail15
    subs    x24, x24, #1
    b.ne    .Lsqt_fuzz

    mov     x0, #0
    b       .Lsqt_done
.Lsqt_fail13_pop:
    add     sp, sp, #112
    mov     x0, #13
    b       .Lsqt_done
.Lsqt_fail14_pop:
    add     sp, sp, #112
    mov     x0, #14
    b       .Lsqt_done
.Lsqt_fail1:  mov x0, #1;  b .Lsqt_done
.Lsqt_fail2:  mov x0, #2;  b .Lsqt_done
.Lsqt_fail3:  mov x0, #3;  b .Lsqt_done
.Lsqt_fail4:  mov x0, #4;  b .Lsqt_done
.Lsqt_fail5:  mov x0, #5;  b .Lsqt_done
.Lsqt_fail6:  mov x0, #6;  b .Lsqt_done
.Lsqt_fail7:  mov x0, #7;  b .Lsqt_done
.Lsqt_fail8:  mov x0, #8;  b .Lsqt_done
.Lsqt_fail9:  mov x0, #9;  b .Lsqt_done
.Lsqt_fail10: mov x0, #10; b .Lsqt_done
.Lsqt_fail11: mov x0, #11; b .Lsqt_done
.Lsqt_fail12: mov x0, #12; b .Lsqt_done
.Lsqt_fail15: mov x0, #15
.Lsqt_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1056
    ret
FN_END mako_test_consensus_span_queue
