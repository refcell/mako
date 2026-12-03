/* Unit tests and 128-round seeded fuzz for batcher L2/L1 sources & derivation poller.
 *
 * Tests mirror base/base crates/batcher/source/src/{polling.rs,l1_hybrid.rs} and
 * crates/batcher/service/src/derivation_status_poller.rs.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "source.inc"

/* Helper: fill 32B hash with deterministic tag pattern */
.macro FILL_HASH ptr, tag
    mov     x9, \tag
    str     x9, [\ptr, #0]
    add     x9, x9, #1
    str     x9, [\ptr, #8]
    add     x9, x9, #1
    str     x9, [\ptr, #16]
    add     x9, x9, #1
    str     x9, [\ptr, #24]
.endm

/* i64 mako_test_batcher_sources(void) -> 0 on PASS, non-zero line/code on FAIL */
FN_BEGIN mako_test_batcher_sources
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    sub     sp, sp, #640
    /* Stack layout:
     *   sp +   0: PollingBlockSource (104B)
     *   sp + 112: BlockInfo tmp (48B)
     *   sp + 160: PolledBlock tmp (80B)
     *   sp + 240: HybridL1HeadSource (72B)
     *   sp + 320: DerivationStatusPoller (144B)
     *   sp + 464: DerivationStatusSnapshot A (96B)
     *   sp + 560: prng state (8B)
     */

    /* ---- Test 1: PollingBlockSource consecutive blocks, errors, unexpected num, reorg ---- */
    add     x19, sp, #0                 /* l2_src */
    add     x20, sp, #112               /* blk */
    add     x21, sp, #160               /* pb */
    FILL_HASH x20, #100
    mov     x9, #0
    str     x9, [x20, #BSRC_BLK_NUM]
    mov     x9, #1000
    str     x9, [x20, #BSRC_BLK_TS]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #1000                   /* poll_interval = 1000 ms */
    mov     x3, #5000                   /* now = 5000 */
    bl      SYM(mako_bsrc_l2_init)
    cbnz    x0, .Lts_f1
    /* Delay at now=5000 is 0; expected_num is 1 */
    mov     x0, x19
    mov     x1, #5000
    bl      SYM(mako_bsrc_l2_poll_delay)
    cbnz    x0, .Lts_f2
    mov     x0, x19
    bl      SYM(mako_bsrc_l2_expected_num)
    cmp     x0, #1
    b.ne    .Lts_f3

    /* BlockUnavailable (is_provider_err=0) defers next_poll_at by 1000 without error count */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #5000
    bl      SYM(mako_bsrc_l2_on_error)
    cmp     x0, #BSRC_EVT_RETRY
    b.ne    .Lts_f4
    ldr     x9, [x19, #BSRC_L2_ERRORS]
    cbnz    x9, .Lts_f5
    mov     x0, x19
    mov     x1, #5400
    bl      SYM(mako_bsrc_l2_poll_delay)
    cmp     x0, #600
    b.ne    .Lts_f6

    /* Provider error increments ERRORS and pushes deadline */
    mov     x0, x19
    mov     x1, #1
    mov     x2, #6000
    bl      SYM(mako_bsrc_l2_on_error)
    ldr     x9, [x19, #BSRC_L2_ERRORS]
    cmp     x9, #1
    b.ne    .Lts_f7

    /* Unexpected block number (5 instead of 1) -> BSRC_EVT_UNEXPECTED_NUM */
    FILL_HASH x21, #200
    add     x10, x21, #BSRC_PB_PARENT
    FILL_HASH x10, #100
    mov     x9, #5
    str     x9, [x21, #BSRC_PB_NUM]
    mov     x9, #1200
    str     x9, [x21, #BSRC_PB_TS]
    mov     x0, x19
    mov     x1, x21
    mov     x2, #7000
    bl      SYM(mako_bsrc_l2_on_block)
    cmp     x0, #BSRC_EVT_UNEXPECTED_NUM
    b.ne    .Lts_f8
    ldr     x9, [x19, #BSRC_L2_UNEXP]
    cmp     x9, #1
    b.ne    .Lts_f9

    /* Valid blocks 1..3 advance tip consecutively with immediate next_poll_at = now */
    mov     x22, #1
.Lts_b13:
    add     x10, x22, #100
    FILL_HASH x21, x10                  /* hash = 100 + n */
    add     x11, x21, #BSRC_PB_PARENT
    sub     x10, x10, #1
    FILL_HASH x11, x10                  /* parent = 100 + n - 1 */
    str     x22, [x21, #BSRC_PB_NUM]
    mov     x9, #200
    mul     x9, x22, x9
    add     x9, x9, #1000
    str     x9, [x21, #BSRC_PB_TS]
    mov     x0, x19
    mov     x1, x21
    mov     x2, #8000
    bl      SYM(mako_bsrc_l2_on_block)
    cmp     x0, #BSRC_EVT_BLOCK
    b.ne    .Lts_f10
    add     x22, x22, #1
    cmp     x22, #4
    b.lo    .Lts_b13
    ldr     x9, [x19, #BSRC_L2_TIP_NUM]
    cmp     x9, #3
    b.ne    .Lts_f11
    ldr     x9, [x19, #BSRC_L2_BLOCKS]
    cmp     x9, #3
    b.ne    .Lts_f12
    mov     x0, x19
    mov     x1, #8000
    bl      SYM(mako_bsrc_l2_poll_delay)
    cbnz    x0, .Lts_f13

    /* Block 4 with wrong parent hash -> BSRC_EVT_REORG, tip stays at 3 */
    FILL_HASH x21, #104
    add     x11, x21, #BSRC_PB_PARENT
    FILL_HASH x11, #999
    mov     x9, #4
    str     x9, [x21, #BSRC_PB_NUM]
    mov     x0, x19
    mov     x1, x21
    mov     x2, #9000
    bl      SYM(mako_bsrc_l2_on_block)
    cmp     x0, #BSRC_EVT_REORG
    b.ne    .Lts_f14
    ldr     x9, [x19, #BSRC_L2_TIP_NUM]
    cmp     x9, #3
    b.ne    .Lts_f15
    ldr     x9, [x19, #BSRC_L2_REORGS]
    cmp     x9, #1
    b.ne    .Lts_f16

    /* reset_catchup re-anchors tip to block 2 and defers next_poll_at */
    FILL_HASH x20, #102
    mov     x9, #2
    str     x9, [x20, #BSRC_BLK_NUM]
    mov     x9, #1400
    str     x9, [x20, #BSRC_BLK_TS]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #9500
    bl      SYM(mako_bsrc_l2_reset_catchup)
    cbnz    x0, .Lts_f17
    mov     x0, x19
    bl      SYM(mako_bsrc_l2_expected_num)
    cmp     x0, #3
    b.ne    .Lts_f18
    mov     x0, x19
    mov     x1, #9500
    bl      SYM(mako_bsrc_l2_poll_delay)
    cmp     x0, #1000
    b.ne    .Lts_f19

    /* ---- Test 2: HybridL1HeadSource dedup, stale skip, WS EOF -> polling fallback ---- */
    add     x19, sp, #240               /* l1_src */
    mov     x0, x19
    mov     x1, #1                      /* sub_active = true */
    mov     x2, #12000                  /* poll_interval = 12s */
    mov     x3, #1000                   /* now = 1000 */
    bl      SYM(mako_bsrc_l1_init)
    cbnz    x0, .Lts_f20
    /* Feed [10, 9, 10, 11] from stream: expect emit(10), skip(9), skip(10), emit(11) */
    mov     x0, x19
    mov     x1, #10
    mov     x2, #0
    mov     x3, #1100
    bl      SYM(mako_bsrc_l1_on_head)
    cmp     x0, #1
    b.ne    .Lts_f21
    mov     x0, x19
    mov     x1, #9
    mov     x2, #0
    mov     x3, #1200
    bl      SYM(mako_bsrc_l1_on_head)
    cbnz    x0, .Lts_f22
    mov     x0, x19
    mov     x1, #10
    mov     x2, #0
    mov     x3, #1300
    bl      SYM(mako_bsrc_l1_on_head)
    cbnz    x0, .Lts_f23
    mov     x0, x19
    mov     x1, #11
    mov     x2, #0
    mov     x3, #1400
    bl      SYM(mako_bsrc_l1_on_head)
    cmp     x0, #1
    b.ne    .Lts_f24
    /* Subscription EOF twice is idempotent: drops == 1, sub_active == 0 */
    mov     x0, x19
    bl      SYM(mako_bsrc_l1_on_sub_eof)
    mov     x0, x19
    bl      SYM(mako_bsrc_l1_on_sub_eof)
    ldr     x9, [x19, #BSRC_L1_SUB_ACTIVE]
    cbnz    x9, .Lts_f25
    ldr     x9, [x19, #BSRC_L1_SUB_DROPS]
    cmp     x9, #1
    b.ne    .Lts_f26
    /* Poll error bumps next_poll_at, poll_due transitions 0 -> 1 */
    mov     x0, x19
    mov     x1, #13000
    bl      SYM(mako_bsrc_l1_poll_due)
    cmp     x0, #1
    b.ne    .Lts_f27
    mov     x0, x19
    mov     x1, #13000
    bl      SYM(mako_bsrc_l1_on_poll_err)
    mov     x0, x19
    mov     x1, #20000
    bl      SYM(mako_bsrc_l1_poll_due)
    cbnz    x0, .Lts_f28
    mov     x0, x19
    mov     x1, #12
    mov     x2, #1                      /* from_poll = true */
    mov     x3, #25000
    bl      SYM(mako_bsrc_l1_on_head)
    cmp     x0, #1
    b.ne    .Lts_f29

    /* ---- Test 3: DerivationStatusPoller empty-head skip & ordered dedup ---- */
    add     x19, sp, #320               /* ds_poller */
    add     x20, sp, #464               /* snap */
    /* Initial status: safe_l2=10, current_l1=1 */
    FILL_HASH x20, #10
    mov     x9, #10
    str     x9, [x20, #BSRC_BLK_NUM]
    str     xzr, [x20, #BSRC_BLK_TS]
    add     x10, x20, #BSRC_SNAP_CURR_L1
    FILL_HASH x10, #1
    mov     x9, #1
    str     x9, [x10, #BSRC_BLK_NUM]
    str     xzr, [x10, #BSRC_BLK_TS]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #1000
    mov     x3, #0
    bl      SYM(mako_bsrc_ds_init)
    cbnz    x0, .Lts_f30

    /* Identical status -> BSRC_DS_SKIP_DUP (0) */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #1000
    bl      SYM(mako_bsrc_ds_on_poll)
    cmp     x0, #BSRC_DS_SKIP_DUP
    b.ne    .Lts_f31

    /* Empty safe_l2 -> BSRC_DS_SKIP_EMPTY (2) */
    stp     xzr, xzr, [x20, #0]
    stp     xzr, xzr, [x20, #16]
    stp     xzr, xzr, [x20, #32]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #2000
    bl      SYM(mako_bsrc_ds_on_poll)
    cmp     x0, #BSRC_DS_SKIP_EMPTY
    b.ne    .Lts_f32

    /* Non-empty safe_l2=5, empty current_l1 -> BSRC_DS_SKIP_EMPTY (2) */
    FILL_HASH x20, #5
    mov     x9, #5
    str     x9, [x20, #BSRC_BLK_NUM]
    add     x10, x20, #BSRC_SNAP_CURR_L1
    stp     xzr, xzr, [x10, #0]
    stp     xzr, xzr, [x10, #16]
    stp     xzr, xzr, [x10, #32]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #3000
    bl      SYM(mako_bsrc_ds_on_poll)
    cmp     x0, #BSRC_DS_SKIP_EMPTY
    b.ne    .Lts_f33

    /* Valid change (safe_l2=5, current_l1=2) -> BSRC_DS_EMIT (1), repeat -> DUP */
    FILL_HASH x10, #2
    mov     x9, #2
    str     x9, [x10, #BSRC_BLK_NUM]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #4000
    bl      SYM(mako_bsrc_ds_on_poll)
    cmp     x0, #BSRC_DS_EMIT
    b.ne    .Lts_f34
    mov     x0, x19
    mov     x1, x20
    mov     x2, #5000
    bl      SYM(mako_bsrc_ds_on_poll)
    cmp     x0, #BSRC_DS_SKIP_DUP
    b.ne    .Lts_f35
    mov     x0, x19
    mov     x1, #6000
    bl      SYM(mako_bsrc_ds_on_error)
    ldr     x9, [x19, #BSRC_DS_ERRORS]
    cmp     x9, #1
    b.ne    .Lts_f36

    /* ---- Test 4: 128-round seeded PRNG monotonicity fuzz on HybridL1HeadSource ---- */
    add     x24, sp, #560
    movz    x9, #0x507c
    movk    x9, #0xba7c, lsl #16
    str     x9, [x24]
    add     x19, sp, #240
    mov     x0, x19
    mov     x1, #1
    mov     x2, #100
    mov     x3, #0
    bl      SYM(mako_bsrc_l1_init)
    mov     x22, #0                     /* prev_emitted */
    mov     x23, #0                     /* has_emitted */
    mov     x25, #0                     /* round i */
.Lts_fuzz:
    mov     x0, x24
    bl      SYM(mako_prng_next)
    and     x26, x0, #0xff              /* candidate head in [0..255] */
    lsr     x2, x0, #8
    and     x2, x2, #1                  /* from_poll */
    mov     x0, x19
    mov     x1, x26
    mov     x3, x25
    bl      SYM(mako_bsrc_l1_on_head)
    cbz     x0, .Lts_fskip
    /* Emitted: must strictly increase if has_emitted == 1 */
    cbz     x23, .Lts_fset
    cmp     x26, x22
    b.ls    .Lts_f37
.Lts_fset:
    mov     x22, x26
    mov     x23, #1
    b       .Lts_fnxt
.Lts_fskip:
    /* Skipped: must have has_emitted == 1 && head <= prev_emitted */
    cbz     x23, .Lts_f38
    cmp     x26, x22
    b.hi    .Lts_f39
.Lts_fnxt:
    add     x25, x25, #1
    cmp     x25, #128
    b.lo    .Lts_fuzz
    /* Conservation: emitted + skipped == 128 */
    ldr     x9, [x19, #BSRC_L1_EMITTED]
    ldr     x10, [x19, #BSRC_L1_SKIPPED]
    add     x9, x9, x10
    cmp     x9, #128
    b.ne    .Lts_f40

    mov     x0, #0
    b       .Lts_done
.Lts_f1:  mov x0, #1;  b .Lts_done
.Lts_f2:  mov x0, #2;  b .Lts_done
.Lts_f3:  mov x0, #3;  b .Lts_done
.Lts_f4:  mov x0, #4;  b .Lts_done
.Lts_f5:  mov x0, #5;  b .Lts_done
.Lts_f6:  mov x0, #6;  b .Lts_done
.Lts_f7:  mov x0, #7;  b .Lts_done
.Lts_f8:  mov x0, #8;  b .Lts_done
.Lts_f9:  mov x0, #9;  b .Lts_done
.Lts_f10: mov x0, #10; b .Lts_done
.Lts_f11: mov x0, #11; b .Lts_done
.Lts_f12: mov x0, #12; b .Lts_done
.Lts_f13: mov x0, #13; b .Lts_done
.Lts_f14: mov x0, #14; b .Lts_done
.Lts_f15: mov x0, #15; b .Lts_done
.Lts_f16: mov x0, #16; b .Lts_done
.Lts_f17: mov x0, #17; b .Lts_done
.Lts_f18: mov x0, #18; b .Lts_done
.Lts_f19: mov x0, #19; b .Lts_done
.Lts_f20: mov x0, #20; b .Lts_done
.Lts_f21: mov x0, #21; b .Lts_done
.Lts_f22: mov x0, #22; b .Lts_done
.Lts_f23: mov x0, #23; b .Lts_done
.Lts_f24: mov x0, #24; b .Lts_done
.Lts_f25: mov x0, #25; b .Lts_done
.Lts_f26: mov x0, #26; b .Lts_done
.Lts_f27: mov x0, #27; b .Lts_done
.Lts_f28: mov x0, #28; b .Lts_done
.Lts_f29: mov x0, #29; b .Lts_done
.Lts_f30: mov x0, #30; b .Lts_done
.Lts_f31: mov x0, #31; b .Lts_done
.Lts_f32: mov x0, #32; b .Lts_done
.Lts_f33: mov x0, #33; b .Lts_done
.Lts_f34: mov x0, #34; b .Lts_done
.Lts_f35: mov x0, #35; b .Lts_done
.Lts_f36: mov x0, #36; b .Lts_done
.Lts_f37: mov x0, #37; b .Lts_done
.Lts_f38: mov x0, #38; b .Lts_done
.Lts_f39: mov x0, #39; b .Lts_done
.Lts_f40: mov x0, #40
.Lts_done:
    add     sp, sp, #640
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_batcher_sources
