/* Native AArch64 DST tests for the 200 ms subsecond sequencer (150 ms seal, drift, handover). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

SECTION_BSS
.p2align 4
L_seq_state:
    .space SEQ_SIZE
L_seq_eng:
    .space ENG_SIZE
L_seq_rcfg:
    .space RCFG_SIZE

/* Deterministic mock clock callback for IoVtable: reads u64 nanoseconds from *ctx. */
FN_LOCAL L_seq_mock_clock
    ldr     x0, [x0, #0]
    ret

/* Test 1: 200 ms slot cycle (150 ms seal deadline, L1 drift, Denim pinning & handover). */
FN_BEGIN mako_test_consensus_sequencer_200ms
    sub     sp, sp, #528
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* vt=[sp,#48](64B), clock_ns=[sp,#112](8B), l1_0=[sp,#128](80B), l1_1=[sp,#208](80B),
     * blk1=[sp,#288](128B), no_tx=[sp,#416](8B) */
    ADR_PAGE(x19, L_seq_state)
    ADD_PAGEOFF(x19, L_seq_state)
    ADR_PAGE(x20, L_seq_eng)
    ADD_PAGEOFF(x20, L_seq_eng)
    ADR_PAGE(x21, L_seq_rcfg)
    ADD_PAGEOFF(x21, L_seq_rcfg)

    /* Setup RollupConfig: genesis L2 num=0, ts=1000s, max_seq_drift=10s, Denim=1000s. */
    mov     x0, #0
.Lsqt_z:
    cmp     x0, #RCFG_SIZE
    b.hs    .Lsqt_cfg
    str     xzr, [x21, x0]
    add     x0, x0, #8
    b       .Lsqt_z
.Lsqt_cfg:
    mov     x1, #-1
    add     x2, x21, #RCFG_REGOLITH_TIME
    mov     x3, #10
.Lsqt_nv:
    str     x1, [x2], #8
    subs    x3, x3, #1
    b.ne    .Lsqt_nv
    mov     x1, #1000
    str     x1, [x21, #RCFG_GENESIS_L2_TIME]
    mov     x1, #10
    str     x1, [x21, #RCFG_MAX_SEQ_DRIFT]
    mov     x1, #0xaaaa
    str     x1, [x21, #RCFG_GENESIS_L2_HASH]
    mov     x1, #1000
    str     x1, [x21, #RCFG_DENIM_TIME]

    /* Init EngineDriver to genesis block #0 (ts=1000s, hash=0xaaaa). */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_engine_init)
    cbnz    x0, .Lsqt_fail

    /* Setup mock IoVtable pointing to clock_ns at [sp, #112]. */
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    add     x0, sp, #112
    str     x0, [sp, #(48 + IO_VT_CTX)]
    ADR_PAGE(x0, L_seq_mock_clock)
    ADD_PAGEOFF(x0, L_seq_mock_clock)
    str     x0, [sp, #(48 + IO_VT_CLOCK_NS)]

    /* Setup L1 origin #100 (ts=1000s, hash=0x1111) and L1 #101 (ts=1012s, parent=0x1111). */
    mov     x0, #0
.Lsqt_zl1:
    cmp     x0, #288
    b.hs    .Lsqt_l1s
    add     x1, sp, #128
    str     xzr, [x1, x0]
    add     x0, x0, #8
    b       .Lsqt_zl1
.Lsqt_l1s:
    mov     x1, #0x1111
    str     x1, [sp, #(128 + BINFO_HASH)]
    mov     x2, #100
    mov     x3, #1000
    stp     x2, x3, [sp, #(128 + BINFO_NUMBER)]

    mov     x2, #0x2222
    str     x2, [sp, #(208 + BINFO_HASH)]
    str     x1, [sp, #(208 + BINFO_PARENT_HASH)]
    mov     x2, #101
    mov     x3, #1012
    stp     x2, x3, [sp, #(208 + BINFO_NUMBER)]

    /* Init Sequencer with genesis_ns = 1_000_000_000_000 (1000s). */
    mov     x0, #1000
    movz    x1, #0xca00
    movk    x1, #0x3b9a, lsl #16        /* 1_000_000_000 ns/s */
    mul     x2, x0, x1                  /* genesis_ns = 1000s */
    str     x2, [sp, #112]              /* mock clock = genesis_ns + 0ms (slot 0 BUILD) */
    mov     x0, x19
    add     x1, sp, #128
    bl      SYM(mako_seq_init)
    cbnz    x0, .Lsqt_fail

    /* Prefetch L1 #101 -> succeeds. */
    mov     x0, x19
    add     x1, sp, #208
    bl      SYM(mako_seq_set_next_l1)
    cbnz    x0, .Lsqt_fail

    /* Tick build at t = genesis + 50ms (BUILD phase < 150ms) -> starts building payload #7! */
    ldr     x0, [sp, #112]
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16        /* 50_000_000 ns = 50ms */
    add     x0, x0, x1
    str     x0, [sp, #112]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    mov     x3, x21
    mov     x4, #7                      /* payload_id = 7 */
    bl      SYM(mako_seq_tick_build)
    cbnz    x0, .Lsqt_fail

    /* At t = genesis + 50ms (< 150ms): should_seal MUST be 0! */
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_seq_should_seal)
    cbnz    x0, .Lsqt_fail

    /* Advance mock clock by +100ms to genesis + 150ms: should_seal MUST be 1! */
    ldr     x0, [sp, #112]
    movz    x1, #0xe100
    movk    x1, #0x05f5, lsl #16        /* 100_000_000 ns = 100ms */
    add     x0, x0, x1
    str     x0, [sp, #112]
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_seq_should_seal)
    cmp     x0, #1
    b.ne    .Lsqt_fail

    /* Seal & handover L2 block #1 (parent=0xaaaa, hash=0xbbbb) to EngineDriver! */
    mov     x1, #0xbbbb
    str     x1, [sp, #(288 + L2BINFO_HASH)]
    mov     x1, #0xaaaa
    str     x1, [sp, #(288 + L2BINFO_PARENT_HASH)]
    mov     x1, #1
    mov     x2, #1000
    stp     x1, x2, [sp, #(288 + L2BINFO_NUMBER)]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #288
    bl      SYM(mako_seq_seal_and_handover)
    cbnz    x0, .Lsqt_fail

    /* Verify EngineDriver unsafe head advanced to #1 and Sequencer returned to IDLE! */
    ldr     x0, [x20, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x0, #1
    b.ne    .Lsqt_fail
    ldr     x0, [x19, #SEQ_BLOCKS_PRODUCED]
    cmp     x0, #1
    b.ne    .Lsqt_fail
    ldr     x0, [x19, #SEQ_STATE]
    cmp     x0, #MAKO_SEQ_IDLE
    b.ne    .Lsqt_fail

    /* Verify L1 origin advances to #101 when next_l2_ts_sec reaches 1012s! */
    mov     x0, x19
    mov     x1, #1012
    mov     x2, #1011
    mov     x3, x21
    add     x4, sp, #416
    bl      SYM(mako_seq_select_l1_origin)
    cmp     x0, #MAKO_SEQ_ORIGIN_ADVANCED
    b.ne    .Lsqt_fail
    ldr     x0, [x19, #(SEQ_CUR_L1 + BINFO_NUMBER)]
    cmp     x0, #101
    b.ne    .Lsqt_fail

    /* Stop & restart sequencer cleanly. */
    mov     x0, x19
    bl      SYM(mako_seq_stop)
    ldr     x0, [x19, #SEQ_STATE]
    cbnz    x0, .Lsqt_fail
    mov     x0, x19
    bl      SYM(mako_seq_start)
    ldr     x0, [x19, #SEQ_STATE]
    cmp     x0, #MAKO_SEQ_IDLE
    b.ne    .Lsqt_fail

    mov     x0, #0
    b       .Lsqt_done
.Lsqt_fail:
    mov     x0, #1
.Lsqt_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #528
    ret
FN_END mako_test_consensus_sequencer_200ms
