/* Native AArch64 unit + vector tests for OP Stack consensus protocol types. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* Test BlockInfo::is_parent_of, BlockInfo->Epoch, and L2BlockInfo::from_genesis. */
FN_BEGIN mako_test_consensus_block_types
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    /* parent=[sp,#16] (80B), child=[sp,#96] (80B), epoch=[sp,#176] (40B),
     * l2=[sp,#224] (128B) */
    mov     x0, #0x1111
    mov     x1, #0x2222
    stp     x0, x1, [sp, #(16 + BINFO_HASH)]
    stp     x0, x1, [sp, #(16 + BINFO_HASH + 16)]
    stp     xzr, xzr, [sp, #(16 + BINFO_PARENT_HASH)]
    stp     xzr, xzr, [sp, #(16 + BINFO_PARENT_HASH + 16)]
    mov     x2, #100
    movz    x3, #0xf100
    movk    x3, #0x6553, lsl #16
    stp     x2, x3, [sp, #(16 + BINFO_NUMBER)]

    /* child: parent_hash = parent.hash, number = 101 */
    stp     xzr, xzr, [sp, #(96 + BINFO_HASH)]
    stp     xzr, xzr, [sp, #(96 + BINFO_HASH + 16)]
    stp     x0, x1, [sp, #(96 + BINFO_PARENT_HASH)]
    stp     x0, x1, [sp, #(96 + BINFO_PARENT_HASH + 16)]
    mov     x2, #101
    movz    x3, #0xf10c
    movk    x3, #0x6553, lsl #16
    stp     x2, x3, [sp, #(96 + BINFO_NUMBER)]

    add     x0, sp, #16
    add     x1, sp, #96
    bl      SYM(mako_binfo_is_parent_of)
    cmp     x0, #1
    b.ne    .Lbt_fail

    /* Mutate child number -> must return 0 */
    mov     x2, #102
    str     x2, [sp, #(96 + BINFO_NUMBER)]
    add     x0, sp, #16
    add     x1, sp, #96
    bl      SYM(mako_binfo_is_parent_of)
    cbnz    x0, .Lbt_fail

    /* Overflow guard: parent.number == UINT64_MAX, child.number == 0 -> must return 0 */
    mov     x2, #-1
    str     x2, [sp, #(16 + BINFO_NUMBER)]
    str     xzr, [sp, #(96 + BINFO_NUMBER)]
    add     x0, sp, #16
    add     x1, sp, #96
    bl      SYM(mako_binfo_is_parent_of)
    cbnz    x0, .Lbt_fail

    /* Epoch extraction */
    mov     x2, #100
    str     x2, [sp, #(16 + BINFO_NUMBER)]
    add     x0, sp, #176
    add     x1, sp, #16
    bl      SYM(mako_binfo_to_epoch)
    cbnz    x0, .Lbt_fail
    ldr     x0, [sp, #(176 + EPOCH_NUMBER)]
    cmp     x0, #100
    b.ne    .Lbt_fail
    ldr     x0, [sp, #(176 + EPOCH_HASH)]
    movz    x1, #0x1111
    cmp     x0, x1
    b.ne    .Lbt_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #368
    ret
.Lbt_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_consensus_block_types

/* Test RollupConfig cascading forks, drift, timeout, max RLP, and SystemConfig helpers. */
FN_BEGIN mako_test_consensus_rollup_syscfg
    sub     sp, sp, #544
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* cfg=[sp,#16] (320B), sc=[sp,#336] (160B), scalar=[sp,#496] (32B), b64=[sp,#528] (8B) */
    add     x0, sp, #16
    mov     x1, #40
.Lrc_zero:
    str     xzr, [x0], #8
    subs    x1, x1, #1
    b.ne    .Lrc_zero

    /* Set all fork times to NEVER (-1), then schedule Fjord=1000, Holocene=2000, Denim=3000. */
    mov     x1, #-1
    add     x0, sp, #(16 + RCFG_REGOLITH_TIME)
    mov     x2, #10
.Lrc_never:
    str     x1, [x0], #8
    subs    x2, x2, #1
    b.ne    .Lrc_never

    mov     x1, #600
    str     x1, [sp, #(16 + RCFG_MAX_SEQ_DRIFT)]
    mov     x1, #300
    str     x1, [sp, #(16 + RCFG_CHANNEL_TIMEOUT)]
    mov     x1, #50
    str     x1, [sp, #(16 + RCFG_GRANITE_TIMEOUT)]
    mov     x1, #1000
    str     x1, [sp, #(16 + RCFG_FJORD_TIME)]
    mov     x1, #2000
    str     x1, [sp, #(16 + RCFG_HOLOCENE_TIME)]
    mov     x1, #3000
    str     x1, [sp, #(16 + RCFG_DENIM_TIME)]

    /* Cascading check: at ts=1000, Ecotone (4) is active because Fjord (5) is active! */
    add     x0, sp, #16
    mov     x1, #MAKO_FORK_ECOTONE
    mov     x2, #1000
    bl      SYM(mako_rollup_fork_active)
    cmp     x0, #1
    b.ne    .Lrc_fail

    /* Denim does NOT cascade to Jovian (9): at ts=3000, Jovian is still inactive. */
    add     x0, sp, #16
    mov     x1, #MAKO_FORK_JOVIAN
    mov     x2, #3000
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lrc_fail

    /* Max seq drift: 600 at ts=999, 1800 at ts=1000, 21600 at ts=3000. */
    add     x0, sp, #16
    mov     x1, #999
    bl      SYM(mako_rollup_max_seq_drift)
    cmp     x0, #600
    b.ne    .Lrc_fail
    add     x0, sp, #16
    mov     x1, #1000
    bl      SYM(mako_rollup_max_seq_drift)
    cmp     x0, #MAKO_FJORD_MAX_SEQ_DRIFT
    b.ne    .Lrc_fail
    add     x0, sp, #16
    mov     x1, #3000
    bl      SYM(mako_rollup_max_seq_drift)
    movz    x1, #MAKO_DENIM_MAX_SEQ_DRIFT
    cmp     x0, x1
    b.ne    .Lrc_fail

    /* Channel timeout: 300 before Holocene/Granite (ts=1999), 50 at ts=2000 (Holocene->Granite). */
    add     x0, sp, #16
    mov     x1, #1999
    bl      SYM(mako_rollup_channel_timeout)
    cmp     x0, #300
    b.ne    .Lrc_fail
    add     x0, sp, #16
    mov     x1, #2000
    bl      SYM(mako_rollup_channel_timeout)
    cmp     x0, #50
    b.ne    .Lrc_fail

    /* Max RLP bytes: 10M at ts=999, 100M at ts=1000. */
    add     x0, sp, #16
    mov     x1, #999
    bl      SYM(mako_rollup_max_rlp_bytes)
    movz    x1, #0x9680
    movk    x1, #0x0098, lsl #16
    cmp     x0, x1
    b.ne    .Lrc_fail
    add     x0, sp, #16
    mov     x1, #1000
    bl      SYM(mako_rollup_max_rlp_bytes)
    movz    x1, #0xe100
    movk    x1, #0x05f5, lsl #16
    cmp     x0, x1
    b.ne    .Lrc_fail

    /* Ecotone scalar validation: v0 clean, v0 dirty, v1 clean, v2 invalid. */
    stp     xzr, xzr, [sp, #496]
    str     xzr, [sp, #512]
    str     xzr, [sp, #520]
    mov     w1, #0xaa
    strb    w1, [sp, #527]
    add     x0, sp, #496
    bl      SYM(mako_syscfg_check_ecotone_scalar)
    cbnz    x0, .Lrc_fail
    mov     w1, #0xaa
    /* Set byte 27 non-zero -> v0 fails, v1 succeeds. */
    strb    w1, [sp, #(496 + 27)]
    add     x0, sp, #496
    bl      SYM(mako_syscfg_check_ecotone_scalar)
    cmn     x0, #1
    b.ne    .Lrc_fail
    mov     w1, #1
    strb    w1, [sp, #496]
    add     x0, sp, #496
    bl      SYM(mako_syscfg_check_ecotone_scalar)
    cbnz    x0, .Lrc_fail
    mov     w1, #2
    strb    w1, [sp, #496]
    add     x0, sp, #496
    bl      SYM(mako_syscfg_check_ecotone_scalar)
    cmn     x0, #1
    b.ne    .Lrc_fail

    /* L2BlockInfo from genesis check (reuse sc buffer at [sp,#336] as 128B L2BlockInfo). */
    mov     x1, #42
    str     x1, [sp, #(16 + RCFG_GENESIS_L2_NUM)]
    mov     x1, #777
    str     x1, [sp, #(16 + RCFG_GENESIS_L2_TIME)]
    mov     x1, #99
    str     x1, [sp, #(16 + RCFG_GENESIS_L1_NUM)]
    add     x0, sp, #336
    add     x1, sp, #16
    bl      SYM(mako_l2binfo_from_genesis)
    cbnz    x0, .Lrc_fail
    ldr     x0, [sp, #(336 + L2BINFO_NUMBER)]
    cmp     x0, #42
    b.ne    .Lrc_fail
    ldr     x0, [sp, #(336 + L2BINFO_TIMESTAMP)]
    cmp     x0, #777
    b.ne    .Lrc_fail
    ldr     x0, [sp, #(336 + L2BINFO_L1_NUMBER)]
    cmp     x0, #99
    b.ne    .Lrc_fail
    ldr     x0, [sp, #(336 + L2BINFO_SEQ_NUM)]
    cbnz    x0, .Lrc_fail

    /* SystemConfig eip1559_params: pre-Holocene -> 0, first Holocene -> 1 + zero, after -> BE. */
    mov     w1, #SYSCFG_FLAG_EIP1559
    str     w1, [sp, #(336 + SYSCFG_FLAGS)]
    mov     w1, #250
    str     w1, [sp, #(336 + SYSCFG_EIP1559_DENOM)]
    mov     w1, #6
    str     w1, [sp, #(336 + SYSCFG_EIP1559_ELASTIC)]
    add     x0, sp, #336
    add     x1, sp, #16
    mov     x2, #1998
    mov     x3, #2000
    add     x4, sp, #528
    bl      SYM(mako_syscfg_eip1559_params)
    cmp     x0, #1
    b.ne    .Lrc_fail
    ldr     x0, [sp, #528]
    cbnz    x0, .Lrc_fail

    add     x0, sp, #336
    add     x1, sp, #16
    mov     x2, #2000
    mov     x3, #2002
    add     x4, sp, #528
    bl      SYM(mako_syscfg_eip1559_params)
    cmp     x0, #1
    b.ne    .Lrc_fail
    ldr     w0, [sp, #528]
    rev     w0, w0
    cmp     w0, #250
    b.ne    .Lrc_fail
    ldr     w0, [sp, #532]
    rev     w0, w0
    cmp     w0, #6
    b.ne    .Lrc_fail

    mov     x0, #0
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #544
    ret
.Lrc_fail:
    mov     x0, #1
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #544
    ret
FN_END mako_test_consensus_rollup_syscfg
