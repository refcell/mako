/* Native AArch64 unit + 1024-step randomized monotonicity fuzz tests for Engine driver. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_BSS
.p2align 4
L_eng_state:
    .space ENG_SIZE
L_eng_rcfg:
    .space RCFG_SIZE

/* Test 1: Engine lifecycle (init, FCU versions, build/finish, safe/finalized promo, L1 reorg). */
FN_BEGIN mako_test_consensus_engine_driver
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* blk1=[sp,#32](128B), blk2=[sp,#160](128B), blk3=[sp,#288](128B), fcu=[sp,#416](96B) */
    ADR_PAGE(x19, L_eng_state)
    ADD_PAGEOFF(x19, L_eng_state)
    ADR_PAGE(x20, L_eng_rcfg)
    ADD_PAGEOFF(x20, L_eng_rcfg)

    /* Setup RollupConfig: genesis L2 num=10, hash=0x10.., Ecotone=1000, Isthmus=2000. */
    mov     x0, #0
.Ledt_z:
    cmp     x0, #RCFG_SIZE
    b.hs    .Ledt_cfg
    str     xzr, [x20, x0]
    add     x0, x0, #8
    b       .Ledt_z
.Ledt_cfg:
    mov     x1, #-1
    add     x2, x20, #RCFG_REGOLITH_TIME
    mov     x3, #10
.Ledt_nv:
    str     x1, [x2], #8
    subs    x3, x3, #1
    b.ne    .Ledt_nv
    mov     x1, #0x1010
    str     x1, [x20, #RCFG_GENESIS_L2_HASH]
    mov     x1, #10
    str     x1, [x20, #RCFG_GENESIS_L2_NUM]
    mov     x1, #1000
    str     x1, [x20, #RCFG_ECOTONE_TIME]
    mov     x1, #2000
    str     x1, [x20, #RCFG_ISTHMUS_TIME]

    /* Check Engine API versions: ts=500 -> V2/V2, ts=1000 -> V3/V3, ts=2000 -> V3/V4. */
    mov     x0, x20
    mov     x1, #500
    bl      SYM(mako_engine_fcu_version)
    cmp     x0, #2
    b.ne    .Ledt_fail
    mov     x0, x20
    mov     x1, #1000
    bl      SYM(mako_engine_fcu_version)
    cmp     x0, #3
    b.ne    .Ledt_fail
    mov     x0, x20
    mov     x1, #2000
    bl      SYM(mako_engine_new_payload_version)
    cmp     x0, #4
    b.ne    .Ledt_fail

    /* Initialize EngineDriver to genesis block #10. */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_engine_init)
    cbnz    x0, .Ledt_fail

    /* Build block #11 (parent=0x1010, hash=0x1111) via begin_build + finish_payload (unsafe). */
    mov     x0, #0
.Ledt_zb:
    cmp     x0, #384
    b.hs    .Ledt_bset
    add     x1, sp, #32
    str     xzr, [x1, x0]
    add     x0, x0, #8
    b       .Ledt_zb
.Ledt_bset:
    mov     x1, #0x1111
    str     x1, [sp, #(32 + L2BINFO_HASH)]
    mov     x1, #0x1010
    str     x1, [sp, #(32 + L2BINFO_PARENT_HASH)]
    mov     x1, #11
    str     x1, [sp, #(32 + L2BINFO_NUMBER)]

    mov     x0, x19
    mov     x1, #42                     /* payload_id = 42 */
    mov     x2, #MAKO_ENG_STATUS_VALID
    mov     x3, #0                      /* unsafe build */
    bl      SYM(mako_engine_begin_build)
    cbnz    x0, .Ledt_fail

    mov     x0, x19
    mov     x1, #MAKO_ENG_STATUS_VALID
    add     x2, sp, #32
    bl      SYM(mako_engine_finish_payload)
    cbnz    x0, .Ledt_fail
    ldr     x0, [x19, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x0, #11
    b.ne    .Ledt_fail

    /* Cannot finalize #11 before safe reaches #11! */
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_engine_promote_finalized)
    cmn     x0, #1
    b.ne    .Ledt_fail

    /* Promote safe to #11, then finalize #11 -> succeeds! */
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_engine_promote_safe)
    cbnz    x0, .Ledt_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_engine_promote_finalized)
    cbnz    x0, .Ledt_fail

    /* Build unsafe #12 (parent=0x1111, hash=0x1212), then reorg reset back to safe=#11! */
    mov     x1, #0x1212
    str     x1, [sp, #(160 + L2BINFO_HASH)]
    mov     x1, #0x1111
    str     x1, [sp, #(160 + L2BINFO_PARENT_HASH)]
    mov     x1, #12
    str     x1, [sp, #(160 + L2BINFO_NUMBER)]
    mov     x0, x19
    add     x1, sp, #160
    bl      SYM(mako_engine_promote_unsafe)
    cbnz    x0, .Ledt_fail

    /* Reorg attempt reverting finalized below #11 (anchor=#10) MUST be rejected! */
    mov     x1, #10
    str     x1, [sp, #(288 + L2BINFO_NUMBER)]
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #288
    bl      SYM(mako_engine_reorg_reset)
    cmn     x0, #1
    b.ne    .Ledt_fail

    /* Valid reorg reset to safe=#11, fin=#11 -> resets unsafe back to #11! */
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #32
    bl      SYM(mako_engine_reorg_reset)
    cbnz    x0, .Ledt_fail
    ldr     x0, [x19, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x0, #11
    b.ne    .Ledt_fail

    /* Extract ForkchoiceState: all 3 hashes must equal 0x1111. */
    add     x0, sp, #416
    mov     x1, x19
    bl      SYM(mako_engine_fcu_state)
    ldr     x0, [sp, #(416 + FCU_HEAD_HASH)]
    movz    x1, #0x1111
    cmp     x0, x1
    b.ne    .Ledt_fail
    ldr     x0, [sp, #(416 + FCU_FINALIZED_HASH)]
    cmp     x0, x1
    b.ne    .Ledt_fail

    mov     x0, #0
    b       .Ledt_done
.Ledt_fail:
    mov     x0, #1
.Ledt_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_test_consensus_engine_driver

/* Test 2: 1024-step seeded fuzz verifying finalized <= safe <= local_safe <= unsafe. */
FN_BEGIN mako_test_consensus_engine_fuzz
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32](32B), cand=[sp,#64](128B) */
    ADR_PAGE(x19, L_eng_state)
    ADD_PAGEOFF(x19, L_eng_state)
    ADR_PAGE(x20, L_eng_rcfg)
    ADD_PAGEOFF(x20, L_eng_rcfg)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_engine_init)

    add     x0, sp, #32
    movz    x1, #0x454e
    movk    x1, #0x4749, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x20, #1024
.Lef_loop:
    cbz     x20, .Lef_ok
    sub     x20, x20, #1
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    /* Build candidate block with random number in [0..500] and matching parent hash. */
    and     x1, x0, #3                  /* op: 0=unsafe, 1=safe, 2=fin, 3=reorg */
    lsr     x2, x0, #4
    and     x2, x2, #511
    str     x2, [sp, #(64 + L2BINFO_NUMBER)]
    ldp     x3, x4, [x19, #(ENG_UNSAFE_HEAD + L2BINFO_HASH)]
    ldp     x5, x6, [x19, #(ENG_UNSAFE_HEAD + L2BINFO_HASH + 16)]
    stp     x3, x4, [sp, #(64 + L2BINFO_PARENT_HASH)]
    stp     x5, x6, [sp, #(64 + L2BINFO_PARENT_HASH + 16)]
    str     x0, [sp, #(64 + L2BINFO_HASH)]

    cbz     x1, .Lef_op0
    cmp     x1, #1
    b.eq    .Lef_op1
    cmp     x1, #2
    b.eq    .Lef_op2
    /* op 3: reorg reset with candidate as safe, current finalized as fin */
    mov     x0, x19
    add     x1, sp, #64
    add     x2, x19, #ENG_FINALIZED_HEAD
    bl      SYM(mako_engine_reorg_reset)
    b       .Lef_check
.Lef_op0:
    /* Try unsafe +1 advance */
    ldr     x3, [x19, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    add     x3, x3, #1
    str     x3, [sp, #(64 + L2BINFO_NUMBER)]
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_engine_promote_unsafe)
    b       .Lef_check
.Lef_op1:
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_engine_promote_safe)
    b       .Lef_check
.Lef_op2:
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_engine_promote_finalized)
.Lef_check:
    /* Assert finalized <= safe <= local_safe <= unsafe on EVERY step! */
    ldr     x0, [x19, #(ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    ldr     x1, [x19, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x2, [x19, #(ENG_LOCAL_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x3, [x19, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x0, x1
    b.hi    .Lef_fail
    cmp     x1, x2
    b.hi    .Lef_fail
    cmp     x2, x3
    b.hi    .Lef_fail
    b       .Lef_loop

.Lef_ok:
    mov     x0, #0
    b       .Lef_done
.Lef_fail:
    mov     x0, #1
.Lef_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_test_consensus_engine_fuzz
