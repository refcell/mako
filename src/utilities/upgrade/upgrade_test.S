/* Native AArch64 tests for Base upgrade-readiness & packed-semver protocol version. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "upgrade_defs.inc"

SECTION_RODATA
.p2align 3
L_ut_ver_rc:
    .ascii "1.2.3-rc.4"
L_ut_ver_unk:
    .ascii "unknown-version-type-7"
L_ut_json_exp:
    .ascii "{\"ready\":true,\"wouldHalt\":false,\"mode\":2,\"reason\":0,"
    .ascii "\"supported\":1,\"l1Block\":42,\"nodeVersion\":\"1.1.0\"}"

.text

FN_BEGIN mako_test_upgrade_signal_vectors
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..79]   = MakoUpgradeCfg (48B)
     * [sp+80..175]  = MakoUpgradeSignal[2] (96B)
     * [sp+176..207] = MakoUpgradeReadiness (32B)
     * [sp+208..239] = ver_a (32B)
     * [sp+240..271] = ver_b (32B)
     * [sp+272..431] = output buffer (160B) */

    /* 1. Semver ordering: 1.2.3-rc.4 < 1.2.3 (final release > pre-release!) */
    add     x0, sp, #208
    mov     x1, #1
    mov     x2, #2
    mov     x3, #3
    mov     x4, #4
    bl      SYM(mako_upg_ver_pack)
    add     x0, sp, #240
    mov     x1, #1
    mov     x2, #2
    mov     x3, #3
    mov     x4, #0
    bl      SYM(mako_upg_ver_pack)
    add     x0, sp, #208
    add     x1, sp, #240
    bl      SYM(mako_upg_ver_cmp)
    cmp     x0, #-1
    b.ne    .Lut_fail
    /* Reversed -> +1 */
    add     x0, sp, #240
    add     x1, sp, #208
    bl      SYM(mako_upg_ver_cmp)
    cmp     x0, #1
    b.ne    .Lut_fail

    /* Build metadata (limb[2]) & reserved bits ignored -> still Equal (0) */
    mov     x8, #999
    str     x8, [sp, #(240 + 16)]
    add     x0, sp, #208
    mov     x1, #1
    mov     x2, #2
    mov     x3, #3
    mov     x4, #0
    bl      SYM(mako_upg_ver_pack)
    add     x0, sp, #208
    add     x1, sp, #240
    bl      SYM(mako_upg_ver_cmp)
    cbnz    x0, .Lut_fail

    /* Unknown version_type (7) sorts ABOVE version_type 0 (fail-closed) */
    mov     x8, #7
    lsl     x8, x8, #56
    str     x8, [sp, #(240 + 24)]
    add     x0, sp, #208
    add     x1, sp, #240
    bl      SYM(mako_upg_ver_cmp)
    cmp     x0, #-1
    b.ne    .Lut_fail

    /* 2. Format "1.2.3-rc.4" and "unknown-version-type-7" */
    add     x0, sp, #208
    mov     x1, #1
    mov     x2, #2
    mov     x3, #3
    mov     x4, #4
    bl      SYM(mako_upg_ver_pack)
    add     x0, sp, #208
    add     x1, sp, #272
    mov     x2, #64
    bl      SYM(mako_upg_ver_format)
    cmp     x0, #10
    b.ne    .Lut_fail
    ADR_PAGE(x19, L_ut_ver_rc)
    ADD_PAGEOFF(x19, L_ut_ver_rc)
    mov     x8, #0
.Lut_c1:
    cmp     x8, #10
    b.hs    .Lut_unk_fmt
    add     x10, sp, #272
    ldrb    w9, [x10, x8]
    ldrb    w11, [x19, x8]
    cmp     w9, w11
    b.ne    .Lut_fail
    add     x8, x8, #1
    b       .Lut_c1

.Lut_unk_fmt:
    add     x0, sp, #240
    add     x1, sp, #272
    mov     x2, #64
    bl      SYM(mako_upg_ver_format)
    cmp     x0, #22
    b.ne    .Lut_fail
    ADR_PAGE(x19, L_ut_ver_unk)
    ADD_PAGEOFF(x19, L_ut_ver_unk)
    mov     x8, #0
.Lut_c2:
    cmp     x8, #22
    b.hs    .Lut_rdy_tests
    add     x10, sp, #272
    ldrb    w9, [x10, x8]
    ldrb    w11, [x19, x8]
    cmp     w9, w11
    b.ne    .Lut_fail
    add     x8, x8, #1
    b       .Lut_c2

.Lut_rdy_tests:
    /* 3. Node version 1.1.0, RuntimeAdmin, halt_lead = 600s */
    add     x0, sp, #32
    mov     x1, #1
    mov     x2, #1
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_upg_ver_pack)
    mov     x8, #UPG_MODE_RUNTIME_ADMIN
    str     x8, [sp, #(32 + UPG_CFG_MODE)]
    mov     x8, #600
    str     x8, [sp, #(32 + UPG_CFG_HALT_LEAD_SECS)]

    /* Signal 0: Azul at ts=1000 requiring 1.1.0 (supported!) */
    mov     x8, #1
    str     x8, [sp, #(80 + UPG_SIG_ID)]
    mov     x8, #1000
    str     x8, [sp, #(80 + UPG_SIG_ACT_TS)]
    add     x0, sp, #(80 + UPG_SIG_VER)
    mov     x1, #1
    mov     x2, #1
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_upg_ver_pack)

    add     x0, sp, #32
    add     x1, sp, #80
    mov     x2, #1
    mov     x3, #500
    mov     x4, #0                      /* target = NULL */
    add     x5, sp, #176
    bl      SYM(mako_upg_eval_readiness)
    ldr     x8, [sp, #(176 + UPG_RDY_READY)]
    cmp     x8, #1
    b.ne    .Lut_fail
    ldr     x8, [sp, #(176 + UPG_RDY_WOULD_HALT)]
    cbnz    x8, .Lut_fail
    ldr     x8, [sp, #(176 + UPG_RDY_SUPPORTED_CNT)]
    cmp     x8, #1
    b.ne    .Lut_fail

    /* 4. JSON readiness output matches exact schema */
    add     x0, sp, #32
    add     x1, sp, #176
    mov     x2, #42
    add     x3, sp, #272
    mov     x4, #160
    bl      SYM(mako_upg_format_readiness_json)
    cmp     x0, #101
    b.ne    .Lut_fail
    ADR_PAGE(x19, L_ut_json_exp)
    ADD_PAGEOFF(x19, L_ut_json_exp)
    mov     x8, #0
.Lut_c3:
    cmp     x8, #101
    b.hs    .Lut_halt_test
    add     x10, sp, #272
    ldrb    w9, [x10, x8]
    ldrb    w11, [x19, x8]
    cmp     w9, w11
    b.ne    .Lut_fail
    add     x8, x8, #1
    b       .Lut_c3

.Lut_halt_test:
    /* 5. Unsupported signal 1.2.0 at ts=1000 with now=500 (+600 >= 1000) -> ready=0, wouldHalt=1 */
    add     x0, sp, #(80 + UPG_SIG_VER)
    mov     x1, #1
    mov     x2, #2
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_upg_ver_pack)
    add     x0, sp, #32
    add     x1, sp, #80
    mov     x2, #1
    mov     x3, #500
    mov     x4, #0
    add     x5, sp, #176
    bl      SYM(mako_upg_eval_readiness)
    ldr     x8, [sp, #(176 + UPG_RDY_READY)]
    cbnz    x8, .Lut_fail
    ldr     x8, [sp, #(176 + UPG_RDY_WOULD_HALT)]
    cmp     x8, #1
    b.ne    .Lut_fail
    ldr     x8, [sp, #(176 + UPG_RDY_REASON)]
    cmp     x8, #UPG_REASON_UNSUPPORTED
    b.ne    .Lut_fail

    /* 6. Empty L1 schedule -> ready=0, reason=EMPTY_SCHEDULE (fail-closed) */
    add     x0, sp, #32
    add     x1, sp, #80
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    add     x5, sp, #176
    bl      SYM(mako_upg_eval_readiness)
    ldr     x8, [sp, #(176 + UPG_RDY_READY)]
    cbnz    x8, .Lut_fail
    ldr     x8, [sp, #(176 + UPG_RDY_REASON)]
    cmp     x8, #UPG_REASON_EMPTY_SCHEDULE
    b.ne    .Lut_fail

    /* 7. Explicit target_version overrides empty schedule & mode check */
    add     x0, sp, #208
    mov     x1, #1
    mov     x2, #0
    mov     x3, #9
    mov     x4, #0
    bl      SYM(mako_upg_ver_pack)
    add     x0, sp, #32
    add     x1, sp, #80
    mov     x2, #0
    mov     x3, #0
    add     x4, sp, #208
    add     x5, sp, #176
    bl      SYM(mako_upg_eval_readiness)
    ldr     x8, [sp, #(176 + UPG_RDY_READY)]
    cmp     x8, #1
    b.ne    .Lut_fail

    mov     x0, #0
    b       .Lut_ret
.Lut_fail:
    mov     x0, #1
.Lut_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_test_upgrade_signal_vectors
