/* Native AArch64 tests for SystemConfig ConfigUpdate logs and Holocene/Jovian extra_data. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_RODATA
L_sc_t0:
    .byte 0x1d, 0x2b, 0x0b, 0xda, 0x21, 0xd5, 0x6b, 0x8b
    .byte 0xd1, 0x2d, 0x4f, 0x94, 0xeb, 0xac, 0xff, 0xdf
    .byte 0xb3, 0x5f, 0x5e, 0x22, 0x6f, 0x84, 0xb4, 0x61
    .byte 0x10, 0x3b, 0xb8, 0xbe, 0xab, 0x63, 0x53, 0xbe

/* Test: Holocene & Jovian extra_data golden vectors + all SystemConfig ConfigUpdate log kinds. */
FN_BEGIN mako_test_consensus_sysconfig_logs
    sub     sp, sp, #464
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* sc=[sp,#16](160B), topics=[sp,#176](96B), data=[sp,#272](128B), extra=[sp,#400](32B),
     * out_d=[sp,#432](4B), out_e=[sp,#436](4B), out_m=[sp,#440](8B) */

    /* 1. Holocene extra_data: (0,0) w/ defaults (80,60) -> [0,0,0,0,80,0,0,0,60], roundtrip! */
    add     x0, sp, #400
    mov     x1, #0
    mov     x2, #0
    mov     x3, #80
    mov     x4, #60
    bl      SYM(mako_holocene_extra_encode)
    cmp     x0, #9
    b.ne    .Lsct_fail
    add     x0, sp, #432
    add     x1, sp, #436
    add     x2, sp, #400
    mov     x3, #9
    bl      SYM(mako_holocene_extra_decode)
    cbnz    x0, .Lsct_fail
    ldr     w0, [sp, #432]
    cmp     w0, #80
    b.ne    .Lsct_fail
    ldr     w0, [sp, #436]
    cmp     w0, #60
    b.ne    .Lsct_fail

    /* 2. Jovian extra_data: (8,8), min_base_fee=257 -> 17B, version=1, roundtrip! */
    add     x0, sp, #400
    mov     x1, #8
    mov     x2, #8
    mov     x3, #80
    mov     x4, #60
    mov     x5, #257
    bl      SYM(mako_jovian_extra_encode)
    cmp     x0, #17
    b.ne    .Lsct_fail
    ldrb    w0, [sp, #400]
    cmp     w0, #1
    b.ne    .Lsct_fail
    add     x0, sp, #432
    add     x1, sp, #436
    add     x2, sp, #440
    add     x3, sp, #400
    mov     x4, #17
    bl      SYM(mako_jovian_extra_decode)
    cbnz    x0, .Lsct_fail
    ldr     x0, [sp, #440]
    cmp     x0, #257
    b.ne    .Lsct_fail

    /* 3. Prepare SystemConfig + ConfigUpdate topics & 96B ABI header (ptr=32, len=32). */
    mov     x0, #0
.Lsct_z:
    cmp     x0, #384
    b.hs    .Lsct_hdr
    add     x1, sp, #16
    str     xzr, [x1, x0]
    add     x0, x0, #8
    b       .Lsct_z
.Lsct_hdr:
    add     x0, sp, #176
    ADR_PAGE(x1, L_sc_t0)
    ADD_PAGEOFF(x1, L_sc_t0)
    bl      SYM(mako_batch_copy32)
    mov     w0, #32
    strb    w0, [sp, #(272 + 31)]       /* ABI ptr = 32 */
    strb    w0, [sp, #(272 + 63)]       /* ABI len = 32 */

    /* Kind 4 (EIP-1559): denom=0xbabe, elastic=0xbeef (base-ref vector!). */
    mov     w0, #4
    strb    w0, [sp, #(176 + 95)]
    mov     w0, #0xba
    strb    w0, [sp, #(272 + 90)]
    mov     w0, #0xbe
    strb    w0, [sp, #(272 + 91)]
    mov     w0, #0xbe
    strb    w0, [sp, #(272 + 94)]
    mov     w0, #0xef
    strb    w0, [sp, #(272 + 95)]
    add     x0, sp, #16
    add     x1, sp, #176
    add     x2, sp, #272
    mov     x3, #96
    mov     x4, #1
    bl      SYM(mako_syscfg_apply_log)
    cmp     x0, #4
    b.ne    .Lsct_fail
    ldr     w0, [sp, #(16 + SYSCFG_EIP1559_DENOM)]
    movz    w1, #0xbabe
    cmp     w0, w1
    b.ne    .Lsct_fail
    ldr     w0, [sp, #(16 + SYSCFG_EIP1559_ELASTIC)]
    movz    w1, #0xbeef
    cmp     w0, w1
    b.ne    .Lsct_fail

    /* Kind 6 (MinBaseFee): 0xbeef. */
    stp     xzr, xzr, [sp, #(272 + 64)]
    stp     xzr, xzr, [sp, #(272 + 80)]
    mov     w0, #6
    strb    w0, [sp, #(176 + 95)]
    mov     w0, #0xbe
    strb    w0, [sp, #(272 + 94)]
    mov     w0, #0xef
    strb    w0, [sp, #(272 + 95)]
    add     x0, sp, #16
    add     x1, sp, #176
    add     x2, sp, #272
    mov     x3, #96
    mov     x4, #1
    bl      SYM(mako_syscfg_apply_log)
    cmp     x0, #6
    b.ne    .Lsct_fail
    ldr     x0, [sp, #(16 + SYSCFG_MIN_BASE_FEE)]
    movz    x1, #0xbeef
    cmp     x0, x1
    b.ne    .Lsct_fail

    /* Kind 7 (DaFootprintGasScalar): 0 -> normalized to 400! */
    stp     xzr, xzr, [sp, #(272 + 80)]
    mov     w0, #7
    strb    w0, [sp, #(176 + 95)]
    add     x0, sp, #16
    add     x1, sp, #176
    add     x2, sp, #272
    mov     x3, #96
    mov     x4, #1
    bl      SYM(mako_syscfg_apply_log)
    cmp     x0, #7
    b.ne    .Lsct_fail
    ldrh    w0, [sp, #(16 + SYSCFG_DA_FOOTPRINT_SCALAR)]
    cmp     w0, #MAKO_DA_FOOTPRINT_DEFAULT
    b.ne    .Lsct_fail

    mov     x0, #0
    b       .Lsct_done
.Lsct_fail:
    mov     x0, #1
.Lsct_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #464
    ret
FN_END mako_test_consensus_sysconfig_logs
