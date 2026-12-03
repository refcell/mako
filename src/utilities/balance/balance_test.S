/* Native AArch64 tests for account wei balance monitor, hysteresis & ETH/RPC formatters. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "balance_defs.inc"

SECTION_RODATA
.p2align 3
L_bt_addr:
    .byte 0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55
    .byte 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
L_bt_eth_15:
    .ascii "1.500000"
L_bt_eth_small:
    .ascii "0.001234"
L_bt_rpc_exp:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"eth_getBalance\","
    .ascii "\"params\":[\"0xdeadbeef00112233445566778899aabbccddeeff\",\"latest\"]}"

.text

FN_BEGIN mako_test_balance_monitor_vectors
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..143]  = MakoBalanceMonitor (112B)
     * [sp+144..175] = U256 wei scratch (32B)
     * [sp+176..351] = format / RPC output buffer (176B) */

    /* 1. Init poll_ns=0 -> clamped to BAL_MIN_POLL_NS (1_000_000); low=1000, crit=200, hyst=50 */
    add     x0, sp, #32
    ADR_PAGE(x1, L_bt_addr)
    ADD_PAGEOFF(x1, L_bt_addr)
    mov     x2, #0
    mov     x3, #1000
    mov     x4, #200
    mov     x5, #50
    bl      SYM(mako_bal_init)
    ldr     x8, [sp, #(32 + BAL_POLL_NS)]
    movz    x9, #0x4240
    movk    x9, #0x000f, lsl #16
    cmp     x8, x9
    b.ne    .Lbt_fail
    /* Immediate poll due before any observation even at now_ns = 0 */
    add     x0, sp, #32
    mov     x1, #0
    bl      SYM(mako_bal_is_due)
    cmp     x0, #1
    b.ne    .Lbt_fail

    /* 2. Record initial zero balance (publishes update #1 -> BAL_ALERT_CRITICAL) */
    stp     xzr, xzr, [sp, #144]
    stp     xzr, xzr, [sp, #160]
    add     x0, sp, #32
    add     x1, sp, #144
    mov     x2, #500
    bl      SYM(mako_bal_record)
    cmp     x0, #BAL_ALERT_CRITICAL
    b.ne    .Lbt_fail
    ldr     x8, [sp, #(32 + BAL_UPDATES)]
    cmp     x8, #1
    b.ne    .Lbt_fail
    /* Not due immediately at now=500; due at now=1_000_500 */
    add     x0, sp, #32
    mov     x1, #500
    bl      SYM(mako_bal_is_due)
    cbnz    x0, .Lbt_fail
    add     x0, sp, #32
    movz    x1, #0x4434                 /* 1_000_500 = 0x000F4434 */
    movk    x1, #0x000f, lsl #16
    bl      SYM(mako_bal_is_due)
    cmp     x0, #1
    b.ne    .Lbt_fail

    /* 3. Hysteresis: 240 stays CRIT; 251 -> LOW; 1040 stays LOW; 1051 -> OK */
    mov     x8, #240
    str     x8, [sp, #144]
    add     x0, sp, #32
    add     x1, sp, #144
    mov     x2, #2000
    bl      SYM(mako_bal_record)
    cmp     x0, #BAL_ALERT_CRITICAL
    b.ne    .Lbt_fail

    mov     x8, #251
    str     x8, [sp, #144]
    add     x0, sp, #32
    add     x1, sp, #144
    mov     x2, #3000
    bl      SYM(mako_bal_record)
    cmp     x0, #BAL_ALERT_LOW
    b.ne    .Lbt_fail

    mov     x8, #1040
    str     x8, [sp, #144]
    add     x0, sp, #32
    add     x1, sp, #144
    mov     x2, #4000
    bl      SYM(mako_bal_record)
    cmp     x0, #BAL_ALERT_LOW
    b.ne    .Lbt_fail

    mov     x8, #1051
    str     x8, [sp, #144]
    add     x0, sp, #32
    add     x1, sp, #144
    mov     x2, #5000
    bl      SYM(mako_bal_record)
    cmp     x0, #BAL_ALERT_OK
    b.ne    .Lbt_fail

    /* 4. Error leaves updates=5 and alert=OK intact, advances next_poll_ns */
    add     x0, sp, #32
    mov     x1, #6000
    bl      SYM(mako_bal_record_err)
    ldr     x8, [sp, #(32 + BAL_UPDATES)]
    cmp     x8, #5
    b.ne    .Lbt_fail
    ldr     x8, [sp, #(32 + BAL_ALERT)]
    cmp     x8, #BAL_ALERT_OK
    b.ne    .Lbt_fail

    /* 5. High U256 limb (2^64 wei) always OK */
    str     xzr, [sp, #144]
    mov     x8, #1
    str     x8, [sp, #152]
    add     x0, sp, #32
    add     x1, sp, #144
    mov     x2, #7000
    bl      SYM(mako_bal_record)
    cmp     x0, #BAL_ALERT_OK
    b.ne    .Lbt_fail

    /* 6. wei_to_gwei(2_500_000_000) == 2 */
    movz    x0, #0xf900                 /* 2_500_000_000 = 0x9502F900 */
    movk    x0, #0x9502, lsl #16
    bl      SYM(mako_bal_wei_to_gwei)
    cmp     x0, #2
    b.ne    .Lbt_fail

    /* 7. format_eth(1.5 ETH = 1_500_000_000_000_000_000 = 0x14D1120D7B160000) -> "1.500000" */
    movz    x0, #0x0000
    movk    x0, #0x7b16, lsl #16
    movk    x0, #0x120d, lsl #32
    movk    x0, #0x14d1, lsl #48
    add     x1, sp, #176
    mov     x2, #32
    bl      SYM(mako_bal_format_eth)
    cmp     x0, #8
    b.ne    .Lbt_fail
    ADR_PAGE(x19, L_bt_eth_15)
    ADD_PAGEOFF(x19, L_bt_eth_15)
    mov     x8, #0
.Lbt_cmp1:
    cmp     x8, #8
    b.hs    .Lbt_f2
    ldrb    w9, [sp, #176]
    add     x10, sp, #176
    ldrb    w9, [x10, x8]
    ldrb    w11, [x19, x8]
    cmp     w9, w11
    b.ne    .Lbt_fail
    add     x8, x8, #1
    b       .Lbt_cmp1

.Lbt_f2:
    /* format_eth(1_234_567_890_123_456 = 0x000462D53C8ABAC0) -> "0.001234" */
    movz    x0, #0xbac0
    movk    x0, #0x3c8a, lsl #16
    movk    x0, #0x62d5, lsl #32
    movk    x0, #0x0004, lsl #48
    add     x1, sp, #176
    mov     x2, #32
    bl      SYM(mako_bal_format_eth)
    cmp     x0, #8
    b.ne    .Lbt_fail
    ADR_PAGE(x19, L_bt_eth_small)
    ADD_PAGEOFF(x19, L_bt_eth_small)
    mov     x8, #0
.Lbt_cmp2:
    cmp     x8, #8
    b.hs    .Lbt_rpc
    add     x10, sp, #176
    ldrb    w9, [x10, x8]
    ldrb    w11, [x19, x8]
    cmp     w9, w11
    b.ne    .Lbt_fail
    add     x8, x8, #1
    b       .Lbt_cmp2

.Lbt_rpc:
    /* 8. eth_getBalance JSON-RPC request builder */
    add     x0, sp, #32
    mov     x1, #9
    add     x2, sp, #176
    mov     x3, #176
    bl      SYM(mako_bal_format_rpc_req)
    cmp     x0, #115
    b.ne    .Lbt_fail
    ADR_PAGE(x19, L_bt_rpc_exp)
    ADD_PAGEOFF(x19, L_bt_rpc_exp)
    mov     x8, #0
.Lbt_cmp3:
    cmp     x8, #115
    b.hs    .Lbt_ok
    add     x10, sp, #176
    ldrb    w9, [x10, x8]
    ldrb    w11, [x19, x8]
    cmp     w9, w11
    b.ne    .Lbt_fail
    add     x8, x8, #1
    b       .Lbt_cmp3

.Lbt_ok:
    mov     x0, #0
    b       .Lbt_ret
.Lbt_fail:
    mov     x0, #1
.Lbt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_balance_monitor_vectors
