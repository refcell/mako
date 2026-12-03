/* Account wei balance monitor, alert hysteresis & ETH/RPC formatters in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "balance_defs.inc"
#include "../json/json_defs.inc"

SECTION_RODATA
.p2align 3
L_bal_rpc_pre:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
L_bal_rpc_mid:
    .ascii ",\"method\":\"eth_getBalance\",\"params\":[\""
L_bal_rpc_suf:
    .ascii "\",\"latest\"]}"

.text

/* 1. void mako_bal_init(MakoBalanceMonitor *m, const u8 *addr20, u64 poll_ns,
 *                       u64 low_wei, u64 crit_wei, u64 hyst_wei)
 * Initializes balance monitor; clamps poll_ns >= BAL_MIN_POLL_NS and crit_wei <= low_wei. */
FN_BEGIN mako_bal_init
    ldr     x8, [x1, #0]
    ldr     x9, [x1, #8]
    ldr     w10, [x1, #16]
    str     x8, [x0, #(BAL_ADDR + 0)]
    str     x9, [x0, #(BAL_ADDR + 8)]
    str     x10, [x0, #(BAL_ADDR + 16)] /* 20B addr + 4 zero pad bytes */
    stp     xzr, xzr, [x0, #(BAL_WEI + 0)]
    stp     xzr, xzr, [x0, #(BAL_WEI + 16)]
    /* Clamp poll_ns = max(poll_ns, BAL_MIN_POLL_NS = 0x000F4240) */
    movz    x11, #0x4240
    movk    x11, #0x000f, lsl #16
    cmp     x2, x11
    csel    x2, x11, x2, lo
    /* Clamp crit_wei = min(crit_wei, low_wei) */
    cmp     x4, x3
    csel    x4, x3, x4, hi
    str     x3, [x0, #BAL_LOW_WEI]
    str     x4, [x0, #BAL_CRIT_WEI]
    str     x5, [x0, #BAL_HYST_WEI]
    str     x2, [x0, #BAL_POLL_NS]
    str     xzr, [x0, #BAL_NEXT_POLL_NS]
    str     xzr, [x0, #BAL_UPDATES]
    str     xzr, [x0, #BAL_ALERT]
    ret
FN_END mako_bal_init

/* 2. u64 mako_bal_is_due(const MakoBalanceMonitor *m, u64 now_ns)
 *      -> 1 if first poll never completed or now_ns >= next_poll_ns, else 0. */
FN_BEGIN mako_bal_is_due
    ldr     x8, [x0, #BAL_UPDATES]
    cbz     x8, .Lbid_yes
    ldr     x9, [x0, #BAL_NEXT_POLL_NS]
    cmp     x1, x9
    cset    x0, hs
    ret
.Lbid_yes:
    mov     x0, #1
    ret
FN_END mako_bal_is_due

/* 3. u64 mako_bal_classify_u256(const u64 *wei4, u64 low_wei, u64 crit_wei,
 *                               u64 hyst_wei, u64 prev_alert) -> BAL_ALERT_{OK,LOW,CRITICAL}.
 * Pure leaf hysteresis state machine over full 256-bit wei balance (overflow-safe). */
FN_BEGIN mako_bal_classify_u256
    ldr     x8, [x0, #8]
    ldr     x9, [x0, #16]
    ldr     x10, [x0, #24]
    orr     x8, x8, x9
    orr     x8, x8, x10
    cbnz    x8, .Lbcu_ok                /* >= 2^64 wei is always OK */
    ldr     x8, [x0, #0]                /* w = low 64 bits */
    cmp     x8, x2                      /* w <= crit_wei -> CRITICAL */
    b.ls    .Lbcu_crit
    cmp     x4, #BAL_ALERT_CRITICAL     /* hysteresis while CRITICAL */
    b.ne    .Lbcu_chk_low
    adds    x9, x2, x3
    csinv   x9, x9, xzr, cc             /* sat_add(crit_wei, hyst_wei) */
    cmp     x8, x9
    b.ls    .Lbcu_crit
.Lbcu_chk_low:
    cmp     x8, x1                      /* w <= low_wei -> LOW */
    b.ls    .Lbcu_low
    cmp     x4, #BAL_ALERT_LOW          /* hysteresis while LOW */
    b.ne    .Lbcu_ok
    adds    x9, x1, x3
    csinv   x9, x9, xzr, cc             /* sat_add(low_wei, hyst_wei) */
    cmp     x8, x9
    b.ls    .Lbcu_low
.Lbcu_ok:
    mov     x0, #BAL_ALERT_OK
    ret
.Lbcu_low:
    mov     x0, #BAL_ALERT_LOW
    ret
.Lbcu_crit:
    mov     x0, #BAL_ALERT_CRITICAL
    ret
FN_END mako_bal_classify_u256

/* 4. u64 mako_bal_record(MakoBalanceMonitor *m, const u64 *wei4, u64 now_ns)
 *      -> new BAL_ALERT_*.
 * Stores observed U256 balance, bumps updates (saturating), advances schedule, classifies. */
FN_BEGIN mako_bal_record
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                     /* m */
    ldp     x8, x9, [x1, #0]
    ldp     x10, x11, [x1, #16]
    stp     x8, x9, [x19, #(BAL_WEI + 0)]
    stp     x10, x11, [x19, #(BAL_WEI + 16)]
    ldr     x12, [x19, #BAL_UPDATES]
    adds    x12, x12, #1
    csinv   x12, x12, xzr, cc           /* saturating increment (never wraps to 0) */
    str     x12, [x19, #BAL_UPDATES]
    ldr     x13, [x19, #BAL_POLL_NS]
    adds    x13, x2, x13
    csinv   x13, x13, xzr, cc           /* sat_add(now_ns, poll_ns) */
    str     x13, [x19, #BAL_NEXT_POLL_NS]
    /* Classify new balance with hysteresis */
    add     x0, x19, #BAL_WEI
    ldr     x1, [x19, #BAL_LOW_WEI]
    ldr     x2, [x19, #BAL_CRIT_WEI]
    ldr     x3, [x19, #BAL_HYST_WEI]
    ldr     x4, [x19, #BAL_ALERT]
    bl      SYM(mako_bal_classify_u256)
    str     x0, [x19, #BAL_ALERT]
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bal_record

/* 5. void mako_bal_record_err(MakoBalanceMonitor *m, u64 now_ns)
 * Failed RPC read: preserves balance/updates/alert, schedules next_poll_ns = sat_add. */
FN_BEGIN mako_bal_record_err
    ldr     x8, [x0, #BAL_POLL_NS]
    adds    x8, x1, x8
    csinv   x8, x8, xzr, cc
    str     x8, [x0, #BAL_NEXT_POLL_NS]
    ret
FN_END mako_bal_record_err

/* 6. u64 mako_bal_wei_to_gwei(u64 wei) -> floor(wei / 10^9). Pure leaf. */
FN_BEGIN mako_bal_wei_to_gwei
    movz    x8, #0xca00                 /* 1_000_000_000 = 0x3B9ACA00 */
    movk    x8, #0x3b9a, lsl #16
    udiv    x0, x0, x8
    ret
FN_END mako_bal_wei_to_gwei

/* 7. i64 mako_bal_write_frac6(u64 micro, u8 *dst, u64 dst_cap)
 *      -> 7 bytes written (".DDDDDD") or MAKO_ERR_BOUNDS. Pure leaf helper. */
FN_BEGIN mako_bal_write_frac6
    cmp     x2, #7
    b.lo    .Lbwf_oob
    mov     w8, #'.'
    strb    w8, [x1, #0]
    mov     x9, #10
    udiv    x10, x0, x9                 /* d5 = micro % 10 */
    msub    x11, x10, x9, x0
    add     w11, w11, #'0'
    strb    w11, [x1, #6]
    udiv    x0, x10, x9                 /* d4 */
    msub    x11, x0, x9, x10
    add     w11, w11, #'0'
    strb    w11, [x1, #5]
    udiv    x10, x0, x9                 /* d3 */
    msub    x11, x10, x9, x0
    add     w11, w11, #'0'
    strb    w11, [x1, #4]
    udiv    x0, x10, x9                 /* d2 */
    msub    x11, x0, x9, x10
    add     w11, w11, #'0'
    strb    w11, [x1, #3]
    udiv    x10, x0, x9                 /* d1 */
    msub    x11, x10, x9, x0
    add     w11, w11, #'0'
    strb    w11, [x1, #2]
    udiv    x0, x10, x9                 /* d0 */
    msub    x11, x0, x9, x10
    add     w11, w11, #'0'
    strb    w11, [x1, #1]
    mov     x0, #7
    ret
.Lbwf_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_bal_write_frac6

/* 8. i64 mako_bal_format_eth(u64 wei, u8 *dst, u64 dst_cap)
 *      -> bytes written ("<whole>.<6-digit frac>") or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bal_format_eth
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                     /* dst */
    mov     x20, x2                     /* dst_cap */
    /* 10^18 = 0x0DE0B6B3A7640000 */
    movz    x8, #0x0000
    movk    x8, #0xa764, lsl #16
    movk    x8, #0xb6b3, lsl #32
    movk    x8, #0x0de0, lsl #48
    udiv    x9, x0, x8                  /* whole ETH */
    msub    x10, x9, x8, x0             /* rem wei in [0, 10^18) */
    /* 10^12 = 0x000000E8D4A51000 -> micro_eth = rem / 10^12 in [0, 999999] */
    movz    x11, #0x1000
    movk    x11, #0xd4a5, lsl #16
    movk    x11, #0x00e8, lsl #32
    udiv    x21, x10, x11               /* micro_eth */
    mov     x0, x9
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_u64_to_dec)
    cmp     x0, #0
    b.lt    .Lbfe_err
    mov     x22, x0                     /* whole_len */
    cmp     x22, x20
    b.hi    .Lbfe_oob
    mov     x0, x21
    add     x1, x19, x22
    sub     x2, x20, x22
    bl      SYM(mako_bal_write_frac6)
    cmp     x0, #0
    b.lt    .Lbfe_err
    add     x0, x22, x0
    b       .Lbfe_ret
.Lbfe_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbfe_err:
.Lbfe_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bal_format_eth

/* 9. i64 mako_bal_format_rpc_req(const MakoBalanceMonitor *m, u64 rpc_id, u8 *dst, u64 dst_cap)
 *      -> bytes written or MAKO_ERR_BOUNDS.
 * Formats eth_getBalance JSON-RPC 2.0 request for m->addr at "latest". */
FN_BEGIN mako_bal_format_rpc_req
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..55] = MakoJsonWriter (24B), [sp+56..103] = "0x"+40hex (42B) */
    mov     x19, x0                     /* m */
    mov     x20, x1                     /* rpc_id */
    add     x0, sp, #32
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_w_init)
    add     x0, x19, #BAL_ADDR
    add     x1, sp, #56
    mov     x2, #42
    bl      SYM(mako_fmt_addr_0x)
    cmp     x0, #42
    b.ne    .Lbr_err
    add     x0, sp, #32
    ADR_PAGE(x1, L_bal_rpc_pre)
    ADD_PAGEOFF(x1, L_bal_rpc_pre)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbr_err
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lbr_err
    add     x0, sp, #32
    ADR_PAGE(x1, L_bal_rpc_mid)
    ADD_PAGEOFF(x1, L_bal_rpc_mid)
    mov     x2, #38
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbr_err
    add     x0, sp, #32
    add     x1, sp, #56
    mov     x2, #42
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbr_err
    add     x0, sp, #32
    ADR_PAGE(x1, L_bal_rpc_suf)
    ADD_PAGEOFF(x1, L_bal_rpc_suf)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbr_err
    ldr     x0, [sp, #(32 + JSON_W_LEN)]
    b       .Lbr_ret
.Lbr_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bal_format_rpc_req
