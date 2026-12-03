/* Canonical Ethereum 0x U256 quantity, B256, and Address hex encode/decode in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* 1. u64 mako_hex_nibble_ascii(u64 nib) -> lowercase ASCII hex char for (nib & 0xf). */
FN_BEGIN mako_hex_nibble_ascii
    and     x0, x0, #0xf
    cmp     x0, #10
    add     x1, x0, #48                 /* '0' + nib */
    add     x2, x0, #87                 /* 'a' - 10 + nib */
    csel    x0, x1, x2, lo
    ret
FN_END mako_hex_nibble_ascii

/* 2. u64 mako_u256_hex_digits(const U256 *u) -> canonical hex digit count in [1..64].
 * U256 is 4 x u64 LE limbs [w0, w1, w2, w3]. Zero has 1 digit ("0x0"). */
FN_BEGIN mako_u256_hex_digits
    ldr     x4, [x0, #U256_W3]
    cbnz    x4, .Luhd_w3
    ldr     x4, [x0, #U256_W2]
    cbnz    x4, .Luhd_w2
    ldr     x4, [x0, #U256_W1]
    cbnz    x4, .Luhd_w1
    ldr     x4, [x0, #U256_W0]
    cbnz    x4, .Luhd_w0
    mov     x0, #1
    ret
.Luhd_w3:
    clz     x5, x4
    lsr     x5, x5, #2
    mov     x0, #64
    sub     x0, x0, x5
    ret
.Luhd_w2:
    clz     x5, x4
    lsr     x5, x5, #2
    mov     x0, #48
    sub     x0, x0, x5
    ret
.Luhd_w1:
    clz     x5, x4
    lsr     x5, x5, #2
    mov     x0, #32
    sub     x0, x0, x5
    ret
.Luhd_w0:
    clz     x5, x4
    lsr     x5, x5, #2
    mov     x0, #16
    sub     x0, x0, x5
    ret
FN_END mako_u256_hex_digits

/* 3. i64 mako_u256_to_hex_qty(const U256 *u, u8 *dst, u64 dst_cap)
 *      -> bytes written in [3..66] ("0x0" or "0x<minimal lowercase hex>") or MAKO_ERR_BOUNDS.
 * Pure leaf function: zero stack frame, zero helper calls, branchless nibble select. */
FN_BEGIN mako_u256_to_hex_qty
    ldp     x4, x5, [x0, #U256_W0]      /* x4 = w0, x5 = w1 */
    ldp     x6, x7, [x0, #U256_W2]      /* x6 = w2, x7 = w3 */
    cbnz    x7, .Lu2h_w3
    cbnz    x6, .Lu2h_w2
    cbnz    x5, .Lu2h_w1
    cbnz    x4, .Lu2h_w0
    mov     x8, #1                      /* u == 0 -> 1 digit ("0x0") */
    b       .Lu2h_chk
.Lu2h_w3:
    clz     x9, x7
    lsr     x9, x9, #2
    mov     x8, #64
    sub     x8, x8, x9
    b       .Lu2h_chk
.Lu2h_w2:
    clz     x9, x6
    lsr     x9, x9, #2
    mov     x8, #48
    sub     x8, x8, x9
    b       .Lu2h_chk
.Lu2h_w1:
    clz     x9, x5
    lsr     x9, x9, #2
    mov     x8, #32
    sub     x8, x8, x9
    b       .Lu2h_chk
.Lu2h_w0:
    clz     x9, x4
    lsr     x9, x9, #2
    mov     x8, #16
    sub     x8, x8, x9
.Lu2h_chk:
    add     x14, x8, #2                 /* total = 2 + digits in [3..66] */
    cmp     x2, x14
    b.lo    .Lu2h_bnd
    mov     w9, #'0'
    strb    w9, [x1]
    mov     w9, #'x'
    strb    w9, [x1, #1]
    mov     x15, #0                     /* k = 0 .. digits-1 */
.Lu2h_loop:
    cmp     x15, x8
    b.hs    .Lu2h_done
    sub     x9, x8, #1
    sub     x9, x9, x15                 /* nib_idx = digits - 1 - k in [0..63] */
    lsr     x10, x9, #4                 /* limb_idx in [0..3] */
    cmp     x10, #1
    csel    x11, x5, x4, eq
    cmp     x10, #2
    csel    x11, x6, x11, eq
    cmp     x10, #3
    csel    x11, x7, x11, eq
    and     x10, x9, #15                /* nibble in limb [0..15] */
    lsl     x10, x10, #2                /* bit shift [0..60] */
    lsr     x11, x11, x10
    and     x11, x11, #15
    cmp     x11, #10
    add     x12, x11, #48
    add     x13, x11, #87
    csel    x12, x12, x13, lo
    add     x13, x15, #2
    strb    w12, [x1, x13]
    add     x15, x15, #1
    b       .Lu2h_loop
.Lu2h_done:
    mov     x0, x14
    ret
.Lu2h_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_u256_to_hex_qty

/* 4. i64 mako_hex_qty_to_u256(const u8 *src, u64 src_len, U256 *out)
 *      -> MAKO_OK or MAKO_ERR_INVALID.
 * Strict Ethereum JSON-RPC QUANTITY parser: "0x" prefix, 1..64 hex digits,
 * no leading zeros except canonical "0x0". Pure leaf function. */
FN_BEGIN mako_hex_qty_to_u256
    cmp     x1, #3
    b.lo    .Lhq2u_inv
    cmp     x1, #66
    b.hi    .Lhq2u_inv
    ldrb    w9, [x0]
    cmp     w9, #'0'
    b.ne    .Lhq2u_inv
    ldrb    w9, [x0, #1]
    cmp     w9, #'x'
    b.ne    .Lhq2u_inv
    cmp     x1, #3
    b.eq    .Lhq2u_start
    ldrb    w9, [x0, #2]                /* reject leading zero when >1 hex digit */
    cmp     w9, #'0'
    b.eq    .Lhq2u_inv
.Lhq2u_start:
    mov     x4, #0                      /* w0 */
    mov     x5, #0                      /* w1 */
    mov     x6, #0                      /* w2 */
    mov     x7, #0                      /* w3 */
    mov     x8, #2                      /* i = 2 .. src_len */
    mov     x9, #MAKO_ERR_INVALID
.Lhq2u_loop:
    cmp     x8, x1
    b.hs    .Lhq2u_ok
    ldrb    w10, [x0, x8]
    sub     x11, x10, #48               /* '0'..'9' -> 0..9 */
    orr     x12, x10, #0x20             /* fold 'A'..'F' -> 'a'..'f' */
    sub     x12, x12, #97               /* 'a'..'f' -> 0..5 */
    add     x13, x12, #10               /* 10..15 */
    cmp     x12, #6
    csel    x13, x13, x9, lo
    cmp     x11, #10
    csel    x10, x11, x13, lo
    tbnz    x10, #63, .Lhq2u_inv
    lsl     x7, x7, #4
    orr     x7, x7, x6, lsr #60
    lsl     x6, x6, #4
    orr     x6, x6, x5, lsr #60
    lsl     x5, x5, #4
    orr     x5, x5, x4, lsr #60
    lsl     x4, x4, #4
    orr     x4, x4, x10
    add     x8, x8, #1
    b       .Lhq2u_loop
.Lhq2u_ok:
    stp     x4, x5, [x2, #U256_W0]
    stp     x6, x7, [x2, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lhq2u_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_hex_qty_to_u256

/* 5. i64 mako_fmt_b256_0x(const u8 *b256, u8 *dst, u64 dst_cap) -> 66 or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_fmt_b256_0x
    cmp     x2, #66
    b.lo    .Lb2h_bnd
    mov     w8, #'0'
    strb    w8, [x1]
    mov     w8, #'x'
    strb    w8, [x1, #1]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x0                      /* b256 */
    add     x0, x1, #2                  /* dst + 2 */
    mov     x1, x3                      /* src = b256 */
    mov     x2, #B256_SIZE
    bl      SYM(mako_hex_encode)
    ldp     x29, x30, [sp], #16
    mov     x0, #66
    ret
.Lb2h_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_fmt_b256_0x

/* 6. i64 mako_fmt_parse_b256_0x(const u8 *src, u64 src_len, u8 *b256_out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Requires exact "0x" + 64 hex chars. */
FN_BEGIN mako_fmt_parse_b256_0x
    cmp     x1, #66
    b.ne    .Lh2b_inv
    ldrb    w8, [x0]
    cmp     w8, #'0'
    b.ne    .Lh2b_inv
    ldrb    w8, [x0, #1]
    cmp     w8, #'x'
    b.ne    .Lh2b_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x1, x0, #2                  /* src + 2 */
    mov     x0, x2                      /* b256_out */
    mov     x2, #64
    bl      SYM(mako_hex_decode)
    ldp     x29, x30, [sp], #16
    cmp     x0, #B256_SIZE
    b.ne    .Lh2b_inv
    mov     x0, #MAKO_OK
    ret
.Lh2b_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fmt_parse_b256_0x

/* 7. i64 mako_fmt_addr_0x(const u8 *addr, u8 *dst, u64 dst_cap) -> 42 or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_fmt_addr_0x
    cmp     x2, #42
    b.lo    .La2h_bnd
    mov     w8, #'0'
    strb    w8, [x1]
    mov     w8, #'x'
    strb    w8, [x1, #1]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x0                      /* addr */
    add     x0, x1, #2                  /* dst + 2 */
    mov     x1, x3                      /* src = addr */
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_hex_encode)
    ldp     x29, x30, [sp], #16
    mov     x0, #42
    ret
.La2h_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_fmt_addr_0x

/* 8. i64 mako_fmt_parse_addr_0x(const u8 *src, u64 src_len, u8 *addr_out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Requires exact "0x" + 40 hex chars. */
FN_BEGIN mako_fmt_parse_addr_0x
    cmp     x1, #42
    b.ne    .Lh2a_inv
    ldrb    w8, [x0]
    cmp     w8, #'0'
    b.ne    .Lh2a_inv
    ldrb    w8, [x0, #1]
    cmp     w8, #'x'
    b.ne    .Lh2a_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x1, x0, #2                  /* src + 2 */
    mov     x0, x2                      /* addr_out */
    mov     x2, #40
    bl      SYM(mako_hex_decode)
    ldp     x29, x30, [sp], #16
    cmp     x0, #ADDR_SIZE
    b.ne    .Lh2a_inv
    mov     x0, #MAKO_OK
    ret
.Lh2a_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fmt_parse_addr_0x
