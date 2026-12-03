/* OP Stack EIP-4844 Blob encoder & decoder (1024 rounds x 4 field elements) in AArch64.
 * Exact parity with base/base BlobEncoder / BlobDecoder (131072B blob <-> <=130044B payload). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* i64 mako_blob_decode_fe(u8 dst[31], const u8 fe[32]) -> fe[0] (0..63) or MAKO_ERR_INVALID.
 * Zero-spill load-hoisted leaf: rejects high 2 bits set, copies fe[1..32] into dst[0..31]. */
FN_BEGIN mako_blob_decode_fe
    ldrb    w2, [x1, #0]
    tst     w2, #0xc0
    b.ne    .Lbdfe_invalid
    add     x9, x1, #1
    ldp     x3, x4, [x9, #0]
    ldr     x5, [x9, #16]
    ldr     w6, [x9, #24]
    ldrh    w7, [x9, #28]
    ldrb    w8, [x9, #30]
    stp     x3, x4, [x0, #0]
    str     x5, [x0, #16]
    str     w6, [x0, #24]
    strh    w7, [x0, #28]
    strb    w8, [x0, #30]
    mov     x0, x2
    ret
.Lbdfe_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blob_decode_fe

/* u64 mako_blob_encode_fe(u8 fe[32], u64 enc_byte, const u8 src[31]) -> 0.
 * Zero-spill load-hoisted leaf: writes fe[0] = enc_byte & 0x3f and fe[1..32] = src[0..31]. */
FN_BEGIN mako_blob_encode_fe
    ldp     x3, x4, [x2, #0]
    ldr     x5, [x2, #16]
    ldr     w6, [x2, #24]
    ldrh    w7, [x2, #28]
    ldrb    w8, [x2, #30]
    and     w1, w1, #0x3f
    strb    w1, [x0, #0]
    add     x9, x0, #1
    stp     x3, x4, [x9, #0]
    str     x5, [x9, #16]
    str     w6, [x9, #24]
    strh    w7, [x9, #28]
    strb    w8, [x9, #30]
    mov     x0, #0
    ret
FN_END mako_blob_encode_fe

/* u64 mako_blob_reassemble3(u8 *out_round, u64 e0, u64 e1, u64 e2, u64 e3) -> 0.
 * Reassembles 4x6-bit high chunks into 3 bytes written to out[31], out[63], out[95]. */
FN_BEGIN mako_blob_reassemble3
    and     x5, x1, #0x3f
    and     x6, x2, #0x30
    orr     x5, x5, x6, lsl #2
    strb    w5, [x0, #31]
    and     x5, x2, #0x0f
    and     x6, x4, #0x0f
    orr     x5, x5, x6, lsl #4
    strb    w5, [x0, #63]
    and     x5, x3, #0x3f
    and     x6, x4, #0x30
    orr     x5, x5, x6, lsl #2
    strb    w5, [x0, #95]
    mov     x0, #0
    ret
FN_END mako_blob_reassemble3

/* i64 mako_blob_decode_round(u8 out127[127], const u8 blob128[128]) -> 0 or MAKO_ERR_INVALID.
 * Decodes 4 field elements (128B) into 127 raw bytes and reassembles x, y, z. */
FN_BEGIN mako_blob_decode_round
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_blob_decode_fe)
    tbnz    x0, #63, .Lbdr_err
    mov     x21, x0
    add     x0, x19, #32
    add     x1, x20, #32
    bl      SYM(mako_blob_decode_fe)
    tbnz    x0, #63, .Lbdr_err
    mov     x22, x0
    add     x0, x19, #64
    add     x1, x20, #64
    bl      SYM(mako_blob_decode_fe)
    tbnz    x0, #63, .Lbdr_err
    mov     x23, x0
    add     x0, x19, #96
    add     x1, x20, #96
    bl      SYM(mako_blob_decode_fe)
    tbnz    x0, #63, .Lbdr_err
    mov     x4, x0
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_blob_reassemble3)
    mov     x0, #MAKO_OK
.Lbdr_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_blob_decode_round

/* u64 mako_blob_encode_round(u8 blob128[128], const u8 in127[127]) -> 0.
 * Encodes 127 raw bytes into 4 field elements (128B) with high 2 bits clear. */
FN_BEGIN mako_blob_encode_round
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    ldrb    w21, [x20, #31]             /* x */
    ldrb    w22, [x20, #63]             /* y */
    ldrb    w23, [x20, #95]             /* z */
    /* e0 = x & 0x3f */
    and     x1, x21, #0x3f
    mov     x2, x20
    bl      SYM(mako_blob_encode_fe)
    /* e1 = ((x >> 6) << 4) | (y & 0x0f) */
    add     x0, x19, #32
    lsr     x1, x21, #6
    lsl     x1, x1, #4
    and     x3, x22, #0x0f
    orr     x1, x1, x3
    add     x2, x20, #32
    bl      SYM(mako_blob_encode_fe)
    /* e2 = z & 0x3f */
    add     x0, x19, #64
    and     x1, x23, #0x3f
    add     x2, x20, #64
    bl      SYM(mako_blob_encode_fe)
    /* e3 = ((y >> 4) & 0x0f) | ((z >> 6) << 4) */
    add     x0, x19, #96
    lsr     x1, x22, #4
    and     x1, x1, #0x0f
    lsr     x3, x23, #6
    orr     x1, x1, x3, lsl #4
    add     x2, x20, #96
    bl      SYM(mako_blob_encode_fe)
    mov     x0, #0
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_blob_encode_round

/* i64 mako_blob_check_zeros(const u8 *buf, u64 len) -> MAKO_OK (0) or MAKO_ERR_INVALID (-1).
 * Verifies every byte in buf[0..len) is zero. */
FN_BEGIN mako_blob_check_zeros
    mov     x2, #0
.Lbcz_loop:
    cmp     x2, x1
    b.hs    .Lbcz_ok
    ldrb    w3, [x0, x2]
    cbnz    w3, .Lbcz_bad
    add     x2, x2, #1
    b       .Lbcz_loop
.Lbcz_ok:
    mov     x0, #MAKO_OK
    ret
.Lbcz_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blob_check_zeros

/* i64 mako_blob_decode(u8 *out_raw, u64 out_cap, const u8 blob[131072]) -> payload_len or < 0.
 * Zero-allocation EIP-4844 blob decoder: payload sits at out_raw[4 .. 4 + ret].
 * Requires out_cap >= 130048 (MAKO_BLOB_RAW_SIZE). Enforces version, length, FE, and 0-padding. */
FN_BEGIN mako_blob_decode
    movz    x3, #0xfc00
    movk    x3, #0x0001, lsl #16        /* 130048 = 0x1fc00 */
    cmp     x1, x3
    b.lo    .Lbd_bounds
    ldrb    w4, [x2, #1]
    cbnz    w4, .Lbd_invalid            /* version must be 0 */
    ldrb    w4, [x2, #2]
    ldrb    w5, [x2, #3]
    ldrb    w6, [x2, #4]
    lsl     x4, x4, #16
    orr     x4, x4, x5, lsl #8
    orr     x4, x4, x6                  /* length = be24(blob[2..5]) */
    movz    x5, #0xfbfc
    movk    x5, #0x0001, lsl #16        /* 130044 = 0x1fbfc */
    cmp     x4, x5
    b.hi    .Lbd_bounds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* out_raw */
    mov     x20, x2                     /* blob */
    mov     x21, x4                     /* length (0..130044) */
    add     x22, x4, #4                 /* target = 4 + length (4..130048) */
    mov     x23, #0                     /* out_pos (0, 127, 254, ..., <= 130048) */
    mov     x24, #0                     /* in_pos  (0, 128, 256, ..., <= 131072) */
.Lbd_loop:
    cmp     x23, x22
    b.hs    .Lbd_tail_zeros
    add     x0, x19, x23
    add     x1, x20, x24
    bl      SYM(mako_blob_decode_round)
    tbnz    x0, #63, .Lbd_err
    add     x23, x23, #127
    add     x24, x24, #128
    b       .Lbd_loop
.Lbd_tail_zeros:
    /* Check trailing output bytes in last round [target .. out_pos) are zero. */
    add     x0, x19, x22
    sub     x1, x23, x22
    bl      SYM(mako_blob_check_zeros)
    cbnz    x0, .Lbd_err
    /* Check unused input blob space [in_pos .. 131072) is zero. */
    add     x0, x20, x24
    movz    x1, #0x0002, lsl #16        /* 131072 = 0x20000 */
    sub     x1, x1, x24
    bl      SYM(mako_blob_check_zeros)
    cbnz    x0, .Lbd_err
    mov     x0, x21
.Lbd_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lbd_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lbd_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blob_decode
