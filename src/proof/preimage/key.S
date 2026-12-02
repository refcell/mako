/* OP Stack Preimage Oracle key encoding/decoding in pure AArch64 assembly.
 * Layout: 32 bytes = [key_type: u8 (1..6)] || [data: 31 bytes (low-order 31 bytes BE)]. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "preimage_defs.inc"

/* i64 mako_preimage_key_encode(u8 dst[32], const u8 digest[32], u64 key_type) -> 0 / -1.
 * Validates key_type in [1..6], writes dst[0]=key_type and dst[1..31]=digest[1..31].
 * Safe for in-place aliasing (dst == digest). */
FN_BEGIN mako_preimage_key_encode
    sub     x7, x2, #1
    cmp     x7, #5
    b.hi    .Lpk_enc_bad
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    and     x3, x3, #~0xff
    orr     x3, x3, x2
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Lpk_enc_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_preimage_key_encode

/* void mako_preimage_key_local(u8 dst[32], u64 local_ident).
 * Encodes Local key: dst[0]=1, dst[1..23]=0, dst[24..31]=be64(local_ident). */
FN_BEGIN mako_preimage_key_local
    mov     x2, #PREIMAGE_KEY_LOCAL
    rev     x3, x1
    stp     x2, xzr, [x0, #0]
    stp     xzr, x3, [x0, #16]
    ret
FN_END mako_preimage_key_local

/* i64 mako_preimage_key_type(const u8 key[32]) -> key_type (1..6) or MAKO_ERR_INVALID.
 * Constant-time branchless validation of key[0]. */
FN_BEGIN mako_preimage_key_type
    ldrb    w1, [x0]
    sub     x2, x1, #1
    cmp     x2, #5
    mov     x3, #MAKO_ERR_INVALID
    csel    x0, x1, x3, ls
    ret
FN_END mako_preimage_key_type

/* u64 mako_preimage_key_eq(const u8 a[32], const u8 b[32]) -> 1 if equal else 0.
 * Constant-time 32-byte comparison. */
FN_BEGIN mako_preimage_key_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x2, x2, x3
    orr     x6, x6, x2
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_preimage_key_eq

/* i64 mako_preimage_key_to_u256(u8 out_u256[32], const u8 key[32]) -> 0 / MAKO_ERR_INVALID.
 * Converts big-endian (0x00 || key[1..31]) to canonical LE U256 [w0, w1, w2, w3].
 * Safe for in-place aliasing (out_u256 == key). */
FN_BEGIN mako_preimage_key_to_u256
    ldp     x2, x3, [x1, #0]
    and     x6, x2, #0xff
    sub     x7, x6, #1
    cmp     x7, #5
    b.hi    .Lpk_u256_bad
    ldp     x4, x5, [x1, #16]
    and     x2, x2, #~0xff
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    stp     x5, x4, [x0, #0]
    stp     x3, x2, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Lpk_u256_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_preimage_key_to_u256

/* u64 mako_preimage_copy_ret(u8 *dst, const u8 *src, u64 len, u64 ret_val) -> ret_val.
 * Copies len bytes from src to dst and returns ret_val (enables zero-frame tail calls). */
FN_BEGIN mako_preimage_copy_ret
    mov     x4, #0
.Lpcr_loop:
    cmp     x4, x2
    b.hs    .Lpcr_done
    ldrb    w5, [x1, x4]
    strb    w5, [x0, x4]
    add     x4, x4, #1
    b       .Lpcr_loop
.Lpcr_done:
    mov     x0, x3
    ret
FN_END mako_preimage_copy_ret
