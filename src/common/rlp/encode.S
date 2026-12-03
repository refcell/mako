/* Canonical Ethereum Yellow Paper Appendix B RLP encoder in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* u64 mako_rlp_be_u64_len(u64 val) -> 0 if val == 0, else minimal BE byte length (1..8). */
FN_BEGIN mako_rlp_be_u64_len
    clz     x1, x0
    lsr     x1, x1, #3
    mov     x2, #8
    sub     x1, x2, x1
    cmp     x0, #0
    csel    x0, xzr, x1, eq
    ret
FN_END mako_rlp_be_u64_len

/* i64 mako_rlp_write_be_u64(u8 *dst, u64 cap, u64 val) -> 0..8 or MAKO_ERR_BOUNDS.
 * Writes minimal big-endian bytes of val (zero bytes for 0; first byte non-zero for val > 0). */
FN_BEGIN mako_rlp_write_be_u64
    cbz     x2, .Lwbe_zero
    clz     x3, x2
    lsr     x3, x3, #3
    mov     x4, #8
    sub     x4, x4, x3              /* nbytes in 1..8 */
    cmp     x1, x4
    b.lo    .Lwbe_bounds
    rev     x5, x2
    lsl     x3, x3, #3
    lsr     x5, x5, x3
    mov     x6, #0
.Lwbe_loop:
    strb    w5, [x0, x6]
    lsr     x5, x5, #8
    add     x6, x6, #1
    cmp     x6, x4
    b.lo    .Lwbe_loop
    mov     x0, x4
    ret
.Lwbe_zero:
    mov     x0, #0
    ret
.Lwbe_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rlp_write_be_u64

/* u64 mako_rlp_header_len(u64 payload_len) -> 1..9 (1 if <= 55, else 1 + be_u64_len). */
FN_BEGIN mako_rlp_header_len
    cmp     x0, #55
    b.hi    .Lhl_long
    mov     x0, #1
    ret
.Lhl_long:
    clz     x1, x0
    lsr     x1, x1, #3
    mov     x2, #9
    sub     x0, x2, x1
    ret
FN_END mako_rlp_header_len

/* u64 mako_rlp_u64_len(u64 val) -> 1..9 (canonical RLP encoded length of u64). */
FN_BEGIN mako_rlp_u64_len
    cmp     x0, #0x80
    b.hs    .Lu64l_multi
    mov     x0, #1
    ret
.Lu64l_multi:
    clz     x1, x0
    lsr     x1, x1, #3
    mov     x2, #9
    sub     x0, x2, x1
    ret
FN_END mako_rlp_u64_len

/* u64 mako_rlp_u256_len(const U256 *val) -> 1..33 (canonical RLP encoded length of U256). */
FN_BEGIN mako_rlp_u256_len
    ldp     x1, x2, [x0, #U256_W0]
    ldp     x3, x4, [x0, #U256_W2]
    cbnz    x4, .Lu256l_w3
    cbnz    x3, .Lu256l_w2
    cbnz    x2, .Lu256l_w1
    cmp     x1, #0x80
    b.hs    .Lu256l_w0
    mov     x0, #1
    ret
.Lu256l_w0:
    clz     x5, x1
    lsr     x5, x5, #3
    mov     x0, #9
    sub     x0, x0, x5
    ret
.Lu256l_w1:
    clz     x5, x2
    lsr     x5, x5, #3
    mov     x0, #17
    sub     x0, x0, x5
    ret
.Lu256l_w2:
    clz     x5, x3
    lsr     x5, x5, #3
    mov     x0, #25
    sub     x0, x0, x5
    ret
.Lu256l_w3:
    clz     x5, x4
    lsr     x5, x5, #3
    mov     x0, #33
    sub     x0, x0, x5
    ret
FN_END mako_rlp_u256_len

/* u64 mako_rlp_bytes_len(const u8 *src, u64 len) -> encoded length of byte string. */
FN_BEGIN mako_rlp_bytes_len
    cmp     x1, #1
    b.ne    .Lbl_hdr
    ldrb    w2, [x0, #0]
    cmp     w2, #0x80
    b.hs    .Lbl_hdr
    mov     x0, #1
    ret
.Lbl_hdr:
    cmp     x1, #55
    b.hi    .Lbl_long
    add     x0, x1, #1
    ret
.Lbl_long:
    clz     x2, x1
    lsr     x2, x2, #3
    mov     x3, #9
    sub     x3, x3, x2
    add     x0, x1, x3
    ret
FN_END mako_rlp_bytes_len

/* i64 mako_rlp_encode_header(u8 *dst, u64 cap, u64 payload_len, u64 base_tag) -> 1..9 or err.
 * base_tag = 0x80 for string header, 0xc0 for list header. */
FN_BEGIN mako_rlp_encode_header
    cmp     x2, #55
    b.hi    .Leh_long
    cmp     x1, #1
    b.lo    .Leh_bounds
    add     x4, x3, x2
    strb    w4, [x0, #0]
    mov     x0, #1
    ret
.Leh_long:
    clz     x4, x2
    lsr     x4, x4, #3
    mov     x5, #8
    sub     x5, x5, x4              /* ll in 1..8 */
    add     x6, x5, #1              /* hdr_len in 2..9 */
    cmp     x1, x6
    b.lo    .Leh_bounds
    add     x7, x3, #55
    add     x7, x7, x5
    strb    w7, [x0, #0]
    rev     x7, x2
    lsl     x4, x4, #3
    lsr     x7, x7, x4
    mov     x8, #1
.Leh_loop:
    strb    w7, [x0, x8]
    lsr     x7, x7, #8
    add     x8, x8, #1
    cmp     x8, x6
    b.lo    .Leh_loop
    mov     x0, x6
    ret
.Leh_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rlp_encode_header

/* i64 mako_rlp_encode_list_header(u8 *dst, u64 cap, u64 payload_len) -> 1..9 or err. */
FN_BEGIN mako_rlp_encode_list_header
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, #0xc0
    bl      SYM(mako_rlp_encode_header)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_rlp_encode_list_header

/* i64 mako_rlp_encode_u64(u8 *dst, u64 cap, u64 val) -> 1..9 or MAKO_ERR_BOUNDS.
 * Canonical: 0 -> [0x80]; 1..0x7f -> [val]; >=0x80 -> [0x80+n, minimal BE bytes]. */
FN_BEGIN mako_rlp_encode_u64
    cbz     x2, .Leu64_zero
    cmp     x2, #0x80
    b.hs    .Leu64_multi
    cmp     x1, #1
    b.lo    .Leu64_bounds
    strb    w2, [x0, #0]
    mov     x0, #1
    ret
.Leu64_zero:
    cmp     x1, #1
    b.lo    .Leu64_bounds
    mov     w3, #0x80
    strb    w3, [x0, #0]
    mov     x0, #1
    ret
.Leu64_multi:
    clz     x3, x2
    lsr     x3, x3, #3
    mov     x4, #8
    sub     x4, x4, x3              /* n in 1..8 */
    add     x5, x4, #1              /* total in 2..9 */
    cmp     x1, x5
    b.lo    .Leu64_bounds
    add     x6, x4, #0x80
    strb    w6, [x0, #0]
    rev     x6, x2
    lsl     x3, x3, #3
    lsr     x6, x6, x3
    mov     x7, #1
.Leu64_loop:
    strb    w6, [x0, x7]
    lsr     x6, x6, #8
    add     x7, x7, #1
    cmp     x7, x5
    b.lo    .Leu64_loop
    mov     x0, x5
    ret
.Leu64_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rlp_encode_u64

/* i64 mako_rlp_encode_u256(u8 *dst, u64 cap, const U256 *val) -> 1..33 or MAKO_ERR_BOUNDS.
 * Canonical minimal big-endian integer RLP encoding. Alias-safe. */
FN_BEGIN mako_rlp_encode_u256
    ldp     x3, x4, [x2, #U256_W0]
    ldp     x5, x6, [x2, #U256_W2]
    cbnz    x6, .Leu256_w3
    cbnz    x5, .Leu256_w2
    cbnz    x4, .Leu256_w1
    cbz     x3, .Leu256_zero
    cmp     x3, #0x80
    b.lo    .Leu256_single
    clz     x7, x3
    lsr     x7, x7, #3
    mov     x8, #8
    sub     x8, x8, x7              /* rem in 1..8 */
    b       .Leu256_multi
.Leu256_w1:
    clz     x7, x4
    lsr     x7, x7, #3
    mov     x8, #16
    sub     x8, x8, x7              /* rem in 9..16 */
    b       .Leu256_multi
.Leu256_w2:
    clz     x7, x5
    lsr     x7, x7, #3
    mov     x8, #24
    sub     x8, x8, x7              /* rem in 17..24 */
    b       .Leu256_multi
.Leu256_w3:
    clz     x7, x6
    lsr     x7, x7, #3
    mov     x8, #32
    sub     x8, x8, x7              /* rem in 25..32 */
    b       .Leu256_multi
.Leu256_zero:
    cmp     x1, #1
    b.lo    .Leu256_bounds
    mov     w9, #0x80
    strb    w9, [x0, #0]
    mov     x0, #1
    ret
.Leu256_single:
    cmp     x1, #1
    b.lo    .Leu256_bounds
    strb    w3, [x0, #0]
    mov     x0, #1
    ret
.Leu256_multi:
    add     x9, x8, #1              /* total = 1 + rem in 2..33 */
    cmp     x1, x9
    b.lo    .Leu256_bounds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x9
    rev     x6, x6
    rev     x5, x5
    rev     x4, x4
    rev     x3, x3
    stp     x6, x5, [sp, #32]
    stp     x4, x3, [sp, #48]
    add     x10, x8, #0x80
    strb    w10, [x19, #0]
    add     x0, x19, #1
    mov     x11, #32
    sub     x11, x11, x8            /* lead = 32 - rem */
    add     x1, sp, #32
    add     x1, x1, x11
    mov     x2, x8
    bl      SYM(mako_bytes_copy)
    mov     x0, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Leu256_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rlp_encode_u256

/* i64 mako_rlp_encode_addr(u8 *dst, u64 cap, const u8 addr[20]) -> 21 or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rlp_encode_addr
    cmp     x1, #21
    b.lo    .Leaddr_bounds
    ldp     x3, x4, [x2, #0]
    ldr     w5, [x2, #16]
    mov     w6, #0x94               /* 0x80 + 20 */
    strb    w6, [x0, #0]
    stur    x3, [x0, #1]
    stur    x4, [x0, #9]
    stur    w5, [x0, #17]
    mov     x0, #21
    ret
.Leaddr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rlp_encode_addr

/* i64 mako_rlp_encode_b256(u8 *dst, u64 cap, const u8 hash[32]) -> 33 or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rlp_encode_b256
    cmp     x1, #33
    b.lo    .Leb256_bounds
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    mov     w7, #0xa0               /* 0x80 + 32 */
    strb    w7, [x0, #0]
    stur    x3, [x0, #1]
    stur    x4, [x0, #9]
    stur    x5, [x0, #17]
    stur    x6, [x0, #25]
    mov     x0, #33
    ret
.Leb256_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rlp_encode_b256

/* i64 mako_rlp_encode_bytes(u8 *dst, u64 cap, const u8 *src, u64 len) -> total or err.
 * Canonical RLP byte-string encoder. dst and src must be disjoint. */
FN_BEGIN mako_rlp_encode_bytes
    cmp     x3, #1
    b.ne    .Leb_general
    ldrb    w4, [x2, #0]
    cmp     w4, #0x80
    b.hs    .Leb_general
    cmp     x1, #1
    b.lo    .Leb_bounds_leaf
    strb    w4, [x0, #0]
    mov     x0, #1
    ret
.Leb_bounds_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Leb_general:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* dst */
    mov     x20, x1                 /* cap */
    mov     x21, x2                 /* src */
    mov     x22, x3                 /* len */

    mov     x0, x22
    bl      SYM(mako_rlp_header_len)
    cmp     x20, x0
    b.lo    .Leb_bounds
    sub     x4, x20, x0
    cmp     x4, x22
    b.lo    .Leb_bounds

    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, #0x80
    bl      SYM(mako_rlp_encode_header)
    mov     x20, x0                 /* hdr_len */

    add     x0, x19, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bytes_copy)
    add     x0, x20, x22
    b       .Leb_ret
.Leb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Leb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rlp_encode_bytes

/* i64 mako_rlp_encode_list(u8 *dst, u64 cap, const u8 *payload, u64 len) -> total or err.
 * Prepends canonical RLP list header to pre-encoded payload. dst and payload disjoint. */
FN_BEGIN mako_rlp_encode_list
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    mov     x0, x22
    bl      SYM(mako_rlp_header_len)
    cmp     x20, x0
    b.lo    .Lel_bounds
    sub     x4, x20, x0
    cmp     x4, x22
    b.lo    .Lel_bounds

    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, #0xc0
    bl      SYM(mako_rlp_encode_header)
    mov     x20, x0

    add     x0, x19, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bytes_copy)
    add     x0, x20, x22
    b       .Lel_ret
.Lel_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lel_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rlp_encode_list
