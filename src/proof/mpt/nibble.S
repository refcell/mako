/* Ethereum Yellow Paper MPT primitives: nibble unpack, HP decode, canonical RLP, hashes. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "mpt_defs.inc"

/* void mako_mpt_unpack_key32(u8 nibs[64], const u8 key[32]).
 * Unpacks 32 bytes into 64 big-endian nibbles (high nibble first). */
FN_BEGIN mako_mpt_unpack_key32
    mov     x2, #0
.Lmuk_loop:
    cmp     x2, #32
    b.hs    .Lmuk_done
    ldrb    w3, [x1, x2]
    lsr     w4, w3, #4
    and     w5, w3, #0xf
    lsl     x6, x2, #1
    strb    w4, [x0, x6]
    add     x6, x6, #1
    strb    w5, [x0, x6]
    add     x2, x2, #1
    b       .Lmuk_loop
.Lmuk_done:
    ret
FN_END mako_mpt_unpack_key32

/* u64 mako_mpt_nibble_match(const u8 *a, const u8 *b, u64 len) -> common prefix len. */
FN_BEGIN mako_mpt_nibble_match
    mov     x3, #0
.Lmnm_loop:
    cmp     x3, x2
    b.hs    .Lmnm_done
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lmnm_done
    add     x3, x3, #1
    b       .Lmnm_loop
.Lmnm_done:
    mov     x0, x3
    ret
FN_END mako_mpt_nibble_match

/* i64 mako_mpt_hp_decode(hp, hp_len, out_nibs, out_cap, *out_is_leaf) -> n_nibs / ERR.
 * Ethereum Yellow Paper Appendix C Hex-Prefix decoding with strict canonical checks. */
FN_BEGIN mako_mpt_hp_decode
    cbz     x1, .Lmhp_invalid
    ldrb    w5, [x0]
    lsr     x6, x5, #4          /* flags */
    and     x7, x5, #0xf        /* low nibble */
    cmp     x6, #3
    b.hi    .Lmhp_invalid
    lsr     x8, x6, #1          /* is_leaf = flags >> 1 */
    and     x9, x6, #1          /* is_odd  = flags & 1 */
    cbnz    x9, .Lmhp_odd_ok
    cbnz    x7, .Lmhp_canon
.Lmhp_odd_ok:
    cmp     x9, x3
    b.hi    .Lmhp_bounds
    sub     x10, x3, x9
    lsr     x10, x10, #1        /* max remaining byte pairs */
    sub     x11, x1, #1         /* remaining input bytes */
    cmp     x11, x10
    b.hi    .Lmhp_bounds
    mov     x12, #0             /* write cursor in out_nibs */
    cbz     x9, .Lmhp_loop_init
    strb    w7, [x2]
    mov     x12, #1
.Lmhp_loop_init:
    mov     x13, #1             /* read cursor in hp (1..hp_len) */
.Lmhp_loop:
    cmp     x13, x1
    b.hs    .Lmhp_done
    ldrb    w5, [x0, x13]
    lsr     w6, w5, #4
    and     w7, w5, #0xf
    strb    w6, [x2, x12]
    add     x12, x12, #1
    strb    w7, [x2, x12]
    add     x12, x12, #1
    add     x13, x13, #1
    b       .Lmhp_loop
.Lmhp_done:
    str     x8, [x4]
    mov     x0, x12
    ret
.Lmhp_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lmhp_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    ret
.Lmhp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mpt_hp_decode

/* u64 mako_mpt_read_be_u64(const u8 *p, u64 nbytes) -> BE u64 (1 <= nbytes <= 8). */
FN_BEGIN mako_mpt_read_be_u64
    mov     x2, #0
    mov     x3, #0
.Lmbe_loop:
    cmp     x3, x1
    b.hs    .Lmbe_done
    ldrb    w4, [x0, x3]
    lsl     x2, x2, #8
    orr     x2, x2, x4
    add     x3, x3, #1
    b       .Lmbe_loop
.Lmbe_done:
    mov     x0, x2
    ret
FN_END mako_mpt_read_be_u64

/* i64 mako_mpt_rlp_item(buf, len, *out_is_list, *out_hdr_len, *out_pay_len) -> 0 / ERR.
 * Canonical Ethereum Yellow Paper Appendix B RLP header parser. */
FN_BEGIN mako_mpt_rlp_item
    cbz     x1, .Lrlp_syn
    ldrb    w5, [x0]
    cmp     x5, #0x80
    b.lo    .Lrlp_single
    cmp     x5, #0xb8
    b.lo    .Lrlp_short_str
    cmp     x5, #0xc0
    b.lo    .Lrlp_long_str
    cmp     x5, #0xf8
    b.lo    .Lrlp_short_list
    sub     x6, x5, #0xf7
    mov     x5, #1
    b       .Lrlp_long
.Lrlp_single:
    str     xzr, [x2]
    str     xzr, [x3]
    mov     x6, #1
    str     x6, [x4]
    mov     x0, #MAKO_OK
    ret
.Lrlp_short_str:
    sub     x6, x5, #0x80
    add     x7, x6, #1
    cmp     x7, x1
    b.hi    .Lrlp_bounds
    cmp     x6, #1
    b.ne    .Lrlp_ss_ok
    ldrb    w7, [x0, #1]
    cmp     x7, #0x80
    b.lo    .Lrlp_canon
.Lrlp_ss_ok:
    str     xzr, [x2]
    mov     x7, #1
    str     x7, [x3]
    str     x6, [x4]
    mov     x0, #MAKO_OK
    ret
.Lrlp_short_list:
    sub     x6, x5, #0xc0
    add     x7, x6, #1
    cmp     x7, x1
    b.hi    .Lrlp_bounds
    mov     x7, #1
    str     x7, [x2]
    str     x7, [x3]
    str     x6, [x4]
    mov     x0, #MAKO_OK
    ret
.Lrlp_long_str:
    sub     x6, x5, #0xb7
    mov     x5, #0
.Lrlp_long:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_mpt_rlp_long)
    ldp     x29, x30, [sp], #16
    ret
.Lrlp_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Lrlp_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    ret
.Lrlp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mpt_rlp_item

/* i64 mako_mpt_rlp_long(buf, len, out_is_list, out_hdr, out_pay, is_list, ll) -> 0 / ERR. */
FN_BEGIN mako_mpt_rlp_long
    add     x8, x6, #1
    cmp     x8, x1
    b.hi    .Lrlpl_bounds
    ldrb    w9, [x0, #1]
    cbz     w9, .Lrlpl_canon
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x1
    mov     x20, x2
    mov     x21, x3
    mov     x22, x4
    mov     x23, x5
    mov     x24, x8
    add     x0, x0, #1
    mov     x1, x6
    bl      SYM(mako_mpt_read_be_u64)
    cmp     x0, #56
    b.lo    .Lrlpl_lcanon
    sub     x25, x19, x24
    cmp     x0, x25
    b.hi    .Lrlpl_lbounds
    str     x23, [x20]
    str     x24, [x21]
    str     x0, [x22]
    mov     x0, #MAKO_OK
    b       .Lrlpl_lret
.Lrlpl_lcanon:
    mov     x0, #MAKO_ERR_RLP_CANON
    b       .Lrlpl_lret
.Lrlpl_lbounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrlpl_lret:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lrlpl_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    ret
.Lrlpl_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mpt_rlp_long

/* u64 mako_mpt_is_empty_root(const u8 hash[32]) -> 1 if EMPTY_ROOT_HASH else 0.
 * EMPTY_ROOT_HASH = 0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421. */
FN_BEGIN mako_mpt_is_empty_root
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    movz    x5, #0xe856
    movk    x5, #0x171f, lsl #16
    movk    x5, #0xcc1b, lsl #32
    movk    x5, #0xa655, lsl #48
    eor     x6, x1, x5
    movz    x5, #0x83ff
    movk    x5, #0xe645, lsl #16
    movk    x5, #0xc092, lsl #32
    movk    x5, #0x6ef8, lsl #48
    eor     x5, x2, x5
    orr     x6, x6, x5
    movz    x5, #0x485b
    movk    x5, #0x1be0, lsl #16
    movk    x5, #0x6c99, lsl #32
    movk    x5, #0xc0ad, lsl #48
    eor     x5, x3, x5
    orr     x6, x6, x5
    movz    x5, #0x6201
    movk    x5, #0xb52f, lsl #16
    movk    x5, #0x63e3, lsl #32
    movk    x5, #0x21b4, lsl #48
    eor     x5, x4, x5
    orr     x6, x6, x5
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_mpt_is_empty_root

/* u64 mako_mpt_is_keccak_empty(const u8 hash[32]) -> 1 if KECCAK_EMPTY else 0.
 * KECCAK_EMPTY = 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470. */
FN_BEGIN mako_mpt_is_keccak_empty
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    movz    x5, #0xd2c5
    movk    x5, #0x0146, lsl #16
    movk    x5, #0xf786, lsl #32
    movk    x5, #0x3c23, lsl #48
    eor     x6, x1, x5
    movz    x5, #0x7e92
    movk    x5, #0xb27d, lsl #16
    movk    x5, #0xc7dc, lsl #32
    movk    x5, #0xc003, lsl #48
    eor     x5, x2, x5
    orr     x6, x6, x5
    movz    x5, #0x00e5
    movk    x5, #0x53b6, lsl #16
    movk    x5, #0x82ca, lsl #32
    movk    x5, #0x3b27, lsl #48
    eor     x5, x3, x5
    orr     x6, x6, x5
    movz    x5, #0xfa7b
    movk    x5, #0x04d8, lsl #16
    movk    x5, #0x855d, lsl #32
    movk    x5, #0x70a4, lsl #48
    eor     x5, x4, x5
    orr     x6, x6, x5
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_mpt_is_keccak_empty
