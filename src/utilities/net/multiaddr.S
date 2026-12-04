/* Zero-alloc libp2p Multiaddr binary & text codec + Base58BTC peer IDs in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

/* 1. i64 mako_ma_uvarint_encode(u64 val, u8 *dst, u64 cap) -> written [1..10] or ERR_BOUNDS.
 * Canonical minimal unsigned LEB128 varint encoder. Pure leaf. */
FN_BEGIN mako_ma_uvarint_encode
    mov     x3, #0                      /* i = 0 */
.Lma_ue_loop:
    cmp     x3, x2
    b.hs    .Lma_ue_bds
    and     x4, x0, #0x7f
    lsr     x0, x0, #7
    cbz     x0, .Lma_ue_last
    orr     x4, x4, #0x80
    strb    w4, [x1, x3]
    add     x3, x3, #1
    b       .Lma_ue_loop
.Lma_ue_last:
    strb    w4, [x1, x3]
    add     x0, x3, #1
    ret
.Lma_ue_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ma_uvarint_encode

/* 2. i64 mako_ma_uvarint_decode(const u8 *src, u64 len, u64 *val_out, u64 *used_out)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_OVERFLOW.
 * Strict minimal LEB128 (max 10B, rejects non-canonical trailing 0x00 and 10th byte > 1). Leaf. */
FN_BEGIN mako_ma_uvarint_decode
    cbz     x1, .Lma_ud_inv
    mov     x4, #0                      /* i = 0 */
    mov     x5, #0                      /* acc = 0 */
    mov     x6, #0                      /* shift = 0 */
.Lma_ud_loop:
    cmp     x4, x1
    b.hs    .Lma_ud_inv
    cmp     x4, #10
    b.hs    .Lma_ud_ovf
    ldrb    w7, [x0, x4]
    cmp     x4, #9
    b.ne    .Lma_ud_norm
    cmp     w7, #1
    b.hi    .Lma_ud_ovf                 /* 10th byte must be 0 or 1 (bit 63 only) */
    cbz     w7, .Lma_ud_inv             /* non-minimal 10th byte 0x00 */
.Lma_ud_norm:
    and     x8, x7, #0x7f
    lsl     x8, x8, x6
    orr     x5, x5, x8
    tst     w7, #0x80
    b.eq    .Lma_ud_fin
    add     x4, x4, #1
    add     x6, x6, #7
    b       .Lma_ud_loop
.Lma_ud_fin:
    cbz     x4, .Lma_ud_ok
    cbz     w7, .Lma_ud_inv             /* non-canonical trailing zero byte */
.Lma_ud_ok:
    str     x5, [x2]
    add     x4, x4, #1
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Lma_ud_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lma_ud_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_uvarint_decode

/* 3. i64 mako_ma_b58_digit(u64 ch) -> 0..57 or -1. Pure leaf. */
FN_BEGIN mako_ma_b58_digit
    sub     x1, x0, #'1'
    cmp     x1, #9
    b.lo    .Lma_bd_ok
    sub     x1, x0, #'A'
    cmp     x1, #8
    b.lo    .Lma_bd_ah
    sub     x1, x0, #'J'
    cmp     x1, #5
    b.lo    .Lma_bd_jn
    sub     x1, x0, #'P'
    cmp     x1, #11
    b.lo    .Lma_bd_pz
    sub     x1, x0, #'a'
    cmp     x1, #11
    b.lo    .Lma_bd_ak
    sub     x1, x0, #'m'
    cmp     x1, #14
    b.lo    .Lma_bd_mz
    mov     x0, #-1
    ret
.Lma_bd_ah:
    add     x1, x1, #9
    b       .Lma_bd_ok
.Lma_bd_jn:
    add     x1, x1, #17
    b       .Lma_bd_ok
.Lma_bd_pz:
    add     x1, x1, #22
    b       .Lma_bd_ok
.Lma_bd_ak:
    add     x1, x1, #33
    b       .Lma_bd_ok
.Lma_bd_mz:
    add     x1, x1, #44
.Lma_bd_ok:
    mov     x0, x1
    ret
FN_END mako_ma_b58_digit

/* 4. u64 mako_ma_b58_char(u64 digit) -> ASCII Base58BTC char (precond: digit < 58). Leaf. */
FN_BEGIN mako_ma_b58_char
    cmp     x0, #9
    b.lo    .Lma_bc_19
    cmp     x0, #17
    b.lo    .Lma_bc_ah
    cmp     x0, #22
    b.lo    .Lma_bc_jn
    cmp     x0, #33
    b.lo    .Lma_bc_pz
    cmp     x0, #44
    b.lo    .Lma_bc_ak
    add     x0, x0, #('m' - 44)
    ret
.Lma_bc_19:
    add     x0, x0, #'1'
    ret
.Lma_bc_ah:
    add     x0, x0, #('A' - 9)
    ret
.Lma_bc_jn:
    add     x0, x0, #('J' - 17)
    ret
.Lma_bc_pz:
    add     x0, x0, #('P' - 22)
    ret
.Lma_bc_ak:
    add     x0, x0, #('a' - 33)
    ret
FN_END mako_ma_b58_char

/* 5. u64 mako_ma_count_byte(const u8 *src, u64 len, u64 byte_val) -> leading run length. Leaf. */
FN_BEGIN mako_ma_count_byte
    mov     x3, #0
.Lma_cb_loop:
    cmp     x3, x1
    b.hs    .Lma_cb_done
    ldrb    w4, [x0, x3]
    cmp     x4, x2
    b.ne    .Lma_cb_done
    add     x3, x3, #1
    b       .Lma_cb_loop
.Lma_cb_done:
    mov     x0, x3
    ret
FN_END mako_ma_count_byte

/* 6. void mako_ma_fill_byte(u8 *dst, u64 n, u64 byte_val). Pure leaf. */
FN_BEGIN mako_ma_fill_byte
    mov     x3, #0
.Lma_fb_loop:
    cmp     x3, x1
    b.hs    .Lma_fb_done
    strb    w2, [x0, x3]
    add     x3, x3, #1
    b       .Lma_fb_loop
.Lma_fb_done:
    ret
FN_END mako_ma_fill_byte

/* 7. u64 mako_ma_b58_mul58_add(u8 *buf, u64 cap, u64 digit) -> overflow carry.
 * Multiplies big-endian byte array buf[0..cap-1] by 58 and adds digit (< 58). Pure leaf. */
FN_BEGIN mako_ma_b58_mul58_add
    mov     x3, x1                      /* i = cap */
    mov     x4, x2                      /* carry = digit */
    mov     x5, #58
.Lma_bm_loop:
    cbz     x3, .Lma_bm_done
    sub     x3, x3, #1
    ldrb    w6, [x0, x3]
    madd    x6, x6, x5, x4              /* acc = buf[i] * 58 + carry */
    strb    w6, [x0, x3]
    lsr     x4, x6, #8
    b       .Lma_bm_loop
.Lma_bm_done:
    mov     x0, x4
    ret
FN_END mako_ma_b58_mul58_add

/* 8. i64 mako_ma_b58_decode(const u8 *src, u64 src_len, u8 *dst, u64 cap)
 *   -> decoded_len [1..cap], MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ma_b58_decode
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    /* [sp+80..143] = 64B big-endian accumulator */
    cbz     x1, .Lma_b58d_inv
    cmp     x1, #MA_MAX_B58_LEN
    b.hi    .Lma_b58d_inv
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* cap */
    mov     x2, #'1'
    bl      SYM(mako_ma_count_byte)
    mov     x23, x0                     /* lead_ones */
    add     x0, sp, #80
    mov     x1, #MA_MAX_PEER_LEN
    mov     x2, #0
    bl      SYM(mako_ma_fill_byte)
    mov     x24, x23                    /* i = lead_ones */
.Lma_b58d_loop:
    cmp     x24, x20
    b.hs    .Lma_b58d_pack
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_toml_peek)
    bl      SYM(mako_ma_b58_digit)
    cmp     x0, #0
    b.lt    .Lma_b58d_inv
    mov     x2, x0
    add     x0, sp, #80
    mov     x1, #MA_MAX_PEER_LEN
    bl      SYM(mako_ma_b58_mul58_add)
    cbnz    x0, .Lma_b58d_bds
    add     x24, x24, #1
    b       .Lma_b58d_loop
.Lma_b58d_pack:
    add     x0, sp, #80
    mov     x1, #MA_MAX_PEER_LEN
    mov     x2, #0
    bl      SYM(mako_ma_count_byte)
    mov     x25, x0                     /* skip_zeros in [0..64] */
    mov     x8, #MA_MAX_PEER_LEN
    sub     x24, x8, x25                /* sig_len = 64 - skip_zeros */
    add     x8, x23, x24                /* total = lead_ones + sig_len */
    cmp     x8, x22
    b.hi    .Lma_b58d_bds
    mov     x0, x21
    mov     x1, x23
    mov     x2, #0
    bl      SYM(mako_ma_fill_byte)
    add     x0, x21, x23
    add     x1, sp, #80
    add     x1, x1, x25
    mov     x2, x24
    bl      SYM(mako_http_copy_bytes)
    add     x0, x23, x24
    b       .Lma_b58d_ret
.Lma_b58d_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lma_b58d_ret
.Lma_b58d_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lma_b58d_ret:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_ma_b58_decode

/* 9. u64 mako_ma_divmod58(u64 val, u64 *rem_out) -> q = val / 58, *rem_out = val % 58. Leaf. */
FN_BEGIN mako_ma_divmod58
    mov     x2, #58
    udiv    x3, x0, x2
    msub    x4, x3, x2, x0
    str     x4, [x1]
    mov     x0, x3
    ret
FN_END mako_ma_divmod58

/* 10. u64 mako_ma_b58_div58_pass(u8 *buf, u64 len, u64 *rem_out) -> 1 if quotient nonzero else 0.
 * Divides big-endian buf[0..len-1] by 58 in place, storing remainder (< 58) in *rem_out. */
FN_BEGIN mako_ma_b58_div58_pass
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [sp+56] = rem */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* rem_out */
    mov     x22, #0                     /* i = 0 */
    mov     x23, #0                     /* nz = 0 */
    str     xzr, [sp, #56]              /* rem = 0 */
.Lma_dp_loop:
    cmp     x22, x20
    b.hs    .Lma_dp_done
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_toml_peek)
    ldr     x8, [sp, #56]
    orr     x0, x0, x8, lsl #8          /* num = (rem << 8) | buf[i] */
    add     x1, sp, #56
    bl      SYM(mako_ma_divmod58)
    strb    w0, [x19, x22]
    orr     x23, x23, x0
    add     x22, x22, #1
    b       .Lma_dp_loop
.Lma_dp_done:
    ldr     x2, [sp, #56]
    mov     x1, x21
    cmp     x23, #0
    cset    x0, ne
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1]
    ret
FN_END mako_ma_b58_div58_pass

/* 11. void mako_ma_b58_emit_rev(u8 *dst, u64 lead, const u8 *rev, u64 k).
 * Writes `lead` '1's followed by Base58BTC chars for rev[k-1..0]. Precond: rev bytes < 58. */
FN_BEGIN mako_ma_b58_emit_rev
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* lead */
    mov     x21, x2                     /* rev */
    mov     x22, x3                     /* k */
    mov     x2, #'1'
    bl      SYM(mako_ma_fill_byte)
    mov     x23, #0                     /* j = 0 */
.Lma_er_loop:
    cmp     x23, x22
    b.hs    .Lma_er_done
    sub     x1, x22, #1
    sub     x1, x1, x23                 /* idx = k - 1 - j */
    mov     x0, x21
    mov     x2, x22
    bl      SYM(mako_toml_peek)
    bl      SYM(mako_ma_b58_char)
    add     x8, x20, x23
    strb    w0, [x19, x8]
    add     x23, x23, #1
    b       .Lma_er_loop
.Lma_er_done:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ma_b58_emit_rev

/* 12. i64 mako_ma_b58_encode(const u8 *src, u64 src_len, u8 *dst, u64 cap)
 *   -> encoded_len [1..cap], MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ma_b58_encode
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..127]=64B work copy, [sp+128..223]=96B rev digits, [sp+224]=rem */
    cbz     x1, .Lma_b58e_inv
    cmp     x1, #MA_MAX_PEER_LEN
    b.hi    .Lma_b58e_inv
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* cap */
    mov     x2, #0
    bl      SYM(mako_ma_count_byte)
    mov     x23, x0                     /* lead_zeros */
    add     x0, sp, #64
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_http_copy_bytes)
    mov     x24, #0                     /* k = 0 */
    cmp     x23, x20
    b.eq    .Lma_b58e_emit
.Lma_b58e_loop:
    cmp     x24, #MA_MAX_B58_LEN
    b.hs    .Lma_b58e_bds
    add     x0, sp, #64
    mov     x1, x20
    add     x2, sp, #224
    bl      SYM(mako_ma_b58_div58_pass)
    ldr     x8, [sp, #224]
    add     x9, sp, #128
    strb    w8, [x9, x24]
    add     x24, x24, #1
    cbnz    x0, .Lma_b58e_loop
.Lma_b58e_emit:
    add     x8, x23, x24                /* total = lead + k */
    cmp     x8, x22
    b.hi    .Lma_b58e_bds
    mov     x0, x21
    mov     x1, x23
    add     x2, sp, #128
    mov     x3, x24
    bl      SYM(mako_ma_b58_emit_rev)
    add     x0, x23, x24
    b       .Lma_b58e_ret
.Lma_b58e_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lma_b58e_ret
.Lma_b58e_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lma_b58e_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_ma_b58_encode

/* 13. void mako_ma_zero(MakoMultiaddr *ma). Zeroes 384 bytes (48 u64s). Pure leaf. */
FN_BEGIN mako_ma_zero
    mov     x1, #0
.Lma_z_loop:
    cmp     x1, #MA_SIZE
    b.hs    .Lma_z_done
    str     xzr, [x0, x1]
    add     x1, x1, #8
    b       .Lma_z_loop
.Lma_z_done:
    ret
FN_END mako_ma_zero

/* 14. u64 mako_ma_valid_host(const u8 *src, u64 len) -> 1 iff valid DNS4/DNS6 hostname. Leaf. */
FN_BEGIN mako_ma_valid_host
    cbz     x1, .Lma_vh_no
    cmp     x1, #MA_MAX_HOST_LEN
    b.hi    .Lma_vh_no
    ldrb    w2, [x0]
    cmp     w2, #'.'
    b.eq    .Lma_vh_no
    cmp     w2, #'-'
    b.eq    .Lma_vh_no
    sub     x3, x1, #1
    ldrb    w2, [x0, x3]
    cmp     w2, #'.'
    b.eq    .Lma_vh_no
    cmp     w2, #'-'
    b.eq    .Lma_vh_no
    mov     x3, #0
.Lma_vh_loop:
    cmp     x3, x1
    b.hs    .Lma_vh_yes
    ldrb    w2, [x0, x3]
    sub     w4, w2, #'A'
    cmp     w4, #26
    b.lo    .Lma_vh_next
    sub     w4, w2, #'a'
    cmp     w4, #26
    b.lo    .Lma_vh_next
    sub     w4, w2, #'0'
    cmp     w4, #10
    b.lo    .Lma_vh_next
    cmp     w2, #'.'
    b.eq    .Lma_vh_next
    cmp     w2, #'-'
    b.ne    .Lma_vh_no
.Lma_vh_next:
    add     x3, x3, #1
    b       .Lma_vh_loop
.Lma_vh_yes:
    mov     x0, #1
    ret
.Lma_vh_no:
    mov     x0, #0
    ret
FN_END mako_ma_valid_host

/* 15. u64 mako_ma_read_be16(const u8 *src, u64 off) -> big-endian u16 zero-ext. Pure leaf. */
FN_BEGIN mako_ma_read_be16
    ldrb    w2, [x0, x1]
    add     x3, x1, #1
    ldrb    w4, [x0, x3]
    orr     x0, x4, x2, lsl #8
    ret
FN_END mako_ma_read_be16

/* 16. u64 mako_ma_read_be32(const u8 *src, u64 off) -> big-endian u32 zero-ext. Pure leaf. */
FN_BEGIN mako_ma_read_be32
    add     x2, x0, x1
    ldr     w0, [x2]
    rev     w0, w0
    ret
FN_END mako_ma_read_be32

/* 17a. i64 mako_ma_dec_bin_dns(u64 flag, const u8 *src, u64 len, u64 *off_io, MakoMultiaddr *ma)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Decodes length-prefixed DNS4/DNS6 hostname. */
FN_BEGIN mako_ma_dec_bin_dns
    ldr     x8, [x3]                    /* off (before stp!) */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=hlen, [sp+72]=used */
    mov     x24, x0                     /* flag */
    mov     x19, x1                     /* src */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* off_io */
    mov     x22, x4                     /* ma */
    mov     x23, x8                     /* off */
    add     x0, x19, x23
    sub     x1, x20, x23
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_ma_uvarint_decode)
    cbnz    x0, .Lma_dbd_inv
    ldr     x8, [sp, #64]
    ldr     x9, [sp, #72]
    add     x23, x23, x9
    sub     x10, x20, x23
    cmp     x8, #MA_MAX_HOST_LEN
    b.hi    .Lma_dbd_inv
    cmp     x8, x10
    b.hi    .Lma_dbd_inv
    add     x0, x19, x23
    mov     x1, x8
    bl      SYM(mako_ma_valid_host)
    cbz     x0, .Lma_dbd_inv
    ldr     x2, [sp, #64]
    add     x0, x22, #MA_HOST
    add     x1, x19, x23
    bl      SYM(mako_http_copy_bytes)
    ldr     x6, [sp, #64]
    add     x2, x23, x6
    mov     x1, x21
    mov     x3, x22
    mov     x4, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1]
    str     x6, [x3, #MA_HOST_LEN]
    ldr     x10, [x3, #MA_FLAGS]
    orr     x10, x10, x4
    str     x10, [x3, #MA_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lma_dbd_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_dec_bin_dns

/* 17. i64 mako_ma_dec_bin_net(u64 proto, const u8 *src, u64 len, u64 *off_io, MakoMultiaddr *ma)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Decodes IP4/IP6/DNS4/DNS6 binary payload. */
FN_BEGIN mako_ma_dec_bin_net
    ldr     x8, [x4, #MA_FLAGS]
    tst     x8, #(MA_FLAG_IP4 | MA_FLAG_IP6 | MA_FLAG_DNS4 | MA_FLAG_DNS6)
    b.ne    .Lma_dbn_fast_inv
    ldr     x9, [x3]                    /* off */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                     /* src */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* off_io */
    mov     x22, x4                     /* ma */
    mov     x23, x9                     /* off */
    cmp     x0, #MA_PROTO_IP4
    b.eq    .Lma_dbn_ip4
    cmp     x0, #MA_PROTO_IP6
    b.eq    .Lma_dbn_ip6
    mov     x8, #MA_FLAG_DNS4
    cmp     x0, #MA_PROTO_DNS4
    b.eq    .Lma_dbn_dns
    mov     x8, #MA_FLAG_DNS6
    cmp     x0, #MA_PROTO_DNS6
    b.ne    .Lma_dbn_inv
.Lma_dbn_dns:
    mov     x0, x8
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_ma_dec_bin_dns)
    b       .Lma_dbn_ret
.Lma_dbn_ip4:
    sub     x8, x20, x23
    cmp     x8, #4
    b.lo    .Lma_dbn_inv
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_ma_read_be32)
    mov     x6, x0
    add     x2, x23, #4
    mov     x5, #MA_IPV4
    mov     x24, #MA_FLAG_IP4
    b       .Lma_dbn_commit
.Lma_dbn_ip6:
    sub     x8, x20, x23
    cmp     x8, #16
    b.lo    .Lma_dbn_inv
    add     x0, x22, #MA_IP6
    add     x1, x19, x23
    mov     x2, #16
    bl      SYM(mako_http_copy_bytes)
    add     x2, x23, #16
    mov     x5, #0
    mov     x6, #0
    mov     x24, #MA_FLAG_IP6
.Lma_dbn_commit:
    mov     x1, x21
    mov     x3, x22
    mov     x4, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1]
    cbz     x5, .Lma_dbn_fl
    str     x6, [x3, x5]
.Lma_dbn_fl:
    ldr     x10, [x3, #MA_FLAGS]
    orr     x10, x10, x4
    str     x10, [x3, #MA_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lma_dbn_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lma_dbn_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lma_dbn_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_dec_bin_net

/* 17b. i64 mako_ma_dec_bin_p2p(const u8 *src, u64 len, u64 *off_io, MakoMultiaddr *ma)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Decodes /p2p length-prefixed multihash bytes. */
FN_BEGIN mako_ma_dec_bin_p2p
    ldr     x8, [x3, #MA_FLAGS]
    tst     x8, #MA_FLAG_P2P
    b.ne    .Lma_dbp_fast_inv
    ldr     x9, [x2]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [sp+56]=plen, [sp+64]=used */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x9
    add     x0, x19, x23
    sub     x1, x20, x23
    add     x2, sp, #56
    add     x3, sp, #64
    bl      SYM(mako_ma_uvarint_decode)
    cbnz    x0, .Lma_dbp_inv
    ldr     x8, [sp, #56]
    ldr     x9, [sp, #64]
    add     x23, x23, x9
    cbz     x8, .Lma_dbp_inv
    cmp     x8, #MA_MAX_PEER_LEN
    b.hi    .Lma_dbp_inv
    sub     x10, x20, x23
    cmp     x8, x10
    b.hi    .Lma_dbp_inv
    add     x0, x22, #MA_PEER
    add     x1, x19, x23
    mov     x2, x8
    bl      SYM(mako_http_copy_bytes)
    ldr     x4, [sp, #56]
    add     x2, x23, x4
    mov     x1, x21
    mov     x3, x22
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1]
    str     x4, [x3, #MA_PEER_LEN]
    ldr     x10, [x3, #MA_FLAGS]
    orr     x10, x10, #MA_FLAG_P2P
    str     x10, [x3, #MA_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lma_dbp_inv:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
.Lma_dbp_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_dec_bin_p2p

/* 17c. i64 mako_ma_dec_bin_tail(u64 proto, const u8 *src, u64 len, u64 *off_io, MakoMultiaddr *ma)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Decodes TCP/UDP/QUIC-v1/P2P binary payload. */
FN_BEGIN mako_ma_dec_bin_tail
    ldr     x8, [x4, #MA_FLAGS]
    ldr     x9, [x3]
    cmp     x0, #MA_PROTO_QUIC_V1
    b.eq    .Lma_dbt_quic
    cmp     x0, #MA_PROTO_P2P
    b.eq    .Lma_dbt_p2p
    cmp     x0, #MA_PROTO_TCP
    b.eq    .Lma_dbt_port
    cmp     x0, #MA_PROTO_UDP
    b.ne    .Lma_dbt_fast_inv
.Lma_dbt_port:
    tst     x8, #(MA_FLAG_TCP | MA_FLAG_UDP)
    b.ne    .Lma_dbt_fast_inv
    sub     x10, x2, x9
    cmp     x10, #2
    b.lo    .Lma_dbt_fast_inv
    cmp     x0, #MA_PROTO_TCP
    mov     x10, #MA_FLAG_TCP
    mov     x11, #MA_FLAG_UDP
    csel    x10, x10, x11, eq
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x3                     /* off_io */
    mov     x20, x4                     /* ma */
    mov     x21, x9                     /* off */
    mov     x22, x10                    /* flag */
    mov     x0, x1
    mov     x1, x9
    bl      SYM(mako_ma_read_be16)
    cbz     x0, .Lma_dbt_inv
    mov     x5, x0
    add     x2, x21, #2
    mov     x1, x19
    mov     x3, x20
    mov     x4, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1]
    str     x5, [x3, #MA_PORT]
    ldr     x10, [x3, #MA_FLAGS]
    orr     x10, x10, x4
    str     x10, [x3, #MA_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lma_dbt_p2p:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ma_dec_bin_p2p)
    ldp     x29, x30, [sp], #16
    ret
.Lma_dbt_quic:
    tst     x8, #MA_FLAG_QUIC_V1
    b.ne    .Lma_dbt_fast_inv
    orr     x8, x8, #MA_FLAG_QUIC_V1
    str     x8, [x4, #MA_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lma_dbt_inv:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
.Lma_dbt_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_dec_bin_tail

/* 18. i64 mako_ma_dec_bin_step(const u8 *src, u64 len, u64 *off_io, MakoMultiaddr *ma)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Decodes one Multiaddr binary component. Precond: *off < len. */
FN_BEGIN mako_ma_dec_bin_step
    ldr     x9, [x2]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=val, [sp+72]=used, [sp+80]=off_local */
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* off_io */
    mov     x22, x3                     /* ma */
    mov     x23, x9                     /* off */
    add     x0, x19, x23
    sub     x1, x20, x23
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_ma_uvarint_decode)
    cbnz    x0, .Lma_dbs_inv
    ldr     x24, [sp, #64]              /* proto */
    ldr     x8, [sp, #72]               /* used */
    add     x23, x23, x8
    str     x23, [sp, #80]
    mov     x0, x24
    mov     x1, x19
    mov     x2, x20
    add     x3, sp, #80
    mov     x4, x22
    cmp     x24, #MA_PROTO_IP4
    b.eq    .Lma_dbs_net
    cmp     x24, #MA_PROTO_IP6
    b.eq    .Lma_dbs_net
    cmp     x24, #MA_PROTO_DNS4
    b.eq    .Lma_dbs_net
    cmp     x24, #MA_PROTO_DNS6
    b.eq    .Lma_dbs_net
    bl      SYM(mako_ma_dec_bin_tail)
    b       .Lma_dbs_sub
.Lma_dbs_net:
    bl      SYM(mako_ma_dec_bin_net)
.Lma_dbs_sub:
    cbnz    x0, .Lma_dbs_inv
    ldr     x2, [sp, #80]
    mov     x1, x21
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lma_dbs_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_dec_bin_step

/* 19. i64 mako_ma_decode_bin(const u8 *src, u64 len, MakoMultiaddr *ma)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ma_decode_bin
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48] = off */
    cbz     x1, .Lma_db_inv
    cmp     x1, #MA_MAX_BIN_LEN
    b.hi    .Lma_db_bds
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* ma */
    mov     x0, x21
    bl      SYM(mako_ma_zero)
    str     xzr, [sp, #48]
    mov     x22, #0                     /* comps = 0 */
.Lma_db_loop:
    ldr     x8, [sp, #48]
    cmp     x8, x20
    b.hs    .Lma_db_ok
    cmp     x22, #MA_MAX_COMPONENTS
    b.hs    .Lma_db_bds
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    mov     x3, x21
    bl      SYM(mako_ma_dec_bin_step)
    cbnz    x0, .Lma_db_ret
    add     x22, x22, #1
    b       .Lma_db_loop
.Lma_db_ok:
    mov     x0, #MAKO_OK
    b       .Lma_db_ret
.Lma_db_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lma_db_ret
.Lma_db_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lma_db_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ma_decode_bin

/* 20. i64 mako_ma_put_uvarint(u8 *dst, u64 cap, u64 *pos_io, u64 val) -> MAKO_OK or ERR_BOUNDS. */
FN_BEGIN mako_ma_put_uvarint
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                     /* pos_io */
    ldr     x20, [x19]                  /* pos */
    cmp     x20, x1
    b.hi    .Lma_pu_bds
    add     x8, x0, x20                 /* dst + pos */
    sub     x2, x1, x20                 /* rem cap */
    mov     x0, x3                      /* val */
    mov     x1, x8
    bl      SYM(mako_ma_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lma_pu_bds
    add     x2, x20, x0
    mov     x1, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lma_pu_bds:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ma_put_uvarint

/* 21. i64 mako_ma_put_bytes(u8 *dst, u64 cap, u64 *pos_io, const u8 *src, u64 n)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Appends n bytes from src into dst[*pos_io..]. */
FN_BEGIN mako_ma_put_bytes
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x2                     /* pos_io */
    ldr     x20, [x19]                  /* pos */
    cmp     x20, x1
    b.hi    .Lma_pb_bds
    sub     x8, x1, x20
    cmp     x4, x8
    b.hi    .Lma_pb_bds
    add     x21, x20, x4                /* new_pos */
    add     x0, x0, x20
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_http_copy_bytes)
    mov     x1, x19
    mov     x2, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lma_pb_bds:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ma_put_bytes

/* 22. i64 mako_ma_enc_bin_host(const MakoMultiaddr *ma, u8 *dst, u64 cap, u64 *pos_io)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Encodes IP4/IP6/DNS4/DNS6 binary part. */
FN_BEGIN mako_ma_enc_bin_host
    ldr     x8, [x0, #MA_FLAGS]
    ldr     w9, [x0, #MA_IPV4]
    ldr     x10, [x0, #MA_HOST_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64] = 4B BE scratch */
    mov     x19, x0                     /* ma */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    mov     x22, x3                     /* pos_io */
    mov     x23, x9                     /* ipv4 */
    mov     x24, x10                    /* host_len */
    tst     x8, #MA_FLAG_IP4
    b.ne    .Lma_ebh_ip4
    tst     x8, #MA_FLAG_IP6
    b.ne    .Lma_ebh_ip6
    tst     x8, #(MA_FLAG_DNS4 | MA_FLAG_DNS6)
    b.ne    .Lma_ebh_dns
    b       .Lma_ebh_ok
.Lma_ebh_ip4:
    rev     w23, w23
    str     w23, [sp, #64]
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, #MA_PROTO_IP4
    bl      SYM(mako_ma_put_uvarint)
    cbnz    x0, .Lma_ebh_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #64
    mov     x4, #4
    bl      SYM(mako_ma_put_bytes)
    b       .Lma_ebh_ret
.Lma_ebh_ip6:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, #MA_PROTO_IP6
    bl      SYM(mako_ma_put_uvarint)
    cbnz    x0, .Lma_ebh_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, x19, #MA_IP6
    mov     x4, #16
    bl      SYM(mako_ma_put_bytes)
    b       .Lma_ebh_ret
.Lma_ebh_dns:
    cbz     x24, .Lma_ebh_inv
    cmp     x24, #MA_MAX_HOST_LEN
    b.hi    .Lma_ebh_inv
    mov     x3, #MA_PROTO_DNS4
    tst     x8, #MA_FLAG_DNS4
    mov     x11, #MA_PROTO_DNS6
    csel    x3, x3, x11, ne
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ma_put_uvarint)
    cbnz    x0, .Lma_ebh_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x24
    bl      SYM(mako_ma_put_uvarint)
    cbnz    x0, .Lma_ebh_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, x19, #MA_HOST
    mov     x4, x24
    bl      SYM(mako_ma_put_bytes)
    b       .Lma_ebh_ret
.Lma_ebh_ok:
    mov     x0, #MAKO_OK
    b       .Lma_ebh_ret
.Lma_ebh_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lma_ebh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ma_enc_bin_host

/* 23. i64 mako_ma_enc_bin_tail(const MakoMultiaddr *ma, u8 *dst, u64 cap, u64 *pos_io)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Encodes TCP/UDP, QUIC_V1, P2P. */
FN_BEGIN mako_ma_enc_bin_tail
    ldr     x8, [x0, #MA_FLAGS]
    ldr     x9, [x0, #MA_PORT]
    ldr     x10, [x0, #MA_PEER_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    /* [sp+72] = 2B BE port scratch */
    mov     x19, x0                     /* ma */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    mov     x22, x3                     /* pos_io */
    mov     x23, x8                     /* flags */
    mov     x24, x9                     /* port */
    mov     x25, x10                    /* peer_len */
    tst     x23, #(MA_FLAG_TCP | MA_FLAG_UDP)
    b.eq    .Lma_ebt_quic
    cbz     x24, .Lma_ebt_inv
    movz    x10, #65535
    cmp     x24, x10
    b.hi    .Lma_ebt_inv
    mov     x3, #MA_PROTO_TCP
    tst     x23, #MA_FLAG_TCP
    mov     x10, #MA_PROTO_UDP
    csel    x3, x3, x10, ne
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ma_put_uvarint)
    cbnz    x0, .Lma_ebt_ret
    lsr     x10, x24, #8
    strb    w10, [sp, #72]
    strb    w24, [sp, #73]
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #72
    mov     x4, #2
    bl      SYM(mako_ma_put_bytes)
    cbnz    x0, .Lma_ebt_ret
.Lma_ebt_quic:
    tst     x23, #MA_FLAG_QUIC_V1
    b.eq    .Lma_ebt_p2p
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, #MA_PROTO_QUIC_V1
    bl      SYM(mako_ma_put_uvarint)
    cbnz    x0, .Lma_ebt_ret
.Lma_ebt_p2p:
    tst     x23, #MA_FLAG_P2P
    b.eq    .Lma_ebt_ok
    cbz     x25, .Lma_ebt_inv
    cmp     x25, #MA_MAX_PEER_LEN
    b.hi    .Lma_ebt_inv
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, #MA_PROTO_P2P
    bl      SYM(mako_ma_put_uvarint)
    cbnz    x0, .Lma_ebt_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x25
    bl      SYM(mako_ma_put_uvarint)
    cbnz    x0, .Lma_ebt_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, x19, #MA_PEER
    mov     x4, x25
    bl      SYM(mako_ma_put_bytes)
    b       .Lma_ebt_ret
.Lma_ebt_ok:
    mov     x0, #MAKO_OK
    b       .Lma_ebt_ret
.Lma_ebt_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lma_ebt_ret:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ma_enc_bin_tail

/* 24. i64 mako_ma_encode_bin(const MakoMultiaddr *ma, u8 *dst, u64 cap)
 *   -> written_len, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ma_encode_bin
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48] = pos */
    ldr     x8, [x0, #MA_FLAGS]
    cbz     x8, .Lma_eb_inv
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    str     xzr, [sp, #48]
    add     x3, sp, #48
    bl      SYM(mako_ma_enc_bin_host)
    cbnz    x0, .Lma_eb_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #48
    bl      SYM(mako_ma_enc_bin_tail)
    cbnz    x0, .Lma_eb_ret
    ldr     x0, [sp, #48]
    b       .Lma_eb_ret
.Lma_eb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lma_eb_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ma_encode_bin

/* 25. i64 mako_ma_next_tok(const u8 *src, u64 len, u64 *off_io, u64 *toff_out, u64 *tlen_out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Expects '/' at *off_io and non-empty token up to next '/'. */
FN_BEGIN mako_ma_next_tok
    ldr     x5, [x2]
    cmp     x5, x1
    b.hs    .Lma_nt_inv
    ldrb    w6, [x0, x5]
    cmp     w6, #'/'
    b.ne    .Lma_nt_inv
    add     x5, x5, #1                  /* tok_start */
    mov     x7, x5                      /* p */
.Lma_nt_loop:
    cmp     x7, x1
    b.hs    .Lma_nt_done
    ldrb    w6, [x0, x7]
    cmp     w6, #'/'
    b.eq    .Lma_nt_done
    add     x7, x7, #1
    b       .Lma_nt_loop
.Lma_nt_done:
    sub     x8, x7, x5
    cbz     x8, .Lma_nt_inv
    str     x7, [x2]
    str     x5, [x3]
    str     x8, [x4]
    mov     x0, #MAKO_OK
    ret
.Lma_nt_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_next_tok

/* 26. u64 mako_ma_parse_proto(const u8 *s, u64 len) -> MA_PROTO_* or 0. Pure leaf. */
FN_BEGIN mako_ma_parse_proto
    cmp     x1, #3
    b.eq    .Lma_pp_3
    cmp     x1, #4
    b.eq    .Lma_pp_4
    cmp     x1, #7
    b.ne    .Lma_pp_0
    ldr     w2, [x0]
    movz    w3, #0x7571                 /* "qu" */
    movk    w3, #0x6369, lsl #16        /* "ic" */
    cmp     w2, w3
    b.ne    .Lma_pp_0
    ldrh    w2, [x0, #4]
    movz    w3, #0x762d                 /* "-v" */
    cmp     w2, w3
    b.ne    .Lma_pp_0
    ldrb    w2, [x0, #6]
    cmp     w2, #'1'
    b.ne    .Lma_pp_0
    mov     x0, #MA_PROTO_QUIC_V1
    ret
.Lma_pp_3:
    ldrh    w2, [x0]
    ldrb    w3, [x0, #2]
    orr     w2, w2, w3, lsl #16
    movz    w3, #0x7069                 /* "ip" */
    movk    w3, #0x0034, lsl #16        /* "4" */
    cmp     w2, w3
    b.eq    .Lma_pp_ip4
    movk    w3, #0x0036, lsl #16        /* "ip6" */
    cmp     w2, w3
    b.eq    .Lma_pp_ip6
    movz    w3, #0x6374                 /* "tc" */
    movk    w3, #0x0070, lsl #16        /* "p" */
    cmp     w2, w3
    b.eq    .Lma_pp_tcp
    movz    w3, #0x6475                 /* "ud" */
    movk    w3, #0x0070, lsl #16        /* "p" */
    cmp     w2, w3
    b.eq    .Lma_pp_udp
    movz    w3, #0x3270                 /* "p2" */
    movk    w3, #0x0070, lsl #16        /* "p" */
    cmp     w2, w3
    b.ne    .Lma_pp_0
    mov     x0, #MA_PROTO_P2P
    ret
.Lma_pp_4:
    ldr     w2, [x0]
    movz    w3, #0x6e64                 /* "dn" */
    movk    w3, #0x3473, lsl #16        /* "s4" */
    cmp     w2, w3
    b.eq    .Lma_pp_dns4
    movk    w3, #0x3673, lsl #16        /* "s6" */
    cmp     w2, w3
    b.ne    .Lma_pp_0
    mov     x0, #MA_PROTO_DNS6
    ret
.Lma_pp_ip4:
    mov     x0, #MA_PROTO_IP4
    ret
.Lma_pp_ip6:
    mov     x0, #MA_PROTO_IP6
    ret
.Lma_pp_tcp:
    mov     x0, #MA_PROTO_TCP
    ret
.Lma_pp_udp:
    mov     x0, #MA_PROTO_UDP
    ret
.Lma_pp_dns4:
    mov     x0, #MA_PROTO_DNS4
    ret
.Lma_pp_0:
    mov     x0, #0
    ret
FN_END mako_ma_parse_proto

/* 27. i64 mako_ma_parse_txt_net(u64 proto, const u8 *val, u64 vlen, MakoMultiaddr *ma)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses IP4/IP6/DNS4/DNS6 text value into ma. */
FN_BEGIN mako_ma_parse_txt_net
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48] = ipv4 scratch */
    mov     x19, x1                     /* val */
    mov     x20, x2                     /* vlen */
    mov     x21, x3                     /* ma */
    ldr     x8, [x21, #MA_FLAGS]
    tst     x8, #(MA_FLAG_IP4 | MA_FLAG_IP6 | MA_FLAG_DNS4 | MA_FLAG_DNS6)
    b.ne    .Lma_ptn_inv
    cmp     x0, #MA_PROTO_IP4
    b.eq    .Lma_ptn_ip4
    cmp     x0, #MA_PROTO_IP6
    b.eq    .Lma_ptn_ip6
    mov     x22, #MA_FLAG_DNS4
    cmp     x0, #MA_PROTO_DNS4
    b.eq    .Lma_ptn_dns
    mov     x22, #MA_FLAG_DNS6
    cmp     x0, #MA_PROTO_DNS6
    b.ne    .Lma_ptn_inv
.Lma_ptn_dns:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ma_valid_host)
    cbz     x0, .Lma_ptn_inv
    add     x0, x21, #MA_HOST
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_http_copy_bytes)
    mov     x3, #MA_HOST_LEN
    mov     x4, x20
    b       .Lma_ptn_commit
.Lma_ptn_ip4:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_proxy_parse_ipv4)
    cbnz    x0, .Lma_ptn_inv
    ldr     x4, [sp, #48]
    mov     x3, #MA_IPV4
    mov     x22, #MA_FLAG_IP4
    b       .Lma_ptn_commit
.Lma_ptn_ip6:
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #MA_IP6
    bl      SYM(mako_ipv6_parse)
    cbnz    x0, .Lma_ptn_inv
    mov     x3, #0
    mov     x4, #0
    mov     x22, #MA_FLAG_IP6
.Lma_ptn_commit:
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    cbz     x3, .Lma_ptn_fl
    str     x4, [x1, x3]
.Lma_ptn_fl:
    ldr     x9, [x1, #MA_FLAGS]
    orr     x9, x9, x2
    str     x9, [x1, #MA_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lma_ptn_inv:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_parse_txt_net

/* 27b. i64 mako_ma_parse_txt_tail(u64 proto, const u8 *val, u64 vlen, MakoMultiaddr *ma)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses TCP/UDP port or P2P Base58BTC peer ID. */
FN_BEGIN mako_ma_parse_txt_tail
    ldr     x8, [x3, #MA_FLAGS]
    cmp     x0, #MA_PROTO_P2P
    b.eq    .Lma_ptt_p2p
    tst     x8, #(MA_FLAG_TCP | MA_FLAG_UDP)
    b.ne    .Lma_ptt_fast_inv
    cmp     x0, #MA_PROTO_TCP
    mov     x9, #MA_FLAG_TCP
    mov     x10, #MA_FLAG_UDP
    csel    x9, x9, x10, eq
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32] = port scratch */
    mov     x19, x3                     /* ma */
    mov     x20, x9                     /* flag */
    mov     x0, x1
    mov     x1, x2
    add     x2, sp, #32
    bl      SYM(mako_env_parse_port)
    cbnz    x0, .Lma_ptt_inv
    ldr     x4, [sp, #32]
    mov     x3, #MA_PORT
    b       .Lma_ptt_commit
.Lma_ptt_p2p:
    tst     x8, #MA_FLAG_P2P
    b.ne    .Lma_ptt_fast_inv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x3
    mov     x20, #MA_FLAG_P2P
    mov     x0, x1
    mov     x1, x2
    add     x2, x19, #MA_PEER
    mov     x3, #MA_MAX_PEER_LEN
    bl      SYM(mako_ma_b58_decode)
    cmp     x0, #1
    b.lt    .Lma_ptt_inv
    mov     x4, x0
    mov     x3, #MA_PEER_LEN
.Lma_ptt_commit:
    mov     x1, x19
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x4, [x1, x3]
    ldr     x9, [x1, #MA_FLAGS]
    orr     x9, x9, x2
    str     x9, [x1, #MA_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lma_ptt_inv:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Lma_ptt_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_parse_txt_tail

/* 28. i64 mako_ma_parse_txt_step(const u8 *src, u64 len, u64 *off_io, MakoMultiaddr *ma)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses one /proto[/value] component. Precond: *off < len. */
FN_BEGIN mako_ma_parse_txt_step
    ldr     x8, [x2]
    ldr     x9, [x3, #MA_FLAGS]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=toff, [sp+72]=tlen, [sp+80]=off_local */
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* off_io */
    mov     x22, x3                     /* ma */
    mov     x24, x9                     /* entry flags */
    str     x8, [sp, #80]
    add     x2, sp, #80
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_ma_next_tok)
    cbnz    x0, .Lma_pts_inv
    ldr     x8, [sp, #64]
    add     x0, x19, x8
    ldr     x1, [sp, #72]
    bl      SYM(mako_ma_parse_proto)
    cbz     x0, .Lma_pts_inv
    mov     x23, x0                     /* proto */
    cmp     x23, #MA_PROTO_QUIC_V1
    b.eq    .Lma_pts_quic
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_ma_next_tok)
    cbnz    x0, .Lma_pts_inv
    ldr     x8, [sp, #64]
    mov     x0, x23
    add     x1, x19, x8                 /* val_ptr */
    ldr     x2, [sp, #72]               /* val_len */
    mov     x3, x22
    cmp     x23, #MA_PROTO_TCP
    b.eq    .Lma_pts_tail
    cmp     x23, #MA_PROTO_UDP
    b.eq    .Lma_pts_tail
    cmp     x23, #MA_PROTO_P2P
    b.eq    .Lma_pts_tail
    bl      SYM(mako_ma_parse_txt_net)
    b       .Lma_pts_sub
.Lma_pts_tail:
    bl      SYM(mako_ma_parse_txt_tail)
.Lma_pts_sub:
    cbnz    x0, .Lma_pts_inv
    ldr     x2, [sp, #80]
    mov     x1, x21
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lma_pts_quic:
    tst     x24, #MA_FLAG_QUIC_V1
    b.ne    .Lma_pts_inv
    ldr     x2, [sp, #80]
    mov     x1, x21
    mov     x3, x22
    orr     x4, x24, #MA_FLAG_QUIC_V1
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x2, [x1]
    str     x4, [x3, #MA_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lma_pts_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_parse_txt_step

/* 29. i64 mako_ma_parse_text(const u8 *src, u64 len, MakoMultiaddr *ma)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ma_parse_text
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48] = off */
    cbz     x1, .Lma_pt_inv
    cmp     x1, #MA_MAX_TEXT_LEN
    b.hi    .Lma_pt_bds
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x0, x21
    bl      SYM(mako_ma_zero)
    str     xzr, [sp, #48]
    mov     x22, #0
.Lma_pt_loop:
    ldr     x8, [sp, #48]
    cmp     x8, x20
    b.hs    .Lma_pt_ok
    cmp     x22, #MA_MAX_COMPONENTS
    b.hs    .Lma_pt_bds
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    mov     x3, x21
    bl      SYM(mako_ma_parse_txt_step)
    cbnz    x0, .Lma_pt_ret
    add     x22, x22, #1
    b       .Lma_pt_loop
.Lma_pt_ok:
    mov     x0, #MAKO_OK
    b       .Lma_pt_ret
.Lma_pt_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lma_pt_ret
.Lma_pt_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lma_pt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ma_parse_text

/* 30. i64 mako_ma_fmt_ipv4(u64 ip_host, u8 *dst, u64 cap) -> len [7..15] or ERR_BOUNDS.
 * Formats host-order u32 IPv4 as dotted decimal. */
FN_BEGIN mako_ma_fmt_ipv4
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..79] = 32B scratch */
    mov     x19, x0                     /* ip_host */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    mov     x22, #0                     /* pos */
    ubfx    x0, x19, #24, #8
    add     x1, sp, #48
    bl      SYM(mako_u64_to_dec)
    add     x22, x22, x0
    mov     w8, #'.'
    add     x9, sp, #48
    strb    w8, [x9, x22]
    add     x22, x22, #1
    ubfx    x0, x19, #16, #8
    add     x1, sp, #48
    add     x1, x1, x22
    bl      SYM(mako_u64_to_dec)
    add     x22, x22, x0
    mov     w8, #'.'
    add     x9, sp, #48
    strb    w8, [x9, x22]
    add     x22, x22, #1
    ubfx    x0, x19, #8, #8
    add     x1, sp, #48
    add     x1, x1, x22
    bl      SYM(mako_u64_to_dec)
    add     x22, x22, x0
    mov     w8, #'.'
    add     x9, sp, #48
    strb    w8, [x9, x22]
    add     x22, x22, #1
    and     x0, x19, #0xff
    add     x1, sp, #48
    add     x1, x1, x22
    bl      SYM(mako_u64_to_dec)
    add     x22, x22, x0
    cmp     x22, x21
    b.hi    .Lma_fi4_bds
    mov     x0, x20
    add     x1, sp, #48
    mov     x2, x22
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x22
    b       .Lma_fi4_ret
.Lma_fi4_bds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lma_fi4_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ma_fmt_ipv4

/* 31. i64 mako_ma_fmt_txt_host(const MakoMultiaddr *ma, u8 *dst, u64 cap, u64 *pos_io)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Formats /ip4, /ip6, /dns4, or /dns6. */
FN_BEGIN mako_ma_fmt_txt_host
    ldr     x8, [x0, #MA_FLAGS]
    ldr     x9, [x0, #MA_IPV4]
    ldr     x10, [x0, #MA_HOST_LEN]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..111] = 48B formatted addr scratch */
    mov     x19, x0                     /* ma */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    mov     x22, x3                     /* pos_io */
    mov     x23, x9                     /* ipv4 */
    mov     x24, x10                    /* host_len */
    tst     x8, #MA_FLAG_IP4
    b.ne    .Lma_fth_ip4
    tst     x8, #MA_FLAG_IP6
    b.ne    .Lma_fth_ip6
    tst     x8, #(MA_FLAG_DNS4 | MA_FLAG_DNS6)
    b.ne    .Lma_fth_dns
    mov     x0, #MAKO_OK
    b       .Lma_fth_ret
.Lma_fth_ip4:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    ADR_PAGE(x3, L_ma_p_ip4)
    ADD_PAGEOFF(x3, L_ma_p_ip4)
    mov     x4, #5
    bl      SYM(mako_ma_put_bytes)
    cbnz    x0, .Lma_fth_ret
    mov     x0, x23
    add     x1, sp, #64
    mov     x2, #16
    bl      SYM(mako_ma_fmt_ipv4)
    b       .Lma_fth_put_scr
.Lma_fth_ip6:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    ADR_PAGE(x3, L_ma_p_ip6)
    ADD_PAGEOFF(x3, L_ma_p_ip6)
    mov     x4, #5
    bl      SYM(mako_ma_put_bytes)
    cbnz    x0, .Lma_fth_ret
    add     x0, x19, #MA_IP6
    add     x1, sp, #64
    mov     x2, #40
    bl      SYM(mako_ipv6_format)
.Lma_fth_put_scr:
    cmp     x0, #0
    b.lt    .Lma_fth_ret
    mov     x4, x0
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #64
    bl      SYM(mako_ma_put_bytes)
    b       .Lma_fth_ret
.Lma_fth_dns:
    cbz     x24, .Lma_fth_inv
    cmp     x24, #MA_MAX_HOST_LEN
    b.hi    .Lma_fth_inv
    ADR_PAGE(x3, L_ma_p_dns4)
    ADD_PAGEOFF(x3, L_ma_p_dns4)
    ADR_PAGE(x10, L_ma_p_dns6)
    ADD_PAGEOFF(x10, L_ma_p_dns6)
    tst     x8, #MA_FLAG_DNS4
    csel    x3, x3, x10, ne
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x4, #6
    bl      SYM(mako_ma_put_bytes)
    cbnz    x0, .Lma_fth_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, x19, #MA_HOST
    mov     x4, x24
    bl      SYM(mako_ma_put_bytes)
    b       .Lma_fth_ret
.Lma_fth_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lma_fth_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_ma_fmt_txt_host

/* 32. i64 mako_ma_fmt_txt_tail(const MakoMultiaddr *ma, u8 *dst, u64 cap, u64 *pos_io)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Formats /tcp|/udp, /quic-v1, /p2p. */
FN_BEGIN mako_ma_fmt_txt_tail
    ldr     x8, [x0, #MA_FLAGS]
    ldr     x9, [x0, #MA_PORT]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..95] = 32B port decimal scratch */
    mov     x19, x0                     /* ma */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    mov     x22, x3                     /* pos_io */
    mov     x23, x8                     /* flags */
    mov     x24, x9                     /* port */
    tst     x23, #(MA_FLAG_TCP | MA_FLAG_UDP)
    b.eq    .Lma_ftt_quic
    cbz     x24, .Lma_ftt_inv
    lsr     x10, x24, #16
    cbnz    x10, .Lma_ftt_inv
    ADR_PAGE(x3, L_ma_p_tcp)
    ADD_PAGEOFF(x3, L_ma_p_tcp)
    ADR_PAGE(x10, L_ma_p_udp)
    ADD_PAGEOFF(x10, L_ma_p_udp)
    tst     x23, #MA_FLAG_TCP
    csel    x3, x3, x10, ne
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x4, #5
    bl      SYM(mako_ma_put_bytes)
    cbnz    x0, .Lma_ftt_ret
    mov     x0, x24
    add     x1, sp, #64
    bl      SYM(mako_u64_to_dec)
    mov     x4, x0
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #64
    bl      SYM(mako_ma_put_bytes)
    cbnz    x0, .Lma_ftt_ret
.Lma_ftt_quic:
    tst     x23, #MA_FLAG_QUIC_V1
    b.eq    .Lma_ftt_p2p
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    ADR_PAGE(x3, L_ma_p_quic)
    ADD_PAGEOFF(x3, L_ma_p_quic)
    mov     x4, #8
    bl      SYM(mako_ma_put_bytes)
    cbnz    x0, .Lma_ftt_ret
.Lma_ftt_p2p:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_ma_fmt_txt_p2p)
.Lma_ftt_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lma_ftt_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lma_ftt_ret
FN_END mako_ma_fmt_txt_tail

/* 32b. i64 mako_ma_fmt_txt_p2p(const MakoMultiaddr *ma, u8 *dst, u64 cap, u64 *pos_io)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Formats optional /p2p/<b58>. */
FN_BEGIN mako_ma_fmt_txt_p2p
    ldr     x8, [x0, #MA_FLAGS]
    tst     x8, #MA_FLAG_P2P
    b.eq    .Lma_ftp_ok
    ldr     x9, [x0, #MA_PEER_LEN]
    sub     x10, x9, #1
    cmp     x10, #(MA_MAX_PEER_LEN - 1)
    b.hi    .Lma_ftp_inv
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [sp+64..159] = 96B b58 scratch */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x9
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    ADR_PAGE(x3, L_ma_p_p2p)
    ADD_PAGEOFF(x3, L_ma_p_p2p)
    mov     x4, #5
    bl      SYM(mako_ma_put_bytes)
    cbnz    x0, .Lma_ftp_ret
    add     x0, x19, #MA_PEER
    mov     x1, x23
    add     x2, sp, #64
    mov     x3, #MA_MAX_B58_LEN
    bl      SYM(mako_ma_b58_encode)
    cmp     x0, #0
    b.lt    .Lma_ftp_ret
    mov     x4, x0
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #64
    bl      SYM(mako_ma_put_bytes)
.Lma_ftp_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
.Lma_ftp_ok:
    mov     x0, #MAKO_OK
    ret
.Lma_ftp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ma_fmt_txt_p2p

/* 33. i64 mako_ma_format_text(const MakoMultiaddr *ma, u8 *dst, u64 cap)
 *   -> written_len, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ma_format_text
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48] = pos */
    ldr     x8, [x0, #MA_FLAGS]
    cbz     x8, .Lma_ft_inv
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    str     xzr, [sp, #48]
    add     x3, sp, #48
    bl      SYM(mako_ma_fmt_txt_host)
    cbnz    x0, .Lma_ft_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #48
    bl      SYM(mako_ma_fmt_txt_tail)
    cbnz    x0, .Lma_ft_ret
    ldr     x0, [sp, #48]
    b       .Lma_ft_ret
.Lma_ft_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lma_ft_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ma_format_text

SECTION_RODATA
L_ma_p_ip4:     .ascii "/ip4/"
L_ma_p_ip6:     .ascii "/ip6/"
L_ma_p_dns4:    .ascii "/dns4/"
L_ma_p_dns6:    .ascii "/dns6/"
L_ma_p_tcp:     .ascii "/tcp/"
L_ma_p_udp:     .ascii "/udp/"
L_ma_p_quic:    .ascii "/quic-v1"
L_ma_p_p2p:     .ascii "/p2p/"
