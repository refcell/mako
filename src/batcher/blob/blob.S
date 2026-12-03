/* OP Stack / Base EIP-4844 Blob Encoder & Decoder in pure AArch64 assembly.
 *
 * Wire format (matches base/base crates/common/blobs byte-for-byte):
 *   - 4096 field elements x 32 bytes = 131,072 bytes (BYTES_PER_BLOB)
 *   - 1024 rounds x 127 logical bytes = 130,048 logical bytes
 *   - Virtual stream: [version=0x00 | len_be24[3] | data[0..len) | zeros...]
 *   - Max payload: BLOB_MAX_DATA_SIZE = 130,044 bytes
 *   - Every field element top byte satisfies fe[0] < 64 (< 2^254 < BLS12-381 scalar r)
 *
 * Exports:
 *   u64 mako_batcher_blob_pack_high_bytes(u64 x, u64 y, u64 z) -> (e3<<24)|(e2<<16)|(e1<<8)|e0
 *   i64 mako_batcher_blob_unpack_high_bytes(e0, e1, e2, e3) -> (z<<16)|(y<<8)|x | -1
 *   u64 mako_batcher_blob_fe_lt_modulus(const u8 fe[32]) -> 1 if u256_be(fe) < BLS12_381_R else 0
 *   u64 mako_batcher_blob_stream_byte(const u8 *src, u64 src_len, u64 vpos) -> byte
 *   void mako_batcher_blob_encode_round_raw(const u8 in127[127], u8 out128[128])
 *   i64 mako_batcher_blob_decode_round_raw(const u8 in128[128], u8 out127[127]) -> 0 | -1
 *   void mako_batcher_blob_fill_round_in(const u8 *src, u64 src_len, u64 ipos, u8 out127[127])
 *   i64 mako_batcher_blob_drain_round_out(in127, ipos, dst, len) -> 0 | -1
 *   i64 mako_batcher_blob_encode(const u8 *src, u64 src_len, u8 blob_out[131072]) -> 131072 | -1
 *   i64 mako_batcher_blob_decode(const u8 blob_in[131072], u8 *dst, u64 dst_cap) -> len | err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

#define MAKO_BLOB_BYTES         131072
#define MAKO_BLOB_ROUNDS        1024
#define MAKO_BLOB_MAX_DATA      130044

/* u64 mako_batcher_blob_pack_high_bytes(u64 x, u64 y, u64 z) -> (e3<<24)|(e2<<16)|(e1<<8)|e0.
 * Packs 3 payload bytes into 4 six-bit field-element high bytes (each in [0, 63]). */
FN_BEGIN mako_batcher_blob_pack_high_bytes
    and     w0, w0, #0xff
    and     w1, w1, #0xff
    and     w2, w2, #0xff
    and     w3, w0, #0x3f               /* e0 = x & 0x3f */
    lsr     w4, w0, #6
    and     w5, w1, #0x0f
    orr     w4, w5, w4, lsl #4          /* e1 = ((x>>6)<<4) | (y&0x0f) */
    and     w5, w2, #0x3f               /* e2 = z & 0x3f */
    lsr     w6, w1, #4
    lsr     w7, w2, #6
    orr     w6, w6, w7, lsl #4          /* e3 = (y>>4) | ((z>>6)<<4) */
    orr     w0, w3, w4, lsl #8
    orr     w0, w0, w5, lsl #16
    orr     w0, w0, w6, lsl #24
    ret
FN_END mako_batcher_blob_pack_high_bytes

/* i64 mako_batcher_blob_unpack_high_bytes(u64 e0, u64 e1, u64 e2, u64 e3) -> (z<<16)|(y<<8)|x | -1.
 * Rejects any high byte with top 2 bits set (>= 64), guaranteeing field elements < r. */
FN_BEGIN mako_batcher_blob_unpack_high_bytes
    orr     x4, x0, x1
    orr     x4, x4, x2
    orr     x4, x4, x3
    tst     x4, #~0x3f
    b.ne    .Lbuh_inv
    and     w5, w1, #0x30
    orr     w5, w0, w5, lsl #2          /* x = e0 | ((e1 & 0x30) << 2) */
    and     w6, w1, #0x0f
    and     w7, w3, #0x0f
    orr     w6, w6, w7, lsl #4          /* y = (e1 & 0x0f) | ((e3 & 0x0f) << 4) */
    and     w7, w3, #0x30
    orr     w7, w2, w7, lsl #2          /* z = e2 | ((e3 & 0x30) << 2) */
    orr     w0, w5, w6, lsl #8
    orr     w0, w0, w7, lsl #16
    ret
.Lbuh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_batcher_blob_unpack_high_bytes

/* u64 mako_batcher_blob_fe_lt_modulus(const u8 fe[32]) -> 1 iff u256_be(fe) < BLS12-381 r.
 * r = 0x73eda753299d7d48_3339d80809a1d805_53bda402fffe5bfe_ffffffff00000001. */
FN_BEGIN mako_batcher_blob_fe_lt_modulus
    ldr     x1, [x0, #0]
    rev     x1, x1
    movz    x2, #0x7d48
    movk    x2, #0x299d, lsl #16
    movk    x2, #0xa753, lsl #32
    movk    x2, #0x73ed, lsl #48
    cmp     x1, x2
    b.ne    .Lbfe_done
    ldr     x1, [x0, #8]
    rev     x1, x1
    movz    x2, #0xd805
    movk    x2, #0x09a1, lsl #16
    movk    x2, #0xd808, lsl #32
    movk    x2, #0x3339, lsl #48
    cmp     x1, x2
    b.ne    .Lbfe_done
    ldr     x1, [x0, #16]
    rev     x1, x1
    movz    x2, #0x5bfe
    movk    x2, #0xfffe, lsl #16
    movk    x2, #0xa402, lsl #32
    movk    x2, #0x53bd, lsl #48
    cmp     x1, x2
    b.ne    .Lbfe_done
    ldr     x1, [x0, #24]
    rev     x1, x1
    movz    x2, #0x0001
    movk    x2, #0xffff, lsl #32
    movk    x2, #0xffff, lsl #48
    cmp     x1, x2
.Lbfe_done:
    cset    x0, lo
    ret
FN_END mako_batcher_blob_fe_lt_modulus

/* u64 mako_batcher_blob_stream_byte(const u8 *src, u64 src_len, u64 vpos) -> byte.
 * Virtual 130,048B blob stream: [0x00, len[2], len[1], len[0], src[0..src_len), 0...]. */
FN_BEGIN mako_batcher_blob_stream_byte
    cbz     x2, .Lbsb_zero
    cmp     x2, #1
    b.eq    .Lbsb_l2
    cmp     x2, #2
    b.eq    .Lbsb_l1
    cmp     x2, #3
    b.eq    .Lbsb_l0
    sub     x3, x2, #4
    cmp     x3, x1
    b.hs    .Lbsb_zero
    ldrb    w0, [x0, x3]
    ret
.Lbsb_l2:
    lsr     x0, x1, #16
    and     x0, x0, #0xff
    ret
.Lbsb_l1:
    lsr     x0, x1, #8
    and     x0, x0, #0xff
    ret
.Lbsb_l0:
    and     x0, x1, #0xff
    ret
.Lbsb_zero:
    mov     x0, #0
    ret
FN_END mako_batcher_blob_stream_byte

/* void mako_batcher_blob_encode_round_raw(const u8 in127[127], u8 out128[128]).
 * Pure leaf: packs 127 bytes into 4 field elements (128 bytes) with high bytes in [0, 63]. */
FN_BEGIN mako_batcher_blob_encode_round_raw
    ldrb    w2, [x0, #31]               /* x */
    ldrb    w3, [x0, #63]               /* y */
    ldrb    w4, [x0, #95]               /* z */
    and     w5, w2, #0x3f               /* e0 */
    strb    w5, [x1, #0]
    lsr     w5, w2, #6
    and     w6, w3, #0x0f
    orr     w5, w6, w5, lsl #4          /* e1 */
    strb    w5, [x1, #32]
    and     w5, w4, #0x3f               /* e2 */
    strb    w5, [x1, #64]
    lsr     w5, w3, #4
    lsr     w6, w4, #6
    orr     w5, w5, w6, lsl #4          /* e3 */
    strb    w5, [x1, #96]
    /* Copy 4 x 31 payload bytes: out[fe*32 + 1 + j] = in[fe*32 + j] */
    mov     x7, #0                      /* fe_off = 0, 32, 64, 96 */
.Lberr_fe:
    cmp     x7, #128
    b.hs    .Lberr_done
    mov     x8, #0                      /* j = 0..30 */
.Lberr_cp:
    cmp     x8, #31
    b.hs    .Lberr_next_fe
    add     x9, x7, x8
    ldrb    w10, [x0, x9]
    add     x9, x9, #1
    strb    w10, [x1, x9]
    add     x8, x8, #1
    b       .Lberr_cp
.Lberr_next_fe:
    add     x7, x7, #32
    b       .Lberr_fe
.Lberr_done:
    ret
FN_END mako_batcher_blob_encode_round_raw

/* i64 mako_batcher_blob_decode_round_raw(in128[128], out127[127]) -> 0 | MAKO_ERR_INVALID.
 * Pure leaf: validates all 4 FE high bytes < 64 and unpacks 128 blob bytes into 127 bytes. */
FN_BEGIN mako_batcher_blob_decode_round_raw
    ldrb    w2, [x0, #0]                /* e0 */
    ldrb    w3, [x0, #32]               /* e1 */
    ldrb    w4, [x0, #64]               /* e2 */
    ldrb    w5, [x0, #96]               /* e3 */
    orr     w6, w2, w3
    orr     w6, w6, w4
    orr     w6, w6, w5
    tst     w6, #0xc0
    b.ne    .Lbdrr_inv
    and     w6, w3, #0x30
    orr     w6, w2, w6, lsl #2          /* x */
    strb    w6, [x1, #31]
    and     w6, w3, #0x0f
    and     w7, w5, #0x0f
    orr     w6, w6, w7, lsl #4          /* y */
    strb    w6, [x1, #63]
    and     w6, w5, #0x30
    orr     w6, w4, w6, lsl #2          /* z */
    strb    w6, [x1, #95]
    mov     x7, #0                      /* fe_off = 0, 32, 64, 96 */
.Lbdrr_fe:
    cmp     x7, #128
    b.hs    .Lbdrr_ok
    mov     x8, #0                      /* j = 0..30 */
.Lbdrr_cp:
    cmp     x8, #31
    b.hs    .Lbdrr_next_fe
    add     x9, x7, x8
    add     x10, x9, #1
    ldrb    w11, [x0, x10]
    strb    w11, [x1, x9]
    add     x8, x8, #1
    b       .Lbdrr_cp
.Lbdrr_next_fe:
    add     x7, x7, #32
    b       .Lbdrr_fe
.Lbdrr_ok:
    mov     x0, #MAKO_OK
    ret
.Lbdrr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_batcher_blob_decode_round_raw

/* void mako_batcher_blob_fill_round_in(const u8 *src, u64 src_len, u64 ipos, u8 out127[127]). */
FN_BEGIN mako_batcher_blob_fill_round_in
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0             /* src */
    mov     x20, x1             /* src_len */
    mov     x21, x2             /* ipos */
    mov     x22, x3             /* out127 */
    mov     x23, #0             /* j = 0..126 */
.Lbfri_loop:
    cmp     x23, #127
    b.hs    .Lbfri_done
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, x23
    bl      SYM(mako_batcher_blob_stream_byte)
    mov     x2, x0
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_batcher_store_u8)
    add     x23, x23, #1
    b       .Lbfri_loop
.Lbfri_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_batcher_blob_fill_round_in

/* i64 mako_batcher_blob_drain_round_out(const u8 in127[127], u64 ipos, u8 *dst, u64 len) -> 0 | -1.
 * Copies bytes at vpos in [4, 4+len) to dst[vpos-4] and requires vpos >= 4+len to be 0. */
FN_BEGIN mako_batcher_blob_drain_round_out
    add     x4, x3, #4          /* end_vpos = 4 + len */
    mov     x5, #0              /* j = 0..126 */
.Lbdro_loop:
    cmp     x5, #127
    b.hs    .Lbdro_ok
    add     x6, x1, x5          /* vpos = ipos + j */
    cmp     x6, #4
    b.lo    .Lbdro_next         /* skip 4-byte header */
    ldrb    w7, [x0, x5]
    cmp     x6, x4
    b.hs    .Lbdro_pad
    sub     x8, x6, #4
    strb    w7, [x2, x8]
    b       .Lbdro_next
.Lbdro_pad:
    cbnz    w7, .Lbdro_inv
.Lbdro_next:
    add     x5, x5, #1
    b       .Lbdro_loop
.Lbdro_ok:
    mov     x0, #MAKO_OK
    ret
.Lbdro_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_batcher_blob_drain_round_out

/* i64 mako_batcher_blob_encode(const u8 *src, u64 src_len, u8 blob_out[131072]) -> 131072 | -1. */
FN_BEGIN mako_batcher_blob_encode
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* scratch127 = sp + 64 (128 bytes) */
    movz    x3, #0xfbfc
    movk    x3, #0x0001, lsl #16    /* 130044 */
    cmp     x1, x3
    b.hi    .Lbenc_inv
    mov     x19, x0             /* src */
    mov     x20, x1             /* src_len */
    mov     x21, x2             /* blob_out */
    mov     x22, #0             /* round = 0..1023 */
    mov     x23, #0             /* ipos = round * 127 */
.Lbenc_loop:
    cmp     x22, #MAKO_BLOB_ROUNDS
    b.hs    .Lbenc_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    add     x3, sp, #64
    bl      SYM(mako_batcher_blob_fill_round_in)
    add     x0, sp, #64
    add     x1, x21, x22, lsl #7
    bl      SYM(mako_batcher_blob_encode_round_raw)
    add     x22, x22, #1
    add     x23, x23, #127
    b       .Lbenc_loop
.Lbenc_ok:
    movz    x0, #0x0002, lsl #16    /* 131072 */
    b       .Lbenc_ret
.Lbenc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbenc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_batcher_blob_encode

/* i64 mako_batcher_blob_decode(const u8 blob_in[131072], u8 *dst, u64 dst_cap) -> len | err.
 * Validates version==0x00, len<=130044, len<=dst_cap, all 4096 FE<2^254<r, zero padding. */
FN_BEGIN mako_batcher_blob_decode
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* scratch127 = sp + 80 (128 bytes) */
    mov     x19, x0             /* blob_in */
    mov     x20, x1             /* dst */
    mov     x21, x2             /* dst_cap */
    /* Read header [version, len2, len1, len0] from blob_in[1..4] via leaf helper */
    mov     x1, #1
    bl      SYM(mako_batcher_load_be32)
    lsr     x3, x0, #24
    cbnz    x3, .Lbdec_inv      /* version must be 0x00 */
    and     x22, x0, #0xffffff  /* length (24-bit BE) */
    movz    x3, #0xfbfc
    movk    x3, #0x0001, lsl #16    /* 130044 */
    cmp     x22, x3
    b.hi    .Lbdec_inv
    cmp     x22, x21
    b.hi    .Lbdec_full
    mov     x23, #0             /* round = 0..1023 */
    mov     x24, #0             /* ipos = round * 127 */
.Lbdec_loop:
    cmp     x23, #MAKO_BLOB_ROUNDS
    b.hs    .Lbdec_ok
    add     x0, x19, x23, lsl #7
    add     x1, sp, #80
    bl      SYM(mako_batcher_blob_decode_round_raw)
    cmp     x0, #0
    b.lt    .Lbdec_ret
    add     x0, sp, #80
    mov     x1, x24
    mov     x2, x20
    mov     x3, x22
    bl      SYM(mako_batcher_blob_drain_round_out)
    cmp     x0, #0
    b.lt    .Lbdec_ret
    add     x23, x23, #1
    add     x24, x24, #127
    b       .Lbdec_loop
.Lbdec_ok:
    mov     x0, x22
    b       .Lbdec_ret
.Lbdec_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lbdec_ret
.Lbdec_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdec_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_batcher_blob_decode
