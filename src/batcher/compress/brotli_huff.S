/* Pure-AArch64 RFC 7932 Brotli Prefix-Code (Simple & Complex Huffman) Decoder.
 *
 * Decodes full RFC 7932 compressed meta-blocks with arbitrary Simple (NSYM=1..4) and
 * Complex (HSkip=0,2,3 with RFC 7932 §3.5 16/17 repeat accumulators) prefix trees for
 * Literals (256), Insert-and-Copy (704), and Distances (64..520, NPOSTFIX=0..3, NDIRECT,
 * ring buffer [4,11,15,16]), plus uncompressed and metadata meta-blocks. Zero heap.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "brotli_huff.inc"

.text

/* u64 mako_bhuff_cl_order(x0=idx) -> RFC 7932 §3.5 CL code order[idx] (idx < 18, else 0). */
FN_BEGIN mako_bhuff_cl_order
    cmp     x0, #BHUFF_CL_SYMS
    b.hs    .Lbco_zero
    cmp     x0, #10
    b.hs    .Lbco_hi
    movz    x1, #0x0c41
    movk    x1, #0x4a02, lsl #16
    movk    x1, #0xf034, lsl #32
    add     x2, x0, x0, lsl #2
    lsr     x0, x1, x2
    and     x0, x0, #31
    ret
.Lbco_hi:
    sub     x0, x0, #10
    movz    x1, #0xa928
    movk    x1, #0x9ac5, lsl #16
    movk    x1, #0x007b, lsl #32
    add     x2, x0, x0, lsl #2
    lsr     x0, x1, x2
    and     x0, x0, #31
    ret
.Lbco_zero:
    mov     x0, #0
    ret
FN_END mako_bhuff_cl_order

/* u64 mako_bhuff_decode_cl_fixed(x0=bits4) -> (nbits<<8)|cl_len (RFC 7932 §3.5). */
FN_BEGIN mako_bhuff_decode_cl_fixed
    and     w0, w0, #15
    and     w1, w0, #3
    cbz     w1, .Lbcf_0
    cmp     w1, #1
    b.eq    .Lbcf_4
    cmp     w1, #2
    b.eq    .Lbcf_3
    tbz     w0, #2, .Lbcf_2
    tbz     w0, #3, .Lbcf_1
    movz    w0, #((4 << 8) | 5)
    ret
.Lbcf_0:
    movz    w0, #((2 << 8) | 0)
    ret
.Lbcf_3:
    movz    w0, #((2 << 8) | 3)
    ret
.Lbcf_4:
    movz    w0, #((2 << 8) | 4)
    ret
.Lbcf_2:
    movz    w0, #((3 << 8) | 2)
    ret
.Lbcf_1:
    movz    w0, #((4 << 8) | 1)
    ret
FN_END mako_bhuff_decode_cl_fixed

/* i64 mako_bhuff_encode_cl_fixed(x0=cl_len) -> (nbits<<8)|code for 0..5, else -1. */
FN_BEGIN mako_bhuff_encode_cl_fixed
    cbz     x0, .Lbcef_0
    cmp     x0, #1
    b.eq    .Lbcef_1
    cmp     x0, #2
    b.eq    .Lbcef_2
    cmp     x0, #3
    b.eq    .Lbcef_3
    cmp     x0, #4
    b.eq    .Lbcef_4
    cmp     x0, #5
    b.eq    .Lbcef_5
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lbcef_0:
    movz    w0, #((2 << 8) | 0)
    ret
.Lbcef_1:
    movz    w0, #((4 << 8) | 7)
    ret
.Lbcef_2:
    movz    w0, #((3 << 8) | 3)
    ret
.Lbcef_3:
    movz    w0, #((2 << 8) | 2)
    ret
.Lbcef_4:
    movz    w0, #((2 << 8) | 1)
    ret
.Lbcef_5:
    movz    w0, #((4 << 8) | 15)
    ret
FN_END mako_bhuff_encode_cl_fixed

/* i64 mako_bhuff_encode_insert_len(x0=ilen) -> (icode<<24)|(eb<<16)|ev for 0..65536. */
FN_BEGIN mako_bhuff_encode_insert_len
    movz    x1, #65535
    add     x1, x1, #1
    cmp     x0, x1
    b.hi    .Lbei_err
    cmp     x0, #6
    b.lo    .Lbei_small
    cmp     x0, #130
    b.lo    .Lbei_mid
    movz    x2, #2114
    cmp     x0, x2
    b.hs    .Lbei_hi
    sub     w1, w0, #66
    clz     w2, w1
    mov     w3, #31
    sub     w3, w3, w2
    add     w4, w3, #10
    mov     w5, #1
    lsl     w5, w5, w3
    sub     w5, w1, w5
    orr     w0, w5, w3, lsl #16
    orr     x0, x0, x4, lsl #24
    ret
.Lbei_mid:
    sub     w1, w0, #2
    clz     w2, w1
    mov     w3, #30
    sub     w3, w3, w2
    lsr     w4, w1, w3
    and     w4, w4, #1
    add     w4, w4, w3, lsl #1
    add     w4, w4, #4
    mov     w5, #1
    lsl     w5, w5, w3
    sub     w5, w5, #1
    and     w5, w1, w5
    orr     w0, w5, w3, lsl #16
    orr     x0, x0, x4, lsl #24
    ret
.Lbei_hi:
    movz    x2, #6210
    cmp     x0, x2
    b.hs    .Lbei_hi2
    movz    w2, #2114
    sub     w5, w0, w2
    mov     w3, #12
    mov     w4, #21
    orr     w0, w5, w3, lsl #16
    orr     x0, x0, x4, lsl #24
    ret
.Lbei_hi2:
    movz    x2, #22594
    cmp     x0, x2
    b.hs    .Lbei_hi3
    movz    w2, #6210
    sub     w5, w0, w2
    mov     w3, #14
    mov     w4, #22
    orr     w0, w5, w3, lsl #16
    orr     x0, x0, x4, lsl #24
    ret
.Lbei_hi3:
    sub     w5, w0, w2
    mov     w3, #24
    mov     w4, #23
    orr     w0, w5, w3, lsl #16
    orr     x0, x0, x4, lsl #24
    ret
.Lbei_small:
    lsl     x0, x0, #24
    ret
.Lbei_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bhuff_encode_insert_len

/* i64 mako_bhuff_encode_ic_sym(x0=icode, x1=ccode) -> explicit-dist ic_sym (128..703) | -1. */
FN_BEGIN mako_bhuff_encode_ic_sym
    cmp     x0, #24
    b.hs    .Lbeic_err
    cmp     x1, #24
    b.hs    .Lbeic_err
    lsr     w2, w0, #3
    lsr     w3, w1, #3
    add     w4, w3, w2, lsl #2
    movz    w5, #2
    cmp     w4, #0
    b.eq    .Lbeic_pack
    movz    w5, #3
    cmp     w4, #1
    b.eq    .Lbeic_pack
    movz    w5, #6
    cmp     w4, #2
    b.eq    .Lbeic_pack
    movz    w5, #4
    cmp     w4, #4
    b.eq    .Lbeic_pack
    movz    w5, #5
    cmp     w4, #5
    b.eq    .Lbeic_pack
    movz    w5, #8
    cmp     w4, #6
    b.eq    .Lbeic_pack
    movz    w5, #7
    cmp     w4, #8
    b.eq    .Lbeic_pack
    movz    w5, #9
    cmp     w4, #9
    b.eq    .Lbeic_pack
    movz    w5, #10
.Lbeic_pack:
    and     w0, w0, #7
    and     w1, w1, #7
    lsl     w5, w5, #6
    orr     w5, w5, w0, lsl #3
    orr     w0, w5, w1
    ret
.Lbeic_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bhuff_encode_ic_sym

/* Leaf cursor helpers for ws->BHW_STATE (fast modular Z3 proofs). */
FN_BEGIN mako_bhuff_load_br
    movz    x8, #BHW_STATE
    add     x8, x0, x8
    ldp     x0, x1, [x8, #BHS_SRC]
    ldp     x2, x3, [x8, #BHS_BPOS]
    ldr     x4, [x8, #BHS_BNB]
    ret
FN_END mako_bhuff_load_br

FN_BEGIN mako_bhuff_store_br
    movz    x8, #BHW_STATE
    add     x8, x0, x8
    stp     x1, x2, [x8, #BHS_BPOS]
    str     x3, [x8, #BHS_BNB]
    ret
FN_END mako_bhuff_store_br

/* i64 mako_bhuff_populate_simple4(tab, tsel, s0, s1, s2, s3) -> 0 | MAKO_ERR_INVALID. */
FN_BEGIN mako_bhuff_populate_simple4
    cmp     x2, x3
    b.eq    .Lbps4_inv
    cmp     x2, x4
    b.eq    .Lbps4_inv
    cmp     x2, x5
    b.eq    .Lbps4_inv
    cmp     x3, x4
    b.eq    .Lbps4_inv
    cmp     x3, x5
    b.eq    .Lbps4_inv
    cmp     x4, x5
    b.eq    .Lbps4_inv
    cbnz    x1, .Lbps4_skew
    cmp     x2, x3
    csel    x6, x2, x3, lo
    csel    x3, x3, x2, lo
    mov     x2, x6
    cmp     x4, x5
    csel    x6, x4, x5, lo
    csel    x5, x5, x4, lo
    mov     x4, x6
    cmp     x2, x4
    csel    x6, x2, x4, lo
    csel    x4, x4, x2, lo
    mov     x2, x6
    cmp     x3, x5
    csel    x6, x3, x5, lo
    csel    x5, x5, x3, lo
    mov     x3, x6
    cmp     x3, x4
    csel    x6, x3, x4, lo
    csel    x4, x4, x3, lo
    mov     x3, x6
    mov     w7, #4
    strh    w7, [x0, #4]
    b       .Lbps4_store
.Lbps4_skew:
    cmp     x4, x5
    csel    x6, x4, x5, lo
    csel    x5, x5, x4, lo
    mov     x4, x6
    mov     w7, #1
    strh    w7, [x0, #2]
    strh    w7, [x0, #4]
    mov     w7, #2
    strh    w7, [x0, #6]
.Lbps4_store:
    strh    w2, [x0, #BHT_SYMS_OFF]
    strh    w3, [x0, #(BHT_SYMS_OFF + 2)]
    strh    w4, [x0, #(BHT_SYMS_OFF + 4)]
    strh    w5, [x0, #(BHT_SYMS_OFF + 6)]
    mov     x0, #0
    ret
.Lbps4_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bhuff_populate_simple4

/* i64 mako_bhuff_populate_simple(tab, nsym, tsel, s0, s1, s2, s3) -> 0 | err. */
FN_BEGIN mako_bhuff_populate_simple
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    cmp     x1, #1
    b.eq    .Lbps_1
    cmp     x1, #2
    b.eq    .Lbps_2
    cmp     x1, #3
    b.eq    .Lbps_3
    cmp     x1, #4
    b.ne    .Lbps_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4, x5
    mov     x5, x6
    bl      SYM(mako_bhuff_populate_simple4)
    ldp     x29, x30, [sp], #16
    ret
.Lbps_1:
    mov     w8, #1
    strh    w8, [x0, #0]
    strh    w3, [x0, #BHT_SYMS_OFF]
    mov     x0, #0
    ret
.Lbps_2:
    cmp     x3, x4
    b.eq    .Lbps_inv
    csel    x7, x3, x4, lo
    csel    x4, x4, x3, lo
    mov     w8, #2
    strh    w8, [x0, #2]
    strh    w7, [x0, #BHT_SYMS_OFF]
    strh    w4, [x0, #(BHT_SYMS_OFF + 2)]
    mov     x0, #0
    ret
.Lbps_3:
    cmp     x3, x4
    b.eq    .Lbps_inv
    cmp     x3, x5
    b.eq    .Lbps_inv
    cmp     x4, x5
    b.eq    .Lbps_inv
    cmp     x4, x5
    csel    x7, x4, x5, lo
    csel    x5, x5, x4, lo
    mov     w8, #1
    strh    w8, [x0, #2]
    mov     w8, #2
    strh    w8, [x0, #4]
    strh    w3, [x0, #BHT_SYMS_OFF]
    strh    w7, [x0, #(BHT_SYMS_OFF + 2)]
    strh    w5, [x0, #(BHT_SYMS_OFF + 4)]
    mov     x0, #0
    ret
.Lbps_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bhuff_populate_simple

/* i64 mako_bhuff_read_bits(x0=ws, x1=nbits) -> val in [0, 2^nbits) | err (0 <= nbits <= 24). */
FN_BEGIN mako_bhuff_read_bits
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x1, .Lbrb_zero
    cmp     x1, #24
    b.hi    .Lbrb_inv
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bhuff_load_br)
    mov     x21, x0                     /* src */
    mov     x22, x1                     /* slen */
    cmp     x20, #16
    b.hi    .Lbrb_split
    mov     x5, x20
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbrb_ret
    b       .Lbrb_store
.Lbrb_split:
    mov     x5, #16
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbrb_ret
    mov     x23, x0
    mov     x4, x3
    mov     x3, x2
    mov     x2, x1
    mov     x0, x21
    mov     x1, x22
    sub     x5, x20, #16
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbrb_ret
    orr     x0, x23, x0, lsl #16
.Lbrb_store:
    mov     x23, x0
    mov     x0, x19
    bl      SYM(mako_bhuff_store_br)
    mov     x0, x23
    b       .Lbrb_ret
.Lbrb_zero:
    mov     x0, #0
    b       .Lbrb_ret
.Lbrb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbrb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_read_bits

/* i64 mako_bhuff_build_tree(x0=lens, x1=num_syms, x2=tab, x3=offs) -> 0 | 1 | err. */
FN_BEGIN mako_bhuff_build_tree
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x1, .Lbbt_inv
    cmp     x1, #BHUFF_MAX_SYMS
    b.hi    .Lbbt_inv
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x21
    bl      SYM(mako_huff_zero_counts)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_huff_count_lens)
    cmp     x0, #0
    b.lt    .Lbbt_ret
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_huff_check_and_offs)
    cmp     x0, #0
    b.lt    .Lbbt_ret
    mov     x23, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_huff_scatter)
    cmp     x0, #0
    b.lt    .Lbbt_ret
    mov     x0, x21
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_dynenc_store_u16)
    mov     x0, x23
    b       .Lbbt_ret
.Lbbt_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbbt_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_build_tree

/* i64 mako_bhuff_decode_sym(x0=ws, x1=tab, x2=max_syms) -> sym in [0, max_syms) | err. */
FN_BEGIN mako_bhuff_decode_sym
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x0, x20
    mov     x1, #0
    bl      SYM(mako_dynenc_load_u16)
    cmp     x0, #1
    b.eq    .Lbds_const
    mov     x0, x19
    bl      SYM(mako_bhuff_load_br)
    mov     x5, x20
    mov     x6, x21
    bl      SYM(mako_huff_decode)
    cmp     x0, #0
    b.lt    .Lbds_ret
    mov     x22, x0
    mov     x0, x19
    bl      SYM(mako_bhuff_store_br)
    mov     x0, x22
    b       .Lbds_ret
.Lbds_const:
    mov     x0, x20
    mov     x1, #BHT_SYMS_OFF
    bl      SYM(mako_dynenc_load_u16)
    cmp     x0, x21
    b.lo    .Lbds_ret
    mov     x0, #MAKO_ERR_INVALID
.Lbds_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bhuff_decode_sym

/* i64 mako_bhuff_read_simple(x0=ws, x1=alpha_size, x2=alpha_bits, x3=tab) -> 0 | err. */
FN_BEGIN mako_bhuff_read_simple
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x1, #2
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrs_ret
    add     x23, x0, #1
    mov     x24, #0
    mov     x25, #0
    mov     x26, #0
    mov     x27, #0
    mov     x28, #0
.Lbrs_loop:
    cmp     x28, x23
    b.hs    .Lbrs_tsel
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrs_ret
    cmp     x0, x20
    b.hs    .Lbrs_inv
    cmp     x28, #0
    csel    x24, x0, x24, eq
    cmp     x28, #1
    csel    x25, x0, x25, eq
    cmp     x28, #2
    csel    x26, x0, x26, eq
    cmp     x28, #3
    csel    x27, x0, x27, eq
    add     x28, x28, #1
    b       .Lbrs_loop
.Lbrs_tsel:
    mov     x2, #0
    cmp     x23, #4
    b.ne    .Lbrs_pop
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrs_ret
    mov     x2, x0
.Lbrs_pop:
    mov     x0, x22
    mov     x1, x23
    mov     x3, x24
    mov     x4, x25
    mov     x5, x26
    mov     x6, x27
    bl      SYM(mako_bhuff_populate_simple)
    b       .Lbrs_ret
.Lbrs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbrs_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bhuff_read_simple

/* i64 mako_bhuff_read_cl_sym(x0=ws) -> cl_len in 0..5 | err. */
FN_BEGIN mako_bhuff_read_cl_sym
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    bl      SYM(mako_bhuff_load_br)
    bl      SYM(mako_br_peek9)
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    bl      SYM(mako_bhuff_decode_cl_fixed)
    lsr     x23, x0, #8
    and     x24, x0, #0xff
    cmp     x22, x23
    b.lo    .Lbrcs_udf
    lsr     x2, x21, x23
    sub     x3, x22, x23
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bhuff_store_br)
    mov     x0, x24
    b       .Lbrcs_ret
.Lbrcs_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lbrcs_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_read_cl_sym

/* i64 mako_bhuff_read_cl_tree(x0=ws, x1=hskip) -> 0 | err. */
FN_BEGIN mako_bhuff_read_cl_tree
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    movz    x21, #BHW_CL_LENS
    add     x21, x19, x21
    mov     x0, x21
    mov     x1, #0
    mov     x2, #BHUFF_CL_SYMS
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    mov     x22, #32
    mov     x23, #0
    mov     x24, #0
.Lbrct_loop:
    cmp     x20, #BHUFF_CL_SYMS
    b.hs    .Lbrct_done
    cbz     x22, .Lbrct_done
    mov     x0, x19
    bl      SYM(mako_bhuff_read_cl_sym)
    cmp     x0, #0
    b.lt    .Lbrct_ret
    mov     x25, x0
    mov     x0, x20
    bl      SYM(mako_bhuff_cl_order)
    mov     x26, x0
    mov     x0, x21
    mov     x1, x26
    mov     x2, x25
    bl      SYM(mako_batcher_store_u8)
    cbz     x25, .Lbrct_next
    add     x23, x23, #1
    mov     x24, x26
    mov     x1, #32
    lsr     x1, x1, x25
    subs    x22, x22, x1
    b.lt    .Lbrct_inv
.Lbrct_next:
    add     x20, x20, #1
    b       .Lbrct_loop
.Lbrct_done:
    cbz     x23, .Lbrct_inv
    movz    x25, #BHW_CL_TREE
    add     x25, x19, x25
    cmp     x23, #1
    b.eq    .Lbrct_single
    cbnz    x22, .Lbrct_inv
    mov     x0, x21
    mov     x1, #BHUFF_CL_SYMS
    mov     x2, x25
    movz    x3, #BHW_OFFSETS
    add     x3, x19, x3
    bl      SYM(mako_bhuff_build_tree)
    cmp     x0, #0
    b.ne    .Lbrct_inv
    b       .Lbrct_ret
.Lbrct_single:
    mov     x0, x25
    bl      SYM(mako_huff_zero_counts)
    mov     x0, x25
    mov     x1, #0
    mov     x2, #1
    bl      SYM(mako_dynenc_store_u16)
    mov     x0, x25
    mov     x1, #BHT_SYMS_OFF
    mov     x2, x24
    bl      SYM(mako_dynenc_store_u16)
    mov     x0, #0
    b       .Lbrct_ret
.Lbrct_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbrct_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_read_cl_tree

/* (x0=delta|err, x1=new_rep) mako_bhuff_repeat_delta(x0=ws, x1=eb, x2=old_rep). */
FN_BEGIN mako_bhuff_repeat_delta
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1
    mov     x20, x2
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrd_ret
    cbz     x20, .Lbrd_first
    sub     x1, x20, #2
    lsl     x1, x1, x19
    add     x1, x1, x0
    add     x1, x1, #3
    sub     x0, x1, x20
    b       .Lbrd_ret
.Lbrd_first:
    add     x0, x0, #3
    mov     x1, x0
.Lbrd_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bhuff_repeat_delta

/* (x0=delta|err, x1=new_rep, x2=new_space)
 * mako_bhuff_r16_fill(ws, i, alpha, space, prev, rep_nz) — handles RFC 7932 sym 16. */
FN_BEGIN mako_bhuff_r16_fill
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* i */
    mov     x21, x2                     /* alpha */
    mov     x22, x3                     /* space */
    mov     x23, x4                     /* prev */
    mov     x1, #2
    mov     x2, x5                      /* rep_nz */
    bl      SYM(mako_bhuff_repeat_delta)
    cmp     x0, #0
    b.lt    .Lbr16_ret
    mov     x24, x0                     /* delta */
    mov     x25, x1                     /* new_rep */
    sub     x1, x21, x20
    cmp     x24, x1
    b.hi    .Lbr16_inv
    movz    x2, #32768
    lsr     x2, x2, x23
    mul     x3, x24, x2
    cmp     x3, x22
    b.hi    .Lbr16_inv
    sub     x26, x22, x3                /* new_space */
    movz    x0, #BHW_LENS
    add     x0, x19, x0
    mov     x1, x20
    mov     x2, x24
    mov     x3, x23
    bl      SYM(mako_huff_fill_u8)
    mov     x0, x24
    mov     x1, x25
    mov     x2, x26
    b       .Lbr16_ret
.Lbr16_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbr16_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_r16_fill

/* i64 mako_bhuff_read_complex_lens(x0=ws, x1=alpha_size) -> 0 | err. */
FN_BEGIN mako_bhuff_read_complex_lens
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    movz    x22, #BHW_LENS
    add     x22, x19, x22
    mov     x23, #0
    movz    x24, #32768
    mov     x25, #8
    mov     x26, #0
    mov     x27, #0
.Lbrcl_loop:
    cmp     x23, x20
    b.hs    .Lbrcl_done
    cbz     x24, .Lbrcl_done
    mov     x0, x19
    movz    x1, #BHW_CL_TREE
    add     x1, x19, x1
    mov     x2, #BHUFF_CL_SYMS
    bl      SYM(mako_bhuff_decode_sym)
    cmp     x0, #0
    b.lt    .Lbrcl_ret
    cmp     x0, #16
    b.eq    .Lbrcl_r16
    b.hi    .Lbrcl_r17
    mov     x28, x0
    mov     x26, #0
    mov     x27, #0
    mov     x0, x22
    mov     x1, x23
    mov     x2, x28
    bl      SYM(mako_batcher_store_u8)
    add     x23, x23, #1
    cbz     x28, .Lbrcl_loop
    mov     x25, x28
    movz    x1, #32768
    lsr     x1, x1, x28
    subs    x24, x24, x1
    b.lt    .Lbrcl_inv
    b       .Lbrcl_loop
.Lbrcl_r16:
    mov     x27, #0
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    mov     x3, x24
    mov     x4, x25
    mov     x5, x26
    bl      SYM(mako_bhuff_r16_fill)
    cmp     x0, #0
    b.lt    .Lbrcl_ret
    add     x23, x23, x0
    mov     x26, x1
    mov     x24, x2
    b       .Lbrcl_loop
.Lbrcl_r17:
    mov     x26, #0
    mov     x0, x19
    mov     x1, #3
    mov     x2, x27
    bl      SYM(mako_bhuff_repeat_delta)
    cmp     x0, #0
    b.lt    .Lbrcl_ret
    mov     x27, x1
    sub     x1, x20, x23
    cmp     x0, x1
    b.hi    .Lbrcl_inv
    add     x23, x23, x0
    b       .Lbrcl_loop
.Lbrcl_done:
    cbnz    x24, .Lbrcl_inv
    mov     x0, #0
    b       .Lbrcl_ret
.Lbrcl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbrcl_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bhuff_read_complex_lens

/* i64 mako_bhuff_read_complex(x0=ws, x1=hskip, x2=alpha_size, x3=tab) -> 0 | err. */
FN_BEGIN mako_bhuff_read_complex
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    bl      SYM(mako_bhuff_read_cl_tree)
    cmp     x0, #0
    b.lt    .Lbrc_ret
    movz    x0, #BHW_LENS
    add     x0, x19, x0
    mov     x1, #0
    mov     x2, x20
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bhuff_read_complex_lens)
    cmp     x0, #0
    b.lt    .Lbrc_ret
    movz    x0, #BHW_LENS
    add     x0, x19, x0
    mov     x1, x20
    mov     x2, x21
    movz    x3, #BHW_OFFSETS
    add     x3, x19, x3
    bl      SYM(mako_bhuff_build_tree)
    cbz     x0, .Lbrc_ret
    mov     x0, #MAKO_ERR_INVALID
.Lbrc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bhuff_read_complex

/* i64 mako_bhuff_read_prefix(x0=ws, x1=alpha_size, x2=alpha_bits, x3=tab) -> 0 | err. */
FN_BEGIN mako_bhuff_read_prefix
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x1, #2
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrp_ret
    cmp     x0, #1
    b.eq    .Lbrp_simple
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    mov     x3, x22
    bl      SYM(mako_bhuff_read_complex)
    b       .Lbrp_ret
.Lbrp_simple:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bhuff_read_simple)
.Lbrp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bhuff_read_prefix

/* (x0=dist|err, x1=push_flag) mako_bhuff_resolve_short_dist(x0=ws, x1=dcode) (dcode < 16). */
FN_BEGIN mako_bhuff_resolve_short_dist
    movz    x2, #BHW_STATE
    add     x2, x0, x2
    ldr     x3, [x2, #BHS_DRING_IDX]
    movz    x4, #BHW_DRING
    add     x4, x0, x4
    cmp     x1, #4
    b.hs    .Lbrsd_delta
    sub     x5, x3, #1
    sub     x5, x5, x1
    and     x5, x5, #3
    ldr     x0, [x4, x5, lsl #3]
    cmp     x1, #0
    cset    x1, ne
    ret
.Lbrsd_delta:
    cmp     x1, #10
    b.hs    .Lbrsd_prev2
    sub     x5, x3, #1
    sub     x6, x1, #4
    b       .Lbrsd_apply
.Lbrsd_prev2:
    sub     x5, x3, #2
    sub     x6, x1, #10
.Lbrsd_apply:
    and     x5, x5, #3
    ldr     x7, [x4, x5, lsl #3]
    lsr     x8, x6, #1
    add     x8, x8, #1
    tbnz    x6, #0, .Lbrsd_add
    cmp     x7, x8
    b.ls    .Lbrsd_inv
    sub     x0, x7, x8
    mov     x1, #1
    ret
.Lbrsd_add:
    add     x0, x7, x8
    mov     x1, #1
    ret
.Lbrsd_inv:
    mov     x0, #MAKO_ERR_INVALID
    mov     x1, #0
    ret
FN_END mako_bhuff_resolve_short_dist

/* i64 mako_bhuff_decode_extra_dist(x0=ws, x1=adj, x2=ndirect) -> dist | err. */
FN_BEGIN mako_bhuff_decode_extra_dist
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* adj */
    mov     x21, x2                     /* ndirect */
    movz    x0, #BHW_STATE
    add     x0, x19, x0
    mov     x1, #BHS_NPOSTFIX
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* npostfix */
    add     x1, x22, #1
    lsr     x2, x20, x1
    add     x23, x2, #1                 /* ndistbits */
    cmp     x23, #24
    b.hi    .Lbded_inv
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbded_ret
    lsr     x1, x20, x22
    and     x1, x1, #1
    add     x1, x1, #2
    lsl     x1, x1, x23
    sub     x1, x1, #4
    add     x1, x1, x0
    lsl     x1, x1, x22
    mov     x2, #1
    lsl     x2, x2, x22
    sub     x2, x2, #1
    and     x2, x20, x2
    add     x1, x1, x2
    add     x1, x1, x21
    add     x0, x1, #1
    b       .Lbded_ret
.Lbded_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbded_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_decode_extra_dist

/* void mako_bhuff_push_dist(x0=ws, x1=dist) — leaf ring-buffer append. */
FN_BEGIN mako_bhuff_push_dist
    movz    x2, #BHW_STATE
    add     x2, x0, x2
    ldr     x3, [x2, #BHS_DRING_IDX]
    and     x4, x3, #3
    movz    x5, #BHW_DRING
    add     x5, x0, x5
    str     x1, [x5, x4, lsl #3]
    add     x3, x3, #1
    str     x3, [x2, #BHS_DRING_IDX]
    ret
FN_END mako_bhuff_push_dist

/* i64 mako_bhuff_read_dist(x0=ws, x1=dist0) -> dist in [1, opos] | err. */
FN_BEGIN mako_bhuff_read_dist
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    movz    x20, #BHW_STATE
    add     x20, x19, x20
    cbnz    x1, .Lbrdi_imp0
    mov     x0, x20
    mov     x1, #BHS_DALPHA
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x19
    movz    x1, #BHW_DIST_TREE
    add     x1, x19, x1
    bl      SYM(mako_bhuff_decode_sym)
    cmp     x0, #0
    b.lt    .Lbrdi_ret
    mov     x21, x0
    cmp     x21, #16
    b.lo    .Lbrdi_short
    mov     x0, x20
    mov     x1, #BHS_NDIRECT
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    add     x2, x22, #16
    cmp     x21, x2
    b.hs    .Lbrdi_extra
    sub     x23, x21, #15
    mov     x24, #1
    b       .Lbrdi_check
.Lbrdi_imp0:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_bhuff_resolve_short_dist)
    mov     x23, x0
    mov     x24, #0
    b       .Lbrdi_check
.Lbrdi_short:
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bhuff_resolve_short_dist)
    cmp     x0, #0
    b.lt    .Lbrdi_ret
    mov     x23, x0
    mov     x24, x1
    b       .Lbrdi_check
.Lbrdi_extra:
    mov     x0, x19
    sub     x1, x21, x2
    mov     x2, x22
    bl      SYM(mako_bhuff_decode_extra_dist)
    cmp     x0, #0
    b.lt    .Lbrdi_ret
    mov     x23, x0
    mov     x24, #1
.Lbrdi_check:
    cbz     x23, .Lbrdi_inv
    mov     x0, x20
    mov     x1, #BHS_OPOS
    bl      SYM(mako_channel_load_u64)
    cmp     x23, x0
    b.hi    .Lbrdi_unsup
    cbz     x24, .Lbrdi_ok
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bhuff_push_dist)
.Lbrdi_ok:
    mov     x0, x23
    b       .Lbrdi_ret
.Lbrdi_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lbrdi_ret
.Lbrdi_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lbrdi_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_read_dist

/* i64 mako_bhuff_skip_meta(x0=ws) -> 3 (metadata skipped) | err. */
FN_BEGIN mako_bhuff_skip_meta
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    movz    x20, #BHW_STATE
    add     x20, x19, x20
    mov     x1, #1
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbsm_ret
    cbnz    x0, .Lbsm_inv
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbsm_ret
    mov     x21, #0
    cbz     x0, .Lbsm_align
    lsl     x1, x0, #3
    mov     x0, x19
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbsm_ret
    add     x21, x0, #1
.Lbsm_align:
    mov     x0, x19
    bl      SYM(mako_bhuff_load_br)
    mov     x22, x1                     /* slen */
    mov     x0, x2                      /* bpos */
    mov     x1, x4                      /* bnb */
    bl      SYM(mako_br_align)
    sub     x1, x22, x0
    cmp     x21, x1
    b.hi    .Lbsm_udf
    add     x1, x0, x21
    mov     x0, x19
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_bhuff_store_br)
    mov     x0, #3
    b       .Lbsm_ret
.Lbsm_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lbsm_ret
.Lbsm_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lbsm_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_skip_meta

/* i64 mako_bhuff_read_blk_hdr(x0=ws) -> 0(EOF)|1(comp)|2(uncomp)|3(meta) | err. */
FN_BEGIN mako_bhuff_read_blk_hdr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    movz    x20, #BHW_STATE
    add     x20, x19, x20
    mov     x1, #1
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrbh_ret
    mov     x21, x0
    mov     x0, x20
    mov     x1, #BHS_ISLAST
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    cbz     x21, .Lbrbh_mnib
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrbh_ret
    cbnz    x0, .Lbrbh_eof
.Lbrbh_mnib:
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrbh_ret
    cmp     x0, #3
    b.eq    .Lbrbh_meta
    lsl     x1, x0, #2
    add     x1, x1, #16
    mov     x0, x19
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrbh_ret
    add     x2, x0, #1
    mov     x0, x20
    mov     x1, #BHS_MLEN
    bl      SYM(mako_channel_store_u64)
    cbnz    x21, .Lbrbh_comp
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrbh_ret
    add     x0, x0, #1
    b       .Lbrbh_ret
.Lbrbh_comp:
    mov     x0, #1
    b       .Lbrbh_ret
.Lbrbh_meta:
    mov     x0, x19
    bl      SYM(mako_bhuff_skip_meta)
    b       .Lbrbh_ret
.Lbrbh_eof:
    mov     x0, #0
.Lbrbh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_read_blk_hdr

/* i64 mako_bhuff_decode_blk_trees(x0=ws) -> 0 | err. */
FN_BEGIN mako_bhuff_decode_blk_trees
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    movz    x20, #BHW_STATE
    add     x20, x19, x20
    mov     x1, #3
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbdbt_ret
    cbnz    x0, .Lbdbt_unsup
    mov     x0, x19
    mov     x1, #6
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbdbt_ret
    and     x21, x0, #3
    lsr     x22, x0, #2
    lsl     x22, x22, x21
    mov     x1, #48
    lsl     x1, x1, x21
    add     x23, x22, #16
    add     x23, x23, x1
    mov     x0, x19
    mov     x1, #4
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbdbt_ret
    lsr     x1, x0, #2
    cbnz    x1, .Lbdbt_unsup
    mov     x0, x20
    mov     x1, #BHS_NPOSTFIX
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x20
    mov     x1, #BHS_NDIRECT
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x20
    mov     x1, #BHS_DALPHA
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BHUFF_LIT_SYMS
    mov     x2, #8
    mov     x3, x19
    bl      SYM(mako_bhuff_read_prefix)
    cmp     x0, #0
    b.lt    .Lbdbt_ret
    mov     x0, x19
    mov     x1, #BHUFF_IC_SYMS
    mov     x2, #10
    movz    x3, #BHW_IC_TREE
    add     x3, x19, x3
    bl      SYM(mako_bhuff_read_prefix)
    cmp     x0, #0
    b.lt    .Lbdbt_ret
    sub     x1, x23, #1
    clz     x2, x1
    mov     x24, #64
    sub     x2, x24, x2
    mov     x0, x19
    mov     x1, x23
    movz    x3, #BHW_DIST_TREE
    add     x3, x19, x3
    bl      SYM(mako_bhuff_read_prefix)
    b       .Lbdbt_ret
.Lbdbt_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lbdbt_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_decode_blk_trees

/* i64 mako_bhuff_copy_lits(x0=ws, x1=ilen) -> 0 | err. */
FN_BEGIN mako_bhuff_copy_lits
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    movz    x21, #BHW_STATE
    add     x21, x19, x21
    mov     x0, x21
    mov     x1, #BHS_DST
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    mov     x0, x21
    mov     x1, #BHS_OPOS
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
.Lbcl_loop:
    cbz     x20, .Lbcl_done
    mov     x0, x19
    mov     x1, x19
    mov     x2, #BHUFF_LIT_SYMS
    bl      SYM(mako_bhuff_decode_sym)
    cmp     x0, #0
    b.lt    .Lbcl_ret
    mov     x2, x0
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_batcher_store_u8)
    add     x23, x23, #1
    sub     x20, x20, #1
    b       .Lbcl_loop
.Lbcl_done:
    mov     x0, x21
    mov     x1, #BHS_OPOS
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
.Lbcl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_copy_lits

/* i64 mako_bhuff_exec_copy(x0=ws, x1=clen, x2=dist0, x3=rem) -> clen (>=2) | err. */
FN_BEGIN mako_bhuff_exec_copy
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ws */
    mov     x22, x1                     /* clen >= 2 */
    mov     x20, x2                     /* dist0 */
    cmp     x22, x3
    b.hi    .Lbec_inv
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bhuff_read_dist)
    cmp     x0, #0
    b.lt    .Lbec_ret
    mov     x23, x0                     /* dist */
    movz    x24, #BHW_STATE
    add     x24, x19, x24
    mov     x0, x24
    mov     x1, #BHS_DST
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0
    mov     x0, x24
    mov     x1, #BHS_OPOS
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0
    mov     x0, x24
    mov     x1, #BHS_DCAP
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x25
    mov     x1, x26
    mov     x3, x23
    mov     x4, x22
    bl      SYM(mako_deflate_lz77_copy)
    cmp     x0, #0
    b.lt    .Lbec_ret
    mov     x2, x0
    mov     x0, x24
    mov     x1, #BHS_OPOS
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    b       .Lbec_ret
.Lbec_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbec_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_exec_copy

/* i64 mako_bhuff_decode_cmd_loop(x0=ws) -> 0 | err. */
FN_BEGIN mako_bhuff_decode_cmd_loop
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    movz    x0, #BHW_STATE
    add     x0, x19, x0
    mov     x1, #BHS_MLEN
    bl      SYM(mako_channel_load_u64)
    mov     x20, x0                     /* rem */
.Lbdcl_loop:
    cbz     x20, .Lbdcl_ok
    mov     x0, x19
    movz    x1, #BHW_IC_TREE
    add     x1, x19, x1
    mov     x2, #BHUFF_IC_SYMS
    bl      SYM(mako_bhuff_decode_sym)
    cmp     x0, #0
    b.lt    .Lbdcl_ret
    bl      SYM(mako_brotli_decode_ic_sym)
    cmp     x0, #0
    b.lt    .Lbdcl_ret
    lsr     x21, x0, #16                /* dist0 */
    and     x22, x0, #0xff              /* ccode */
    lsr     x0, x0, #8
    and     x0, x0, #0xff
    bl      SYM(mako_brotli_decode_insert_len)
    cmp     x0, #0
    b.lt    .Lbdcl_ret
    and     x23, x0, #0xffff
    lsr     x1, x0, #16
    mov     x0, x19
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbdcl_ret
    add     x23, x23, x0                /* ilen */
    mov     x0, x22
    bl      SYM(mako_brotli_decode_copy_len)
    cmp     x0, #0
    b.lt    .Lbdcl_ret
    and     x24, x0, #0xffff
    lsr     x1, x0, #16
    mov     x0, x19
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbdcl_ret
    add     x24, x24, x0                /* clen >= 2 */
    cmp     x23, x20
    b.hi    .Lbdcl_inv
    cbz     x23, .Lbdcl_copy
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bhuff_copy_lits)
    cmp     x0, #0
    b.lt    .Lbdcl_ret
    sub     x20, x20, x23
    cbz     x20, .Lbdcl_ok
.Lbdcl_copy:
    mov     x0, x19
    mov     x1, x24
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_bhuff_exec_copy)
    cmp     x0, #0
    b.lt    .Lbdcl_ret
    sub     x20, x20, x0
    b       .Lbdcl_loop
.Lbdcl_ok:
    mov     x0, #0
    b       .Lbdcl_ret
.Lbdcl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdcl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_decode_cmd_loop

/* void mako_bhuff_init_state(ws, src, slen, dst, dcap, bpos, bbuf, bnb) (leaf init). */
FN_BEGIN mako_bhuff_init_state
    movz    x8, #BHW_DRING
    add     x8, x0, x8
    mov     x9, #16
    str     x9, [x8, #0]
    mov     x9, #15
    str     x9, [x8, #8]
    mov     x9, #11
    str     x9, [x8, #16]
    mov     x9, #4
    str     x9, [x8, #24]
    movz    x8, #BHW_STATE
    add     x8, x0, x8
    stp     x1, x2, [x8, #BHS_SRC]
    stp     x5, x6, [x8, #BHS_BPOS]
    stp     x7, x3, [x8, #BHS_BNB]
    stp     x4, xzr, [x8, #BHS_DCAP]
    stp     xzr, xzr, [x8, #BHS_MLEN]
    stp     xzr, xzr, [x8, #BHS_NDIRECT]
    stp     xzr, xzr, [x8, #BHS_DRING_IDX]
    ret
FN_END mako_bhuff_init_state

/* i64 mako_bhuff_run_uncomp(x0=ws) -> 0 | err. */
FN_BEGIN mako_bhuff_run_uncomp
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    movz    x20, #BHW_STATE
    add     x20, x19, x20
    bl      SYM(mako_bhuff_load_br)
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
    mov     x24, x4
    mov     x0, x20
    mov     x1, #BHS_DST
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0
    mov     x0, x20
    mov     x1, #BHS_OPOS
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0
    mov     x0, x20
    mov     x1, #BHS_DCAP
    bl      SYM(mako_channel_load_u64)
    mov     x27, x0
    mov     x0, x20
    mov     x1, #BHS_MLEN
    bl      SYM(mako_channel_load_u64)
    cmp     x26, x27
    b.hi    .Lbru_full
    sub     x7, x27, x26
    cmp     x0, x7
    b.hi    .Lbru_full
    mov     x6, x0
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    mov     x5, x26
    bl      SYM(mako_brotli_decode_uncomp_blk)
    cmp     x0, #0
    b.lt    .Lbru_ret
    mov     x26, x0
    mov     x23, x1
    mov     x0, x20
    mov     x1, #BHS_OPOS
    mov     x2, x26
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, x23
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_bhuff_store_br)
    mov     x0, #0
    b       .Lbru_ret
.Lbru_full:
    mov     x0, #MAKO_ERR_FULL
.Lbru_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bhuff_run_uncomp

/* i64 mako_brotli_decompress_huff(src, slen, dst, dcap, ws) -> decoded_len | err. */
FN_BEGIN mako_brotli_decompress_huff
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    bl      SYM(mako_brotli_read_header)
    cmp     x0, #0
    b.lt    .Lbdh_ret
    mov     x5, x1
    mov     x6, x2
    mov     x7, x3
    mov     x0, x23
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_bhuff_init_state)
    movz    x24, #BHW_STATE
    add     x24, x23, x24
    lsl     x27, x20, #1
    add     x27, x27, #1
.Lbdh_loop:
    cbz     x27, .Lbdh_inv
    sub     x27, x27, #1
    mov     x0, x23
    bl      SYM(mako_bhuff_read_blk_hdr)
    cmp     x0, #0
    b.lt    .Lbdh_ret
    cbz     x0, .Lbdh_done
    mov     x25, x0
    cmp     x25, #3
    b.eq    .Lbdh_chk_last
    mov     x0, x24
    mov     x1, #BHS_OPOS
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0
    mov     x0, x24
    mov     x1, #BHS_MLEN
    bl      SYM(mako_channel_load_u64)
    sub     x1, x22, x26
    cmp     x0, x1
    b.hi    .Lbdh_full
    cmp     x25, #2
    b.eq    .Lbdh_uncomp
    mov     x0, x23
    bl      SYM(mako_bhuff_decode_blk_trees)
    cmp     x0, #0
    b.lt    .Lbdh_ret
    mov     x0, x23
    bl      SYM(mako_bhuff_decode_cmd_loop)
    cmp     x0, #0
    b.lt    .Lbdh_ret
    b       .Lbdh_chk_last
.Lbdh_uncomp:
    mov     x0, x23
    bl      SYM(mako_bhuff_run_uncomp)
    cmp     x0, #0
    b.lt    .Lbdh_ret
.Lbdh_chk_last:
    mov     x0, x24
    mov     x1, #BHS_ISLAST
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbdh_loop
.Lbdh_done:
    mov     x0, x24
    mov     x1, #BHS_OPOS
    bl      SYM(mako_channel_load_u64)
    b       .Lbdh_ret
.Lbdh_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lbdh_ret
.Lbdh_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdh_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_brotli_decompress_huff

/* i64 mako_brotli_channel_decompress_huff(src, slen, dst, dcap, ws) -> decoded_len | err. */
FN_BEGIN mako_brotli_channel_decompress_huff
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x1, .Lbcdh_inv
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x1, #0
    bl      SYM(mako_batcher_load_u8)
    cmp     x0, #1
    b.ne    .Lbcdh_inv
    add     x0, x19, #1
    sub     x1, x20, #1
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_brotli_decompress_huff)
    b       .Lbcdh_ret
.Lbcdh_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbcdh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_brotli_channel_decompress_huff
