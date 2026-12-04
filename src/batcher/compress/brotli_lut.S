/* Pure-AArch64 RFC 7932 Brotli lookup tables & exact codec bijections.
 *
 * Kept in its own small translation unit (206B .rodata total) for fast Z3
 * symbolic verification of Lut0/Lut1/Lut2 context lookup (RFC 7932 §7.1),
 * block-length codes (§6), and insert/copy/IC/distance encoders (§4–§5).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

.text

/* u64 mako_bhuff_lut0(u64 x) -> RFC 7932 §7.1 Lut0[x & 0xff] in [0, 60]. */
FN_BEGIN mako_bhuff_lut0
    and     x0, x0, #0xff
    cmp     x0, #128
    b.hs    .Lbl0_hi
    adrp    x1, L_bhuff_lut0@PAGE
    add     x1, x1, L_bhuff_lut0@PAGEOFF
    ldrb    w0, [x1, x0]
    ret
.Lbl0_hi:
    lsr     x1, x0, #5
    and     x1, x1, #2
    and     x0, x0, #1
    orr     x0, x0, x1
    ret
FN_END mako_bhuff_lut0

/* u64 mako_bhuff_lut1(u64 x) -> RFC 7932 §7.1 Lut1[x & 0xff] in [0, 3]. */
FN_BEGIN mako_bhuff_lut1
    and     x0, x0, #0xff
    cmp     x0, #32
    b.ls    .Lbl1_0
    cmp     x0, #47
    b.ls    .Lbl1_1
    cmp     x0, #57
    b.ls    .Lbl1_2
    cmp     x0, #64
    b.ls    .Lbl1_1
    cmp     x0, #90
    b.ls    .Lbl1_2
    cmp     x0, #96
    b.ls    .Lbl1_1
    cmp     x0, #122
    b.ls    .Lbl1_3
    cmp     x0, #126
    b.ls    .Lbl1_1
    cmp     x0, #223
    b.ls    .Lbl1_0
.Lbl1_2:
    mov     x0, #2
    ret
.Lbl1_0:
    mov     x0, #0
    ret
.Lbl1_1:
    mov     x0, #1
    ret
.Lbl1_3:
    mov     x0, #3
    ret
FN_END mako_bhuff_lut1

/* u64 mako_bhuff_lut2(u64 x) -> RFC 7932 §7.1 Lut2[x & 0xff] in [0, 7]. */
FN_BEGIN mako_bhuff_lut2
    and     x0, x0, #0xff
    cbz     x0, .Lbl2_0
    cmp     x0, #15
    b.ls    .Lbl2_1
    cmp     x0, #63
    b.ls    .Lbl2_2
    cmp     x0, #127
    b.ls    .Lbl2_3
    cmp     x0, #191
    b.ls    .Lbl2_4
    cmp     x0, #239
    b.ls    .Lbl2_5
    cmp     x0, #254
    b.ls    .Lbl2_6
    mov     x0, #7
    ret
.Lbl2_0:
    mov     x0, #0
    ret
.Lbl2_1:
    mov     x0, #1
    ret
.Lbl2_2:
    mov     x0, #2
    ret
.Lbl2_3:
    mov     x0, #3
    ret
.Lbl2_4:
    mov     x0, #4
    ret
.Lbl2_5:
    mov     x0, #5
    ret
.Lbl2_6:
    mov     x0, #6
    ret
FN_END mako_bhuff_lut2

/* u64 mako_bhuff_lit_ctx(u64 mode, u64 p1, u64 p2) -> context ID in [0, 63]. */
FN_BEGIN mako_bhuff_lit_ctx
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    and     x19, x0, #3
    and     x20, x1, #0xff
    and     x21, x2, #0xff
    cbz     x19, .Lblc_lsb6
    cmp     x19, #1
    b.eq    .Lblc_msb6
    cmp     x19, #2
    b.eq    .Lblc_utf8
    /* mode == 3: Signed = (Lut2[p1] << 3) | Lut2[p2] */
    mov     x0, x20
    bl      SYM(mako_bhuff_lut2)
    lsl     x22, x0, #3
    mov     x0, x21
    bl      SYM(mako_bhuff_lut2)
    orr     x0, x22, x0
    b       .Lblc_ret
.Lblc_lsb6:
    and     x0, x20, #0x3f
    b       .Lblc_ret
.Lblc_msb6:
    lsr     x0, x20, #2
    b       .Lblc_ret
.Lblc_utf8:
    mov     x0, x20
    bl      SYM(mako_bhuff_lut0)
    mov     x22, x0
    mov     x0, x21
    bl      SYM(mako_bhuff_lut1)
    orr     x0, x22, x0
.Lblc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bhuff_lit_ctx

/* i64 mako_bhuff_blen_decode(u64 code) -> (eb << 32) | base, or MAKO_ERR_INVALID. */
FN_BEGIN mako_bhuff_blen_decode
    cmp     x0, #26
    b.hs    .Lbbld_inv
    adrp    x1, L_bhuff_blen_base@PAGE
    add     x1, x1, L_bhuff_blen_base@PAGEOFF
    ldrh    w2, [x1, x0, lsl #1]
    adrp    x3, L_bhuff_blen_eb@PAGE
    add     x3, x3, L_bhuff_blen_eb@PAGEOFF
    ldrb    w4, [x3, x0]
    orr     x0, x2, x4, lsl #32
    ret
.Lbbld_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bhuff_blen_decode

/* i64 mako_bhuff_encode_dist(u64 dist) -> (dsym<<32)|(ndb<<24)|extra (1<=dist<=65532). */
FN_BEGIN mako_bhuff_encode_dist
    cbz     x0, .Lbed_inv
    movz    x1, #65532
    cmp     x0, x1
    b.hi    .Lbed_inv
    add     x2, x0, #3                  /* v = dist + 3 in [4, 65535] */
    clz     x3, x2
    mov     x4, #62
    sub     x4, x4, x3                  /* ndb = msb - 1 in [1, 14] */
    lsr     x5, x2, x4
    and     x5, x5, #1                  /* h = (v >> ndb) & 1 */
    sub     x6, x4, #1
    lsl     x6, x6, #1
    orr     x6, x6, x5
    add     x6, x6, #16                 /* dsym in [16, 43] */
    add     x7, x5, #2
    lsl     x7, x7, x4
    sub     x8, x2, x7                  /* extra in [0, (1<<ndb)-1] */
    orr     x0, x8, x4, lsl #24
    orr     x0, x0, x6, lsl #32
    ret
.Lbed_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bhuff_encode_dist

/* i64 mako_bhuff_encode_ilen(u64 ilen) -> (icode<<32)|(eb<<24)|extra (0<=ilen<=32768). */
FN_BEGIN mako_bhuff_encode_ilen
    movz    x1, #32768
    cmp     x0, x1
    b.hi    .Lbeil_inv
    cmp     x0, #6
    b.lo    .Lbeil_direct
    cmp     x0, #130
    b.lo    .Lbeil_mid
    movz    x1, #2114
    cmp     x0, x1
    b.lo    .Lbeil_hi
    movz    x1, #6210
    cmp     x0, x1
    b.lo    .Lbeil_21
    movz    x1, #22594
    cmp     x0, x1
    b.lo    .Lbeil_22
    sub     x2, x0, x1                  /* extra = ilen - 22594 */
    mov     x3, #24
    mov     x4, #23
    b       .Lbeil_pack
.Lbeil_direct:
    lsl     x0, x0, #32
    ret
.Lbeil_mid:
    sub     x2, x0, #2                  /* v = ilen - 2 in [4, 127] */
    clz     x3, x2
    mov     x5, #62
    sub     x3, x5, x3                  /* eb in [1, 5] */
    lsr     x5, x2, x3
    and     x5, x5, #1                  /* h */
    lsl     x4, x3, #1
    add     x4, x4, #4
    orr     x4, x4, x5                  /* icode in [6, 15] */
    add     x6, x5, #2
    lsl     x6, x6, x3
    sub     x2, x2, x6                  /* extra */
    b       .Lbeil_pack
.Lbeil_hi:
    sub     x2, x0, #66                 /* v in [64, 2047] */
    clz     x3, x2
    mov     x5, #63
    sub     x3, x5, x3                  /* eb in [6, 10] */
    add     x4, x3, #10                 /* icode in [16, 20] */
    mov     x6, #1
    lsl     x6, x6, x3
    sub     x2, x2, x6
    b       .Lbeil_pack
.Lbeil_21:
    movz    x1, #2114
    sub     x2, x0, x1
    mov     x3, #12
    mov     x4, #21
    b       .Lbeil_pack
.Lbeil_22:
    movz    x1, #6210
    sub     x2, x0, x1
    mov     x3, #14
    mov     x4, #22
.Lbeil_pack:
    orr     x0, x2, x3, lsl #24
    orr     x0, x0, x4, lsl #32
    ret
.Lbeil_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bhuff_encode_ilen

/* i64 mako_bhuff_encode_clen(u64 clen) -> (ccode<<32)|(eb<<24)|extra (2<=clen<=65536). */
FN_BEGIN mako_bhuff_encode_clen
    cmp     x0, #2
    b.lo    .Lbecl_inv
    movz    x1, #0x0001, lsl #16        /* 65536 */
    cmp     x0, x1
    b.hi    .Lbecl_inv
    cmp     x0, #10
    b.lo    .Lbecl_direct
    cmp     x0, #134
    b.lo    .Lbecl_mid
    movz    x1, #2118
    cmp     x0, x1
    b.lo    .Lbecl_hi
    sub     x2, x0, x1
    mov     x3, #24
    mov     x4, #23
    b       .Lbecl_pack
.Lbecl_direct:
    sub     x0, x0, #2
    lsl     x0, x0, #32
    ret
.Lbecl_mid:
    sub     x2, x0, #6                  /* v in [4, 127] */
    clz     x3, x2
    mov     x5, #62
    sub     x3, x5, x3                  /* eb in [1, 5] */
    lsr     x5, x2, x3
    and     x5, x5, #1                  /* h */
    lsl     x4, x3, #1
    add     x4, x4, #6
    orr     x4, x4, x5                  /* ccode in [8, 17] */
    add     x6, x5, #2
    lsl     x6, x6, x3
    sub     x2, x2, x6
    b       .Lbecl_pack
.Lbecl_hi:
    sub     x2, x0, #70                 /* v in [64, 2047] */
    clz     x3, x2
    mov     x5, #63
    sub     x3, x5, x3                  /* eb in [6, 10] */
    add     x4, x3, #12                 /* ccode in [18, 22] */
    mov     x6, #1
    lsl     x6, x6, x3
    sub     x2, x2, x6
.Lbecl_pack:
    orr     x0, x2, x3, lsl #24
    orr     x0, x0, x4, lsl #32
    ret
.Lbecl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bhuff_encode_clen

/* i64 mako_bhuff_encode_ic_full(u64 icode, u64 ccode, u64 dist0) -> sym in [0, 703] | err. */
FN_BEGIN mako_bhuff_encode_ic_full
    cmp     x0, #24
    b.hs    .Lbeic_inv
    cmp     x1, #24
    b.hs    .Lbeic_inv
    cbz     x2, .Lbeic_exp
    cmp     x0, #8
    b.hs    .Lbeic_exp
    cmp     x1, #16
    b.hs    .Lbeic_exp
    lsr     x3, x1, #3                  /* row 0 (cc<8) or 1 (cc<16) */
    b       .Lbeic_combine
.Lbeic_exp:
    lsr     x4, x0, #3                  /* ig in 0..2 */
    lsr     x5, x1, #3                  /* cg in 0..2 */
    add     x6, x4, x4, lsl #1          /* ig * 3 */
    add     x6, x6, x5                  /* idx in 0..8 */
    adrp    x7, L_bhuff_ic_row@PAGE
    add     x7, x7, L_bhuff_ic_row@PAGEOFF
    ldrb    w3, [x7, x6]
.Lbeic_combine:
    and     x4, x0, #7
    and     x5, x1, #7
    lsl     x0, x3, #6
    orr     x0, x0, x4, lsl #3
    orr     x0, x0, x5
    ret
.Lbeic_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bhuff_encode_ic_full

SECTION_RODATA
.p2align 2
/* RFC 7932 §7.1 Lut0[0..127] (128B; [128..255] computed analytically). */
L_bhuff_lut0:
    .byte  0,  0,  0,  0,  0,  0,  0,  0,  0,  4,  4,  0,  0,  4,  0,  0
    .byte  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0
    .byte  8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12
    .byte 44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40, 28, 12
    .byte 12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48
    .byte 52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12
    .byte 12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56
    .byte 60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12,  0

.p2align 1
/* RFC 7932 §6 Block-length code base values (26 x u16 = 52B). */
L_bhuff_blen_base:
    .short     1,     5,     9,    13,    17,    25,    33,    41
    .short    49,    65,    81,    97,   113,   145,   177,   209
    .short   241,   305,   369,   497,   753,  1265,  2289,  4337
    .short  8433, 16625

/* RFC 7932 §6 Block-length extra bit counts (26 x u8 = 26B). */
L_bhuff_blen_eb:
    .byte 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5
    .byte 6, 6, 7, 8, 9, 10, 11, 12, 13, 24

/* RFC 7932 §5 explicit-distance IC matrix rows indexed by ig*3 + cg (9B). */
L_bhuff_ic_row:
    .byte 2, 3, 6, 4, 5, 8, 7, 9, 10
