/* Pure-register lookup helpers for OP Stack / Base hardfork upgrade tables.
 * Zero .rodata keeps Z3 memory arrays clean for O(1) SMT proofs across upgrades.S. */

#include "mako/abi.inc"
#include "mako/errno.inc"

.text

FN_BEGIN mako_upgrade_extra_addr_lo
    cmp     x1, #0
    b.eq    .L_mako_upgrade_extra_addr_lo_0
    cmp     x1, #1
    b.eq    .L_mako_upgrade_extra_addr_lo_1
    cmp     x1, #2
    b.eq    .L_mako_upgrade_extra_addr_lo_2
    cmp     x1, #3
    b.eq    .L_mako_upgrade_extra_addr_lo_3
    cmp     x1, #4
    b.eq    .L_mako_upgrade_extra_addr_lo_4
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.L_mako_upgrade_extra_addr_lo_0:
    movz    x2, #0xdb07
    movk    x2, #0x50e8, lsl #16
    movk    x2, #0xc50f, lsl #32
    movk    x2, #0xd191, lsl #48
    movz    x3, #0x2b85
    movk    x3, #0xfe76, lsl #16
    movk    x3, #0x4de4, lsl #32
    movk    x3, #0x055a, lsl #48
    movz    w4, #0x30e1
    movk    w4, #0xff97, lsl #16
    b       .L_mako_upgrade_extra_addr_lo_st
.L_mako_upgrade_extra_addr_lo_1:
    movz    x2, #0x28b5
    movk    x2, #0x1cd1, lsl #16
    movk    x2, #0x14c1, lsl #32
    movk    x2, #0x26e0, lsl #48
    movz    x3, #0x38f1
    movk    x3, #0x56fe, lsl #16
    movk    x3, #0x4487, lsl #32
    movk    x3, #0xd4c6, lsl #48
    movz    w4, #0xe65c
    movk    w4, #0x7ada, lsl #16
    b       .L_mako_upgrade_extra_addr_lo_st
.L_mako_upgrade_extra_addr_lo_2:
    movz    x2, #0x19a9
    movk    x2, #0x4889, lsl #16
    movk    x2, #0x5451, lsl #32
    movk    x2, #0x7981, lsl #48
    movz    x3, #0x75a0
    movk    x3, #0x6508, lsl #16
    movk    x3, #0x97e7, lsl #32
    movk    x3, #0xa54d, lsl #48
    movz    w4, #0xc099
    movk    w4, #0xc7fa, lsl #16
    b       .L_mako_upgrade_extra_addr_lo_st
.L_mako_upgrade_extra_addr_lo_3:
    movz    x2, #0x25ff
    movk    x2, #0x9764, lsl #16
    movk    x2, #0x1dd6, lsl #32
    movk    x2, #0x71cd, lsl #48
    movz    x3, #0xe9a9
    movk    x3, #0x43ff, lsl #16
    movk    x3, #0x7c96, lsl #32
    movk    x3, #0xfd13, lsl #48
    movz    w4, #0xf7e1
    movk    w4, #0x122d, lsl #16
    b       .L_mako_upgrade_extra_addr_lo_st
.L_mako_upgrade_extra_addr_lo_4:
    movz    x2, #0xe593
    movk    x2, #0x197a, lsl #16
    movk    x2, #0x5464, lsl #32
    movk    x2, #0x91cb, lsl #48
    movz    x3, #0x9391
    movk    x3, #0x99fa, lsl #16
    movk    x3, #0xf146, lsl #32
    movk    x3, #0x4349, lsl #48
    movz    w4, #0x73cf
    movk    w4, #0x4538, lsl #16
    b       .L_mako_upgrade_extra_addr_lo_st
.L_mako_upgrade_extra_addr_lo_st:
    str     x2, [x0, #0]
    str     x3, [x0, #8]
    str     w4, [x0, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_upgrade_extra_addr_lo

FN_BEGIN mako_upgrade_extra_addr_hi
    cmp     x1, #5
    b.eq    .L_mako_upgrade_extra_addr_hi_5
    cmp     x1, #6
    b.eq    .L_mako_upgrade_extra_addr_hi_6
    cmp     x1, #7
    b.eq    .L_mako_upgrade_extra_addr_hi_7
    cmp     x1, #8
    b.eq    .L_mako_upgrade_extra_addr_hi_8
    cmp     x1, #9
    b.eq    .L_mako_upgrade_extra_addr_hi_9
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.L_mako_upgrade_extra_addr_hi_5:
    movz    x2, #0xa24f
    movk    x2, #0x8cbe, lsl #16
    movk    x2, #0x15d4, lsl #32
    movk    x2, #0x0304, lsl #48
    movz    x3, #0x187f
    movk    x3, #0xbc38, lsl #16
    movk    x3, #0xbce3, lsl #32
    movk    x3, #0x3bc9, lsl #48
    movz    w4, #0x8fc6
    movk    w4, #0x37f5, lsl #16
    b       .L_mako_upgrade_extra_addr_hi_st
.L_mako_upgrade_extra_addr_hi_6:
    movz    x2, #0xa43b
    movk    x2, #0x7f00, lsl #16
    movk    x2, #0x925c, lsl #32
    movk    x2, #0xbb2f, lsl #48
    movz    x3, #0xc433
    movk    x3, #0xb454, lsl #16
    movk    x3, #0xa71e, lsl #32
    movk    x3, #0xf1a1, lsl #48
    movz    w4, #0x831e
    movk    w4, #0x2cdf, lsl #16
    b       .L_mako_upgrade_extra_addr_hi_st
.L_mako_upgrade_extra_addr_hi_7:
    movz    x2, #0x1d4f
    movk    x2, #0xc6b3, lsl #16
    movk    x2, #0xd2ab, lsl #32
    movk    x2, #0xba50, lsl #48
    movz    x3, #0xe086
    movk    x3, #0x8492, lsl #16
    movk    x3, #0xa871, lsl #32
    movk    x3, #0xdbf7, lsl #48
    movz    w4, #0xfd3a
    movk    w4, #0xf188, lsl #16
    b       .L_mako_upgrade_extra_addr_hi_st
.L_mako_upgrade_extra_addr_hi_8:
    movz    x2, #0x790b
    movk    x2, #0x869c, lsl #16
    movk    x2, #0x9da4, lsl #32
    movk    x2, #0xb9ee, lsl #48
    movz    x3, #0x0204
    movk    x3, #0x1f69, lsl #16
    movk    x3, #0x4110, lsl #32
    movk    x3, #0x3aaa, lsl #48
    movz    w4, #0xd3f2
    movk    w4, #0x75c8, lsl #16
    b       .L_mako_upgrade_extra_addr_hi_st
.L_mako_upgrade_extra_addr_hi_9:
    movz    x2, #0x6234
    movk    x2, #0x3a41, lsl #16
    movk    x2, #0x60f4, lsl #32
    movk    x2, #0x9890, lsl #48
    movz    x3, #0xe2e1
    movk    x3, #0x497a, lsl #16
    movk    x3, #0x550f, lsl #32
    movk    x3, #0x264f, lsl #48
    movz    w4, #0x1302
    movk    w4, #0x85d6, lsl #16
    b       .L_mako_upgrade_extra_addr_hi_st
.L_mako_upgrade_extra_addr_hi_st:
    str     x2, [x0, #0]
    str     x3, [x0, #8]
    str     w4, [x0, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_upgrade_extra_addr_hi

FN_BEGIN mako_upgrade_extra_addr
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #5
    b.hs    .L_ea_hi
    bl      SYM(mako_upgrade_extra_addr_lo)
    b       .L_ea_done
.L_ea_hi:
    bl      SYM(mako_upgrade_extra_addr_hi)
.L_ea_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_upgrade_extra_addr

FN_BEGIN mako_upgrade_tx_meta_0
    cmp     x0, #0
    b.eq    .L_mako_upgrade_tx_meta_0_0
    cmp     x0, #1
    b.eq    .L_mako_upgrade_tx_meta_0_1
    cmp     x0, #2
    b.eq    .L_mako_upgrade_tx_meta_0_2
    cmp     x0, #3
    b.eq    .L_mako_upgrade_tx_meta_0_3
    cmp     x0, #4
    b.eq    .L_mako_upgrade_tx_meta_0_4
    cmp     x0, #5
    b.eq    .L_mako_upgrade_tx_meta_0_5
    cmp     x0, #6
    b.eq    .L_mako_upgrade_tx_meta_0_6
    cmp     x0, #7
    b.eq    .L_mako_upgrade_tx_meta_0_7
    mov     x0, #0
    mov     x1, #0
    ret
.L_mako_upgrade_tx_meta_0_0:
    movz    x0, #0xb8d8
    movk    x0, #0x0005, lsl #16
    movz    x1, #0x0002
    ret
.L_mako_upgrade_tx_meta_0_1:
    movz    x0, #0x4240
    movk    x0, #0x000f, lsl #16
    movz    x1, #0x0102
    movk    x1, #0x0100, lsl #32
    ret
.L_mako_upgrade_tx_meta_0_2:
    movz    x0, #0xc350
    movz    x1, #0x0b01, lsl #16
    movk    x1, #0x0001, lsl #32
    ret
.L_mako_upgrade_tx_meta_0_3:
    movz    x0, #0xc350
    movz    x1, #0x0901, lsl #16
    movk    x1, #0x0101, lsl #32
    ret
.L_mako_upgrade_tx_meta_0_4:
    movz    x0, #0x3880
    movk    x0, #0x0001, lsl #16
    movz    x1, #0x0001
    movk    x1, #0x0901, lsl #16
    movk    x1, #0x0002, lsl #32
    ret
.L_mako_upgrade_tx_meta_0_5:
    movz    x0, #0xd090
    movk    x0, #0x0003, lsl #16
    movz    x1, #0x0803
    movk    x1, #0x0200, lsl #32
    ret
.L_mako_upgrade_tx_meta_0_6:
    movz    x0, #0x2010
    movk    x0, #0x0016, lsl #16
    movz    x1, #0x0202
    movk    x1, #0x0300, lsl #32
    ret
.L_mako_upgrade_tx_meta_0_7:
    movz    x0, #0xc350
    movz    x1, #0x0901, lsl #16
    movk    x1, #0x0201, lsl #32
    ret
FN_END mako_upgrade_tx_meta_0

FN_BEGIN mako_upgrade_tx_meta_1
    cmp     x0, #8
    b.eq    .L_mako_upgrade_tx_meta_1_8
    cmp     x0, #9
    b.eq    .L_mako_upgrade_tx_meta_1_9
    cmp     x0, #10
    b.eq    .L_mako_upgrade_tx_meta_1_10
    cmp     x0, #11
    b.eq    .L_mako_upgrade_tx_meta_1_11
    cmp     x0, #12
    b.eq    .L_mako_upgrade_tx_meta_1_12
    cmp     x0, #13
    b.eq    .L_mako_upgrade_tx_meta_1_13
    cmp     x0, #14
    b.eq    .L_mako_upgrade_tx_meta_1_14
    mov     x0, #0
    mov     x1, #0
    ret
.L_mako_upgrade_tx_meta_1_8:
    movz    x0, #0x5f90
    movk    x0, #0x0001, lsl #16
    movz    x1, #0x0001
    movk    x1, #0x0901, lsl #16
    movk    x1, #0x0102, lsl #32
    ret
.L_mako_upgrade_tx_meta_1_9:
    movz    x0, #0x7c28
    movk    x0, #0x0006, lsl #16
    movz    x1, #0x0302
    movk    x1, #0x0400, lsl #32
    ret
.L_mako_upgrade_tx_meta_1_10:
    movz    x0, #0xcba8
    movk    x0, #0x0018, lsl #16
    movz    x1, #0x0402
    movk    x1, #0x0500, lsl #32
    ret
.L_mako_upgrade_tx_meta_1_11:
    movz    x0, #0xa120
    movk    x0, #0x0007, lsl #16
    movz    x1, #0x0502
    movk    x1, #0x0600, lsl #32
    ret
.L_mako_upgrade_tx_meta_1_12:
    movz    x0, #0xc350
    movz    x1, #0x0b01, lsl #16
    movk    x1, #0x0301, lsl #32
    ret
.L_mako_upgrade_tx_meta_1_13:
    movz    x0, #0xc350
    movz    x1, #0x0901, lsl #16
    movk    x1, #0x0401, lsl #32
    ret
.L_mako_upgrade_tx_meta_1_14:
    movz    x0, #0xc350
    movz    x1, #0x1501, lsl #16
    movk    x1, #0x0501, lsl #32
    ret
FN_END mako_upgrade_tx_meta_1

FN_BEGIN mako_upgrade_tx_meta_2
    cmp     x0, #15
    b.eq    .L_mako_upgrade_tx_meta_2_15
    cmp     x0, #16
    b.eq    .L_mako_upgrade_tx_meta_2_16
    cmp     x0, #17
    b.eq    .L_mako_upgrade_tx_meta_2_17
    cmp     x0, #18
    b.eq    .L_mako_upgrade_tx_meta_2_18
    cmp     x0, #19
    b.eq    .L_mako_upgrade_tx_meta_2_19
    cmp     x0, #20
    b.eq    .L_mako_upgrade_tx_meta_2_20
    cmp     x0, #21
    b.eq    .L_mako_upgrade_tx_meta_2_21
    mov     x0, #0
    mov     x1, #0
    ret
.L_mako_upgrade_tx_meta_2_15:
    movz    x0, #0x5f90
    movk    x0, #0x0001, lsl #16
    movz    x1, #0x0001
    movk    x1, #0x0901, lsl #16
    movk    x1, #0x0202, lsl #32
    ret
.L_mako_upgrade_tx_meta_2_16:
    movz    x0, #0xd090
    movk    x0, #0x0003, lsl #16
    movz    x1, #0x0903
    movk    x1, #0x0700, lsl #32
    ret
.L_mako_upgrade_tx_meta_2_17:
    movz    x0, #0xd353
    movk    x0, #0x0006, lsl #16
    movz    x1, #0x0602
    movk    x1, #0x0800, lsl #32
    ret
.L_mako_upgrade_tx_meta_2_18:
    movz    x0, #0xc350
    movz    x1, #0x0b01, lsl #16
    movk    x1, #0x0601, lsl #32
    ret
.L_mako_upgrade_tx_meta_2_19:
    movz    x0, #0xb6ba
    movk    x0, #0x001a, lsl #16
    movz    x1, #0x0702
    movk    x1, #0x0900, lsl #32
    ret
.L_mako_upgrade_tx_meta_2_20:
    movz    x0, #0xc350
    movz    x1, #0x0901, lsl #16
    movk    x1, #0x0701, lsl #32
    ret
.L_mako_upgrade_tx_meta_2_21:
    movz    x0, #0x5f90
    movk    x0, #0x0001, lsl #16
    movz    x1, #0x0001
    movk    x1, #0x0901, lsl #16
    movk    x1, #0x0302, lsl #32
    ret
FN_END mako_upgrade_tx_meta_2

FN_BEGIN mako_upgrade_tx_meta
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x0, #8
    b.lo    .L_tm_0
    cmp     x0, #15
    b.lo    .L_tm_1
    bl      SYM(mako_upgrade_tx_meta_2)
    b       .L_tm_done
.L_tm_0:
    bl      SYM(mako_upgrade_tx_meta_0)
    b       .L_tm_done
.L_tm_1:
    bl      SYM(mako_upgrade_tx_meta_1)
.L_tm_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_upgrade_tx_meta
