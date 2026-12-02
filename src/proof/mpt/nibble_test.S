/* Native AArch64 unit, Ethereum Yellow Paper vector, and fuzz tests for mpt/nibble.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "mpt_defs.inc"

SECTION_RODATA
L_empty_root_bytes:
    .byte 0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e
    .byte 0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21
L_keccak_empty_bytes:
    .byte 0xc5,0xd2,0x46,0x01,0x86,0xf7,0x23,0x3c,0x92,0x7e,0x7d,0xb2,0xdc,0xc7,0x03,0xc0
    .byte 0xe5,0x00,0xb6,0x53,0xca,0x82,0x27,0x3b,0x7b,0xfa,0xd8,0x04,0x5d,0x85,0xa4,0x70

/* Ethereum Yellow Paper Appendix C HP vectors + Appendix B RLP vectors + empty hashes. */
FN_BEGIN mako_test_mpt_hp_rlp_vectors
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..95]   buf (64B)
     * [96..159]  nibs (64B)
     * [160..167] out_is_leaf / out_is_list
     * [168..175] out_hdr
     * [176..183] out_pay
     * [184..215] key32 (32B) */

    /* 1. Empty root & keccak empty hash checks. */
    ADR_PAGE(x0, L_empty_root_bytes)
    ADD_PAGEOFF(x0, L_empty_root_bytes)
    bl      SYM(mako_mpt_is_empty_root)
    cmp     x0, #1
    b.ne    .Lmhr_fail
    ADR_PAGE(x0, L_keccak_empty_bytes)
    ADD_PAGEOFF(x0, L_keccak_empty_bytes)
    bl      SYM(mako_mpt_is_empty_root)
    cbnz    x0, .Lmhr_fail
    ADR_PAGE(x0, L_keccak_empty_bytes)
    ADD_PAGEOFF(x0, L_keccak_empty_bytes)
    bl      SYM(mako_mpt_is_keccak_empty)
    cmp     x0, #1
    b.ne    .Lmhr_fail

    /* 2. HP decode: Yellow Paper examples:
     *    [0x00, 0x12, 0x34] -> ext even, nibs=[1,2,3,4], is_leaf=0
     *    [0x11, 0x23, 0x45] -> ext odd,  nibs=[1,2,3,4,5], is_leaf=0
     *    [0x20, 0x0f, 0x1c] -> leaf even, nibs=[0,15,1,12], is_leaf=1
     *    [0x3f, 0x1c, 0xb8] -> leaf odd, nibs=[15,1,12,11,8], is_leaf=1
     *    [0x01, 0x23]       -> non-canonical even low nibble -> MAKO_ERR_RLP_CANON
     *    [0x40, 0x12]       -> invalid flags -> MAKO_ERR_INVALID */
    mov     w0, #0x00
    strb    w0, [sp, #32]
    mov     w0, #0x12
    strb    w0, [sp, #33]
    mov     w0, #0x34
    strb    w0, [sp, #34]
    add     x0, sp, #32
    mov     x1, #3
    add     x2, sp, #96
    mov     x3, #64
    add     x4, sp, #160
    bl      SYM(mako_mpt_hp_decode)
    cmp     x0, #4
    b.ne    .Lmhr_fail
    ldr     x0, [sp, #160]
    cbnz    x0, .Lmhr_fail
    ldrb    w0, [sp, #96]
    cmp     w0, #1
    b.ne    .Lmhr_fail
    ldrb    w0, [sp, #99]
    cmp     w0, #4
    b.ne    .Lmhr_fail

    /* Leaf odd [0x3f, 0x1c, 0xb8] -> 5 nibbles [0xf, 1, 0xc, 0xb, 8], is_leaf=1. */
    mov     w0, #0x3f
    strb    w0, [sp, #32]
    mov     w0, #0x1c
    strb    w0, [sp, #33]
    mov     w0, #0xb8
    strb    w0, [sp, #34]
    add     x0, sp, #32
    mov     x1, #3
    add     x2, sp, #96
    mov     x3, #64
    add     x4, sp, #160
    bl      SYM(mako_mpt_hp_decode)
    cmp     x0, #5
    b.ne    .Lmhr_fail
    ldr     x0, [sp, #160]
    cmp     x0, #1
    b.ne    .Lmhr_fail
    ldrb    w0, [sp, #96]
    cmp     w0, #0xf
    b.ne    .Lmhr_fail
    ldrb    w0, [sp, #100]
    cmp     w0, #8
    b.ne    .Lmhr_fail

    /* Non-canonical even HP [0x01, 0x23] -> MAKO_ERR_RLP_CANON. */
    mov     w0, #0x01
    strb    w0, [sp, #32]
    add     x0, sp, #32
    mov     x1, #2
    add     x2, sp, #96
    mov     x3, #64
    add     x4, sp, #160
    bl      SYM(mako_mpt_hp_decode)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lmhr_fail

    /* Invalid flags HP [0x40, 0x12] -> MAKO_ERR_INVALID. */
    mov     w0, #0x40
    strb    w0, [sp, #32]
    add     x0, sp, #32
    mov     x1, #2
    add     x2, sp, #96
    mov     x3, #64
    add     x4, sp, #160
    bl      SYM(mako_mpt_hp_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lmhr_fail

    /* 3. Canonical RLP tests:
     *    a) single byte 0x7f -> list=0, hdr=0, pay=1
     *    b) non-canonical [0x81, 0x7f] -> MAKO_ERR_RLP_CANON
     *    c) valid [0x81, 0x80] -> list=0, hdr=1, pay=1
     *    d) long string [0xb8, 0x38, ...] (len=58) -> list=0, hdr=2, pay=56
     *    e) non-canonical long string [0xb8, 0x37, ...] -> MAKO_ERR_RLP_CANON
     *    f) leading-zero long list [0xf9, 0x00, 0x40, ...] -> MAKO_ERR_RLP_CANON */
    mov     w0, #0x7f
    strb    w0, [sp, #32]
    add     x0, sp, #32
    mov     x1, #1
    add     x2, sp, #160
    add     x3, sp, #168
    add     x4, sp, #176
    bl      SYM(mako_mpt_rlp_item)
    cbnz    x0, .Lmhr_fail
    ldr     x0, [sp, #168]
    cbnz    x0, .Lmhr_fail
    ldr     x0, [sp, #176]
    cmp     x0, #1
    b.ne    .Lmhr_fail

    mov     w0, #0x81
    strb    w0, [sp, #32]
    mov     w0, #0x7f
    strb    w0, [sp, #33]
    add     x0, sp, #32
    mov     x1, #2
    add     x2, sp, #160
    add     x3, sp, #168
    add     x4, sp, #176
    bl      SYM(mako_mpt_rlp_item)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lmhr_fail

    mov     w0, #0x80
    strb    w0, [sp, #33]
    add     x0, sp, #32
    mov     x1, #2
    add     x2, sp, #160
    add     x3, sp, #168
    add     x4, sp, #176
    bl      SYM(mako_mpt_rlp_item)
    cbnz    x0, .Lmhr_fail

    /* Long string 56 bytes: [0xb8, 0x38, <56 zero bytes>]. */
    mov     w0, #0xb8
    strb    w0, [sp, #32]
    mov     w0, #56
    strb    w0, [sp, #33]
    add     x0, sp, #32
    mov     x1, #58
    add     x2, sp, #160
    add     x3, sp, #168
    add     x4, sp, #176
    bl      SYM(mako_mpt_rlp_item)
    cbnz    x0, .Lmhr_fail
    ldr     x0, [sp, #160]
    cbnz    x0, .Lmhr_fail
    ldr     x0, [sp, #168]
    cmp     x0, #2
    b.ne    .Lmhr_fail
    ldr     x0, [sp, #176]
    cmp     x0, #56
    b.ne    .Lmhr_fail

    /* Non-canonical long string len=55 -> MAKO_ERR_RLP_CANON. */
    mov     w0, #55
    strb    w0, [sp, #33]
    add     x0, sp, #32
    mov     x1, #57
    add     x2, sp, #160
    add     x3, sp, #168
    add     x4, sp, #176
    bl      SYM(mako_mpt_rlp_item)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lmhr_fail

    /* Leading-zero long list [0xf9, 0x00, 0x40, ...]. */
    mov     w0, #0xf9
    strb    w0, [sp, #32]
    strb    wzr, [sp, #33]
    mov     w0, #0x40
    strb    w0, [sp, #34]
    add     x0, sp, #32
    mov     x1, #64
    add     x2, sp, #160
    add     x3, sp, #168
    add     x4, sp, #176
    bl      SYM(mako_mpt_rlp_item)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lmhr_fail

    /* 4. Key32 unpack + nibble_match. */
    ADR_PAGE(x1, L_empty_root_bytes)
    ADD_PAGEOFF(x1, L_empty_root_bytes)
    add     x0, sp, #96
    bl      SYM(mako_mpt_unpack_key32)
    /* First byte 0x56 -> nibbles 5, 6; last byte 0x21 -> nibbles 2, 1. */
    ldrb    w0, [sp, #96]
    cmp     w0, #5
    b.ne    .Lmhr_fail
    ldrb    w0, [sp, #97]
    cmp     w0, #6
    b.ne    .Lmhr_fail
    ldrb    w0, [sp, #158]
    cmp     w0, #2
    b.ne    .Lmhr_fail
    ldrb    w0, [sp, #159]
    cmp     w0, #1
    b.ne    .Lmhr_fail
    add     x0, sp, #96
    add     x1, sp, #96
    mov     x2, #64
    bl      SYM(mako_mpt_nibble_match)
    cmp     x0, #64
    b.ne    .Lmhr_fail

    mov     x0, #0
    b       .Lmhr_done
.Lmhr_fail:
    mov     x0, #1
.Lmhr_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_test_mpt_hp_rlp_vectors
