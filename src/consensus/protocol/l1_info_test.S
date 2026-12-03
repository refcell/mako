/* Native AArch64 golden vector (base-ref) + seeded fuzz tests for L1BlockInfo deposit tx. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_RODATA
/* Exact golden RAW_BEDROCK_INFO_TX (260 bytes) from public base/base test_utils.rs. */
L_raw_bedrock:
    .byte 0x01, 0x5d, 0x8e, 0xb9
    .fill 24, 1, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x01, 0x17, 0xc4, 0xeb
    .fill 24, 1, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x65, 0x28, 0x03, 0x77
    .fill 24, 1, 0x00
    .byte 0x00, 0x00, 0x00, 0x02, 0x6d, 0x05, 0xd9, 0x53
    .byte 0x39, 0x20, 0x12, 0x03, 0x26, 0x75, 0xbe, 0x9f
    .byte 0x94, 0xaa, 0xe5, 0xab, 0x44, 0x2d, 0xe7, 0x3c
    .byte 0x5f, 0x4f, 0xb1, 0xbf, 0x30, 0xfa, 0x7d, 0xd0
    .byte 0xd2, 0x44, 0x22, 0x39, 0x89, 0x9a, 0x40, 0xfc
    .fill 24, 1, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04
    .fill 12, 1, 0x00
    .byte 0x68, 0x87, 0x24, 0x66, 0x68, 0xa3, 0xb8, 0x7f
    .byte 0x54, 0xde, 0xb3, 0xb9, 0x4b, 0xa4, 0x7a, 0x6f
    .byte 0x63, 0xf3, 0x29, 0x85
    .fill 24, 1, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbc
    .fill 24, 1, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x6f, 0xe0

/* Exact golden RAW_ECOTONE_INFO_TX (164 bytes) from public base/base test_utils.rs. */
L_raw_ecotone:
    .byte 0x44, 0x0a, 0x5e, 0x20
    .byte 0x00, 0x00, 0x05, 0x58, 0x00, 0x0c, 0x5f, 0xc5
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05
    .byte 0x00, 0x00, 0x00, 0x00, 0x66, 0x1c, 0x27, 0x73
    .byte 0x00, 0x00, 0x00, 0x00, 0x01, 0x2b, 0xec, 0x20
    .fill 24, 1, 0x00
    .byte 0x00, 0x00, 0x00, 0x02, 0x6e, 0x9f, 0x10, 0x99
    .fill 24, 1, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    .byte 0x1c, 0x4c, 0x84, 0xc5, 0x07, 0x40, 0x38, 0x6c
    .byte 0x7d, 0xc0, 0x81, 0xef, 0xdd, 0xd6, 0x44, 0x40
    .byte 0x5f, 0x04, 0xcd, 0xe7, 0x3e, 0x30, 0xa2, 0xe3
    .byte 0x81, 0x73, 0x7a, 0xcc, 0xe9, 0xf5, 0xad, 0xd3
    .fill 12, 1, 0x00
    .byte 0x68, 0x87, 0x24, 0x66, 0x68, 0xa3, 0xb8, 0x7f
    .byte 0x54, 0xde, 0xb3, 0xb9, 0x4b, 0xa4, 0x7a, 0x6f
    .byte 0x63, 0xf3, 0x29, 0x85

/* Exact golden RAW_ISTHMUS_INFO_TX (176 bytes) from public base/base test_utils.rs. */
L_raw_isthmus:
    .byte 0x09, 0x89, 0x99, 0xbe
    .byte 0x00, 0x00, 0x05, 0x58, 0x00, 0x0c, 0x5f, 0xc5
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05
    .byte 0x00, 0x00, 0x00, 0x00, 0x66, 0x1c, 0x27, 0x73
    .byte 0x00, 0x00, 0x00, 0x00, 0x01, 0x2b, 0xec, 0x20
    .fill 24, 1, 0x00
    .byte 0x00, 0x00, 0x00, 0x02, 0x6e, 0x9f, 0x10, 0x99
    .fill 24, 1, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    .byte 0x1c, 0x4c, 0x84, 0xc5, 0x07, 0x40, 0x38, 0x6c
    .byte 0x7d, 0xc0, 0x81, 0xef, 0xdd, 0xd6, 0x44, 0x40
    .byte 0x5f, 0x04, 0xcd, 0xe7, 0x3e, 0x30, 0xa2, 0xe3
    .byte 0x81, 0x73, 0x7a, 0xcc, 0xe9, 0xf5, 0xad, 0xd3
    .fill 12, 1, 0x00
    .byte 0x68, 0x87, 0x24, 0x66, 0x68, 0xa3, 0xb8, 0x7f
    .byte 0x54, 0xde, 0xb3, 0xb9, 0x4b, 0xa4, 0x7a, 0x6f
    .byte 0x63, 0xf3, 0x29, 0x85
    .byte 0x00, 0x00, 0xab, 0xcd
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xdc, 0xba

/* Helper: compare two byte buffers (x0, x1, x2=len) -> 0 if equal, 1 otherwise. */
FN_LOCAL .Ll1t_memeq
    mov     x3, #0
.Ll1t_eq_lp:
    cmp     x3, x2
    b.hs    .Ll1t_eq_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Ll1t_eq_no
    add     x3, x3, #1
    b       .Ll1t_eq_lp
.Ll1t_eq_yes:
    mov     x0, #0
    ret
.Ll1t_eq_no:
    mov     x0, #1
    ret

/* Test 1: byte-exact round-trip of Bedrock, Ecotone, Isthmus, Jovian vectors + 0x7e deposit tx. */
FN_BEGIN mako_test_consensus_l1info_vectors
    sub     sp, sp, #896
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* info=[sp,#16](192B), enc=[sp,#208](272B), tx=[sp,#480](384B), hdr=[sp,#864](32B) */

    /* 1. Bedrock golden vector decode + byte-exact re-encode (260B) */
    add     x0, sp, #16
    ADR_PAGE(x1, L_raw_bedrock)
    ADD_PAGEOFF(x1, L_raw_bedrock)
    mov     x2, #MAKO_L1INFO_BEDROCK_LEN
    bl      SYM(mako_l1info_decode_calldata)
    cmp     x0, #MAKO_L1INFO_BEDROCK
    b.ne    .Ll1v_fail
    ldr     x0, [sp, #(16 + L1INFO_NUMBER)]
    movz    x1, #0xc4eb
    movk    x1, #0x0117, lsl #16
    cmp     x0, x1
    b.ne    .Ll1v_fail
    ldr     x0, [sp, #(16 + L1INFO_SEQ_NUM)]
    cmp     x0, #4
    b.ne    .Ll1v_fail

    add     x0, sp, #208
    mov     x1, #272
    add     x2, sp, #16
    bl      SYM(mako_l1info_encode_calldata)
    cmp     x0, #MAKO_L1INFO_BEDROCK_LEN
    b.ne    .Ll1v_fail
    add     x0, sp, #208
    ADR_PAGE(x1, L_raw_bedrock)
    ADD_PAGEOFF(x1, L_raw_bedrock)
    mov     x2, #MAKO_L1INFO_BEDROCK_LEN
    bl      .Ll1t_memeq
    cbnz    x0, .Ll1v_fail

    /* 2. Ecotone golden vector decode + byte-exact re-encode (164B) */
    add     x0, sp, #16
    ADR_PAGE(x1, L_raw_ecotone)
    ADD_PAGEOFF(x1, L_raw_ecotone)
    mov     x2, #MAKO_L1INFO_ECOTONE_LEN
    bl      SYM(mako_l1info_decode_calldata)
    cmp     x0, #MAKO_L1INFO_ECOTONE
    b.ne    .Ll1v_fail
    ldr     w0, [sp, #(16 + L1INFO_BASE_FEE_SCALAR)]
    cmp     w0, #0x558
    b.ne    .Ll1v_fail

    add     x0, sp, #208
    mov     x1, #272
    add     x2, sp, #16
    bl      SYM(mako_l1info_encode_calldata)
    cmp     x0, #MAKO_L1INFO_ECOTONE_LEN
    b.ne    .Ll1v_fail
    add     x0, sp, #208
    ADR_PAGE(x1, L_raw_ecotone)
    ADD_PAGEOFF(x1, L_raw_ecotone)
    mov     x2, #MAKO_L1INFO_ECOTONE_LEN
    bl      .Ll1t_memeq
    cbnz    x0, .Ll1v_fail

    /* 3. Isthmus golden vector decode + byte-exact re-encode (176B) */
    add     x0, sp, #16
    ADR_PAGE(x1, L_raw_isthmus)
    ADD_PAGEOFF(x1, L_raw_isthmus)
    mov     x2, #MAKO_L1INFO_ISTHMUS_LEN
    bl      SYM(mako_l1info_decode_calldata)
    cmp     x0, #MAKO_L1INFO_ISTHMUS
    b.ne    .Ll1v_fail
    ldr     w0, [sp, #(16 + L1INFO_OP_FEE_SCALAR)]
    movz    w1, #0xabcd
    cmp     w0, w1
    b.ne    .Ll1v_fail
    ldr     x0, [sp, #(16 + L1INFO_OP_FEE_CONST)]
    movz    x1, #0xdcba
    cmp     x0, x1
    b.ne    .Ll1v_fail

    add     x0, sp, #208
    mov     x1, #272
    add     x2, sp, #16
    bl      SYM(mako_l1info_encode_calldata)
    cmp     x0, #MAKO_L1INFO_ISTHMUS_LEN
    b.ne    .Ll1v_fail
    add     x0, sp, #208
    ADR_PAGE(x1, L_raw_isthmus)
    ADD_PAGEOFF(x1, L_raw_isthmus)
    mov     x2, #MAKO_L1INFO_ISTHMUS_LEN
    bl      .Ll1t_memeq
    cbnz    x0, .Ll1v_fail

    /* 4. Jovian encode with da_footprint=0 -> decode normalizes 0 to 400! */
    mov     w0, #MAKO_L1INFO_JOVIAN
    strb    w0, [sp, #(16 + L1INFO_VARIANT)]
    strh    wzr, [sp, #(16 + L1INFO_DA_FOOTPRINT_SCALAR)]
    add     x0, sp, #208
    mov     x1, #272
    add     x2, sp, #16
    bl      SYM(mako_l1info_encode_calldata)
    cmp     x0, #MAKO_L1INFO_JOVIAN_LEN
    b.ne    .Ll1v_fail
    add     x0, sp, #16
    add     x1, sp, #208
    mov     x2, #MAKO_L1INFO_JOVIAN_LEN
    bl      SYM(mako_l1info_decode_calldata)
    cmp     x0, #MAKO_L1INFO_JOVIAN
    b.ne    .Ll1v_fail
    ldrh    w0, [sp, #(16 + L1INFO_DA_FOOTPRINT_SCALAR)]
    cmp     w0, #MAKO_DA_FOOTPRINT_DEFAULT
    b.ne    .Ll1v_fail

    /* 5. Full 0x7e system deposit tx build for Jovian (Regolith=1): 266 bytes + valid RLP list! */
    add     x0, sp, #480
    mov     x1, #384
    add     x2, sp, #16
    mov     x3, #1
    bl      SYM(mako_l1info_build_deposit_tx)
    cmp     x0, #266
    b.ne    .Ll1v_fail
    ldrb    w0, [sp, #480]
    cmp     w0, #MAKO_DEPOSIT_TX_TYPE
    b.ne    .Ll1v_fail
    /* Outer RLP list at tx+1 must parse to exact 265 bytes! */
    add     x0, sp, #864
    add     x1, sp, #481
    mov     x2, #265
    bl      SYM(mako_batch_rlp_hdr)
    cmp     x0, #265
    b.ne    .Ll1v_fail
    ldr     x0, [sp, #(864 + RLPH_IS_LIST)]
    cmp     x0, #1
    b.ne    .Ll1v_fail

    mov     x0, #0
    b       .Ll1v_done
.Ll1v_fail:
    mov     x0, #1
.Ll1v_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #896
    ret
FN_END mako_test_consensus_l1info_vectors

/* Test 2: seeded fuzz over 512 random L1BlockInfo structs across all 4 hardfork variants. */
FN_BEGIN mako_test_consensus_l1info_fuzz
    sub     sp, sp, #752
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32](32B), in=[sp,#64](192B), out=[sp,#256](192B), wire=[sp,#448](288B) */
    add     x0, sp, #32
    movz    x1, #0x4c31
    movk    x1, #0x494e, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #512
.Ll1f_loop:
    cbz     x19, .Ll1f_ok
    sub     x19, x19, #1

    /* Fill 192B random input struct, set variant = iter & 3, da_footprint |= 1. */
    mov     x20, #0
.Ll1f_fill:
    cmp     x20, #192
    b.hs    .Ll1f_run
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20]
    add     x20, x20, #8
    b       .Ll1f_fill

.Ll1f_run:
    and     w0, w19, #3
    strb    w0, [sp, #(64 + L1INFO_VARIANT)]
    ldrh    w1, [sp, #(64 + L1INFO_DA_FOOTPRINT_SCALAR)]
    orr     w1, w1, #1
    strh    w1, [sp, #(64 + L1INFO_DA_FOOTPRINT_SCALAR)]

    add     x0, sp, #448
    mov     x1, #288
    add     x2, sp, #64
    bl      SYM(mako_l1info_encode_calldata)
    tbnz    x0, #63, .Ll1f_fail
    mov     x20, x0

    add     x0, sp, #256
    add     x1, sp, #448
    mov     x2, x20
    bl      SYM(mako_l1info_decode_calldata)
    and     w1, w19, #3
    cmp     w0, w1
    b.ne    .Ll1f_fail

    /* Check core fields match across encode -> decode. */
    ldr     x0, [sp, #(64 + L1INFO_NUMBER)]
    ldr     x1, [sp, #(256 + L1INFO_NUMBER)]
    cmp     x0, x1
    b.ne    .Ll1f_fail
    ldr     x0, [sp, #(64 + L1INFO_TIME)]
    ldr     x1, [sp, #(256 + L1INFO_TIME)]
    cmp     x0, x1
    b.ne    .Ll1f_fail
    ldr     x0, [sp, #(64 + L1INFO_SEQ_NUM)]
    ldr     x1, [sp, #(256 + L1INFO_SEQ_NUM)]
    cmp     x0, x1
    b.ne    .Ll1f_fail
    ldr     x0, [sp, #(64 + L1INFO_BLOCK_HASH)]
    ldr     x1, [sp, #(256 + L1INFO_BLOCK_HASH)]
    cmp     x0, x1
    b.ne    .Ll1f_fail
    b       .Ll1f_loop

.Ll1f_ok:
    mov     x0, #0
    b       .Ll1f_done
.Ll1f_fail:
    mov     x0, #1
.Ll1f_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #752
    ret
FN_END mako_test_consensus_l1info_fuzz
