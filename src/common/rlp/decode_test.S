/* Native AArch64 canonicality rejection, Yellow Paper vectors, and round-trip fuzz for RLP. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
/* Non-canonical RLP inputs — ALL must fail with MAKO_ERR_RLP_CANON (-6). */
L_nc_single00:   .byte 0x81, 0x00
L_nc_single7f:   .byte 0x81, 0x7f
L_nc_str_lead0:  .byte 0xb8, 0x00
L_nc_str_short:  .byte 0xb8, 0x37
                 .zero 55
L_nc_list_lead0: .byte 0xf8, 0x00
L_nc_list_short: .byte 0xf8, 0x01, 0x01
L_nc_int_zero:   .byte 0x00
L_nc_int_lead0:  .byte 0x82, 0x00, 0x01
/* Truncated inputs — must fail with MAKO_ERR_RLP_SYNTAX (-5). */
L_tr_short_str:  .byte 0x83, 'a', 'b'
L_tr_long_hdr:   .byte 0xb9, 0x01
/* Valid nested list: ["cat", "dog"] */
L_val_cd:        .byte 0xc8, 0x83, 'c', 'a', 't', 0x83, 'd', 'o', 'g'
L_cat_s:         .ascii "cat"
L_dog_s:         .ascii "dog"

/* Test 1: Strict canonicality rejection, syntax rejection, and list cursor decoding. */
FN_BEGIN mako_test_rlp_decode_canonicality
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* hdr[32]=[sp,#16], cur[16]=[sp,#48], sub[16]=[sp,#64], elem[16]=[sp,#80],
     * u64_out=[sp,#96], u256_out=[sp,#112] */

    /* 1. [0x81, 0x00] -> RLP_CANON */
    add     x0, sp, #16
    ADR_PAGE(x1, L_nc_single00)
    ADD_PAGEOFF(x1, L_nc_single00)
    mov     x2, #2
    bl      SYM(mako_rlp_decode_header)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lrdc_fail

    /* 2. [0x81, 0x7f] -> RLP_CANON */
    add     x0, sp, #16
    ADR_PAGE(x1, L_nc_single7f)
    ADD_PAGEOFF(x1, L_nc_single7f)
    mov     x2, #2
    bl      SYM(mako_rlp_decode_header)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lrdc_fail

    /* 3. [0xb8, 0x00] -> RLP_CANON */
    add     x0, sp, #16
    ADR_PAGE(x1, L_nc_str_lead0)
    ADD_PAGEOFF(x1, L_nc_str_lead0)
    mov     x2, #2
    bl      SYM(mako_rlp_decode_header)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lrdc_fail

    /* 4. [0xb8, 0x37, ...55 bytes] -> RLP_CANON */
    add     x0, sp, #16
    ADR_PAGE(x1, L_nc_str_short)
    ADD_PAGEOFF(x1, L_nc_str_short)
    mov     x2, #57
    bl      SYM(mako_rlp_decode_header)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lrdc_fail

    /* 5. [0xf8, 0x00] and [0xf8, 0x01, 0x01] -> RLP_CANON */
    add     x0, sp, #16
    ADR_PAGE(x1, L_nc_list_lead0)
    ADD_PAGEOFF(x1, L_nc_list_lead0)
    mov     x2, #2
    bl      SYM(mako_rlp_decode_header)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lrdc_fail

    add     x0, sp, #16
    ADR_PAGE(x1, L_nc_list_short)
    ADD_PAGEOFF(x1, L_nc_list_short)
    mov     x2, #3
    bl      SYM(mako_rlp_decode_header)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lrdc_fail

    /* 6. Integer 0 encoded as [0x00] -> RLP_CANON for BOTH u64 and U256 */
    ADR_PAGE(x1, L_nc_int_zero)
    ADD_PAGEOFF(x1, L_nc_int_zero)
    mov     x2, #1
    stp     x1, x2, [sp, #48]
    add     x0, sp, #96
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_u64)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lrdc_fail
    add     x0, sp, #112
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_u256)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lrdc_fail

    /* 7. Integer with leading zero [0x82, 0x00, 0x01] -> RLP_CANON */
    ADR_PAGE(x1, L_nc_int_lead0)
    ADD_PAGEOFF(x1, L_nc_int_lead0)
    mov     x2, #3
    stp     x1, x2, [sp, #48]
    add     x0, sp, #96
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_u64)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lrdc_fail

    /* 8. Truncated & empty inputs -> RLP_SYNTAX */
    add     x0, sp, #16
    ADR_PAGE(x1, L_tr_short_str)
    ADD_PAGEOFF(x1, L_tr_short_str)
    mov     x2, #0
    bl      SYM(mako_rlp_decode_header)
    cmp     x0, #MAKO_ERR_RLP_SYNTAX
    b.ne    .Lrdc_fail

    add     x0, sp, #16
    ADR_PAGE(x1, L_tr_short_str)
    ADD_PAGEOFF(x1, L_tr_short_str)
    mov     x2, #3
    bl      SYM(mako_rlp_decode_header)
    cmp     x0, #MAKO_ERR_RLP_SYNTAX
    b.ne    .Lrdc_fail

    add     x0, sp, #16
    ADR_PAGE(x1, L_tr_long_hdr)
    ADD_PAGEOFF(x1, L_tr_long_hdr)
    mov     x2, #2
    bl      SYM(mako_rlp_decode_header)
    cmp     x0, #MAKO_ERR_RLP_SYNTAX
    b.ne    .Lrdc_fail

    /* 9. Decode ["cat", "dog"] list cursor + expect_empty */
    ADR_PAGE(x1, L_val_cd)
    ADD_PAGEOFF(x1, L_val_cd)
    mov     x2, #9
    stp     x1, x2, [sp, #48]
    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lrdc_fail
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrdc_fail

    add     x0, sp, #80
    add     x1, sp, #64
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lrdc_fail
    ldp     x0, x2, [sp, #80]
    cmp     x2, #3
    b.ne    .Lrdc_fail
    ADR_PAGE(x1, L_cat_s)
    ADD_PAGEOFF(x1, L_cat_s)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrdc_fail

    add     x0, sp, #80
    add     x1, sp, #64
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lrdc_fail
    ldp     x0, x2, [sp, #80]
    cmp     x2, #3
    b.ne    .Lrdc_fail
    ADR_PAGE(x1, L_dog_s)
    ADD_PAGEOFF(x1, L_dog_s)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrdc_fail

    add     x0, sp, #64
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrdc_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #144
    ret
.Lrdc_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_rlp_decode_canonicality

/* Test 2: seeded fuzz over 1024 random u64, U256, Address, B256, and bytes encode->decode. */
FN_BEGIN mako_test_rlp_roundtrip_fuzz
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32], u=[sp,#64..#95], out_u=[sp,#96..#127], buf=[sp,#128..#255],
     * cur=[sp,#256..#271], sl=[sp,#272..#287], u64o=[sp,#288], raw=[sp,#296..#359] */
    add     x0, sp, #32
    movz    x1, #0xDECA
    movk    x1, #0x4C50, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #1024
.Lrrf_loop:
    cbz     x19, .Lrrf_ok
    sub     x19, x19, #1

    add     x20, sp, #64
    mov     x9, #4
.Lrrf_fill:
    stp     x9, xzr, [sp, #352]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #352]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lrrf_fill

    /* Exercise all bit widths via shift by (iter & 3) * 64 */
    and     x2, x19, #3
    lsl     x2, x2, #6
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_u256_shr)

    /* 1. U256 encode -> decode round-trip + empty cursor */
    add     x0, sp, #128
    mov     x1, #128
    add     x2, sp, #64
    bl      SYM(mako_rlp_encode_u256)
    tbnz    x0, #63, .Lrrf_fail
    add     x1, sp, #128
    stp     x1, x0, [sp, #256]
    add     x0, sp, #96
    add     x1, sp, #256
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Lrrf_fail
    add     x0, sp, #256
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrrf_fail
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lrrf_fail

    /* 2. u64 encode -> decode round-trip */
    add     x0, sp, #128
    mov     x1, #128
    ldr     x2, [sp, #64]
    bl      SYM(mako_rlp_encode_u64)
    tbnz    x0, #63, .Lrrf_fail
    add     x1, sp, #128
    stp     x1, x0, [sp, #256]
    add     x0, sp, #288
    add     x1, sp, #256
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrrf_fail
    ldr     x2, [sp, #64]
    ldr     x3, [sp, #288]
    cmp     x2, x3
    b.ne    .Lrrf_fail
    add     x0, sp, #256
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrrf_fail

    /* 3. Address & B256 encode -> decode round-trip */
    add     x0, sp, #128
    mov     x1, #128
    add     x2, sp, #64
    bl      SYM(mako_rlp_encode_addr)
    cmp     x0, #21
    b.ne    .Lrrf_fail
    add     x1, sp, #128
    stp     x1, x0, [sp, #256]
    add     x0, sp, #96
    add     x1, sp, #256
    bl      SYM(mako_rlp_decode_addr)
    cbnz    x0, .Lrrf_fail
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lrrf_fail

    add     x0, sp, #128
    mov     x1, #128
    add     x2, sp, #64
    bl      SYM(mako_rlp_encode_b256)
    cmp     x0, #33
    b.ne    .Lrrf_fail
    add     x1, sp, #128
    stp     x1, x0, [sp, #256]
    add     x0, sp, #96
    add     x1, sp, #256
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lrrf_fail
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lrrf_fail

    /* 4. Variable-length bytes (len in 0..63, crossing the 55/56 boundary!) */
    ldr     x20, [sp, #64]
    and     x20, x20, #63
    add     x0, sp, #128
    mov     x1, #128
    add     x2, sp, #64
    mov     x3, x20
    bl      SYM(mako_rlp_encode_bytes)
    tbnz    x0, #63, .Lrrf_fail
    add     x1, sp, #128
    stp     x1, x0, [sp, #256]
    add     x0, sp, #272
    add     x1, sp, #256
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lrrf_fail
    ldp     x0, x2, [sp, #272]
    cmp     x2, x20
    b.ne    .Lrrf_fail
    add     x1, sp, #64
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrrf_fail

    b       .Lrrf_loop

.Lrrf_ok:
    mov     x0, #0
    b       .Lrrf_done
.Lrrf_fail:
    mov     x0, #1
.Lrrf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_rlp_roundtrip_fuzz
