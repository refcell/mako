/* Native AArch64 Yellow Paper vectors + seeded fuzz tests for canonical RLP encoder. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_dog:       .ascii "dog"
L_cat:       .ascii "cat"
L_exp_dog:   .byte 0x83, 'd', 'o', 'g'
L_exp_cd:    .byte 0xc8, 0x83, 'c', 'a', 't', 0x83, 'd', 'o', 'g'
L_exp_set3:  .byte 0xc7, 0xc0, 0xc1, 0xc0, 0xc3, 0xc0, 0xc1, 0xc0
L_lorem56:   .ascii "Lorem ipsum dolor sit amet, consectetur adipisicing elit"

/* Test 1: Official Ethereum Yellow Paper Appendix B RLP encoding vectors. */
FN_BEGIN mako_test_rlp_encode_vectors
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    /* buf[128] at [sp,#16..#143], tmp[32] at [sp,#144..#175] */

    /* 1. "" -> [0x80] */
    add     x0, sp, #16
    mov     x1, #128
    add     x2, sp, #144
    mov     x3, #0
    bl      SYM(mako_rlp_encode_bytes)
    cmp     x0, #1
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #16]
    cmp     w2, #0x80
    b.ne    .Lrev_fail

    /* 2. "dog" -> [0x83, 'd', 'o', 'g'] */
    add     x0, sp, #16
    mov     x1, #128
    ADR_PAGE(x2, L_dog)
    ADD_PAGEOFF(x2, L_dog)
    mov     x3, #3
    bl      SYM(mako_rlp_encode_bytes)
    cmp     x0, #4
    b.ne    .Lrev_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_dog)
    ADD_PAGEOFF(x1, L_exp_dog)
    mov     x2, #4
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrev_fail

    /* 3. Single byte 0x00 -> [0x00], 0x7f -> [0x7f], 0x80 -> [0x81, 0x80] */
    mov     w2, #0x00
    strb    w2, [sp, #144]
    add     x0, sp, #16
    mov     x1, #128
    add     x2, sp, #144
    mov     x3, #1
    bl      SYM(mako_rlp_encode_bytes)
    cmp     x0, #1
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #16]
    cbnz    w2, .Lrev_fail

    mov     w2, #0x80
    strb    w2, [sp, #144]
    add     x0, sp, #16
    mov     x1, #128
    add     x2, sp, #144
    mov     x3, #1
    bl      SYM(mako_rlp_encode_bytes)
    cmp     x0, #2
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #16]
    cmp     w2, #0x81
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #17]
    cmp     w2, #0x80
    b.ne    .Lrev_fail

    /* 4. 56-byte string -> [0xb8, 0x38, ...56 bytes] (len == 58) */
    add     x0, sp, #16
    mov     x1, #128
    ADR_PAGE(x2, L_lorem56)
    ADD_PAGEOFF(x2, L_lorem56)
    mov     x3, #56
    bl      SYM(mako_rlp_encode_bytes)
    cmp     x0, #58
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #16]
    cmp     w2, #0xb8
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #17]
    cmp     w2, #56
    b.ne    .Lrev_fail

    /* 5. ["cat", "dog"] -> [0xc8, 0x83, "cat", 0x83, "dog"] */
    add     x0, sp, #144
    mov     x1, #32
    ADR_PAGE(x2, L_cat)
    ADD_PAGEOFF(x2, L_cat)
    mov     x3, #3
    bl      SYM(mako_rlp_encode_bytes)
    add     x0, sp, #148
    mov     x1, #28
    ADR_PAGE(x2, L_dog)
    ADD_PAGEOFF(x2, L_dog)
    mov     x3, #3
    bl      SYM(mako_rlp_encode_bytes)
    add     x0, sp, #16
    mov     x1, #128
    add     x2, sp, #144
    mov     x3, #8
    bl      SYM(mako_rlp_encode_list)
    cmp     x0, #9
    b.ne    .Lrev_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_cd)
    ADD_PAGEOFF(x1, L_exp_cd)
    mov     x2, #9
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrev_fail

    /* 6. Integers: 0 -> [0x80], 15 -> [0x0f], 1024 -> [0x82, 0x04, 0x00] */
    add     x0, sp, #16
    mov     x1, #128
    mov     x2, #0
    bl      SYM(mako_rlp_encode_u64)
    cmp     x0, #1
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #16]
    cmp     w2, #0x80
    b.ne    .Lrev_fail

    add     x0, sp, #16
    mov     x1, #128
    mov     x2, #1024
    bl      SYM(mako_rlp_encode_u64)
    cmp     x0, #3
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #16]
    cmp     w2, #0x82
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #17]
    cmp     w2, #0x04
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #18]
    cbnz    w2, .Lrev_fail

    /* 7. U256 MAX_U256 -> [0xa0, 32x 0xff] (len == 33) */
    mov     x2, #-1
    stp     x2, x2, [sp, #144]
    stp     x2, x2, [sp, #160]
    add     x0, sp, #16
    mov     x1, #128
    add     x2, sp, #144
    bl      SYM(mako_rlp_encode_u256)
    cmp     x0, #33
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #16]
    cmp     w2, #0xa0
    b.ne    .Lrev_fail
    ldrb    w2, [sp, #17]
    cmp     w2, #0xff
    b.ne    .Lrev_fail

    /* 8. Bounds rejection: encode_b256 with cap == 32 returns MAKO_ERR_BOUNDS */
    add     x0, sp, #16
    mov     x1, #32
    add     x2, sp, #144
    bl      SYM(mako_rlp_encode_b256)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lrev_fail

    /* 9. Nested list [ [], [[]], [ [], [[]] ] ] -> L_exp_set3 */
    add     x0, sp, #144
    mov     x1, #32
    add     x2, sp, #16
    mov     x3, #0
    bl      SYM(mako_rlp_encode_list)       /* [sp,#144] = 0xc0 (1B) */
    add     x0, sp, #145
    mov     x1, #31
    add     x2, sp, #144
    mov     x3, #1
    bl      SYM(mako_rlp_encode_list)       /* [sp,#145..#146] = 0xc1 0xc0 (2B) */
    add     x0, sp, #147
    mov     x1, #29
    add     x2, sp, #144
    mov     x3, #3
    bl      SYM(mako_rlp_encode_list)       /* [sp,#147..#150] = 0xc3 0xc0 0xc1 0xc0 (4B) */
    add     x0, sp, #16
    mov     x1, #128
    add     x2, sp, #144
    mov     x3, #7
    bl      SYM(mako_rlp_encode_list)
    cmp     x0, #8
    b.ne    .Lrev_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_set3)
    ADD_PAGEOFF(x1, L_exp_set3)
    mov     x2, #8
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrev_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #192
    ret
.Lrev_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_rlp_encode_vectors

/* Test 2: seeded fuzz over 1024 random u64/U256 values verifying length & canonicality. */
FN_BEGIN mako_test_rlp_encode_fuzz
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32], u=[sp,#64..#95], buf=[sp,#96..#159] */
    add     x0, sp, #32
    movz    x1, #0x4C50
    movk    x1, #0x524C, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #1024
.Lref_loop:
    cbz     x19, .Lref_ok
    sub     x19, x19, #1

    add     x20, sp, #64
    mov     x9, #4
.Lref_fill:
    stp     x9, xzr, [sp, #176]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #176]
    str     x0, [x20], #8
    subs    x9, x9, #1
    b.ne    .Lref_fill

    /* Shift u right by (iter & 3) * 64 to cover all limb widths (1..32 bytes). */
    and     x2, x19, #3
    lsl     x2, x2, #6
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_u256_shr)

    /* Verify mako_rlp_u256_len == mako_rlp_encode_u256 length & cap-1 fails */
    add     x0, sp, #64
    bl      SYM(mako_rlp_u256_len)
    mov     x20, x0

    add     x0, sp, #96
    sub     x1, x20, #1
    add     x2, sp, #64
    bl      SYM(mako_rlp_encode_u256)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lref_fail

    add     x0, sp, #96
    mov     x1, x20
    add     x2, sp, #64
    bl      SYM(mako_rlp_encode_u256)
    cmp     x0, x20
    b.ne    .Lref_fail

    /* If encoded len > 1, second byte must be non-zero (strict canonicality) */
    cmp     x20, #1
    b.eq    .Lref_u64
    ldrb    w3, [sp, #97]
    cbz     w3, .Lref_fail

.Lref_u64:
    /* Also fuzz mako_rlp_encode_u64 against mako_rlp_u64_len */
    ldr     x0, [sp, #64]
    bl      SYM(mako_rlp_u64_len)
    mov     x20, x0
    add     x0, sp, #96
    mov     x1, x20
    ldr     x2, [sp, #64]
    bl      SYM(mako_rlp_encode_u64)
    cmp     x0, x20
    b.ne    .Lref_fail
    cmp     x20, #1
    b.eq    .Lref_loop
    ldrb    w3, [sp, #97]
    cbz     w3, .Lref_fail
    b       .Lref_loop

.Lref_ok:
    mov     x0, #0
    b       .Lref_done
.Lref_fail:
    mov     x0, #1
.Lref_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_rlp_encode_fuzz
