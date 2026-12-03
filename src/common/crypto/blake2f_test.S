/* Native AArch64 EIP-152 / RFC 7693 BLAKE2b F precompile 0x09 vectors & fuzz tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
.p2align 3
/* BLAKE2b-512("abc") = ba80a53f981c4d0d... (official EIP-152 & RFC 7693 vector) */
L_exp_b2f_abc:
    .byte 0xba, 0x80, 0xa5, 0x3f, 0x98, 0x1c, 0x4d, 0x0d
    .byte 0x6a, 0x27, 0x97, 0xb6, 0x9f, 0x12, 0xf6, 0xe9
    .byte 0x4c, 0x21, 0x2f, 0x14, 0x68, 0x5a, 0xc4, 0xb7
    .byte 0x4b, 0x12, 0xbb, 0x6f, 0xdb, 0xff, 0xa2, 0xd1
    .byte 0x7d, 0x87, 0xc5, 0x39, 0x2a, 0xab, 0x79, 0x2d
    .byte 0xc2, 0x52, 0xd5, 0xde, 0x45, 0x33, 0xcc, 0x95
    .byte 0x18, 0xd3, 0x8a, 0xa8, 0xdb, 0xf1, 0x92, 0x5a
    .byte 0xb9, 0x23, 0x86, 0xed, 0xd4, 0x00, 0x99, 0x23

/* BLAKE2b-512("") */
L_exp_b2f_empty:
    .byte 0x78, 0x6a, 0x02, 0xf7, 0x42, 0x01, 0x59, 0x03
    .byte 0xc6, 0xc6, 0xfd, 0x85, 0x25, 0x52, 0xd2, 0x72
    .byte 0x91, 0x2f, 0x47, 0x40, 0xe1, 0x58, 0x47, 0x61
    .byte 0x8a, 0x86, 0xe2, 0x17, 0xf7, 0x1f, 0x54, 0x19
    .byte 0xd2, 0x5e, 0x10, 0x31, 0xaf, 0xee, 0x58, 0x53
    .byte 0x13, 0x89, 0x64, 0x44, 0x93, 0x4e, 0xb0, 0x4b
    .byte 0x90, 0x3a, 0x68, 0x5b, 0x14, 0x48, 0xb7, 0x55
    .byte 0xd5, 0x6f, 0x70, 0x1a, 0xfe, 0x9b, 0xe2, 0xce

/* rounds=0 vector */
L_exp_b2f_r0:
    .byte 0x08, 0xc9, 0xbc, 0xf3, 0x67, 0xe6, 0x09, 0x6a
    .byte 0x3b, 0xa7, 0xca, 0x84, 0x85, 0xae, 0x67, 0xbb
    .byte 0x2b, 0xf8, 0x94, 0xfe, 0x72, 0xf3, 0x6e, 0x3c
    .byte 0xf1, 0x36, 0x1d, 0x5f, 0x3a, 0xf5, 0x4f, 0xa5
    .byte 0xd2, 0x82, 0xe6, 0xad, 0x7f, 0x52, 0x0e, 0x51
    .byte 0x1f, 0x6c, 0x3e, 0x2b, 0x8c, 0x68, 0x05, 0x9b
    .byte 0x94, 0x42, 0xbe, 0x04, 0x54, 0x26, 0x7c, 0xe0
    .byte 0x79, 0x21, 0x7e, 0x13, 0x19, 0xcd, 0xe0, 0x5b

/* rounds=24 (wraps SIGMA twice), f=0, t0=0x1234, t1=0x5678, m[i]=i+1 */
L_exp_b2f_r24:
    .byte 0x30, 0xcf, 0xb7, 0xe9, 0x5a, 0x8b, 0x2d, 0xea
    .byte 0x07, 0x8c, 0xba, 0xca, 0xcd, 0xd3, 0x4a, 0x56
    .byte 0x3d, 0x5b, 0x7c, 0x4f, 0xc4, 0xd7, 0x1c, 0x5c
    .byte 0xc2, 0x79, 0x80, 0xf6, 0x72, 0x28, 0x80, 0x65
    .byte 0xa9, 0xaf, 0x0b, 0x15, 0xf6, 0x6f, 0xc0, 0xfe
    .byte 0x05, 0x69, 0x75, 0x45, 0xf9, 0xb1, 0x26, 0xf8
    .byte 0xac, 0x0e, 0x4d, 0xd0, 0x45, 0x5a, 0x0f, 0x33
    .byte 0xdd, 0x65, 0x0e, 0x39, 0xf4, 0x55, 0x86, 0x74

/* Helper macro-like local check: compare 64 bytes at [x0] vs [x1] via two mako_u256_eq. */
FN_BEGIN mako_test_blake2f_vectors
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    /* out[64] at [sp,#16], in[224] at [sp,#80] */

    /* Zero in[0..223]. */
    add     x0, sp, #80
    mov     x1, #224
    bl      SYM(mako_sha256_zero_bytes)

    /* Set h = IV with h[0] ^= 0x01010040 at in[4..67]. */
    add     x0, sp, #(80 + 4)
    ADR_PAGE(x1, SYM(mako_blake2f_iv))
    ADD_PAGEOFF(x1, SYM(mako_blake2f_iv))
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    ldr     x3, [sp, #(80 + 4)]
    movz    x4, #0x0040
    movk    x4, #0x0101, lsl #16
    eor     x3, x3, x4
    str     x3, [sp, #(80 + 4)]

    /* 1. BLAKE2b(""): rounds=12 (BE), m=0, t0=0, t1=0, f=1 */
    mov     w3, #12
    rev     w3, w3
    str     w3, [sp, #80]
    mov     w3, #1
    strb    w3, [sp, #(80 + 212)]
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #213
    bl      SYM(mako_blake2f_precompile)
    cbnz    x0, .Lb2t_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_b2f_empty)
    ADD_PAGEOFF(x1, L_exp_b2f_empty)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lb2t_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_exp_b2f_empty)
    ADD_PAGEOFF(x1, L_exp_b2f_empty)
    add     x1, x1, #32
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lb2t_fail

    /* 2. BLAKE2b("abc"): m[0] = "abc", t0 = 3, f = 1, rounds = 12 */
    add     x4, sp, #84
    movz    x3, #0x6261
    movk    x3, #0x0063, lsl #16
    str     x3, [x4, #64]
    mov     x3, #3
    str     x3, [x4, #192]
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #213
    bl      SYM(mako_blake2f_precompile)
    cbnz    x0, .Lb2t_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_b2f_abc)
    ADD_PAGEOFF(x1, L_exp_b2f_abc)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lb2t_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_exp_b2f_abc)
    ADD_PAGEOFF(x1, L_exp_b2f_abc)
    add     x1, x1, #32
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lb2t_fail

    /* 3. rounds = 0 check */
    str     wzr, [sp, #80]
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #213
    bl      SYM(mako_blake2f_precompile)
    cbnz    x0, .Lb2t_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_b2f_r0)
    ADD_PAGEOFF(x1, L_exp_b2f_r0)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lb2t_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_exp_b2f_r0)
    ADD_PAGEOFF(x1, L_exp_b2f_r0)
    add     x1, x1, #32
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lb2t_fail

    /* 4. rounds = 24, f = 0, t0 = 0x1234, t1 = 0x5678, m[i] = i + 1 */
    mov     w3, #24
    rev     w3, w3
    str     w3, [sp, #80]
    add     x4, sp, #(80 + 68)
    mov     x5, #1
.Lb2t_fill_m:
    str     x5, [x4], #8
    add     x5, x5, #1
    cmp     x5, #17
    b.lo    .Lb2t_fill_m
    add     x4, sp, #84
    mov     x3, #0x1234
    str     x3, [x4, #192]
    mov     x3, #0x5678
    str     x3, [x4, #200]
    strb    wzr, [sp, #(80 + 212)]
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #213
    bl      SYM(mako_blake2f_precompile)
    cbnz    x0, .Lb2t_fail
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_b2f_r24)
    ADD_PAGEOFF(x1, L_exp_b2f_r24)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lb2t_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_exp_b2f_r24)
    ADD_PAGEOFF(x1, L_exp_b2f_r24)
    add     x1, x1, #32
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lb2t_fail

    /* 5. EIP-152 error validation: bad lengths (212, 214) and bad f (2). */
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #212
    bl      SYM(mako_blake2f_precompile)
    cmn     x0, #1
    b.ne    .Lb2t_fail
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #214
    bl      SYM(mako_blake2f_precompile)
    cmn     x0, #1
    b.ne    .Lb2t_fail
    mov     w3, #2
    strb    w3, [sp, #(80 + 212)]
    add     x0, sp, #16
    add     x1, sp, #80
    mov     x2, #213
    bl      SYM(mako_blake2f_precompile)
    cmn     x0, #1
    b.ne    .Lb2t_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #320
    ret
.Lb2t_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_blake2f_vectors

/* Test 2: Seeded fuzz verifying precompile == compress equivalence across 128 random trials. */
FN_BEGIN mako_test_blake2f_fuzz
    sub     sp, sp, #448
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=#48, out1[64]=#80, out2[64]=#144, in[224]=#208 */

    add     x0, sp, #48
    movz    x1, #0x4232
    movk    x1, #0x4639, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #128
.Lb2f_fuzz_iter:
    cbz     x19, .Lb2f_fuzz_ok
    sub     x19, x19, #1

    /* Fill in[0..215] randomly. */
    add     x20, sp, #208
    mov     x21, #27
.Lb2f_fuzz_fill:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [x20], #8
    subs    x21, x21, #1
    b.ne    .Lb2f_fuzz_fill

    /* Clamp rounds to [0..31] (BE) and f to {0, 1}. */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     w20, w0, #31               /* rounds */
    lsr     x21, x0, #32
    and     x21, x21, #1               /* f */
    rev     w2, w20
    str     w2, [sp, #208]
    strb    w21, [sp, #(208 + 212)]

    /* Run precompile -> out1. */
    add     x0, sp, #80
    add     x1, sp, #208
    mov     x2, #213
    bl      SYM(mako_blake2f_precompile)
    cbnz    x0, .Lb2f_fuzz_fail

    /* Run direct compress -> out2. */
    add     x0, sp, #144
    add     x1, sp, #(208 + 4)
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #144
    add     x4, sp, #212
    add     x1, x4, #64
    ldr     x2, [x4, #192]
    ldr     x3, [x4, #200]
    mov     x4, x21
    mov     w5, w20
    bl      SYM(mako_blake2f_compress)

    add     x0, sp, #80
    add     x1, sp, #144
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lb2f_fuzz_fail
    add     x0, sp, #112
    add     x1, sp, #176
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lb2f_fuzz_fail
    b       .Lb2f_fuzz_iter

.Lb2f_fuzz_ok:
    mov     x0, #0
    b       .Lb2f_fuzz_done
.Lb2f_fuzz_fail:
    mov     x0, #1
.Lb2f_fuzz_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #448
    ret
FN_END mako_test_blake2f_fuzz
