/* Native tests for Curve25519 field F_{2^255-19} and RFC 7748 X25519. */
#include "mako/abi.inc"

.text

/* Helper: memcmp(x0, x1, x2) -> 0 if equal else 1 */
.Lx25519_memcmp:
    cbz     x2, .Lx25519_mc_eq
.Lx25519_mc_loop:
    ldrb    w3, [x0], #1
    ldrb    w4, [x1], #1
    cmp     w3, w4
    b.ne    .Lx25519_mc_ne
    subs    x2, x2, #1
    b.ne    .Lx25519_mc_loop
.Lx25519_mc_eq:
    mov     x0, #0
    ret
.Lx25519_mc_ne:
    mov     x0, #1
    ret

/* RFC 7748 sec. 5.2 scalar-mult vectors, sec. 5.2 1- & 1000-iter vectors, sec. 6.1 DH. */
FN_BEGIN mako_test_x25519_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63] out1, [64..95] out2, [96..127] k_iter, [128..143] pad */

    /* TC1: RFC 7748 sec. 5.2 Vector 1 */
    add     x0, sp, #32
    adrp    x1, .Lrfc_s1@PAGE
    add     x1, x1, .Lrfc_s1@PAGEOFF
    adrp    x2, .Lrfc_u1@PAGE
    add     x2, x2, .Lrfc_u1@PAGEOFF
    bl      SYM(mako_x25519)
    add     x0, sp, #32
    adrp    x1, .Lrfc_e1@PAGE
    add     x1, x1, .Lrfc_e1@PAGEOFF
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_vfail

    /* TC2: RFC 7748 sec. 5.2 Vector 2 */
    add     x0, sp, #32
    adrp    x1, .Lrfc_s2@PAGE
    add     x1, x1, .Lrfc_s2@PAGEOFF
    adrp    x2, .Lrfc_u2@PAGE
    add     x2, x2, .Lrfc_u2@PAGEOFF
    bl      SYM(mako_x25519)
    add     x0, sp, #32
    adrp    x1, .Lrfc_e2@PAGE
    add     x1, x1, .Lrfc_e2@PAGEOFF
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_vfail

    /* TC3: RFC 7748 sec. 6.1 Alice & Bob keygen + DH */
    add     x0, sp, #32
    adrp    x1, .Lrfc_a_priv@PAGE
    add     x1, x1, .Lrfc_a_priv@PAGEOFF
    bl      SYM(mako_x25519_base)
    add     x0, sp, #32
    adrp    x1, .Lrfc_a_pub@PAGE
    add     x1, x1, .Lrfc_a_pub@PAGEOFF
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_vfail

    add     x0, sp, #64
    adrp    x1, .Lrfc_b_priv@PAGE
    add     x1, x1, .Lrfc_b_priv@PAGEOFF
    bl      SYM(mako_x25519_base)
    add     x0, sp, #64
    adrp    x1, .Lrfc_b_pub@PAGE
    add     x1, x1, .Lrfc_b_pub@PAGEOFF
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_vfail

    /* Alice computes shared = X25519(a_priv, b_pub) */
    add     x0, sp, #96
    adrp    x1, .Lrfc_a_priv@PAGE
    add     x1, x1, .Lrfc_a_priv@PAGEOFF
    add     x2, sp, #64
    bl      SYM(mako_x25519)
    add     x0, sp, #96
    adrp    x1, .Lrfc_shared@PAGE
    add     x1, x1, .Lrfc_shared@PAGEOFF
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_vfail

    /* Bob computes shared = X25519(b_priv, a_pub) in-place (aliasing out == u_in) */
    add     x0, sp, #32
    adrp    x1, .Lrfc_b_priv@PAGE
    add     x1, x1, .Lrfc_b_priv@PAGEOFF
    add     x2, sp, #32
    bl      SYM(mako_x25519)
    add     x0, sp, #32
    adrp    x1, .Lrfc_shared@PAGE
    add     x1, x1, .Lrfc_shared@PAGEOFF
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_vfail

    /* TC4: RFC 7748 sec. 5.2 iterated test (1 iteration and 1000 iterations) */
    mov     x3, #9
    stp     x3, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     x3, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    /* [32] = k, [64] = u, [96] = nk */
    mov     x19, #0
.Lrfc_iter_loop:
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_x25519)
    /* u = k; k = nk */
    ldp     x3, x4, [sp, #32]
    ldp     x5, x6, [sp, #48]
    stp     x3, x4, [sp, #64]
    stp     x5, x6, [sp, #80]
    ldp     x3, x4, [sp, #96]
    ldp     x5, x6, [sp, #112]
    stp     x3, x4, [sp, #32]
    stp     x5, x6, [sp, #48]
    add     x19, x19, #1
    cmp     x19, #1
    b.ne    .Lrfc_iter_chk1000
    add     x0, sp, #32
    adrp    x1, .Lrfc_iter1@PAGE
    add     x1, x1, .Lrfc_iter1@PAGEOFF
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_vfail
.Lrfc_iter_chk1000:
    cmp     x19, #1000
    b.lo    .Lrfc_iter_loop
    add     x0, sp, #32
    adrp    x1, .Lrfc_iter1000@PAGE
    add     x1, x1, .Lrfc_iter1000@PAGEOFF
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_vfail

    /* TC5: Non-canonical u >= p with bit 255 set: u = (p + 9) | 2^255 == 9 (mod p) */
    mov     x3, #-10
    mov     x4, #-1
    mov     x5, #-1
    mov     x6, #-1
    stp     x3, x4, [sp, #64]
    stp     x5, x6, [sp, #80]
    add     x0, sp, #32
    adrp    x1, .Lrfc_a_priv@PAGE
    add     x1, x1, .Lrfc_a_priv@PAGEOFF
    add     x2, sp, #64
    bl      SYM(mako_x25519)
    add     x0, sp, #32
    adrp    x1, .Lrfc_a_pub@PAGE
    add     x1, x1, .Lrfc_a_pub@PAGEOFF
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_vfail

    mov     x0, #0
    b       .Lx25519_vret
.Lx25519_vfail:
    mov     x0, #1
.Lx25519_vret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_x25519_vectors

/* Seeded fuzz: field algebraic laws (add/sub/neg/mul/inv/pow_22523/mul_a24) + X25519 DH. */
FN_BEGIN mako_test_x25519_fuzz
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32] rng(16B), [48] a(32B), [80] b(32B), [112] c(32B), [144] d(32B),
     * [176] e(32B), [208] f(32B), [240] g(32B), [272] h(32B) */
    movz    x0, #0x2551
    movk    x0, #0x9e37, lsl #16
    movk    x0, #0x7748, lsl #32
    str     x0, [sp, #32]

    /* 32 trials of F_{2^255-19} laws:
     *   a + (-a) == 0, (a + b) - b == a, a * inv(a) == 1,
     *   (pow_22523(a))^8 * a^5 == a^p == a, mul_a24(a) == a * 121665 */
    mov     x19, #32
.Lx25519_fe_fuzz:
    /* Fill a (at 48) and b (at 80) from PRNG then reduce via from_bytes */
    mov     x20, #0
.Lx25519_fill_ab:
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #48
    str     x0, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #64
    b.lo    .Lx25519_fill_ab

    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_fe25519_from_bytes)
    add     x0, sp, #80
    add     x1, sp, #80
    bl      SYM(mako_fe25519_from_bytes)

    /* Canonical check */
    add     x0, sp, #48
    bl      SYM(mako_fe25519_is_canonical)
    cmp     x0, #1
    b.ne    .Lx25519_ffail

    /* (a + b) - b == a */
    add     x0, sp, #112
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, sp, #80
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #112
    add     x1, sp, #48
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_ffail

    /* a + (-a) == 0 */
    add     x0, sp, #112
    add     x1, sp, #48
    bl      SYM(mako_fe25519_neg)
    add     x0, sp, #112
    add     x1, sp, #48
    add     x2, sp, #112
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #112
    bl      SYM(mako_fe25519_is_zero)
    cmp     x0, #1
    b.ne    .Lx25519_ffail

    /* mul_a24(a) == mul(a, 121665) */
    mov     x3, #0xdb41
    movk    x3, #0x1, lsl #16
    stp     x3, xzr, [sp, #144]
    stp     xzr, xzr, [sp, #160]
    add     x0, sp, #112
    add     x1, sp, #48
    bl      SYM(mako_fe25519_mul_a24)
    add     x0, sp, #176
    add     x1, sp, #48
    add     x2, sp, #144
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #112
    add     x1, sp, #176
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_ffail

    /* a * inv(a) == 1 (non-zero) and pow_22523(a)^8 * a^5 == a */
    add     x0, sp, #48
    bl      SYM(mako_fe25519_is_zero)
    cbnz    x0, .Lx25519_fe_next
    add     x0, sp, #112
    add     x1, sp, #48
    bl      SYM(mako_fe25519_inv)
    add     x0, sp, #112
    add     x1, sp, #48
    add     x2, sp, #112
    bl      SYM(mako_fe25519_mul)
    mov     x3, #1
    stp     x3, xzr, [sp, #144]
    stp     xzr, xzr, [sp, #160]
    add     x0, sp, #112
    add     x1, sp, #144
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_ffail

    /* pow_22523(a)^8 * a^5 == a^p == a */
    add     x0, sp, #112
    add     x1, sp, #48
    bl      SYM(mako_fe25519_pow_22523)
    add     x0, sp, #112
    add     x1, sp, #112
    mov     x2, #3
    bl      SYM(mako_fe25519_sqrn)
    add     x0, sp, #144
    add     x1, sp, #48
    mov     x2, #2
    bl      SYM(mako_fe25519_sqrn)
    add     x0, sp, #144
    add     x1, sp, #144
    add     x2, sp, #48
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, sp, #144
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #112
    add     x1, sp, #48
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_ffail

.Lx25519_fe_next:
    subs    x19, x19, #1
    b.ne    .Lx25519_fe_fuzz

    /* 8 random X25519 DH commutativity trials: X25519(a, pub_b) == X25519(b, pub_a) */
    mov     x19, #8
.Lx25519_dh_fuzz:
    mov     x20, #0
.Lx25519_fill_sk:
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #48
    str     x0, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #64
    b.lo    .Lx25519_fill_sk
    /* [48]=skA, [80]=skB, [112]=pkA, [144]=pkB, [176]=shA, [208]=shB */
    add     x0, sp, #112
    add     x1, sp, #48
    bl      SYM(mako_x25519_base)
    add     x0, sp, #144
    add     x1, sp, #80
    bl      SYM(mako_x25519_base)
    add     x0, sp, #176
    add     x1, sp, #48
    add     x2, sp, #144
    bl      SYM(mako_x25519)
    add     x0, sp, #208
    add     x1, sp, #80
    add     x2, sp, #112
    bl      SYM(mako_x25519)
    add     x0, sp, #176
    add     x1, sp, #208
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lx25519_ffail
    subs    x19, x19, #1
    b.ne    .Lx25519_dh_fuzz

    mov     x0, #0
    b       .Lx25519_fret
.Lx25519_ffail:
    mov     x0, #1
.Lx25519_fret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_x25519_fuzz

/* =========================================================================
 * Test 3: Differential & aliasing tests for register-resident fe25519_mul/sqr
 * Compares fast fe25519_mul/sqr against u256_mul_wide + fe25519_reduce512.
 * Stack (352B): +32 prng[32], +64 a[32], +96 b[32], +128 wide[64],
 *               +192 ref[32], +224 got[32], +256 alias[32].
 * ========================================================================= */
FN_BEGIN mako_test_fe25519_mul_sqr_fast
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    add     x0, sp, #32
    movz    x1, #0x2551
    movk    x1, #0x9f01, lsl #16
    bl      SYM(mako_prng_seed)

    /* Edge cases: 0, 1, p-1, 2^256-1, plus 64 random pairs */
    mov     x19, #68
.Lfe_ms_loop:
    cmp     x19, #68
    b.eq    .Lfe_ms_zero
    cmp     x19, #67
    b.eq    .Lfe_ms_max
    cmp     x19, #66
    b.eq    .Lfe_ms_pm1
    cmp     x19, #65
    b.eq    .Lfe_ms_one
    /* Random a, b */
    mov     x20, #0
.Lfe_ms_fill:
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20, lsl #3]
    add     x20, x20, #1
    cmp     x20, #8
    b.lo    .Lfe_ms_fill
    b       .Lfe_ms_check
.Lfe_ms_zero:
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    b       .Lfe_ms_check
.Lfe_ms_max:
    mov     x0, #-1
    stp     x0, x0, [sp, #64]
    stp     x0, x0, [sp, #80]
    stp     x0, x0, [sp, #96]
    stp     x0, x0, [sp, #112]
    b       .Lfe_ms_check
.Lfe_ms_pm1:
    mov     x0, #-20
    mov     x1, #-1
    mov     x2, #0x7fffffffffffffff
    stp     x0, x1, [sp, #64]
    stp     x1, x2, [sp, #80]
    stp     x0, x1, [sp, #96]
    stp     x1, x2, [sp, #112]
    b       .Lfe_ms_check
.Lfe_ms_one:
    mov     x0, #1
    stp     x0, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    mov     x0, #-19
    mov     x1, #-1
    mov     x2, #0x7fffffffffffffff
    stp     x0, x1, [sp, #96]
    stp     x1, x2, [sp, #112]
.Lfe_ms_check:
    /* 1. Reference mul: reduce512(u256_mul_wide(a, b)) */
    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_u256_mul_wide)
    add     x0, sp, #192
    add     x1, sp, #128
    bl      SYM(mako_fe25519_reduce512)
    /* Fast mul out-of-place */
    add     x0, sp, #224
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #192
    add     x1, sp, #224
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lfe_ms_fail
    /* Fast mul aliased dst == a */
    ldp     x0, x1, [sp, #64]
    ldp     x2, x3, [sp, #80]
    stp     x0, x1, [sp, #256]
    stp     x2, x3, [sp, #272]
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #96
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #192
    add     x1, sp, #256
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lfe_ms_fail
    /* 2. Reference sqr: reduce512(u256_mul_wide(a, a)) */
    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #64
    bl      SYM(mako_u256_mul_wide)
    add     x0, sp, #192
    add     x1, sp, #128
    bl      SYM(mako_fe25519_reduce512)
    /* Fast sqr out-of-place */
    add     x0, sp, #224
    add     x1, sp, #64
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #192
    add     x1, sp, #224
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lfe_ms_fail
    /* Fast sqr aliased dst == a */
    ldp     x0, x1, [sp, #64]
    ldp     x2, x3, [sp, #80]
    stp     x0, x1, [sp, #256]
    stp     x2, x3, [sp, #272]
    add     x0, sp, #256
    add     x1, sp, #256
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #192
    add     x1, sp, #256
    mov     x2, #32
    bl      .Lx25519_memcmp
    cbnz    x0, .Lfe_ms_fail

    subs    x19, x19, #1
    b.ne    .Lfe_ms_loop
    mov     x0, #0
    b       .Lfe_ms_ret
.Lfe_ms_fail:
    mov     x0, #1
.Lfe_ms_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
FN_END mako_test_fe25519_mul_sqr_fast

SECTION_RODATA
.balign 8
/* RFC 7748 sec. 5.2 Vector 1 */
.Lrfc_s1:
    .byte 0xa5,0x46,0xe3,0x6b,0xf0,0x52,0x7c,0x9d,0x3b,0x16,0x15,0x4b,0x82,0x46,0x5e,0xdd
    .byte 0x62,0x14,0x4c,0x0a,0xc1,0xfc,0x5a,0x18,0x50,0x6a,0x22,0x44,0xba,0x44,0x9a,0xc4
.Lrfc_u1:
    .byte 0xe6,0xdb,0x68,0x67,0x58,0x30,0x30,0xdb,0x35,0x94,0xc1,0xa4,0x24,0xb1,0x5f,0x7c
    .byte 0x72,0x66,0x24,0xec,0x26,0xb3,0x35,0x3b,0x10,0xa9,0x03,0xa6,0xd0,0xab,0x1c,0x4c
.Lrfc_e1:
    .byte 0xc3,0xda,0x55,0x37,0x9d,0xe9,0xc6,0x90,0x8e,0x94,0xea,0x4d,0xf2,0x8d,0x08,0x4f
    .byte 0x32,0xec,0xcf,0x03,0x49,0x1c,0x71,0xf7,0x54,0xb4,0x07,0x55,0x77,0xa2,0x85,0x52
/* RFC 7748 sec. 5.2 Vector 2 */
.Lrfc_s2:
    .byte 0x4b,0x66,0xe9,0xd4,0xd1,0xb4,0x67,0x3c,0x5a,0xd2,0x26,0x91,0x95,0x7d,0x6a,0xf5
    .byte 0xc1,0x1b,0x64,0x21,0xe0,0xea,0x01,0xd4,0x2c,0xa4,0x16,0x9e,0x79,0x18,0xba,0x0d
.Lrfc_u2:
    .byte 0xe5,0x21,0x0f,0x12,0x78,0x68,0x11,0xd3,0xf4,0xb7,0x95,0x9d,0x05,0x38,0xae,0x2c
    .byte 0x31,0xdb,0xe7,0x10,0x6f,0xc0,0x3c,0x3e,0xfc,0x4c,0xd5,0x49,0xc7,0x15,0xa4,0x93
.Lrfc_e2:
    .byte 0x95,0xcb,0xde,0x94,0x76,0xe8,0x90,0x7d,0x7a,0xad,0xe4,0x5c,0xb4,0xb8,0x73,0xf8
    .byte 0x8b,0x59,0x5a,0x68,0x79,0x9f,0xa1,0x52,0xe6,0xf8,0xf7,0x64,0x7a,0xac,0x79,0x57
/* RFC 7748 sec. 6.1 Alice/Bob DH */
.Lrfc_a_priv:
    .byte 0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45
    .byte 0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
.Lrfc_a_pub:
    .byte 0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a
    .byte 0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a
.Lrfc_b_priv:
    .byte 0x5d,0xab,0x08,0x7e,0x62,0x4a,0x8a,0x4b,0x79,0xe1,0x7f,0x8b,0x83,0x80,0x0e,0xe6
    .byte 0x6f,0x3b,0xb1,0x29,0x26,0x18,0xb6,0xfd,0x1c,0x2f,0x8b,0x27,0xff,0x88,0xe0,0xeb
.Lrfc_b_pub:
    .byte 0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37
    .byte 0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f
.Lrfc_shared:
    .byte 0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,0x72,0x8e,0x3b,0xf4,0x80,0x35,0x0f,0x25
    .byte 0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42
/* RFC 7748 sec. 5.2 iterated basepoint 9 */
.Lrfc_iter1:
    .byte 0x42,0x2c,0x8e,0x7a,0x62,0x27,0xd7,0xbc,0xa1,0x35,0x0b,0x3e,0x2b,0xb7,0x27,0x9f
    .byte 0x78,0x97,0xb8,0x7b,0xb6,0x85,0x4b,0x78,0x3c,0x60,0xe8,0x03,0x11,0xae,0x30,0x79
.Lrfc_iter1000:
    .byte 0x68,0x4c,0xf5,0x9b,0xa8,0x33,0x09,0x55,0x28,0x00,0xef,0x56,0x6f,0x2f,0x4d,0x3c
    .byte 0x1c,0x38,0x87,0xc4,0x93,0x60,0xe3,0x87,0x5f,0x2e,0xb9,0x4d,0x99,0x53,0x2c,0x51
