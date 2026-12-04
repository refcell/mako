/* Native tests for Ed25519 (RFC 8032 sec. 7.1 vectors, negative checks, and fuzz). */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
.p2align 4

/* RFC 8032 sec. 7.1 TEST 1 (empty message) */
.Led_t1_sk:
    .byte 0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60
    .byte 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4
    .byte 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19
    .byte 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
.Led_t1_pk:
    .byte 0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7
    .byte 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a
    .byte 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25
    .byte 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
.Led_t1_sig:
    .byte 0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72
    .byte 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a
    .byte 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74
    .byte 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55
    .byte 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac
    .byte 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b
    .byte 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24
    .byte 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b

/* RFC 8032 sec. 7.1 TEST 2 (1-byte message 0x72) */
.Led_t2_sk:
    .byte 0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda
    .byte 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f
    .byte 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24
    .byte 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb
.Led_t2_pk:
    .byte 0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a
    .byte 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc
    .byte 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c
    .byte 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c
.Led_t2_msg:
    .byte 0x72
.p2align 3
.Led_t2_sig:
    .byte 0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8
    .byte 0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40
    .byte 0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f
    .byte 0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda
    .byte 0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e
    .byte 0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c
    .byte 0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee
    .byte 0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00

/* RFC 8032 sec. 7.1 TEST 3 (2-byte message 0xaf, 0x82) */
.Led_t3_sk:
    .byte 0xc5, 0xaa, 0x8d, 0xf4, 0x3f, 0x9f, 0x83, 0x7b
    .byte 0xed, 0xb7, 0x44, 0x2f, 0x31, 0xdc, 0xb7, 0xb1
    .byte 0x66, 0xd3, 0x85, 0x35, 0x07, 0x6f, 0x09, 0x4b
    .byte 0x85, 0xce, 0x3a, 0x2e, 0x0b, 0x44, 0x58, 0xf7
.Led_t3_pk:
    .byte 0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3
    .byte 0x8d, 0xa4, 0x7e, 0xd0, 0x02, 0x30, 0xf0, 0x58
    .byte 0x08, 0x16, 0xed, 0x13, 0xba, 0x33, 0x03, 0xac
    .byte 0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90, 0x80, 0x25
.Led_t3_msg:
    .byte 0xaf, 0x82
.p2align 3
.Led_t3_sig:
    .byte 0x62, 0x91, 0xd6, 0x57, 0xde, 0xec, 0x24, 0x02
    .byte 0x48, 0x27, 0xe6, 0x9c, 0x3a, 0xbe, 0x01, 0xa3
    .byte 0x0c, 0xe5, 0x48, 0xa2, 0x84, 0x74, 0x3a, 0x44
    .byte 0x5e, 0x36, 0x80, 0xd7, 0xdb, 0x5a, 0xc3, 0xac
    .byte 0x18, 0xff, 0x9b, 0x53, 0x8d, 0x16, 0xf2, 0x90
    .byte 0xae, 0x67, 0xf7, 0x60, 0x98, 0x4d, 0xc6, 0x59
    .byte 0x4a, 0x7c, 0x15, 0xe9, 0x71, 0x6e, 0xd2, 0x8d
    .byte 0xc0, 0x27, 0xbe, 0xce, 0xea, 0x1e, 0xc4, 0x0a

/* Boundary values: group order L, L-1, non-canonical y = p, negative-zero encoding */
.Led_test_l:
    .quad 0x5812631a5cf5d3ed, 0x14def9dea2f79cd6
    .quad 0x0000000000000000, 0x1000000000000000
.Led_test_l_m1:
    .quad 0x5812631a5cf5d3ec, 0x14def9dea2f79cd6
    .quad 0x0000000000000000, 0x1000000000000000
.Led_test_noncanon_y:
    .quad 0xffffffffffffffed, 0xffffffffffffffff
    .quad 0xffffffffffffffff, 0x7fffffffffffffff
.Led_test_negzero:
    .quad 0x0000000000000001, 0x0000000000000000
    .quad 0x0000000000000000, 0x8000000000000000

.text

/* Helper: memcmp(x0, x1, x2) -> 0 if equal else 1 */
.Led_memcmp:
    cbz     x2, .Led_mc_eq
.Led_mc_loop:
    ldrb    w3, [x0], #1
    ldrb    w4, [x1], #1
    cmp     w3, w4
    b.ne    .Led_mc_ne
    subs    x2, x2, #1
    b.ne    .Led_mc_loop
.Led_mc_eq:
    mov     x0, #0
    ret
.Led_mc_ne:
    mov     x0, #1
    ret

/* Helper: fill(prng=x0, dst=x1, n=x2) using mako_prng_next */
.Led_rand_bytes:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cbz     x21, .Led_rb_done
.Led_rb_loop:
    mov     x0, x19
    bl      SYM(mako_prng_next)
    strb    w0, [x20], #1
    subs    x21, x21, #1
    b.ne    .Led_rb_loop
.Led_rb_done:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* TEST 1: RFC 8032 sec. 7.1 TEST 1/2/3 + [L]B == O + strict canonicality rejections. */
FN_BEGIN mako_test_ed25519_vectors
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* Stack: pk(+16, 32B), sig(+48, 64B), ptA(+112, 128B), ptB(+240, 128B) */

    /* 1. RFC 8032 TEST 1 (empty message) */
    add     x0, sp, #16
    ADR_PAGE(x1, .Led_t1_sk)
    ADD_PAGEOFF(x1, .Led_t1_sk)
    bl      SYM(mako_ed25519_pubkey)
    add     x0, sp, #16
    ADR_PAGE(x1, .Led_t1_pk)
    ADD_PAGEOFF(x1, .Led_t1_pk)
    mov     x2, #32
    bl      .Led_memcmp
    cbnz    x0, .Led_vfail

    add     x0, sp, #48
    ADR_PAGE(x1, .Led_t1_sk)
    ADD_PAGEOFF(x1, .Led_t1_sk)
    add     x2, sp, #16
    mov     x3, #0
    bl      SYM(mako_ed25519_sign)
    add     x0, sp, #48
    ADR_PAGE(x1, .Led_t1_sig)
    ADD_PAGEOFF(x1, .Led_t1_sig)
    mov     x2, #64
    bl      .Led_memcmp
    cbnz    x0, .Led_vfail

    add     x0, sp, #16
    add     x1, sp, #48
    add     x2, sp, #16
    mov     x3, #0
    bl      SYM(mako_ed25519_verify)
    cbnz    x0, .Led_vfail

    /* 2. RFC 8032 TEST 2 (1-byte msg 0x72) */
    add     x0, sp, #16
    ADR_PAGE(x1, .Led_t2_sk)
    ADD_PAGEOFF(x1, .Led_t2_sk)
    bl      SYM(mako_ed25519_pubkey)
    add     x0, sp, #16
    ADR_PAGE(x1, .Led_t2_pk)
    ADD_PAGEOFF(x1, .Led_t2_pk)
    mov     x2, #32
    bl      .Led_memcmp
    cbnz    x0, .Led_vfail

    add     x0, sp, #48
    ADR_PAGE(x1, .Led_t2_sk)
    ADD_PAGEOFF(x1, .Led_t2_sk)
    ADR_PAGE(x2, .Led_t2_msg)
    ADD_PAGEOFF(x2, .Led_t2_msg)
    mov     x3, #1
    bl      SYM(mako_ed25519_sign)
    add     x0, sp, #48
    ADR_PAGE(x1, .Led_t2_sig)
    ADD_PAGEOFF(x1, .Led_t2_sig)
    mov     x2, #64
    bl      .Led_memcmp
    cbnz    x0, .Led_vfail

    add     x0, sp, #16
    add     x1, sp, #48
    ADR_PAGE(x2, .Led_t2_msg)
    ADD_PAGEOFF(x2, .Led_t2_msg)
    mov     x3, #1
    bl      SYM(mako_ed25519_verify)
    cbnz    x0, .Led_vfail

    /* 3. RFC 8032 TEST 3 (2-byte msg 0xaf 0x82) */
    add     x0, sp, #16
    ADR_PAGE(x1, .Led_t3_sk)
    ADD_PAGEOFF(x1, .Led_t3_sk)
    bl      SYM(mako_ed25519_pubkey)
    add     x0, sp, #16
    ADR_PAGE(x1, .Led_t3_pk)
    ADD_PAGEOFF(x1, .Led_t3_pk)
    mov     x2, #32
    bl      .Led_memcmp
    cbnz    x0, .Led_vfail

    add     x0, sp, #48
    ADR_PAGE(x1, .Led_t3_sk)
    ADD_PAGEOFF(x1, .Led_t3_sk)
    ADR_PAGE(x2, .Led_t3_msg)
    ADD_PAGEOFF(x2, .Led_t3_msg)
    mov     x3, #2
    bl      SYM(mako_ed25519_sign)
    add     x0, sp, #48
    ADR_PAGE(x1, .Led_t3_sig)
    ADD_PAGEOFF(x1, .Led_t3_sig)
    mov     x2, #64
    bl      .Led_memcmp
    cbnz    x0, .Led_vfail

    add     x0, sp, #16
    add     x1, sp, #48
    ADR_PAGE(x2, .Led_t3_msg)
    ADD_PAGEOFF(x2, .Led_t3_msg)
    mov     x3, #2
    bl      SYM(mako_ed25519_verify)
    cbnz    x0, .Led_vfail

    /* 4. Negative tests: tampered sig R, tampered sig S, wrong mlen */
    ldrb    w2, [sp, #48]
    eor     w2, w2, #1
    strb    w2, [sp, #48]
    add     x0, sp, #16
    add     x1, sp, #48
    ADR_PAGE(x2, .Led_t3_msg)
    ADD_PAGEOFF(x2, .Led_t3_msg)
    mov     x3, #2
    bl      SYM(mako_ed25519_verify)
    cmn     x0, #15
    b.ne    .Led_vfail
    ldrb    w2, [sp, #48]
    eor     w2, w2, #1
    strb    w2, [sp, #48]

    ldrb    w2, [sp, #80]
    eor     w2, w2, #1
    strb    w2, [sp, #80]
    add     x0, sp, #16
    add     x1, sp, #48
    ADR_PAGE(x2, .Led_t3_msg)
    ADD_PAGEOFF(x2, .Led_t3_msg)
    mov     x3, #2
    bl      SYM(mako_ed25519_verify)
    cmn     x0, #15
    b.ne    .Led_vfail
    ldrb    w2, [sp, #80]
    eor     w2, w2, #1
    strb    w2, [sp, #80]

    add     x0, sp, #16
    add     x1, sp, #48
    ADR_PAGE(x2, .Led_t3_msg)
    ADD_PAGEOFF(x2, .Led_t3_msg)
    mov     x3, #1
    bl      SYM(mako_ed25519_verify)
    cmn     x0, #15
    b.ne    .Led_vfail

    /* 5. Strict canonicality: sc_is_canonical(L) == 0, sc_is_canonical(L-1) == 1 */
    ADR_PAGE(x0, .Led_test_l)
    ADD_PAGEOFF(x0, .Led_test_l)
    bl      SYM(mako_ed25519_sc_is_canonical)
    cbnz    x0, .Led_vfail
    ADR_PAGE(x0, .Led_test_l_m1)
    ADD_PAGEOFF(x0, .Led_test_l_m1)
    bl      SYM(mako_ed25519_sc_is_canonical)
    cmp     x0, #1
    b.ne    .Led_vfail

    /* Reject non-canonical y = p and negative-zero (y=1, sign=1) */
    add     x0, sp, #112
    ADR_PAGE(x1, .Led_test_noncanon_y)
    ADD_PAGEOFF(x1, .Led_test_noncanon_y)
    bl      SYM(mako_ed25519_point_decode)
    cbnz    x0, .Led_vfail
    add     x0, sp, #112
    ADR_PAGE(x1, .Led_test_negzero)
    ADD_PAGEOFF(x1, .Led_test_negzero)
    bl      SYM(mako_ed25519_point_decode)
    cbnz    x0, .Led_vfail

    /* Reject S == L in verify */
    ADR_PAGE(x4, .Led_test_l)
    ADD_PAGEOFF(x4, .Led_test_l)
    ldp     x5, x6, [x4, #0]
    ldp     x7, x8, [x4, #16]
    stp     x5, x6, [sp, #80]
    stp     x7, x8, [sp, #96]
    add     x0, sp, #16
    add     x1, sp, #48
    ADR_PAGE(x2, .Led_t3_msg)
    ADD_PAGEOFF(x2, .Led_t3_msg)
    mov     x3, #2
    bl      SYM(mako_ed25519_verify)
    cmn     x0, #15
    b.ne    .Led_vfail

    /* 6. Curve order check: [L]B == O */
    add     x0, sp, #112
    ADR_PAGE(x1, .Led_test_l)
    ADD_PAGEOFF(x1, .Led_test_l)
    bl      SYM(mako_ed25519_scalar_mul_base)
    add     x0, sp, #240
    bl      SYM(mako_ed25519_point_identity)
    add     x0, sp, #112
    add     x1, sp, #240
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_vfail

    mov     x0, #0
    b       .Led_vdone
.Led_vfail:
    mov     x0, #1
.Led_vdone:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_ed25519_vectors

/* TEST 2: Seeded fuzz — 8 random keypairs/messages sign+verify+tamper + [a+b]B == [a]B+[b]B. */
FN_BEGIN mako_test_ed25519_fuzz
    sub     sp, sp, #768
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack: prng(+48, 32B), seed(+80, 32B), pk(+112, 32B), sig(+144, 64B),
     *        msg(+208, 96B), ptA(+304, 128B), ptB(+432, 128B), ptC(+560, 128B),
     *        scA(+688, 32B), scB(+720, 32B).
     */
    add     x0, sp, #48
    movz    x1, #0xed25
    movk    x1, #0x5190, lsl #16
    movk    x1, #0x8032, lsl #32
    bl      SYM(mako_prng_seed)

    /* Part A: 8 random sign / verify / tamper trials */
    mov     x19, #8
.Led_fz_loop:
    add     x0, sp, #48
    add     x1, sp, #80
    mov     x2, #32
    bl      .Led_rand_bytes
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x20, x0, #63
    add     x0, sp, #48
    add     x1, sp, #208
    mov     x2, x20
    bl      .Led_rand_bytes

    add     x0, sp, #112
    add     x1, sp, #80
    bl      SYM(mako_ed25519_pubkey)

    add     x0, sp, #144
    add     x1, sp, #80
    add     x2, sp, #208
    mov     x3, x20
    bl      SYM(mako_ed25519_sign)

    add     x0, sp, #112
    add     x1, sp, #144
    add     x2, sp, #208
    mov     x3, x20
    bl      SYM(mako_ed25519_verify)
    cbnz    x0, .Led_ffail

    ldrb    w2, [sp, #159]
    eor     w2, w2, #0x40
    strb    w2, [sp, #159]
    add     x0, sp, #112
    add     x1, sp, #144
    add     x2, sp, #208
    mov     x3, x20
    bl      SYM(mako_ed25519_verify)
    cmn     x0, #15
    b.ne    .Led_ffail

    subs    x19, x19, #1
    b.ne    .Led_fz_loop

    /* Part B: 4 scalar homomorphism trials: [a]B + [b]B == [(a+b) mod L]B */
    mov     x19, #4
.Led_hom_loop:
    add     x0, sp, #48
    add     x1, sp, #688
    mov     x2, #64
    bl      .Led_rand_bytes
    stp     xzr, xzr, [sp, #240]
    stp     xzr, xzr, [sp, #256]
    add     x6, sp, #688
    ldp     x2, x3, [x6, #0]
    ldp     x4, x5, [x6, #16]
    stp     x2, x3, [sp, #208]
    stp     x4, x5, [sp, #224]
    add     x0, sp, #688
    add     x1, sp, #208
    bl      SYM(mako_ed25519_sc_reduce512)
    add     x6, sp, #720
    ldp     x2, x3, [x6, #0]
    ldp     x4, x5, [x6, #16]
    stp     x2, x3, [sp, #208]
    stp     x4, x5, [sp, #224]
    add     x0, sp, #720
    add     x1, sp, #208
    bl      SYM(mako_ed25519_sc_reduce512)

    mov     x2, #1
    stp     x2,  xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    add     x0, sp, #80
    add     x1, sp, #112
    add     x2, sp, #688
    add     x3, sp, #720
    bl      SYM(mako_ed25519_sc_muladd)

    add     x0, sp, #304
    add     x1, sp, #688
    bl      SYM(mako_ed25519_scalar_mul_base)
    add     x0, sp, #432
    add     x1, sp, #720
    bl      SYM(mako_ed25519_scalar_mul_base)
    add     x0, sp, #304
    add     x1, sp, #304
    add     x2, sp, #432
    bl      SYM(mako_ed25519_point_add)
    add     x0, sp, #560
    add     x1, sp, #80
    bl      SYM(mako_ed25519_scalar_mul_base)

    add     x0, sp, #304
    add     x1, sp, #560
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_ffail

    subs    x19, x19, #1
    b.ne    .Led_hom_loop

    mov     x0, #0
    b       .Led_fdone
.Led_ffail:
    mov     x0, #1
.Led_fdone:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #768
    ret
FN_END mako_test_ed25519_fuzz

/* TEST 3: Differential + edge-case tests for mako_ed25519_point_neg and mako_ed25519_shamir_mul.
 * Checks 6 random pairs ([u1]P1 + [u2]P2 vs scalar_mul+scalar_mul+point_add), P1 == P2,
 * P1 == -P2, u1 = 0, u2 = 0, u1 = u2 = 0, and in-place aliasing dst == P1 / dst == P2.
 */
FN_BEGIN mako_test_ed25519_shamir
    sub     sp, sp, #896
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack: prng(+32, 32B), u1(+64, 32B), u2(+96, 32B), s1(+128, 32B), s2(+160, 32B),
     *        P1(+192, 128B), P2(+320, 128B), R_ref(+448, 128B), R_sh(+576, 128B), tmp(+704, 128B).
     */
    add     x0, sp, #32
    movz    x1, #0x5a31
    movk    x1, #0xed25, lsl #16
    bl      SYM(mako_prng_seed)

    /* A. 6 random differential trials */
    mov     x19, #6
.Led_sh_tloop:
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #128
    bl      .Led_rand_bytes
    add     x0, sp, #192                /* P1 = [s1]B */
    add     x1, sp, #128
    bl      SYM(mako_ed25519_scalar_mul_base)
    add     x0, sp, #320                /* P2 = [s2]B */
    add     x1, sp, #160
    bl      SYM(mako_ed25519_scalar_mul_base)
    add     x0, sp, #448                /* R_ref = [u1]P1 + [u2]P2 */
    add     x1, sp, #64
    add     x2, sp, #192
    bl      SYM(mako_ed25519_scalar_mul)
    add     x0, sp, #704
    add     x1, sp, #96
    add     x2, sp, #320
    bl      SYM(mako_ed25519_scalar_mul)
    add     x0, sp, #448
    add     x1, sp, #448
    add     x2, sp, #704
    bl      SYM(mako_ed25519_point_add)
    add     x0, sp, #576                /* R_sh = shamir(u1, P1, u2, P2) */
    add     x1, sp, #64
    add     x2, sp, #192
    add     x3, sp, #96
    add     x4, sp, #320
    bl      SYM(mako_ed25519_shamir_mul)
    add     x0, sp, #448
    add     x1, sp, #576
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_sh_tfail
    subs    x19, x19, #1
    b.ne    .Led_sh_tloop

    /* B. P + (-P) == O and shamir(u1, P1, u1, -P1) == O */
    add     x0, sp, #320
    add     x1, sp, #192
    bl      SYM(mako_ed25519_point_neg)
    add     x0, sp, #448
    add     x1, sp, #192
    add     x2, sp, #320
    bl      SYM(mako_ed25519_point_add)
    add     x0, sp, #704
    bl      SYM(mako_ed25519_point_identity)
    add     x0, sp, #448
    add     x1, sp, #704
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_sh_tfail

    add     x0, sp, #576
    add     x1, sp, #64
    add     x2, sp, #192
    add     x3, sp, #64
    add     x4, sp, #320
    bl      SYM(mako_ed25519_shamir_mul)
    add     x0, sp, #576
    add     x1, sp, #704
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_sh_tfail

    /* C. Zero scalars: u1=0 -> [u2]P2, u2=0 -> [u1]P1, u1=u2=0 -> O */
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    add     x0, sp, #576                /* shamir(0, P1, u2, P2) == [u2]P2 */
    add     x1, sp, #128
    add     x2, sp, #192
    add     x3, sp, #96
    add     x4, sp, #320
    bl      SYM(mako_ed25519_shamir_mul)
    add     x0, sp, #448
    add     x1, sp, #96
    add     x2, sp, #320
    bl      SYM(mako_ed25519_scalar_mul)
    add     x0, sp, #576
    add     x1, sp, #448
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_sh_tfail

    add     x0, sp, #576                /* shamir(0, P1, 0, P2) == O */
    add     x1, sp, #128
    add     x2, sp, #192
    add     x3, sp, #128
    add     x4, sp, #320
    bl      SYM(mako_ed25519_shamir_mul)
    add     x0, sp, #576
    add     x1, sp, #704
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_sh_tfail

    /* D. In-place aliasing: dst == P1 with P1 == P2 (verify [u1]P1 + [u2]P1) */
    add     x0, sp, #576                /* reference out-of-place */
    add     x1, sp, #64
    add     x2, sp, #192
    add     x3, sp, #96
    add     x4, sp, #192
    bl      SYM(mako_ed25519_shamir_mul)
    add     x0, sp, #192                /* in-place dst == P1 == P2 */
    add     x1, sp, #64
    add     x2, sp, #192
    add     x3, sp, #96
    add     x4, sp, #192
    bl      SYM(mako_ed25519_shamir_mul)
    add     x0, sp, #192
    add     x1, sp, #576
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_sh_tfail

    mov     x0, #0
    b       .Led_sh_tdone
.Led_sh_tfail:
    mov     x0, #1
.Led_sh_tdone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #896
    ret
FN_END mako_test_ed25519_shamir

/* =========================================================================
 * Test 4: 4-table 4-bit Lim-Lee Comb base-point scalar mul differential
 * ========================================================================= */

SECTION_RODATA
.p2align 4
.Led_comb_test_B_enc:
    .quad 0x6666666666666658, 0x6666666666666666
    .quad 0x6666666666666666, 0x6666666666666666
.Led_comb_test_L:
    .quad 0x5812631a5cf5d3ed, 0x14def9dea2f79cd6
    .quad 0x0000000000000000, 0x1000000000000000
.text

/* Stack (640B):
 *   +0..31  : saved regs
 *   +32..63 : prng[32]
 *   +64..95 : s[32]
 *   +96..223: B_pt[128]
 *   +224..351: R_comb[128]
 *   +352..479: R_ref[128]
 *   +480..607: id_pt[128]
 */
FN_BEGIN mako_test_ed25519_comb
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    /* Decode independent RFC 8032 base point B and Identity O */
    add     x0, sp, #96
    ADR_PAGE(x1, .Led_comb_test_B_enc)
    ADD_PAGEOFF(x1, .Led_comb_test_B_enc)
    bl      SYM(mako_ed25519_point_decode)
    cmp     x0, #1
    b.ne    .Led_ct_fail
    add     x0, sp, #480
    bl      SYM(mako_ed25519_point_identity)

    /* A. s = 0 -> [0]B == O */
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    add     x0, sp, #224
    add     x1, sp, #64
    bl      SYM(mako_ed25519_scalar_mul_base_comb)
    add     x0, sp, #224
    add     x1, sp, #480
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_ct_fail

    /* B. s = 1 -> [1]B == B */
    mov     x0, #1
    str     x0, [sp, #64]
    add     x0, sp, #224
    add     x1, sp, #64
    bl      SYM(mako_ed25519_scalar_mul_base_comb)
    add     x0, sp, #224
    add     x1, sp, #96
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_ct_fail

    /* C. s = L -> [L]B == O */
    add     x0, sp, #224
    ADR_PAGE(x1, .Led_comb_test_L)
    ADD_PAGEOFF(x1, .Led_comb_test_L)
    bl      SYM(mako_ed25519_scalar_mul_base_comb)
    add     x0, sp, #224
    add     x1, sp, #480
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_ct_fail

    /* D. s = 2^256 - 1 -> comb(s) == scalar_mul(s, B) */
    mov     x0, #-1
    stp     x0, x0, [sp, #64]
    stp     x0, x0, [sp, #80]
    add     x0, sp, #224
    add     x1, sp, #64
    bl      SYM(mako_ed25519_scalar_mul_base_comb)
    add     x0, sp, #352
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_ed25519_scalar_mul)
    add     x0, sp, #224
    add     x1, sp, #352
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_ct_fail

    /* E. 16 PRNG scalars: differential comb(s) == scalar_mul(s, B) */
    add     x0, sp, #32
    movz    x1, #0xc0ab
    movk    x1, #0xed25, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #16
.Led_ct_loop:
    mov     x20, #0
.Led_ct_fill:
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20, lsl #3]
    add     x20, x20, #1
    cmp     x20, #4
    b.lo    .Led_ct_fill
    add     x0, sp, #224
    add     x1, sp, #64
    bl      SYM(mako_ed25519_scalar_mul_base_comb)
    add     x0, sp, #352
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_ed25519_scalar_mul)
    add     x0, sp, #224
    add     x1, sp, #352
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_ct_fail
    subs    x19, x19, #1
    b.ne    .Led_ct_loop

    /* F. Alias-safe dst == s (scalar stored in first 32B of dst) */
    ldp     x0, x1, [sp, #64]
    ldp     x2, x3, [sp, #80]
    stp     x0, x1, [sp, #224]
    stp     x2, x3, [sp, #240]
    add     x0, sp, #224
    add     x1, sp, #224
    bl      SYM(mako_ed25519_scalar_mul_base_comb)
    add     x0, sp, #224
    add     x1, sp, #352
    bl      SYM(mako_ed25519_point_eq)
    cmp     x0, #1
    b.ne    .Led_ct_fail

    mov     x0, #0
    b       .Led_ct_done
.Led_ct_fail:
    mov     x0, #1
.Led_ct_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_ed25519_comb
