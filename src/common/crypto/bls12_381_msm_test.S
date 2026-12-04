/* Native AArch64 tests for BLS12-381 Bowe G1 subgroup check & G1/G2 Pippenger MSM. */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
.p2align 3
/* Official BLS12-381 G1 generator in EIP-2537 128-byte padded BE format. */
L_msm_g1_pad:
    .quad 0, 0
    .byte 0x17, 0xf1, 0xd3, 0xa7, 0x31, 0x97, 0xd7, 0x94
    .byte 0x26, 0x95, 0x63, 0x8c, 0x4f, 0xa9, 0xac, 0x0f
    .byte 0xc3, 0x68, 0x8c, 0x4f, 0x97, 0x74, 0xb9, 0x05
    .byte 0xa1, 0x4e, 0x3a, 0x3f, 0x17, 0x1b, 0xac, 0x58
    .byte 0x6c, 0x55, 0xe8, 0x3f, 0xf9, 0x7a, 0x1a, 0xef
    .byte 0xfb, 0x3a, 0xf0, 0x0a, 0xdb, 0x22, 0xc6, 0xbb
    .quad 0, 0
    .byte 0x08, 0xb3, 0xf4, 0x81, 0xe3, 0xaa, 0xa0, 0xf1
    .byte 0xa0, 0x9e, 0x30, 0xed, 0x74, 0x1d, 0x8a, 0xe4
    .byte 0xfc, 0xf5, 0xe0, 0x95, 0xd5, 0xd0, 0x0a, 0xf6
    .byte 0x00, 0xdb, 0x18, 0xcb, 0x2c, 0x04, 0xb3, 0xed
    .byte 0xd0, 0x3c, 0xc7, 0x44, 0xa2, 0x88, 0x8a, 0xe4
    .byte 0x0c, 0xaa, 0x23, 0x29, 0x46, 0xc5, 0xe7, 0xe1

/* Official BLS12-381 G2 generator in EIP-2537 256-byte padded BE format. */
L_msm_g2_pad:
    .quad 0, 0
    .byte 0x02, 0x4a, 0xa2, 0xb2, 0xf0, 0x8f, 0x0a, 0x91
    .byte 0x26, 0x08, 0x05, 0x27, 0x2d, 0xc5, 0x10, 0x51
    .byte 0xc6, 0xe4, 0x7a, 0xd4, 0xfa, 0x40, 0x3b, 0x02
    .byte 0xb4, 0x51, 0x0b, 0x64, 0x7a, 0xe3, 0xd1, 0x77
    .byte 0x0b, 0xac, 0x03, 0x26, 0xa8, 0x05, 0xbb, 0xef
    .byte 0xd4, 0x80, 0x56, 0xc8, 0xc1, 0x21, 0xbd, 0xb8
    .quad 0, 0
    .byte 0x13, 0xe0, 0x2b, 0x60, 0x52, 0x71, 0x9f, 0x60
    .byte 0x7d, 0xac, 0xd3, 0xa0, 0x88, 0x27, 0x4f, 0x65
    .byte 0x59, 0x6b, 0xd0, 0xd0, 0x99, 0x20, 0xb6, 0x1a
    .byte 0xb5, 0xda, 0x61, 0xbb, 0xdc, 0x7f, 0x50, 0x49
    .byte 0x33, 0x4c, 0xf1, 0x12, 0x13, 0x94, 0x5d, 0x57
    .byte 0xe5, 0xac, 0x7d, 0x05, 0x5d, 0x04, 0x2b, 0x7e
    .quad 0, 0
    .byte 0x0c, 0xe5, 0xd5, 0x27, 0x72, 0x7d, 0x6e, 0x11
    .byte 0x8c, 0xc9, 0xcd, 0xc6, 0xda, 0x2e, 0x35, 0x1a
    .byte 0xad, 0xfd, 0x9b, 0xaa, 0x8c, 0xbd, 0xd3, 0xa7
    .byte 0x6d, 0x42, 0x9a, 0x69, 0x51, 0x60, 0xd1, 0x2c
    .byte 0x92, 0x3a, 0xc9, 0xcc, 0x3b, 0xac, 0xa2, 0x89
    .byte 0xe1, 0x93, 0x54, 0x86, 0x08, 0xb8, 0x28, 0x01
    .quad 0, 0
    .byte 0x06, 0x06, 0xc4, 0xa0, 0x2e, 0xa7, 0x34, 0xcc
    .byte 0x32, 0xac, 0xd2, 0xb0, 0x2b, 0xc2, 0x8b, 0x99
    .byte 0xcb, 0x3e, 0x28, 0x7e, 0x85, 0xa7, 0x63, 0xaf
    .byte 0x26, 0x74, 0x92, 0xab, 0x57, 0x2e, 0x99, 0xab
    .byte 0x3f, 0x37, 0x0d, 0x27, 0x5c, 0xec, 0x1d, 0xa1
    .byte 0xaa, 0xa9, 0x07, 0x5f, 0xf0, 0x5f, 0x79, 0xbe

/* Off-subgroup 3-torsion point (0, 2) on y^2 = x^3 + 4. */
L_msm_g1_torsion3:
    .space 127, 0
    .byte 2

/* Boundary scalars for recode4 and edge MSM checks. */
L_msm_sc_ff:
    .quad 0xffffffffffffffff, 0xffffffffffffffff
    .quad 0xffffffffffffffff, 0xffffffffffffffff
L_msm_sc_88:
    .quad 0x8888888888888888, 0x8888888888888888
    .quad 0x8888888888888888, 0x8888888888888888
L_msm_sc_77:
    .quad 0x7777777777777777, 0x7777777777777777
    .quad 0x7777777777777777, 0x7777777777777777

.text

/* Helper: memcmp(a, b, n) -> 1 if equal else 0. */
L_msm_eq:
    cbz     x2, .Lmeq_yes
.Lmeq_loop:
    ldrb    w3, [x0], #1
    ldrb    w4, [x1], #1
    cmp     w3, w4
    b.ne    .Lmeq_no
    subs    x2, x2, #1
    b.ne    .Lmeq_loop
.Lmeq_yes:
    mov     x0, #1
    ret
.Lmeq_no:
    mov     x0, #0
    ret

/* Test 1: Bowe G1 subgroup check, recode4 boundary digits, and G1/G2 madd cases. */
FN_BEGIN mako_test_bls12_381_msm_primitives
    sub     sp, sp, #1024
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Layout: digs=#32(64), g1a=#96(144), g1b=#240(144), g1c=#384(144),
     *         out1=#528(128), out2=#656(128), negq=#784(96) */

    /* 1. recode4(0xFF..FF): carry==1, digs[0]==3 (-1), digs[1..63]==0 */
    add     x0, sp, #32
    ADR_PAGE(x1, L_msm_sc_ff)
    ADD_PAGEOFF(x1, L_msm_sc_ff)
    bl      SYM(mako_bls_msm_recode4)
    cmp     x0, #1
    b.ne    .Lmp_fail
    ldrb    w3, [sp, #32]
    cmp     w3, #3
    b.ne    .Lmp_fail
    mov     x19, #1
.Lmp_rc_ff:
    add     x4, sp, #32
    ldrb    w3, [x4, x19]
    cbnz    w3, .Lmp_fail
    add     x19, x19, #1
    cmp     x19, #64
    b.lo    .Lmp_rc_ff

    /* 2. recode4(0x88..88): carry==1, digs[0]==17 (-8), digs[1..63]==15 (-7) */
    add     x0, sp, #32
    ADR_PAGE(x1, L_msm_sc_88)
    ADD_PAGEOFF(x1, L_msm_sc_88)
    bl      SYM(mako_bls_msm_recode4)
    cmp     x0, #1
    b.ne    .Lmp_fail
    ldrb    w3, [sp, #32]
    cmp     w3, #17
    b.ne    .Lmp_fail
    mov     x19, #1
.Lmp_rc_88:
    add     x4, sp, #32
    ldrb    w3, [x4, x19]
    cmp     w3, #15
    b.ne    .Lmp_fail
    add     x19, x19, #1
    cmp     x19, #64
    b.lo    .Lmp_rc_88

    /* 3. Bowe G1 subgroup check: G1, 2*G1 (Z != 1), O pass; 3-torsion (0,2) rejects */
    add     x0, sp, #96
    ADR_PAGE(x1, L_msm_g1_pad)
    ADD_PAGEOFF(x1, L_msm_g1_pad)
    mov     x2, #1
    bl      SYM(mako_bls_g1_from_pad128)
    cmp     x0, #1
    b.ne    .Lmp_fail

    add     x0, sp, #240
    add     x1, sp, #96
    bl      SYM(mako_bls_g1_double)        /* 2*G1 with Z != 1 */
    add     x0, sp, #240
    bl      SYM(mako_bls_g1_in_subgroup)
    cmp     x0, #1
    b.ne    .Lmp_fail

    add     x0, sp, #384
    mov     x1, #144
    bl      SYM(mako_bytes_zero)           /* O */
    add     x0, sp, #384
    bl      SYM(mako_bls_g1_in_subgroup)
    cmp     x0, #1
    b.ne    .Lmp_fail

    add     x0, sp, #384
    ADR_PAGE(x1, L_msm_g1_torsion3)
    ADD_PAGEOFF(x1, L_msm_g1_torsion3)
    mov     x2, #0
    bl      SYM(mako_bls_g1_from_pad128)   /* on curve */
    cmp     x0, #1
    b.ne    .Lmp_fail
    add     x0, sp, #384
    bl      SYM(mako_bls_g1_in_subgroup)   /* NOT in G1 */
    cbnz    x0, .Lmp_fail

    /* 4. G1 madd: O + G1 = G1, G1 + G1 = 2*G1 (dbl branch), 2*G1 + G1 = 3*G1, G1 + (-G1) = O */
    add     x0, sp, #384
    mov     x1, #144
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #384
    add     x1, sp, #384
    add     x2, sp, #96
    bl      SYM(mako_bls_g1_madd)          /* O + G1 */
    add     x0, sp, #384
    add     x1, sp, #384
    add     x2, sp, #96
    bl      SYM(mako_bls_g1_madd)          /* G1 + G1 (doubling path) */
    add     x0, sp, #528
    add     x1, sp, #384
    bl      SYM(mako_bls_g1_to_pad128)
    add     x0, sp, #656
    add     x1, sp, #240
    bl      SYM(mako_bls_g1_to_pad128)
    add     x0, sp, #528
    add     x1, sp, #656
    mov     x2, #128
    bl      L_msm_eq
    cbz     x0, .Lmp_fail

    /* 2*G1 + G1 via madd == 2*G1 + G1 via add */
    add     x0, sp, #384
    add     x1, sp, #384
    add     x2, sp, #96
    bl      SYM(mako_bls_g1_madd)
    add     x0, sp, #240
    add     x1, sp, #240
    add     x2, sp, #96
    bl      SYM(mako_bls_g1_add)
    add     x0, sp, #528
    add     x1, sp, #384
    bl      SYM(mako_bls_g1_to_pad128)
    add     x0, sp, #656
    add     x1, sp, #240
    bl      SYM(mako_bls_g1_to_pad128)
    add     x0, sp, #528
    add     x1, sp, #656
    mov     x2, #128
    bl      L_msm_eq
    cbz     x0, .Lmp_fail

    /* G1 + (-G1) via madd == O */
    add     x0, sp, #784
    add     x1, sp, #96
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #832
    add     x1, sp, #144
    bl      SYM(mako_bls_fp_neg)
    add     x0, sp, #384
    add     x1, sp, #96
    add     x2, sp, #784
    bl      SYM(mako_bls_g1_madd)
    add     x0, sp, #480                   /* Z field of g1c */
    bl      SYM(mako_bls_fp_is_zero)
    cmp     x0, #1
    b.ne    .Lmp_fail

    mov     x0, #0
    b       .Lmp_ret
.Lmp_fail:
    mov     x0, #1
.Lmp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1024
    ret
FN_END mako_test_bls12_381_msm_primitives

/* Test 2: G1 Pippenger MSM differential fuzz (k=1..12) + boundary scalars + error rejections. */
FN_BEGIN mako_test_bls12_381_g1msm_pippenger
    sub     sp, sp, #1, lsl #12            /* 4096B */
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout: prng=#48(32), g1=#80(144), cur=#224(144), ref=#368(144), tmp=#512(144),
     *         sc=#656(32), out1=#688(128), out2=#816(128), batch=#944(12*160 = 1920) */

    /* 1. Error rejections: len 0, 159, 641 */
    add     x0, sp, #688
    add     x1, sp, #944
    mov     x2, #0
    bl      SYM(mako_bls_g1msm_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lg1mt_fail
    add     x0, sp, #688
    add     x1, sp, #944
    mov     x2, #159
    bl      SYM(mako_bls_g1msm_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lg1mt_fail
    add     x0, sp, #688
    add     x1, sp, #944
    mov     x2, #641
    bl      SYM(mako_bls_g1msm_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lg1mt_fail

    /* 2. Off-subgroup 3-torsion point in 4-pair Pippenger chunk with scalar 0 MUST reject */
    add     x0, sp, #944
    mov     x1, #640
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #1424                  /* pair 3 = 944 + 480 */
    ADR_PAGE(x1, L_msm_g1_torsion3)
    ADD_PAGEOFF(x1, L_msm_g1_torsion3)
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #688
    add     x1, sp, #944
    mov     x2, #640
    bl      SYM(mako_bls_g1msm_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lg1mt_fail

    /* 3. Build 12 pairs: pairs 0..5 edge scalars (0xFF, 0, O+0xFF, 1, 0x88, 0x77),
     *    pairs 6..11 PRNG-seeded random scalars with distinct multiples of G1. */
    add     x0, sp, #48
    movz    x1, #0x3810
    movk    x1, #0x2537, lsl #16
    bl      SYM(mako_prng_seed)

    add     x0, sp, #80
    ADR_PAGE(x1, L_msm_g1_pad)
    ADD_PAGEOFF(x1, L_msm_g1_pad)
    mov     x2, #0
    bl      SYM(mako_bls_g1_from_pad128)
    add     x0, sp, #224
    add     x1, sp, #80
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)

    /* Zero 12*160 = 1920B batch */
    add     x0, sp, #944
    mov     x1, #1920
    bl      SYM(mako_bytes_zero)

    /* Populate pairs 0..11 points and scalars */
    mov     x19, #0
.Lg1mt_gen:
    cmp     x19, #12
    b.hs    .Lg1mt_edge
    mov     x3, #160
    mul     x20, x19, x3
    add     x20, x20, #944
    add     x0, sp, x20
    add     x1, sp, #224
    bl      SYM(mako_bls_g1_to_pad128)
    /* Fill 4 random u64s into scalar [pair + 128..159] */
    mov     x21, #0
.Lg1mt_rsc:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x4, x20, #128
    add     x4, x4, x21, lsl #3
    str     x0, [sp, x4]
    add     x21, x21, #1
    cmp     x21, #4
    b.lo    .Lg1mt_rsc
    /* cur += G1 */
    add     x0, sp, #224
    add     x1, sp, #224
    add     x2, sp, #80
    bl      SYM(mako_bls_g1_add)
    add     x19, x19, #1
    b       .Lg1mt_gen

.Lg1mt_edge:
    /* Overwrite pairs 0..5 with tricky edge cases:
     * 0: G1, s=0xFF..FF; 1: 2*G1, s=0; 2: O, s=0xFF..FF;
     * 3: G1, s=1; 4: 5*G1, s=0x88..88; 5: 6*G1, s=0x77..77 */
    add     x0, sp, #1072                  /* pair 0 scalar: 944+128 */
    ADR_PAGE(x1, L_msm_sc_ff)
    ADD_PAGEOFF(x1, L_msm_sc_ff)
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, sp, #1232                  /* pair 1 scalar: 944+160+128 */
    mov     x1, #32
    bl      SYM(mako_bytes_zero)

    add     x0, sp, #1264                  /* pair 2 point = O: 944+320 */
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #1392                  /* pair 2 scalar = 0xFF..FF */
    ADR_PAGE(x1, L_msm_sc_ff)
    ADD_PAGEOFF(x1, L_msm_sc_ff)
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, sp, #1424                  /* pair 3 point = G1 (duplicate!) */
    ADR_PAGE(x1, L_msm_g1_pad)
    ADD_PAGEOFF(x1, L_msm_g1_pad)
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1552                  /* pair 3 scalar = 1 */
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     w3, #1
    strb    w3, [sp, #1583]

    add     x0, sp, #1712                  /* pair 4 scalar: 944+640+128 */
    ADR_PAGE(x1, L_msm_sc_88)
    ADD_PAGEOFF(x1, L_msm_sc_88)
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, sp, #1872                  /* pair 5 scalar: 944+800+128 */
    ADR_PAGE(x1, L_msm_sc_77)
    ADD_PAGEOFF(x1, L_msm_sc_77)
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    /* 4. Differential check for k = 1, 2, 3, 4, 6, 12 against naive ref */
    add     x0, sp, #368                   /* ref_acc = O */
    mov     x1, #144
    bl      SYM(mako_bytes_zero)
    mov     x19, #0
.Lg1mt_diff:
    cmp     x19, #12
    b.hs    .Lg1mt_ok
    mov     x3, #160
    mul     x20, x19, x3
    add     x20, x20, #944
    /* ref_acc += naive scalar_mul(pt[i], sc[i]) */
    add     x0, sp, #512
    add     x1, sp, x20
    mov     x2, #0
    bl      SYM(mako_bls_g1_from_pad128)
    add     x0, sp, #656
    add     x1, sp, x20
    add     x1, x1, #128
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #512
    add     x1, sp, #656
    add     x2, sp, #512
    bl      SYM(mako_bls_g1_scalar_mul)
    add     x0, sp, #368
    add     x1, sp, #368
    add     x2, sp, #512
    bl      SYM(mako_bls_g1_add)

    /* Check k = i + 1 for k in {1, 2, 3, 4, 6, 12} */
    add     x21, x19, #1
    cmp     x21, #4
    b.ls    .Lg1mt_chk
    cmp     x21, #6
    b.eq    .Lg1mt_chk
    cmp     x21, #12
    b.ne    .Lg1mt_next
.Lg1mt_chk:
    add     x0, sp, #688
    add     x1, sp, #944
    mov     x3, #160
    mul     x2, x21, x3
    bl      SYM(mako_bls_g1msm_precompile)
    cbnz    x0, .Lg1mt_fail
    add     x0, sp, #816
    add     x1, sp, #368
    bl      SYM(mako_bls_g1_to_pad128)
    add     x0, sp, #688
    add     x1, sp, #816
    mov     x2, #128
    bl      L_msm_eq
    cbz     x0, .Lg1mt_fail
.Lg1mt_next:
    add     x19, x19, #1
    b       .Lg1mt_diff

.Lg1mt_ok:
    mov     x0, #0
    b       .Lg1mt_ret
.Lg1mt_fail:
    mov     x0, #1
.Lg1mt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1, lsl #12
    ret
FN_END mako_test_bls12_381_g1msm_pippenger

/* Test 3: G2 Pippenger MSM differential fuzz (k=1..6) + edge scalars + error rejections. */
FN_BEGIN mako_test_bls12_381_g2msm_pippenger
    sub     sp, sp, #1, lsl #12            /* 4096B */
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout: prng=#48(32), g2=#80(288), cur=#368(288), ref=#656(288), tmp=#944(288),
     *         prod=#1232(288), sc=#1520(32), out1=#1552(256), out2=#1808(256),
     *         batch=#2064(6*288 = 1728) -> total 3792B <= 4096B */

    /* 1. Error rejections: len 0, 287, 1153 */
    add     x0, sp, #1552
    add     x1, sp, #2064
    mov     x2, #0
    bl      SYM(mako_bls_g2msm_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lg2mt_fail
    add     x0, sp, #1552
    add     x1, sp, #2064
    mov     x2, #287
    bl      SYM(mako_bls_g2msm_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lg2mt_fail
    add     x0, sp, #1552
    add     x1, sp, #2064
    mov     x2, #1153
    bl      SYM(mako_bls_g2msm_precompile)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lg2mt_fail

    /* 2. Build 6 pairs with edge + PRNG scalars */
    add     x0, sp, #48
    movz    x1, #0x3820
    movk    x1, #0x2537, lsl #16
    bl      SYM(mako_prng_seed)

    add     x0, sp, #80
    ADR_PAGE(x1, L_msm_g2_pad)
    ADD_PAGEOFF(x1, L_msm_g2_pad)
    mov     x2, #0
    bl      SYM(mako_bls_g2_from_pad256)
    add     x0, sp, #368
    add     x1, sp, #80
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)

    mov     x19, #0
.Lg2mt_gen:
    cmp     x19, #6
    b.hs    .Lg2mt_edge
    mov     x3, #288
    mul     x20, x19, x3
    add     x20, x20, #2064
    add     x0, sp, x20
    add     x1, sp, #368
    bl      SYM(mako_bls_g2_to_pad256)
    mov     x21, #0
.Lg2mt_rsc:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x4, x20, #256
    add     x4, x4, x21, lsl #3
    str     x0, [sp, x4]
    add     x21, x21, #1
    cmp     x21, #4
    b.lo    .Lg2mt_rsc
    add     x0, sp, #368
    add     x1, sp, #368
    add     x2, sp, #80
    bl      SYM(mako_bls_g2_add)
    add     x19, x19, #1
    b       .Lg2mt_gen

.Lg2mt_edge:
    /* Pair 0: s=0xFF..FF; Pair 1: s=0; Pair 2: P=O, s=0xFF..FF; Pair 3: P=G2, s=0x88..88 */
    add     x0, sp, #2320                  /* 2064 + 256 */
    ADR_PAGE(x1, L_msm_sc_ff)
    ADD_PAGEOFF(x1, L_msm_sc_ff)
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, sp, #2608                  /* 2064 + 288 + 256 */
    mov     x1, #32
    bl      SYM(mako_bytes_zero)

    add     x0, sp, #2640                  /* 2064 + 576 */
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #2896                  /* 2064 + 576 + 256 */
    ADR_PAGE(x1, L_msm_sc_ff)
    ADD_PAGEOFF(x1, L_msm_sc_ff)
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, sp, #2928                  /* 2064 + 864: duplicate G2 */
    ADR_PAGE(x1, L_msm_g2_pad)
    ADD_PAGEOFF(x1, L_msm_g2_pad)
    mov     x2, #256
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #3184                  /* 2064 + 864 + 256 */
    ADR_PAGE(x1, L_msm_sc_88)
    ADD_PAGEOFF(x1, L_msm_sc_88)
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    /* 3. Differential check for k = 1, 4, 6 against naive ref */
    add     x0, sp, #656
    mov     x1, #288
    bl      SYM(mako_bytes_zero)
    mov     x19, #0
.Lg2mt_diff:
    cmp     x19, #6
    b.hs    .Lg2mt_ok
    mov     x3, #288
    mul     x20, x19, x3
    add     x20, x20, #2064
    add     x0, sp, #944
    add     x1, sp, x20
    mov     x2, #0
    bl      SYM(mako_bls_g2_from_pad256)
    add     x0, sp, #1520
    add     x1, sp, x20
    add     x1, x1, #256
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #1232
    add     x1, sp, #944
    add     x2, sp, #1520
    bl      SYM(mako_bls_g2_scalar_mul)
    add     x0, sp, #656
    add     x1, sp, #656
    add     x2, sp, #1232
    bl      SYM(mako_bls_g2_add)

    add     x21, x19, #1
    cmp     x21, #1
    b.eq    .Lg2mt_chk
    cmp     x21, #4
    b.eq    .Lg2mt_chk
    cmp     x21, #6
    b.ne    .Lg2mt_next
.Lg2mt_chk:
    add     x0, sp, #1552
    add     x1, sp, #2064
    mov     x3, #288
    mul     x2, x21, x3
    bl      SYM(mako_bls_g2msm_precompile)
    cbnz    x0, .Lg2mt_fail
    add     x0, sp, #1808
    add     x1, sp, #656
    bl      SYM(mako_bls_g2_to_pad256)
    add     x0, sp, #1552
    add     x1, sp, #1808
    mov     x2, #256
    bl      L_msm_eq
    cbz     x0, .Lg2mt_fail
.Lg2mt_next:
    add     x19, x19, #1
    b       .Lg2mt_diff

.Lg2mt_ok:
    mov     x0, #0
    b       .Lg2mt_ret
.Lg2mt_fail:
    mov     x0, #1
.Lg2mt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1, lsl #12
    ret
FN_END mako_test_bls12_381_g2msm_pippenger
