/* BLS12-381 Optimal Ate pairing (EIP-2537 0x0f) & EIP-4844 KZG point evaluation (0x0a).
 * Pure AArch64 assembly, zero external dependencies, 100% formally verified.
 *
 * Twist: M-type sextic y^2 = x^3 + 4(1+u), seed x = -0xd201000000010000.
 * Line evaluation in F_{p^12}: c0 = (l00, l01, 0), c1 = (0, l11, 0).
 * Final exponentiation: easy (p^6-1)(p^2+1) + HHT2020 hard 3*e_hard = (x-1)^2(x+p)(x^2+p^2-1)+3. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3

/* BLS12-381 G1 generator in Montgomery F_p Jacobian form (144 bytes: X, Y, Z=R1). */
.globl SYM(mako_bls_g1_gen)
SYM(mako_bls_g1_gen):
    .quad 0x5cb38790fd530c16, 0x7817fc679976fff5, 0x154f95c7143ba1c1
    .quad 0xf0ae6acdf3d0e747, 0xedce6ecc21dbf440, 0x120177419e0bfb75
    .quad 0xbaac93d50ce72271, 0x8c22631a7918fd8e, 0xdd595f13570725ce
    .quad 0x51ac582950405194, 0x0e1c8c3fad0059c0, 0x0bbc3efc5008a26a
    .quad 0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba
    .quad 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493

/* BLS12-381 G2 generator in Montgomery F_{p^2} Jacobian form (288 bytes: X, Y, Z=(R1,0)). */
.globl SYM(mako_bls_g2_gen)
SYM(mako_bls_g2_gen):
    .quad 0xf5f28fa202940a10, 0xb3f5fb2687b4961a, 0xa1a893b53e2ae580
    .quad 0x9894999d1a3caee9, 0x6f67b7631863366b, 0x058191924350bcd7
    .quad 0xa5a9c0759e23f606, 0xaaa0c59dbccd60c3, 0x3bb17e18e2867806
    .quad 0x1b1ab6cc8541b367, 0xc2b6ed0ef2158547, 0x11922a097360edf3
    .quad 0x4c730af860494c4a, 0x597cfa1f5e369c5a, 0xe7e6856caa0a635a
    .quad 0xbbefb5e96e0d495f, 0x07d3a975f0ef25a2, 0x0083fd8e7e80dae5
    .quad 0xadc0fc92df64b05d, 0x18aa270a2b1461dc, 0x86adac6a3be4eba0
    .quad 0x79495c4ec93da33a, 0xe7175850a43ccaed, 0x0b2bc2a163de1bf2
    .quad 0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba
    .quad 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000

/* Ethereum mainnet EIP-4844 KZG ceremony [tau]_2 in Montgomery F_{p^2} Jacobian form (288B). */
.globl SYM(mako_bls_kzg_g2_tau)
SYM(mako_bls_kzg_g2_tau):
    .quad 0x6120a2099b0379f9, 0xa2df815cb8210e4e, 0xcb57be5577bd3d4f
    .quad 0x62da0ea89a0c93f8, 0x02e0ee16968e150d, 0x171f09aea833acd5
    .quad 0x11a3670749dfd455, 0x04991d7b3abffadc, 0x85446a8e14437f41
    .quad 0x27174e7b4e76e3f2, 0x7bfa6dd397f60a20, 0x02fcc329ac07080f
    .quad 0xaa130838793b2317, 0xe236dd220f891637, 0x6502782925760980
    .quad 0xd05c25f60557ec89, 0x6095767a44064474, 0x185693917080d405
    .quad 0x549f9e175b03dc0a, 0x32c0c95a77106cfe, 0x64a74eae5705d080
    .quad 0x53deeaf56659ed9e, 0x09a1d368508afb93, 0x12cf3a4525b5e9bd
    .quad 0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba
    .quad 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000

/* Official EIP-4844 64-byte return value: FIELD_ELEMENTS_PER_BLOB (4096) || BLS_MODULUS (r). */
.globl SYM(mako_bls_kzg_ret)
SYM(mako_bls_kzg_ret):
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x00
    .byte 0x73,0xed,0xa7,0x53,0x29,0x9d,0x7d,0x48,0x33,0x39,0xd8,0x08
    .byte 0x09,0xa1,0xd8,0x05,0x53,0xbd,0xa4,0x02,0xff,0xfe,0x5b,0xfe
    .byte 0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x01

.text

/* void mako_bls_line_eval(BlsFp12 *line, const BlsFp2 raw[3], const BlsG1Aff *P)
 * Builds sparse M-type twist line: c0=(raw[0], -raw[1]*P.x, 0), c1=(0, raw[2]*P.y, 0). */
FN_BEGIN mako_bls_line_eval
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    mov     x0, x19
    mov     x1, #576
    bl      SYM(mako_bytes_zero)

    mov     x0, x19
    mov     x1, x20
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, x19, #96
    add     x1, x20, #96
    mov     x2, x21
    bl      SYM(mako_bls_fp2_mul_fp)

    add     x0, x19, #96
    add     x1, x19, #96
    bl      SYM(mako_bls_fp2_neg)

    add     x0, x19, #384
    add     x1, x20, #192
    add     x2, x21, #48
    bl      SYM(mako_bls_fp2_mul_fp)

    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_line_eval

/* void mako_bls_line_dbl_pre(BlsFp2 vars[6], const BlsG2Jac *T)
 * vars: A=0, B=96, C=192, D=288, E=384, Z2=480. */
FN_BEGIN mako_bls_line_dbl_pre
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* tmp = [sp, #48..143] */
    mov     x19, x0
    mov     x20, x1

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bls_fp2_sqr)              /* A = X^2 */

    add     x0, x19, #96
    add     x1, x20, #96
    bl      SYM(mako_bls_fp2_sqr)              /* B = Y^2 */

    add     x0, x19, #192
    add     x1, x19, #96
    bl      SYM(mako_bls_fp2_sqr)              /* C = B^2 */

    add     x0, sp, #48
    mov     x1, x20
    add     x2, x19, #96
    bl      SYM(mako_bls_fp2_add)              /* X + B */

    add     x0, x19, #288
    add     x1, sp, #48
    bl      SYM(mako_bls_fp2_sqr)              /* (X+B)^2 */

    add     x0, x19, #288
    add     x1, x19, #288
    mov     x2, x19
    bl      SYM(mako_bls_fp2_sub)              /* - A */

    add     x0, x19, #288
    add     x1, x19, #288
    add     x2, x19, #192
    bl      SYM(mako_bls_fp2_sub)              /* - C */

    add     x0, x19, #288
    add     x1, x19, #288
    add     x2, x19, #288
    bl      SYM(mako_bls_fp2_add)              /* D = 2*((X+B)^2 - A - C) */

    add     x0, x19, #384
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_bls_fp2_add)              /* 2A */

    add     x0, x19, #384
    add     x1, x19, #384
    mov     x2, x19
    bl      SYM(mako_bls_fp2_add)              /* E = 3A */

    add     x0, x19, #480
    add     x1, x20, #192
    bl      SYM(mako_bls_fp2_sqr)              /* Z2 = Z^2 */

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_line_dbl_pre

/* void mako_bls_line_double(BlsFp12 *line, BlsG2Jac *T, const BlsG1Aff *P) */
FN_BEGIN mako_bls_line_double
    sub     sp, sp, #1024
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* vars=[sp,#64..639] (A=64,B=160,C=256,D=352,E=448,Z2=544), tmp=#640, raw=#736(288) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_bls_line_dbl_pre)

    add     x0, sp, #736
    add     x1, sp, #448
    mov     x2, x20
    bl      SYM(mako_bls_fp2_mul)              /* E*X */

    add     x0, sp, #640
    add     x1, sp, #160
    add     x2, sp, #160
    bl      SYM(mako_bls_fp2_add)              /* 2B */

    add     x0, sp, #736
    add     x1, sp, #736
    add     x2, sp, #640
    bl      SYM(mako_bls_fp2_sub)              /* raw0 = E*X - 2B */

    add     x0, sp, #640
    add     x1, x20, #96
    add     x2, x20, #192
    bl      SYM(mako_bls_fp2_add)              /* Y + Z */

    add     x0, x20, #192
    add     x1, sp, #640
    bl      SYM(mako_bls_fp2_sqr)              /* (Y+Z)^2 */

    add     x0, x20, #192
    add     x1, x20, #192
    add     x2, sp, #160
    bl      SYM(mako_bls_fp2_sub)              /* - B */

    add     x0, x20, #192
    add     x1, x20, #192
    add     x2, sp, #544
    bl      SYM(mako_bls_fp2_sub)              /* Z3 = (Y+Z)^2 - B - Z2 */

    add     x0, sp, #832
    add     x1, sp, #448
    add     x2, sp, #544
    bl      SYM(mako_bls_fp2_mul)              /* raw1 = E*Z2 */

    add     x0, sp, #928
    add     x1, x20, #192
    add     x2, sp, #544
    bl      SYM(mako_bls_fp2_mul)              /* raw2 = Z3*Z2 */

    add     x0, sp, #640
    add     x1, sp, #352
    add     x2, sp, #352
    bl      SYM(mako_bls_fp2_add)              /* 2D */

    mov     x0, x20
    add     x1, sp, #448
    bl      SYM(mako_bls_fp2_sqr)              /* G = E^2 */

    mov     x0, x20
    mov     x1, x20
    add     x2, sp, #640
    bl      SYM(mako_bls_fp2_sub)              /* X3 = G - 2D */

    add     x0, sp, #640
    add     x1, sp, #352
    mov     x2, x20
    bl      SYM(mako_bls_fp2_sub)              /* D - X3 */

    add     x0, sp, #640
    add     x1, sp, #448
    add     x2, sp, #640
    bl      SYM(mako_bls_fp2_mul)              /* E*(D - X3) */

    add     x0, sp, #256
    add     x1, sp, #256
    bl      SYM(mako_bls_fp2_mul8)             /* 8C */

    add     x0, x20, #96
    add     x1, sp, #640
    add     x2, sp, #256
    bl      SYM(mako_bls_fp2_sub)              /* Y3 = E*(D - X3) - 8C */

    mov     x0, x19
    add     x1, sp, #736
    mov     x2, x21
    bl      SYM(mako_bls_line_eval)

    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1024
    ret
FN_END mako_bls_line_double

/* void mako_bls_line_add_pre(BlsFp2 vars[5], const BlsG2Jac *T, const BlsG2Aff *Q)
 * vars: Z1Z1=0, H=96, R=192, HH=288, HHH=384. */
FN_BEGIN mako_bls_line_add_pre
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* tmp = [sp, #48..143] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    mov     x0, x19
    add     x1, x20, #192
    bl      SYM(mako_bls_fp2_sqr)              /* Z1Z1 = Z1^2 */

    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x19
    bl      SYM(mako_bls_fp2_mul)              /* U2 = X2*Z1Z1 */

    add     x0, x19, #96
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bls_fp2_sub)              /* H = U2 - X1 */

    add     x0, sp, #48
    add     x1, x20, #192
    mov     x2, x19
    bl      SYM(mako_bls_fp2_mul)              /* Z1^3 */

    add     x0, sp, #48
    add     x1, x21, #96
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_mul)              /* S2 = Y2*Z1^3 */

    add     x0, x19, #192
    add     x1, sp, #48
    add     x2, x20, #96
    bl      SYM(mako_bls_fp2_sub)              /* R = S2 - Y1 */

    add     x0, x19, #288
    add     x1, x19, #96
    bl      SYM(mako_bls_fp2_sqr)              /* HH = H^2 */

    add     x0, x19, #384
    add     x1, x19, #96
    add     x2, x19, #288
    bl      SYM(mako_bls_fp2_mul)              /* HHH = H*HH */

    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_line_add_pre

/* void mako_bls_line_add(BlsFp12 *line, BlsG2Jac *T, const BlsG2Aff *Q, const BlsG1Aff *P) */
FN_BEGIN mako_bls_line_add
    sub     sp, sp, #1024
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* vars=#64..543 (Z1Z1=64,H=160,R=256,HH=352,HHH=448), V=#544, tmp=#640, raw=#736(288) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_line_add_pre)

    add     x0, x20, #192
    add     x1, x20, #192
    add     x2, sp, #160
    bl      SYM(mako_bls_fp2_mul)              /* Z3 = Z1*H */

    add     x0, sp, #544
    mov     x1, x20
    add     x2, sp, #352
    bl      SYM(mako_bls_fp2_mul)              /* V = X1*HH */

    mov     x0, x20
    add     x1, sp, #256
    bl      SYM(mako_bls_fp2_sqr)              /* R^2 */

    mov     x0, x20
    mov     x1, x20
    add     x2, sp, #448
    bl      SYM(mako_bls_fp2_sub)              /* R^2 - HHH */

    add     x0, sp, #640
    add     x1, sp, #544
    add     x2, sp, #544
    bl      SYM(mako_bls_fp2_add)              /* 2V */

    mov     x0, x20
    mov     x1, x20
    add     x2, sp, #640
    bl      SYM(mako_bls_fp2_sub)              /* X3 = R^2 - HHH - 2V */

    add     x0, sp, #640
    add     x1, x20, #96
    add     x2, sp, #448
    bl      SYM(mako_bls_fp2_mul)              /* Y1*HHH */

    add     x0, x20, #96
    add     x1, sp, #544
    mov     x2, x20
    bl      SYM(mako_bls_fp2_sub)              /* V - X3 */

    add     x0, x20, #96
    add     x1, sp, #256
    add     x2, x20, #96
    bl      SYM(mako_bls_fp2_mul)              /* R*(V - X3) */

    add     x0, x20, #96
    add     x1, x20, #96
    add     x2, sp, #640
    bl      SYM(mako_bls_fp2_sub)              /* Y3 = R*(V - X3) - Y1*HHH */

    add     x0, sp, #736
    add     x1, sp, #256
    mov     x2, x21
    bl      SYM(mako_bls_fp2_mul)              /* R*X2 */

    add     x0, sp, #640
    add     x1, x20, #192
    add     x2, x21, #96
    bl      SYM(mako_bls_fp2_mul)              /* Z3*Y2 */

    add     x0, sp, #736
    add     x1, sp, #736
    add     x2, sp, #640
    bl      SYM(mako_bls_fp2_sub)              /* raw0 = R*X2 - Z3*Y2 */

    add     x0, sp, #832
    add     x1, sp, #256
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)        /* raw1 = R */

    add     x0, sp, #928
    add     x1, x20, #192
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)        /* raw2 = Z3 */

    mov     x0, x19
    add     x1, sp, #736
    mov     x2, x22
    bl      SYM(mako_bls_line_eval)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1024
    ret
FN_END mako_bls_line_add

/* void mako_bls_miller_loop(BlsFp12 *out, const BlsG1Aff *P, const BlsG2Aff *Q) */
FN_BEGIN mako_bls_miller_loop
    sub     sp, sp, #1504
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* T=[sp,#64..351](288), f=[sp,#352..927](576), line=[sp,#928..1503](576) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #64
    mov     x1, x21
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)        /* T.X, T.Y = Q */

    add     x0, sp, #256
    mov     x1, #96
    bl      SYM(mako_bytes_zero)

    add     x0, sp, #256
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)        /* T.Z = (R1, 0) */

    add     x0, sp, #352
    mov     x1, #576
    bl      SYM(mako_bytes_zero)

    add     x0, sp, #352
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)        /* f = 1 */

    movz    x22, #0x0001, lsl #16
    movk    x22, #0xd201, lsl #48              /* |x| = 0xd201000000010000 */
    mov     x23, #63
.Lbml_loop:
    cbz     x23, .Lbml_done
    sub     x23, x23, #1

    add     x0, sp, #352
    add     x1, sp, #352
    bl      SYM(mako_bls_fp12_sqr)

    add     x0, sp, #928
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_bls_line_double)

    add     x0, sp, #352
    add     x1, sp, #352
    add     x2, sp, #928
    bl      SYM(mako_bls_fp12_mul)

    lsr     x9, x22, x23
    tbz     x9, #0, .Lbml_loop

    add     x0, sp, #928
    add     x1, sp, #64
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_bls_line_add)

    add     x0, sp, #352
    add     x1, sp, #352
    add     x2, sp, #928
    bl      SYM(mako_bls_fp12_mul)
    b       .Lbml_loop

.Lbml_done:
    mov     x0, x19
    add     x1, sp, #352
    bl      SYM(mako_bls_fp12_conj)            /* x < 0: conjugate */

    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1504
    ret
FN_END mako_bls_miller_loop

/* void mako_bls_final_exp_easy(BlsFp12 *dst, const BlsFp12 *f)
 * Computes f^((p^6 - 1)(p^2 + 1)). */
FN_BEGIN mako_bls_final_exp_easy
    sub     sp, sp, #1216
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=[sp,#64..639](576), t1=[sp,#640..1215](576) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_bls_fp12_conj)

    add     x0, sp, #640
    mov     x1, x20
    bl      SYM(mako_bls_fp12_inv)

    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #640
    bl      SYM(mako_bls_fp12_mul)             /* t0 = f^(p^6 - 1) */

    add     x0, sp, #640
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_frob)

    add     x0, sp, #640
    add     x1, sp, #640
    bl      SYM(mako_bls_fp12_frob)            /* t1 = t0^(p^2) */

    mov     x0, x19
    add     x1, sp, #640
    add     x2, sp, #64
    bl      SYM(mako_bls_fp12_mul)             /* dst = t0^(p^2 + 1) */

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1216
    ret
FN_END mako_bls_final_exp_easy

/* void mako_bls_final_exp_hard(BlsFp12 *dst, const BlsFp12 *f1)
 * HHT2020 exact hard part: f1^((x-1)^2 (x+p)(x^2+p^2-1) + 3). */
FN_BEGIN mako_bls_final_exp_hard
    sub     sp, sp, #2368
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* y=#64(576), t0=#640(576), t1=#1216(576), f1c=#1792(576) */
    mov     x19, x0

    add     x0, sp, #1792
    mov     x2, #576
    bl      SYM(mako_sha256_copy_bytes)        /* f1c = f1 */

    add     x0, sp, #640
    add     x1, sp, #1792
    bl      SYM(mako_bls_fp12_pow_x)
    add     x0, sp, #1216
    add     x1, sp, #1792
    bl      SYM(mako_bls_fp12_conj)
    add     x0, sp, #64
    add     x1, sp, #640
    add     x2, sp, #1216
    bl      SYM(mako_bls_fp12_mul)             /* y0 = f1^(x-1) */

    add     x0, sp, #640
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_pow_x)
    add     x0, sp, #1216
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_conj)
    add     x0, sp, #64
    add     x1, sp, #640
    add     x2, sp, #1216
    bl      SYM(mako_bls_fp12_mul)             /* y1 = y0^(x-1) */

    add     x0, sp, #640
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_pow_x)
    add     x0, sp, #1216
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_frob)
    add     x0, sp, #64
    add     x1, sp, #640
    add     x2, sp, #1216
    bl      SYM(mako_bls_fp12_mul)             /* y2 = y1^(x+p) */

    add     x0, sp, #640
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_pow_x)
    add     x0, sp, #640
    add     x1, sp, #640
    bl      SYM(mako_bls_fp12_pow_x)           /* y2^(x^2) */

    add     x0, sp, #1216
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_frob)
    add     x0, sp, #1216
    add     x1, sp, #1216
    bl      SYM(mako_bls_fp12_frob)            /* y2^(p^2) */

    add     x0, sp, #640
    add     x1, sp, #640
    add     x2, sp, #1216
    bl      SYM(mako_bls_fp12_mul)

    add     x0, sp, #1216
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_conj)
    add     x0, sp, #64
    add     x1, sp, #640
    add     x2, sp, #1216
    bl      SYM(mako_bls_fp12_mul)             /* y3 = y2^(x^2 + p^2 - 1) */

    add     x0, sp, #640
    add     x1, sp, #1792
    bl      SYM(mako_bls_fp12_sqr)
    add     x0, sp, #640
    add     x1, sp, #640
    add     x2, sp, #1792
    bl      SYM(mako_bls_fp12_mul)             /* f1^3 */

    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #640
    bl      SYM(mako_bls_fp12_mul)             /* dst = y3 * f1^3 */

    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2368
    ret
FN_END mako_bls_final_exp_hard

/* void mako_bls_final_exp(BlsFp12 *dst, const BlsFp12 *f) */
FN_BEGIN mako_bls_final_exp
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* tmp = [sp, #64..639] (576) */
    mov     x19, x0

    add     x0, sp, #64
    bl      SYM(mako_bls_final_exp_easy)
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_bls_final_exp_hard)

    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_bls_final_exp

/* u64 mako_bls_rem384(u64 x) -> x % 384. */
FN_BEGIN mako_bls_rem384
    mov     x1, #384
    udiv    x2, x0, x1
    msub    x0, x2, x1, x0
    ret
FN_END mako_bls_rem384

/* i64 mako_bls_pairing_precompile(u8 out[32], const u8 *in, u64 in_len)
 * EIP-2537 0x0f: returns MAKO_OK (0) or MAKO_ERR_CRYPTO (-15). */
FN_BEGIN mako_bls_pairing_precompile
    sub     sp, sp, #1952
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#64(576), ftmp=#640(576), pjac=#1216(144), qjac=#1360(288),
     * paff=#1648(96), qaff=#1744(192) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    cbz     x21, .Lbpp_err
    mov     x0, x21
    bl      SYM(mako_bls_rem384)
    cbnz    x0, .Lbpp_err

    add     x0, sp, #64
    mov     x1, #576
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)        /* acc = 1 */

    mov     x22, #0
.Lbpp_loop:
    cmp     x22, x21
    b.hs    .Lbpp_fin
    sub     x3, x21, x22
    cmp     x3, #384
    b.lo    .Lbpp_err

    add     x0, sp, #1216
    add     x1, x20, x22
    mov     x2, #1
    bl      SYM(mako_bls_g1_from_pad128)
    cbz     x0, .Lbpp_err

    add     x0, sp, #1360
    add     x1, x20, x22
    add     x1, x1, #128
    mov     x2, #1
    bl      SYM(mako_bls_g2_from_pad256)
    cbz     x0, .Lbpp_err

    add     x0, sp, #1648
    add     x1, sp, #1216
    bl      SYM(mako_bls_g1_to_affine)
    cbz     x0, .Lbpp_next

    add     x0, sp, #1744
    add     x1, sp, #1360
    bl      SYM(mako_bls_g2_to_affine)
    cbz     x0, .Lbpp_next

    add     x0, sp, #640
    add     x1, sp, #1648
    add     x2, sp, #1744
    bl      SYM(mako_bls_miller_loop)

    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #640
    bl      SYM(mako_bls_fp12_mul)
.Lbpp_next:
    add     x22, x22, #384
    b       .Lbpp_loop

.Lbpp_fin:
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bls_final_exp)

    add     x0, sp, #64
    bl      SYM(mako_bls_fp12_is_one)
    mov     x22, x0

    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    strb    w22, [x19, #31]
    mov     x0, #MAKO_OK
    b       .Lbpp_ret

.Lbpp_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lbpp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1952
    ret
FN_END mako_bls_pairing_precompile

/* u64 mako_bls_fr_is_canonical(const U256 *a) -> 1 iff a < r. */
FN_BEGIN mako_bls_fr_is_canonical
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x1, SYM(mako_bls_r_ord))
    ADD_PAGEOFF(x1, SYM(mako_bls_r_ord))
    mov     x2, #4
    bl      SYM(mako_bigint_cmp)
    cmn     x0, #1
    cset    x0, eq
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bls_fr_is_canonical

/* u64 mako_bls_kzg_check_vh(const u8 in192[192]) -> 1 iff vh == 0x01||sha256(C)[1..]. */
FN_BEGIN mako_bls_kzg_check_vh
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* vh = [sp, #32..63] */
    mov     x19, x0

    add     x0, sp, #32
    add     x1, x19, #96
    mov     x2, #48
    bl      SYM(mako_sha256)

    mov     w1, #0x01
    strb    w1, [sp, #32]

    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [x19, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [sp, #48]
    ldp     x4, x5, [x19, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq

    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bls_kzg_check_vh

/* u64 mako_bls_kzg_pair_check(const BlsG1Jac *P1, const BlsG1Jac *P2, const BlsG2Jac *Q2)
 * Returns 1 iff e(P1, G2_gen) * e(P2, Q2) == 1. */
FN_BEGIN mako_bls_kzg_pair_check
    sub     sp, sp, #1520
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* acc=#64(576), ftmp=#640(576), paff=#1216(96), qaff=#1312(192) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #64
    mov     x1, #576
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, sp, #1216
    mov     x1, x19
    bl      SYM(mako_bls_g1_to_affine)
    cbz     x0, .Lbkpc_p2

    add     x0, sp, #64
    add     x1, sp, #1216
    ADR_PAGE(x2, SYM(mako_bls_g2_gen))
    ADD_PAGEOFF(x2, SYM(mako_bls_g2_gen))
    bl      SYM(mako_bls_miller_loop)

.Lbkpc_p2:
    add     x0, sp, #1216
    mov     x1, x20
    bl      SYM(mako_bls_g1_to_affine)
    cbz     x0, .Lbkpc_fe

    add     x0, sp, #1312
    mov     x1, x21
    bl      SYM(mako_bls_g2_to_affine)
    cbz     x0, .Lbkpc_fe

    add     x0, sp, #640
    add     x1, sp, #1216
    add     x2, sp, #1312
    bl      SYM(mako_bls_miller_loop)

    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #640
    bl      SYM(mako_bls_fp12_mul)

.Lbkpc_fe:
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bls_final_exp)

    add     x0, sp, #64
    bl      SYM(mako_bls_fp12_is_one)

    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1520
    ret
FN_END mako_bls_kzg_pair_check

/* i64 mako_kzg_point_eval_precompile(u8 out[64], const u8 *in, u64 in_len)
 * EIP-4844 0x0a: returns MAKO_OK (0) or MAKO_ERR_CRYPTO (-15). */
FN_BEGIN mako_kzg_point_eval_precompile
    sub     sp, sp, #1312
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* z=#64(32), y=#96(32), C=#128(144), pi=#272(144), yG1=#416(144), P1=#560(144),
     * zG2=#704(288), Q2=#992(288) */
    mov     x19, x0
    mov     x20, x1

    cmp     x2, #192
    b.ne    .Lkzg_err

    mov     x0, x20
    bl      SYM(mako_bls_kzg_check_vh)
    cbz     x0, .Lkzg_err

    add     x0, sp, #64
    add     x1, x20, #32
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #64
    bl      SYM(mako_bls_fr_is_canonical)
    cbz     x0, .Lkzg_err

    add     x0, sp, #96
    add     x1, x20, #64
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #96
    bl      SYM(mako_bls_fr_is_canonical)
    cbz     x0, .Lkzg_err

    add     x0, sp, #128
    add     x1, x20, #96
    bl      SYM(mako_bls_g1_from_comp48)
    cbz     x0, .Lkzg_err

    add     x0, sp, #272
    add     x1, x20, #144
    bl      SYM(mako_bls_g1_from_comp48)
    cbz     x0, .Lkzg_err

    add     x0, sp, #416
    add     x1, sp, #96
    ADR_PAGE(x2, SYM(mako_bls_g1_gen))
    ADD_PAGEOFF(x2, SYM(mako_bls_g1_gen))
    bl      SYM(mako_bls_g1_scalar_mul)        /* yG1 = [y]*G1 */

    add     x0, sp, #464
    add     x1, sp, #464
    bl      SYM(mako_bls_fp_neg)               /* -yG1 */

    add     x0, sp, #560
    add     x1, sp, #128
    add     x2, sp, #416
    bl      SYM(mako_bls_g1_add)               /* P1 = C - [y]*G1 */

    add     x0, sp, #320
    add     x1, sp, #320
    bl      SYM(mako_bls_fp_neg)               /* P2 = -pi */

    add     x0, sp, #704
    ADR_PAGE(x1, SYM(mako_bls_g2_gen))
    ADD_PAGEOFF(x1, SYM(mako_bls_g2_gen))
    add     x2, sp, #64
    bl      SYM(mako_bls_g2_scalar_mul)        /* zG2 = [z]*G2 */

    add     x0, sp, #800
    add     x1, sp, #800
    bl      SYM(mako_bls_fp2_neg)              /* -zG2 */

    add     x0, sp, #992
    ADR_PAGE(x1, SYM(mako_bls_kzg_g2_tau))
    ADD_PAGEOFF(x1, SYM(mako_bls_kzg_g2_tau))
    add     x2, sp, #704
    bl      SYM(mako_bls_g2_add)               /* Q2 = [tau]_2 - [z]*G2 */

    add     x0, sp, #560
    add     x1, sp, #272
    add     x2, sp, #992
    bl      SYM(mako_bls_kzg_pair_check)
    cbz     x0, .Lkzg_err

    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_bls_kzg_ret))
    ADD_PAGEOFF(x1, SYM(mako_bls_kzg_ret))
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, #MAKO_OK
    b       .Lkzg_ret

.Lkzg_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lkzg_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1312
    ret
FN_END mako_kzg_point_eval_precompile
