/* Pure AArch64 BLS12-381 G1 curve, 48B compressed codec, and EIP-2537 (0x0b, 0x0c).
 *
 * Curve E(F_p): y^2 = x^3 + 4 (a = 0, b = 4).
 * BlsG1Jac = 144B: X(48B at #0), Y(48B at #48), Z(48B at #96) in Montgomery F_p; Z==0 is O.
 * BlsG1Aff = 96B:  X(48B at #0), Y(48B at #48) in Montgomery F_p.
 *
 * Register ABI (AAPCS64):
 *   void mako_bls_g1_cmov(BlsG1Jac *dst, const BlsG1Jac *src, u64 cond)
 *   void mako_bls_g1_double(BlsG1Jac *dst, const BlsG1Jac *p)
 *   void mako_bls_g1_add_prep(u64 vars[36], const BlsG1Jac *p, const BlsG1Jac *q)
 *   void mako_bls_g1_add_core(BlsG1Jac *dst, const u64 vars[36])
 *   void mako_bls_g1_add(BlsG1Jac *dst, const BlsG1Jac *p, const BlsG1Jac *q)
 *   u64  mako_bls_g1_to_affine(BlsG1Aff *dst, const BlsG1Jac *p) -> 1 if finite else 0
 *   void mako_bls_g1_scalar_mul(BlsG1Jac *dst, const U256 *k, const BlsG1Jac *base)
 *   u64  mako_bls_g1_in_subgroup(const BlsG1Jac *p) -> 1 iff r * p == O
 *   u64  mako_bls_g1_from_pad128(BlsG1Jac *out, const u8 in128[128], u64 chk_sub) -> 1 if ok
 *   void mako_bls_g1_to_pad128(u8 out128[128], const BlsG1Jac *p)
 *   u64  mako_bls_g1_from_comp48(BlsG1Jac *out, const u8 in48[48]) -> 1 if valid G1 else 0
 *   i64  mako_bls_g1add_precompile(u8 out128[128], const u8 *in, u64 in_len)
 *   i64  mako_bls_g1msm_precompile(u8 out128[128], const u8 *in, u64 in_len)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_bls_b4_m)
SYM(mako_bls_b4_m):
    .quad 0xaa270000000cfff3, 0x53cc0032fc34000a, 0x478fe97a6b0a807f
    .quad 0xb1d37ebee6ba24d7, 0x8ec9733bbf78ab2f, 0x09d645513d83de7e

.p2align 3
.globl SYM(mako_bls_g1_inf)
SYM(mako_bls_g1_inf):
    .quad 0, 0, 0, 0, 0, 0
    .quad 0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba
    .quad 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493
    .quad 0, 0, 0, 0, 0, 0


FN_BEGIN mako_bls_g1_cmov
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bls_fp_cmov)
    add     x0, x19, #48
    add     x1, x20, #48
    mov     x2, x21
    bl      SYM(mako_bls_fp_cmov)
    add     x0, x19, #96
    add     x1, x20, #96
    mov     x2, x21
    bl      SYM(mako_bls_fp_cmov)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_g1_cmov

/* Complete constant-time BLS12-381 G1 doubling (a = 0, dbl-2009-l). Alias-safe. */
FN_BEGIN mako_bls_g1_double
    stp     x29, x30, [sp, #-416]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* A=#32, B=#80, C=#128, D=#176, E=#224, F=#272, T=#320, Z3=#368 (each 48B) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #368
    add     x1, x20, #48
    add     x2, x20, #96
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #368
    add     x1, sp, #368
    add     x2, sp, #368
    bl      SYM(mako_bls_fp_add)

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #80
    add     x1, x20, #48
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #128
    add     x1, sp, #80
    bl      SYM(mako_bls_fp_sqr)

    add     x0, sp, #176
    mov     x1, x20
    add     x2, sp, #80
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #176
    add     x1, sp, #176
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #176
    add     x1, sp, #176
    add     x2, sp, #32
    bl      SYM(mako_bls_fp_sub)
    add     x0, sp, #176
    add     x1, sp, #176
    add     x2, sp, #128
    bl      SYM(mako_bls_fp_sub)
    add     x0, sp, #176
    add     x1, sp, #176
    add     x2, sp, #176
    bl      SYM(mako_bls_fp_add)

    add     x0, sp, #224
    add     x1, sp, #32
    add     x2, sp, #32
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #224
    add     x1, sp, #224
    add     x2, sp, #32
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #272
    add     x1, sp, #224
    bl      SYM(mako_bls_fp_sqr)

    add     x0, sp, #320
    add     x1, sp, #176
    add     x2, sp, #176
    bl      SYM(mako_bls_fp_add)
    mov     x0, x19
    add     x1, sp, #272
    add     x2, sp, #320
    bl      SYM(mako_bls_fp_sub)

    add     x0, sp, #320
    add     x1, sp, #176
    mov     x2, x19
    bl      SYM(mako_bls_fp_sub)
    add     x0, sp, #320
    add     x1, sp, #224
    add     x2, sp, #320
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #128
    add     x1, sp, #128
    bl      SYM(mako_bls_fp_mul8)
    add     x0, x19, #48
    add     x1, sp, #320
    add     x2, sp, #128
    bl      SYM(mako_bls_fp_sub)

    add     x0, x19, #96
    add     x1, sp, #368
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #416
    ret
FN_END mako_bls_g1_double

/* vars[6 x 48B = 288B]: U1=#0, S1=#48, H=#96, R=#144, Z1=#192, Z2=#240 */
FN_BEGIN mako_bls_g1_add_prep
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Z1Z1=#48(48), Z2Z2=#96(48) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, x19, #192
    add     x1, x20, #96
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #240
    add     x1, x21, #96
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, sp, #48
    add     x1, x19, #192
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #96
    add     x1, x19, #240
    bl      SYM(mako_bls_fp_sqr)

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #96
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #96
    add     x1, x19, #96
    mov     x2, x19
    bl      SYM(mako_bls_fp_sub)

    add     x0, x19, #48
    add     x1, x20, #48
    add     x2, x19, #240
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #48
    add     x1, x19, #48
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #144
    add     x1, x21, #48
    add     x2, x19, #192
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #144
    add     x1, x19, #144
    add     x2, sp, #48
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #144
    add     x1, x19, #144
    add     x2, x19, #48
    bl      SYM(mako_bls_fp_sub)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_g1_add_prep

FN_BEGIN mako_bls_g1_add_core
    stp     x29, x30, [sp, #-272]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* H2=#32, H3=#80, V=#128, T0=#176, T1=#224 */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    add     x1, x20, #96
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #80
    add     x1, x20, #96
    add     x2, sp, #32
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #128
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_bls_fp_mul)

    add     x0, sp, #176
    add     x1, x20, #144
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #176
    add     x1, sp, #176
    add     x2, sp, #80
    bl      SYM(mako_bls_fp_sub)
    add     x0, sp, #224
    add     x1, sp, #128
    add     x2, sp, #128
    bl      SYM(mako_bls_fp_add)
    mov     x0, x19
    add     x1, sp, #176
    add     x2, sp, #224
    bl      SYM(mako_bls_fp_sub)

    add     x0, sp, #176
    add     x1, sp, #128
    mov     x2, x19
    bl      SYM(mako_bls_fp_sub)
    add     x0, sp, #176
    add     x1, x20, #144
    add     x2, sp, #176
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #224
    add     x1, x20, #48
    add     x2, sp, #80
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #48
    add     x1, sp, #176
    add     x2, sp, #224
    bl      SYM(mako_bls_fp_sub)

    add     x0, sp, #176
    add     x1, x20, #192
    add     x2, x20, #240
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #96
    add     x1, sp, #176
    add     x2, x20, #96
    bl      SYM(mako_bls_fp_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #272
    ret
FN_END mako_bls_g1_add_core

FN_BEGIN mako_bls_g1_add
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* vars=#64(288), out_add=#352(144), out_dbl=#496(144) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_g1_add_prep)
    add     x0, sp, #352
    add     x1, sp, #64
    bl      SYM(mako_bls_g1_add_core)
    add     x0, sp, #496
    mov     x1, x20
    bl      SYM(mako_bls_g1_double)

    add     x0, sp, #160               /* H */
    bl      SYM(mako_bls_fp_is_zero)
    mov     x22, x0
    add     x0, sp, #208               /* R */
    bl      SYM(mako_bls_fp_is_zero)
    mov     x23, x0

    bic     x2, x22, x23
    add     x0, sp, #352
    ADR_PAGE(x1, SYM(mako_bls_g1_inf))
    ADD_PAGEOFF(x1, SYM(mako_bls_g1_inf))
    bl      SYM(mako_bls_g1_cmov)
    and     x2, x22, x23
    add     x0, sp, #352
    add     x1, sp, #496
    bl      SYM(mako_bls_g1_cmov)

    add     x0, sp, #256               /* Z1 */
    bl      SYM(mako_bls_fp_is_zero)
    mov     x2, x0
    add     x0, sp, #352
    mov     x1, x21
    bl      SYM(mako_bls_g1_cmov)
    add     x0, sp, #304               /* Z2 */
    bl      SYM(mako_bls_fp_is_zero)
    mov     x2, x0
    add     x0, sp, #352
    mov     x1, x20
    bl      SYM(mako_bls_g1_cmov)

    mov     x0, x19
    add     x1, sp, #352
    mov     x2, #1
    bl      SYM(mako_bls_g1_cmov)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_bls_g1_add

/* u64 mako_bls_g1_to_affine(BlsG1Aff *dst, const BlsG1Jac *p) -> 1 if finite else 0.
 * Outputs Montgomery affine coordinates (x_m, y_m). */
FN_BEGIN mako_bls_g1_to_affine
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* zi=#32(48), zi2=#80(48), zi3=#128(48) */
    mov     x19, x0
    mov     x20, x1

    add     x0, x20, #96
    bl      SYM(mako_bls_fp_is_zero)
    cbnz    x0, .Lb1a_inf

    add     x0, sp, #32
    add     x1, x20, #96
    bl      SYM(mako_bls_fp_inv)
    add     x0, sp, #80
    add     x1, sp, #32
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #128
    add     x1, sp, #80
    add     x2, sp, #32
    bl      SYM(mako_bls_fp_mul)

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #48
    add     x1, x20, #48
    add     x2, sp, #128
    bl      SYM(mako_bls_fp_mul)
    mov     x0, #1
    b       .Lb1a_done
.Lb1a_inf:
    mov     x0, #0
.Lb1a_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_bls_g1_to_affine

/* Constant-time 256-bit MSB-to-LSB scalar multiplication on BLS12-381 G1. Alias-safe. */
FN_BEGIN mako_bls_g1_scalar_mul
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#48(144), tmp=#192(144), k_copy=#336(32) */
    mov     x19, x0
    mov     x20, x2
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    stp     x3, x4, [sp, #336]
    stp     x5, x6, [sp, #352]

    add     x0, sp, #48
    ADR_PAGE(x1, SYM(mako_bls_g1_inf))
    ADD_PAGEOFF(x1, SYM(mako_bls_g1_inf))
    mov     x2, #1
    bl      SYM(mako_bls_g1_cmov)

    mov     x21, #256
.Lb1sm_loop:
    cbz     x21, .Lb1sm_done
    sub     x21, x21, #1
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_bls_g1_double)
    add     x0, sp, #192
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bls_g1_add)
    lsr     x3, x21, #6
    add     x4, sp, #336
    ldr     x5, [x4, x3, lsl #3]
    and     x6, x21, #63
    lsr     x5, x5, x6
    and     x2, x5, #1
    add     x0, sp, #48
    add     x1, sp, #192
    bl      SYM(mako_bls_g1_cmov)
    b       .Lb1sm_loop

.Lb1sm_done:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_bls_g1_cmov)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_bls_g1_scalar_mul

/* u64 mako_bls_g1_in_subgroup(const BlsG1Jac *p) -> 1 iff r * p == O. */
FN_BEGIN mako_bls_g1_in_subgroup
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    /* tmp[144] at [sp, #16] */
    mov     x2, x0
    add     x0, sp, #16
    ADR_PAGE(x1, SYM(mako_bls_r_ord))
    ADD_PAGEOFF(x1, SYM(mako_bls_r_ord))
    bl      SYM(mako_bls_g1_scalar_mul)
    add     x0, sp, #(16 + 96)
    bl      SYM(mako_bls_fp_is_zero)
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_bls_g1_in_subgroup

/* void mako_bls_g1_rhs(u64 dst[6], const u64 x[6]). Computes x^3 + 4 (Montgomery). */
FN_BEGIN mako_bls_g1_rhs
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bls_fp_sqr)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_bls_fp_mul)
    mov     x0, x19
    mov     x1, x19
    ADR_PAGE(x2, SYM(mako_bls_b4_m))
    ADD_PAGEOFF(x2, SYM(mako_bls_b4_m))
    bl      SYM(mako_bls_fp_add)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_g1_rhs


/* u64 mako_bls_g1_from_pad128(BlsG1Jac *out, const u8 in128[128], u64 chk_sub) -> 1 if ok. */
FN_BEGIN mako_bls_g1_from_pad128
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* lhs=#48(48), rhs=#96(48) */
    mov     x19, x0                    /* out */
    mov     x20, x1                    /* in128 */
    mov     x21, x2                    /* chk_sub */

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bls_fp_from_pad64)
    cbz     x0, .Lb1fp_err
    add     x0, x19, #48
    add     x1, x20, #64
    bl      SYM(mako_bls_fp_from_pad64)
    cbz     x0, .Lb1fp_err

    mov     x0, x19
    bl      SYM(mako_bls_fp_is_zero)
    mov     x22, x0
    add     x0, x19, #48
    bl      SYM(mako_bls_fp_is_zero)
    and     x0, x0, x22
    cbz     x0, .Lb1fp_finite
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_bls_g1_inf))
    ADD_PAGEOFF(x1, SYM(mako_bls_g1_inf))
    mov     x2, #1
    bl      SYM(mako_bls_g1_cmov)
    mov     x0, #1
    b       .Lb1fp_done

.Lb1fp_finite:
    add     x0, x19, #96
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)

    /* Verify y^2 == x^3 + 4 in Montgomery F_p. */
    add     x0, sp, #48
    add     x1, x19, #48
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #96
    mov     x1, x19
    bl      SYM(mako_bls_g1_rhs)
    add     x0, sp, #48
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_eq)
    cbz     x0, .Lb1fp_err
    cbz     x21, .Lb1fp_ok
    mov     x0, x19
    bl      SYM(mako_bls_g1_in_subgroup)
    b       .Lb1fp_done

.Lb1fp_ok:
    mov     x0, #1
    b       .Lb1fp_done
.Lb1fp_err:
    mov     x0, #0
.Lb1fp_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_g1_from_pad128

FN_BEGIN mako_bls_g1_to_pad128
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* aff=#32(96) */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_bls_g1_to_affine)
    cbz     x0, .Lb1tp_inf
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_bls_fp_to_pad64)
    add     x0, x19, #64
    add     x1, sp, #80
    bl      SYM(mako_bls_fp_to_pad64)
    b       .Lb1tp_done
.Lb1tp_inf:
    mov     x0, x19
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)
.Lb1tp_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_bls_g1_to_pad128

/* u64 mako_bls_g1_from_comp48(BlsG1Jac *out, const u8 in48[48]) -> 1 if valid G1 else 0.
 * Zcash/IETF/EIP-4844 48B compressed G1 decoding with curve + subgroup validation. */
FN_BEGIN mako_bls_g1_from_comp48
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* buf48=#48(48), raw_x=#96(48), y2=#144(48), y_std=#192(48), neg_y=#240(48) */
    mov     x19, x0                    /* out */
    mov     x20, x1                    /* in48 */

    ldrb    w21, [x20, #0]             /* flag byte */
    tbz     x21, #7, .Lb1c_err         /* bit 7 (compressed) MUST be 1 */

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    and     w3, w21, #0x1f             /* clear top 3 flag bits */
    strb    w3, [sp, #48]

    add     x0, sp, #96
    mov     x1, #6
    add     x2, sp, #48
    mov     x3, #48
    bl      SYM(mako_bigint_from_be)

    /* Infinity flag (bit 6): requires bit 5 == 0 and x == 0. */
    tbz     x21, #6, .Lb1c_finite
    tbnz    x21, #5, .Lb1c_err
    add     x0, sp, #96
    bl      SYM(mako_bls_fp_is_zero)
    cbz     x0, .Lb1c_err
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_bls_g1_inf))
    ADD_PAGEOFF(x1, SYM(mako_bls_g1_inf))
    mov     x2, #1
    bl      SYM(mako_bls_g1_cmov)
    mov     x0, #1
    b       .Lb1c_done

.Lb1c_finite:
    add     x0, sp, #96
    bl      SYM(mako_bls_fp_is_canonical)
    cbz     x0, .Lb1c_err
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_to_mont)

    /* y2 = x^3 + 4; y = sqrt(y2) */
    add     x0, sp, #144
    mov     x1, x19
    bl      SYM(mako_bls_g1_rhs)
    add     x0, x19, #48
    add     x1, sp, #144
    bl      SYM(mako_bls_fp_sqrt)
    cbz     x0, .Lb1c_err

    /* Select sign matching bit 5 (y_std > neg_y_std iff lex largest). */
    add     x0, sp, #192
    add     x1, x19, #48
    bl      SYM(mako_bls_fp_from_mont)
    add     x0, sp, #240
    add     x1, sp, #192
    bl      SYM(mako_bls_fp_neg)
    add     x0, sp, #192
    add     x1, sp, #240
    mov     x2, #6
    bl      SYM(mako_bigint_cmp)       /* 1 iff y > -y (lex largest) */
    cmp     x0, #0
    cset    x3, gt
    ubfx    x4, x21, #5, #1
    eor     x22, x3, x4                /* flip iff sign mismatch */
    add     x0, sp, #240
    add     x1, x19, #48
    bl      SYM(mako_bls_fp_neg)
    add     x0, x19, #48
    add     x1, sp, #240
    mov     x2, x22
    bl      SYM(mako_bls_fp_cmov)

    add     x0, x19, #96
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)

    mov     x0, x19
    bl      SYM(mako_bls_g1_in_subgroup)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
.Lb1c_err:
    mov     x0, #0
.Lb1c_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_bls_g1_from_comp48

/* i64 mako_bls_g1add_precompile(u8 out128[128], const u8 *in, u64 in_len).
 * EIP-2537 precompile 0x0b: requires in_len == 256, checks curve eq (no subgroup check). */
FN_BEGIN mako_bls_g1add_precompile
    cmp     x2, #256
    b.ne    .Lbga_bad
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* p1=#32(144), p2=#176(144) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    mov     x2, #0                     /* EIP-2537 G1ADD skips subgroup check */
    bl      SYM(mako_bls_g1_from_pad128)
    cbz     x0, .Lbga_err
    add     x0, sp, #176
    add     x1, x20, #128
    mov     x2, #0
    bl      SYM(mako_bls_g1_from_pad128)
    cbz     x0, .Lbga_err

    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #176
    bl      SYM(mako_bls_g1_add)
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_bls_g1_to_pad128)
    mov     x0, #MAKO_OK
    b       .Lbga_ret
.Lbga_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lbga_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
.Lbga_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_bls_g1add_precompile

/* u64 mako_bls_rem160(u64 len) -> len % 160. */
FN_BEGIN mako_bls_rem160
    mov     x1, #160
    udiv    x2, x0, x1
    msub    x0, x2, x1, x0
    ret
FN_END mako_bls_rem160

/* i64 mako_bls_g1msm_precompile(u8 out128[128], const u8 *in, u64 in_len).
 * EIP-2537 precompile 0x0c: requires in_len >= 160 and in_len % 160 == 0, checks subgroup. */
FN_BEGIN mako_bls_g1msm_precompile
    cbz     x2, .Lbgm_bad
    stp     x29, x30, [sp, #-384]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#48(144), pt=#192(144), s=#336(32) */
    mov     x19, x0                    /* out128 */
    mov     x20, x1                    /* in */
    mov     x21, x2                    /* in_len */

    mov     x0, x21
    bl      SYM(mako_bls_rem160)
    cbnz    x0, .Lbgm_err

    add     x0, sp, #48
    ADR_PAGE(x1, SYM(mako_bls_g1_inf))
    ADD_PAGEOFF(x1, SYM(mako_bls_g1_inf))
    mov     x2, #1
    bl      SYM(mako_bls_g1_cmov)

    mov     x22, #0                    /* byte offset */
.Lbgm_loop:
    cmp     x22, x21
    b.hs    .Lbgm_done
    sub     x3, x21, x22
    cmp     x3, #160
    b.lo    .Lbgm_err

    add     x0, sp, #192
    add     x1, x20, x22
    mov     x2, #1                     /* EIP-2537 G1MSM requires subgroup check */
    bl      SYM(mako_bls_g1_from_pad128)
    cbz     x0, .Lbgm_err
    add     x0, sp, #336
    add     x1, x20, x22
    add     x1, x1, #128
    bl      SYM(mako_u256_from_be)

    add     x0, sp, #192
    add     x1, sp, #336
    add     x2, sp, #192
    bl      SYM(mako_bls_g1_scalar_mul)
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #192
    bl      SYM(mako_bls_g1_add)

    add     x22, x22, #160
    b       .Lbgm_loop

.Lbgm_done:
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_bls_g1_to_pad128)
    mov     x0, #MAKO_OK
    b       .Lbgm_ret
.Lbgm_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lbgm_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #384
    ret
.Lbgm_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_bls_g1msm_precompile
