/* Pure AArch64 constant-time NIST P-256 (secp256r1) & RIP-7212 / EIP-7951 P256VERIFY (0x100).
 *
 * Prime p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff (256 bits).
 * Order n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551 (256 bits).
 * Curve E: y^2 = x^3 - 3*x + b over F_p (a = p - 3); Jacobian coordinates in Montgomery form.
 * Precompile 0x100 (RIP-7212 / EIP-7951):
 *   input:  160 bytes = h(32) || r(32) || s(32) || qx(32) || qy(32) (exact length, no padding).
 *   output: 32 bytes (0x00..0001) on valid signature; 0 bytes on any invalid input or signature.
 *   status: always MAKO_OK (0); accepts both low-s and high-s (1 <= s < n).
 *
 * Register ABI (AAPCS64):
 *   u64  mako_p256_fp_is_canonical(const U256 *a) -> 1 if a < p else 0
 *   void mako_p256_fp_add(U256 *dst, const U256 *a, const U256 *b)
 *   void mako_p256_fp_sub(U256 *dst, const U256 *a, const U256 *b)
 *   void mako_p256_fp_mul(U256 *dst, const U256 *a, const U256 *b)        (Montgomery)
 *   void mako_p256_fp_sqr(U256 *dst, const U256 *a)                       (Montgomery)
 *   void mako_p256_fp_to_mont(U256 *dst, const U256 *a)
 *   void mako_p256_fp_from_mont(U256 *dst, const U256 *a)
 *   void mako_p256_fp_inv(U256 *dst, const U256 *a)                       (Montgomery)
 *   void mako_p256_fp_mul8(U256 *dst, const U256 *a)
 *   u64  mako_p256_fn_is_valid(const U256 *a) -> 1 if 1 <= a < n else 0
 *   void mako_p256_fn_reduce(U256 *dst, const U256 *a)                    (a mod n, any U256)
 *   void mako_p256_fn_mul(U256 *dst, const U256 *a, const U256 *b)        (Montgomery mod n)
 *   void mako_p256_fn_inv(U256 *dst, const U256 *a)                       (Montgomery mod n)
 *   void mako_p256_jac_double(SecpJac *dst, const SecpJac *p)             (a = -3)
 *   void mako_p256_jac_add_prep(U256 vars[6], const SecpJac *p, const SecpJac *q)
 *   void mako_p256_jac_add_core(SecpJac *dst, const U256 vars[6])
 *   void mako_p256_jac_add(SecpJac *dst, const SecpJac *p, const SecpJac *q)
 *   void mako_p256_scalar_mul(SecpJac *dst, const U256 *k, const SecpJac *base)
 *   u64  mako_p256_point_is_on_curve(const U256 *qx_m, const U256 *qy_m)  -> 1 if on E
 *   u64  mako_p256_ecdsa_scalars(U256 *u1, U256 *u2, const U256 *h, const U256 *r, const U256 *s)
 *   u64  mako_p256_jac_x_eq_r(const SecpJac *R, const U256 *r)            -> 1 if finite & x%n==r
 *   u64  mako_p256_verify(const u8 h[32], const u8 r[32], const u8 s[32],
 *                         const u8 qx[32], const u8 qy[32])               -> 1 if valid else 0
 *   i64  mako_p256_verify_precompile(u8 out32[32], u64 *out_len, const u8 *in, u64 in_len)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_p256_p)
SYM(mako_p256_p):
    .quad 0xffffffffffffffff, 0x00000000ffffffff
    .quad 0x0000000000000000, 0xffffffff00000001

.p2align 3
.globl SYM(mako_p256_pm2)
SYM(mako_p256_pm2):
    .quad 0xfffffffffffffffd, 0x00000000ffffffff
    .quad 0x0000000000000000, 0xffffffff00000001

.p2align 3
.globl SYM(mako_p256_p_r1)
SYM(mako_p256_p_r1):
    .quad 0x0000000000000001, 0xffffffff00000000
    .quad 0xffffffffffffffff, 0x00000000fffffffe

.p2align 3
.globl SYM(mako_p256_p_r2)
SYM(mako_p256_p_r2):
    .quad 0x0000000000000003, 0xfffffffbffffffff
    .quad 0xfffffffffffffffe, 0x00000004fffffffd

.p2align 3
.globl SYM(mako_p256_b_m)
SYM(mako_p256_b_m):
    .quad 0xd89cdf6229c4bddf, 0xacf005cd78843090
    .quad 0xe5a220abf7212ed6, 0xdc30061d04874834

.p2align 3
.globl SYM(mako_p256_one)
SYM(mako_p256_one):
    .quad 1, 0, 0, 0

.p2align 3
.globl SYM(mako_p256_inf_jac)
SYM(mako_p256_inf_jac):
    .quad 0, 0, 0, 0
    .quad 0x0000000000000001, 0xffffffff00000000, 0xffffffffffffffff, 0x00000000fffffffe
    .quad 0, 0, 0, 0

.p2align 3
.globl SYM(mako_p256_g_jac)
SYM(mako_p256_g_jac):
    .quad 0x79e730d418a9143c, 0x75ba95fc5fedb601, 0x79fb732b77622510, 0x18905f76a53755c6
    .quad 0xddf25357ce95560a, 0x8b4ab8e4ba19e45c, 0xd2e88688dd21f325, 0x8571ff1825885d85
    .quad 0x0000000000000001, 0xffffffff00000000, 0xffffffffffffffff, 0x00000000fffffffe

.p2align 3
.globl SYM(mako_p256_n)
SYM(mako_p256_n):
    .quad 0xf3b9cac2fc632551, 0xbce6faada7179e84
    .quad 0xffffffffffffffff, 0xffffffff00000000

.p2align 3
.globl SYM(mako_p256_nm2)
SYM(mako_p256_nm2):
    .quad 0xf3b9cac2fc63254f, 0xbce6faada7179e84
    .quad 0xffffffffffffffff, 0xffffffff00000000

.p2align 3
.globl SYM(mako_p256_n_r1)
SYM(mako_p256_n_r1):
    .quad 0x0c46353d039cdaaf, 0x4319055258e8617b
    .quad 0x0000000000000000, 0x00000000ffffffff

.p2align 3
.globl SYM(mako_p256_n_r2)
SYM(mako_p256_n_r2):
    .quad 0x83244c95be79eea2, 0x4699799c49bd6fa6
    .quad 0x2845b2392b6bec59, 0x66e12d94f3d95620

.text

/* u64 mako_p256_fp_is_canonical(const U256 *a) -> 1 if a < p else 0 (constant-time). */
FN_BEGIN mako_p256_fp_is_canonical
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    mov     x1, x0
    add     x0, sp, #16
    ADR_PAGE(x2, SYM(mako_p256_p))
    ADD_PAGEOFF(x2, SYM(mako_p256_p))
    bl      SYM(mako_u256_sub)
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_p256_fp_is_canonical

/* void mako_p256_fp_add(U256 *dst, const U256 *a, const U256 *b).
 * Exact (a + b) mod p for canonical a, b < p (handles 256-bit carry). Constant-time, alias-safe. */
FN_BEGIN mako_p256_fp_add
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* sum=#32, diff=#64 */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_u256_add)
    mov     x20, x0                        /* carry = (a + b) >> 256 */
    add     x0, sp, #64
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_p256_p))
    ADD_PAGEOFF(x2, SYM(mako_p256_p))
    bl      SYM(mako_u256_sub)             /* borrow = (sum < p) */
    eor     x2, x0, #1
    orr     x2, x2, x20                    /* need_sub = carry | (1 - borrow) */
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_secp_fp_cmov)
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_p256_fp_add

/* void mako_p256_fp_sub(U256 *dst, const U256 *a, const U256 *b).
 * Exact (a - b) mod p for canonical a, b < p. Constant-time, alias-safe. */
FN_BEGIN mako_p256_fp_sub
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* diff=#32, fixed=#64 */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_u256_sub)
    mov     x20, x0
    add     x0, sp, #64
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_p256_p))
    ADD_PAGEOFF(x2, SYM(mako_p256_p))
    bl      SYM(mako_u256_add)
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_secp_fp_cmov)
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_p256_fp_sub

/* void mako_p256_fp_mul(U256 *dst, const U256 *a, const U256 *b).
 * 0-frame tail-call to 4-limb SOS Montgomery product a * b * R^(-1) mod p (n0inv = 1). */
FN_BEGIN mako_p256_fp_mul
    ADR_PAGE(x3, SYM(mako_p256_p))
    ADD_PAGEOFF(x3, SYM(mako_p256_p))
    mov     x4, #1                         /* -p^(-1) mod 2^64 = 1 */
    b       SYM(mako_mont4_mul)
FN_END mako_p256_fp_mul

/* void mako_p256_fp_sqr(U256 *dst, const U256 *a). 0-frame symmetric Montgomery squaring mod p. */
FN_BEGIN mako_p256_fp_sqr
    ADR_PAGE(x2, SYM(mako_p256_p))
    ADD_PAGEOFF(x2, SYM(mako_p256_p))
    mov     x3, #1                         /* -p^(-1) mod 2^64 = 1 */
    b       SYM(mako_mont4_sqr)
FN_END mako_p256_fp_sqr

/* void mako_p256_fp_to_mont(U256 *dst, const U256 *a). Computes a * R mod p. */
FN_BEGIN mako_p256_fp_to_mont
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x2, SYM(mako_p256_p_r2))
    ADD_PAGEOFF(x2, SYM(mako_p256_p_r2))
    bl      SYM(mako_p256_fp_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_p256_fp_to_mont

/* void mako_p256_fp_from_mont(U256 *dst, const U256 *a). Computes a * R^(-1) mod p. */
FN_BEGIN mako_p256_fp_from_mont
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x2, SYM(mako_p256_one))
    ADD_PAGEOFF(x2, SYM(mako_p256_one))
    bl      SYM(mako_p256_fp_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_p256_fp_from_mont

/* void mako_p256_fp_inv(U256 *dst, const U256 *a).
 * Constant-time Montgomery Fermat inversion a^(p-2) mod p (maps 0 -> 0). Alias-safe. */
FN_BEGIN mako_p256_fp_inv
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* base=#48, res=#80, tmp=#112 */
    mov     x19, x0
    stp     x2, x3, [sp, #48]
    stp     x4, x5, [sp, #64]
    ADR_PAGE(x6, SYM(mako_p256_p_r1))
    ADD_PAGEOFF(x6, SYM(mako_p256_p_r1))
    ldp     x2, x3, [x6, #0]
    ldp     x4, x5, [x6, #16]
    stp     x2, x3, [sp, #80]
    stp     x4, x5, [sp, #96]
    ADR_PAGE(x20, SYM(mako_p256_pm2))
    ADD_PAGEOFF(x20, SYM(mako_p256_pm2))
    mov     x21, #256

.Lp256_fpinv_loop:
    cbz     x21, .Lp256_fpinv_done
    sub     x21, x21, #1
    add     x0, sp, #80
    add     x1, sp, #80
    bl      SYM(mako_p256_fp_sqr)
    add     x0, sp, #112
    add     x1, sp, #80
    add     x2, sp, #48
    bl      SYM(mako_p256_fp_mul)
    lsr     x3, x21, #6
    ldr     x4, [x20, x3, lsl #3]
    and     x5, x21, #63
    lsr     x4, x4, x5
    and     x2, x4, #1
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_secp_fp_cmov)
    b       .Lp256_fpinv_loop

.Lp256_fpinv_done:
    ldp     x2, x3, [sp, #80]
    ldp     x4, x5, [sp, #96]
    mov     x0, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_p256_fp_inv

/* void mako_p256_fp_mul8(U256 *dst, const U256 *a). Computes 8 * a mod p. */
FN_BEGIN mako_p256_fp_mul8
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x2, x1
    bl      SYM(mako_p256_fp_add)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_p256_fp_add)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_p256_fp_add)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_p256_fp_mul8

/* u64 mako_p256_fn_is_valid(const U256 *a) -> 1 if 1 <= a < n else 0 (constant-time). */
FN_BEGIN mako_p256_fn_is_valid
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* tmp=#32 */
    mov     x19, x0
    bl      SYM(mako_u256_is_zero)
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, x19
    ADR_PAGE(x2, SYM(mako_p256_n))
    ADD_PAGEOFF(x2, SYM(mako_p256_n))
    bl      SYM(mako_u256_sub)             /* 1 iff a < n */
    bic     x0, x0, x20                    /* (a < n) & ~(a == 0) */
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_p256_fn_is_valid

/* void mako_p256_fn_reduce(U256 *dst, const U256 *a).
 * Exact a mod n for any 256-bit a (valid because 2^256 < 2*n). Constant-time, alias-safe. */
FN_BEGIN mako_p256_fn_reduce
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* orig=#32, diff=#64 */
    mov     x19, x0
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]
    add     x0, sp, #64
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_p256_n))
    ADD_PAGEOFF(x2, SYM(mako_p256_n))
    bl      SYM(mako_u256_sub)             /* borrow = 1 iff a < n */
    eor     x2, x0, #1                     /* 1 iff a >= n */
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_secp_fp_cmov)
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_p256_fn_reduce

/* void mako_p256_fn_mul(U256 *dst, const U256 *a, const U256 *b).
 * 0-frame tail-call to 4-limb SOS Montgomery product a * b * R^(-1) mod n. Alias-safe. */
FN_BEGIN mako_p256_fn_mul
    ADR_PAGE(x3, SYM(mako_p256_n))
    ADD_PAGEOFF(x3, SYM(mako_p256_n))
    movz    x4, #0xbc4f
    movk    x4, #0xee00, lsl #16
    movk    x4, #0xc8aa, lsl #32
    movk    x4, #0xccd1, lsl #48           /* P256_N_N0INV = 0xccd1c8aaee00bc4f */
    b       SYM(mako_mont4_mul)
FN_END mako_p256_fn_mul

/* void mako_p256_fn_sqr(U256 *dst, const U256 *a). 0-frame symmetric Montgomery squaring mod n. */
FN_BEGIN mako_p256_fn_sqr
    ADR_PAGE(x2, SYM(mako_p256_n))
    ADD_PAGEOFF(x2, SYM(mako_p256_n))
    movz    x3, #0xbc4f
    movk    x3, #0xee00, lsl #16
    movk    x3, #0xc8aa, lsl #32
    movk    x3, #0xccd1, lsl #48           /* P256_N_N0INV = 0xccd1c8aaee00bc4f */
    b       SYM(mako_mont4_sqr)
FN_END mako_p256_fn_sqr

/* void mako_p256_fn_inv(U256 *dst, const U256 *a).
 * Constant-time Montgomery Fermat inversion a^(n-2) mod n. Alias-safe. */
FN_BEGIN mako_p256_fn_inv
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* base=#48, res=#80, tmp=#112 */
    mov     x19, x0
    stp     x2, x3, [sp, #48]
    stp     x4, x5, [sp, #64]
    ADR_PAGE(x6, SYM(mako_p256_n_r1))
    ADD_PAGEOFF(x6, SYM(mako_p256_n_r1))
    ldp     x2, x3, [x6, #0]
    ldp     x4, x5, [x6, #16]
    stp     x2, x3, [sp, #80]
    stp     x4, x5, [sp, #96]
    ADR_PAGE(x20, SYM(mako_p256_nm2))
    ADD_PAGEOFF(x20, SYM(mako_p256_nm2))
    mov     x21, #256

.Lp256_fninv_loop:
    cbz     x21, .Lp256_fninv_done
    sub     x21, x21, #1
    add     x0, sp, #80
    add     x1, sp, #80
    bl      SYM(mako_p256_fn_sqr)
    add     x0, sp, #112
    add     x1, sp, #80
    add     x2, sp, #48
    bl      SYM(mako_p256_fn_mul)
    lsr     x3, x21, #6
    ldr     x4, [x20, x3, lsl #3]
    and     x5, x21, #63
    lsr     x4, x4, x5
    and     x2, x4, #1
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_secp_fp_cmov)
    b       .Lp256_fninv_loop

.Lp256_fninv_done:
    ldp     x2, x3, [sp, #80]
    ldp     x4, x5, [sp, #96]
    mov     x0, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_p256_fn_inv

/* void mako_p256_jac_double(SecpJac *dst, const SecpJac *p).
 * Complete constant-time P-256 doubling (a = -3, dbl-2001-b) in Montgomery F_p. Alias-safe. */
FN_BEGIN mako_p256_jac_double
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* delta=#32, gamma=#64, beta=#96, alpha=#128, t1=#160, t2=#192, x3=#224, z3=#256 */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    add     x1, x20, #SECP_JAC_Z
    bl      SYM(mako_p256_fp_sqr)          /* delta = Z^2 */
    add     x0, sp, #64
    add     x1, x20, #SECP_JAC_Y
    bl      SYM(mako_p256_fp_sqr)          /* gamma = Y^2 */
    add     x0, sp, #96
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #64
    bl      SYM(mako_p256_fp_mul)          /* beta = X * gamma */
    add     x0, sp, #160
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #32
    bl      SYM(mako_p256_fp_sub)          /* t1 = X - delta */
    add     x0, sp, #192
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #32
    bl      SYM(mako_p256_fp_add)          /* t2 = X + delta */
    add     x0, sp, #128
    add     x1, sp, #160
    add     x2, sp, #192
    bl      SYM(mako_p256_fp_mul)          /* alpha = (X - delta)*(X + delta) */
    add     x0, sp, #160
    add     x1, sp, #128
    add     x2, sp, #128
    bl      SYM(mako_p256_fp_add)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_p256_fp_add)          /* alpha = 3*(X - delta)*(X + delta) */
    add     x0, sp, #256
    add     x1, x20, #SECP_JAC_Y
    add     x2, x20, #SECP_JAC_Z
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #256
    bl      SYM(mako_p256_fp_add)          /* z3 = 2*Y*Z (0 if Z == 0) */
    add     x0, sp, #160
    add     x1, sp, #96
    add     x2, sp, #96
    bl      SYM(mako_p256_fp_add)
    add     x0, sp, #160
    add     x1, sp, #160
    add     x2, sp, #160
    bl      SYM(mako_p256_fp_add)          /* t1 = 4*beta */
    add     x0, sp, #192
    add     x1, sp, #160
    add     x2, sp, #160
    bl      SYM(mako_p256_fp_add)          /* t2 = 8*beta */
    add     x0, sp, #224
    add     x1, sp, #128
    bl      SYM(mako_p256_fp_sqr)
    add     x0, sp, #224
    add     x1, sp, #224
    add     x2, sp, #192
    bl      SYM(mako_p256_fp_sub)          /* x3 = alpha^2 - 8*beta */
    add     x0, sp, #160
    add     x1, sp, #160
    add     x2, sp, #224
    bl      SYM(mako_p256_fp_sub)          /* 4*beta - x3 */
    add     x0, sp, #160
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_p256_fp_mul)          /* alpha*(4*beta - x3) */
    add     x0, sp, #192
    add     x1, sp, #64
    bl      SYM(mako_p256_fp_sqr)          /* gamma^2 */
    add     x0, sp, #192
    add     x1, sp, #192
    bl      SYM(mako_p256_fp_mul8)         /* 8*gamma^2 */
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #160
    add     x2, sp, #192
    bl      SYM(mako_p256_fp_sub)          /* Y3 = alpha*(4*beta - X3) - 8*gamma^2 */
    ldp     q0, q1, [sp, #224]
    stp     q0, q1, [x19, #SECP_JAC_X]
    ldp     q0, q1, [sp, #256]
    stp     q0, q1, [x19, #SECP_JAC_Z]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_p256_jac_double

/* void mako_p256_jac_add_prep(U256 vars[6], const SecpJac *p, const SecpJac *q).
 * vars = [U1, S1, H, R, Z1, Z2]. */
FN_BEGIN mako_p256_jac_add_prep
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    ldp     x3, x4, [x20, #SECP_JAC_Z]
    ldp     x5, x6, [x20, #(SECP_JAC_Z + 16)]
    stp     x3, x4, [x19, #128]
    stp     x5, x6, [x19, #144]
    ldp     x3, x4, [x21, #SECP_JAC_Z]
    ldp     x5, x6, [x21, #(SECP_JAC_Z + 16)]
    stp     x3, x4, [x19, #160]
    stp     x5, x6, [x19, #176]

    add     x0, sp, #48
    add     x1, x19, #128
    bl      SYM(mako_p256_fp_sqr)
    add     x0, sp, #80
    add     x1, x19, #160
    bl      SYM(mako_p256_fp_sqr)

    mov     x0, x19
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #80
    bl      SYM(mako_p256_fp_mul)
    add     x0, x19, #64
    add     x1, x21, #SECP_JAC_X
    add     x2, sp, #48
    bl      SYM(mako_p256_fp_mul)
    add     x0, x19, #64
    add     x1, x19, #64
    mov     x2, x19
    bl      SYM(mako_p256_fp_sub)

    add     x0, x19, #32
    add     x1, x20, #SECP_JAC_Y
    add     x2, x19, #160
    bl      SYM(mako_p256_fp_mul)
    add     x0, x19, #32
    add     x1, x19, #32
    add     x2, sp, #80
    bl      SYM(mako_p256_fp_mul)
    add     x0, x19, #96
    add     x1, x21, #SECP_JAC_Y
    add     x2, x19, #128
    bl      SYM(mako_p256_fp_mul)
    add     x0, x19, #96
    add     x1, x19, #96
    add     x2, sp, #48
    bl      SYM(mako_p256_fp_mul)
    add     x0, x19, #96
    add     x1, x19, #96
    add     x2, x19, #32
    bl      SYM(mako_p256_fp_sub)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_p256_jac_add_prep

/* void mako_p256_jac_add_core(SecpJac *dst, const U256 vars[6]). */
FN_BEGIN mako_p256_jac_add_core
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    add     x1, x20, #64
    bl      SYM(mako_p256_fp_sqr)
    add     x0, sp, #64
    add     x1, x20, #64
    add     x2, sp, #32
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #96
    add     x1, x20, #0
    add     x2, sp, #32
    bl      SYM(mako_p256_fp_mul)

    add     x0, sp, #128
    add     x1, x20, #96
    bl      SYM(mako_p256_fp_sqr)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #64
    bl      SYM(mako_p256_fp_sub)
    add     x0, sp, #160
    add     x1, sp, #96
    add     x2, sp, #96
    bl      SYM(mako_p256_fp_add)
    add     x0, x19, #SECP_JAC_X
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_p256_fp_sub)

    add     x0, sp, #128
    add     x1, sp, #96
    add     x2, x19, #SECP_JAC_X
    bl      SYM(mako_p256_fp_sub)
    add     x0, sp, #128
    add     x1, x20, #96
    add     x2, sp, #128
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #160
    add     x1, x20, #32
    add     x2, sp, #64
    bl      SYM(mako_p256_fp_mul)
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_p256_fp_sub)

    add     x0, sp, #128
    add     x1, x20, #128
    add     x2, x20, #160
    bl      SYM(mako_p256_fp_mul)
    add     x0, x19, #SECP_JAC_Z
    add     x1, sp, #128
    add     x2, x20, #64
    bl      SYM(mako_p256_fp_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_p256_jac_add_core

/* void mako_p256_jac_add(SecpJac *dst, const SecpJac *p, const SecpJac *q).
 * Complete constant-time P-256 addition (handles O, P==Q, P==-Q). Alias-safe. */
FN_BEGIN mako_p256_jac_add
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* vars[6]=#64(192), out=#256(96), dbl=#352(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_p256_jac_add_prep)
    add     x0, sp, #256
    add     x1, sp, #64
    bl      SYM(mako_p256_jac_add_core)
    add     x0, sp, #352
    mov     x1, x20
    bl      SYM(mako_p256_jac_double)

    add     x0, sp, #128
    bl      SYM(mako_u256_is_zero)
    mov     x22, x0
    add     x0, sp, #160
    bl      SYM(mako_u256_is_zero)
    mov     x23, x0

    bic     x2, x22, x23                   /* H==0 && R!=0 => infinity */
    add     x0, sp, #256
    ADR_PAGE(x1, SYM(mako_p256_inf_jac))
    ADD_PAGEOFF(x1, SYM(mako_p256_inf_jac))
    bl      SYM(mako_secp_jac_cmov)
    and     x2, x22, x23                   /* H==0 && R==0 => 2*P */
    add     x0, sp, #256
    add     x1, sp, #352
    bl      SYM(mako_secp_jac_cmov)

    add     x0, sp, #192
    bl      SYM(mako_u256_is_zero)         /* Z1==0 => Q */
    mov     x2, x0
    add     x0, sp, #256
    mov     x1, x21
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #224
    bl      SYM(mako_u256_is_zero)         /* Z2==0 => P */
    mov     x2, x0
    add     x0, sp, #256
    mov     x1, x20
    bl      SYM(mako_secp_jac_cmov)

    mov     x0, x19
    add     x1, sp, #256
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_p256_jac_add

/* void mako_p256_scalar_mul(SecpJac *dst, const U256 *k, const SecpJac *base).
 * Constant-time 256-bit double-and-add scalar multiplication. Alias-safe. */
FN_BEGIN mako_p256_scalar_mul
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* base_cp=#48(96), acc=#144(96), sum=#240(96), k_cp=#336? use x20=k (stack=#352) */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #48
    mov     x1, x2
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #144
    ADR_PAGE(x1, SYM(mako_p256_inf_jac))
    ADD_PAGEOFF(x1, SYM(mako_p256_inf_jac))
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    mov     x21, #256

.Lp256_sm_loop:
    cbz     x21, .Lp256_sm_done
    sub     x21, x21, #1
    add     x0, sp, #144
    add     x1, sp, #144
    bl      SYM(mako_p256_jac_double)
    add     x0, sp, #240
    add     x1, sp, #144
    add     x2, sp, #48
    bl      SYM(mako_p256_jac_add)
    lsr     x3, x21, #6
    ldr     x4, [x20, x3, lsl #3]
    and     x5, x21, #63
    lsr     x4, x4, x5
    and     x2, x4, #1
    add     x0, sp, #144
    add     x1, sp, #240
    bl      SYM(mako_secp_jac_cmov)
    b       .Lp256_sm_loop

.Lp256_sm_done:
    mov     x0, x19
    add     x1, sp, #144
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
FN_END mako_p256_scalar_mul

/* void mako_p256_shamir_mul(SecpJac *dst, const U256 *u1, const SecpJac *p1,
 *                           const U256 *u2, const SecpJac *p2).
 * Shamir's simultaneous double-scalar multiplication [u1]P1 + [u2]P2 for public verification. */
FN_BEGIN mako_p256_shamir_mul
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#64(96), tbl[3]=#160(288: p1,p2,p1+p2), u1_cp=#448(32), u2_cp=#480(32) */
    mov     x19, x0
    mov     x20, x2
    mov     x21, x4
    ldp     x5, x6, [x1, #U256_W0]
    ldp     x7, x8, [x1, #U256_W2]
    stp     x5, x6, [sp, #448]
    stp     x7, x8, [sp, #464]
    ldp     x5, x6, [x3, #U256_W0]
    ldp     x7, x8, [x3, #U256_W2]
    stp     x5, x6, [sp, #480]
    stp     x7, x8, [sp, #496]

    add     x0, sp, #160
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #256
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #352
    add     x1, sp, #160
    add     x2, sp, #256
    bl      SYM(mako_p256_jac_add)
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_p256_inf_jac))
    ADD_PAGEOFF(x1, SYM(mako_p256_inf_jac))
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)

    mov     x20, #256
.Lp256_sh_loop:
    cbz     x20, .Lp256_sh_done
    sub     x20, x20, #1
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_p256_jac_double)
    lsr     x3, x20, #6
    and     x4, x20, #63
    add     x5, sp, #448
    ldr     x6, [x5, x3, lsl #3]
    lsr     x6, x6, x4
    and     x6, x6, #1
    add     x5, sp, #480
    ldr     x7, [x5, x3, lsl #3]
    lsr     x7, x7, x4
    and     x7, x7, #1
    orr     x6, x6, x7, lsl #1
    cbz     x6, .Lp256_sh_loop
    sub     x6, x6, #1
    add     x6, x6, x6, lsl #1
    add     x2, sp, #160
    add     x2, x2, x6, lsl #5
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_p256_jac_add)
    b       .Lp256_sh_loop

.Lp256_sh_done:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_p256_shamir_mul

/* u64 mako_p256_point_is_on_curve(const U256 *qx_m, const U256 *qy_m) -> 1 if y^2 == x^3-3x+b.
 * Inputs are canonical Montgomery F_p coordinates. Rejects (0, 0) since b != 0 mod p. */
FN_BEGIN mako_p256_point_is_on_curve
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* lhs=#32, rhs=#64, tmp=#96 */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_p256_fp_sqr)          /* lhs = y^2 */
    add     x0, sp, #96
    mov     x1, x19
    bl      SYM(mako_p256_fp_sqr)          /* tmp = x^2 */
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, x19
    bl      SYM(mako_p256_fp_mul)          /* rhs = x^3 */
    add     x0, sp, #96
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_p256_fp_add)          /* 2*x */
    add     x0, sp, #96
    add     x1, sp, #96
    mov     x2, x19
    bl      SYM(mako_p256_fp_add)          /* 3*x */
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_p256_fp_sub)          /* x^3 - 3*x */
    add     x0, sp, #64
    add     x1, sp, #64
    ADR_PAGE(x2, SYM(mako_p256_b_m))
    ADD_PAGEOFF(x2, SYM(mako_p256_b_m))
    bl      SYM(mako_p256_fp_add)          /* x^3 - 3*x + b */
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_u256_eq)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_p256_point_is_on_curve

/* u64 mako_p256_ecdsa_scalars(U256 *u1, U256 *u2, const U256 *h, const U256 *r, const U256 *s).
 * Validates 1 <= r, s < n, computes u1 = (h mod n)*s^-1 mod n, u2 = r*s^-1 mod n (normal form). */
FN_BEGIN mako_p256_ecdsa_scalars
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* h_red=#64, sinv_m=#96 */
    mov     x19, x0                        /* u1 */
    mov     x20, x1                        /* u2 */
    mov     x21, x2                        /* h */
    mov     x22, x3                        /* r */
    mov     x23, x4                        /* s */

    mov     x0, x22
    bl      SYM(mako_p256_fn_is_valid)
    cbz     x0, .Lp256_sc_fail
    mov     x0, x23
    bl      SYM(mako_p256_fn_is_valid)
    cbz     x0, .Lp256_sc_fail

    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_p256_fn_reduce)       /* h_red = h mod n */

    add     x0, sp, #96
    mov     x1, x23
    ADR_PAGE(x2, SYM(mako_p256_n_r2))
    ADD_PAGEOFF(x2, SYM(mako_p256_n_r2))
    bl      SYM(mako_p256_fn_mul)          /* s * R mod n */
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_p256_fn_inv)          /* s^(-1) * R mod n */

    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_p256_fn_mul)          /* u1 = h_red * s^(-1) mod n (normal) */
    mov     x0, x20
    mov     x1, x22
    add     x2, sp, #96
    bl      SYM(mako_p256_fn_mul)          /* u2 = r * s^(-1) mod n (normal) */
    mov     x0, #1
    b       .Lp256_sc_done

.Lp256_sc_fail:
    mov     x0, #0
.Lp256_sc_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_p256_ecdsa_scalars

/* u64 mako_p256_jac_x_eq_r(const SecpJac *R, const U256 *r) -> 1 iff R != O && (R.x mod n) == r. */
FN_BEGIN mako_p256_jac_x_eq_r
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* zinv=#32, zinv2=#64, xr=#96 */
    mov     x19, x0
    mov     x20, x1

    add     x0, x19, #SECP_JAC_Z
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lp256_x_inf

    add     x0, sp, #32
    add     x1, x19, #SECP_JAC_Z
    bl      SYM(mako_p256_fp_inv)          /* Z^(-1) * R mod p */
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_p256_fp_sqr)          /* Z^(-2) * R mod p */
    add     x0, sp, #96
    add     x1, x19, #SECP_JAC_X
    add     x2, sp, #64
    bl      SYM(mako_p256_fp_mul)          /* X * Z^(-2) * R mod p */
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_p256_fp_from_mont)    /* x_R in [0, p-1] */
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_p256_fn_reduce)       /* x_R mod n */
    add     x0, sp, #96
    mov     x1, x20
    bl      SYM(mako_u256_eq)
    b       .Lp256_x_done

.Lp256_x_inf:
    mov     x0, #0
.Lp256_x_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_p256_jac_x_eq_r

/* u64 mako_p256_verify(const u8 h[32], const u8 r[32], const u8 s[32],
 *                      const u8 qx[32], const u8 qy[32]) -> 1 if valid else 0. */
FN_BEGIN mako_p256_verify
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* h=#64, r=#96, s=#128, u1=#160, u2=#192, qx=#224, qy=#256, Q=#288, R1=#384, R2=#480 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4

    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #96
    mov     x1, x20
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #128
    mov     x1, x21
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #224
    mov     x1, x22
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #256
    mov     x1, x23
    bl      SYM(mako_u256_from_be)

    add     x0, sp, #160
    add     x1, sp, #192
    add     x2, sp, #64
    add     x3, sp, #96
    add     x4, sp, #128
    bl      SYM(mako_p256_ecdsa_scalars)
    cbz     x0, .Lp256_v_fail

    add     x0, sp, #224
    bl      SYM(mako_p256_fp_is_canonical)
    cbz     x0, .Lp256_v_fail
    add     x0, sp, #256
    bl      SYM(mako_p256_fp_is_canonical)
    cbz     x0, .Lp256_v_fail

    add     x0, sp, #288
    add     x1, sp, #224
    bl      SYM(mako_p256_fp_to_mont)      /* Q.X = qx * R mod p */
    add     x0, sp, #320
    add     x1, sp, #256
    bl      SYM(mako_p256_fp_to_mont)      /* Q.Y = qy * R mod p */
    ADR_PAGE(x6, SYM(mako_p256_p_r1))
    ADD_PAGEOFF(x6, SYM(mako_p256_p_r1))
    ldp     x2, x3, [x6, #0]
    ldp     x4, x5, [x6, #16]
    stp     x2, x3, [sp, #352]             /* Q.Z = R mod p */
    stp     x4, x5, [sp, #368]

    add     x0, sp, #288
    add     x1, sp, #320
    bl      SYM(mako_p256_point_is_on_curve)
    cbz     x0, .Lp256_v_fail

    add     x0, sp, #384
    add     x1, sp, #160
    ADR_PAGE(x2, SYM(mako_p256_g_jac))
    ADD_PAGEOFF(x2, SYM(mako_p256_g_jac))
    add     x3, sp, #192
    add     x4, sp, #288
    bl      SYM(mako_p256_shamir_mul)      /* R1 = [u1]G + [u2]Q */
    add     x0, sp, #384
    add     x1, sp, #96
    bl      SYM(mako_p256_jac_x_eq_r)
    b       .Lp256_v_done

.Lp256_v_fail:
    mov     x0, #0
.Lp256_v_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_p256_verify

/* i64 mako_p256_verify_precompile(u8 out32[32], u64 *out_len, const u8 *in, u64 in_len).
 * RIP-7212 / EIP-7951 precompile 0x100: always returns MAKO_OK; *out_len = 32 (0..01) or 0. */
FN_BEGIN mako_p256_verify_precompile
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                        /* out32 */
    mov     x20, x1                        /* out_len */

    cmp     x3, #160
    b.ne    .Lp256_pc_invalid

    mov     x0, x2                         /* h = in + 0 */
    add     x1, x2, #32                    /* r = in + 32 */
    add     x2, x2, #64                    /* s = in + 64 */
    add     x3, x0, #96                    /* qx = in + 96 */
    add     x4, x0, #128                   /* qy = in + 128 */
    bl      SYM(mako_p256_verify)
    cbz     x0, .Lp256_pc_invalid

    stp     xzr, xzr, [x19, #0]
    stp     xzr, xzr, [x19, #16]
    mov     w1, #1
    strb    w1, [x19, #31]
    mov     x2, #32
    str     x2, [x20]
    mov     x0, #MAKO_OK
    b       .Lp256_pc_done

.Lp256_pc_invalid:
    str     xzr, [x20]
    mov     x0, #MAKO_OK
.Lp256_pc_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_p256_verify_precompile
