/* Pure AArch64 register-resident secp256k1 F_n mul, symmetric sqr, reduce512, and fold2_regs.
 *
 * Computes the exact 512-bit product in caller-saved x2..x9 with zero stack frame, zero
 * callee-saved spills, and zero intermediate memory stores, then tail-jumps across object
 * boundaries to mako_secp_fn_reduce_regs (in secp256k1_fn.S) for Fold 1, which tail-jumps back
 * to mako_secp_fn_fold2_regs here for Folds 2-3 and canonical branchless reduction mod n.
 *
 *   void mako_secp_fn_mul(U256 *dst, const U256 *a, const U256 *b)        (16 mul+umulh, 0-frame)
 *   void mako_secp_fn_sqr(U256 *dst, const U256 *a)                       (10 mul+umulh, 0-frame)
 *   void mako_secp_fn_reduce512(U256 *dst, const U512 *prod)              (0-frame)
 *   void mako_secp_fn_fold2_regs(U256 *dst, u64 h2, x2..x5=L1, x6..x7=H1) (0-frame leaf)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.Lfnm_nc:
    .quad 0x402da1732fc9bebf, 0x4551231950b75fc4

.text

/* void mako_secp_fn_mul(U256 *dst, const U256 *a, const U256 *b).
 * Register-resident 4x4 schoolbook multiplication into x2..x9 -> tail-call reduce_regs. */
FN_BEGIN mako_secp_fn_mul
    ldp     x10, x11, [x1, #0]
    ldp     x12, x13, [x1, #16]
    mov     x1, x2
    /* Row 0: a[0..3] * b0 -> (x2..x6) */
    ldr     x14, [x1, #0]
    mul     x2,  x10, x14
    umulh   x15, x10, x14
    mul     x3,  x11, x14
    umulh   x16, x11, x14
    mul     x4,  x12, x14
    umulh   x17, x12, x14
    mul     x5,  x13, x14
    umulh   x6,  x13, x14
    adds    x3,  x3,  x15
    adcs    x4,  x4,  x16
    adcs    x5,  x5,  x17
    adc     x6,  x6,  xzr
    /* Row 1: += a[0..3] * b1 * 2^64 -> (x2..x7) */
    ldr     x14, [x1, #8]
    mul     x15, x10, x14
    mul     x16, x11, x14
    mul     x17, x12, x14
    mul     x7,  x13, x14
    adds    x3,  x3,  x15
    adcs    x4,  x4,  x16
    adcs    x5,  x5,  x17
    adcs    x6,  x6,  x7
    adc     x7,  xzr, xzr
    umulh   x15, x10, x14
    umulh   x16, x11, x14
    umulh   x17, x12, x14
    umulh   x8,  x13, x14
    adds    x4,  x4,  x15
    adcs    x5,  x5,  x16
    adcs    x6,  x6,  x17
    adc     x7,  x7,  x8
    /* Row 2: += a[0..3] * b2 * 2^128 -> (x2..x8) */
    ldr     x14, [x1, #16]
    mul     x15, x10, x14
    mul     x16, x11, x14
    mul     x17, x12, x14
    mul     x8,  x13, x14
    adds    x4,  x4,  x15
    adcs    x5,  x5,  x16
    adcs    x6,  x6,  x17
    adcs    x7,  x7,  x8
    adc     x8,  xzr, xzr
    umulh   x15, x10, x14
    umulh   x16, x11, x14
    umulh   x17, x12, x14
    umulh   x9,  x13, x14
    adds    x5,  x5,  x15
    adcs    x6,  x6,  x16
    adcs    x7,  x7,  x17
    adc     x8,  x8,  x9
    /* Row 3: += a[0..3] * b3 * 2^192 -> (x2..x9) */
    ldr     x14, [x1, #24]
    mul     x15, x10, x14
    mul     x16, x11, x14
    mul     x17, x12, x14
    mul     x9,  x13, x14
    adds    x5,  x5,  x15
    adcs    x6,  x6,  x16
    adcs    x7,  x7,  x17
    adcs    x8,  x8,  x9
    adc     x9,  xzr, xzr
    umulh   x15, x10, x14
    umulh   x16, x11, x14
    umulh   x17, x12, x14
    umulh   x14, x13, x14
    adds    x6,  x6,  x15
    adcs    x7,  x7,  x16
    adcs    x8,  x8,  x17
    adc     x9,  x9,  x14
    b       SYM(mako_secp_fn_reduce_regs)
FN_END mako_secp_fn_mul

/* void mako_secp_fn_sqr(U256 *dst, const U256 *a).
 * Register-resident symmetric 10-mul squaring into x2..x9 -> tail-call reduce_regs. */
FN_BEGIN mako_secp_fn_sqr
    ldp     x10, x11, [x1, #0]
    ldp     x12, x13, [x1, #16]
    /* Off-diagonal cross products: a0*(a1, a2, a3) -> (x3..x6) */
    mul     x3,  x10, x11
    umulh   x14, x10, x11
    mul     x4,  x10, x12
    umulh   x15, x10, x12
    mul     x5,  x10, x13
    umulh   x6,  x10, x13
    adds    x4,  x4,  x14
    adcs    x5,  x5,  x15
    adc     x6,  x6,  xzr
    /* += a1*(a2, a3)*2^128 -> (x3..x7) */
    mul     x14, x11, x12
    umulh   x15, x11, x12
    mul     x16, x11, x13
    umulh   x7,  x11, x13
    adds    x16, x16, x15
    adc     x7,  x7,  xzr
    adds    x5,  x5,  x14
    adcs    x6,  x6,  x16
    adc     x7,  x7,  xzr
    /* += a2*a3*2^256 -> (x3..x8) */
    mul     x14, x12, x13
    umulh   x8,  x12, x13
    adds    x7,  x7,  x14
    adc     x8,  x8,  xzr
    /* Double cross sum into (x3..x9) */
    adds    x3,  x3,  x3
    adcs    x4,  x4,  x4
    adcs    x5,  x5,  x5
    adcs    x6,  x6,  x6
    adcs    x7,  x7,  x7
    adcs    x8,  x8,  x8
    adc     x9,  xzr, xzr
    /* Add diagonal squares a0^2, a1^2, a2^2, a3^2 into (x2..x9) */
    mul     x2,  x10, x10
    umulh   x14, x10, x10
    mul     x15, x11, x11
    umulh   x16, x11, x11
    mul     x17, x12, x12
    umulh   x1,  x12, x12
    mul     x10, x13, x13
    umulh   x11, x13, x13
    adds    x3,  x3,  x14
    adcs    x4,  x4,  x15
    adcs    x5,  x5,  x16
    adcs    x6,  x6,  x17
    adcs    x7,  x7,  x1
    adcs    x8,  x8,  x10
    adc     x9,  x9,  x11
    b       SYM(mako_secp_fn_reduce_regs)
FN_END mako_secp_fn_sqr

/* void mako_secp_fn_reduce512(U256 *dst, const U512 *prod).
 * Loads 512-bit prod into x2..x9 and tail-jumps to mako_secp_fn_reduce_regs. */
FN_BEGIN mako_secp_fn_reduce512
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    b       SYM(mako_secp_fn_reduce_regs)
FN_END mako_secp_fn_reduce512

/* void mako_secp_fn_fold2_regs(U256 *dst, u64 h2, x2..x5=L1, x6=h0, x7=h1).
 * Precondition: h2 <= 1 (H1 = h0 + h1*2^64 + h2*2^128 < 2^129).
 * Constant-time Folds 2-3 + branchless final canonical subtraction mod n. 0-byte frame. */
FN_BEGIN mako_secp_fn_fold2_regs
    ADR_PAGE(x14, .Lfnm_nc)
    ADD_PAGEOFF(x14, .Lfnm_nc)
    ldp     x16, x17, [x14, #0]             /* x16 = nc0, x17 = nc1 */
    /* Fold 2a: S2 = L1 + (h0 + h1*2^64) * (nc0 + nc1*2^64), carry into x11 */
    mul     x8,  x6,  x16                   /* h0 * nc0 lo */
    umulh   x9,  x6,  x16                   /* h0 * nc0 hi */
    mul     x10, x7,  x17                   /* h1 * nc1 lo */
    umulh   x12, x7,  x17                   /* h1 * nc1 hi */
    adds    x2,  x2,  x8
    adcs    x3,  x3,  x9
    adcs    x4,  x4,  x10
    adcs    x5,  x5,  x12
    adc     x11, xzr, xzr
    mul     x8,  x6,  x17                   /* h0 * nc1 lo */
    umulh   x9,  x6,  x17                   /* h0 * nc1 hi */
    adds    x3,  x3,  x8
    adcs    x4,  x4,  x9
    adcs    x5,  x5,  xzr
    adc     x11, x11, xzr
    mul     x8,  x7,  x16                   /* h1 * nc0 lo */
    umulh   x9,  x7,  x16                   /* h1 * nc0 hi */
    adds    x3,  x3,  x8
    adcs    x4,  x4,  x9
    adcs    x5,  x5,  xzr
    adc     x11, x11, xzr
    /* Fold 2b: += (h0 + h1*2^64)*2^128 + h2*NC*2^128 (h2 in {0,1} -> c2 = x11 <= 3) */
    adds    x4,  x4,  x6
    adcs    x5,  x5,  x7
    adc     x11, x11, x1
    neg     x8,  x1
    and     x9,  x16, x8
    and     x10, x17, x8
    adds    x4,  x4,  x9
    adcs    x5,  x5,  x10
    adc     x11, x11, xzr
    /* Fold 3: S3 = L2 + c2 * NC (< 2*n, c3 = x12 in {0,1}) */
    mul     x6,  x11, x16
    umulh   x7,  x11, x16
    mul     x8,  x11, x17
    umulh   x9,  x11, x17
    adds    x2,  x2,  x6
    adcs    x3,  x3,  x7
    adcs    x4,  x4,  x11
    adcs    x5,  x5,  xzr
    adc     x12, xzr, xzr
    adds    x3,  x3,  x8
    adcs    x4,  x4,  x9
    adcs    x5,  x5,  xzr
    adc     x12, x12, xzr
    /* Final branchless reduce_once: if S3 >= n then S3 + NC mod 2^256 else S3 */
    mov     x14, #1
    adds    x6,  x2,  x16
    adcs    x7,  x3,  x17
    adcs    x8,  x4,  x14
    adcs    x9,  x5,  xzr
    adc     x13, xzr, xzr
    orr     x12, x12, x13
    cmp     x12, #0
    csel    x2,  x6,  x2,  ne
    csel    x3,  x7,  x3,  ne
    csel    x4,  x8,  x4,  ne
    csel    x5,  x9,  x5,  ne
    stp     x2,  x3,  [x0, #U256_W0]
    stp     x4,  x5,  [x0, #U256_W2]
    ret
FN_END mako_secp_fn_fold2_regs
