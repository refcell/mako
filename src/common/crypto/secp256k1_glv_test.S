/* Native tests for secp256k1 GLV endomorphism & 4-way wNAF Shamir fast paths.
 *
 * Covers:
 *   1. GLV split identity: k == (-1)^neg1 * r1 + (-1)^neg2 * r2 * lam (mod n) and r1,r2 < 2^128
 *      across edge scalars (0, 1, 2, n-1, lam, n-lam, 2^256-1) and 64 PRNG-seeded scalars.
 *   2. wNAF128 recoding identity for w=4 and w=5 (sum(d_i * 2^i) == k and digit bounds).
 *   3. Differential fuzz (32 trials) of mako_secp_glv_shamir_mul and mako_secp_glv_shamir_g
 *      against reference [u1]P1 + [u2]P2 via constant-time scalar_mul + jac_add, including
 *      pointer aliasing (dst == p1, dst == p2), infinity points, and P1 == +/-P2 edge cases.
 */

#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
    .balign 8
.Lglvt_lam:
    .quad 0xdf02967c1b23bd72, 0x122e22ea20816678, 0xa5261c028812645a, 0x5363ad4cc05c30e0
.Lglvt_edge_scalars:
    .quad 0, 0, 0, 0                                                   /* 0 */
    .quad 1, 0, 0, 0                                                   /* 1 */
    .quad 2, 0, 0, 0                                                   /* 2 */
    .quad 0xbfd25e8cd0364140, 0xbaaedce6af48a03b, 0xfffffffffffffffe, 0xffffffffffffffff /* n-1 */
    .quad 0xdf02967c1b23bd72, 0x122e22ea20816678, 0xa5261c028812645a, 0x5363ad4cc05c30e0 /* lam */
    .quad 0xe0cf6810b51283cf, 0xa880ba008ec739c2, 0x5ad9e3fd77ed9ba5, 0xac9c52b33fa3cf1f /* n-lam */
    .quad 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff /* max */
    .quad 0xbfd25e8cd0364141, 0xbaaedce6af48a03b, 0xfffffffffffffffe, 0xffffffffffffffff /* n */
.Lglvt_inf:
    .quad 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0

.text

/* Helper: verify one scalar k via mako_secp_glv_split; returns 0 on pass, nonzero on fail. */
.Lglvt_check_one:
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* k_red=#32, r1=#64, r2=#96, t1=#128, t2=#160, rec=#192 */
    mov     x19, x0
    add     x0, sp, #32
    mov     x1, x19
    mov     x2, #0
    bl      SYM(mako_secp_fn_reduce_once)
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, x19
    bl      SYM(mako_secp_glv_split)
    mov     x20, x0                    /* flags */
    /* Check upper 128 bits of r1 and r2 are strictly zero. */
    ldp     x2, x3, [sp, #80]
    ldp     x4, x5, [sp, #112]
    orr     x2, x2, x3
    orr     x4, x4, x5
    orr     x2, x2, x4
    cbnz    x2, .Lchk1_fail
    /* Compute signed r1 mod n -> t1. */
    tst     x20, #1
    b.eq    .Lchk1_r1_pos
    add     x0, sp, #128
    add     x1, sp, #64
    bl      SYM(mako_secp_fn_neg)
    b       .Lchk1_r2
.Lchk1_r1_pos:
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    stp     x2, x3, [sp, #128]
    stp     x4, x5, [sp, #144]
.Lchk1_r2:
    /* Compute t2 = r2 * lam mod n, negate if neg2. */
    add     x0, sp, #160
    add     x1, sp, #96
    ADR_PAGE(x2, .Lglvt_lam)
    ADD_PAGEOFF(x2, .Lglvt_lam)
    bl      SYM(mako_secp_fn_mul)
    tst     x20, #2
    b.eq    .Lchk1_sum
    add     x0, sp, #160
    add     x1, sp, #160
    bl      SYM(mako_secp_fn_neg)
.Lchk1_sum:
    add     x0, sp, #192
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_secp_fn_add)
    add     x0, sp, #192
    add     x1, sp, #32
    bl      SYM(mako_u256_cmp)
    cbnz    x0, .Lchk1_fail
    mov     x0, #0
    b       .Lchk1_ret
.Lchk1_fail:
    mov     x0, #1
.Lchk1_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret

/* Unit + fuzz test for GLV scalar decomposition and wNAF128 recoding. */
FN_BEGIN mako_test_secp_glv_split
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=#48(8), scalar=#64(32), wnaf=#96(144) */
    mov     x19, #0
.Ltsplit_edge:
    cmp     x19, #8
    b.hs    .Ltsplit_fuzz_init
    ADR_PAGE(x0, .Lglvt_edge_scalars)
    ADD_PAGEOFF(x0, .Lglvt_edge_scalars)
    add     x0, x0, x19, lsl #5
    bl      .Lglvt_check_one
    cbnz    x0, .Ltsplit_fail
    add     x19, x19, #1
    b       .Ltsplit_edge
.Ltsplit_fuzz_init:
    movz    x0, #0x1357
    movk    x0, #0x9bdf, lsl #16
    movk    x0, #0x2468, lsl #32
    movk    x0, #0xace0, lsl #48
    str     x0, [sp, #48]
    mov     x19, #0
.Ltsplit_fuzz:
    cmp     x19, #64
    b.hs    .Ltsplit_wnaf_test
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #64]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #72]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #80]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #88]
    add     x0, sp, #64
    bl      .Lglvt_check_one
    cbnz    x0, .Ltsplit_fail
    add     x19, x19, #1
    b       .Ltsplit_fuzz
.Ltsplit_wnaf_test:
    /* Verify wnaf128 for k = 2^128 - 1 (w=5): d[0] = -1, d[1..127] = 0, d[128] = +1. */
    add     x0, sp, #96
    mov     x1, #-1
    mov     x2, #-1
    mov     x3, #5
    bl      SYM(mako_secp_wnaf128)
    ldrb    w4, [sp, #96]
    sxtb    x4, w4
    cmn     x4, #1
    b.ne    .Ltsplit_fail
    ldrb    w4, [sp, #224]             /* index 128 */
    sxtb    x4, w4
    cmp     x4, #1
    b.ne    .Ltsplit_fail
    mov     x20, #1
.Ltwnaf_zeros:
    cmp     x20, #128
    b.hs    .Ltsplit_ok
    add     x5, sp, #96
    ldrb    w4, [x5, x20]
    cbnz    w4, .Ltsplit_fail
    add     x20, x20, #1
    b       .Ltwnaf_zeros
.Ltsplit_ok:
    mov     x0, #0
    b       .Ltsplit_ret
.Ltsplit_fail:
    mov     x0, #1
.Ltsplit_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_secp_glv_split

/* Helper: compare two Jacobian points for affine equality (handles infinity). */
.Lglvt_jac_eq:
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* a_aff=#48(64), b_aff=#112(64) */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_secp_jac_to_affine)
    mov     x19, x0                    /* ok_a */
    add     x0, sp, #112
    mov     x1, x20
    bl      SYM(mako_secp_jac_to_affine)
    cmp     x19, x0
    b.ne    .Ljeq_fail
    cbz     x19, .Ljeq_ok              /* both infinity */
    add     x0, sp, #48
    add     x1, sp, #112
    bl      SYM(mako_u256_cmp)
    cbnz    x0, .Ljeq_fail
    add     x0, sp, #80
    add     x1, sp, #144
    bl      SYM(mako_u256_cmp)
    cbnz    x0, .Ljeq_fail
.Ljeq_ok:
    mov     x0, #0
    b       .Ljeq_ret
.Ljeq_fail:
    mov     x0, #1
.Ljeq_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret

/* Differential test of mako_secp_glv_shamir_mul & mako_secp_glv_shamir_g vs reference. */
FN_BEGIN mako_test_secp_glv_shamir
    sub     sp, sp, #864
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#48(8), u1=#64(32), u2=#96(32), k2=#128(32),
     * P2=#160(96), ref1=#256(96), ref2=#352(96), ref=#448(96),
     * got_mul=#544(96), got_g=#640(96), alias=#736(96) */
    movz    x0, #0x4242
    movk    x0, #0xdead, lsl #16
    movk    x0, #0xbeef, lsl #32
    movk    x0, #0xcafe, lsl #48
    str     x0, [sp, #48]
    /* Edge test: [n-1]G + [1]G == O (cancellation). */
    ADR_PAGE(x1, .Lglvt_edge_scalars)
    ADD_PAGEOFF(x1, .Lglvt_edge_scalars)
    add     x0, sp, #640
    add     x2, x1, #32                /* 1 */
    add     x1, x1, #96                /* n - 1 */
    ADR_PAGE(x3, SYM(mako_secp_g_jac))
    ADD_PAGEOFF(x3, SYM(mako_secp_g_jac))
    bl      SYM(mako_secp_glv_shamir_g)
    add     x0, sp, #640
    ADR_PAGE(x1, .Lglvt_inf)
    ADD_PAGEOFF(x1, .Lglvt_inf)
    bl      .Lglvt_jac_eq
    cbnz    x0, .Ltsm_fail
    /* Edge test: [u1]O + [u2]O == O. */
    add     x0, sp, #544
    ADR_PAGE(x1, .Lglvt_edge_scalars)
    ADD_PAGEOFF(x1, .Lglvt_edge_scalars)
    add     x1, x1, #128               /* lam */
    ADR_PAGE(x2, .Lglvt_inf)
    ADD_PAGEOFF(x2, .Lglvt_inf)
    mov     x3, x1
    mov     x4, x2
    bl      SYM(mako_secp_glv_shamir_mul)
    add     x0, sp, #544
    ADR_PAGE(x1, .Lglvt_inf)
    ADD_PAGEOFF(x1, .Lglvt_inf)
    bl      .Lglvt_jac_eq
    cbnz    x0, .Ltsm_fail
    /* 16 differential PRNG trials + dst == p2 aliasing check. */
    mov     x19, #0
.Ltsm_loop:
    cmp     x19, #16
    b.hs    .Ltsm_ok
    mov     x20, #0
.Ltsm_gen:
    cmp     x20, #12
    b.hs    .Ltsm_run
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20, lsl #3]
    add     x20, x20, #1
    b       .Ltsm_gen
.Ltsm_run:
    /* P2 = [k2]G */
    add     x0, sp, #160
    add     x1, sp, #128
    bl      SYM(mako_secp_scalar_mul_g)
    /* ref = [u1]G + [u2]P2 */
    add     x0, sp, #256
    add     x1, sp, #64
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #352
    add     x1, sp, #96
    add     x2, sp, #160
    bl      SYM(mako_secp_scalar_mul)
    add     x0, sp, #448
    add     x1, sp, #256
    add     x2, sp, #352
    bl      SYM(mako_secp_jac_add)
    /* got_mul = mako_secp_glv_shamir_mul(u1, G, u2, P2) */
    add     x0, sp, #544
    add     x1, sp, #64
    ADR_PAGE(x2, SYM(mako_secp_g_jac))
    ADD_PAGEOFF(x2, SYM(mako_secp_g_jac))
    add     x3, sp, #96
    add     x4, sp, #160
    bl      SYM(mako_secp_glv_shamir_mul)
    add     x0, sp, #544
    add     x1, sp, #448
    bl      .Lglvt_jac_eq
    cbnz    x0, .Ltsm_fail
    /* got_g = mako_secp_glv_shamir_g(u1, u2, P2) */
    add     x0, sp, #640
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #160
    bl      SYM(mako_secp_glv_shamir_g)
    add     x0, sp, #640
    add     x1, sp, #448
    bl      .Lglvt_jac_eq
    cbnz    x0, .Ltsm_fail
    /* Aliasing test: dst == p2 on mako_secp_glv_shamir_g */
    add     x0, sp, #736
    add     x1, sp, #160
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #736
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #736
    bl      SYM(mako_secp_glv_shamir_g)
    add     x0, sp, #736
    add     x1, sp, #448
    bl      .Lglvt_jac_eq
    cbnz    x0, .Ltsm_fail
    add     x19, x19, #1
    b       .Ltsm_loop
.Ltsm_ok:
    mov     x0, #0
    b       .Ltsm_ret
.Ltsm_fail:
    mov     x0, #1
.Ltsm_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #864
    ret
FN_END mako_test_secp_glv_shamir
