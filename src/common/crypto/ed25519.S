/* Pure AArch64 Ed25519 (RFC 8032) digital signatures over Curve25519.
 *
 * Twisted Edwards curve -x^2 + y^2 = 1 + d*x^2*y^2 over F_p (p = 2^255 - 19),
 * d = -121665/121666 mod p, subgroup order L = 2^252 + 27742317777372353535851937790883648493.
 * Extended homogeneous coordinates EdExt (128 bytes): (X, Y, Z, T) with x=X/Z, y=Y/Z, x*y=T/Z.
 * Reuses verified F_{2^255-19} arithmetic (x25519.S) and hardware-accelerated SHA-512 (sha512.S).
 *
 * Register ABI (AAPCS64):
 *   u64  mako_ed25519_sc_is_canonical(const U256 *s)
 *   void mako_ed25519_sc_reduce512(U256 *dst, const u8 in64[64])
 *   void mako_ed25519_sc_muladd(U256 *dst, const U256 *a, const U256 *b, const U256 *c)
 *   void mako_ed25519_point_identity(EdExt *dst)
 *   void mako_ed25519_point_cmov(EdExt *dst, const EdExt *src, u64 cond)
 *   void mako_ed25519_point_double(EdExt *dst, const EdExt *P)
 *   void mako_ed25519_point_add(EdExt *dst, const EdExt *P, const EdExt *Q)
 *   void mako_ed25519_scalar_mul(EdExt *dst, const U256 *s, const EdExt *P)
 *   void mako_ed25519_scalar_mul_base(EdExt *dst, const U256 *s)
 *   u64  mako_ed25519_point_eq(const EdExt *P, const EdExt *Q)
 *   void mako_ed25519_point_encode(u8 out[32], const EdExt *P)
 *   u64  mako_ed25519_point_decode_check(U256 *t, const U256 *x, const U256 *v, const U256 *u)
 *   u64  mako_ed25519_point_decode(EdExt *dst, const u8 in[32])
 *   void mako_ed25519_pubkey(u8 pk[32], const u8 seed[32])
 *   void mako_ed25519_sign(u8 sig[64], const u8 seed[32], const u8 *msg, u64 mlen)
 *   s64  mako_ed25519_verify(const u8 pk[32], const u8 sig[64], const u8 *msg, u64 mlen)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
.p2align 4

/* Group order L = 2^252 + 27742317777372353535851937790883648493 */
.Led_order_l:
    .quad 0x5812631a5cf5d3ed, 0x14def9dea2f79cd6
    .quad 0x0000000000000000, 0x1000000000000000

/* Field constant 1 */
.Led_one:
    .quad 1, 0, 0, 0

/* Curve constant d = -121665/121666 mod p */
.Led_d:
    .quad 0x75eb4dca135978a3, 0x00700a4d4141d8ab
    .quad 0x8cc740797779e898, 0x52036cee2b6ffe73

/* Curve constant 2*d mod p */
.Led_d2:
    .quad 0xebd69b9426b2f159, 0x00e0149a8283b156
    .quad 0x198e80f2eef3d130, 0x2406d9dc56dffce7

/* sqrt(-1) = 2^((p-1)/4) mod p */
.Led_sqrtm1:
    .quad 0xc4ee1b274a0ea0b0, 0x2f431806ad2fe478
    .quad 0x2b4d00993dfbd7a7, 0x2b8324804fc1df0b

/* Base point B = (Bx, By, 1, Bx*By) in EdExt (128 bytes) */
.Led_base:
    .quad 0xc9562d608f25d51a, 0x692cc7609525a7b2
    .quad 0xc0a4e231fdd6dc5c, 0x216936d3cd6e53fe
    .quad 0x6666666666666658, 0x6666666666666666
    .quad 0x6666666666666666, 0x6666666666666666
    .quad 0x0000000000000001, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000
    .quad 0x6dde8ab3a5b7dda3, 0x20f09f80775152f5
    .quad 0x66ea4e8e64abe37d, 0x67875f0fd78b7665

.text

/* u64 mako_ed25519_sc_is_canonical(const U256 *s)
 * Returns 1 iff s < L (little-endian 256-bit unsigned), else 0.
 */
FN_BEGIN mako_ed25519_sc_is_canonical
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    ADR_PAGE(x1, .Led_order_l)
    ADD_PAGEOFF(x1, .Led_order_l)
    ldp     x6, x7, [x1, #0]
    ldp     x8, x9, [x1, #16]
    subs    xzr, x2, x6
    sbcs    xzr, x3, x7
    sbcs    xzr, x4, x8
    sbcs    xzr, x5, x9
    cset    x0, lo
    ret
FN_END mako_ed25519_sc_is_canonical

/* void mako_ed25519_sc_reduce512(U256 *dst, const u8 in64[64])
 * Constant-time exact 512-bit little-endian modular reduction: dst = in64 mod L.
 * Alias-safe (dst is written only after all 512 input bits are consumed).
 */
FN_BEGIN mako_ed25519_sc_reduce512
    ADR_PAGE(x15, .Led_order_l)
    ADD_PAGEOFF(x15, .Led_order_l)
    ldp     x6, x7, [x15, #0]
    ldp     x8, x9, [x15, #16]
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    mov     x10, #512
.Led_sc_red_loop:
    sub     x10, x10, #1
    lsr     x11, x10, #3
    ldrb    w12, [x1, x11]
    and     x11, x10, #7
    lsr     x12, x12, x11
    and     x12, x12, #1
    adds    x2, x2, x2
    adcs    x3, x3, x3
    adcs    x4, x4, x4
    adc     x5, x5, x5
    orr     x2, x2, x12
    subs    x11, x2, x6
    sbcs    x12, x3, x7
    sbcs    x13, x4, x8
    sbcs    x14, x5, x9
    csel    x2, x11, x2, hs
    csel    x3, x12, x3, hs
    csel    x4, x13, x4, hs
    csel    x5, x14, x5, hs
    cbnz    x10, .Led_sc_red_loop
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_ed25519_sc_reduce512

/* void mako_ed25519_sc_muladd(U256 *dst, const U256 *a, const U256 *b, const U256 *c)
 * Computes dst = (a * b + c) mod L for scalars a, b, c < L (a*b + c < 2^512).
 */
FN_BEGIN mako_ed25519_sc_muladd
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    add     x0, sp, #32
    bl      SYM(mako_u256_mul_wide)
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    ldp     x6, x7, [x20, #0]
    ldp     x8, x9, [x20, #16]
    adds    x2, x2, x6
    adcs    x3, x3, x7
    adcs    x4, x4, x8
    adcs    x5, x5, x9
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    adcs    x2, x2, xzr
    adcs    x3, x3, xzr
    adcs    x4, x4, xzr
    adc     x5, x5, xzr
    stp     x2, x3, [sp, #64]
    stp     x4, x5, [sp, #80]
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_ed25519_sc_reduce512)
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_ed25519_sc_muladd

/* void mako_ed25519_point_identity(EdExt *dst)
 * Sets dst = neutral element O = (0 : 1 : 1 : 0).
 */
FN_BEGIN mako_ed25519_point_identity
    mov     x1, #1
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     x1,  xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    stp     x1,  xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    ret
FN_END mako_ed25519_point_identity

/* void mako_ed25519_point_cmov(EdExt *dst, const EdExt *src, u64 cond)
 * Constant-time conditional copy: dst = (cond != 0) ? src : dst.
 */
FN_BEGIN mako_ed25519_point_cmov
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_fe25519_cmov)
    add     x0, x19, #32
    add     x1, x20, #32
    mov     x2, x21
    bl      SYM(mako_fe25519_cmov)
    add     x0, x19, #64
    add     x1, x20, #64
    mov     x2, x21
    bl      SYM(mako_fe25519_cmov)
    add     x0, x19, #96
    add     x1, x20, #96
    mov     x2, x21
    bl      SYM(mako_fe25519_cmov)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ed25519_point_cmov

/* void mako_ed25519_point_double(EdExt *dst, const EdExt *P)
 * Complete RFC 8032 sec. 5.1.4 doubling (dbl-2008-hwcd) in extended coordinates.
 * Stack temps: A(+32), B(+64), C(+96), H(+128), E(+160), G(+192), F(+224), T(+256).
 */
FN_BEGIN mako_ed25519_point_double
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #32                 /* A = X1^2 */
    mov     x1, x20
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #64                 /* B = Y1^2 */
    add     x1, x20, #32
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #96                 /* C = 2 * Z1^2 */
    add     x1, x20, #64
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #96
    add     x1, sp, #96
    add     x2, sp, #96
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #128                /* H = A + B */
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #256                /* T = (X1 + Y1)^2 */
    mov     x1, x20
    add     x2, x20, #32
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #256
    add     x1, sp, #256
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #160                /* E = H - T */
    add     x1, sp, #128
    add     x2, sp, #256
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #192                /* G = A - B */
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #224                /* F = C + G */
    add     x1, sp, #96
    add     x2, sp, #192
    bl      SYM(mako_fe25519_add)
    mov     x0, x19                     /* dst.X = E * F */
    add     x1, sp, #160
    add     x2, sp, #224
    bl      SYM(mako_fe25519_mul)
    add     x0, x19, #32                /* dst.Y = G * H */
    add     x1, sp, #192
    add     x2, sp, #128
    bl      SYM(mako_fe25519_mul)
    add     x0, x19, #64                /* dst.Z = F * G */
    add     x1, sp, #224
    add     x2, sp, #192
    bl      SYM(mako_fe25519_mul)
    add     x0, x19, #96                /* dst.T = E * H */
    add     x1, sp, #160
    add     x2, sp, #128
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #32
    mov     x1, #256
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_ed25519_point_double

/* void mako_ed25519_point_add(EdExt *dst, const EdExt *P, const EdExt *Q)
 * Complete RFC 8032 sec. 5.1.4 unified addition (add-2008-hwcd-3). Alias-safe.
 * Stack temps: t0(+48), t1(+80), A(+112), B(+144), C(+176), D(+208), E(+240), F(+272).
 */
FN_BEGIN mako_ed25519_point_add
    stp     x29, x30, [sp, #-304]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x0, sp, #48                 /* t0 = Y1 - X1 */
    add     x1, x20, #32
    mov     x2, x20
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #80                 /* t1 = Y2 - X2 */
    add     x1, x21, #32
    mov     x2, x21
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #112                /* A = t0 * t1 */
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #48                 /* t0 = Y1 + X1 */
    add     x1, x20, #32
    mov     x2, x20
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #80                 /* t1 = Y2 + X2 */
    add     x1, x21, #32
    mov     x2, x21
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #144                /* B = t0 * t1 */
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #48                 /* C = T1 * T2 * 2d */
    add     x1, x20, #96
    add     x2, x21, #96
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #176
    add     x1, sp, #48
    ADR_PAGE(x2, .Led_d2)
    ADD_PAGEOFF(x2, .Led_d2)
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #48                 /* D = 2 * Z1 * Z2 */
    add     x1, x20, #64
    add     x2, x21, #64
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #208
    add     x1, sp, #48
    add     x2, sp, #48
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #240                /* E = B - A */
    add     x1, sp, #144
    add     x2, sp, #112
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #272                /* F = D - C */
    add     x1, sp, #208
    add     x2, sp, #176
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #48                 /* t0 = G = D + C */
    add     x1, sp, #208
    add     x2, sp, #176
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #80                 /* t1 = H = B + A */
    add     x1, sp, #144
    add     x2, sp, #112
    bl      SYM(mako_fe25519_add)
    mov     x0, x19                     /* dst.X = E * F */
    add     x1, sp, #240
    add     x2, sp, #272
    bl      SYM(mako_fe25519_mul)
    add     x0, x19, #32                /* dst.Y = G * H */
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_fe25519_mul)
    add     x0, x19, #64                /* dst.Z = F * G */
    add     x1, sp, #272
    add     x2, sp, #48
    bl      SYM(mako_fe25519_mul)
    add     x0, x19, #96                /* dst.T = E * H */
    add     x1, sp, #240
    add     x2, sp, #80
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #48
    mov     x1, #256
    bl      SYM(mako_sha256_zero_bytes)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #304
    ret
FN_END mako_ed25519_point_add

/* void mako_ed25519_scalar_mul(EdExt *dst, const U256 *s, const EdExt *P)
 * Constant-time 256-bit double-and-always-add scalar multiplication: dst = [s]P.
 * Stack: R[128] at +48, tmp[128] at +176. Alias-safe.
 */
FN_BEGIN mako_ed25519_scalar_mul
    stp     x29, x30, [sp, #-304]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x0, sp, #48
    bl      SYM(mako_ed25519_point_identity)
    mov     x22, #256
.Led_smul_loop:
    sub     x22, x22, #1
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_ed25519_point_double)
    add     x0, sp, #176
    add     x1, sp, #48
    mov     x2, x21
    bl      SYM(mako_ed25519_point_add)
    lsr     x3, x22, #3
    ldrb    w2, [x20, x3]
    and     x3, x22, #7
    lsr     x2, x2, x3
    and     x2, x2, #1
    add     x0, sp, #48
    add     x1, sp, #176
    bl      SYM(mako_ed25519_point_cmov)
    cbnz    x22, .Led_smul_loop
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_ed25519_point_cmov)
    add     x0, sp, #48
    mov     x1, #256
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #304
    ret
FN_END mako_ed25519_scalar_mul

/* void mako_ed25519_scalar_mul_base(EdExt *dst, const U256 *s)
 * Constant-time base-point scalar multiplication: dst = [s]B.
 */
FN_BEGIN mako_ed25519_scalar_mul_base
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x2, .Led_base)
    ADD_PAGEOFF(x2, .Led_base)
    bl      SYM(mako_ed25519_scalar_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ed25519_scalar_mul_base

/* void mako_ed25519_point_neg(EdExt *dst, const EdExt *P)
 * Twisted Edwards negation: -(X:Y:Z:T) = (-X:Y:Z:-T). Alias-safe.
 */
FN_BEGIN mako_ed25519_point_neg
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_fe25519_neg)
    ldp     x2, x3, [x20, #32]
    ldp     x4, x5, [x20, #48]
    stp     x2, x3, [x19, #32]
    stp     x4, x5, [x19, #48]
    ldp     x2, x3, [x20, #64]
    ldp     x4, x5, [x20, #80]
    stp     x2, x3, [x19, #64]
    stp     x4, x5, [x19, #80]
    add     x0, x19, #96
    add     x1, x20, #96
    bl      SYM(mako_fe25519_neg)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ed25519_point_neg

/* void mako_ed25519_shamir_precomp(EdExt tbl[16], const EdExt *P1, const EdExt *P2)
 * Precomputes tbl[4*b + a] = [a]P1 + [b]P2 for all a, b in {0..3}.
 */
FN_BEGIN mako_ed25519_shamir_precomp
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_ed25519_point_identity)
    add     x0, x19, #128               /* T[1] = P1 */
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_ed25519_point_cmov)
    add     x0, x19, #256               /* T[2] = 2*P1 */
    add     x1, x19, #128
    bl      SYM(mako_ed25519_point_double)
    add     x0, x19, #384               /* T[3] = 3*P1 */
    add     x1, x19, #256
    add     x2, x19, #128
    bl      SYM(mako_ed25519_point_add)
    add     x0, x19, #512               /* T[4] = P2 */
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_ed25519_point_cmov)
    add     x0, x19, #1024              /* T[8] = 2*P2 */
    add     x1, x19, #512
    bl      SYM(mako_ed25519_point_double)
    add     x0, x19, #1536              /* T[12] = 3*P2 */
    add     x1, x19, #1024
    add     x2, x19, #512
    bl      SYM(mako_ed25519_point_add)
    mov     x22, #5
.Led_shp_loop:
    tst     x22, #3
    b.eq    .Led_shp_next
    add     x0, x19, x22, lsl #7
    and     x3, x22, #12
    add     x1, x19, x3, lsl #7
    and     x4, x22, #3
    add     x2, x19, x4, lsl #7
    bl      SYM(mako_ed25519_point_add)
.Led_shp_next:
    add     x22, x22, #1
    cmp     x22, #16
    b.lo    .Led_shp_loop
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ed25519_shamir_precomp

/* void mako_ed25519_shamir_mul(EdExt *dst, const U256 *u1, const EdExt *P1,
 *                              const U256 *u2, const EdExt *P2)
 * 2-bit windowed Shamir double-scalar multiplication: dst = [u1]P1 + [u2]P2 (public verify).
 * Stack (2272B): u1_cp(+32, 32B), u2_cp(+64, 32B), acc(+96, 128B), tbl[16](+224, 2048B).
 */
FN_BEGIN mako_ed25519_shamir_mul
    sub     sp, sp, #2272
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    ldp     x5, x6, [x1, #0]
    ldp     x7, x8, [x1, #16]
    stp     x5, x6, [sp, #32]
    stp     x7, x8, [sp, #48]
    ldp     x5, x6, [x3, #0]
    ldp     x7, x8, [x3, #16]
    stp     x5, x6, [sp, #64]
    stp     x7, x8, [sp, #80]
    add     x0, sp, #224
    mov     x1, x2
    mov     x2, x4
    bl      SYM(mako_ed25519_shamir_precomp)
    add     x0, sp, #96
    bl      SYM(mako_ed25519_point_identity)
    mov     x20, #128
.Led_sh_loop:
    cbz     x20, .Led_sh_done
    sub     x20, x20, #1
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_ed25519_point_double)
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_ed25519_point_double)
    lsl     x3, x20, #1
    lsr     x4, x3, #6
    and     x5, x3, #63
    add     x6, sp, #32
    ldr     x7, [x6, x4, lsl #3]
    lsr     x7, x7, x5
    and     x7, x7, #3
    add     x6, sp, #64
    ldr     x8, [x6, x4, lsl #3]
    lsr     x8, x8, x5
    and     x8, x8, #3
    orr     x7, x7, x8, lsl #2
    cbz     x7, .Led_sh_loop
    add     x2, sp, #224
    add     x2, x2, x7, lsl #7
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_ed25519_point_add)
    b       .Led_sh_loop
.Led_sh_done:
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #1
    bl      SYM(mako_ed25519_point_cmov)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2272
    ret
FN_END mako_ed25519_shamir_mul

/* u64 mako_ed25519_point_eq(const EdExt *P, const EdExt *Q)
 * Projective equality: returns 1 iff P.X*Q.Z == Q.X*P.Z and P.Y*Q.Z == Q.Y*P.Z (mod p).
 */
FN_BEGIN mako_ed25519_point_eq
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #48                 /* t0 = P.X * Q.Z */
    mov     x1, x19
    add     x2, x20, #64
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #80                 /* t1 = Q.X * P.Z */
    mov     x1, x20
    add     x2, x19, #64
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #48
    bl      SYM(mako_fe25519_is_zero)
    mov     x21, x0
    add     x0, sp, #48                 /* t0 = P.Y * Q.Z */
    add     x1, x19, #32
    add     x2, x20, #64
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #80                 /* t1 = Q.Y * P.Z */
    add     x1, x20, #32
    add     x2, x19, #64
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #48
    bl      SYM(mako_fe25519_is_zero)
    and     x0, x0, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_ed25519_point_eq

/* void mako_ed25519_point_encode(u8 out[32], const EdExt *P)
 * RFC 8032 sec. 5.1.2 compressed 32-byte encoding: y (LE) | ((x & 1) << 255).
 */
FN_BEGIN mako_ed25519_point_encode
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #32                 /* recip = Z^-1 */
    add     x1, x20, #64
    bl      SYM(mako_fe25519_inv)
    add     x0, sp, #64                 /* x = X * recip */
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #96                 /* y = Y * recip */
    add     x1, x20, #32
    add     x2, sp, #32
    bl      SYM(mako_fe25519_mul)
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_fe25519_to_bytes)
    ldrb    w2, [sp, #64]
    and     w2, w2, #1
    ldrb    w3, [x19, #31]
    orr     w3, w3, w2, lsl #7
    strb    w3, [x19, #31]
    add     x0, sp, #32
    mov     x1, #96
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_ed25519_point_encode

/* u64 mako_ed25519_point_decode_check(U256 *t, const U256 *x, const U256 *v, const U256 *u)
 * Computes t = v * x^2 - u in F_p and returns 1 iff t == 0, else 0.
 */
FN_BEGIN mako_ed25519_point_decode_check
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    bl      SYM(mako_fe25519_sqr)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_fe25519_mul)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x21
    bl      SYM(mako_fe25519_sub)
    mov     x0, x19
    bl      SYM(mako_fe25519_is_zero)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ed25519_point_decode_check

/* u64 mako_ed25519_point_decode_x(U256 *x, const U256 *u, const U256 *v)
 * Recovers square root x of u/v in F_p per RFC 8032 sec. 5.1.3; returns 1 if valid, else 0.
 * Stack (112B): v3(+48), t(+80).
 */
FN_BEGIN mako_ed25519_point_decode_x
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* x */
    mov     x20, x1                     /* u */
    mov     x21, x2                     /* v */
    add     x0, sp, #48                 /* v3 = v^3 */
    mov     x1, x21
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x21
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #80                 /* t = (u * v^7)^((p-5)/8) */
    add     x1, sp, #48
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #80
    add     x1, sp, #80
    mov     x2, x21
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #80
    add     x1, sp, #80
    mov     x2, x20
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #80
    add     x1, sp, #80
    bl      SYM(mako_fe25519_pow_22523)
    mov     x0, x19                     /* x = u * v^3 * t */
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_fe25519_mul)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #80
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #80                 /* check v * x^2 == u */
    mov     x1, x19
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_ed25519_point_decode_check)
    cbnz    x0, .Led_decx_ok
    mov     x0, x19                     /* x = x * sqrt(-1) */
    mov     x1, x19
    ADR_PAGE(x2, .Led_sqrtm1)
    ADD_PAGEOFF(x2, .Led_sqrtm1)
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #80
    mov     x1, x19
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_ed25519_point_decode_check)
    b       .Led_decx_ret
.Led_decx_ok:
    mov     x0, #1
.Led_decx_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_ed25519_point_decode_x

/* u64 mako_ed25519_point_decode(EdExt *dst, const u8 in[32])
 * Strict RFC 8032 sec. 5.1.3 decoding: rejects y >= p, off-curve y, and (x==0 && sign==1).
 * Returns 1 on success (dst initialized), 0 on invalid encoding.
 * Stack: y(+48), u(+80), v(+112), v3(+144), x(+176), t(+208).
 */
FN_BEGIN mako_ed25519_point_decode
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    lsr     x21, x5, #63                /* sign = bit 255 */
    and     x5, x5, #0x7fffffffffffffff
    stp     x2, x3, [sp, #48]
    stp     x4, x5, [sp, #64]
    add     x0, sp, #48
    bl      SYM(mako_fe25519_is_canonical)
    cbz     x0, .Led_dec_fail
    add     x0, sp, #208                /* t = y^2 */
    add     x1, sp, #48
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #80                 /* u = y^2 - 1 */
    add     x1, sp, #208
    ADR_PAGE(x2, .Led_one)
    ADD_PAGEOFF(x2, .Led_one)
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #112                /* v = d * y^2 + 1 */
    add     x1, sp, #208
    ADR_PAGE(x2, .Led_d)
    ADD_PAGEOFF(x2, .Led_d)
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #112
    add     x1, sp, #112
    ADR_PAGE(x2, .Led_one)
    ADD_PAGEOFF(x2, .Led_one)
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #176                /* x = sqrt(u / v) */
    add     x1, sp, #80
    add     x2, sp, #112
    bl      SYM(mako_ed25519_point_decode_x)
    cbz     x0, .Led_dec_fail
    add     x0, sp, #176
    bl      SYM(mako_fe25519_is_zero)
    and     x2, x0, x21
    cbnz    x2, .Led_dec_fail           /* RFC 8032: reject x==0 && sign==1 */
    ldrb    w2, [sp, #176]
    and     x2, x2, #1
    cmp     x2, x21
    b.eq    .Led_dec_store
    add     x0, sp, #176
    add     x1, sp, #176
    bl      SYM(mako_fe25519_neg)
.Led_dec_store:
    ldp     x2, x3, [sp, #176]          /* dst.X = x */
    ldp     x4, x5, [sp, #192]
    stp     x2, x3, [x19, #0]
    stp     x4, x5, [x19, #16]
    ldp     x2, x3, [sp, #48]           /* dst.Y = y */
    ldp     x4, x5, [sp, #64]
    stp     x2, x3, [x19, #32]
    stp     x4, x5, [x19, #48]
    mov     x2, #1                      /* dst.Z = 1 */
    stp     x2,  xzr, [x19, #64]
    stp     xzr, xzr, [x19, #80]
    add     x0, x19, #96                /* dst.T = x * y */
    add     x1, sp, #176
    add     x2, sp, #48
    bl      SYM(mako_fe25519_mul)
    mov     x0, #1
    b       .Led_dec_ret
.Led_dec_fail:
    mov     x0, #0
.Led_dec_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_ed25519_point_decode

/* void mako_ed25519_pubkey(u8 pk[32], const u8 seed[32])
 * RFC 8032 sec. 5.1.5 public key derivation with stack secret zeroization.
 */
FN_BEGIN mako_ed25519_pubkey
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    add     x0, sp, #32                 /* h[64] = SHA-512(seed) */
    mov     x2, #32
    bl      SYM(mako_sha512)
    ldrb    w2, [sp, #32]
    and     w2, w2, #248
    strb    w2, [sp, #32]
    ldrb    w2, [sp, #63]
    and     w2, w2, #127
    orr     w2, w2, #64
    strb    w2, [sp, #63]
    add     x0, sp, #96                 /* A[128] = [a]B */
    add     x1, sp, #32
    bl      SYM(mako_ed25519_scalar_mul_base)
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_ed25519_point_encode)
    add     x0, sp, #32
    mov     x1, #192
    bl      SYM(mako_sha256_zero_bytes)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_ed25519_pubkey

/* void mako_ed25519_sign(u8 sig[64], const u8 seed[32], const u8 *msg, u64 mlen)
 * RFC 8032 sec. 5.1.6 deterministic signing with stack secret zeroization.
 * Stack (448B): h(+48, 64B), pk(+112, 32B), r(+144, 32B), kh(+176, 64B), sc(+240, 208B).
 */
FN_BEGIN mako_ed25519_sign
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* sig */
    mov     x20, x1                     /* seed */
    mov     x21, x2                     /* msg */
    mov     x22, x3                     /* mlen */
    add     x0, sp, #48                 /* h = SHA-512(seed) */
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_sha512)
    ldrb    w2, [sp, #48]
    and     w2, w2, #248
    strb    w2, [sp, #48]
    ldrb    w2, [sp, #79]
    and     w2, w2, #127
    orr     w2, w2, #64
    strb    w2, [sp, #79]
    add     x0, sp, #240                /* pk = encode([a]B) */
    add     x1, sp, #48
    bl      SYM(mako_ed25519_scalar_mul_base)
    add     x0, sp, #112
    add     x1, sp, #240
    bl      SYM(mako_ed25519_point_encode)
    add     x0, sp, #240                /* r_hash = SHA-512(h[32..63] || msg) */
    bl      SYM(mako_sha512_init)
    add     x0, sp, #240
    add     x1, sp, #80
    mov     x2, #32
    bl      SYM(mako_sha512_update)
    add     x0, sp, #240
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha512_update)
    add     x0, sp, #240
    add     x1, sp, #176
    bl      SYM(mako_sha512_final)
    add     x0, sp, #144                /* r = sc_reduce512(r_hash) */
    add     x1, sp, #176
    bl      SYM(mako_ed25519_sc_reduce512)
    add     x0, sp, #240                /* sig[0..31] = encode([r]B) */
    add     x1, sp, #144
    bl      SYM(mako_ed25519_scalar_mul_base)
    mov     x0, x19
    add     x1, sp, #240
    bl      SYM(mako_ed25519_point_encode)
    add     x0, sp, #240                /* k_hash = SHA-512(sig[0..31] || pk || msg) */
    bl      SYM(mako_sha512_init)
    add     x0, sp, #240
    mov     x1, x19
    mov     x2, #32
    bl      SYM(mako_sha512_update)
    add     x0, sp, #240
    add     x1, sp, #112
    mov     x2, #32
    bl      SYM(mako_sha512_update)
    add     x0, sp, #240
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha512_update)
    add     x0, sp, #240
    add     x1, sp, #176
    bl      SYM(mako_sha512_final)
    add     x0, sp, #176                /* k = sc_reduce512(k_hash) */
    add     x1, sp, #176
    bl      SYM(mako_ed25519_sc_reduce512)
    add     x0, x19, #32                /* sig[32..63] = (k * a + r) mod L */
    add     x1, sp, #176
    add     x2, sp, #48
    add     x3, sp, #144
    bl      SYM(mako_ed25519_sc_muladd)
    add     x0, sp, #48
    mov     x1, #400
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_ed25519_sign

/* s64 mako_ed25519_verify(const u8 pk[32], const u8 sig[64], const u8 *msg, u64 mlen)
 * Strict RFC 8032 sec. 5.1.7 verification: checks canonical pk, R, S < L, and [S]B == R + [k]A.
 * Returns MAKO_OK (0) if valid, MAKO_ERR_CRYPTO (-15) otherwise.
 * Stack (576B): A(+48, 128B), R(+176, 128B), ctx(+304, 208B), kh(+512, 64B).
 */
FN_BEGIN mako_ed25519_verify
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* pk */
    mov     x20, x1                     /* sig */
    mov     x21, x2                     /* msg */
    mov     x22, x3                     /* mlen */
    add     x0, x20, #32                /* check S < L */
    bl      SYM(mako_ed25519_sc_is_canonical)
    cbz     x0, .Led_ver_fail
    add     x0, sp, #48                 /* A = decode(pk) */
    mov     x1, x19
    bl      SYM(mako_ed25519_point_decode)
    cbz     x0, .Led_ver_fail
    add     x0, sp, #176                /* R = decode(sig[0..31]) */
    mov     x1, x20
    bl      SYM(mako_ed25519_point_decode)
    cbz     x0, .Led_ver_fail
    add     x0, sp, #304                /* kh = SHA-512(sig[0..31] || pk || msg) */
    bl      SYM(mako_sha512_init)
    add     x0, sp, #304
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_sha512_update)
    add     x0, sp, #304
    mov     x1, x19
    mov     x2, #32
    bl      SYM(mako_sha512_update)
    add     x0, sp, #304
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha512_update)
    add     x0, sp, #304
    add     x1, sp, #512
    bl      SYM(mako_sha512_final)
    add     x0, sp, #512                /* k = sc_reduce512(kh) */
    add     x1, sp, #512
    bl      SYM(mako_ed25519_sc_reduce512)
    add     x0, sp, #48                 /* A = -A */
    add     x1, sp, #48
    bl      SYM(mako_ed25519_point_neg)
    add     x0, sp, #304                /* Q = [S]B + [k](-A) */
    add     x1, x20, #32
    ADR_PAGE(x2, .Led_base)
    ADD_PAGEOFF(x2, .Led_base)
    add     x3, sp, #512
    add     x4, sp, #48
    bl      SYM(mako_ed25519_shamir_mul)
    add     x0, sp, #304                /* check Q == R */
    add     x1, sp, #176
    bl      SYM(mako_ed25519_point_eq)
    cbz     x0, .Led_ver_fail
    mov     x0, #MAKO_OK
    b       .Led_ver_ret
.Led_ver_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Led_ver_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_ed25519_verify
