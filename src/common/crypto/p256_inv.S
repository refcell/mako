/* Constant-time addition-chain NIST P-256 F_p and F_n Montgomery inversions.
 *
 * p - 2 = 0xffffffff_00000001_00000000_00000000_00000000_ffffffff_ffffffff_fffffffd
 *   -> optimal fixed addition chain: 255 squarings + 12 multiplications (maps 0 -> 0).
 * n - 2 = 0xffffffff_00000000_ffffffff_ffffffff_bce6faad_a7179e84_f3b9cac2_fc63254f
 *   -> fixed 4-bit odd-window addition chain: 253 squarings + 39 multiplications (maps 0 -> 0).
 *
 * Zero secret-dependent branches or table indexing; all stack temporaries zeroized before return.
 *
 * Register ABI (AAPCS64):
 *   void mako_p256_fp_sqrn(U256 *dst, u64 count)                              (count >= 1)
 *   void mako_p256_fp_inv_x32(U256 *x32, U256 *x30, const U256 *a)
 *   void mako_p256_fp_inv(U256 *dst, const U256 *a)                           (alias-safe)
 *   void mako_p256_fn_sqrn(U256 *dst, u64 count)                              (count >= 1)
 *   void mako_p256_fn_inv_odd8(U256 odd[8], const U256 *a)                    (a^1..a^15)
 *   void mako_p256_fn_inv_hi128(U256 *dst, const U256 *x4)                    (upper 128b of n-2)
 *   void mako_p256_fn_inv(U256 *dst, const U256 *a)                           (alias-safe)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
/* Packed 27-entry fixed 4-bit odd-window schedule for low 128 bits of n - 2:
 *   byte = (shift << 3) | slot, where shift in [2, 8] and odd = 2 * slot + 1 in {1, 3, ..., 15}. */
.p2align 3
.Lp256_fn_inv_tbl:
    .byte 0x25, 0x11, 0x2b, 0x36, 0x27, 0x22, 0x2d, 0x2e, 0x2b
    .byte 0x3d, 0x11, 0x37, 0x10, 0x44, 0x1b, 0x2b, 0x23, 0x2b
    .byte 0x2a, 0x19, 0x45, 0x27, 0x29, 0x29, 0x34, 0x22, 0x37

.text

/* void mako_p256_fp_sqrn(U256 *dst, u64 count). In-place repeated Montgomery F_p squaring. */
FN_BEGIN mako_p256_fp_sqrn
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
.Lp256_fp_sqrn_loop:
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_p256_fp_sqr)
    subs    x20, x20, #1
    b.ne    .Lp256_fp_sqrn_loop
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_p256_fp_sqrn

/* void mako_p256_fp_inv_x32(U256 *x32, U256 *x30, const U256 *a).
 * Computes x30 = a^(2^30 - 1) and x32 = a^(2^32 - 1) in Montgomery F_p (disjoint args). */
FN_BEGIN mako_p256_fp_inv_x32
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* x2=#48, x3=#80, t=#112 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_p256_fp_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x21
    bl      SYM(mako_p256_fp_mul)          /* x2 = a^(2^2 - 1) */

    add     x0, sp, #80
    add     x1, sp, #48
    bl      SYM(mako_p256_fp_sqr)
    add     x0, sp, #80
    add     x1, sp, #80
    mov     x2, x21
    bl      SYM(mako_p256_fp_mul)          /* x3 = a^(2^3 - 1) */

    ldp     x2, x3, [sp, #80]
    ldp     x4, x5, [sp, #96]
    stp     x2, x3, [sp, #112]
    stp     x4, x5, [sp, #128]
    add     x0, sp, #112
    mov     x1, #3
    bl      SYM(mako_p256_fp_sqrn)
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, sp, #80
    bl      SYM(mako_p256_fp_mul)          /* t = x6 = a^(2^6 - 1) */

    ldp     x2, x3, [sp, #112]
    ldp     x4, x5, [sp, #128]
    stp     x2, x3, [x20, #0]              /* save x6 in *x30 */
    stp     x4, x5, [x20, #16]
    add     x0, sp, #112
    mov     x1, #6
    bl      SYM(mako_p256_fp_sqrn)
    add     x0, sp, #112
    add     x1, sp, #112
    mov     x2, x20
    bl      SYM(mako_p256_fp_mul)          /* t = x12 = a^(2^12 - 1) */

    add     x0, sp, #112
    mov     x1, #3
    bl      SYM(mako_p256_fp_sqrn)
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, sp, #80
    bl      SYM(mako_p256_fp_mul)          /* t = x15 = a^(2^15 - 1) */

    ldp     x2, x3, [sp, #112]
    ldp     x4, x5, [sp, #128]
    stp     x2, x3, [x20, #0]              /* save x15 in *x30 */
    stp     x4, x5, [x20, #16]
    add     x0, sp, #112
    mov     x1, #15
    bl      SYM(mako_p256_fp_sqrn)
    mov     x0, x20
    add     x1, sp, #112
    mov     x2, x20
    bl      SYM(mako_p256_fp_mul)          /* *x30 = a^(2^30 - 1) */

    ldp     x2, x3, [x20, #0]
    ldp     x4, x5, [x20, #16]
    stp     x2, x3, [x19, #0]
    stp     x4, x5, [x19, #16]
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_p256_fp_sqrn)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #48
    bl      SYM(mako_p256_fp_mul)          /* *x32 = a^(2^32 - 1) */

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_p256_fp_inv_x32

/* void mako_p256_fp_inv(U256 *dst, const U256 *a).
 * Constant-time addition-chain Montgomery inversion a^(p-2) mod p (255S + 12M). Alias-safe. */
FN_BEGIN mako_p256_fp_inv
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* base=#32, x32=#64, x30=#96, t=#128 */
    mov     x19, x0
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]

    add     x0, sp, #64
    add     x1, sp, #96
    add     x2, sp, #32
    bl      SYM(mako_p256_fp_inv_x32)

    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    stp     x2, x3, [sp, #128]
    stp     x4, x5, [sp, #144]
    add     x0, sp, #128
    mov     x1, #32
    bl      SYM(mako_p256_fp_sqrn)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #32
    bl      SYM(mako_p256_fp_mul)          /* 0xffffffff_00000001 */

    add     x0, sp, #128
    mov     x1, #128
    bl      SYM(mako_p256_fp_sqrn)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #64
    bl      SYM(mako_p256_fp_mul)          /* ..._00000000_00000000_00000000_ffffffff */

    add     x0, sp, #128
    mov     x1, #32
    bl      SYM(mako_p256_fp_sqrn)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #64
    bl      SYM(mako_p256_fp_mul)          /* ..._ffffffff */

    add     x0, sp, #128
    mov     x1, #30
    bl      SYM(mako_p256_fp_sqrn)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_p256_fp_mul)          /* ..._fffffffc >> 2 */

    add     x0, sp, #128
    mov     x1, #2
    bl      SYM(mako_p256_fp_sqrn)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #32
    bl      SYM(mako_p256_fp_mul)          /* a^(p - 2) */

    ldp     x2, x3, [sp, #128]
    ldp     x4, x5, [sp, #144]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    ldp     x29, x30, [sp], #160
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_p256_fp_inv

/* void mako_p256_fn_sqrn(U256 *dst, u64 count). In-place repeated Montgomery F_n squaring. */
FN_BEGIN mako_p256_fn_sqrn
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
.Lp256_fn_sqrn_loop:
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_p256_fn_sqr)
    subs    x20, x20, #1
    b.ne    .Lp256_fn_sqrn_loop
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_p256_fn_sqrn

/* void mako_p256_fn_inv_odd8(U256 odd[8], const U256 *a).
 * Fills odd[k] = a^(2k+1) for k = 0..7 in Montgomery F_n. Zeroizes stack a^2 before return. */
FN_BEGIN mako_p256_fn_inv_odd8
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* a2=#32 */
    mov     x19, x0
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x2, x3, [x19, #0]              /* odd[0] = a^1 */
    stp     x4, x5, [x19, #16]

    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_p256_fn_sqr)          /* a2 = a^2 */

    add     x0, x19, #32
    mov     x1, x19
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* odd[1] = a^3 */
    add     x0, x19, #64
    add     x1, x19, #32
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* odd[2] = a^5 */
    add     x0, x19, #96
    add     x1, x19, #64
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* odd[3] = a^7 */
    add     x0, x19, #128
    add     x1, x19, #96
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* odd[4] = a^9 */
    add     x0, x19, #160
    add     x1, x19, #128
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* odd[5] = a^11 */
    add     x0, x19, #192
    add     x1, x19, #160
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* odd[6] = a^13 */
    add     x0, x19, #224
    add     x1, x19, #192
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* odd[7] = a^15 */

    ldp     x19, x20, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_p256_fn_inv_odd8

/* void mako_p256_fn_inv_hi128(U256 *dst, const U256 *x4).
 * Given x4 = a^(2^4 - 1), computes dst = a^(0xffffffff_00000000_ffffffff_ffffffff) mod n. */
FN_BEGIN mako_p256_fn_inv_hi128
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* s=#32, t=#64 */
    mov     x19, x0
    mov     x20, x1

    ldp     x2, x3, [x20, #0]
    ldp     x4, x5, [x20, #16]
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]
    add     x0, sp, #32
    mov     x1, #4
    bl      SYM(mako_p256_fn_sqrn)
    add     x0, sp, #32
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_p256_fn_mul)          /* s = x8 = a^(2^8 - 1) */

    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    stp     x2, x3, [sp, #64]
    stp     x4, x5, [sp, #80]
    add     x0, sp, #64
    mov     x1, #8
    bl      SYM(mako_p256_fn_sqrn)
    add     x0, sp, #32
    add     x1, sp, #64
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* s = x16 = a^(2^16 - 1) */

    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    stp     x2, x3, [sp, #64]
    stp     x4, x5, [sp, #80]
    add     x0, sp, #64
    mov     x1, #16
    bl      SYM(mako_p256_fn_sqrn)
    add     x0, sp, #32
    add     x1, sp, #64
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* s = x32 = a^(2^32 - 1) */

    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    stp     x2, x3, [sp, #64]
    stp     x4, x5, [sp, #80]
    add     x0, sp, #64
    mov     x1, #64
    bl      SYM(mako_p256_fn_sqrn)
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* t = a^(0xffffffff_00000000_ffffffff) */

    add     x0, sp, #64
    mov     x1, #32
    bl      SYM(mako_p256_fn_sqrn)
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #32
    bl      SYM(mako_p256_fn_mul)          /* dst = a^(0xffffffff_00000000_ffffffff_ffffffff) */

    ldp     x19, x20, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_p256_fn_inv_hi128

/* void mako_p256_fn_inv(U256 *dst, const U256 *a).
 * Constant-time 4-bit fixed addition-chain Montgomery Fermat inversion a^(n-2) mod n (253S+39M). */
FN_BEGIN mako_p256_fn_inv
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    sub     sp, sp, #336
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#48(32), odd[8]=#80(256; odd[7]=x4 at #304) */
    mov     x19, x0
    stp     x2, x3, [sp, #48]
    stp     x4, x5, [sp, #64]

    add     x0, sp, #80
    add     x1, sp, #48
    bl      SYM(mako_p256_fn_inv_odd8)
    add     x0, sp, #48
    add     x1, sp, #304
    bl      SYM(mako_p256_fn_inv_hi128)

    mov     x21, #0
.Lp256_fn_inv_loop:
    cmp     x21, #27
    b.hs    .Lp256_fn_inv_done
    ADR_PAGE(x20, .Lp256_fn_inv_tbl)
    ADD_PAGEOFF(x20, .Lp256_fn_inv_tbl)
    ldrb    w20, [x20, x21]
    lsr     x1, x20, #3
    and     x22, x20, #7
    add     x0, sp, #48
    bl      SYM(mako_p256_fn_sqrn)
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #80
    add     x2, x2, x22, lsl #5
    bl      SYM(mako_p256_fn_mul)
    add     x21, x21, #1
    b       .Lp256_fn_inv_loop

.Lp256_fn_inv_done:
    ldp     x2, x3, [sp, #48]
    ldp     x4, x5, [sp, #64]
    mov     x0, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    stp     xzr, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]
    stp     xzr, xzr, [sp, #192]
    stp     xzr, xzr, [sp, #208]
    stp     xzr, xzr, [sp, #224]
    stp     xzr, xzr, [sp, #240]
    stp     xzr, xzr, [sp, #256]
    stp     xzr, xzr, [sp, #272]
    stp     xzr, xzr, [sp, #288]
    stp     xzr, xzr, [sp, #304]
    stp     xzr, xzr, [sp, #320]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #336
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_p256_fn_inv
