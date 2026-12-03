/* EIP-4844 (Cancun), EIP-7691 (Prague/Pectra), EIP-7840/7892 (Osaka/BPO1/BPO2),
 * EIP-7918 (reserve-bounded excess blob gas), exact U256 fake_exponential, and
 * KZG commitment -> versioned hash derivation in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

/* 5 canonical MakoBlobParams entries (5 x 48B = 240B). */
.p2align 3
.globl SYM(mako_blob_params_tbl)
SYM(mako_blob_params_tbl):
    /* 0: Cancun (EIP-4844) */
    .quad 3, 6, 3338477, 1, 6, 0
    /* 1: Prague / Pectra (EIP-7691) */
    .quad 6, 9, 5007716, 1, 9, 0
    /* 2: Osaka / Fusaka (EIP-7594 / EIP-7918) */
    .quad 6, 9, 5007716, 1, 6, 8192
    /* 3: BPO1 (EIP-7892) */
    .quad 10, 15, 8346193, 1, 6, 8192
    /* 4: BPO2 (EIP-7892) */
    .quad 14, 21, 11684671, 1, 6, 8192

.text

/* const MakoBlobParams *mako_eip4844_blob_params(u64 sched_id) -> ptr or NULL. */
FN_BEGIN mako_eip4844_blob_params
    cmp     x0, #MAKO_BLOB_SCHED_COUNT
    b.hs    .Lbp_null
    /* offset = sched_id * 48 = (sched_id << 5) + (sched_id << 4) */
    lsl     x1, x0, #5
    add     x1, x1, x0, lsl #4
    ADR_PAGE(x2, SYM(mako_blob_params_tbl))
    ADD_PAGEOFF(x2, SYM(mako_blob_params_tbl))
    add     x0, x2, x1
    ret
.Lbp_null:
    mov     x0, #0
    ret
FN_END mako_eip4844_blob_params

/* u64 mako_eip4844_target_blob_gas(const MakoBlobParams *p) -> target_blobs * 131072. */
FN_BEGIN mako_eip4844_target_blob_gas
    ldr     x0, [x0, #BPARAMS_TARGET_BLOBS]
    lsl     x0, x0, #17
    ret
FN_END mako_eip4844_target_blob_gas

/* u64 mako_eip4844_max_blob_gas(const MakoBlobParams *p) -> max_blobs * 131072. */
FN_BEGIN mako_eip4844_max_blob_gas
    ldr     x0, [x0, #BPARAMS_MAX_BLOBS]
    lsl     x0, x0, #17
    ret
FN_END mako_eip4844_max_blob_gas

/* i64 mako_eip4844_validate_blob_gas(const MakoBlobParams *p, u64 blob_gas_used)
 * Valid iff blob_gas_used is a multiple of 131072 and <= max_blobs * 131072. */
FN_BEGIN mako_eip4844_validate_blob_gas
    tst     x1, #0x1ffff
    b.ne    .Lvbg_inv
    ldr     x2, [x0, #BPARAMS_MAX_BLOBS]
    lsr     x3, x2, #47
    cbnz    x3, .Lvbg_inv
    lsl     x2, x2, #17
    cmp     x1, x2
    b.hi    .Lvbg_inv
    mov     x0, #MAKO_OK
    ret
.Lvbg_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eip4844_validate_blob_gas

/* void mako_eip4844_kzg_to_versioned_hash(u8 out32[32], const u8 commitment48[48])
 * Computes 0x01 || sha256(commitment48)[1..32] per EIP-4844. */
FN_BEGIN mako_eip4844_kzg_to_versioned_hash
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x2, #48
    bl      SYM(mako_sha256)
    mov     w1, #MAKO_BLOB_KZG_VERSION
    strb    w1, [x19]
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eip4844_kzg_to_versioned_hash

/* i64 mako_eip4844_fake_exp_step(U256 *output, U256 *accum, u64 numer, u64 denom, u64 iter)
 * One exact 256-bit Taylor term:
 *   output += accum (MAKO_ERR_OVERFLOW if carry)
 *   prod = accum * numer (MAKO_ERR_OVERFLOW if 320-bit carry != 0)
 *   accum = floor(prod / (denom * iter))
 * Returns MAKO_OK or MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_eip4844_fake_exp_step
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Locals: [sp,#48..#95]=prod320(48B), [sp,#96..#127]=div256(32B), [sp,#128..#159]=rem(32B) */
    mov     x19, x1                 /* accum */
    mov     x20, x2                 /* numer */
    mov     x21, x3                 /* denom */
    mov     x22, x4                 /* iter */

    /* output += accum */
    mov     x1, x0
    mov     x2, x19
    bl      SYM(mako_u256_add)
    cbnz    x0, .Lfes_ovf

    /* prod320 = accum * numer */
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_u256_mul_u64)
    ldr     x3, [sp, #80]           /* prod320[4] (carry above 256 bits) */
    cbnz    x3, .Lfes_ovf

    /* div256 = (denom * iter) as exact 128-bit integer inside U256 */
    mul     x4, x21, x22
    umulh   x5, x21, x22
    stp     x4, x5, [sp, #96]
    stp     xzr, xzr, [sp, #112]

    /* accum = floor(prod256 / div256) */
    mov     x0, x19
    add     x1, sp, #128
    add     x2, sp, #48
    add     x3, sp, #96
    bl      SYM(mako_u256_udivmod)
    mov     x0, #MAKO_OK
    b       .Lfes_ret
.Lfes_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lfes_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_eip4844_fake_exp_step

/* i64 mako_eip4844_fake_exponential(U256 *out, u64 factor, u64 numer, u64 denom, u64 max_iters)
 * Exact EIP-4844 Taylor series approximation of floor(factor * exp(numer / denom)).
 * Fails closed with MAKO_ERR_INVALID if denom == 0, MAKO_ERR_OVERFLOW on 256-bit overflow
 * or iteration bound exhaustion. */
FN_BEGIN mako_eip4844_fake_exponential
    cbz     x3, .Lfe_inv_leaf
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Locals: [sp,#64..#95]=output, [sp,#96..#127]=accum,
     *         [sp,#128..#159]=denom_u256, [sp,#160..#191]=rem_u256 */
    mov     x19, x0                 /* out */
    mov     x20, x2                 /* numer */
    mov     x21, x3                 /* denom */
    mov     x22, x4                 /* max_iters */
    mov     x23, #0                 /* k = 0 (iter = k + 1) */

    /* output = 0 */
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    /* accum = factor * denom (128-bit in U256) */
    mul     x5, x1, x3
    umulh   x6, x1, x3
    stp     x5, x6, [sp, #96]
    stp     xzr, xzr, [sp, #112]

.Lfe_loop:
    add     x0, sp, #96
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lfe_done
    cmp     x23, x22
    b.hs    .Lfe_ovf
    add     x0, sp, #64             /* output */
    add     x1, sp, #96             /* accum */
    mov     x2, x20                 /* numer */
    mov     x3, x21                 /* denom */
    add     x4, x23, #1             /* iter = k + 1 */
    bl      SYM(mako_eip4844_fake_exp_step)
    cbnz    x0, .Lfe_ret
    add     x23, x23, #1
    b       .Lfe_loop

.Lfe_done:
    str     x21, [sp, #128]
    str     xzr, [sp, #136]
    stp     xzr, xzr, [sp, #144]
    mov     x0, x19                 /* out */
    add     x1, sp, #160            /* rem */
    add     x2, sp, #64             /* output */
    add     x3, sp, #128            /* denom_u256 */
    bl      SYM(mako_u256_udivmod)
    mov     x0, #MAKO_OK
    b       .Lfe_ret
.Lfe_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lfe_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
.Lfe_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eip4844_fake_exponential

/* i64 mako_eip4844_calc_blob_fee(U256 *out, const MakoBlobParams *p, u64 excess_blob_gas)
 * Computes blob_base_fee using p->min_blob_fee and p->update_fraction (max 512 iters). */
FN_BEGIN mako_eip4844_calc_blob_fee
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x3, [x1, #BPARAMS_UPDATE_FRACTION]
    ldr     x1, [x1, #BPARAMS_MIN_BLOB_FEE]
    mov     x4, #512
    bl      SYM(mako_eip4844_fake_exponential)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_eip4844_calc_blob_fee

/* u64 mako_eip4844_next_excess_blob_gas(const MakoBlobParams *p, u64 parent_excess,
 *                                       u64 parent_used) -> next excess_blob_gas (pre-Osaka).
 * Saturates parent_excess + parent_used on u64 overflow; clamps below target to 0. */
FN_BEGIN mako_eip4844_next_excess_blob_gas
    ldr     x3, [x0, #BPARAMS_TARGET_BLOBS]
    lsl     x3, x3, #17             /* target_blob_gas */
    adds    x4, x1, x2
    csinv   x4, x4, xzr, cc         /* saturating add */
    subs    x0, x4, x3
    csel    x0, xzr, x0, lo
    ret
FN_END mako_eip4844_next_excess_blob_gas

/* u64 mako_eip4844_reserve_active(const U256 *blob_fee, u64 blob_base_cost, u64 base_fee)
 * Exact EIP-7918 reserve-price predicate:
 *   returns 1 iff (blob_base_cost * base_fee) > (DATA_GAS_PER_BLOB * (*blob_fee)), else 0. */
FN_BEGIN mako_eip4844_reserve_active
    ldp     x3, x4, [x0, #U256_W0]
    ldp     x5, x6, [x0, #U256_W2]
    orr     x5, x5, x6
    orr     x5, x5, x4, lsr #47
    cbnz    x5, .Lra_false          /* (blob_fee << 17) >= 2^128 > left */
    lsl     x6, x3, #17             /* right_lo */
    lsl     x7, x4, #17
    orr     x7, x7, x3, lsr #47     /* right_hi */
    mul     x8, x1, x2              /* left_lo */
    umulh   x9, x1, x2              /* left_hi */
    cmp     x9, x7
    b.hi    .Lra_true
    b.lo    .Lra_false
    cmp     x8, x6
    cset    x0, hi
    ret
.Lra_true:
    mov     x0, #1
    ret
.Lra_false:
    mov     x0, #0
    ret
FN_END mako_eip4844_reserve_active

/* i64 mako_eip4844_next_excess_blob_gas_osaka(u64 *out_excess, const MakoBlobParams *p,
 *     u64 parent_excess, u64 parent_used, u64 parent_base_fee) -> MAKO_OK or err.
 * Exact EIP-7918 / Osaka rule matching alloy-eips BlobParams::next_block_excess_blob_gas_osaka. */
FN_BEGIN mako_eip4844_next_excess_blob_gas_osaka
    ldr     x5, [x1, #BPARAMS_TARGET_BLOBS]
    lsr     x6, x5, #47
    cbnz    x6, .Lneo_ovf_leaf
    lsl     x6, x5, #17             /* target_blob_gas */
    adds    x7, x2, x3              /* sum = parent_excess + parent_used */
    b.cs    .Lneo_ovf_leaf
    cmp     x7, x6
    b.hs    .Lneo_non_zero
    str     xzr, [x0]
    mov     x0, #MAKO_OK
    ret
.Lneo_ovf_leaf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret

.Lneo_non_zero:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp, #80..#111]: U256 blob_fee (32B) */
    mov     x19, x0                 /* out_excess */
    mov     x20, x1                 /* p */
    mov     x21, x2                 /* parent_excess */
    mov     x22, x3                 /* parent_used */
    mov     x23, x4                 /* parent_base_fee */
    sub     x24, x7, x6             /* std_next = sum - target_blob_gas */
    mov     x25, x5                 /* target_blobs */

    add     x0, sp, #80
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_eip4844_calc_blob_fee)
    cbnz    x0, .Lneo_ret

    ldr     x26, [x20, #BPARAMS_MAX_BLOBS]
    cbz     x26, .Lneo_std
    cmp     x25, x26
    b.hi    .Lneo_std

    add     x0, sp, #80
    ldr     x1, [x20, #BPARAMS_BLOB_BASE_COST]
    mov     x2, x23
    bl      SYM(mako_eip4844_reserve_active)
    cbz     x0, .Lneo_std

    sub     x8, x26, x25            /* max_blobs - target_blobs */
    mul     x9, x22, x8
    umulh   x10, x22, x8
    cbnz    x10, .Lneo_ovf
    udiv    x9, x9, x26             /* scaled_excess */
    adds    x24, x21, x9            /* parent_excess + scaled_excess */
    b.cs    .Lneo_ovf
.Lneo_std:
    str     x24, [x19]
    mov     x0, #MAKO_OK
    b       .Lneo_ret
.Lneo_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lneo_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_eip4844_next_excess_blob_gas_osaka
