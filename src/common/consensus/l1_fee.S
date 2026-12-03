/* OP Stack Fjord FastLZ compressed-length estimator (exact op-geth / base-ref flz.rs port)
 * and unified Bedrock/Regolith/Ecotone/Fjord/Isthmus/Jovian L1 & operator fee calculators. */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* u64 mako_flz_literals(u64 r, u64 size) -> size + 33*(r/32) + (r%32 ? r%32 + 1 : 0). */
FN_BEGIN mako_flz_literals
    lsr     x2, x0, #5              /* q = r / 32 */
    and     x3, x0, #31             /* rem = r % 32 */
    add     x4, x2, x2, lsl #5      /* 33 * q */
    add     x1, x1, x4
    add     x5, x3, #1
    cmp     x3, #0
    csel    x5, xzr, x5, eq
    add     x0, x1, x5
    ret
FN_END mako_flz_literals

/* u64 mako_flz_match(u64 l, u64 size) -> size + 3*((l-1)/262) + ((l-1)%262 >= 6 ? 3 : 2).
 * Precond: l >= 1. */
FN_BEGIN mako_flz_match
    sub     x0, x0, #1
    mov     x2, #262
    udiv    x3, x0, x2              /* q = (l-1) / 262 */
    msub    x4, x3, x2, x0          /* rem = (l-1) % 262 */
    add     x5, x3, x3, lsl #1      /* 3 * q */
    add     x1, x1, x5
    cmp     x4, #6
    mov     x6, #3
    mov     x7, #2
    csel    x6, x6, x7, hs
    add     x0, x1, x6
    ret
FN_END mako_flz_match

/* u64 mako_flz_hash(u64 v24) -> ((v24 * 2654435769) >> 19) & 0x1fff. */
FN_BEGIN mako_flz_hash
    movz    x1, #0x79b9
    movk    x1, #0x9e37, lsl #16    /* 2654435769 */
    mul     x0, x0, x1
    ubfx    x0, x0, #19, #13
    ret
FN_END mako_flz_hash

/* u64 mako_flz_u24(const u8 *input, u64 idx) -> 24-bit LE word at input[idx..idx+2]. */
FN_BEGIN mako_flz_u24
    add     x2, x0, x1
    ldrb    w3, [x2, #0]
    ldrb    w4, [x2, #1]
    ldrb    w5, [x2, #2]
    orr     w3, w3, w4, lsl #8
    orr     w0, w3, w5, lsl #16
    ret
FN_END mako_flz_u24

/* u64 mako_flz_cmp(const u8 *input, u64 p, u64 q, u64 end) -> match_len (>= 1 when q < end).
 * Exact op-geth / base-ref flz.rs cmp semantics (increments l on mismatch before exit). */
FN_BEGIN mako_flz_cmp
    mov     x4, #0                  /* l = 0 */
    sub     x3, x3, x2              /* r = end - q */
.Lflz_cmp_loop:
    cmp     x4, x3
    b.hs    .Lflz_cmp_done
    add     x5, x1, x4
    add     x6, x2, x4
    ldrb    w7, [x0, x5]
    ldrb    w8, [x0, x6]
    cmp     w7, w8
    csel    x3, xzr, x3, ne
    add     x4, x4, #1
    b       .Lflz_cmp_loop
.Lflz_cmp_done:
    mov     x0, x4
    ret
FN_END mako_flz_cmp


/* u64 mako_flz_htab_swap(u32 htab[8192], u64 h, u64 new_idx) -> old_r.
 * Precond: h < 8192. Atomically reads old htab[h] and writes (u32)new_idx. */
FN_BEGIN mako_flz_htab_swap
    ldr     w3, [x0, x1, lsl #2]
    str     w2, [x0, x1, lsl #2]
    mov     x0, x3
    ret
FN_END mako_flz_htab_swap

/* u64 mako_flz_find_match(const u8 *input, u32 htab[8192], u64 idx, u64 idx_limit, u64 *out_r).
 * Scans idx..idx_limit-1 updating htab. Returns match_idx (< idx_limit-1) with *out_r = r,
 * or returns idx_limit when no usable match exists before idx_limit - 1. */
FN_BEGIN mako_flz_find_match
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                 /* input */
    mov     x20, x1                 /* htab */
    mov     x21, x2                 /* idx */
    mov     x22, x3                 /* idx_limit */
    mov     x23, x4                 /* out_r */

.Lflz_fm_loop:
    cmp     x21, x22
    b.hs    .Lflz_fm_none
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_flz_u24)
    mov     x24, x0                 /* seq */
    bl      SYM(mako_flz_hash)
    mov     x1, x0                  /* h in 0..8191 */
    mov     x0, x20                 /* htab */
    mov     x2, x21                 /* idx */
    bl      SYM(mako_flz_htab_swap)
    mov     x26, x0                 /* r = old htab[h] */

    add     x2, x21, #1
    cmp     x2, x22
    b.hs    .Lflz_fm_none           /* idx + 1 >= idx_limit -> outer loop stops */
    cmp     x26, x21
    b.hs    .Lflz_fm_next           /* require r < idx */
    sub     x3, x21, x26            /* distance = idx - r */
    cmp     x3, #8192
    b.hs    .Lflz_fm_next
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_flz_u24)
    cmp     x0, x24
    b.ne    .Lflz_fm_next

    mov     x0, x21
    mov     x2, x23
    mov     x3, x26
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x3, [x2, #0]
    ret
.Lflz_fm_next:
    add     x21, x21, #1
    b       .Lflz_fm_loop
.Lflz_fm_none:
    mov     x0, x22
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_flz_find_match

/* u64 mako_flz_compress_len(const u8 *input, u64 len, u32 htab[8192]) -> compressed byte len.
 * Exact OP Stack Fjord FastLZ compressed length (zero heap allocation, caller owns htab). */
FN_BEGIN mako_flz_compress_len
    cmp     x1, #13
    b.lo    .Lflz_short
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                 /* input */
    mov     x20, x1                 /* len */
    mov     x21, x2                 /* htab */
    /* out_r at [sp,#80] */

    mov     x0, x21
    mov     x1, #32768
    bl      SYM(mako_bytes_zero)

    mov     x22, #2                 /* idx = 2 */
    sub     x23, x20, #13           /* idx_limit = len - 13 */
    mov     x24, #0                 /* anchor = 0 */
    mov     x25, #0                 /* size = 0 */

.Lflz_main_loop:
    cmp     x22, x23
    b.hs    .Lflz_main_done
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    add     x4, sp, #80
    bl      SYM(mako_flz_find_match)
    cmp     x0, x23
    b.hs    .Lflz_main_done
    mov     x22, x0                 /* match idx */

    cmp     x22, x24
    b.ls    .Lflz_do_match
    sub     x0, x22, x24
    mov     x1, x25
    bl      SYM(mako_flz_literals)
    mov     x25, x0

.Lflz_do_match:
    ldr     x1, [sp, #80]           /* r */
    add     x1, x1, #3
    add     x2, x22, #3
    add     x3, x23, #9             /* idx_limit + 9 */
    mov     x0, x19
    bl      SYM(mako_flz_cmp)
    mov     x26, x0                 /* match len >= 1 */

    mov     x1, x25
    bl      SYM(mako_flz_match)
    mov     x25, x0

    /* set_next_hash(idx + len), then set_next_hash(idx + len + 1) */
    add     x22, x22, x26
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_flz_u24)
    bl      SYM(mako_flz_hash)
    mov     x1, x0
    mov     x0, x21
    mov     x2, x22
    bl      SYM(mako_flz_htab_swap)
    add     x22, x22, #1

    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_flz_u24)
    bl      SYM(mako_flz_hash)
    mov     x1, x0
    mov     x0, x21
    mov     x2, x22
    bl      SYM(mako_flz_htab_swap)
    add     x22, x22, #1
    mov     x24, x22                /* anchor = idx */
    b       .Lflz_main_loop

.Lflz_main_done:
    sub     x0, x20, x24
    mov     x1, x25
    bl      SYM(mako_flz_literals)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lflz_short:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x1
    mov     x1, #0
    bl      SYM(mako_flz_literals)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_flz_compress_len

/* u64 mako_l1_fee_data_gas(const u8 *tx, u64 tx_len, u64 upg_id, u32 htab[8192]) -> data_gas.
 * Exact port of base-ref L1FeeParams::data_gas (Bedrock, Regolith..Ecotone, Fjord+). */
FN_BEGIN mako_l1_fee_data_gas
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    cmp     x2, #MAKO_UPG_FJORD
    b.hs    .Ldg_fjord
    /* Pre-Fjord: call mako_l1fee_calldata_gas(tx, tx_len, upg_id) (0=Bedrock, >=1=Regolith+) */
    bl      SYM(mako_l1fee_calldata_gas)
    b       .Ldg_ret
.Ldg_fjord:
    mov     x2, x3                  /* htab */
    bl      SYM(mako_flz_compress_len)
    bl      SYM(mako_l1fee_fjord_est_size)
    /* estimated_size * 16 / 1_000_000 (use 128-bit mul + div via mako_l1fee_scale_div_u64) */
    mov     x1, #16
    mov     x2, #0
    movz    x3, #0x4240
    movk    x3, #0x000f, lsl #16    /* 1_000_000 */
    bl      SYM(mako_l1fee_scale_div_u64)
.Ldg_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_l1_fee_data_gas

/* u64 mako_l1_fee_bedrock(const u8 *tx, u64 tx_len, const MakoL1FeeParams *p, u64 upg_id).
 * Exact Bedrock/Regolith L1 fee: ((data_gas + overhead) * l1_base_fee * scalar) / 1e6. */
FN_BEGIN mako_l1_fee_bedrock
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* tx */
    mov     x20, x1                 /* tx_len */
    mov     x21, x2                 /* params */
    mov     x22, x3                 /* upg_id */

    bl      SYM(mako_l1fee_is_exempt)
    cbnz    x0, .Ll1b_zero

    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_l1fee_calldata_gas)
    ldr     x1, [x21, #L1FEE_OVERHEAD]
    adds    x19, x0, x1
    mov     x2, #-1
    csel    x19, x2, x19, cs        /* sat_add(data_gas, overhead) */

    ldr     x0, [x21, #L1FEE_L1_BASE_FEE]
    ldr     x1, [x21, #L1FEE_BASE_SCALAR]
    bl      SYM(mako_u64_mul128)    /* (x0=lo, x1=hi) = l1_base_fee * scalar */

    mov     x2, x1                  /* scaled_hi */
    mov     x1, x0                  /* scaled_lo */
    mov     x0, x19                 /* data_gas + overhead */
    movz    x3, #0x4240
    movk    x3, #0x000f, lsl #16    /* 1_000_000 */
    bl      SYM(mako_l1fee_scale_div_u64)
    b       .Ll1b_ret
.Ll1b_zero:
    mov     x0, #0
.Ll1b_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l1_fee_bedrock

/* u64 mako_l1_fee_calculate(const u8 *tx, u64 tx_len, const MakoL1FeeParams *p,
 *                           u64 upg_id, u32 htab[8192]) -> L1 data fee (wei). */
FN_BEGIN mako_l1_fee_calculate
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* tx */
    mov     x20, x1                 /* tx_len */
    mov     x21, x2                 /* p */
    mov     x22, x3                 /* upg_id */
    mov     x23, x4                 /* htab */

    bl      SYM(mako_l1fee_is_exempt)
    cbnz    x0, .Ll1c_zero

    cmp     x22, #MAKO_UPG_ECOTONE
    b.lo    .Ll1c_bedrock
    cmp     x22, #MAKO_UPG_FJORD
    b.hs    .Ll1c_fjord

    /* Ecotone: fall back to Bedrock on first Ecotone block if empty_ecotone_scalars set */
    ldr     x2, [x21, #L1FEE_FLAGS]
    tbnz    x2, #0, .Ll1c_bedrock
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_l1fee_calldata_gas)
    mov     x24, x0                 /* data_gas */
    ldr     x0, [x21, #L1FEE_L1_BASE_FEE]
    ldr     x1, [x21, #L1FEE_BASE_SCALAR]
    ldr     x2, [x21, #L1FEE_BLOB_BASE_FEE]
    ldr     x3, [x21, #L1FEE_BLOB_SCALAR]
    bl      SYM(mako_l1fee_ecotone_scaled)
    mov     x2, x1
    mov     x1, x0
    mov     x0, x24
    bl      SYM(mako_l1fee_calc_ecotone)
    b       .Ll1c_ret

.Ll1c_bedrock:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_l1_fee_bedrock)
    b       .Ll1c_ret

.Ll1c_fjord:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_flz_compress_len)
    mov     x24, x0                 /* fastlz_size */
    ldr     x0, [x21, #L1FEE_L1_BASE_FEE]
    ldr     x1, [x21, #L1FEE_BASE_SCALAR]
    ldr     x2, [x21, #L1FEE_BLOB_BASE_FEE]
    ldr     x3, [x21, #L1FEE_BLOB_SCALAR]
    bl      SYM(mako_l1fee_ecotone_scaled)
    mov     x2, x1
    mov     x1, x0
    mov     x0, x24
    bl      SYM(mako_l1fee_calc_fjord)
    b       .Ll1c_ret

.Ll1c_zero:
    mov     x0, #0
.Ll1c_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_l1_fee_calculate

/* u64 mako_l1_fee_operator(const u8 *tx, u64 tx_len, u64 gas,
 *                          const MakoL1FeeParams *p, u64 upg_id) -> operator fee (wei). */
FN_BEGIN mako_l1_fee_operator
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x2                 /* gas */
    mov     x20, x3                 /* p */
    mov     x21, x4                 /* upg_id */

    bl      SYM(mako_l1fee_is_exempt)
    cbnz    x0, .Llo_zero
    cmp     x21, #MAKO_UPG_ISTHMUS
    b.lo    .Llo_zero

    /* Map BaseUpgrade (8=Isthmus, >=9=Jovian) -> execution fork_id (6=Isthmus, 7=Jovian) */
    mov     x3, #6
    mov     x4, #7
    cmp     x21, #MAKO_UPG_JOVIAN
    csel    x3, x4, x3, hs
    mov     x0, x19
    ldr     x1, [x20, #L1FEE_OP_SCALAR]
    ldr     x2, [x20, #L1FEE_OP_CONSTANT]
    mov     x4, #0                  /* is_deposit = 0 (already checked exempt) */
    bl      SYM(mako_operator_fee_calc)
    b       .Llo_ret
.Llo_zero:
    mov     x0, #0
.Llo_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l1_fee_operator
