/* Native AArch64 unit, Base spec vector, and seeded fuzz tests for EIP-1559 basefee.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "chainspec.inc"

.macro MOV64 reg, val
    movz    \reg, #((\val) & 0xffff)
    movk    \reg, #(((\val) >> 16) & 0xffff), lsl #16
    movk    \reg, #(((\val) >> 32) & 0xffff), lsl #32
    movk    \reg, #(((\val) >> 48) & 0xffff), lsl #48
.endm

SECTION_RODATA
/* Holocene extra_data: version=0, denom=80, elasticity=60. */
L_holo_valid:
    .byte 0, 0, 0, 0, 80, 0, 0, 0, 60
/* Holocene extra_data: version=0, denom=0, elasticity=0 (use chain defaults). */
L_holo_zeros:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0
/* Jovian extra_data: version=1, denom=250, elast=10, min_base_fee=100_000_000 (0x05F5E100). */
L_jov_sepolia_100m:
    .byte 1, 0, 0, 0, 250, 0, 0, 0, 10, 0, 0, 0, 0, 0x05, 0xF5, 0xE1, 0x00
/* Jovian extra_data: version=1, denom=250, elast=10, min_base_fee=5_000_000_000 (0x12A05F200). */
L_jov_sepolia_5g:
    .byte 1, 0, 0, 0, 250, 0, 0, 0, 10, 0, 0, 0, 1, 0x2A, 0x05, 0xF2, 0x00
/* Jovian invalid: zero elasticity with nonzero denominator=1 (from basefee.rs test). */
L_jov_bad_elast:
    .byte 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
/* Jovian invalid: zero denominator with nonzero elasticity=1 (from basefee.rs test). */
L_jov_bad_denom:
    .byte 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0

/* Test 1: EIP-1559 Bedrock/Canyon target match, increase, decrease, min +1 delta, 128-bit ovf. */
FN_BEGIN mako_test_basefee_eip1559_vectors
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp

    /* Case A: gas_used == gas_target (30M / 6 = 5M) => unchanged (1_000_000_000). */
    MOV64   x0, 5000000
    MOV64   x1, 30000000
    MOV64   x2, 1000000000
    mov     x3, #6
    mov     x4, #50
    add     x5, sp, #16
    bl      SYM(mako_eip1559_calc_base_fee)
    cbnz    x0, .Lvec_fail
    ldr     x6, [sp, #16]
    MOV64   x7, 1000000000
    cmp     x6, x7
    b.ne    .Lvec_fail

    /* Case B: full block (gas_used=30M, target=5M, base=1e9, e=6, d=50):
     * delta = (1e9 * 25M / 5M) / 50 = 100_000_000 -> 1_100_000_000. */
    MOV64   x0, 30000000
    MOV64   x1, 30000000
    MOV64   x2, 1000000000
    mov     x3, #6
    mov     x4, #50
    add     x5, sp, #16
    bl      SYM(mako_eip1559_calc_base_fee)
    cbnz    x0, .Lvec_fail
    ldr     x6, [sp, #16]
    MOV64   x7, 1100000000
    cmp     x6, x7
    b.ne    .Lvec_fail

    /* Case C: empty block (gas_used=0, target=5M, base=1e9, e=6, d=250 Canyon):
     * delta = (1e9 * 5M / 5M) / 250 = 4_000_000 -> 996_000_000. */
    mov     x0, #0
    MOV64   x1, 30000000
    MOV64   x2, 1000000000
    mov     x3, #6
    mov     x4, #250
    add     x5, sp, #16
    bl      SYM(mako_eip1559_calc_base_fee)
    cbnz    x0, .Lvec_fail
    ldr     x6, [sp, #16]
    MOV64   x7, 996000000
    cmp     x6, x7
    b.ne    .Lvec_fail

    /* Case D: tiny overshoot with tiny base_fee=7 => floor delta=0, clamped to +1 => 8. */
    MOV64   x0, 5000001
    MOV64   x1, 30000000
    mov     x2, #7
    mov     x3, #6
    mov     x4, #250
    add     x5, sp, #16
    bl      SYM(mako_eip1559_calc_base_fee)
    cbnz    x0, .Lvec_fail
    ldr     x6, [sp, #16]
    cmp     x6, #8
    b.ne    .Lvec_fail

    /* Case E: 128-bit intermediate overflow test:
     * gas_limit=10^10, e=10 -> target=10^9, gas_used=5*10^9 -> delta_gas=4*10^9.
     * base_fee = 10^10 => base_fee * delta_gas = 4*10^19 > 2^64.
     * Exact: (4*10^19 / 10^9) / 250 = 160_000_000 -> 10_160_000_000. */
    MOV64   x0, 5000000000
    MOV64   x1, 10000000000
    MOV64   x2, 10000000000
    mov     x3, #10
    mov     x4, #250
    add     x5, sp, #16
    bl      SYM(mako_eip1559_calc_base_fee)
    cbnz    x0, .Lvec_fail
    ldr     x6, [sp, #16]
    MOV64   x7, 10160000000
    cmp     x6, x7
    b.ne    .Lvec_fail

    /* Case F: zero elasticity rejected with MAKO_ERR_INVALID. */
    mov     x0, #100
    mov     x1, #1000
    mov     x2, #100
    mov     x3, #0
    mov     x4, #50
    add     x5, sp, #16
    bl      SYM(mako_eip1559_calc_base_fee)
    cmn     x0, #1
    b.ne    .Lvec_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #48
    ret
.Lvec_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_basefee_eip1559_vectors

/* Test 2: Base Holocene & Jovian vectors (exact parity with base-ref basefee.rs tests). */
FN_BEGIN mako_test_basefee_holocene_jovian
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    /* ctx at [sp, #16..71], out_fee at [sp, #80]. */

    /* Test 2A (basefee.rs): Jovian blob_gas_used (5e9) > gas_used (1e9), gas_limit=10e9,
     * base_fee=1e9, min_base_fee=100e6, sepolia (e=10, d=250) -> 1_016_000_000. */
    MOV64   x4, MAKO_CHAIN_BASE_SEPOLIA
    str     x4, [sp, #(16 + BF_CTX_CHAIN_ID)]
    mov     x4, #MAKO_BF_MODE_JOVIAN
    str     x4, [sp, #(16 + BF_CTX_MODE)]
    MOV64   x4, 1900000000
    str     x4, [sp, #(16 + BF_CTX_TIMESTAMP)]
    MOV64   x4, 1000000000
    str     x4, [sp, #(16 + BF_CTX_GAS_USED)]
    str     x4, [sp, #(16 + BF_CTX_BASE_FEE)]
    MOV64   x4, 5000000000
    str     x4, [sp, #(16 + BF_CTX_BLOB_GAS_USED)]
    MOV64   x4, 10000000000
    str     x4, [sp, #(16 + BF_CTX_GAS_LIMIT)]

    add     x0, sp, #16
    ADR_PAGE(x1, L_jov_sepolia_100m)
    ADD_PAGEOFF(x1, L_jov_sepolia_100m)
    mov     x2, #MAKO_JOVIAN_EXTRA_LEN
    add     x3, sp, #80
    bl      SYM(mako_chainspec_next_base_fee)
    cbnz    x0, .Lhj_fail
    ldr     x6, [sp, #80]
    MOV64   x7, 1016000000
    cmp     x6, x7
    b.ne    .Lhj_fail

    /* Test 2B (basefee.rs): Jovian min_base_fee floor (5_000_000_000 > computed 1e9). */
    MOV64   x4, 100000000
    str     x4, [sp, #(16 + BF_CTX_BLOB_GAS_USED)]
    add     x0, sp, #16
    ADR_PAGE(x1, L_jov_sepolia_5g)
    ADD_PAGEOFF(x1, L_jov_sepolia_5g)
    mov     x2, #MAKO_JOVIAN_EXTRA_LEN
    add     x3, sp, #80
    bl      SYM(mako_chainspec_next_base_fee)
    cbnz    x0, .Lhj_fail
    ldr     x6, [sp, #80]
    MOV64   x7, 5000000000
    cmp     x6, x7
    b.ne    .Lhj_fail

    /* Test 2C (basefee.rs): Jovian rejects zero elasticity + nonzero denom. */
    add     x0, sp, #16
    ADR_PAGE(x1, L_jov_bad_elast)
    ADD_PAGEOFF(x1, L_jov_bad_elast)
    mov     x2, #MAKO_JOVIAN_EXTRA_LEN
    add     x3, sp, #80
    bl      SYM(mako_chainspec_next_base_fee)
    cmn     x0, #1
    b.ne    .Lhj_fail

    /* Test 2D (basefee.rs): Jovian rejects zero denom + nonzero elasticity. */
    add     x0, sp, #16
    ADR_PAGE(x1, L_jov_bad_denom)
    ADD_PAGEOFF(x1, L_jov_bad_denom)
    mov     x2, #MAKO_JOVIAN_EXTRA_LEN
    add     x3, sp, #80
    bl      SYM(mako_chainspec_next_base_fee)
    cmn     x0, #1
    b.ne    .Lhj_fail

    /* Test 2E: Holocene custom params (denom=80, elast=60) on Base Mainnet -> 810. */
    MOV64   x4, MAKO_CHAIN_BASE_MAINNET
    str     x4, [sp, #(16 + BF_CTX_CHAIN_ID)]
    mov     x4, #MAKO_BF_MODE_HOLOCENE
    str     x4, [sp, #(16 + BF_CTX_MODE)]
    MOV64   x4, 2000000
    str     x4, [sp, #(16 + BF_CTX_GAS_USED)]
    MOV64   x4, 60000000
    str     x4, [sp, #(16 + BF_CTX_GAS_LIMIT)]
    mov     x4, #800
    str     x4, [sp, #(16 + BF_CTX_BASE_FEE)]
    add     x0, sp, #16
    ADR_PAGE(x1, L_holo_valid)
    ADD_PAGEOFF(x1, L_holo_valid)
    mov     x2, #MAKO_HOLOCENE_EXTRA_LEN
    add     x3, sp, #80
    bl      SYM(mako_chainspec_next_base_fee)
    cbnz    x0, .Lhj_fail
    ldr     x6, [sp, #80]
    cmp     x6, #810
    b.ne    .Lhj_fail

    /* Test 2F: Holocene all-zero extra_data falls back to Mainnet Canyon defaults (e=6, d=250).
     * gas_limit=60M -> target=10M, gas_used=2M -> delta_gas=8M, base=10000 -> 9968. */
    mov     x4, #10000
    str     x4, [sp, #(16 + BF_CTX_BASE_FEE)]
    add     x0, sp, #16
    ADR_PAGE(x1, L_holo_zeros)
    ADD_PAGEOFF(x1, L_holo_zeros)
    mov     x2, #MAKO_HOLOCENE_EXTRA_LEN
    add     x3, sp, #80
    bl      SYM(mako_chainspec_next_base_fee)
    cbnz    x0, .Lhj_fail
    ldr     x6, [sp, #80]
    mov     x7, #9968
    cmp     x6, x7
    b.ne    .Lhj_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #96
    ret
.Lhj_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_basefee_holocene_jovian

/* Test 3: Seeded fuzz over 4096 random inputs checking 128-bit Euclidean div & monotonicity. */
FN_BEGIN mako_test_basefee_fuzz
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* PRNG at [sp, #64..95], out_fee at [sp, #96]. */
    add     x0, sp, #64
    movz    x1, #0x1559
    movk    x1, #0x8453, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #4096
.Lbf_fuzz_loop:
    cbz     x19, .Lbf_fuzz_ok
    sub     x19, x19, #1

    /* Draw hi, lo, d (d >= 1) and verify Euclidean identity for mako_u128_div_u64. */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x20, x0
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x21, x0
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    orr     x22, x0, #1                 /* d >= 1 */
    udiv    x6, x20, x22
    msub    x20, x6, x22, x20
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_u128_div_u64)
    cmp     x1, x22
    b.hs    .Lbf_fuzz_fail
    mul     x6, x0, x22
    umulh   x7, x0, x22
    adds    x6, x6, x1
    adc     x7, x7, xzr
    cmp     x6, x21
    b.ne    .Lbf_fuzz_fail
    cmp     x7, x20
    b.ne    .Lbf_fuzz_fail

    /* Fuzz EIP-1559 monotonicity across arbitrary u64 gas_used/limit/base_fee. */
    mov     x23, x21
    and     x24, x20, #31
    add     x24, x24, #1
    orr     x1, x22, #0x100
    udiv    x6, x1, x24
    and     x4, x21, #511
    add     x4, x4, #1
    and     x0, x20, x1
    mov     x2, x23
    mov     x3, x24
    add     x5, sp, #96
    mov     x20, x0
    mov     x21, x6
    bl      SYM(mako_eip1559_calc_base_fee)
    cbnz    x0, .Lbf_fuzz_fail
    ldr     x7, [sp, #96]
    cmp     x20, x21
    b.eq    .Lbf_chk_eq
    b.hi    .Lbf_chk_hi
    cmp     x7, x23
    b.hi    .Lbf_fuzz_fail
    b       .Lbf_fuzz_loop
.Lbf_chk_eq:
    cmp     x7, x23
    b.ne    .Lbf_fuzz_fail
    b       .Lbf_fuzz_loop
.Lbf_chk_hi:
    cmp     x7, x23
    b.lo    .Lbf_fuzz_fail
    b       .Lbf_fuzz_loop

.Lbf_fuzz_ok:
    mov     x0, #0
    b       .Lbf_fuzz_done
.Lbf_fuzz_fail:
    mov     x0, #1
.Lbf_fuzz_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_basefee_fuzz
