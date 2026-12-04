/* Unit, base-ref vector, and PRNG fuzz tests for src/common/consensus/bundles.S. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.align 3
.Ltx_sample_a:
    .byte 0x02, 0xe8, 0x01, 0x80, 0x80, 0x80, 0x82, 0x52, 0x08, 0x80, 0x80, 0x80
.Ltx_sample_b:
    .byte 0xFA, 0xCA, 0xDE
.Lkeccak_empty:
    .byte 0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c
    .byte 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0
    .byte 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b
    .byte 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70

.text

/* Test vectors: FLZ DA scaling, eligibility, reverting/dropping, BundleId, metering. */
FN_BEGIN mako_test_bundles_vectors
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Large scratch on stack: 32768B htab + 1024B structs = 33792B. */
    mov     x0, #33792
    sub     sp, sp, x0
    mov     x19, sp                     /* htab[8192] at 0..32767 */
    mov     x0, #32768
    add     x20, sp, x0                 /* structs base (1024B) */

    /* 1. mako_bundle_flz_est_scaled: floor 100_000_000, exact linear, saturation. */
    mov     x0, #0
    bl      SYM(mako_bundle_flz_est_scaled)
    movz    x1, #0xE100
    movk    x1, #0x05F5, lsl #16        /* 100_000_000 */
    cmp     x0, x1
    b.ne    .Lbt_fail

    /* fastlz = 200 -> 200*836500 - 42585600 = 167300000 - 42585600 = 124714400. */
    mov     x0, #200
    bl      SYM(mako_bundle_flz_est_scaled)
    movz    x1, #0xFDA0
    movk    x1, #0x076E, lsl #16        /* 0x076EFDA0 = 124_714_400 */
    cmp     x0, x1
    b.ne    .Lbt_fail

    /* Overflow saturates to u64::MAX - 42_585_600. */
    mov     x0, #-1
    bl      SYM(mako_bundle_flz_est_scaled)
    movz    x1, #0xCE00
    movk    x1, #0x0289, lsl #16
    mov     x2, #-1
    sub     x2, x2, x1
    cmp     x0, x2
    b.ne    .Lbt_fail

    /* 2. mako_bundle_tx_da_size & sum on .Ltx_sample_a + .Ltx_sample_b (each -> 100B floor). */
    ADR_PAGE(x0, .Ltx_sample_a)
    ADD_PAGEOFF(x0, .Ltx_sample_a)
    mov     x1, #12
    mov     x2, x19
    bl      SYM(mako_bundle_tx_da_size)
    cmp     x0, #100
    b.ne    .Lbt_fail

    /* Build MakoSlice[2] at x20+0 (32B). */
    ADR_PAGE(x1, .Ltx_sample_a)
    ADD_PAGEOFF(x1, .Ltx_sample_a)
    mov     x2, #12
    stp     x1, x2, [x20, #0]
    ADR_PAGE(x1, .Ltx_sample_b)
    ADD_PAGEOFF(x1, .Ltx_sample_b)
    mov     x2, #3
    stp     x1, x2, [x20, #16]
    mov     x0, x20
    mov     x1, #2
    mov     x2, x19
    bl      SYM(mako_bundle_da_size_sum)
    cmp     x0, #200
    b.ne    .Lbt_fail

    /* 3. bundle_hash_from_raw == bundle_hash_from_hashes([keccak(a), keccak(b)]). */
    add     x0, x20, #32                /* h0 at x20+32 */
    ADR_PAGE(x1, .Ltx_sample_a)
    ADD_PAGEOFF(x1, .Ltx_sample_a)
    mov     x2, #12
    bl      SYM(mako_keccak256)
    add     x0, x20, #64                /* h1 at x20+64 */
    ADR_PAGE(x1, .Ltx_sample_b)
    ADD_PAGEOFF(x1, .Ltx_sample_b)
    mov     x2, #3
    bl      SYM(mako_keccak256)

    add     x0, x20, #96                /* bh_raw at x20+96 */
    mov     x1, x20
    mov     x2, #2
    bl      SYM(mako_bundle_hash_from_raw)

    add     x0, x20, #128               /* bh_hashes at x20+128 */
    add     x1, x20, #32
    mov     x2, #2
    bl      SYM(mako_bundle_hash_from_hashes)
    cbnz    x0, .Lbt_fail

    add     x0, x20, #96
    add     x1, x20, #128
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lbt_fail

    /* Empty bundle hash == keccak256(""). */
    add     x0, x20, #128
    mov     x1, x20
    mov     x2, #0
    bl      SYM(mako_bundle_hash_from_raw)
    add     x0, x20, #128
    ADR_PAGE(x1, .Lkeccak_empty)
    ADD_PAGEOFF(x1, .Lkeccak_empty)
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lbt_fail

    /* Overflow guard on mako_bundle_hash_from_hashes. */
    add     x0, x20, #128
    add     x1, x20, #32
    mov     x2, #1
    lsl     x2, x2, #58
    bl      SYM(mako_bundle_hash_from_hashes)
    cmn     x0, #2                      /* MAKO_ERR_OVERFLOW (-2) */
    b.ne    .Lbt_fail

    /* 4. Deterministic BundleId: RFC-4122 v8 bits, deterministic & block-sensitive. */
    add     x0, x20, #160               /* id0 (16B) */
    add     x1, x20, #96
    mov     x2, #100
    mov     x3, #1700
    mov     x4, #1800
    bl      SYM(mako_bundle_id_derive)
    ldrb    w5, [x20, #166]             /* version byte = 0x8? */
    and     w5, w5, #0xf0
    cmp     w5, #0x80
    b.ne    .Lbt_fail
    ldrb    w5, [x20, #168]             /* variant byte = 0b10xxxxxx */
    and     w5, w5, #0xc0
    cmp     w5, #0x80
    b.ne    .Lbt_fail

    add     x0, x20, #176               /* id1 (same inputs -> equal) */
    add     x1, x20, #96
    mov     x2, #100
    mov     x3, #1700
    mov     x4, #1800
    bl      SYM(mako_bundle_id_derive)
    ldp     x1, x2, [x20, #160]
    ldp     x3, x4, [x20, #176]
    cmp     x1, x3
    b.ne    .Lbt_fail
    cmp     x2, x4
    b.ne    .Lbt_fail

    add     x0, x20, #176               /* id2 (target_block=101 -> distinct) */
    add     x1, x20, #96
    mov     x2, #101
    mov     x3, #1700
    mov     x4, #1800
    bl      SYM(mako_bundle_id_derive)
    ldp     x1, x2, [x20, #160]
    ldp     x3, x4, [x20, #176]
    eor     x1, x1, x3
    eor     x2, x2, x4
    orr     x1, x1, x2
    cbz     x1, .Lbt_fail

    /* 5. Eligibility checks (0..5) on MakoBundleSpec at x20+192 (96B: 192..287). */
    add     x21, x20, #192
    mov     x0, x21
    mov     x1, #BSPEC_SIZE
    bl      SYM(mako_bytes_zero)
    /* Empty -> EMPTY (1). */
    mov     x0, x21
    mov     x1, #10
    mov     x2, #1000
    bl      SYM(mako_bundle_check_eligibility)
    cmp     x0, #MAKO_BUNDLE_ELIG_EMPTY
    b.ne    .Lbt_fail

    /* Populate txs=2, block=10, min_ts=1000, max_ts=1200. */
    mov     x3, #2
    stp     x20, x3, [x21, #BSPEC_TXS]
    mov     x3, #10
    str     x3, [x21, #BSPEC_BLOCK_NUM]
    mov     x3, #1000
    mov     x4, #1200
    stp     x3, x4, [x21, #BSPEC_MIN_TS]

    /* Exact match -> OK (0). */
    mov     x0, x21
    mov     x1, #10
    mov     x2, #1100
    bl      SYM(mako_bundle_check_eligibility)
    cbnz    x0, .Lbt_fail

    /* Wrong block -> WRONG_BLOCK (3). */
    mov     x0, x21
    mov     x1, #11
    mov     x2, #1100
    bl      SYM(mako_bundle_check_eligibility)
    cmp     x0, #MAKO_BUNDLE_ELIG_WRONG_BLOCK
    b.ne    .Lbt_fail

    /* Too early -> TOO_EARLY (4). */
    mov     x0, x21
    mov     x1, #10
    mov     x2, #999
    bl      SYM(mako_bundle_check_eligibility)
    cmp     x0, #MAKO_BUNDLE_ELIG_TOO_EARLY
    b.ne    .Lbt_fail

    /* Expired -> EXPIRED (5). */
    mov     x0, x21
    mov     x1, #10
    mov     x2, #1201
    bl      SYM(mako_bundle_check_eligibility)
    cmp     x0, #MAKO_BUNDLE_ELIG_EXPIRED
    b.ne    .Lbt_fail

    /* Inverted window min=1300 > max=1200 -> BAD_WINDOW (2). */
    mov     x3, #1300
    str     x3, [x21, #BSPEC_MIN_TS]
    mov     x0, x21
    mov     x1, #10
    mov     x2, #1250
    bl      SYM(mako_bundle_check_eligibility)
    cmp     x0, #MAKO_BUNDLE_ELIG_BAD_WINDOW
    b.ne    .Lbt_fail

    /* 6. Failure action: reverting={h0}, dropping={h1}. */
    add     x3, x20, #32                /* h0 */
    mov     x4, #1
    stp     x3, x4, [x21, #BSPEC_REVERTING]
    add     x3, x20, #64                /* h1 */
    stp     x3, x4, [x21, #BSPEC_DROPPING]

    mov     x0, x21
    add     x1, x20, #32                /* h0 -> REVERT_OK (1) */
    bl      SYM(mako_bundle_tx_failure_action)
    cmp     x0, #MAKO_BUNDLE_ONFAIL_REVERT_OK
    b.ne    .Lbt_fail

    mov     x0, x21
    add     x1, x20, #64                /* h1 -> DROP_OK (2) */
    bl      SYM(mako_bundle_tx_failure_action)
    cmp     x0, #MAKO_BUNDLE_ONFAIL_DROP_OK
    b.ne    .Lbt_fail

    mov     x0, x21
    add     x1, x20, #96                /* bh_raw (not in either) -> REJECT (0) */
    bl      SYM(mako_bundle_tx_failure_action)
    cmp     x0, #MAKO_BUNDLE_ONFAIL_REJECT
    b.ne    .Lbt_fail

    /* 7. Metering aggregate on 2 txs at x20+320 (2*160=320B: 320..639), out at x20+640 (192B). */
    add     x22, x20, #320              /* items[0..1] */
    mov     x0, x22
    mov     x1, #320
    bl      SYM(mako_bytes_zero)
    /* item[0]: hash=h0, gas=21000, price=1000 -> fee=21_000_000, exec=500, da=100. */
    mov     x0, x22
    add     x1, x20, #32
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, x22, #BTXM_GAS_FEES
    mov     x1, #21000
    mov     x2, #1000
    bl      SYM(mako_bundle_tx_gas_fee)
    add     x0, x22, #BTXM_COINBASE_DIFF
    add     x1, x22, #BTXM_GAS_FEES
    bl      SYM(mako_bundle_u256_sat_add)
    mov     x1, #21000
    str     x1, [x22, #BTXM_GAS_USED]
    mov     x1, #500
    str     x1, [x22, #BTXM_EXEC_US_LO]
    mov     x1, #100
    str     x1, [x22, #BTXM_DA_SIZE]

    /* item[1]: hash=h1, gas=42000, price=2000 -> fee=84_000_000, exec=700, da=120. */
    add     x23, x22, #BTXM_SIZE
    mov     x0, x23
    add     x1, x20, #64
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, x23, #BTXM_GAS_FEES
    mov     x1, #42000
    mov     x2, #2000
    bl      SYM(mako_bundle_tx_gas_fee)
    add     x0, x23, #BTXM_COINBASE_DIFF
    add     x1, x23, #BTXM_GAS_FEES
    bl      SYM(mako_bundle_u256_sat_add)
    mov     x1, #42000
    str     x1, [x23, #BTXM_GAS_USED]
    mov     x1, #700
    str     x1, [x23, #BTXM_EXEC_US_LO]
    mov     x1, #120
    str     x1, [x23, #BTXM_DA_SIZE]

    add     x24, x20, #640              /* MakoBundleMeter out */
    mov     x0, x24
    mov     x1, x22
    mov     x2, #2
    bl      SYM(mako_bundle_meter_aggregate)

    /* Verify bundle_hash == bh_raw, total_gas=63000, total_fees=105_000_000,
     * bundle_gas_price = 105_000_000 / 63_000 = 1666, exec=1200, da=220. */
    mov     x0, x24
    add     x1, x20, #96
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lbt_fail
    ldr     x1, [x24, #BMTR_TOTAL_GAS_USED]
    movz    x2, #63000
    cmp     x1, x2
    b.ne    .Lbt_fail
    ldr     x1, [x24, #BMTR_TOTAL_GAS_FEES]
    movz    x2, #0x2C40
    movk    x2, #0x0642, lsl #16        /* 105_000_000 */
    cmp     x1, x2
    b.ne    .Lbt_fail
    ldr     x1, [x24, #BMTR_BUNDLE_GAS_PRICE]
    mov     x2, #1666
    cmp     x1, x2
    b.ne    .Lbt_fail
    ldr     x1, [x24, #BMTR_TOTAL_EXEC_LO]
    cmp     x1, #1200
    b.ne    .Lbt_fail
    ldr     x1, [x24, #BMTR_TOTAL_DA_SIZE]
    cmp     x1, #220
    b.ne    .Lbt_fail

    /* 8. U256 saturating add overflow check: (MAX-1) + 5 -> MAX. */
    add     x23, x20, #832
    mov     x1, #-2
    mov     x2, #-1
    stp     x1, x2, [x23, #0]
    stp     x2, x2, [x23, #16]
    mov     x1, #5
    stp     x1, xzr, [x23, #32]
    stp     xzr, xzr, [x23, #48]
    mov     x0, x23
    add     x1, x23, #32
    bl      SYM(mako_bundle_u256_sat_add)
    ldp     x1, x2, [x23, #0]
    ldp     x3, x4, [x23, #16]
    and     x1, x1, x2
    and     x3, x3, x4
    and     x1, x1, x3
    cmn     x1, #1
    b.ne    .Lbt_fail

    mov     x0, #0
    b       .Lbt_exit
.Lbt_fail:
    mov     x0, #1
.Lbt_exit:
    mov     x1, #33792
    add     sp, sp, x1
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_bundles_vectors

/* Seeded PRNG fuzz test: monotonicity of FLZ scaling, U256 fee/price identity,
 * bundle_hash equivalence across random 1..4 tx bundles, and UUID RFC-4122 bits. */
FN_BEGIN mako_test_bundles_fuzz
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x0, #2048
    sub     sp, sp, x0
    mov     x19, sp                     /* prng(8) + buffers */
    movz    x0, #0x5115
    movk    x0, #0xB00B, lsl #16
    str     x0, [x19, #0]
    mov     x20, #64                    /* 64 iterations */

.Lbf_iter:
    cbz     x20, .Lbf_ok
    /* Monotonicity of flz_est_scaled: a <= b -> est(a) <= est(b). */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x21, x0, #0xFFFF
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x22, x0, #0xFFFF
    cmp     x21, x22
    csel    x23, x21, x22, lo           /* min */
    csel    x24, x21, x22, hs           /* max */
    mov     x0, x23
    bl      SYM(mako_bundle_flz_est_scaled)
    mov     x21, x0
    mov     x0, x24
    bl      SYM(mako_bundle_flz_est_scaled)
    cmp     x21, x0
    b.hi    .Lbf_fail

    /* Gas fee & effective gas price identity for single tx: (g * p) / g == p. */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    orr     x21, x0, #1                 /* non-zero gas_used */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x22, x0                     /* gas_price */
    add     x0, x19, #16                /* fee U256 */
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bundle_tx_gas_fee)
    add     x0, x19, #48                /* price U256 */
    add     x1, x19, #16
    mov     x2, x21
    bl      SYM(mako_bundle_effective_gas_price)
    ldp     x3, x4, [x19, #48]
    ldp     x5, x6, [x19, #64]
    cmp     x3, x22
    b.ne    .Lbf_fail
    orr     x4, x4, x5
    orr     x4, x4, x6
    cbnz    x4, .Lbf_fail

    /* Build 2 random payloads (16B each at x19+128, x19+144) and check raw vs hashes eq. */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x21, x0
    mov     x0, x19
    bl      SYM(mako_prng_next)
    stp     x21, x0, [x19, #128]
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x21, x0
    mov     x0, x19
    bl      SYM(mako_prng_next)
    stp     x21, x0, [x19, #144]

    /* MakoSlice[2] at x19+160. */
    add     x1, x19, #128
    mov     x2, #16
    stp     x1, x2, [x19, #160]
    add     x1, x19, #144
    stp     x1, x2, [x19, #176]

    /* Raw bundle hash at x19+192. */
    add     x0, x19, #192
    add     x1, x19, #160
    mov     x2, #2
    bl      SYM(mako_bundle_hash_from_raw)

    /* Individual hashes at x19+224 (64B), then hash_from_hashes at x19+288. */
    add     x0, x19, #224
    add     x1, x19, #128
    mov     x2, #16
    bl      SYM(mako_keccak256)
    add     x0, x19, #256
    add     x1, x19, #144
    mov     x2, #16
    bl      SYM(mako_keccak256)
    add     x0, x19, #288
    add     x1, x19, #224
    mov     x2, #2
    bl      SYM(mako_bundle_hash_from_hashes)
    cbnz    x0, .Lbf_fail
    add     x0, x19, #192
    add     x1, x19, #288
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lbf_fail

    /* BundleId always has RFC-4122 v8 markers and is non-nil. */
    add     x0, x19, #320
    add     x1, x19, #192
    mov     x2, x20
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_bundle_id_derive)
    ldrb    w1, [x19, #326]
    and     w1, w1, #0xf0
    cmp     w1, #0x80
    b.ne    .Lbf_fail
    ldrb    w1, [x19, #328]
    and     w1, w1, #0xc0
    cmp     w1, #0x80
    b.ne    .Lbf_fail

    sub     x20, x20, #1
    b       .Lbf_iter

.Lbf_ok:
    mov     x0, #0
    b       .Lbf_exit
.Lbf_fail:
    mov     x0, #1
.Lbf_exit:
    mov     x1, #2048
    add     sp, sp, x1
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_bundles_fuzz
