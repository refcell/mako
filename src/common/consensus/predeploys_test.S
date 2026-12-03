/*
 * src/common/consensus/predeploys_test.S — Unit, vector & seeded fuzz tests
 * for OP Stack / Base L2 predeploy and upgrade deployer registries.
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

/* Spot-check reference addresses from base/base predeploys.rs. */
        .balign 8
.Lref_l1_block_info:
        .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
        .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x15
.Lref_base_time:
        .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
        .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x30
.Lref_base_time_impl:
        .byte 0xc0,0xd3,0xc0,0xd3,0xc0,0xd3,0xc0,0xd3,0xc0,0xd3
        .byte 0xc0,0xd3,0xc0,0xd3,0xc0,0xd3,0xc0,0xd3,0x00,0x30
.Lref_beacon_root:
        .byte 0x00,0x0f,0x3d,0xf6,0xd7,0x32,0x80,0x7e,0xf1,0x31
        .byte 0x9f,0xb7,0xb8,0xbb,0x85,0x22,0xd0,0xbe,0xac,0x02
.Lref_depositor:
        .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad
        .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0x00,0x01
.Lref_ns_max:
        .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
        .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0xff
.Lref_ns_oob:
        .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
        .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00

.text

/* Helper: compare two 20-byte addresses -> 0 equal, nonzero diff. */
.Lcmp20:
        ldr     x2, [x0, #0]
        ldr     x3, [x1, #0]
        eor     x4, x2, x3
        ldr     x2, [x0, #8]
        ldr     x3, [x1, #8]
        eor     x2, x2, x3
        orr     x4, x4, x2
        ldr     w2, [x0, #16]
        ldr     w3, [x1, #16]
        eor     w2, w2, w3
        orr     x0, x4, x2
        ret

/* --------------------------------------------------------------------------
 * mako_test_predeploys_and_deployers() -> 0 on pass, nonzero fail code.
 * Stack layout (128 bytes):
 *   [sp + 32..52]   bufA (20B, padded 32B)
 *   [sp + 64..84]   bufB (20B, padded 32B)
 *   [sp + 96..127]  MakoPrng (32B)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_test_predeploys_and_deployers
        stp     x29, x30, [sp, #-128]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]

        /* 1. Bijection over all 25 predeploys + fee-vault & namespace checks. */
        mov     x19, #0
.Ltp_all:
        cmp     x19, #MAKO_PREDEPLOY_COUNT
        b.hs    .Ltp_all_done
        add     x0, sp, #32
        mov     x1, x19
        bl      SYM(mako_predeploy_addr)
        cbnz    x0, .Ltp_fail1
        add     x0, sp, #32
        bl      SYM(mako_predeploy_classify)
        cmp     x0, x19
        b.ne    .Ltp_fail2

        /* Fee vault predicate: true iff id in {6, 16, 17, 21}. */
        add     x0, sp, #32
        bl      SYM(mako_predeploy_is_fee_vault)
        mov     x20, #0
        cmp     x19, #MAKO_PREDEPLOY_SEQUENCER_FEE_VAULT
        b.eq    .Ltp_is_fv
        cmp     x19, #MAKO_PREDEPLOY_BASE_FEE_VAULT
        b.eq    .Ltp_is_fv
        cmp     x19, #MAKO_PREDEPLOY_L1_FEE_VAULT
        b.eq    .Ltp_is_fv
        cmp     x19, #MAKO_PREDEPLOY_OPERATOR_FEE_VAULT
        b.ne    .Ltp_chk_fv
.Ltp_is_fv:
        mov     x20, #1
.Ltp_chk_fv:
        cmp     x0, x20
        b.ne    .Ltp_fail3

        /* Namespace predicate: false only for ids 2 and 20. */
        add     x0, sp, #32
        bl      SYM(mako_predeploy_is_in_namespace)
        mov     x20, #1
        cmp     x19, #MAKO_PREDEPLOY_LEGACY_ERC20_ETH
        b.eq    .Ltp_not_ns
        cmp     x19, #MAKO_PREDEPLOY_BEACON_BLOCK_ROOT
        b.ne    .Ltp_chk_ns
.Ltp_not_ns:
        mov     x20, #0
.Ltp_chk_ns:
        cmp     x0, x20
        b.ne    .Ltp_fail4

        /* No predeploy equals DEPOSITOR_ACCOUNT. */
        add     x0, sp, #32
        bl      SYM(mako_predeploy_is_depositor)
        cbnz    x0, .Ltp_fail5

        add     x19, x19, #1
        b       .Ltp_all
.Ltp_all_done:

        /* 2. Out-of-bounds predeploy IDs return MAKO_ERR_BOUNDS. */
        add     x0, sp, #32
        mov     x1, #MAKO_PREDEPLOY_COUNT
        bl      SYM(mako_predeploy_addr)
        cmp     x0, #MAKO_ERR_BOUNDS
        b.ne    .Ltp_fail6

        /* 3. Spot-check canonical addresses & BaseTime code-namespace derivation. */
        add     x0, sp, #32
        mov     x1, #MAKO_PREDEPLOY_L1_BLOCK_INFO
        bl      SYM(mako_predeploy_addr)
        add     x0, sp, #32
        ADR_PAGE(x1, .Lref_l1_block_info)
        ADD_PAGEOFF(x1, .Lref_l1_block_info)
        bl      .Lcmp20
        cbnz    x0, .Ltp_fail7

        add     x0, sp, #32
        mov     x1, #MAKO_PREDEPLOY_BEACON_BLOCK_ROOT
        bl      SYM(mako_predeploy_addr)
        add     x0, sp, #32
        ADR_PAGE(x1, .Lref_beacon_root)
        ADD_PAGEOFF(x1, .Lref_beacon_root)
        bl      .Lcmp20
        cbnz    x0, .Ltp_fail7

        /* BaseTime proxy -> 0xc0d3...0030 (in-place alias-safe check too). */
        add     x0, sp, #32
        mov     x1, #MAKO_PREDEPLOY_BASE_TIME
        bl      SYM(mako_predeploy_addr)
        add     x0, sp, #32
        add     x1, sp, #32
        bl      SYM(mako_predeploy_code_addr)
        cbnz    x0, .Ltp_fail8
        add     x0, sp, #32
        ADR_PAGE(x1, .Lref_base_time_impl)
        ADD_PAGEOFF(x1, .Lref_base_time_impl)
        bl      .Lcmp20
        cbnz    x0, .Ltp_fail8

        /* 4. Namespace boundary 0x07ff (in) vs 0x0800 (out). */
        ADR_PAGE(x0, .Lref_ns_max)
        ADD_PAGEOFF(x0, .Lref_ns_max)
        bl      SYM(mako_predeploy_is_in_namespace)
        cmp     x0, #1
        b.ne    .Ltp_fail9
        ADR_PAGE(x0, .Lref_ns_oob)
        ADD_PAGEOFF(x0, .Lref_ns_oob)
        bl      SYM(mako_predeploy_is_in_namespace)
        cbnz    x0, .Ltp_fail9
        add     x0, sp, #64
        ADR_PAGE(x1, .Lref_ns_oob)
        ADD_PAGEOFF(x1, .Lref_ns_oob)
        bl      SYM(mako_predeploy_code_addr)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltp_fail9

        /* 5. Depositor address & predicate. */
        add     x0, sp, #32
        bl      SYM(mako_predeploy_depositor_addr)
        add     x0, sp, #32
        ADR_PAGE(x1, .Lref_depositor)
        ADD_PAGEOFF(x1, .Lref_depositor)
        bl      .Lcmp20
        cbnz    x0, .Ltp_fail10
        add     x0, sp, #32
        bl      SYM(mako_predeploy_is_depositor)
        cmp     x0, #1
        b.ne    .Ltp_fail10
        add     x0, sp, #32
        bl      SYM(mako_predeploy_classify)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltp_fail10

        /* 6. Deployer bijection 0..7 + OOB. */
        mov     x19, #0
.Ltp_dep:
        cmp     x19, #MAKO_DEPLOYER_COUNT
        b.hs    .Ltp_dep_done
        add     x0, sp, #32
        mov     x1, x19
        bl      SYM(mako_deployer_addr)
        cbnz    x0, .Ltp_fail11
        add     x0, sp, #32
        bl      SYM(mako_deployer_classify)
        cmp     x0, x19
        b.ne    .Ltp_fail11
        add     x0, sp, #32
        bl      SYM(mako_predeploy_classify)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltp_fail11
        add     x19, x19, #1
        b       .Ltp_dep
.Ltp_dep_done:
        add     x0, sp, #32
        mov     x1, #MAKO_DEPLOYER_COUNT
        bl      SYM(mako_deployer_addr)
        cmp     x0, #MAKO_ERR_BOUNDS
        b.ne    .Ltp_fail11

        /* 7. Exhaustive sweep over 0x4200...0000..00ff (256 slots): count 23 hits. */
        mov     x20, #0
        mov     x19, #0
        mov     x1, #0x42
        str     x1, [sp, #32]
        str     xzr, [sp, #40]
.Ltp_sweep:
        cmp     x19, #256
        b.hs    .Ltp_sweep_done
        lsl     w1, w19, #24
        str     w1, [sp, #48]
        add     x0, sp, #32
        bl      SYM(mako_predeploy_classify)
        cmp     x0, #0
        b.lt    .Ltp_sweep_next
        add     x20, x20, #1
.Ltp_sweep_next:
        add     x19, x19, #1
        b       .Ltp_sweep
.Ltp_sweep_done:
        cmp     x20, #23
        b.ne    .Ltp_fail12

        /* 8. Deterministic PRNG fuzz: 128 random 20B addresses -> never collide. */
        add     x0, sp, #96
        movz    x1, #0x4200
        bl      SYM(mako_prng_seed)
        mov     x19, #0
.Ltp_fuzz:
        cmp     x19, #128
        b.hs    .Ltp_pass
        add     x0, sp, #96
        bl      SYM(mako_prng_next)
        str     x0, [sp, #32]
        add     x0, sp, #96
        bl      SYM(mako_prng_next)
        str     x0, [sp, #40]
        add     x0, sp, #96
        bl      SYM(mako_prng_next)
        str     w0, [sp, #48]
        add     x0, sp, #32
        bl      SYM(mako_predeploy_classify)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltp_fail13
        add     x0, sp, #32
        bl      SYM(mako_deployer_classify)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltp_fail13
        add     x19, x19, #1
        b       .Ltp_fuzz

.Ltp_pass:
        mov     x0, #0
        b       .Ltp_ret
.Ltp_fail1:
        mov     x0, #1
        b       .Ltp_ret
.Ltp_fail2:
        mov     x0, #2
        b       .Ltp_ret
.Ltp_fail3:
        mov     x0, #3
        b       .Ltp_ret
.Ltp_fail4:
        mov     x0, #4
        b       .Ltp_ret
.Ltp_fail5:
        mov     x0, #5
        b       .Ltp_ret
.Ltp_fail6:
        mov     x0, #6
        b       .Ltp_ret
.Ltp_fail7:
        mov     x0, #7
        b       .Ltp_ret
.Ltp_fail8:
        mov     x0, #8
        b       .Ltp_ret
.Ltp_fail9:
        mov     x0, #9
        b       .Ltp_ret
.Ltp_fail10:
        mov     x0, #10
        b       .Ltp_ret
.Ltp_fail11:
        mov     x0, #11
        b       .Ltp_ret
.Ltp_fail12:
        mov     x0, #12
        b       .Ltp_ret
.Ltp_fail13:
        mov     x0, #13
.Ltp_ret:
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #128
        ret
FN_END mako_test_predeploys_and_deployers
