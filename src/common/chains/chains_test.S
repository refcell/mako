/* Native AArch64 tests for Base Mainnet, Sepolia, and Devnet chainspecs & genesis anchors. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
/* Base Mainnet L2 genesis hash: f712aa92...296c73dd */
L_base_l2_gen:
    .byte 0xf7,0x12,0xaa,0x92,0x41,0xcc,0x24,0x36
    .byte 0x9b,0x14,0x3c,0xf6,0xdc,0xe8,0x5f,0x09
    .byte 0x02,0xa9,0x73,0x1e,0x70,0xd6,0x68,0x18
    .byte 0xa3,0xa5,0x84,0x5b,0x29,0x6c,0x73,0xdd
/* Base Sepolia L1 genesis hash: cac9a832...482444ed */
L_sep_l1_gen:
    .byte 0xca,0xc9,0xa8,0x32,0x91,0xd4,0xde,0xc1
    .byte 0x46,0xd6,0xf7,0xf6,0x9a,0xb2,0x30,0x4f
    .byte 0x23,0xf5,0xbe,0x87,0xb1,0x78,0x91,0x19
    .byte 0xa0,0xc5,0xb1,0xe4,0x48,0x24,0x44,0xed

/* Test 1: Chain lookup, monotonic upgrade schedule, Denim 200ms transition, genesis hashes. */
FN_BEGIN mako_test_chains_and_genesis_vectors
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    /* 1. Unknown chain ID returns NULL */
    mov     x0, #999
    bl      SYM(mako_chain_by_id)
    cbnz    x0, .Lcg_fail

    /* 2. Base Mainnet (8453): verify monotonic upgrade timestamps 0..13 */
    mov     x0, #8453
    bl      SYM(mako_chain_by_id)
    cbz     x0, .Lcg_fail
    mov     x19, x0                 /* mainnet spec */

    ldr     x2, [x19, #CSPEC_L1_CHAIN_ID]
    cmp     x2, #1
    b.ne    .Lcg_fail
    ldr     x2, [x19, #CSPEC_ELASTICITY]
    cmp     x2, #6
    b.ne    .Lcg_fail

    mov     x20, #1
.Lcg_mono_m:
    cmp     x20, #MAKO_UPG_COUNT
    b.hs    .Lcg_denim
    mov     x0, x19
    sub     x1, x20, #1
    bl      SYM(mako_chain_upgrade_timestamp)
    mov     x9, x0
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_chain_upgrade_timestamp)
    cmp     x0, x9
    b.lo    .Lcg_fail
    add     x20, x20, #1
    b       .Lcg_mono_m

.Lcg_denim:
    /* Mainnet Denim activation (1_793_901_600): block_time_ms switches 2000 -> 200 */
    mov     x0, x19
    mov     x1, #MAKO_UPG_DENIM
    bl      SYM(mako_chain_upgrade_timestamp)
    mov     x20, x0                 /* denim_ts */

    mov     x0, x19
    sub     x1, x20, #1
    bl      SYM(mako_chain_block_time_ms)
    mov     x2, #2000
    cmp     x0, x2
    b.ne    .Lcg_fail

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_chain_block_time_ms)
    cmp     x0, #200
    b.ne    .Lcg_fail

    /* Upgrade activation boundary: (denim_ts, denim_ts - 1) == 1, (denim_ts + 1, denim_ts) == 0 */
    mov     x0, x19
    mov     x1, #MAKO_UPG_DENIM
    mov     x2, x20
    sub     x3, x20, #1
    bl      SYM(mako_chain_is_upgrade_activation)
    cmp     x0, #1
    b.ne    .Lcg_fail

    mov     x0, x19
    mov     x1, #MAKO_UPG_DENIM
    add     x2, x20, #1
    mov     x3, x20
    bl      SYM(mako_chain_is_upgrade_activation)
    cbnz    x0, .Lcg_fail

    /* Active upgrade at denim_ts == MAKO_UPG_DENIM (13); at denim_ts - 1 == MAKO_UPG_COBALT (12) */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_chain_active_upgrade)
    cmp     x0, #MAKO_UPG_DENIM
    b.ne    .Lcg_fail

    mov     x0, x19
    sub     x1, x20, #1
    bl      SYM(mako_chain_active_upgrade)
    cmp     x0, #MAKO_UPG_COBALT
    b.ne    .Lcg_fail

    /* EIP-1559 denom: pre-Canyon == 50, post-Canyon == 250 */
    mov     x0, x19
    mov     x1, #MAKO_UPG_CANYON
    bl      SYM(mako_chain_upgrade_timestamp)
    mov     x20, x0
    mov     x0, x19
    sub     x1, x20, #1
    bl      SYM(mako_chain_eip1559_denom)
    cmp     x0, #50
    b.ne    .Lcg_fail
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_chain_eip1559_denom)
    cmp     x0, #250
    b.ne    .Lcg_fail

    /* 3. Base Sepolia (84532): elasticity == 10, genesis L1 hash verified */
    movz    x0, #0x4a34
    movk    x0, #0x0001, lsl #16
    bl      SYM(mako_chain_by_id)
    cbz     x0, .Lcg_fail
    ldr     x2, [x0, #CSPEC_ELASTICITY]
    cmp     x2, #10
    b.ne    .Lcg_fail

    /* 4. Devnet 901: Denim active at timestamp 0 -> 200ms blocks from genesis */
    mov     x0, #901
    bl      SYM(mako_chain_by_id)
    cbz     x0, .Lcg_fail
    mov     x1, #0
    bl      SYM(mako_chain_block_time_ms)
    cmp     x0, #200
    b.ne    .Lcg_fail

    /* 5. Eth SpecId mapping: Bedrock->0, Canyon->1, Ecotone->2, Isthmus->3, Denim->4 */
    mov     x0, #MAKO_UPG_BEDROCK
    bl      SYM(mako_chain_eth_spec_id)
    cbnz    x0, .Lcg_fail
    mov     x0, #MAKO_UPG_ISTHMUS
    bl      SYM(mako_chain_eth_spec_id)
    cmp     x0, #3
    b.ne    .Lcg_fail
    mov     x0, #MAKO_UPG_DENIM
    bl      SYM(mako_chain_eth_spec_id)
    cmp     x0, #4
    b.ne    .Lcg_fail

    /* 6. Genesis anchor verification for Base Mainnet L2 hash & Base Sepolia L1 hash */
    mov     x0, #8453
    ADR_PAGE(x1, L_base_l2_gen)
    ADD_PAGEOFF(x1, L_base_l2_gen)
    bl      SYM(mako_genesis_verify_l2_hash)
    cmp     x0, #1
    b.ne    .Lcg_fail

    movz    x0, #0x4a34
    movk    x0, #0x0001, lsl #16
    ADR_PAGE(x1, L_sep_l1_gen)
    ADD_PAGEOFF(x1, L_sep_l1_gen)
    bl      SYM(mako_genesis_verify_l1_hash)
    cmp     x0, #1
    b.ne    .Lcg_fail

    /* Mismatched chain must return 0 */
    mov     x0, #901
    ADR_PAGE(x1, L_base_l2_gen)
    ADD_PAGEOFF(x1, L_base_l2_gen)
    bl      SYM(mako_genesis_verify_l2_hash)
    cbnz    x0, .Lcg_fail

    mov     x0, #0
    b       .Lcg_done
.Lcg_fail:
    mov     x0, #1
.Lcg_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_chains_and_genesis_vectors
