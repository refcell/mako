/* Unit & exhaustive matrix tests for Base L1/L2 contracts, rollup limits & BaseFeature matrix. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.Lmain_syscfg:
    .byte 0x73,0xa7,0x9f,0xab,0x69,0x14,0x34,0x98,0xed,0x37
    .byte 0x12,0xe5,0x19,0xa8,0x8a,0x91,0x8e,0x1f,0x40,0x72
.Lsep_portal:
    .byte 0x49,0xf5,0x3e,0x41,0x45,0x2c,0x74,0x58,0x9e,0x85
    .byte 0xca,0x16,0x77,0x42,0x6b,0xa4,0x26,0x45,0x9e,0x85
.Lmain_beryl_admin:
    .byte 0xce,0x3a,0x3b,0xee,0x7e,0x72,0xe2,0xa2,0x40,0x79
    .byte 0xf3,0xc0,0xcb,0x3b,0x97,0x74,0x0e,0xd4,0x25,0xa9
.Ldev_beryl_admin:
    .byte 0x99,0x65,0x50,0x7d,0x1a,0x55,0xbc,0xc2,0x69,0x5c
    .byte 0x58,0xba,0x16,0xfb,0x37,0xd8,0x19,0xb0,0xa4,0xdc

.text

/* Helper: check 20 bytes equal; returns 0 on match, 1 on mismatch. */
FN_BEGIN mako_test_contracts_and_features
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48..#79]: 32B scratch addr output */

    /* 1. Lookup by chain_id: Mainnet(8453), Sepolia(84532), Devnet(901, 84538453), unknown(1). */
    movz    x0, #8453
    bl      SYM(mako_contracts_by_chain_id)
    cbz     x0, .Lfail
    movz    x0, #0x4a34
    movk    x0, #0x0001, lsl #16
    bl      SYM(mako_contracts_by_chain_id)
    cbz     x0, .Lfail
    movz    x0, #901
    bl      SYM(mako_contracts_by_chain_id)
    cbz     x0, .Lfail
    mov     x19, x0
    movz    x0, #0xf455
    movk    x0, #0x0509, lsl #16
    bl      SYM(mako_contracts_by_chain_id)
    cmp     x0, x19
    b.ne    .Lfail
    mov     x0, #1
    bl      SYM(mako_contracts_by_chain_id)
    cbnz    x0, .Lfail

    /* 2. Mainnet L1 SystemConfig address match. */
    movz    x0, #8453
    mov     x1, #MAKO_ADDR_SYSTEM_CONFIG
    add     x2, sp, #48
    bl      SYM(mako_contracts_get_addr)
    cbnz    x0, .Lfail
    add     x0, sp, #48
    ADR_PAGE(x1, .Lmain_syscfg)
    ADD_PAGEOFF(x1, .Lmain_syscfg)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 3. Sepolia OptimismPortal (deposit_contract) address match. */
    movz    x0, #0x4a34
    movk    x0, #0x0001, lsl #16
    mov     x1, #MAKO_ADDR_DEPOSIT_CONTRACT
    add     x2, sp, #48
    bl      SYM(mako_contracts_get_addr)
    cbnz    x0, .Lfail
    add     x0, sp, #48
    ADR_PAGE(x1, .Lsep_portal)
    ADD_PAGEOFF(x1, .Lsep_portal)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 4. Devnet has Beryl admin (slot 5) but rejects unconfigured slots (0..4) & kind >= 6. */
    movz    x0, #901
    mov     x1, #MAKO_ADDR_SYSTEM_CONFIG
    add     x2, sp, #48
    bl      SYM(mako_contracts_get_addr)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    movz    x0, #8453
    mov     x1, #MAKO_ADDR_KIND_COUNT
    add     x2, sp, #48
    bl      SYM(mako_contracts_get_addr)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 5. Beryl admin lookup: Beryl(11) & Cobalt(12) succeed; Azul(10) & Denim(13) fail. */
    movz    x0, #8453
    mov     x1, #MAKO_UPG_BERYL
    add     x2, sp, #48
    bl      SYM(mako_contracts_beryl_admin_for_upgrade)
    cbnz    x0, .Lfail
    add     x0, sp, #48
    ADR_PAGE(x1, .Lmain_beryl_admin)
    ADD_PAGEOFF(x1, .Lmain_beryl_admin)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    movz    x0, #0xf455
    movk    x0, #0x0509, lsl #16
    mov     x1, #MAKO_UPG_COBALT
    add     x2, sp, #48
    bl      SYM(mako_contracts_beryl_admin_for_upgrade)
    cbnz    x0, .Lfail
    add     x0, sp, #48
    ADR_PAGE(x1, .Ldev_beryl_admin)
    ADD_PAGEOFF(x1, .Ldev_beryl_admin)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    movz    x0, #8453
    mov     x1, #MAKO_UPG_AZUL
    add     x2, sp, #48
    bl      SYM(mako_contracts_beryl_admin_for_upgrade)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    movz    x0, #8453
    mov     x1, #MAKO_UPG_DENIM
    add     x2, sp, #48
    bl      SYM(mako_contracts_beryl_admin_for_upgrade)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 6. Rollup consensus timing & channel size limits across Ecotone/Fjord/Granite/Denim. */
    ADR_PAGE(x19, SYM(mako_chainspec_mainnet))
    ADD_PAGEOFF(x19, SYM(mako_chainspec_mainnet))

    mov     x0, x19
    mov     x1, #MAKO_UPG_ECOTONE
    bl      SYM(mako_chain_max_sequencer_drift)
    cmp     x0, #600
    b.ne    .Lfail
    mov     x0, x19
    mov     x1, #MAKO_UPG_FJORD
    bl      SYM(mako_chain_max_sequencer_drift)
    movz    x1, #1800
    cmp     x0, x1
    b.ne    .Lfail
    mov     x0, x19
    mov     x1, #MAKO_UPG_DENIM
    bl      SYM(mako_chain_max_sequencer_drift)
    movz    x1, #21600
    cmp     x0, x1
    b.ne    .Lfail

    mov     x0, x19
    mov     x1, #MAKO_UPG_FJORD
    bl      SYM(mako_chain_channel_timeout)
    cmp     x0, #300
    b.ne    .Lfail
    mov     x0, x19
    mov     x1, #MAKO_UPG_GRANITE
    bl      SYM(mako_chain_channel_timeout)
    cmp     x0, #50
    b.ne    .Lfail

    mov     x0, #MAKO_UPG_ECOTONE
    bl      SYM(mako_chain_max_rlp_bytes)
    movz    x1, #0x9680
    movk    x1, #0x0098, lsl #16
    cmp     x0, x1
    b.ne    .Lfail
    mov     x0, #MAKO_UPG_FJORD
    bl      SYM(mako_chain_max_rlp_bytes)
    movz    x1, #0xe100
    movk    x1, #0x05f5, lsl #16
    cmp     x0, x1
    b.ne    .Lfail

    mov     x0, #MAKO_UPG_ECOTONE
    bl      SYM(mako_chain_max_channel_bank)
    movz    x1, #0xe100
    movk    x1, #0x05f5, lsl #16
    cmp     x0, x1
    b.ne    .Lfail
    mov     x0, #MAKO_UPG_FJORD
    bl      SYM(mako_chain_max_channel_bank)
    movz    x1, #0xca00
    movk    x1, #0x3b9a, lsl #16
    cmp     x0, x1
    b.ne    .Lfail

    /* 7. Exhaustive check over all 61 features: monotonic upgrade table & Denim enables all. */
    mov     x20, #0                 /* feat = 0 */
    mov     x21, #0                 /* prev_upg = 0 */
.Lfeat_loop:
    mov     x0, x20
    bl      SYM(mako_feature_activation_upgrade)
    cmp     x0, #0
    b.lt    .Lfail
    cmp     x0, #MAKO_UPG_COUNT
    b.hs    .Lfail
    cmp     x0, x21
    b.lt    .Lfail                  /* must be monotonically non-decreasing */
    mov     x21, x0

    mov     x0, #MAKO_UPG_DENIM
    mov     x1, x20
    bl      SYM(mako_feature_is_enabled_at_upgrade)
    cmp     x0, #1
    b.ne    .Lfail

    add     x20, x20, #1
    cmp     x20, #MAKO_FEAT_COUNT
    b.lo    .Lfeat_loop

    /* Out-of-bounds feature & upgrade rejection. */
    mov     x0, #MAKO_FEAT_COUNT
    bl      SYM(mako_feature_activation_upgrade)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    mov     x0, #MAKO_UPG_COUNT
    mov     x1, #0
    bl      SYM(mako_feature_is_enabled_at_upgrade)
    cbnz    x0, .Lfail

    /* 8. Mainnet Denim SubsecondBlocks (57): inactive at 1793901599, active at 1793901600. */
    mov     x0, x19
    mov     x1, #MAKO_FEAT_SUBSECOND_BLOCKS
    movz    x2, #0xc41f
    movk    x2, #0x6aec, lsl #16    /* 1793901599 = 0x6aecc41f */
    bl      SYM(mako_feature_is_active_at_time)
    cbnz    x0, .Lfail
    mov     x0, x19
    mov     x1, #MAKO_FEAT_SUBSECOND_BLOCKS
    movz    x2, #0xc420
    movk    x2, #0x6aec, lsl #16    /* 1793901600 = 0x6aecc420 */
    bl      SYM(mako_feature_is_active_at_time)
    cmp     x0, #1
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_contracts_and_features
