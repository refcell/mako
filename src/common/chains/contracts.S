/* Base Mainnet (8453), Base Sepolia (84532), and Devnet (84538453/901) L1/L2 contract
 * address book, dynamic RollupConfig consensus limits, and BaseFeature upgrade matrix.
 * Matches base/base crates/common/chains/src/config.rs, genesis/src/{rollup,feature}.rs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

/* MakoChainContracts (128B): flags(8) + 6 x Address(20B) = 128B. */
.p2align 3
.globl SYM(mako_contracts_mainnet)
SYM(mako_contracts_mainnet):
    .quad 0x3f                      /* all 6 slots populated */
    /* 0: batch_inbox 0xff00000000000000000000000000000000008453 */
    .byte 0xff,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x84,0x53
    /* 1: deposit_contract 0x49048044d57e1c92a77f79988d21fa8faf74e97e */
    .byte 0x49,0x04,0x80,0x44,0xd5,0x7e,0x1c,0x92,0xa7,0x7f
    .byte 0x79,0x98,0x8d,0x21,0xfa,0x8f,0xaf,0x74,0xe9,0x7e
    /* 2: system_config 0x73a79fab69143498ed3712e519a88a918e1f4072 */
    .byte 0x73,0xa7,0x9f,0xab,0x69,0x14,0x34,0x98,0xed,0x37
    .byte 0x12,0xe5,0x19,0xa8,0x8a,0x91,0x8e,0x1f,0x40,0x72
    /* 3: protocol_versions 0x8062abc286f5e7d9428a0ccb9abd71e50d93b935 */
    .byte 0x80,0x62,0xab,0xc2,0x86,0xf5,0xe7,0xd9,0x42,0x8a
    .byte 0x0c,0xcb,0x9a,0xbd,0x71,0xe5,0x0d,0x93,0xb9,0x35
    /* 4: unsafe_block_signer 0xAf6E19BE0F9cE7f8afd49a1824851023A8249e8a */
    .byte 0xaf,0x6e,0x19,0xbe,0x0f,0x9c,0xe7,0xf8,0xaf,0xd4
    .byte 0x9a,0x18,0x24,0x85,0x10,0x23,0xa8,0x24,0x9e,0x8a
    /* 5: beryl_activation_admin 0xcE3a3bEE7E72E2A24079f3c0Cb3b97740ED425A9 */
    .byte 0xce,0x3a,0x3b,0xee,0x7e,0x72,0xe2,0xa2,0x40,0x79
    .byte 0xf3,0xc0,0xcb,0x3b,0x97,0x74,0x0e,0xd4,0x25,0xa9

.p2align 3
.globl SYM(mako_contracts_sepolia)
SYM(mako_contracts_sepolia):
    .quad 0x3f                      /* all 6 slots populated */
    /* 0: batch_inbox 0xff00000000000000000000000000000000084532 */
    .byte 0xff,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x45,0x32
    /* 1: deposit_contract 0x49f53e41452c74589e85ca1677426ba426459e85 */
    .byte 0x49,0xf5,0x3e,0x41,0x45,0x2c,0x74,0x58,0x9e,0x85
    .byte 0xca,0x16,0x77,0x42,0x6b,0xa4,0x26,0x45,0x9e,0x85
    /* 2: system_config 0xf272670eb55e895584501d564afeb048bed26194 */
    .byte 0xf2,0x72,0x67,0x0e,0xb5,0x5e,0x89,0x55,0x84,0x50
    .byte 0x1d,0x56,0x4a,0xfe,0xb0,0x48,0xbe,0xd2,0x61,0x94
    /* 3: protocol_versions 0x79add5713b383daa0a138d3c4780c7a1804a8090 */
    .byte 0x79,0xad,0xd5,0x71,0x3b,0x38,0x3d,0xaa,0x0a,0x13
    .byte 0x8d,0x3c,0x47,0x80,0xc7,0xa1,0x80,0x4a,0x80,0x90
    /* 4: unsafe_block_signer 0xb830b99c95Ea32300039624Cb567d324D4b1D83C */
    .byte 0xb8,0x30,0xb9,0x9c,0x95,0xea,0x32,0x30,0x00,0x39
    .byte 0x62,0x4c,0xb5,0x67,0xd3,0x24,0xd4,0xb1,0xd8,0x3c
    /* 5: beryl_activation_admin 0x5F43072722f59964d886CBb507F6a85ca0759D42 */
    .byte 0x5f,0x43,0x07,0x27,0x22,0xf5,0x99,0x64,0xd8,0x86
    .byte 0xcb,0xb5,0x07,0xf6,0xa8,0x5c,0xa0,0x75,0x9d,0x42

.p2align 3
.globl SYM(mako_contracts_devnet)
SYM(mako_contracts_devnet):
    .quad 0x20                      /* slot 5 (beryl_activation_admin) only */
    .zero 100                       /* slots 0..4 unconfigured */
    /* 5: beryl_activation_admin 0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc */
    .byte 0x99,0x65,0x50,0x7d,0x1a,0x55,0xbc,0xc2,0x69,0x5c
    .byte 0x58,0xba,0x16,0xfb,0x37,0xd8,0x19,0xb0,0xa4,0xdc

/* BaseFeature activation upgrade table (61 entries, Bedrock=0 .. Denim=13).
 * Monotonically non-decreasing across all protocol features. */
.p2align 3
.globl SYM(mako_feature_upgrade_tbl)
SYM(mako_feature_upgrade_tbl):
    .byte 0                         /*  0: Bedrock (1) */
    .byte 1, 1, 1                   /*  1.. 3: Regolith (3) */
    .byte 2, 2, 2, 2, 2, 2          /*  4.. 9: Canyon (6) */
    .byte 3                         /* 10: Delta (1) */
    .byte 4, 4, 4, 4, 4, 4, 4, 4    /* 11..18: Ecotone (8) */
    .byte 5, 5, 5, 5, 5, 5, 5       /* 19..25: Fjord (7) */
    .byte 6, 6, 6                   /* 26..28: Granite (3) */
    .byte 7, 7, 7, 7                /* 29..32: Holocene (4) */
    .byte 8, 8, 8, 8, 8, 8, 8, 8, 8, 8 /* 33..42: Isthmus (10) */
    .byte 9, 9, 9, 9, 9, 9, 9       /* 43..49: Jovian (7) */
    .byte 10, 10, 10                /* 50..52: Azul (3) */
    .byte 11, 11                    /* 53..54: Beryl (2) */
    .byte 12, 12                    /* 55..56: Cobalt (2) */
    .byte 13, 13, 13, 13            /* 57..60: Denim (4) */
    .byte 0, 0, 0                   /* pad to 64B */

.text

/* const MakoChainContracts *mako_contracts_by_chain_id(u64 chain_id) -> ptr or NULL. */
FN_BEGIN mako_contracts_by_chain_id
    movz    x1, #8453
    cmp     x0, x1
    b.eq    .Lcb_mainnet
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16    /* 84532 */
    cmp     x0, x1
    b.eq    .Lcb_sepolia
    movz    x1, #901
    cmp     x0, x1
    b.eq    .Lcb_devnet
    movz    x1, #0xf455
    movk    x1, #0x0509, lsl #16    /* 84538453 */
    cmp     x0, x1
    b.eq    .Lcb_devnet
    mov     x0, #0
    ret
.Lcb_mainnet:
    ADR_PAGE(x0, SYM(mako_contracts_mainnet))
    ADD_PAGEOFF(x0, SYM(mako_contracts_mainnet))
    ret
.Lcb_sepolia:
    ADR_PAGE(x0, SYM(mako_contracts_sepolia))
    ADD_PAGEOFF(x0, SYM(mako_contracts_sepolia))
    ret
.Lcb_devnet:
    ADR_PAGE(x0, SYM(mako_contracts_devnet))
    ADD_PAGEOFF(x0, SYM(mako_contracts_devnet))
    ret
FN_END mako_contracts_by_chain_id

/* i64 mako_contracts_get_addr(u64 chain_id, u64 kind, u8 *out20) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_contracts_get_addr
    cmp     x1, #MAKO_ADDR_KIND_COUNT
    b.hs    .Lcga_inv_leaf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                 /* kind (0..5) */
    mov     x20, x2                 /* out20 */
    bl      SYM(mako_contracts_by_chain_id)
    cbz     x0, .Lcga_inv
    ldr     x3, [x0, #CBOOK_FLAGS]
    lsr     x3, x3, x19
    tst     x3, #1
    b.eq    .Lcga_inv
    /* offset = 8 + kind * 20 = 8 + (kind << 4) + (kind << 2) */
    lsl     x4, x19, #4
    add     x4, x4, x19, lsl #2
    add     x4, x4, #CBOOK_BATCH_INBOX
    add     x5, x0, x4
    ldr     x6, [x5]
    ldr     x7, [x5, #8]
    ldr     w8, [x5, #16]
    str     x6, [x20]
    str     x7, [x20, #8]
    str     w8, [x20, #16]
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lcga_inv:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lcga_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_contracts_get_addr

/* i64 mako_contracts_beryl_admin_for_upgrade(u64 chain_id, u64 upgrade, u8 *out20)
 * Returns the Beryl activation registry admin iff upgrade is Beryl (11) or Cobalt (12). */
FN_BEGIN mako_contracts_beryl_admin_for_upgrade
    cmp     x1, #MAKO_UPG_BERYL
    b.eq    .Lcba_fetch
    cmp     x1, #MAKO_UPG_COBALT
    b.ne    .Lcba_inv
.Lcba_fetch:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, #MAKO_ADDR_BERYL_ADMIN
    bl      SYM(mako_contracts_get_addr)
    ldp     x29, x30, [sp], #16
    ret
.Lcba_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_contracts_beryl_admin_for_upgrade

/* u64 mako_chain_max_sequencer_drift(const MakoChainSpec *spec, u64 active_upgrade)
 * Denim+: 21600s (6h); Fjord..Cobalt: 1800s (30m); pre-Fjord: spec->max_sequencer_drift. */
FN_BEGIN mako_chain_max_sequencer_drift
    cmp     x1, #MAKO_UPG_DENIM
    b.hs    .Lrmsd_denim
    cmp     x1, #MAKO_UPG_FJORD
    b.hs    .Lrmsd_fjord
    ldr     x0, [x0, #CSPEC_MAX_SEQ_DRIFT]
    ret
.Lrmsd_fjord:
    movz    x0, #MAKO_ROLLUP_DRIFT_FJORD
    ret
.Lrmsd_denim:
    movz    x0, #MAKO_ROLLUP_DRIFT_DENIM
    ret
FN_END mako_chain_max_sequencer_drift

/* u64 mako_chain_channel_timeout(const MakoChainSpec *spec, u64 active_upgrade)
 * Granite+: 50 L1 blocks; pre-Granite: spec->channel_timeout. */
FN_BEGIN mako_chain_channel_timeout
    cmp     x1, #MAKO_UPG_GRANITE
    b.hs    .Lrct_granite
    ldr     x0, [x0, #CSPEC_CHAN_TIMEOUT]
    ret
.Lrct_granite:
    movz    x0, #MAKO_ROLLUP_TIMEOUT_GRANITE
    ret
FN_END mako_chain_channel_timeout

/* u64 mako_chain_max_rlp_bytes(u64 active_upgrade)
 * Fjord+: 100,000,000 bytes; pre-Fjord: 10,000,000 bytes. */
FN_BEGIN mako_chain_max_rlp_bytes
    cmp     x0, #MAKO_UPG_FJORD
    b.hs    .Lrmr_fjord
    movz    x0, #0x9680
    movk    x0, #0x0098, lsl #16    /* 10,000,000 */
    ret
.Lrmr_fjord:
    movz    x0, #0xe100
    movk    x0, #0x05f5, lsl #16    /* 100,000,000 */
    ret
FN_END mako_chain_max_rlp_bytes

/* u64 mako_chain_max_channel_bank(u64 active_upgrade)
 * Fjord+: 1,000,000,000 bytes; pre-Fjord: 100,000,000 bytes. */
FN_BEGIN mako_chain_max_channel_bank
    cmp     x0, #MAKO_UPG_FJORD
    b.hs    .Lrmb_fjord
    movz    x0, #0xe100
    movk    x0, #0x05f5, lsl #16    /* 100,000,000 */
    ret
.Lrmb_fjord:
    movz    x0, #0xca00
    movk    x0, #0x3b9a, lsl #16    /* 1,000,000,000 */
    ret
FN_END mako_chain_max_channel_bank

/* i64 mako_feature_activation_upgrade(u64 feature_id) -> upgrade_id (0..13) or MAKO_ERR_INVALID. */
FN_BEGIN mako_feature_activation_upgrade
    cmp     x0, #MAKO_FEAT_COUNT
    b.hs    .Lfau_inv
    ADR_PAGE(x1, SYM(mako_feature_upgrade_tbl))
    ADD_PAGEOFF(x1, SYM(mako_feature_upgrade_tbl))
    ldrb    w0, [x1, x0]
    ret
.Lfau_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_feature_activation_upgrade

/* u64 mako_feature_is_enabled_at_upgrade(u64 active_upgrade, u64 feature_id) -> 0|1.
 * Historical ordinal check: feature.activation_upgrade() <= active_upgrade. */
FN_BEGIN mako_feature_is_enabled_at_upgrade
    cmp     x0, #MAKO_UPG_COUNT
    b.hs    .Lfie_no_leaf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                 /* active_upgrade */
    mov     x0, x1                  /* feature_id */
    bl      SYM(mako_feature_activation_upgrade)
    cmp     x0, #0
    b.lt    .Lfie_no
    cmp     x0, x19
    cset    x0, ls
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lfie_no:
    mov     x0, #0
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lfie_no_leaf:
    mov     x0, #0
    ret
FN_END mako_feature_is_enabled_at_upgrade

/* u64 mako_feature_is_active_at_time(const MakoChainSpec *spec, u64 feature_id, u64 ts) -> 0|1.
 * Resolves feature -> upgrade_id and checks mako_chain_is_upgrade_active(spec, upg, ts). */
FN_BEGIN mako_feature_is_active_at_time
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* spec */
    mov     x20, x2                 /* ts */
    mov     x0, x1                  /* feature_id */
    bl      SYM(mako_feature_activation_upgrade)
    cmp     x0, #0
    b.lt    .Lfia_no
    mov     x1, x0                  /* upg_id */
    mov     x0, x19                 /* spec */
    mov     x2, x20                 /* ts */
    bl      SYM(mako_chain_is_upgrade_active)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lfia_no:
    mov     x0, #0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_feature_is_active_at_time
