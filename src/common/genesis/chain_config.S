/* Base Genesis ChainConfig, Superchain FeeParams & Genesis Header Builder/Validator (AArch64).
 *
 * Matches public base/base:
 *   - crates/common/chains/src/config.rs     (Mainnet/Sepolia/Devnet/Zeronet, dual name resolvers)
 *   - crates/common/genesis/src/{params,rollup}.rs (FeeParams, Ecotone scalar check, config checks)
 *   - crates/common/rpc-types/src/genesis.rs (FeeInfo resolution against chain defaults)
 *   - crates/execution/chainspec/src/spec.rs (Beryl admin check, make_genesis_header & validation)
 *
 * All 24 functions are formally verified under proofs/specs/common/chain_config_spec.py. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.align 3

/* MakoChainCfg (160B) for Base Mainnet (8453) */
.Lccfg_mainnet:
    .quad 8453, 1, 0, 2                         /* chain_id, l1_id, kind, block_time */
    .quad 3600, 600, 300, 6                     /* seq_win, max_drift, timeout, elast */
    .quad 50, 250, 17481768, 0                  /* denom, canyon, gen_l1, gen_l2 */
    .quad 1686789347, 30000000, 20000, 3        /* l2_time, gas_lim, prune, flags */
    .quad 188, 684000, 0, 1000000000            /* overhead, scalar_lo, ver, base_fee */

/* MakoChainCfg (160B) for Base Sepolia (84532) */
.Lccfg_sepolia:
    .quad 84532, 11155111, 1, 2
    .quad 3600, 600, 300, 10
    .quad 50, 250, 4370868, 0
    .quad 1695768288, 25000000, 20000, 3
    .quad 2100, 1000000, 0, 1000000000

/* MakoChainCfg (160B) for Base Devnet (84538453) */
.Lccfg_devnet:
    .quad 84538453, 1337, 2, 2
    .quad 3600, 600, 300, 6
    .quad 50, 250, 0, 0
    .quad 0, 30000000, 10000, 2
    .quad 0, 0, 0, 0

/* MakoChainCfg (160B) for Base Zeronet (763360) */
.Lccfg_zeronet:
    .quad 763360, 560048, 3, 2
    .quad 3600, 600, 300, 6
    .quad 50, 250, 3083762, 0
    .quad 1782348588, 25000000, 20000, 31
    .quad 0, 0x000c3c9d00000558, 1, 1000000000

/* MakoGenesisAnchor (128B) for Base Zeronet (763360) */
.Lccfg_zeronet_anchor:
    /* l1_hash: acb2c60e3887888b5111b05c8d8f32e2761c7d4a0f10562d199253ab072c3a71 */
    .byte 0xac, 0xb2, 0xc6, 0x0e, 0x38, 0x87, 0x88, 0x8b
    .byte 0x51, 0x11, 0xb0, 0x5c, 0x8d, 0x8f, 0x32, 0xe2
    .byte 0x76, 0x1c, 0x7d, 0x4a, 0x0f, 0x10, 0x56, 0x2d
    .byte 0x19, 0x92, 0x53, 0xab, 0x07, 0x2c, 0x3a, 0x71
    /* l2_hash: 572a15dd7e69df35913f7f2217376609fc20d59276169977de92c01684637162 */
    .byte 0x57, 0x2a, 0x15, 0xdd, 0x7e, 0x69, 0xdf, 0x35
    .byte 0x91, 0x3f, 0x7f, 0x22, 0x17, 0x37, 0x66, 0x09
    .byte 0xfc, 0x20, 0xd5, 0x92, 0x76, 0x16, 0x99, 0x77
    .byte 0xde, 0x92, 0xc0, 0x16, 0x84, 0x63, 0x71, 0x62
    .quad 3083762, 1782348588, 25000000, 0
    .quad 0x000c3c9d00000558
    /* batcher_addr: 4c810fec547f6c143db51953af51a1de79bead21 + 4B pad */
    .byte 0x4c, 0x81, 0x0f, 0xec, 0x54, 0x7f, 0x6c, 0x14
    .byte 0x3d, 0xb5, 0x19, 0x53, 0xaf, 0x51, 0xa1, 0xde
    .byte 0x79, 0xbe, 0xad, 0x21, 0x00, 0x00, 0x00, 0x00

/* Unsafe block signers (20B + 4B pad each) */
.Lccfg_signer_mainnet:
    .byte 0xaf, 0x6e, 0x19, 0xbe, 0x0f, 0x9c, 0xe7, 0xf8
    .byte 0xaf, 0xd4, 0x9a, 0x18, 0x24, 0x85, 0x10, 0x23
    .byte 0xa8, 0x24, 0x9e, 0x8a, 0x00, 0x00, 0x00, 0x00
.Lccfg_signer_sepolia:
    .byte 0xb8, 0x30, 0xb9, 0x9c, 0x95, 0xea, 0x32, 0x30
    .byte 0x00, 0x39, 0x62, 0x4c, 0xb5, 0x67, 0xd3, 0x24
    .byte 0xd4, 0xb1, 0xd8, 0x3c, 0x00, 0x00, 0x00, 0x00
.Lccfg_signer_zeronet:
    .byte 0xcf, 0x17, 0x27, 0x43, 0x38, 0xd3, 0x12, 0x8f
    .byte 0x6c, 0x96, 0xd9, 0xaf, 0x54, 0x51, 0x1a, 0x17
    .byte 0xe8, 0xb3, 0x8a, 0x08, 0x00, 0x00, 0x00, 0x00

/* Beryl/Cobalt activation admin addresses (20B + 4B pad each) */
.Lccfg_admin_mainnet:
    .byte 0xce, 0x3a, 0x3b, 0xee, 0x7e, 0x72, 0xe2, 0xa2
    .byte 0x40, 0x79, 0xf3, 0xc0, 0xcb, 0x3b, 0x97, 0x74
    .byte 0x0e, 0xd4, 0x25, 0xa9, 0x00, 0x00, 0x00, 0x00
.Lccfg_admin_sepolia:
    .byte 0x5f, 0x43, 0x07, 0x27, 0x22, 0xf5, 0x99, 0x64
    .byte 0xd8, 0x86, 0xcb, 0xb5, 0x07, 0xf6, 0xa8, 0x5c
    .byte 0xa0, 0x75, 0x9d, 0x42, 0x00, 0x00, 0x00, 0x00
.Lccfg_admin_devnet:
    .byte 0x99, 0x65, 0x50, 0x7d, 0x1a, 0x55, 0xbc, 0xc2
    .byte 0x69, 0x5c, 0x58, 0xba, 0x16, 0xfb, 0x37, 0xd8
    .byte 0x19, 0xb0, 0xa4, 0xdc, 0x00, 0x00, 0x00, 0x00
.Lccfg_admin_zeronet:
    .byte 0xf5, 0x96, 0x9a, 0x85, 0xa5, 0x55, 0x67, 0x1e
    .byte 0xed, 0x76, 0x6c, 0x4f, 0xf0, 0xc6, 0x14, 0x26
    .byte 0xaa, 0x62, 0x6b, 0x11, 0x00, 0x00, 0x00, 0x00

.text

/* 1. i64 mako_ccfg_kind_by_chain_id(u64 chain_id)
 * Maps 8453->0, 84532->1, 84538453->2, 763360->3, else MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_ccfg_kind_by_chain_id
    movz    x1, #8453
    cmp     x0, x1
    b.eq    .Lcc_k_main
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16                /* 84532 */
    cmp     x0, x1
    b.eq    .Lcc_k_sep
    movz    x1, #0xf455
    movk    x1, #0x0509, lsl #16                /* 84538453 */
    cmp     x0, x1
    b.eq    .Lcc_k_dev
    movz    x1, #0xa5e0
    movk    x1, #0x000b, lsl #16                /* 763360 */
    cmp     x0, x1
    b.eq    .Lcc_k_zero
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lcc_k_main:
    mov     x0, #MAKO_CCFG_KIND_MAINNET
    ret
.Lcc_k_sep:
    mov     x0, #MAKO_CCFG_KIND_SEPOLIA
    ret
.Lcc_k_dev:
    mov     x0, #MAKO_CCFG_KIND_DEVNET
    ret
.Lcc_k_zero:
    mov     x0, #MAKO_CCFG_KIND_ZERONET
    ret
FN_END mako_ccfg_kind_by_chain_id

/* 2. i64 mako_ccfg_chain_id_by_kind(u64 kind)
 * Inverse mapping: 0->8453, 1->84532, 2->84538453, 3->763360, else MAKO_ERR_INVALID. */
FN_BEGIN mako_ccfg_chain_id_by_kind
    cbz     x0, .Lcc_c_main
    cmp     x0, #1
    b.eq    .Lcc_c_sep
    cmp     x0, #2
    b.eq    .Lcc_c_dev
    cmp     x0, #3
    b.eq    .Lcc_c_zero
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lcc_c_main:
    movz    x0, #8453
    ret
.Lcc_c_sep:
    movz    x0, #0x4a34
    movk    x0, #0x0001, lsl #16
    ret
.Lcc_c_dev:
    movz    x0, #0xf455
    movk    x0, #0x0509, lsl #16
    ret
.Lcc_c_zero:
    movz    x0, #0xa5e0
    movk    x0, #0x000b, lsl #16
    ret
FN_END mako_ccfg_chain_id_by_kind

/* 3. i64 mako_ccfg_by_name(const u8 *name, u64 len)
 * Exact ChainConfig::by_name: "base", "base-sepolia", "base_sepolia", "dev", "base-zeronet". */
FN_BEGIN mako_ccfg_by_name
    cmp     x1, #3
    b.eq    .Lcc_bn_3
    cmp     x1, #4
    b.eq    .Lcc_bn_4
    cmp     x1, #12
    b.eq    .Lcc_bn_12
.Lcc_bn_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lcc_bn_3:
    ldrh    w2, [x0, #0]
    ldrb    w3, [x0, #2]
    movz    w4, #0x6564                         /* "de" */
    cmp     w2, w4
    b.ne    .Lcc_bn_nf
    cmp     w3, #0x76                           /* 'v' */
    b.ne    .Lcc_bn_nf
    mov     x0, #MAKO_CCFG_KIND_DEVNET
    ret
.Lcc_bn_4:
    ldr     w2, [x0, #0]
    movz    w4, #0x6162
    movk    w4, #0x6573, lsl #16                /* "base" */
    cmp     w2, w4
    b.ne    .Lcc_bn_nf
    mov     x0, #MAKO_CCFG_KIND_MAINNET
    ret
.Lcc_bn_12:
    ldr     x2, [x0, #0]
    ldr     w3, [x0, #8]
    movz    w5, #0x6c6f
    movk    w5, #0x6169, lsl #16                /* "olia" */
    cmp     w3, w5
    b.ne    .Lcc_bn_12z
    movz    x4, #0x6162
    movk    x4, #0x6573, lsl #16
    movk    x4, #0x732d, lsl #32
    movk    x4, #0x7065, lsl #48                /* "base-sep" */
    cmp     x2, x4
    b.eq    .Lcc_bn_sep
    movz    x4, #0x6162
    movk    x4, #0x6573, lsl #16
    movk    x4, #0x735f, lsl #32
    movk    x4, #0x7065, lsl #48                /* "base_sep" */
    cmp     x2, x4
    b.ne    .Lcc_bn_nf
.Lcc_bn_sep:
    mov     x0, #MAKO_CCFG_KIND_SEPOLIA
    ret
.Lcc_bn_12z:
    movz    w5, #0x6e6f
    movk    w5, #0x7465, lsl #16                /* "onet" */
    cmp     w3, w5
    b.ne    .Lcc_bn_nf
    movz    x4, #0x6162
    movk    x4, #0x6573, lsl #16
    movk    x4, #0x7a2d, lsl #32
    movk    x4, #0x7265, lsl #48                /* "base-zer" */
    cmp     x2, x4
    b.ne    .Lcc_bn_nf
    mov     x0, #MAKO_CCFG_KIND_ZERONET
    ret
FN_END mako_ccfg_by_name

/* 4. i64 mako_ccfg_from_base_chain(const u8 *name, u64 len)
 * Exact ChainConfig::from_base_chain: "mainnet", "sepolia", "dev", "zeronet". */
FN_BEGIN mako_ccfg_from_base_chain
    cmp     x1, #3
    b.eq    .Lcc_fb_3
    cmp     x1, #7
    b.eq    .Lcc_fb_7
.Lcc_fb_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lcc_fb_3:
    ldrh    w2, [x0, #0]
    ldrb    w3, [x0, #2]
    movz    w4, #0x6564
    cmp     w2, w4
    b.ne    .Lcc_fb_nf
    cmp     w3, #0x76
    b.ne    .Lcc_fb_nf
    mov     x0, #MAKO_CCFG_KIND_DEVNET
    ret
.Lcc_fb_7:
    ldr     w2, [x0, #0]
    ldrh    w3, [x0, #4]
    ldrb    w4, [x0, #6]
    movz    w5, #0x616d
    movk    w5, #0x6e69, lsl #16                /* "main" */
    cmp     w2, w5
    b.ne    .Lcc_fb_7s
    movz    w5, #0x656e                         /* "ne" */
    cmp     w3, w5
    b.ne    .Lcc_fb_nf
    cmp     w4, #0x74                           /* 't' */
    b.ne    .Lcc_fb_nf
    mov     x0, #MAKO_CCFG_KIND_MAINNET
    ret
.Lcc_fb_7s:
    movz    w5, #0x6573
    movk    w5, #0x6f70, lsl #16                /* "sepo" */
    cmp     w2, w5
    b.ne    .Lcc_fb_7z
    movz    w5, #0x696c                         /* "li" */
    cmp     w3, w5
    b.ne    .Lcc_fb_nf
    cmp     w4, #0x61                           /* 'a' */
    b.ne    .Lcc_fb_nf
    mov     x0, #MAKO_CCFG_KIND_SEPOLIA
    ret
.Lcc_fb_7z:
    movz    w5, #0x657a
    movk    w5, #0x6f72, lsl #16                /* "zero" */
    cmp     w2, w5
    b.ne    .Lcc_fb_nf
    movz    w5, #0x656e                         /* "ne" */
    cmp     w3, w5
    b.ne    .Lcc_fb_nf
    cmp     w4, #0x74                           /* 't' */
    b.ne    .Lcc_fb_nf
    mov     x0, #MAKO_CCFG_KIND_ZERONET
    ret
FN_END mako_ccfg_from_base_chain

/* 5. i64 mako_ccfg_by_any_name(const u8 *name, u64 len)
 * Exact ChainConfig::by_any_name: tries from_base_chain first, then by_name. */
FN_BEGIN mako_ccfg_by_any_name
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_ccfg_from_base_chain)
    cmp     x0, #0
    b.ge    .Lcc_ban_done
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ccfg_by_name)
.Lcc_ban_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ccfg_by_any_name

/* 6. i64 mako_ccfg_selector(u8 *dst, u64 cap, u64 chain_id)
 * Writes canonical Base selector ("mainnet"|"sepolia"|"dev"|"zeronet"), returns len or err. */
FN_BEGIN mako_ccfg_selector
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x2
    bl      SYM(mako_ccfg_kind_by_chain_id)
    cmp     x0, #0
    b.lt    .Lcc_sel_done
    cmp     x0, #MAKO_CCFG_KIND_DEVNET
    b.eq    .Lcc_sel_dev
    cmp     x20, #7
    b.lo    .Lcc_sel_oob
    cbz     x0, .Lcc_sel_main
    cmp     x0, #MAKO_CCFG_KIND_SEPOLIA
    b.eq    .Lcc_sel_sep
    movz    w2, #0x657a
    movk    w2, #0x6f72, lsl #16                /* "zero" */
    movz    w3, #0x656e                         /* "ne" */
    movz    w4, #0x74                           /* 't' */
    b       .Lcc_sel_w7
.Lcc_sel_main:
    movz    w2, #0x616d
    movk    w2, #0x6e69, lsl #16                /* "main" */
    movz    w3, #0x656e                         /* "ne" */
    movz    w4, #0x74                           /* 't' */
    b       .Lcc_sel_w7
.Lcc_sel_sep:
    movz    w2, #0x6573
    movk    w2, #0x6f70, lsl #16                /* "sepo" */
    movz    w3, #0x696c                         /* "li" */
    movz    w4, #0x61                           /* 'a' */
.Lcc_sel_w7:
    str     w2, [x19, #0]
    strh    w3, [x19, #4]
    strb    w4, [x19, #6]
    mov     x0, #7
    b       .Lcc_sel_done
.Lcc_sel_dev:
    cmp     x20, #3
    b.lo    .Lcc_sel_oob
    movz    w2, #0x6564                         /* "de" */
    movz    w3, #0x76                           /* 'v' */
    strh    w2, [x19, #0]
    strb    w3, [x19, #2]
    mov     x0, #3
    b       .Lcc_sel_done
.Lcc_sel_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lcc_sel_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ccfg_selector

/* 7. i64 mako_ccfg_load(MakoChainCfg *out, u64 chain_id)
 * Populates 160B MakoChainCfg for Mainnet/Sepolia/Devnet/Zeronet or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_ccfg_load
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x0, x1
    bl      SYM(mako_ccfg_kind_by_chain_id)
    cmp     x0, #0
    b.lt    .Lcc_ld_done
    cbz     x0, .Lcc_ld_m
    cmp     x0, #1
    b.eq    .Lcc_ld_s
    cmp     x0, #2
    b.eq    .Lcc_ld_d
    ADR_PAGE(x1, .Lccfg_zeronet)
    ADD_PAGEOFF(x1, .Lccfg_zeronet)
    b       .Lcc_ld_cp
.Lcc_ld_m:
    ADR_PAGE(x1, .Lccfg_mainnet)
    ADD_PAGEOFF(x1, .Lccfg_mainnet)
    b       .Lcc_ld_cp
.Lcc_ld_s:
    ADR_PAGE(x1, .Lccfg_sepolia)
    ADD_PAGEOFF(x1, .Lccfg_sepolia)
    b       .Lcc_ld_cp
.Lcc_ld_d:
    ADR_PAGE(x1, .Lccfg_devnet)
    ADD_PAGEOFF(x1, .Lccfg_devnet)
.Lcc_ld_cp:
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x19, #0]
    stp     x4, x5, [x19, #16]
    ldp     x2, x3, [x1, #32]
    ldp     x4, x5, [x1, #48]
    stp     x2, x3, [x19, #32]
    stp     x4, x5, [x19, #48]
    ldp     x2, x3, [x1, #64]
    ldp     x4, x5, [x1, #80]
    stp     x2, x3, [x19, #64]
    stp     x4, x5, [x19, #80]
    ldp     x2, x3, [x1, #96]
    ldp     x4, x5, [x1, #112]
    stp     x2, x3, [x19, #96]
    stp     x4, x5, [x19, #112]
    ldp     x2, x3, [x1, #128]
    ldp     x4, x5, [x1, #144]
    stp     x2, x3, [x19, #128]
    stp     x4, x5, [x19, #144]
    mov     x0, #MAKO_OK
.Lcc_ld_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ccfg_load

/* 8. i64 mako_ccfg_load_upgrades(MakoUpgSchedule *out, u64 chain_id)
 * Exact ChainConfig::upgrade_config() for all 4 networks (Zenith always None / UINT64_MAX). */
FN_BEGIN mako_ccfg_load_upgrades
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x1
    bl      SYM(mako_ccfg_kind_by_chain_id)
    cmp     x0, #0
    b.lt    .Lcc_lu_done
    cmp     x0, #MAKO_CCFG_KIND_DEVNET
    b.eq    .Lcc_lu_dev
    cmp     x0, #MAKO_CCFG_KIND_ZERONET
    b.eq    .Lcc_lu_zero
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_sched_init_chain)
    b       .Lcc_lu_done
.Lcc_lu_dev:
    movn    x2, #0
    stp     xzr, xzr, [x19, #0]                 /* regolith=0, canyon=0 */
    stp     xzr, xzr, [x19, #16]                /* delta=0, ecotone=0 */
    stp     xzr, xzr, [x19, #32]                /* fjord=0, granite=0 */
    stp     xzr, x2, [x19, #48]                 /* holocene=0, pectra_blob=None */
    stp     xzr, xzr, [x19, #64]                /* isthmus=0, jovian=0 */
    stp     xzr, x2, [x19, #80]                 /* azul=0, beryl=None */
    stp     x2, x2, [x19, #96]                  /* cobalt=None, denim=None */
    stp     x2, x2, [x19, #112]                 /* everest=None, zenith=None */
    mov     x0, #MAKO_OK
    b       .Lcc_lu_done
.Lcc_lu_zero:
    movz    x1, #0x7b2c
    movk    x1, #0x6a3c, lsl #16                /* 1782348588 */
    movn    x2, #0
    add     x3, x1, #300                        /* azul = 1782348888 */
    add     x4, x1, #600                        /* beryl = 1782349188 */
    stp     x1, x1, [x19, #0]                   /* regolith..canyon */
    stp     x1, x1, [x19, #16]                  /* delta..ecotone */
    stp     x1, x1, [x19, #32]                  /* fjord..granite */
    stp     x1, x2, [x19, #48]                  /* holocene, pectra_blob=None */
    stp     x1, x1, [x19, #64]                  /* isthmus, jovian */
    stp     x3, x4, [x19, #80]                  /* azul, beryl */
    stp     x2, x2, [x19, #96]                  /* cobalt..denim = None */
    stp     x2, x2, [x19, #112]                 /* everest..zenith = None */
    mov     x0, #MAKO_OK
.Lcc_lu_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ccfg_load_upgrades

/* 9. i64 mako_ccfg_zeronet_anchor(MakoGenesisAnchor *out)
 * Populates canonical 128B Base Zeronet (763360) genesis anchor. */
FN_BEGIN mako_ccfg_zeronet_anchor
    ADR_PAGE(x1, .Lccfg_zeronet_anchor)
    ADD_PAGEOFF(x1, .Lccfg_zeronet_anchor)
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ldp     x2, x3, [x1, #32]
    ldp     x4, x5, [x1, #48]
    stp     x2, x3, [x0, #32]
    stp     x4, x5, [x0, #48]
    ldp     x2, x3, [x1, #64]
    ldp     x4, x5, [x1, #80]
    stp     x2, x3, [x0, #64]
    stp     x4, x5, [x0, #80]
    ldp     x2, x3, [x1, #96]
    ldp     x4, x5, [x1, #112]
    stp     x2, x3, [x0, #96]
    stp     x4, x5, [x0, #112]
    mov     x0, #MAKO_OK
    ret
FN_END mako_ccfg_zeronet_anchor

/* 10. i64 mako_ccfg_unsafe_signer(u8 out20[20], u64 chain_id)
 * Writes canonical unsafe_block_signer for Mainnet/Sepolia/Zeronet; Devnet/other -> NOT_FOUND. */
FN_BEGIN mako_ccfg_unsafe_signer
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x0, x1
    bl      SYM(mako_ccfg_kind_by_chain_id)
    cmp     x0, #0
    b.lt    .Lcc_us_done
    cbz     x0, .Lcc_us_m
    cmp     x0, #1
    b.eq    .Lcc_us_s
    cmp     x0, #3
    b.eq    .Lcc_us_z
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lcc_us_done
.Lcc_us_m:
    ADR_PAGE(x1, .Lccfg_signer_mainnet)
    ADD_PAGEOFF(x1, .Lccfg_signer_mainnet)
    b       .Lcc_us_cp
.Lcc_us_s:
    ADR_PAGE(x1, .Lccfg_signer_sepolia)
    ADD_PAGEOFF(x1, .Lccfg_signer_sepolia)
    b       .Lcc_us_cp
.Lcc_us_z:
    ADR_PAGE(x1, .Lccfg_signer_zeronet)
    ADD_PAGEOFF(x1, .Lccfg_signer_zeronet)
.Lcc_us_cp:
    ldp     x2, x3, [x1, #0]
    ldr     w4, [x1, #16]
    stp     x2, x3, [x19, #0]
    str     w4, [x19, #16]
    mov     x0, #MAKO_OK
.Lcc_us_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ccfg_unsafe_signer

/* 11. i64 mako_ccfg_activation_admin(u8 out20[20], u64 chain_id, u64 upgrade_id)
 * Exact ChainConfig::activation_admin_address_for_upgrade_by_chain_id (Beryl/Cobalt, 4 chains). */
FN_BEGIN mako_ccfg_activation_admin
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    cmp     x2, #MAKO_SCHED_UPG_BERYL
    b.eq    .Lcc_aa_ok_upg
    cmp     x2, #MAKO_SCHED_UPG_COBALT
    b.ne    .Lcc_aa_nf
.Lcc_aa_ok_upg:
    mov     x0, x1
    bl      SYM(mako_ccfg_kind_by_chain_id)
    cmp     x0, #0
    b.lt    .Lcc_aa_done
    cbz     x0, .Lcc_aa_m
    cmp     x0, #1
    b.eq    .Lcc_aa_s
    cmp     x0, #2
    b.eq    .Lcc_aa_d
    ADR_PAGE(x1, .Lccfg_admin_zeronet)
    ADD_PAGEOFF(x1, .Lccfg_admin_zeronet)
    b       .Lcc_aa_cp
.Lcc_aa_m:
    ADR_PAGE(x1, .Lccfg_admin_mainnet)
    ADD_PAGEOFF(x1, .Lccfg_admin_mainnet)
    b       .Lcc_aa_cp
.Lcc_aa_s:
    ADR_PAGE(x1, .Lccfg_admin_sepolia)
    ADD_PAGEOFF(x1, .Lccfg_admin_sepolia)
    b       .Lcc_aa_cp
.Lcc_aa_d:
    ADR_PAGE(x1, .Lccfg_admin_devnet)
    ADD_PAGEOFF(x1, .Lccfg_admin_devnet)
.Lcc_aa_cp:
    ldp     x2, x3, [x1, #0]
    ldr     w4, [x1, #16]
    stp     x2, x3, [x19, #0]
    str     w4, [x19, #16]
    mov     x0, #MAKO_OK
    b       .Lcc_aa_done
.Lcc_aa_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lcc_aa_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ccfg_activation_admin

/* 12. i64 mako_ccfg_validate_beryl_admin(u64 beryl_ts, u64 has_admin, const u8 admin20[20])
 * Exact BaseChainSpec::validate_beryl_activation_admin: Beryl requires non-zero admin. */
FN_BEGIN mako_ccfg_validate_beryl_admin
    movn    x3, #0
    cmp     x0, x3
    b.eq    .Lcc_vba_ok
    cbz     x1, .Lcc_vba_err
    ldp     x4, x5, [x2, #0]
    ldr     w6, [x2, #16]
    orr     x4, x4, x5
    orr     x4, x4, x6
    cbz     x4, .Lcc_vba_err
.Lcc_vba_ok:
    mov     x0, #MAKO_OK
    ret
.Lcc_vba_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ccfg_validate_beryl_admin

/* 13. i64 mako_ccfg_fee_params_validate(const MakoFeeParams *fp)
 * Checks denom, elasticity, and canyon_denom are non-zero and fit in u32. */
FN_BEGIN mako_ccfg_fee_params_validate
    ldp     x1, x2, [x0, #CCFG_FP_DENOM]
    ldr     x3, [x0, #CCFG_FP_DENOM_CANYON]
    cbz     x1, .Lcc_fpv_err
    cbz     x2, .Lcc_fpv_err
    cbz     x3, .Lcc_fpv_err
    orr     x4, x1, x2
    orr     x4, x4, x3
    lsr     x4, x4, #32
    cbnz    x4, .Lcc_fpv_err
    mov     x0, #MAKO_OK
    ret
.Lcc_fpv_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ccfg_fee_params_validate

/* 14. i64 mako_ccfg_fee_params_resolve(MakoFeeParams *out, const MakoFeeParams *info, u64 chain_id)
 * Resolves optional FeeInfo fields against chain FeeConfig defaults (Sepolia elast=10, else 6;
 * denom=50; canyon=250) and validates non-zero u32 bounds. */
FN_BEGIN mako_ccfg_fee_params_resolve
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* Chain defaults: denom=50, elast=(chain_id==84532 ? 10 : 6), canyon=250 */
    movz    x3, #0x4a34
    movk    x3, #0x0001, lsl #16                /* 84532 */
    mov     x4, #50
    mov     x5, #6
    mov     x6, #10
    cmp     x2, x3
    csel    x5, x6, x5, eq
    mov     x6, #250
    /* Apply FeeInfo overrides per CCFG_FP_FLAGS */
    ldr     x7, [x20, #CCFG_FP_FLAGS]
    tst     x7, #MAKO_CCFG_FP_HAS_DENOM
    b.eq    .Lcc_fpr_e
    ldr     x4, [x20, #CCFG_FP_DENOM]
.Lcc_fpr_e:
    tst     x7, #MAKO_CCFG_FP_HAS_ELAST
    b.eq    .Lcc_fpr_c
    ldr     x5, [x20, #CCFG_FP_ELAST]
.Lcc_fpr_c:
    tst     x7, #MAKO_CCFG_FP_HAS_CANYON
    b.eq    .Lcc_fpr_w
    ldr     x6, [x20, #CCFG_FP_DENOM_CANYON]
.Lcc_fpr_w:
    mov     x8, #7
    stp     x4, x5, [x19, #CCFG_FP_DENOM]
    stp     x6, x8, [x19, #CCFG_FP_DENOM_CANYON]
    mov     x0, x19
    bl      SYM(mako_ccfg_fee_params_validate)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ccfg_fee_params_resolve

/* 15. i64 mako_ccfg_check_ecotone_scalar(const u8 scalar32[32])
 * Exact RollupConfig::check_ecotone_l1_system_config_scalar:
 *   ver 0 -> bytes[1..28] == 0; ver 1 -> bytes[1..24] == 0; ver >= 2 -> INVALID. */
FN_BEGIN mako_ccfg_check_ecotone_scalar
    ldrb    w1, [x0, #0]
    cmp     w1, #1
    b.hi    .Lcc_ces_err
    ldr     x2, [x0, #0]
    lsr     x2, x2, #8                          /* bytes 1..7 */
    ldp     x3, x4, [x0, #8]                    /* bytes 8..23 */
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    w1, .Lcc_ces_chk                    /* ver 1: done at byte 23 */
    ldr     w5, [x0, #24]                       /* ver 0: also bytes 24..27 */
    orr     x2, x2, x5
.Lcc_ces_chk:
    cbnz    x2, .Lcc_ces_err
    mov     x0, #MAKO_OK
    ret
.Lcc_ces_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ccfg_check_ecotone_scalar

/* 16. i64 mako_ccfg_validate_config(const MakoChainCfg *cfg)
 * Validates structural invariants of MakoChainCfg. */
FN_BEGIN mako_ccfg_validate_config
    ldp     x1, x2, [x0, #CCFG_CHAIN_ID]        /* chain_id, l1_chain_id */
    cbz     x1, .Lcc_vc_err
    cbz     x2, .Lcc_vc_err
    ldp     x1, x2, [x0, #CCFG_GENESIS_KIND]    /* kind, block_time */
    cmp     x1, #MAKO_CCFG_KIND_COUNT
    b.hs    .Lcc_vc_err
    cbz     x2, .Lcc_vc_err
    ldp     x1, x2, [x0, #CCFG_SEQ_WINDOW]      /* seq_window, max_seq_drift */
    cbz     x1, .Lcc_vc_err
    cbz     x2, .Lcc_vc_err
    ldp     x1, x2, [x0, #CCFG_CHAN_TIMEOUT]    /* chan_timeout, elasticity */
    cbz     x1, .Lcc_vc_err
    cbz     x2, .Lcc_vc_err
    ldp     x3, x4, [x0, #CCFG_DENOM]           /* denom, denom_canyon */
    cbz     x3, .Lcc_vc_err
    cbz     x4, .Lcc_vc_err
    orr     x5, x2, x3
    orr     x5, x5, x4
    lsr     x5, x5, #32
    cbnz    x5, .Lcc_vc_err
    ldr     x1, [x0, #CCFG_GEN_GAS_LIMIT]
    cbz     x1, .Lcc_vc_err
    ldr     x2, [x0, #CCFG_GEN_SCALAR_VER]
    cmp     x2, #1
    b.hi    .Lcc_vc_err
    mov     x0, #MAKO_OK
    ret
.Lcc_vc_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ccfg_validate_config

/* 17. u64 mako_ccfg_genesis_hdr_flags(const MakoUpgSchedule *sched, u64 gen_ts, u64 has_base_fee)
 * Maps cascading upgrade activation at genesis timestamp to MakoHeader HDR_FLAGS bitmask. */
FN_BEGIN mako_ccfg_genesis_hdr_flags
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                             /* sched */
    mov     x20, x1                             /* gen_ts */
    cmp     x2, #0
    cset    x21, ne                             /* bit 0: HDR_FLAG_BASE_FEE */
    mov     x0, x19
    mov     x1, #MAKO_SCHED_UPG_CANYON
    mov     x2, x20
    bl      SYM(mako_sched_is_active_cascading)
    cbz     x0, .Lcc_ghf_eco
    orr     x21, x21, #HDR_FLAG_WITHDRAWALS
.Lcc_ghf_eco:
    mov     x0, x19
    mov     x1, #MAKO_SCHED_UPG_ECOTONE
    mov     x2, x20
    bl      SYM(mako_sched_is_active_cascading)
    cbz     x0, .Lcc_ghf_ist
    orr     x21, x21, #(HDR_FLAG_BLOB_GAS | HDR_FLAG_EXCESS_BLOB | HDR_FLAG_BEACON_ROOT)
.Lcc_ghf_ist:
    mov     x0, x19
    mov     x1, #MAKO_SCHED_UPG_ISTHMUS
    mov     x2, x20
    bl      SYM(mako_sched_is_active_cascading)
    cbz     x0, .Lcc_ghf_done
    orr     x21, x21, #HDR_FLAG_REQUESTS_HASH
.Lcc_ghf_done:
    mov     x0, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ccfg_genesis_hdr_flags

/* 18. u64 mako_ccfg_is_zero32(const u8 p[32])
 * Constant-time check that all 32 bytes at p are zero (returns 1 or 0). */
FN_BEGIN mako_ccfg_is_zero32
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_ccfg_is_zero32

/* 19. u64 mako_ccfg_is_zero256(const u8 p[256])
 * Constant-time unrolled check that a 256-byte logsBloom is all zero (returns 1 or 0). */
FN_BEGIN mako_ccfg_is_zero256
    ldp     x1, x2, [x0, #0]
    orr     x1, x1, x2
    ldp     x2, x3, [x0, #16]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #32]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #48]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #64]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #80]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #96]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #112]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #128]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #144]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #160]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #176]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #192]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #208]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #224]
    orr     x1, x1, x2
    orr     x1, x1, x3
    ldp     x2, x3, [x0, #240]
    orr     x1, x1, x2
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_ccfg_is_zero256

/* 20. i64 mako_ccfg_expected_hdr_flags(const MakoGenHdrSpec *spec)
 * Validates MakoGenHdrSpec invariants and derives expected MakoHeader HDR_FLAGS (0..0x3f)
 * or returns MAKO_ERR_INVALID. */
FN_BEGIN mako_ccfg_expected_hdr_flags
    ldr     x1, [x0, #GHDR_GAS_LIMIT]
    cbz     x1, .Lcc_ehf_err
    ldr     x2, [x0, #GHDR_FLAGS]
    bic     x3, x2, #0x3f
    cbnz    x3, .Lcc_ehf_err
    ldr     x3, [x0, #GHDR_EXTRA_LEN]
    cmp     x3, #32
    b.hi    .Lcc_ehf_err
    /* Monotonic fork hierarchy: JOVIAN=>ISTHMUS=>ECOTONE=>CANYON, HAS_PASSER=>ISTHMUS */
    tst     x2, #MAKO_GHDR_JOVIAN
    b.eq    .Lcc_ehf_c1
    tst     x2, #MAKO_GHDR_ISTHMUS
    b.eq    .Lcc_ehf_err
    cmp     x3, #17
    b.ne    .Lcc_ehf_err
.Lcc_ehf_c1:
    tst     x2, #MAKO_GHDR_HAS_PASSER
    b.eq    .Lcc_ehf_c2
    tst     x2, #MAKO_GHDR_ISTHMUS
    b.eq    .Lcc_ehf_err
.Lcc_ehf_c2:
    tst     x2, #MAKO_GHDR_ISTHMUS
    b.eq    .Lcc_ehf_c3
    tst     x2, #MAKO_GHDR_ECOTONE
    b.eq    .Lcc_ehf_err
.Lcc_ehf_c3:
    tst     x2, #MAKO_GHDR_ECOTONE
    b.eq    .Lcc_ehf_map
    tst     x2, #MAKO_GHDR_CANYON
    b.eq    .Lcc_ehf_err
.Lcc_ehf_map:
    and     x0, x2, #(MAKO_GHDR_HAS_BASE_FEE | MAKO_GHDR_CANYON)
    tst     x2, #MAKO_GHDR_ECOTONE
    b.eq    .Lcc_ehf_m2
    orr     x0, x0, #(HDR_FLAG_BLOB_GAS | HDR_FLAG_EXCESS_BLOB | HDR_FLAG_BEACON_ROOT)
.Lcc_ehf_m2:
    tst     x2, #MAKO_GHDR_ISTHMUS
    b.eq    .Lcc_ehf_ret
    orr     x0, x0, #HDR_FLAG_REQUESTS_HASH
.Lcc_ehf_ret:
    ret
.Lcc_ehf_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ccfg_expected_hdr_flags

/* 21. i64 mako_ccfg_build_genesis_header(MakoHeader *out, const MakoGenHdrSpec *spec)
 * Builds canonical Base genesis block header per BaseChainSpec::make_genesis_header. */
FN_BEGIN mako_ccfg_build_genesis_header
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                             /* out */
    mov     x20, x1                             /* spec */
    mov     x0, x20
    bl      SYM(mako_ccfg_expected_hdr_flags)
    cmp     x0, #0
    b.lt    .Lcc_bgh_ret
    mov     x21, x0                             /* hdr_flags */
    ldr     x22, [x20, #GHDR_FLAGS]             /* spec_flags */
    mov     x0, x19
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    str     x21, [x19, #HDR_FLAGS]
    ldp     x1, x2, [x20, #GHDR_TIMESTAMP]      /* ts, gas_limit */
    str     x2, [x19, #HDR_GAS_LIMIT]
    str     x1, [x19, #HDR_TIMESTAMP]
    ldp     x1, x2, [x20, #GHDR_EXTRA_PTR]      /* extra_ptr, extra_len */
    stp     x1, x2, [x19, #HDR_EXTRA_DATA]
    ldp     x1, x2, [x20, #GHDR_COINBASE]
    ldr     w3, [x20, #(GHDR_COINBASE + 16)]
    stp     x1, x2, [x19, #HDR_BENEFICIARY]
    str     w3, [x19, #(HDR_BENEFICIARY + 16)]
    ldp     x1, x2, [x20, #GHDR_STATE_ROOT]
    ldp     x3, x4, [x20, #(GHDR_STATE_ROOT + 16)]
    stp     x1, x2, [x19, #HDR_STATE_ROOT]
    stp     x3, x4, [x19, #(HDR_STATE_ROOT + 16)]
    add     x0, x19, #HDR_OMMERS_HASH
    bl      SYM(mako_empty_ommers_hash)
    add     x0, x19, #HDR_TXS_ROOT
    bl      SYM(mako_empty_root_hash)
    add     x0, x19, #HDR_RECEIPTS_ROOT
    bl      SYM(mako_empty_root_hash)
    tst     x22, #MAKO_GHDR_HAS_BASE_FEE
    b.eq    .Lcc_bgh_can
    ldr     x1, [x20, #GHDR_BASE_FEE]
    str     x1, [x19, #HDR_BASE_FEE]
.Lcc_bgh_can:
    tst     x22, #MAKO_GHDR_CANYON
    b.eq    .Lcc_bgh_ok
    tst     x22, #MAKO_GHDR_HAS_PASSER
    b.ne    .Lcc_bgh_passer
    add     x0, x19, #HDR_WITHDRAWALS_ROOT
    bl      SYM(mako_empty_root_hash)
    b       .Lcc_bgh_ist
.Lcc_bgh_passer:
    ldp     x1, x2, [x20, #GHDR_PASSER_ROOT]
    ldp     x3, x4, [x20, #(GHDR_PASSER_ROOT + 16)]
    stp     x1, x2, [x19, #HDR_WITHDRAWALS_ROOT]
    stp     x3, x4, [x19, #(HDR_WITHDRAWALS_ROOT + 16)]
.Lcc_bgh_ist:
    tst     x22, #MAKO_GHDR_ISTHMUS
    b.eq    .Lcc_bgh_ok
    add     x0, x19, #HDR_REQUESTS_HASH
    bl      SYM(mako_empty_requests_hash)
.Lcc_bgh_ok:
    mov     x0, #MAKO_OK
.Lcc_bgh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ccfg_build_genesis_header

/* 22. i64 mako_ccfg_seal_genesis_header(u8 out_hash[32], MakoHeader *hdr,
 *       u8 *rlp_buf, u64 rlp_cap, u8 *scratch, u64 scratch_cap) -> MAKO_OK or err.
 * RLP-encodes hdr, hashes via keccak256 into hdr->hash and out_hash. */
FN_BEGIN mako_ccfg_seal_genesis_header
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                             /* out_hash */
    mov     x20, x1                             /* hdr */
    mov     x21, x2                             /* rlp_buf */
    /* mako_header_encode(rlp_buf, rlp_cap, hdr, scratch, scratch_cap) */
    mov     x0, x2
    mov     x1, x3
    mov     x2, x20
    mov     x3, x4
    mov     x4, x5
    bl      SYM(mako_header_encode)
    cmp     x0, #0
    b.lt    .Lcc_sgh_ret
    mov     x2, x0                              /* enc_len */
    mov     x0, x19                             /* out_hash */
    mov     x1, x21                             /* rlp_buf */
    bl      SYM(mako_keccak256)
    add     x5, x20, #HDR_HASH
    ldp     x1, x2, [x19, #0]
    ldp     x3, x4, [x19, #16]
    stp     x1, x2, [x5, #0]
    stp     x3, x4, [x5, #16]
    mov     x0, #MAKO_OK
.Lcc_sgh_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ccfg_seal_genesis_header

/* 23. i64 mako_ccfg_validate_genesis_core(const MakoHeader *hdr, const MakoGenHdrSpec *spec)
 * Validates core invariant fields of a genesis MakoHeader against spec. */
FN_BEGIN mako_ccfg_validate_genesis_core
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ldr     x2, [x19, #HDR_NUMBER]
    cbnz    x2, .Lcc_vgc_err
    ldr     x2, [x19, #HDR_GAS_USED]
    cbnz    x2, .Lcc_vgc_err
    ldr     x2, [x19, #HDR_NONCE]
    cbnz    x2, .Lcc_vgc_err
    ldr     x2, [x19, #HDR_GAS_LIMIT]
    ldr     x3, [x20, #GHDR_GAS_LIMIT]
    cmp     x2, x3
    b.ne    .Lcc_vgc_err
    ldr     x2, [x19, #HDR_TIMESTAMP]
    ldr     x3, [x20, #GHDR_TIMESTAMP]
    cmp     x2, x3
    b.ne    .Lcc_vgc_err
    add     x0, x19, #HDR_PARENT_HASH
    bl      SYM(mako_ccfg_is_zero32)
    cbz     x0, .Lcc_vgc_err
    add     x0, x19, #HDR_MIX_HASH
    bl      SYM(mako_ccfg_is_zero32)
    cbz     x0, .Lcc_vgc_err
    add     x0, x19, #HDR_DIFFICULTY
    bl      SYM(mako_ccfg_is_zero32)
    cbz     x0, .Lcc_vgc_err
    add     x0, x19, #HDR_OMMERS_HASH
    bl      SYM(mako_is_empty_ommers_hash)
    cbz     x0, .Lcc_vgc_err
    add     x0, x19, #HDR_TXS_ROOT
    bl      SYM(mako_is_empty_root_hash)
    cbz     x0, .Lcc_vgc_err
    add     x0, x19, #HDR_RECEIPTS_ROOT
    bl      SYM(mako_is_empty_root_hash)
    cbz     x0, .Lcc_vgc_err
    add     x0, x19, #HDR_BENEFICIARY
    add     x1, x20, #GHDR_COINBASE
    bl      SYM(mako_addr_eq)
    cbz     x0, .Lcc_vgc_err
    add     x0, x19, #HDR_STATE_ROOT
    add     x1, x20, #GHDR_STATE_ROOT
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lcc_vgc_err
    add     x0, x19, #HDR_BLOOM
    bl      SYM(mako_ccfg_is_zero256)
    cbz     x0, .Lcc_vgc_err
    mov     x0, #MAKO_OK
    b       .Lcc_vgc_ret
.Lcc_vgc_err:
    mov     x0, #MAKO_ERR_INVALID
.Lcc_vgc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ccfg_validate_genesis_core

/* 24. i64 mako_ccfg_validate_genesis_header(const MakoHeader *hdr, const MakoGenHdrSpec *spec)
 * Full canonical Base genesis header validator (core invariants + fork-specific fields). */
FN_BEGIN mako_ccfg_validate_genesis_header
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x20
    bl      SYM(mako_ccfg_expected_hdr_flags)
    cmp     x0, #0
    b.lt    .Lcc_vgh_err
    ldr     x2, [x19, #HDR_FLAGS]
    cmp     x2, x0
    b.ne    .Lcc_vgh_err
    ldr     x2, [x19, #(HDR_EXTRA_DATA + 8)]
    ldr     x3, [x20, #GHDR_EXTRA_LEN]
    cmp     x2, x3
    b.ne    .Lcc_vgh_err
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ccfg_validate_genesis_core)
    cbnz    x0, .Lcc_vgh_err
    ldr     x21, [x20, #GHDR_FLAGS]
    tst     x21, #MAKO_GHDR_HAS_BASE_FEE
    b.eq    .Lcc_vgh_can
    ldr     x2, [x19, #HDR_BASE_FEE]
    ldr     x3, [x20, #GHDR_BASE_FEE]
    cmp     x2, x3
    b.ne    .Lcc_vgh_err
.Lcc_vgh_can:
    tst     x21, #MAKO_GHDR_CANYON
    b.eq    .Lcc_vgh_ok
    tst     x21, #MAKO_GHDR_HAS_PASSER
    b.ne    .Lcc_vgh_passer
    add     x0, x19, #HDR_WITHDRAWALS_ROOT
    bl      SYM(mako_is_empty_root_hash)
    cbz     x0, .Lcc_vgh_err
    b       .Lcc_vgh_eco
.Lcc_vgh_passer:
    add     x0, x19, #HDR_WITHDRAWALS_ROOT
    add     x1, x20, #GHDR_PASSER_ROOT
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lcc_vgh_err
.Lcc_vgh_eco:
    tst     x21, #MAKO_GHDR_ECOTONE
    b.eq    .Lcc_vgh_ok
    ldp     x2, x3, [x19, #HDR_BLOB_GAS_USED]   /* blob_gas_used, excess_blob_gas */
    orr     x2, x2, x3
    cbnz    x2, .Lcc_vgh_err
    add     x0, x19, #HDR_BEACON_ROOT
    bl      SYM(mako_ccfg_is_zero32)
    cbz     x0, .Lcc_vgh_err
    tst     x21, #MAKO_GHDR_ISTHMUS
    b.eq    .Lcc_vgh_ok
    add     x0, x19, #HDR_REQUESTS_HASH
    bl      SYM(mako_is_empty_requests_hash)
    cbz     x0, .Lcc_vgh_err
.Lcc_vgh_ok:
    mov     x0, #MAKO_OK
    b       .Lcc_vgh_ret
.Lcc_vgh_err:
    mov     x0, #MAKO_ERR_INVALID
.Lcc_vgh_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ccfg_validate_genesis_header
