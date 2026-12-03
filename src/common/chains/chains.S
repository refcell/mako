/* Base Mainnet (8453), Base Sepolia (84532), and Devnet (901 / 84538453) chainspecs
 * and hardfork activation tables (Bedrock..Denim 200ms blocks) in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_chainspec_mainnet)
SYM(mako_chainspec_mainnet):
    .quad 8453                      /* chain_id */
    .quad 1                         /* l1_chain_id */
    .quad MAKO_L2_BLOCK_MS          /* post-Denim 200ms block cadence */
    .quad MAKO_L2_SEAL_MS           /* 150ms seal deadline */
    .quad 3600                      /* seq_window_size */
    .quad 600                       /* max_sequencer_drift */
    .quad 300                       /* channel_timeout */
    .quad 6                         /* eip1559_elasticity */
    .quad 50                        /* eip1559_denominator */
    .quad 250                       /* eip1559_denominator_canyon */
    .quad 17481768                  /* genesis_l1_number */
    .quad 1686789347                /* genesis_l2_time */
    .quad 30000000                  /* genesis_gas_limit */
    /* Upgrades 0..13 (Bedrock..Denim) from base/base crates/common/chains/src/config.rs */
    .quad 0                         /* 0: Bedrock */
    .quad 1686789347                /* 1: Regolith */
    .quad 1704992401                /* 2: Canyon */
    .quad 1708560000                /* 3: Delta */
    .quad 1710374401                /* 4: Ecotone */
    .quad 1720627201                /* 5: Fjord */
    .quad 1726070401                /* 6: Granite */
    .quad 1736445601                /* 7: Holocene */
    .quad 1746806401                /* 8: Isthmus */
    .quad 1764691201                /* 9: Jovian */
    .quad 1779991200                /* 10: Azul */
    .quad 1782410400                /* 11: Beryl */
    .quad 1790791200                /* 12: Cobalt */
    .quad 1793901600                /* 13: Denim (200ms blocks) */
    /* batch_inbox_address: 0xff00000000000000000000000000000000008453 */
    .byte 0xff,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x84,0x53
    /* deposit_contract_address: 0x49048044d57e1c92a77f79988d21fa8faf74e97e */
    .byte 0x49,0x04,0x80,0x44,0xd5,0x7e,0x1c,0x92,0xa7,0x7f
    .byte 0x79,0x98,0x8d,0x21,0xfa,0x8f,0xaf,0x74,0xe9,0x7e

.p2align 3
.globl SYM(mako_chainspec_sepolia)
SYM(mako_chainspec_sepolia):
    .quad 84532                     /* chain_id */
    .quad 11155111                  /* l1_chain_id */
    .quad MAKO_L2_BLOCK_MS
    .quad MAKO_L2_SEAL_MS
    .quad 3600
    .quad 600
    .quad 300
    .quad 10                        /* eip1559_elasticity */
    .quad 50                        /* eip1559_denominator */
    .quad 250                       /* eip1559_denominator_canyon */
    .quad 4370868                   /* genesis_l1_number */
    .quad 1695768288                /* genesis_l2_time */
    .quad 25000000                  /* genesis_gas_limit */
    .quad 0                         /* 0: Bedrock */
    .quad 1695768288                /* 1: Regolith */
    .quad 1699981200                /* 2: Canyon */
    .quad 1703203200                /* 3: Delta */
    .quad 1708534800                /* 4: Ecotone */
    .quad 1716998400                /* 5: Fjord */
    .quad 1723478400                /* 6: Granite */
    .quad 1732633200                /* 7: Holocene */
    .quad 1744905600                /* 8: Isthmus */
    .quad 1763568001                /* 9: Jovian */
    .quad 1776708000                /* 10: Azul */
    .quad 1781805600                /* 11: Beryl */
    .quad 1790186400                /* 12: Cobalt */
    .quad 1792605600                /* 13: Denim (200ms blocks) */
    /* batch_inbox_address: 0xff00000000000000000000000000000000084532 */
    .byte 0xff,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x45,0x32
    /* deposit_contract_address: 0x49f53e41452c74589e85ca1677426ba426459e85 */
    .byte 0x49,0xf5,0x3e,0x41,0x45,0x2c,0x74,0x58,0x9e,0x85
    .byte 0xca,0x16,0x77,0x42,0x6b,0xa4,0x26,0x45,0x9e,0x85

.p2align 3
.globl SYM(mako_chainspec_devnet901)
SYM(mako_chainspec_devnet901):
    .quad 901                       /* chain_id */
    .quad 900                       /* l1_chain_id */
    .quad MAKO_L2_BLOCK_MS          /* native 200ms blocks from genesis */
    .quad MAKO_L2_SEAL_MS           /* 150ms seal */
    .quad 3600
    .quad 600
    .quad 300
    .quad 6
    .quad 50
    .quad 250
    .quad 0
    .quad 0
    .quad 30000000
    .quad 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .zero 40

.p2align 3
.globl SYM(mako_chainspec_devnet_base)
SYM(mako_chainspec_devnet_base):
    .quad 84538453                  /* base/base Devnet chain_id */
    .quad 1337                      /* l1_chain_id */
    .quad MAKO_L2_BLOCK_MS
    .quad MAKO_L2_SEAL_MS
    .quad 3600
    .quad 600
    .quad 300
    .quad 6
    .quad 50
    .quad 250
    .quad 0
    .quad 0
    .quad 30000000
    .quad 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    .zero 40

/* const MakoChainSpec *mako_chain_by_id(u64 chain_id) -> ptr or NULL (0). */
FN_BEGIN mako_chain_by_id
    movz    x1, #8453
    cmp     x0, x1
    b.eq    .Lcb_mainnet
    movz    x1, #0x4a34             /* 84532 = 0x14a34 */
    movk    x1, #0x0001, lsl #16
    cmp     x0, x1
    b.eq    .Lcb_sepolia
    movz    x1, #901
    cmp     x0, x1
    b.eq    .Lcb_dev901
    movz    x1, #0xf455             /* 84538453 = 0x0509f455 */
    movk    x1, #0x0509, lsl #16
    cmp     x0, x1
    b.eq    .Lcb_devbase
    mov     x0, #0
    ret
.Lcb_mainnet:
    ADR_PAGE(x0, SYM(mako_chainspec_mainnet))
    ADD_PAGEOFF(x0, SYM(mako_chainspec_mainnet))
    ret
.Lcb_sepolia:
    ADR_PAGE(x0, SYM(mako_chainspec_sepolia))
    ADD_PAGEOFF(x0, SYM(mako_chainspec_sepolia))
    ret
.Lcb_dev901:
    ADR_PAGE(x0, SYM(mako_chainspec_devnet901))
    ADD_PAGEOFF(x0, SYM(mako_chainspec_devnet901))
    ret
.Lcb_devbase:
    ADR_PAGE(x0, SYM(mako_chainspec_devnet_base))
    ADD_PAGEOFF(x0, SYM(mako_chainspec_devnet_base))
    ret
FN_END mako_chain_by_id

/* u64 mako_chain_upgrade_timestamp(const MakoChainSpec *spec, u64 upg_id) -> ts or -1. */
FN_BEGIN mako_chain_upgrade_timestamp
    cmp     x1, #MAKO_UPG_COUNT
    b.hs    .Lcut_never
    add     x2, x0, #CSPEC_UPGRADES
    ldr     x0, [x2, x1, lsl #3]
    ret
.Lcut_never:
    mov     x0, #-1
    ret
FN_END mako_chain_upgrade_timestamp

/* u64 mako_chain_is_upgrade_active(const MakoChainSpec *spec, u64 upg_id, u64 ts) -> 0|1. */
FN_BEGIN mako_chain_is_upgrade_active
    cmp     x1, #MAKO_UPG_COUNT
    b.hs    .Lcua_no
    add     x3, x0, #CSPEC_UPGRADES
    ldr     x4, [x3, x1, lsl #3]
    cmp     x2, x4
    cset    x0, hs
    ret
.Lcua_no:
    mov     x0, #0
    ret
FN_END mako_chain_is_upgrade_active

/* u64 mako_chain_is_upgrade_activation(const MakoChainSpec *spec, u64 upg_id,
 *                                      u64 ts, u64 parent_ts) -> 1 iff boundary crossed. */
FN_BEGIN mako_chain_is_upgrade_activation
    cmp     x1, #MAKO_UPG_COUNT
    b.hs    .Lcuact_no
    add     x4, x0, #CSPEC_UPGRADES
    ldr     x5, [x4, x1, lsl #3]
    cmp     x2, x5
    cset    x6, hs                  /* ts >= act */
    cmp     x3, x5
    cset    x7, lo                  /* parent_ts < act */
    and     x0, x6, x7
    ret
.Lcuact_no:
    mov     x0, #0
    ret
FN_END mako_chain_is_upgrade_activation

/* u64 mako_chain_active_upgrade(const MakoChainSpec *spec, u64 ts) -> highest upg 0..13. */
FN_BEGIN mako_chain_active_upgrade
    add     x2, x0, #CSPEC_UPGRADES
    mov     x3, #(MAKO_UPG_COUNT - 1)
.Lcau_loop:
    cbz     x3, .Lcau_ret
    ldr     x4, [x2, x3, lsl #3]
    cmp     x1, x4
    b.hs    .Lcau_ret
    sub     x3, x3, #1
    b       .Lcau_loop
.Lcau_ret:
    mov     x0, x3
    ret
FN_END mako_chain_active_upgrade

/* u64 mako_chain_block_time_ms(const MakoChainSpec *spec, u64 ts) -> 200 post-Denim else 2000. */
FN_BEGIN mako_chain_block_time_ms
    ldr     x2, [x0, #(CSPEC_UPGRADES + MAKO_UPG_DENIM * 8)]
    ldr     x3, [x0, #CSPEC_BLOCK_TIME_MS]
    mov     x4, #2000
    cmp     x1, x2
    csel    x0, x3, x4, hs
    ret
FN_END mako_chain_block_time_ms

/* u64 mako_chain_eip1559_denom(const MakoChainSpec *spec, u64 ts) -> denom (50 or 250). */
FN_BEGIN mako_chain_eip1559_denom
    ldr     x2, [x0, #(CSPEC_UPGRADES + MAKO_UPG_CANYON * 8)]
    ldr     x3, [x0, #CSPEC_DENOM_CANYON]
    ldr     x4, [x0, #CSPEC_DENOM]
    cmp     x1, x2
    csel    x0, x3, x4, hs
    ret
FN_END mako_chain_eip1559_denom

/* u64 mako_chain_eth_spec_id(u64 upg_id) -> 0=Merge,1=Shanghai,2=Cancun,3=Prague,4=Osaka. */
FN_BEGIN mako_chain_eth_spec_id
    cmp     x0, #MAKO_UPG_CANYON
    b.lo    .Les_merge
    cmp     x0, #MAKO_UPG_ECOTONE
    b.lo    .Les_shanghai
    cmp     x0, #MAKO_UPG_ISTHMUS
    b.lo    .Les_cancun
    cmp     x0, #MAKO_UPG_AZUL
    b.lo    .Les_prague
    mov     x0, #4
    ret
.Les_merge:
    mov     x0, #0
    ret
.Les_shanghai:
    mov     x0, #1
    ret
.Les_cancun:
    mov     x0, #2
    ret
.Les_prague:
    mov     x0, #3
    ret
FN_END mako_chain_eth_spec_id
