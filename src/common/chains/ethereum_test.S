/* Unit & spec vector tests for src/common/chains/ethereum.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.Lmainnet_deposit:
    .byte 0x00,0x00,0x00,0x00,0x21,0x9a,0xb5,0x40,0x35,0x6c
    .byte 0xbb,0x83,0x9c,0xbe,0x05,0x30,0x3d,0x77,0x05,0xfa
.Lsepolia_deposit:
    .byte 0x7f,0x02,0xc3,0xe3,0xc9,0x8b,0x13,0x30,0x55,0xb8
    .byte 0xb3,0x48,0xb2,0xac,0x62,0x56,0x69,0xed,0x29,0x5d

.text

FN_BEGIN mako_test_ethereum_l1_configs
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32]=ts_out(8B), [sp,#40]=excess_out(8B), [sp,#48..#79]=addr20(32B) */

    /* 1. Known vs unknown L1 chains (matches base-ref config.rs tests). */
    mov     x0, #MAKO_ETH_L1_MAINNET_ID
    bl      SYM(mako_eth_l1_is_known)
    cmp     x0, #1
    b.ne    .Lfail

    movz    x0, #0x36a7
    movk    x0, #0x00aa, lsl #16    /* 11155111 Sepolia */
    bl      SYM(mako_eth_l1_is_known)
    cmp     x0, #1
    b.ne    .Lfail

    movz    x0, #0x4268             /* 17000 Holesky */
    bl      SYM(mako_eth_l1_is_known)
    cmp     x0, #1
    b.ne    .Lfail

    movz    x0, #0x8bb0
    movk    x0, #0x0008, lsl #16    /* 560048 Hoodi */
    bl      SYM(mako_eth_l1_is_known)
    cmp     x0, #1
    b.ne    .Lfail

    movz    x0, #0x0539             /* 1337 Devnet */
    bl      SYM(mako_eth_l1_is_known)
    cmp     x0, #1
    b.ne    .Lfail

    movz    x0, #0x869f
    movk    x0, #0x0001, lsl #16    /* 99999 unknown */
    bl      SYM(mako_eth_l1_is_known)
    cbnz    x0, .Lfail

    /* 2. Mainnet fork timestamps & BPO1/BPO2 blob schedule transitions. */
    mov     x0, #MAKO_ETH_L1_MAINNET_ID
    bl      SYM(mako_eth_l1_by_id)
    cbz     x0, .Lfail
    mov     x19, x0                 /* mainnet cfg */

    /* Check BPO1 = 1_765_290_071 = 0x6938_3057, BPO2 = 1_767_747_671 = 0x695d_b057. */
    mov     x0, x19
    mov     x1, #MAKO_ETH_FORK_BPO1
    add     x2, sp, #32
    bl      SYM(mako_eth_l1_fork_time)
    cbnz    x0, .Lfail
    ldr     x20, [sp, #32]
    movz    x1, #0x3057
    movk    x1, #0x6938, lsl #16
    cmp     x20, x1
    b.ne    .Lfail

    /* 1s before BPO1 -> Osaka (target=6, max=9); at BPO1 -> BPO1 (target=10, max=15). */
    mov     x0, #MAKO_ETH_L1_MAINNET_ID
    sub     x1, x20, #1
    bl      SYM(mako_eth_l1_blob_params_at)
    cbz     x0, .Lfail
    ldr     x1, [x0, #BPARAMS_TARGET_BLOBS]
    cmp     x1, #6
    b.ne    .Lfail

    mov     x0, #MAKO_ETH_L1_MAINNET_ID
    mov     x1, x20
    bl      SYM(mako_eth_l1_blob_params_at)
    cbz     x0, .Lfail
    ldr     x1, [x0, #BPARAMS_TARGET_BLOBS]
    cmp     x1, #10
    b.ne    .Lfail

    /* At BPO2 -> target=14, max=21. */
    mov     x0, x19
    mov     x1, #MAKO_ETH_FORK_BPO2
    add     x2, sp, #32
    bl      SYM(mako_eth_l1_fork_time)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #32]
    mov     x0, #MAKO_ETH_L1_MAINNET_ID
    bl      SYM(mako_eth_l1_blob_params_at)
    cbz     x0, .Lfail
    ldr     x1, [x0, #BPARAMS_MAX_BLOBS]
    cmp     x1, #21
    b.ne    .Lfail

    /* Pre-Cancun on Mainnet (ts=1_700_000_000) -> NULL. */
    mov     x0, #MAKO_ETH_L1_MAINNET_ID
    movz    x1, #0xf100
    movk    x1, #0x6553, lsl #16
    bl      SYM(mako_eth_l1_blob_params_at)
    cbnz    x0, .Lfail

    /* 3. Deposit contract addresses (Mainnet, Sepolia present; Devnet absent). */
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_eth_l1_deposit_contract)
    cbnz    x0, .Lfail
    add     x0, sp, #48
    ADR_PAGE(x1, .Lmainnet_deposit)
    ADD_PAGEOFF(x1, .Lmainnet_deposit)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    movz    x0, #0x36a7
    movk    x0, #0x00aa, lsl #16
    bl      SYM(mako_eth_l1_by_id)
    mov     x1, x0
    add     x0, sp, #48
    bl      SYM(mako_eth_l1_deposit_contract)
    cbnz    x0, .Lfail
    add     x0, sp, #48
    ADR_PAGE(x1, .Lsepolia_deposit)
    ADD_PAGEOFF(x1, .Lsepolia_deposit)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* Devnet (1337): deposit contract absent -> ERR_INVALID; BPO2 active at ts=0. */
    movz    x0, #0x0539
    bl      SYM(mako_eth_l1_by_id)
    mov     x19, x0
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_eth_l1_deposit_contract)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_eth_l1_active_blob_sched)
    cmp     x0, #MAKO_BLOB_SCHED_BPO2
    b.ne    .Lfail
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_eth_l1_is_osaka_active)
    cmp     x0, #1
    b.ne    .Lfail

    /* 4. Fork-aware next_blob_excess: Mainnet Cancun vs Osaka EIP-7918 reserve! */
    mov     x0, #MAKO_ETH_L1_MAINNET_ID
    bl      SYM(mako_eth_l1_by_id)
    mov     x19, x0
    /* At Cancun (ts=1_710_338_135): target=3 blobs (393216). parent_ex=0, used=5 blobs (655360)
     * -> next_excess = 655360 - 393216 = 262144 (2 blobs). */
    add     x0, sp, #40
    mov     x1, x19
    movz    x2, #0xb057
    movk    x2, #0x65f1, lsl #16    /* 1_710_338_135 */
    mov     x3, #0
    mov     x4, #5
    lsl     x4, x4, #17
    mov     x5, #10000
    bl      SYM(mako_eth_l1_next_blob_excess)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #40]
    mov     x1, #2
    lsl     x1, x1, #17
    cmp     x0, x1
    b.ne    .Lfail

    /* At Osaka (ts=1_764_798_551 = 0x6930_b057): target=6, max=9. With parent_ex=0,
     * used=6 blobs (>= target) and base_fee=10000 (8192*10000 > 131072*1), reserve activates:
     * next_excess = parent_ex + (6*131072 * (9 - 6)) / 9 = 2*131072! */
    add     x0, sp, #40
    mov     x1, x19
    movz    x2, #0xb057
    movk    x2, #0x6930, lsl #16    /* 1_764_798_551 */
    mov     x3, #0
    mov     x4, #6
    lsl     x4, x4, #17
    mov     x5, #10000
    bl      SYM(mako_eth_l1_next_blob_excess)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #40]
    mov     x1, #2
    lsl     x1, x1, #17
    cmp     x0, x1
    b.ne    .Lfail

    /* Holesky shanghai_time == 1_696_000_704 (0x6516_ec40) per base-ref holesky.rs test. */
    movz    x0, #0x4268
    bl      SYM(mako_eth_l1_by_id)
    mov     x1, #MAKO_ETH_FORK_SHANGHAI
    add     x2, sp, #32
    bl      SYM(mako_eth_l1_fork_time)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #32]
    movz    x1, #0xeac0
    movk    x1, #0x6516, lsl #16
    cmp     x0, x1
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_ethereum_l1_configs
