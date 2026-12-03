/* Ethereum L1 chain configurations & fork/blob schedules matching
 * base-ref/crates/common/chains/src/ethereum/{mainnet,sepolia,holesky,hoodi,devnet}.rs
 * and alloy-hardforks (Shanghai, Cancun, Prague, Osaka, BPO1, BPO2). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* Table of 5 MakoEthL1Config structs (5 * 96B = 480B):
 * [0]=Mainnet(1), [1]=Sepolia(11155111), [2]=Holesky(17000), [3]=Hoodi(560048), [4]=Devnet. */
.globl SYM(mako_eth_l1_table)
SYM(mako_eth_l1_table):
    /* [0] Ethereum Mainnet (chain_id=1) */
    .quad 1, 0
    .quad 1681338455, 1710338135, 1746612311, 1764798551, 1765290071, 1767747671
    .quad 7                         /* dao | ethash | deposit */
    .byte 0x00,0x00,0x00,0x00,0x21,0x9a,0xb5,0x40,0x35,0x6c
    .byte 0xbb,0x83,0x9c,0xbe,0x05,0x30,0x3d,0x77,0x05,0xfa
    .byte 0,0,0,0

    /* [1] Ethereum Sepolia (chain_id=11155111, merge_netsplit=1735371) */
    .quad 11155111, 1735371
    .quad 1677557088, 1706655072, 1741159776, 1760427360, 1761017184, 1761607008
    .quad 7                         /* dao | ethash | deposit */
    .byte 0x7f,0x02,0xc3,0xe3,0xc9,0x8b,0x13,0x30,0x55,0xb8
    .byte 0xb3,0x48,0xb2,0xac,0x62,0x56,0x69,0xed,0x29,0x5d
    .byte 0,0,0,0

    /* [2] Ethereum Holesky (chain_id=17000) */
    .quad 17000, 0
    .quad 1696000704, 1707305664, 1740434112, 1759308480, 1759800000, 1760389824
    .quad 7                         /* dao | ethash | deposit */
    .byte 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42
    .byte 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42
    .byte 0,0,0,0

    /* [3] Ethereum Hoodi (chain_id=560048) */
    .quad 560048, 0
    .quad 0, 0, 1742999832, 1761677592, 1762365720, 1762955544
    .quad 7                         /* dao | ethash | deposit */
    .byte 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42
    .byte 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42
    .byte 0,0,0,0

    /* [4] Local Docker Devnet L1 (chain_id=1337, all forks active at genesis) */
    .quad 1337, 0
    .quad 0, 0, 0, 0, 0, 0
    .quad 0                         /* no dao/ethash/deposit */
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
    .byte 0,0,0,0

.text

/* const MakoEthL1Config *mako_eth_l1_by_id(u64 chain_id) -> ptr or NULL. */
FN_BEGIN mako_eth_l1_by_id
    ADR_PAGE(x2, SYM(mako_eth_l1_table))
    ADD_PAGEOFF(x2, SYM(mako_eth_l1_table))
    cmp     x0, #MAKO_ETH_L1_MAINNET_ID
    b.eq    .Lel_0
    movz    x1, #0x36a7
    movk    x1, #0x00aa, lsl #16    /* 11_155_111 = Sepolia */
    cmp     x0, x1
    b.eq    .Lel_1
    movz    x1, #0x4268             /* 17_000 = Holesky */
    cmp     x0, x1
    b.eq    .Lel_2
    movz    x1, #0x8bb0
    movk    x1, #0x0008, lsl #16    /* 560_048 = Hoodi */
    cmp     x0, x1
    b.eq    .Lel_3
    movz    x1, #0x0539             /* 1_337 = Devnet */
    cmp     x0, x1
    b.eq    .Lel_4
    mov     x0, #0
    ret
.Lel_0:
    mov     x0, x2
    ret
.Lel_1:
    add     x0, x2, #96
    ret
.Lel_2:
    add     x0, x2, #192
    ret
.Lel_3:
    add     x0, x2, #288
    ret
.Lel_4:
    add     x0, x2, #384
    ret
FN_END mako_eth_l1_by_id

/* u64 mako_eth_l1_is_known(u64 chain_id) -> 1 iff in L1_CONFIGS, else 0. */
FN_BEGIN mako_eth_l1_is_known
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_eth_l1_by_id)
    cmp     x0, #0
    cset    x0, ne
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_eth_l1_is_known

/* i64 mako_eth_l1_fork_time(const MakoEthL1Config *cfg, u64 fork_id, u64 *out_ts)
 * Looks up Shanghai..BPO2 activation timestamp. Returns MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_eth_l1_fork_time
    cmp     x1, #MAKO_ETH_FORK_COUNT
    b.hs    .Left_inv
    add     x3, x0, #ETHL1_FORK_TIMES
    ldr     x4, [x3, x1, lsl #3]
    str     x4, [x2]
    mov     x0, #MAKO_OK
    ret
.Left_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eth_l1_fork_time

/* u64 mako_eth_l1_is_fork_active(const MakoEthL1Config *cfg, u64 fork_id, u64 ts) -> 0|1 */
FN_BEGIN mako_eth_l1_is_fork_active
    cmp     x1, #MAKO_ETH_FORK_COUNT
    b.hs    .Lifa_false
    add     x3, x0, #ETHL1_FORK_TIMES
    ldr     x4, [x3, x1, lsl #3]
    cmp     x2, x4
    cset    x0, hs
    ret
.Lifa_false:
    mov     x0, #0
    ret
FN_END mako_eth_l1_is_fork_active

/* i64 mako_eth_l1_active_blob_sched(const MakoEthL1Config *cfg, u64 ts) -> 0..4 | ERR_INVALID
 * Resolves active EIP-4844/7691/7892 blob schedule (Cancun=0..BPO2=4), or MAKO_ERR_INVALID
 * if pre-Cancun. Highest active fork wins (matching BPO2 >= BPO1 >= Osaka >= Prague >= Cancun). */
FN_BEGIN mako_eth_l1_active_blob_sched
    ldr     x2, [x0, #(ETHL1_FORK_TIMES + 40)]  /* bpo2_time */
    cmp     x1, x2
    b.hs    .Labs_bpo2
    ldr     x2, [x0, #(ETHL1_FORK_TIMES + 32)]  /* bpo1_time */
    cmp     x1, x2
    b.hs    .Labs_bpo1
    ldr     x2, [x0, #(ETHL1_FORK_TIMES + 24)]  /* osaka_time */
    cmp     x1, x2
    b.hs    .Labs_osaka
    ldr     x2, [x0, #(ETHL1_FORK_TIMES + 16)]  /* prague_time */
    cmp     x1, x2
    b.hs    .Labs_prague
    ldr     x2, [x0, #(ETHL1_FORK_TIMES + 8)]   /* cancun_time */
    cmp     x1, x2
    b.hs    .Labs_cancun
    mov     x0, #MAKO_ERR_INVALID
    ret
.Labs_bpo2:
    mov     x0, #MAKO_BLOB_SCHED_BPO2
    ret
.Labs_bpo1:
    mov     x0, #MAKO_BLOB_SCHED_BPO1
    ret
.Labs_osaka:
    mov     x0, #MAKO_BLOB_SCHED_OSAKA
    ret
.Labs_prague:
    mov     x0, #MAKO_BLOB_SCHED_PRAGUE
    ret
.Labs_cancun:
    mov     x0, #MAKO_BLOB_SCHED_CANCUN
    ret
FN_END mako_eth_l1_active_blob_sched

/* const MakoBlobParams *mako_eth_l1_blob_params_at(u64 chain_id, u64 ts) -> ptr or NULL
 * End-to-end L1 chain + timestamp -> EIP-7840 MakoBlobParams resolver. */
FN_BEGIN mako_eth_l1_blob_params_at
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1                 /* ts */

    bl      SYM(mako_eth_l1_by_id)
    cbz     x0, .Lbpa_null
    mov     x1, x19
    bl      SYM(mako_eth_l1_active_blob_sched)
    tbnz    x0, #63, .Lbpa_null
    bl      SYM(mako_eip4844_blob_params)
    b       .Lbpa_ret
.Lbpa_null:
    mov     x0, #0
.Lbpa_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eth_l1_blob_params_at

/* i64 mako_eth_l1_deposit_contract(u8 out20[20], const MakoEthL1Config *cfg)
 * Copies the beacon deposit contract address if present (MAKO_ETH_L1_FLAG_DEPOSIT),
 * else returns MAKO_ERR_INVALID (e.g. Devnet). */
FN_BEGIN mako_eth_l1_deposit_contract
    ldr     x2, [x1, #ETHL1_FLAGS]
    tst     x2, #MAKO_ETH_L1_FLAG_DEPOSIT
    b.eq    .Ledc_inv
    ldp     x3, x4, [x1, #ETHL1_DEPOSIT_CONTRACT]
    ldr     w5, [x1, #(ETHL1_DEPOSIT_CONTRACT + 16)]
    stp     x3, x4, [x0, #0]
    str     w5, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Ledc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eth_l1_deposit_contract

/* u64 mako_eth_l1_is_osaka_active(const MakoEthL1Config *cfg, u64 ts) -> 0 | 1 */
FN_BEGIN mako_eth_l1_is_osaka_active
    ldr     x2, [x0, #(ETHL1_FORK_TIMES + 24)]
    cmp     x1, x2
    cset    x0, hs
    ret
FN_END mako_eth_l1_is_osaka_active

/* i64 mako_eth_l1_next_blob_excess(u64 *out_excess, const MakoEthL1Config *cfg, u64 ts,
 *     u64 parent_excess, u64 parent_used, u64 parent_base_fee) -> MAKO_OK | err.
 * Fork-aware L1 excess blob gas: pre-Osaka uses EIP-4844/7691; Osaka+ uses EIP-7918. */
FN_BEGIN mako_eth_l1_next_blob_excess
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                 /* out_excess */
    mov     x20, x3                 /* parent_excess */
    mov     x21, x4                 /* parent_used */
    mov     x22, x5                 /* parent_base_fee */

    mov     x0, x1                  /* cfg */
    mov     x1, x2                  /* ts */
    bl      SYM(mako_eth_l1_active_blob_sched)
    tbnz    x0, #63, .Lnbe_inv
    mov     x23, x0                 /* sched_id */
    bl      SYM(mako_eip4844_blob_params)
    cbz     x0, .Lnbe_inv

    cmp     x23, #MAKO_BLOB_SCHED_OSAKA
    b.hs    .Lnbe_osaka
    /* Pre-Osaka (Cancun / Prague): mako_eip4844_next_excess_blob_gas(params, ex, used) */
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_eip4844_next_excess_blob_gas)
    str     x0, [x19]
    mov     x0, #MAKO_OK
    b       .Lnbe_ret
.Lnbe_osaka:
    /* Osaka / BPO1 / BPO2: mako_eip4844_next_excess_blob_gas_osaka(out, params, ex, used, bf) */
    mov     x1, x0                  /* params */
    mov     x0, x19                 /* out_excess */
    mov     x2, x20                 /* parent_excess */
    mov     x3, x21                 /* parent_used */
    mov     x4, x22                 /* parent_base_fee */
    bl      SYM(mako_eip4844_next_excess_blob_gas_osaka)
    b       .Lnbe_ret
.Lnbe_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lnbe_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_eth_l1_next_blob_excess
