/* Canonical Base Mainnet (8453), Base Sepolia (84532), and Devnet (901 / 84538453)
 * genesis anchors and initial L1 SystemConfig defaults in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_genesis_mainnet)
SYM(mako_genesis_mainnet):
    /* genesis_l1_hash: 5c13d307623a926cd31415036c8b7fa14572f9dac64528e857a470511fc30771 */
    .byte 0x5c,0x13,0xd3,0x07,0x62,0x3a,0x92,0x6c
    .byte 0xd3,0x14,0x15,0x03,0x6c,0x8b,0x7f,0xa1
    .byte 0x45,0x72,0xf9,0xda,0xc6,0x45,0x28,0xe8
    .byte 0x57,0xa4,0x70,0x51,0x1f,0xc3,0x07,0x71
    /* genesis_l2_hash: f712aa9241cc24369b143cf6dce85f0902a9731e70d66818a3a5845b296c73dd */
    .byte 0xf7,0x12,0xaa,0x92,0x41,0xcc,0x24,0x36
    .byte 0x9b,0x14,0x3c,0xf6,0xdc,0xe8,0x5f,0x09
    .byte 0x02,0xa9,0x73,0x1e,0x70,0xd6,0x68,0x18
    .byte 0xa3,0xa5,0x84,0x5b,0x29,0x6c,0x73,0xdd
    .quad 17481768                  /* l1_number */
    .quad 1686789347                /* l2_time */
    .quad 30000000                  /* gas_limit */
    .quad 0xbc                      /* overhead */
    .quad 0xa6fe0                   /* scalar */
    /* batcher_address: 0x5050f69a9786f081509234f1a7f4684b5e5b76c9 */
    .byte 0x50,0x50,0xf6,0x9a,0x97,0x86,0xf0,0x81,0x50,0x92
    .byte 0x34,0xf1,0xa7,0xf4,0x68,0x4b,0x5e,0x5b,0x76,0xc9
    .zero 4

.p2align 3
.globl SYM(mako_genesis_sepolia)
SYM(mako_genesis_sepolia):
    /* genesis_l1_hash: cac9a83291d4dec146d6f7f69ab2304f23f5be87b1789119a0c5b1e4482444ed */
    .byte 0xca,0xc9,0xa8,0x32,0x91,0xd4,0xde,0xc1
    .byte 0x46,0xd6,0xf7,0xf6,0x9a,0xb2,0x30,0x4f
    .byte 0x23,0xf5,0xbe,0x87,0xb1,0x78,0x91,0x19
    .byte 0xa0,0xc5,0xb1,0xe4,0x48,0x24,0x44,0xed
    /* genesis_l2_hash: 0dcc9e089e30b90ddfc55be9a37dd15bc551aeee999d2e2b51414c54eaf934e4 */
    .byte 0x0d,0xcc,0x9e,0x08,0x9e,0x30,0xb9,0x0d
    .byte 0xdf,0xc5,0x5b,0xe9,0xa3,0x7d,0xd1,0x5b
    .byte 0xc5,0x51,0xae,0xee,0x99,0x9d,0x2e,0x2b
    .byte 0x51,0x41,0x4c,0x54,0xea,0xf9,0x34,0xe4
    .quad 4370868                   /* l1_number */
    .quad 1695768288                /* l2_time */
    .quad 25000000                  /* gas_limit */
    .quad 0x834                     /* overhead */
    .quad 0xf4240                   /* scalar */
    /* batcher_address: 0x6cdebe940bc0f26850285caca097c11c33103e47 */
    .byte 0x6c,0xde,0xbe,0x94,0x0b,0xc0,0xf2,0x68,0x50,0x28
    .byte 0x5c,0xac,0xa0,0x97,0xc1,0x1c,0x33,0x10,0x3e,0x47
    .zero 4

.p2align 3
.globl SYM(mako_genesis_devnet)
SYM(mako_genesis_devnet):
    .zero 64                        /* l1_hash = 0, l2_hash = 0 */
    .quad 0                         /* l1_number */
    .quad 0                         /* l2_time */
    .quad 30000000                  /* gas_limit */
    .quad 0                         /* overhead */
    .quad 0                         /* scalar */
    .zero 24                        /* batcher_addr + pad */

/* const MakoGenesisAnchor *mako_genesis_by_chain_id(u64 chain_id) -> ptr or NULL (0). */
FN_BEGIN mako_genesis_by_chain_id
    movz    x1, #8453
    cmp     x0, x1
    b.eq    .Lgb_mainnet
    movz    x1, #0x4a34             /* 84532 */
    movk    x1, #0x0001, lsl #16
    cmp     x0, x1
    b.eq    .Lgb_sepolia
    movz    x1, #901
    cmp     x0, x1
    b.eq    .Lgb_devnet
    movz    x1, #0xf455             /* 84538453 = 0x0509f455 */
    movk    x1, #0x0509, lsl #16
    cmp     x0, x1
    b.eq    .Lgb_devnet
    mov     x0, #0
    ret
.Lgb_mainnet:
    ADR_PAGE(x0, SYM(mako_genesis_mainnet))
    ADD_PAGEOFF(x0, SYM(mako_genesis_mainnet))
    ret
.Lgb_sepolia:
    ADR_PAGE(x0, SYM(mako_genesis_sepolia))
    ADD_PAGEOFF(x0, SYM(mako_genesis_sepolia))
    ret
.Lgb_devnet:
    ADR_PAGE(x0, SYM(mako_genesis_devnet))
    ADD_PAGEOFF(x0, SYM(mako_genesis_devnet))
    ret
FN_END mako_genesis_by_chain_id

/* u64 mako_genesis_verify_l2_hash(u64 chain_id, const u8 hash[32]) -> 1 if matches else 0. */
FN_BEGIN mako_genesis_verify_l2_hash
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1
    bl      SYM(mako_genesis_by_chain_id)
    cbz     x0, .Lgvl2_no
    add     x0, x0, #GEN_L2_HASH
    mov     x1, x19
    bl      SYM(mako_b256_eq)
    b       .Lgvl2_ret
.Lgvl2_no:
    mov     x0, #0
.Lgvl2_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_genesis_verify_l2_hash

/* u64 mako_genesis_verify_l1_hash(u64 chain_id, const u8 hash[32]) -> 1 if matches else 0. */
FN_BEGIN mako_genesis_verify_l1_hash
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1
    bl      SYM(mako_genesis_by_chain_id)
    cbz     x0, .Lgvl1_no
    mov     x1, x19
    bl      SYM(mako_b256_eq)
    b       .Lgvl1_ret
.Lgvl1_no:
    mov     x0, #0
.Lgvl1_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_genesis_verify_l1_hash
