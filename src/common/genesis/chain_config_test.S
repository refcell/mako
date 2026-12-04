/* Tests for src/common/genesis/chain_config.S:
 *   1. mako_test_ccfg_vectors: 4-network ChainConfig, dual name resolvers, Zeronet anchor &
 *      upgrades, unsafe signers, Beryl admin checks, FeeParams resolution, Ecotone scalar,
 *      genesis header flags, build/validate/seal round-trip (Mainnet/Sepolia/Devnet/Zeronet).
 *   2. mako_test_ccfg_fuzz: deterministic PRNG fuzz over name parsers, FeeParams, Ecotone scalar,
 *      config validator, and genesis header build -> validate -> tamper rejection. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.align 3

.Ltcc_base:         .ascii "base"
.Ltcc_base_sep:     .ascii "base-sepolia"
.Ltcc_base_sep_u:   .ascii "base_sepolia"
.Ltcc_base_zero:    .ascii "base-zeronet"
.Ltcc_mainnet:      .ascii "mainnet"
.Ltcc_sepolia:      .ascii "sepolia"
.Ltcc_dev:          .ascii "dev"
.Ltcc_zeronet:      .ascii "zeronet"
.Ltcc_bad:          .ascii "optimism"
.Ltcc_main_extra:   .ascii "all your base are belong to you."
.Ltcc_sep_extra:    .ascii "BEDROCK"
.Ltcc_zero_extra:
    .byte 0x01, 0x00, 0x00, 0x00, 0xfa, 0x00, 0x00, 0x00
    .byte 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
.Ltcc_coinbase:
    .byte 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x11
.Ltcc_zero_l2:
    .byte 0x57, 0x2a, 0x15, 0xdd, 0x7e, 0x69, 0xdf, 0x35
    .byte 0x91, 0x3f, 0x7f, 0x22, 0x17, 0x37, 0x66, 0x09
    .byte 0xfc, 0x20, 0xd5, 0x92, 0x76, 0x16, 0x99, 0x77
    .byte 0xde, 0x92, 0xc0, 0x16, 0x84, 0x63, 0x71, 0x62
.Ltcc_z_signer:
    .byte 0xcf, 0x17, 0x27, 0x43, 0x38, 0xd3, 0x12, 0x8f
    .byte 0x6c, 0x96, 0xd9, 0xaf, 0x54, 0x51, 0x1a, 0x17
    .byte 0xe8, 0xb3, 0x8a, 0x08
.Ltcc_z_admin:
    .byte 0xf5, 0x96, 0x9a, 0x85, 0xa5, 0x55, 0x67, 0x1e
    .byte 0xed, 0x76, 0x6c, 0x4f, 0xf0, 0xc6, 0x14, 0x26
    .byte 0xaa, 0x62, 0x6b, 0x11

.text

/* Test 1: Official Base vectors (4 chains, dual resolvers, FeeParams, Ecotone scalar, genesis) */
FN_BEGIN mako_test_ccfg_vectors
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Scratch frame: 3584B (160 cfg + 128 sched + 128 anchor + 32 addr + 64 fp + 32 scalar
     * + 144 spec + 720 hdr + 32 hash + 1024 rlp + 1024 scratch = 3488 -> 3584) */
    sub     sp, sp, #3584

    /* 1. kind_by_chain_id & chain_id_by_kind round-trip for all 4 chains + reject 10 */
    mov     x19, #0
.Ltcc_k_loop:
    mov     x0, x19
    bl      SYM(mako_ccfg_chain_id_by_kind)
    cmp     x0, #0
    b.le    .Ltcc_fail
    bl      SYM(mako_ccfg_kind_by_chain_id)
    cmp     x0, x19
    b.ne    .Ltcc_fail
    add     x19, x19, #1
    cmp     x19, #4
    b.lo    .Ltcc_k_loop
    mov     x0, #10
    bl      SYM(mako_ccfg_kind_by_chain_id)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltcc_fail
    mov     x0, #4
    bl      SYM(mako_ccfg_chain_id_by_kind)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcc_fail

    /* 2. Dual name resolvers: by_name vs from_base_chain vs by_any_name */
    ADR_PAGE(x0, .Ltcc_base)
    ADD_PAGEOFF(x0, .Ltcc_base)
    mov     x1, #4
    bl      SYM(mako_ccfg_by_name)
    cbnz    x0, .Ltcc_fail
    ADR_PAGE(x0, .Ltcc_base)
    ADD_PAGEOFF(x0, .Ltcc_base)
    mov     x1, #4
    bl      SYM(mako_ccfg_from_base_chain)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltcc_fail
    ADR_PAGE(x0, .Ltcc_base_sep_u)
    ADD_PAGEOFF(x0, .Ltcc_base_sep_u)
    mov     x1, #12
    bl      SYM(mako_ccfg_by_name)
    cmp     x0, #1
    b.ne    .Ltcc_fail
    ADR_PAGE(x0, .Ltcc_base_zero)
    ADD_PAGEOFF(x0, .Ltcc_base_zero)
    mov     x1, #12
    bl      SYM(mako_ccfg_by_any_name)
    cmp     x0, #3
    b.ne    .Ltcc_fail
    ADR_PAGE(x0, .Ltcc_zeronet)
    ADD_PAGEOFF(x0, .Ltcc_zeronet)
    mov     x1, #7
    bl      SYM(mako_ccfg_from_base_chain)
    cmp     x0, #3
    b.ne    .Ltcc_fail
    ADR_PAGE(x0, .Ltcc_zeronet)
    ADD_PAGEOFF(x0, .Ltcc_zeronet)
    mov     x1, #7
    bl      SYM(mako_ccfg_by_name)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltcc_fail
    ADR_PAGE(x0, .Ltcc_mainnet)
    ADD_PAGEOFF(x0, .Ltcc_mainnet)
    mov     x1, #7
    bl      SYM(mako_ccfg_by_any_name)
    cbnz    x0, .Ltcc_fail
    ADR_PAGE(x0, .Ltcc_dev)
    ADD_PAGEOFF(x0, .Ltcc_dev)
    mov     x1, #3
    bl      SYM(mako_ccfg_by_name)
    cmp     x0, #2
    b.ne    .Ltcc_fail
    ADR_PAGE(x0, .Ltcc_bad)
    ADD_PAGEOFF(x0, .Ltcc_bad)
    mov     x1, #8
    bl      SYM(mako_ccfg_by_any_name)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltcc_fail

    /* 3. Selector formatter */
    add     x0, sp, #0
    mov     x1, #16
    movz    x2, #0xa5e0
    movk    x2, #0x000b, lsl #16                /* 763360 */
    bl      SYM(mako_ccfg_selector)
    cmp     x0, #7
    b.ne    .Ltcc_fail
    add     x0, sp, #0
    mov     x1, #7
    bl      SYM(mako_ccfg_from_base_chain)
    cmp     x0, #3
    b.ne    .Ltcc_fail
    /* Short buffer rejected */
    add     x0, sp, #0
    mov     x1, #6
    movz    x2, #8453
    bl      SYM(mako_ccfg_selector)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltcc_fail

    /* 4. Load & validate all 4 ChainConfigs + upgrades */
    mov     x19, #0
.Ltcc_ld_loop:
    mov     x0, x19
    bl      SYM(mako_ccfg_chain_id_by_kind)
    mov     x20, x0
    add     x0, sp, #0                          /* cfg @ 0 */
    mov     x1, x20
    bl      SYM(mako_ccfg_load)
    cbnz    x0, .Ltcc_fail
    add     x0, sp, #0
    bl      SYM(mako_ccfg_validate_config)
    cbnz    x0, .Ltcc_fail
    add     x0, sp, #160                        /* sched @ 160 */
    mov     x1, x20
    bl      SYM(mako_ccfg_load_upgrades)
    cbnz    x0, .Ltcc_fail
    /* Zenith is ALWAYS None (UINT64_MAX) */
    ldr     x2, [sp, #(160 + SCHED_ZENITH)]
    movn    x3, #0
    cmp     x2, x3
    b.ne    .Ltcc_fail
    add     x19, x19, #1
    cmp     x19, #4
    b.lo    .Ltcc_ld_loop

    /* 5. Zeronet genesis_hdr_flags = 0x3f (Canyon+Ecotone+Isthmus active at genesis ts) */
    add     x0, sp, #160                        /* sched is still Zeronet */
    movz    x1, #0x7b2c
    movk    x1, #0x6a3c, lsl #16                /* 1782348588 */
    mov     x2, #1
    bl      SYM(mako_ccfg_genesis_hdr_flags)
    cmp     x0, #0x3f
    b.ne    .Ltcc_fail

    /* 6. Zeronet anchor, unsafe signer, Beryl admin & validator */
    add     x0, sp, #288                        /* anchor @ 288 */
    bl      SYM(mako_ccfg_zeronet_anchor)
    cbnz    x0, .Ltcc_fail
    add     x0, sp, #(288 + GEN_L2_HASH)
    ADR_PAGE(x1, .Ltcc_zero_l2)
    ADD_PAGEOFF(x1, .Ltcc_zero_l2)
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Ltcc_fail

    add     x0, sp, #416                        /* addr @ 416 */
    movz    x1, #0xa5e0
    movk    x1, #0x000b, lsl #16
    bl      SYM(mako_ccfg_unsafe_signer)
    cbnz    x0, .Ltcc_fail
    add     x0, sp, #416
    ADR_PAGE(x1, .Ltcc_z_signer)
    ADD_PAGEOFF(x1, .Ltcc_z_signer)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Ltcc_fail
    /* Devnet unsafe signer is None */
    add     x0, sp, #416
    movz    x1, #0xf455
    movk    x1, #0x0509, lsl #16
    bl      SYM(mako_ccfg_unsafe_signer)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltcc_fail

    add     x0, sp, #416
    movz    x1, #0xa5e0
    movk    x1, #0x000b, lsl #16
    mov     x2, #MAKO_SCHED_UPG_BERYL
    bl      SYM(mako_ccfg_activation_admin)
    cbnz    x0, .Ltcc_fail
    add     x0, sp, #416
    ADR_PAGE(x1, .Ltcc_z_admin)
    ADD_PAGEOFF(x1, .Ltcc_z_admin)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Ltcc_fail
    /* Beryl admin validation: valid passes, missing/zero fails, unscheduled passes */
    mov     x0, #0
    mov     x1, #1
    add     x2, sp, #416
    bl      SYM(mako_ccfg_validate_beryl_admin)
    cbnz    x0, .Ltcc_fail
    mov     x0, #0
    mov     x1, #0
    add     x2, sp, #416
    bl      SYM(mako_ccfg_validate_beryl_admin)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcc_fail
    add     x0, sp, #416
    mov     x1, #20
    bl      SYM(mako_bytes_zero)
    mov     x0, #0
    mov     x1, #1
    add     x2, sp, #416
    bl      SYM(mako_ccfg_validate_beryl_admin)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcc_fail
    movn    x0, #0                              /* Beryl unscheduled */
    mov     x1, #0
    add     x2, sp, #416
    bl      SYM(mako_ccfg_validate_beryl_admin)
    cbnz    x0, .Ltcc_fail

    /* 7. FeeParams resolve (Sepolia defaults vs override) */
    add     x0, sp, #448                        /* fp_in @ 448 */
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #480                        /* fp_out @ 480 */
    add     x1, sp, #448
    movz    x2, #0x4a34
    movk    x2, #0x0001, lsl #16                /* Sepolia */
    bl      SYM(mako_ccfg_fee_params_resolve)
    cbnz    x0, .Ltcc_fail
    ldr     x1, [sp, #(480 + CCFG_FP_ELAST)]
    cmp     x1, #10
    b.ne    .Ltcc_fail
    ldr     x1, [sp, #(480 + CCFG_FP_DENOM)]
    cmp     x1, #50
    b.ne    .Ltcc_fail
    ldr     x1, [sp, #(480 + CCFG_FP_DENOM_CANYON)]
    cmp     x1, #250
    b.ne    .Ltcc_fail

    /* 8. Ecotone scalar check: v0 valid/invalid, v1 valid/invalid, v2 invalid */
    add     x0, sp, #512                        /* scalar @ 512 */
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     w1, #0x58
    strb    w1, [sp, #(512 + 31)]
    add     x0, sp, #512
    bl      SYM(mako_ccfg_check_ecotone_scalar)
    cbnz    x0, .Ltcc_fail
    mov     w1, #1
    strb    w1, [sp, #(512 + 27)]               /* non-zero in v0 padding */
    add     x0, sp, #512
    bl      SYM(mako_ccfg_check_ecotone_scalar)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcc_fail
    mov     w1, #1
    strb    w1, [sp, #512]                      /* v1 allows bytes 24..31 */
    add     x0, sp, #512
    bl      SYM(mako_ccfg_check_ecotone_scalar)
    cbnz    x0, .Ltcc_fail
    mov     w1, #2
    strb    w1, [sp, #512]                      /* v2 invalid */
    add     x0, sp, #512
    bl      SYM(mako_ccfg_check_ecotone_scalar)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcc_fail

    /* 9. Build, validate, and seal a Zeronet (Isthmus+Jovian+Passer) genesis header */
    add     x19, sp, #544                       /* spec @ 544 (144B -> 688) */
    mov     x0, x19
    mov     x1, #GHDR_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x1, #0x7b2c
    movk    x1, #0x6a3c, lsl #16                /* timestamp = 1782348588 */
    str     x1, [x19, #GHDR_TIMESTAMP]
    movz    x1, #0x7840
    movk    x1, #0x017d, lsl #16                /* gas_limit = 25000000 */
    str     x1, [x19, #GHDR_GAS_LIMIT]
    movz    x1, #0xca00
    movk    x1, #0x3b9a, lsl #16                /* base_fee = 1e9 */
    str     x1, [x19, #GHDR_BASE_FEE]
    mov     x1, #0x3f
    str     x1, [x19, #GHDR_FLAGS]
    ADR_PAGE(x1, .Ltcc_zero_extra)
    ADD_PAGEOFF(x1, .Ltcc_zero_extra)
    mov     x2, #17
    stp     x1, x2, [x19, #GHDR_EXTRA_PTR]
    ADR_PAGE(x1, .Ltcc_coinbase)
    ADD_PAGEOFF(x1, .Ltcc_coinbase)
    ldp     x2, x3, [x1, #0]
    ldr     w4, [x1, #16]
    stp     x2, x3, [x19, #GHDR_COINBASE]
    str     w4, [x19, #(GHDR_COINBASE + 16)]
    mov     x1, #0x42
    str     x1, [x19, #GHDR_STATE_ROOT]
    mov     x1, #0x99
    str     x1, [x19, #GHDR_PASSER_ROOT]

    add     x20, sp, #688                       /* hdr @ 688 (720B -> 1408) */
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_ccfg_build_genesis_header)
    cbnz    x0, .Ltcc_fail
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_ccfg_validate_genesis_header)
    cbnz    x0, .Ltcc_fail

    /* Seal genesis header and verify hdr->hash matches out_hash & non-zero */
    add     x0, sp, #1408                       /* out_hash @ 1408 (32B -> 1440) */
    mov     x1, x20
    add     x2, sp, #1440                       /* rlp_buf @ 1440 (1024B -> 2464) */
    mov     x3, #1024
    add     x4, sp, #2464                       /* scratch @ 2464 (1024B -> 3488) */
    mov     x5, #1024
    bl      SYM(mako_ccfg_seal_genesis_header)
    cbnz    x0, .Ltcc_fail
    add     x0, sp, #1408
    add     x1, x20, #HDR_HASH
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Ltcc_fail
    add     x0, sp, #1408
    bl      SYM(mako_ccfg_is_zero32)
    cbnz    x0, .Ltcc_fail

    /* Tamper bloom byte -> validate MUST fail */
    mov     w1, #1
    strb    w1, [x20, #(HDR_BLOOM + 13)]
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_ccfg_validate_genesis_header)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcc_fail

    mov     x0, #0
    b       .Ltcc_done
.Ltcc_fail:
    mov     x0, #1
.Ltcc_done:
    add     sp, sp, #3584
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_ccfg_vectors

/* Test 2: Deterministic PRNG fuzz across FeeParams, Ecotone scalar & genesis header */
FN_BEGIN mako_test_ccfg_fuzz
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Frame: 32 prng + 64 fp + 32 scalar + 144 spec + 720 hdr + 32 extra = 1024 -> 1088 */
    sub     sp, sp, #1088

    mov     x0, sp                              /* prng @ 0 */
    movz    x1, #0xcafe
    movk    x1, #0x8453, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #0
.Ltcf_loop:
    cmp     x19, #256
    b.hs    .Ltcf_ok

    /* 1. Random FeeParams resolve with non-zero u32 overrides always validates */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x1, x0, #0xffff
    add     x1, x1, #1                          /* denom in [1, 65536] */
    lsr     x2, x0, #16
    and     x2, x2, #0xffff
    add     x2, x2, #1                          /* elast in [1, 65536] */
    lsr     x3, x0, #32
    and     x3, x3, #0xffff
    add     x3, x3, #1                          /* canyon in [1, 65536] */
    lsr     x4, x0, #48
    and     x4, x4, #7                          /* random subset of override flags */
    stp     x1, x2, [sp, #32]                   /* fp_in @ 32 */
    stp     x3, x4, [sp, #48]
    add     x0, sp, #64                         /* fp_out @ 64 */
    add     x1, sp, #32
    movz    x2, #8453
    bl      SYM(mako_ccfg_fee_params_resolve)
    cbnz    x0, .Ltcf_fail

    /* 2. Random Ecotone scalar v0/v1 with clean prefix always passes */
    add     x0, sp, #96                         /* scalar @ 96 */
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x1, x0, #1                          /* version 0 or 1 */
    strb    w1, [sp, #96]
    cbnz    x1, .Ltcf_sc1
    str     w0, [sp, #(96 + 28)]                /* v0: bytes 28..31 */
    b       .Ltcf_sc_chk
.Ltcf_sc1:
    str     x0, [sp, #(96 + 24)]                /* v1: bytes 24..31 */
.Ltcf_sc_chk:
    add     x0, sp, #96
    bl      SYM(mako_ccfg_check_ecotone_scalar)
    cbnz    x0, .Ltcf_fail

    /* 3. Random valid fork tier genesis header build -> validate -> tamper reject */
    add     x20, sp, #128                       /* spec @ 128 (144B -> 272) */
    mov     x0, x20
    mov     x1, #GHDR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     x21, x0
    str     x21, [x20, #GHDR_TIMESTAMP]
    orr     x1, x21, #1                         /* non-zero gas_limit */
    str     x1, [x20, #GHDR_GAS_LIMIT]
    lsr     x1, x21, #16
    str     x1, [x20, #GHDR_BASE_FEE]
    /* Pick one of 6 valid monotonic flag sets: 0x00, 0x01, 0x03, 0x07, 0x0f, 0x3f */
    and     x2, x21, #7
    mov     x3, #0x00
    cmp     x2, #1
    csel    x3, x2, x3, eq                      /* 0x01 */
    mov     x4, #0x03
    cmp     x2, #2
    csel    x3, x4, x3, eq
    mov     x4, #0x07
    cmp     x2, #3
    csel    x3, x4, x3, eq
    mov     x4, #0x0f
    cmp     x2, #4
    csel    x3, x4, x3, eq
    mov     x4, #0x3f
    cmp     x2, #5
    csel    x3, x4, x3, hs
    str     x3, [x20, #GHDR_FLAGS]
    add     x1, sp, #992                        /* extra @ 992 */
    tst     x3, #MAKO_GHDR_JOVIAN
    mov     x4, #17
    and     x5, x21, #31
    csel    x2, x4, x5, ne
    stp     x1, x2, [x20, #GHDR_EXTRA_PTR]
    str     x21, [x20, #GHDR_STATE_ROOT]
    str     x21, [x20, #GHDR_PASSER_ROOT]

    add     x22, sp, #272                       /* hdr @ 272 (720B -> 992) */
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_ccfg_build_genesis_header)
    cbnz    x0, .Ltcf_fail
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_ccfg_validate_genesis_header)
    cbnz    x0, .Ltcf_fail
    /* Tamper number=1 -> must fail */
    mov     x1, #1
    str     x1, [x22, #HDR_NUMBER]
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_ccfg_validate_genesis_header)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcf_fail

    add     x19, x19, #1
    b       .Ltcf_loop

.Ltcf_ok:
    mov     x0, #0
    b       .Ltcf_done
.Ltcf_fail:
    mov     x0, #1
.Ltcf_done:
    add     sp, sp, #1088
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_ccfg_fuzz
