/* Unit, canonical Base vector, and 128-round PRNG fuzz tests for chainspec.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_RODATA
L_nm_base:          .ascii "base"
L_nm_mainnet:       .ascii "mainnet"
L_nm_sepolia:       .ascii "sepolia"
L_nm_base_sep_d:    .ascii "base-sepolia"
L_nm_base_sep_u:    .ascii "base_sepolia"
L_nm_dev:           .ascii "dev"
L_nm_bad:           .ascii "optimism"
L_nm_bad4:          .ascii "baseX"

/* Test 1: Base Mainnet (8453), Base Sepolia (84532), Base Devnet (84538453) presets & names. */
FN_BEGIN mako_test_chainspec_presets
    sub     sp, sp, #544
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp, #32..352] = RollupConfig (320B); [sp, #352..512] = SystemConfig (160B);
     * [sp, #512..544] = signer (20B) */

    /* 1. Base Mainnet (8453) */
    add     x0, sp, #32
    movz    x1, #MAKO_CHAIN_BASE_MAINNET
    bl      SYM(mako_rollup_config_load)
    cbnz    x0, .Ltcp_fail
    ldr     x0, [sp, #(32 + RCFG_L1_CHAIN_ID)]
    cmp     x0, #1
    b.ne    .Ltcp_fail
    ldr     x0, [sp, #(32 + RCFG_L2_CHAIN_ID)]
    movz    x1, #8453
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ldr     x0, [sp, #(32 + RCFG_GENESIS_L1_NUM)]
    movz    x1, #0xc028
    movk    x1, #0x010a, lsl #16        /* 17481768 */
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ldr     x0, [sp, #(32 + RCFG_GENESIS_L2_TIME)]
    movz    x1, #0x5ce3
    movk    x1, #0x648a, lsl #16        /* 1686789347 */
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ldr     x0, [sp, #(32 + RCFG_DENIM_TIME)]
    movz    x1, #0xc420
    movk    x1, #0x6aec, lsl #16        /* 1793901600 */
    cmp     x0, x1
    b.ne    .Ltcp_fail
    /* Check Mainnet batch inbox tail bytes: 0xff .. 0x84, 0x53 */
    ldrb    w0, [sp, #(32 + RCFG_BATCH_INBOX_ADDR)]
    cmp     w0, #0xff
    b.ne    .Ltcp_fail
    ldrb    w0, [sp, #(32 + RCFG_BATCH_INBOX_ADDR + 18)]
    cmp     w0, #0x84
    b.ne    .Ltcp_fail
    ldrb    w0, [sp, #(32 + RCFG_BATCH_INBOX_ADDR + 19)]
    cmp     w0, #0x53
    b.ne    .Ltcp_fail
    /* Mainnet EIP-1559: elasticity=6, denom=50, canyon=250 */
    ldr     w0, [sp, #(32 + RCFG_EIP1559_ELASTIC)]
    cmp     w0, #6
    b.ne    .Ltcp_fail
    ldr     w0, [sp, #(32 + RCFG_EIP1559_DENOM_CANYON)]
    cmp     w0, #250
    b.ne    .Ltcp_fail

    /* Mainnet genesis SystemConfig */
    add     x0, sp, #352
    movz    x1, #8453
    bl      SYM(mako_genesis_syscfg_load)
    cbnz    x0, .Ltcp_fail
    ldrb    w0, [sp, #(352 + SYSCFG_OVERHEAD + 31)]
    cmp     w0, #0xbc
    b.ne    .Ltcp_fail
    ldrb    w0, [sp, #(352 + SYSCFG_SCALAR + 29)]
    cmp     w0, #0x0a
    b.ne    .Ltcp_fail
    ldrb    w0, [sp, #(352 + SYSCFG_SCALAR + 30)]
    cmp     w0, #0x6f
    b.ne    .Ltcp_fail
    ldrb    w0, [sp, #(352 + SYSCFG_SCALAR + 31)]
    cmp     w0, #0xe0
    b.ne    .Ltcp_fail
    ldr     x0, [sp, #(352 + SYSCFG_GAS_LIMIT)]
    movz    x1, #0xc380
    movk    x1, #0x01c9, lsl #16        /* 30_000_000 */
    cmp     x0, x1
    b.ne    .Ltcp_fail

    /* Mainnet unsafe_block_signer: Af6E...9e8a */
    add     x0, sp, #512
    movz    x1, #8453
    bl      SYM(mako_unsafe_block_signer_load)
    cbnz    x0, .Ltcp_fail
    ldrb    w0, [sp, #512]
    cmp     w0, #0xaf
    b.ne    .Ltcp_fail
    ldrb    w0, [sp, #531]
    cmp     w0, #0x8a
    b.ne    .Ltcp_fail

    /* 2. Base Sepolia (84532) */
    add     x0, sp, #32
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16
    bl      SYM(mako_rollup_config_load)
    cbnz    x0, .Ltcp_fail
    ldr     x0, [sp, #(32 + RCFG_L1_CHAIN_ID)]
    movz    x1, #0x36a7
    movk    x1, #0x00aa, lsl #16        /* 11155111 */
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ldr     x0, [sp, #(32 + RCFG_GENESIS_L1_NUM)]
    movz    x1, #0xb1b4
    movk    x1, #0x0042, lsl #16        /* 4370868 */
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ldr     w0, [sp, #(32 + RCFG_EIP1559_ELASTIC)]
    cmp     w0, #10
    b.ne    .Ltcp_fail
    add     x0, sp, #352
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16
    bl      SYM(mako_genesis_syscfg_load)
    cbnz    x0, .Ltcp_fail
    ldr     x0, [sp, #(352 + SYSCFG_GAS_LIMIT)]
    movz    x1, #0x7840
    movk    x1, #0x017d, lsl #16        /* 25_000_000 */
    cmp     x0, x1
    b.ne    .Ltcp_fail
    add     x0, sp, #512
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16
    bl      SYM(mako_unsafe_block_signer_load)
    cbnz    x0, .Ltcp_fail
    ldrb    w0, [sp, #512]
    cmp     w0, #0xb8
    b.ne    .Ltcp_fail

    /* 3. Base Devnet (84538453) & unknown chain_id */
    add     x0, sp, #32
    movz    x1, #0xf455
    movk    x1, #0x0509, lsl #16
    bl      SYM(mako_rollup_config_load)
    cbnz    x0, .Ltcp_fail
    ldr     x0, [sp, #(32 + RCFG_DENIM_TIME)]
    cmn     x0, #1
    b.ne    .Ltcp_fail
    add     x0, sp, #512
    movz    x1, #0xf455
    movk    x1, #0x0509, lsl #16
    bl      SYM(mako_unsafe_block_signer_load)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltcp_fail
    add     x0, sp, #32
    mov     x1, #999
    bl      SYM(mako_rollup_config_load)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltcp_fail

    /* 4. Chain name resolution */
    ADR_PAGE(x0, L_nm_base)
    ADD_PAGEOFF(x0, L_nm_base)
    mov     x1, #4
    bl      SYM(mako_chain_id_from_name)
    movz    x1, #8453
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ADR_PAGE(x0, L_nm_mainnet)
    ADD_PAGEOFF(x0, L_nm_mainnet)
    mov     x1, #7
    bl      SYM(mako_chain_id_from_name)
    movz    x1, #8453
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ADR_PAGE(x0, L_nm_sepolia)
    ADD_PAGEOFF(x0, L_nm_sepolia)
    mov     x1, #7
    bl      SYM(mako_chain_id_from_name)
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ADR_PAGE(x0, L_nm_base_sep_d)
    ADD_PAGEOFF(x0, L_nm_base_sep_d)
    mov     x1, #12
    bl      SYM(mako_chain_id_from_name)
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ADR_PAGE(x0, L_nm_base_sep_u)
    ADD_PAGEOFF(x0, L_nm_base_sep_u)
    mov     x1, #12
    bl      SYM(mako_chain_id_from_name)
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ADR_PAGE(x0, L_nm_dev)
    ADD_PAGEOFF(x0, L_nm_dev)
    mov     x1, #3
    bl      SYM(mako_chain_id_from_name)
    movz    x1, #0xf455
    movk    x1, #0x0509, lsl #16
    cmp     x0, x1
    b.ne    .Ltcp_fail
    ADR_PAGE(x0, L_nm_bad)
    ADD_PAGEOFF(x0, L_nm_bad)
    mov     x1, #8
    bl      SYM(mako_chain_id_from_name)
    cbnz    x0, .Ltcp_fail
    ADR_PAGE(x0, L_nm_bad4)
    ADD_PAGEOFF(x0, L_nm_bad4)
    mov     x1, #5
    bl      SYM(mako_chain_id_from_name)
    cbnz    x0, .Ltcp_fail

    mov     x0, #0
    b       .Ltcp_done
.Ltcp_fail:
    mov     x0, #1
.Ltcp_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #544
    ret
FN_END mako_test_chainspec_presets

/* Test 2: L2BlockInfo::from_header_and_tx & to_system_config across genesis + Bedrock..Jovian. */
FN_BEGIN mako_test_chainspec_from_block_and_syscfg
    sub     sp, sp, #1472
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout on stack:
     * [sp, #64..384]   RollupConfig (320B)
     * [sp, #384..464]  BlockInfo hdr (80B)
     * [sp, #464..592]  L2BlockInfo out (128B)
     * [sp, #592..752]  SystemConfig out (160B)
     * [sp, #752..944]  L1BlockInfoData info (192B)
     * [sp, #944..1424] deposit tx buf (480B)
     * [sp, #1424..1456] extra_data buf (32B) */

    /* Load Base Mainnet RollupConfig */
    add     x0, sp, #64
    movz    x1, #8453
    bl      SYM(mako_rollup_config_load)
    cbnz    x0, .Ltcbs_fail

    /* 1. Genesis block (matching hash) */
    add     x0, sp, #384
    mov     x1, #(BINFO_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    add     x0, sp, #384
    add     x1, sp, #(64 + RCFG_GENESIS_L2_HASH)
    mov     x2, #4
    bl      SYM(mako_copy_qwords)
    ldr     x2, [sp, #(64 + RCFG_GENESIS_L2_TIME)]
    str     x2, [sp, #(384 + BINFO_TIMESTAMP)]
    add     x0, sp, #464
    add     x1, sp, #384
    mov     x2, #0
    mov     x3, #0
    add     x4, sp, #64
    bl      SYM(mako_l2binfo_from_header_and_tx)
    cbnz    x0, .Ltcbs_fail
    ldr     x0, [sp, #(464 + L2BINFO_L1_NUMBER)]
    movz    x1, #0xc028
    movk    x1, #0x010a, lsl #16        /* 17481768 */
    cmp     x0, x1
    b.ne    .Ltcbs_fail
    ldr     x0, [sp, #(464 + L2BINFO_SEQ_NUM)]
    cbnz    x0, .Ltcbs_fail

    /* Genesis to_system_config */
    add     x0, sp, #592
    add     x1, sp, #384
    movz    x2, #0xc380
    movk    x2, #0x01c9, lsl #16
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    add     x7, sp, #64
    bl      SYM(mako_syscfg_from_l2_block)
    cbnz    x0, .Ltcbs_fail
    ldrb    w0, [sp, #(592 + SYSCFG_OVERHEAD + 31)]
    cmp     w0, #0xbc
    b.ne    .Ltcbs_fail

    /* 2. Genesis hash mismatch -> -101 */
    ldrb    w0, [sp, #384]
    eor     w0, w0, #1
    strb    w0, [sp, #384]
    add     x0, sp, #464
    add     x1, sp, #384
    mov     x2, #0
    mov     x3, #0
    add     x4, sp, #64
    bl      SYM(mako_l2binfo_from_header_and_tx)
    cmn     x0, #101
    b.ne    .Ltcbs_fail

    /* 3. Non-genesis error cases: empty tx (-102), non-deposit (-103), bad RLP (-104) */
    mov     x0, #42
    str     x0, [sp, #(384 + BINFO_NUMBER)]
    add     x0, sp, #464
    add     x1, sp, #384
    mov     x2, #0
    mov     x3, #0
    add     x4, sp, #64
    bl      SYM(mako_l2binfo_from_header_and_tx)
    cmn     x0, #102
    b.ne    .Ltcbs_fail

    mov     w0, #0x02
    strb    w0, [sp, #944]
    add     x0, sp, #464
    add     x1, sp, #384
    add     x2, sp, #944
    mov     x3, #1
    add     x4, sp, #64
    bl      SYM(mako_l2binfo_from_header_and_tx)
    cmn     x0, #103
    b.ne    .Ltcbs_fail

    mov     w0, #0x7e
    strb    w0, [sp, #944]
    mov     w0, #0x80                   /* non-list after 0x7e */
    strb    w0, [sp, #945]
    add     x0, sp, #464
    add     x1, sp, #384
    add     x2, sp, #944
    mov     x3, #2
    add     x4, sp, #64
    bl      SYM(mako_l2binfo_from_header_and_tx)
    cmn     x0, #104
    b.ne    .Ltcbs_fail

    /* 4. Real Jovian 0x7e L1BlockInfo deposit tx + 17B Jovian extra_data round-trip */
    add     x0, sp, #752
    mov     x1, #(L1INFO_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    movz    x0, #0xaa11
    movk    x0, #0xbb22, lsl #16
    str     x0, [sp, #(752 + L1INFO_BLOCK_HASH)]
    movz    x0, #0x0400
    movk    x0, #0x0120, lsl #16        /* L1 number 18_875_392 */
    str     x0, [sp, #(752 + L1INFO_NUMBER)]
    mov     x0, #7
    str     x0, [sp, #(752 + L1INFO_SEQ_NUM)]
    mov     w0, #1368
    str     w0, [sp, #(752 + L1INFO_BASE_FEE_SCALAR)]
    movz    w0, #0x581a
    movk    w0, #0x000c, lsl #16        /* 808986 */
    str     w0, [sp, #(752 + L1INFO_BLOB_BASE_FEE_SCALAR)]
    mov     w0, #1234
    str     w0, [sp, #(752 + L1INFO_OP_FEE_SCALAR)]
    mov     x0, #5678
    str     x0, [sp, #(752 + L1INFO_OP_FEE_CONST)]
    mov     w0, #0                      /* test 0 -> 400 Jovian normalization! */
    strh    w0, [sp, #(752 + L1INFO_DA_FOOTPRINT_SCALAR)]
    mov     w0, #MAKO_L1INFO_JOVIAN
    strb    w0, [sp, #(752 + L1INFO_VARIANT)]
    mov     w0, #0x55
    strb    w0, [sp, #(752 + L1INFO_BATCHER_ADDR)]
    add     x0, sp, #944
    mov     x1, #480
    add     x2, sp, #752
    mov     x3, #1                      /* is_regolith = 1 */
    bl      SYM(mako_l1info_build_deposit_tx)
    tbnz    x0, #63, .Ltcbs_fail
    mov     x19, x0                     /* tx_len */

    /* Extract L2BlockInfo from header + real Jovian 0x7e deposit tx */
    ldr     x2, [sp, #(64 + RCFG_JOVIAN_TIME)]
    add     x2, x2, #100                /* post-Jovian timestamp */
    str     x2, [sp, #(384 + BINFO_TIMESTAMP)]
    add     x0, sp, #464
    add     x1, sp, #384
    add     x2, sp, #944
    mov     x3, x19
    add     x4, sp, #64
    bl      SYM(mako_l2binfo_from_header_and_tx)
    cbnz    x0, .Ltcbs_fail
    ldr     x0, [sp, #(464 + L2BINFO_L1_NUMBER)]
    movz    x1, #0x0400
    movk    x1, #0x0120, lsl #16
    cmp     x0, x1
    b.ne    .Ltcbs_fail
    ldr     x0, [sp, #(464 + L2BINFO_SEQ_NUM)]
    cmp     x0, #7
    b.ne    .Ltcbs_fail
    ldr     x0, [sp, #(464 + L2BINFO_L1_HASH)]
    movz    x1, #0xaa11
    movk    x1, #0xbb22, lsl #16
    cmp     x0, x1
    b.ne    .Ltcbs_fail

    /* Encode 17B Jovian extra_data (denom=250, elastic=6, min_base_fee=1000) */
    add     x0, sp, #1424
    mov     x1, #250
    mov     x2, #6
    mov     x3, #250
    mov     x4, #6
    mov     x5, #1000
    bl      SYM(mako_jovian_extra_encode)
    cmp     x0, #17
    b.ne    .Ltcbs_fail

    /* Extract full Jovian SystemConfig via mako_syscfg_from_l2_block */
    add     x0, sp, #592
    add     x1, sp, #384
    movz    x2, #0xc380
    movk    x2, #0x01c9, lsl #16        /* gas_limit = 30M */
    add     x3, sp, #1424
    mov     x4, #17
    add     x5, sp, #944
    mov     x6, x19
    add     x7, sp, #64
    bl      SYM(mako_syscfg_from_l2_block)
    cbnz    x0, .Ltcbs_fail
    /* Check all 6 flags set (0x3f = 63) */
    ldr     w0, [sp, #(592 + SYSCFG_FLAGS)]
    cmp     w0, #63
    b.ne    .Ltcbs_fail
    ldr     w0, [sp, #(592 + SYSCFG_EIP1559_DENOM)]
    cmp     w0, #250
    b.ne    .Ltcbs_fail
    ldr     w0, [sp, #(592 + SYSCFG_EIP1559_ELASTIC)]
    cmp     w0, #6
    b.ne    .Ltcbs_fail
    ldr     x0, [sp, #(592 + SYSCFG_MIN_BASE_FEE)]
    cmp     x0, #1000
    b.ne    .Ltcbs_fail
    ldr     w0, [sp, #(592 + SYSCFG_OP_FEE_SCALAR)]
    cmp     w0, #1234
    b.ne    .Ltcbs_fail
    ldr     x0, [sp, #(592 + SYSCFG_OP_FEE_CONST)]
    movz    x1, #5678
    cmp     x0, x1
    b.ne    .Ltcbs_fail
    ldrh    w0, [sp, #(592 + SYSCFG_DA_FOOTPRINT_SCALAR)]
    cmp     w0, #MAKO_DA_FOOTPRINT_DEFAULT
    b.ne    .Ltcbs_fail
    /* Check v1 scalar encoding: byte 0 == 0x01 */
    ldrb    w0, [sp, #(592 + SYSCFG_SCALAR)]
    cmp     w0, #1
    b.ne    .Ltcbs_fail

    /* Bad Jovian extra_data length -> MAKO_FBE_EXTRA_DATA_INVALID (-106) */
    add     x0, sp, #592
    add     x1, sp, #384
    mov     x2, #30000
    add     x3, sp, #1424
    mov     x4, #9                      /* wrong len for Jovian */
    add     x5, sp, #944
    mov     x6, x19
    add     x7, sp, #64
    bl      SYM(mako_syscfg_from_l2_block)
    cmn     x0, #106
    b.ne    .Ltcbs_fail

    /* 5. Bedrock tx + pre-Holocene SystemConfig (flags == 0) */
    add     x0, sp, #752
    mov     x1, #(L1INFO_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    mov     w0, #0xbc
    strb    w0, [sp, #(752 + L1INFO_OVERHEAD + 31)]
    mov     w0, #MAKO_L1INFO_BEDROCK
    strb    w0, [sp, #(752 + L1INFO_VARIANT)]
    add     x0, sp, #944
    mov     x1, #480
    add     x2, sp, #752
    mov     x3, #0                      /* pre-Regolith */
    bl      SYM(mako_l1info_build_deposit_tx)
    tbnz    x0, #63, .Ltcbs_fail
    mov     x19, x0
    ldr     x2, [sp, #(64 + RCFG_GENESIS_L2_TIME)]
    add     x2, x2, #10
    str     x2, [sp, #(384 + BINFO_TIMESTAMP)]
    add     x0, sp, #592
    add     x1, sp, #384
    mov     x2, #30000
    mov     x3, #0
    mov     x4, #0
    add     x5, sp, #944
    mov     x6, x19
    add     x7, sp, #64
    bl      SYM(mako_syscfg_from_l2_block)
    cbnz    x0, .Ltcbs_fail
    ldr     w0, [sp, #(592 + SYSCFG_FLAGS)]
    cbnz    w0, .Ltcbs_fail
    ldrb    w0, [sp, #(592 + SYSCFG_OVERHEAD + 31)]
    cmp     w0, #0xbc
    b.ne    .Ltcbs_fail

    mov     x0, #0
    b       .Ltcbs_done
.Ltcbs_fail:
    mov     x0, #1
.Ltcbs_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1472
    ret
FN_END mako_test_chainspec_from_block_and_syscfg

/* Test 3: SyncStatus init/engine snapshot/invariants, timing/seal/drift, & 128-round fuzz. */
FN_BEGIN mako_test_chainspec_sync_timing_fuzz
    sub     sp, sp, #2304
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout:
     * [sp, #64..384]   RollupConfig (320B)
     * [sp, #384..1296] SyncStatus (912B)
     * [sp, #1296..1872] EngineDriver (576B)
     * [sp, #1872..2192] 4 BlockInfo (cur, head, safe, fin = 320B)
     * [sp, #2192..2224] Prng (32B) */

    add     x0, sp, #64
    movz    x1, #8453
    bl      SYM(mako_rollup_config_load)
    cbnz    x0, .Ltcst_fail

    /* 1. SyncStatus init at genesis & invariant check */
    add     x0, sp, #384
    add     x1, sp, #64
    bl      SYM(mako_sync_status_init)
    cbnz    x0, .Ltcst_fail
    add     x0, sp, #384
    bl      SYM(mako_sync_status_check_invariants)
    cmp     x0, #1
    b.ne    .Ltcst_fail
    ldr     x0, [sp, #(384 + SYNC_HEAD_L1 + BINFO_NUMBER)]
    movz    x1, #0xc028
    movk    x1, #0x010a, lsl #16
    cmp     x0, x1
    b.ne    .Ltcst_fail

    /* 2. SyncStatus from EngineDriver */
    add     x0, sp, #1296
    mov     x1, #(ENG_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    add     x0, sp, #1872
    mov     x1, #(320 / 8)
    bl      SYM(mako_zero_qwords)
    mov     x0, #100
    str     x0, [sp, #(1296 + ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    mov     x0, #120
    str     x0, [sp, #(1296 + ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    mov     x0, #130
    str     x0, [sp, #(1296 + ENG_LOCAL_SAFE_HEAD + L2BINFO_NUMBER)]
    mov     x0, #150
    str     x0, [sp, #(1296 + ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    mov     x0, #500
    str     x0, [sp, #(1872 + 240 + BINFO_NUMBER)]   /* fin_l1 */
    mov     x0, #510
    str     x0, [sp, #(1872 + 160 + BINFO_NUMBER)]   /* safe_l1 */
    mov     x0, #520
    str     x0, [sp, #(1872 + 80 + BINFO_NUMBER)]    /* head_l1 */
    mov     x0, #515
    str     x0, [sp, #(1872 + 0 + BINFO_NUMBER)]     /* cur_l1 */

    add     x0, sp, #384
    add     x1, sp, #1296
    add     x2, sp, #1872
    add     x3, sp, #(1872 + 80)
    add     x4, sp, #(1872 + 160)
    add     x5, sp, #(1872 + 240)
    bl      SYM(mako_sync_status_from_engine)
    cbnz    x0, .Ltcst_fail
    add     x0, sp, #384
    bl      SYM(mako_sync_status_check_invariants)
    cmp     x0, #1
    b.ne    .Ltcst_fail
    /* Violate finalized_l2 > safe_l2 -> invariant returns 0 */
    mov     x0, #125
    str     x0, [sp, #(384 + SYNC_FINALIZED_L2 + L2BINFO_NUMBER)]
    add     x0, sp, #384
    bl      SYM(mako_sync_status_check_invariants)
    cbnz    x0, .Ltcst_fail

    /* 3. Timing: pre-Denim 2000ms vs post-Denim 200ms, seal deadline & saturation */
    add     x0, sp, #64
    ldr     x1, [sp, #(64 + RCFG_JOVIAN_TIME)]
    bl      SYM(mako_timing_block_interval_ms)
    cmp     x0, #MAKO_L2_SLOT_PRE_DENIM_MS
    b.ne    .Ltcst_fail
    add     x0, sp, #64
    ldr     x1, [sp, #(64 + RCFG_DENIM_TIME)]
    bl      SYM(mako_timing_block_interval_ms)
    cmp     x0, #MAKO_L2_SLOT_DENIM_MS
    b.ne    .Ltcst_fail
    add     x0, sp, #64
    mov     x1, #1000
    ldr     x2, [sp, #(64 + RCFG_DENIM_TIME)]
    bl      SYM(mako_timing_seal_deadline_ns)
    movz    x1, #0xd568
    movk    x1, #0x08f0, lsl #16        /* 150_001_000 = 0x08f0d568 */
    cmp     x0, x1
    b.ne    .Ltcst_fail
    /* Overflow saturation check: UINT64_MAX - 10 + 150ms -> UINT64_MAX */
    add     x0, sp, #64
    mov     x1, #-11
    ldr     x2, [sp, #(64 + RCFG_DENIM_TIME)]
    bl      SYM(mako_timing_seal_deadline_ns)
    cmn     x0, #1
    b.ne    .Ltcst_fail

    /* 4. Epoch window & drift checks (Bedrock 600s, Fjord 1800s, Denim 21600s) */
    add     x0, sp, #64
    mov     x1, #4600
    mov     x2, #1001
    bl      SYM(mako_epoch_in_seq_window)
    cmp     x0, #1
    b.ne    .Ltcst_fail
    add     x0, sp, #64
    mov     x1, #4600
    mov     x2, #1000
    bl      SYM(mako_epoch_in_seq_window)
    cbnz    x0, .Ltcst_fail
    add     x0, sp, #64
    ldr     x2, [sp, #(64 + RCFG_FJORD_TIME)]
    add     x1, x2, #1800
    bl      SYM(mako_epoch_drift_ok)
    cmp     x0, #1
    b.ne    .Ltcst_fail
    add     x0, sp, #64
    ldr     x2, [sp, #(64 + RCFG_FJORD_TIME)]
    add     x1, x2, #1801
    bl      SYM(mako_epoch_drift_ok)
    cbnz    x0, .Ltcst_fail
    add     x0, sp, #64
    ldr     x2, [sp, #(64 + RCFG_DENIM_TIME)]
    movz    x3, #21600
    add     x1, x2, x3
    bl      SYM(mako_epoch_drift_ok)
    cmp     x0, #1
    b.ne    .Ltcst_fail

    /* 5. 128-round deterministic PRNG fuzz on epoch window & seal deadline monotonicity */
    add     x0, sp, #2192
    movz    x1, #0x8453
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Ltcst_fuzz:
    cmp     x19, #128
    b.hs    .Ltcst_ok
    add     x0, sp, #2192
    bl      SYM(mako_prng_next)
    mov     x20, x0
    add     x0, sp, #2192
    bl      SYM(mako_prng_next)
    mov     x21, x0
    /* slot_start_ns <= seal_deadline_ns ALWAYS holds (saturating addition) */
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_timing_seal_deadline_ns)
    cmp     x0, x20
    b.lo    .Ltcst_fail
    /* epoch_num = l1_num - (x21 % 3600) is always in window when l1_num >= 3600 */
    and     x22, x21, #0x7ff            /* 0..2047 < 3600 */
    orr     x20, x20, #0x1000           /* >= 4096 */
    add     x0, sp, #64
    mov     x1, x20
    sub     x2, x20, x22
    bl      SYM(mako_epoch_in_seq_window)
    cmp     x0, #1
    b.ne    .Ltcst_fail
    add     x19, x19, #1
    b       .Ltcst_fuzz

.Ltcst_ok:
    mov     x0, #0
    b       .Ltcst_done
.Ltcst_fail:
    mov     x0, #1
.Ltcst_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2304
    ret
FN_END mako_test_chainspec_sync_timing_fuzz
