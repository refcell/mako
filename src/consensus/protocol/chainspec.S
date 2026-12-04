/* Canonical Base RollupConfig presets (8453 / 84532 / 84538453), L2BlockInfo::from_header_and_tx
 * deposit extractor, SystemConfig-from-block builder, OP Stack SyncStatus, and epoch timing
 * utilities in pure AArch64 assembly (zero .rodata, zero heap allocation). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* u64 mako_copy_qwords(u64 *dst, const u64 *src, u64 count) -> 0.
 * Bounded qword copy loop (dst[0..count] = src[0..count]). */
FN_BEGIN mako_copy_qwords
    mov     x3, #0
.Lcq_loop:
    cmp     x3, x2
    b.hs    .Lcq_done
    ldr     x4, [x1, x3, lsl #3]
    str     x4, [x0, x3, lsl #3]
    add     x3, x3, #1
    b       .Lcq_loop
.Lcq_done:
    mov     x0, #MAKO_OK
    ret
FN_END mako_copy_qwords

/* u64 mako_zero_qwords(u64 *dst, u64 count) -> 0.
 * Bounded qword zeroing loop (dst[0..count] = 0). */
FN_BEGIN mako_zero_qwords
    mov     x2, #0
.Lzq_loop:
    cmp     x2, x1
    b.hs    .Lzq_done
    str     xzr, [x0, x2, lsl #3]
    add     x2, x2, #1
    b       .Lzq_loop
.Lzq_done:
    mov     x0, #MAKO_OK
    ret
FN_END mako_zero_qwords

/* u64 mako_hash32_eq(const u8 a[32], const u8 b[32]) -> 0 or 1.
 * Constant-time 32-byte equality leaf (zero stack spills). */
FN_BEGIN mako_hash32_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x0, #16]
    ldp     x8, x9, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    eor     x6, x6, x8
    eor     x7, x7, x9
    orr     x2, x2, x3
    orr     x6, x6, x7
    orr     x2, x2, x6
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_hash32_eq

/* const RollupConfig *mako_rollup_preset_ptr(u64 chain_id) -> ptr or NULL. */
FN_BEGIN mako_rollup_preset_ptr
    movz    x1, #MAKO_CHAIN_BASE_MAINNET
    cmp     x0, x1
    b.eq    .Lrpp_mainnet
    movz    x1, #(MAKO_CHAIN_BASE_SEPOLIA & 0xffff)
    movk    x1, #(MAKO_CHAIN_BASE_SEPOLIA >> 16), lsl #16
    cmp     x0, x1
    b.eq    .Lrpp_sepolia
    movz    x1, #(MAKO_CHAIN_BASE_DEVNET & 0xffff)
    movk    x1, #(MAKO_CHAIN_BASE_DEVNET >> 16), lsl #16
    cmp     x0, x1
    b.eq    .Lrpp_devnet
    mov     x0, #0
    ret
.Lrpp_mainnet:
    ADR_PAGE(x0, SYM(mako_base_mainnet_rollup_cfg))
    ADD_PAGEOFF(x0, SYM(mako_base_mainnet_rollup_cfg))
    ret
.Lrpp_sepolia:
    ADR_PAGE(x0, SYM(mako_base_sepolia_rollup_cfg))
    ADD_PAGEOFF(x0, SYM(mako_base_sepolia_rollup_cfg))
    ret
.Lrpp_devnet:
    ADR_PAGE(x0, SYM(mako_base_devnet_rollup_cfg))
    ADD_PAGEOFF(x0, SYM(mako_base_devnet_rollup_cfg))
    ret
FN_END mako_rollup_preset_ptr

/* i64 mako_rollup_config_load(RollupConfig *dst, u64 chain_id) -> MAKO_OK or NOT_FOUND. */
FN_BEGIN mako_rollup_config_load
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x0, x1
    bl      SYM(mako_rollup_preset_ptr)
    cbz     x0, .Lrcl_nf
    mov     x1, x0
    mov     x0, x19
    mov     x2, #(RCFG_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    mov     x0, #MAKO_OK
    b       .Lrcl_ret
.Lrcl_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lrcl_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_rollup_config_load

/* const SystemConfig *mako_genesis_syscfg_ptr(u64 chain_id) -> ptr or NULL. */
FN_BEGIN mako_genesis_syscfg_ptr
    movz    x1, #MAKO_CHAIN_BASE_MAINNET
    cmp     x0, x1
    b.eq    .Lgsp_mainnet
    movz    x1, #(MAKO_CHAIN_BASE_SEPOLIA & 0xffff)
    movk    x1, #(MAKO_CHAIN_BASE_SEPOLIA >> 16), lsl #16
    cmp     x0, x1
    b.eq    .Lgsp_sepolia
    movz    x1, #(MAKO_CHAIN_BASE_DEVNET & 0xffff)
    movk    x1, #(MAKO_CHAIN_BASE_DEVNET >> 16), lsl #16
    cmp     x0, x1
    b.eq    .Lgsp_devnet
    mov     x0, #0
    ret
.Lgsp_mainnet:
    ADR_PAGE(x0, SYM(mako_base_mainnet_syscfg))
    ADD_PAGEOFF(x0, SYM(mako_base_mainnet_syscfg))
    ret
.Lgsp_sepolia:
    ADR_PAGE(x0, SYM(mako_base_sepolia_syscfg))
    ADD_PAGEOFF(x0, SYM(mako_base_sepolia_syscfg))
    ret
.Lgsp_devnet:
    ADR_PAGE(x0, SYM(mako_base_devnet_syscfg))
    ADD_PAGEOFF(x0, SYM(mako_base_devnet_syscfg))
    ret
FN_END mako_genesis_syscfg_ptr

/* i64 mako_genesis_syscfg_load(SystemConfig *dst, u64 chain_id) -> MAKO_OK or NOT_FOUND. */
FN_BEGIN mako_genesis_syscfg_load
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x0, x1
    bl      SYM(mako_genesis_syscfg_ptr)
    cbz     x0, .Lgsl_nf
    mov     x1, x0
    mov     x0, x19
    mov     x2, #(SYSCFG_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    mov     x0, #MAKO_OK
    b       .Lgsl_ret
.Lgsl_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lgsl_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_genesis_syscfg_load

/* i64 mako_unsafe_block_signer_load(u8 out20[20], u64 chain_id) -> MAKO_OK or NOT_FOUND. */
FN_BEGIN mako_unsafe_block_signer_load
    movz    x2, #MAKO_CHAIN_BASE_MAINNET
    cmp     x1, x2
    b.eq    .Lubsl_mainnet
    movz    x2, #0x4a34
    movk    x2, #0x0001, lsl #16        /* 84532 */
    cmp     x1, x2
    b.eq    .Lubsl_sepolia
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lubsl_mainnet:
    ADR_PAGE(x3, SYM(mako_base_mainnet_unsafe_signer))
    ADD_PAGEOFF(x3, SYM(mako_base_mainnet_unsafe_signer))
    b       .Lubsl_copy
.Lubsl_sepolia:
    ADR_PAGE(x3, SYM(mako_base_sepolia_unsafe_signer))
    ADD_PAGEOFF(x3, SYM(mako_base_sepolia_unsafe_signer))
.Lubsl_copy:
    ldp     x4, x5, [x3, #0]
    ldr     w6, [x3, #16]
    stp     x4, x5, [x0, #0]
    str     w6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_unsafe_block_signer_load

/* u64 mako_chain_id_from_name(const u8 *name, u64 len) -> chain_id or 0.
 * Matches canonical Base names: "base"/"mainnet"->8453,
 * "sepolia"/"base-sepolia"/"base_sepolia"->84532, "dev"->84538453. */
FN_BEGIN mako_chain_id_from_name
    cmp     x1, #3
    b.eq    .Lcn_len3
    cmp     x1, #4
    b.eq    .Lcn_len4
    cmp     x1, #7
    b.eq    .Lcn_len7
    cmp     x1, #12
    b.eq    .Lcn_len12
    mov     x0, #0
    ret
.Lcn_len3:
    /* "dev" = 0x64 0x65 0x76 */
    ldrh    w2, [x0, #0]
    ldrb    w3, [x0, #2]
    movz    w4, #0x6564
    cmp     w2, w4
    b.ne    .Lcn_zero
    cmp     w3, #0x76
    b.ne    .Lcn_zero
    movz    x0, #(MAKO_CHAIN_BASE_DEVNET & 0xffff)
    movk    x0, #(MAKO_CHAIN_BASE_DEVNET >> 16), lsl #16
    ret
.Lcn_len4:
    /* "base" = 0x65736162 LE */
    ldr     w2, [x0, #0]
    movz    w3, #0x6162
    movk    w3, #0x6573, lsl #16
    cmp     w2, w3
    b.ne    .Lcn_zero
    movz    x0, #MAKO_CHAIN_BASE_MAINNET
    ret
.Lcn_len7:
    /* "mainnet" = "main"(0x6e69616d) + "ne"(0x656e) + 't'(0x74) */
    ldr     w2, [x0, #0]
    ldrh    w3, [x0, #4]
    ldrb    w4, [x0, #6]
    movz    w5, #0x616d
    movk    w5, #0x6e69, lsl #16
    cmp     w2, w5
    b.ne    .Lcn_try_sep
    movz    w5, #0x656e
    cmp     w3, w5
    b.ne    .Lcn_zero
    cmp     w4, #0x74
    b.ne    .Lcn_zero
    movz    x0, #MAKO_CHAIN_BASE_MAINNET
    ret
.Lcn_try_sep:
    /* "sepolia" = "sepo"(0x6f706573) + "li"(0x696c) + 'a'(0x61) */
    movz    w5, #0x6573
    movk    w5, #0x6f70, lsl #16
    cmp     w2, w5
    b.ne    .Lcn_zero
    movz    w5, #0x696c
    cmp     w3, w5
    b.ne    .Lcn_zero
    cmp     w4, #0x61
    b.ne    .Lcn_zero
    movz    x0, #0x4a34
    movk    x0, #0x0001, lsl #16        /* 84532 */
    ret
.Lcn_len12:
    /* "base-sepolia" or "base_sepolia" */
    ldr     w2, [x0, #0]
    ldrb    w3, [x0, #4]
    ldr     w4, [x0, #5]
    ldrh    w5, [x0, #9]
    ldrb    w6, [x0, #11]
    movz    w7, #0x6162
    movk    w7, #0x6573, lsl #16        /* "base" */
    cmp     w2, w7
    b.ne    .Lcn_zero
    cmp     w3, #0x2d                   /* '-' */
    b.eq    .Lcn_l12_tail
    cmp     w3, #0x5f                   /* '_' */
    b.ne    .Lcn_zero
.Lcn_l12_tail:
    movz    w7, #0x6573
    movk    w7, #0x6f70, lsl #16        /* "sepo" */
    cmp     w4, w7
    b.ne    .Lcn_zero
    movz    w7, #0x696c                 /* "li" */
    cmp     w5, w7
    b.ne    .Lcn_zero
    cmp     w6, #0x61                   /* 'a' */
    b.ne    .Lcn_zero
    movz    x0, #0x4a34
    movk    x0, #0x0001, lsl #16        /* 84532 */
    ret
.Lcn_zero:
    mov     x0, #0
    ret
FN_END mako_chain_id_from_name

/* i64 mako_deposit_tx_extract_input(const u8 *tx, u64 tx_len,
 *                                   const u8 **out_ptr, u64 *out_len) -> MAKO_FBE_OK or < 0.
 * Parses EIP-2718 0x7e deposit tx RLP list of 8 byte strings and returns field 7 (calldata). */
FN_BEGIN mako_deposit_tx_extract_input
    cbz     x1, .Ldtei_non_dep
    ldrb    w4, [x0, #0]
    cmp     w4, #MAKO_DEPOSIT_TX_TYPE
    b.ne    .Ldtei_non_dep
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* RlpHeader scratch[32] at [sp, #64..96] */
    mov     x19, x2                     /* out_ptr */
    mov     x20, x3                     /* out_len */
    add     x21, x0, #1                 /* rlp_start = tx + 1 */
    sub     x22, x1, #1                 /* rlp_rem = tx_len - 1 */
    add     x0, sp, #64
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_batch_rlp_hdr)
    tbnz    x0, #63, .Ldtei_rlp_err
    cmp     x0, x22
    b.ne    .Ldtei_rlp_err
    ldr     x4, [sp, #(64 + RLPH_IS_LIST)]
    cmp     x4, #1
    b.ne    .Ldtei_rlp_err
    ldp     x21, x22, [sp, #(64 + RLPH_PAYLOAD_PTR)]
    mov     x23, #0                     /* skipped field index 0..6 */
.Ldtei_skip_loop:
    cmp     x23, #7
    b.hs    .Ldtei_data_field
    add     x0, sp, #64
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_batch_rlp_hdr)
    tbnz    x0, #63, .Ldtei_rlp_err
    ldr     x4, [sp, #(64 + RLPH_IS_LIST)]
    cbnz    x4, .Ldtei_rlp_err
    cmp     x0, x22
    b.hi    .Ldtei_rlp_err
    add     x21, x21, x0
    sub     x22, x22, x0
    add     x23, x23, #1
    b       .Ldtei_skip_loop
.Ldtei_data_field:
    add     x0, sp, #64
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_batch_rlp_hdr)
    tbnz    x0, #63, .Ldtei_rlp_err
    ldr     x4, [sp, #(64 + RLPH_IS_LIST)]
    cbnz    x4, .Ldtei_rlp_err
    cmp     x0, x22
    b.ne    .Ldtei_rlp_err
    ldp     x4, x5, [sp, #(64 + RLPH_PAYLOAD_PTR)]
    mov     x6, x19
    mov     x7, x20
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x4, [x6, #0]
    str     x5, [x7, #0]
    mov     x0, #MAKO_FBE_OK
    ret
.Ldtei_rlp_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MAKO_FBE_DEPOSIT_RLP_INVALID
    ret
.Ldtei_non_dep:
    mov     x0, #MAKO_FBE_FIRST_TX_NON_DEPOSIT
    ret
FN_END mako_deposit_tx_extract_input

/* i64 mako_l2binfo_from_header_and_tx(L2BlockInfo *out, const BlockInfo *hdr,
 *                                     const u8 *first_tx, u64 first_tx_len,
 *                                     const RollupConfig *cfg) -> MAKO_FBE_OK or < 0.
 * OP Stack L2BlockInfo::from_block_and_genesis parity. */
FN_BEGIN mako_l2binfo_from_header_and_tx
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp, #64..80] = (in_ptr, in_len); [sp, #96..288] = L1BlockInfoData (192B) */
    mov     x19, x0                     /* out */
    mov     x20, x1                     /* hdr */
    mov     x21, x2                     /* first_tx */
    mov     x22, x3                     /* first_tx_len */
    mov     x23, x4                     /* cfg */
    ldr     x5, [x20, #BINFO_NUMBER]
    ldr     x6, [x23, #RCFG_GENESIS_L2_NUM]
    cmp     x5, x6
    b.eq    .Ll2ft_genesis
    cbz     x22, .Ll2ft_missing_dep
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_deposit_tx_extract_input)
    tbnz    x0, #63, .Ll2ft_ret
    add     x0, sp, #96
    ldp     x1, x2, [sp, #64]
    bl      SYM(mako_l1info_decode_calldata)
    tbnz    x0, #63, .Ll2ft_l1_err
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #L2BINFO_L1_HASH
    add     x1, sp, #(96 + L1INFO_BLOCK_HASH)
    mov     x2, #4
    bl      SYM(mako_copy_qwords)
    ldr     x4, [sp, #(96 + L1INFO_NUMBER)]
    ldr     x5, [sp, #(96 + L1INFO_SEQ_NUM)]
    mov     x6, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    stp     x4, x5, [x6, #L2BINFO_L1_NUMBER]
    mov     x0, #MAKO_FBE_OK
    ret
.Ll2ft_genesis:
    add     x0, x20, #BINFO_HASH
    add     x1, x23, #RCFG_GENESIS_L2_HASH
    bl      SYM(mako_hash32_eq)
    cbz     x0, .Ll2ft_bad_gen
    mov     x0, x19
    mov     x1, x20
    mov     x2, #(BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #L2BINFO_L1_HASH
    add     x1, x23, #RCFG_GENESIS_L1_HASH
    mov     x2, #(EPOCH_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    mov     x6, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    str     xzr, [x6, #L2BINFO_SEQ_NUM]
    mov     x0, #MAKO_FBE_OK
    ret
.Ll2ft_bad_gen:
    mov     x0, #MAKO_FBE_INVALID_GENESIS_HASH
    b       .Ll2ft_ret
.Ll2ft_missing_dep:
    mov     x0, #MAKO_FBE_MISSING_L1_DEPOSIT
    b       .Ll2ft_ret
.Ll2ft_l1_err:
    mov     x0, #MAKO_FBE_L1INFO_DECODE_ERR
.Ll2ft_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_l2binfo_from_header_and_tx

/* u64 mako_encode_ecotone_scalar(u8 out32[32], u64 blob_scalar, u64 base_scalar) -> 0.
 * Zero-spill leaf writing Ecotone v1 encoded scalar: 0x01 || 0*23 || be32(blob) || be32(base). */
FN_BEGIN mako_encode_ecotone_scalar
    mov     x3, #1
    stp     x3, xzr, [x0, #0]
    str     xzr, [x0, #16]
    rev     x1, x1
    lsr     x1, x1, #32
    rev     x2, x2
    lsr     x2, x2, #32
    str     w1, [x0, #24]
    str     w2, [x0, #28]
    mov     x0, #MAKO_OK
    ret
FN_END mako_encode_ecotone_scalar

/* u64 mako_syscfg_copy_base_fields(SystemConfig *out, const L1BlockInfoData *info,
 *                                  u64 gas_limit) -> initial_flags.
 * Populates batcher_addr, overhead, scalar, gas_limit, and Ecotone scalars. */
FN_BEGIN mako_syscfg_copy_base_fields
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                     /* out */
    mov     x20, x1                     /* info */
    mov     x21, x2                     /* gas_limit */
    mov     x1, #(SYSCFG_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    /* Copy 20-byte batcher address */
    add     x3, x20, #L1INFO_BATCHER_ADDR
    ldp     x4, x5, [x3, #0]
    ldr     w6, [x3, #16]
    add     x7, x19, #SYSCFG_BATCHER_ADDR
    stp     x4, x5, [x7, #0]
    str     w6, [x7, #16]
    str     x21, [x19, #SYSCFG_GAS_LIMIT]
    ldrb    w8, [x20, #L1INFO_VARIANT]
    cbnz    w8, .Lscb_ecotone
    /* Bedrock: copy 32B overhead and 32B scalar verbatim */
    add     x0, x19, #SYSCFG_OVERHEAD
    add     x1, x20, #L1INFO_OVERHEAD
    mov     x2, #8
    bl      SYM(mako_copy_qwords)
    mov     x0, #0
    b       .Lscb_ret
.Lscb_ecotone:
    ldr     w1, [x20, #L1INFO_BLOB_BASE_FEE_SCALAR]
    ldr     w2, [x20, #L1INFO_BASE_FEE_SCALAR]
    str     x2, [x19, #SYSCFG_BASE_FEE_SCALAR]
    str     x1, [x19, #SYSCFG_BLOB_BASE_FEE_SCALAR]
    add     x0, x19, #SYSCFG_SCALAR
    bl      SYM(mako_encode_ecotone_scalar)
    mov     x0, #(SYSCFG_FLAG_BASE_FEE_SCALAR | SYSCFG_FLAG_BLOB_BASE_FEE_SCALAR)
.Lscb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_syscfg_copy_base_fields

/* i64 mako_syscfg_apply_fork_fields(SystemConfig *out, const L1BlockInfoData *info,
 *                                   const u8 *extra, u64 extra_len,
 *                                   const RollupConfig *cfg, u64 ts, u64 flags) -> MAKO_FBE_OK|<0.
 * Applies Holocene/Jovian extra_data and Isthmus/Jovian operator & DA footprint fields. */
FN_BEGIN mako_syscfg_apply_fork_fields
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                     /* out */
    mov     x20, x1                     /* info */
    mov     x21, x2                     /* extra */
    mov     x22, x3                     /* extra_len */
    mov     x23, x4                     /* cfg */
    mov     x24, x5                     /* ts */
    mov     x25, x6                     /* flags */
    /* Jovian extra_data supersedes Holocene extra_data */
    mov     x0, x23
    mov     x1, #MAKO_FORK_JOVIAN
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lsaf_try_holo
    add     x0, x19, #SYSCFG_EIP1559_DENOM
    add     x1, x19, #SYSCFG_EIP1559_ELASTIC
    add     x2, x19, #SYSCFG_MIN_BASE_FEE
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_jovian_extra_decode)
    tbnz    x0, #63, .Lsaf_extra_err
    orr     x25, x25, #SYSCFG_FLAG_EIP1559
    orr     x25, x25, #SYSCFG_FLAG_MIN_BASE_FEE
    b       .Lsaf_isthmus
.Lsaf_try_holo:
    mov     x0, x23
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lsaf_isthmus
    add     x0, x19, #SYSCFG_EIP1559_DENOM
    add     x1, x19, #SYSCFG_EIP1559_ELASTIC
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_holocene_extra_decode)
    tbnz    x0, #63, .Lsaf_extra_err
    orr     x25, x25, #SYSCFG_FLAG_EIP1559
.Lsaf_isthmus:
    mov     x0, x23
    mov     x1, #MAKO_FORK_ISTHMUS
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lsaf_da
    ldr     w3, [x20, #L1INFO_OP_FEE_SCALAR]
    ldr     x4, [x20, #L1INFO_OP_FEE_CONST]
    str     w3, [x19, #SYSCFG_OP_FEE_SCALAR]
    str     x4, [x19, #SYSCFG_OP_FEE_CONST]
    orr     x25, x25, #SYSCFG_FLAG_OP_FEE
.Lsaf_da:
    ldrb    w5, [x20, #L1INFO_VARIANT]
    cmp     w5, #MAKO_L1INFO_JOVIAN
    b.ne    .Lsaf_commit
    ldrh    w6, [x20, #L1INFO_DA_FOOTPRINT_SCALAR]
    strh    w6, [x19, #SYSCFG_DA_FOOTPRINT_SCALAR]
    orr     x25, x25, #SYSCFG_FLAG_DA_FOOTPRINT
.Lsaf_commit:
    mov     x3, x19
    mov     x4, x25
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     w4, [x3, #SYSCFG_FLAGS]
    mov     x0, #MAKO_FBE_OK
    ret
.Lsaf_extra_err:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x0, #MAKO_FBE_EXTRA_DATA_INVALID
    ret
FN_END mako_syscfg_apply_fork_fields

/* i64 mako_syscfg_from_l2_block(SystemConfig *out, const BlockInfo *hdr, u64 gas_limit,
 *                               const u8 *extra, u64 extra_len, const u8 *first_tx,
 *                               u64 first_tx_len, const RollupConfig *cfg) -> MAKO_FBE_OK|<0.
 * OP Stack utils::to_system_config parity for genesis and non-genesis L2 blocks. */
FN_BEGIN mako_syscfg_from_l2_block
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp, #80..96] = (in_ptr, in_len); [sp, #112..304] = L1BlockInfoData (192B) */
    mov     x19, x0                     /* out */
    mov     x20, x1                     /* hdr */
    mov     x21, x2                     /* gas_limit */
    mov     x22, x3                     /* extra */
    mov     x23, x4                     /* extra_len */
    mov     x24, x5                     /* first_tx */
    mov     x25, x6                     /* first_tx_len */
    mov     x26, x7                     /* cfg */
    ldr     x8, [x20, #BINFO_NUMBER]
    ldr     x9, [x26, #RCFG_GENESIS_L2_NUM]
    cmp     x8, x9
    b.eq    .Lscfb_genesis
    cbz     x25, .Lscfb_missing_dep
    mov     x0, x24
    mov     x1, x25
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_deposit_tx_extract_input)
    tbnz    x0, #63, .Lscfb_ret
    add     x0, sp, #112
    ldp     x1, x2, [sp, #80]
    bl      SYM(mako_l1info_decode_calldata)
    tbnz    x0, #63, .Lscfb_l1_err
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, x21
    bl      SYM(mako_syscfg_copy_base_fields)
    mov     x6, x0
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, x22
    mov     x3, x23
    mov     x4, x26
    ldr     x5, [x20, #BINFO_TIMESTAMP]
    bl      SYM(mako_syscfg_apply_fork_fields)
    b       .Lscfb_ret
.Lscfb_genesis:
    add     x0, x20, #BINFO_HASH
    add     x1, x26, #RCFG_GENESIS_L2_HASH
    bl      SYM(mako_hash32_eq)
    cbz     x0, .Lscfb_bad_gen
    mov     x0, x19
    ldr     x1, [x26, #RCFG_L2_CHAIN_ID]
    bl      SYM(mako_genesis_syscfg_load)
    b       .Lscfb_ret
.Lscfb_bad_gen:
    mov     x0, #MAKO_FBE_INVALID_GENESIS_HASH
    b       .Lscfb_ret
.Lscfb_missing_dep:
    mov     x0, #MAKO_FBE_MISSING_L1_DEPOSIT
    b       .Lscfb_ret
.Lscfb_l1_err:
    mov     x0, #MAKO_FBE_L1INFO_DECODE_ERR
.Lscfb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_syscfg_from_l2_block

/* u64 mako_sync_status_init(SyncStatus *ss, const RollupConfig *cfg) -> 0.
 * Zeroes SyncStatus and anchors all 4 L2 heads & 5 L1 cursors at genesis. */
FN_BEGIN mako_sync_status_init
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* ss */
    mov     x20, x1                     /* cfg */
    mov     x1, #(SYNC_SIZE / 8)
    bl      SYM(mako_zero_qwords)
    /* Anchor all 5 L1 BlockInfo cursors with genesis L1 hash & number */
    mov     x21, #0
    mov     x22, x19
.Lssi_l1_loop:
    cmp     x21, #5
    b.hs    .Lssi_l2
    mov     x0, x22
    add     x1, x20, #RCFG_GENESIS_L1_HASH
    mov     x2, #4
    bl      SYM(mako_copy_qwords)
    ldr     x6, [x20, #RCFG_GENESIS_L1_NUM]
    str     x6, [x22, #BINFO_NUMBER]
    add     x22, x22, #BINFO_SIZE
    add     x21, x21, #1
    b       .Lssi_l1_loop
.Lssi_l2:
    add     x0, x19, #SYNC_UNSAFE_L2
    mov     x1, x20
    bl      SYM(mako_l2binfo_from_genesis)
    add     x0, x19, #SYNC_SAFE_L2
    add     x1, x19, #SYNC_UNSAFE_L2
    mov     x2, #(L2BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #SYNC_FINALIZED_L2
    add     x1, x19, #SYNC_UNSAFE_L2
    mov     x2, #(L2BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #SYNC_LOCAL_SAFE_L2
    add     x1, x19, #SYNC_UNSAFE_L2
    mov     x2, #(L2BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sync_status_init

/* u64 mako_sync_status_from_engine(SyncStatus *ss, const EngineDriver *eng,
 *                                  const BlockInfo *cur_l1, const BlockInfo *head_l1,
 *                                  const BlockInfo *safe_l1, const BlockInfo *fin_l1) -> 0.
 * Snapshots EngineDriver L2 heads + L1 progression into OP Stack SyncStatus. */
FN_BEGIN mako_sync_status_from_engine
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ss */
    mov     x20, x1                     /* eng */
    mov     x21, x2                     /* cur_l1 */
    mov     x22, x3                     /* head_l1 */
    mov     x23, x4                     /* safe_l1 */
    mov     x24, x5                     /* fin_l1 */
    /* 5 L1 BlockInfo slots (current_l1_finalized mirrors finalized_l1) */
    add     x0, x19, #SYNC_CURRENT_L1
    mov     x1, x21
    mov     x2, #(BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #SYNC_CURRENT_L1_FIN
    mov     x1, x24
    mov     x2, #(BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #SYNC_HEAD_L1
    mov     x1, x22
    mov     x2, #(BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #SYNC_SAFE_L1
    mov     x1, x23
    mov     x2, #(BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #SYNC_FINALIZED_L1
    mov     x1, x24
    mov     x2, #(BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    /* 4 L2BlockInfo slots from EngineDriver */
    add     x0, x19, #SYNC_UNSAFE_L2
    add     x1, x20, #ENG_UNSAFE_HEAD
    mov     x2, #(L2BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #SYNC_SAFE_L2
    add     x1, x20, #ENG_SAFE_HEAD
    mov     x2, #(L2BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #SYNC_FINALIZED_L2
    add     x1, x20, #ENG_FINALIZED_HEAD
    mov     x2, #(L2BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    add     x0, x19, #SYNC_LOCAL_SAFE_L2
    add     x1, x20, #ENG_LOCAL_SAFE_HEAD
    mov     x2, #(L2BINFO_SIZE / 8)
    bl      SYM(mako_copy_qwords)
    mov     x0, #MAKO_OK
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sync_status_from_engine

/* u64 mako_sync_status_check_invariants(const SyncStatus *ss) -> 0 or 1.
 * Verifies L2 & L1 monotonicity and current_l1_finalized == finalized_l1. */
FN_BEGIN mako_sync_status_check_invariants
    ldr     x1, [x0, #(SYNC_FINALIZED_L2 + L2BINFO_NUMBER)]
    ldr     x2, [x0, #(SYNC_SAFE_L2 + L2BINFO_NUMBER)]
    ldr     x3, [x0, #(SYNC_LOCAL_SAFE_L2 + L2BINFO_NUMBER)]
    ldr     x4, [x0, #(SYNC_UNSAFE_L2 + L2BINFO_NUMBER)]
    ldr     x5, [x0, #(SYNC_FINALIZED_L1 + BINFO_NUMBER)]
    ldr     x6, [x0, #(SYNC_SAFE_L1 + BINFO_NUMBER)]
    ldr     x7, [x0, #(SYNC_HEAD_L1 + BINFO_NUMBER)]
    ldr     x8, [x0, #(SYNC_CURRENT_L1_FIN + BINFO_NUMBER)]
    cmp     x1, x2
    b.hi    .Lssci_no
    cmp     x2, x3
    b.hi    .Lssci_no
    cmp     x3, x4
    b.hi    .Lssci_no
    cmp     x5, x6
    b.hi    .Lssci_no
    cmp     x6, x7
    b.hi    .Lssci_no
    cmp     x8, x5
    b.ne    .Lssci_no
    mov     x0, #1
    ret
.Lssci_no:
    mov     x0, #0
    ret
FN_END mako_sync_status_check_invariants

/* u64 mako_timing_block_interval_ms(const RollupConfig *cfg, u64 ts) -> ms.
 * Denim+: 200 ms native subsecond cadence; pre-Denim: cfg->block_time * 1000. */
FN_BEGIN mako_timing_block_interval_ms
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x2, x1
    mov     x1, #MAKO_FORK_DENIM
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Ltbim_denim
    ldr     x1, [x19, #RCFG_BLOCK_TIME]
    movz    x2, #1000
    mul     x0, x1, x2
    b       .Ltbim_ret
.Ltbim_denim:
    mov     x0, #MAKO_L2_SLOT_DENIM_MS
.Ltbim_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_timing_block_interval_ms

/* u64 mako_timing_seal_deadline_ns(const RollupConfig *cfg, u64 slot_start_ns, u64 ts) -> ns.
 * Computes slot_start_ns + min(interval_ms, 150) * 1_000_000, saturating at UINT64_MAX. */
FN_BEGIN mako_timing_seal_deadline_ns
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1                     /* slot_start_ns */
    mov     x1, x2                      /* ts */
    bl      SYM(mako_timing_block_interval_ms)
    mov     x2, #MAKO_DEFAULT_SEAL_OFFSET_MS
    cmp     x0, x2
    b.hi    .Ltsdn_cap
    movz    x3, #0x4240
    movk    x3, #0x000f, lsl #16        /* 1_000_000 ns/ms */
    mul     x4, x0, x3
    b       .Ltsdn_add
.Ltsdn_cap:
    movz    x4, #0xd180
    movk    x4, #0x08f0, lsl #16        /* 150_000_000 ns */
.Ltsdn_add:
    adds    x0, x19, x4
    b.cc    .Ltsdn_ret
    mov     x0, #-1
.Ltsdn_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_timing_seal_deadline_ns

/* u64 mako_epoch_in_seq_window(const RollupConfig *cfg, u64 l1_num, u64 epoch_num) -> 0 or 1.
 * Overflow-free check: epoch_num <= l1_num && (l1_num - epoch_num) < cfg->seq_window_size. */
FN_BEGIN mako_epoch_in_seq_window
    ldr     x3, [x0, #RCFG_SEQ_WINDOW_SIZE]
    cmp     x1, x2
    b.lo    .Leisw_no
    sub     x4, x1, x2
    cmp     x4, x3
    cset    x0, lo
    ret
.Leisw_no:
    mov     x0, #0
    ret
FN_END mako_epoch_in_seq_window

/* u64 mako_epoch_drift_ok(const RollupConfig *cfg, u64 l2_ts, u64 l1_ts) -> 0 or 1.
 * Overflow-free check: l2_ts >= l1_ts && (l2_ts - l1_ts) <= max_seq_drift(cfg, l1_ts). */
FN_BEGIN mako_epoch_drift_ok
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                     /* l2_ts */
    mov     x20, x2                     /* l1_ts */
    mov     x1, x2                      /* l1_ts */
    bl      SYM(mako_rollup_max_seq_drift)
    cmp     x19, x20
    b.lo    .Ledo_no
    sub     x1, x19, x20
    cmp     x1, x0
    cset    x0, ls
    b       .Ledo_ret
.Ledo_no:
    mov     x0, #0
.Ledo_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_epoch_drift_ok
