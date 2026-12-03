/* OP Stack SystemConfig L1 ConfigUpdate log updater (Bedrock..Jovian, all 8 update kinds)
 * and Holocene/Jovian header extra_data codecs in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_RODATA
.p2align 3
/* keccak256("ConfigUpdate(uint256,uint8,bytes)") */
L_syscfg_topic0:
    .byte 0x1d, 0x2b, 0x0b, 0xda, 0x21, 0xd5, 0x6b, 0x8b
    .byte 0xd1, 0x2d, 0x4f, 0x94, 0xeb, 0xac, 0xff, 0xdf
    .byte 0xb3, 0x5f, 0x5e, 0x22, 0x6f, 0x84, 0xb4, 0x61
    .byte 0x10, 0x3b, 0xb8, 0xbe, 0xab, 0x63, 0x53, 0xbe

/* i64 mako_holocene_extra_encode(u8 out9[9], u64 denom, u64 elastic,
 *                                u64 def_denom, u64 def_elastic) -> 9 or MAKO_ERR_INVALID.
 * Encodes 0x00 || be32(eff_denom) || be32(eff_elastic); (0,0) substitutes defaults. */
FN_BEGIN mako_holocene_extra_encode
    orr     x5, x1, x2
    cbz     x5, .Lhee_def
    cbz     x1, .Lhee_inv
    cbz     x2, .Lhee_inv
    b       .Lhee_emit
.Lhee_def:
    mov     x1, x3
    mov     x2, x4
.Lhee_emit:
    strb    wzr, [x0, #0]
    rev     x1, x1
    lsr     x1, x1, #32
    rev     x2, x2
    lsr     x2, x2, #32
    str     w1, [x0, #1]
    str     w2, [x0, #5]
    mov     x0, #9
    ret
.Lhee_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_holocene_extra_encode

/* i64 mako_holocene_extra_decode(u32 *out_denom, u32 *out_elastic,
 *                                const u8 *buf, u64 len) -> MAKO_OK or < 0. */
FN_BEGIN mako_holocene_extra_decode
    cmp     x3, #9
    b.ne    .Lhed_bounds
    ldrb    w4, [x2, #0]
    cbnz    w4, .Lhed_inv
    ldr     w5, [x2, #1]
    ldr     w6, [x2, #5]
    rev     x5, x5
    lsr     x5, x5, #32
    rev     x6, x6
    lsr     x6, x6, #32
    str     w5, [x0, #0]
    str     w6, [x1, #0]
    mov     x0, #MAKO_OK
    ret
.Lhed_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lhed_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_holocene_extra_decode

/* i64 mako_jovian_extra_encode(u8 out17[17], u64 denom, u64 elastic,
 *                              u64 def_denom, u64 def_elastic, u64 min_base_fee) -> 17 or -1.
 * Encodes 0x01 || be32(eff_denom) || be32(eff_elastic) || be64(min_base_fee). */
FN_BEGIN mako_jovian_extra_encode
    orr     x6, x1, x2
    cbz     x6, .Ljee_def
    cbz     x1, .Ljee_inv
    cbz     x2, .Ljee_inv
    b       .Ljee_emit
.Ljee_def:
    mov     x1, x3
    mov     x2, x4
.Ljee_emit:
    mov     w7, #1
    strb    w7, [x0, #0]
    rev     x1, x1
    lsr     x1, x1, #32
    rev     x2, x2
    lsr     x2, x2, #32
    rev     x5, x5
    str     w1, [x0, #1]
    str     w2, [x0, #5]
    str     x5, [x0, #9]
    mov     x0, #17
    ret
.Ljee_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_jovian_extra_encode

/* i64 mako_jovian_extra_decode(u32 *out_denom, u32 *out_elastic, u64 *out_min_bf,
 *                              const u8 *buf, u64 len) -> MAKO_OK or < 0. */
FN_BEGIN mako_jovian_extra_decode
    cmp     x4, #17
    b.ne    .Ljed_bounds
    ldrb    w5, [x3, #0]
    cmp     w5, #1
    b.ne    .Ljed_inv
    ldr     w6, [x3, #1]
    ldr     w7, [x3, #5]
    ldr     x8, [x3, #9]
    rev     x6, x6
    lsr     x6, x6, #32
    rev     x7, x7
    lsr     x7, x7, #32
    rev     x8, x8
    str     w6, [x0, #0]
    str     w7, [x1, #0]
    str     x8, [x2, #0]
    mov     x0, #MAKO_OK
    ret
.Ljed_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Ljed_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_jovian_extra_decode

/* i64 mako_syscfg_check_log_hdr(const u8 topics[96], const u8 *data, u64 data_len) -> kind or <0.
 * Zero-spill leaf validating ConfigUpdate topic0, version==0, kind in 0..7, and ABI hdr. */
FN_BEGIN mako_syscfg_check_log_hdr
    ADR_PAGE(x3, L_syscfg_topic0)
    ADD_PAGEOFF(x3, L_syscfg_topic0)
    ldp     x4, x5, [x0, #0]
    ldp     x6, x7, [x3, #0]
    eor     x4, x4, x6
    eor     x5, x5, x7
    orr     x8, x4, x5
    ldp     x4, x5, [x0, #16]
    ldp     x6, x7, [x3, #16]
    eor     x4, x4, x6
    eor     x5, x5, x7
    orr     x8, x8, x4
    orr     x8, x8, x5
    /* topic1 (version) == 0 */
    ldp     x4, x5, [x0, #32]
    ldp     x6, x7, [x0, #48]
    orr     x8, x8, x4
    orr     x8, x8, x5
    orr     x8, x8, x6
    orr     x8, x8, x7
    /* topic2[0..24] == 0 */
    ldp     x4, x5, [x0, #64]
    ldr     x6, [x0, #80]
    orr     x8, x8, x4
    orr     x8, x8, x5
    orr     x8, x8, x6
    cbnz    x8, .Lsclh_inv
    ldr     x9, [x0, #88]
    rev     x9, x9                      /* update_kind */
    cmp     x9, #7
    b.hi    .Lsclh_inv
    /* Expected data_len = 128 (abi_len = 64) for GasConfig (1), else 96 (abi_len = 32). */
    mov     x10, #96
    mov     x11, #128
    cmp     x9, #1
    csel    x10, x11, x10, eq
    cmp     x2, x10
    b.ne    .Lsclh_bounds
    /* ABI ptr == 32 (data[0..24]==0, be64(data[24..32])==32) & abi_len == expected - 64. */
    ldp     x4, x5, [x1, #0]
    ldr     x6, [x1, #16]
    orr     x4, x4, x5
    orr     x4, x4, x6
    cbnz    x4, .Lsclh_inv
    ldr     x5, [x1, #24]
    rev     x5, x5
    cmp     x5, #32
    b.ne    .Lsclh_inv
    ldp     x4, x5, [x1, #32]
    ldr     x6, [x1, #48]
    orr     x4, x4, x5
    orr     x4, x4, x6
    cbnz    x4, .Lsclh_inv
    ldr     x5, [x1, #56]
    rev     x5, x5
    sub     x10, x10, #64
    cmp     x5, x10
    b.ne    .Lsclh_inv
    mov     x0, x9
    ret
.Lsclh_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lsclh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_syscfg_check_log_hdr

/* i64 mako_syscfg_apply_gas_config(SystemConfig *sc, const u8 data[128], u64 ecotone) -> 1.
 * Applies GasConfig (kind 1): in Ecotone validates scalar (retaining old if invalid) and
 * zeroes overhead; pre-Ecotone writes overhead + scalar directly. */
FN_BEGIN mako_syscfg_apply_gas_config
    cbz     x2, .Lsagc_bedrock
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    add     x0, x1, #96                 /* scalar BE bytes */
    bl      SYM(mako_syscfg_check_ecotone_scalar)
    mov     x3, x19
    mov     x4, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    tbnz    x0, #63, .Lsagc_done        /* invalid Ecotone scalar -> retain old config! */
    /* Ecotone valid: zero overhead, copy scalar[32]. */
    ldp     x5, x6, [x4, #96]
    ldp     x7, x8, [x4, #112]
    stp     xzr, xzr, [x3, #SYSCFG_OVERHEAD]
    stp     xzr, xzr, [x3, #(SYSCFG_OVERHEAD + 16)]
    stp     x5, x6, [x3, #SYSCFG_SCALAR]
    stp     x7, x8, [x3, #(SYSCFG_SCALAR + 16)]
.Lsagc_done:
    mov     x0, #1
    ret
.Lsagc_bedrock:
    ldp     x3, x4, [x1, #64]
    ldp     x5, x6, [x1, #80]
    ldp     x7, x8, [x1, #96]
    ldp     x9, x10, [x1, #112]
    stp     x3, x4, [x0, #SYSCFG_OVERHEAD]
    stp     x5, x6, [x0, #(SYSCFG_OVERHEAD + 16)]
    stp     x7, x8, [x0, #SYSCFG_SCALAR]
    stp     x9, x10, [x0, #(SYSCFG_SCALAR + 16)]
    mov     x0, #1
    ret
FN_END mako_syscfg_apply_gas_config

/* i64 mako_syscfg_apply_post_holocene(SystemConfig *sc, const u8 data[96], u64 kind).
 * Zero-spill leaf applying kinds 4 (Eip1559), 5 (OperatorFee), 6 (MinBaseFee), 7 (DaFootprint). */
FN_BEGIN mako_syscfg_apply_post_holocene
    cmp     x2, #4
    b.eq    .Lsph_eip1559
    cmp     x2, #5
    b.eq    .Lsph_opfee
    cmp     x2, #6
    b.eq    .Lsph_minbf
    cmp     x2, #7
    b.ne    .Lsph_inv
    ldp     x6, x7, [x1, #64]
    ldr     x8, [x1, #80]
    ldr     w9, [x1, #88]
    ldrh    w10, [x1, #92]
    orr     x6, x6, x7
    orr     x6, x6, x8
    orr     x6, x6, x9
    orr     x6, x6, x10
    cbnz    x6, .Lsph_inv
    ldrh    w11, [x1, #94]
    rev16   w11, w11
    uxth    w11, w11
    mov     w12, #MAKO_DA_FOOTPRINT_DEFAULT
    cmp     w11, #0
    csel    w11, w12, w11, eq
    ldr     w6, [x0, #SYSCFG_FLAGS]
    orr     w6, w6, #SYSCFG_FLAG_DA_FOOTPRINT
    strh    w11, [x0, #SYSCFG_DA_FOOTPRINT_SCALAR]
    str     w6, [x0, #SYSCFG_FLAGS]
    mov     x0, #7
    ret
.Lsph_eip1559:
    ldp     x6, x7, [x1, #64]
    ldr     x8, [x1, #80]
    orr     x6, x6, x7
    orr     x6, x6, x8
    cbnz    x6, .Lsph_inv
    ldr     w9, [x1, #88]
    ldr     w10, [x1, #92]
    rev     x9, x9
    lsr     x9, x9, #32
    rev     x10, x10
    lsr     x10, x10, #32
    ldr     w6, [x0, #SYSCFG_FLAGS]
    orr     w6, w6, #SYSCFG_FLAG_EIP1559
    str     w9, [x0, #SYSCFG_EIP1559_DENOM]
    str     w10, [x0, #SYSCFG_EIP1559_ELASTIC]
    str     w6, [x0, #SYSCFG_FLAGS]
    mov     x0, #4
    ret
.Lsph_opfee:
    ldr     w9, [x1, #84]
    ldr     x10, [x1, #88]
    rev     x9, x9
    lsr     x9, x9, #32
    rev     x10, x10
    ldr     w6, [x0, #SYSCFG_FLAGS]
    orr     w6, w6, #SYSCFG_FLAG_OP_FEE
    str     w9, [x0, #SYSCFG_OP_FEE_SCALAR]
    str     x10, [x0, #SYSCFG_OP_FEE_CONST]
    str     w6, [x0, #SYSCFG_FLAGS]
    mov     x0, #5
    ret
.Lsph_minbf:
    ldp     x6, x7, [x1, #64]
    ldr     x8, [x1, #80]
    orr     x6, x6, x7
    orr     x6, x6, x8
    cbnz    x6, .Lsph_inv
    ldr     x9, [x1, #88]
    rev     x9, x9
    ldr     w6, [x0, #SYSCFG_FLAGS]
    orr     w6, w6, #SYSCFG_FLAG_MIN_BASE_FEE
    str     x9, [x0, #SYSCFG_MIN_BASE_FEE]
    str     w6, [x0, #SYSCFG_FLAGS]
    mov     x0, #6
    ret
.Lsph_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_syscfg_apply_post_holocene

/* i64 mako_syscfg_apply_log(SystemConfig *sc, const u8 topics[96], const u8 *data,
 *                           u64 data_len, u64 ecotone_active) -> update_kind (0..7) or < 0.
 * Decodes and applies any OP Stack L1 ConfigUpdate event log (Bedrock through Jovian). */
FN_BEGIN mako_syscfg_apply_log
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x4
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_syscfg_check_log_hdr)
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    tbnz    x0, #63, .Lsal_ret
    cbz     x0, .Lsal_batcher
    cmp     x0, #1
    b.eq    .Lsal_gas_cfg
    cmp     x0, #2
    b.eq    .Lsal_gas_lim
    cmp     x0, #3
    b.eq    .Lsal_signer
    stp     x29, x30, [sp, #-16]!
    mov     x2, x0
    mov     x0, x3
    mov     x1, x4
    bl      SYM(mako_syscfg_apply_post_holocene)
    ldp     x29, x30, [sp], #16
    ret
.Lsal_batcher:
    ldr     x6, [x4, #64]
    ldr     w7, [x4, #72]
    orr     x6, x6, x7
    cbnz    x6, .Lsal_inv
    add     x8, x4, #76
    ldp     x9, x10, [x8, #0]
    ldr     w11, [x8, #16]
    stp     x9, x10, [x3, #SYSCFG_BATCHER_ADDR]
    str     w11, [x3, #(SYSCFG_BATCHER_ADDR + 16)]
    ret
.Lsal_gas_cfg:
    stp     x29, x30, [sp, #-16]!
    mov     x0, x3
    mov     x1, x4
    mov     x2, x5
    bl      SYM(mako_syscfg_apply_gas_config)
    ldp     x29, x30, [sp], #16
    ret
.Lsal_gas_lim:
    ldp     x6, x7, [x4, #64]
    ldr     x8, [x4, #80]
    orr     x6, x6, x7
    orr     x6, x6, x8
    cbnz    x6, .Lsal_inv
    ldr     x9, [x4, #88]
    rev     x9, x9
    str     x9, [x3, #SYSCFG_GAS_LIMIT]
    ret
.Lsal_signer:
    ldr     x6, [x4, #64]
    ldr     w7, [x4, #72]
    orr     x6, x6, x7
    cbnz    x6, .Lsal_inv
    ret
.Lsal_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsal_ret:
    ret
FN_END mako_syscfg_apply_log
