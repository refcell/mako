/* OP Stack L1 SystemConfig ConfigUpdate(uint256,uint8,bytes) log decoder & validator
 * for update types 0..7 (Batcher, GasConfig, GasLimit, UnsafeBlockSigner, EIP-1559,
 * OperatorFee, MinBaseFee, DaFootprintGasScalar) in pure AArch64 assembly.
 *
 * Matches public base/base crates/common/genesis/src/system/{log,update}.rs and
 * updates/ modules byte-for-byte. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* keccak256("ConfigUpdate(uint256,uint8,bytes)") =
 * 0x1d2b0bda21d56b8bd12d4f94ebacffdfb35f5e226f84b461103bb8beab6353be */
.globl SYM(mako_sysupd_topic0)
SYM(mako_sysupd_topic0):
    .byte 0x1d,0x2b,0x0b,0xda,0x21,0xd5,0x6b,0x8b
    .byte 0xd1,0x2d,0x4f,0x94,0xeb,0xac,0xff,0xdf
    .byte 0xb3,0x5f,0x5e,0x22,0x6f,0x84,0xb4,0x61
    .byte 0x10,0x3b,0xb8,0xbe,0xab,0x63,0x53,0xbe

/* i64 mako_gen_sysupd_topic_check(const MakoLog *log)
 * Validates num_topics >= 3, topics[0] == ConfigUpdate topic0, topics[1] == 0 (v0),
 * and be64(topics[2][24..32]) <= 7. Returns kind (0..7) or MAKO_ERR_INVALID. */
FN_BEGIN mako_gen_sysupd_topic_check
    ldr     x1, [x0, #LOG_NUM_TOPICS]
    cmp     x1, #3
    b.lo    .Ltc_err
    ADR_PAGE(x2, SYM(mako_sysupd_topic0))
    ADD_PAGEOFF(x2, SYM(mako_sysupd_topic0))
    ldp     x3, x4, [x0, #LOG_TOPICS]
    ldp     x5, x6, [x2, #0]
    eor     x3, x3, x5
    eor     x4, x4, x6
    orr     x7, x3, x4
    ldp     x3, x4, [x0, #(LOG_TOPICS + 16)]
    ldp     x5, x6, [x2, #16]
    eor     x3, x3, x5
    eor     x4, x4, x6
    orr     x7, x7, x3
    orr     x7, x7, x4
    cbnz    x7, .Ltc_err
    ldp     x3, x4, [x0, #(LOG_TOPICS + 32)]
    ldp     x5, x6, [x0, #(LOG_TOPICS + 48)]
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x3, x3, x5
    cbnz    x3, .Ltc_err
    ldr     x0, [x0, #(LOG_TOPICS + 88)]
    rev     x0, x0
    cmp     x0, #MAKO_SYSUPD_DA_FOOTPRINT
    b.hi    .Ltc_err
    ret
.Ltc_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gen_sysupd_topic_check

/* i64 mako_gen_sysupd_abi_hdr(const u8 *data, u64 data_len, u64 expected_pay_len)
 * Validates data_len == 64 + expected_pay_len, ABI uint64 pointer at [0..32] == 32,
 * and ABI uint64 length at [32..64] == expected_pay_len. Returns 0 or MAKO_ERR_INVALID. */
FN_BEGIN mako_gen_sysupd_abi_hdr
    cmp     x1, #64
    b.lo    .Lah_err
    sub     x3, x1, #64
    cmp     x3, x2
    b.ne    .Lah_err
    ldp     x3, x4, [x0, #0]
    ldr     x5, [x0, #16]
    orr     x3, x3, x4
    orr     x3, x3, x5
    cbnz    x3, .Lah_err
    ldr     x3, [x0, #24]
    rev     x3, x3
    cmp     x3, #32
    b.ne    .Lah_err
    ldp     x3, x4, [x0, #32]
    ldr     x5, [x0, #48]
    orr     x3, x3, x4
    orr     x3, x3, x5
    cbnz    x3, .Lah_err
    ldr     x3, [x0, #56]
    rev     x3, x3
    cmp     x3, x2
    b.ne    .Lah_err
    mov     x0, #MAKO_OK
    ret
.Lah_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gen_sysupd_abi_hdr

/* i64 mako_gen_sysupd_ecotone_scalar_ok(const u8 *scalar_be32)
 * Validates Ecotone versioned L1 gas scalar (v0: bytes[1..28]==0; v1: bytes[1..24]==0).
 * Returns MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_gen_sysupd_ecotone_scalar_ok
    ldrb    w1, [x0, #0]
    cbz     w1, .Les_v0
    cmp     w1, #1
    b.ne    .Les_err
    ldr     x2, [x0, #0]
    lsr     x2, x2, #8
    ldp     x3, x4, [x0, #8]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Les_err
    mov     x0, #MAKO_OK
    ret
.Les_v0:
    ldp     x2, x3, [x0, #0]
    ldr     x4, [x0, #16]
    ldr     w5, [x0, #24]
    orr     x2, x2, x3
    orr     x4, x4, x5
    orr     x2, x2, x4
    cbnz    x2, .Les_err
    mov     x0, #MAKO_OK
    ret
.Les_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gen_sysupd_ecotone_scalar_ok

/* u64 mako_gen_sysupd_da_scalar_or_default(u64 scalar)
 * Jovian spec: DA footprint gas scalar of 0 defaults to 400. */
FN_BEGIN mako_gen_sysupd_da_scalar_or_default
    mov     x1, #MAKO_DA_FOOTPRINT_DEFAULT
    cmp     x0, #0
    csel    x0, x1, x0, eq
    ret
FN_END mako_gen_sysupd_da_scalar_or_default

/* i64 mako_gen_sysupd_decode_addr(MakoSysCfgUpdate *out, const u8 *pay32, u64 kind)
 * Validates ABI-encoded address in pay32[0..32] (bytes[0..12] == 0) and writes out. */
FN_BEGIN mako_gen_sysupd_decode_addr
    ldr     x3, [x1, #0]
    ldr     w4, [x1, #8]
    orr     x3, x3, x4
    cbnz    x3, .Lda_err
    stp     x2, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    stp     xzr, xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    ldr     x3, [x1, #12]
    ldr     x4, [x1, #20]
    ldr     w5, [x1, #28]
    str     x3, [x0, #SYSUPD_ADDR]
    str     x4, [x0, #(SYSUPD_ADDR + 8)]
    str     w5, [x0, #(SYSUPD_ADDR + 16)]
    mov     x0, #MAKO_OK
    ret
.Lda_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gen_sysupd_decode_addr

/* i64 mako_gen_sysupd_decode_gas_cfg(MakoSysCfgUpdate *out, const u8 *pay64, u64 ecotone)
 * Decodes GasConfig (kind=1). When ecotone!=0: invalid scalar sets SYSUPD_FLAG_IGNORED
 * and returns MAKO_OK; valid scalar zeroes overhead and writes scalar. */
FN_BEGIN mako_gen_sysupd_decode_gas_cfg
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x3, #MAKO_SYSUPD_GAS_CONFIG
    stp     x3, xzr, [x19, #0]
    stp     xzr, xzr, [x19, #16]
    stp     xzr, xzr, [x19, #32]
    stp     xzr, xzr, [x19, #48]
    stp     xzr, xzr, [x19, #64]
    stp     xzr, xzr, [x19, #80]
    cbz     x2, .Ldgc_pre
    add     x0, x20, #32
    bl      SYM(mako_gen_sysupd_ecotone_scalar_ok)
    mov     x1, x19
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    tbnz    x0, #63, .Ldgc_ign
    ldp     x3, x4, [x2, #32]
    ldp     x5, x6, [x2, #48]
    stp     x3, x4, [x1, #SYSUPD_SCALAR]
    stp     x5, x6, [x1, #(SYSUPD_SCALAR + 16)]
    mov     x0, #MAKO_OK
    ret
.Ldgc_ign:
    mov     x3, #MAKO_SYSUPD_FLAG_IGNORED
    str     x3, [x1, #SYSUPD_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Ldgc_pre:
    mov     x1, x19
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [x1, #SYSUPD_OVERHEAD]
    stp     x5, x6, [x1, #(SYSUPD_OVERHEAD + 16)]
    ldp     x3, x4, [x2, #32]
    ldp     x5, x6, [x2, #48]
    stp     x3, x4, [x1, #SYSUPD_SCALAR]
    stp     x5, x6, [x1, #(SYSUPD_SCALAR + 16)]
    mov     x0, #MAKO_OK
    ret
FN_END mako_gen_sysupd_decode_gas_cfg

/* i64 mako_gen_sysupd_decode_scalar_kind(MakoSysCfgUpdate *out, const u8 *pay32, u64 kind)
 * Decodes scalar kinds: 2 (GasLimit), 4 (Eip1559), 5 (OpFee), 6 (MinBaseFee), 7 (DaFootprint). */
FN_BEGIN mako_gen_sysupd_decode_scalar_kind
    cmp     x2, #MAKO_SYSUPD_OP_FEE
    b.eq    .Ldsk_opfee
    cmp     x2, #MAKO_SYSUPD_DA_FOOTPRINT
    b.eq    .Ldsk_da
    cmp     x2, #MAKO_SYSUPD_GAS_LIMIT
    b.eq    .Ldsk_u64
    cmp     x2, #MAKO_SYSUPD_MIN_BASE_FEE
    b.eq    .Ldsk_u64
    cmp     x2, #MAKO_SYSUPD_EIP1559
    b.ne    .Ldsk_err
.Ldsk_u64:
    /* Strict ABI uint64: pay32[0..24] == 0. */
    ldp     x3, x4, [x1, #0]
    ldr     x5, [x1, #16]
    orr     x3, x3, x4
    orr     x3, x3, x5
    cbnz    x3, .Ldsk_err
    ldr     x3, [x1, #24]
    rev     x3, x3
    cmp     x2, #MAKO_SYSUPD_EIP1559
    b.eq    .Ldsk_1559
    mov     x4, #0
    b       .Ldsk_store
.Ldsk_1559:
    lsr     x5, x3, #32
    and     x4, x3, #0xFFFFFFFF
    mov     x3, x5
    b       .Ldsk_store
.Ldsk_opfee:
    /* OperatorFee: pay32[20..24] = be32 scalar, pay32[24..32] = be64 constant. */
    ldr     w3, [x1, #20]
    rev     x3, x3
    lsr     x3, x3, #32
    ldr     x4, [x1, #24]
    rev     x4, x4
    b       .Ldsk_store
.Ldsk_da:
    /* Strict ABI uint16: pay32[0..30] == 0, pay32[30..32] = be16 scalar. */
    ldp     x3, x4, [x1, #0]
    ldr     x5, [x1, #16]
    ldr     w6, [x1, #24]
    ldrh    w7, [x1, #28]
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x3, x3, x5
    orr     x3, x3, x7
    cbnz    x3, .Ldsk_err
    ldrb    w3, [x1, #30]
    ldrb    w4, [x1, #31]
    orr     x3, x4, x3, lsl #8
    mov     x4, #0
.Ldsk_store:
    stp     x2, xzr, [x0, #0]
    stp     x3, x4, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    stp     xzr, xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    mov     x0, #MAKO_OK
    ret
.Ldsk_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gen_sysupd_decode_scalar_kind

/* i64 mako_gen_sysupd_decode_log(MakoSysCfgUpdate *out, const MakoLog *log, u64 ecotone)
 * Full SystemConfigLog::build dispatcher across update types 0..7. */
FN_BEGIN mako_gen_sysupd_decode_log
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* log */
    mov     x21, x2                 /* ecotone */
    mov     x0, x1
    bl      SYM(mako_gen_sysupd_topic_check)
    tbnz    x0, #63, .Ldl_err
    mov     x22, x0                 /* kind (0..7) */
    ldp     x0, x1, [x20, #LOG_DATA]/* data_ptr, data_len */
    mov     x20, x0                 /* save data_ptr */
    mov     x2, #32
    mov     x3, #64
    cmp     x22, #MAKO_SYSUPD_GAS_CONFIG
    csel    x2, x3, x2, eq
    bl      SYM(mako_gen_sysupd_abi_hdr)
    tbnz    x0, #63, .Ldl_err
    add     x1, x20, #64            /* pay = data_ptr + 64 */
    mov     x0, x19
    mov     x2, x22
    cbz     x22, .Ldl_addr
    cmp     x22, #MAKO_SYSUPD_SIGNER
    b.eq    .Ldl_addr
    cmp     x22, #MAKO_SYSUPD_GAS_CONFIG
    b.eq    .Ldl_gascfg
    bl      SYM(mako_gen_sysupd_decode_scalar_kind)
    b       .Ldl_ret
.Ldl_addr:
    bl      SYM(mako_gen_sysupd_decode_addr)
    b       .Ldl_ret
.Ldl_gascfg:
    mov     x2, x21
    bl      SYM(mako_gen_sysupd_decode_gas_cfg)
.Ldl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ldl_err:
    mov     x0, #MAKO_ERR_INVALID
    b       .Ldl_ret
FN_END mako_gen_sysupd_decode_log
