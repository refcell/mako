/* Base Receipt Envelope (EIP-2718, Network RLP, Bloomless Storage) & RPC Fee Metadata.
 * Pure AArch64 assembly matching base-ref/crates/common/{consensus/src/receipts,rpc-types,l1-fees}.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* ============================================================================
 * 1. u64 mako_renv_tx_type_valid(u64 ty)
 * Returns 1 iff ty is a valid Base OpTxType: {0x00, 0x01, 0x02, 0x04, 0x79, 0x7e}.
 * Rejects EIP-4844 (0x03) and all other values.
 * ============================================================================ */
FN_BEGIN mako_renv_tx_type_valid
    cmp     x0, #MAKO_TX_LEGACY
    b.eq    .Lrtv_yes
    cmp     x0, #MAKO_TX_EIP2930
    b.eq    .Lrtv_yes
    cmp     x0, #MAKO_TX_EIP1559
    b.eq    .Lrtv_yes
    cmp     x0, #MAKO_TX_EIP7702
    b.eq    .Lrtv_yes
    cmp     x0, #MAKO_TX_BASE_AA
    b.eq    .Lrtv_yes
    cmp     x0, #MAKO_TX_DEPOSIT
    b.eq    .Lrtv_yes
    mov     x0, #0
    ret
.Lrtv_yes:
    mov     x0, #1
    ret
FN_END mako_renv_tx_type_valid

/* ============================================================================
 * 2. u64 mako_renv_has_type_byte(u64 ty)
 * Returns 1 iff ty is a typed (non-legacy) Base receipt: {0x01, 0x02, 0x04, 0x79, 0x7e}.
 * ============================================================================ */
FN_BEGIN mako_renv_has_type_byte
    cmp     x0, #MAKO_TX_EIP2930
    b.eq    .Lrht_yes
    cmp     x0, #MAKO_TX_EIP1559
    b.eq    .Lrht_yes
    cmp     x0, #MAKO_TX_EIP7702
    b.eq    .Lrht_yes
    cmp     x0, #MAKO_TX_BASE_AA
    b.eq    .Lrht_yes
    cmp     x0, #MAKO_TX_DEPOSIT
    b.eq    .Lrht_yes
    mov     x0, #0
    ret
.Lrht_yes:
    mov     x0, #1
    ret
FN_END mako_renv_has_type_byte

/* ============================================================================
 * 3. s64 mako_renv_validate(const MakoReceiptEnv *r)
 * Checks BaseReceiptEnvelope structural invariants:
 * - tx_type in {0x00, 0x01, 0x02, 0x04, 0x79, 0x7e}
 * - status <= 1
 * - non-deposit receipts have DEP_NONCE and DEP_VER flags clear
 * - deposit receipts cannot set DEP_VER without DEP_NONCE (positional RLP)
 * - non-BaseTx receipts have committed_phases == 0
 * ============================================================================ */
FN_BEGIN mako_renv_validate
    ldr     x1, [x0, #RENV_TX_TYPE]
    ldr     x2, [x0, #RENV_FLAGS]
    ldr     x3, [x0, #RENV_STATUS]
    ldr     x4, [x0, #RENV_COMMITTED_PHASES]
    cmp     x3, #1
    b.hi    .Lrv_inv
    cmp     x1, #MAKO_TX_LEGACY
    b.eq    .Lrv_std
    cmp     x1, #MAKO_TX_EIP2930
    b.eq    .Lrv_std
    cmp     x1, #MAKO_TX_EIP1559
    b.eq    .Lrv_std
    cmp     x1, #MAKO_TX_EIP7702
    b.eq    .Lrv_std
    cmp     x1, #MAKO_TX_BASE_AA
    b.eq    .Lrv_base
    cmp     x1, #MAKO_TX_DEPOSIT
    b.ne    .Lrv_inv
    cbnz    x4, .Lrv_inv
    tbz     x2, #2, .Lrv_ok         /* if DEP_VER clear, ok */
    tbz     x2, #1, .Lrv_inv        /* DEP_VER requires DEP_NONCE */
    b       .Lrv_ok
.Lrv_base:
    tst     x2, #(MAKO_RENV_FLAG_DEP_NONCE | MAKO_RENV_FLAG_DEP_VER)
    b.ne    .Lrv_inv
    b       .Lrv_ok
.Lrv_std:
    cbnz    x4, .Lrv_inv
    tst     x2, #(MAKO_RENV_FLAG_DEP_NONCE | MAKO_RENV_FLAG_DEP_VER)
    b.ne    .Lrv_inv
.Lrv_ok:
    mov     x0, #MAKO_OK
    ret
.Lrv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_renv_validate

/* ============================================================================
 * 4. s64 mako_renv_encode_fields_with_bloom(Slice *w, const MakoReceiptEnv *r)
 * Encodes [status, cum_gas, bloom(256B), logs_list, (committed_phases | opt dep fields)].
 * ============================================================================ */
FN_BEGIN mako_renv_encode_fields_with_bloom
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* r */

    mov     x0, x20
    bl      SYM(mako_renv_validate)
    cbnz    x0, .Lrefb_ret

    mov     x0, x19
    ldr     x1, [x20, #RENV_STATUS]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lrefb_ret

    mov     x0, x19
    ldr     x1, [x20, #RENV_CUM_GAS]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lrefb_ret

    mov     x0, x19
    add     x1, x20, #RENV_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Lrefb_ret

    mov     x0, x19
    ldp     x1, x2, [x20, #RENV_LOGS]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Lrefb_ret

    ldr     x2, [x20, #RENV_TX_TYPE]
    cmp     x2, #MAKO_TX_BASE_AA
    b.eq    .Lrefb_base
    cmp     x2, #MAKO_TX_DEPOSIT
    b.ne    .Lrefb_ok

    ldr     x3, [x20, #RENV_FLAGS]
    tbz     x3, #1, .Lrefb_ok
    mov     x0, x19
    ldr     x1, [x20, #RENV_DEP_NONCE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lrefb_ret

    ldr     x3, [x20, #RENV_FLAGS]
    tbz     x3, #2, .Lrefb_ok
    mov     x0, x19
    ldr     x1, [x20, #RENV_DEP_VERSION]
    bl      SYM(mako_rlp_w_u64)
    b       .Lrefb_ret

.Lrefb_base:
    mov     x0, x19
    ldr     x1, [x20, #RENV_COMMITTED_PHASES]
    bl      SYM(mako_rlp_w_u64)
    b       .Lrefb_ret

.Lrefb_ok:
    mov     x0, #MAKO_OK
.Lrefb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_renv_encode_fields_with_bloom

/* ============================================================================
 * 5. s64 mako_renv_decode_fields_with_bloom(MakoReceiptEnv *r, Slice *cur, u64 tx_type)
 * Decodes [status(bool), cum_gas, bloom(256B), logs_list, (phases | opt dep fields)]
 * and verifies cur is completely consumed.
 * ============================================================================ */
FN_BEGIN mako_renv_decode_fields_with_bloom
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* r */
    mov     x20, x1                 /* cur */
    mov     x21, x2                 /* tx_type */
    /* bloom_sl[16] at [sp,#48..#63] */

    mov     x0, x21
    bl      SYM(mako_renv_tx_type_valid)
    cbz     x0, .Lrdfb_inv

    str     x21, [x19, #RENV_TX_TYPE]
    mov     x2, #(MAKO_RENV_FLAG_STATUS | MAKO_RENV_FLAG_HAS_BLOOM)
    str     x2, [x19, #RENV_FLAGS]
    stp     xzr, xzr, [x19, #RENV_DEP_NONCE]
    stp     xzr, xzr, [x19, #RENV_COMMITTED_PHASES]

    add     x0, x19, #RENV_STATUS
    mov     x1, x20
    bl      SYM(mako_tx_decode_bool)
    cbnz    x0, .Lrdfb_ret

    add     x0, x19, #RENV_CUM_GAS
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdfb_ret

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lrdfb_ret
    ldp     x1, x2, [sp, #48]
    cmp     x2, #BLOOM_SIZE
    b.ne    .Lrdfb_syn
    add     x0, x19, #RENV_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_bytes_copy)

    add     x0, x19, #RENV_LOGS
    mov     x1, x20
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lrdfb_ret

    cmp     x21, #MAKO_TX_BASE_AA
    b.eq    .Lrdfb_base
    cmp     x21, #MAKO_TX_DEPOSIT
    b.ne    .Lrdfb_empty

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lrdfb_empty
    add     x0, x19, #RENV_DEP_NONCE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdfb_ret
    ldr     x3, [x19, #RENV_FLAGS]
    orr     x3, x3, #MAKO_RENV_FLAG_DEP_NONCE
    str     x3, [x19, #RENV_FLAGS]

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lrdfb_empty
    add     x0, x19, #RENV_DEP_VERSION
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdfb_ret
    ldr     x3, [x19, #RENV_FLAGS]
    orr     x3, x3, #MAKO_RENV_FLAG_DEP_VER
    str     x3, [x19, #RENV_FLAGS]
    b       .Lrdfb_empty

.Lrdfb_base:
    add     x0, x19, #RENV_COMMITTED_PHASES
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdfb_ret

.Lrdfb_empty:
    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
    b       .Lrdfb_ret
.Lrdfb_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lrdfb_ret
.Lrdfb_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lrdfb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_renv_decode_fields_with_bloom

/* ============================================================================
 * 6. s64 mako_renv_encode_2718(u8 *dst, u64 cap, const MakoReceiptEnv *r,
 *                              u8 *scratch, u64 scratch_cap) -> encoded len or err
 * Legacy: rlp([fields]); Typed (0x01/0x02/0x04/0x79/0x7e): ty || rlp([fields]).
 * ============================================================================ */
FN_BEGIN mako_renv_encode_2718
    ldr     x5, [x2, #RENV_TX_TYPE]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* dst */
    mov     x20, x1                 /* cap */
    mov     x21, x3                 /* scratch */
    mov     x22, x4                 /* scratch_cap */
    mov     x23, x5                 /* tx_type */
    /* w[16] at [sp,#64..#79] */
    stp     x21, x22, [sp, #64]

    add     x0, sp, #64
    mov     x1, x2                  /* r */
    bl      SYM(mako_renv_encode_fields_with_bloom)
    cbnz    x0, .Lre27_ret

    ldr     x24, [sp, #72]          /* w.rem */
    sub     x24, x22, x24           /* fields_len */
    cbz     x23, .Lre27_leg
    cbz     x20, .Lre27_bounds
    strb    w23, [x19, #0]
    add     x0, x19, #1
    sub     x1, x20, #1
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_rlp_encode_list)
    tbnz    x0, #63, .Lre27_ret
    add     x0, x0, #1
    b       .Lre27_ret

.Lre27_leg:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_rlp_encode_list)
    b       .Lre27_ret

.Lre27_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lre27_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_renv_encode_2718

/* ============================================================================
 * 7. s64 mako_renv_decode_2718(MakoReceiptEnv *r, const u8 *src, u64 len)
 * Strict BaseReceiptEnvelope::decode_2718. Rejects type-0 EIP-2718 and 0x03.
 * ============================================================================ */
FN_BEGIN mako_renv_decode_2718
    cbz     x2, .Lrd27_syn_leaf
    ldrb    w3, [x1, #0]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* r */
    mov     x20, x1                 /* src */
    mov     x21, x2                 /* len */
    /* outer[16]=[sp,#48..#63], inner[16]=[sp,#64..#79] */

    cmp     w3, #0xc0
    b.hs    .Lrd27_leg
    mov     x22, x3
    mov     x0, x22
    bl      SYM(mako_renv_has_type_byte)
    cbz     x0, .Lrd27_inv
    add     x4, x20, #1
    sub     x5, x21, #1
    stp     x4, x5, [sp, #48]
    b       .Lrd27_list

.Lrd27_leg:
    mov     x22, #MAKO_TX_LEGACY
    stp     x20, x21, [sp, #48]

.Lrd27_list:
    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lrd27_ret
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrd27_ret

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x22
    bl      SYM(mako_renv_decode_fields_with_bloom)
    b       .Lrd27_ret

.Lrd27_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrd27_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lrd27_syn_leaf:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
FN_END mako_renv_decode_2718

/* ============================================================================
 * 8. s64 mako_renv_encode_network(u8 *dst, u64 cap, const MakoReceiptEnv *r,
 *                                 u8 *scratch, u64 scratch_cap)
 * Exact BaseReceiptEnvelope::network_encode / RlpEncodableReceipt:
 * - Legacy: rlp([fields]) (unwrapped list)
 * - Typed:  rlp_bytes(ty || rlp([fields])) (string-wrapped EIP-2718 payload)
 * ============================================================================ */
FN_BEGIN mako_renv_encode_network
    ldr     x5, [x2, #RENV_TX_TYPE]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                 /* dst */
    mov     x20, x1                 /* cap */
    mov     x21, x3                 /* scratch */
    mov     x22, x4                 /* scratch_cap */
    mov     x23, x5                 /* tx_type */
    /* w[16] at [sp,#80..#95] */
    stp     x21, x22, [sp, #80]

    add     x0, sp, #80
    mov     x1, x2                  /* r */
    bl      SYM(mako_renv_encode_fields_with_bloom)
    cbnz    x0, .Lren_ret

    ldr     x24, [sp, #88]          /* w.rem */
    sub     x24, x22, x24           /* fields_len */
    cbz     x23, .Lren_leg

    mov     x0, x24
    bl      SYM(mako_rlp_header_len) /* list_hdr_len in 1..9 */
    adds    x2, x24, x0
    b.cs    .Lren_ovf
    adds    x2, x2, #1              /* eip2718_len = 1 + list_hdr_len + fields_len */
    b.cs    .Lren_ovf

    mov     x0, x19
    mov     x1, x20
    mov     x3, #0x80               /* RLP byte-string header */
    bl      SYM(mako_rlp_encode_header)
    tbnz    x0, #63, .Lren_ret
    mov     x25, x0                 /* str_hdr_len */
    cmp     x25, x20
    b.hs    .Lren_bounds

    strb    w23, [x19, x25]
    add     x25, x25, #1            /* prefix_len = str_hdr_len + 1 */
    add     x0, x19, x25
    sub     x1, x20, x25
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_rlp_encode_list)
    tbnz    x0, #63, .Lren_ret
    add     x0, x0, x25
    b       .Lren_ret

.Lren_leg:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_rlp_encode_list)
    b       .Lren_ret

.Lren_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Lren_ret
.Lren_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lren_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_renv_encode_network

/* ============================================================================
 * 9. s64 mako_renv_decode_network(MakoReceiptEnv *r, const u8 *src, u64 len)
 * Exact BaseReceiptEnvelope::network_decode / RlpDecodableReceipt:
 * - If b0 >= 0xc0: legacy RLP list
 * - Else: RLP byte string wrapping (ty || rlp_list) with ty in {1,2,4,0x79,0x7e}
 * ============================================================================ */
FN_BEGIN mako_renv_decode_network
    cbz     x2, .Lrdn_syn_leaf
    ldrb    w3, [x1, #0]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* r */
    mov     x20, x1                 /* src */
    mov     x21, x2                 /* len */
    /* outer[16]=[sp,#48..#63], str_sl[16]=[sp,#64..#79], inner[16]=[sp,#80..#95] */
    stp     x20, x21, [sp, #48]

    cmp     w3, #0xc0
    b.hs    .Lrdn_leg

    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lrdn_ret
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrdn_ret

    ldp     x4, x5, [sp, #64]       /* str_sl.ptr, str_sl.len */
    cbz     x5, .Lrdn_syn
    ldrb    w22, [x4, #0]
    mov     x0, x22
    bl      SYM(mako_renv_has_type_byte)
    cbz     x0, .Lrdn_inv

    ldp     x4, x5, [sp, #64]
    add     x4, x4, #1
    sub     x5, x5, #1
    stp     x4, x5, [sp, #48]       /* reuse outer for typed RLP list cursor */
    b       .Lrdn_list

.Lrdn_leg:
    mov     x22, #MAKO_TX_LEGACY

.Lrdn_list:
    add     x0, sp, #80
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lrdn_ret
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrdn_ret

    mov     x0, x19
    add     x1, sp, #80
    mov     x2, x22
    bl      SYM(mako_renv_decode_fields_with_bloom)
    b       .Lrdn_ret

.Lrdn_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    b       .Lrdn_ret
.Lrdn_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrdn_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lrdn_syn_leaf:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
FN_END mako_renv_decode_network

/* ============================================================================
 * 10. s64 mako_renv_encode_fields_no_bloom(Slice *w, const MakoReceiptEnv *r)
 * Exact BaseReceipt::rlp_encode_fields_without_bloom:
 * [tx_type_u64, status, cum_gas, logs_list, (committed_phases | opt dep fields)].
 * ============================================================================ */
FN_BEGIN mako_renv_encode_fields_no_bloom
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* r */

    mov     x0, x20
    bl      SYM(mako_renv_validate)
    cbnz    x0, .Lrefnb_ret

    mov     x0, x19
    ldr     x1, [x20, #RENV_TX_TYPE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lrefnb_ret

    mov     x0, x19
    ldr     x1, [x20, #RENV_STATUS]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lrefnb_ret

    mov     x0, x19
    ldr     x1, [x20, #RENV_CUM_GAS]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lrefnb_ret

    mov     x0, x19
    ldp     x1, x2, [x20, #RENV_LOGS]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Lrefnb_ret

    ldr     x2, [x20, #RENV_TX_TYPE]
    cmp     x2, #MAKO_TX_BASE_AA
    b.eq    .Lrefnb_base
    cmp     x2, #MAKO_TX_DEPOSIT
    b.ne    .Lrefnb_ok

    ldr     x3, [x20, #RENV_FLAGS]
    tbz     x3, #1, .Lrefnb_ok
    mov     x0, x19
    ldr     x1, [x20, #RENV_DEP_NONCE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lrefnb_ret

    ldr     x3, [x20, #RENV_FLAGS]
    tbz     x3, #2, .Lrefnb_ok
    mov     x0, x19
    ldr     x1, [x20, #RENV_DEP_VERSION]
    bl      SYM(mako_rlp_w_u64)
    b       .Lrefnb_ret

.Lrefnb_base:
    mov     x0, x19
    ldr     x1, [x20, #RENV_COMMITTED_PHASES]
    bl      SYM(mako_rlp_w_u64)
    b       .Lrefnb_ret

.Lrefnb_ok:
    mov     x0, #MAKO_OK
.Lrefnb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_renv_encode_fields_no_bloom

/* ============================================================================
 * 11. s64 mako_renv_encode_no_bloom(u8 *dst, u64 cap, const MakoReceiptEnv *r,
 *                                   u8 *scratch, u64 scratch_cap)
 * Exact BaseReceipt::encode (storage RLP list without bloom).
 * ============================================================================ */
FN_BEGIN mako_renv_encode_no_bloom
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* dst */
    mov     x20, x1                 /* cap */
    mov     x21, x3                 /* scratch */
    mov     x22, x4                 /* scratch_cap */
    /* w[16] at [sp,#48..#63] */
    stp     x21, x22, [sp, #48]

    add     x0, sp, #48
    mov     x1, x2                  /* r */
    bl      SYM(mako_renv_encode_fields_no_bloom)
    cbnz    x0, .Lrenb_ret

    ldr     x3, [sp, #56]           /* w.rem */
    sub     x3, x22, x3             /* fields_len */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_rlp_encode_list)
.Lrenb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_renv_encode_no_bloom

/* ============================================================================
 * 12. s64 mako_renv_decode_fields_no_bloom(MakoReceiptEnv *r, Slice *cur)
 * Exact BaseReceipt::rlp_decode_fields_without_bloom + expect_empty.
 * Leaves RENV_FLAG_HAS_BLOOM clear; caller may compute bloom separately.
 * ============================================================================ */
FN_BEGIN mako_renv_decode_fields_no_bloom
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* r */
    mov     x20, x1                 /* cur */

    add     x0, x19, #RENV_TX_TYPE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdfnb_ret

    ldr     x21, [x19, #RENV_TX_TYPE]
    mov     x0, x21
    bl      SYM(mako_renv_tx_type_valid)
    cbz     x0, .Lrdfnb_inv

    mov     x2, #MAKO_RENV_FLAG_STATUS
    str     x2, [x19, #RENV_FLAGS]
    stp     xzr, xzr, [x19, #RENV_DEP_NONCE]
    stp     xzr, xzr, [x19, #RENV_COMMITTED_PHASES]

    add     x0, x19, #RENV_STATUS
    mov     x1, x20
    bl      SYM(mako_tx_decode_bool)
    cbnz    x0, .Lrdfnb_ret

    add     x0, x19, #RENV_CUM_GAS
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdfnb_ret

    add     x0, x19, #RENV_LOGS
    mov     x1, x20
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lrdfnb_ret

    cmp     x21, #MAKO_TX_BASE_AA
    b.eq    .Lrdfnb_base
    cmp     x21, #MAKO_TX_DEPOSIT
    b.ne    .Lrdfnb_empty

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lrdfnb_empty
    add     x0, x19, #RENV_DEP_NONCE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdfnb_ret
    ldr     x3, [x19, #RENV_FLAGS]
    orr     x3, x3, #MAKO_RENV_FLAG_DEP_NONCE
    str     x3, [x19, #RENV_FLAGS]

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lrdfnb_empty
    add     x0, x19, #RENV_DEP_VERSION
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdfnb_ret
    ldr     x3, [x19, #RENV_FLAGS]
    orr     x3, x3, #MAKO_RENV_FLAG_DEP_VER
    str     x3, [x19, #RENV_FLAGS]
    b       .Lrdfnb_empty

.Lrdfnb_base:
    add     x0, x19, #RENV_COMMITTED_PHASES
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdfnb_ret

.Lrdfnb_empty:
    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
    b       .Lrdfnb_ret
.Lrdfnb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrdfnb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_renv_decode_fields_no_bloom

/* ============================================================================
 * 13. s64 mako_renv_decode_no_bloom(MakoReceiptEnv *r, const u8 *src, u64 len)
 * Exact BaseReceipt::decode (outer RLP list + expect_empty + bloomless fields).
 * ============================================================================ */
FN_BEGIN mako_renv_decode_no_bloom
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                 /* r */
    /* outer[16]=[sp,#32..#47], inner[16]=[sp,#48..#63] */
    stp     x1, x2, [sp, #32]

    add     x0, sp, #48
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lrdnb_ret
    add     x0, sp, #32
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrdnb_ret

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_renv_decode_fields_no_bloom)
.Lrdnb_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_renv_decode_no_bloom

/* ============================================================================
 * 14. s64 mako_renv_tx_gas_used(u64 *out_gas, u64 cum_gas, u64 prev_cum_gas)
 * Checked subtraction: cum_gas - prev_cum_gas, or MAKO_ERR_UNDERFLOW.
 * ============================================================================ */
FN_BEGIN mako_renv_tx_gas_used
    cmp     x1, x2
    b.lo    .Lrgu_udf
    sub     x3, x1, x2
    str     x3, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Lrgu_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_renv_tx_gas_used

/* ============================================================================
 * 15. s64 mako_renv_effective_gas_price(u64 *out_price, u64 tx_type,
 *                                       u64 max_fee, u64 max_prio, u64 base_fee)
 * Deposit -> 0; Legacy/2930 -> max_fee; 1559/7702/Base -> base_fee + min(prio, max_fee - base_fee).
 * ============================================================================ */
FN_BEGIN mako_renv_effective_gas_price
    cmp     x1, #MAKO_TX_DEPOSIT
    b.eq    .Lregp_dep
    cmp     x1, #MAKO_TX_LEGACY
    b.eq    .Lregp_leg
    cmp     x1, #MAKO_TX_EIP2930
    b.eq    .Lregp_leg
    cmp     x1, #MAKO_TX_EIP1559
    b.eq    .Lregp_dyn
    cmp     x1, #MAKO_TX_EIP7702
    b.eq    .Lregp_dyn
    cmp     x1, #MAKO_TX_BASE_AA
    b.ne    .Lregp_inv
.Lregp_dyn:
    cmp     x2, x4
    b.lo    .Lregp_inv
    sub     x5, x2, x4              /* max_fee - base_fee */
    cmp     x3, x5
    csel    x5, x3, x5, lo          /* min(max_prio, max_fee - base_fee) */
    add     x5, x4, x5              /* base_fee + tip <= max_fee */
    str     x5, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Lregp_leg:
    str     x2, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Lregp_dep:
    str     xzr, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Lregp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_renv_effective_gas_price

/* ============================================================================
 * 16. u64 mako_renv_rpc_fee_mask(u64 tx_type, u64 upg_id, u64 op_scalar, u64 op_const)
 * Computes exact MAKO_RENV_META_* presence mask for BaseTransactionReceipt / L1BlockInfo.
 * Returns 0 on invalid tx_type or upg_id >= MAKO_SCHED_UPG_COUNT.
 * ============================================================================ */
FN_BEGIN mako_renv_rpc_fee_mask
    cmp     x1, #MAKO_SCHED_UPG_COUNT
    b.hs    .Lrfm_zero
    cmp     x0, #MAKO_TX_DEPOSIT
    b.eq    .Lrfm_dep
    cmp     x0, #MAKO_TX_BASE_AA
    b.eq    .Lrfm_nondep
    cmp     x0, #MAKO_TX_LEGACY
    b.eq    .Lrfm_nondep
    cmp     x0, #MAKO_TX_EIP2930
    b.eq    .Lrfm_nondep
    cmp     x0, #MAKO_TX_EIP1559
    b.eq    .Lrfm_nondep
    cmp     x0, #MAKO_TX_EIP7702
    b.ne    .Lrfm_zero

.Lrfm_nondep:
    mov     x4, #(MAKO_RENV_META_L1_GAS_PRICE | MAKO_RENV_META_L1_GAS_USED | MAKO_RENV_META_L1_FEE)
    mov     x5, #MAKO_RENV_META_L1_FEE_SCALAR
    mov     x6, #MAKO_RENV_META_ECOTONE_FEES
    cmp     x1, #MAKO_SCHED_UPG_ECOTONE
    csel    x5, x5, x6, lo
    orr     x4, x4, x5

    cmp     x1, #MAKO_SCHED_UPG_ISTHMUS
    b.lo    .Lrfm_chk_base
    orr     x6, x2, x3
    cbz     x6, .Lrfm_chk_jov
    orr     x4, x4, #MAKO_RENV_META_OPERATOR_FEE

.Lrfm_chk_jov:
    cmp     x1, #MAKO_SCHED_UPG_JOVIAN
    b.lo    .Lrfm_chk_base
    orr     x4, x4, #MAKO_RENV_META_DA_FOOTPRINT

.Lrfm_chk_base:
    cmp     x0, #MAKO_TX_BASE_AA
    b.ne    .Lrfm_done
    orr     x4, x4, #(MAKO_RENV_META_BASE_TX_FIELDS | MAKO_RENV_META_TO_IS_NULL)
    b       .Lrfm_done

.Lrfm_dep:
    mov     x4, #0
    cmp     x1, #MAKO_SCHED_UPG_REGOLITH
    b.lo    .Lrfm_done
    orr     x4, x4, #MAKO_RENV_META_DEP_NONCE
    cmp     x1, #MAKO_SCHED_UPG_CANYON
    b.lo    .Lrfm_done
    orr     x4, x4, #MAKO_RENV_META_DEP_VER
.Lrfm_done:
    mov     x0, x4
    ret
.Lrfm_zero:
    mov     x0, #0
    ret
FN_END mako_renv_rpc_fee_mask

/* ============================================================================
 * 17. u64 mako_renv_jovian_da_footprint(u64 flz_est_scaled, u64 da_scalar)
 * Exact L1FeeParams::jovian_da_footprint:
 * (flz_est_scaled / 1_000_000).saturating_mul(da_scalar).
 * ============================================================================ */
FN_BEGIN mako_renv_jovian_da_footprint
    movz    x2, #0x4240
    movk    x2, #0x000f, lsl #16    /* 1_000_000 = 0x000f4240 */
    udiv    x3, x0, x2              /* q = flz_est_scaled / 1_000_000 */
    umulh   x4, x3, x1
    mul     x0, x3, x1
    mov     x5, #-1
    cmp     x4, #0
    csel    x0, x0, x5, eq
    ret
FN_END mako_renv_jovian_da_footprint

/* ============================================================================
 * 18. u64 mako_renv_l1_data_gas_fjord(u64 flz_est_scaled)
 * Exact overflow-free post-Fjord L1FeeParams::data_gas:
 * floor(flz_est_scaled * 16 / 1_000_000) = (q << 4) + ((r << 4) / 1_000_000).
 * ============================================================================ */
FN_BEGIN mako_renv_l1_data_gas_fjord
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16    /* 1_000_000 */
    udiv    x2, x0, x1              /* q */
    msub    x3, x2, x1, x0          /* r = flz_est_scaled - q * 1_000_000 < 1e6 */
    lsl     x4, x3, #4              /* r * 16 < 16_000_000 (no overflow) */
    udiv    x4, x4, x1              /* (r * 16) / 1_000_000 */
    add     x0, x4, x2, lsl #4      /* (q << 4) + (r * 16) / 1_000_000 */
    ret
FN_END mako_renv_l1_data_gas_fjord

/* ============================================================================
 * 19. u64 mako_renv_operator_fee(u64 gas_used, u64 upg_id, u64 op_scalar, u64 op_const)
 * Exact L1FeeParams::operator_fee_charge_inner with Isthmus activation gate:
 * - upg_id < ISTHMUS: 0
 * - upg_id == ISTHMUS: sat_add(sat_mul(gas_used, op_scalar) / 1_000_000, op_const)
 * - upg_id >= JOVIAN:  sat_add(sat_mul(sat_mul(gas_used, op_scalar), 100), op_const)
 * ============================================================================ */
FN_BEGIN mako_renv_operator_fee
    cmp     x1, #MAKO_SCHED_UPG_ISTHMUS
    b.lo    .Lrof_zero
    umulh   x4, x0, x2
    mul     x5, x0, x2
    mov     x6, #-1
    cmp     x4, #0
    csel    x5, x5, x6, eq          /* p1 = sat_mul(gas_used, op_scalar) */

    cmp     x1, #MAKO_SCHED_UPG_JOVIAN
    b.hs    .Lrof_jov

    movz    x7, #0x4240
    movk    x7, #0x000f, lsl #16    /* 1_000_000 */
    udiv    x5, x5, x7
    b       .Lrof_add

.Lrof_jov:
    mov     x7, #100
    umulh   x4, x5, x7
    mul     x5, x5, x7
    cmp     x4, #0
    csel    x5, x5, x6, eq          /* p2 = sat_mul(p1, 100) */

.Lrof_add:
    adds    x0, x5, x3
    csinv   x0, x0, xzr, cc         /* saturate to u64::MAX on carry */
    ret
.Lrof_zero:
    mov     x0, #0
    ret
FN_END mako_renv_operator_fee

/* ============================================================================
 * 20. s64 mako_renv_compute_rpc_meta(MakoReceiptRpcMeta *out, const MakoReceiptRpcIn *in)
 * Populates derived BaseTransactionReceipt / L1BlockInfo metadata from MakoReceiptRpcIn.
 * ============================================================================ */
FN_BEGIN mako_renv_compute_rpc_meta
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* in */

    ldr     x21, [x20, #RMIN_TX_TYPE]
    ldr     x22, [x20, #RMIN_UPGRADE_ID]
    mov     x0, x21
    mov     x1, x22
    ldp     x2, x3, [x20, #RMIN_OP_FEE_SCALAR]
    bl      SYM(mako_renv_rpc_fee_mask)
    mov     x23, x0                 /* field_mask */

    mov     x0, x21
    bl      SYM(mako_renv_tx_type_valid)
    cbz     x0, .Lrcm_inv
    cmp     x22, #MAKO_SCHED_UPG_COUNT
    b.hs    .Lrcm_inv

    add     x0, x19, #RMETA_GAS_USED
    ldp     x1, x2, [x20, #RMIN_CUM_GAS]
    bl      SYM(mako_renv_tx_gas_used)
    cbnz    x0, .Lrcm_ret

    add     x0, x19, #RMETA_EFF_GAS_PRICE
    mov     x1, x21
    ldp     x2, x3, [x20, #RMIN_MAX_FEE]
    ldr     x4, [x20, #RMIN_BASE_FEE]
    bl      SYM(mako_renv_effective_gas_price)
    cbnz    x0, .Lrcm_ret

    str     x23, [x19, #RMETA_FIELD_MASK]
    stp     xzr, xzr, [x19, #RMETA_L1_DATA_GAS]
    stp     xzr, xzr, [x19, #RMETA_DA_FOOTPRINT]
    stp     xzr, xzr, [x19, #RMETA_DEP_VERSION]
    str     xzr, [x19, #RMETA_OP_FEE_CONST]

    cmp     x21, #MAKO_TX_DEPOSIT
    b.eq    .Lrcm_dep

    cmp     x22, #MAKO_SCHED_UPG_FJORD
    b.lo    .Lrcm_op
    ldr     x0, [x20, #RMIN_FLZ_EST_SCALED]
    bl      SYM(mako_renv_l1_data_gas_fjord)
    str     x0, [x19, #RMETA_L1_DATA_GAS]

.Lrcm_op:
    tbz     x23, #5, .Lrcm_da       /* MAKO_RENV_META_OPERATOR_FEE */
    ldp     x2, x3, [x20, #RMIN_OP_FEE_SCALAR]
    stp     x2, x3, [x19, #RMETA_OP_FEE_SCALAR]
    ldr     x0, [x19, #RMETA_GAS_USED]
    mov     x1, x22
    bl      SYM(mako_renv_operator_fee)
    str     x0, [x19, #RMETA_OPERATOR_FEE]

.Lrcm_da:
    tbz     x23, #6, .Lrcm_ok       /* MAKO_RENV_META_DA_FOOTPRINT */
    ldr     x0, [x20, #RMIN_FLZ_EST_SCALED]
    ldr     x1, [x20, #RMIN_DA_SCALAR]
    bl      SYM(mako_renv_jovian_da_footprint)
    str     x0, [x19, #RMETA_DA_FOOTPRINT]
    b       .Lrcm_ok

.Lrcm_dep:
    tbz     x23, #7, .Lrcm_ok       /* MAKO_RENV_META_DEP_NONCE */
    ldr     x4, [x20, #RMIN_DEP_NONCE]
    str     x4, [x19, #RMETA_DEP_NONCE]
    tbz     x23, #8, .Lrcm_ok       /* MAKO_RENV_META_DEP_VER */
    mov     x5, #1
    str     x5, [x19, #RMETA_DEP_VERSION]

.Lrcm_ok:
    mov     x0, #MAKO_OK
    b       .Lrcm_ret
.Lrcm_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrcm_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_renv_compute_rpc_meta
