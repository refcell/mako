/* Ethereum & OP Stack Log, Withdrawal (EIP-4895), and Receipt (EIP-2718 + DepositReceipt)
 * canonical RLP codecs in pure AArch64 assembly. Zero heap allocation. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* i64 mako_withdrawal_encode(Slice *w, const MakoWithdrawal *wd) -> MAKO_OK or err.
 * RLP: [index, validator_index, address, amount]. */
FN_BEGIN mako_withdrawal_encode
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* wd */
    /* inner cursor ic[16]=[sp,#32], scratch[64]=[sp,#48..#111] */
    add     x2, sp, #48
    mov     x3, #64
    stp     x2, x3, [sp, #32]

    add     x0, sp, #32
    ldr     x1, [x20, #WITHDRAWAL_INDEX]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lwde_err
    add     x0, sp, #32
    ldr     x1, [x20, #WITHDRAWAL_VAL_IDX]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lwde_err
    add     x0, sp, #32
    add     x1, x20, #WITHDRAWAL_ADDR
    bl      SYM(mako_rlp_w_addr)
    cbnz    x0, .Lwde_err
    add     x0, sp, #32
    ldr     x1, [x20, #WITHDRAWAL_AMOUNT]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lwde_err

    ldr     x3, [sp, #40]           /* ic.rem */
    mov     x2, #64
    sub     x2, x2, x3              /* payload_len */
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_rlp_w_list)
.Lwde_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_withdrawal_encode

/* i64 mako_withdrawal_decode(MakoWithdrawal *wd, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_withdrawal_decode
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* wd */
    /* list_cur[16] at [sp,#32..#47] */

    add     x0, sp, #32
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lwdd_err

    add     x0, x19, #WITHDRAWAL_INDEX
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lwdd_err

    add     x0, x19, #WITHDRAWAL_VAL_IDX
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lwdd_err

    add     x0, x19, #WITHDRAWAL_ADDR
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_addr)
    cbnz    x0, .Lwdd_err

    add     x0, x19, #WITHDRAWAL_AMOUNT
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lwdd_err

    add     x0, sp, #32
    bl      SYM(mako_rlp_expect_empty)
.Lwdd_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_withdrawal_decode

/* i64 mako_log_encode(Slice *w, const MakoLog *log, u8 *scratch, u64 scratch_cap).
 * RLP: [address, [topic0..topic_{k-1}], data]. Rejects num_topics > 4. */
FN_BEGIN mako_log_encode
    ldr     x4, [x1, #LOG_NUM_TOPICS]
    cmp     x4, #4
    b.hi    .Lloge_inv
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* log */
    mov     x21, x2                 /* scratch */
    mov     x22, x3                 /* scratch_cap */
    mov     x23, x4                 /* num_topics in 0..4 */
    /* tc[16]=[sp,#64], ic[16]=[sp,#80], topics_buf[144]=[sp,#96..#239] (max 4*33=132B) */
    add     x2, sp, #96
    mov     x3, #144
    stp     x2, x3, [sp, #64]
    stp     x21, x22, [sp, #80]

    mov     x24, #0                 /* i = 0 */
.Lloge_tloop:
    cmp     x24, x23
    b.hs    .Lloge_fields
    add     x0, sp, #64
    add     x1, x20, #LOG_TOPICS
    add     x1, x1, x24, lsl #5
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Lloge_err
    add     x24, x24, #1
    b       .Lloge_tloop

.Lloge_fields:
    add     x0, sp, #80
    add     x1, x20, #LOG_ADDR
    bl      SYM(mako_rlp_w_addr)
    cbnz    x0, .Lloge_err

    ldr     x2, [sp, #72]           /* tc.rem */
    mov     x3, #144
    sub     x2, x3, x2              /* topics_len */
    add     x0, sp, #80
    add     x1, sp, #96
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Lloge_err

    add     x0, sp, #80
    ldp     x1, x2, [x20, #LOG_DATA]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Lloge_err

    ldr     x2, [sp, #88]           /* ic.rem */
    sub     x2, x22, x2             /* fields_len */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rlp_w_list)
.Lloge_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
.Lloge_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_log_encode

/* i64 mako_log_decode(MakoLog *log, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_log_decode
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* log */
    /* lcur[16]=[sp,#48], tcur[16]=[sp,#64] */

    add     x0, sp, #48
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Llogd_err

    add     x0, x19, #LOG_ADDR
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_addr)
    cbnz    x0, .Llogd_err

    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Llogd_err

    mov     x21, #0                 /* num_topics */
.Llogd_tloop:
    ldr     x2, [sp, #72]           /* tcur.len */
    cbz     x2, .Llogd_data
    cmp     x21, #4
    b.hs    .Llogd_syntax
    add     x0, x19, #LOG_TOPICS
    add     x0, x0, x21, lsl #5
    add     x1, sp, #64
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Llogd_err
    add     x21, x21, #1
    b       .Llogd_tloop

.Llogd_data:
    str     x21, [x19, #LOG_NUM_TOPICS]
    add     x0, x19, #LOG_DATA
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Llogd_err

    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    b       .Llogd_err
.Llogd_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Llogd_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_log_decode

/* i64 mako_receipt_encode_fields(Slice *w, const MakoReceipt *rcpt) -> MAKO_OK or err.
 * Encodes [status, cumulative_gas_used, logs_bloom, logs, (opt dep_nonce), (opt dep_ver)]. */
FN_BEGIN mako_receipt_encode_fields
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* rcpt */

    ldr     x1, [x20, #RECEIPT_STATUS]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lref_err

    mov     x0, x19
    ldr     x1, [x20, #RECEIPT_CUM_GAS]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lref_err

    mov     x0, x19
    add     x1, x20, #RECEIPT_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Lref_err

    mov     x0, x19
    ldp     x1, x2, [x20, #RECEIPT_LOGS]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Lref_err

    ldr     x2, [x20, #RECEIPT_TX_TYPE]
    cmp     x2, #MAKO_TX_DEPOSIT
    b.ne    .Lref_ok

    ldr     x3, [x20, #RECEIPT_FLAGS]
    tbz     x3, #1, .Lref_ok        /* RECEIPT_FLAG_DEP_NONCE */
    mov     x0, x19
    ldr     x1, [x20, #RECEIPT_DEP_NONCE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lref_err

    ldr     x3, [x20, #RECEIPT_FLAGS]
    tbz     x3, #2, .Lref_ok        /* RECEIPT_FLAG_DEP_VER */
    mov     x0, x19
    ldr     x1, [x20, #RECEIPT_DEP_VERSION]
    bl      SYM(mako_rlp_w_u64)
    b       .Lref_err
.Lref_ok:
    mov     x0, #MAKO_OK
.Lref_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_receipt_encode_fields

/* i64 mako_receipt_encode(u8 *dst, u64 cap, const MakoReceipt *rcpt,
 *                         u8 *scratch, u64 scratch_cap) -> encoded len or err. */
FN_BEGIN mako_receipt_encode
    ldr     x5, [x2, #RECEIPT_TX_TYPE]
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
    /* writer w[16] at [sp,#64..#79] */
    stp     x21, x22, [sp, #64]

    add     x0, sp, #64
    mov     x1, x2                  /* rcpt */
    bl      SYM(mako_receipt_encode_fields)
    cbnz    x0, .Lre_ret

    ldr     x24, [sp, #72]          /* w.rem */
    sub     x24, x22, x24           /* fields_len */
    cbz     x23, .Lre_leg
    cbz     x20, .Lre_bounds
    strb    w23, [x19, #0]
    add     x0, x19, #1
    sub     x1, x20, #1
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_rlp_encode_list)
    tbnz    x0, #63, .Lre_ret
    add     x0, x0, #1
    b       .Lre_ret
.Lre_leg:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_rlp_encode_list)
    b       .Lre_ret
.Lre_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lre_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_receipt_encode

/* i64 mako_receipt_decode_fields(MakoReceipt *rcpt, Slice *cur, u64 tx_type) -> 0 or err. */
FN_BEGIN mako_receipt_decode_fields
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* rcpt */
    mov     x20, x1                 /* cur */
    mov     x21, x2                 /* tx_type */
    /* bloom_sl[16] at [sp,#48..#63] */

    add     x0, x19, #RECEIPT_STATUS
    mov     x1, x20
    bl      SYM(mako_tx_decode_bool)
    cbnz    x0, .Lrdf_err
    mov     x2, #RECEIPT_FLAG_STATUS
    str     x2, [x19, #RECEIPT_FLAGS]

    add     x0, x19, #RECEIPT_CUM_GAS
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdf_err

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lrdf_err
    ldp     x1, x2, [sp, #48]
    cmp     x2, #BLOOM_SIZE
    b.ne    .Lrdf_syntax
    add     x0, x19, #RECEIPT_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_bytes_copy)

    add     x0, x19, #RECEIPT_LOGS
    mov     x1, x20
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lrdf_err

    cmp     x21, #MAKO_TX_DEPOSIT
    b.ne    .Lrdf_empty

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lrdf_empty
    add     x0, x19, #RECEIPT_DEP_NONCE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdf_err
    ldr     x3, [x19, #RECEIPT_FLAGS]
    orr     x3, x3, #RECEIPT_FLAG_DEP_NONCE
    str     x3, [x19, #RECEIPT_FLAGS]

    ldr     x2, [x20, #SLICE_LEN]
    cbz     x2, .Lrdf_empty
    add     x0, x19, #RECEIPT_DEP_VERSION
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrdf_err
    ldr     x3, [x19, #RECEIPT_FLAGS]
    orr     x3, x3, #RECEIPT_FLAG_DEP_VER
    str     x3, [x19, #RECEIPT_FLAGS]

.Lrdf_empty:
    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
    b       .Lrdf_err
.Lrdf_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lrdf_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_receipt_decode_fields

/* i64 mako_receipt_decode(MakoReceipt *rcpt, const u8 *src, u64 len) -> MAKO_OK or err. */
FN_BEGIN mako_receipt_decode
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* rcpt */
    mov     x20, x1                 /* src */
    mov     x21, x2                 /* len */
    /* outer_cur[16]=[sp,#48], list_cur[16]=[sp,#64] */

    mov     x0, x19
    mov     x1, #RECEIPT_SIZE
    bl      SYM(mako_bytes_zero)

    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_tx_detect_type)
    tbnz    x0, #63, .Lrd_err
    mov     x22, x0
    str     x22, [x19, #RECEIPT_TX_TYPE]

    cbz     x22, .Lrd_leg
    add     x2, x20, #1
    sub     x3, x21, #1
    stp     x2, x3, [sp, #48]
    b       .Lrd_list
.Lrd_leg:
    stp     x20, x21, [sp, #48]

.Lrd_list:
    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lrd_err
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrd_err

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x22
    bl      SYM(mako_receipt_decode_fields)
.Lrd_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_receipt_decode
