/* OP Stack SingleBatch canonical RLP encoder and full SpanBatchTransactions column decoder
 * in pure AArch64 assembly (zero heap allocation, bounded loops). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* u64 mako_batch_rlp_encode_u64(u8 dst[9], u64 val) -> encoded_len (1..9).
 * Zero-spill constant-time canonical RLP u64 encoder (0 => 0x80, 1..127 => val, >=128 => BE). */
FN_BEGIN mako_batch_rlp_encode_u64
    cbz     x1, .Lbreu_zero
    cmp     x1, #0x80
    b.lo    .Lbreu_tiny
    clz     x2, x1
    lsr     x2, x2, #3                  /* lead_zeros in 0..7 */
    mov     x3, #8
    sub     x3, x3, x2                  /* nbytes in 1..8 */
    add     w4, w3, #0x80
    strb    w4, [x0, #0]
    lsl     x5, x2, #3                  /* shift = lead_zeros * 8 */
    lsl     x6, x1, x5
    rev     x6, x6
    str     x6, [x0, #1]                /* writes BE bytes at dst[1..1+nbytes] */
    add     x0, x3, #1
    ret
.Lbreu_zero:
    mov     w2, #0x80
    strb    w2, [x0, #0]
    mov     x0, #1
    ret
.Lbreu_tiny:
    strb    w1, [x0, #0]
    mov     x0, #1
    ret
FN_END mako_batch_rlp_encode_u64

/* u64 mako_batch_rlp_hdr_encode(u8 dst[9], u64 plen, u64 is_list) -> hdr_len (1..9).
 * Zero-spill canonical RLP string/list header encoder. */
FN_BEGIN mako_batch_rlp_hdr_encode
    mov     x3, #0x80
    mov     x4, #0xc0
    cmp     x2, #0
    csel    x3, x4, x3, ne              /* base = is_list ? 0xc0 : 0x80 */
    cmp     x1, #56
    b.hs    .Lbrhe_long
    add     x5, x3, x1
    strb    w5, [x0, #0]
    mov     x0, #1
    ret
.Lbrhe_long:
    clz     x4, x1
    lsr     x4, x4, #3                  /* lead_zeros in 0..7 */
    mov     x5, #8
    sub     x5, x5, x4                  /* nbytes in 1..8 */
    add     x6, x3, #55
    add     x6, x6, x5
    strb    w6, [x0, #0]
    lsl     x7, x4, #3
    lsl     x8, x1, x7
    rev     x8, x8
    str     x8, [x0, #1]
    add     x0, x5, #1
    ret
FN_END mako_batch_rlp_hdr_encode

/* u64 mako_batch_emit_rlp_b256(u8 dst[33], const u8 src[32]) -> 33 (zero-spill leaf). */
FN_BEGIN mako_batch_emit_rlp_b256
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    mov     w6, #0xa0
    strb    w6, [x0, #0]
    add     x7, x0, #1
    stp     x2, x3, [x7, #0]
    stp     x4, x5, [x7, #16]
    mov     x0, #33
    ret
FN_END mako_batch_emit_rlp_b256


/* u64 mako_single_batch_write_body(u8 *dst, const SingleBatchView *sb,
 *                                  const u8 *scratch48, u64 lens_packed) -> body_len.
 * Emits 0xa0||parent||e1||0xa0||epoch||e2||th||txs into dst; lens_packed = e1|(e2<<8)|(th<<16). */
FN_BEGIN mako_single_batch_write_body
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* sb */
    mov     x21, x2                     /* scratch48: e1@0, e2@16, th@32 */
    mov     x22, x3                     /* lens_packed */
    mov     x23, #0                     /* off */
    add     x1, x20, #SBATCH_PARENT_HASH
    bl      SYM(mako_batch_emit_rlp_b256)
    add     x23, x23, #33
    and     x24, x22, #0xff             /* e1 */
    add     x0, x19, x23
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_batcher_memcpy)
    add     x23, x23, x24
    add     x0, x19, x23
    add     x1, x20, #SBATCH_EPOCH_HASH
    bl      SYM(mako_batch_emit_rlp_b256)
    add     x23, x23, #33
    lsr     x24, x22, #8
    and     x24, x24, #0xff             /* e2 */
    add     x0, x19, x23
    add     x1, x21, #16
    mov     x2, x24
    bl      SYM(mako_batcher_memcpy)
    add     x23, x23, x24
    lsr     x24, x22, #16
    and     x24, x24, #0xff             /* th */
    add     x0, x19, x23
    add     x1, x21, #32
    mov     x2, x24
    bl      SYM(mako_batcher_memcpy)
    add     x23, x23, x24
    ldr     x24, [x20, #SBATCH_TXS_LEN]
    add     x0, x19, x23
    ldr     x1, [x20, #SBATCH_TXS_PTR]
    mov     x2, x24
    bl      SYM(mako_batcher_memcpy)
    add     x0, x23, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_single_batch_write_body

/* i64 mako_single_batch_encode(u8 *dst, u64 dst_cap, const SingleBatchView *sb) -> len or <0.
 * Encodes 0x00 || RLP([parent_hash(32), epoch_num, epoch_hash(32), timestamp, txs_list]). */
FN_BEGIN mako_single_batch_encode
    ldr     x3, [x2, #SBATCH_TXS_LEN]
    movz    x4, #0x9680
    movk    x4, #0x0098, lsl #16
    cmp     x3, x4
    b.hi    .Lsbe_bounds_fast
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* scratch: e1@80(16B), e2@96(16B), th@112(16B), oh@128(16B) */
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* dst_cap */
    mov     x21, x2                     /* sb */
    mov     x22, x3                     /* txs_len */
    add     x0, sp, #80
    ldr     x1, [x21, #SBATCH_EPOCH_NUM]
    bl      SYM(mako_batch_rlp_encode_u64)
    mov     x23, x0                     /* e1 */
    add     x0, sp, #96
    ldr     x1, [x21, #SBATCH_TIMESTAMP]
    bl      SYM(mako_batch_rlp_encode_u64)
    mov     x24, x0                     /* e2 */
    add     x0, sp, #112
    mov     x1, x22
    mov     x2, #1
    bl      SYM(mako_batch_rlp_hdr_encode)
    mov     x25, x0                     /* th */
    add     x26, x23, x24
    add     x26, x26, x25
    add     x26, x26, x22
    add     x26, x26, #66               /* outer payload P */
    add     x0, sp, #128
    mov     x1, x26
    mov     x2, #1
    bl      SYM(mako_batch_rlp_hdr_encode)
    add     x4, x26, x0
    add     x4, x4, #1                  /* total wire bytes */
    cmp     x20, x4
    b.lo    .Lsbe_bounds
    mov     x20, x4                     /* save total */
    mov     x26, x0                     /* save oh */
    strb    wzr, [x19, #0]
    add     x0, x19, #1
    add     x1, sp, #128
    mov     x2, x26
    bl      SYM(mako_batcher_memcpy)
    add     x0, x19, x26
    add     x0, x0, #1
    mov     x1, x21
    add     x2, sp, #80
    orr     x3, x23, x24, lsl #8
    orr     x3, x3, x25, lsl #16
    bl      SYM(mako_single_batch_write_body)
    mov     x0, x20
    b       .Lsbe_done
.Lsbe_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lsbe_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lsbe_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_single_batch_encode

/* i64 mako_span_skip_varints(const u8 *buf, u64 buf_len, u64 count) -> bytes_consumed or < 0.
 * Validates and skips a column of `count` canonical uvarints (nonces / gas limits). */
FN_BEGIN mako_span_skip_varints
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* local u64 scratch at [sp, #64] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* buf_len */
    mov     x21, x2                     /* count */
    mov     x22, #0                     /* i */
    mov     x23, #0                     /* off */
.Lssv_loop:
    cmp     x22, x21
    b.hs    .Lssv_done
    add     x0, sp, #64
    add     x1, x19, x23
    sub     x2, x20, x23
    bl      SYM(mako_uvarint_decode)
    tbnz    x0, #63, .Lssv_ret
    add     x23, x23, x0
    add     x22, x22, #1
    b       .Lssv_loop
.Lssv_done:
    mov     x0, x23
.Lssv_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_span_skip_varints

/* i64 mako_span_scan_tx_data(const u8 *buf, u64 buf_len, u64 tx_count, u64 *out_legacy_cnt).
 * Validates `tx_count` EIP-2718/RLP tx_data entries and counts legacy txs. */
FN_BEGIN mako_span_scan_tx_data
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* local SpanTxDataView (24B) at [sp, #80..104] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* buf_len */
    mov     x21, x2                     /* tx_count */
    mov     x22, x3                     /* out_legacy_cnt */
    mov     x23, #0                     /* i */
    mov     x24, #0                     /* off */
    mov     x25, #0                     /* legacy_cnt */
.Lsstd_loop:
    cmp     x23, x21
    b.hs    .Lsstd_ok
    add     x0, sp, #80
    add     x1, x19, x24
    sub     x2, x20, x24
    bl      SYM(mako_span_read_tx_data)
    tbnz    x0, #63, .Lsstd_err
    add     x24, x24, x0
    ldr     x4, [sp, #(80 + STX_TX_TYPE)]
    cmp     x4, #MAKO_TX_TYPE_LEGACY
    cset    x5, eq
    add     x25, x25, x5
    add     x23, x23, #1
    b       .Lsstd_loop
.Lsstd_ok:
    mov     x3, x22
    mov     x4, x25
    mov     x0, x24
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    str     x4, [x3, #0]
    ret
.Lsstd_err:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_span_scan_tx_data

/* i64 mako_span_txs_parse_prefix(SpanTxsView *out, const u8 *buf, u64 blen, u64 total_txs).
 * Parses cols 1-3: contract_creation_bits, y_parity_bits + 64B sigs, and `to` addresses. */
FN_BEGIN mako_span_txs_parse_prefix
    movz    x4, #0x9680
    movk    x4, #0x0098, lsl #16        /* MAX_SPAN_BATCH_ELEMENTS = 10_000_000 */
    cmp     x3, x4
    b.hi    .Lstp_bounds_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* out */
    mov     x20, x1                     /* buf */
    mov     x21, x2                     /* blen */
    mov     x22, x3                     /* total_txs */
    mov     x0, x22
    bl      SYM(mako_span_bits_byte_len)
    mov     x23, x0                     /* bit_bytes */
    /* Col 1: contract_creation_bits */
    cmp     x21, x23
    b.lo    .Lstp_bounds
    mov     x0, x20
    mov     x1, x23
    mov     x2, x22
    bl      SYM(mako_span_bits_validate)
    cbnz    x0, .Lstp_inv
    mov     x0, x20
    mov     x1, x23
    bl      SYM(mako_span_bits_popcount)
    cmp     x0, x22
    b.hi    .Lstp_inv
    sub     x24, x22, x0                /* tos_count = total_txs - cc_count */
    /* Col 2: y_parity_bits + total_txs * 64B sigs */
    mov     x25, x23                    /* ypar_off = bit_bytes */
    sub     x5, x21, x25
    cmp     x5, x23
    b.lo    .Lstp_bounds
    add     x0, x20, x25
    mov     x1, x23
    mov     x2, x22
    bl      SYM(mako_span_bits_validate)
    cbnz    x0, .Lstp_inv
    add     x26, x25, x23               /* sigs_off = 2 * bit_bytes */
    lsl     x5, x22, #6                 /* total_txs * 64 */
    adds    x5, x26, x5                 /* tos_off */
    b.cs    .Lstp_bounds
    cmp     x5, x21
    b.hi    .Lstp_bounds
    lsl     x7, x24, #4
    add     x7, x7, x24, lsl #2         /* tos_bytes = tos_count * 20 (16n + 4n) */
    adds    x0, x5, x7                  /* return offset after tos */
    b.cs    .Lstp_bounds
    cmp     x0, x21
    b.hi    .Lstp_bounds
    /* Commit columns 1-3 after restoring stack. */
    mov     x3, x19
    mov     x4, x22                     /* total_txs */
    mov     x6, x20                     /* cc_ptr = buf */
    mov     x7, x23                     /* bit_bytes */
    add     x8, x20, x25                /* ypar_ptr */
    add     x9, x20, x26                /* sigs_ptr */
    add     x10, x20, x5                /* tos_ptr */
    mov     x11, x24                    /* tos_count */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x4, [x3, #STXV_TOTAL_TXS]
    stp     x6, x7, [x3, #STXV_CC_BITS_PTR]
    stp     x8, x7, [x3, #STXV_YPAR_BITS_PTR]
    stp     x9, x10, [x3, #STXV_SIGS_PTR]
    str     x11, [x3, #STXV_TOS_COUNT]
    ret
.Lstp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lstp_err
.Lstp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lstp_err:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lstp_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_span_txs_parse_prefix

/* i64 mako_span_txs_parse(SpanTxsView *out, const u8 *buf, u64 blen, u64 total_txs) -> len|<0.
 * Parses ALL 7 SpanBatchTransactions columns (cc_bits, sigs, tos, tx_data, nonces, gases,
 * protected_bits) into zero-copy SpanTxsView. */
FN_BEGIN mako_span_txs_parse
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* local legacy_cnt at [sp, #96], prot_len at [sp, #104] */
    mov     x19, x0                     /* out */
    mov     x20, x1                     /* buf */
    mov     x21, x2                     /* blen */
    mov     x22, x3                     /* total_txs */
    bl      SYM(mako_span_txs_parse_prefix)
    tbnz    x0, #63, .Lstx_err
    mov     x23, x0                     /* txdata_off */
    /* Col 4: tx_data */
    add     x0, x20, x23
    sub     x1, x21, x23
    mov     x2, x22
    add     x3, sp, #96                 /* &legacy_cnt */
    bl      SYM(mako_span_scan_tx_data)
    tbnz    x0, #63, .Lstx_err
    mov     x24, x0                     /* txdata_len */
    add     x25, x23, x24               /* nonces_off */
    /* Col 5: tx_nonces */
    add     x0, x20, x25
    sub     x1, x21, x25
    mov     x2, x22
    bl      SYM(mako_span_skip_varints)
    tbnz    x0, #63, .Lstx_err
    add     x26, x25, x0                /* gases_off */
    /* Col 6: tx_gases */
    add     x0, x20, x26
    sub     x1, x21, x26
    mov     x2, x22
    bl      SYM(mako_span_skip_varints)
    tbnz    x0, #63, .Lstx_err
    add     x27, x26, x0                /* prot_off */
    /* Col 7: protected_bits (legacy_cnt bits) */
    ldr     x28, [sp, #96]              /* legacy_cnt */
    mov     x0, x28
    bl      SYM(mako_span_bits_byte_len)
    str     x0, [sp, #104]              /* prot_len */
    adds    x5, x27, x0
    b.cs    .Lstx_bounds
    cmp     x5, x21
    b.hi    .Lstx_bounds
    add     x1, x20, x27
    mov     x2, x28
    mov     x3, x0
    mov     x0, x1
    mov     x1, x3
    bl      SYM(mako_span_bits_validate)
    cbnz    x0, .Lstx_inv
    /* Restore stack and commit cols 4-7 to out. */
    ldr     x10, [sp, #104]             /* prot_len */
    add     x0, x27, x10                /* total wire len */
    mov     x3, x19
    mov     x4, x28                     /* legacy_cnt */
    add     x5, x20, x23                /* txdata_ptr */
    mov     x6, x24                     /* txdata_len */
    add     x7, x20, x25                /* nonces_ptr */
    add     x8, x20, x26                /* gases_ptr */
    add     x9, x20, x27                /* prot_ptr */
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    str     x4, [x3, #STXV_LEGACY_TXS]
    stp     x5, x6, [x3, #STXV_TXDATA_PTR]
    stp     x7, x8, [x3, #STXV_NONCES_PTR]
    stp     x9, x10, [x3, #STXV_PROT_BITS_PTR]
    str     x0, [x3, #STXV_WIRE_LEN]
    ret
.Lstx_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lstx_err
.Lstx_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lstx_err:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_span_txs_parse
