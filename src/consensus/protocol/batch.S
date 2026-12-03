/* OP Stack SingularBatch (0x00) and Delta+ SpanBatch (0x01) binary codecs in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* void mako_batch_copy32(u8 *dst, const u8 *src) -> 0 (zero-spill leaf, alias-safe). */
FN_BEGIN mako_batch_copy32
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    mov     x0, #0
    ret
FN_END mako_batch_copy32

/* void mako_batch_copy40(u8 *dst, const u8 *src) -> 0 (zero-spill leaf, alias-safe). */
FN_BEGIN mako_batch_copy40
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldr     x6, [x1, #32]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    str     x6, [x0, #32]
    mov     x0, #0
    ret
FN_END mako_batch_copy40

/* u64 mako_batch_store_u64(u64 *dst, u64 val) -> 0 (zero-spill leaf). */
FN_BEGIN mako_batch_store_u64
    str     x1, [x0, #0]
    mov     x0, #0
    ret
FN_END mako_batch_store_u64

/* u64 mako_batch_read_be_u64(const u8 *buf, u64 nbytes) -> big-endian u64 (1 <= n <= 8). */
FN_BEGIN mako_batch_read_be_u64
    mov     x2, #0
    mov     x3, #0
.Lbe64_loop:
    ldrb    w4, [x0, x3]
    orr     x2, x4, x2, lsl #8
    add     x3, x3, #1
    cmp     x3, x1
    b.lo    .Lbe64_loop
    mov     x0, x2
    ret
FN_END mako_batch_read_be_u64

/* i64 mako_batch_rlp_hdr(RlpHeader *out, const u8 *buf, u64 buf_len) -> item_len or < 0.
 * Zero-spill leaf canonical Ethereum RLP header decoder. */
FN_BEGIN mako_batch_rlp_hdr
    cbz     x2, .Lrh_bounds
    ldrb    w3, [x1, #0]
    cmp     w3, #0x80
    b.lo    .Lrh_single
    cmp     w3, #0xb8
    b.lo    .Lrh_short_str
    cmp     w3, #0xc0
    b.lo    .Lrh_long_str
    cmp     w3, #0xf8
    b.lo    .Lrh_short_list
    sub     x4, x3, #0xf7
    mov     x8, #1
    b       .Lrh_long
.Lrh_long_str:
    sub     x4, x3, #0xb7
    mov     x8, #0
.Lrh_long:
    add     x5, x4, #1
    cmp     x2, x5
    b.lo    .Lrh_bounds
    ldrb    w6, [x1, #1]
    cbz     w6, .Lrh_canon
    mov     x9, #0
    mov     x10, #1
.Lrh_be_loop:
    ldrb    w6, [x1, x10]
    orr     x9, x6, x9, lsl #8
    add     x10, x10, #1
    cmp     x10, x5
    b.lo    .Lrh_be_loop
    cmp     x9, #56
    b.lo    .Lrh_canon
    mov     x4, x9
    b       .Lrh_commit
.Lrh_single:
    mov     x5, #0
    mov     x4, #1
    mov     x8, #0
    b       .Lrh_commit
.Lrh_short_str:
    sub     x4, x3, #0x80
    mov     x5, #1
    mov     x8, #0
    cmp     x4, #1
    b.ne    .Lrh_commit
    cmp     x2, #2
    b.lo    .Lrh_bounds
    ldrb    w6, [x1, #1]
    cmp     w6, #0x80
    b.lo    .Lrh_canon
    b       .Lrh_commit
.Lrh_short_list:
    sub     x4, x3, #0xc0
    mov     x5, #1
    mov     x8, #1
.Lrh_commit:
    sub     x6, x2, x5
    cmp     x4, x6
    b.hi    .Lrh_bounds
    add     x7, x1, x5
    stp     x7, x4, [x0, #RLPH_PAYLOAD_PTR]
    stp     x5, x8, [x0, #RLPH_HEADER_LEN]
    add     x0, x5, x4
    ret
.Lrh_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lrh_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    ret
FN_END mako_batch_rlp_hdr

/* i64 mako_batch_rlp_u64(u64 *out_val, const u8 *buf, u64 buf_len) -> bytes (1..9) or < 0.
 * Zero-spill leaf canonical RLP uint64 decoder. */
FN_BEGIN mako_batch_rlp_u64
    cbz     x2, .Lru_bounds
    ldrb    w3, [x1, #0]
    cbz     w3, .Lru_canon
    cmp     w3, #0x80
    b.lo    .Lru_tiny
    b.eq    .Lru_zero
    cmp     w3, #0x88
    b.hi    .Lru_syntax
    sub     x4, x3, #0x80
    add     x5, x4, #1
    cmp     x2, x5
    b.lo    .Lru_bounds
    ldrb    w6, [x1, #1]
    cbz     w6, .Lru_canon
    cmp     x4, #1
    b.ne    .Lru_be
    cmp     w6, #0x80
    b.lo    .Lru_canon
.Lru_be:
    mov     x7, #0
    mov     x8, #1
.Lru_be_loop:
    ldrb    w6, [x1, x8]
    orr     x7, x6, x7, lsl #8
    add     x8, x8, #1
    cmp     x8, x5
    b.lo    .Lru_be_loop
    str     x7, [x0, #0]
    mov     x0, x5
    ret
.Lru_tiny:
    str     x3, [x0, #0]
    mov     x0, #1
    ret
.Lru_zero:
    str     xzr, [x0, #0]
    mov     x0, #1
    ret
.Lru_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lru_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Lru_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    ret
FN_END mako_batch_rlp_u64

/* i64 mako_single_batch_decode(SingleBatchView *out, const u8 *buf, u64 buf_len) -> len or < 0.
 * Parses 0x00 || RLP([parent_hash(32), epoch_num, epoch_hash(32), timestamp, txs_list]). */
FN_BEGIN mako_single_batch_decode
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* locals: RlpHeader at [sp,#64] (32B), epoch_num=[sp,#96], timestamp=[sp,#104] */
    cbz     x2, .Lsbd_bounds
    mov     x19, x0
    mov     x23, x2
    ldrb    w3, [x1, #0]
    cbnz    w3, .Lsbd_invalid
    add     x0, sp, #64
    add     x1, x1, #1
    sub     x2, x2, #1
    bl      SYM(mako_batch_rlp_hdr)
    tbnz    x0, #63, .Lsbd_err
    ldr     x3, [sp, #(64 + RLPH_IS_LIST)]
    cbz     x3, .Lsbd_syntax
    add     x4, x0, #1
    cmp     x4, x23
    b.ne    .Lsbd_invalid
    ldp     x20, x21, [sp, #(64 + RLPH_PAYLOAD_PTR)]
    cmp     x21, #33
    b.lo    .Lsbd_bounds
    ldrb    w3, [x20, #0]
    cmp     w3, #0xa0
    b.ne    .Lsbd_syntax
    add     x0, x19, #SBATCH_PARENT_HASH
    add     x1, x20, #1
    bl      SYM(mako_batch_copy32)
    add     x20, x20, #33
    sub     x21, x21, #33
    add     x0, sp, #96
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_batch_rlp_u64)
    tbnz    x0, #63, .Lsbd_err
    add     x20, x20, x0
    sub     x21, x21, x0
    cmp     x21, #33
    b.lo    .Lsbd_bounds
    ldrb    w3, [x20, #0]
    cmp     w3, #0xa0
    b.ne    .Lsbd_syntax
    add     x0, x19, #SBATCH_EPOCH_HASH
    add     x1, x20, #1
    bl      SYM(mako_batch_copy32)
    add     x20, x20, #33
    sub     x21, x21, #33
    add     x0, sp, #104
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_batch_rlp_u64)
    tbnz    x0, #63, .Lsbd_err
    add     x20, x20, x0
    sub     x21, x21, x0
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_batch_rlp_hdr)
    tbnz    x0, #63, .Lsbd_err
    ldr     x3, [sp, #(64 + RLPH_IS_LIST)]
    cbz     x3, .Lsbd_syntax
    cmp     x0, x21
    b.ne    .Lsbd_invalid
    mov     x8, x19
    mov     x0, x23
    ldp     x4, x5, [sp, #96]
    ldp     x6, x7, [sp, #(64 + RLPH_PAYLOAD_PTR)]
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x4, x5, [x8, #SBATCH_EPOCH_NUM]
    stp     x6, x7, [x8, #SBATCH_TXS_PTR]
    ret
.Lsbd_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lsbd_err
.Lsbd_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    b       .Lsbd_err
.Lsbd_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lsbd_err:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_single_batch_decode

/* i64 mako_span_prefix_decode(SpanPrefix *out, const u8 *buf, u64 buf_len) -> len or < 0. */
FN_BEGIN mako_span_prefix_decode
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* locals: rel_ts=[sp,#48], l1_org=[sp,#56] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_uvarint_decode)
    tbnz    x0, #63, .Lspd_err
    mov     x22, x0
    add     x0, sp, #56
    add     x1, x20, x22
    sub     x2, x21, x22
    bl      SYM(mako_uvarint_decode)
    tbnz    x0, #63, .Lspd_err
    add     x22, x22, x0
    sub     x3, x21, x22
    cmp     x3, #40
    b.lo    .Lspd_bounds
    add     x0, x19, #SPFX_PARENT_CHECK
    add     x1, x20, x22
    bl      SYM(mako_batch_copy40)
    mov     x7, x19
    add     x0, x22, #40
    ldp     x4, x5, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x4, x5, [x7, #SPFX_REL_TIMESTAMP]
    ret
.Lspd_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lspd_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_span_prefix_decode

/* i64 mako_span_prefix_encode(u8 *dst, u64 dst_cap, const SpanPrefix *pfx) -> len or < 0. */
FN_BEGIN mako_span_prefix_encode
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     x2, [x21, #SPFX_REL_TIMESTAMP]
    bl      SYM(mako_uvarint_encode)
    tbnz    x0, #63, .Lspe_ret
    mov     x22, x0
    add     x0, x19, x22
    sub     x1, x20, x22
    ldr     x2, [x21, #SPFX_L1_ORIGIN_NUM]
    bl      SYM(mako_uvarint_encode)
    tbnz    x0, #63, .Lspe_ret
    add     x22, x22, x0
    sub     x3, x20, x22
    cmp     x3, #40
    b.lo    .Lspe_bounds
    add     x0, x19, x22
    add     x1, x21, #SPFX_PARENT_CHECK
    bl      SYM(mako_batch_copy40)
    add     x0, x22, #40
    b       .Lspe_ret
.Lspe_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lspe_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_span_prefix_encode

/* i64 mako_span_read_tx_data(SpanTxDataView *out, const u8 *buf, u64 buf_len) -> len or < 0.
 * OP Stack read_tx_data: optional EIP-2718 type byte (1, 2, 4) + RLP list <= 10M bytes. */
FN_BEGIN mako_span_read_tx_data
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x2, .Lrtx_bounds
    mov     x19, x0
    mov     x20, x1
    ldrb    w3, [x1, #0]
    cmp     w3, #0x80
    b.hs    .Lrtx_legacy
    /* Branchless bitmask check for allowed EIP-2718 types {1, 2, 4}: mask = 0x16. */
    cmp     w3, #4
    b.hi    .Lrtx_invalid
    mov     w4, #0x16
    lsr     w4, w4, w3
    tbz     w4, #0, .Lrtx_invalid
    mov     x21, x3
    mov     x22, #1
    add     x1, x1, #1
    sub     x2, x2, #1
    b       .Lrtx_hdr
.Lrtx_legacy:
    mov     x21, #MAKO_TX_TYPE_LEGACY
    mov     x22, #0
.Lrtx_hdr:
    add     x0, sp, #48
    bl      SYM(mako_batch_rlp_hdr)
    tbnz    x0, #63, .Lrtx_err
    ldr     x3, [sp, #(48 + RLPH_IS_LIST)]
    cbz     x3, .Lrtx_invalid
    movz    x4, #0x9680
    movk    x4, #0x0098, lsl #16
    cmp     x0, x4
    b.hi    .Lrtx_bounds
    add     x0, x0, x22
    mov     x5, x19
    mov     x6, x20
    mov     x7, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x6, x0, [x5, #STX_DATA_PTR]
    str     x7, [x5, #STX_TX_TYPE]
    ret
.Lrtx_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lrtx_err
.Lrtx_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lrtx_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_span_read_tx_data

/* i64 mako_span_derive_origins(u64 *out_origins, u64 block_count, u64 last_l1_origin,
 *                              const u8 *origin_bits, u64 bits_len) -> MAKO_OK or < 0.
 * Zero-spill leaf: validates bitlist and walks backwards decrementing L1 origin on 1-bits. */
FN_BEGIN mako_span_derive_origins
    cbz     x1, .Lsdo_invalid
    movz    x5, #0x9680
    movk    x5, #0x0098, lsl #16
    cmp     x1, x5
    b.hi    .Lsdo_bounds
    lsr     x6, x1, #3
    and     x7, x1, #7
    cmp     x7, #0
    cset    x8, ne
    add     x6, x6, x8
    cmp     x4, x6
    b.ne    .Lsdo_invalid
    cbz     x7, .Lsdo_start
    ldrb    w8, [x3, #0]
    lsr     x8, x8, x7
    cbnz    x8, .Lsdo_invalid
.Lsdo_start:
    sub     x5, x1, #1
.Lsdo_loop:
    /* Read origin_bits[i] before storing out_origins[i] for clean memory independence. */
    cbz     x5, .Lsdo_last
    lsr     x6, x5, #3
    sub     x7, x4, x6
    sub     x7, x7, #1
    ldrb    w8, [x3, x7]
    and     x9, x5, #7
    lsr     x8, x8, x9
    and     x8, x8, #1
    str     x2, [x0, x5, lsl #3]
    cbz     x8, .Lsdo_next
    cbz     x2, .Lsdo_udf
    sub     x2, x2, #1
.Lsdo_next:
    sub     x5, x5, #1
    b       .Lsdo_loop
.Lsdo_last:
    str     x2, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Lsdo_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lsdo_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
.Lsdo_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_span_derive_origins

/* i64 mako_span_decode_tx_counts(u64 *out_counts, u64 *out_total, u64 block_count,
 *                                const u8 *buf, u64 buf_len) -> bytes consumed or < 0. */
FN_BEGIN mako_span_decode_tx_counts
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* local uvarint out at [sp, #80] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, #0
    mov     x25, #0
    mov     x26, #0
.Lsdtc_loop:
    cmp     x24, x21
    b.hs    .Lsdtc_ok
    add     x0, sp, #80
    add     x1, x22, x25
    sub     x2, x23, x25
    bl      SYM(mako_uvarint_decode)
    tbnz    x0, #63, .Lsdtc_err
    add     x25, x25, x0
    ldr     x3, [sp, #80]
    movz    x4, #0x9680
    movk    x4, #0x0098, lsl #16
    cmp     x3, x4
    b.hi    .Lsdtc_bounds
    sub     x4, x4, x26
    cmp     x3, x4
    b.hi    .Lsdtc_bounds
    add     x26, x26, x3
    add     x0, x19, x24, lsl #3
    mov     x1, x3
    bl      SYM(mako_batch_store_u64)
    add     x24, x24, #1
    b       .Lsdtc_loop
.Lsdtc_ok:
    mov     x4, x20
    mov     x5, x26
    mov     x0, x25
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x5, [x4, #0]
    ret
.Lsdtc_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lsdtc_err:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_span_decode_tx_counts

/* i64 mako_span_parse_meta(SpanBatchView *out, const u8 *buf, u64 buf_len, u64 max_blocks)
 * Parses 0x01 || SpanBatchPrefix || block_count || origin_bits. Returns bytes consumed or < 0. */
FN_BEGIN mako_span_parse_meta
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* local block_count at [sp, #80] */
    cbz     x2, .Lspm_bounds
    ldrb    w5, [x1, #0]
    cmp     w5, #MAKO_BATCH_TYPE_SPAN
    b.ne    .Lspm_invalid
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x0, x19, #SPAN_PREFIX
    add     x1, x20, #1
    sub     x2, x21, #1
    bl      SYM(mako_span_prefix_decode)
    tbnz    x0, #63, .Lspm_err
    add     x23, x0, #1
    add     x0, sp, #80
    add     x1, x20, x23
    sub     x2, x21, x23
    bl      SYM(mako_uvarint_decode)
    tbnz    x0, #63, .Lspm_err
    add     x23, x23, x0
    ldr     x24, [sp, #80]
    cbz     x24, .Lspm_invalid
    movz    x5, #0x9680
    movk    x5, #0x0098, lsl #16
    cmp     x24, x5
    b.hi    .Lspm_bounds
    cmp     x24, x22
    b.hi    .Lspm_full
    mov     x0, x24
    bl      SYM(mako_span_bits_byte_len)
    mov     x25, x0
    sub     x5, x21, x23
    cmp     x25, x5
    b.hi    .Lspm_bounds
    add     x0, x20, x23
    mov     x1, x25
    mov     x2, x24
    bl      SYM(mako_span_bits_validate)
    cbnz    x0, .Lspm_invalid
    mov     x3, x19
    mov     x4, x24
    add     x5, x20, x23
    mov     x6, x25
    add     x0, x23, x25
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x4, [x3, #SPAN_BLOCK_COUNT]
    stp     x5, x6, [x3, #SPAN_ORIGIN_BITS_PTR]
    ret
.Lspm_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lspm_err
.Lspm_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lspm_err
.Lspm_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lspm_err:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_span_parse_meta

/* i64 mako_span_batch_parse_header(SpanBatchView *out, const u8 *buf, u64 buf_len,
 *                                  u64 *tx_counts, u64 max_blocks) -> hdr_bytes or < 0. */
FN_BEGIN mako_span_batch_parse_header
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* local total_tx at [sp, #64] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x3, x4
    bl      SYM(mako_span_parse_meta)
    tbnz    x0, #63, .Lsph_err
    mov     x23, x0
    mov     x0, x22
    add     x1, sp, #64
    ldr     x2, [x19, #SPAN_BLOCK_COUNT]
    add     x3, x20, x23
    sub     x4, x21, x23
    bl      SYM(mako_span_decode_tx_counts)
    tbnz    x0, #63, .Lsph_err
    add     x0, x23, x0
    mov     x3, x19
    ldr     x4, [sp, #64]
    add     x5, x20, x0
    sub     x6, x21, x0
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x4, [x3, #SPAN_TOTAL_TX_COUNT]
    stp     x5, x6, [x3, #SPAN_TXS_PTR]
    str     x0, [x3, #SPAN_WIRE_HDR_LEN]
    ret
.Lsph_err:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_span_batch_parse_header
