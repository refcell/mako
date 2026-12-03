/* OP Stack Delta+ SpanBatch (0x01) Encoder in pure AArch64 assembly.
 *
 * Emits exact wire bytes decoded by src/consensus/protocol/batch.S:
 *   0x01 || SpanPrefix || block_count(uvarint) || origin_bits(BE) || tx_counts || txs_data
 *
 * SpanBuildInput struct (64 bytes, 8-byte aligned):
 *   offset  0: pfx             (const SpanPrefix *, 56B)
 *   offset  8: l1_origins      (const u64 *, block_count entries)
 *   offset 16: parent_l1_org   (u64)
 *   offset 24: tx_counts       (const u64 *, block_count entries)
 *   offset 32: block_count     (u64, 1..10_000_000)
 *   offset 40: txs_data        (const u8 *)
 *   offset 48: txs_len         (u64)
 *   offset 56: reserved        (u64)
 *
 * Exports:
 *   void mako_batcher_memzero(u8 *dst, u64 len)
 *   i64  mako_span_builder_encode_origins(l1_orgs, n, parent_org, bits_out, bits_cap) -> blen|err
 *   i64  mako_span_builder_encode_tx_counts(counts, n, dst, dst_cap) -> bytes|err
 *   i64  mako_span_builder_encode(const SpanBuildInput *in, u8 *dst, u64 dst_cap) -> len|err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../consensus/consensus.inc"

#define SBI_PFX           0
#define SBI_L1_ORIGINS    8
#define SBI_PARENT_ORG    16
#define SBI_TX_COUNTS     24
#define SBI_BLOCK_COUNT   32
#define SBI_TXS_DATA      40
#define SBI_TXS_LEN       48
#define SBI_SIZE          64

/* void mako_batcher_memzero(u8 *dst, u64 len). Leaf helper. */
FN_BEGIN mako_batcher_memzero
    mov     x2, #0
.Lbmz_loop:
    cmp     x2, x1
    b.hs    .Lbmz_done
    strb    wzr, [x0, x2]
    add     x2, x2, #1
    b       .Lbmz_loop
.Lbmz_done:
    ret
FN_END mako_batcher_memzero

/* i64 mako_span_builder_encode_origins(l1_orgs, n, parent_org, bits_out, bits_cap) -> blen|err.
 * Encodes big-endian OP Stack origin_bits; requires non-decreasing l1_orgs with step in {0,1}. */
FN_BEGIN mako_span_builder_encode_origins
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cbz     x1, .Lsbo_inv
    movz    x5, #0x9680
    movk    x5, #0x0098, lsl #16        /* 10_000_000 */
    cmp     x1, x5
    b.hi    .Lsbo_bnds
    mov     x19, x0                     /* l1_orgs */
    mov     x20, x1                     /* n */
    mov     x21, x2                     /* prev = parent_org */
    mov     x22, x3                     /* bits_out */
    mov     x23, x4                     /* bits_cap */
    mov     x0, x20
    bl      SYM(mako_span_bits_byte_len)
    mov     x24, x0                     /* bits_len */
    cmp     x24, x23
    b.hi    .Lsbo_bnds
    mov     x0, x22
    mov     x1, x24
    bl      SYM(mako_batcher_memzero)
    mov     x25, #0                     /* i = 0..n-1 */
.Lsbo_loop:
    cmp     x25, x20
    b.hs    .Lsbo_ok
    mov     x0, x19
    lsl     x1, x25, #3
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0                     /* cur = l1_orgs[i] */
    cmp     x26, x21
    b.lo    .Lsbo_inv                   /* non-monotonic L1 origin */
    sub     x3, x26, x21
    cmp     x3, #1
    b.hi    .Lsbo_inv                   /* L1 origin delta > 1 */
    mov     x21, x26                    /* prev = cur */
    mov     x0, x22
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_span_bits_set)
    cmp     x0, #0
    b.lt    .Lsbo_ret
    add     x25, x25, #1
    b       .Lsbo_loop
.Lsbo_ok:
    mov     x0, x24
    b       .Lsbo_ret
.Lsbo_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lsbo_ret
.Lsbo_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsbo_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_span_builder_encode_origins

/* i64 mako_span_builder_encode_tx_counts(counts, n, dst, dst_cap) -> bytes_written | err. */
FN_BEGIN mako_span_builder_encode_tx_counts
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* counts */
    mov     x20, x1                     /* n */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* dst_cap */
    mov     x23, #0                     /* i */
    mov     x24, #0                     /* pos */
.Lsbt_loop:
    cmp     x23, x20
    b.hs    .Lsbt_ok
    mov     x0, x19
    lsl     x1, x23, #3
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    add     x0, x21, x24
    sub     x1, x22, x24
    bl      SYM(mako_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lsbt_ret
    add     x24, x24, x0
    add     x23, x23, #1
    b       .Lsbt_loop
.Lsbt_ok:
    mov     x0, x24
.Lsbt_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_span_builder_encode_tx_counts

/* i64 mako_span_builder_encode_hdr(const SpanBuildInput *in, u8 *dst, u64 cap) -> len|err. */
FN_BEGIN mako_span_builder_encode_hdr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x2, .Lsbh_bnds
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x0, x20
    mov     x1, #0
    mov     x2, #MAKO_BATCH_TYPE_SPAN
    bl      SYM(mako_batcher_store_u8)
    mov     x22, #1
    mov     x0, x19
    mov     x1, #SBI_PFX
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    add     x0, x20, x22
    sub     x1, x21, x22
    bl      SYM(mako_span_prefix_encode)
    cmp     x0, #0
    b.lt    .Lsbh_ret
    add     x22, x22, x0
    mov     x0, x19
    mov     x1, #SBI_BLOCK_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    add     x0, x20, x22
    sub     x1, x21, x22
    bl      SYM(mako_uvarint_encode)
    cmp     x0, #0
    b.lt    .Lsbh_ret
    add     x0, x22, x0
    b       .Lsbh_ret
.Lsbh_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lsbh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_span_builder_encode_hdr

/* i64 mako_span_builder_encode_body(const SpanBuildInput *in, u8 *dst, u64 cap) -> len|err. */
FN_BEGIN mako_span_builder_encode_body
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x1, #SBI_BLOCK_COUNT
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #SBI_L1_ORIGINS
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0
    mov     x0, x19
    mov     x1, #SBI_PARENT_ORG
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x24
    mov     x1, x23
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_span_builder_encode_origins)
    cmp     x0, #0
    b.lt    .Lsbb_ret
    mov     x22, x0
    mov     x0, x19
    mov     x1, #SBI_TX_COUNTS
    bl      SYM(mako_channel_load_u64)
    mov     x1, x23
    add     x2, x20, x22
    sub     x3, x21, x22
    bl      SYM(mako_span_builder_encode_tx_counts)
    cmp     x0, #0
    b.lt    .Lsbb_ret
    add     x22, x22, x0
    mov     x0, x19
    mov     x1, #SBI_TXS_DATA
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0
    mov     x0, x19
    mov     x1, #SBI_TXS_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0
    sub     x5, x21, x22
    cmp     x26, x5
    b.hi    .Lsbb_bnds
    add     x0, x20, x22
    mov     x1, x25
    mov     x2, x26
    bl      SYM(mako_batcher_memcpy)
    add     x0, x22, x26
    b       .Lsbb_ret
.Lsbb_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lsbb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_span_builder_encode_body

/* i64 mako_span_builder_encode(const SpanBuildInput *in, u8 *dst, u64 dst_cap) -> len | err. */
FN_BEGIN mako_span_builder_encode
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_span_builder_encode_hdr)
    cmp     x0, #0
    b.lt    .Lsbe_ret
    mov     x22, x0
    mov     x0, x19
    add     x1, x20, x22
    sub     x2, x21, x22
    bl      SYM(mako_span_builder_encode_body)
    cmp     x0, #0
    b.lt    .Lsbe_ret
    add     x0, x22, x0
.Lsbe_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_span_builder_encode
