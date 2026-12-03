/* OP Stack BatchComposer (block_to_single_batch, 0x00) in pure AArch64 assembly.
 *
 * Matches base/base crates/batcher/encoder/src/composer.rs:
 *   - Validates block has >=1 tx and tx[0] is an EIP-2718 0x7e L1BlockInfo deposit
 *   - Filters out all 0x7e deposit txs and RLP-encodes remaining user EIP-2718 txs
 *   - Encodes canonical 0x00 || RLP([parent_hash, epoch_num, epoch_hash, timestamp, txs])
 *     cross-verified byte-for-byte with src/consensus/protocol/batch.S mako_single_batch_decode.
 *
 * Exports:
 *   i64 mako_composer_filter_txs_rlp(const Slice *txs, u64 count, u8 *dst, u64 cap) -> len|err
 *   u64 mako_composer_single_batch_len(const SingleBatchView *sb, u64 *out_outer_pay) -> total
 *   i64 mako_composer_encode_single_batch(const SingleBatchView *sb, u8 *dst, u64 cap) -> len|err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../consensus/consensus.inc"

/* i64 mako_composer_filter_txs_rlp(const Slice *txs, u64 count, u8 *dst, u64 cap) -> len|err.
 * Requires count >= 1 and txs[0] starts with 0x7e; drops all 0x7e txs, RLP-encodes rest. */
FN_BEGIN mako_composer_filter_txs_rlp
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cbz     x1, .Lcft_inv
    mov     x19, x0                     /* txs (Slice[count], 16B each) */
    mov     x20, x1                     /* count */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* cap */
    /* Validate txs[0] is a 0x7e deposit transaction */
    mov     x0, x19
    mov     x1, #SLICE_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* txs[0].ptr */
    mov     x0, x19
    mov     x1, #SLICE_LEN
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lcft_inv
    mov     x0, x23
    mov     x1, #0
    bl      SYM(mako_batcher_load_u8)
    cmp     x0, #MAKO_DEPOSIT_TX_TYPE
    b.ne    .Lcft_inv
    /* Loop i = 1..count-1: skip 0x7e deposits, RLP-encode user txs */
    mov     x23, #1                     /* i */
    mov     x24, #0                     /* pos */
.Lcft_loop:
    cmp     x23, x20
    b.hs    .Lcft_ok
    lsl     x1, x23, #4                 /* i * 16 */
    mov     x0, x19
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0                     /* tx_ptr */
    lsl     x1, x23, #4
    add     x1, x1, #SLICE_LEN
    mov     x0, x19
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0                     /* tx_len */
    cbz     x26, .Lcft_encode
    mov     x0, x25
    mov     x1, #0
    bl      SYM(mako_batcher_load_u8)
    cmp     x0, #MAKO_DEPOSIT_TX_TYPE
    b.eq    .Lcft_next                  /* filter out deposit tx */
.Lcft_encode:
    add     x0, x21, x24
    sub     x1, x22, x24
    mov     x2, x25
    mov     x3, x26
    bl      SYM(mako_rlp_encode_bytes)
    cmp     x0, #0
    b.lt    .Lcft_ret
    add     x24, x24, x0
.Lcft_next:
    add     x23, x23, #1
    b       .Lcft_loop
.Lcft_ok:
    mov     x0, x24
    b       .Lcft_ret
.Lcft_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcft_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_composer_filter_txs_rlp

/* u64 mako_composer_single_batch_len(const SingleBatchView *sb, u64 *out_outer_pay) -> total.
 * Computes exact SingleBatch wire size = 1 + rlp_hdr(outer_pay) + outer_pay. */
FN_BEGIN mako_composer_single_batch_len
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* sb */
    mov     x20, x1                     /* out_outer_pay */
    mov     x21, #66                    /* 33 (parent_hash) + 33 (epoch_hash) */
    mov     x0, x19
    mov     x1, #SBATCH_EPOCH_NUM
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_rlp_u64_len)
    add     x21, x21, x0
    mov     x0, x19
    mov     x1, #SBATCH_TIMESTAMP
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_rlp_u64_len)
    add     x21, x21, x0
    mov     x0, x19
    mov     x1, #SBATCH_TXS_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* txs_len */
    bl      SYM(mako_rlp_header_len)
    add     x21, x21, x0
    add     x21, x21, x22               /* outer_pay */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_batcher_store_u64_opt)
    mov     x0, x21
    bl      SYM(mako_rlp_header_len)
    add     x0, x0, x21
    add     x0, x0, #1                  /* 1B batch_type (0x00) + outer_hdr + outer_pay */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_composer_single_batch_len

/* i64 mako_composer_encode_single_batch(const SingleBatchView *sb, u8 *dst, u64 cap) -> len|err.
 * Writes 0x00 || RLP([parent_hash, epoch_num, epoch_hash, timestamp, RLP_LIST(txs)]). */
FN_BEGIN mako_composer_encode_single_batch
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* local outer_pay at [sp, #64] */
    mov     x19, x0                     /* sb */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* cap */
    add     x1, sp, #64
    bl      SYM(mako_composer_single_batch_len)
    cmp     x0, x21
    b.hi    .Lcesb_bnds
    mov     x0, x20
    mov     x1, #0
    mov     x2, #MAKO_BATCH_TYPE_SINGLE
    bl      SYM(mako_batcher_store_u8)
    mov     x22, #1                     /* pos */
    add     x0, x20, x22
    sub     x1, x21, x22
    ldr     x2, [sp, #64]               /* outer_pay */
    bl      SYM(mako_rlp_encode_list_header)
    cmp     x0, #0
    b.lt    .Lcesb_ret
    add     x22, x22, x0
    add     x0, x20, x22
    sub     x1, x21, x22
    add     x2, x19, #SBATCH_PARENT_HASH
    bl      SYM(mako_rlp_encode_b256)
    cmp     x0, #0
    b.lt    .Lcesb_ret
    add     x22, x22, x0
    mov     x0, x19
    mov     x1, #SBATCH_EPOCH_NUM
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    add     x0, x20, x22
    sub     x1, x21, x22
    bl      SYM(mako_rlp_encode_u64)
    cmp     x0, #0
    b.lt    .Lcesb_ret
    add     x22, x22, x0
    add     x0, x20, x22
    sub     x1, x21, x22
    add     x2, x19, #SBATCH_EPOCH_HASH
    bl      SYM(mako_rlp_encode_b256)
    cmp     x0, #0
    b.lt    .Lcesb_ret
    add     x22, x22, x0
    mov     x0, x19
    mov     x1, #SBATCH_TIMESTAMP
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    add     x0, x20, x22
    sub     x1, x21, x22
    bl      SYM(mako_rlp_encode_u64)
    cmp     x0, #0
    b.lt    .Lcesb_ret
    add     x22, x22, x0
    mov     x0, x19
    mov     x1, #SBATCH_TXS_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* txs_len */
    add     x0, x20, x22
    sub     x1, x21, x22
    mov     x2, x23
    bl      SYM(mako_rlp_encode_list_header)
    cmp     x0, #0
    b.lt    .Lcesb_ret
    add     x22, x22, x0
    sub     x5, x21, x22
    cmp     x23, x5
    b.hi    .Lcesb_bnds
    mov     x0, x19
    mov     x1, #SBATCH_TXS_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    add     x0, x20, x22
    mov     x2, x23
    bl      SYM(mako_batcher_memcpy)
    add     x0, x22, x23
    b       .Lcesb_ret
.Lcesb_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lcesb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_composer_encode_single_batch
