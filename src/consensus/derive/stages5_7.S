/* OP Stack Derivation Stages 5-7: ChannelReader (zlib/brotli), BatchQueue validator,
 * L1 TransactionDeposited log decoder, and AttributesQueue in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

SECTION_RODATA
.p2align 3
/* keccak256("TransactionDeposited(address,address,uint256,bytes)") */
L_deposit_topic0:
    .byte 0xb3, 0x81, 0x35, 0x68, 0xd9, 0x99, 0x1f, 0xc9
    .byte 0x51, 0x96, 0x1f, 0xcb, 0x4c, 0x78, 0x48, 0x93
    .byte 0x57, 0x42, 0x40, 0xa2, 0x89, 0x25, 0x60, 0x4d
    .byte 0x09, 0xfc, 0x57, 0x7c, 0x55, 0xbb, 0x7c, 0x32

/* Stage 5A: i64 mako_chread_decompress(const u8 *ch_data, u64 ch_len, u8 *out, u64 out_cap,
 *                                      const RollupConfig *cfg, u64 origin_ts) -> len or < 0.
 * Dispatches RFC 1950 zlib (method==8) or Fjord+ Brotli (prefix==0x01), bounded by max_rlp. */
FN_BEGIN mako_chread_decompress
    cbz     x1, .Lcrd_bounds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x0, x23
    mov     x1, x24
    bl      SYM(mako_rollup_max_rlp_bytes)
    cmp     x22, x0
    csel    x22, x0, x22, hi            /* eff_cap = min(out_cap, max_rlp_bytes) */
    ldrb    w6, [x19, #0]
    and     w7, w6, #0x0f
    cmp     w7, #MAKO_CH_COMP_ZLIB_METHOD
    b.eq    .Lcrd_zlib
    cmp     w6, #MAKO_CH_COMP_BROTLI
    b.ne    .Lcrd_invalid
    mov     x0, x23
    mov     x1, #MAKO_FORK_FJORD
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lcrd_unsup
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_brotli_channel_decompress)
    b       .Lcrd_ret
.Lcrd_zlib:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_zlib_decompress)
    b       .Lcrd_ret
.Lcrd_invalid:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lcrd_ret
.Lcrd_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lcrd_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lcrd_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_chread_decompress

/* Stage 5B: i64 mako_chread_next_batch(Slice *cursor, Slice *out_batch) -> MAKO_OK or < 0.
 * Pulls next RLP byte-string batch entry from decompressed channel stream. */
FN_BEGIN mako_chread_next_batch
    ldp     x2, x3, [x0, #SLICE_PTR]
    cbz     x3, .Lcrnb_eof
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* local RlpHeader at [sp, #48] (32B) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_batch_rlp_hdr)
    tbnz    x0, #63, .Lcrnb_err
    ldr     x4, [sp, #(48 + RLPH_IS_LIST)]
    cbnz    x4, .Lcrnb_syntax
    ldp     x5, x6, [sp, #(48 + RLPH_PAYLOAD_PTR)]
    add     x7, x21, x0
    sub     x8, x22, x0
    mov     x9, x19
    mov     x10, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x7, x8, [x9, #SLICE_PTR]
    stp     x5, x6, [x10, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lcrnb_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lcrnb_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lcrnb_eof:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_chread_next_batch

/* Stage 6A: u64 mako_batch_check_timestamp(u64 batch_ts, u64 next_ts,
 *                                          const RollupConfig *cfg, u64 incl_ts) -> Validity. */
FN_BEGIN mako_batch_check_timestamp
    cmp     x0, x1
    b.eq    .Lbct_accept
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x2
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x3
    bl      SYM(mako_rollup_fork_active)
    cmp     x19, x20
    b.hi    .Lbct_future
    /* batch_ts < next_ts: Holocene -> PAST (4), pre-Holocene -> DROP (0). */
    mov     x1, #MAKO_BATCH_PAST
    cmp     x0, #0
    csel    x0, x1, xzr, ne
    b       .Lbct_ret
.Lbct_future:
    /* batch_ts > next_ts: Holocene -> DROP (0), pre-Holocene -> FUTURE (3). */
    mov     x1, #MAKO_BATCH_FUTURE
    cmp     x0, #0
    csel    x0, xzr, x1, ne
.Lbct_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lbct_accept:
    mov     x0, #MAKO_BATCH_ACCEPT
    ret
FN_END mako_batch_check_timestamp

/* Stage 6B: u64 mako_batch_check_drift(u64 batch_ts, u64 txs_len, u64 is_same_epoch,
 *                                      const BlockInfo *origin, const BlockInfo *l1_blocks,
 *                                      u64 l1_count, u64 max_drift) -> BatchValidity.
 * Zero-spill leaf enforcing OP Stack sequencer time-drift rules. */
FN_BEGIN mako_batch_check_drift
    ldr     x7, [x3, #BINFO_TIMESTAMP]
    cmp     x0, x7
    b.lo    .Lbcd_drop                  /* batch.timestamp < origin.timestamp */
    adds    x8, x7, x6                  /* max_ts = origin.timestamp + max_drift */
    b.cs    .Lbcd_drop                  /* overflow -> drop */
    cmp     x0, x8
    b.ls    .Lbcd_accept
    /* Past max sequencer drift: non-empty batch must be dropped! */
    cbnz    x1, .Lbcd_drop
    cbz     x2, .Lbcd_accept            /* already advanced to epoch0 + 1 */
    cmp     x5, #2
    b.lo    .Lbcd_undecided             /* need l1_blocks[1] to decide */
    ldr     x9, [x4, #(BINFO_SIZE + BINFO_TIMESTAMP)]
    cmp     x0, x9
    b.hs    .Lbcd_drop                  /* next L1 block already <= batch_ts */
.Lbcd_accept:
    mov     x0, #MAKO_BATCH_ACCEPT
    ret
.Lbcd_undecided:
    mov     x0, #MAKO_BATCH_UNDECIDED
    ret
.Lbcd_drop:
    mov     x0, #MAKO_BATCH_DROP
    ret
FN_END mako_batch_check_drift

/* Stage 6C: i64 mako_batch_select_origin(u64 epoch_num, u64 seq_win, u64 incl_num,
 *                                        const BlockInfo *l1_blocks, u64 l1_count).
 * Zero-spill leaf checking sequencing window & L1 epoch match: returns 0 (l1[0]), 1 (l1[1]),
 * -13 (UNDECIDED), or -1 (DROP). */
FN_BEGIN mako_batch_select_origin
    cbz     x4, .Lbso_undec
    cmp     x2, x0
    b.ls    .Lbso_ep
    sub     x5, x2, x0
    cmp     x5, x1
    b.hi    .Lbso_drop
.Lbso_ep:
    ldr     x6, [x3, #BINFO_NUMBER]
    cmp     x0, x6
    b.lo    .Lbso_drop
    b.eq    .Lbso_ep0
    cmn     x6, #1
    b.eq    .Lbso_drop
    add     x6, x6, #1
    cmp     x0, x6
    b.ne    .Lbso_drop
    cmp     x4, #2
    b.lo    .Lbso_undec
    mov     x0, #1
    ret
.Lbso_ep0:
    mov     x0, #0
    ret
.Lbso_undec:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lbso_drop:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_batch_select_origin

/* Stage 6D: u64 mako_batch_validate_single(const SingleBatchView *batch, const RollupConfig *cfg,
 *                                          const BlockInfo *l1_blocks, u64 l1_count,
 *                                          const L2BlockInfo *safe, const BlockInfo *incl).
 * Exact OP Stack SingleBatch::check_batch returning DROP/ACCEPT/UNDECIDED/FUTURE/PAST. */
FN_BEGIN mako_batch_validate_single
    cbz     x3, .Lbvs_undecided
    /* Hoist key header scalars BEFORE any stack writes! */
    ldr     x6, [x0, #SBATCH_TIMESTAMP]
    ldr     x7, [x4, #L2BINFO_TIMESTAMP]
    ldr     x8, [x1, #RCFG_BLOCK_TIME]
    adds    x7, x7, x8
    b.cs    .Lbvs_drop_fast
    ldr     x9, [x5, #BINFO_TIMESTAMP]
    ldr     x10, [x0, #SBATCH_EPOCH_NUM]
    ldr     x11, [x1, #RCFG_SEQ_WINDOW_SIZE]
    ldr     x12, [x5, #BINFO_NUMBER]
    ldr     x13, [x0, #SBATCH_TXS_LEN]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* batch */
    mov     x20, x1                     /* cfg */
    mov     x21, x2                     /* l1_blocks */
    mov     x22, x3                     /* l1_count */
    mov     x23, x4                     /* safe_head */
    mov     x24, x6                     /* batch_ts */
    mov     x25, x13                    /* txs_len */
    mov     x26, x10                    /* epoch_num */
    mov     x27, x11                    /* seq_win */
    mov     x28, x12                    /* incl_num */
    mov     x0, x6
    mov     x1, x7
    mov     x2, x20
    mov     x3, x9
    bl      SYM(mako_batch_check_timestamp)
    cmp     x0, #MAKO_BATCH_ACCEPT
    b.ne    .Lbvs_ret
    add     x0, x19, #SBATCH_PARENT_HASH
    add     x1, x23, #L2BINFO_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Lbvs_drop
    mov     x0, x26
    mov     x1, x27
    mov     x2, x28
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_batch_select_origin)
    cmn     x0, #13
    b.eq    .Lbvs_undec_ret
    tbnz    x0, #63, .Lbvs_drop
    mov     x26, x0                     /* origin_idx (0 or 1) */
    mov     x5, #BINFO_SIZE
    mul     x5, x26, x5
    add     x27, x21, x5                /* origin ptr */
    add     x0, x19, #SBATCH_EPOCH_HASH
    add     x1, x27, #BINFO_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Lbvs_drop
    mov     x0, x20
    ldr     x1, [x27, #BINFO_TIMESTAMP]
    bl      SYM(mako_rollup_max_seq_drift)
    mov     x6, x0
    mov     x0, x24
    mov     x1, x25
    eor     x2, x26, #1                 /* is_same_epoch = (origin_idx == 0) */
    mov     x3, x27
    mov     x4, x21
    mov     x5, x22
    bl      SYM(mako_batch_check_drift)
    b       .Lbvs_ret
.Lbvs_undec_ret:
    mov     x0, #MAKO_BATCH_UNDECIDED
    b       .Lbvs_ret
.Lbvs_drop:
    mov     x0, #MAKO_BATCH_DROP
.Lbvs_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lbvs_drop_fast:
    mov     x0, #MAKO_BATCH_DROP
    ret
.Lbvs_undecided:
    mov     x0, #MAKO_BATCH_UNDECIDED
    ret
FN_END mako_batch_validate_single

/* Stage 7A: i64 mako_deposit_check_topics(const u8 topics[128]) -> MAKO_OK or MAKO_ERR_INVALID.
 * Zero-spill leaf validating TransactionDeposited topic0, topic1/2 zero-padding, version==0. */
FN_BEGIN mako_deposit_check_topics
    ADR_PAGE(x1, L_deposit_topic0)
    ADD_PAGEOFF(x1, L_deposit_topic0)
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    /* topic1[0..12] == 0, topic2[0..12] == 0, topic3[0..32] == 0 */
    ldr     x2, [x0, #32]
    ldr     w3, [x0, #40]
    orr     x6, x6, x2
    orr     x6, x6, x3
    ldr     x2, [x0, #64]
    ldr     w3, [x0, #72]
    orr     x6, x6, x2
    orr     x6, x6, x3
    ldp     x2, x3, [x0, #96]
    ldp     x4, x5, [x0, #112]
    orr     x6, x6, x2
    orr     x6, x6, x3
    orr     x6, x6, x4
    orr     x6, x6, x5
    cmp     x6, #0
    mov     x1, #MAKO_ERR_INVALID
    csel    x0, xzr, x1, eq
    ret
FN_END mako_deposit_check_topics

/* Stage 7B: i64 mako_deposit_parse_log(DepositLogView *out, const u8 topics[128],
 *                                      const u8 *data, u64 data_len) -> MAKO_OK or < 0.
 * Zero-allocation parser for TransactionDeposited(address,address,uint256,bytes) v0 log. */
FN_BEGIN mako_deposit_parse_log
    cmp     x3, #64
    b.lo    .Ldpl_bounds
    tst     x3, #31
    b.ne    .Ldpl_invalid
    /* Check ABI offset == 32 (data[0..24]==0, be64(data[24..32])==32) & len hi 24B == 0. */
    ldp     x4, x5, [x2, #0]
    ldr     x6, [x2, #16]
    orr     x4, x4, x5
    orr     x4, x4, x6
    cbnz    x4, .Ldpl_invalid
    ldr     x5, [x2, #24]
    rev     x5, x5
    cmp     x5, #32
    b.ne    .Ldpl_invalid
    ldp     x4, x5, [x2, #32]
    ldr     x6, [x2, #48]
    orr     x4, x4, x5
    orr     x4, x4, x6
    cbnz    x4, .Ldpl_invalid
    ldr     x7, [x2, #56]
    rev     x7, x7                      /* opaque_len */
    sub     x8, x3, #64
    cmp     x7, x8
    b.hi    .Ldpl_bounds
    cmp     x7, #73                     /* mint(32)+val(32)+gas(8)+is_creation(1) */
    b.lo    .Ldpl_bounds
    ldrb    w9, [x2, #(64 + 72)]        /* is_creation */
    cmp     w9, #1
    b.hi    .Ldpl_invalid
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x7
    mov     x23, x9
    mov     x0, x20
    bl      SYM(mako_deposit_check_topics)
    tbnz    x0, #63, .Ldpl_err
    add     x0, x19, #DLOG_MINT
    add     x1, x21, #64
    bl      SYM(mako_l1info_copy64)     /* mint[32] + value[32] contiguous! */
    /* Hoist remaining reads and restore stack BEFORE writing remaining DLOG fields. */
    add     x10, x20, #44               /* from = topic1[12..32] */
    ldp     x2, x3, [x10, #0]
    ldr     w4, [x10, #16]
    add     x10, x20, #76               /* to = topic2[12..32] */
    ldp     x5, x6, [x10, #0]
    ldr     w7, [x10, #16]
    ldr     x8, [x21, #(64 + 64)]       /* gas_limit BE */
    rev     x8, x8
    add     x9, x21, #(64 + 73)         /* tx_data_ptr */
    sub     x10, x22, #73               /* tx_data_len */
    mov     x11, x19
    mov     x12, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    add     x13, x11, #DLOG_FROM
    stp     x2, x3, [x13, #0]
    str     w4, [x13, #16]
    add     x13, x11, #DLOG_TO
    stp     x5, x6, [x13, #0]
    str     w7, [x13, #16]
    str     x8, [x11, #DLOG_GAS_LIMIT]
    stp     x9, x10, [x11, #DLOG_DATA_PTR]
    str     x12, [x11, #DLOG_IS_CREATION]
    mov     x0, #MAKO_OK
    ret
.Ldpl_err:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Ldpl_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Ldpl_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_deposit_parse_log

/* Stage 7C: i64 mako_attrq_prepare(PayloadAttrsView *out, const SingleBatchView *batch,
 *                                  const L2BlockInfo *parent, const L1BlockInfoData *l1_info,
 *                                  const RollupConfig *cfg, u8 *l1_tx_buf, u64 l1_tx_cap).
 * Validates batch->parent_hash == parent->hash, builds 0x7e L1BlockInfo deposit tx,
 * populates PayloadAttrsView with no_tx_pool=1 and inject_deposits=(epoch changed). */
FN_BEGIN mako_attrq_prepare
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* out */
    mov     x20, x1                     /* batch */
    mov     x21, x2                     /* parent */
    mov     x22, x3                     /* l1_info */
    mov     x23, x4                     /* cfg */
    mov     x24, x5                     /* l1_tx_buf */
    mov     x25, x6                     /* l1_tx_cap */
    add     x0, x20, #SBATCH_PARENT_HASH
    add     x1, x21, #L2BINFO_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Laqp_invalid
    mov     x0, x23
    mov     x1, #MAKO_FORK_REGOLITH
    ldr     x2, [x20, #SBATCH_TIMESTAMP]
    bl      SYM(mako_rollup_fork_active)
    mov     x3, x0
    mov     x0, x24
    mov     x1, x25
    mov     x2, x22
    bl      SYM(mako_l1info_build_deposit_tx)
    tbnz    x0, #63, .Laqp_err
    /* Hoist batch/parent reads and restore stack BEFORE writing PayloadAttrsView. */
    ldr     x2, [x20, #SBATCH_TIMESTAMP]
    ldr     x3, [x20, #SBATCH_EPOCH_NUM]
    ldp     x4, x5, [x20, #SBATCH_TXS_PTR]
    ldr     x6, [x21, #L2BINFO_L1_NUMBER]
    cmp     x3, x6
    cset    x6, ne                      /* inject_deposits = (epoch != parent.l1_num) */
    mov     x7, x19
    mov     x8, x24
    mov     x9, #1
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x2, x8, [x7, #PATTR_TIMESTAMP]
    stp     x0, x4, [x7, #PATTR_L1_TX_LEN]
    stp     x5, x9, [x7, #PATTR_BATCH_TXS_LEN]
    stp     x6, x3, [x7, #PATTR_INJECT_DEPOSITS]
    ret
.Laqp_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Laqp_err:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_attrq_prepare
