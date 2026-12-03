/* OP Stack P2P gossip ExecutionPayloadEnvelope V1..V4 SSZ+Snappy wire codec,
 * topic version & 60s retirement rules, and full BlockValidity checks (timestamp,
 * secp256k1 unsafe-block-signer, fork/version fields, Ethereum RLP block hash,
 * and SeenCache anti-replay) in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* i64 mako_p2p_ssz_fixed_len(u64 ver) -> 508/512/528/560 or MAKO_ERR_INVALID (-1). */
FN_BEGIN mako_p2p_ssz_fixed_len
    cmp     x0, #MAKO_P2P_V1
    b.eq    .Lsfl_v1
    cmp     x0, #MAKO_P2P_V2
    b.eq    .Lsfl_v2
    cmp     x0, #MAKO_P2P_V3
    b.eq    .Lsfl_v3
    cmp     x0, #MAKO_P2P_V4
    b.eq    .Lsfl_v4
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsfl_v1:
    mov     x0, #MAKO_SSZ_EP_V1_FIXED
    ret
.Lsfl_v2:
    mov     x0, #MAKO_SSZ_EP_V2_FIXED
    ret
.Lsfl_v3:
    mov     x0, #MAKO_SSZ_EP_V3_FIXED
    ret
.Lsfl_v4:
    mov     x0, #MAKO_SSZ_EP_V4_FIXED
    ret
FN_END mako_p2p_ssz_fixed_len

/* u64 mako_p2p_topic_version(const RollupConfig *cfg, u64 ts) -> 1..4.
 * Matches base-ref BlockHandler::topic (Isthmus->V4, Ecotone->V3, Canyon->V2, else V1). */
FN_BEGIN mako_p2p_topic_version
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* cfg */
    mov     x20, x1                         /* ts */
    mov     x1, #MAKO_FORK_ISTHMUS
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lptv_v4
    mov     x0, x19
    mov     x1, #MAKO_FORK_ECOTONE
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lptv_v3
    mov     x0, x19
    mov     x1, #MAKO_FORK_CANYON
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lptv_v2
    mov     x0, #MAKO_P2P_V1
    b       .Lptv_ret
.Lptv_v4:
    mov     x0, #MAKO_P2P_V4
    b       .Lptv_ret
.Lptv_v3:
    mov     x0, #MAKO_P2P_V3
    b       .Lptv_ret
.Lptv_v2:
    mov     x0, #MAKO_P2P_V2
.Lptv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_p2p_topic_version

/* u64 mako_p2p_topic_is_active(const RollupConfig *cfg, u64 ver, u64 now_ts) -> 0|1.
 * Matches base-ref BlockHandler::topics_at: active iff ver in 1..4 and
 * ver >= topic_version(cfg, saturating_sub(now_ts, 60)). */
FN_BEGIN mako_p2p_topic_is_active
    sub     x3, x1, #MAKO_P2P_V1
    cmp     x3, #3
    b.hi    .Lpta_no_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1                         /* ver */
    cmp     x2, #MAKO_P2P_MAX_PAST_SEC
    b.lo    .Lpta_zero_ts
    sub     x1, x2, #MAKO_P2P_MAX_PAST_SEC
    b       .Lpta_call
.Lpta_zero_ts:
    mov     x1, #0
.Lpta_call:
    bl      SYM(mako_p2p_topic_version)
    cmp     x19, x0
    cset    x0, hs
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lpta_no_fast:
    mov     x0, #0
    ret
FN_END mako_p2p_topic_is_active

/* i64 mako_p2p_ssz_decode_txs(EngineTxSlice *out_txs, u64 tx_cap,
 *                             const u8 *buf, u64 len) -> tx_count or < 0.
 * Zero-copy canonical SSZ List[ByteList] decoder enforcing monotonic LE u32 offsets. */
FN_BEGIN mako_p2p_ssz_decode_txs
    cbz     x3, .Lsdt_empty
    cmp     x3, #4
    b.lo    .Lsdt_inv
    ldr     w4, [x2, #0]                    /* o0 = first tx offset */
    cmp     x4, #4
    b.lo    .Lsdt_inv
    tst     x4, #3
    b.ne    .Lsdt_inv
    cmp     x4, x3
    b.hi    .Lsdt_inv
    lsr     x5, x4, #2                      /* n = o0 / 4 >= 1 */
    cmp     x5, x1
    b.hi    .Lsdt_bnd
    mov     x6, #MAKO_ENG_MAX_TXS
    cmp     x5, x6
    b.hi    .Lsdt_bnd
    mov     x7, #0                          /* i = 0 */
    mov     x8, x4                          /* prev_off = o0 */
.Lsdt_loop:
    cmp     x7, x5
    b.hs    .Lsdt_ok
    add     x9, x7, #1
    cmp     x9, x5
    b.hs    .Lsdt_last
    ldr     w10, [x2, x9, lsl #2]           /* next_off = u32(buf + (i+1)*4) */
    b       .Lsdt_chk
.Lsdt_last:
    mov     x10, x3                         /* next_off = len */
.Lsdt_chk:
    cmp     x10, x8
    b.lo    .Lsdt_inv
    cmp     x10, x3
    b.hi    .Lsdt_inv
    add     x11, x2, x8                     /* tx_ptr = buf + prev_off */
    sub     x12, x10, x8                    /* tx_len = next_off - prev_off */
    add     x13, x0, x7, lsl #4
    stp     x11, x12, [x13, #0]
    mov     x8, x10
    mov     x7, x9
    b       .Lsdt_loop
.Lsdt_ok:
    mov     x0, x5
    ret
.Lsdt_empty:
    mov     x0, #0
    ret
.Lsdt_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsdt_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_p2p_ssz_decode_txs

/* i64 mako_p2p_ssz_txs_size(const EngineTxSlice *txs, u64 tx_count) -> byte_len or -4. */
FN_BEGIN mako_p2p_ssz_txs_size
    cbz     x1, .Lsts_zero
    mov     x2, #MAKO_ENG_MAX_TXS
    cmp     x1, x2
    b.hi    .Lsts_bnd
    lsl     x3, x1, #2                      /* total = 4 * tx_count */
    mov     x4, #0                          /* i = 0 */
    mov     x5, #MAKO_ENG_MAX_DATA_LEN
    movz    x6, #0x00a0, lsl #16            /* MAKO_P2P_MAX_GOSSIP_SIZE = 10 MiB */
.Lsts_loop:
    cmp     x4, x1
    b.hs    .Lsts_ok
    add     x7, x0, x4, lsl #4
    ldr     x8, [x7, #8]                    /* txs[i].len */
    cmp     x8, x5
    b.hi    .Lsts_bnd
    add     x3, x3, x8
    cmp     x3, x6
    b.hi    .Lsts_bnd
    add     x4, x4, #1
    b       .Lsts_loop
.Lsts_ok:
    mov     x0, x3
    ret
.Lsts_zero:
    mov     x0, #0
    ret
.Lsts_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_p2p_ssz_txs_size

/* i64 mako_p2p_ssz_encode_txs(u8 *dst, u64 cap, const EngineTxSlice *txs,
 *                             u64 tx_count) -> written or < 0.
 * Single-pass canonical SSZ List[ByteList] encoder. */
FN_BEGIN mako_p2p_ssz_encode_txs
    cbz     x3, .Lset_zero_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* dst */
    mov     x20, x1                         /* cap */
    mov     x21, x2                         /* txs */
    mov     x22, x3                         /* tx_count */
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_p2p_ssz_txs_size)
    tbnz    x0, #63, .Lset_ret
    mov     x23, x0                         /* total */
    cmp     x20, x23
    b.lo    .Lset_bnd
    mov     x24, #0                         /* i = 0 */
    lsl     x25, x22, #2                    /* cur_off = 4 * tx_count */
.Lset_loop:
    cmp     x24, x22
    b.hs    .Lset_ok
    str     w25, [x19, x24, lsl #2]
    add     x4, x21, x24, lsl #4
    ldp     x1, x26, [x4, #0]               /* tx_ptr, tx_len */
    add     x5, x25, x26
    cmp     x5, x23
    b.hi    .Lset_bnd
    cbz     x26, .Lset_next
    add     x0, x19, x25
    mov     x2, x26
    bl      SYM(mako_batcher_memcpy)
.Lset_next:
    add     x25, x25, x26
    add     x24, x24, #1
    b       .Lset_loop
.Lset_ok:
    mov     x0, x23
    b       .Lset_ret
.Lset_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lset_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lset_zero_fast:
    mov     x0, #0
    ret
FN_END mako_p2p_ssz_encode_txs

/* u64 mako_p2p_ssz_decode_fixed(EngineExecPayload *p, u64 ver,
 *                               const u8 *buf, u64 len) -> 0.
 * Copies fixed SSZ fields (V1..V4) from buf[0..fixed_len) into EngineExecPayload.
 * Caller guarantees ver in 1..4 and len >= fixed_len(ver). */
FN_BEGIN mako_p2p_ssz_decode_fixed
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* p */
    mov     x20, x1                         /* ver */
    mov     x21, x2                         /* buf */
    /* parent_hash (32B @ 0 -> ENGP_PARENT_HASH) */
    mov     x0, x19
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    /* fee_recipient (20B @ 32 -> ENGP_FEE_RECIPIENT; zero 4B pad at +52) */
    str     wzr, [x19, #52]
    add     x0, x19, #ENGP_FEE_RECIPIENT
    add     x1, x21, #32
    mov     x2, #20
    bl      SYM(mako_batcher_memcpy)
    /* state_root..prev_randao (352 contiguous B @ 52 -> ENGP_STATE_ROOT) */
    add     x0, x19, #ENGP_STATE_ROOT
    add     x1, x21, #52
    mov     x2, #352
    bl      SYM(mako_batcher_memcpy)
    /* block_number, gas_limit, gas_used, timestamp (32B @ 404 -> ENGP_BLOCK_NUMBER) */
    add     x0, x19, #ENGP_BLOCK_NUMBER
    add     x1, x21, #404
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    /* base_fee + block_hash (64 contiguous B @ 440 -> ENGP_BASE_FEE) */
    add     x0, x19, #ENGP_BASE_FEE
    add     x1, x21, #440
    mov     x2, #64
    bl      SYM(mako_batcher_memcpy)
    /* Zero optional V3/V4 fields first. */
    str     xzr, [x19, #ENGP_BLOB_GAS_USED]
    str     xzr, [x19, #ENGP_EXCESS_BLOB_GAS]
    stp     xzr, xzr, [x19, #ENGP_WITHDRAWALS_ROOT]
    stp     xzr, xzr, [x19, #(ENGP_WITHDRAWALS_ROOT + 16)]
    cmp     x20, #MAKO_P2P_V3
    b.lo    .Lsdf_done
    /* V3/V4: blob_gas_used (8B @ 512) + excess_blob_gas (8B @ 520) */
    add     x0, x19, #ENGP_BLOB_GAS_USED
    add     x1, x21, #512
    mov     x2, #16
    bl      SYM(mako_batcher_memcpy)
    cmp     x20, #MAKO_P2P_V4
    b.ne    .Lsdf_done
    /* V4: withdrawals_root (32B @ 528) */
    add     x0, x19, #ENGP_WITHDRAWALS_ROOT
    add     x1, x21, #528
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
.Lsdf_done:
    mov     x0, #MAKO_OK
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_p2p_ssz_decode_fixed

/* i64 mako_p2p_ssz_decode_payload(EngineExecPayload *p, u64 ver, const u8 *buf,
 *                                 u64 len, EngineTxSlice *tx_buf, u64 tx_cap) -> 0 or <0. */
FN_BEGIN mako_p2p_ssz_decode_payload
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                         /* p */
    mov     x20, x1                         /* ver */
    mov     x21, x2                         /* buf */
    mov     x22, x3                         /* len */
    mov     x23, x4                         /* tx_buf */
    mov     x24, x5                         /* tx_cap */
    mov     x0, x20
    bl      SYM(mako_p2p_ssz_fixed_len)
    tbnz    x0, #63, .Lsdp_ret
    mov     x25, x0                         /* fixed_len */
    cmp     x22, x25
    b.lo    .Lsdp_inv
    ldr     w6, [x21, #436]                 /* off_extra */
    ldr     w26, [x21, #504]                /* off_txs */
    cmp     x6, x25
    b.ne    .Lsdp_inv
    cmp     x26, x6
    b.lo    .Lsdp_inv
    cmp     x26, x22
    b.hi    .Lsdp_inv
    sub     x27, x26, x6                    /* extra_len */
    cmp     x27, #MAKO_P2P_MAX_EXTRA_LEN
    b.hi    .Lsdp_inv
    cmp     x20, #MAKO_P2P_V2
    b.lo    .Lsdp_v1
    ldr     w7, [x21, #508]                 /* off_withdrawals */
    cmp     x7, x26
    b.lo    .Lsdp_inv
    cmp     x7, x22                         /* Base requires empty withdrawals (MAX=0) */
    b.ne    .Lsdp_inv
.Lsdp_v1:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_p2p_ssz_decode_fixed)
    mov     x0, x23
    mov     x1, x24
    add     x2, x21, x26                    /* txs_ptr */
    sub     x3, x22, x26                    /* txs_len */
    bl      SYM(mako_p2p_ssz_decode_txs)
    tbnz    x0, #63, .Lsdp_ret
    add     x6, x21, x25                    /* extra_ptr */
    str     x6, [x19, #ENGP_EXTRA_PTR]
    str     x27, [x19, #ENGP_EXTRA_LEN]
    str     x23, [x19, #ENGP_TXS_PTR]
    str     x0, [x19, #ENGP_TX_COUNT]
    mov     x0, #MAKO_OK
    b       .Lsdp_ret
.Lsdp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsdp_ret:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_p2p_ssz_decode_payload

/* u64 mako_p2p_ssz_encode_fixed(u8 *dst, u64 ver, const EngineExecPayload *p,
 *                               u64 off_extra, u64 off_txs, u64 off_wd) -> 0.
 * Writes SSZ fixed container header (508/512/528/560B) into dst. */
FN_BEGIN mako_p2p_ssz_encode_fixed
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* dst */
    mov     x20, x1                         /* ver */
    mov     x21, x2                         /* p */
    mov     x22, x3                         /* off_extra */
    mov     x23, x4                         /* off_txs */
    mov     x24, x5                         /* off_wd */
    /* parent_hash (32B @ 0) */
    mov     x0, x19
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    /* fee_recipient (20B @ 32) */
    add     x0, x19, #32
    add     x1, x21, #ENGP_FEE_RECIPIENT
    mov     x2, #20
    bl      SYM(mako_batcher_memcpy)
    /* state_root..prev_randao (352B @ 52) */
    add     x0, x19, #52
    add     x1, x21, #ENGP_STATE_ROOT
    mov     x2, #352
    bl      SYM(mako_batcher_memcpy)
    /* block_number, gas_limit, gas_used, timestamp (32B @ 404) */
    add     x0, x19, #404
    add     x1, x21, #ENGP_BLOCK_NUMBER
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    /* off_extra (u32 LE @ 436) */
    str     w22, [x19, #436]
    /* base_fee + block_hash (64B @ 440) */
    add     x0, x19, #440
    add     x1, x21, #ENGP_BASE_FEE
    mov     x2, #64
    bl      SYM(mako_batcher_memcpy)
    /* off_txs (u32 LE @ 504) */
    str     w23, [x19, #504]
    cmp     x20, #MAKO_P2P_V2
    b.lo    .Lsef_done
    /* V2+: off_withdrawals (u32 LE @ 508) */
    str     w24, [x19, #508]
    cmp     x20, #MAKO_P2P_V3
    b.lo    .Lsef_done
    /* V3+: blob_gas_used + excess_blob_gas (16B @ 512) */
    add     x0, x19, #512
    add     x1, x21, #ENGP_BLOB_GAS_USED
    mov     x2, #16
    bl      SYM(mako_batcher_memcpy)
    cmp     x20, #MAKO_P2P_V4
    b.ne    .Lsef_done
    /* V4: withdrawals_root (32B @ 528) */
    add     x0, x19, #528
    add     x1, x21, #ENGP_WITHDRAWALS_ROOT
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
.Lsef_done:
    mov     x0, #MAKO_OK
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_p2p_ssz_encode_fixed

/* i64 mako_p2p_ssz_encode_payload(u8 *dst, u64 cap, u64 ver,
 *                                 const EngineExecPayload *p) -> len or < 0. */
FN_BEGIN mako_p2p_ssz_encode_payload
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* dst */
    mov     x20, x1                         /* cap */
    mov     x21, x2                         /* ver */
    mov     x22, x3                         /* p */
    mov     x0, x21
    bl      SYM(mako_p2p_ssz_fixed_len)
    tbnz    x0, #63, .Lsep_ret
    mov     x23, x0                         /* fixed_len */
    ldr     x24, [x22, #ENGP_EXTRA_LEN]
    cmp     x24, #MAKO_P2P_MAX_EXTRA_LEN
    b.hi    .Lsep_inv
    ldr     x0, [x22, #ENGP_TXS_PTR]
    ldr     x1, [x22, #ENGP_TX_COUNT]
    bl      SYM(mako_p2p_ssz_txs_size)
    tbnz    x0, #63, .Lsep_ret
    mov     x25, x0                         /* txs_len */
    add     x4, x23, x24                    /* off_txs */
    add     x26, x4, x25                    /* total */
    movz    x5, #0x00a0, lsl #16            /* 10 MiB */
    cmp     x26, x5
    b.hi    .Lsep_bnd
    cmp     x20, x26
    b.lo    .Lsep_bnd
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23                         /* off_extra */
    mov     x5, x26                         /* off_wd == total (empty withdrawals) */
    bl      SYM(mako_p2p_ssz_encode_fixed)
    cbz     x24, .Lsep_txs
    add     x0, x19, x23
    ldr     x1, [x22, #ENGP_EXTRA_PTR]
    mov     x2, x24
    bl      SYM(mako_batcher_memcpy)
.Lsep_txs:
    add     x0, x19, x23
    add     x0, x0, x24                     /* dst + off_txs */
    mov     x1, x25
    ldr     x2, [x22, #ENGP_TXS_PTR]
    ldr     x3, [x22, #ENGP_TX_COUNT]
    bl      SYM(mako_p2p_ssz_encode_txs)
    tbnz    x0, #63, .Lsep_ret
    mov     x0, x26
    b       .Lsep_ret
.Lsep_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lsep_ret
.Lsep_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lsep_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_p2p_ssz_encode_payload

/* i64 mako_p2p_env_decode_raw(P2pPayloadEnvelope *out, u64 ver, const u8 *decomp,
 *                             u64 len, EngineTxSlice *tx_buf, u64 tx_cap) -> 0 or < 0.
 * Decodes uncompressed OP Stack gossip payload envelope V1..V4, computing payload_hash. */
FN_BEGIN mako_p2p_env_decode_raw
    sub     x6, x1, #MAKO_P2P_V1
    cmp     x6, #3
    b.hi    .Ledr_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* ver */
    mov     x21, x2                         /* decomp */
    mov     x22, x3                         /* len */
    mov     x23, x4                         /* tx_buf */
    mov     x24, x5                         /* tx_cap */
    mov     x25, #65                        /* ssz_off for V1/V2 */
    mov     x26, #0                         /* has_beacon */
    cmp     x20, #MAKO_P2P_V3
    b.lo    .Ledr_chk_len
    mov     x25, #97                        /* ssz_off for V3/V4 */
    mov     x26, #1
.Ledr_chk_len:
    add     x6, x25, #1
    cmp     x22, x6
    b.lo    .Ledr_inv
    /* Copy 65-byte secp256k1 signature. */
    add     x0, x19, #P2PPL_SIG
    mov     x1, x21
    mov     x2, #65
    bl      SYM(mako_batcher_memcpy)
    /* Compute payload_hash = sha256(decomp[65..len]). */
    add     x0, x19, #P2PPL_PAYLOAD_HASH
    add     x1, x21, #65
    sub     x2, x22, #65
    bl      SYM(mako_sha256)
    /* Copy or zero parent_beacon_block_root in embedded EngineExecPayload. */
    add     x6, x19, #(P2PPL_PAYLOAD + ENGP_BEACON_ROOT)
    cbz     x26, .Ledr_zero_bcn
    mov     x0, x6
    add     x1, x21, #65
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    b       .Ledr_dec_ssz
.Ledr_zero_bcn:
    stp     xzr, xzr, [x6, #0]
    stp     xzr, xzr, [x6, #16]
.Ledr_dec_ssz:
    add     x0, x19, #P2PPL_PAYLOAD
    mov     x1, x20
    add     x2, x21, x25
    sub     x3, x22, x25
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_p2p_ssz_decode_payload)
    cbnz    x0, .Ledr_ret
    str     x20, [x19, #P2PPL_VERSION]
    str     x26, [x19, #P2PPL_HAS_BEACON]
    mov     x0, #MAKO_OK
    b       .Ledr_ret
.Ledr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ledr_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ledr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_p2p_env_decode_raw

/* i64 mako_p2p_env_encode_raw(u8 *dst, u64 cap, const P2pPayloadEnvelope *env) -> len or <0. */
FN_BEGIN mako_p2p_env_encode_raw
    ldr     x3, [x2, #P2PPL_VERSION]
    sub     x4, x3, #MAKO_P2P_V1
    cmp     x4, #3
    b.hi    .Leer_inv_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* dst */
    mov     x20, x1                         /* cap */
    mov     x21, x2                         /* env */
    mov     x22, x3                         /* ver */
    mov     x23, #65                        /* hdr_len */
    cmp     x22, #MAKO_P2P_V3
    b.lo    .Leer_chk_cap
    ldr     x4, [x21, #P2PPL_HAS_BEACON]
    cbz     x4, .Leer_inv
    mov     x23, #97
.Leer_chk_cap:
    cmp     x20, x23
    b.lo    .Leer_bnd
    add     x0, x19, x23
    sub     x1, x20, x23
    mov     x2, x22
    add     x3, x21, #P2PPL_PAYLOAD
    bl      SYM(mako_p2p_ssz_encode_payload)
    tbnz    x0, #63, .Leer_ret
    mov     x24, x0                         /* ssz_len */
    mov     x0, x19
    add     x1, x21, #P2PPL_SIG
    mov     x2, #65
    bl      SYM(mako_batcher_memcpy)
    cmp     x22, #MAKO_P2P_V3
    b.lo    .Leer_ok
    add     x0, x19, #65
    add     x1, x21, #(P2PPL_PAYLOAD + ENGP_BEACON_ROOT)
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
.Leer_ok:
    add     x0, x23, x24
    b       .Leer_ret
.Leer_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Leer_ret
.Leer_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Leer_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Leer_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_p2p_env_encode_raw

/* i64 mako_p2p_env_decode_snappy(P2pPayloadEnvelope *out, u64 ver, const u8 *wire,
 *                                u64 wire_len, u8 *decomp, u64 decomp_cap,
 *                                EngineTxSlice *tx_buf, u64 tx_cap) -> dlen or < 0. */
FN_BEGIN mako_p2p_env_decode_snappy
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* ver */
    mov     x21, x4                         /* decomp */
    mov     x22, x6                         /* tx_buf */
    mov     x23, x7                         /* tx_cap */
    mov     x0, x4
    mov     x1, x5
    bl      SYM(mako_snappy_decode_raw)
    tbnz    x0, #63, .Leds_ret
    mov     x24, x0                         /* dlen */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x24
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_p2p_env_decode_raw)
    cbnz    x0, .Leds_ret
    mov     x0, x24
.Leds_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_p2p_env_decode_snappy

/* i64 mako_p2p_env_encode_snappy(u8 *wire, u64 wire_cap, const P2pPayloadEnvelope *env,
 *                                u8 *scratch, u64 scratch_cap) -> wire_len or < 0. */
FN_BEGIN mako_p2p_env_encode_snappy
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* wire */
    mov     x20, x1                         /* wire_cap */
    mov     x21, x3                         /* scratch */
    mov     x0, x3
    mov     x1, x4
    bl      SYM(mako_p2p_env_encode_raw)
    tbnz    x0, #63, .Lees_ret
    mov     x3, x0                          /* raw_len */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_snappy_encode_literal)
.Lees_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_p2p_env_encode_snappy

/* i64 mako_p2p_hdr_fill_core(MakoHeader *hdr, const EngineExecPayload *p,
 *                            const u8 *txs_root32) -> MAKO_OK or MAKO_ERR_INVALID.
 * Populates canonical Ethereum header fields 1..15 (ommers=EMPTY_OMMERS, difficulty=0). */
FN_BEGIN mako_p2p_hdr_fill_core
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* hdr */
    mov     x20, x1                         /* p */
    mov     x21, x2                         /* txs_root32 (nullable if tx_count==0) */
    /* parent_hash -> HDR_PARENT_HASH */
    add     x0, x19, #HDR_PARENT_HASH
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    /* ommers_hash = EMPTY_OMMERS_HASH */
    add     x0, x19, #HDR_OMMERS_HASH
    bl      SYM(mako_empty_ommers_hash)
    /* beneficiary (20B + zero 4B pad) */
    str     wzr, [x19, #(HDR_BENEFICIARY + 20)]
    add     x0, x19, #HDR_BENEFICIARY
    add     x1, x20, #ENGP_FEE_RECIPIENT
    mov     x2, #20
    bl      SYM(mako_batcher_memcpy)
    /* state_root -> HDR_STATE_ROOT */
    add     x0, x19, #HDR_STATE_ROOT
    add     x1, x20, #ENGP_STATE_ROOT
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    /* txs_root: copy if txs_root32 != NULL, else EMPTY_ROOT_HASH iff tx_count == 0. */
    cbz     x21, .Lhfc_empty_tx
    add     x0, x19, #HDR_TXS_ROOT
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    b       .Lhfc_rcpt
.Lhfc_empty_tx:
    ldr     x3, [x20, #ENGP_TX_COUNT]
    cbnz    x3, .Lhfc_inv
    add     x0, x19, #HDR_TXS_ROOT
    bl      SYM(mako_empty_root_hash)
.Lhfc_rcpt:
    /* receipts_root -> HDR_RECEIPTS_ROOT */
    add     x0, x19, #HDR_RECEIPTS_ROOT
    add     x1, x20, #ENGP_RECEIPTS_ROOT
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    /* logs_bloom (256B -> HDR_BLOOM) */
    add     x0, x19, #HDR_BLOOM
    add     x1, x20, #ENGP_LOGS_BLOOM
    mov     x2, #256
    bl      SYM(mako_batcher_memcpy)
    /* prev_randao -> HDR_MIX_HASH */
    add     x0, x19, #HDR_MIX_HASH
    add     x1, x20, #ENGP_PREV_RANDAO
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    /* difficulty=0 (32B), nonce=0, number, gas_limit, gas_used, timestamp, extra_data. */
    stp     xzr, xzr, [x19, #HDR_DIFFICULTY]
    stp     xzr, xzr, [x19, #(HDR_DIFFICULTY + 16)]
    str     xzr, [x19, #HDR_NONCE]
    ldr     x3, [x20, #ENGP_BLOCK_NUMBER]
    ldr     x4, [x20, #ENGP_GAS_LIMIT]
    stp     x3, x4, [x19, #HDR_NUMBER]
    ldr     x5, [x20, #ENGP_GAS_USED]
    ldr     x6, [x20, #ENGP_TIMESTAMP]
    stp     x5, x6, [x19, #HDR_GAS_USED]
    ldr     x7, [x20, #ENGP_EXTRA_PTR]
    ldr     x8, [x20, #ENGP_EXTRA_LEN]
    stp     x7, x8, [x19, #HDR_EXTRA_DATA]
    mov     x0, #MAKO_OK
    b       .Lhfc_ret
.Lhfc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lhfc_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_p2p_hdr_fill_core

/* i64 mako_p2p_payload_to_header(MakoHeader *hdr, u64 ver, const P2pPayloadEnvelope *env,
 *                                const RollupConfig *cfg, const u8 *txs_root32) -> 0 or -1.
 * Builds canonical Ethereum header across Bedrock (V1), Canyon (V2), Ecotone (V3),
 * and Isthmus/Jovian (V4 + EMPTY_REQUESTS_HASH). */
FN_BEGIN mako_p2p_payload_to_header
    sub     x5, x1, #MAKO_P2P_V1
    cmp     x5, #3
    b.hi    .Lpth_inv_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* hdr */
    mov     x20, x1                         /* ver */
    mov     x21, x2                         /* env */
    mov     x22, x3                         /* cfg */
    add     x23, x21, #P2PPL_PAYLOAD        /* p */
    /* Check base_fee fits in u64 (limbs 1..3 == 0), gas_used <= gas_limit, extra <= 32. */
    ldr     x6, [x23, #(ENGP_BASE_FEE + 8)]
    ldp     x7, x8, [x23, #(ENGP_BASE_FEE + 16)]
    orr     x6, x6, x7
    orr     x6, x6, x8
    cbnz    x6, .Lpth_inv
    ldr     x6, [x23, #ENGP_GAS_LIMIT]
    ldr     x7, [x23, #ENGP_GAS_USED]
    cmp     x7, x6
    b.hi    .Lpth_inv
    ldr     x6, [x23, #ENGP_EXTRA_LEN]
    cmp     x6, #MAKO_P2P_MAX_EXTRA_LEN
    b.hi    .Lpth_inv
    mov     x0, x19
    mov     x1, x23
    mov     x2, x4                          /* txs_root32 */
    bl      SYM(mako_p2p_hdr_fill_core)
    cbnz    x0, .Lpth_ret
    ldr     x6, [x23, #ENGP_BASE_FEE]
    str     x6, [x19, #HDR_BASE_FEE]
    mov     x24, #HDR_FLAG_BASE_FEE
    cmp     x20, #MAKO_P2P_V2
    b.lo    .Lpth_done
    orr     x24, x24, #HDR_FLAG_WITHDRAWALS
    cmp     x20, #MAKO_P2P_V4
    b.eq    .Lpth_v4_wd
    add     x0, x19, #HDR_WITHDRAWALS_ROOT
    bl      SYM(mako_empty_root_hash)
    b       .Lpth_chk_v3
.Lpth_v4_wd:
    add     x0, x19, #HDR_WITHDRAWALS_ROOT
    add     x1, x23, #ENGP_WITHDRAWALS_ROOT
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
.Lpth_chk_v3:
    cmp     x20, #MAKO_P2P_V3
    b.lo    .Lpth_done
    orr     x24, x24, #(HDR_FLAG_BLOB_GAS | HDR_FLAG_EXCESS_BLOB | HDR_FLAG_BEACON_ROOT)
    ldr     x6, [x23, #ENGP_BLOB_GAS_USED]
    ldr     x7, [x23, #ENGP_EXCESS_BLOB_GAS]
    stp     x6, x7, [x19, #HDR_BLOB_GAS_USED]
    add     x0, x19, #HDR_BEACON_ROOT
    add     x1, x23, #ENGP_BEACON_ROOT
    mov     x2, #32
    bl      SYM(mako_batcher_memcpy)
    mov     x0, x22
    mov     x1, #MAKO_FORK_ISTHMUS
    ldr     x2, [x23, #ENGP_TIMESTAMP]
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lpth_done
    orr     x24, x24, #HDR_FLAG_REQUESTS_HASH
    add     x0, x19, #HDR_REQUESTS_HASH
    bl      SYM(mako_empty_requests_hash)
.Lpth_done:
    str     x24, [x19, #HDR_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lpth_ret
.Lpth_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpth_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lpth_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_p2p_payload_to_header

/* i64 mako_p2p_payload_block_hash(u8 out_hash[32], u64 ver, const P2pPayloadEnvelope *env,
 *                                 const RollupConfig *cfg, const u8 *txs_root32,
 *                                 u8 *scratch, u64 scratch_cap) -> MAKO_OK or < 0.
 * Requires scratch_cap >= 2048 (hdr[720] + rlp[640] + rlp_scr[640] = 2000B). */
FN_BEGIN mako_p2p_payload_block_hash
    cmp     x6, #2048
    b.lo    .Lpbh_bnd_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* out_hash */
    mov     x20, x5                         /* scratch */
    mov     x0, x20                         /* hdr @ scratch + 0 */
    bl      SYM(mako_p2p_payload_to_header)
    cbnz    x0, .Lpbh_ret
    add     x0, x20, #720                   /* rlp_buf @ scratch + 720 */
    mov     x1, #640
    mov     x2, x20                         /* hdr */
    add     x3, x20, #1360                  /* rlp_scratch @ scratch + 1360 */
    mov     x4, #640
    bl      SYM(mako_header_encode)
    tbnz    x0, #63, .Lpbh_ret
    mov     x2, x0                          /* rlp_len */
    mov     x0, x19
    add     x1, x20, #720
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
.Lpbh_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lpbh_bnd_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_p2p_payload_block_hash

/* i64 mako_p2p_verify_block_hash(const P2pPayloadEnvelope *env, const RollupConfig *cfg,
 *                                const u8 *txs_root32, u8 *scratch,
 *                                u64 scratch_cap) -> MAKO_OK or < 0.
 * Computes keccak256(RLP(header)) and constant-time compares to payload.block_hash. */
FN_BEGIN mako_p2p_verify_block_hash
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* computed_hash[32] at [sp, #32..63] */
    mov     x19, x0                         /* env */
    mov     x6, x4                          /* scratch_cap */
    mov     x5, x3                          /* scratch */
    mov     x4, x2                          /* txs_root32 */
    mov     x3, x1                          /* cfg */
    mov     x2, x19                         /* env */
    ldr     x1, [x19, #P2PPL_VERSION]
    add     x0, sp, #32
    bl      SYM(mako_p2p_payload_block_hash)
    cbnz    x0, .Lvbh_ret
    add     x1, x19, #(P2PPL_PAYLOAD + ENGP_BLOCK_HASH)
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x2, x2, x3
    ldp     x4, x5, [sp, #48]
    ldp     x6, x7, [x1, #16]
    eor     x4, x4, x6
    eor     x5, x5, x7
    orr     x4, x4, x5
    orr     x2, x2, x4
    cbnz    x2, .Lvbh_bad
    mov     x0, #MAKO_OK
    b       .Lvbh_ret
.Lvbh_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lvbh_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_p2p_verify_block_hash

/* u64 mako_p2p_validate_version_fields(const P2pPayloadEnvelope *env,
 *                                      const RollupConfig *cfg) -> MAKO_BLKVAL_*.
 * Exact fork & version rules matching base-ref validate_version_specific_payload
 * (including Jovian DaFootprint allowing non-zero blob_gas_used). */
FN_BEGIN mako_p2p_validate_version_fields
    ldr     x2, [x0, #P2PPL_VERSION]
    sub     x3, x2, #MAKO_P2P_V1
    cmp     x3, #3
    b.hi    .Lvvf_ver
    add     x4, x0, #P2PPL_PAYLOAD
    /* Base fee must fit in u64 (limbs 1..3 == 0). */
    ldr     x5, [x4, #(ENGP_BASE_FEE + 8)]
    ldp     x6, x7, [x4, #(ENGP_BASE_FEE + 16)]
    orr     x5, x5, x6
    orr     x5, x5, x7
    cbnz    x5, .Lvvf_bf
    /* gas_used <= gas_limit */
    ldr     x5, [x4, #ENGP_GAS_LIMIT]
    ldr     x6, [x4, #ENGP_GAS_USED]
    cmp     x6, x5
    b.hi    .Lvvf_gas
    /* extra_len <= 32 */
    ldr     x5, [x4, #ENGP_EXTRA_LEN]
    cmp     x5, #MAKO_P2P_MAX_EXTRA_LEN
    b.hi    .Lvvf_extra
    ldr     x5, [x0, #P2PPL_HAS_BEACON]
    cmp     x2, #MAKO_P2P_V3
    b.hs    .Lvvf_v34
    /* V1/V2: must NOT carry parent_beacon_block_root. */
    cbnz    x5, .Lvvf_bcn
    mov     x0, #MAKO_BLKVAL_OK
    ret
.Lvvf_v34:
    /* V3/V4: requires parent_beacon_block_root and excess_blob_gas == 0. */
    cbz     x5, .Lvvf_bcn
    ldr     x6, [x4, #ENGP_EXCESS_BLOB_GAS]
    cbnz    x6, .Lvvf_ebg
    ldr     x6, [x4, #ENGP_BLOB_GAS_USED]
    cbz     x6, .Lvvf_ok_leaf
    /* Non-zero blob_gas_used is only valid once Jovian (DaFootprint) is active. */
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x2, [x4, #ENGP_TIMESTAMP]
    mov     x0, x1
    mov     x1, #MAKO_FORK_JOVIAN
    bl      SYM(mako_rollup_fork_active)
    ldp     x29, x30, [sp], #16
    cbz     x0, .Lvvf_bgu
.Lvvf_ok_leaf:
    mov     x0, #MAKO_BLKVAL_OK
    ret
.Lvvf_ver:
    mov     x0, #MAKO_BLKVAL_ERR_VERSION
    ret
.Lvvf_bf:
    mov     x0, #MAKO_BLKVAL_ERR_BASE_FEE
    ret
.Lvvf_gas:
    mov     x0, #MAKO_BLKVAL_ERR_GAS
    ret
.Lvvf_extra:
    mov     x0, #MAKO_BLKVAL_ERR_EXTRA
    ret
.Lvvf_bcn:
    mov     x0, #MAKO_BLKVAL_ERR_BEACON_ROOT
    ret
.Lvvf_ebg:
    mov     x0, #MAKO_BLKVAL_ERR_EXCESS_BLOB
    ret
.Lvvf_bgu:
    mov     x0, #MAKO_BLKVAL_ERR_BLOB_GAS
    ret
FN_END mako_p2p_validate_version_fields

/* u64 mako_p2p_block_valid(const P2pPayloadEnvelope *env, const RollupConfig *cfg,
 *                          SeenCache *seen, const u8 signer20[20], u64 now_ts,
 *                          const u8 *signed_bytes, u64 signed_len,
 *                          const u8 *txs_root32) -> MAKO_BLKVAL_*.
 * Complete OP Stack gossip BlockValidity pipeline matching base-ref block_validity.rs. */
FN_BEGIN mako_p2p_block_valid
    sub     sp, sp, #2128
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* scratch[2048] at [sp, #80..2127] */
    mov     x19, x0                         /* env */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* seen */
    mov     x22, x3                         /* signer20 */
    mov     x23, x4                         /* now_ts */
    mov     x24, x5                         /* signed_bytes */
    mov     x25, x6                         /* signed_len */
    mov     x26, x7                         /* txs_root32 */
    /* 1. Version, base_fee, gas, extra_data, blob_gas, excess_blob_gas, beacon_root. */
    bl      SYM(mako_p2p_validate_version_fields)
    cbnz    x0, .Lbv_ret
    /* 2. Timestamp window [now - 60, now + 5]. */
    ldr     x0, [x19, #(P2PPL_PAYLOAD + ENGP_TIMESTAMP)]
    mov     x1, x23
    bl      SYM(mako_p2p_check_block_time)
    tbnz    x0, #63, .Lbv_ts
    /* 3. Secp256k1 unsafe-block-signer signature verification. */
    add     x0, x19, #P2PPL_SIG
    ldr     x1, [x20, #RCFG_L2_CHAIN_ID]
    mov     x2, x24
    mov     x3, x25
    mov     x4, x22
    bl      SYM(mako_p2p_verify_envelope)
    tbnz    x0, #63, .Lbv_sig
    /* 4. Canonical Ethereum RLP block header hash check. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x26
    add     x3, sp, #80
    mov     x4, #2048
    bl      SYM(mako_p2p_verify_block_hash)
    tbnz    x0, #63, .Lbv_hash
    /* 5. SeenCache anti-replay (dup -> ERR_SEEN/Ignore, >5/height -> ERR_TOO_MANY/Reject). */
    mov     x0, x21
    ldr     x1, [x19, #(P2PPL_PAYLOAD + ENGP_BLOCK_NUMBER)]
    add     x2, x19, #(P2PPL_PAYLOAD + ENGP_BLOCK_HASH)
    bl      SYM(mako_p2p_seen_check_and_insert)
    cbz     x0, .Lbv_ok
    cmp     x0, #MAKO_ERR_INVALID
    b.eq    .Lbv_seen
    mov     x0, #MAKO_BLKVAL_ERR_TOO_MANY
    b       .Lbv_ret
.Lbv_ok:
    mov     x0, #MAKO_BLKVAL_OK
    b       .Lbv_ret
.Lbv_ts:
    mov     x0, #MAKO_BLKVAL_ERR_TIMESTAMP
    b       .Lbv_ret
.Lbv_sig:
    mov     x0, #MAKO_BLKVAL_ERR_SIG
    b       .Lbv_ret
.Lbv_hash:
    mov     x0, #MAKO_BLKVAL_ERR_BLOCK_HASH
    b       .Lbv_ret
.Lbv_seen:
    mov     x0, #MAKO_BLKVAL_ERR_SEEN
.Lbv_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2128
    ret
FN_END mako_p2p_block_valid

/* u64 mako_p2p_verdict_to_acceptance(u64 verdict) -> MAKO_P2P_ACCEPT/IGNORE/REJECT. */
FN_BEGIN mako_p2p_verdict_to_acceptance
    cbz     x0, .Lvta_acc
    cmp     x0, #MAKO_BLKVAL_ERR_SEEN
    b.eq    .Lvta_ign
    mov     x0, #MAKO_P2P_REJECT
    ret
.Lvta_acc:
    mov     x0, #MAKO_P2P_ACCEPT
    ret
.Lvta_ign:
    mov     x0, #MAKO_P2P_IGNORE
    ret
FN_END mako_p2p_verdict_to_acceptance
