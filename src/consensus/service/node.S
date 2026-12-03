/* Unified OP Stack / Base ConsensusNode service step loop in pure AArch64 assembly.
 * Wires DerivePipeline, BatchQueue, EngineDriver, 200 ms Sequencer, P2P gossip auth
 * (PeerTable + SeenCache + secp256k1), SafeDb, and JSON-RPC 2.0 server over IoVtable. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* u64 mako_cnode_ms_to_sec(u64 ms) -> ms / 1000. Pure register leaf for QF_BV isolation. */
FN_BEGIN mako_cnode_ms_to_sec
    mov     x1, #1000
    udiv    x0, x0, x1
    ret
FN_END mako_cnode_ms_to_sec

/* u64 mako_cnode_wire_rpc_ctx(ConsensusNode *n) -> 0.
 * Zero-spill wiring of n->rpc_ctx pointers to embedded ConsensusNode subsystems. */
FN_BEGIN mako_cnode_wire_rpc_ctx
    add     x1, x0, #CNODE_RPC_CTX
    mov     x4, #(CNODE_PIPE + DPIPE_TRAV + L1TRAV_BLOCK)
    add     x2, x0, x4                      /* cur_l1 */
    add     x3, x0, #CNODE_HEAD_L1          /* head_l1 */
    add     x4, x0, #CNODE_ENG              /* eng */
    ldr     x5, [x0, #CNODE_CFG]            /* cfg */
    mov     x9, #CNODE_SAFEDB
    add     x6, x0, x9                      /* safedb */
    add     x7, x0, #CNODE_SEQ              /* seq */
    ldr     x8, [x0, #CNODE_ADMIN_EN]       /* admin_en */
    stp     x2, x3, [x1, #OPRPC_CTX_CUR_L1]
    stp     x4, x5, [x1, #OPRPC_CTX_ENG]
    stp     x6, x7, [x1, #OPRPC_CTX_SAFEDB]
    stp     xzr, xzr, [x1, #OPRPC_CTX_OUT_STATE]
    stp     xzr, x8, [x1, #OPRPC_CTX_OUT_BLK]
    mov     x0, #MAKO_OK
    ret
FN_END mako_cnode_wire_rpc_ctx

/* u64 mako_cnode_set_signer(ConsensusNode *n, const u8 signer[20]) -> 0. */
FN_BEGIN mako_cnode_set_signer
    ldp     x2, x3, [x1, #0]
    ldr     w4, [x1, #16]
    stp     x2, x3, [x0, #CNODE_SIGNER_ADDR]
    str     w4, [x0, #(CNODE_SIGNER_ADDR + 16)]
    mov     x0, #MAKO_OK
    ret
FN_END mako_cnode_set_signer

/* u64 mako_cnode_set_output_roots(ConsensusNode *n, const u8 *state_root,
 *                                 const u8 *bridge_root, const L2BlockInfo *blk) -> 0. */
FN_BEGIN mako_cnode_set_output_roots
    add     x4, x0, #CNODE_RPC_CTX
    stp     x1, x2, [x4, #OPRPC_CTX_OUT_STATE]
    str     x3, [x4, #OPRPC_CTX_OUT_BLK]
    mov     x0, #MAKO_OK
    ret
FN_END mako_cnode_set_output_roots

/* i64 mako_cnode_init(ConsensusNode *n, const RollupConfig *cfg, const IoVtable *io,
 *                     const BlockInfo *init_l1, u64 mode, u64 genesis_ns) -> 0 or -1.
 * Initializes all embedded CL subsystems in validator (0) or 200 ms sequencer (1) mode. */
FN_BEGIN mako_cnode_init
    cmp     x4, #MAKO_NODE_MODE_SEQUENCER
    b.hi    .Lcni_invalid_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* n */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* io */
    mov     x22, x3                         /* init_l1 */
    mov     x23, x4                         /* mode */
    mov     x24, x5                         /* genesis_ns */
    /* Populate header fields and zero counters / signer. */
    stp     x20, x21, [x19, #CNODE_CFG]
    stp     x23, x23, [x19, #CNODE_MODE]    /* mode, admin_en = mode */
    mov     x6, #1
    stp     x6, xzr, [x19, #CNODE_NEXT_PAYLOAD_ID]
    stp     xzr, xzr, [x19, #CNODE_DERIVED_COUNT]
    stp     xzr, xzr, [x19, #CNODE_P2P_REJECTED]
    stp     xzr, xzr, [x19, #CNODE_HAS_L1_FIN]
    stp     xzr, xzr, [x19, #CNODE_SIGNER_ADDR]
    stp     xzr, xzr, [x19, #(CNODE_SIGNER_ADDR + 16)]
    /* Seed head_l1 and fin_l1 from init_l1. */
    add     x0, x19, #CNODE_HEAD_L1
    mov     x1, x22
    bl      SYM(mako_binfo_copy80)
    add     x0, x19, #CNODE_FIN_L1
    mov     x1, x22
    bl      SYM(mako_binfo_copy80)
    /* Init EngineDriver and seed safe_anchor / fin_anchor from genesis unsafe_head. */
    add     x0, x19, #CNODE_ENG
    mov     x1, x20
    bl      SYM(mako_engine_init)
    add     x0, x19, #CNODE_SAFE_ANCHOR
    add     x1, x19, #CNODE_ENG
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x19, #CNODE_FIN_ANCHOR
    add     x1, x19, #CNODE_ENG
    bl      SYM(mako_l2binfo_copy128)
    /* Init 200 ms Sequencer (stopped in validator mode, idle in sequencer mode). */
    add     x0, x19, #CNODE_SEQ
    mov     x1, x22
    mov     x2, x24
    bl      SYM(mako_seq_init)
    cbnz    x23, .Lcni_sub
    add     x0, x19, #CNODE_SEQ
    bl      SYM(mako_seq_stop)
.Lcni_sub:
    add     x0, x19, #CNODE_PEERS
    bl      SYM(mako_peer_table_init)
    add     x0, x19, #CNODE_SEEN
    bl      SYM(mako_p2p_seen_init)
    mov     x4, #CNODE_SAFEDB
    add     x0, x19, x4
    bl      SYM(mako_safedb_init)
    mov     x4, #CNODE_BQ
    add     x0, x19, x4
    bl      SYM(mako_bq_init)
    mov     x4, #CNODE_BQ
    add     x0, x19, x4
    mov     x1, x22
    bl      SYM(mako_bq_reset)
    mov     x4, #CNODE_PIPE
    add     x0, x19, x4
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_pipe_init)
    mov     x0, x19
    bl      SYM(mako_cnode_wire_rpc_ctx)
    mov     x0, #MAKO_OK
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lcni_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cnode_init

/* i64 mako_cnode_on_l1_head(ConsensusNode *n, const BlockInfo *next_l1) -> 0 | 1 | -1.
 * Advances L1 head into DerivePipeline, BatchQueue, and Sequencer.
 * On L1 reorg (parent mismatch), flags eng->need_reset = 1 and returns MAKO_ERR_INVALID. */
FN_BEGIN mako_cnode_on_l1_head
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* n */
    mov     x20, x1                         /* next_l1 */
    add     x0, x19, #CNODE_HEAD_L1
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    mov     x4, #CNODE_PIPE
    add     x0, x19, x4
    mov     x1, x20
    bl      SYM(mako_pipe_advance_l1)
    tbnz    x0, #63, .Lcnlh_reorg
    mov     x21, x0                         /* 0 or 1 (Holocene reset signal) */
    mov     x4, #CNODE_BQ
    add     x0, x19, x4
    mov     x1, x20
    bl      SYM(mako_bq_l1_append)
    cbz     x21, .Lcnlh_seq
    mov     x4, #CNODE_BQ
    add     x5, x19, x4
    mov     x6, #1
    str     x6, [x5, #BQ_HOLOCENE_STRICT]
.Lcnlh_seq:
    ldr     x22, [x19, #CNODE_MODE]
    cbz     x22, .Lcnlh_ok
    add     x0, x19, #CNODE_SEQ
    mov     x1, x20
    bl      SYM(mako_seq_set_next_l1)
.Lcnlh_ok:
    mov     x0, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lcnlh_reorg:
    mov     x3, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    add     x4, x3, #(CNODE_ENG + ENG_PAYLOAD_ID)
    mov     x5, #MAKO_ENG_RESETTING
    mov     x6, #1
    str     x5, [x4, #8]                    /* eng.phase = RESETTING */
    str     x6, [x4, #24]                   /* eng.need_reset = 1 */
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cnode_on_l1_head

/* i64 mako_cnode_on_l1_finalized(ConsensusNode *n, const BlockInfo *fin_l1) -> 0 or -1.
 * Monotonically advances L1 finality (rejecting regressions) and updates EngineDriver. */
FN_BEGIN mako_cnode_on_l1_finalized
    ldr     x2, [x0, #CNODE_HAS_L1_FIN]
    ldr     x3, [x0, #(CNODE_FIN_L1 + BINFO_NUMBER)]
    ldr     x4, [x1, #BINFO_NUMBER]
    cbz     x2, .Lcnlf_apply
    cmp     x4, x3
    b.lo    .Lcnlf_inv_fast
.Lcnlf_apply:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* n */
    mov     x20, x4                         /* new_num */
    add     x0, x19, #CNODE_FIN_L1
    bl      SYM(mako_binfo_copy80)
    mov     x3, x19
    mov     x4, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    mov     x5, #1
    str     x5, [x3, #CNODE_HAS_L1_FIN]
    add     x6, x3, #(CNODE_ENG + ENG_PAYLOAD_ID)
    str     x4, [x6, #40]                   /* ENG_L1_FINALIZED_NUM = 512 + 40 = 552 */
    mov     x0, #MAKO_OK
    ret
.Lcnlf_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cnode_on_l1_finalized

/* i64 mako_cnode_promote_finalized(ConsensusNode *n, const L2BlockInfo *new_fin) -> 0 or -1.
 * Promotes L2 finalized head iff L1 finality is active and new_fin.l1_num <= l1_finalized_num. */
FN_BEGIN mako_cnode_promote_finalized
    ldr     x2, [x0, #CNODE_HAS_L1_FIN]
    cbz     x2, .Lcnpf_inv_fast
    add     x3, x0, #(CNODE_ENG + ENG_PAYLOAD_ID)
    ldr     x4, [x3, #40]                   /* eng.l1_finalized_num */
    ldr     x5, [x1, #L2BINFO_L1_NUMBER]
    cmp     x5, x4
    b.hi    .Lcnpf_inv_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* n */
    mov     x20, x1                         /* new_fin */
    add     x0, x19, #CNODE_ENG
    bl      SYM(mako_engine_promote_finalized)
    tbnz    x0, #63, .Lcnpf_ret
    add     x0, x19, #CNODE_FIN_ANCHOR
    mov     x1, x20
    bl      SYM(mako_l2binfo_copy128)
    mov     x0, #MAKO_OK
.Lcnpf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lcnpf_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cnode_promote_finalized

/* i64 mako_cnode_reset(ConsensusNode *n, const BlockInfo *l1_anchor,
 *                      const L2BlockInfo *safe_anchor, const L2BlockInfo *fin_anchor) -> 0|-1.
 * Atomic fail-closed L1 reorg reset across EngineDriver, DerivePipeline, BatchQueue, Sequencer. */
FN_BEGIN mako_cnode_reset
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* n */
    mov     x20, x1                         /* l1_anchor */
    mov     x21, x2                         /* safe_anchor */
    mov     x22, x3                         /* fin_anchor */
    /* Validate and reset EngineDriver FIRST (fail-closed if fin reverts or fin > safe). */
    add     x0, x19, #CNODE_ENG
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_engine_reorg_reset)
    tbnz    x0, #63, .Lcnr_ret
    /* Reset DerivePipeline and BatchQueue to l1_anchor. */
    mov     x4, #CNODE_PIPE
    add     x0, x19, x4
    mov     x1, x20
    bl      SYM(mako_pipe_reset)
    mov     x4, #CNODE_BQ
    add     x0, x19, x4
    mov     x1, x20
    bl      SYM(mako_bq_reset)
    /* Reset Sequencer L1 origin and abort any in-flight build back to IDLE. */
    add     x0, x19, #CNODE_SEQ
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    /* Update node anchors (head_l1, safe_anchor, fin_anchor). */
    add     x0, x19, #CNODE_HEAD_L1
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    add     x0, x19, #CNODE_SAFE_ANCHOR
    mov     x1, x21
    bl      SYM(mako_l2binfo_copy128)
    add     x0, x19, #CNODE_FIN_ANCHOR
    mov     x1, x22
    bl      SYM(mako_l2binfo_copy128)
    mov     x3, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    /* Finalize sequencer flags & increment reset counter outside stack frame. */
    add     x4, x3, #CNODE_SEQ
    str     xzr, [x4, #SEQ_HAS_NEXT_L1]
    ldr     x5, [x4, #SEQ_STATE]
    cmp     x5, #MAKO_SEQ_BUILDING
    b.ne    .Lcnr_cnt
    mov     x6, #MAKO_SEQ_IDLE
    stp     x6, xzr, [x4, #SEQ_STATE]
.Lcnr_cnt:
    ldr     x7, [x3, #CNODE_RESETS]
    add     x7, x7, #1
    str     x7, [x3, #CNODE_RESETS]
    mov     x0, #MAKO_OK
    ret
.Lcnr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cnode_reset

/* i64 mako_cnode_p2p_verify_frame(const ConsensusNode *n, const u8 *comp, u64 comp_len,
 *                                 u8 *decomp, u64 decomp_cap, u64 blk_ts) -> 0 or < 0.
 * Validates timestamp window via IoVtable clock, Snappy frame, envelope, and secp256k1 sig. */
FN_BEGIN mako_cnode_p2p_verify_frame
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* local P2pEnvelopeView (24B) at [sp, #64..88] */
    mov     x19, x0                         /* n */
    mov     x20, x1                         /* comp */
    mov     x21, x2                         /* comp_len */
    mov     x22, x3                         /* decomp */
    mov     x23, x4                         /* decomp_cap */
    mov     x24, x5                         /* blk_ts */
    ldr     x0, [x19, #CNODE_IO]
    bl      SYM(mako_slot_now_ns)
    bl      SYM(mako_time_ns_to_ms)
    bl      SYM(mako_cnode_ms_to_sec)
    mov     x1, x0                          /* now_sec */
    mov     x0, x24                         /* blk_ts */
    bl      SYM(mako_p2p_check_block_time)
    tbnz    x0, #63, .Lcnpv_ret
    mov     x0, x22                         /* decomp */
    mov     x1, x23                         /* decomp_cap */
    mov     x2, x20                         /* comp */
    mov     x3, x21                         /* comp_len */
    bl      SYM(mako_snappy_decode_raw)
    tbnz    x0, #63, .Lcnpv_ret
    mov     x2, x0                          /* dlen */
    add     x0, sp, #64                     /* &env */
    mov     x1, x22                         /* decomp */
    bl      SYM(mako_p2p_envelope_split)
    tbnz    x0, #63, .Lcnpv_ret
    ldr     x5, [x19, #CNODE_CFG]
    ldr     x1, [x5, #RCFG_L2_CHAIN_ID]
    ldp     x0, x2, [sp, #64]               /* sig_ptr, payload_ptr */
    ldr     x3, [sp, #80]                   /* payload_len */
    add     x4, x19, #CNODE_SIGNER_ADDR
    bl      SYM(mako_p2p_verify_envelope)
.Lcnpv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_cnode_p2p_verify_frame

/* i64 mako_cnode_on_p2p_block(ConsensusNode *n, const u8 peer_id[16], const u8 *comp,
 *                             u64 comp_len, u8 *decomp, u64 decomp_cap,
 *                             const L2BlockInfo *blk) -> MAKO_OK or < 0.
 * Full P2P unsafe block ingestion: peer graylist check, clock/Snappy/secp256k1 verify,
 * SeenCache anti-replay & max-5-per-height guard, EngineDriver unsafe promotion, peer scoring. */
FN_BEGIN mako_cnode_on_p2p_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* n */
    mov     x20, x2                         /* comp */
    mov     x21, x3                         /* comp_len */
    mov     x22, x4                         /* decomp */
    mov     x23, x5                         /* decomp_cap */
    mov     x24, x6                         /* blk */
    /* Upsert peer and reject graylisted peers before touching decompression/crypto. */
    add     x0, x19, #CNODE_PEERS
    bl      SYM(mako_peer_table_upsert)
    tbnz    x0, #63, .Lcnpb_ret
    mov     x25, x0                         /* slot */
    add     x0, x19, #CNODE_PEERS
    mov     x1, x25
    bl      SYM(mako_peer_is_allowed)
    cbz     x0, .Lcnpb_gray
    /* Verify clock window, Snappy frame, and secp256k1 low-S signature. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    ldr     x5, [x24, #L2BINFO_TIMESTAMP]
    bl      SYM(mako_cnode_p2p_verify_frame)
    tbnz    x0, #63, .Lcnpb_penalize
    /* Check SeenCache: duplicate (-1) is ignored without penalty; >5/height (-14) penalized. */
    add     x0, x19, #CNODE_SEEN
    ldr     x1, [x24, #L2BINFO_NUMBER]
    mov     x2, x24                         /* L2BINFO_HASH == 0 */
    bl      SYM(mako_p2p_seen_check_and_insert)
    cmn     x0, #1                          /* MAKO_ERR_INVALID == -1 -> duplicate ignore */
    b.eq    .Lcnpb_ret
    tbnz    x0, #63, .Lcnpb_penalize
    /* Promote unsafe head in EngineDriver. */
    add     x0, x19, #CNODE_ENG
    mov     x1, x24
    bl      SYM(mako_engine_promote_unsafe)
    tbnz    x0, #63, .Lcnpb_penalize
    /* Valid block accepted: reward peer (+1000) and increment p2p_accepted. */
    add     x0, x19, #CNODE_PEERS
    mov     x1, x25
    mov     x2, #MAKO_P2P_SCORE_VALID
    bl      SYM(mako_peer_apply_score)
    ldr     x4, [x19, #CNODE_P2P_ACCEPTED]
    add     x4, x4, #1
    str     x4, [x19, #CNODE_P2P_ACCEPTED]
    mov     x0, #MAKO_OK
    b       .Lcnpb_ret
.Lcnpb_gray:
    ldr     x4, [x19, #CNODE_P2P_REJECTED]
    add     x4, x4, #1
    str     x4, [x19, #CNODE_P2P_REJECTED]
    mov     x0, #MAKO_ERR_INVALID
    b       .Lcnpb_ret
.Lcnpb_penalize:
    mov     x26, x0                         /* preserve error code */
    add     x0, x19, #CNODE_PEERS
    mov     x1, x25
    mov     x2, #MAKO_P2P_SCORE_INVALID
    bl      SYM(mako_peer_apply_score)
    ldr     x4, [x19, #CNODE_P2P_REJECTED]
    add     x4, x4, #1
    str     x4, [x19, #CNODE_P2P_REJECTED]
    mov     x0, x26
.Lcnpb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_cnode_on_p2p_block

/* u64 mako_cnode_ingest_da_frames(ConsensusNode *n, const u8 *v0_data, u64 v0_len) -> count. */
FN_BEGIN mako_cnode_ingest_da_frames
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x4, #CNODE_PIPE
    add     x0, x0, x4
    bl      SYM(mako_pipe_ingest_frame_data)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_cnode_ingest_da_frames

/* i64 mako_cnode_derive_next_batch(ConsensusNode *n, u8 *comp, u64 comp_cap,
 *                                  u8 *rlp, u64 rlp_cap, SingleBatchView *out) -> 0 or < 0.
 * Pulls next valid batch from DerivePipeline, assembling/decompressing next channel on EOF. */
FN_BEGIN mako_cnode_derive_next_batch
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* n */
    mov     x20, x1                         /* comp */
    mov     x21, x2                         /* comp_cap */
    mov     x22, x3                         /* rlp */
    mov     x23, x4                         /* rlp_cap */
    mov     x24, x5                         /* out */
    mov     x4, #CNODE_PIPE
    add     x0, x19, x4
    mov     x1, x24
    add     x2, x19, #(CNODE_ENG + ENG_SAFE_HEAD)
    bl      SYM(mako_pipe_next_valid_batch)
    tbz     x0, #63, .Lcndb_ret
    /* Current channel cursor empty: pull next ready channel from ChannelBank and retry. */
    mov     x5, #CNODE_PIPE
    add     x0, x19, x5
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_pipe_pull_channel)
    tbnz    x0, #63, .Lcndb_ret
    mov     x4, #CNODE_PIPE
    add     x0, x19, x4
    mov     x1, x24
    add     x2, x19, #(CNODE_ENG + ENG_SAFE_HEAD)
    bl      SYM(mako_pipe_next_valid_batch)
.Lcndb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cnode_derive_next_batch

/* i64 mako_cnode_commit_safe_block(ConsensusNode *n, const L2BlockInfo *new_safe) -> 0 or < 0.
 * Promotes safe head in EngineDriver, updates safe_anchor, records L1->L2 mapping in SafeDb. */
FN_BEGIN mako_cnode_commit_safe_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* local safe_epoch[40] at [sp, #32..72] */
    mov     x19, x0                         /* n */
    mov     x20, x1                         /* new_safe */
    add     x0, x19, #CNODE_ENG
    bl      SYM(mako_engine_promote_safe)
    tbnz    x0, #63, .Lcncs_ret
    add     x0, x19, #CNODE_SAFE_ANCHOR
    mov     x1, x20
    bl      SYM(mako_l2binfo_copy128)
    /* Build safe_epoch = (new_safe.hash[32], new_safe.number) on stack; L1 epoch is inline. */
    ldp     x2, x3, [x20, #L2BINFO_HASH]
    ldp     x4, x5, [x20, #(L2BINFO_HASH + 16)]
    ldr     x6, [x20, #L2BINFO_NUMBER]
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]
    str     x6, [sp, #64]
    mov     x7, #CNODE_SAFEDB
    add     x0, x19, x7
    add     x1, x20, #L2BINFO_L1_HASH       /* contiguous Epoch (32B hash + 8B number) */
    add     x2, sp, #32
    bl      SYM(mako_safedb_record)
    ldr     x4, [x19, #CNODE_DERIVED_COUNT]
    add     x4, x4, #1
    str     x4, [x19, #CNODE_DERIVED_COUNT]
    mov     x0, #MAKO_OK
.Lcncs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_cnode_commit_safe_block

/* u64 mako_cnode_step_sequencer(ConsensusNode *n) -> action bitmask (0, BUILD=2, or SEAL=4).
 * Drives the 200 ms slot / 150 ms seal state machine in sequencer mode; non-zero payload_id. */
FN_BEGIN mako_cnode_step_sequencer
    ldr     x1, [x0, #CNODE_MODE]
    cmp     x1, #MAKO_NODE_MODE_SEQUENCER
    b.ne    .Lcnss_none_fast
    add     x2, x0, #CNODE_SEQ
    ldr     x3, [x2, #SEQ_STATE]
    cmp     x3, #MAKO_SEQ_IDLE
    b.eq    .Lcnss_build
    cmp     x3, #MAKO_SEQ_BUILDING
    b.eq    .Lcnss_seal
    mov     x0, #MAKO_CNODE_ACT_NONE
    ret
.Lcnss_seal:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x1, [x0, #CNODE_IO]
    mov     x0, x2                          /* seq */
    bl      SYM(mako_seq_should_seal)
    mov     x1, #MAKO_CNODE_ACT_SEQ_SEAL
    cmp     x0, #0
    csel    x0, x1, xzr, ne
    ldp     x29, x30, [sp], #16
    ret
.Lcnss_build:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* n */
    ldr     x20, [x19, #CNODE_NEXT_PAYLOAD_ID]
    mov     x4, #1
    cmp     x20, #0
    csel    x20, x4, x20, eq                /* guarantee payload_id != 0 */
    mov     x0, x2                          /* seq */
    add     x1, x19, #CNODE_ENG
    ldr     x2, [x19, #CNODE_IO]
    ldr     x3, [x19, #CNODE_CFG]
    mov     x4, x20
    bl      SYM(mako_seq_tick_build)
    tbnz    x0, #63, .Lcnss_build_none
    add     x5, x20, #1
    mov     x6, #1
    cmp     x5, #0
    csel    x5, x6, x5, eq                  /* skip 0 on u64 wrap */
    mov     x3, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x5, [x3, #CNODE_NEXT_PAYLOAD_ID]
    mov     x0, #MAKO_CNODE_ACT_SEQ_BUILD
    ret
.Lcnss_build_none:
    mov     x0, #MAKO_CNODE_ACT_NONE
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lcnss_none_fast:
    mov     x0, #MAKO_CNODE_ACT_NONE
    ret
FN_END mako_cnode_step_sequencer

/* i64 mako_cnode_seal_sequencer(ConsensusNode *n, const L2BlockInfo *sealed_blk) -> 0 or < 0. */
FN_BEGIN mako_cnode_seal_sequencer
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1                          /* sealed_blk */
    add     x1, x0, #CNODE_ENG
    add     x0, x0, #CNODE_SEQ
    bl      SYM(mako_seq_seal_and_handover)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_cnode_seal_sequencer

/* u64 mako_cnode_step(ConsensusNode *n) -> action bitmask.
 * Unified deterministic single-tick CL node step over IoVtable (production & DST). */
FN_BEGIN mako_cnode_step
    ldr     x1, [x0, #CNODE_STEPS]
    add     x1, x1, #1
    str     x1, [x0, #CNODE_STEPS]
    add     x2, x0, #(CNODE_ENG + ENG_PAYLOAD_ID)
    ldr     x3, [x2, #24]                   /* eng.need_reset */
    cbnz    x3, .Lcns_reset_fast
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_cnode_step_sequencer)
    ldp     x29, x30, [sp], #16
    ret
.Lcns_reset_fast:
    mov     x0, #MAKO_CNODE_ACT_RESET
    ret
FN_END mako_cnode_step

/* i64 mako_cnode_handle_rpc(ConsensusNode *n, const u8 *req_buf, u64 req_len,
 *                           u8 *resp_buf, u64 resp_cap, u8 *scratch, u64 scratch_cap)
 *   -> response bytes written (>= 0) or < 0. */
FN_BEGIN mako_cnode_handle_rpc
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x7, [x0, #CNODE_ADMIN_EN]
    add     x0, x0, #CNODE_RPC_CTX
    str     x7, [x0, #OPRPC_CTX_ADMIN_EN]
    bl      SYM(mako_oprpc_handle_request)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_cnode_handle_rpc
