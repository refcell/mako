/* ConsensusNodeConfig CLI flag parser & validator, local/remote BlockSigner (secp256k1 &
 * opsigner_signBlockPayload HTTP JSON-RPC), and FollowNode dual-EL sync controller + ProofGate
 * in pure AArch64 assembly. Zero .rodata (literals live in cli_follow_strings.S).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/http/http_defs.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../consensus.inc"

.text

/* ==========================================================================================
 * Part 1: ConsensusNodeConfig CLI Flag Parser & Cross-Flag Conflict Validator (MakoConsCfg)
 * ========================================================================================== */

/* i64 mako_ccfg_default(MakoConsCfg *cfg) -> MAKO_OK.
 * Zero-initializes MakoConsCfg (320B) and populates canonical Base L2 node defaults. */
FN_BEGIN mako_ccfg_default
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x1, #CNCFG_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x1, #8453                   /* Base Mainnet default chain ID */
    str     x1, [x19, #CNCFG_CHAIN_ID]
    mov     x1, #(MAKO_CNCFG_F_L1_TRUST_RPC | MAKO_CNCFG_F_L2_TRUST_RPC)
    str     x1, [x19, #CNCFG_FLAGS]
    movz    x1, #60000                  /* l1_rpc_timeout_ms = 60_000 */
    str     x1, [x19, #CNCFG_L1_RPC_TIMEOUT_MS]
    movz    x1, #30000                  /* l2_engine_timeout_ms = 30_000 */
    str     x1, [x19, #CNCFG_L2_ENGINE_TIMEOUT_MS]
    movz    x1, #9545                   /* rpc_port = 9545 */
    mov     x2, #60                     /* rpc_timeout_s = 60 */
    stp     x1, x2, [x19, #CNCFG_RPC_PORT]
    mov     x1, #1024                   /* rpc_max_conc = 1024 */
    movz    x2, #9222                   /* p2p_tcp_port = 9222 */
    stp     x1, x2, [x19, #CNCFG_RPC_MAX_CONC]
    movz    x1, #9223                   /* p2p_udp_port = 9223 */
    mov     x2, #30                     /* p2p_peers_hi = 30 */
    stp     x1, x2, [x19, #CNCFG_P2P_UDP_PORT]
    mov     x1, #8                      /* p2p_mesh_d = 8 */
    mov     x2, #4                      /* seq_l1_confs = 4 */
    stp     x1, x2, [x19, #CNCFG_P2P_MESH_D]
    movz    x1, #2000                   /* seq_l1_timeout_ms = 2000 */
    str     x1, [x19, #CNCFG_SEQ_L1_TIMEOUT_MS]
    mov     x1, #1                      /* cond_timeout_s = 1 */
    str     x1, [x19, #CNCFG_COND_TIMEOUT_S]
    movz    x1, #9001                   /* metrics_port = 9001 */
    str     x1, [x19, #CNCFG_METRICS_PORT]
    mov     x0, #MAKO_OK
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ccfg_default

/* (u64 key_len, u64 val_off) mako_ccfg_split_kv(const u8 *arg, u64 len).
 * Finds first '=' in arg[0..len): returns (i, i+1) if found, else (len, len). */
FN_BEGIN mako_ccfg_split_kv
    mov     x2, #0
.Lskv_loop:
    cmp     x2, x1
    b.hs    .Lskv_none
    ldrb    w3, [x0, x2]
    cmp     w3, #'='
    b.eq    .Lskv_found
    add     x2, x2, #1
    b       .Lskv_loop
.Lskv_found:
    mov     x0, x2
    add     x1, x2, #1
    ret
.Lskv_none:
    mov     x0, x1
    ret
FN_END mako_ccfg_split_kv

/* i64 mako_ccfg_parse_bool(const u8 *val, u64 vlen) -> 0, 1, or MAKO_ERR_INVALID.
 * Accepts empty (bare --flag => 1), "1"/"true" => 1, "0"/"false" => 0. */
FN_BEGIN mako_ccfg_parse_bool
    cbz     x1, .Lcpb_true
    cmp     x1, #1
    b.ne    .Lcpb_word
    ldrb    w2, [x0]
    cmp     w2, #'1'
    b.eq    .Lcpb_true
    cmp     w2, #'0'
    b.eq    .Lcpb_false
    b       .Lcpb_inv
.Lcpb_word:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, SYM(mako_cfs_true))
    ADD_PAGEOFF(x2, SYM(mako_cfs_true))
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpb_wtrue
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_false))
    ADD_PAGEOFF(x2, SYM(mako_cfs_false))
    mov     x3, #5
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lcpb_wfalse
    mov     x0, #MAKO_ERR_INVALID
    b       .Lcpb_wret
.Lcpb_wtrue:
    mov     x0, #1
    b       .Lcpb_wret
.Lcpb_wfalse:
    mov     x0, #0
.Lcpb_wret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lcpb_true:
    mov     x0, #1
    ret
.Lcpb_false:
    mov     x0, #0
    ret
.Lcpb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ccfg_parse_bool

/* i64 mako_ccfg_apply_net_bool(MakoConsCfg *cfg, const u8 *k, u64 klen, const u8 *v, u64 vlen)
 *   -> 0 (handled), 1 (unknown), or MAKO_ERR_INVALID. Handles L1/L2/RPC/P2P boolean flags. */
FN_BEGIN mako_ccfg_apply_net_bool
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
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_l1_trust))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_l1_trust))
    mov     x3, #14
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_L1_TRUST_RPC
    cbnz    x0, .Lanb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_l2_trust))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_l2_trust))
    mov     x3, #14
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_L2_TRUST_RPC
    cbnz    x0, .Lanb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_rpc_dis))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_rpc_dis))
    mov     x3, #14
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_RPC_DISABLED
    cbnz    x0, .Lanb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_rpc_adm))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_rpc_adm))
    mov     x3, #18
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_RPC_ADMIN
    cbnz    x0, .Lanb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_rpc_ws))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_rpc_ws))
    mov     x3, #16
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_RPC_WS
    cbnz    x0, .Lanb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_rpc_dev))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_rpc_dev))
    mov     x3, #17
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_RPC_DEV
    cbnz    x0, .Lanb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_no_disc))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_no_disc))
    mov     x3, #18
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_P2P_NO_DISC
    cbnz    x0, .Lanb_apply
    mov     x0, #1
    b       .Lanb_ret
.Lanb_apply:
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_ccfg_parse_bool)
    tbnz    x0, #63, .Lanb_ret
    ldr     x1, [x19, #CNCFG_FLAGS]
    bic     x2, x1, x24
    orr     x3, x1, x24
    cmp     x0, #0
    csel    x1, x3, x2, ne
    str     x1, [x19, #CNCFG_FLAGS]
    mov     x0, #MAKO_OK
.Lanb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ccfg_apply_net_bool

/* i64 mako_ccfg_apply_seq_bool(MakoConsCfg *cfg, const u8 *k, u64 klen, const u8 *v, u64 vlen)
 *   -> 0 (handled), 1 (unknown), or MAKO_ERR_INVALID. Handles mode & sequencer/conductor bools. */
FN_BEGIN mako_ccfg_apply_seq_bool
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
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_seq))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_seq))
    mov     x3, #11
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_NODE_MODE_SEQUENCER
    cbnz    x0, .Lasb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_follow))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_follow))
    mov     x3, #8
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_NODE_MODE_FOLLOW
    cbnz    x0, .Lasb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_seq_stop))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_seq_stop))
    mov     x3, #19
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_SEQ_STOPPED
    cbnz    x0, .Lasb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_seq_rec))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_seq_rec))
    mov     x3, #19
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_SEQ_RECOVER
    cbnz    x0, .Lasb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_seq_iso))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_seq_iso))
    mov     x3, #20
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_SEQ_ISOLATED
    cbnz    x0, .Lasb_apply
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_cond_bin))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_cond_bin))
    mov     x3, #25
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_COND_BINARY
    cbnz    x0, .Lasb_apply
    mov     x0, #1
    b       .Lasb_ret
.Lasb_apply:
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_ccfg_parse_bool)
    tbnz    x0, #63, .Lasb_ret
    cmp     x24, #4
    b.hs    .Lasb_bit
    ldr     x1, [x19, #CNCFG_MODE]
    cmp     x1, x24
    csel    x2, xzr, x1, eq
    cmp     x0, #0
    csel    x1, x24, x2, ne
    str     x1, [x19, #CNCFG_MODE]
    b       .Lasb_ok
.Lasb_bit:
    ldr     x1, [x19, #CNCFG_FLAGS]
    bic     x2, x1, x24
    orr     x3, x1, x24
    cmp     x0, #0
    csel    x1, x3, x2, ne
    str     x1, [x19, #CNCFG_FLAGS]
.Lasb_ok:
    mov     x0, #MAKO_OK
.Lasb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ccfg_apply_seq_bool

/* i64 mako_ccfg_match_num_off_a(const u8 *k, u64 klen) -> field byte offset or MAKO_ERR_NOT_FOUND.
 * Matches L1, L2, RPC, and metrics numeric flags. */
FN_BEGIN mako_ccfg_match_num_off_a
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, SYM(mako_cfs_f_l1_to))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_l1_to))
    mov     x3, #19
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lmna_l1to
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_l1_vc))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_l1_vc))
    mov     x3, #19
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lmna_l1vc
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_l1_slot))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_l1_slot))
    mov     x3, #27
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lmna_l1sl
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_l2_to))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_l2_to))
    mov     x3, #12
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lmna_l2to
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_rpc_port))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_rpc_port))
    mov     x3, #10
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lmna_rpcp
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_rpc_to))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_rpc_to))
    mov     x3, #13
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lmna_rpct
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_rpc_conc))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_rpc_conc))
    mov     x3, #20
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lmna_rpcc
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_met_port))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_met_port))
    mov     x3, #14
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lmna_met
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_p2p_tcp))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_p2p_tcp))
    mov     x3, #16
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lmna_tcp
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lmna_ret
.Lmna_l1to: mov x0, #CNCFG_L1_RPC_TIMEOUT_MS
    b       .Lmna_ret
.Lmna_l1vc: mov x0, #CNCFG_L1_VERIFIER_CONFS
    b       .Lmna_ret
.Lmna_l1sl: mov x0, #CNCFG_L1_SLOT_OVERRIDE
    b       .Lmna_ret
.Lmna_l2to: mov x0, #CNCFG_L2_ENGINE_TIMEOUT_MS
    b       .Lmna_ret
.Lmna_rpcp: mov x0, #CNCFG_RPC_PORT
    b       .Lmna_ret
.Lmna_rpct: mov x0, #CNCFG_RPC_TIMEOUT_S
    b       .Lmna_ret
.Lmna_rpcc: mov x0, #CNCFG_RPC_MAX_CONC
    b       .Lmna_ret
.Lmna_met:  mov x0, #CNCFG_METRICS_PORT
    b       .Lmna_ret
.Lmna_tcp:  mov x0, #CNCFG_P2P_TCP_PORT
.Lmna_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ccfg_match_num_off_a

/* i64 mako_ccfg_match_num_off_b(const u8 *k, u64 klen) -> field byte offset or MAKO_ERR_NOT_FOUND.
 * Matches P2P, sequencer, conductor, and follow numeric flags. */
FN_BEGIN mako_ccfg_match_num_off_b
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, SYM(mako_cfs_f_p2p_udp))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_p2p_udp))
    mov     x3, #16
    bl      SYM(mako_cli_match_word)
    mov     x21, #CNCFG_P2P_UDP_PORT
    cbnz    x0, .Lmnb_hit
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_p2p_hi))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_p2p_hi))
    mov     x3, #14
    bl      SYM(mako_cli_match_word)
    mov     x21, #CNCFG_P2P_PEERS_HI
    cbnz    x0, .Lmnb_hit
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_p2p_md))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_p2p_md))
    mov     x3, #19
    bl      SYM(mako_cli_match_word)
    mov     x21, #CNCFG_P2P_MESH_D
    cbnz    x0, .Lmnb_hit
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_seq_confs))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_seq_confs))
    mov     x3, #20
    bl      SYM(mako_cli_match_word)
    mov     x21, #CNCFG_SEQ_L1_CONFS
    cbnz    x0, .Lmnb_hit
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_seq_to))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_seq_to))
    mov     x3, #29
    bl      SYM(mako_cli_match_word)
    mov     x21, #CNCFG_SEQ_L1_TIMEOUT_MS
    cbnz    x0, .Lmnb_hit
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_seq_shad))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_seq_shad))
    mov     x3, #35
    bl      SYM(mako_cli_match_word)
    mov     x21, #CNCFG_SEQ_SHADOW_BLOCKS
    cbnz    x0, .Lmnb_hit
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_cond_to))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_cond_to))
    mov     x3, #23
    bl      SYM(mako_cli_match_word)
    mov     x21, #CNCFG_COND_TIMEOUT_S
    cbnz    x0, .Lmnb_hit
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_flw_dly))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_flw_dly))
    mov     x3, #24
    bl      SYM(mako_cli_match_word)
    mov     x21, #CNCFG_FOLLOW_INSERT_DELAY_MS
    cbnz    x0, .Lmnb_hit
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_cfs_f_flw_pg))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_flw_pg))
    mov     x3, #23
    bl      SYM(mako_cli_match_word)
    mov     x21, #CNCFG_FOLLOW_PROOF_GATE_MAX
    cbnz    x0, .Lmnb_hit
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lmnb_ret
.Lmnb_hit:
    mov     x0, x21
.Lmnb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ccfg_match_num_off_b

/* i64 mako_ccfg_apply_num_flag(MakoConsCfg *cfg, const u8 *k, u64 klen, const u8 *v, u64 vlen)
 *   -> 0 (handled), 1 (unknown), or <0 (invalid number). */
FN_BEGIN mako_ccfg_apply_num_flag
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* parsed u64 scratch at [sp, #56] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_ccfg_match_num_off_a)
    tbz     x0, #63, .Lanf_have_off
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_ccfg_match_num_off_b)
    tbz     x0, #63, .Lanf_have_off
    mov     x0, #1
    b       .Lanf_ret
.Lanf_have_off:
    mov     x20, x0                     /* field offset */
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #56
    bl      SYM(mako_dec_to_u64)
    tbnz    x0, #63, .Lanf_inv
    ldr     x1, [sp, #56]
    str     x1, [x19, x20]
    mov     x0, #MAKO_OK
    b       .Lanf_ret
.Lanf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lanf_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ccfg_apply_num_flag

/* i64 mako_ccfg_apply_url_flag(MakoConsCfg *cfg, const u8 *k, u64 klen, const u8 *v, u64 vlen)
 *   -> 0 (handled), 1 (unknown), or MAKO_ERR_INVALID.
 * Handles --chain, --l1, --l2, --l1.beacon, and --follow.source. */
FN_BEGIN mako_ccfg_apply_url_flag
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_chain))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_chain))
    mov     x3, #7
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lauf_chain
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_l1))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_l1))
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    mov     x24, #CNCFG_L1_URL_PTR
    cbnz    x0, .Lauf_url
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_l2))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_l2))
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    mov     x24, #CNCFG_L2_URL_PTR
    cbnz    x0, .Lauf_url
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_beacon))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_beacon))
    mov     x3, #11
    bl      SYM(mako_cli_match_word)
    mov     x24, #CNCFG_BEACON_URL_PTR
    cbnz    x0, .Lauf_url
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_flw_src))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_flw_src))
    mov     x3, #15
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lauf_flw
    mov     x0, #1
    b       .Lauf_ret
.Lauf_chain:
    cbz     x23, .Lauf_inv
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_chain_id_from_name)
    tbz     x0, #63, .Lauf_chain_ok
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #64
    bl      SYM(mako_dec_to_u64)
    tbnz    x0, #63, .Lauf_inv
    ldr     x0, [sp, #64]
.Lauf_chain_ok:
    str     x0, [x19, #CNCFG_CHAIN_ID]
    b       .Lauf_ok
.Lauf_url:
    cbz     x23, .Lauf_inv
    add     x1, x19, x24
    stp     x22, x23, [x1]
    b       .Lauf_ok
.Lauf_flw:
    cbz     x23, .Lauf_inv
    stp     x22, x23, [x19, #CNCFG_FOLLOW_URL_PTR]
    ldr     x1, [x19, #CNCFG_FLAGS]
    orr     x1, x1, #MAKO_CNCFG_F_HAS_FOLLOW_SRC
    str     x1, [x19, #CNCFG_FLAGS]
.Lauf_ok:
    mov     x0, #MAKO_OK
    b       .Lauf_ret
.Lauf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lauf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ccfg_apply_url_flag

/* i64 mako_ccfg_apply_path_flag(MakoConsCfg *cfg, const u8 *k, u64 klen, const u8 *v, u64 vlen)
 *   -> 0 (handled), 1 (unknown), or MAKO_ERR_INVALID.
 * Handles --conductor.rpc, --safedb.path, --l2.jwt-secret-encoded, and --l2.jwt-secret. */
FN_BEGIN mako_ccfg_apply_path_flag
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
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_cond_rpc))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_cond_rpc))
    mov     x3, #15
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_COND_ENABLED
    cbnz    x0, .Lapf_bit
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_safedb))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_safedb))
    mov     x3, #13
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_HAS_SAFEDB
    cbnz    x0, .Lapf_bit
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_jwt_path))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_jwt_path))
    mov     x3, #15
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_HAS_JWT_PATH
    cbnz    x0, .Lapf_bit
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_jwt_hex))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_jwt_hex))
    mov     x3, #23
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lapf_jwth
    mov     x0, #1
    b       .Lapf_ret
.Lapf_jwth:
    mov     x0, x22
    mov     x1, x23
    add     x2, x19, #CNCFG_JWT_SECRET
    bl      SYM(mako_fmt_parse_b256_0x)
    tbnz    x0, #63, .Lapf_inv
    mov     x24, #MAKO_CNCFG_F_HAS_JWT_HEX
    b       .Lapf_set
.Lapf_bit:
    cbz     x23, .Lapf_inv
.Lapf_set:
    ldr     x1, [x19, #CNCFG_FLAGS]
    orr     x1, x1, x24
    str     x1, [x19, #CNCFG_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lapf_ret
.Lapf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lapf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ccfg_apply_path_flag

/* i64 mako_ccfg_apply_signer_flag(MakoConsCfg *cfg, const u8 *k, u64 klen, const u8 *v, u64 vlen)
 *   -> 0 (handled), 1 (unknown), or MAKO_ERR_INVALID.
 * Handles --p2p.sequencer.key[.path], --p2p.signer.{endpoint,address,tls.cert,tls.key}. */
FN_BEGIN mako_ccfg_apply_signer_flag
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
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_skey))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_skey))
    mov     x3, #19
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lasf_skey
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_saddr))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_saddr))
    mov     x3, #20
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lasf_saddr
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_skey_p))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_skey_p))
    mov     x3, #24
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_HAS_SEQ_KEY_PATH
    cbnz    x0, .Lasf_bit
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_sendp))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_sendp))
    mov     x3, #21
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_SIGNER_REMOTE
    cbnz    x0, .Lasf_bit
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_scert))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_scert))
    mov     x3, #21
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_SIGNER_TLS_CERT
    cbnz    x0, .Lasf_bit
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, SYM(mako_cfs_f_stkey))
    ADD_PAGEOFF(x2, SYM(mako_cfs_f_stkey))
    mov     x3, #20
    bl      SYM(mako_cli_match_word)
    mov     x24, #MAKO_CNCFG_F_SIGNER_TLS_KEY
    cbnz    x0, .Lasf_bit
    mov     x0, #1
    b       .Lasf_ret
.Lasf_skey:
    mov     x0, x22
    mov     x1, x23
    add     x2, x19, #CNCFG_SIGNER_KEY
    bl      SYM(mako_fmt_parse_b256_0x)
    tbnz    x0, #63, .Lasf_inv
    mov     x24, #MAKO_CNCFG_F_SIGNER_LOCAL
    b       .Lasf_set
.Lasf_saddr:
    mov     x0, x22
    mov     x1, x23
    add     x2, x19, #CNCFG_SIGNER_ADDR
    bl      SYM(mako_fmt_parse_addr_0x)
    tbnz    x0, #63, .Lasf_inv
    mov     x24, #MAKO_CNCFG_F_HAS_SIGNER_ADDR
    b       .Lasf_set
.Lasf_bit:
    cbz     x23, .Lasf_inv
.Lasf_set:
    ldr     x1, [x19, #CNCFG_FLAGS]
    orr     x1, x1, x24
    str     x1, [x19, #CNCFG_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lasf_ret
.Lasf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lasf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ccfg_apply_signer_flag

/* i64 mako_ccfg_parse_flag(MakoConsCfg *cfg, const u8 *arg, u64 len)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Splits "--key[=val]" and dispatches to flag groups. */
FN_BEGIN mako_ccfg_parse_flag
    cbz     x2, .Lcpf_inv_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* arg */
    mov     x21, x2                     /* len */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_ccfg_split_kv)
    mov     x22, x0                     /* klen */
    add     x23, x20, x1                /* vptr */
    sub     x24, x21, x1                /* vlen */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_ccfg_apply_net_bool)
    cmp     x0, #1
    b.ne    .Lcpf_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_ccfg_apply_seq_bool)
    cmp     x0, #1
    b.ne    .Lcpf_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_ccfg_apply_num_flag)
    cmp     x0, #1
    b.ne    .Lcpf_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_ccfg_apply_url_flag)
    cmp     x0, #1
    b.ne    .Lcpf_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_ccfg_apply_path_flag)
    cmp     x0, #1
    b.ne    .Lcpf_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_ccfg_apply_signer_flag)
    cmp     x0, #1
    b.ne    .Lcpf_ret
    mov     x0, #MAKO_ERR_INVALID
.Lcpf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lcpf_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ccfg_parse_flag

/* i64 mako_ccfg_validate(const MakoConsCfg *cfg) -> MAKO_OK or MAKO_ERR_INVALID.
 * Enforces base-ref ConsensusNodeConfig invariants: nonzero chain/timeouts/concurrency,
 * u16 ports, shadow-block cap, isolated-sequencer conflicts, signer mutual-exclusion & TLS
 * pairing, and follow-mode source requirements. */
FN_BEGIN mako_ccfg_validate
    ldp     x1, x2, [x0, #CNCFG_CHAIN_ID]    /* x1=chain_id, x2=mode */
    cbz     x1, .Lcv_inv
    cmp     x2, #MAKO_NODE_MODE_FOLLOW
    b.hi    .Lcv_inv
    ldr     x3, [x0, #CNCFG_FLAGS]           /* x3=flags */
    ldr     x4, [x0, #CNCFG_L1_RPC_TIMEOUT_MS]
    cbz     x4, .Lcv_inv
    ldr     x4, [x0, #CNCFG_L2_ENGINE_TIMEOUT_MS]
    cbz     x4, .Lcv_inv
    ldp     x4, x5, [x0, #CNCFG_RPC_PORT]    /* x4=rpc_port, x5=rpc_timeout_s */
    movz    x9, #65535
    cmp     x4, x9
    b.hi    .Lcv_inv
    cbz     x5, .Lcv_inv
    ldp     x4, x5, [x0, #CNCFG_RPC_MAX_CONC] /* x4=max_conc, x5=p2p_tcp */
    cbz     x4, .Lcv_inv
    cmp     x5, x9
    b.hi    .Lcv_inv
    ldr     x4, [x0, #CNCFG_P2P_UDP_PORT]
    cmp     x4, x9
    b.hi    .Lcv_inv
    ldr     x4, [x0, #CNCFG_METRICS_PORT]
    cmp     x4, x9
    b.hi    .Lcv_inv
    ldr     x4, [x0, #CNCFG_SEQ_SHADOW_BLOCKS]
    cmp     x4, #MAKO_CNCFG_MAX_SHADOW_BLOCKS
    b.hi    .Lcv_inv
    /* Sequencer isolated conflicts with shadow_blocks, conductor, recover */
    tst     x3, #MAKO_CNCFG_F_SEQ_ISOLATED
    b.eq    .Lcv_signer
    cbnz    x4, .Lcv_inv
    movz    x8, #(MAKO_CNCFG_F_COND_ENABLED | MAKO_CNCFG_F_SEQ_RECOVER)
    tst     x3, x8
    b.ne    .Lcv_inv
.Lcv_signer:
    /* Local key hex and local key path conflict; local conflicts with remote */
    tst     x3, #MAKO_CNCFG_F_SIGNER_LOCAL
    b.eq    .Lcv_sig_p
    movz    x8, #MAKO_CNCFG_F_SIGNER_REMOTE
    movk    x8, #(MAKO_CNCFG_F_HAS_SEQ_KEY_PATH >> 16), lsl #16
    tst     x3, x8
    b.ne    .Lcv_inv
.Lcv_sig_p:
    tst     x3, #MAKO_CNCFG_F_HAS_SEQ_KEY_PATH
    b.eq    .Lcv_sig_rem
    tst     x3, #MAKO_CNCFG_F_SIGNER_REMOTE
    b.ne    .Lcv_inv
.Lcv_sig_rem:
    /* Remote endpoint <-> signer address iff; TLS cert <-> key iff and require remote */
    ubfx    x5, x3, #13, #1                 /* remote */
    ubfx    x6, x3, #20, #1                 /* has_addr */
    cmp     x5, x6
    b.ne    .Lcv_inv
    ubfx    x7, x3, #14, #1                 /* tls_cert */
    ubfx    x8, x3, #15, #1                 /* tls_key */
    cmp     x7, x8
    b.ne    .Lcv_inv
    cbz     x7, .Lcv_follow
    cbz     x5, .Lcv_inv
.Lcv_follow:
    cmp     x2, #MAKO_NODE_MODE_FOLLOW
    b.ne    .Lcv_ok
    tst     x3, #MAKO_CNCFG_F_HAS_FOLLOW_SRC
    b.eq    .Lcv_inv
    tst     x3, #(MAKO_CNCFG_F_SEQ_ISOLATED | MAKO_CNCFG_F_COND_ENABLED)
    b.ne    .Lcv_inv
.Lcv_ok:
    mov     x0, #MAKO_OK
    ret
.Lcv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ccfg_validate

/* i64 mako_ccfg_parse_argv(MakoConsCfg *cfg, u64 argc, const u8 *const *argv, const u64 *lens)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS (argc > 64), or MAKO_ERR_INVALID. */
FN_BEGIN mako_ccfg_parse_argv
    cmp     x1, #MAKO_CNCFG_MAX_ARGC
    b.hi    .Lcpav_bnd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* argc */
    mov     x21, x2                     /* argv */
    mov     x22, x3                     /* lens */
    bl      SYM(mako_ccfg_default)
    mov     x23, #0                     /* i = 0 */
.Lcpav_loop:
    cmp     x23, x20
    b.hs    .Lcpav_val
    mov     x0, x19
    ldr     x1, [x21, x23, lsl #3]
    ldr     x2, [x22, x23, lsl #3]
    bl      SYM(mako_ccfg_parse_flag)
    tbnz    x0, #63, .Lcpav_ret
    add     x23, x23, #1
    b       .Lcpav_loop
.Lcpav_val:
    mov     x0, x19
    bl      SYM(mako_ccfg_validate)
.Lcpav_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lcpav_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ccfg_parse_argv

/* ==========================================================================================
 * Part 2: Local secp256k1 & Remote JSON-RPC BlockSigner (MakoBlockSigner)
 * ========================================================================================== */

/* u64 mako_bsig_addr_eq20(const u8 a[20], const u8 b[20]) -> 1 iff equal, else 0.
 * Constant-time 20-byte Ethereum address equality check. */
FN_BEGIN mako_bsig_addr_eq20
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    ldr     w6, [x0, #16]
    ldr     w7, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    eor     w6, w6, w7
    orr     x2, x2, x3
    orr     x2, x2, x6
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_bsig_addr_eq20

/* i64 mako_bsig_init_local(MakoBlockSigner *bs, u64 chain_id, const u8 priv32[32],
 *                          const u8 addr20[20]) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_bsig_init_local
    ldp     x4, x5, [x2, #0]
    ldp     x6, x7, [x2, #16]
    orr     x8, x4, x5
    orr     x9, x6, x7
    orr     x8, x8, x9
    cbz     x8, .Lbil_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x1, #BSIG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #MAKO_BSIG_LOCAL
    stp     x1, x20, [x19, #BSIG_KIND]
    ldp     x4, x5, [x22, #0]
    ldr     w6, [x22, #16]
    stp     x4, x5, [x19, #BSIG_ADDR]
    str     w6, [x19, #(BSIG_ADDR + 16)]
    ldp     x4, x5, [x21, #0]
    ldp     x6, x7, [x21, #16]
    stp     x4, x5, [x19, #BSIG_PRIV32]
    stp     x6, x7, [x19, #(BSIG_PRIV32 + 16)]
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lbil_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bsig_init_local

/* i64 mako_bsig_init_remote(MakoBlockSigner *bs, u64 chain_id, const u8 addr20[20],
 *                           IoVtable *io, u64 handle, const u8 *host, u64 host_len)
 *   -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_bsig_init_remote
    cbz     x3, .Lbir_inv
    cbz     x6, .Lbir_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x1, #BSIG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #MAKO_BSIG_REMOTE
    stp     x1, x20, [x19, #BSIG_KIND]
    ldp     x4, x5, [x21, #0]
    ldr     w6, [x21, #16]
    stp     x4, x5, [x19, #BSIG_ADDR]
    str     w6, [x19, #(BSIG_ADDR + 16)]
    stp     x22, x23, [x19, #BSIG_IO]
    stp     x24, x25, [x19, #BSIG_HOST_PTR]
    mov     x1, #1
    str     x1, [x19, #BSIG_NEXT_ID]
    mov     x0, #MAKO_OK
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbir_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bsig_init_remote

/* i64 mako_bsig_bind_bufs(MakoBlockSigner *bs, u8 *tx, u64 tx_cap, u8 *rx, u64 rx_cap)
 *   -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_bsig_bind_bufs
    cmp     x2, #512
    b.lo    .Lbbb_inv
    cmp     x4, #256
    b.lo    .Lbbb_inv
    stp     x1, x2, [x0, #BSIG_TX_BUF]
    stp     x3, x4, [x0, #BSIG_RX_BUF]
    mov     x0, #MAKO_OK
    ret
.Lbbb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bsig_bind_bufs

/* i64 mako_bsig_build_remote_req(u8 *out, u64 cap, u64 req_id, u64 chain_id,
 *                                const u8 payload_hash32[32], const u8 sender20[20])
 *   -> bytes written or MAKO_ERR_BOUNDS.
 * Formats opsigner_signBlockPayload JSON-RPC 2.0 request matching base-ref RemoteSigner. */
FN_BEGIN mako_bsig_build_remote_req
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..71]: MakoJsonWriter (24B); [sp+80..145]: hash_hex (66B); [sp+146..187]: addr (42B) */
    mov     x19, x2                     /* req_id */
    mov     x20, x3                     /* chain_id */
    mov     x21, x4                     /* payload_hash32 */
    mov     x22, x5                     /* sender20 */
    str     x0, [sp, #48]
    str     x1, [sp, #56]
    str     xzr, [sp, #64]
    mov     x0, x21
    add     x1, sp, #80
    mov     x2, #66
    bl      SYM(mako_fmt_b256_0x)
    mov     x0, x22
    add     x1, sp, #146
    mov     x2, #42
    bl      SYM(mako_fmt_addr_0x)
    add     x0, sp, #48
    ADR_PAGE(x1, SYM(mako_cfs_bsig_p1))
    ADD_PAGEOFF(x1, SYM(mako_cfs_bsig_p1))
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbbr_err
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lbbr_err
    add     x0, sp, #48
    ADR_PAGE(x1, SYM(mako_cfs_bsig_p2))
    ADD_PAGEOFF(x1, SYM(mako_cfs_bsig_p2))
    mov     x2, #137
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbbr_err
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lbbr_err
    add     x0, sp, #48
    ADR_PAGE(x1, SYM(mako_cfs_bsig_p3))
    ADD_PAGEOFF(x1, SYM(mako_cfs_bsig_p3))
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbbr_err
    add     x0, sp, #48
    add     x1, sp, #80
    mov     x2, #66
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbbr_err
    add     x0, sp, #48
    ADR_PAGE(x1, SYM(mako_cfs_bsig_p4))
    ADD_PAGEOFF(x1, SYM(mako_cfs_bsig_p4))
    mov     x2, #19
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbbr_err
    add     x0, sp, #48
    add     x1, sp, #146
    mov     x2, #42
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbbr_err
    add     x0, sp, #48
    ADR_PAGE(x1, SYM(mako_cfs_bsig_p5))
    ADD_PAGEOFF(x1, SYM(mako_cfs_bsig_p5))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbbr_err
    ldr     x0, [sp, #64]
    b       .Lbbr_ret
.Lbbr_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbbr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bsig_build_remote_req

/* i64 mako_bsig_parse_remote_resp(const u8 *body, u64 blen, u8 sig65_out[65])
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_CRYPTO.
 * Parses JSON-RPC 2.0 response result ({"signature":"0x<130hex>"} or "0x<130hex>"),
 * decodes 65B signature, normalizes v in {27,28}->{0,1}, and enforces EIP-2 low-S. */
FN_BEGIN mako_bsig_parse_remote_resp
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..111]: MakoRpcResp (64B); [sp+112]: val_off; [sp+120]: val_len */
    mov     x19, x0                     /* body */
    mov     x20, x1                     /* blen */
    mov     x21, x2                     /* sig65_out */
    mov     x1, #0
    mov     x2, x20
    add     x3, sp, #48
    bl      SYM(mako_rpc_parse_resp)
    tbnz    x0, #63, .Lbpr_inv
    ldr     x1, [sp, #(48 + RPC_RESP_FLAGS)]
    cmp     x1, #RPC_RESP_FLAG_OK
    b.ne    .Lbpr_inv
    ldr     x2, [sp, #(48 + RPC_RESP_RESULT_OFF)]
    ldr     x3, [sp, #(48 + RPC_RESP_RESULT_LEN)]
    cbz     x3, .Lbpr_inv
    add     x4, x19, x2
    ldrb    w5, [x4]
    cmp     w5, #'{'
    b.ne    .Lbpr_str
    mov     x0, x4
    mov     x1, #0
    mov     x2, x3
    ADR_PAGE(x3, SYM(mako_cfs_sig_key))
    ADD_PAGEOFF(x3, SYM(mako_cfs_sig_key))
    mov     x4, #9
    add     x5, sp, #112
    add     x6, sp, #120
    bl      SYM(mako_json_obj_get)
    tbnz    x0, #63, .Lbpr_inv
    ldr     x1, [sp, #(48 + RPC_RESP_RESULT_OFF)]
    ldr     x2, [sp, #112]
    add     x2, x1, x2
    ldr     x3, [sp, #120]
.Lbpr_str:
    cmp     x3, #134                    /* "\"0x" + 130 hex + "\"" */
    b.ne    .Lbpr_inv
    add     x4, x19, x2
    ldrb    w5, [x4, #0]
    cmp     w5, #'"'
    b.ne    .Lbpr_inv
    ldrb    w5, [x4, #1]
    cmp     w5, #'0'
    b.ne    .Lbpr_inv
    ldrb    w5, [x4, #2]
    cmp     w5, #'x'
    b.ne    .Lbpr_inv
    ldrb    w5, [x4, #133]
    cmp     w5, #'"'
    b.ne    .Lbpr_inv
    mov     x0, x21
    add     x1, x4, #3
    mov     x2, #130
    bl      SYM(mako_hex_decode)
    cmp     x0, #65
    b.ne    .Lbpr_inv
    ldrb    w1, [x21, #64]
    cmp     w1, #27
    b.lo    .Lbpr_chk
    cmp     w1, #28
    b.hi    .Lbpr_cry
    sub     w1, w1, #27
    strb    w1, [x21, #64]
.Lbpr_chk:
    mov     x0, x21
    bl      SYM(mako_p2p_check_sig_canon)
    b       .Lbpr_ret
.Lbpr_cry:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lbpr_ret
.Lbpr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbpr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bsig_parse_remote_resp

/* i64 mako_bsig_sign_remote(MakoBlockSigner *bs, const u8 payload_hash32[32], u8 sig65_out[65])
 *   -> MAKO_OK or <0. Executes opsigner_signBlockPayload HTTP/1.1 POST roundtrip over IoVtable. */
FN_BEGIN mako_bsig_sign_remote
    sub     sp, sp, #544
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..119]: MakoHttpClientReq (72B); [sp+128..151]: MakoJsonWriter (24B);
     * [sp+160..183]: status/body_off/body_len (24B); [sp+192..543]: rpc_body (352B) */
    mov     x19, x0                     /* bs */
    mov     x20, x2                     /* sig65_out */
    ldr     x21, [x19, #BSIG_TX_BUF]
    cbz     x21, .Lbsr_inv
    ldr     x22, [x19, #BSIG_RX_BUF]
    cbz     x22, .Lbsr_inv
    ldr     x2, [x19, #BSIG_NEXT_ID]
    add     x6, x2, #1
    str     x6, [x19, #BSIG_NEXT_ID]
    add     x0, sp, #192
    mov     x4, x1                      /* payload_hash32 */
    mov     x1, #352
    ldr     x3, [x19, #BSIG_CHAIN_ID]
    add     x5, x19, #BSIG_ADDR
    bl      SYM(mako_bsig_build_remote_req)
    tbnz    x0, #63, .Lbsr_ret
    mov     x2, #HTTP_METHOD_POST
    str     x2, [sp, #(48 + HTTP_CREQ_METHOD)]
    ADR_PAGE(x2, SYM(mako_cfs_slash))
    ADD_PAGEOFF(x2, SYM(mako_cfs_slash))
    mov     x3, #1
    stp     x2, x3, [sp, #(48 + HTTP_CREQ_PATH_PTR)]
    ldp     x2, x3, [x19, #BSIG_HOST_PTR]
    stp     x2, x3, [sp, #(48 + HTTP_CREQ_HOST_PTR)]
    stp     xzr, xzr, [sp, #(48 + HTTP_CREQ_BEARER_PTR)]
    add     x2, sp, #192
    stp     x2, x0, [sp, #(48 + HTTP_CREQ_BODY_PTR)]
    ldr     x1, [x19, #BSIG_TX_CAP]
    stp     x21, x1, [sp, #128]
    str     xzr, [sp, #144]
    add     x0, sp, #128
    add     x1, sp, #48
    bl      SYM(mako_http_write_request)
    tbnz    x0, #63, .Lbsr_ret
    ldr     x0, [x19, #BSIG_IO]
    ldr     x1, [x19, #BSIG_HANDLE]
    mov     x2, x21
    ldr     x3, [sp, #144]
    bl      SYM(mako_io_net_send)
    tbnz    x0, #63, .Lbsr_io
    ldr     x0, [x19, #BSIG_IO]
    ldr     x1, [x19, #BSIG_HANDLE]
    mov     x2, x22
    ldr     x3, [x19, #BSIG_RX_CAP]
    bl      SYM(mako_io_net_recv)
    tbnz    x0, #63, .Lbsr_io
    mov     x1, x0
    mov     x0, x22
    add     x2, sp, #160
    add     x3, sp, #168
    add     x4, sp, #176
    bl      SYM(mako_http_parse_response)
    tbnz    x0, #63, .Lbsr_inv
    ldr     x1, [sp, #160]
    cmp     x1, #200
    b.ne    .Lbsr_io
    ldr     x1, [sp, #168]
    add     x0, x22, x1
    ldr     x1, [sp, #176]
    mov     x2, x20
    bl      SYM(mako_bsig_parse_remote_resp)
    b       .Lbsr_ret
.Lbsr_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lbsr_ret
.Lbsr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbsr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #544
    ret
FN_END mako_bsig_sign_remote

/* i64 mako_bsig_sign_block(MakoBlockSigner *bs, const u8 payload_hash32[32],
 *                          const u8 sender20[20], const u8 k32_opt[32], u8 sig65_out[65])
 *   -> MAKO_OK or <0. Validates sender address match, dispatches LOCAL or REMOTE signer,
 * and updates BSIG_SIGNED_CNT / BSIG_ERR_CNT. */
FN_BEGIN mako_bsig_sign_block
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp+64..95]: signing digest[32] */
    mov     x19, x0                     /* bs */
    mov     x20, x1                     /* payload_hash32 */
    mov     x21, x3                     /* k32_opt */
    mov     x22, x4                     /* sig65_out */
    add     x0, x19, #BSIG_ADDR
    mov     x1, x2                      /* sender20 */
    bl      SYM(mako_bsig_addr_eq20)
    cbz     x0, .Lbsb_inv
    ldr     x1, [x19, #BSIG_KIND]
    cmp     x1, #MAKO_BSIG_LOCAL
    b.eq    .Lbsb_local
    cmp     x1, #MAKO_BSIG_REMOTE
    b.ne    .Lbsb_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_bsig_sign_remote)
    b       .Lbsb_finish
.Lbsb_local:
    cbz     x21, .Lbsb_inv
    add     x0, sp, #64
    ldr     x1, [x19, #BSIG_CHAIN_ID]
    mov     x2, x20
    bl      SYM(mako_p2p_signing_hash)
    mov     x0, x22
    add     x1, sp, #64
    add     x2, x19, #BSIG_PRIV32
    mov     x3, x21
    bl      SYM(mako_secp_ecdsa_sign)
    cbz     x0, .Lbsb_cry
    ldrb    w1, [x22, #64]
    sub     w1, w1, #27
    strb    w1, [x22, #64]
    mov     x0, #MAKO_OK
    b       .Lbsb_finish
.Lbsb_cry:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lbsb_finish
.Lbsb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbsb_finish:
    tbnz    x0, #63, .Lbsb_err_cnt
    ldr     x1, [x19, #BSIG_SIGNED_CNT]
    add     x1, x1, #1
    str     x1, [x19, #BSIG_SIGNED_CNT]
    b       .Lbsb_ret
.Lbsb_err_cnt:
    ldr     x1, [x19, #BSIG_ERR_CNT]
    add     x1, x1, #1
    str     x1, [x19, #BSIG_ERR_CNT]
.Lbsb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bsig_sign_block

/* ==========================================================================================
 * Part 3: Dual-EL FollowNode Sync Controller & ActiveProofGate (MakoFollowNode)
 * ========================================================================================== */

/* i64 mako_flwn_init(MakoFollowNode *f, EngineDriver *eng, IoVtable *io,
 *                    u64 start_block, u64 insert_delay_ns) -> MAKO_OK. */
FN_BEGIN mako_flwn_init
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x1, #FLWN_SIZE
    bl      SYM(mako_bytes_zero)
    str     x20, [x19, #FLWN_ENG]
    stp     x21, x22, [x19, #FLWN_IO]
    str     x23, [x19, #FLWN_INSERT_DELAY_NS]
    mov     x0, #MAKO_OK
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_flwn_init

/* i64 mako_flwn_bind_caches(MakoFollowNode *f, MakoL1Cache *l1c, MakoL2Cache *l2c) -> MAKO_OK. */
FN_BEGIN mako_flwn_bind_caches
    stp     x1, x2, [x0, #FLWN_L1C]
    mov     x0, #MAKO_OK
    ret
FN_END mako_flwn_bind_caches

/* i64 mako_flwn_enable_proof_gate(MakoFollowNode *f, u64 max_blocks_ahead, u64 proofs_latest)
 *   -> MAKO_OK. Activates ActiveProofGate with cap = saturating_add(proofs_latest, max_ahead). */
FN_BEGIN mako_flwn_enable_proof_gate
    mov     x3, #1
    adds    x4, x2, x1
    mov     x5, #-1
    csel    x4, x5, x4, cs
    stp     x3, x1, [x0, #FLWN_PROOF_GATE_EN]
    str     x4, [x0, #FLWN_PROOF_CAP]
    mov     x0, #MAKO_OK
    ret
FN_END mako_flwn_enable_proof_gate

/* u64 mako_flwn_refresh_proof_gate(MakoFollowNode *f, u64 proofs_latest) -> new_cap.
 * Recomputes saturating_add(proofs_latest, max_blocks_ahead). */
FN_BEGIN mako_flwn_refresh_proof_gate
    ldr     x2, [x0, #FLWN_PROOF_MAX_AHEAD]
    adds    x3, x1, x2
    mov     x4, #-1
    csel    x3, x4, x3, cs
    str     x3, [x0, #FLWN_PROOF_CAP]
    mov     x0, x3
    ret
FN_END mako_flwn_refresh_proof_gate

/* i64 mako_flwn_cancel(MakoFollowNode *f) -> MAKO_OK. */
FN_BEGIN mako_flwn_cancel
    mov     x1, #1
    str     x1, [x0, #FLWN_CANCELLED]
    mov     x0, #MAKO_OK
    ret
FN_END mako_flwn_cancel

/* i64 mako_flwn_prefetch_push(MakoFollowNode *f, const L2BlockInfo *blk)
 *   -> MAKO_OK or MAKO_ERR_FULL. Enqueues prefetched block into bounded 16-slot FIFO ring. */
FN_BEGIN mako_flwn_prefetch_push
    ldp     x2, x3, [x0, #FLWN_PREF_HEAD]   /* x2=head, x3=count */
    cmp     x3, #MAKO_FLWN_PREF_CAP
    b.hs    .Lfpp_full
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    add     x4, x2, x3
    and     x4, x4, #(MAKO_FLWN_PREF_CAP - 1)
    lsl     x4, x4, #7                      /* idx * 128 */
    add     x0, x19, #FLWN_PREF_RING
    add     x0, x0, x4
    bl      SYM(mako_l2binfo_copy128)
    add     x20, x20, #1
    str     x20, [x19, #FLWN_PREF_COUNT]
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lfpp_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_flwn_prefetch_push

/* i64 mako_flwn_step_insert(MakoFollowNode *f) -> MAKO_FLWN_OUT_* or <0.
 * Enforces cancellation, ActiveProofGate cap, insert_delay_ns pacing, strict sequential
 * block-number ordering, local EL unsafe head promotion, and canonical L2Cache population. */
FN_BEGIN mako_flwn_step_insert
    ldr     x1, [x0, #FLWN_CANCELLED]
    cbnz    x1, .Lfsi_cancel
    ldr     x2, [x0, #FLWN_NEXT_BLOCK]
    ldp     x3, x4, [x0, #FLWN_PROOF_GATE_EN]
    cbz     x3, .Lfsi_chk_q
    ldr     x5, [x0, #FLWN_PROOF_CAP]
    cmp     x2, x5
    b.hi    .Lfsi_wait_gate
.Lfsi_chk_q:
    ldr     x3, [x0, #FLWN_PREF_COUNT]
    cbz     x3, .Lfsi_idle
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2                         /* next_block */
    mov     x21, #0                         /* now_ns */
    ldr     x2, [x19, #FLWN_INSERT_DELAY_NS]
    cbz     x2, .Lfsi_pop
    ldr     x0, [x19, #FLWN_IO]
    cbz     x0, .Lfsi_pop
    bl      SYM(mako_io_clock_ns)
    mov     x21, x0
    ldr     x1, [x19, #FLWN_NEXT_INSERT_NS]
    cmp     x21, x1
    b.lo    .Lfsi_wait_dly
.Lfsi_pop:
    ldp     x1, x2, [x19, #FLWN_PREF_HEAD]
    lsl     x3, x1, #7
    add     x22, x19, #FLWN_PREF_RING
    add     x22, x22, x3                    /* slot ptr */
    ldr     x4, [x22, #L2BINFO_NUMBER]
    cmp     x4, x20
    b.ne    .Lfsi_ooo
    ldr     x0, [x19, #FLWN_ENG]
    mov     x1, x22
    bl      SYM(mako_engine_promote_unsafe)
    tbnz    x0, #63, .Lfsi_ret
    ldr     x0, [x19, #FLWN_L2C]
    cbz     x0, .Lfsi_advance
    mov     x1, x22
    mov     x2, #0
    mov     x3, #1
    bl      SYM(mako_l2cache_put)
.Lfsi_advance:
    ldp     x1, x2, [x19, #FLWN_PREF_HEAD]
    add     x1, x1, #1
    and     x1, x1, #(MAKO_FLWN_PREF_CAP - 1)
    sub     x2, x2, #1
    stp     x1, x2, [x19, #FLWN_PREF_HEAD]
    adds    x3, x20, #1
    mov     x4, #-1
    csel    x3, x4, x3, cs
    str     x3, [x19, #FLWN_NEXT_BLOCK]
    ldr     x5, [x19, #FLWN_INSERTED_CNT]
    add     x5, x5, #1
    str     x5, [x19, #FLWN_INSERTED_CNT]
    ldr     x6, [x19, #FLWN_INSERT_DELAY_NS]
    cbz     x6, .Lfsi_ok
    adds    x7, x21, x6
    csel    x7, x4, x7, cs
    str     x7, [x19, #FLWN_NEXT_INSERT_NS]
.Lfsi_ok:
    mov     x0, #MAKO_FLWN_OUT_INSERTED
    b       .Lfsi_ret
.Lfsi_wait_dly:
    mov     x0, #MAKO_FLWN_OUT_WAIT_DELAY
    b       .Lfsi_ret
.Lfsi_ooo:
    mov     x0, #MAKO_ERR_INVALID
.Lfsi_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lfsi_cancel:
    mov     x0, #MAKO_FLWN_OUT_CANCELLED
    ret
.Lfsi_wait_gate:
    mov     x0, #MAKO_FLWN_OUT_WAIT_GATE
    ret
.Lfsi_idle:
    mov     x0, #MAKO_FLWN_OUT_IDLE
    ret
FN_END mako_flwn_step_insert

/* i64 mako_flwn_verified_local_block(MakoL2Cache *l2c, const BlockInfo *src_blk, u64 floor,
 *                                    u64 ceiling, L2BlockInfo *out_l2)
 *   -> 0 (SKIP: out of [floor, ceiling] or missing locally), 1 (MATCH: written to out_l2),
 *      or MAKO_ERR_CRYPTO (HASH_MISMATCH: local EL diverged from follow source). */
FN_BEGIN mako_flwn_verified_local_block
    ldr     x5, [x1, #BINFO_NUMBER]
    cmp     x5, x2
    b.lo    .Lfvl_skip
    cmp     x5, x3
    b.hi    .Lfvl_skip
    cbz     x0, .Lfvl_skip
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                         /* src_blk */
    mov     x20, x4                         /* out_l2 */
    mov     x1, x5                          /* number */
    mov     x2, x20                         /* out_l2 */
    bl      SYM(mako_l2cache_get_info_by_num)
    tbnz    x0, #63, .Lfvl_miss
    mov     x0, x20                         /* local.hash */
    mov     x1, x19                         /* src.hash */
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lfvl_mismatch
    mov     x0, #1
    b       .Lfvl_ret
.Lfvl_mismatch:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lfvl_ret
.Lfvl_miss:
    mov     x0, #0
.Lfvl_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lfvl_skip:
    mov     x0, #0
    ret
FN_END mako_flwn_verified_local_block

/* i64 mako_flwn_check_l1_origin(MakoFollowNode *f, const L2BlockInfo *blk)
 *   -> MAKO_OK (verified or no L1Cache), MAKO_ERR_NOT_FOUND (L1 block uncached),
 *      or MAKO_ERR_CRYPTO (L1 origin hash mismatch; increments FLWN_L1_MISMATCH_CNT). */
FN_BEGIN mako_flwn_check_l1_origin
    ldr     x2, [x0, #FLWN_L1C]
    cbz     x2, .Lfcl_ok_fast
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..111]: BlockInfo local_l1 (80B) */
    mov     x19, x0
    mov     x20, x1
    mov     x0, x2                          /* l1c */
    ldr     x1, [x20, #L2BINFO_L1_NUMBER]
    add     x2, sp, #32
    bl      SYM(mako_l1cache_get_by_num)
    tbnz    x0, #63, .Lfcl_ret
    add     x0, sp, #(32 + BINFO_HASH)
    add     x1, x20, #L2BINFO_L1_HASH
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lfcl_ok
    ldr     x1, [x19, #FLWN_L1_MISMATCH_CNT]
    add     x1, x1, #1
    str     x1, [x19, #FLWN_L1_MISMATCH_CNT]
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lfcl_ret
.Lfcl_ok:
    mov     x0, #MAKO_OK
.Lfcl_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Lfcl_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_flwn_check_l1_origin

/* i64 mako_flwn_update_safe_finalized(MakoFollowNode *f, const BlockInfo *src_safe_opt,
 *                                     const BlockInfo *src_fin_opt)
 *   -> MAKO_OK, MAKO_ERR_CRYPTO, or MAKO_ERR_INVALID.
 * Clamps source safe to [local_safe, local_unsafe] and source finalized to
 * [local_finalized, min(local_unsafe, safe_limit)], verifies hashes & L1 origins,
 * and monotonically promotes local EngineDriver safe/finalized heads. */
FN_BEGIN mako_flwn_update_safe_finalized
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..191]: L2BlockInfo scratch (128B) */
    mov     x19, x0                         /* f */
    mov     x20, x1                         /* src_safe_opt */
    mov     x21, x2                         /* src_fin_opt */
    ldr     x22, [x19, #FLWN_ENG]           /* eng */
    ldr     x23, [x22, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x24, [x22, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cbz     x20, .Lfus_fin
    ldr     x0, [x19, #FLWN_L2C]
    mov     x1, x20
    mov     x2, x24                         /* floor = local_safe */
    mov     x3, x23                         /* ceiling = local_unsafe */
    add     x4, sp, #64
    bl      SYM(mako_flwn_verified_local_block)
    tbnz    x0, #63, .Lfus_ret
    cbz     x0, .Lfus_fin
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_flwn_check_l1_origin)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.eq    .Lfus_ret
    mov     x0, x22
    add     x1, sp, #64
    bl      SYM(mako_engine_promote_safe)
    tbnz    x0, #63, .Lfus_ret
    ldr     x24, [sp, #(64 + L2BINFO_NUMBER)]
    ldr     x1, [x19, #FLWN_SAFE_PROMO_CNT]
    add     x1, x1, #1
    str     x1, [x19, #FLWN_SAFE_PROMO_CNT]
.Lfus_fin:
    cbz     x21, .Lfus_ok
    cmp     x24, x23
    csel    x3, x24, x23, lo                /* fin_ceiling = min(safe_limit, local_unsafe) */
    ldr     x2, [x22, #(ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    ldr     x0, [x19, #FLWN_L2C]
    mov     x1, x21
    add     x4, sp, #64
    bl      SYM(mako_flwn_verified_local_block)
    tbnz    x0, #63, .Lfus_ret
    cbz     x0, .Lfus_ok
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_flwn_check_l1_origin)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.eq    .Lfus_ret
    mov     x0, x22
    add     x1, sp, #64
    bl      SYM(mako_engine_promote_finalized)
    tbnz    x0, #63, .Lfus_ret
    ldr     x1, [x19, #FLWN_FIN_PROMO_CNT]
    add     x1, x1, #1
    str     x1, [x19, #FLWN_FIN_PROMO_CNT]
.Lfus_ok:
    mov     x0, #MAKO_OK
.Lfus_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_flwn_update_safe_finalized
