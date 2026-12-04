/* Extended OP Stack Consensus JSON-RPC 2.0 handlers: opp2p_*, extended admin_*, and healthz.
 * Zero heap allocation, zero .rodata (external string table in ext_strings.S), wired to
 * ConsensusNode + PeerTable + MakoPeerGater + 200 ms Sequencer. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../consensus.inc"

.text

/* i64 mako_oprpc_write_i64(MakoJsonWriter *w, i64 val) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Emits signed decimal integer (two's-complement magnitude after '-' for negative values). */
FN_BEGIN mako_oprpc_write_i64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    tbz     x20, #63, .Lwi_pos
    mov     x1, #45                         /* '-' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwi_ret
    neg     x20, x20
.Lwi_pos:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
.Lwi_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_write_i64

/* i64 mako_oprpc_write_bool(MakoJsonWriter *w, u64 flag) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_oprpc_write_bool
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x1, .Lwb_false
    ADR_PAGE(x1, SYM(mako_ext_j_true))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_true))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lwb_ret
.Lwb_false:
    ADR_PAGE(x1, SYM(mako_ext_j_false))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_false))
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
.Lwb_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_oprpc_write_bool

/* i64 mako_oprpc_write_peer16(MakoJsonWriter *w, const u8 peer[16]) -> MAKO_OK or -4.
 * Emits quoted "0x<32 lowercase hex digits>" (36 bytes total). */
FN_BEGIN mako_oprpc_write_peer16
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* out36 at [sp, #32..68] */
    mov     x19, x0
    mov     x20, x1
    mov     w2, #34                         /* '"' */
    strb    w2, [sp, #32]
    mov     w2, #48                         /* '0' */
    strb    w2, [sp, #33]
    mov     w2, #120                        /* 'x' */
    strb    w2, [sp, #34]
    ldr     x0, [x20, #0]
    rev     x0, x0
    add     x1, sp, #35
    bl      SYM(mako_hex_encode_u64)
    ldr     x0, [x20, #8]
    rev     x0, x0
    add     x1, sp, #51
    bl      SYM(mako_hex_encode_u64)
    mov     w2, #34                         /* '"' */
    strb    w2, [sp, #67]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #36
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_oprpc_write_peer16

/* i64 mako_oprpc_parse_bool_param(const u8 *buf, u64 params_off, u64 params_len, u64 buf_len,
 *                                 u64 *out) -> MAKO_OK or RPC_ERR_INVALID_PARAMS (-32602).
 * Accepts strictly [true] or [false]. */
FN_BEGIN mako_oprpc_parse_bool_param
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* eo=[sp,#48], el=[sp,#56] */
    mov     x19, x0                         /* buf */
    mov     x20, x4                         /* out */
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_oprpc_extract_first_param)
    cbnz    x0, .Lpbool_bad
    ldp     x21, x22, [sp, #48]             /* eo, el */
    cmp     x22, #4
    b.eq    .Lpbool_try_true
    cmp     x22, #5
    b.eq    .Lpbool_try_false
    b       .Lpbool_bad
.Lpbool_try_true:
    add     x0, x19, x21
    ADR_PAGE(x1, SYM(mako_ext_j_true))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_true))
    mov     x2, #4
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lpbool_bad
    mov     x3, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x4, #1
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Lpbool_try_false:
    add     x0, x19, x21
    ADR_PAGE(x1, SYM(mako_ext_j_false))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_false))
    mov     x2, #5
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lpbool_bad
    mov     x3, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     xzr, [x3]
    mov     x0, #MAKO_OK
    ret
.Lpbool_bad:
    mov     x0, #RPC_ERR_INVALID_PARAMS
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_oprpc_parse_bool_param

/* i64 mako_oprpc_parse_peer16_param(const u8 *buf, u64 params_off, u64 params_len, u64 buf_len,
 *                                   u8 out[16]) -> MAKO_OK or RPC_ERR_INVALID_PARAMS (-32602).
 * Accepts strictly ["0x<32-hex-digits>"] (exact 36-byte quoted 16-byte PeerId). */
FN_BEGIN mako_oprpc_parse_peer16_param
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* eo=[sp,#48], el=[sp,#56] */
    mov     x19, x0                         /* buf */
    mov     x20, x3                         /* buf_len */
    mov     x21, x4                         /* out[16] */
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_oprpc_extract_first_param)
    cbnz    x0, .Lpp16_bad
    ldp     x22, x2, [sp, #48]              /* eo, el */
    cmp     x2, #36
    b.ne    .Lpp16_bad
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                         /* '"' */
    b.ne    .Lpp16_bad
    mov     x0, x19
    add     x1, x22, #1
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #48                         /* '0' */
    b.ne    .Lpp16_bad
    mov     x0, x19
    add     x1, x22, #2
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    orr     x0, x0, #0x20
    cmp     x0, #120                        /* 'x' */
    b.ne    .Lpp16_bad
    mov     x0, x19
    add     x1, x22, #35
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                         /* '"' */
    b.ne    .Lpp16_bad
    mov     x0, x21
    add     x1, x19, x22
    add     x1, x1, #3
    mov     x2, #32
    bl      SYM(mako_hex_decode)
    cmp     x0, #16
    b.ne    .Lpp16_bad
    mov     x0, #MAKO_OK
    b       .Lpp16_ret
.Lpp16_bad:
    mov     x0, #RPC_ERR_INVALID_PARAMS
.Lpp16_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_oprpc_parse_peer16_param

/* i64 mako_oprpc_route_ext_admin(const u8 *name, u64 len) -> 8..12 or MAKO_ERR_NOT_FOUND (-13).
 * Routes healthz + admin_{conductorEnabled,recoverMode,setRecoverMode,overrideLeader}. */
FN_BEGIN mako_oprpc_route_ext_admin
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    cmp     x1, #7
    b.eq    .Lrea_hz
    cmp     x1, #17
    b.eq    .Lrea_rmode
    cmp     x1, #20
    b.eq    .Lrea_len20
    cmp     x1, #22
    b.eq    .Lrea_cond
    b       .Lrea_nf
.Lrea_hz:
    ADR_PAGE(x1, SYM(mako_ext_m_healthz))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_healthz))
    mov     x2, #7
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrea_nf
    mov     x0, #MAKO_OPRPC_HEALTHZ
    b       .Lrea_ret
.Lrea_rmode:
    ADR_PAGE(x1, SYM(mako_ext_m_rec_mode))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_rec_mode))
    mov     x2, #17
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrea_nf
    mov     x0, #MAKO_OPRPC_ADMIN_RECOVER_MODE
    b       .Lrea_ret
.Lrea_len20:
    ADR_PAGE(x1, SYM(mako_ext_m_set_rec))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_set_rec))
    mov     x2, #20
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrea_ovrd
    mov     x0, #MAKO_OPRPC_ADMIN_SET_RECOVER
    b       .Lrea_ret
.Lrea_ovrd:
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_m_ovrd_ldr))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_ovrd_ldr))
    mov     x2, #20
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrea_nf
    mov     x0, #MAKO_OPRPC_ADMIN_OVERRIDE_LEADER
    b       .Lrea_ret
.Lrea_cond:
    ADR_PAGE(x1, SYM(mako_ext_m_cond_en))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_cond_en))
    mov     x2, #22
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrea_nf
    mov     x0, #MAKO_OPRPC_ADMIN_CONDUCTOR_EN
    b       .Lrea_ret
.Lrea_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lrea_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_route_ext_admin

/* i64 mako_oprpc_route_opp2p(const u8 *name, u64 len) -> 13..20 or MAKO_ERR_NOT_FOUND (-13).
 * Routes all 8 opp2p_* methods (self, peers, peerStats, block/unblock/list/protect/unprotect). */
FN_BEGIN mako_oprpc_route_opp2p
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    cmp     x1, #10
    b.eq    .Lrp2_self
    cmp     x1, #11
    b.eq    .Lrp2_peers
    cmp     x1, #15
    b.eq    .Lrp2_len15
    cmp     x1, #17
    b.eq    .Lrp2_len17
    cmp     x1, #19
    b.eq    .Lrp2_unprot
    cmp     x1, #22
    b.eq    .Lrp2_lst
    b       .Lrp2_nf
.Lrp2_self:
    ADR_PAGE(x1, SYM(mako_ext_m_p2p_self))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_p2p_self))
    mov     x2, #10
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrp2_nf
    mov     x0, #MAKO_OPRPC_P2P_SELF
    b       .Lrp2_ret
.Lrp2_peers:
    ADR_PAGE(x1, SYM(mako_ext_m_p2p_peers))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_p2p_peers))
    mov     x2, #11
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrp2_nf
    mov     x0, #MAKO_OPRPC_P2P_PEERS
    b       .Lrp2_ret
.Lrp2_len15:
    ADR_PAGE(x1, SYM(mako_ext_m_p2p_stats))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_p2p_stats))
    mov     x2, #15
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrp2_blk
    mov     x0, #MAKO_OPRPC_P2P_PEER_STATS
    b       .Lrp2_ret
.Lrp2_blk:
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_m_p2p_blk))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_p2p_blk))
    mov     x2, #15
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrp2_nf
    mov     x0, #MAKO_OPRPC_P2P_BLOCK_PEER
    b       .Lrp2_ret
.Lrp2_len17:
    ADR_PAGE(x1, SYM(mako_ext_m_p2p_unblk))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_p2p_unblk))
    mov     x2, #17
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrp2_prot
    mov     x0, #MAKO_OPRPC_P2P_UNBLOCK_PEER
    b       .Lrp2_ret
.Lrp2_prot:
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_m_p2p_prot))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_p2p_prot))
    mov     x2, #17
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrp2_nf
    mov     x0, #MAKO_OPRPC_P2P_PROTECT_PEER
    b       .Lrp2_ret
.Lrp2_unprot:
    ADR_PAGE(x1, SYM(mako_ext_m_p2p_unprot))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_p2p_unprot))
    mov     x2, #19
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrp2_nf
    mov     x0, #MAKO_OPRPC_P2P_UNPROTECT_PEER
    b       .Lrp2_ret
.Lrp2_lst:
    ADR_PAGE(x1, SYM(mako_ext_m_p2p_lst))
    ADD_PAGEOFF(x1, SYM(mako_ext_m_p2p_lst))
    mov     x2, #22
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrp2_nf
    mov     x0, #MAKO_OPRPC_P2P_LIST_BLOCKED
    b       .Lrp2_ret
.Lrp2_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lrp2_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_route_opp2p

/* i64 mako_oprpc_route_method_ext(const u8 *name, u64 len) -> 1..20 or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_oprpc_route_method_ext
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_oprpc_route_method)
    tbz     x0, #63, .Lrme_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_oprpc_route_ext_admin)
    tbz     x0, #63, .Lrme_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_oprpc_route_opp2p)
.Lrme_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_route_method_ext

/* i64 mako_oprpc_count_active_peers(const PeerTable *pt) -> 0..32 or MAKO_ERR_INVALID (-1). */
FN_BEGIN mako_oprpc_count_active_peers
    ldr     x1, [x0, #PT_COUNT]
    cmp     x1, #MAKO_PEER_CAP
    b.hi    .Lcap_inv
    add     x2, x0, #PT_ENTRIES
    mov     x3, #0                          /* i = 0 */
    mov     x4, #0                          /* active = 0 */
    mov     x5, #PEER_ENTRY_SIZE
.Lcap_loop:
    cmp     x3, x1
    b.hs    .Lcap_done
    mul     x6, x3, x5
    add     x6, x2, x6
    ldr     x7, [x6, #PEER_ACTIVE]
    cmp     x7, #0
    cinc    x4, x4, ne
    add     x3, x3, #1
    b       .Lcap_loop
.Lcap_done:
    mov     x0, x4
    ret
.Lcap_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_oprpc_count_active_peers

/* i64 mako_oprpc_write_peer_scores(MakoJsonWriter *w, i64 total, u64 valid_msgs, u64 invalid_msgs)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_oprpc_write_peer_scores
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* total */
    mov     x21, x2                         /* valid_msgs */
    mov     x22, x3                         /* invalid_msgs */
    ADR_PAGE(x1, SYM(mako_ext_j_sc0))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_sc0))
    mov     x2, #19
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_oprpc_write_i64)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_sc1))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_sc1))
    mov     x2, #51
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_sc2))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_sc2))
    mov     x2, #25
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_sc3))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_sc3))
    mov     x2, #28
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_sc4))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_sc4))
    mov     x2, #119
    bl      SYM(mako_json_w_raw)
.Lwps_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_oprpc_write_peer_scores

/* i64 mako_oprpc_write_peer_info(MakoJsonWriter *w, const u8 peer_id[16], u64 chain_id,
 *                                u64 protected, i64 score, u64 valid_msgs, u64 invalid_msgs)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Matches OP Stack PeerInfo JSON schema. */
FN_BEGIN mako_oprpc_write_peer_info
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* peer_id */
    mov     x21, x2                         /* chain_id */
    mov     x22, x3                         /* protected */
    mov     x23, x4                         /* score */
    mov     x24, x5                         /* valid_msgs */
    mov     x25, x6                         /* invalid_msgs */
    ADR_PAGE(x1, SYM(mako_ext_j_pi0))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_pi0))
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwpi_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_oprpc_write_peer16)
    cbnz    x0, .Lwpi_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_pi1))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_pi1))
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwpi_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_oprpc_write_peer16)
    cbnz    x0, .Lwpi_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_pi2))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_pi2))
    mov     x2, #120
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwpi_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_oprpc_write_bool)
    cbnz    x0, .Lwpi_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_pi3))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_pi3))
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwpi_ret
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lwpi_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_pi4))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_pi4))
    mov     x2, #42
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwpi_ret
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    mov     x3, x25
    bl      SYM(mako_oprpc_write_peer_scores)
    cbnz    x0, .Lwpi_ret
    mov     x0, x19
    mov     x1, #125                        /* '}' */
    bl      SYM(mako_json_w_byte)
.Lwpi_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_oprpc_write_peer_info

/* i64 mako_oprpc_write_blocked_list(MakoJsonWriter *w, const MakoPeerGater *gater)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS (-4), or MAKO_ERR_INVALID (-1). */
FN_BEGIN mako_oprpc_write_blocked_list
    ldr     x2, [x1, #GATER_BLK_PEER_CNT]
    cmp     x2, #MAKO_GATER_CAP
    b.hi    .Lwbl_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* w */
    add     x20, x1, #GATER_BLK_PEERS       /* arr */
    mov     x21, x2                         /* cnt */
    mov     x22, #0                         /* i = 0 */
    mov     x1, #91                         /* '[' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwbl_ret
.Lwbl_loop:
    cmp     x22, x21
    b.hs    .Lwbl_close
    cbz     x22, .Lwbl_elem
    mov     x0, x19
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwbl_ret
.Lwbl_elem:
    mov     x0, x19
    add     x1, x20, x22, lsl #4
    bl      SYM(mako_oprpc_write_peer16)
    cbnz    x0, .Lwbl_ret
    add     x22, x22, #1
    b       .Lwbl_loop
.Lwbl_close:
    mov     x0, x19
    mov     x1, #93                         /* ']' */
    bl      SYM(mako_json_w_byte)
.Lwbl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lwbl_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_oprpc_write_blocked_list

/* i64 mako_oprpc_write_peer_stats(MakoJsonWriter *w, const PeerTable *pt,
 *                                 const MakoPeerGater *gater) -> MAKO_OK, -4, or -1. */
/* i64 mako_oprpc_write_pfx_u64(MakoJsonWriter *w, const u8 *pfx, u64 plen, u64 val) -> 0/-4. */
FN_BEGIN mako_oprpc_write_pfx_u64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwku_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
.Lwku_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_write_pfx_u64

/* i64 mako_oprpc_write_peer_stats(MakoJsonWriter *w, const PeerTable *pt,
 *                                 const MakoPeerGater *gater) -> MAKO_OK, -4, or -1. */
FN_BEGIN mako_oprpc_write_peer_stats
    ldr     x3, [x1, #PT_COUNT]
    cmp     x3, #MAKO_PEER_CAP
    b.hi    .Lwstat_inv_fast
    ldr     x4, [x2, #GATER_BLK_PEER_CNT]
    cmp     x4, #MAKO_GATER_CAP
    b.hi    .Lwstat_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* w */
    mov     x20, x3                         /* table / known */
    mov     x21, x4                         /* banned */
    mov     x0, x1
    bl      SYM(mako_oprpc_count_active_peers)
    tbnz    x0, #63, .Lwstat_ret
    mov     x22, x0                         /* active */
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_ps0))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_ps0))
    mov     x2, #13
    mov     x3, x22
    bl      SYM(mako_oprpc_write_pfx_u64)
    cbnz    x0, .Lwstat_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_ps1))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_ps1))
    mov     x2, #9
    mov     x3, x20
    bl      SYM(mako_oprpc_write_pfx_u64)
    cbnz    x0, .Lwstat_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_ps2))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_ps2))
    mov     x2, #15
    mov     x3, x22
    bl      SYM(mako_oprpc_write_pfx_u64)
    cbnz    x0, .Lwstat_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_ps3))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_ps3))
    mov     x2, #17
    mov     x3, x22
    bl      SYM(mako_oprpc_write_pfx_u64)
    cbnz    x0, .Lwstat_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_ps4))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_ps4))
    mov     x2, #17
    mov     x3, x22
    bl      SYM(mako_oprpc_write_pfx_u64)
    cbnz    x0, .Lwstat_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_ps5))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_ps5))
    mov     x2, #17
    mov     x3, x22
    bl      SYM(mako_oprpc_write_pfx_u64)
    cbnz    x0, .Lwstat_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_ps6))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_ps6))
    mov     x2, #10
    mov     x3, x21
    bl      SYM(mako_oprpc_write_pfx_u64)
    cbnz    x0, .Lwstat_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_ps7))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_ps7))
    mov     x2, #9
    mov     x3, x20
    bl      SYM(mako_oprpc_write_pfx_u64)
    cbnz    x0, .Lwstat_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_ps8))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_ps8))
    mov     x2, #19
    bl      SYM(mako_json_w_raw)
.Lwstat_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lwstat_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_oprpc_write_peer_stats

/* i64 mako_oprpc_write_peer_dump_entry(MakoJsonWriter *w, const PeerEntry *e,
 *                                      const MakoPeerGater *gater, u64 chain_id, u64 need_comma)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits `"0x<peer16>":<PeerInfo>` (optional comma). */
FN_BEGIN mako_oprpc_write_peer_dump_entry
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* e */
    mov     x21, x2                         /* gater */
    mov     x22, x3                         /* chain_id */
    mov     x23, x4                         /* need_comma */
    cbz     x23, .Lwde_key
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwde_ret
.Lwde_key:
    mov     x0, x19
    mov     x1, x20                         /* PEER_ID == 0 */
    bl      SYM(mako_oprpc_write_peer16)
    cbnz    x0, .Lwde_ret
    mov     x0, x19
    mov     x1, #58                         /* ':' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwde_ret
    mov     x0, x21
    mov     x1, x20
    bl      SYM(mako_gater_is_peer_protected)
    mov     x3, x0                          /* protected */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22                         /* chain_id */
    ldr     x4, [x20, #PEER_SCORE]
    ldr     x5, [x20, #PEER_VALID_MSGS]
    ldr     x6, [x20, #PEER_INVALID_MSGS]
    bl      SYM(mako_oprpc_write_peer_info)
.Lwde_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_oprpc_write_peer_dump_entry

/* i64 mako_oprpc_write_peer_dump(MakoJsonWriter *w, const PeerTable *pt,
 *                                const MakoPeerGater *gater, u64 chain_id, u64 connected_only)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS (-4), or MAKO_ERR_INVALID (-1). */
FN_BEGIN mako_oprpc_write_peer_dump
    ldr     x5, [x1, #PT_COUNT]
    cmp     x5, #MAKO_PEER_CAP
    b.hi    .Lwpd_inv_fast
    ldr     x6, [x2, #GATER_BLK_PEER_CNT]
    cmp     x6, #MAKO_GATER_CAP
    b.hi    .Lwpd_inv_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                         /* w */
    add     x20, x1, #PT_ENTRIES            /* entries */
    mov     x21, x2                         /* gater */
    mov     x22, x3                         /* chain_id */
    mov     x23, x4                         /* connected_only */
    mov     x24, x5                         /* count */
    mov     x25, #0                         /* i */
    mov     x26, #0                         /* emitted */
    mov     x0, x1
    bl      SYM(mako_oprpc_count_active_peers)
    tbnz    x0, #63, .Lwpd_ret
    mov     x27, x0                         /* active */
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_pd0))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_pd0))
    mov     x2, #18
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwpd_ret
    mov     x0, x19
    mov     x1, x27
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lwpd_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_pd1))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_pd1))
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwpd_ret
.Lwpd_loop:
    cmp     x25, x24
    b.hs    .Lwpd_after_peers
    mov     x7, #PEER_ENTRY_SIZE
    mul     x7, x25, x7
    add     x1, x20, x7                     /* entry */
    cbz     x23, .Lwpd_emit
    ldr     x8, [x1, #PEER_ACTIVE]
    cbz     x8, .Lwpd_next
.Lwpd_emit:
    mov     x0, x19
    mov     x2, x21
    mov     x3, x22
    mov     x4, x26
    bl      SYM(mako_oprpc_write_peer_dump_entry)
    cbnz    x0, .Lwpd_ret
    mov     x26, #1
.Lwpd_next:
    add     x25, x25, #1
    b       .Lwpd_loop
.Lwpd_after_peers:
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_pd2))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_pd2))
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwpd_ret
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_oprpc_write_blocked_list)
    cbnz    x0, .Lwpd_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ext_j_pd3))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_pd3))
    mov     x2, #35
    bl      SYM(mako_json_w_raw)
.Lwpd_ret:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lwpd_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_oprpc_write_peer_dump

/* i64 mako_oprpc_exec_ext_admin(u64 mid, const u8 *buf, u64 len, const MakoRpcReq *req,
 *                               OpRpcExtCtx *ext, MakoJsonWriter *res_w)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS (-4), -32601 (disabled), -32602, or -32000. */
FN_BEGIN mako_oprpc_exec_ext_admin
    cmp     x0, #MAKO_OPRPC_HEALTHZ
    b.eq    .Leea_hz_fast
    ldr     x6, [x4, #OPRPC_EXT_BASE]
    ldr     x7, [x6, #OPRPC_CTX_ADMIN_EN]
    cbz     x7, .Leea_nometh_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* bool_out at [sp, #64] */
    mov     x19, x1                         /* buf */
    mov     x20, x2                         /* len */
    mov     x21, x3                         /* req */
    mov     x22, x4                         /* ext */
    mov     x23, x5                         /* res_w */
    mov     x24, x6                         /* base */
    cmp     x0, #MAKO_OPRPC_ADMIN_CONDUCTOR_EN
    b.eq    .Leea_cond
    cmp     x0, #MAKO_OPRPC_ADMIN_RECOVER_MODE
    b.eq    .Leea_rec
    cmp     x0, #MAKO_OPRPC_ADMIN_SET_RECOVER
    b.eq    .Leea_setrec
    cmp     x0, #MAKO_OPRPC_ADMIN_OVERRIDE_LEADER
    b.eq    .Leea_ovrd
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    b       .Leea_ret
.Leea_cond:
    mov     x0, x23
    ldr     x1, [x22, #OPRPC_EXT_COND_EN]
    bl      SYM(mako_oprpc_write_bool)
    b       .Leea_ret
.Leea_rec:
    ldr     x4, [x24, #OPRPC_CTX_SEQ]
    mov     x0, x23
    ldr     x1, [x4, #SEQ_RECOVERY_MODE]
    bl      SYM(mako_oprpc_write_bool)
    b       .Leea_ret
.Leea_setrec:
    ldr     x4, [x21, #RPC_REQ_FLAGS]
    tbz     x4, #1, .Leea_invp
    mov     x0, x19
    ldp     x1, x2, [x21, #RPC_REQ_PARAMS_OFF]
    mov     x3, x20
    add     x4, sp, #64
    bl      SYM(mako_oprpc_parse_bool_param)
    cbnz    x0, .Leea_ret
    ldr     x4, [x24, #OPRPC_CTX_SEQ]
    ldr     x5, [sp, #64]
    str     x5, [x4, #SEQ_RECOVERY_MODE]
    mov     x0, x23
    ADR_PAGE(x1, SYM(mako_ext_j_null))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Leea_ret
.Leea_ovrd:
    ldr     x4, [x22, #OPRPC_EXT_COND_EN]
    cbz     x4, .Leea_srv
    mov     x5, #1
    str     x5, [x22, #OPRPC_EXT_LEADER_OVRD]
    mov     x0, x23
    ADR_PAGE(x1, SYM(mako_ext_j_null))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Leea_ret
.Leea_invp:
    mov     x0, #RPC_ERR_INVALID_PARAMS
    b       .Leea_ret
.Leea_srv:
    mov     x0, #MAKO_OPRPC_ERR_SERVER
.Leea_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Leea_hz_fast:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x5
    ADR_PAGE(x1, SYM(mako_ext_j_healthz))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_healthz))
    mov     x2, #24
    bl      SYM(mako_json_w_raw)
    ldp     x29, x30, [sp], #16
    ret
.Leea_nometh_fast:
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    ret
FN_END mako_oprpc_exec_ext_admin

/* i64 mako_oprpc_exec_opp2p_mutate(u64 mid, const u8 *buf, u64 len, const MakoRpcReq *req,
 *                                  MakoPeerGater *gater, MakoJsonWriter *res_w)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS (-4), -32601, -32602, or -32000.
 * Executes opp2p_{blockPeer,unblockPeer,protectPeer,unprotectPeer}. */
FN_BEGIN mako_oprpc_exec_opp2p_mutate
    ldr     x6, [x3, #RPC_REQ_FLAGS]
    tbz     x6, #1, .Leom_invp_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* peer16 at [sp, #48..64] */
    mov     x19, x0                         /* mid */
    mov     x20, x4                         /* gater */
    mov     x21, x5                         /* res_w */
    mov     x0, x1                          /* buf */
    mov     x4, x2                          /* len */
    ldp     x1, x2, [x3, #RPC_REQ_PARAMS_OFF]
    mov     x3, x4
    add     x4, sp, #48
    bl      SYM(mako_oprpc_parse_peer16_param)
    cbnz    x0, .Leom_ret
    mov     x0, x20
    add     x1, sp, #48
    cmp     x19, #MAKO_OPRPC_P2P_BLOCK_PEER
    b.eq    .Leom_blk
    cmp     x19, #MAKO_OPRPC_P2P_UNBLOCK_PEER
    b.eq    .Leom_unblk
    cmp     x19, #MAKO_OPRPC_P2P_PROTECT_PEER
    b.eq    .Leom_prot
    cmp     x19, #MAKO_OPRPC_P2P_UNPROTECT_PEER
    b.eq    .Leom_unprot
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    b       .Leom_ret
.Leom_blk:
    bl      SYM(mako_gater_block_peer)
    b       .Leom_check
.Leom_unblk:
    bl      SYM(mako_gater_unblock_peer)
    b       .Leom_check
.Leom_prot:
    bl      SYM(mako_gater_protect_peer)
    b       .Leom_check
.Leom_unprot:
    bl      SYM(mako_gater_unprotect_peer)
.Leom_check:
    cbnz    x0, .Leom_srv
    mov     x0, x21
    ADR_PAGE(x1, SYM(mako_ext_j_null))
    ADD_PAGEOFF(x1, SYM(mako_ext_j_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Leom_ret
.Leom_srv:
    mov     x0, #MAKO_OPRPC_ERR_SERVER
.Leom_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Leom_invp_fast:
    mov     x0, #RPC_ERR_INVALID_PARAMS
    ret
FN_END mako_oprpc_exec_opp2p_mutate

/* i64 mako_oprpc_exec_opp2p(u64 mid, const u8 *buf, u64 len, const MakoRpcReq *req,
 *                           OpRpcExtCtx *ext, MakoJsonWriter *res_w)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS (-4), -32601 (disabled), -32602, or -32000. */
FN_BEGIN mako_oprpc_exec_opp2p
    ldr     x6, [x4, #OPRPC_EXT_P2P_EN]
    cbz     x6, .Leop_nometh_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* conn_only at [sp, #64] */
    mov     x19, x1                         /* buf */
    mov     x20, x2                         /* len */
    mov     x21, x3                         /* req */
    mov     x22, x4                         /* ext */
    mov     x23, x5                         /* res_w */
    cmp     x0, #MAKO_OPRPC_P2P_SELF
    b.eq    .Leop_self
    cmp     x0, #MAKO_OPRPC_P2P_PEERS
    b.eq    .Leop_peers
    cmp     x0, #MAKO_OPRPC_P2P_PEER_STATS
    b.eq    .Leop_stats
    cmp     x0, #MAKO_OPRPC_P2P_LIST_BLOCKED
    b.eq    .Leop_list
    ldr     x4, [x22, #OPRPC_EXT_GATER]
    bl      SYM(mako_oprpc_exec_opp2p_mutate)
    b       .Leop_ret
.Leop_self:
    ldr     x7, [x22, #OPRPC_EXT_BASE]
    ldr     x8, [x7, #OPRPC_CTX_CFG]
    mov     x0, x23
    ldr     x1, [x22, #OPRPC_EXT_SELF_ID]
    ldr     x2, [x8, #RCFG_L2_CHAIN_ID]
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_oprpc_write_peer_info)
    b       .Leop_ret
.Leop_peers:
    ldr     x4, [x21, #RPC_REQ_FLAGS]
    tbz     x4, #1, .Leop_invp
    mov     x0, x19
    ldp     x1, x2, [x21, #RPC_REQ_PARAMS_OFF]
    mov     x3, x20
    add     x4, sp, #64
    bl      SYM(mako_oprpc_parse_bool_param)
    cbnz    x0, .Leop_ret
    ldr     x7, [x22, #OPRPC_EXT_BASE]
    ldr     x8, [x7, #OPRPC_CTX_CFG]
    mov     x0, x23
    ldr     x1, [x22, #OPRPC_EXT_PEERS]
    ldr     x2, [x22, #OPRPC_EXT_GATER]
    ldr     x3, [x8, #RCFG_L2_CHAIN_ID]
    ldr     x4, [sp, #64]
    bl      SYM(mako_oprpc_write_peer_dump)
    cmn     x0, #1
    b.eq    .Leop_srv
    b       .Leop_ret
.Leop_stats:
    mov     x0, x23
    ldr     x1, [x22, #OPRPC_EXT_PEERS]
    ldr     x2, [x22, #OPRPC_EXT_GATER]
    bl      SYM(mako_oprpc_write_peer_stats)
    cmn     x0, #1
    b.eq    .Leop_srv
    b       .Leop_ret
.Leop_list:
    mov     x0, x23
    ldr     x1, [x22, #OPRPC_EXT_GATER]
    bl      SYM(mako_oprpc_write_blocked_list)
    cmn     x0, #1
    b.eq    .Leop_srv
    b       .Leop_ret
.Leop_invp:
    mov     x0, #RPC_ERR_INVALID_PARAMS
    b       .Leop_ret
.Leop_srv:
    mov     x0, #MAKO_OPRPC_ERR_SERVER
.Leop_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Leop_nometh_fast:
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    ret
FN_END mako_oprpc_exec_opp2p

/* i64 mako_oprpc_dispatch_ext(u64 mid, const u8 *buf, u64 len, const MakoRpcReq *req,
 *                             OpRpcExtCtx *ext, MakoJsonWriter *res_w) -> i64.
 * Routes method_id 1..20 to optimism_*, core admin_*, healthz/ext-admin, or opp2p_*. */
FN_BEGIN mako_oprpc_dispatch_ext
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x0, #MAKO_OPRPC_SAFE_HEAD_AT_L1
    b.ls    .Lde_opt
    cmp     x0, #MAKO_OPRPC_ADMIN_STOP_SEQ
    b.ls    .Lde_adm
    cmp     x0, #MAKO_OPRPC_ADMIN_OVERRIDE_LEADER
    b.ls    .Lde_eadm
    bl      SYM(mako_oprpc_exec_opp2p)
    b       .Lde_ret
.Lde_opt:
    ldr     x4, [x4, #OPRPC_EXT_BASE]
    bl      SYM(mako_oprpc_exec_optimism)
    b       .Lde_ret
.Lde_adm:
    ldr     x4, [x4, #OPRPC_EXT_BASE]
    bl      SYM(mako_oprpc_exec_admin)
    b       .Lde_ret
.Lde_eadm:
    bl      SYM(mako_oprpc_exec_ext_admin)
.Lde_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_oprpc_dispatch_ext

/* i64 mako_oprpc_handle_request_ext(OpRpcExtCtx *ext, const u8 *req_buf, u64 req_len,
 *                                   u8 *resp_buf, u64 resp_cap, u8 *scratch, u64 scratch_cap)
 *   -> response bytes written (>= 0) or MAKO_ERR_BOUNDS (-4).
 * Unified JSON-RPC 2.0 server across all 20 OP Stack consensus RPC methods. */
FN_BEGIN mako_oprpc_handle_request_ext
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* req[64]=[sp,#80..144], resp_w[24]=[sp,#144..168], res_w[24]=[sp,#168..192] */
    mov     x19, x0                         /* ext */
    mov     x20, x1                         /* req_buf */
    mov     x21, x2                         /* req_len */
    mov     x22, x5                         /* scratch */
    mov     x23, x6                         /* scratch_cap */
    add     x0, sp, #144
    mov     x1, x3                          /* resp_buf */
    mov     x2, x4                          /* resp_cap */
    bl      SYM(mako_json_w_init)
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_rpc_is_batch)
    tbnz    x0, #63, .Lhre_err_noid
    cbnz    x0, .Lhre_invreq_noid
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    add     x3, sp, #80
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Lhre_err_noid
    ldp     x24, x25, [sp, #(80 + RPC_REQ_ID_OFF)]
    ldr     x4, [sp, #(80 + RPC_REQ_FLAGS)]
    add     x24, x20, x24                   /* id_ptr */
    tst     x4, #RPC_FLAG_HAS_ID
    csel    x25, x25, xzr, ne               /* id_len = 0 if omitted */
    ldp     x0, x1, [sp, #(80 + RPC_REQ_METHOD_OFF)]
    add     x0, x20, x0
    bl      SYM(mako_oprpc_route_method_ext)
    tbnz    x0, #63, .Lhre_nometh
    mov     x26, x0                         /* mid 1..20 */
    add     x0, sp, #168
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_json_w_init)
    mov     x0, x26
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #80
    mov     x4, x19
    add     x5, sp, #168
    bl      SYM(mako_oprpc_dispatch_ext)
    cmn     x0, #4                          /* MAKO_ERR_BOUNDS -> propagate */
    b.eq    .Lhre_ret
    cbnz    x0, .Lhre_err_id
    add     x0, sp, #144
    mov     x1, x24
    mov     x2, x25
    mov     x3, x22
    ldr     x4, [sp, #(168 + JSON_W_LEN)]
    bl      SYM(mako_rpc_write_result)
    cbnz    x0, .Lhre_ret
    ldr     x0, [sp, #(144 + JSON_W_LEN)]
    b       .Lhre_ret
.Lhre_nometh:
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    b       .Lhre_err_id
.Lhre_invreq_noid:
    mov     x0, #RPC_ERR_INVALID_REQ
.Lhre_err_noid:
    mov     x24, #0
    mov     x25, #0
.Lhre_err_id:
    mov     x3, x0
    add     x0, sp, #144
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_rpc_write_error)
    cbnz    x0, .Lhre_ret
    ldr     x0, [sp, #(144 + JSON_W_LEN)]
.Lhre_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_oprpc_handle_request_ext

/* u64 mako_cnode_init_rpc_ext(ConsensusNode *n, OpRpcExtCtx *ext, MakoPeerGater *gater,
 *                             const u8 self_id[16], u64 cond_en) -> MAKO_OK (0).
 * Wires ConsensusNode (rpc_ctx, peers, seq, cfg) + MakoPeerGater into OpRpcExtCtx. */
FN_BEGIN mako_cnode_init_rpc_ext
    add     x5, x0, #CNODE_RPC_CTX
    add     x6, x0, #CNODE_PEERS
    cmp     x4, #0
    cset    x7, ne                          /* normalize cond_en to 0|1 */
    mov     x8, #1                          /* p2p_en = 1 */
    stp     x5, x6, [x1, #OPRPC_EXT_BASE]
    stp     x2, x3, [x1, #OPRPC_EXT_GATER]
    stp     x7, xzr, [x1, #OPRPC_EXT_COND_EN]
    stp     x8, x0, [x1, #OPRPC_EXT_P2P_EN]
    mov     x0, #MAKO_OK
    ret
FN_END mako_cnode_init_rpc_ext

/* i64 mako_cnode_handle_rpc_ext(ConsensusNode *n, OpRpcExtCtx *ext, const u8 *req_buf,
 *                               u64 req_len, u8 *resp_buf, u64 resp_cap, u8 *scratch,
 *                               u64 scratch_cap) -> response bytes (>= 0) or < 0.
 * Syncs n->admin_en into n->rpc_ctx.admin_en and serves all 20 consensus RPC methods. */
FN_BEGIN mako_cnode_handle_rpc_ext
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x8, [x0, #CNODE_ADMIN_EN]
    add     x9, x0, #CNODE_RPC_CTX
    str     x8, [x9, #OPRPC_CTX_ADMIN_EN]
    mov     x0, x1                          /* ext */
    mov     x1, x2                          /* req_buf */
    mov     x2, x3                          /* req_len */
    mov     x3, x4                          /* resp_buf */
    mov     x4, x5                          /* resp_cap */
    mov     x5, x6                          /* scratch */
    mov     x6, x7                          /* scratch_cap */
    bl      SYM(mako_oprpc_handle_request_ext)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_cnode_handle_rpc_ext
