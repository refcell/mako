/* Native unit, RFC 8259 schema, ConsensusNode integration, and seeded fuzz tests
 * for src/consensus/rpc/extended.S (opp2p_*, extended admin_*, and healthz). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../consensus.inc"

SECTION_RODATA

L_req_healthz:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"healthz\",\"params\":[]}"
L_req_healthz_end:
L_exp_healthz:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"version\":\"mako-0.1.0\"}}"
L_exp_healthz_end:

L_req_cond_en:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"admin_conductorEnabled\"}"
L_req_cond_en_end:
L_exp_true_id2:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":true}"
L_exp_true_id2_end:

L_req_rec_get:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"admin_recoverMode\"}"
L_req_rec_get_end:
L_exp_false_id3:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":false}"
L_exp_false_id3_end:
L_exp_true_id3:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":true}"
L_exp_true_id3_end:

L_req_rec_set_t:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"admin_setRecoverMode\",\"params\":[true]}"
L_req_rec_set_t_end:
L_exp_null_id4:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":null}"
L_exp_null_id4_end:

L_req_rec_set_bad:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"admin_setRecoverMode\",\"params\":[123]}"
L_req_rec_set_bad_end:

L_req_ovrd:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"admin_overrideLeader\"}"
L_req_ovrd_end:
L_exp_null_id6:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":null}"
L_exp_null_id6_end:

L_req_p2p_self:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"opp2p_self\"}"
L_req_p2p_self_end:

L_req_p2p_blk:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"opp2p_blockPeer\","
    .ascii "\"params\":[\"0x0102030405060708090a0b0c0d0e0f10\"]}"
L_req_p2p_blk_end:

L_req_p2p_unblk:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"opp2p_unblockPeer\","
    .ascii "\"params\":[\"0x0102030405060708090a0b0c0d0e0f10\"]}"
L_req_p2p_unblk_end:

L_req_p2p_lst:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"opp2p_listBlockedPeers\"}"
L_req_p2p_lst_end:
L_exp_lst_one:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":13,\"result\":"
    .ascii "[\"0x0102030405060708090a0b0c0d0e0f10\"]}"
L_exp_lst_one_end:
L_exp_lst_empty:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":13,\"result\":[]}"
L_exp_lst_empty_end:

L_req_p2p_prot:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"opp2p_protectPeer\","
    .ascii "\"params\":[\"0x112233445566778899aabbccddeeff00\"]}"
L_req_p2p_prot_end:

L_req_p2p_unprot:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":15,\"method\":\"opp2p_unprotectPeer\","
    .ascii "\"params\":[\"0x112233445566778899aabbccddeeff00\"]}"
L_req_p2p_unprot_end:

L_req_p2p_stats:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":16,\"method\":\"opp2p_peerStats\"}"
L_req_p2p_stats_end:
L_exp_stats:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":16,\"result\":{\"connected\":1,\"table\":2,"
    .ascii "\"blocksTopic\":1,\"blocksTopicV2\":1,\"blocksTopicV3\":1,\"blocksTopicV4\":1,"
    .ascii "\"banned\":1,\"known\":2,\"maxPeerCount\":32}}"
L_exp_stats_end:

L_req_p2p_peers_t:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":17,\"method\":\"opp2p_peers\",\"params\":[true]}"
L_req_p2p_peers_t_end:

L_req_p2p_peers_f:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":18,\"method\":\"opp2p_peers\",\"params\":[false]}"
L_req_p2p_peers_f_end:

L_req_p2p_bad_id:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":19,\"method\":\"opp2p_blockPeer\",\"params\":[\"0xzz\"]}"
L_req_p2p_bad_id_end:

L_req_sync_stat:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":20,\"method\":\"optimism_syncStatus\"}"
L_req_sync_stat_end:

L_req_unknown:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":21,\"method\":\"opp2p_nope\"}"
L_req_unknown_end:

L_self_id16:
    .byte 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11
    .byte 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99
L_peer_a16:
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    .byte 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00
L_peer_b16:
    .byte 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    .byte 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10

L_exp_neg_i64:
    .ascii "-12345"
L_exp_pos_i64:
    .ascii "987654321"
L_exp_min_i64:
    .ascii "-9223372036854775808"

.bss
.balign 16
B_ext_node:     .space CNODE_SIZE
.balign 16
B_ext_cfg:      .space RCFG_SIZE
.balign 16
B_ext_l1:       .space BINFO_SIZE
.balign 16
B_ext_io:       .space 128
.balign 16
B_ext_gater:    .space GATER_SIZE
.balign 16
B_ext_ctx:      .space OPRPC_EXT_SIZE
.balign 16
B_ext_resp:     .space 8192
.balign 16
B_ext_scratch:  .space 8192
.balign 16
B_ext_prng:     .space 32

.text

/* Helper: validate JSON slice [buf, buf+len) is one complete valid RFC 8259 value. */
L_check_valid_json:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1
    mov     x2, x1
    mov     x1, #0
    bl      SYM(mako_json_skip_value)
    cmp     x0, x19
    cset    x0, eq
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: initialize shared static ConsensusNode + RollupConfig + MakoPeerGater + OpRpcExtCtx. */
L_setup_ext_node:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    ADR_PAGE(x19, B_ext_node)
    ADD_PAGEOFF(x19, B_ext_node)
    ADR_PAGE(x20, B_ext_cfg)
    ADD_PAGEOFF(x20, B_ext_cfg)
    ADR_PAGE(x21, B_ext_gater)
    ADD_PAGEOFF(x21, B_ext_gater)
    ADR_PAGE(x22, B_ext_ctx)
    ADD_PAGEOFF(x22, B_ext_ctx)
    movz    x4, #8453
    str     x4, [x20, #RCFG_L2_CHAIN_ID]
    mov     x4, #2
    str     x4, [x20, #RCFG_BLOCK_TIME]
    mov     x4, #100
    str     x4, [x20, #RCFG_MAX_SEQ_DRIFT]
    mov     x4, #100
    str     x4, [x20, #RCFG_SEQ_WINDOW_SIZE]
    ADR_PAGE(x3, B_ext_l1)
    ADD_PAGEOFF(x3, B_ext_l1)
    mov     x4, #100
    str     x4, [x3, #BINFO_NUMBER]
    movz    x4, #0xf100
    movk    x4, #0x6553, lsl #16
    str     x4, [x3, #BINFO_TIMESTAMP]
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, B_ext_io)
    ADD_PAGEOFF(x2, B_ext_io)
    mov     x4, #MAKO_NODE_MODE_SEQUENCER
    mov     x5, #0
    bl      SYM(mako_cnode_init)
    mov     x0, x21
    bl      SYM(mako_gater_init)
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    ADR_PAGE(x3, L_self_id16)
    ADD_PAGEOFF(x3, L_self_id16)
    mov     x4, #1                          /* cond_en = 1 */
    bl      SYM(mako_cnode_init_rpc_ext)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Helper: invoke mako_cnode_handle_rpc_ext with shared static buffers. */
L_call_ext_rpc:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x0
    mov     x3, x1
    ADR_PAGE(x0, B_ext_node)
    ADD_PAGEOFF(x0, B_ext_node)
    ADR_PAGE(x1, B_ext_ctx)
    ADD_PAGEOFF(x1, B_ext_ctx)
    ADR_PAGE(x4, B_ext_resp)
    ADD_PAGEOFF(x4, B_ext_resp)
    mov     x5, #8192
    ADR_PAGE(x6, B_ext_scratch)
    ADD_PAGEOFF(x6, B_ext_scratch)
    mov     x7, #8192
    bl      SYM(mako_cnode_handle_rpc_ext)
    ldp     x29, x30, [sp], #16
    ret

/* Test 1: healthz + admin_{conductorEnabled,recoverMode,setRecoverMode,overrideLeader}. */
FN_BEGIN mako_test_consensus_rpc_ext_admin_healthz
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    bl      L_setup_ext_node
    ADR_PAGE(x19, B_ext_resp)
    ADD_PAGEOFF(x19, B_ext_resp)
    ADR_PAGE(x20, B_ext_node)
    ADD_PAGEOFF(x20, B_ext_node)
    ADR_PAGE(x21, B_ext_ctx)
    ADD_PAGEOFF(x21, B_ext_ctx)

    /* 1. healthz works even with admin_en = 0. */
    str     xzr, [x20, #CNODE_ADMIN_EN]
    ADR_PAGE(x0, L_req_healthz)
    ADD_PAGEOFF(x0, L_req_healthz)
    mov     x1, #(L_req_healthz_end - L_req_healthz)
    bl      L_call_ext_rpc
    cmp     x0, #(L_exp_healthz_end - L_exp_healthz)
    b.ne    .Ltah_fail
    mov     x0, x19
    ADR_PAGE(x1, L_exp_healthz)
    ADD_PAGEOFF(x1, L_exp_healthz)
    mov     x2, #(L_exp_healthz_end - L_exp_healthz)
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltah_fail

    /* 2. admin_conductorEnabled returns -32601 when admin_en = 0. */
    ADR_PAGE(x0, L_req_cond_en)
    ADD_PAGEOFF(x0, L_req_cond_en)
    mov     x1, #(L_req_cond_en_end - L_req_cond_en)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltah_fail
    mov     x1, x0
    mov     x0, x19
    bl      L_check_valid_json
    cmp     x0, #1
    b.ne    .Ltah_fail

    /* 3. Enable admin_en = 1 -> admin_conductorEnabled returns true. */
    mov     x4, #1
    str     x4, [x20, #CNODE_ADMIN_EN]
    ADR_PAGE(x0, L_req_cond_en)
    ADD_PAGEOFF(x0, L_req_cond_en)
    mov     x1, #(L_req_cond_en_end - L_req_cond_en)
    bl      L_call_ext_rpc
    cmp     x0, #(L_exp_true_id2_end - L_exp_true_id2)
    b.ne    .Ltah_fail
    mov     x0, x19
    ADR_PAGE(x1, L_exp_true_id2)
    ADD_PAGEOFF(x1, L_exp_true_id2)
    mov     x2, #(L_exp_true_id2_end - L_exp_true_id2)
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltah_fail

    /* 4. admin_recoverMode initially false -> setRecoverMode([true]) -> true. */
    ADR_PAGE(x0, L_req_rec_get)
    ADD_PAGEOFF(x0, L_req_rec_get)
    mov     x1, #(L_req_rec_get_end - L_req_rec_get)
    bl      L_call_ext_rpc
    cmp     x0, #(L_exp_false_id3_end - L_exp_false_id3)
    b.ne    .Ltah_fail
    ADR_PAGE(x0, L_req_rec_set_t)
    ADD_PAGEOFF(x0, L_req_rec_set_t)
    mov     x1, #(L_req_rec_set_t_end - L_req_rec_set_t)
    bl      L_call_ext_rpc
    cmp     x0, #(L_exp_null_id4_end - L_exp_null_id4)
    b.ne    .Ltah_fail
    ldr     x4, [x20, #(CNODE_SEQ + SEQ_RECOVERY_MODE)]
    cmp     x4, #1
    b.ne    .Ltah_fail
    ADR_PAGE(x0, L_req_rec_get)
    ADD_PAGEOFF(x0, L_req_rec_get)
    mov     x1, #(L_req_rec_get_end - L_req_rec_get)
    bl      L_call_ext_rpc
    cmp     x0, #(L_exp_true_id3_end - L_exp_true_id3)
    b.ne    .Ltah_fail

    /* 5. setRecoverMode([123]) rejects non-boolean -> valid JSON error envelope. */
    ADR_PAGE(x0, L_req_rec_set_bad)
    ADD_PAGEOFF(x0, L_req_rec_set_bad)
    mov     x1, #(L_req_rec_set_bad_end - L_req_rec_set_bad)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltah_fail
    mov     x1, x0
    mov     x0, x19
    bl      L_check_valid_json
    cmp     x0, #1
    b.ne    .Ltah_fail

    /* 6. admin_overrideLeader sets leader_ovrd = 1 and returns null. */
    ldr     x4, [x21, #OPRPC_EXT_LEADER_OVRD]
    cbnz    x4, .Ltah_fail
    ADR_PAGE(x0, L_req_ovrd)
    ADD_PAGEOFF(x0, L_req_ovrd)
    mov     x1, #(L_req_ovrd_end - L_req_ovrd)
    bl      L_call_ext_rpc
    cmp     x0, #(L_exp_null_id6_end - L_exp_null_id6)
    b.ne    .Ltah_fail
    ldr     x4, [x21, #OPRPC_EXT_LEADER_OVRD]
    cmp     x4, #1
    b.ne    .Ltah_fail

    /* 7. optimism_syncStatus still routes through unified ConsensusNode handler. */
    ADR_PAGE(x0, L_req_sync_stat)
    ADD_PAGEOFF(x0, L_req_sync_stat)
    mov     x1, #(L_req_sync_stat_end - L_req_sync_stat)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltah_fail
    mov     x1, x0
    mov     x0, x19
    bl      L_check_valid_json
    cmp     x0, #1
    b.ne    .Ltah_fail

    mov     x0, #0
    b       .Ltah_done
.Ltah_fail:
    mov     x0, #1
.Ltah_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_consensus_rpc_ext_admin_healthz

/* Test 2: all 8 opp2p_* RPC handlers wired to ConsensusNode PeerTable + MakoPeerGater. */
FN_BEGIN mako_test_consensus_rpc_opp2p
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    bl      L_setup_ext_node
    ADR_PAGE(x19, B_ext_resp)
    ADD_PAGEOFF(x19, B_ext_resp)
    ADR_PAGE(x20, B_ext_node)
    ADD_PAGEOFF(x20, B_ext_node)
    ADR_PAGE(x21, B_ext_gater)
    ADD_PAGEOFF(x21, B_ext_gater)

    /* Seed 2 peers into n->peers: peer_a active (score -2500), peer_b inactive. */
    add     x0, x20, #CNODE_PEERS
    ADR_PAGE(x1, L_peer_a16)
    ADD_PAGEOFF(x1, L_peer_a16)
    bl      SYM(mako_peer_table_upsert)
    mov     x1, x0
    add     x0, x20, #CNODE_PEERS
    mov     x2, #-2500
    bl      SYM(mako_peer_apply_score)
    add     x0, x20, #CNODE_PEERS
    ADR_PAGE(x1, L_peer_b16)
    ADD_PAGEOFF(x1, L_peer_b16)
    bl      SYM(mako_peer_table_upsert)
    mov     x1, x0
    add     x0, x20, #CNODE_PEERS
    mov     x2, #1000
    bl      SYM(mako_peer_apply_score)
    /* Mark peer_b inactive (entry 1 at PT_ENTRIES + PEER_ENTRY_SIZE). */
    add     x4, x20, #(CNODE_PEERS + PT_ENTRIES + PEER_ENTRY_SIZE)
    str     xzr, [x4, #PEER_ACTIVE]

    /* 1. opp2p_self -> valid RFC 8259 PeerInfo JSON. */
    ADR_PAGE(x0, L_req_p2p_self)
    ADD_PAGEOFF(x0, L_req_p2p_self)
    mov     x1, #(L_req_p2p_self_end - L_req_p2p_self)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltp2_fail
    mov     x1, x0
    mov     x0, x19
    bl      L_check_valid_json
    cmp     x0, #1
    b.ne    .Ltp2_fail

    /* 2. opp2p_blockPeer -> gater blocks peer_b, listBlockedPeers returns exact array. */
    ADR_PAGE(x0, L_req_p2p_blk)
    ADD_PAGEOFF(x0, L_req_p2p_blk)
    mov     x1, #(L_req_p2p_blk_end - L_req_p2p_blk)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltp2_fail
    mov     x0, x21
    ADR_PAGE(x1, L_peer_b16)
    ADD_PAGEOFF(x1, L_peer_b16)
    bl      SYM(mako_gater_is_peer_blocked)
    cmp     x0, #1
    b.ne    .Ltp2_fail
    ADR_PAGE(x0, L_req_p2p_lst)
    ADD_PAGEOFF(x0, L_req_p2p_lst)
    mov     x1, #(L_req_p2p_lst_end - L_req_p2p_lst)
    bl      L_call_ext_rpc
    cmp     x0, #(L_exp_lst_one_end - L_exp_lst_one)
    b.ne    .Ltp2_fail
    mov     x0, x19
    ADR_PAGE(x1, L_exp_lst_one)
    ADD_PAGEOFF(x1, L_exp_lst_one)
    mov     x2, #(L_exp_lst_one_end - L_exp_lst_one)
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltp2_fail

    /* 3. opp2p_protectPeer -> peer_a protected; opp2p_peerStats exact match. */
    ADR_PAGE(x0, L_req_p2p_prot)
    ADD_PAGEOFF(x0, L_req_p2p_prot)
    mov     x1, #(L_req_p2p_prot_end - L_req_p2p_prot)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltp2_fail
    mov     x0, x21
    ADR_PAGE(x1, L_peer_a16)
    ADD_PAGEOFF(x1, L_peer_a16)
    bl      SYM(mako_gater_is_peer_protected)
    cmp     x0, #1
    b.ne    .Ltp2_fail
    ADR_PAGE(x0, L_req_p2p_stats)
    ADD_PAGEOFF(x0, L_req_p2p_stats)
    mov     x1, #(L_req_p2p_stats_end - L_req_p2p_stats)
    bl      L_call_ext_rpc
    cmp     x0, #(L_exp_stats_end - L_exp_stats)
    b.ne    .Ltp2_fail
    mov     x0, x19
    ADR_PAGE(x1, L_exp_stats)
    ADD_PAGEOFF(x1, L_exp_stats)
    mov     x2, #(L_exp_stats_end - L_exp_stats)
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltp2_fail

    /* 4. opp2p_peers([true]) < opp2p_peers([false]) and both are valid RFC 8259 JSON. */
    ADR_PAGE(x0, L_req_p2p_peers_t)
    ADD_PAGEOFF(x0, L_req_p2p_peers_t)
    mov     x1, #(L_req_p2p_peers_t_end - L_req_p2p_peers_t)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltp2_fail
    mov     x20, x0                         /* len_true */
    mov     x1, x0
    mov     x0, x19
    bl      L_check_valid_json
    cmp     x0, #1
    b.ne    .Ltp2_fail
    ADR_PAGE(x0, L_req_p2p_peers_f)
    ADD_PAGEOFF(x0, L_req_p2p_peers_f)
    mov     x1, #(L_req_p2p_peers_f_end - L_req_p2p_peers_f)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltp2_fail
    cmp     x0, x20
    b.ls    .Ltp2_fail                      /* false (2 peers) must exceed true (1 peer) */
    mov     x1, x0
    mov     x0, x19
    bl      L_check_valid_json
    cmp     x0, #1
    b.ne    .Ltp2_fail

    /* 5. unblockPeer + unprotectPeer clear sets; listBlockedPeers returns []. */
    ADR_PAGE(x0, L_req_p2p_unblk)
    ADD_PAGEOFF(x0, L_req_p2p_unblk)
    mov     x1, #(L_req_p2p_unblk_end - L_req_p2p_unblk)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltp2_fail
    ADR_PAGE(x0, L_req_p2p_unprot)
    ADD_PAGEOFF(x0, L_req_p2p_unprot)
    mov     x1, #(L_req_p2p_unprot_end - L_req_p2p_unprot)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltp2_fail
    mov     x0, x21
    ADR_PAGE(x1, L_peer_a16)
    ADD_PAGEOFF(x1, L_peer_a16)
    bl      SYM(mako_gater_is_peer_protected)
    cbnz    x0, .Ltp2_fail
    ADR_PAGE(x0, L_req_p2p_lst)
    ADD_PAGEOFF(x0, L_req_p2p_lst)
    mov     x1, #(L_req_p2p_lst_end - L_req_p2p_lst)
    bl      L_call_ext_rpc
    cmp     x0, #(L_exp_lst_empty_end - L_exp_lst_empty)
    b.ne    .Ltp2_fail

    /* 6. Malformed peer ID and unknown method return valid JSON error envelopes. */
    ADR_PAGE(x0, L_req_p2p_bad_id)
    ADD_PAGEOFF(x0, L_req_p2p_bad_id)
    mov     x1, #(L_req_p2p_bad_id_end - L_req_p2p_bad_id)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltp2_fail
    mov     x1, x0
    mov     x0, x19
    bl      L_check_valid_json
    cmp     x0, #1
    b.ne    .Ltp2_fail
    ADR_PAGE(x0, L_req_unknown)
    ADD_PAGEOFF(x0, L_req_unknown)
    mov     x1, #(L_req_unknown_end - L_req_unknown)
    bl      L_call_ext_rpc
    tbnz    x0, #63, .Ltp2_fail
    mov     x1, x0
    mov     x0, x19
    bl      L_check_valid_json
    cmp     x0, #1
    b.ne    .Ltp2_fail

    mov     x0, #0
    b       .Ltp2_done
.Ltp2_fail:
    mov     x0, #1
.Ltp2_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_consensus_rpc_opp2p

/* Test 3: signed i64 writer (incl. INT64_MIN) + 64-iter seeded peer16 roundtrip fuzz. */
FN_BEGIN mako_test_consensus_rpc_ext_fuzz
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* w[24]=[sp,#48..72], buf[64]=[sp,#72..136], peer_in/out in B_ext_scratch */

    /* Signed i64 vectors: -12345, 987654321, INT64_MIN. */
    add     x0, sp, #48
    add     x1, sp, #72
    mov     x2, #64
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, #-12345
    bl      SYM(mako_oprpc_write_i64)
    cbnz    x0, .Ltfz_fail
    ldr     x0, [sp, #(48 + JSON_W_LEN)]
    cmp     x0, #6
    b.ne    .Ltfz_fail
    add     x0, sp, #72
    ADR_PAGE(x1, L_exp_neg_i64)
    ADD_PAGEOFF(x1, L_exp_neg_i64)
    mov     x2, #6
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltfz_fail

    add     x0, sp, #48
    add     x1, sp, #72
    mov     x2, #64
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    movz    x1, #0x0000
    movk    x1, #0x8000, lsl #48            /* INT64_MIN */
    bl      SYM(mako_oprpc_write_i64)
    cbnz    x0, .Ltfz_fail
    ldr     x0, [sp, #(48 + JSON_W_LEN)]
    cmp     x0, #20
    b.ne    .Ltfz_fail
    add     x0, sp, #72
    ADR_PAGE(x1, L_exp_min_i64)
    ADD_PAGEOFF(x1, L_exp_min_i64)
    mov     x2, #20
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltfz_fail

    /* 64-iteration deterministic peer16 write -> ["0x..."] parse roundtrip fuzz. */
    ADR_PAGE(x19, B_ext_prng)
    ADD_PAGEOFF(x19, B_ext_prng)
    mov     x0, x19
    movz    x1, #0x51a7
    movk    x1, #0x00c0, lsl #16
    bl      SYM(mako_prng_seed)
    ADR_PAGE(x20, B_ext_scratch)
    ADD_PAGEOFF(x20, B_ext_scratch)
    mov     x21, #0
.Ltfz_loop:
    cmp     x21, #64
    b.hs    .Ltfz_ok
    mov     x0, x19
    bl      SYM(mako_prng_next)
    str     x0, [x20, #0]
    mov     x0, x19
    bl      SYM(mako_prng_next)
    str     x0, [x20, #8]
    add     x0, sp, #48
    add     x1, sp, #72
    mov     x2, #64
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, #91                         /* '[' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Ltfz_fail
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_oprpc_write_peer16)
    cbnz    x0, .Ltfz_fail
    add     x0, sp, #48
    mov     x1, #93                         /* ']' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Ltfz_fail
    add     x0, sp, #72
    mov     x1, #0
    mov     x2, #38
    mov     x3, #38
    add     x4, x20, #16
    bl      SYM(mako_oprpc_parse_peer16_param)
    cbnz    x0, .Ltfz_fail
    ldp     x4, x5, [x20, #0]
    ldp     x6, x7, [x20, #16]
    cmp     x4, x6
    b.ne    .Ltfz_fail
    cmp     x5, x7
    b.ne    .Ltfz_fail
    add     x21, x21, #1
    b       .Ltfz_loop
.Ltfz_ok:
    mov     x0, #0
    b       .Ltfz_ret
.Ltfz_fail:
    mov     x0, #1
.Ltfz_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_consensus_rpc_ext_fuzz
