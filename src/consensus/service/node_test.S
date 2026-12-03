/* Deterministic Simulation (DST) & E2E tests for unified ConsensusNode service.
 * Covers: 200 ms sequencer slot/150 ms seal over IoVtable, real secp256k1 P2P gossip auth
 * + peer graylisting + anti-replay, L1 DA derivation -> SafeDb -> finality -> JSON-RPC 2.0,
 * L1 reorg detection + atomic coordinated reset, and 128-step seeded PRNG DST fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

SECTION_RODATA
/* JSON-RPC 2.0 request vectors. */
L_rpc_sync:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"optimism_syncStatus\"}"
L_rpc_sync_end:
L_rpc_safe11:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":"
    .ascii "\"optimism_safeHeadAtL1Block\",\"params\":[\"0xb\"]}"
L_rpc_safe11_end:
L_rpc_admin_act:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"admin_sequencerActive\"}"
L_rpc_admin_act_end:
L_rpc_exp_true:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":true}"
L_rpc_exp_true_end:
L_rpc_exp_nometh:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"error\":"
    .ascii "{\"code\":-32601,\"message\":\"Method not found\"}}"
L_rpc_exp_nometh_end:
L_rpc_exp_sync_pfx:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"current_l1\":"
L_rpc_exp_sync_pfx_end:
L_rpc_exp_safe_pfx:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"l1Block\":{\"hash\":"
L_rpc_exp_safe_pfx_end:

.align 3
/* Deterministic secp256k1 private key (scalar = 7) & RFC-style nonce k (scalar = 11). */
L_priv32:
    .quad 0, 0, 0
    .byte 0, 0, 0, 0, 0, 0, 0, 7
L_k32:
    .quad 0, 0, 0
    .byte 0, 0, 0, 0, 0, 0, 0, 11

/* Small payload bytes for P2P gossip envelope test. */
L_p2p_payload:
    .ascii "mako-l2-unsafe-payload-v1"
L_p2p_payload_end:

/* Zlib stored-block header (0x78 0x01) + dummy RLP SingleBatch builder scratch. */

.data
.align 4
/* Deterministic simulator clock backing IoVtable.clock_ns. */
L_sim_clock_ns:
    .quad 0
L_sim_io:
    .space IO_VT_SIZE, 0
L_cfg:
    .space RCFG_SIZE, 0
L_l1_10:
    .space BINFO_SIZE, 0
L_l1_11:
    .space BINFO_SIZE, 0
L_l1_12_reorg:
    .space BINFO_SIZE, 0
L_l2_1:
    .space L2BINFO_SIZE, 0
L_l2_2:
    .space L2BINFO_SIZE, 0
L_signer_addr:
    .space 24, 0
L_peer_a:
    .quad 0x1122334455667788, 0x99aabbccddeeff00
L_peer_b:
    .quad 0xdeadbeefcafebabe, 0x0102030405060708
L_env_raw:
    .space 256, 0
L_env_comp:
    .space 256, 0
L_env_decomp:
    .space 256, 0
L_rlp_batch:
    .space 256, 0
L_comp_ch:
    .space 256, 0
L_frame_v0:
    .space 320, 0
L_decomp_rlp:
    .space 256, 0
L_derived_sb:
    .space SBATCH_SIZE, 0
L_rpc_resp:
    .space 4096, 0
L_rpc_scratch:
    .space 4096, 0
L_prng:
    .space 32, 0
L_fuzz_l1:
    .space BINFO_SIZE, 0
L_fuzz_l2:
    .space L2BINFO_SIZE, 0

.align 4
L_seq_node:
    .space CNODE_SIZE, 0
.align 4
L_val_node:
    .space CNODE_SIZE, 0

.text

/* u64 L_sim_clock_cb(void *ctx) -> *(u64 *)ctx. */
L_sim_clock_cb:
    ldr     x0, [x0]
    ret

/* Helper: L_bytes_eq(a, b, len) -> 1 if equal else 0. */
L_bytes_eq:
    mov     x3, #0
.Lbe_lp:
    cmp     x3, x2
    b.hs    .Lbe_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lbe_no
    add     x3, x3, #1
    b       .Lbe_lp
.Lbe_yes:
    mov     x0, #1
    ret
.Lbe_no:
    mov     x0, #0
    ret

/* Helper: L_snappy_encode_lit(dst, src, len) -> comp_len (for len in 1..60). */
L_snappy_encode_lit:
    /* For len <= 127, varint(len) is 1 byte, then literal tag ((len - 1) << 2) for len <= 60;
     * for 61..127 use extended 1-byte literal tag (60 << 2) followed by (len - 1). */
    strb    w2, [x0, #0]                    /* declared length varint */
    cmp     x2, #60
    b.hi    .Lsel_ext
    sub     x3, x2, #1
    lsl     x3, x3, #2
    strb    w3, [x0, #1]
    mov     x4, #2
    b       .Lsel_copy
.Lsel_ext:
    mov     x3, #(60 << 2)
    strb    w3, [x0, #1]
    sub     x3, x2, #1
    strb    w3, [x0, #2]
    mov     x4, #3
.Lsel_copy:
    mov     x5, #0
.Lsel_lp:
    cmp     x5, x2
    b.hs    .Lsel_done
    ldrb    w6, [x1, x5]
    add     x7, x4, x5
    strb    w6, [x0, x7]
    add     x5, x5, #1
    b       .Lsel_lp
.Lsel_done:
    add     x0, x4, x2
    ret

/* Helper: L_adler32(data, len) -> adler32 (u32). */
L_adler32:
    mov     x2, #1                          /* s1 */
    mov     x3, #0                          /* s2 */
    mov     x4, #0
    movz    x5, #65521
.Ladl_lp:
    cmp     x4, x1
    b.hs    .Ladl_done
    ldrb    w6, [x0, x4]
    add     x2, x2, x6
    udiv    x7, x2, x5
    msub    x2, x7, x5, x2
    add     x3, x3, x2
    udiv    x7, x3, x5
    msub    x3, x7, x5, x3
    add     x4, x4, #1
    b       .Ladl_lp
.Ladl_done:
    lsl     x3, x3, #16
    orr     x0, x3, x2
    ret

/* Helper: L_init_fixtures() -> sets up RollupConfig, L1/L2 blocks, IoVtable, signer. */
L_init_fixtures:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Wire deterministic IoVtable clock. */
    ADR_PAGE(x0, L_sim_io)
    ADD_PAGEOFF(x0, L_sim_io)
    ADR_PAGE(x1, L_sim_clock_ns)
    ADD_PAGEOFF(x1, L_sim_clock_ns)
    ADR_PAGE(x2, L_sim_clock_cb)
    ADD_PAGEOFF(x2, L_sim_clock_cb)
    str     x1, [x0, #IO_VT_CTX]
    str     x2, [x0, #IO_VT_CLOCK_NS]
    /* RollupConfig: genesis L1=10, L2=0, genesis_time=1000, block_time=2, drift=600,
     * seq_window=3600, ch_timeout=300, l1_cid=1, l2_cid=8453; forks unset (-1). */
    ADR_PAGE(x19, L_cfg)
    ADD_PAGEOFF(x19, L_cfg)
    mov     x1, #0x10
    str     x1, [x19, #RCFG_GENESIS_L1_HASH]
    mov     x1, #10
    str     x1, [x19, #RCFG_GENESIS_L1_NUM]
    mov     x1, #0xa0
    str     x1, [x19, #RCFG_GENESIS_L2_HASH]
    str     xzr, [x19, #RCFG_GENESIS_L2_NUM]
    mov     x1, #1000
    str     x1, [x19, #RCFG_GENESIS_L2_TIME]
    mov     x1, #2
    str     x1, [x19, #RCFG_BLOCK_TIME]
    mov     x1, #600
    str     x1, [x19, #RCFG_MAX_SEQ_DRIFT]
    mov     x1, #3600
    str     x1, [x19, #RCFG_SEQ_WINDOW_SIZE]
    mov     x1, #300
    str     x1, [x19, #RCFG_CHANNEL_TIMEOUT]
    mov     x1, #50
    str     x1, [x19, #RCFG_GRANITE_TIMEOUT]
    mov     x1, #1
    str     x1, [x19, #RCFG_L1_CHAIN_ID]
    movz    x1, #8453
    str     x1, [x19, #RCFG_L2_CHAIN_ID]
    mov     x1, #-1
    str     x1, [x19, #RCFG_REGOLITH_TIME]
    str     x1, [x19, #RCFG_CANYON_TIME]
    str     x1, [x19, #RCFG_DELTA_TIME]
    str     x1, [x19, #RCFG_ECOTONE_TIME]
    str     x1, [x19, #RCFG_FJORD_TIME]
    str     x1, [x19, #RCFG_GRANITE_TIME]
    str     x1, [x19, #RCFG_HOLOCENE_TIME]
    str     x1, [x19, #RCFG_ISTHMUS_TIME]
    str     x1, [x19, #RCFG_JOVIAN_TIME]
    str     x1, [x19, #RCFG_DENIM_TIME]
    /* L1 #10 (genesis L1): hash=0x10, num=10, ts=1000. */
    ADR_PAGE(x0, L_l1_10)
    ADD_PAGEOFF(x0, L_l1_10)
    mov     x1, #0x10
    str     x1, [x0, #BINFO_HASH]
    mov     x1, #10
    str     x1, [x0, #BINFO_NUMBER]
    mov     x1, #1000
    str     x1, [x0, #BINFO_TIMESTAMP]
    /* L1 #11 (child of #10): hash=0x11, parent=0x10, num=11, ts=1012. */
    ADR_PAGE(x0, L_l1_11)
    ADD_PAGEOFF(x0, L_l1_11)
    mov     x1, #0x11
    str     x1, [x0, #BINFO_HASH]
    mov     x1, #0x10
    str     x1, [x0, #BINFO_PARENT_HASH]
    mov     x1, #11
    str     x1, [x0, #BINFO_NUMBER]
    mov     x1, #1012
    str     x1, [x0, #BINFO_TIMESTAMP]
    /* L1 #12 reorg (BAD parent 0x99 != 0x11): hash=0x12, parent=0x99, num=12, ts=1024. */
    ADR_PAGE(x0, L_l1_12_reorg)
    ADD_PAGEOFF(x0, L_l1_12_reorg)
    mov     x1, #0x12
    str     x1, [x0, #BINFO_HASH]
    mov     x1, #0x99
    str     x1, [x0, #BINFO_PARENT_HASH]
    mov     x1, #12
    str     x1, [x0, #BINFO_NUMBER]
    mov     x1, #1024
    str     x1, [x0, #BINFO_TIMESTAMP]
    /* L2 #1 (child of genesis 0xa0): hash=0xa1, parent=0xa0, num=1, ts=1002, l1=(0x10,10). */
    ADR_PAGE(x0, L_l2_1)
    ADD_PAGEOFF(x0, L_l2_1)
    mov     x1, #0xa1
    str     x1, [x0, #L2BINFO_HASH]
    mov     x1, #0xa0
    str     x1, [x0, #L2BINFO_PARENT_HASH]
    mov     x1, #1
    str     x1, [x0, #L2BINFO_NUMBER]
    mov     x1, #1002
    str     x1, [x0, #L2BINFO_TIMESTAMP]
    mov     x1, #0x10
    str     x1, [x0, #L2BINFO_L1_HASH]
    mov     x1, #10
    str     x1, [x0, #L2BINFO_L1_NUMBER]
    mov     x1, #1
    str     x1, [x0, #L2BINFO_SEQ_NUM]
    /* L2 #2 (child of #1): hash=0xa2, parent=0xa1, num=2, ts=1004, l1=(0x10,10). */
    ADR_PAGE(x0, L_l2_2)
    ADD_PAGEOFF(x0, L_l2_2)
    mov     x1, #0xa2
    str     x1, [x0, #L2BINFO_HASH]
    mov     x1, #0xa1
    str     x1, [x0, #L2BINFO_PARENT_HASH]
    mov     x1, #2
    str     x1, [x0, #L2BINFO_NUMBER]
    mov     x1, #1004
    str     x1, [x0, #L2BINFO_TIMESTAMP]
    mov     x1, #0x10
    str     x1, [x0, #L2BINFO_L1_HASH]
    mov     x1, #10
    str     x1, [x0, #L2BINFO_L1_NUMBER]
    mov     x1, #2
    str     x1, [x0, #L2BINFO_SEQ_NUM]
    /* Sign P2P payload with priv=7, k=11 -> recover signer address into L_signer_addr. */
    ADR_PAGE(x0, L_env_raw)
    ADD_PAGEOFF(x0, L_env_raw)
    movz    x1, #8453
    ADR_PAGE(x2, L_p2p_payload)
    ADD_PAGEOFF(x2, L_p2p_payload)
    mov     x3, #(L_p2p_payload_end - L_p2p_payload)
    ADR_PAGE(x4, L_priv32)
    ADD_PAGEOFF(x4, L_priv32)
    ADR_PAGE(x5, L_k32)
    ADD_PAGEOFF(x5, L_k32)
    bl      SYM(mako_p2p_sign_envelope)
    cbnz    x0, .Lif_fail
    /* Copy payload right after 65-byte sig in L_env_raw[65..]. */
    ADR_PAGE(x0, L_env_raw)
    ADD_PAGEOFF(x0, L_env_raw)
    add     x0, x0, #65
    ADR_PAGE(x1, L_p2p_payload)
    ADD_PAGEOFF(x1, L_p2p_payload)
    mov     x2, #(L_p2p_payload_end - L_p2p_payload)
    bl      SYM(mako_batcher_memcpy)
    /* Recover signer address from (digest, r, s, recid). */
    sub     sp, sp, #32
    mov     x0, sp
    movz    x1, #8453
    ADR_PAGE(x2, L_p2p_payload)
    ADD_PAGEOFF(x2, L_p2p_payload)
    mov     x3, #(L_p2p_payload_end - L_p2p_payload)
    bl      SYM(mako_p2p_payload_signing_hash)
    ADR_PAGE(x20, L_env_raw)
    ADD_PAGEOFF(x20, L_env_raw)
    ADR_PAGE(x0, L_signer_addr)
    ADD_PAGEOFF(x0, L_signer_addr)
    mov     x1, sp
    mov     x2, x20
    add     x3, x20, #32
    ldrb    w4, [x20, #64]
    mov     x5, #1
    bl      SYM(mako_secp_ecrecover_raw)
    add     sp, sp, #32
    cbz     x0, .Lif_fail
    /* Snappy-encode L_env_raw[0..65+plen] -> L_env_comp, return comp_len. */
    ADR_PAGE(x0, L_env_comp)
    ADD_PAGEOFF(x0, L_env_comp)
    mov     x1, x20
    mov     x2, #(65 + (L_p2p_payload_end - L_p2p_payload))
    bl      L_snappy_encode_lit
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lif_fail:
    mov     x0, #0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* i64 mako_test_consensus_service(void) -> 0 on pass, nonzero error code on failure. */
FN_BEGIN mako_test_consensus_service
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* 0. Init fixtures (returns Snappy comp_len of signed P2P envelope). */
    bl      L_init_fixtures
    cbz     x0, .Lfail_1
    mov     x21, x0                         /* p2p_comp_len */

    ADR_PAGE(x19, L_seq_node)
    ADD_PAGEOFF(x19, L_seq_node)
    ADR_PAGE(x20, L_val_node)
    ADD_PAGEOFF(x20, L_val_node)

    /* 1. Reject invalid mode (2). */
    mov     x0, x19
    ADR_PAGE(x1, L_cfg)
    ADD_PAGEOFF(x1, L_cfg)
    ADR_PAGE(x2, L_sim_io)
    ADD_PAGEOFF(x2, L_sim_io)
    ADR_PAGE(x3, L_l1_10)
    ADD_PAGEOFF(x3, L_l1_10)
    mov     x4, #2
    movz    x5, #0xca00
    movk    x5, #0x3b9a, lsl #16            /* 1_000_000_000 (1s) */
    mov     x6, #1000
    mul     x22, x5, x6                     /* genesis_ns = 1_000_000_000_000 (1000s) */
    mov     x5, x22
    bl      SYM(mako_cnode_init)
    cmn     x0, #1
    b.ne    .Lfail_2

    /* 2. Init Sequencer node (mode=1) and Validator node (mode=0). */
    mov     x0, x19
    ADR_PAGE(x1, L_cfg)
    ADD_PAGEOFF(x1, L_cfg)
    ADR_PAGE(x2, L_sim_io)
    ADD_PAGEOFF(x2, L_sim_io)
    ADR_PAGE(x3, L_l1_10)
    ADD_PAGEOFF(x3, L_l1_10)
    mov     x4, #MAKO_NODE_MODE_SEQUENCER
    mov     x5, x22
    bl      SYM(mako_cnode_init)
    cbnz    x0, .Lfail_3

    mov     x0, x20
    ADR_PAGE(x1, L_cfg)
    ADD_PAGEOFF(x1, L_cfg)
    ADR_PAGE(x2, L_sim_io)
    ADD_PAGEOFF(x2, L_sim_io)
    ADR_PAGE(x3, L_l1_10)
    ADD_PAGEOFF(x3, L_l1_10)
    mov     x4, #MAKO_NODE_MODE_VALIDATOR
    mov     x5, x22
    bl      SYM(mako_cnode_init)
    cbnz    x0, .Lfail_4

    /* Set expected P2P signer on validator node. */
    mov     x0, x20
    ADR_PAGE(x1, L_signer_addr)
    ADD_PAGEOFF(x1, L_signer_addr)
    bl      SYM(mako_cnode_set_signer)

    /* 3. Sequencer 200 ms slot + 150 ms seal DST lifecycle over IoVtable clock. */
    ADR_PAGE(x23, L_sim_clock_ns)
    ADD_PAGEOFF(x23, L_sim_clock_ns)
    /* t = genesis_ns + 50 ms (BUILD phase): step -> ACT_SEQ_BUILD (2). */
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16            /* 50_000_000 ns = 50 ms */
    add     x2, x22, x1
    str     x2, [x23]
    mov     x0, x19
    bl      SYM(mako_cnode_step)
    cmp     x0, #MAKO_CNODE_ACT_SEQ_BUILD
    b.ne    .Lfail_5
    /* Validator step at same time does NOT sequence (returns 0). */
    mov     x0, x20
    bl      SYM(mako_cnode_step)
    cbnz    x0, .Lfail_6
    /* t = genesis_ns + 100 ms (< 150 ms seal deadline): step -> 0. */
    movz    x1, #0xe100
    movk    x1, #0x05f5, lsl #16            /* 100_000_000 ns */
    add     x2, x22, x1
    str     x2, [x23]
    mov     x0, x19
    bl      SYM(mako_cnode_step)
    cbnz    x0, .Lfail_7
    /* t = genesis_ns + 150 ms (exact 150 ms seal deadline): step -> ACT_SEQ_SEAL (4). */
    movz    x1, #0xd180
    movk    x1, #0x08f0, lsl #16            /* 150_000_000 ns */
    add     x2, x22, x1
    str     x2, [x23]
    mov     x0, x19
    bl      SYM(mako_cnode_step)
    cmp     x0, #MAKO_CNODE_ACT_SEQ_SEAL
    b.ne    .Lfail_8
    /* Seal L2 #1 on sequencer -> unsafe_head == 1, seq.blocks_produced == 1. */
    mov     x0, x19
    ADR_PAGE(x1, L_l2_1)
    ADD_PAGEOFF(x1, L_l2_1)
    bl      SYM(mako_cnode_seal_sequencer)
    cbnz    x0, .Lfail_9
    ldr     x1, [x19, #(CNODE_ENG + ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x1, #1
    b.ne    .Lfail_10

    /* 4. Validator ingests signed P2P unsafe L2 #1 (clock = 1002s, matches L2 #1 ts). */
    mov     x1, #1002
    movz    x2, #0xca00
    movk    x2, #0x3b9a, lsl #16
    mul     x1, x1, x2
    str     x1, [x23]
    mov     x0, x20
    ADR_PAGE(x1, L_peer_a)
    ADD_PAGEOFF(x1, L_peer_a)
    ADR_PAGE(x2, L_env_comp)
    ADD_PAGEOFF(x2, L_env_comp)
    mov     x3, x21
    ADR_PAGE(x4, L_env_decomp)
    ADD_PAGEOFF(x4, L_env_decomp)
    mov     x5, #256
    ADR_PAGE(x6, L_l2_1)
    ADD_PAGEOFF(x6, L_l2_1)
    bl      SYM(mako_cnode_on_p2p_block)
    cbnz    x0, .Lfail_11
    ldr     x1, [x20, #(CNODE_ENG + ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x1, #1
    b.ne    .Lfail_12
    ldr     x1, [x20, #CNODE_P2P_ACCEPTED]
    cmp     x1, #1
    b.ne    .Lfail_12
    /* Replay duplicate from peer A -> -1 ignored with ZERO peer penalty (score still +1000). */
    mov     x0, x20
    ADR_PAGE(x1, L_peer_a)
    ADD_PAGEOFF(x1, L_peer_a)
    ADR_PAGE(x2, L_env_comp)
    ADD_PAGEOFF(x2, L_env_comp)
    mov     x3, x21
    ADR_PAGE(x4, L_env_decomp)
    ADD_PAGEOFF(x4, L_env_decomp)
    mov     x5, #256
    ADR_PAGE(x6, L_l2_1)
    ADD_PAGEOFF(x6, L_l2_1)
    bl      SYM(mako_cnode_on_p2p_block)
    cmn     x0, #1
    b.ne    .Lfail_13
    add     x1, x20, #(CNODE_PEERS + PT_ENTRIES)
    ldr     x2, [x1, #PEER_SCORE]
    cmp     x2, #MAKO_P2P_SCORE_VALID
    b.ne    .Lfail_13
    /* Corrupt Snappy byte from peer B x5 -> score hits -50000 -> graylisted! */
    ADR_PAGE(x24, L_env_comp)
    ADD_PAGEOFF(x24, L_env_comp)
    ldrb    w1, [x24, #5]
    eor     w1, w1, #0xff
    strb    w1, [x24, #5]
    mov     x22, #5
.Lp2p_bad_lp:
    mov     x0, x20
    ADR_PAGE(x1, L_peer_b)
    ADD_PAGEOFF(x1, L_peer_b)
    mov     x2, x24
    mov     x3, x21
    ADR_PAGE(x4, L_env_decomp)
    ADD_PAGEOFF(x4, L_env_decomp)
    mov     x5, #256
    ADR_PAGE(x6, L_l2_2)
    ADD_PAGEOFF(x6, L_l2_2)
    bl      SYM(mako_cnode_on_p2p_block)
    tbz     x0, #63, .Lfail_14
    subs    x22, x22, #1
    b.ne    .Lp2p_bad_lp
    add     x0, x20, #CNODE_PEERS
    mov     x1, #1                          /* peer B slot */
    bl      SYM(mako_peer_is_allowed)
    cbnz    x0, .Lfail_15

    /* 5. Advance L1 head #11 -> ingest DA frame -> derive SingleBatch -> commit safe -> SafeDb. */
    mov     x0, x20
    ADR_PAGE(x1, L_l1_11)
    ADD_PAGEOFF(x1, L_l1_11)
    bl      SYM(mako_cnode_on_l1_head)
    cbnz    x0, .Lfail_16
    /* Encode SingleBatch for L2 #1 (parent=0xa0, epoch=0x10, epoch_num=10, ts=1002, txs=[]). */
    sub     sp, sp, #96
    mov     x0, sp
    mov     x1, #0
    mov     x2, #96
.Lzsb_lp:
    str     xzr, [x0, x1]
    add     x1, x1, #8
    cmp     x1, x2
    b.lo    .Lzsb_lp
    mov     x1, #0xa0
    str     x1, [sp, #SBATCH_PARENT_HASH]
    mov     x1, #0x10
    str     x1, [sp, #SBATCH_EPOCH_HASH]
    mov     x1, #10
    str     x1, [sp, #SBATCH_EPOCH_NUM]
    mov     x1, #1002
    str     x1, [sp, #SBATCH_TIMESTAMP]
    ADR_PAGE(x0, L_rlp_batch)
    ADD_PAGEOFF(x0, L_rlp_batch)
    mov     x1, #256
    mov     x2, sp
    bl      SYM(mako_single_batch_encode)
    add     sp, sp, #96
    tbnz    x0, #63, .Lfail_17
    mov     x22, x0                         /* sb_rlp_len (includes 0x00 batch type byte) */
    /* Wrap SingleBatch bytes as an RLP string inside channel stream, then zlib stored block. */
    ADR_PAGE(x24, L_decomp_rlp)
    ADD_PAGEOFF(x24, L_decomp_rlp)
    mov     x0, x24
    mov     x1, x22
    mov     x2, #0                          /* is_list = 0 (RLP bytes item) */
    bl      SYM(mako_batch_rlp_hdr_encode)
    mov     x21, x0                         /* hdr_len */
    add     x0, x24, x21
    ADR_PAGE(x1, L_rlp_batch)
    ADD_PAGEOFF(x1, L_rlp_batch)
    mov     x2, x22
    bl      SYM(mako_batcher_memcpy)
    add     x22, x21, x22                   /* raw_stream_len */
    /* Build zlib stored-block stream in L_comp_ch: 78 01 | 01 len ~len | data | adler32_be. */
    ADR_PAGE(x21, L_comp_ch)
    ADD_PAGEOFF(x21, L_comp_ch)
    mov     w1, #0x78
    strb    w1, [x21, #0]
    mov     w1, #0x01
    strb    w1, [x21, #1]
    mov     w1, #0x01                       /* BFINAL=1, BTYPE=00 (stored) */
    strb    w1, [x21, #2]
    strh    w22, [x21, #3]
    mvn     w1, w22
    strh    w1, [x21, #5]
    add     x0, x21, #7
    mov     x1, x24
    mov     x2, x22
    bl      SYM(mako_batcher_memcpy)
    mov     x0, x24
    mov     x1, x22
    bl      L_adler32
    rev     x0, x0
    lsr     x0, x0, #32
    add     x1, x22, #7
    str     w0, [x21, x1]
    add     x22, x1, #4                     /* comp_ch_len */
    /* Build v0 frame in L_frame_v0: 0x00 | ch_id(16B) | fn(0) | len(4B BE) | data | last(1). */
    ADR_PAGE(x24, L_frame_v0)
    ADD_PAGEOFF(x24, L_frame_v0)
    strb    wzr, [x24, #0]                  /* derivation version 0 */
    mov     x1, #0x42
    str     x1, [x24, #1]                   /* channel_id */
    str     xzr, [x24, #9]
    strh    wzr, [x24, #17]                 /* frame_number = 0 */
    rev     x1, x22
    lsr     x1, x1, #32
    str     w1, [x24, #19]                  /* frame_data_len BE */
    add     x0, x24, #23
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_batcher_memcpy)
    add     x1, x22, #23
    mov     w2, #1
    strb    w2, [x24, x1]                   /* is_last = 1 */
    add     x22, x1, #1                     /* total v0 frame len */
    /* Ingest DA frame and derive next valid SingleBatch! */
    mov     x0, x20
    mov     x1, x24
    mov     x2, x22
    bl      SYM(mako_cnode_ingest_da_frames)
    cmp     x0, #1
    b.ne    .Lfail_18
    mov     x0, x20
    ADR_PAGE(x1, L_env_decomp)
    ADD_PAGEOFF(x1, L_env_decomp)
    mov     x2, #256
    ADR_PAGE(x3, L_decomp_rlp)
    ADD_PAGEOFF(x3, L_decomp_rlp)
    mov     x4, #256
    ADR_PAGE(x5, L_derived_sb)
    ADD_PAGEOFF(x5, L_derived_sb)
    bl      SYM(mako_cnode_derive_next_batch)
    cbnz    x0, .Lfail_19
    ADR_PAGE(x1, L_derived_sb)
    ADD_PAGEOFF(x1, L_derived_sb)
    ldr     x2, [x1, #SBATCH_TIMESTAMP]
    cmp     x2, #1002
    b.ne    .Lfail_20
    /* Commit derived safe L2 #1 (with l1_origin = 11 for SafeDb query test). */
    ADR_PAGE(x24, L_l2_1)
    ADD_PAGEOFF(x24, L_l2_1)
    mov     x1, #0x11
    str     x1, [x24, #L2BINFO_L1_HASH]
    mov     x1, #11
    str     x1, [x24, #L2BINFO_L1_NUMBER]
    mov     x0, x20
    mov     x1, x24
    bl      SYM(mako_cnode_commit_safe_block)
    cbnz    x0, .Lfail_21
    ldr     x1, [x20, #(CNODE_ENG + ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x1, #1
    b.ne    .Lfail_21

    /* 6. Finality guard: L2 finality rejected BEFORE L1 finalized, allowed AFTER L1 #11. */
    mov     x0, x20
    mov     x1, x24
    bl      SYM(mako_cnode_promote_finalized)
    cmn     x0, #1
    b.ne    .Lfail_22
    mov     x0, x20
    ADR_PAGE(x1, L_l1_11)
    ADD_PAGEOFF(x1, L_l1_11)
    bl      SYM(mako_cnode_on_l1_finalized)
    cbnz    x0, .Lfail_23
    /* Regressive L1 #10 finalized MUST be rejected. */
    mov     x0, x20
    ADR_PAGE(x1, L_l1_10)
    ADD_PAGEOFF(x1, L_l1_10)
    bl      SYM(mako_cnode_on_l1_finalized)
    cmn     x0, #1
    b.ne    .Lfail_24
    /* Now promote L2 #1 finalized -> MAKO_OK! */
    mov     x0, x20
    mov     x1, x24
    bl      SYM(mako_cnode_promote_finalized)
    cbnz    x0, .Lfail_25
    ldr     x1, [x20, #(CNODE_ENG + ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    cmp     x1, #1
    b.ne    .Lfail_25

    /* 7. Live JSON-RPC 2.0 requests via mako_cnode_handle_rpc. */
    /* 7a. optimism_syncStatus on validator. */
    mov     x0, x20
    ADR_PAGE(x1, L_rpc_sync)
    ADD_PAGEOFF(x1, L_rpc_sync)
    mov     x2, #(L_rpc_sync_end - L_rpc_sync)
    ADR_PAGE(x3, L_rpc_resp)
    ADD_PAGEOFF(x3, L_rpc_resp)
    mov     x4, #4096
    ADR_PAGE(x5, L_rpc_scratch)
    ADD_PAGEOFF(x5, L_rpc_scratch)
    mov     x6, #4096
    bl      SYM(mako_cnode_handle_rpc)
    tbnz    x0, #63, .Lfail_26
    ADR_PAGE(x0, L_rpc_resp)
    ADD_PAGEOFF(x0, L_rpc_resp)
    ADR_PAGE(x1, L_rpc_exp_sync_pfx)
    ADD_PAGEOFF(x1, L_rpc_exp_sync_pfx)
    mov     x2, #(L_rpc_exp_sync_pfx_end - L_rpc_exp_sync_pfx)
    bl      L_bytes_eq
    cbz     x0, .Lfail_26
    /* 7b. optimism_safeHeadAtL1Block(0xb = 11) hits SafeDb entry we just committed. */
    mov     x0, x20
    ADR_PAGE(x1, L_rpc_safe11)
    ADD_PAGEOFF(x1, L_rpc_safe11)
    mov     x2, #(L_rpc_safe11_end - L_rpc_safe11)
    ADR_PAGE(x3, L_rpc_resp)
    ADD_PAGEOFF(x3, L_rpc_resp)
    mov     x4, #4096
    ADR_PAGE(x5, L_rpc_scratch)
    ADD_PAGEOFF(x5, L_rpc_scratch)
    mov     x6, #4096
    bl      SYM(mako_cnode_handle_rpc)
    tbnz    x0, #63, .Lfail_27
    ADR_PAGE(x0, L_rpc_resp)
    ADD_PAGEOFF(x0, L_rpc_resp)
    ADR_PAGE(x1, L_rpc_exp_safe_pfx)
    ADD_PAGEOFF(x1, L_rpc_exp_safe_pfx)
    mov     x2, #(L_rpc_exp_safe_pfx_end - L_rpc_exp_safe_pfx)
    bl      L_bytes_eq
    cbz     x0, .Lfail_27
    /* 7c. admin_sequencerActive: enabled on Sequencer -> true; disabled on Validator -> -32601. */
    mov     x0, x19
    ADR_PAGE(x1, L_rpc_admin_act)
    ADD_PAGEOFF(x1, L_rpc_admin_act)
    mov     x2, #(L_rpc_admin_act_end - L_rpc_admin_act)
    ADR_PAGE(x3, L_rpc_resp)
    ADD_PAGEOFF(x3, L_rpc_resp)
    mov     x4, #4096
    ADR_PAGE(x5, L_rpc_scratch)
    ADD_PAGEOFF(x5, L_rpc_scratch)
    mov     x6, #4096
    bl      SYM(mako_cnode_handle_rpc)
    cmp     x0, #(L_rpc_exp_true_end - L_rpc_exp_true)
    b.ne    .Lfail_28
    ADR_PAGE(x0, L_rpc_resp)
    ADD_PAGEOFF(x0, L_rpc_resp)
    ADR_PAGE(x1, L_rpc_exp_true)
    ADD_PAGEOFF(x1, L_rpc_exp_true)
    mov     x2, #(L_rpc_exp_true_end - L_rpc_exp_true)
    bl      L_bytes_eq
    cbz     x0, .Lfail_28
    mov     x0, x20
    ADR_PAGE(x1, L_rpc_admin_act)
    ADD_PAGEOFF(x1, L_rpc_admin_act)
    mov     x2, #(L_rpc_admin_act_end - L_rpc_admin_act)
    ADR_PAGE(x3, L_rpc_resp)
    ADD_PAGEOFF(x3, L_rpc_resp)
    mov     x4, #4096
    ADR_PAGE(x5, L_rpc_scratch)
    ADD_PAGEOFF(x5, L_rpc_scratch)
    mov     x6, #4096
    bl      SYM(mako_cnode_handle_rpc)
    cmp     x0, #(L_rpc_exp_nometh_end - L_rpc_exp_nometh)
    b.ne    .Lfail_29
    ADR_PAGE(x0, L_rpc_resp)
    ADD_PAGEOFF(x0, L_rpc_resp)
    ADR_PAGE(x1, L_rpc_exp_nometh)
    ADD_PAGEOFF(x1, L_rpc_exp_nometh)
    mov     x2, #(L_rpc_exp_nometh_end - L_rpc_exp_nometh)
    bl      L_bytes_eq
    cbz     x0, .Lfail_29

    /* 8. L1 reorg detection + step priority (ACT_RESET) + atomic coordinated reset. */
    mov     x0, x20
    ADR_PAGE(x1, L_l1_12_reorg)
    ADD_PAGEOFF(x1, L_l1_12_reorg)
    bl      SYM(mako_cnode_on_l1_head)
    cmn     x0, #1
    b.ne    .Lfail_30
    mov     x0, x20
    bl      SYM(mako_cnode_step)
    cmp     x0, #MAKO_CNODE_ACT_RESET
    b.ne    .Lfail_31
    /* Reject reset trying to revert finalized head below #1. */
    mov     x0, x20
    ADR_PAGE(x1, L_l1_11)
    ADD_PAGEOFF(x1, L_l1_11)
    mov     x2, x24                         /* safe = #1 */
    ADR_PAGE(x3, L_fuzz_l2)                 /* zeroed -> num = 0 < finalized(1) */
    ADD_PAGEOFF(x3, L_fuzz_l2)
    bl      SYM(mako_cnode_reset)
    cmn     x0, #1
    b.ne    .Lfail_32
    /* Valid reset anchored at (L1 #11, safe=#1, fin=#1) clears need_reset & bumps resets. */
    mov     x0, x20
    ADR_PAGE(x1, L_l1_11)
    ADD_PAGEOFF(x1, L_l1_11)
    mov     x2, x24
    mov     x3, x24
    bl      SYM(mako_cnode_reset)
    cbnz    x0, .Lfail_33
    ldr     x1, [x20, #CNODE_RESETS]
    cmp     x1, #1
    b.ne    .Lfail_33
    mov     x0, x20
    bl      SYM(mako_cnode_step)
    cbnz    x0, .Lfail_34

    /* 9. 128-iteration deterministic seeded PRNG DST fuzz verifying head monotonicity
     *    (finalized <= safe <= local_safe <= unsafe) and next_payload_id != 0 on every step. */
    ADR_PAGE(x0, L_prng)
    ADD_PAGEOFF(x0, L_prng)
    movz    x1, #0x200d
    movk    x1, #0xc05e, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x22, #0
.Lfuzz_lp:
    cmp     x22, #128
    b.hs    .Lpass
    ADR_PAGE(x0, L_prng)
    ADD_PAGEOFF(x0, L_prng)
    bl      SYM(mako_prng_next)
    /* Advance deterministic clock by 25..100 ms each step. */
    and     x1, x0, #3
    add     x1, x1, #1
    movz    x2, #0x7840
    movk    x2, #0x017d, lsl #16            /* 25_000_000 ns */
    mul     x1, x1, x2
    ldr     x3, [x23]
    add     x3, x3, x1
    str     x3, [x23]
    mov     x0, x19
    bl      SYM(mako_cnode_step)
    cmp     x0, #MAKO_CNODE_ACT_SEQ_SEAL
    b.ne    .Lfuzz_chk
    /* Synthesize next valid child of seq_node.eng.unsafe_head and seal it! */
    ADR_PAGE(x24, L_fuzz_l2)
    ADD_PAGEOFF(x24, L_fuzz_l2)
    add     x1, x19, #(CNODE_ENG + ENG_UNSAFE_HEAD)
    ldp     x2, x3, [x1, #L2BINFO_HASH]
    ldp     x4, x5, [x1, #(L2BINFO_HASH + 16)]
    stp     x2, x3, [x24, #L2BINFO_PARENT_HASH]
    stp     x4, x5, [x24, #(L2BINFO_PARENT_HASH + 16)]
    ldr     x6, [x1, #L2BINFO_NUMBER]
    add     x6, x6, #1
    str     x6, [x24, #L2BINFO_NUMBER]
    eor     x2, x2, x6
    str     x2, [x24, #L2BINFO_HASH]
    ldr     x7, [x1, #L2BINFO_TIMESTAMP]
    add     x7, x7, #2
    str     x7, [x24, #L2BINFO_TIMESTAMP]
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_cnode_seal_sequencer)
    cbnz    x0, .Lfail_35
.Lfuzz_chk:
    /* Assert finalized <= safe <= local_safe <= unsafe & next_payload_id != 0. */
    ldr     x1, [x19, #(CNODE_ENG + ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    ldr     x2, [x19, #(CNODE_ENG + ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x3, [x19, #(CNODE_ENG + ENG_LOCAL_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x4, [x19, #(CNODE_ENG + ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x1, x2
    b.hi    .Lfail_36
    cmp     x2, x3
    b.hi    .Lfail_36
    cmp     x3, x4
    b.hi    .Lfail_36
    ldr     x5, [x19, #CNODE_NEXT_PAYLOAD_ID]
    cbz     x5, .Lfail_36
    add     x22, x22, #1
    b       .Lfuzz_lp

.Lpass:
    mov     x0, #0
    b       .Ldone
.Lfail_1:
    mov     x0, #1
    b       .Ldone
.Lfail_2:
    mov     x0, #2
    b       .Ldone
.Lfail_3:
    mov     x0, #3
    b       .Ldone
.Lfail_4:
    mov     x0, #4
    b       .Ldone
.Lfail_5:
    mov     x0, #5
    b       .Ldone
.Lfail_6:
    mov     x0, #6
    b       .Ldone
.Lfail_7:
    mov     x0, #7
    b       .Ldone
.Lfail_8:
    mov     x0, #8
    b       .Ldone
.Lfail_9:
    mov     x0, #9
    b       .Ldone
.Lfail_10:
    mov     x0, #10
    b       .Ldone
.Lfail_11:
    mov     x0, #11
    b       .Ldone
.Lfail_12:
    mov     x0, #12
    b       .Ldone
.Lfail_13:
    mov     x0, #13
    b       .Ldone
.Lfail_14:
    mov     x0, #14
    b       .Ldone
.Lfail_15:
    mov     x0, #15
    b       .Ldone
.Lfail_16:
    mov     x0, #16
    b       .Ldone
.Lfail_17:
    mov     x0, #17
    b       .Ldone
.Lfail_18:
    mov     x0, #18
    b       .Ldone
.Lfail_19:
    mov     x0, #19
    b       .Ldone
.Lfail_20:
    mov     x0, #20
    b       .Ldone
.Lfail_21:
    mov     x0, #21
    b       .Ldone
.Lfail_22:
    mov     x0, #22
    b       .Ldone
.Lfail_23:
    mov     x0, #23
    b       .Ldone
.Lfail_24:
    mov     x0, #24
    b       .Ldone
.Lfail_25:
    mov     x0, #25
    b       .Ldone
.Lfail_26:
    mov     x0, #26
    b       .Ldone
.Lfail_27:
    mov     x0, #27
    b       .Ldone
.Lfail_28:
    mov     x0, #28
    b       .Ldone
.Lfail_29:
    mov     x0, #29
    b       .Ldone
.Lfail_30:
    mov     x0, #30
    b       .Ldone
.Lfail_31:
    mov     x0, #31
    b       .Ldone
.Lfail_32:
    mov     x0, #32
    b       .Ldone
.Lfail_33:
    mov     x0, #33
    b       .Ldone
.Lfail_34:
    mov     x0, #34
    b       .Ldone
.Lfail_35:
    mov     x0, #35
    b       .Ldone
.Lfail_36:
    mov     x0, #36
.Ldone:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_consensus_service
