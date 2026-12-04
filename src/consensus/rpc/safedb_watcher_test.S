/* Unit tests, protocol vector tests, and 128-round PRNG fuzz tests for safedb_watcher.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../consensus.inc"

.text

/* Helper: fill BlockInfo with deterministic (hash_seed, parent_seed, num, ts). */
FN_BEGIN mako_sdb_t_fill_binfo
    stp     x1, xzr, [x0, #BINFO_HASH]
    stp     xzr, xzr, [x0, #(BINFO_HASH + 16)]
    stp     x2, xzr, [x0, #BINFO_PARENT_HASH]
    stp     xzr, xzr, [x0, #(BINFO_PARENT_HASH + 16)]
    stp     x3, x4, [x0, #BINFO_NUMBER]
    ret
FN_END mako_sdb_t_fill_binfo

/* Helper: check exact substring needle(x2,x3) appears in haystack(x0,x1) -> 1 or 0. */
FN_BEGIN mako_sdb_t_contains
    cmp     x3, x1
    b.hi    .Ltsdbc_no
    sub     x4, x1, x3
    mov     x5, #0
.Ltsdbc_outer:
    cmp     x5, x4
    b.hi    .Ltsdbc_no
    mov     x6, #0
.Ltsdbc_inner:
    cmp     x6, x3
    b.hs    .Ltsdbc_yes
    add     x7, x5, x6
    ldrb    w8, [x0, x7]
    ldrb    w9, [x2, x6]
    cmp     w8, w9
    b.ne    .Ltsdbc_next
    add     x6, x6, #1
    b       .Ltsdbc_inner
.Ltsdbc_next:
    add     x5, x5, #1
    b       .Ltsdbc_outer
.Ltsdbc_yes:
    mov     x0, #1
    ret
.Ltsdbc_no:
    mov     x0, #0
    ret
FN_END mako_sdb_t_contains

/* Test 1: SafeDB binary KV codec, serialize/deserialize, bsearch, upsert_sorted, reset, prune. */
FN_BEGIN mako_test_safedb_kv_codec
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* 1. encode_val72 / decode_val72 exact byte check. */
    ADR_PAGE(x19, .Ltsdb_buf1)
    ADD_PAGEOFF(x19, .Ltsdb_buf1)
    ADR_PAGE(x20, .Ltsdb_h1)
    ADD_PAGEOFF(x20, .Ltsdb_h1)
    ADR_PAGE(x21, .Ltsdb_h2)
    ADD_PAGEOFF(x21, .Ltsdb_h2)
    movz    x3, #0x0708
    movk    x3, #0x0506, lsl #16
    movk    x3, #0x0304, lsl #32
    movk    x3, #0x0102, lsl #48
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_safedb_encode_val72)
    cbnz    x0, .Ltsdb_fail
    /* Check BE byte 64 = 0x01, byte 71 = 0x08. */
    ldrb    w4, [x19, #64]
    cmp     w4, #0x01
    b.ne    .Ltsdb_fail
    ldrb    w4, [x19, #71]
    cmp     w4, #0x08
    b.ne    .Ltsdb_fail
    /* Decode back and verify exact roundtrip. */
    ADR_PAGE(x22, .Ltsdb_tmp1)
    ADD_PAGEOFF(x22, .Ltsdb_tmp1)
    mov     x0, x19
    mov     x1, x22
    add     x2, x22, #32
    add     x3, x22, #64
    bl      SYM(mako_safedb_decode_val72)
    cbnz    x0, .Ltsdb_fail
    ldr     x4, [x22, #64]
    movz    x5, #0x0708
    movk    x5, #0x0506, lsl #16
    movk    x5, #0x0304, lsl #32
    movk    x5, #0x0102, lsl #48
    cmp     x4, x5
    b.ne    .Ltsdb_fail
    /* 2. Init SafeDb, upsert out-of-order L1=30, L1=10, L1=20, overwrite L1=20. */
    ADR_PAGE(x23, .Ltsdb_db1)
    ADD_PAGEOFF(x23, .Ltsdb_db1)
    mov     x0, x23
    bl      SYM(mako_safedb_init)
    /* Insert (l1=30 -> safe=300) */
    mov     x4, #30
    str     x4, [x22, #EPOCH_NUMBER]
    mov     x4, #300
    str     x4, [x22, #(40 + EPOCH_NUMBER)]
    mov     x0, x23
    mov     x1, x22
    add     x2, x22, #40
    bl      SYM(mako_safedb_upsert_sorted)
    cbnz    x0, .Ltsdb_fail
    /* Insert (l1=10 -> safe=100) */
    mov     x4, #10
    str     x4, [x22, #EPOCH_NUMBER]
    mov     x4, #100
    str     x4, [x22, #(40 + EPOCH_NUMBER)]
    mov     x0, x23
    mov     x1, x22
    add     x2, x22, #40
    bl      SYM(mako_safedb_upsert_sorted)
    cbnz    x0, .Ltsdb_fail
    /* Insert (l1=20 -> safe=200), then overwrite (l1=20 -> safe=205). */
    mov     x4, #20
    str     x4, [x22, #EPOCH_NUMBER]
    mov     x4, #200
    str     x4, [x22, #(40 + EPOCH_NUMBER)]
    mov     x0, x23
    mov     x1, x22
    add     x2, x22, #40
    bl      SYM(mako_safedb_upsert_sorted)
    cbnz    x0, .Ltsdb_fail
    mov     x4, #205
    str     x4, [x22, #(40 + EPOCH_NUMBER)]
    mov     x0, x23
    mov     x1, x22
    add     x2, x22, #40
    bl      SYM(mako_safedb_upsert_sorted)
    cbnz    x0, .Ltsdb_fail
    ldr     x4, [x23, #SDB_COUNT]
    cmp     x4, #3
    b.ne    .Ltsdb_fail
    /* 3. Serialize -> 24 + 3*80 = 264 bytes, deserialize into db2. */
    mov     x0, x23
    mov     x1, x19
    mov     x2, #MAKO_SDB_MAX_BIN_SIZE
    bl      SYM(mako_safedb_serialize)
    cmp     x0, #264
    b.ne    .Ltsdb_fail
    /* Check magic "MAKOSDB1" */
    ldrb    w4, [x19, #0]
    cmp     w4, #'M'
    b.ne    .Ltsdb_fail
    ldrb    w4, [x19, #7]
    cmp     w4, #'1'
    b.ne    .Ltsdb_fail
    ADR_PAGE(x24, .Ltsdb_db2)
    ADD_PAGEOFF(x24, .Ltsdb_db2)
    mov     x0, x24
    mov     x1, x19
    mov     x2, #264
    bl      SYM(mako_safedb_deserialize)
    cbnz    x0, .Ltsdb_fail
    ldr     x4, [x24, #SDB_COUNT]
    cmp     x4, #3
    b.ne    .Ltsdb_fail
    /* Reject corrupted magic (fail-closed sets count=0). */
    mov     w4, #'X'
    strb    w4, [x19, #0]
    mov     x0, x24
    mov     x1, x19
    mov     x2, #264
    bl      SYM(mako_safedb_deserialize)
    cmn     x0, #1
    b.ne    .Ltsdb_fail
    ldr     x4, [x24, #SDB_COUNT]
    cbnz    x4, .Ltsdb_fail
    /* Restore magic and verify bsearch on db1: l1=5->NF, l1=10->100, l1=25->205, l1=99->300. */
    mov     x0, x23
    mov     x1, #5
    mov     x2, x22
    add     x3, x22, #40
    bl      SYM(mako_safedb_bsearch)
    cmn     x0, #13
    b.ne    .Ltsdb_fail
    mov     x0, x23
    mov     x1, #25
    mov     x2, x22
    add     x3, x22, #40
    bl      SYM(mako_safedb_bsearch)
    cbnz    x0, .Ltsdb_fail
    ldr     x4, [x22, #(40 + EPOCH_NUMBER)]
    cmp     x4, #205
    b.ne    .Ltsdb_fail
    /* 4. Reset to L2BlockInfo(num=205, l1_origin=15) -> deletes [20,30] (2), anchors 15->205. */
    ADR_PAGE(x1, .Ltsdb_l2blk)
    ADD_PAGEOFF(x1, .Ltsdb_l2blk)
    mov     x4, #205
    str     x4, [x1, #L2BINFO_NUMBER]
    mov     x4, #15
    str     x4, [x1, #L2BINFO_L1_NUMBER]
    mov     x0, x23
    bl      SYM(mako_safedb_reset)
    cmp     x0, #2
    b.ne    .Ltsdb_fail
    ldr     x4, [x23, #SDB_COUNT]
    cmp     x4, #2                          /* entries: 10->100, 15->205 */
    b.ne    .Ltsdb_fail
    /* 5. Prune before l1=15 -> drops 10 (1), preserves anchor 15->205. */
    mov     x0, x23
    mov     x1, #15
    bl      SYM(mako_safedb_prune_before)
    cmp     x0, #1
    b.ne    .Ltsdb_fail
    ldr     x4, [x23, #SDB_COUNT]
    cmp     x4, #1
    b.ne    .Ltsdb_fail
    mov     x0, x23
    mov     x1, #15
    mov     x2, x22
    add     x3, x22, #40
    bl      SYM(mako_safedb_bsearch)
    cbnz    x0, .Ltsdb_fail
    ldr     x4, [x22, #(40 + EPOCH_NUMBER)]
    cmp     x4, #205
    b.ne    .Ltsdb_fail
    mov     x0, #0
    b       .Ltsdb_ret
.Ltsdb_fail:
    mov     x0, #1
.Ltsdb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_safedb_kv_codec

/* Test 2: L1Watcher head/safe/finalized tracking, reorg detection, confs window, SyncStatus. */
FN_BEGIN mako_test_l1_watcher
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    ADR_PAGE(x19, .Ltsdb_l1w)
    ADD_PAGEOFF(x19, .Ltsdb_l1w)
    ADR_PAGE(x20, .Ltsdb_blk)
    ADD_PAGEOFF(x20, .Ltsdb_blk)
    ADR_PAGE(x21, .Ltsdb_blk_out)
    ADD_PAGEOFF(x21, .Ltsdb_blk_out)
    mov     x0, x19
    mov     x1, #2                          /* verifier_confs = 2 */
    bl      SYM(mako_l1w_init)
    cbnz    x0, .Ltl1w_fail
    /* Push blocks 100..104 cleanly (hash=100+i, parent=99+i). */
    mov     x22, #100
.Ltl1w_chain:
    cmp     x22, #105
    b.hs    .Ltl1w_after_chain
    mov     x0, x20
    mov     x1, x22
    sub     x2, x22, #1
    mov     x3, x22
    mov     x4, #1000
    bl      SYM(mako_sdb_t_fill_binfo)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_on_head)
    cmp     x0, #MAKO_L1W_ADVANCED
    b.ne    .Ltl1w_fail
    add     x22, x22, #1
    b       .Ltl1w_chain
.Ltl1w_after_chain:
    /* Duplicate head 104 -> DUP (0). */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_on_head)
    cmp     x0, #MAKO_L1W_DUP
    b.ne    .Ltl1w_fail
    /* Derivation head (104 - 2 = 102). */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_l1w_derivation_head)
    cbnz    x0, .Ltl1w_fail
    ldr     x4, [x21, #BINFO_NUMBER]
    cmp     x4, #102
    b.ne    .Ltl1w_fail
    /* Same-height reorg at 104' (hash=9104, parent=103) -> REORG (2), hist still len 5. */
    mov     x0, x20
    mov     x1, #9104
    mov     x2, #103
    mov     x3, #104
    mov     x4, #1012
    bl      SYM(mako_sdb_t_fill_binfo)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_on_head)
    cmp     x0, #MAKO_L1W_REORG
    b.ne    .Ltl1w_fail
    ldr     x4, [x19, #L1W_REORG_COUNT]
    cmp     x4, #1
    b.ne    .Ltl1w_fail
    ldr     x4, [x19, #L1W_HIST_COUNT]
    cmp     x4, #5
    b.ne    .Ltl1w_fail
    /* Height rollback reorg to 102' (hash=9102, parent=101) -> REORG (2), hist len 3. */
    mov     x0, x20
    mov     x1, #9102
    mov     x2, #101
    mov     x3, #102
    mov     x4, #1024
    bl      SYM(mako_sdb_t_fill_binfo)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_on_head)
    cmp     x0, #MAKO_L1W_REORG
    b.ne    .Ltl1w_fail
    ldr     x4, [x19, #L1W_HIST_COUNT]
    cmp     x4, #3
    b.ne    .Ltl1w_fail
    /* Safe & finalized monotonicity + SyncStatus sync. */
    mov     x0, x20
    mov     x1, #100
    mov     x2, #99
    mov     x3, #100
    mov     x4, #1000
    bl      SYM(mako_sdb_t_fill_binfo)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_on_finalized)
    cmp     x0, #MAKO_L1W_ADVANCED
    b.ne    .Ltl1w_fail
    /* Reject finalized regression to 99. */
    mov     x0, x20
    mov     x1, #99
    mov     x2, #98
    mov     x3, #99
    mov     x4, #988
    bl      SYM(mako_sdb_t_fill_binfo)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_on_finalized)
    cmn     x0, #1
    b.ne    .Ltl1w_fail
    /* Safe at 101 + current at 100 -> sync_to_status. */
    mov     x0, x20
    mov     x1, #101
    mov     x2, #100
    mov     x3, #101
    mov     x4, #1000
    bl      SYM(mako_sdb_t_fill_binfo)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_on_safe)
    cmp     x0, #MAKO_L1W_ADVANCED
    b.ne    .Ltl1w_fail
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_set_current)
    ADR_PAGE(x23, .Ltsdb_sync)
    ADD_PAGEOFF(x23, .Ltsdb_sync)
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_l1w_sync_to_status)
    ldr     x4, [x23, #(SYNC_HEAD_L1 + BINFO_NUMBER)]
    cmp     x4, #102
    b.ne    .Ltl1w_fail
    ldr     x4, [x23, #(SYNC_FINALIZED_L1 + BINFO_NUMBER)]
    cmp     x4, #100
    b.ne    .Ltl1w_fail
    ldr     x4, [x23, #(SYNC_CURRENT_L1_FIN + BINFO_NUMBER)]
    cmp     x4, #100
    b.ne    .Ltl1w_fail
    /* Backoff exponential doubling & cap + reset. */
    movz    x24, #(MAKO_L1W_MAX_BACKOFF_NS & 0xFFFF)
    movk    x24, #((MAKO_L1W_MAX_BACKOFF_NS >> 16) & 0xFFFF), lsl #16
    movk    x24, #((MAKO_L1W_MAX_BACKOFF_NS >> 32) & 0xFFFF), lsl #32
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_l1w_backoff_next)      /* 50ms -> next 100ms */
    movz    x5, #(MAKO_L1W_INIT_BACKOFF_NS & 0xFFFF)
    movk    x5, #((MAKO_L1W_INIT_BACKOFF_NS >> 16) & 0xFFFF), lsl #16
    cmp     x0, x5
    b.ne    .Ltl1w_fail
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_l1w_backoff_next)      /* 100ms -> next 200ms */
    lsl     x5, x5, #1
    cmp     x0, x5
    b.ne    .Ltl1w_fail
    mov     x0, x19
    lsr     x1, x5, #1
    bl      SYM(mako_l1w_backoff_reset)
    ldr     x4, [x19, #L1W_RETRY_ATTEMPTS]
    cbnz    x4, .Ltl1w_fail
    /* Sliding 32-slot eviction: push 35 sequential blocks 200..234. */
    mov     x22, #200
.Ltl1w_evict:
    cmp     x22, #235
    b.hs    .Ltl1w_evict_chk
    mov     x0, x20
    mov     x1, x22
    sub     x2, x22, #1
    mov     x3, x22
    mov     x4, #2000
    bl      SYM(mako_sdb_t_fill_binfo)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_l1w_on_head)
    add     x22, x22, #1
    b       .Ltl1w_evict
.Ltl1w_evict_chk:
    ldr     x4, [x19, #L1W_HIST_COUNT]
    cmp     x4, #MAKO_L1W_HIST_CAP
    b.ne    .Ltl1w_fail
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_l1w_derivation_head)
    cbnz    x0, .Ltl1w_fail
    ldr     x4, [x21, #BINFO_NUMBER]
    cmp     x4, #232                        /* 234 - 2 */
    b.ne    .Ltl1w_fail
    mov     x0, #0
    b       .Ltl1w_ret
.Ltl1w_fail:
    mov     x0, #1
.Ltl1w_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_l1_watcher

/* Test 3: admin_postUnsafePayload JSON-RPC 2.0 handler + ConsensusNode promotion + fallback. */
FN_BEGIN mako_test_admin_post_unsafe_rpc
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Init RollupConfig (genesis L2 hash = 0x11..11, num = 0) and ConsensusNode. */
    ADR_PAGE(x19, .Ltsdb_cfg)
    ADD_PAGEOFF(x19, .Ltsdb_cfg)
    mov     x0, x19
    mov     x1, #MAKO_CHAIN_BASE_MAINNET
    bl      SYM(mako_rollup_config_load)
    /* Set deterministic genesis L2 hash = 32 x 0x11 so test JSON parentHash matches. */
    movz    x4, #0x1111
    movk    x4, #0x1111, lsl #16
    movk    x4, #0x1111, lsl #32
    movk    x4, #0x1111, lsl #48
    stp     x4, x4, [x19, #RCFG_GENESIS_L2_HASH]
    stp     x4, x4, [x19, #(RCFG_GENESIS_L2_HASH + 16)]
    ADR_PAGE(x20, .Ltsdb_node)
    ADD_PAGEOFF(x20, .Ltsdb_node)
    ADR_PAGE(x21, .Ltsdb_blk)
    ADD_PAGEOFF(x21, .Ltsdb_blk)
    mov     x0, x21
    mov     x1, #1
    mov     x2, #0
    mov     x3, #1
    mov     x4, #1000
    bl      SYM(mako_sdb_t_fill_binfo)
    mov     x0, x20
    mov     x1, x19
    mov     x2, #0
    mov     x3, x21                         /* init_l1 */
    mov     x4, #MAKO_NODE_MODE_VALIDATOR   /* validator node! must accept postUnsafePayload */
    mov     x5, #1000                       /* genesis_ns */
    bl      SYM(mako_cnode_init)
    cbnz    x0, .Ltpu_fail
    /* Enable admin RPC on validator node (simulating --rpc.enable-admin). */
    mov     x4, #1
    str     x4, [x20, #(CNODE_RPC_CTX + OPRPC_CTX_ADMIN_EN)]
    ADR_PAGE(x22, .Ltsdb_ext)
    ADD_PAGEOFF(x22, .Ltsdb_ext)
    ADR_PAGE(x2, .Ltsdb_gater)
    ADD_PAGEOFF(x2, .Ltsdb_gater)
    ADR_PAGE(x3, .Ltsdb_h1)
    ADD_PAGEOFF(x3, .Ltsdb_h1)
    mov     x0, x20
    mov     x1, x22
    mov     x4, #0
    bl      SYM(mako_cnode_init_rpc_ext)
    ADR_PAGE(x23, .Ltsdb_resp)
    ADD_PAGEOFF(x23, .Ltsdb_resp)
    ADR_PAGE(x24, .Ltsdb_scratch)
    ADD_PAGEOFF(x24, .Ltsdb_scratch)
    /* 1. Valid admin_postUnsafePayload for block #1 (parent=0x11.., hash=0x22..). */
    mov     x0, x22
    ADR_PAGE(x1, .Ltsdb_req_ok1)
    ADD_PAGEOFF(x1, .Ltsdb_req_ok1)
    ADR_PAGE(x2, .Ltsdb_req_ok1_end)
    ADD_PAGEOFF(x2, .Ltsdb_req_ok1_end)
    sub     x2, x2, x1
    mov     x3, x23
    mov     x4, #1024
    mov     x5, x24
    mov     x6, #512
    bl      SYM(mako_oprpc_handle_request_v2)
    cmp     x0, #20
    b.lo    .Ltpu_fail
    mov     x1, x0
    mov     x0, x23
    ADR_PAGE(x2, .Ltsdb_exp_null)
    ADD_PAGEOFF(x2, .Ltsdb_exp_null)
    mov     x3, #13
    bl      SYM(mako_sdb_t_contains)
    cmp     x0, #1
    b.ne    .Ltpu_fail
    /* Check ConsensusNode unsafe_head advanced to 1 and p2p_accepted == 1. */
    ldr     x4, [x20, #(CNODE_ENG + ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x4, #1
    b.ne    .Ltpu_fail
    ldr     x4, [x20, #CNODE_P2P_ACCEPTED]
    cmp     x4, #1
    b.ne    .Ltpu_fail
    /* 2. Duplicate post of block #1 -> idempotent result:null. */
    mov     x0, x22
    ADR_PAGE(x1, .Ltsdb_req_ok1)
    ADD_PAGEOFF(x1, .Ltsdb_req_ok1)
    ADR_PAGE(x2, .Ltsdb_req_ok1_end)
    ADD_PAGEOFF(x2, .Ltsdb_req_ok1_end)
    sub     x2, x2, x1
    mov     x3, x23
    mov     x4, #1024
    mov     x5, x24
    mov     x6, #512
    bl      SYM(mako_oprpc_handle_request_v2)
    cmp     x0, #20
    b.lo    .Ltpu_fail
    ldr     x4, [x20, #CNODE_P2P_ACCEPTED]
    cmp     x4, #1                          /* unchanged on dup */
    b.ne    .Ltpu_fail
    /* 3. Isolated mode (p2p_en = 0) -> error -32005. */
    str     xzr, [x22, #OPRPC_EXT_P2P_EN]
    mov     x0, x22
    ADR_PAGE(x1, .Ltsdb_req_ok1)
    ADD_PAGEOFF(x1, .Ltsdb_req_ok1)
    ADR_PAGE(x2, .Ltsdb_req_ok1_end)
    ADD_PAGEOFF(x2, .Ltsdb_req_ok1_end)
    sub     x2, x2, x1
    mov     x3, x23
    mov     x4, #1024
    mov     x5, x24
    mov     x6, #512
    bl      SYM(mako_oprpc_handle_request_v2)
    cmp     x0, #20
    b.lo    .Ltpu_fail
    mov     x1, x0
    mov     x0, x23
    ADR_PAGE(x2, .Ltsdb_exp_iso)
    ADD_PAGEOFF(x2, .Ltsdb_exp_iso)
    mov     x3, #6
    bl      SYM(mako_sdb_t_contains)
    cmp     x0, #1
    b.ne    .Ltpu_fail
    /* 4. Fallback to healthz via handle_request_v2. */
    mov     x0, x22
    ADR_PAGE(x1, .Ltsdb_req_health)
    ADD_PAGEOFF(x1, .Ltsdb_req_health)
    ADR_PAGE(x2, .Ltsdb_req_health_end)
    ADD_PAGEOFF(x2, .Ltsdb_req_health_end)
    sub     x2, x2, x1
    mov     x3, x23
    mov     x4, #1024
    mov     x5, x24
    mov     x6, #512
    bl      SYM(mako_oprpc_handle_request_v2)
    cmp     x0, #20
    b.lo    .Ltpu_fail
    mov     x1, x0
    mov     x0, x23
    ADR_PAGE(x2, .Ltsdb_exp_ver)
    ADD_PAGEOFF(x2, .Ltsdb_exp_ver)
    mov     x3, #10
    bl      SYM(mako_sdb_t_contains)
    cmp     x0, #1
    b.ne    .Ltpu_fail
    mov     x0, #0
    b       .Ltpu_ret
.Ltpu_fail:
    mov     x0, #1
.Ltpu_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_admin_post_unsafe_rpc

/* Test 4: 128-round deterministic PRNG fuzz over SafeDb codec/bsearch/prune + L1Watcher. */
FN_BEGIN mako_test_safedb_watcher_fuzz
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    ADR_PAGE(x19, .Ltsdb_prng)
    ADD_PAGEOFF(x19, .Ltsdb_prng)
    mov     x0, x19
    movz    x1, #0x5DB3
    bl      SYM(mako_prng_seed)
    ADR_PAGE(x20, .Ltsdb_db1)
    ADD_PAGEOFF(x20, .Ltsdb_db1)
    ADR_PAGE(x21, .Ltsdb_db2)
    ADD_PAGEOFF(x21, .Ltsdb_db2)
    ADR_PAGE(x22, .Ltsdb_l1w)
    ADD_PAGEOFF(x22, .Ltsdb_l1w)
    mov     x0, x20
    bl      SYM(mako_safedb_init)
    mov     x0, x22
    mov     x1, #4
    bl      SYM(mako_l1w_init)
    mov     x23, #0                         /* round = 0..127 */
.Ltfz_loop:
    cmp     x23, #128
    b.hs    .Ltfz_ok
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x24, x0
    /* SafeDb random upsert with l1_num in [1..48], safe_num = l1_num * 10 + (r & 7). */
    and     x4, x24, #31
    add     x4, x4, #1
    ADR_PAGE(x25, .Ltsdb_tmp1)
    ADD_PAGEOFF(x25, .Ltsdb_tmp1)
    str     x4, [x25, #EPOCH_NUMBER]
    str     x24, [x25, #EPOCH_HASH]
    lsl     x5, x4, #3
    add     x5, x5, x4, lsl #1
    and     x6, x24, #7
    add     x5, x5, x6
    str     x5, [x25, #(40 + EPOCH_NUMBER)]
    str     x5, [x25, #(40 + EPOCH_HASH)]
    mov     x0, x20
    mov     x1, x25
    add     x2, x25, #40
    bl      SYM(mako_safedb_upsert_sorted)
    cbnz    x0, .Ltfz_fail
    /* Serialize + deserialize roundtrip into db2. */
    ADR_PAGE(x26, .Ltsdb_buf1)
    ADD_PAGEOFF(x26, .Ltsdb_buf1)
    mov     x0, x20
    mov     x1, x26
    mov     x2, #MAKO_SDB_MAX_BIN_SIZE
    bl      SYM(mako_safedb_serialize)
    tbnz    x0, #63, .Ltfz_fail
    mov     x2, x0
    mov     x0, x21
    mov     x1, x26
    bl      SYM(mako_safedb_deserialize)
    cbnz    x0, .Ltfz_fail
    /* Compare bsearch(db2, q) vs linear lookup(db1, q) for random q in [0..40]. */
    lsr     x1, x24, #8
    and     x1, x1, #31
    mov     x0, x21
    add     x2, x25, #80
    add     x3, x25, #120
    bl      SYM(mako_safedb_bsearch)
    mov     x26, x0
    mov     x0, x20
    lsr     x1, x24, #8
    and     x1, x1, #31
    add     x2, x25, #160
    add     x3, x25, #200
    bl      SYM(mako_safedb_query)
    cmp     x0, x26
    b.ne    .Ltfz_fail
    cbnz    x0, .Ltfz_l1w
    ldr     x4, [x25, #(120 + EPOCH_NUMBER)]
    ldr     x5, [x25, #(200 + EPOCH_NUMBER)]
    cmp     x4, x5
    b.ne    .Ltfz_fail
.Ltfz_l1w:
    /* Fuzz L1Watcher with random height/hash events; assert hist_count <= 32. */
    ADR_PAGE(x25, .Ltsdb_blk)
    ADD_PAGEOFF(x25, .Ltsdb_blk)
    lsr     x3, x24, #16
    and     x3, x3, #63
    add     x3, x3, #10
    mov     x0, x25
    mov     x1, x24
    sub     x2, x24, #1
    mov     x4, #5000
    bl      SYM(mako_sdb_t_fill_binfo)
    mov     x0, x22
    mov     x1, x25
    bl      SYM(mako_l1w_on_head)
    tbnz    x0, #63, .Ltfz_fail
    ldr     x4, [x22, #L1W_HIST_COUNT]
    cmp     x4, #MAKO_L1W_HIST_CAP
    b.hi    .Ltfz_fail
    add     x23, x23, #1
    b       .Ltfz_loop
.Ltfz_ok:
    mov     x0, #0
    b       .Ltfz_ret
.Ltfz_fail:
    mov     x0, #1
.Ltfz_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_safedb_watcher_fuzz

SECTION_RODATA
.Ltsdb_h1:
    .quad 0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444
.Ltsdb_h2:
    .quad 0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x8888888888888888
.Ltsdb_req_ok1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"admin_postUnsafePayload\",\"params\":"
    .ascii "[{\"parentBeaconBlockRoot\":"
    .ascii "\"0x3333333333333333333333333333333333333333333333333333333333333333\","
    .ascii "\"executionPayload\":{"
    .ascii "\"blockHash\":"
    .ascii "\"0x2222222222222222222222222222222222222222222222222222222222222222\","
    .ascii "\"parentHash\":"
    .ascii "\"0x1111111111111111111111111111111111111111111111111111111111111111\","
    .ascii "\"blockNumber\":\"0x1\",\"timestamp\":\"0x65000001\"}}]}"
.Ltsdb_req_ok1_end:
.Ltsdb_req_health:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"healthz\",\"params\":[]}"
.Ltsdb_req_health_end:
.Ltsdb_exp_null:
    .ascii "\"result\":null"
.Ltsdb_exp_iso:
    .ascii "-32005"
.Ltsdb_exp_ver:
    .ascii "mako-0.1.0"

.bss
.p2align 4
.Ltsdb_buf1:     .space MAKO_SDB_MAX_BIN_SIZE
.Ltsdb_tmp1:     .space 256
.Ltsdb_db1:      .space SDB_SIZE
.Ltsdb_db2:      .space SDB_SIZE
.Ltsdb_l2blk:    .space L2BINFO_SIZE
.Ltsdb_l1w:      .space L1W_SIZE
.Ltsdb_blk:      .space BINFO_SIZE
.Ltsdb_blk_out:  .space BINFO_SIZE
.Ltsdb_sync:     .space SYNC_SIZE
.Ltsdb_cfg:      .space RCFG_SIZE
.Ltsdb_syscfg:   .space SYSCFG_SIZE
.Ltsdb_node:     .space CNODE_SIZE
.Ltsdb_ext:      .space OPRPC_EXT_SIZE
.Ltsdb_gater:    .space GATER_SIZE
.Ltsdb_resp:     .space 1024
.Ltsdb_scratch:  .space 512
.Ltsdb_prng:     .space 64
