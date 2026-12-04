/* Unit + LRU eviction + reorg invalidation + Rollup RPC codec tests for rpc_cache.S */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "host_defs.inc"

SECTION_RODATA
L_rct_exp_oab:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"optimism_outputAtBlock\","
    .ascii "\"params\":[\"0x2a\"]}"
L_rct_exp_ss:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"optimism_syncStatus\",\"params\":[]}"
L_rct_resp_oab:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"outputRoot\":"
    .ascii "\"0x1111111111111111111111111111111111111111111111111111111111111111\","
    .ascii "\"blockRef\":{\"hash\":"
    .ascii "\"0x2222222222222222222222222222222222222222222222222222222222222222\","
    .ascii "\"parentHash\":"
    .ascii "\"0x3333333333333333333333333333333333333333333333333333333333333333\","
    .ascii "\"number\":42,\"timestamp\":1700000200}}}"
L_rct_resp_oab_end:

.text

FN_BEGIN mako_test_proof_host_rpc_cache
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [0..63]=cache, [64..319]=2 entries (256B), [320..447]=tmp1, [448..575]=tmp2,
     * [576..831]=json_buf (256B), [832..895]=scalars */
    sub     sp, sp, #896

    add     x19, sp, #0             /* cache */
    add     x20, sp, #64            /* entries[2] */
    add     x21, sp, #320           /* tmp1 */
    add     x22, sp, #448           /* tmp2 */

    /* 1. Init with cap=2, miss increments misses */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #2
    bl      SYM(mako_rcache_init)
    cbnz    x0, .Lrct_fail

    mov     x0, x19
    mov     x1, #10
    mov     x2, x22
    bl      SYM(mako_rcache_get)
    cmn     x0, #13                 /* MAKO_ERR_NOT_FOUND */
    b.ne    .Lrct_fail
    ldr     x0, [x19, #RCACHE_MISSES]
    cmp     x0, #1
    b.ne    .Lrct_fail

    /* 2. Put blocks 10 & 11; touch 10 so 11 is LRU; put 12 -> evicts 11! */
    mov     x0, x21
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    mov     x0, #10
    str     x0, [x21, #RCENT_BLOCK_NUM]
    mov     w0, #0x10
    strb    w0, [x21, #RCENT_BLOCK_HASH]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcache_put)
    cbnz    x0, .Lrct_fail

    mov     x0, #11
    str     x0, [x21, #RCENT_BLOCK_NUM]
    mov     w0, #0x11
    strb    w0, [x21, #RCENT_BLOCK_HASH]
    mov     w0, #0x10
    strb    w0, [x21, #RCENT_PARENT_HASH]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcache_put)
    cbnz    x0, .Lrct_fail

    /* Hit block 10 -> updates LRU tick, hits=1 */
    mov     x0, x19
    mov     x1, #10
    mov     x2, x22
    bl      SYM(mako_rcache_get)
    cbnz    x0, .Lrct_fail
    ldr     x0, [x19, #RCACHE_HITS]
    cmp     x0, #1
    b.ne    .Lrct_fail

    /* Put block 12 -> evicts LRU block 11, evictions=1 */
    mov     x0, #12
    str     x0, [x21, #RCENT_BLOCK_NUM]
    mov     w0, #0x12
    strb    w0, [x21, #RCENT_BLOCK_HASH]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rcache_put)
    cbnz    x0, .Lrct_fail
    ldr     x0, [x19, #RCACHE_EVICTIONS]
    cmp     x0, #1
    b.ne    .Lrct_fail

    mov     x0, x19
    mov     x1, #11
    mov     x2, x22
    bl      SYM(mako_rcache_get)
    cmn     x0, #13                 /* 11 was evicted */
    b.ne    .Lrct_fail

    /* 3. Reorg detection: block 11' with wrong parentHash != 0x10 invalidates >=10 */
    mov     x0, #11
    str     x0, [x21, #RCENT_BLOCK_NUM]
    mov     w0, #0xbb
    strb    w0, [x21, #RCENT_BLOCK_HASH]
    mov     w0, #0xff               /* mismatched parent_hash != 0x10 */
    strb    w0, [x21, #RCENT_PARENT_HASH]
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #832
    bl      SYM(mako_rcache_check_reorg_and_put)
    cbnz    x0, .Lrct_fail
    ldr     x0, [sp, #832]
    cmp     x0, #1                  /* reorg detected! */
    b.ne    .Lrct_fail
    ldr     x0, [x19, #RCACHE_REORG_PURGES]
    cmp     x0, #2                  /* both 10 and 12 purged */
    b.ne    .Lrct_fail
    ldr     x0, [x19, #RCACHE_COUNT]
    cmp     x0, #1                  /* only new 11' remains */
    b.ne    .Lrct_fail

    /* 4. JSON-RPC builders: optimism_outputAtBlock(42) & optimism_syncStatus */
    mov     x0, #7
    mov     x1, #42
    add     x2, sp, #576
    mov     x3, #256
    add     x4, sp, #840
    bl      SYM(mako_rcache_req_output_at_block)
    cbnz    x0, .Lrct_fail
    ldr     x2, [sp, #840]
    cmp     x2, #76
    b.ne    .Lrct_fail
    add     x0, sp, #576
    ADR_PAGE(x1, L_rct_exp_oab)
    ADD_PAGEOFF(x1, L_rct_exp_oab)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrct_fail

    mov     x0, #9
    add     x1, sp, #576
    mov     x2, #256
    add     x3, sp, #840
    bl      SYM(mako_rcache_req_sync_status)
    cbnz    x0, .Lrct_fail
    ldr     x2, [sp, #840]
    cmp     x2, #67
    b.ne    .Lrct_fail
    add     x0, sp, #576
    ADR_PAGE(x1, L_rct_exp_ss)
    ADD_PAGEOFF(x1, L_rct_exp_ss)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrct_fail

    /* 5. Parse optimism_outputAtBlock response into MakoRpcCacheEntry */
    ADR_PAGE(x0, L_rct_resp_oab)
    ADD_PAGEOFF(x0, L_rct_resp_oab)
    mov     x1, #323
    mov     x2, x22
    bl      SYM(mako_rcache_parse_output_at_block)
    cbnz    x0, .Lrct_fail
    ldr     x0, [x22, #RCENT_BLOCK_NUM]
    cmp     x0, #42
    b.ne    .Lrct_fail
    ldrb    w0, [x22, #RCENT_OUTPUT_ROOT]
    cmp     w0, #0x11
    b.ne    .Lrct_fail
    ldrb    w0, [x22, #RCENT_BLOCK_HASH]
    cmp     w0, #0x22
    b.ne    .Lrct_fail
    ldrb    w0, [x22, #RCENT_PARENT_HASH]
    cmp     w0, #0x33
    b.ne    .Lrct_fail

    mov     x0, #0
    b       .Lrct_done
.Lrct_fail:
    mov     x0, #1
.Lrct_done:
    add     sp, sp, #896
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_proof_host_rpc_cache
