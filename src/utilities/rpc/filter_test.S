/* Unit, Ethereum eth_getLogs/Bloom vector, and PRNG fuzz tests for src/utilities/rpc/filter.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "rpc_defs.inc"

.text

/* Helper: fill 20B or 32B buffer with PRNG bytes (n must be multiple of 4). */
FN_BEGIN mako_test_rpc_filter_logs
    sub     sp, sp, #3072
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout on stack:
     *   [sp+64..1583]   = MakoLogFilter (1520B)
     *   [sp+1584..1759] = MakoLog (176B)
     *   [sp+1760..2015] = bloom[256]
     *   [sp+2016..2799] = MakoFilterReg (784B)
     *   [sp+2800..2831] = MakoPrng (32B)
     *   [sp+2832..2863] = from/to/id scratch */

    /* 1. Parse ERC-20 Transfer eth_getLogs JSON filter with array address + OR topics. */
    ADR_PAGE(x0, L_ft_json1)
    ADD_PAGEOFF(x0, L_ft_json1)
    mov     x1, #(L_ft_json1_end - L_ft_json1)
    add     x2, sp, #64
    bl      SYM(mako_flt_parse_json)
    cbnz    x0, .Lft_fail

    /* Check flags, from/to, num_addrs=2, topic_cnt=[1, 0, 2, 0]. */
    ldr     x8, [sp, #64 + FLT_FLAGS]
    cmp     x8, #(FLT_FLAG_HAS_FROM | FLT_FLAG_HAS_TO)
    b.ne    .Lft_fail
    ldr     x8, [sp, #64 + FLT_FROM_TAG]
    cmp     x8, #FLT_TAG_EXACT
    b.ne    .Lft_fail
    ldr     x8, [sp, #64 + FLT_FROM_BLOCK]
    cmp     x8, #0x100
    b.ne    .Lft_fail
    ldr     x8, [sp, #64 + FLT_TO_TAG]
    cmp     x8, #FLT_TAG_SAFE
    b.ne    .Lft_fail
    ldr     x8, [sp, #64 + FLT_NUM_ADDRS]
    cmp     x8, #2
    b.ne    .Lft_fail
    ldr     x8, [sp, #64 + FLT_TOPIC_CNT + 0]
    cmp     x8, #1
    b.ne    .Lft_fail
    ldr     x8, [sp, #64 + FLT_TOPIC_CNT + 8]
    cbnz    x8, .Lft_fail
    ldr     x8, [sp, #64 + FLT_TOPIC_CNT + 16]
    cmp     x8, #2
    b.ne    .Lft_fail

    /* 2. Block-range resolution & max_span DoS guard. */
    add     x0, sp, #64
    mov     x1, #1000                   /* latest */
    mov     x2, #900                    /* safe */
    mov     x3, #800                    /* finalized */
    mov     x4, #1000                   /* max_span */
    add     x5, sp, #2832
    add     x6, sp, #2840
    bl      SYM(mako_flt_resolve_range)
    cbnz    x0, .Lft_fail
    ldr     x8, [sp, #2832]
    cmp     x8, #256
    b.ne    .Lft_fail
    ldr     x8, [sp, #2840]
    cmp     x8, #900
    b.ne    .Lft_fail

    /* Exceeding max_span (900 - 256 = 644 > 500) must fail with MAKO_ERR_BOUNDS. */
    add     x0, sp, #64
    mov     x1, #1000
    mov     x2, #900
    mov     x3, #800
    mov     x4, #500
    add     x5, sp, #2832
    add     x6, sp, #2840
    bl      SYM(mako_flt_resolve_range)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lft_fail

    /* 3. Build matching MakoLog (addr=addrs[1], t0=topics[0][0], t1=0xaa.., t2=topics[2][1]). */
    add     x19, sp, #1584              /* log */
    mov     x8, #0
.Lft_zlog:
    cmp     x8, #LOG_SIZE
    b.hs    .Lft_zlog_done
    str     xzr, [x19, x8]
    add     x8, x8, #8
    b       .Lft_zlog
.Lft_zlog_done:
    add     x0, x19, #LOG_ADDR
    add     x1, sp, #64 + FLT_ADDRS + FLT_ADDR_STRIDE
    mov     x2, #20
    bl      SYM(mako_http_copy_bytes)
    mov     x8, #3
    str     x8, [x19, #LOG_NUM_TOPICS]
    add     x0, x19, #LOG_TOPICS
    add     x1, sp, #64 + FLT_TOPICS
    mov     x2, #32
    bl      SYM(mako_http_copy_bytes)
    mov     x8, #0xaa
    strb    w8, [x19, #LOG_TOPICS + 32]
    add     x0, x19, #LOG_TOPICS + 64
    add     x1, sp, #64 + FLT_TOPICS + 512 + 32
    mov     x2, #32
    bl      SYM(mako_http_copy_bytes)

    /* Exact match MUST return 1. */
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_flt_matches_log)
    cmp     x0, #1
    b.ne    .Lft_fail

    /* Accrue matching log into 256B Bloom -> matches_bloom MUST return 1 (no false negs). */
    add     x0, sp, #1760
    bl      SYM(mako_bloom_zero)
    add     x0, sp, #1760
    mov     x1, x19
    bl      SYM(mako_bloom_accrue_log)
    add     x0, sp, #64
    add     x1, sp, #1760
    bl      SYM(mako_flt_matches_bloom)
    cmp     x0, #1
    b.ne    .Lft_fail

    /* Empty bloom MUST NOT match non-wildcard filter. */
    add     x0, sp, #1760
    bl      SYM(mako_bloom_zero)
    add     x0, sp, #64
    add     x1, sp, #1760
    bl      SYM(mako_flt_matches_bloom)
    cbnz    x0, .Lft_fail

    /* Log with only 2 topics fails because topic position 2 is required. */
    mov     x8, #2
    str     x8, [x19, #LOG_NUM_TOPICS]
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_flt_matches_log)
    cbnz    x0, .Lft_fail

    /* Wrong address fails. */
    mov     x8, #3
    str     x8, [x19, #LOG_NUM_TOPICS]
    ldrb    w8, [x19, #LOG_ADDR]
    eor     w8, w8, #1
    strb    w8, [x19, #LOG_ADDR]
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_flt_matches_log)
    cbnz    x0, .Lft_fail

    /* 4. EIP-234: blockHash + fromBlock MUST be rejected. */
    ADR_PAGE(x0, L_ft_json_bad234)
    ADD_PAGEOFF(x0, L_ft_json_bad234)
    mov     x1, #(L_ft_json_bad234_end - L_ft_json_bad234)
    add     x2, sp, #64
    bl      SYM(mako_flt_parse_json)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lft_fail

    /* Valid blockHash-only filter parses cleanly, and resolve_range rejects it. */
    ADR_PAGE(x0, L_ft_json_bhash)
    ADD_PAGEOFF(x0, L_ft_json_bhash)
    mov     x1, #(L_ft_json_bhash_end - L_ft_json_bhash)
    add     x2, sp, #64
    bl      SYM(mako_flt_parse_json)
    cbnz    x0, .Lft_fail
    ldr     x8, [sp, #64 + FLT_FLAGS]
    cmp     x8, #FLT_FLAG_HAS_BLOCK_HASH
    b.ne    .Lft_fail
    add     x0, sp, #64
    mov     x1, #100
    mov     x2, #90
    mov     x3, #80
    mov     x4, #100
    add     x5, sp, #2832
    add     x6, sp, #2840
    bl      SYM(mako_flt_resolve_range)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lft_fail

    /* 5. Installed filter registry: install, uninstall, and TTL eviction. */
    add     x20, sp, #2016              /* reg */
    mov     x0, x20
    bl      SYM(mako_flt_reg_init)
    mov     x0, x20
    mov     x1, #FLT_KIND_LOGS
    mov     x2, #100
    mov     x3, #1000                   /* now_ns = 1000 */
    add     x4, sp, #2832
    bl      SYM(mako_flt_reg_install)
    cbnz    x0, .Lft_fail
    ldr     x8, [sp, #2832]
    cmp     x8, #1
    b.ne    .Lft_fail
    mov     x0, x20
    mov     x1, #FLT_KIND_BLOCKS
    mov     x2, #101
    mov     x3, #2000
    add     x4, sp, #2840
    bl      SYM(mako_flt_reg_install)
    cbnz    x0, .Lft_fail
    /* Evict with now=2500, ttl=1000 -> slot 1 (age 1500) evicted, slot 2 (age 500) kept. */
    mov     x0, x20
    mov     x1, #2500
    mov     x2, #1000
    bl      SYM(mako_flt_reg_evict_stale)
    cmp     x0, #1
    b.ne    .Lft_fail
    ldr     x8, [x20, #FLT_REG_ACTIVE_CNT]
    cmp     x8, #1
    b.ne    .Lft_fail
    /* Uninstall remaining slot 2 -> ok; second uninstall -> NOT_FOUND. */
    mov     x0, x20
    ldr     x1, [sp, #2840]
    bl      SYM(mako_flt_reg_uninstall)
    cbnz    x0, .Lft_fail
    mov     x0, x20
    ldr     x1, [sp, #2840]
    bl      SYM(mako_flt_reg_uninstall)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lft_fail

    /* 6. Seeded PRNG Bloom soundness fuzz: 64 iterations: matches_log => matches_bloom. */
    add     x0, sp, #2800
    movz    x1, #0xf177
    bl      SYM(mako_prng_seed)
    mov     x21, #0
    mov     x8, #0
.Lft_zlog2:
    cmp     x8, #LOG_SIZE
    b.hs    .Lft_fuzz
    str     xzr, [x19, x8]
    add     x8, x8, #8
    b       .Lft_zlog2
.Lft_fuzz:
    cmp     x21, #64
    b.hs    .Lft_pass
    add     x0, sp, #64
    bl      SYM(mako_flt_zero)
    /* Generate random log addr + 2 topics, install into filter + log, verify both match + bloom. */
    add     x0, sp, #2800
    bl      SYM(mako_prng_next)
    str     x0, [x19, #LOG_ADDR + 0]
    str     x0, [sp, #64 + FLT_ADDRS + 0]
    add     x0, sp, #2800
    bl      SYM(mako_prng_next)
    str     x0, [x19, #LOG_ADDR + 8]
    str     x0, [sp, #64 + FLT_ADDRS + 8]
    add     x0, sp, #2800
    bl      SYM(mako_prng_next)
    str     w0, [x19, #LOG_ADDR + 16]
    str     w0, [sp, #64 + FLT_ADDRS + 16]
    mov     x8, #1
    str     x8, [sp, #64 + FLT_NUM_ADDRS]
    mov     x8, #2
    str     x8, [x19, #LOG_NUM_TOPICS]
    add     x0, sp, #2800
    bl      SYM(mako_prng_next)
    str     x0, [x19, #LOG_TOPICS + 0]
    str     x0, [sp, #64 + FLT_TOPICS + 0]
    add     x0, sp, #2800
    bl      SYM(mako_prng_next)
    str     x0, [x19, #LOG_TOPICS + 32]
    str     x0, [sp, #64 + FLT_TOPICS + 256]
    mov     x8, #1
    str     x8, [sp, #64 + FLT_TOPIC_CNT + 0]
    str     x8, [sp, #64 + FLT_TOPIC_CNT + 8]
    add     x0, sp, #1760
    bl      SYM(mako_bloom_zero)
    add     x0, sp, #1760
    mov     x1, x19
    bl      SYM(mako_bloom_accrue_log)
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_flt_matches_log)
    cmp     x0, #1
    b.ne    .Lft_fail
    add     x0, sp, #64
    add     x1, sp, #1760
    bl      SYM(mako_flt_matches_bloom)
    cmp     x0, #1
    b.ne    .Lft_fail
    add     x21, x21, #1
    b       .Lft_fuzz

.Lft_pass:
    mov     x0, #0
    b       .Lft_ret
.Lft_fail:
    mov     x0, #1
.Lft_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #3072
    ret
FN_END mako_test_rpc_filter_logs

SECTION_RODATA
L_ft_json1:
    .ascii "{\"fromBlock\":\"0x100\",\"toBlock\":\"safe\","
    .ascii "\"address\":[\"0x4200000000000000000000000000000000000006\","
    .ascii "\"0x833589fcd6edb6e08f4c7c32d4f71b54bda02913\"],"
    .ascii "\"topics\":[\"0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef\","
    .ascii "null,[\"0x0000000000000000000000000000000000000000000000000000000000000001\","
    .ascii "\"0x0000000000000000000000000000000000000000000000000000000000000002\"]]}"
L_ft_json1_end:

L_ft_json_bad234:
    .ascii "{\"blockHash\":\"0x1111111111111111111111111111111111111111111111111111111111111111\","
    .ascii "\"fromBlock\":\"latest\"}"
L_ft_json_bad234_end:

L_ft_json_bhash:
    .ascii "{\"blockHash\":\"0x2222222222222222222222222222222222222222222222222222222222222222\"}"
L_ft_json_bhash_end:
