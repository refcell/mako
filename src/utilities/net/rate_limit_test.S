/* Native AArch64 tests for deterministic token-bucket rate limiter & LRU peer quota table. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

.text

/* Tiny mock clock returning fixed 1_500_000_000 ns (1500 ms). */
L_rlt_mock_now:
    movz    x0, #0x2F00                 /* 1_500_000_000 ns = 1500 ms = 0x59682F00 */
    movk    x0, #0x5968, lsl #16
    ret

FN_BEGIN mako_test_net_rate_limiter
    sub     sp, sp, #448
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..79]   = MakoTokenBucket (48B)
     * [sp+80..127]  = template MakoTokenBucket (48B)
     * [sp+128..191] = mock MakoIoVtable (64B)
     * [sp+192..447] = 4-slot MakoPeerQuotaEntry table (4 * 64 = 256B) */

    /* 1. Reject zero params; init cap=10, refill=3 per 200ms at t=1000ms */
    add     x0, sp, #32
    mov     x1, #0
    mov     x2, #3
    mov     x3, #200
    mov     x4, #1000
    bl      SYM(mako_rl_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lrlt_fail

    add     x0, sp, #32
    mov     x1, #10
    mov     x2, #3
    mov     x3, #200
    mov     x4, #1000
    bl      SYM(mako_rl_init)
    cbnz    x0, .Lrlt_fail

    /* 2. Consume 7 -> 3 left; consume 4 -> ERR_FULL, denied==1, retry_after == 200ms */
    add     x0, sp, #32
    mov     x1, #7
    mov     x2, #1000
    bl      SYM(mako_rl_try_acquire)
    cbnz    x0, .Lrlt_fail

    add     x0, sp, #32
    mov     x1, #4
    mov     x2, #1000
    bl      SYM(mako_rl_try_acquire)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lrlt_fail
    ldr     x8, [sp, #(32 + RL_DENIED)]
    cmp     x8, #1
    b.ne    .Lrlt_fail

    /* At t=1050ms: deficit=1, needs 1 tick -> wake=1200ms -> retry_after=150ms */
    add     x0, sp, #32
    mov     x1, #4
    mov     x2, #1050
    bl      SYM(mako_rl_retry_after_ms)
    cmp     x0, #150
    b.ne    .Lrlt_fail

    /* 3. Advance to t=1350ms (1 tick -> +3 tokens = 6, last_ms=1200, 150ms remainder kept!) */
    add     x0, sp, #32
    mov     x1, #4
    mov     x2, #1350
    bl      SYM(mako_rl_try_acquire)
    cbnz    x0, .Lrlt_fail
    ldr     x8, [sp, #(32 + RL_TOKENS)]
    cmp     x8, #2
    b.ne    .Lrlt_fail
    ldr     x8, [sp, #(32 + RL_LAST_MS)]
    cmp     x8, #1200
    b.ne    .Lrlt_fail

    /* 4. Deterministic IoVtable clock (1500ms -> 1 more tick from 1200 -> 2+3=5 tokens) */
    ADR_PAGE(x8, L_rlt_mock_now)
    ADD_PAGEOFF(x8, L_rlt_mock_now)
    str     xzr, [sp, #(128 + IO_VT_CTX)]
    str     x8, [sp, #(128 + IO_VT_CLOCK_NS)]
    add     x0, sp, #32
    mov     x1, #5
    add     x2, sp, #128
    bl      SYM(mako_rl_acquire_vt)
    cbnz    x0, .Lrlt_fail
    ldr     x8, [sp, #(32 + RL_TOKENS)]
    cbnz    x8, .Lrlt_fail

    /* 5. Peer quota table (4 slots): zero table, fill 4 peers, verify LRU eviction */
    add     x0, sp, #192
    mov     x1, #256
    bl      SYM(mako_http_zero_bytes)
    add     x0, sp, #80
    mov     x1, #2                      /* cap=2 per peer */
    mov     x2, #1                      /* refill=1 per 100ms */
    mov     x3, #100
    mov     x4, #0
    bl      SYM(mako_rl_init)
    cbnz    x0, .Lrlt_fail

    /* Insert peers 101..104 at t=100, 200, 300, 400 -> peer 101 is oldest (last_ms=100) */
    mov     x19, #0
.Lrlt_ins:
    cmp     x19, #4
    b.hs    .Lrlt_evict
    add     x0, sp, #192
    mov     x1, #4
    add     x2, x19, #101
    mov     x3, #2                      /* exhaust burst=2 */
    add     x4, x19, #1
    mov     x8, #100
    mul     x4, x4, x8                  /* t = 100, 200, 300, 400 */
    add     x5, sp, #80
    bl      SYM(mako_rl_table_allow)
    cbnz    x0, .Lrlt_fail
    add     x19, x19, #1
    b       .Lrlt_ins

.Lrlt_evict:
    /* Peer 104 exhausted at t=400 -> denied */
    add     x0, sp, #192
    mov     x1, #4
    mov     x2, #104
    mov     x3, #1
    mov     x4, #400
    add     x5, sp, #80
    bl      SYM(mako_rl_table_allow)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lrlt_fail

    /* Peer 105 arrives at t=450 -> evicts oldest peer 101 (slot 0) and succeeds! */
    add     x0, sp, #192
    mov     x1, #4
    mov     x2, #105
    mov     x3, #1
    mov     x4, #450
    add     x5, sp, #80
    bl      SYM(mako_rl_table_allow)
    cbnz    x0, .Lrlt_fail
    ldr     x8, [sp, #(192 + RL_PEER_KEY)]
    cmp     x8, #105
    b.ne    .Lrlt_fail

    mov     x0, #0
    b       .Lrlt_ret
.Lrlt_fail:
    mov     x0, #1
.Lrlt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #448
    ret
FN_END mako_test_net_rate_limiter
