/* L1 head calculator, reorg/staleness tracker & eth_getBlockByNumber builder in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../json/json_defs.inc"
#include "l1_head_defs.inc"

SECTION_RODATA
.p2align 3
L_l1h_pfx:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
L_l1h_mid:
    .ascii ",\"method\":\"eth_getBlockByNumber\",\"params\":["
L_l1h_sfx:
    .ascii ",false]}"

.text

/* 1. i64 mako_l1_head_calc_target(u64 l1_origin, u64 seq_window, u64 finalized_num,
 *                                 u64 *out_num, u64 *capped_out)
 *      -> MAKO_OK or MAKO_ERR_OVERFLOW.
 * Mirrors base/base L1HeadCalculator::calculate_l1_head:
 *   desired = l1_origin.checked_add(seq_window)?;
 *   head = min(desired, finalized_num);
 *   capped = (head < desired) ? 1 : 0. */
FN_BEGIN mako_l1_head_calc_target
    adds    x8, x0, x1                  /* desired = l1_origin + seq_window */
    b.cs    .Ll1c_ovf                   /* unsigned overflow -> MAKO_ERR_OVERFLOW */
    cmp     x2, x8                      /* finalized_num vs desired */
    csel    x9, x2, x8, lo              /* head = min(desired, finalized_num) */
    cset    x10, lo                     /* capped = (finalized_num < desired) ? 1 : 0 */
    str     x9, [x3]
    str     x10, [x4]
    mov     x0, #MAKO_OK
    ret
.Ll1c_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_l1_head_calc_target

/* 2. void mako_l1_head_init(MakoL1Head *h) — zero-initialize 64B tracker. */
FN_BEGIN mako_l1_head_init
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    ret
FN_END mako_l1_head_init

/* 3. u64 mako_l1_head_is_init(const MakoL1Head *h) -> 1 if initialized, else 0. */
FN_BEGIN mako_l1_head_is_init
    ldr     x8, [x0, #L1H_FLAGS]
    and     x0, x8, #L1H_FLAG_INIT
    ret
FN_END mako_l1_head_is_init

/* 4. u64 mako_l1_head_hash_eq(const u8 *a, const u8 *b) -> 1 if 32B equal, else 0. */
FN_BEGIN mako_l1_head_hash_eq
    ldp     x8, x9, [x0, #0]
    ldp     x10, x11, [x1, #0]
    eor     x8, x8, x10
    eor     x9, x9, x11
    orr     x12, x8, x9
    ldp     x8, x9, [x0, #16]
    ldp     x10, x11, [x1, #16]
    eor     x8, x8, x10
    eor     x9, x9, x11
    orr     x12, x12, x8
    orr     x12, x12, x9
    cmp     x12, #0
    cset    x0, eq
    ret
FN_END mako_l1_head_hash_eq

/* 5. i64 mako_l1_head_observe(MakoL1Head *h, u64 num, const u8 *hash32,
 *                             u64 ts_secs, u64 now_ns)
 *      -> L1H_OBS_INIT (0), ADVANCE (1), SAME (2), or REORG (3).
 * Pure leaf function: zero stack traffic, exact reorg & monotonicity detection. */
FN_BEGIN mako_l1_head_observe
    ldp     x8, x9, [x2, #0]            /* new hash[0..15] */
    ldp     x10, x11, [x2, #16]         /* new hash[16..31] */
    ldr     x12, [x0, #L1H_FLAGS]
    tst     x12, #L1H_FLAG_INIT
    b.eq    .Ll1o_init
    ldr     x13, [x0, #L1H_NUMBER]
    cmp     x1, x13
    b.hi    .Ll1o_adv
    b.lo    .Ll1o_reorg
    /* Same block number: compare 32B hashes */
    ldp     x14, x15, [x0, #L1H_HASH]
    eor     x14, x14, x8
    eor     x15, x15, x9
    orr     x14, x14, x15
    ldp     x15, x13, [x0, #(L1H_HASH + 16)]
    eor     x15, x15, x10
    eor     x13, x13, x11
    orr     x14, x14, x15
    orr     x14, x14, x13
    cbnz    x14, .Ll1o_reorg
    str     x4, [x0, #L1H_SEEN_NS]      /* heartbeat refresh */
    mov     x0, #L1H_OBS_SAME
    ret
.Ll1o_init:
    str     x1, [x0, #L1H_NUMBER]
    stp     x8, x9, [x0, #L1H_HASH]
    stp     x10, x11, [x0, #(L1H_HASH + 16)]
    str     x3, [x0, #L1H_TIMESTAMP]
    str     x4, [x0, #L1H_SEEN_NS]
    mov     x12, #L1H_FLAG_INIT
    str     x12, [x0, #L1H_FLAGS]
    mov     x0, #L1H_OBS_INIT
    ret
.Ll1o_adv:
    str     x1, [x0, #L1H_NUMBER]
    stp     x8, x9, [x0, #L1H_HASH]
    stp     x10, x11, [x0, #(L1H_HASH + 16)]
    str     x3, [x0, #L1H_TIMESTAMP]
    str     x4, [x0, #L1H_SEEN_NS]
    mov     x12, #L1H_FLAG_INIT
    str     x12, [x0, #L1H_FLAGS]
    mov     x0, #L1H_OBS_ADVANCE
    ret
.Ll1o_reorg:
    str     x1, [x0, #L1H_NUMBER]
    stp     x8, x9, [x0, #L1H_HASH]
    stp     x10, x11, [x0, #(L1H_HASH + 16)]
    str     x3, [x0, #L1H_TIMESTAMP]
    str     x4, [x0, #L1H_SEEN_NS]
    mov     x12, #(L1H_FLAG_INIT | L1H_FLAG_REORGED)
    str     x12, [x0, #L1H_FLAGS]
    mov     x0, #L1H_OBS_REORG
    ret
FN_END mako_l1_head_observe

/* 6. u64 mako_l1_head_is_stale(const MakoL1Head *h, u64 now_ns, u64 max_age_ns)
 *      -> 1 if uninitialized or (now_ns >= seen_ns && now_ns - seen_ns >= max_age_ns), else 0. */
FN_BEGIN mako_l1_head_is_stale
    ldr     x8, [x0, #L1H_FLAGS]
    tst     x8, #L1H_FLAG_INIT
    b.eq    .Ll1s_stale
    ldr     x9, [x0, #L1H_SEEN_NS]
    cmp     x1, x9
    b.lo    .Ll1s_fresh
    sub     x10, x1, x9
    cmp     x10, x2
    cset    x0, hs
    ret
.Ll1s_stale:
    mov     x0, #1
    ret
.Ll1s_fresh:
    mov     x0, #0
    ret
FN_END mako_l1_head_is_stale

/* 7. i64 mako_l1_head_format_rpc_block_req(u64 block_num, u64 rpc_id, u8 *dst, u64 dst_cap)
 *      -> bytes written or MAKO_ERR_BOUNDS.
 * Writes JSON-RPC 2.0 eth_getBlockByNumber request for block_num with hydrated=false. */
FN_BEGIN mako_l1_head_format_rpc_block_req
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..55] = MakoJsonWriter (24B) */
    mov     x19, x0                     /* block_num */
    mov     x20, x1                     /* rpc_id */
    add     x0, sp, #32
    mov     x1, x2                      /* dst */
    mov     x2, x3                      /* dst_cap */
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    ADR_PAGE(x1, L_l1h_pfx)
    ADD_PAGEOFF(x1, L_l1h_pfx)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Ll1r_ret
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Ll1r_ret
    add     x0, sp, #32
    ADR_PAGE(x1, L_l1h_mid)
    ADD_PAGEOFF(x1, L_l1h_mid)
    mov     x2, #43
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Ll1r_ret
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Ll1r_ret
    add     x0, sp, #32
    ADR_PAGE(x1, L_l1h_sfx)
    ADD_PAGEOFF(x1, L_l1h_sfx)
    mov     x2, #8
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Ll1r_ret
    ldr     x0, [sp, #(32 + JSON_W_LEN)]
.Ll1r_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_l1_head_format_rpc_block_req
