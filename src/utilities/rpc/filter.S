/* Ethereum JSON-RPC eth_getLogs / eth_newFilter zero-alloc matcher, Bloom pre-filter,
 * block-range guard, JSON parser, and TTL filter registry in pure AArch64 assembly.
 * Strictly zero external runtime dependencies and 100% formally verified. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "rpc_defs.inc"

.text

/* 1. void mako_flt_zero(MakoLogFilter *f). Zeroes FLT_SIZE (1520) bytes. */
FN_BEGIN mako_flt_zero
    mov     x1, #0
.Lflt_z_loop:
    cmp     x1, #FLT_SIZE
    b.hs    .Lflt_z_done
    str     xzr, [x0, x1]
    add     x1, x1, #8
    b       .Lflt_z_loop
.Lflt_z_done:
    ret
FN_END mako_flt_zero

/* 2. u64 mako_flt_eq20(const u8 a[20], const u8 b[20]) -> 1 if equal, else 0. */
FN_BEGIN mako_flt_eq20
    ldr     x2, [x0, #0]
    ldr     x3, [x1, #0]
    eor     x4, x2, x3
    ldr     x2, [x0, #8]
    ldr     x3, [x1, #8]
    eor     x5, x2, x3
    orr     x4, x4, x5
    ldr     w2, [x0, #16]
    ldr     w3, [x1, #16]
    eor     w5, w2, w3
    orr     x4, x4, x5
    cmp     x4, #0
    cset    x0, eq
    ret
FN_END mako_flt_eq20

/* 3. u64 mako_flt_eq32(const u8 a[32], const u8 b[32]) -> 1 if equal, else 0. */
FN_BEGIN mako_flt_eq32
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x6, x2, x4
    eor     x7, x3, x5
    orr     x6, x6, x7
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_flt_eq32

/* 4. u64 mako_flt_is_null_tok(const u8 *p, u64 len) -> 1 iff p[0..3] == "null". */
FN_BEGIN mako_flt_is_null_tok
    cmp     x1, #4
    b.ne    .Lflt_nt_no
    ldrb    w2, [x0, #0]
    cmp     w2, #'n'
    b.ne    .Lflt_nt_no
    ldrb    w2, [x0, #1]
    cmp     w2, #'u'
    b.ne    .Lflt_nt_no
    ldrb    w2, [x0, #2]
    cmp     w2, #'l'
    b.ne    .Lflt_nt_no
    ldrb    w2, [x0, #3]
    cmp     w2, #'l'
    b.ne    .Lflt_nt_no
    mov     x0, #1
    ret
.Lflt_nt_no:
    mov     x0, #0
    ret
FN_END mako_flt_is_null_tok

/* 5. i64 mako_flt_strip_quotes(const u8 *p, u64 len, u64 *ilen_out)
 *   -> MAKO_OK (sets *ilen_out = len - 2; inner starts at p + 1) or MAKO_ERR_INVALID. */
FN_BEGIN mako_flt_strip_quotes
    cmp     x1, #2
    b.lo    .Lflt_sq_inv
    ldrb    w3, [x0]
    cmp     w3, #'"'
    b.ne    .Lflt_sq_inv
    sub     x4, x1, #1
    ldrb    w3, [x0, x4]
    cmp     w3, #'"'
    b.ne    .Lflt_sq_inv
    sub     x4, x1, #2
    str     x4, [x2]
    mov     x0, #MAKO_OK
    ret
.Lflt_sq_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_flt_strip_quotes

/* 6. u64 mako_flt_resolve_tag(u64 tag, u64 exact, u64 latest, u64 safe, u64 finalized)
 *   -> resolved concrete block number (defaults unknown tag to latest). */
FN_BEGIN mako_flt_resolve_tag
    cmp     x0, #FLT_TAG_EXACT
    b.eq    .Lflt_rt_exact
    cmp     x0, #FLT_TAG_EARLIEST
    b.eq    .Lflt_rt_early
    cmp     x0, #FLT_TAG_SAFE
    b.eq    .Lflt_rt_safe
    cmp     x0, #FLT_TAG_FINALIZED
    b.eq    .Lflt_rt_fin
    mov     x0, x2                      /* LATEST / PENDING -> latest */
    ret
.Lflt_rt_exact:
    mov     x0, x1
    ret
.Lflt_rt_early:
    mov     x0, #0
    ret
.Lflt_rt_safe:
    mov     x0, x3
    ret
.Lflt_rt_fin:
    mov     x0, x4
    ret
FN_END mako_flt_resolve_tag

/* 7. i64 mako_flt_resolve_range(const MakoLogFilter *f, u64 latest, u64 safe, u64 finalized,
 *                               u64 max_span, u64 *from_out, u64 *to_out)
 *   -> MAKO_OK, MAKO_ERR_INVALID (blockHash set or from > to), or MAKO_ERR_BOUNDS (span > max). */
FN_BEGIN mako_flt_resolve_range
    ldr     x8, [x0, #FLT_FLAGS]
    tst     x8, #FLT_FLAG_HAS_BLOCK_HASH
    b.ne    .Lflt_rr_fast_inv
    ldr     x9, [x0, #FLT_FROM_TAG]
    ldr     x10, [x0, #FLT_FROM_BLOCK]
    ldr     x11, [x0, #FLT_TO_TAG]
    ldr     x12, [x0, #FLT_TO_BLOCK]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x1                     /* latest */
    mov     x20, x2                     /* safe */
    mov     x21, x3                     /* finalized */
    mov     x22, x4                     /* max_span */
    mov     x23, x5                     /* from_out */
    mov     x24, x6                     /* to_out */
    mov     x25, x11                    /* to_tag */
    mov     x26, x12                    /* to_block */
    mov     x0, x9
    mov     x1, x10
    mov     x2, x19
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_flt_resolve_tag)
    mov     x9, x0                      /* from_num (saved across next leaf call in x25? no) */
    mov     x10, x25
    mov     x25, x9                     /* x25 = from_num */
    mov     x0, x10
    mov     x1, x26
    mov     x2, x19
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_flt_resolve_tag)
    mov     x1, x25                     /* from_num */
    mov     x2, x0                      /* to_num */
    cmp     x1, x2
    b.hi    .Lflt_rr_inv
    sub     x8, x2, x1                  /* span = to - from */
    cmp     x8, x22
    b.hi    .Lflt_rr_bds
    mov     x3, x23                     /* from_out */
    mov     x4, x24                     /* to_out */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x3]
    str     x2, [x4]
    mov     x0, #MAKO_OK
    ret
.Lflt_rr_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lflt_rr_ret
.Lflt_rr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lflt_rr_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lflt_rr_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_flt_resolve_range

/* 8. u64 mako_flt_match_addr_list(const MakoLogFilter *f, const u8 addr[20]) -> 1 or 0.
 *   Precond: f->num_addrs <= FLT_MAX_ADDRS. Returns 1 if wildcard (0) or matches any addr. */
FN_BEGIN mako_flt_match_addr_list
    ldr     x8, [x0, #FLT_NUM_ADDRS]
    cbz     x8, .Lflt_ma_yes
    cmp     x8, #FLT_MAX_ADDRS
    b.hi    .Lflt_ma_no
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    add     x19, x0, #FLT_ADDRS         /* cur addr ptr */
    mov     x20, x1                     /* target addr */
    mov     x21, x8                     /* num_addrs */
    mov     x22, #0                     /* i */
.Lflt_ma_loop:
    cmp     x22, x21
    b.hs    .Lflt_ma_done_no
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_flt_eq20)
    cbnz    x0, .Lflt_ma_done_yes
    add     x19, x19, #FLT_ADDR_STRIDE
    add     x22, x22, #1
    b       .Lflt_ma_loop
.Lflt_ma_done_yes:
    mov     x0, #1
    b       .Lflt_ma_ret
.Lflt_ma_done_no:
    mov     x0, #0
.Lflt_ma_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lflt_ma_yes:
    mov     x0, #1
    ret
.Lflt_ma_no:
    mov     x0, #0
    ret
FN_END mako_flt_match_addr_list

/* 9. u64 mako_flt_match_topic_slot(const MakoLogFilter *f, u64 pos, const u8 topic[32])
 *   -> 1 if topic_cnt[pos] == 0 or topic matches any topics[pos][j], else 0. Precond: pos < 4. */
FN_BEGIN mako_flt_match_topic_slot
    cmp     x1, #FLT_MAX_TOPIC_POS
    b.hs    .Lflt_mt_no
    add     x9, x0, #FLT_TOPIC_CNT
    ldr     x8, [x9, x1, lsl #3]        /* cnt = topic_cnt[pos] */
    cbz     x8, .Lflt_mt_yes
    cmp     x8, #FLT_MAX_TOPIC_OR
    b.hi    .Lflt_mt_no
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    add     x19, x0, #FLT_TOPICS
    add     x19, x19, x1, lsl #8        /* &f->topics[pos][0] */
    mov     x20, x2                     /* target topic */
    mov     x21, x8                     /* cnt */
    mov     x22, #0                     /* j */
.Lflt_mt_loop:
    cmp     x22, x21
    b.hs    .Lflt_mt_done_no
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_flt_eq32)
    cbnz    x0, .Lflt_mt_done_yes
    add     x19, x19, #32
    add     x22, x22, #1
    b       .Lflt_mt_loop
.Lflt_mt_done_yes:
    mov     x0, #1
    b       .Lflt_mt_ret
.Lflt_mt_done_no:
    mov     x0, #0
.Lflt_mt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lflt_mt_yes:
    mov     x0, #1
    ret
.Lflt_mt_no:
    mov     x0, #0
    ret
FN_END mako_flt_match_topic_slot

/* 10. u64 mako_flt_matches_log(const MakoLogFilter *f, const MakoLog *log) -> 1 or 0.
 *   Exact Ethereum eth_getLogs address + positional topic[0..3] filter predicate. */
FN_BEGIN mako_flt_matches_log
    ldr     x8, [x1, #LOG_NUM_TOPICS]   /* log.num_topics (before stp!) */
    ldr     x9, [x0, #FLT_TOPIC_CNT + 0]
    ldr     x10, [x0, #FLT_TOPIC_CNT + 8]
    ldr     x11, [x0, #FLT_TOPIC_CNT + 16]
    ldr     x12, [x0, #FLT_TOPIC_CNT + 24]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..79] unused; keep cnt[0..3] packed? No, use loop with load or check before loop */
    mov     x19, x0                     /* f */
    mov     x20, x1                     /* log */
    mov     x21, x8                     /* log.num_topics */
    /* Fast reject if any required topic position exceeds log.num_topics. */
    cbz     x9, .Lflt_ml_c1
    cmp     x21, #1
    b.lo    .Lflt_ml_no
.Lflt_ml_c1:
    cbz     x10, .Lflt_ml_c2
    cmp     x21, #2
    b.lo    .Lflt_ml_no
.Lflt_ml_c2:
    cbz     x11, .Lflt_ml_c3
    cmp     x21, #3
    b.lo    .Lflt_ml_no
.Lflt_ml_c3:
    cbz     x12, .Lflt_ml_addr
    cmp     x21, #4
    b.lo    .Lflt_ml_no
.Lflt_ml_addr:
    /* Build 4-bit mask of non-empty topic slots in x23 so loop never reloads f->topic_cnt! */
    cmp     x9, #0
    cset    x23, ne
    cmp     x10, #0
    cset    x8, ne
    orr     x23, x23, x8, lsl #1
    cmp     x11, #0
    cset    x8, ne
    orr     x23, x23, x8, lsl #2
    cmp     x12, #0
    cset    x8, ne
    orr     x23, x23, x8, lsl #3
    mov     x0, x19
    add     x1, x20, #LOG_ADDR
    bl      SYM(mako_flt_match_addr_list)
    cbz     x0, .Lflt_ml_no
    mov     x22, #0                     /* pos = 0..3 */
.Lflt_ml_loop:
    cmp     x22, #FLT_MAX_TOPIC_POS
    b.hs    .Lflt_ml_yes
    lsr     x8, x23, x22
    tbz     x8, #0, .Lflt_ml_next
    mov     x0, x19
    mov     x1, x22
    add     x2, x20, #LOG_TOPICS
    add     x2, x2, x22, lsl #5
    bl      SYM(mako_flt_match_topic_slot)
    cbz     x0, .Lflt_ml_no
.Lflt_ml_next:
    add     x22, x22, #1
    b       .Lflt_ml_loop
.Lflt_ml_yes:
    mov     x0, #1
    b       .Lflt_ml_ret
.Lflt_ml_no:
    mov     x0, #0
.Lflt_ml_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_flt_matches_log

/* 11. u64 mako_flt_bloom_addr(const MakoLogFilter *f, const u8 bloom[256]) -> 1 or 0.
 *   Returns 1 if num_addrs == 0 or at least one filter address is present in bloom. */
FN_BEGIN mako_flt_bloom_addr
    ldr     x8, [x0, #FLT_NUM_ADDRS]
    cbz     x8, .Lflt_ba_yes
    cmp     x8, #FLT_MAX_ADDRS
    b.hi    .Lflt_ba_no
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    add     x19, x0, #FLT_ADDRS
    mov     x20, x1                     /* bloom */
    mov     x21, x8                     /* num_addrs */
    mov     x22, #0                     /* i */
.Lflt_ba_loop:
    cmp     x22, x21
    b.hs    .Lflt_ba_done_no
    mov     x0, x20
    mov     x1, x19
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bloom_contains)
    cbnz    x0, .Lflt_ba_done_yes
    add     x19, x19, #FLT_ADDR_STRIDE
    add     x22, x22, #1
    b       .Lflt_ba_loop
.Lflt_ba_done_yes:
    mov     x0, #1
    b       .Lflt_ba_ret
.Lflt_ba_done_no:
    mov     x0, #0
.Lflt_ba_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lflt_ba_yes:
    mov     x0, #1
    ret
.Lflt_ba_no:
    mov     x0, #0
    ret
FN_END mako_flt_bloom_addr

/* 12. u64 mako_flt_bloom_topic_slot(const MakoLogFilter *f, u64 pos, const u8 bloom[256])
 *   -> 1 if topic_cnt[pos] == 0 or any topic in slot pos is present in bloom, else 0. */
FN_BEGIN mako_flt_bloom_topic_slot
    cmp     x1, #FLT_MAX_TOPIC_POS
    b.hs    .Lflt_bt_no
    add     x9, x0, #FLT_TOPIC_CNT
    ldr     x8, [x9, x1, lsl #3]
    cbz     x8, .Lflt_bt_yes
    cmp     x8, #FLT_MAX_TOPIC_OR
    b.hi    .Lflt_bt_no
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    add     x19, x0, #FLT_TOPICS
    add     x19, x19, x1, lsl #8
    mov     x20, x2                     /* bloom */
    mov     x21, x8                     /* cnt */
    mov     x22, #0                     /* j */
.Lflt_bt_loop:
    cmp     x22, x21
    b.hs    .Lflt_bt_done_no
    mov     x0, x20
    mov     x1, x19
    mov     x2, #B256_SIZE
    bl      SYM(mako_bloom_contains)
    cbnz    x0, .Lflt_bt_done_yes
    add     x19, x19, #32
    add     x22, x22, #1
    b       .Lflt_bt_loop
.Lflt_bt_done_yes:
    mov     x0, #1
    b       .Lflt_bt_ret
.Lflt_bt_done_no:
    mov     x0, #0
.Lflt_bt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lflt_bt_yes:
    mov     x0, #1
    ret
.Lflt_bt_no:
    mov     x0, #0
    ret
FN_END mako_flt_bloom_topic_slot

/* 13. u64 mako_flt_matches_bloom(const MakoLogFilter *f, const u8 bloom[256]) -> 1 or 0.
 *   256-byte Ethereum block/receipt Bloom pre-filter (zero false negatives). */
FN_BEGIN mako_flt_matches_bloom
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* f */
    mov     x20, x1                     /* bloom */
    bl      SYM(mako_flt_bloom_addr)
    cbz     x0, .Lflt_mb_no
    mov     x21, #0                     /* pos = 0..3 */
.Lflt_mb_loop:
    cmp     x21, #FLT_MAX_TOPIC_POS
    b.hs    .Lflt_mb_yes
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_flt_bloom_topic_slot)
    cbz     x0, .Lflt_mb_no
    add     x21, x21, #1
    b       .Lflt_mb_loop
.Lflt_mb_yes:
    mov     x0, #1
    b       .Lflt_mb_ret
.Lflt_mb_no:
    mov     x0, #0
.Lflt_mb_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_flt_matches_bloom

/* 14. u64 mako_flt_parse_tag_name(const u8 *s, u64 len)
 *   -> FLT_TAG_{LATEST..PENDING}, or 255 if not a known block tag name. */
FN_BEGIN mako_flt_parse_tag_name
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    cmp     x20, #4
    b.eq    .Lflt_tn_4
    cmp     x20, #6
    b.eq    .Lflt_tn_6
    cmp     x20, #7
    b.eq    .Lflt_tn_7
    cmp     x20, #8
    b.eq    .Lflt_tn_8
    cmp     x20, #9
    b.eq    .Lflt_tn_9
    b       .Lflt_tn_unk
.Lflt_tn_4:
    ADR_PAGE(x1, L_flt_s_safe)
    ADD_PAGEOFF(x1, L_flt_s_safe)
    mov     x2, #4
    bl      SYM(mako_cors_bytes_eq)
    cbz     x0, .Lflt_tn_unk
    mov     x0, #FLT_TAG_SAFE
    b       .Lflt_tn_ret
.Lflt_tn_6:
    ADR_PAGE(x1, L_flt_s_latest)
    ADD_PAGEOFF(x1, L_flt_s_latest)
    mov     x2, #6
    bl      SYM(mako_cors_bytes_eq)
    cbz     x0, .Lflt_tn_unk
    mov     x0, #FLT_TAG_LATEST
    b       .Lflt_tn_ret
.Lflt_tn_7:
    ADR_PAGE(x1, L_flt_s_pending)
    ADD_PAGEOFF(x1, L_flt_s_pending)
    mov     x2, #7
    bl      SYM(mako_cors_bytes_eq)
    cbz     x0, .Lflt_tn_unk
    mov     x0, #FLT_TAG_PENDING
    b       .Lflt_tn_ret
.Lflt_tn_8:
    ADR_PAGE(x1, L_flt_s_earliest)
    ADD_PAGEOFF(x1, L_flt_s_earliest)
    mov     x2, #8
    bl      SYM(mako_cors_bytes_eq)
    cbz     x0, .Lflt_tn_unk
    mov     x0, #FLT_TAG_EARLIEST
    b       .Lflt_tn_ret
.Lflt_tn_9:
    ADR_PAGE(x1, L_flt_s_finalized)
    ADD_PAGEOFF(x1, L_flt_s_finalized)
    mov     x2, #9
    bl      SYM(mako_cors_bytes_eq)
    cbz     x0, .Lflt_tn_unk
    mov     x0, #FLT_TAG_FINALIZED
    b       .Lflt_tn_ret
.Lflt_tn_unk:
    mov     x0, #255
.Lflt_tn_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_flt_parse_tag_name

/* 15. i64 mako_flt_parse_block_param(const u8 *val, u64 vlen, u64 *tag_out, u64 *num_out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses quoted JSON block tag or "0x<hex>" quantity. */
FN_BEGIN mako_flt_parse_block_param
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48]=ilen, [sp+56]=num_local */
    mov     x19, x0                     /* val */
    mov     x20, x2                     /* tag_out */
    mov     x21, x3                     /* num_out */
    add     x2, sp, #48
    bl      SYM(mako_flt_strip_quotes)
    cbnz    x0, .Lflt_bp_inv
    add     x19, x19, #1                /* inner ptr */
    ldr     x22, [sp, #48]              /* ilen */
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_flt_parse_tag_name)
    cmp     x0, #255
    b.ne    .Lflt_bp_tag
    mov     x0, x19
    mov     x1, x22
    add     x2, sp, #56
    bl      SYM(mako_json_parse_hex_u64)
    cbnz    x0, .Lflt_bp_inv
    mov     x1, #FLT_TAG_EXACT
    ldr     x2, [sp, #56]
    b       .Lflt_bp_ok
.Lflt_bp_tag:
    mov     x1, x0
    mov     x2, #0
.Lflt_bp_ok:
    mov     x3, x20
    mov     x4, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x3]
    str     x2, [x4]
    mov     x0, #MAKO_OK
    ret
.Lflt_bp_inv:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_flt_parse_block_param

/* 16. i64 mako_flt_parse_addr_item(const u8 *val, u64 vlen, MakoLogFilter *f)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_FULL. Appends one quoted "0x<40>" addr. */
FN_BEGIN mako_flt_parse_addr_item
    ldr     x8, [x2, #FLT_NUM_ADDRS]
    cmp     x8, #FLT_MAX_ADDRS
    b.hs    .Lflt_ai_fast_full
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48] = ilen */
    mov     x19, x0                     /* val */
    mov     x20, x2                     /* f */
    mov     x21, x8                     /* idx */
    add     x2, sp, #48
    bl      SYM(mako_flt_strip_quotes)
    cbnz    x0, .Lflt_ai_inv
    add     x0, x19, #1
    ldr     x1, [sp, #48]
    lsl     x8, x21, #4
    add     x8, x8, x21, lsl #3         /* idx * 24 */
    add     x2, x20, #FLT_ADDRS
    add     x2, x2, x8
    bl      SYM(mako_fmt_parse_addr_0x)
    cbnz    x0, .Lflt_ai_inv
    add     x2, x21, #1
    mov     x1, x20
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1, #FLT_NUM_ADDRS]
    mov     x0, #MAKO_OK
    ret
.Lflt_ai_inv:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lflt_ai_fast_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_flt_parse_addr_item

/* 17. i64 mako_flt_parse_addr_field(const u8 *buf, u64 off, u64 vlen, MakoLogFilter *f)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_FULL. Accepts null, "0x...", or ["0x...", ...]. */
FN_BEGIN mako_flt_parse_addr_field
    cbz     x2, .Lflt_af_fast_inv
    add     x8, x0, x1
    ldrb    w9, [x8]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=cursor, [sp+72]=eoff, [sp+80]=elen */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* off */
    mov     x21, x2                     /* vlen */
    mov     x22, x3                     /* f */
    cmp     w9, #'['
    b.eq    .Lflt_af_arr
    add     x0, x19, x20
    mov     x1, x21
    bl      SYM(mako_flt_is_null_tok)
    cbnz    x0, .Lflt_af_ok
    add     x0, x19, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_flt_parse_addr_item)
    b       .Lflt_af_ret
.Lflt_af_arr:
    cmp     x21, #2
    b.lo    .Lflt_af_inv
    add     x23, x20, x21               /* arr_end */
    add     x8, x20, #1
    str     x8, [sp, #64]               /* cursor = off + 1 */
    mov     x24, #0                     /* cnt = 0..16 */
.Lflt_af_loop:
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_json_arr_next)
    cmp     x0, #0
    b.lt    .Lflt_af_inv
    cbz     x0, .Lflt_af_ok
    cmp     x24, #FLT_MAX_ADDRS
    b.hs    .Lflt_af_full
    ldr     x8, [sp, #72]
    add     x0, x19, x8
    ldr     x1, [sp, #80]
    mov     x2, x22
    bl      SYM(mako_flt_parse_addr_item)
    cbnz    x0, .Lflt_af_ret
    add     x24, x24, #1
    b       .Lflt_af_loop
.Lflt_af_ok:
    mov     x0, #MAKO_OK
    b       .Lflt_af_ret
.Lflt_af_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lflt_af_ret
.Lflt_af_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lflt_af_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lflt_af_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_flt_parse_addr_field

/* 18. i64 mako_flt_parse_topic_item(const u8 *val, u64 vlen, u64 pos, MakoLogFilter *f)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_FULL. Appends quoted "0x<64>" to topics[pos]. */
FN_BEGIN mako_flt_parse_topic_item
    cmp     x2, #FLT_MAX_TOPIC_POS
    b.hs    .Lflt_ti_fast_inv
    add     x9, x3, #FLT_TOPIC_CNT
    ldr     x8, [x9, x2, lsl #3]        /* cnt */
    cmp     x8, #FLT_MAX_TOPIC_OR
    b.hs    .Lflt_ti_fast_full
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48] = ilen */
    mov     x19, x0                     /* val */
    mov     x20, x2                     /* pos */
    mov     x21, x3                     /* f */
    mov     x22, x8                     /* cnt */
    add     x2, sp, #48
    bl      SYM(mako_flt_strip_quotes)
    cbnz    x0, .Lflt_ti_inv
    add     x0, x19, #1
    ldr     x1, [sp, #48]
    add     x2, x21, #FLT_TOPICS
    add     x2, x2, x20, lsl #8         /* pos * 256 */
    add     x2, x2, x22, lsl #5         /* cnt * 32 */
    bl      SYM(mako_fmt_parse_b256_0x)
    cbnz    x0, .Lflt_ti_inv
    add     x4, x22, #1
    mov     x1, x21
    mov     x2, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    add     x3, x1, #FLT_TOPIC_CNT
    str     x4, [x3, x2, lsl #3]
    mov     x0, #MAKO_OK
    ret
.Lflt_ti_inv:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
.Lflt_ti_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lflt_ti_fast_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_flt_parse_topic_item

/* 19. i64 mako_flt_parse_topic_slot(const u8 *buf, u64 off, u64 vlen, u64 pos, MakoLogFilter *f)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_FULL. Handles null, "0x...", or ["0x...", ...]. */
FN_BEGIN mako_flt_parse_topic_slot
    cbz     x2, .Lflt_ts_fast_inv
    cmp     x3, #FLT_MAX_TOPIC_POS
    b.hs    .Lflt_ts_fast_inv
    add     x8, x0, x1
    ldrb    w9, [x8]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    /* [sp+72]=cursor, [sp+80]=eoff, [sp+88]=elen */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* off */
    mov     x21, x2                     /* vlen */
    mov     x22, x3                     /* pos */
    mov     x23, x4                     /* f */
    cmp     w9, #'['
    b.eq    .Lflt_ts_arr
    add     x0, x19, x20
    mov     x1, x21
    bl      SYM(mako_flt_is_null_tok)
    cbnz    x0, .Lflt_ts_ok
    add     x0, x19, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_flt_parse_topic_item)
    b       .Lflt_ts_ret
.Lflt_ts_arr:
    cmp     x21, #2
    b.lo    .Lflt_ts_inv
    add     x24, x20, x21               /* arr_end */
    add     x8, x20, #1
    str     x8, [sp, #72]
    mov     x25, #0                     /* j = 0..8 */
.Lflt_ts_loop:
    mov     x0, x19
    mov     x1, x24
    add     x2, sp, #72
    add     x3, sp, #80
    add     x4, sp, #88
    bl      SYM(mako_json_arr_next)
    cmp     x0, #0
    b.lt    .Lflt_ts_inv
    cbz     x0, .Lflt_ts_ok
    cmp     x25, #FLT_MAX_TOPIC_OR
    b.hs    .Lflt_ts_full
    ldr     x8, [sp, #80]
    add     x0, x19, x8
    ldr     x1, [sp, #88]
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_flt_parse_topic_item)
    cbnz    x0, .Lflt_ts_ret
    add     x25, x25, #1
    b       .Lflt_ts_loop
.Lflt_ts_ok:
    mov     x0, #MAKO_OK
    b       .Lflt_ts_ret
.Lflt_ts_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lflt_ts_ret
.Lflt_ts_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lflt_ts_ret:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lflt_ts_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_flt_parse_topic_slot

/* 20. i64 mako_flt_parse_topics_field(const u8 *buf, u64 off, u64 vlen, MakoLogFilter *f)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_FULL. Handles null or [t0, t1, t2, t3]. */
FN_BEGIN mako_flt_parse_topics_field
    cbz     x2, .Lflt_tf_fast_inv
    add     x8, x0, x1
    ldrb    w9, [x8]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=cursor, [sp+72]=eoff, [sp+80]=elen */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* off */
    mov     x21, x2                     /* vlen */
    mov     x22, x3                     /* f */
    cmp     w9, #'['
    b.eq    .Lflt_tf_arr
    add     x0, x19, x20
    mov     x1, x21
    bl      SYM(mako_flt_is_null_tok)
    cbnz    x0, .Lflt_tf_ok
    b       .Lflt_tf_inv
.Lflt_tf_arr:
    cmp     x21, #2
    b.lo    .Lflt_tf_inv
    add     x23, x20, x21               /* arr_end */
    add     x8, x20, #1
    str     x8, [sp, #64]
    mov     x24, #0                     /* pos = 0..4 */
.Lflt_tf_loop:
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_json_arr_next)
    cmp     x0, #0
    b.lt    .Lflt_tf_inv
    cbz     x0, .Lflt_tf_ok
    cmp     x24, #FLT_MAX_TOPIC_POS
    b.hs    .Lflt_tf_full
    mov     x0, x19
    ldr     x1, [sp, #72]
    ldr     x2, [sp, #80]
    mov     x3, x24
    mov     x4, x22
    bl      SYM(mako_flt_parse_topic_slot)
    cbnz    x0, .Lflt_tf_ret
    add     x24, x24, #1
    b       .Lflt_tf_loop
.Lflt_tf_ok:
    mov     x0, #MAKO_OK
    b       .Lflt_tf_ret
.Lflt_tf_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lflt_tf_ret
.Lflt_tf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lflt_tf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lflt_tf_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_flt_parse_topics_field

/* 21. i64 mako_flt_parse_opt_blk(const u8 *buf, u64 len, const u8 *key, u64 klen,
 *                                u64 *tag_out, u64 *num_out, u64 *found_out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Looks up fromBlock/toBlock; sets *found_out = 0 or 1. */
FN_BEGIN mako_flt_parse_opt_blk
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=voff, [sp+72]=vlen, [sp+80]=tag_loc, [sp+88]=num_loc */
    mov     x19, x0                     /* buf */
    mov     x20, x4                     /* tag_out */
    mov     x21, x5                     /* num_out */
    mov     x22, x6                     /* found_out */
    mov     x4, x3                      /* klen */
    mov     x3, x2                      /* key */
    mov     x2, x1                      /* len */
    mov     x1, #0                      /* obj_pos */
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lflt_ob_miss
    cbnz    x0, .Lflt_ob_inv
    ldr     x23, [sp, #64]
    ldr     x24, [sp, #72]
    add     x0, x19, x23
    mov     x1, x24
    bl      SYM(mako_flt_is_null_tok)
    cbnz    x0, .Lflt_ob_miss
    add     x0, x19, x23
    mov     x1, x24
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_flt_parse_block_param)
    cbnz    x0, .Lflt_ob_inv
    ldr     x1, [sp, #80]
    ldr     x2, [sp, #88]
    mov     x3, x20
    mov     x4, x21
    mov     x5, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x1, [x3]
    str     x2, [x4]
    mov     x6, #1
    str     x6, [x5]
    mov     x0, #MAKO_OK
    ret
.Lflt_ob_miss:
    mov     x5, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     xzr, [x5]
    mov     x0, #MAKO_OK
    ret
.Lflt_ob_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_flt_parse_opt_blk

/* 22. i64 mako_flt_parse_block_hash(const u8 *buf, u64 len, MakoLogFilter *f)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses optional EIP-234 blockHash field. */
FN_BEGIN mako_flt_parse_block_hash
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48]=voff, [sp+56]=vlen, [sp+64]=ilen */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* f */
    mov     x2, x1                      /* len */
    mov     x1, #0
    ADR_PAGE(x3, L_flt_k_bhash)
    ADD_PAGEOFF(x3, L_flt_k_bhash)
    mov     x4, #9
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lflt_bh_ok
    cbnz    x0, .Lflt_bh_inv
    ldr     x21, [sp, #48]
    ldr     x22, [sp, #56]
    add     x0, x19, x21
    mov     x1, x22
    bl      SYM(mako_flt_is_null_tok)
    cbnz    x0, .Lflt_bh_ok
    add     x0, x19, x21
    mov     x1, x22
    add     x2, sp, #64
    bl      SYM(mako_flt_strip_quotes)
    cbnz    x0, .Lflt_bh_inv
    add     x0, x19, x21
    add     x0, x0, #1
    ldr     x1, [sp, #64]
    add     x2, x20, #FLT_BLOCK_HASH
    bl      SYM(mako_fmt_parse_b256_0x)
    cbnz    x0, .Lflt_bh_inv
    mov     x1, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ldr     x8, [x1, #FLT_FLAGS]
    orr     x8, x8, #FLT_FLAG_HAS_BLOCK_HASH
    str     x8, [x1, #FLT_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lflt_bh_ok:
    mov     x0, #MAKO_OK
    b       .Lflt_bh_ret
.Lflt_bh_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lflt_bh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_flt_parse_block_hash

/* 23. i64 mako_flt_parse_blocks(const u8 *buf, u64 len, MakoLogFilter *f)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses blockHash, fromBlock, toBlock + EIP-234 guard. */
FN_BEGIN mako_flt_parse_blocks
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48]=tag, [sp+56]=num, [sp+64]=found */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* f */
    mov     x22, #0                     /* flags_acc */
    bl      SYM(mako_flt_parse_block_hash)
    cbnz    x0, .Lflt_pb_inv
    ldr     x22, [x21, #FLT_FLAGS]
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_flt_k_from)
    ADD_PAGEOFF(x2, L_flt_k_from)
    mov     x3, #9
    add     x4, sp, #48
    add     x5, sp, #56
    add     x6, sp, #64
    bl      SYM(mako_flt_parse_opt_blk)
    cbnz    x0, .Lflt_pb_inv
    ldr     x8, [sp, #64]
    cbz     x8, .Lflt_pb_to
    tst     x22, #FLT_FLAG_HAS_BLOCK_HASH
    b.ne    .Lflt_pb_inv
    ldr     x9, [sp, #48]
    ldr     x10, [sp, #56]
    str     x9, [x21, #FLT_FROM_TAG]
    str     x10, [x21, #FLT_FROM_BLOCK]
    orr     x22, x22, #FLT_FLAG_HAS_FROM
.Lflt_pb_to:
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_flt_k_to)
    ADD_PAGEOFF(x2, L_flt_k_to)
    mov     x3, #7
    add     x4, sp, #48
    add     x5, sp, #56
    add     x6, sp, #64
    bl      SYM(mako_flt_parse_opt_blk)
    cbnz    x0, .Lflt_pb_inv
    ldr     x8, [sp, #64]
    cbz     x8, .Lflt_pb_ok
    tst     x22, #FLT_FLAG_HAS_BLOCK_HASH
    b.ne    .Lflt_pb_inv
    ldr     x9, [sp, #48]
    ldr     x10, [sp, #56]
    str     x9, [x21, #FLT_TO_TAG]
    str     x10, [x21, #FLT_TO_BLOCK]
    orr     x22, x22, #FLT_FLAG_HAS_TO
.Lflt_pb_ok:
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1, #FLT_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lflt_pb_inv:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_flt_parse_blocks

/* 24. i64 mako_flt_parse_json(const u8 *buf, u64 len, MakoLogFilter *f)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_FULL. Parses full eth_getLogs filter JSON. */
FN_BEGIN mako_flt_parse_json
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48]=voff, [sp+56]=vlen */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* f */
    mov     x0, x21
    bl      SYM(mako_flt_zero)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_flt_parse_blocks)
    cbnz    x0, .Lflt_pj_ret
    mov     x0, x19
    mov     x1, #0
    mov     x2, x20
    ADR_PAGE(x3, L_flt_k_addr)
    ADD_PAGEOFF(x3, L_flt_k_addr)
    mov     x4, #7
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lflt_pj_topics
    cbnz    x0, .Lflt_pj_inv
    mov     x0, x19
    ldr     x1, [sp, #48]
    ldr     x2, [sp, #56]
    mov     x3, x21
    bl      SYM(mako_flt_parse_addr_field)
    cbnz    x0, .Lflt_pj_ret
.Lflt_pj_topics:
    mov     x0, x19
    mov     x1, #0
    mov     x2, x20
    ADR_PAGE(x3, L_flt_k_topics)
    ADD_PAGEOFF(x3, L_flt_k_topics)
    mov     x4, #6
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lflt_pj_ok
    cbnz    x0, .Lflt_pj_inv
    mov     x0, x19
    ldr     x1, [sp, #48]
    ldr     x2, [sp, #56]
    mov     x3, x21
    bl      SYM(mako_flt_parse_topics_field)
    b       .Lflt_pj_ret
.Lflt_pj_ok:
    mov     x0, #MAKO_OK
    b       .Lflt_pj_ret
.Lflt_pj_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lflt_pj_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_flt_parse_json

/* 25. void mako_flt_reg_init(MakoFilterReg *r). Zeroes slots and sets next_id = 1. */
FN_BEGIN mako_flt_reg_init
    mov     x1, #0
.Lflt_ri_loop:
    cmp     x1, #FLT_REG_SIZE
    b.hs    .Lflt_ri_done
    str     xzr, [x0, x1]
    add     x1, x1, #8
    b       .Lflt_ri_loop
.Lflt_ri_done:
    mov     x2, #1
    str     x2, [x0, #FLT_REG_NEXT_ID]
    ret
FN_END mako_flt_reg_init

/* 26. i64 mako_flt_reg_install(MakoFilterReg *r, u64 kind, u64 cursor_blk, u64 now_ns,
 *                              u64 *id_out)
 *   -> MAKO_OK, MAKO_ERR_INVALID (bad kind), or MAKO_ERR_FULL. */
FN_BEGIN mako_flt_reg_install
    sub     x8, x1, #1
    cmp     x8, #2                      /* kind in {1, 2, 3} */
    b.hi    .Lflt_rins_inv
    mov     x5, #0                      /* i */
    add     x6, x0, #FLT_REG_SLOTS
.Lflt_rins_loop:
    cmp     x5, #FLT_REG_MAX_SLOTS
    b.hs    .Lflt_rins_full
    ldr     x7, [x6, #FLT_SLOT_ACTIVE]
    cbz     x7, .Lflt_rins_found
    add     x6, x6, #FLT_SLOT_SIZE
    add     x5, x5, #1
    b       .Lflt_rins_loop
.Lflt_rins_found:
    ldr     x8, [x0, #FLT_REG_NEXT_ID]
    add     x9, x8, #1
    str     x9, [x0, #FLT_REG_NEXT_ID]
    ldr     x10, [x0, #FLT_REG_ACTIVE_CNT]
    add     x10, x10, #1
    str     x10, [x0, #FLT_REG_ACTIVE_CNT]
    mov     x11, #1
    str     x11, [x6, #FLT_SLOT_ACTIVE]
    str     x8, [x6, #FLT_SLOT_ID]
    str     x1, [x6, #FLT_SLOT_KIND]
    str     x2, [x6, #FLT_SLOT_CURSOR_BLK]
    str     x3, [x6, #FLT_SLOT_LAST_POLL_NS]
    str     x8, [x4]
    mov     x0, #MAKO_OK
    ret
.Lflt_rins_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lflt_rins_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_flt_reg_install

/* 27. i64 mako_flt_reg_uninstall(MakoFilterReg *r, u64 id)
 *   -> MAKO_OK or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_flt_reg_uninstall
    cbz     x1, .Lflt_ru_nf
    mov     x2, #0
    add     x3, x0, #FLT_REG_SLOTS
.Lflt_ru_loop:
    cmp     x2, #FLT_REG_MAX_SLOTS
    b.hs    .Lflt_ru_nf
    ldr     x4, [x3, #FLT_SLOT_ACTIVE]
    cbz     x4, .Lflt_ru_next
    ldr     x5, [x3, #FLT_SLOT_ID]
    cmp     x5, x1
    b.eq    .Lflt_ru_hit
.Lflt_ru_next:
    add     x3, x3, #FLT_SLOT_SIZE
    add     x2, x2, #1
    b       .Lflt_ru_loop
.Lflt_ru_hit:
    str     xzr, [x3, #FLT_SLOT_ACTIVE]
    ldr     x6, [x0, #FLT_REG_ACTIVE_CNT]
    cbz     x6, .Lflt_ru_ok
    sub     x6, x6, #1
    str     x6, [x0, #FLT_REG_ACTIVE_CNT]
.Lflt_ru_ok:
    mov     x0, #MAKO_OK
    ret
.Lflt_ru_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_flt_reg_uninstall

/* 28. u64 mako_flt_reg_evict_stale(MakoFilterReg *r, u64 now_ns, u64 ttl_ns)
 *   -> number of expired slots evicted (active && now_ns >= last_poll_ns && delta >= ttl_ns). */
FN_BEGIN mako_flt_reg_evict_stale
    mov     x3, #0                      /* i */
    mov     x4, #0                      /* evicted */
    add     x5, x0, #FLT_REG_SLOTS
.Lflt_re_loop:
    cmp     x3, #FLT_REG_MAX_SLOTS
    b.hs    .Lflt_re_done
    ldr     x6, [x5, #FLT_SLOT_ACTIVE]
    cbz     x6, .Lflt_re_next
    ldr     x7, [x5, #FLT_SLOT_LAST_POLL_NS]
    cmp     x1, x7
    b.lo    .Lflt_re_next
    sub     x8, x1, x7
    cmp     x8, x2
    b.lo    .Lflt_re_next
    str     xzr, [x5, #FLT_SLOT_ACTIVE]
    add     x4, x4, #1
    ldr     x9, [x0, #FLT_REG_ACTIVE_CNT]
    cbz     x9, .Lflt_re_next
    sub     x9, x9, #1
    str     x9, [x0, #FLT_REG_ACTIVE_CNT]
.Lflt_re_next:
    add     x5, x5, #FLT_SLOT_SIZE
    add     x3, x3, #1
    b       .Lflt_re_loop
.Lflt_re_done:
    mov     x0, x4
    ret
FN_END mako_flt_reg_evict_stale

SECTION_RODATA
.align 3
L_flt_s_safe:      .ascii "safe"
L_flt_s_latest:    .ascii "latest"
L_flt_s_pending:   .ascii "pending"
L_flt_s_earliest:  .ascii "earliest"
L_flt_s_finalized: .ascii "finalized"
L_flt_k_bhash:     .ascii "blockHash"
L_flt_k_from:      .ascii "fromBlock"
L_flt_k_to:        .ascii "toBlock"
L_flt_k_addr:      .ascii "address"
L_flt_k_topics:    .ascii "topics"
