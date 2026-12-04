/* Bounded priority Engine Task Queue (Reset > Build > InsertUnsafe > Consolidate > Finalize)
 * with FIFO tie-breaking & severity-driven error handling, plus JWT HS256 HTTP Engine API
 * request framers in pure AArch64 assembly (zero heap, zero .rodata). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/json/json_defs.inc"
#include "../consensus.inc"

.text

/* u64 mako_etq_task_priority(u64 kind) -> 1..5 for valid task kinds, else 0. */
FN_BEGIN mako_etq_task_priority
    cbz     x0, .Letp_bad
    cmp     x0, #MAKO_ETASK_RESET
    b.hi    .Letp_bad
    ret
.Letp_bad:
    mov     x0, #0
    ret
FN_END mako_etq_task_priority

/* u64 mako_etq_item_higher(const EngineTaskItem *a, const EngineTaskItem *b) -> 1 iff a > b.
 * Strict total order on (priority DESC, seq ASC) matching BinaryHeap<(Task, Reverse<u64>)>. */
FN_BEGIN mako_etq_item_higher
    ldp     x2, x3, [x0, #ETASK_KIND]       /* a.kind, a.seq */
    ldp     x4, x5, [x1, #ETASK_KIND]       /* b.kind, b.seq */
    cmp     x2, x4
    b.hi    .Leih_yes
    b.lo    .Leih_no
    cmp     x3, x5
    cset    x0, lo
    ret
.Leih_yes:
    mov     x0, #1
    ret
.Leih_no:
    mov     x0, #0
    ret
FN_END mako_etq_item_higher

/* u64 mako_etq_copy64(EngineTaskItem *dst, const EngineTaskItem *src) -> 0.
 * Alias-safe load-all-then-store-all 64-byte EngineTaskItem copy. */
FN_BEGIN mako_etq_copy64
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    mov     x0, #0
    ret
FN_END mako_etq_copy64

/* u64 mako_etq_swap64(EngineTaskItem *a, EngineTaskItem *b) -> 0.
 * Zero-spill load-all-then-store-all 64-byte EngineTaskItem swap. */
FN_BEGIN mako_etq_swap64
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    ldp     x6, x7, [x0, #32]
    ldp     x8, x9, [x0, #48]
    ldp     x10, x11, [x1, #0]
    ldp     x12, x13, [x1, #16]
    ldp     x14, x15, [x1, #32]
    ldp     x16, x17, [x1, #48]
    stp     x10, x11, [x0, #0]
    stp     x12, x13, [x0, #16]
    stp     x14, x15, [x0, #32]
    stp     x16, x17, [x0, #48]
    stp     x2, x3, [x1, #0]
    stp     x4, x5, [x1, #16]
    stp     x6, x7, [x1, #32]
    stp     x8, x9, [x1, #48]
    mov     x0, #0
    ret
FN_END mako_etq_swap64

/* u64 mako_etq_init(EngineTaskQueue *q) -> MAKO_OK. */
FN_BEGIN mako_etq_init
    stp     xzr, xzr, [x0, #ETQ_LEN]
    stp     xzr, xzr, [x0, #ETQ_DROPPED]
    mov     x0, #MAKO_OK
    ret
FN_END mako_etq_init

/* u64 mako_etq_clear(EngineTaskQueue *q) -> MAKO_OK. Clears queue, preserving next_seq/stats. */
FN_BEGIN mako_etq_clear
    str     xzr, [x0, #ETQ_LEN]
    mov     x0, #MAKO_OK
    ret
FN_END mako_etq_clear

/* i64 mako_etq_peek(EngineTaskItem *out, const EngineTaskQueue *q) -> 0 or NOT_FOUND. */
FN_BEGIN mako_etq_peek
    ldr     x2, [x1, #ETQ_LEN]
    cbz     x2, .Leqk_nf
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x1, x1, #ETQ_ITEMS
    bl      SYM(mako_etq_copy64)
    ldp     x29, x30, [sp], #16
    mov     x0, #MAKO_OK
    ret
.Leqk_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_etq_peek

/* i64 mako_etq_push(EngineTaskQueue *q, u64 kind, u64 arg0, u64 arg1, const u8 hash32_opt[32])
 *   -> MAKO_OK, MAKO_ERR_INVALID, MAKO_ERR_OVERFLOW, or MAKO_ERR_FULL.
 * Appends task with monotonic FIFO seq and restores binary max-heap property via sift-up. */
FN_BEGIN mako_etq_push
    cbz     x1, .Leqp_inv
    cmp     x1, #MAKO_ETASK_RESET
    b.hi    .Leqp_inv
    ldp     x5, x6, [x0, #ETQ_LEN]          /* len, next_seq */
    cmp     x5, #MAKO_ETQ_CAP
    b.hs    .Leqp_full
    adds    x7, x6, #1
    b.cs    .Leqp_ovf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* q */
    mov     x20, x5                         /* idx = old_len */
    add     x22, x19, #ETQ_ITEMS            /* items base */
    add     x8, x22, x20, lsl #6            /* &items[idx] */
    stp     x1, x6, [x8, #ETASK_KIND]       /* kind, seq */
    stp     x2, x3, [x8, #ETASK_ARG0]       /* arg0, arg1 */
    cbz     x4, .Leqp_zhash
    ldp     x9, x10, [x4, #0]
    ldp     x11, x12, [x4, #16]
    stp     x9, x10, [x8, #ETASK_HASH]
    stp     x11, x12, [x8, #(ETASK_HASH + 16)]
    b       .Leqp_commit_hdr
.Leqp_zhash:
    stp     xzr, xzr, [x8, #ETASK_HASH]
    stp     xzr, xzr, [x8, #(ETASK_HASH + 16)]
.Leqp_commit_hdr:
    add     x5, x20, #1
    stp     x5, x7, [x19, #ETQ_LEN]         /* len = idx+1, next_seq = seq+1 */
.Leqp_loop:
    cbz     x20, .Leqp_ok
    sub     x21, x20, #1
    lsr     x21, x21, #1                    /* parent = (idx - 1) >> 1 */
    add     x0, x22, x20, lsl #6
    add     x1, x22, x21, lsl #6
    bl      SYM(mako_etq_item_higher)
    cbz     x0, .Leqp_ok
    add     x0, x22, x20, lsl #6
    add     x1, x22, x21, lsl #6
    bl      SYM(mako_etq_swap64)
    mov     x20, x21
    b       .Leqp_loop
.Leqp_ok:
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Leqp_full:
    ldr     x8, [x0, #ETQ_DROPPED]
    add     x8, x8, #1
    str     x8, [x0, #ETQ_DROPPED]
    mov     x0, #MAKO_ERR_FULL
    ret
.Leqp_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Leqp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_etq_push

/* i64 mako_etq_pop(EngineTaskItem *out, EngineTaskQueue *q)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND, or MAKO_ERR_INVALID (corrupted len > cap).
 * Pops highest-priority (and oldest FIFO) task and restores heap via sift-down. */
FN_BEGIN mako_etq_pop
    ldr     x2, [x1, #ETQ_LEN]
    cbz     x2, .Leqo_nf
    cmp     x2, #MAKO_ETQ_CAP
    b.hi    .Leqo_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                         /* q */
    sub     x21, x2, #1                     /* new_len */
    add     x22, x19, #ETQ_ITEMS            /* items base */
    mov     x1, x22
    bl      SYM(mako_etq_copy64)            /* out = items[0] */
    str     x21, [x19, #ETQ_LEN]
    cbz     x21, .Leqo_ok
    mov     x0, x22
    add     x1, x22, x21, lsl #6            /* &items[new_len] */
    bl      SYM(mako_etq_copy64)            /* items[0] = items[new_len] */
    mov     x20, #0                         /* idx = 0 */
.Leqo_loop:
    lsl     x23, x20, #1
    add     x23, x23, #1                    /* left = 2*idx + 1 */
    cmp     x23, x21
    b.hs    .Leqo_ok
    mov     x24, x23                        /* best = left */
    add     x2, x23, #1                     /* right = left + 1 */
    cmp     x2, x21
    b.hs    .Leqo_cmp_cur
    add     x0, x22, x2, lsl #6
    add     x1, x22, x23, lsl #6
    bl      SYM(mako_etq_item_higher)
    cbz     x0, .Leqo_cmp_cur
    add     x24, x23, #1                    /* best = right */
.Leqo_cmp_cur:
    add     x0, x22, x24, lsl #6
    add     x1, x22, x20, lsl #6
    bl      SYM(mako_etq_item_higher)
    cbz     x0, .Leqo_ok
    add     x0, x22, x20, lsl #6
    add     x1, x22, x24, lsl #6
    bl      SYM(mako_etq_swap64)
    mov     x20, x24
    b       .Leqo_loop
.Leqo_ok:
    mov     x0, #MAKO_OK
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Leqo_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Leqo_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_etq_pop

/* i64 mako_etq_on_error(EngineTaskQueue *q, u64 severity)
 *   -> MAKO_ETQ_ACT_* (0..4) or MAKO_ERR_INVALID.
 * Mirrors base-ref EngineTaskErrorSeverity drain semantics:
 *   TEMPORARY/DEFERRED: retain head; FLUSH/CRITICAL: pop head; RESET: clear & enqueue Reset. */
FN_BEGIN mako_etq_on_error
    cbz     x1, .Leqe_retry
    cmp     x1, #MAKO_ESEV_DEFERRED
    b.eq    .Leqe_defer
    cmp     x1, #MAKO_ESEV_CRITICAL
    b.hi    .Leqe_inv
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#95]: 64B scratch EngineTaskItem for pop. */
    mov     x19, x0                         /* q */
    mov     x20, x1                         /* severity */
    cmp     x20, #MAKO_ESEV_RESET
    b.eq    .Leqe_reset
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    mov     x0, x20                         /* FLUSH(2) or CRITICAL(4) */
    b       .Leqe_ret
.Leqe_reset:
    mov     x0, x19
    bl      SYM(mako_etq_clear)
    ldr     x2, [x19, #ETQ_RESET_COUNT]
    add     x2, x2, #1
    str     x2, [x19, #ETQ_RESET_COUNT]
    mov     x0, x19
    mov     x1, #MAKO_ETASK_RESET
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    mov     x0, #MAKO_ETQ_ACT_RESET
.Leqe_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Leqe_retry:
    mov     x0, #MAKO_ETQ_ACT_RETRY
    ret
.Leqe_defer:
    mov     x0, #MAKO_ETQ_ACT_DEFER
    ret
.Leqe_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_etq_on_error

/* i64 mako_eng_http_frame_body(u8 *out, u64 out_cap, const EngineHttpCfg *hcfg,
 *                              const u8 *json_body, u64 body_len)
 *   -> written HTTP byte length (>= 0) or < 0.
 * Wraps JSON-RPC body into signed HS256 JWT HTTP/1.1 POST "/" via mako_http_write_engine_req. */
FN_BEGIN mako_eng_http_frame_body
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    /* [sp,#16..#39]: MakoJsonWriter (24B). */
    stp     x0, x1, [sp, #(16 + JSON_W_BUF)]
    str     xzr, [sp, #(16 + JSON_W_LEN)]
    mov     x7, x2                          /* hcfg */
    mov     x5, x3                          /* body */
    mov     x6, x4                          /* body_len */
    add     x0, sp, #16                     /* &w */
    ldp     x1, x2, [x7, #EHTTP_HOST_PTR]   /* host, host_len */
    ldp     x3, x4, [x7, #EHTTP_SECRET_PTR] /* secret, now_secs */
    bl      SYM(mako_http_write_engine_req)
    cbnz    x0, .Lehf_ret
    ldr     x0, [sp, #(16 + JSON_W_LEN)]
.Lehf_ret:
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_eng_http_frame_body

/* i64 mako_eng_http_build_fcu(u8 *out, u64 out_cap, const EngineHttpCfg *hcfg,
 *                             const RollupConfig *rcfg, const ForkchoiceState *fcs,
 *                             const EnginePayloadAttrs *attrs_opt, u64 target_ts)
 *   -> HTTP byte length (>= 0) or < 0. */
FN_BEGIN mako_eng_http_build_fcu
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#87]: MakoJsonWriter (24B) backed by hcfg->scratch. */
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* out_cap */
    mov     x21, x2                         /* hcfg */
    mov     x22, x4                         /* fcs */
    mov     x23, x5                         /* attrs_opt */
    mov     x0, x3                          /* rcfg */
    mov     x1, x6                          /* target_ts */
    bl      SYM(mako_engine_fcu_version)
    mov     x2, x0                          /* ver (2 or 3) */
    ldp     x5, x6, [x21, #EHTTP_SCRATCH_PTR]
    stp     x5, x6, [sp, #(64 + JSON_W_BUF)]
    str     xzr, [sp, #(64 + JSON_W_LEN)]
    add     x0, sp, #64
    ldr     x1, [x21, #EHTTP_REQ_ID]
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_eng_build_fcu_req)
    cbnz    x0, .Lehbf_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [x21, #EHTTP_SCRATCH_PTR]
    ldr     x4, [sp, #(64 + JSON_W_LEN)]
    bl      SYM(mako_eng_http_frame_body)
.Lehbf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_eng_http_build_fcu

/* i64 mako_eng_http_build_new_payload(u8 *out, u64 out_cap, const EngineHttpCfg *hcfg,
 *                                     const RollupConfig *rcfg, const EngineExecPayload *pl)
 *   -> HTTP byte length (>= 0) or < 0. */
FN_BEGIN mako_eng_http_build_new_payload
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#71]: MakoJsonWriter (24B) backed by hcfg->scratch. */
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* out_cap */
    mov     x21, x2                         /* hcfg */
    mov     x22, x4                         /* pl */
    mov     x0, x3                          /* rcfg */
    ldr     x1, [x22, #ENGP_TIMESTAMP]
    bl      SYM(mako_engine_new_payload_version)
    mov     x2, x0                          /* ver (2, 3, or 4) */
    ldp     x5, x6, [x21, #EHTTP_SCRATCH_PTR]
    stp     x5, x6, [sp, #(48 + JSON_W_BUF)]
    str     xzr, [sp, #(48 + JSON_W_LEN)]
    add     x0, sp, #48
    ldr     x1, [x21, #EHTTP_REQ_ID]
    mov     x3, x22
    bl      SYM(mako_eng_build_new_payload_req)
    cbnz    x0, .Lehbn_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [x21, #EHTTP_SCRATCH_PTR]
    ldr     x4, [sp, #(48 + JSON_W_LEN)]
    bl      SYM(mako_eng_http_frame_body)
.Lehbn_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_eng_http_build_new_payload

/* i64 mako_eng_http_build_get_payload(u8 *out, u64 out_cap, const EngineHttpCfg *hcfg,
 *                                     const RollupConfig *rcfg, u64 payload_id, u64 target_ts)
 *   -> HTTP byte length (>= 0) or < 0. */
FN_BEGIN mako_eng_http_build_get_payload
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#71]: MakoJsonWriter (24B) backed by hcfg->scratch. */
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* out_cap */
    mov     x21, x2                         /* hcfg */
    mov     x22, x4                         /* payload_id */
    mov     x0, x3                          /* rcfg */
    mov     x1, x5                          /* target_ts */
    bl      SYM(mako_engine_get_payload_version)
    mov     x2, x0                          /* ver (2, 3, or 4) */
    ldp     x5, x6, [x21, #EHTTP_SCRATCH_PTR]
    stp     x5, x6, [sp, #(48 + JSON_W_BUF)]
    str     xzr, [sp, #(48 + JSON_W_LEN)]
    add     x0, sp, #48
    ldr     x1, [x21, #EHTTP_REQ_ID]
    mov     x3, x22
    bl      SYM(mako_eng_build_get_payload_req)
    cbnz    x0, .Lehbg_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [x21, #EHTTP_SCRATCH_PTR]
    ldr     x4, [sp, #(48 + JSON_W_LEN)]
    bl      SYM(mako_eng_http_frame_body)
.Lehbg_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_eng_http_build_get_payload
