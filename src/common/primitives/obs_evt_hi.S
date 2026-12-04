/* Base Observability Event Type String Table — High Half (variants 20..40). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* ============================================================================
 * mako_obs_event_type_str_hi(u64 rel_idx, Slice *out) -> i64
 *   Looks up canonical SCREAMING_SNAKE_CASE Slice for event_type (20 + rel_idx)
 *   where rel_idx in 0..20. Returns MAKO_OK or MAKO_ERR_INVALID if rel_idx >= 21.
 * ============================================================================ */
FN_BEGIN mako_obs_event_type_str_hi
    cmp     x0, #21
    b.hs    .L_obs_esh_err
    ADR_PAGE(x2, .L_obs_evth_tbl)
    ADD_PAGEOFF(x2, .L_obs_evth_tbl)
    ldr     w3, [x2, x0, lsl #2]
    and     x4, x3, #0xffff
    lsr     x5, x3, #16
    ADR_PAGE(x6, .L_obs_evth_pool)
    ADD_PAGEOFF(x6, .L_obs_evth_pool)
    add     x6, x6, x4
    str     x6, [x1, #SLICE_PTR]
    str     x5, [x1, #SLICE_LEN]
    mov     x0, #MAKO_OK
    ret
.L_obs_esh_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_obs_event_type_str_hi

SECTION_RODATA
    .balign 4
.L_obs_evth_tbl:
    .hword  0, 24                       /* 20: TXPOOL_PENDING_TO_QUEUED */
    .hword  24, 24                      /* 21: TXPOOL_QUEUED_TO_PENDING */
    .hword  48, 14                      /* 22: TXPOOL_DROPPED */
    .hword  62, 15                      /* 23: TXPOOL_REPLACED */
    .hword  77, 26                      /* 24: TXPOOL_TRACKING_OVERFLOWED */
    .hword  103, 30                     /* 25: TXPOOL_BUILDER_FORWARD_ATTEMPT */
    .hword  133, 30                     /* 26: TXPOOL_BUILDER_FORWARD_SUCCESS */
    .hword  163, 30                     /* 27: TXPOOL_BUILDER_FORWARD_FAILURE */
    .hword  193, 30                     /* 28: TXPOOL_BUILDER_FORWARD_DROPPED */
    .hword  223, 23                     /* 29: TXPOOL_BUILDER_CONSUMED */
    .hword  246, 32                     /* 30: TXPOOL_VALIDATED_INSERT_ACCEPTED */
    .hword  278, 32                     /* 31: TXPOOL_VALIDATED_INSERT_REJECTED */
    .hword  310, 27                     /* 32: TXPOOL_SEND_RAW_TRANSACTION */
    .hword  337, 36                     /* 33: TXPOOL_SEND_RAW_TRANSACTION_VALIDITY */
    .hword  373, 18                     /* 34: BUILDER_CONSIDERED */
    .hword  391, 16                     /* 35: BUILDER_ACCEPTED */
    .hword  407, 16                     /* 36: BUILDER_REJECTED */
    .hword  423, 16                     /* 37: BUILDER_DEFERRED */
    .hword  439, 15                     /* 38: BUILDER_EXPIRED */
    .hword  454, 16                     /* 39: BUILDER_INCLUDED */
    .hword  470, 25                     /* 40: BUILDER_PAYLOAD_FINALIZED */

.L_obs_evth_pool:
    .ascii  "TXPOOL_PENDING_TO_QUEUED"
    .ascii  "TXPOOL_QUEUED_TO_PENDING"
    .ascii  "TXPOOL_DROPPED"
    .ascii  "TXPOOL_REPLACED"
    .ascii  "TXPOOL_TRACKING_OVERFLOWED"
    .ascii  "TXPOOL_BUILDER_FORWARD_ATTEMPT"
    .ascii  "TXPOOL_BUILDER_FORWARD_SUCCESS"
    .ascii  "TXPOOL_BUILDER_FORWARD_FAILURE"
    .ascii  "TXPOOL_BUILDER_FORWARD_DROPPED"
    .ascii  "TXPOOL_BUILDER_CONSUMED"
    .ascii  "TXPOOL_VALIDATED_INSERT_ACCEPTED"
    .ascii  "TXPOOL_VALIDATED_INSERT_REJECTED"
    .ascii  "TXPOOL_SEND_RAW_TRANSACTION"
    .ascii  "TXPOOL_SEND_RAW_TRANSACTION_VALIDITY"
    .ascii  "BUILDER_CONSIDERED"
    .ascii  "BUILDER_ACCEPTED"
    .ascii  "BUILDER_REJECTED"
    .ascii  "BUILDER_DEFERRED"
    .ascii  "BUILDER_EXPIRED"
    .ascii  "BUILDER_INCLUDED"
    .ascii  "BUILDER_PAYLOAD_FINALIZED"
