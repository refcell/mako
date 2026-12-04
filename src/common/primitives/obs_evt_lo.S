/* Base Observability Event Type String Table — Low Half (variants 0..19). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* ============================================================================
 * mako_obs_event_type_str_lo(u64 idx, Slice *out) -> i64
 *   Looks up canonical SCREAMING_SNAKE_CASE Slice for event_type idx in 0..19.
 *   Returns MAKO_OK or MAKO_ERR_INVALID if idx >= 20.
 * ============================================================================ */
FN_BEGIN mako_obs_event_type_str_lo
    cmp     x0, #20
    b.hs    .L_obs_esl_err
    ADR_PAGE(x2, .L_obs_evtl_tbl)
    ADD_PAGEOFF(x2, .L_obs_evtl_tbl)
    ldr     w3, [x2, x0, lsl #2]
    and     x4, x3, #0xffff
    lsr     x5, x3, #16
    ADR_PAGE(x6, .L_obs_evtl_pool)
    ADD_PAGEOFF(x6, .L_obs_evtl_pool)
    add     x6, x6, x4
    str     x6, [x1, #SLICE_PTR]
    str     x5, [x1, #SLICE_LEN]
    mov     x0, #MAKO_OK
    ret
.L_obs_esl_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_obs_event_type_str_lo

SECTION_RODATA
    .balign 4
.L_obs_evtl_tbl:
    .hword  0, 14                       /* 0:  PROXY_RECEIVED */
    .hword  14, 14                      /* 1:  PROXY_REJECTED */
    .hword  28, 25                      /* 2:  PROXY_VALIDATION_ACCEPTED */
    .hword  53, 25                      /* 3:  PROXY_VALIDATION_REJECTED */
    .hword  78, 23                      /* 4:  PROXY_ROUTED_TO_BACKEND */
    .hword  101, 21                     /* 5:  PROXY_BACKEND_SUCCESS */
    .hword  122, 21                     /* 6:  PROXY_BACKEND_FAILURE */
    .hword  143, 25                     /* 7:  PROXY_INGRESS_RPC_ATTEMPT */
    .hword  168, 25                     /* 8:  PROXY_INGRESS_RPC_SUCCESS */
    .hword  193, 25                     /* 9:  PROXY_INGRESS_RPC_FAILURE */
    .hword  218, 16                     /* 10: INGRESS_RECEIVED */
    .hword  234, 18                     /* 11: SIMULATION_STARTED */
    .hword  252, 20                     /* 12: SIMULATION_SUCCEEDED */
    .hword  272, 17                     /* 13: SIMULATION_FAILED */
    .hword  289, 29                     /* 14: INGRESS_METERING_SEND_ATTEMPT */
    .hword  318, 29                     /* 15: INGRESS_METERING_SEND_SUCCESS */
    .hword  347, 29                     /* 16: INGRESS_METERING_SEND_FAILURE */
    .hword  376, 29                     /* 17: INGRESS_METERING_SEND_DROPPED */
    .hword  405, 14                     /* 18: TXPOOL_PENDING */
    .hword  419, 13                     /* 19: TXPOOL_QUEUED */

.L_obs_evtl_pool:
    .ascii  "PROXY_RECEIVED"
    .ascii  "PROXY_REJECTED"
    .ascii  "PROXY_VALIDATION_ACCEPTED"
    .ascii  "PROXY_VALIDATION_REJECTED"
    .ascii  "PROXY_ROUTED_TO_BACKEND"
    .ascii  "PROXY_BACKEND_SUCCESS"
    .ascii  "PROXY_BACKEND_FAILURE"
    .ascii  "PROXY_INGRESS_RPC_ATTEMPT"
    .ascii  "PROXY_INGRESS_RPC_SUCCESS"
    .ascii  "PROXY_INGRESS_RPC_FAILURE"
    .ascii  "INGRESS_RECEIVED"
    .ascii  "SIMULATION_STARTED"
    .ascii  "SIMULATION_SUCCEEDED"
    .ascii  "SIMULATION_FAILED"
    .ascii  "INGRESS_METERING_SEND_ATTEMPT"
    .ascii  "INGRESS_METERING_SEND_SUCCESS"
    .ascii  "INGRESS_METERING_SEND_FAILURE"
    .ascii  "INGRESS_METERING_SEND_DROPPED"
    .ascii  "TXPOOL_PENDING"
    .ascii  "TXPOOL_QUEUED"
