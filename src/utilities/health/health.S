/* Zero-alloc /healthz, /readyz, /metrics & go-ethereum GET / health router in AArch64.
 * Mirrors base/base/crates/utilities/health (HealthServer, EthHealthCheckLayer, HealthzRpc). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../http/http_defs.inc"
#include "health_defs.inc"

SECTION_RODATA
L_hlth_ok_body:     .ascii "{\"status\":\"ok\"}"            /* 15 bytes */
L_hlth_rdy_true:    .ascii "{\"ready\":true}"               /* 14 bytes */
L_hlth_rdy_false:   .ascii "{\"ready\":false}"              /* 15 bytes */
L_hlth_rpc_ver_pfx: .ascii ",\"result\":{\"version\":"      /* 21 bytes */
L_hlth_rpc_ver_end: .ascii "}}"                             /*  2 bytes */
L_hlth_empty:       .ascii ""

/* 1. void mako_health_init(MakoHealthState *st).
 * Initializes state as not-ready (503) with all probe counters zeroed. */
FN_BEGIN mako_health_init
    stp     xzr, xzr, [x0, #HEALTH_OFF_READY]
    stp     xzr, xzr, [x0, #HEALTH_OFF_READY_OK_CNT]
    ret
FN_END mako_health_init

/* 2. void mako_health_set_ready(MakoHealthState *st, u64 ready).
 * Normalizes ready to {0, 1} and updates readiness flag. */
FN_BEGIN mako_health_set_ready
    cmp     x1, #0
    cset    x1, ne
    str     x1, [x0, #HEALTH_OFF_READY]
    ret
FN_END mako_health_set_ready

/* 3. u64 mako_health_is_ready(const MakoHealthState *st) -> 0 or 1. */
FN_BEGIN mako_health_is_ready
    ldr     x1, [x0, #HEALTH_OFF_READY]
    cmp     x1, #0
    cset    x0, ne
    ret
FN_END mako_health_is_ready

/* 4. u64 mako_health_match_path(const u8 *buf, u64 off, u64 len) -> HEALTH_ROUTE_*.
 * Matches "/", "/?", "/healthz", "/readyz", "/metrics"; else HEALTH_ROUTE_PASSTHROUGH. */
FN_BEGIN mako_health_match_path
    add     x3, x0, x1                  /* p = buf + off */
    cmp     x2, #1
    b.ne    .Lhmp_len2
    ldrb    w4, [x3]
    cmp     w4, #'/'
    b.ne    .Lhmp_none
    mov     x0, #HEALTH_ROUTE_ALB_ROOT
    ret
.Lhmp_len2:
    cmp     x2, #2
    b.ne    .Lhmp_len7
    ldrh    w4, [x3]                    /* "/?" -> 0x3f2f LE16 */
    movz    w5, #0x3f2f
    cmp     w4, w5
    b.ne    .Lhmp_none
    mov     x0, #HEALTH_ROUTE_ALB_ROOT
    ret
.Lhmp_len7:
    cmp     x2, #7
    b.ne    .Lhmp_len8
    ldr     w4, [x3]                    /* "/rea" -> 0x6165722f LE32 */
    movz    w5, #0x722f
    movk    w5, #0x6165, lsl #16
    cmp     w4, w5
    b.ne    .Lhmp_none
    ldrh    w4, [x3, #4]                /* "dy" -> 0x7964 LE16 */
    movz    w5, #0x7964
    cmp     w4, w5
    b.ne    .Lhmp_none
    ldrb    w4, [x3, #6]
    cmp     w4, #'z'
    b.ne    .Lhmp_none
    mov     x0, #HEALTH_ROUTE_READYZ
    ret
.Lhmp_len8:
    cmp     x2, #8
    b.ne    .Lhmp_none
    ldr     x4, [x3]
    /* "/healthz" -> 0x7a68746c6165682f LE64 */
    movz    x5, #0x682f
    movk    x5, #0x6165, lsl #16
    movk    x5, #0x746c, lsl #32
    movk    x5, #0x7a68, lsl #48
    cmp     x4, x5
    b.ne    .Lhmp_metrics
    mov     x0, #HEALTH_ROUTE_HEALTHZ
    ret
.Lhmp_metrics:
    /* "/metrics" -> 0x7363697274656d2f LE64 */
    movz    x5, #0x6d2f
    movk    x5, #0x7465, lsl #16
    movk    x5, #0x6972, lsl #32
    movk    x5, #0x7363, lsl #48
    cmp     x4, x5
    b.ne    .Lhmp_none
    mov     x0, #HEALTH_ROUTE_METRICS
    ret
.Lhmp_none:
    mov     x0, #HEALTH_ROUTE_PASSTHROUGH
    ret
FN_END mako_health_match_path

/* 5. u64 mako_health_classify(const u8 *req_buf, const MakoHttpReq *req) -> HEALTH_ROUTE_*.
 * Applies EthHealthCheckLayer (empty GET / or GET /?) and GET-only rules for probes. */
FN_BEGIN mako_health_classify
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1                     /* req */
    ldp     x1, x2, [x19, #HTTP_REQ_PATH_OFF]
    bl      SYM(mako_health_match_path)
    cbz     x0, .Lhc_ret                /* PASSTHROUGH */
    ldr     x1, [x19, #HTTP_REQ_METHOD]
    cmp     x0, #HEALTH_ROUTE_ALB_ROOT
    b.ne    .Lhc_probe
    /* EthHealthCheckLayer: short-circuit iff GET + content_len==0 + body_len==0. */
    cmp     x1, #HTTP_METHOD_GET
    b.ne    .Lhc_pass
    ldr     x2, [x19, #HTTP_REQ_CONTENT_LEN]
    cbnz    x2, .Lhc_pass
    ldr     x3, [x19, #HTTP_REQ_BODY_LEN]
    cbnz    x3, .Lhc_pass
    b       .Lhc_ret                    /* HEALTH_ROUTE_ALB_ROOT */
.Lhc_probe:
    cmp     x1, #HTTP_METHOD_GET
    b.eq    .Lhc_ret                    /* HEALTHZ / READYZ / METRICS */
    mov     x0, #HEALTH_ROUTE_METHOD_ERR
    b       .Lhc_ret
.Lhc_pass:
    mov     x0, #HEALTH_ROUTE_PASSTHROUGH
.Lhc_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_health_classify

/* 6. i64 mako_health_handle_http(MakoHealthState *st, const u8 *req_buf,
 *      const MakoHttpReq *req, const u8 *metrics_body, u64 metrics_len,
 *      u8 *resp_dst, u64 resp_cap) -> bytes written (>0), 0 if PASSTHROUGH, or <0 on error. */
FN_BEGIN mako_health_handle_http
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* st */
    mov     x20, x3                     /* metrics_body */
    mov     x21, x4                     /* metrics_len */
    mov     x22, x5                     /* resp_dst */
    mov     x23, x6                     /* resp_cap */
    mov     x0, x1                      /* req_buf */
    mov     x1, x2                      /* req */
    bl      SYM(mako_health_classify)
    cbz     x0, .Lhh_done               /* 0 = PASSTHROUGH */
    cmp     x0, #HEALTH_ROUTE_HEALTHZ
    b.eq    .Lhh_healthz
    cmp     x0, #HEALTH_ROUTE_READYZ
    b.eq    .Lhh_readyz
    cmp     x0, #HEALTH_ROUTE_METRICS
    b.eq    .Lhh_metrics
    cmp     x0, #HEALTH_ROUTE_ALB_ROOT
    b.eq    .Lhh_alb
    /* HEALTH_ROUTE_METHOD_ERR -> 405 empty body */
    mov     x2, #405
    ADR_PAGE(x3, L_hlth_empty)
    ADD_PAGEOFF(x3, L_hlth_empty)
    mov     x4, #0
    b       .Lhh_write
.Lhh_alb:
    /* Saturating increment liveness_cnt; 200 OK empty body. */
    ldr     x8, [x19, #HEALTH_OFF_LIVENESS_CNT]
    adds    x9, x8, #1
    csel    x8, x8, x9, cs
    str     x8, [x19, #HEALTH_OFF_LIVENESS_CNT]
    mov     x2, #200
    ADR_PAGE(x3, L_hlth_empty)
    ADD_PAGEOFF(x3, L_hlth_empty)
    mov     x4, #0
    b       .Lhh_write
.Lhh_healthz:
    ldr     x8, [x19, #HEALTH_OFF_LIVENESS_CNT]
    adds    x9, x8, #1
    csel    x8, x8, x9, cs
    str     x8, [x19, #HEALTH_OFF_LIVENESS_CNT]
    mov     x2, #200
    ADR_PAGE(x3, L_hlth_ok_body)
    ADD_PAGEOFF(x3, L_hlth_ok_body)
    mov     x4, #15
    b       .Lhh_write
.Lhh_readyz:
    ldr     x10, [x19, #HEALTH_OFF_READY]
    cbz     x10, .Lhh_not_ready
    ldr     x8, [x19, #HEALTH_OFF_READY_OK_CNT]
    adds    x9, x8, #1
    csel    x8, x8, x9, cs
    str     x8, [x19, #HEALTH_OFF_READY_OK_CNT]
    mov     x2, #200
    ADR_PAGE(x3, L_hlth_rdy_true)
    ADD_PAGEOFF(x3, L_hlth_rdy_true)
    mov     x4, #14
    b       .Lhh_write
.Lhh_not_ready:
    ldr     x8, [x19, #HEALTH_OFF_READY_NA_CNT]
    adds    x9, x8, #1
    csel    x8, x8, x9, cs
    str     x8, [x19, #HEALTH_OFF_READY_NA_CNT]
    mov     x2, #503
    ADR_PAGE(x3, L_hlth_rdy_false)
    ADD_PAGEOFF(x3, L_hlth_rdy_false)
    mov     x4, #15
    b       .Lhh_write
.Lhh_metrics:
    mov     x2, #200
    mov     x3, x20
    mov     x4, x21
.Lhh_write:
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_http_write_response)
.Lhh_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_health_handle_http

/* 7. i64 mako_health_write_rpc_result(MakoJsonWriter *w, const u8 *id_raw, u64 id_len,
 *      const u8 *ver, u64 ver_len) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Emits HealthzRpc JSON-RPC 2.0 response: {"jsonrpc":"2.0","id":<id>,"result":{"version":"<v>"}} */
FN_BEGIN mako_health_write_rpc_result
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* w */
    mov     x20, x3                     /* ver */
    mov     x21, x4                     /* ver_len */
    bl      SYM(mako_rpc_write_id_pfx)
    cbnz    x0, .Lhwr_ret
    mov     x0, x19
    ADR_PAGE(x1, L_hlth_rpc_ver_pfx)
    ADD_PAGEOFF(x1, L_hlth_rpc_ver_pfx)
    mov     x2, #21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lhwr_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_str)
    cbnz    x0, .Lhwr_ret
    mov     x0, x19
    ADR_PAGE(x1, L_hlth_rpc_ver_end)
    ADD_PAGEOFF(x1, L_hlth_rpc_ver_end)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
.Lhwr_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_health_write_rpc_result
