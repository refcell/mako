/* Zero-alloc RFC 3986 HTTP/HTTPS/WS/WSS URL parser in pure AArch64.
 * Rejects userinfo ('@'), control/whitespace bytes, empty host, port 0 or >65535. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

/* 1. i64 mako_url_default_port(u64 scheme) -> 80 | 443 | MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_url_default_port
    cmp     x0, #URL_SCHEME_HTTP
    b.eq    .Lu_p80
    cmp     x0, #URL_SCHEME_WS
    b.eq    .Lu_p80
    cmp     x0, #URL_SCHEME_HTTPS
    b.eq    .Lu_p443
    cmp     x0, #URL_SCHEME_WSS
    b.eq    .Lu_p443
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lu_p80:
    mov     x0, #80
    ret
.Lu_p443:
    mov     x0, #443
    ret
FN_END mako_url_default_port

/* 2. u64 mako_url_is_tls(const MakoUrl *u) -> 1 iff HTTPS or WSS, else 0. Pure leaf. */
FN_BEGIN mako_url_is_tls
    ldr     x8, [x0, #URL_SCHEME]
    cmp     x8, #URL_SCHEME_HTTPS
    b.eq    .Lu_tls1
    cmp     x8, #URL_SCHEME_WSS
    b.eq    .Lu_tls1
    mov     x0, #0
    ret
.Lu_tls1:
    mov     x0, #1
    ret
FN_END mako_url_is_tls

/* 3. i64 mako_url_parse_scheme(const u8 *s, u64 len, u64 *scheme_out, u64 *next_off)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Recognizes http://, https://, ws://, wss://. Pure leaf. */
FN_BEGIN mako_url_parse_scheme
    cmp     x1, #6
    b.lo    .Lu_ps_inv
    cmp     x1, #URL_MAX_LEN
    b.hi    .Lu_ps_inv
    ldrb    w8, [x0, #0]
    cmp     w8, #104                    /* 'h' */
    b.eq    .Lu_ps_h
    cmp     w8, #119                    /* 'w' */
    b.ne    .Lu_ps_inv
    /* ws:// or wss:// */
    ldrb    w8, [x0, #1]
    cmp     w8, #115                    /* 's' */
    b.ne    .Lu_ps_inv
    ldrb    w8, [x0, #2]
    cmp     w8, #58                     /* ':' -> ws:// */
    b.eq    .Lu_ps_ws
    cmp     w8, #115                    /* 's' -> wss:// */
    b.ne    .Lu_ps_inv
    cmp     x1, #7
    b.lo    .Lu_ps_inv
    ldrb    w8, [x0, #3]
    cmp     w8, #58                     /* ':' */
    b.ne    .Lu_ps_inv
    ldrb    w8, [x0, #4]
    cmp     w8, #47                     /* '/' */
    b.ne    .Lu_ps_inv
    ldrb    w8, [x0, #5]
    cmp     w8, #47                     /* '/' */
    b.ne    .Lu_ps_inv
    mov     x9, #URL_SCHEME_WSS
    mov     x10, #6
    b       .Lu_ps_ok
.Lu_ps_ws:
    ldrb    w8, [x0, #3]
    cmp     w8, #47
    b.ne    .Lu_ps_inv
    ldrb    w8, [x0, #4]
    cmp     w8, #47
    b.ne    .Lu_ps_inv
    mov     x9, #URL_SCHEME_WS
    mov     x10, #5
    b       .Lu_ps_ok
.Lu_ps_h:
    cmp     x1, #8
    b.lo    .Lu_ps_inv
    ldrb    w8, [x0, #1]
    cmp     w8, #116                    /* 't' */
    b.ne    .Lu_ps_inv
    ldrb    w8, [x0, #2]
    cmp     w8, #116                    /* 't' */
    b.ne    .Lu_ps_inv
    ldrb    w8, [x0, #3]
    cmp     w8, #112                    /* 'p' */
    b.ne    .Lu_ps_inv
    ldrb    w8, [x0, #4]
    cmp     w8, #58                     /* ':' -> http:// */
    b.eq    .Lu_ps_http
    cmp     w8, #115                    /* 's' -> https:// */
    b.ne    .Lu_ps_inv
    cmp     x1, #9
    b.lo    .Lu_ps_inv
    ldrb    w8, [x0, #5]
    cmp     w8, #58
    b.ne    .Lu_ps_inv
    ldrb    w8, [x0, #6]
    cmp     w8, #47
    b.ne    .Lu_ps_inv
    ldrb    w8, [x0, #7]
    cmp     w8, #47
    b.ne    .Lu_ps_inv
    mov     x9, #URL_SCHEME_HTTPS
    mov     x10, #8
    b       .Lu_ps_ok
.Lu_ps_http:
    ldrb    w8, [x0, #5]
    cmp     w8, #47
    b.ne    .Lu_ps_inv
    ldrb    w8, [x0, #6]
    cmp     w8, #47
    b.ne    .Lu_ps_inv
    mov     x9, #URL_SCHEME_HTTP
    mov     x10, #7
.Lu_ps_ok:
    str     x9, [x2]
    str     x10, [x3]
    mov     x0, #MAKO_OK
    ret
.Lu_ps_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_url_parse_scheme

/* 4. i64 mako_url_scan_host(const u8 *s, u64 off, u64 len, u64 *host_end_out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Allows [A-Za-z0-9.-], stops at ':', '/', '?', or len.
 * Pure leaf. Rejects empty host and userinfo/whitespace/control chars. */
FN_BEGIN mako_url_scan_host
    cmp     x1, x2
    b.hs    .Lu_sh_inv
    mov     x4, x1                      /* cur = off */
.Lu_sh_loop:
    cmp     x4, x2
    b.hs    .Lu_sh_done
    ldrb    w5, [x0, x4]
    cmp     w5, #58                     /* ':' */
    b.eq    .Lu_sh_done
    cmp     w5, #47                     /* '/' */
    b.eq    .Lu_sh_done
    cmp     w5, #63                     /* '?' */
    b.eq    .Lu_sh_done
    /* Check [a-z] | [A-Z] | [0-9] | '.' | '-' */
    sub     w6, w5, #97
    cmp     w6, #25
    b.ls    .Lu_sh_next
    sub     w6, w5, #65
    cmp     w6, #25
    b.ls    .Lu_sh_next
    sub     w6, w5, #48
    cmp     w6, #9
    b.ls    .Lu_sh_next
    cmp     w5, #46                     /* '.' */
    b.eq    .Lu_sh_next
    cmp     w5, #45                     /* '-' */
    b.ne    .Lu_sh_inv
.Lu_sh_next:
    add     x4, x4, #1
    b       .Lu_sh_loop
.Lu_sh_done:
    cmp     x4, x1
    b.eq    .Lu_sh_inv
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Lu_sh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_url_scan_host

/* 5. i64 mako_url_parse_port(const u8 *s, u64 off, u64 len, u64 *port_out, u64 *next_off)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Parses 1..5 decimal digits (1..65535, no leading '0').
 * Stops at '/', '?', or len. Pure leaf. */
FN_BEGIN mako_url_parse_port
    cmp     x1, x2
    b.hs    .Lu_pp_inv
    ldrb    w6, [x0, x1]
    cmp     w6, #49                     /* '1'..'9' required as first digit */
    b.lo    .Lu_pp_inv
    cmp     w6, #57
    b.hi    .Lu_pp_inv
    sub     x7, x6, #48                 /* acc = first digit */
    add     x5, x1, #1                  /* cur = off + 1 */
    mov     x9, #10
.Lu_pp_loop:
    cmp     x5, x2
    b.hs    .Lu_pp_done
    ldrb    w6, [x0, x5]
    cmp     w6, #47                     /* '/' */
    b.eq    .Lu_pp_done
    cmp     w6, #63                     /* '?' */
    b.eq    .Lu_pp_done
    sub     w8, w6, #48
    cmp     w8, #9
    b.hi    .Lu_pp_inv
    mul     x7, x7, x9
    add     x7, x7, x8
    mov     x10, #65535
    cmp     x7, x10
    b.hi    .Lu_pp_inv
    add     x5, x5, #1
    b       .Lu_pp_loop
.Lu_pp_done:
    str     x7, [x3]
    str     x5, [x4]
    mov     x0, #MAKO_OK
    ret
.Lu_pp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_url_parse_port

/* 6. i64 mako_url_parse_opt_port(const u8 *s, u64 off, u64 len, u64 scheme,
 *                                u64 *port_out, u64 *next_off)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Checks s[off]==':' before stack save. */
FN_BEGIN mako_url_parse_opt_port
    cmp     x1, x2
    b.hs    .Lu_op_def
    ldrb    w8, [x0, x1]
    cmp     w8, #58                     /* ':' */
    b.ne    .Lu_op_def
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x1, x1, #1
    mov     x3, x4
    mov     x4, x5
    bl      SYM(mako_url_parse_port)
    ldp     x29, x30, [sp], #16
    ret
.Lu_op_def:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                     /* next_off = off */
    mov     x20, x4                     /* port_out */
    /* save next_off pointer in x21? Use x4/x5 via stack: use 48B frame! */
    str     x19, [x5]
    mov     x0, x3
    bl      SYM(mako_url_default_port)
    cmp     x0, #0
    b.lt    .Lu_op_inv
    str     x0, [x20]
    mov     x0, #MAKO_OK
    b       .Lu_op_ret
.Lu_op_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lu_op_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_url_parse_opt_port

/* 7. i64 mako_url_scan_path_query(const u8 *s, u64 off, u64 len, MakoUrl *out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Validates printable non-space ASCII [0x21..0x7E]
 * and splits optional path and ?query into out->path_*, out->query_*. Pure leaf. */
FN_BEGIN mako_url_scan_path_query
    cmp     x1, x2
    b.hi    .Lu_pq_inv
    mov     x4, x1                      /* cur = off */
    mov     x5, x2                      /* qpos = len (sentinel: no '?') */
.Lu_pq_loop:
    cmp     x4, x2
    b.hs    .Lu_pq_done
    ldrb    w6, [x0, x4]
    cmp     w6, #0x21
    b.lo    .Lu_pq_inv
    cmp     w6, #0x7E
    b.hi    .Lu_pq_inv
    cmp     w6, #63                     /* '?' */
    b.ne    .Lu_pq_next
    cmp     x5, x2                      /* keep first '?' */
    csel    x5, x4, x5, eq
.Lu_pq_next:
    add     x4, x4, #1
    b       .Lu_pq_loop
.Lu_pq_done:
    sub     x7, x5, x1                  /* path_len = qpos - off */
    stp     x1, x7, [x3, #URL_PATH_OFF]
    cmp     x5, x2
    b.hs    .Lu_pq_noq
    add     x8, x5, #1                  /* query_off = qpos + 1 */
    sub     x9, x2, x8                  /* query_len = len - (qpos + 1) */
    stp     x8, x9, [x3, #URL_QUERY_OFF]
    mov     x0, #MAKO_OK
    ret
.Lu_pq_noq:
    stp     x2, xzr, [x3, #URL_QUERY_OFF]
    mov     x0, #MAKO_OK
    ret
.Lu_pq_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_url_scan_path_query

/* 8. i64 mako_url_parse(const u8 *s, u64 len, MakoUrl *out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Full zero-alloc URL parser. */
FN_BEGIN mako_url_parse
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48]=scheme, [sp+56]=host_off, [sp+64]=host_end, [sp+72]=after_port */
    mov     x19, x0                     /* s */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* out */
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_url_parse_scheme)
    cbnz    x0, .Lu_up_inv
    mov     x0, x19
    ldr     x1, [sp, #56]               /* host_off */
    mov     x2, x20
    add     x3, sp, #64
    bl      SYM(mako_url_scan_host)
    cbnz    x0, .Lu_up_inv
    mov     x0, x19
    ldr     x1, [sp, #64]               /* host_end */
    mov     x2, x20
    ldr     x3, [sp, #48]               /* scheme */
    add     x4, x21, #URL_PORT
    add     x5, sp, #72
    bl      SYM(mako_url_parse_opt_port)
    cbnz    x0, .Lu_up_inv
    ldr     x8, [sp, #48]               /* scheme */
    ldr     x9, [sp, #56]               /* host_off */
    ldr     x10, [sp, #64]              /* host_end */
    sub     x11, x10, x9                /* host_len */
    str     x8, [x21, #URL_SCHEME]
    stp     x9, x11, [x21, #URL_HOST_OFF]
    mov     x0, x19
    ldr     x1, [sp, #72]               /* after_port */
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_url_scan_path_query)
    cbnz    x0, .Lu_up_inv
    mov     x0, #MAKO_OK
    b       .Lu_up_ret
.Lu_up_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lu_up_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_url_parse
