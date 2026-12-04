/* Zero-alloc HTTP/1.1 keep-alive connection pool (RFC 9112 §9.3/§9.6) over IoVtable clock. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

SECTION_RODATA
.Lhp_tok_close: .ascii "close"
.Lhp_tok_ka:    .ascii "keep-alive"

.text

/* 1. u64 mako_http_pool_host_key(const u8 *host, u64 host_len, u64 port) -> u64 key.
 * Case-insensitive DJB2-xor + avalanche over host[0..host_len) and port. Pure leaf. */
FN_BEGIN mako_http_pool_host_key
    movz    x3, #0x1505                 /* seed = 5381 */
    mov     x4, #0                      /* i = 0 */
.Lhpk_loop:
    cmp     x4, x1
    b.hs    .Lhpk_mix_port
    ldrb    w5, [x0, x4]
    sub     w6, w5, #'A'
    cmp     w6, #25
    orr     w7, w5, #0x20
    csel    w5, w7, w5, ls
    add     x3, x3, x3, lsl #5          /* h = h * 33 */
    eor     x3, x3, x5
    add     x4, x4, #1
    b       .Lhpk_loop
.Lhpk_mix_port:
    add     x3, x3, x3, lsl #5
    eor     x3, x3, x2
    eor     x0, x3, x3, lsr #33
    ret
FN_END mako_http_pool_host_key

/* 2. u64 mako_http_pool_tok_eq_ci(const u8 *a, u64 alen, const u8 *b, u64 blen) -> 0 | 1.
 * Case-insensitive ASCII byte equality. Pure leaf. */
FN_BEGIN mako_http_pool_tok_eq_ci
    cmp     x1, x3
    b.ne    .Lhpe_no
    mov     x4, #0
.Lhpe_loop:
    cmp     x4, x1
    b.hs    .Lhpe_yes
    ldrb    w5, [x0, x4]
    ldrb    w6, [x2, x4]
    sub     w7, w5, #'A'
    cmp     w7, #25
    orr     w8, w5, #0x20
    csel    w5, w8, w5, ls
    sub     w7, w6, #'A'
    cmp     w7, #25
    orr     w8, w6, #0x20
    csel    w6, w8, w6, ls
    cmp     w5, w6
    b.ne    .Lhpe_no
    add     x4, x4, #1
    b       .Lhpe_loop
.Lhpe_yes:
    mov     x0, #1
    ret
.Lhpe_no:
    mov     x0, #0
    ret
FN_END mako_http_pool_tok_eq_ci

/* 3. u64 mako_http_pool_next_tok(const u8 *buf, u64 len, u64 pos, u64 *s_out, u64 *e_out)
 *   -> next_pos (<= len). Extracts next OWS-trimmed comma-delimited token slice [s, e). Leaf. */
FN_BEGIN mako_http_pool_next_tok
    mov     x5, x2                      /* scan = pos */
.Lhnt_skip_lead:
    cmp     x5, x1
    b.hs    .Lhnt_empty
    ldrb    w6, [x0, x5]
    cmp     w6, #' '
    b.eq    .Lhnt_sl_inc
    cmp     w6, #'\t'
    b.eq    .Lhnt_sl_inc
    cmp     w6, #','
    b.ne    .Lhnt_start
.Lhnt_sl_inc:
    add     x5, x5, #1
    b       .Lhnt_skip_lead
.Lhnt_start:
    mov     x7, x5                      /* tok_start = scan */
    mov     x8, x5                      /* tok_end   = scan */
.Lhnt_body:
    cmp     x5, x1
    b.hs    .Lhnt_done
    ldrb    w6, [x0, x5]
    cmp     w6, #','
    b.eq    .Lhnt_comma
    add     x5, x5, #1
    cmp     w6, #' '
    b.eq    .Lhnt_body
    cmp     w6, #'\t'
    b.eq    .Lhnt_body
    mov     x8, x5                      /* last non-OWS + 1 */
    b       .Lhnt_body
.Lhnt_comma:
    add     x5, x5, #1
.Lhnt_done:
    str     x7, [x3]
    str     x8, [x4]
    mov     x0, x5
    ret
.Lhnt_empty:
    str     x1, [x3]
    str     x1, [x4]
    mov     x0, x1
    ret
FN_END mako_http_pool_next_tok

/* 4. u64 mako_http_pool_parse_conn_hdr(const u8 *val, u64 len)
 *   -> HTTP_CONN_UNSPEC (0) | HTTP_CONN_CLOSE (1) | HTTP_CONN_KEEP_ALIVE (2).
 * RFC 9112 §9.6: "close" takes precedence over "keep-alive"; oversized header fails closed. */
FN_BEGIN mako_http_pool_parse_conn_hdr
    cmp     x1, #HTTP_MAX_HDR_BYTES
    b.hi    .Lhpc_oversize
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* val */
    mov     x20, x1                     /* len */
    mov     x21, #0                     /* pos */
    mov     x22, #HTTP_CONN_UNSPEC      /* result */
.Lhpc_loop:
    cmp     x21, x20
    b.hs    .Lhpc_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #64                 /* &tok_start */
    add     x4, sp, #72                 /* &tok_end */
    bl      SYM(mako_http_pool_next_tok)
    mov     x21, x0
    ldp     x23, x24, [sp, #64]         /* tok_start, tok_end */
    cmp     x24, x23
    b.ls    .Lhpc_loop
    add     x0, x19, x23
    sub     x1, x24, x23
    ADR_PAGE(x2, .Lhp_tok_close)
    ADD_PAGEOFF(x2, .Lhp_tok_close)
    mov     x3, #5
    bl      SYM(mako_http_pool_tok_eq_ci)
    cbnz    x0, .Lhpc_close
    add     x0, x19, x23
    sub     x1, x24, x23
    ADR_PAGE(x2, .Lhp_tok_ka)
    ADD_PAGEOFF(x2, .Lhp_tok_ka)
    mov     x3, #10
    bl      SYM(mako_http_pool_tok_eq_ci)
    cbz     x0, .Lhpc_loop
    mov     x22, #HTTP_CONN_KEEP_ALIVE
    b       .Lhpc_loop
.Lhpc_close:
    mov     x22, #HTTP_CONN_CLOSE
.Lhpc_done:
    mov     x0, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lhpc_oversize:
    mov     x0, #HTTP_CONN_CLOSE
    ret
FN_END mako_http_pool_parse_conn_hdr

/* 5. u64 mako_http_pool_negotiate_ka(u64 is_http11, u64 req_conn, u64 resp_conn,
 *                                    u64 status_code, u64 body_framed) -> 0 | 1.
 * RFC 9112 §9.3/§9.6 keep-alive negotiation. Pure leaf. */
FN_BEGIN mako_http_pool_negotiate_ka
    cbz     x4, .Lhnk_close             /* unframed body => close-delimited */
    cmp     x3, #200
    b.lo    .Lhnk_close                 /* 1xx or invalid */
    cmp     x3, #400
    b.eq    .Lhnk_close
    cmp     x3, #408
    b.eq    .Lhnk_close
    cmp     x3, #413
    b.eq    .Lhnk_close
    cmp     x3, #431
    b.eq    .Lhnk_close
    cmp     x3, #503
    b.eq    .Lhnk_close
    cmp     x1, #HTTP_CONN_CLOSE
    b.eq    .Lhnk_close
    cmp     x2, #HTTP_CONN_CLOSE
    b.eq    .Lhnk_close
    cbnz    x0, .Lhnk_keep              /* HTTP/1.1 defaults to keep-alive */
    cmp     x1, #HTTP_CONN_KEEP_ALIVE
    b.ne    .Lhnk_close
    cmp     x2, #HTTP_CONN_KEEP_ALIVE
    b.ne    .Lhnk_close
.Lhnk_keep:
    mov     x0, #HTTP_KA_KEEP_ALIVE
    ret
.Lhnk_close:
    mov     x0, #HTTP_KA_CLOSE
    ret
FN_END mako_http_pool_negotiate_ka

/* 6. i64 mako_http_pool_init(MakoHttpPool *pool, u64 idle_ttl_ns, u64 max_reqs) -> MAKO_OK|ERR.
 * Initializes 16-slot pool header & clears all 16 slots. Pure leaf. */
FN_BEGIN mako_http_pool_init
    movz    x3, #0x914f, lsl #16        /* 86400_000_000_000 = 0x4E94_914F_0000 */
    movk    x3, #0x4e94, lsl #32
    cmp     x1, x3
    b.hi    .Lhpi_inv
    stp     x1, x2, [x0, #HTTP_POOL_IDLE_TTL_NS]
    mov     x4, #1
    stp     x4, xzr, [x0, #HTTP_POOL_NEXT_GEN]
    stp     xzr, xzr, [x0, #HTTP_POOL_INUSE_CNT]
    stp     xzr, xzr, [x0, #HTTP_POOL_MISSES]
    add     x5, x0, #HTTP_POOL_TABLE
    mov     x6, #0
    mov     x7, #-1
.Lhpi_loop:
    cmp     x6, #HTTP_POOL_SLOTS
    b.hs    .Lhpi_ok
    stp     xzr, xzr, [x5, #HTTP_PS_STATE]
    stp     x7, xzr, [x5, #HTTP_PS_FD]
    stp     xzr, xzr, [x5, #HTTP_PS_REQ_COUNT]
    add     x5, x5, #HTTP_PS_SIZE
    add     x6, x6, #1
    b       .Lhpi_loop
.Lhpi_ok:
    mov     x0, #MAKO_OK
    ret
.Lhpi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_pool_init

/* 7. u64 mako_http_pool_slot_expired(const MakoHttpPool *pool, const MakoHttpPoolSlot *slot,
 *                                    u64 now_ns) -> 0 | 1. Pure leaf. */
FN_BEGIN mako_http_pool_slot_expired
    ldp     x3, x4, [x0, #HTTP_POOL_IDLE_TTL_NS] /* x3=ttl, x4=max_reqs */
    ldp     x5, x6, [x1, #HTTP_PS_LAST_USED_NS]  /* x5=last_used, x6=req_count */
    cbz     x4, .Lhse_chk_ttl
    cmp     x6, x4
    b.hs    .Lhse_exp
.Lhse_chk_ttl:
    cbz     x3, .Lhse_fresh
    cmp     x2, x5
    b.lo    .Lhse_fresh                 /* defensive: no underflow if clock skews */
    sub     x7, x2, x5
    cmp     x7, x3
    b.hs    .Lhse_exp
.Lhse_fresh:
    mov     x0, #0
    ret
.Lhse_exp:
    mov     x0, #1
    ret
FN_END mako_http_pool_slot_expired

/* 8. u64 mako_http_pool_evict_expired(MakoHttpPool *pool, u64 now_ns,
 *                                     i64 *closed_fds_out, u64 closed_cap) -> evicted count.
 * Sweeps all 16 slots, evicting IDLE slots past TTL or max_reqs. Pure leaf. */
FN_BEGIN mako_http_pool_evict_expired
    ldp     x4, x5, [x0, #HTTP_POOL_IDLE_TTL_NS] /* x4=ttl, x5=max_reqs */
    add     x6, x0, #HTTP_POOL_TABLE             /* slot ptr */
    mov     x7, #0                               /* i = 0 */
    mov     x8, #0                               /* evicted = 0 */
    mov     x14, #-1
.Lhev_loop:
    cmp     x7, #HTTP_POOL_SLOTS
    b.hs    .Lhev_done
    ldr     x9, [x6, #HTTP_PS_STATE]
    cmp     x9, #HTTP_SLOT_IDLE
    b.ne    .Lhev_next
    ldp     x10, x11, [x6, #HTTP_PS_LAST_USED_NS] /* x10=last_used, x11=req_count */
    cbz     x5, .Lhev_chk_ttl
    cmp     x11, x5
    b.hs    .Lhev_do_evict
.Lhev_chk_ttl:
    cbz     x4, .Lhev_next
    cmp     x1, x10
    b.lo    .Lhev_next
    sub     x12, x1, x10
    cmp     x12, x4
    b.lo    .Lhev_next
.Lhev_do_evict:
    ldr     x13, [x6, #HTTP_PS_FD]
    cmp     x8, x3
    b.hs    .Lhev_clear
    str     x13, [x2, x8, lsl #3]
.Lhev_clear:
    stp     xzr, xzr, [x6, #HTTP_PS_STATE]
    stp     x14, xzr, [x6, #HTTP_PS_FD]
    stp     xzr, xzr, [x6, #HTTP_PS_REQ_COUNT]
    ldr     x15, [x0, #HTTP_POOL_IDLE_CNT]
    subs    x16, x15, #1
    csel    x15, x16, xzr, hs
    str     x15, [x0, #HTTP_POOL_IDLE_CNT]
    ldr     x15, [x0, #HTTP_POOL_EVICTIONS]
    adds    x16, x15, #1
    csinv   x15, x16, xzr, cc
    str     x15, [x0, #HTTP_POOL_EVICTIONS]
    add     x8, x8, #1
.Lhev_next:
    add     x6, x6, #HTTP_PS_SIZE
    add     x7, x7, #1
    b       .Lhev_loop
.Lhev_done:
    mov     x0, x8
    ret
FN_END mako_http_pool_evict_expired

/* 9. i64 mako_http_pool_acquire(MakoHttpPool *pool, u64 host_key, u64 now_ns,
 *                               u64 *slot_idx_out, i64 *fd_out, u64 *gen_out)
 *   -> MAKO_OK (hit, MRU warm idle slot) | MAKO_ERR_NOT_FOUND (miss). Pure leaf. */
FN_BEGIN mako_http_pool_acquire
    ldp     x6, x7, [x0, #HTTP_POOL_IDLE_TTL_NS] /* x6=ttl, x7=max_reqs */
    add     x8, x0, #HTTP_POOL_TABLE             /* slot ptr */
    mov     x9, #0                               /* i = 0 */
    mov     x10, #HTTP_POOL_SLOTS                /* best_idx = 16 (none) */
    mov     x11, #0                              /* best_ts  = 0 */
.Lhpa_loop:
    cmp     x9, #HTTP_POOL_SLOTS
    b.hs    .Lhpa_after
    ldp     x12, x13, [x8, #HTTP_PS_STATE]       /* x12=state, x13=key */
    cmp     x12, #HTTP_SLOT_IDLE
    b.ne    .Lhpa_next
    cmp     x13, x1
    b.ne    .Lhpa_next
    ldp     x14, x15, [x8, #HTTP_PS_LAST_USED_NS] /* x14=last_used, x15=req_count */
    cbz     x7, .Lhpa_chk_ttl
    cmp     x15, x7
    b.hs    .Lhpa_next
.Lhpa_chk_ttl:
    cbz     x6, .Lhpa_cand
    cmp     x2, x14
    b.lo    .Lhpa_cand
    sub     x16, x2, x14
    cmp     x16, x6
    b.hs    .Lhpa_next
.Lhpa_cand:
    cmp     x10, #HTTP_POOL_SLOTS
    b.eq    .Lhpa_take
    cmp     x14, x11
    b.ls    .Lhpa_next
.Lhpa_take:
    mov     x10, x9
    mov     x11, x14
.Lhpa_next:
    add     x8, x8, #HTTP_PS_SIZE
    add     x9, x9, #1
    b       .Lhpa_loop
.Lhpa_after:
    cmp     x10, #HTTP_POOL_SLOTS
    b.hs    .Lhpa_miss
    /* slot_ptr = pool + 64 + best_idx * 48 = pool + 64 + (best_idx*3) << 4 */
    add     x12, x10, x10, lsl #1
    add     x8, x0, #HTTP_POOL_TABLE
    add     x8, x8, x12, lsl #4
    mov     x13, #HTTP_SLOT_IN_USE
    str     x13, [x8, #HTTP_PS_STATE]
    ldr     x14, [x8, #HTTP_PS_FD]               /* fd */
    ldr     x15, [x8, #HTTP_PS_REQ_COUNT]
    adds    x16, x15, #1
    csinv   x15, x16, xzr, cc
    stp     x2, x15, [x8, #HTTP_PS_LAST_USED_NS]
    ldr     x16, [x0, #HTTP_POOL_NEXT_GEN]       /* gen */
    adds    x17, x16, #1
    mov     x12, #1
    csel    x17, x12, x17, eq                    /* skip 0 on 64-bit wrap */
    str     x17, [x0, #HTTP_POOL_NEXT_GEN]
    str     x16, [x8, #HTTP_PS_GEN]
    ldp     x12, x13, [x0, #HTTP_POOL_IDLE_CNT]  /* x12=idle, x13=inuse */
    subs    x15, x12, #1
    csel    x12, x15, xzr, hs
    add     x13, x13, #1
    stp     x12, x13, [x0, #HTTP_POOL_IDLE_CNT]
    ldr     x12, [x0, #HTTP_POOL_HITS]
    adds    x13, x12, #1
    csinv   x12, x13, xzr, cc
    str     x12, [x0, #HTTP_POOL_HITS]
    str     x10, [x3]
    str     x14, [x4]
    str     x16, [x5]
    mov     x0, #MAKO_OK
    ret
.Lhpa_miss:
    ldr     x12, [x0, #HTTP_POOL_MISSES]
    adds    x13, x12, #1
    csinv   x12, x13, xzr, cc
    str     x12, [x0, #HTTP_POOL_MISSES]
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_http_pool_acquire

/* 10. i64 mako_http_pool_insert_inuse(MakoHttpPool *pool, u64 host_key, i64 fd, u64 now_ns,
 *                                     u64 *slot_idx_out, u64 *gen_out, i64 *evicted_fd_out)
 *   -> MAKO_OK | MAKO_ERR_INVALID (fd < 0) | MAKO_ERR_FULL (all 16 slots IN_USE). Pure leaf. */
FN_BEGIN mako_http_pool_insert_inuse
    tbnz    x2, #63, .Lhpn_inv
    add     x7, x0, #HTTP_POOL_TABLE             /* slot ptr */
    mov     x8, #0                               /* i = 0 */
    mov     x9, #HTTP_POOL_SLOTS                 /* empty_idx = 16 */
    mov     x10, #HTTP_POOL_SLOTS                /* lru_idx   = 16 */
    mov     x11, #-1                             /* lru_ts = UINT64_MAX */
.Lhpn_loop:
    cmp     x8, #HTTP_POOL_SLOTS
    b.hs    .Lhpn_pick
    ldr     x12, [x7, #HTTP_PS_STATE]
    cbnz    x12, .Lhpn_chk_idle
    cmp     x9, #HTTP_POOL_SLOTS
    csel    x9, x8, x9, eq                       /* keep first empty */
    b       .Lhpn_next
.Lhpn_chk_idle:
    cmp     x12, #HTTP_SLOT_IDLE
    b.ne    .Lhpn_next
    ldr     x13, [x7, #HTTP_PS_LAST_USED_NS]
    cmp     x10, #HTTP_POOL_SLOTS
    b.eq    .Lhpn_take_lru
    cmp     x13, x11
    b.hs    .Lhpn_next
.Lhpn_take_lru:
    mov     x10, x8
    mov     x11, x13
.Lhpn_next:
    add     x7, x7, #HTTP_PS_SIZE
    add     x8, x8, #1
    b       .Lhpn_loop
.Lhpn_pick:
    mov     x14, #-1                             /* evicted_fd = -1 */
    cmp     x9, #HTTP_POOL_SLOTS
    b.lo    .Lhpn_claim                          /* use empty slot x9 */
    cmp     x10, #HTTP_POOL_SLOTS
    b.hs    .Lhpn_full                           /* no empty & no idle */
    mov     x9, x10                              /* evict LRU idle slot */
    add     x12, x9, x9, lsl #1
    add     x7, x0, #HTTP_POOL_TABLE
    add     x7, x7, x12, lsl #4
    ldr     x14, [x7, #HTTP_PS_FD]               /* evicted_fd */
    ldr     x15, [x0, #HTTP_POOL_IDLE_CNT]
    subs    x16, x15, #1
    csel    x15, x16, xzr, hs
    str     x15, [x0, #HTTP_POOL_IDLE_CNT]
    ldr     x15, [x0, #HTTP_POOL_EVICTIONS]
    adds    x16, x15, #1
    csinv   x15, x16, xzr, cc
    str     x15, [x0, #HTTP_POOL_EVICTIONS]
.Lhpn_claim:
    add     x12, x9, x9, lsl #1
    add     x7, x0, #HTTP_POOL_TABLE
    add     x7, x7, x12, lsl #4
    ldr     x15, [x0, #HTTP_POOL_NEXT_GEN]       /* gen */
    adds    x16, x15, #1
    mov     x17, #1
    csel    x16, x17, x16, eq
    str     x16, [x0, #HTTP_POOL_NEXT_GEN]
    mov     x12, #HTTP_SLOT_IN_USE
    stp     x12, x1, [x7, #HTTP_PS_STATE]
    stp     x2, x3, [x7, #HTTP_PS_FD]
    mov     x13, #1
    stp     x13, x15, [x7, #HTTP_PS_REQ_COUNT]
    ldr     x12, [x0, #HTTP_POOL_INUSE_CNT]
    add     x12, x12, #1
    str     x12, [x0, #HTTP_POOL_INUSE_CNT]
    str     x9, [x4]
    str     x15, [x5]
    str     x14, [x6]
    mov     x0, #MAKO_OK
    ret
.Lhpn_full:
    str     x14, [x6]
    mov     x0, #MAKO_ERR_FULL
    ret
.Lhpn_inv:
    mov     x14, #-1
    str     x14, [x6]
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_pool_insert_inuse

/* 11. i64 mako_http_pool_release(MakoHttpPool *pool, u64 slot_idx, u64 gen,
 *                                u64 keep_alive, u64 now_ns, i64 *close_fd_out)
 *   -> MAKO_OK | MAKO_ERR_INVALID. Returns close_fd >= 0 if caller must close, else -1. Leaf. */
FN_BEGIN mako_http_pool_release
    cmp     x1, #HTTP_POOL_SLOTS
    b.hs    .Lhpr_inv
    add     x6, x1, x1, lsl #1
    add     x7, x0, #HTTP_POOL_TABLE
    add     x7, x7, x6, lsl #4                   /* slot ptr */
    ldr     x8, [x7, #HTTP_PS_STATE]
    cmp     x8, #HTTP_SLOT_IN_USE
    b.ne    .Lhpr_inv
    ldr     x9, [x7, #HTTP_PS_GEN]
    cmp     x9, x2
    b.ne    .Lhpr_inv
    ldr     x10, [x0, #HTTP_POOL_INUSE_CNT]
    subs    x11, x10, #1
    csel    x10, x11, xzr, hs
    str     x10, [x0, #HTTP_POOL_INUSE_CNT]
    cbz     x3, .Lhpr_drop_close                 /* caller requested close */
    ldr     x12, [x0, #HTTP_POOL_MAX_REQS]
    cbz     x12, .Lhpr_keep
    ldr     x13, [x7, #HTTP_PS_REQ_COUNT]
    cmp     x13, x12
    b.hs    .Lhpr_drop_cap                       /* hit max_reqs rotation cap */
.Lhpr_keep:
    mov     x8, #HTTP_SLOT_IDLE
    str     x8, [x7, #HTTP_PS_STATE]
    str     x4, [x7, #HTTP_PS_LAST_USED_NS]
    ldr     x10, [x0, #HTTP_POOL_IDLE_CNT]
    add     x10, x10, #1
    str     x10, [x0, #HTTP_POOL_IDLE_CNT]
    mov     x14, #-1
    str     x14, [x5]
    mov     x0, #MAKO_OK
    ret
.Lhpr_drop_cap:
    ldr     x10, [x0, #HTTP_POOL_EVICTIONS]
    adds    x11, x10, #1
    csinv   x10, x11, xzr, cc
    str     x10, [x0, #HTTP_POOL_EVICTIONS]
.Lhpr_drop_close:
    ldr     x14, [x7, #HTTP_PS_FD]
    mov     x15, #-1
    stp     xzr, xzr, [x7, #HTTP_PS_STATE]
    stp     x15, xzr, [x7, #HTTP_PS_FD]
    stp     xzr, xzr, [x7, #HTTP_PS_REQ_COUNT]
    str     x14, [x5]
    mov     x0, #MAKO_OK
    ret
.Lhpr_inv:
    mov     x14, #-1
    str     x14, [x5]
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_pool_release

/* 12. u64 mako_http_pool_close_all(MakoHttpPool *pool, i64 *closed_fds_out, u64 closed_cap)
 *   -> total slots drained (0..=16). Pure leaf. */
FN_BEGIN mako_http_pool_close_all
    add     x3, x0, #HTTP_POOL_TABLE
    mov     x4, #0                               /* i = 0 */
    mov     x5, #0                               /* drained = 0 */
    mov     x6, #-1
.Lhca_loop:
    cmp     x4, #HTTP_POOL_SLOTS
    b.hs    .Lhca_done
    ldr     x7, [x3, #HTTP_PS_STATE]
    cbz     x7, .Lhca_next
    ldr     x8, [x3, #HTTP_PS_FD]
    cmp     x5, x2
    b.hs    .Lhca_clr
    str     x8, [x1, x5, lsl #3]
.Lhca_clr:
    stp     xzr, xzr, [x3, #HTTP_PS_STATE]
    stp     x6, xzr, [x3, #HTTP_PS_FD]
    stp     xzr, xzr, [x3, #HTTP_PS_REQ_COUNT]
    add     x5, x5, #1
.Lhca_next:
    add     x3, x3, #HTTP_PS_SIZE
    add     x4, x4, #1
    b       .Lhca_loop
.Lhca_done:
    stp     xzr, xzr, [x0, #HTTP_POOL_IDLE_CNT]
    mov     x0, x5
    ret
FN_END mako_http_pool_close_all

/* 13. i64 mako_http_pool_acquire_vt(MakoHttpPool *pool, const IoVtable *vt, u64 host_key,
 *                                   u64 *slot_idx_out, i64 *fd_out, u64 *gen_out) -> i64. */
FN_BEGIN mako_http_pool_acquire_vt
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* pool */
    mov     x20, x2                     /* host_key */
    mov     x21, x3                     /* slot_idx_out */
    mov     x22, x4                     /* fd_out */
    mov     x23, x5                     /* gen_out */
    mov     x0, x1                      /* vt */
    bl      SYM(mako_io_clock_ns)
    mov     x2, x0                      /* now_ns */
    mov     x0, x19
    mov     x1, x20
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_http_pool_acquire)
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_http_pool_acquire_vt

/* 14. i64 mako_http_pool_release_vt(MakoHttpPool *pool, const IoVtable *vt, u64 slot_idx,
 *                                   u64 gen, u64 keep_alive, i64 *close_fd_out) -> MAKO_OK|ERR. */
FN_BEGIN mako_http_pool_release_vt
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* pool */
    mov     x20, x2                     /* slot_idx */
    mov     x21, x3                     /* gen */
    mov     x22, x4                     /* keep_alive */
    mov     x23, x5                     /* close_fd_out */
    mov     x0, x1                      /* vt */
    bl      SYM(mako_io_clock_ns)
    mov     x4, x0                      /* now_ns */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x5, x23
    bl      SYM(mako_http_pool_release)
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_http_pool_release_vt

/* 15. u64 mako_http_pool_evict_vt(MakoHttpPool *pool, const IoVtable *vt,
 *                                 i64 *closed_fds_out, u64 closed_cap) -> evicted count. */
FN_BEGIN mako_http_pool_evict_vt
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* pool */
    mov     x20, x2                     /* closed_fds_out */
    mov     x21, x3                     /* closed_cap */
    mov     x0, x1                      /* vt */
    bl      SYM(mako_io_clock_ns)
    mov     x1, x0                      /* now_ns */
    mov     x0, x19
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_http_pool_evict_expired)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_http_pool_evict_vt
