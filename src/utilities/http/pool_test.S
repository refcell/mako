/* Tests for src/utilities/http/pool.S: RFC 9112 Connection negotiation,
 * 16-slot MRU/LRU keep-alive connection pool, ABA gen guard, TTL/max-req eviction,
 * IoVtable deterministic clock wrappers, and 64-iter PRNG shadow-model fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "http_defs.inc"

#define THPP_HOST1_LEN      15
#define THPP_HOST2_LEN      15
#define THPP_CONN_KA_LEN    22
#define THPP_CONN_CLS_LEN   19
#define THPP_CONN_MIX_LEN   26

SECTION_RODATA
.Lthpp_host1:    .ascii "Rpc.Base.Org:44"
.Lthpp_host2:    .ascii "rpc.base.org:44"
.Lthpp_conn_ka:  .ascii "  Keep-Alive , X-Foo  "
.Lthpp_conn_cls: .ascii "keep-alive,  CLOSE "
.Lthpp_conn_mix: .ascii "upgrade, x-custom-header  "

.text

/* Mock IoVtable clock_ns: ctx points to u64 virtual clock (ns). */
.Lthpp_mock_clock:
    ldr     x0, [x0]
    ret

/* Stack layout for mako_test_http_pool:
 *   [sp+0..79]:     saved regs (x29..x30, x19..x26)
 *   [sp+80..911]:   MakoHttpPool (832B)
 *   [sp+912..975]:  IoVtable (64B)
 *   [sp+976..983]:  mock_now_ns (8B)
 *   [sp+984..991]:  slot_idx_out (8B)
 *   [sp+992..999]:  fd_out (8B)
 *   [sp+1000..1007]: gen_out (8B)
 *   [sp+1008..1015]: evict_fd_out (8B)
 *   [sp+1016..1143]: closed_fds[16] (128B)
 *   [sp+1144..1175]: MakoPrng (32B)
 *   [sp+1176..1303]: shadow_gen[16] (128B)
 *   [sp+1304..1319]: shadow_inuse_mask / pad (16B)
 *   Total = 1328 bytes (16B aligned). */
#define THPP_POOL     80
#define THPP_VT       912
#define THPP_NOW      976
#define THPP_IDX      984
#define THPP_FD       992
#define THPP_GEN      1000
#define THPP_EVFD     1008
#define THPP_CLOSED   1016
#define THPP_PRNG     1144
#define THPP_SH_GEN   1176
#define THPP_FRAME    1328

FN_BEGIN mako_test_http_pool
    sub     sp, sp, #THPP_FRAME
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    /* 1. Case-insensitive host_key & port distinction. */
    ADR_PAGE(x0, .Lthpp_host1)
    ADD_PAGEOFF(x0, .Lthpp_host1)
    mov     x1, #THPP_HOST1_LEN
    mov     x2, #8545
    bl      SYM(mako_http_pool_host_key)
    mov     x19, x0                     /* key1 */

    ADR_PAGE(x0, .Lthpp_host2)
    ADD_PAGEOFF(x0, .Lthpp_host2)
    mov     x1, #THPP_HOST2_LEN
    mov     x2, #8545
    bl      SYM(mako_http_pool_host_key)
    cmp     x0, x19
    b.ne    .Lthpp_fail

    ADR_PAGE(x0, .Lthpp_host2)
    ADD_PAGEOFF(x0, .Lthpp_host2)
    mov     x1, #THPP_HOST2_LEN
    mov     x2, #8551
    bl      SYM(mako_http_pool_host_key)
    cmp     x0, x19
    b.eq    .Lthpp_fail
    mov     x20, x0                     /* key2 */

    /* 2. RFC 9112 Connection header parser & close-precedence. */
    ADR_PAGE(x0, .Lthpp_conn_ka)
    ADD_PAGEOFF(x0, .Lthpp_conn_ka)
    mov     x1, #THPP_CONN_KA_LEN
    bl      SYM(mako_http_pool_parse_conn_hdr)
    cmp     x0, #HTTP_CONN_KEEP_ALIVE
    b.ne    .Lthpp_fail

    ADR_PAGE(x0, .Lthpp_conn_cls)
    ADD_PAGEOFF(x0, .Lthpp_conn_cls)
    mov     x1, #THPP_CONN_CLS_LEN
    bl      SYM(mako_http_pool_parse_conn_hdr)
    cmp     x0, #HTTP_CONN_CLOSE
    b.ne    .Lthpp_fail

    ADR_PAGE(x0, .Lthpp_conn_mix)
    ADD_PAGEOFF(x0, .Lthpp_conn_mix)
    mov     x1, #THPP_CONN_MIX_LEN
    bl      SYM(mako_http_pool_parse_conn_hdr)
    cmp     x0, #HTTP_CONN_UNSPEC
    b.ne    .Lthpp_fail

    /* Oversized header fails closed. */
    ADR_PAGE(x0, .Lthpp_conn_ka)
    ADD_PAGEOFF(x0, .Lthpp_conn_ka)
    mov     x1, #(HTTP_MAX_HDR_BYTES + 1)
    bl      SYM(mako_http_pool_parse_conn_hdr)
    cmp     x0, #HTTP_CONN_CLOSE
    b.ne    .Lthpp_fail

    /* 3. RFC 9112 §9.3/§9.6 keep-alive negotiation matrix. */
    /* HTTP/1.1 + UNSPEC/UNSPEC + 200 + framed => keep-alive (1). */
    mov     x0, #1
    mov     x1, #HTTP_CONN_UNSPEC
    mov     x2, #HTTP_CONN_UNSPEC
    mov     x3, #200
    mov     x4, #1
    bl      SYM(mako_http_pool_negotiate_ka)
    cmp     x0, #HTTP_KA_KEEP_ALIVE
    b.ne    .Lthpp_fail

    /* HTTP/1.1 + 503 => close (0). */
    mov     x0, #1
    mov     x1, #HTTP_CONN_KEEP_ALIVE
    mov     x2, #HTTP_CONN_KEEP_ALIVE
    mov     x3, #503
    mov     x4, #1
    bl      SYM(mako_http_pool_negotiate_ka)
    cbnz    x0, .Lthpp_fail

    /* HTTP/1.1 + unframed body => close (0). */
    mov     x0, #1
    mov     x1, #HTTP_CONN_KEEP_ALIVE
    mov     x2, #HTTP_CONN_KEEP_ALIVE
    mov     x3, #200
    mov     x4, #0
    bl      SYM(mako_http_pool_negotiate_ka)
    cbnz    x0, .Lthpp_fail

    /* HTTP/1.0 + only request KA => close (0); both KA => keep-alive (1). */
    mov     x0, #0
    mov     x1, #HTTP_CONN_KEEP_ALIVE
    mov     x2, #HTTP_CONN_UNSPEC
    mov     x3, #200
    mov     x4, #1
    bl      SYM(mako_http_pool_negotiate_ka)
    cbnz    x0, .Lthpp_fail

    mov     x0, #0
    mov     x1, #HTTP_CONN_KEEP_ALIVE
    mov     x2, #HTTP_CONN_KEEP_ALIVE
    mov     x3, #200
    mov     x4, #1
    bl      SYM(mako_http_pool_negotiate_ka)
    cmp     x0, #HTTP_KA_KEEP_ALIVE
    b.ne    .Lthpp_fail

    /* 4. Pool init: reject excessive TTL, accept 10s TTL & max_reqs=3. */
    add     x21, sp, #THPP_POOL
    mov     x0, x21
    movz    x1, #0x914f, lsl #16
    movk    x1, #0x4e94, lsl #32
    add     x1, x1, #1
    mov     x2, #3
    bl      SYM(mako_http_pool_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lthpp_fail

    mov     x0, x21
    mov     x1, #1000                   /* TTL = 1000 ns for crisp test arithmetic */
    mov     x2, #3                      /* max_reqs = 3 */
    bl      SYM(mako_http_pool_init)
    cbnz    x0, .Lthpp_fail

    /* Wire mock IoVtable clock. */
    add     x22, sp, #THPP_VT
    stp     xzr, xzr, [x22, #0]
    stp     xzr, xzr, [x22, #16]
    stp     xzr, xzr, [x22, #32]
    stp     xzr, xzr, [x22, #48]
    add     x9, sp, #THPP_NOW
    str     x9, [x22, #IO_VT_CTX]
    ADR_PAGE(x10, .Lthpp_mock_clock)
    ADD_PAGEOFF(x10, .Lthpp_mock_clock)
    str     x10, [x22, #IO_VT_CLOCK_NS]
    mov     x11, #100
    str     x11, [sp, #THPP_NOW]

    /* 5. Acquire on empty pool => MISS. */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x19
    add     x3, sp, #THPP_IDX
    add     x4, sp, #THPP_FD
    add     x5, sp, #THPP_GEN
    bl      SYM(mako_http_pool_acquire_vt)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lthpp_fail

    /* Insert two connections for key1: fd=10 at t=100, fd=11 at t=200. */
    mov     x0, x21
    mov     x1, x19
    mov     x2, #10
    mov     x3, #100
    add     x4, sp, #THPP_IDX
    add     x5, sp, #THPP_GEN
    add     x6, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_insert_inuse)
    cbnz    x0, .Lthpp_fail
    ldr     x23, [sp, #THPP_IDX]        /* idx0 */
    ldr     x24, [sp, #THPP_GEN]        /* gen0 */
    ldr     x9, [sp, #THPP_EVFD]
    cmn     x9, #1
    b.ne    .Lthpp_fail

    /* Negative fd must be rejected. */
    mov     x0, x21
    mov     x1, x19
    mov     x2, #-5
    mov     x3, #100
    add     x4, sp, #THPP_IDX
    add     x5, sp, #THPP_GEN
    add     x6, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_insert_inuse)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lthpp_fail

    mov     x0, x21
    mov     x1, x19
    mov     x2, #11
    mov     x3, #200
    add     x4, sp, #THPP_IDX
    add     x5, sp, #THPP_GEN
    add     x6, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_insert_inuse)
    cbnz    x0, .Lthpp_fail
    ldr     x25, [sp, #THPP_IDX]        /* idx1 */
    ldr     x26, [sp, #THPP_GEN]        /* gen1 */

    /* Release idx0 at t=150 (KA=1) and idx1 at t=250 (KA=1). */
    mov     x11, #150
    str     x11, [sp, #THPP_NOW]
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, #1
    add     x5, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_release_vt)
    cbnz    x0, .Lthpp_fail
    ldr     x9, [sp, #THPP_EVFD]
    cmn     x9, #1
    b.ne    .Lthpp_fail

    /* Stale generation ABA release must fail with MAKO_ERR_INVALID. */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x25
    add     x3, x26, #99
    mov     x4, #1
    add     x5, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_release_vt)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lthpp_fail

    mov     x11, #250
    str     x11, [sp, #THPP_NOW]
    mov     x0, x21
    mov     x1, x22
    mov     x2, x25
    mov     x3, x26
    mov     x4, #1
    add     x5, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_release_vt)
    cbnz    x0, .Lthpp_fail

    /* 6. MRU acquire at t=300 must pick fd=11 (last_used=250 > 150)! */
    mov     x11, #300
    str     x11, [sp, #THPP_NOW]
    mov     x0, x21
    mov     x1, x22
    mov     x2, x19
    add     x3, sp, #THPP_IDX
    add     x4, sp, #THPP_FD
    add     x5, sp, #THPP_GEN
    bl      SYM(mako_http_pool_acquire_vt)
    cbnz    x0, .Lthpp_fail
    ldr     x9, [sp, #THPP_FD]
    cmp     x9, #11
    b.ne    .Lthpp_fail
    ldr     x25, [sp, #THPP_IDX]
    ldr     x26, [sp, #THPP_GEN]

    /* Release (req_count=2 < 3 -> kept), acquire (req_count=3), release => rotated! */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x25
    mov     x3, x26
    mov     x4, #1
    add     x5, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_release_vt)
    cbnz    x0, .Lthpp_fail
    ldr     x9, [sp, #THPP_EVFD]
    cmn     x9, #1
    b.ne    .Lthpp_fail

    mov     x0, x21
    mov     x1, x22
    mov     x2, x19
    add     x3, sp, #THPP_IDX
    add     x4, sp, #THPP_FD
    add     x5, sp, #THPP_GEN
    bl      SYM(mako_http_pool_acquire_vt)
    cbnz    x0, .Lthpp_fail
    ldr     x9, [sp, #THPP_FD]
    cmp     x9, #11
    b.ne    .Lthpp_fail
    ldr     x25, [sp, #THPP_IDX]
    ldr     x26, [sp, #THPP_GEN]

    mov     x0, x21
    mov     x1, x22
    mov     x2, x25
    mov     x3, x26
    mov     x4, #1
    add     x5, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_release_vt)
    cbnz    x0, .Lthpp_fail
    ldr     x9, [sp, #THPP_EVFD]
    cmp     x9, #11                     /* rotated out after max_reqs=3! */
    b.ne    .Lthpp_fail

    /* 7. TTL eviction at t=1150 (1150 - 150 = 1000 >= TTL): fd=10 evicted! */
    mov     x11, #1150
    str     x11, [sp, #THPP_NOW]
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #THPP_CLOSED
    mov     x3, #16
    bl      SYM(mako_http_pool_evict_vt)
    cmp     x0, #1
    b.ne    .Lthpp_fail
    ldr     x9, [sp, #THPP_CLOSED]
    cmp     x9, #10
    b.ne    .Lthpp_fail

    /* 8. Fill all 16 slots -> 17th insert returns MAKO_ERR_FULL; release oldest -> LRU evict! */
    mov     x0, x21
    mov     x1, #60000
    mov     x2, #100
    bl      SYM(mako_http_pool_init)
    cbnz    x0, .Lthpp_fail

    mov     x23, #0                     /* i = 0..15 */
.Lthpp_fill:
    cmp     x23, #16
    b.hs    .Lthpp_fill_done
    mov     x0, x21
    mov     x1, x20
    add     x2, x23, #100               /* fd = 100 + i */
    add     x3, x23, #500               /* t  = 500 + i */
    add     x4, sp, #THPP_IDX
    add     x5, sp, #THPP_GEN
    add     x6, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_insert_inuse)
    cbnz    x0, .Lthpp_fail
    ldr     x9, [sp, #THPP_IDX]
    ldr     x10, [sp, #THPP_GEN]
    add     x11, sp, #THPP_SH_GEN
    str     x10, [x11, x9, lsl #3]
    add     x23, x23, #1
    b       .Lthpp_fill

.Lthpp_fill_done:
    /* 17th insert while all 16 are IN_USE => MAKO_ERR_FULL. */
    mov     x0, x21
    mov     x1, x20
    mov     x2, #999
    mov     x3, #600
    add     x4, sp, #THPP_IDX
    add     x5, sp, #THPP_GEN
    add     x6, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_insert_inuse)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lthpp_fail

    /* Release slot 5 at t=700 and slot 2 at t=650 => slot 2 is older LRU! */
    add     x11, sp, #THPP_SH_GEN
    ldr     x2, [x11, #40]              /* slot 5 gen */
    mov     x0, x21
    mov     x1, #5
    mov     x3, #1
    mov     x4, #700
    add     x5, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_release)
    cbnz    x0, .Lthpp_fail

    add     x11, sp, #THPP_SH_GEN
    ldr     x2, [x11, #16]              /* slot 2 gen */
    mov     x0, x21
    mov     x1, #2
    mov     x3, #1
    mov     x4, #650
    add     x5, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_release)
    cbnz    x0, .Lthpp_fail

    /* Next insert must LRU-evict slot 2 (fd=102)! */
    mov     x0, x21
    mov     x1, x19
    mov     x2, #777
    mov     x3, #800
    add     x4, sp, #THPP_IDX
    add     x5, sp, #THPP_GEN
    add     x6, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_insert_inuse)
    cbnz    x0, .Lthpp_fail
    ldr     x9, [sp, #THPP_EVFD]
    cmp     x9, #102
    b.ne    .Lthpp_fail

    /* close_all drains all 16 active slots (15 IN_USE + 1 IDLE). */
    mov     x0, x21
    add     x1, sp, #THPP_CLOSED
    mov     x2, #16
    bl      SYM(mako_http_pool_close_all)
    cmp     x0, #16
    b.ne    .Lthpp_fail
    ldp     x9, x10, [x21, #HTTP_POOL_IDLE_CNT]
    orr     x9, x9, x10
    cbnz    x9, .Lthpp_fail

    /* 9. 64-iteration deterministic PRNG fuzz verifying slot-count invariant. */
    add     x0, sp, #THPP_PRNG
    movz    x1, #0x1337
    movk    x1, #0xbeef, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x0, x21
    mov     x1, #500                    /* TTL = 500 */
    mov     x2, #4                      /* max_reqs = 4 */
    bl      SYM(mako_http_pool_init)
    cbnz    x0, .Lthpp_fail

    mov     x23, #0                     /* iter = 0..63 */
    mov     x24, #1000                  /* monotonic now_ns */
    mov     x25, #0                     /* live_inuse_mask */
.Lthpp_fuzz:
    cmp     x23, #64
    b.hs    .Lthpp_ok
    add     x0, sp, #THPP_PRNG
    bl      SYM(mako_prng_next)
    mov     x26, x0
    and     x9, x26, #0x7f
    add     x24, x24, x9                /* advance clock monotonically */
    lsr     x10, x26, #8
    and     x10, x10, #3                /* op in 0..3 */
    cbz     x10, .Lthpp_fz_acq
    cmp     x10, #1
    b.eq    .Lthpp_fz_rel
    cmp     x10, #2
    b.eq    .Lthpp_fz_evict
    /* op 3: acquire + fallback insert */
.Lthpp_fz_acq:
    and     x1, x26, #3
    add     x1, x1, #1                  /* host_key in 1..4 */
    mov     x0, x21
    mov     x2, x24
    add     x3, sp, #THPP_IDX
    add     x4, sp, #THPP_FD
    add     x5, sp, #THPP_GEN
    bl      SYM(mako_http_pool_acquire)
    cbz     x0, .Lthpp_fz_mark_inuse
    /* miss -> dial & insert */
    and     x1, x26, #3
    add     x1, x1, #1
    mov     x0, x21
    add     x2, x23, #1000              /* fd >= 1000 */
    mov     x3, x24
    add     x4, sp, #THPP_IDX
    add     x5, sp, #THPP_GEN
    add     x6, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_insert_inuse)
    cbnz    x0, .Lthpp_fz_chk
.Lthpp_fz_mark_inuse:
    ldr     x9, [sp, #THPP_IDX]
    ldr     x10, [sp, #THPP_GEN]
    add     x11, sp, #THPP_SH_GEN
    str     x10, [x11, x9, lsl #3]
    mov     x12, #1
    lsl     x12, x12, x9
    orr     x25, x25, x12
    b       .Lthpp_fz_chk
.Lthpp_fz_rel:
    cbz     x25, .Lthpp_fz_chk
    rbit    x19, x25
    clz     x19, x19                    /* lowest set in-use slot (callee-saved) */
    add     x11, sp, #THPP_SH_GEN
    ldr     x2, [x11, x19, lsl #3]
    lsr     x3, x26, #16
    and     x3, x3, #1                  /* keep_alive in {0,1} */
    mov     x0, x21
    mov     x1, x19
    mov     x4, x24
    add     x5, sp, #THPP_EVFD
    bl      SYM(mako_http_pool_release)
    cbnz    x0, .Lthpp_fail
    mov     x12, #1
    lsl     x12, x12, x19
    bic     x25, x25, x12
    b       .Lthpp_fz_chk
.Lthpp_fz_evict:
    mov     x0, x21
    mov     x1, x24
    add     x2, sp, #THPP_CLOSED
    mov     x3, #16
    bl      SYM(mako_http_pool_evict_expired)
    cmp     x0, #16
    b.hi    .Lthpp_fail
.Lthpp_fz_chk:
    /* Invariant: idle_cnt + inuse_cnt <= 16. */
    ldp     x9, x10, [x21, #HTTP_POOL_IDLE_CNT]
    add     x11, x9, x10
    cmp     x11, #16
    b.hi    .Lthpp_fail
    add     x23, x23, #1
    b       .Lthpp_fuzz

.Lthpp_ok:
    mov     x0, #0
    b       .Lthpp_exit
.Lthpp_fail:
    mov     x0, #1
.Lthpp_exit:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #THPP_FRAME
    ret
FN_END mako_test_http_pool
