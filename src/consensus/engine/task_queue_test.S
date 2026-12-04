/* Native & seeded PRNG fuzz tests for src/consensus/engine/task_queue.S.
 * Covers bounded binary priority heap (Reset>Build>InsertUnsafe>Consolidate>Finalize + FIFO),
 * severity-driven on_error actions, 64-item heap-order fuzz, and HS256 JWT HTTP framing. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/http/http_defs.inc"
#include "../consensus.inc"

.text

/* Test 1: Priority ordering, FIFO tie-breaking, cap/dropped, and all 5 on_error severities. */
FN_BEGIN mako_test_consensus_etq_priority
    sub     sp, sp, #4096
    sub     sp, sp, #320
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* +48: EngineTaskQueue (4128B), +4176: EngineTaskItem (64B), +4240: hash32 (32B). */
    add     x19, sp, #48                    /* q */
    add     x20, x19, #4096
    add     x20, x20, #32                   /* out (+4176) */
    add     x21, x20, #64                   /* hash32 (+4240) */
    mov     x0, x19
    bl      SYM(mako_etq_init)
    cbnz    x0, .Lteq_fail
    /* Empty peek & pop -> NOT_FOUND. */
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_etq_peek)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lteq_fail
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lteq_fail
    /* Invalid task kinds (0, 6) rejected. */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lteq_fail
    mov     x0, x19
    mov     x1, #6
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lteq_fail
    /* Push out of priority order with duplicate Consolidate tasks (FIFO test). */
    mov     x0, #0xaa
    stp     x0, x0, [x21, #0]
    stp     x0, x0, [x21, #16]
    mov     x0, x19
    mov     x1, #MAKO_ETASK_FINALIZE
    mov     x2, #10
    mov     x3, #0
    mov     x4, x21
    bl      SYM(mako_etq_push)
    cbnz    x0, .Lteq_fail
    mov     x0, x19
    mov     x1, #MAKO_ETASK_CONSOLIDATE
    mov     x2, #21
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    cbnz    x0, .Lteq_fail
    mov     x0, x19
    mov     x1, #MAKO_ETASK_BUILD
    mov     x2, #40
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    cbnz    x0, .Lteq_fail
    mov     x0, x19
    mov     x1, #MAKO_ETASK_CONSOLIDATE
    mov     x2, #22
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    cbnz    x0, .Lteq_fail
    mov     x0, x19
    mov     x1, #MAKO_ETASK_RESET
    mov     x2, #50
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    cbnz    x0, .Lteq_fail
    mov     x0, x19
    mov     x1, #MAKO_ETASK_INSERT_UNSAFE
    mov     x2, #30
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    cbnz    x0, .Lteq_fail
    /* Pop must yield: RESET(50), BUILD(40), INSERT(30), CONSOL(21), CONSOL(22), FINALIZE(10). */
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    cbnz    x0, .Lteq_fail
    ldr     x1, [x20, #ETASK_KIND]
    cmp     x1, #MAKO_ETASK_RESET
    b.ne    .Lteq_fail
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    ldr     x1, [x20, #ETASK_KIND]
    cmp     x1, #MAKO_ETASK_BUILD
    b.ne    .Lteq_fail
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    ldr     x1, [x20, #ETASK_KIND]
    cmp     x1, #MAKO_ETASK_INSERT_UNSAFE
    b.ne    .Lteq_fail
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    ldp     x1, x2, [x20, #ETASK_KIND]
    ldr     x3, [x20, #ETASK_ARG0]
    cmp     x1, #MAKO_ETASK_CONSOLIDATE
    b.ne    .Lteq_fail
    cmp     x3, #21                         /* FIFO: 21 before 22 */
    b.ne    .Lteq_fail
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    ldr     x3, [x20, #ETASK_ARG0]
    cmp     x3, #22
    b.ne    .Lteq_fail
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    ldr     x1, [x20, #ETASK_KIND]
    ldr     x2, [x20, #ETASK_HASH]
    cmp     x1, #MAKO_ETASK_FINALIZE
    b.ne    .Lteq_fail
    cmp     x2, #0xaa
    b.ne    .Lteq_fail
    /* Test on_error across TEMPORARY, DEFERRED, FLUSH, RESET, CRITICAL, and invalid. */
    mov     x0, x19
    mov     x1, #MAKO_ETASK_BUILD
    mov     x2, #1
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    mov     x0, x19
    mov     x1, #MAKO_ETASK_CONSOLIDATE
    mov     x2, #2
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    mov     x0, x19
    mov     x1, #MAKO_ESEV_TEMPORARY
    bl      SYM(mako_etq_on_error)
    cmp     x0, #MAKO_ETQ_ACT_RETRY
    b.ne    .Lteq_fail
    ldr     x1, [x19, #ETQ_LEN]
    cmp     x1, #2
    b.ne    .Lteq_fail
    mov     x0, x19
    mov     x1, #MAKO_ESEV_DEFERRED
    bl      SYM(mako_etq_on_error)
    cmp     x0, #MAKO_ETQ_ACT_DEFER
    b.ne    .Lteq_fail
    mov     x0, x19
    mov     x1, #MAKO_ESEV_FLUSH
    bl      SYM(mako_etq_on_error)
    cmp     x0, #MAKO_ETQ_ACT_FLUSH
    b.ne    .Lteq_fail
    ldr     x1, [x19, #ETQ_LEN]
    cmp     x1, #1
    b.ne    .Lteq_fail
    mov     x0, x19
    mov     x1, #MAKO_ESEV_RESET
    bl      SYM(mako_etq_on_error)
    cmp     x0, #MAKO_ETQ_ACT_RESET
    b.ne    .Lteq_fail
    ldr     x1, [x19, #ETQ_LEN]
    cmp     x1, #1
    b.ne    .Lteq_fail
    ldr     x1, [x19, #ETQ_RESET_COUNT]
    cmp     x1, #1
    b.ne    .Lteq_fail
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_etq_peek)
    ldr     x1, [x20, #ETASK_KIND]
    cmp     x1, #MAKO_ETASK_RESET
    b.ne    .Lteq_fail
    mov     x0, x19
    mov     x1, #MAKO_ESEV_CRITICAL
    bl      SYM(mako_etq_on_error)
    cmp     x0, #MAKO_ETQ_ACT_CRITICAL
    b.ne    .Lteq_fail
    ldr     x1, [x19, #ETQ_LEN]
    cbnz    x1, .Lteq_fail
    mov     x0, x19
    mov     x1, #99
    bl      SYM(mako_etq_on_error)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lteq_fail
    mov     x0, #0
    b       .Lteq_ret
.Lteq_fail:
    mov     x0, #1
.Lteq_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #4096
    add     sp, sp, #320
    ret
FN_END mako_test_consensus_etq_priority

/* Test 2: Seeded PRNG fuzz pushing 65 items (checking cap & dropped) and verifying exact
 * monotone (priority DESC, seq ASC) drain order across 16 rounds. */
FN_BEGIN mako_test_consensus_etq_fuzz
    sub     sp, sp, #4096
    sub     sp, sp, #320
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* +80: prng(32), +112: q(4128), +4240: prev(64), +4304: cur(64). */
    add     x19, sp, #80                    /* prng */
    add     x20, sp, #112                   /* q */
    add     x21, x20, #4096
    add     x21, x21, #32                   /* prev (+4240) */
    add     x22, x21, #64                   /* cur (+4304) */
    mov     x0, x19
    movz    x1, #0x4554
    movk    x1, #0x5146, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x23, #0                         /* round */
.Ltf_round:
    cmp     x23, #16
    b.hs    .Ltf_pass
    mov     x0, x20
    bl      SYM(mako_etq_init)
    mov     x24, #0                         /* i = 0..63 */
.Ltf_push:
    cmp     x24, #MAKO_ETQ_CAP
    b.hs    .Ltf_full_chk
    mov     x0, x19
    bl      SYM(mako_prng_next)
    /* kind = (r % 5) + 1. */
    mov     x2, #5
    udiv    x3, x0, x2
    msub    x1, x3, x2, x0
    add     x1, x1, #1
    mov     x2, x24
    mov     x3, x0
    mov     x4, #0
    mov     x0, x20
    bl      SYM(mako_etq_push)
    cbnz    x0, .Ltf_fail
    add     x24, x24, #1
    b       .Ltf_push
.Ltf_full_chk:
    /* 65th push must return FULL and increment dropped to 1. */
    mov     x0, x20
    mov     x1, #MAKO_ETASK_RESET
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Ltf_fail
    ldr     x0, [x20, #ETQ_DROPPED]
    cmp     x0, #1
    b.ne    .Ltf_fail
    /* Drain all 64 items and verify prev > cur for every consecutive pair! */
    mov     x0, x21
    mov     x1, x20
    bl      SYM(mako_etq_pop)
    cbnz    x0, .Ltf_fail
    mov     x24, #1
.Ltf_drain:
    cmp     x24, #MAKO_ETQ_CAP
    b.hs    .Ltf_next_round
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_etq_pop)
    cbnz    x0, .Ltf_fail
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_etq_item_higher)
    cmp     x0, #1                          /* prev MUST strictly beat cur */
    b.ne    .Ltf_fail
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_etq_copy64)
    add     x24, x24, #1
    b       .Ltf_drain
.Ltf_next_round:
    ldr     x0, [x20, #ETQ_LEN]
    cbnz    x0, .Ltf_fail
    add     x23, x23, #1
    b       .Ltf_round
.Ltf_pass:
    mov     x0, #0
    b       .Ltf_ret
.Ltf_fail:
    mov     x0, #1
.Ltf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #4096
    add     sp, sp, #320
    ret
FN_END mako_test_consensus_etq_fuzz

/* Test 3: End-to-end HS256 JWT HTTP framing for FCU V3, getPayload V4, and newPayload V4,
 * verified back through mako_http_engine_auth_check (exact JWT signature + iat + JSON body). */
FN_BEGIN mako_test_consensus_engine_http_jwt
    sub     sp, sp, #8192
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Stack layout:
     * +64:   rcfg (320B)      +384:  hcfg (64B)       +448:  secret (32B)
     * +480:  fcs (96B)        +576:  pl (704B)        +1280: http_req (128B)
     * +1408: iat_out (16B)    +1424: scratch (3008B)  +4432: http_out (3584B) */
    add     x19, sp, #64                    /* rcfg */
    add     x20, sp, #384                   /* hcfg */
    add     x21, sp, #448                   /* secret */
    add     x22, sp, #4096
    add     x22, x22, #336                  /* http_out (+4432) */
    /* Zero rcfg, hcfg, secret, fcs, pl. */
    mov     x0, x19
    mov     x1, #1216
1:
    strb    wzr, [x0], #1
    subs    x1, x1, #1
    b.ne    1b
    /* Fork schedule: Ecotone=100, Isthmus=200. */
    mov     x0, #100
    str     x0, [x19, #RCFG_ECOTONE_TIME]
    mov     x0, #200
    str     x0, [x19, #RCFG_ISTHMUS_TIME]
    /* Populate 32B JWT secret = 0x5a..5a. */
    mov     x0, #0x5a
    orr     x0, x0, x0, lsl #8
    orr     x0, x0, x0, lsl #16
    orr     x0, x0, x0, lsl #32
    stp     x0, x0, [x21, #0]
    stp     x0, x0, [x21, #16]
    /* Populate EngineHttpCfg. */
    ADR_PAGE(x0, _etq_host)
    ADD_PAGEOFF(x0, _etq_host)
    mov     x1, #14                         /* "localhost:8551" */
    stp     x0, x1, [x20, #EHTTP_HOST_PTR]
    movz    x2, #0x4240
    movk    x2, #0x6700, lsl #16            /* now_secs = 0x67004240 */
    stp     x21, x2, [x20, #EHTTP_SECRET_PTR]
    mov     x3, #7
    str     x3, [x20, #EHTTP_REQ_ID]
    add     x4, sp, #1424                   /* scratch */
    mov     x5, #3008
    stp     x4, x5, [x20, #EHTTP_SCRATCH_PTR]
    /* 1. Build JWT-signed HTTP FCU V3 request (target_ts=250 -> V3, attrs=NULL). */
    mov     x0, x22
    mov     x1, #3584
    mov     x2, x20
    mov     x3, x19
    add     x4, sp, #480                    /* fcs */
    mov     x5, #0                          /* attrs_opt = NULL */
    mov     x6, #250
    bl      SYM(mako_eng_http_build_fcu)
    tbnz    x0, #63, .Lteh_fail
    mov     x23, x0                         /* http_len */
    /* Verify live HTTP + HS256 JWT signature via mako_http_engine_auth_check! */
    mov     x0, x22
    mov     x1, x23
    mov     x2, x21
    ldr     x3, [x20, #EHTTP_NOW_SECS]
    add     x4, sp, #1280                   /* req_out */
    add     x5, sp, #1408                   /* iat_out */
    bl      SYM(mako_http_engine_auth_check)
    cbnz    x0, .Lteh_fail
    ldr     x0, [sp, #1408]
    ldr     x1, [x20, #EHTTP_NOW_SECS]
    cmp     x0, x1
    b.ne    .Lteh_fail
    /* Wrong secret MUST fail auth! */
    ldrb    w0, [x21, #0]
    eor     w0, w0, #1
    strb    w0, [x21, #0]
    mov     x0, x22
    mov     x1, x23
    mov     x2, x21
    ldr     x3, [x20, #EHTTP_NOW_SECS]
    add     x4, sp, #1280
    add     x5, sp, #1408
    bl      SYM(mako_http_engine_auth_check)
    cbz     x0, .Lteh_fail
    ldrb    w0, [x21, #0]
    eor     w0, w0, #1
    strb    w0, [x21, #0]
    /* 2. Build JWT-signed HTTP getPayload V4 request (target_ts=250 -> V4). */
    mov     x0, x22
    mov     x1, #3584
    mov     x2, x20
    mov     x3, x19
    mov     x4, #0x1234
    mov     x5, #250
    bl      SYM(mako_eng_http_build_get_payload)
    tbnz    x0, #63, .Lteh_fail
    mov     x1, x0
    mov     x0, x22
    mov     x2, x21
    ldr     x3, [x20, #EHTTP_NOW_SECS]
    add     x4, sp, #1280
    add     x5, sp, #1408
    bl      SYM(mako_http_engine_auth_check)
    cbnz    x0, .Lteh_fail
    /* 3. Build JWT-signed HTTP newPayload V4 request (pl.timestamp=250 -> V4). */
    add     x24, sp, #576                   /* pl */
    mov     x0, #250
    str     x0, [x24, #ENGP_TIMESTAMP]
    mov     x0, x22
    mov     x1, #3584
    mov     x2, x20
    mov     x3, x19
    mov     x4, x24
    bl      SYM(mako_eng_http_build_new_payload)
    tbnz    x0, #63, .Lteh_fail
    mov     x1, x0
    mov     x0, x22
    mov     x2, x21
    ldr     x3, [x20, #EHTTP_NOW_SECS]
    add     x4, sp, #1280
    add     x5, sp, #1408
    bl      SYM(mako_http_engine_auth_check)
    cbnz    x0, .Lteh_fail
    mov     x0, #0
    b       .Lteh_ret
.Lteh_fail:
    mov     x0, #1
.Lteh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #8192
    ret
FN_END mako_test_consensus_engine_http_jwt

SECTION_RODATA
_etq_host:
    .ascii  "localhost:8551"
