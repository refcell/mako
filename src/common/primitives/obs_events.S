/* Base Observability Events: Gate, Schema, Queue, Rotation & EventId in AArch64 assembly.
 *
 * Implements the pure primitives from base-common-observability-events:
 *   - TransactionEventProducer (4 variants) & TransactionEventType (41 native-block variants)
 *   - Retired-variant classifier & producer-domain classifier
 *   - TransactionEventGate (open/close toggle + saturating gated-event counter)
 *   - Bounded non-blocking writer queue state & drop-reason counters
 *   - SizeRollingFile defaults, clamping, rotation trigger, size tracking & prune count
 *   - TransactionEvent schema/event_id/join-key validation & depth-16 forbidden-key JSON scan
 *   - Deterministic SHA-256 EventIdBuilder init & 66-byte "0x" hex finalization
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* ============================================================================
 * 1. mako_obs_producer_str(u64 producer, Slice *out) -> i64
 *    Writes canonical ASCII string Slice for producer (0..3) into *out.
 *    Returns MAKO_OK or MAKO_ERR_INVALID if producer >= MAKO_OBS_PROD_COUNT.
 * ============================================================================ */
FN_BEGIN mako_obs_producer_str
    cmp     x0, #MAKO_OBS_PROD_COUNT
    b.hs    .L_obs_ps_err
    ADR_PAGE(x2, .L_obs_prod_tbl)
    ADD_PAGEOFF(x2, .L_obs_prod_tbl)
    ldr     w3, [x2, x0, lsl #2]
    and     x4, x3, #0xffff
    lsr     x5, x3, #16
    ADR_PAGE(x6, .L_obs_prod_pool)
    ADD_PAGEOFF(x6, .L_obs_prod_pool)
    add     x6, x6, x4
    str     x6, [x1, #SLICE_PTR]
    str     x5, [x1, #SLICE_LEN]
    mov     x0, #MAKO_OK
    ret
.L_obs_ps_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_obs_producer_str

/* ============================================================================
 * 2. mako_obs_event_type_str(u64 event_type, Slice *out) -> i64
 *    Writes canonical SCREAMING_SNAKE_CASE Slice for event_type (0..40).
 *    Returns MAKO_OK or MAKO_ERR_INVALID if event_type >= MAKO_OBS_EVT_COUNT.
 * ============================================================================ */
FN_BEGIN mako_obs_event_type_str
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x0, #20
    b.hs    .L_obs_es_hi
    bl      SYM(mako_obs_event_type_str_lo)
    ldp     x29, x30, [sp], #16
    ret
.L_obs_es_hi:
    sub     x0, x0, #20
    bl      SYM(mako_obs_event_type_str_hi)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_obs_event_type_str

/* ============================================================================
 * 3. mako_obs_event_type_is_retired(u64 event_type) -> u64
 *    Returns 1 iff event_type is a retired historical vocabulary variant:
 *    {0, 7..17, 27, 29, 37}; else 0. Branchless bitmask 0x000000202803ff81.
 * ============================================================================ */
FN_BEGIN mako_obs_event_type_is_retired
    cmp     x0, #MAKO_OBS_EVT_COUNT
    b.hs    .L_obs_ret_no
    movz    x1, #0xff81
    movk    x1, #0x2803, lsl #16
    movk    x1, #0x0020, lsl #32
    lsr     x1, x1, x0
    and     x0, x1, #1
    ret
.L_obs_ret_no:
    mov     x0, #0
    ret
FN_END mako_obs_event_type_is_retired

/* ============================================================================
 * 4. mako_obs_event_type_domain(u64 event_type) -> i64
 *    Maps event_type to its owning TransactionEventProducer domain:
 *      0..9   -> PROXYD (3),      10..17 -> INGRESS_RPC (2),
 *      18..33 -> RETH_NODE (0),   34..40 -> BUILDER (1),
 *      >= 41  -> MAKO_ERR_INVALID (-1).
 * ============================================================================ */
FN_BEGIN mako_obs_event_type_domain
    cmp     x0, #MAKO_OBS_EVT_COUNT
    b.hs    .L_obs_dom_err
    cmp     x0, #10
    b.lo    .L_obs_dom_proxyd
    cmp     x0, #18
    b.lo    .L_obs_dom_ingress
    cmp     x0, #34
    b.lo    .L_obs_dom_reth
    mov     x0, #MAKO_OBS_PROD_BUILDER
    ret
.L_obs_dom_proxyd:
    mov     x0, #MAKO_OBS_PROD_PROXYD
    ret
.L_obs_dom_ingress:
    mov     x0, #MAKO_OBS_PROD_INGRESS_RPC
    ret
.L_obs_dom_reth:
    mov     x0, #MAKO_OBS_PROD_RETH_NODE
    ret
.L_obs_dom_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_obs_event_type_domain

/* ============================================================================
 * 5. mako_obs_gate_init(MakoObsGate *gate, u64 open)
 *    Initializes gate->open = (open != 0) and clears gate->gated_cnt = 0.
 * ============================================================================ */
FN_BEGIN mako_obs_gate_init
    cmp     x1, #0
    cset    x2, ne
    str     x2, [x0, #OBSG_OPEN]
    str     xzr, [x0, #OBSG_GATED_CNT]
    ret
FN_END mako_obs_gate_init

/* ============================================================================
 * 6. mako_obs_gate_set_open(MakoObsGate *gate, u64 open)
 *    Updates gate->open = (open != 0) without modifying gate->gated_cnt.
 * ============================================================================ */
FN_BEGIN mako_obs_gate_set_open
    cmp     x1, #0
    cset    x2, ne
    str     x2, [x0, #OBSG_OPEN]
    ret
FN_END mako_obs_gate_set_open

/* ============================================================================
 * 7. mako_obs_gate_try_pass(MakoObsGate *gate) -> u64
 *    If gate->open != 0 returns 1. Otherwise saturating-increments
 *    gate->gated_cnt and returns 0.
 * ============================================================================ */
FN_BEGIN mako_obs_gate_try_pass
    ldr     x1, [x0, #OBSG_OPEN]
    cbnz    x1, .L_obs_gp_open
    ldr     x2, [x0, #OBSG_GATED_CNT]
    adds    x3, x2, #1
    csinv   x3, x3, xzr, cc
    str     x3, [x0, #OBSG_GATED_CNT]
    mov     x0, #0
    ret
.L_obs_gp_open:
    mov     x0, #1
    ret
FN_END mako_obs_gate_try_pass

/* ============================================================================
 * 8. mako_obs_queue_init(MakoObsQueue *q, u64 enabled, u64 cap)
 *    Initializes bounded writer queue with cap = max(cap, 1), connected = enabled,
 *    and all counters zeroed.
 * ============================================================================ */
FN_BEGIN mako_obs_queue_init
    cmp     x1, #0
    cset    x3, ne
    cmp     x2, #0
    mov     x4, #1
    csel    x5, x4, x2, eq
    str     x3, [x0, #OBSQ_ENABLED]
    str     x3, [x0, #OBSQ_CONNECTED]
    str     x5, [x0, #OBSQ_CAP]
    str     xzr, [x0, #OBSQ_LEN]
    str     xzr, [x0, #OBSQ_SUBMITTED]
    str     xzr, [x0, #OBSQ_DROPPED_DIS]
    str     xzr, [x0, #OBSQ_DROPPED_BP]
    str     xzr, [x0, #OBSQ_DROPPED_DISC]
    ret
FN_END mako_obs_queue_init

/* ============================================================================
 * 9. mako_obs_queue_try_enqueue(MakoObsQueue *q) -> i64
 *    Non-blocking admission matching TransactionEventWriter::try_write_with:
 *      !enabled     -> sat_inc(dropped_dis),  return MAKO_ERR_INVALID
 *      !connected   -> sat_inc(dropped_disc), return MAKO_ERR_IO
 *      len >= cap   -> sat_inc(dropped_bp),   return MAKO_ERR_FULL
 *      otherwise    -> len += 1, sat_inc(submitted), return MAKO_OK
 * ============================================================================ */
FN_BEGIN mako_obs_queue_try_enqueue
    ldr     x1, [x0, #OBSQ_ENABLED]
    cbz     x1, .L_obs_qe_dis
    ldr     x2, [x0, #OBSQ_CONNECTED]
    cbz     x2, .L_obs_qe_disc
    ldr     x3, [x0, #OBSQ_LEN]
    ldr     x4, [x0, #OBSQ_CAP]
    cmp     x3, x4
    b.hs    .L_obs_qe_full
    add     x3, x3, #1
    str     x3, [x0, #OBSQ_LEN]
    ldr     x5, [x0, #OBSQ_SUBMITTED]
    adds    x5, x5, #1
    csinv   x5, x5, xzr, cc
    str     x5, [x0, #OBSQ_SUBMITTED]
    mov     x0, #MAKO_OK
    ret
.L_obs_qe_dis:
    ldr     x5, [x0, #OBSQ_DROPPED_DIS]
    adds    x5, x5, #1
    csinv   x5, x5, xzr, cc
    str     x5, [x0, #OBSQ_DROPPED_DIS]
    mov     x0, #MAKO_ERR_INVALID
    ret
.L_obs_qe_disc:
    ldr     x5, [x0, #OBSQ_DROPPED_DISC]
    adds    x5, x5, #1
    csinv   x5, x5, xzr, cc
    str     x5, [x0, #OBSQ_DROPPED_DISC]
    mov     x0, #MAKO_ERR_IO
    ret
.L_obs_qe_full:
    ldr     x5, [x0, #OBSQ_DROPPED_BP]
    adds    x5, x5, #1
    csinv   x5, x5, xzr, cc
    str     x5, [x0, #OBSQ_DROPPED_BP]
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_obs_queue_try_enqueue

/* ============================================================================
 * 10. mako_obs_queue_dequeue(MakoObsQueue *q) -> i64
 *     Decrements q->len when > 0 and returns MAKO_OK; else MAKO_ERR_NOT_FOUND.
 * ============================================================================ */
FN_BEGIN mako_obs_queue_dequeue
    ldr     x1, [x0, #OBSQ_LEN]
    cbz     x1, .L_obs_qd_empty
    sub     x1, x1, #1
    str     x1, [x0, #OBSQ_LEN]
    mov     x0, #MAKO_OK
    ret
.L_obs_qd_empty:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_obs_queue_dequeue

/* ============================================================================
 * 11. mako_obs_roll_init(MakoObsRollCfg *cfg, u64 queue_cap,
 *                        u64 max_file_bytes, u64 max_files, u64 initial_size)
 *     Exact SizeRollingFile::new clamping: each limit is clamped to max(v, 1).
 * ============================================================================ */
FN_BEGIN mako_obs_roll_init
    mov     x5, #1
    cmp     x1, #0
    csel    x1, x5, x1, eq
    cmp     x2, #0
    csel    x2, x5, x2, eq
    cmp     x3, #0
    csel    x3, x5, x3, eq
    str     x1, [x0, #OBSR_QUEUE_CAP]
    str     x2, [x0, #OBSR_MAX_FILE_BYTES]
    str     x3, [x0, #OBSR_MAX_FILES]
    str     x4, [x0, #OBSR_CURRENT_SIZE]
    ret
FN_END mako_obs_roll_init

/* ============================================================================
 * 12. mako_obs_roll_should_rotate(const MakoObsRollCfg *cfg,
 *                                 u64 incoming_bytes) -> u64
 *     Exact SizeRollingFile::should_rotate:
 *       current_size > 0 && current_size.saturating_add(incoming) > max_file_bytes
 * ============================================================================ */
FN_BEGIN mako_obs_roll_should_rotate
    ldr     x2, [x0, #OBSR_CURRENT_SIZE]
    cbz     x2, .L_obs_sr_no
    ldr     x3, [x0, #OBSR_MAX_FILE_BYTES]
    adds    x4, x2, x1
    csinv   x4, x4, xzr, cc
    cmp     x4, x3
    cset    x0, hi
    ret
.L_obs_sr_no:
    mov     x0, #0
    ret
FN_END mako_obs_roll_should_rotate

/* ============================================================================
 * 13. mako_obs_roll_record_write(MakoObsRollCfg *cfg, u64 written_bytes) -> u64
 *     Exact SizeRollingFile::write: current_size = current_size.saturating_add(n).
 *     Returns updated current_size.
 * ============================================================================ */
FN_BEGIN mako_obs_roll_record_write
    ldr     x2, [x0, #OBSR_CURRENT_SIZE]
    adds    x3, x2, x1
    csinv   x3, x3, xzr, cc
    str     x3, [x0, #OBSR_CURRENT_SIZE]
    mov     x0, x3
    ret
FN_END mako_obs_roll_record_write

/* ============================================================================
 * 14. mako_obs_roll_prune_count(const MakoObsRollCfg *cfg,
 *                               u64 rotated_count) -> u64
 *     Exact SizeRollingFile::prune_rotated_files count:
 *       keep = max_files.saturating_sub(1); return rotated_count.saturating_sub(keep)
 * ============================================================================ */
FN_BEGIN mako_obs_roll_prune_count
    ldr     x2, [x0, #OBSR_MAX_FILES]
    subs    x3, x2, #1
    csel    x3, x3, xzr, hs
    subs    x0, x1, x3
    csel    x0, x0, xzr, hs
    ret
FN_END mako_obs_roll_prune_count

/* ============================================================================
 * 15. mako_obs_schema_version_ok(const u8 *buf, u64 len) -> u64
 *     Returns 1 iff len == 20 and buf[0..20] == "transaction-event/v1".
 * ============================================================================ */
FN_BEGIN mako_obs_schema_version_ok
    cmp     x1, #MAKO_OBS_SCHEMA_VER_LEN
    b.ne    .L_obs_sv_no
    ADR_PAGE(x2, .L_obs_schema_ver)
    ADD_PAGEOFF(x2, .L_obs_schema_ver)
    ldr     x3, [x0, #0]
    ldr     x4, [x2, #0]
    eor     x3, x3, x4
    ldr     x5, [x0, #8]
    ldr     x6, [x2, #8]
    eor     x5, x5, x6
    orr     x3, x3, x5
    ldr     w7, [x0, #16]
    ldr     w8, [x2, #16]
    eor     w7, w7, w8
    orr     x3, x3, x7
    cmp     x3, #0
    cset    x0, eq
    ret
.L_obs_sv_no:
    mov     x0, #0
    ret
FN_END mako_obs_schema_version_ok

/* ============================================================================
 * 16. mako_obs_is_nonblank_ascii(const u8 *buf, u64 len) -> u64
 *     Returns 1 iff buf[0..len] contains at least one non-ASCII-whitespace byte
 *     (not in {0x09..0x0d, 0x20}), matching !event_id.trim().is_empty().
 * ============================================================================ */
FN_BEGIN mako_obs_is_nonblank_ascii
    mov     x2, #0
.L_obs_nb_loop:
    cmp     x2, x1
    b.hs    .L_obs_nb_no
    ldrb    w3, [x0, x2]
    cmp     w3, #0x20
    b.eq    .L_obs_nb_next
    sub     w4, w3, #0x09
    cmp     w4, #5
    b.hs    .L_obs_nb_yes
.L_obs_nb_next:
    add     x2, x2, #1
    b       .L_obs_nb_loop
.L_obs_nb_yes:
    mov     x0, #1
    ret
.L_obs_nb_no:
    mov     x0, #0
    ret
FN_END mako_obs_is_nonblank_ascii

/* ============================================================================
 * 17. mako_obs_eq_ascii_ci(const u8 *a, const u8 *lower_b, u64 len) -> u64
 *     Returns 1 iff for all 0 <= i < len, to_ascii_lowercase(a[i]) == lower_b[i].
 * ============================================================================ */
FN_BEGIN mako_obs_eq_ascii_ci
    mov     x3, #0
.L_obs_ci_loop:
    cmp     x3, x2
    b.hs    .L_obs_ci_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    sub     w6, w4, #0x41               /* 'A' */
    cmp     w6, #26
    add     w7, w4, #0x20
    csel    w4, w7, w4, lo
    cmp     w4, w5
    b.ne    .L_obs_ci_no
    add     x3, x3, #1
    b       .L_obs_ci_loop
.L_obs_ci_yes:
    mov     x0, #1
    ret
.L_obs_ci_no:
    mov     x0, #0
    ret
FN_END mako_obs_eq_ascii_ci

/* ============================================================================
 * 18. mako_obs_is_forbidden_key(const u8 *key, u64 len) -> u64
 *     Exact case-insensitive match against all 15 forbidden TransactionEvent
 *     data keys from base-common-observability-events.
 * ============================================================================ */
FN_BEGIN mako_obs_is_forbidden_key
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x21, .L_obs_forbid_pool)
    ADD_PAGEOFF(x21, .L_obs_forbid_pool)
    mov     x1, x21                     /* off 0: "body" */
    cmp     x20, #4
    b.eq    .L_obs_fk_tail
    add     x1, x21, #77                /* off 77: "authorization" */
    cmp     x20, #13
    b.eq    .L_obs_fk_tail
    add     x1, x21, #120               /* off 120: "forwarded_headers" */
    cmp     x20, #17
    b.eq    .L_obs_fk_tail
    add     x1, x21, #137               /* off 137: "raw_transaction_bytes" */
    cmp     x20, #21
    b.eq    .L_obs_fk_tail
    cmp     x20, #6
    b.eq    .L_obs_fk_6
    cmp     x20, #7
    b.eq    .L_obs_fk_7
    cmp     x20, #8
    b.eq    .L_obs_fk_8
    cmp     x20, #12
    b.eq    .L_obs_fk_12
    cmp     x20, #15
    b.eq    .L_obs_fk_15
    mov     x0, #0
    b       .L_obs_fk_ret
.L_obs_fk_6:
    mov     x0, x19
    add     x1, x21, #4                 /* off 4: "raw_tx" */
    mov     x2, x20
    bl      SYM(mako_obs_eq_ascii_ci)
    cbnz    x0, .L_obs_fk_ret
    add     x1, x21, #10                /* off 10: "secret" */
    b       .L_obs_fk_tail
.L_obs_fk_7:
    mov     x0, x19
    add     x1, x21, #16                /* off 16: "api_key" */
    mov     x2, x20
    bl      SYM(mako_obs_eq_ascii_ci)
    cbnz    x0, .L_obs_fk_ret
    mov     x0, x19
    add     x1, x21, #23                /* off 23: "secrets" */
    mov     x2, x20
    bl      SYM(mako_obs_eq_ascii_ci)
    cbnz    x0, .L_obs_fk_ret
    add     x1, x21, #30                /* off 30: "headers" */
    b       .L_obs_fk_tail
.L_obs_fk_8:
    mov     x0, x19
    add     x1, x21, #37                /* off 37: "calldata" */
    mov     x2, x20
    bl      SYM(mako_obs_eq_ascii_ci)
    cbnz    x0, .L_obs_fk_ret
    add     x1, x21, #45                /* off 45: "api_keys" */
    b       .L_obs_fk_tail
.L_obs_fk_12:
    mov     x0, x19
    add     x1, x21, #53                /* off 53: "raw_tx_bytes" */
    mov     x2, x20
    bl      SYM(mako_obs_eq_ascii_ci)
    cbnz    x0, .L_obs_fk_ret
    add     x1, x21, #65                /* off 65: "request_body" */
    b       .L_obs_fk_tail
.L_obs_fk_15:
    mov     x0, x19
    add     x1, x21, #90                /* off 90: "raw_transaction" */
    mov     x2, x20
    bl      SYM(mako_obs_eq_ascii_ci)
    cbnz    x0, .L_obs_fk_ret
    add     x1, x21, #105               /* off 105: "x-forwarded-for" */
.L_obs_fk_tail:
    mov     x0, x19
    mov     x2, x20
    bl      SYM(mako_obs_eq_ascii_ci)
.L_obs_fk_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_obs_is_forbidden_key

/* ============================================================================
 * 19. mako_obs_scan_json_string(const u8 *buf, u64 len, u64 pos) -> i64
 *     Requires pos < len and buf[pos] == '"'. Scans past escape pairs (\X) and
 *     returns index of closing '"' (pos < ret < len), or MAKO_ERR_INVALID.
 * ============================================================================ */
FN_BEGIN mako_obs_scan_json_string
    cmp     x2, x1
    b.hs    .L_obs_sjs_err
    ldrb    w3, [x0, x2]
    cmp     w3, #0x22                   /* '"' */
    b.ne    .L_obs_sjs_err
    add     x2, x2, #1
.L_obs_sjs_loop:
    cmp     x2, x1
    b.hs    .L_obs_sjs_err
    ldrb    w3, [x0, x2]
    cmp     w3, #0x22                   /* '"' */
    b.eq    .L_obs_sjs_ok
    cmp     w3, #0x5c                   /* '\\' */
    b.eq    .L_obs_sjs_esc
    add     x2, x2, #1
    b       .L_obs_sjs_loop
.L_obs_sjs_esc:
    add     x2, x2, #2
    cmp     x2, x1
    b.hi    .L_obs_sjs_err
    b       .L_obs_sjs_loop
.L_obs_sjs_ok:
    mov     x0, x2
    ret
.L_obs_sjs_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_obs_scan_json_string

/* ============================================================================
 * 20. mako_obs_vdj_step_str(const u8 *buf, u64 len, u64 pos, u64 depth,
 *                           u64 expect_key, u64 *out_next_pos) -> u64
 *     Handles a JSON string token starting at buf[pos] == '"'. Writes end+1 to
 *     *out_next_pos on valid scan, checks forbidden keys when expect_key != 0,
 *     or enforces depth <= MAX_DATA_VALIDATION_DEPTH (16) on string values.
 * ============================================================================ */
FN_BEGIN mako_obs_vdj_step_str
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x3, .L_obs_vs_bad
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* pos */
    mov     x21, x3                     /* depth */
    mov     x22, x4                     /* expect_key */
    mov     x23, x5                     /* out_next_pos */
    bl      SYM(mako_obs_scan_json_string)
    tbnz    x0, #63, .L_obs_vs_bad
    add     x9, x0, #1
    str     x9, [x23, #0]
    cbz     x22, .L_obs_vs_val
    sub     x1, x0, x20
    sub     x1, x1, #1
    add     x0, x19, x20
    add     x0, x0, #1
    bl      SYM(mako_obs_is_forbidden_key)
    cmp     x0, #0
    mov     x8, #MAKO_OBS_VAL_FORBIDDEN_KEY
    mov     x9, #MAKO_OBS_VAL_OK
    csel    x0, x8, x9, ne
    b       .L_obs_vs_ret
.L_obs_vs_val:
    cmp     x21, #MAKO_OBS_MAX_DATA_DEPTH
    mov     x8, #MAKO_OBS_VAL_DATA_TOO_DEEP
    mov     x9, #MAKO_OBS_VAL_OK
    csel    x0, x8, x9, hi
    b       .L_obs_vs_ret
.L_obs_vs_bad:
    mov     x0, #MAKO_OBS_VAL_BAD_JSON
.L_obs_vs_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_obs_vdj_step_str

/* ============================================================================
 * 21. mako_obs_vdj_step_byte(u64 ch, u8 *stack, u64 *depth_io,
 *                            u64 *expect_key_io) -> u64
 *     Single-byte state transition for non-quote JSON bytes. Maintains container
 *     kind stack[0..16] (1=object, 2=array) and depth <= 17.
 * ============================================================================ */
FN_BEGIN mako_obs_vdj_step_byte
    and     w8, w0, #0xff
    cmp     w8, #0x20
    ccmp    w8, #0x09, #4, ne
    ccmp    w8, #0x0a, #4, ne
    ccmp    w8, #0x0d, #4, ne
    b.eq    .L_obs_vb_ok
    ldr     x10, [x2, #0]               /* depth */
    mov     w9, #1
    cmp     w8, #0x7b                   /* '{' */
    b.eq    .L_obs_vb_open
    cmp     w8, #0x7d                   /* '}' */
    b.eq    .L_obs_vb_close
    mov     w9, #2
    cmp     w8, #0x5b                   /* '[' */
    b.eq    .L_obs_vb_oa
    cmp     w8, #0x5d                   /* ']' */
    b.eq    .L_obs_vb_close
    cmp     w8, #0x2c                   /* ',' */
    b.eq    .L_obs_vb_comma
    cmp     w8, #0x3a                   /* ':' */
    b.eq    .L_obs_vb_colon
    cbz     x10, .L_obs_vb_bad          /* scalar byte */
    cmp     x10, #MAKO_OBS_MAX_DATA_DEPTH
    b.hi    .L_obs_vb_deep
    b       .L_obs_vb_ok
.L_obs_vb_oa:
    cbz     x10, .L_obs_vb_bad
.L_obs_vb_open:
    cmp     x10, #MAKO_OBS_MAX_DATA_DEPTH
    b.hi    .L_obs_vb_deep
    strb    w9, [x1, x10]
    add     x10, x10, #1
    str     x10, [x2, #0]
    cmp     w9, #1
    cset    x11, eq
    str     x11, [x3, #0]
    b       .L_obs_vb_ok
.L_obs_vb_close:
    cbz     x10, .L_obs_vb_bad
    sub     x10, x10, #1
    ldrb    w11, [x1, x10]
    cmp     w11, w9
    b.ne    .L_obs_vb_bad
    str     x10, [x2, #0]
    str     xzr, [x3, #0]
    b       .L_obs_vb_ok
.L_obs_vb_comma:
    cbz     x10, .L_obs_vb_bad
    sub     x11, x10, #1
    ldrb    w11, [x1, x11]
    cmp     w11, #1
    cset    x11, eq
    str     x11, [x3, #0]
    b       .L_obs_vb_ok
.L_obs_vb_colon:
    cbz     x10, .L_obs_vb_bad
    str     xzr, [x3, #0]
.L_obs_vb_ok:
    mov     x0, #MAKO_OBS_VAL_OK
    ret
.L_obs_vb_deep:
    mov     x0, #MAKO_OBS_VAL_DATA_TOO_DEEP
    ret
.L_obs_vb_bad:
    mov     x0, #MAKO_OBS_VAL_BAD_JSON
    ret
FN_END mako_obs_vdj_step_byte

/* ============================================================================
 * 22. mako_obs_validate_data_json(const u8 *buf, u64 len) -> u64
 *     Iterative zero-alloc validator for TransactionEvent JSON data map:
 *       - Enforces MAX_DATA_VALIDATION_DEPTH (16) matching find_forbidden_data_key
 *       - Checks every object key against mako_obs_is_forbidden_key
 *     Returns MAKO_OBS_VAL_{OK, FORBIDDEN_KEY, DATA_TOO_DEEP, BAD_JSON}.
 * ============================================================================ */
FN_BEGIN mako_obs_validate_data_json
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, #0                     /* pos */
    str     xzr, [sp, #48]              /* depth = 0 */
    str     xzr, [sp, #56]              /* expect_key = 0 */
    add     x22, sp, #64                /* stack[0..23] */
.L_obs_vdj_loop:
    cmp     x21, x20
    b.hs    .L_obs_vdj_end
    ldrb    w0, [x19, x21]
    cmp     w0, #0x22                   /* '"' */
    b.eq    .L_obs_vdj_str
    mov     x1, x22
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_obs_vdj_step_byte)
    cbnz    x0, .L_obs_vdj_ret
    add     x21, x21, #1
    b       .L_obs_vdj_loop
.L_obs_vdj_str:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [sp, #48]
    ldr     x4, [sp, #56]
    add     x5, sp, #88                 /* next_pos */
    bl      SYM(mako_obs_vdj_step_str)
    cbnz    x0, .L_obs_vdj_ret
    ldr     x21, [sp, #88]
    str     xzr, [sp, #56]
    b       .L_obs_vdj_loop
.L_obs_vdj_end:
    ldr     x8, [sp, #48]
    mov     x0, #MAKO_OBS_VAL_OK
    mov     x9, #MAKO_OBS_VAL_BAD_JSON
    cmp     x8, #0
    csel    x0, x0, x9, eq
.L_obs_vdj_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_obs_validate_data_json

/* ============================================================================
 * 21. mako_obs_has_join_key(const MakoObsEvent *ev) -> u64
 *     Exact TransactionEvent::has_join_key: returns 1 iff any of
 *     {TX_HASH, BLOCK_HASH, BLOCK_NUMBER, PAYLOAD_ID} (mask 0x0f) is set.
 * ============================================================================ */
FN_BEGIN mako_obs_has_join_key
    ldr     x1, [x0, #OBSE_KEY_FLAGS]
    tst     x1, #0x0f
    cset    x0, ne
    ret
FN_END mako_obs_has_join_key

/* ============================================================================
 * 22. mako_obs_validate_envelope(const MakoObsEvent *ev) -> u64
 *     Exact TransactionEvent::validate precedence:
 *       1. schema_version == "transaction-event/v1" -> BAD_SCHEMA (1)
 *       2. event_id non-blank ASCII                 -> MISSING_ID (2)
 *       3. producer < 4                             -> BAD_PRODUCER (5)
 *       4. event_type < 41                          -> BAD_EVENT_TYPE (6)
 *       5. data_json (when len > 0)                 -> FORBIDDEN_KEY/DEEP/BAD_JSON
 *       6. MAKO_OBS_VAL_OK (0)
 * ============================================================================ */
FN_BEGIN mako_obs_validate_envelope
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    ldr     x0, [x19, #OBSE_SCHEMA + SLICE_PTR]
    ldr     x1, [x19, #OBSE_SCHEMA + SLICE_LEN]
    bl      SYM(mako_obs_schema_version_ok)
    cbz     x0, .L_obs_ve_schema
    ldr     x0, [x19, #OBSE_EVENT_ID + SLICE_PTR]
    ldr     x1, [x19, #OBSE_EVENT_ID + SLICE_LEN]
    bl      SYM(mako_obs_is_nonblank_ascii)
    cbz     x0, .L_obs_ve_id
    ldr     x1, [x19, #OBSE_PRODUCER]
    cmp     x1, #MAKO_OBS_PROD_COUNT
    b.hs    .L_obs_ve_prod
    ldr     x2, [x19, #OBSE_EVENT_TYPE]
    cmp     x2, #MAKO_OBS_EVT_COUNT
    b.hs    .L_obs_ve_evt
    ldr     x1, [x19, #OBSE_DATA_JSON + SLICE_LEN]
    cbz     x1, .L_obs_ve_ok
    ldr     x0, [x19, #OBSE_DATA_JSON + SLICE_PTR]
    bl      SYM(mako_obs_validate_data_json)
    b       .L_obs_ve_ret
.L_obs_ve_ok:
    mov     x0, #MAKO_OBS_VAL_OK
    b       .L_obs_ve_ret
.L_obs_ve_schema:
    mov     x0, #MAKO_OBS_VAL_BAD_SCHEMA
    b       .L_obs_ve_ret
.L_obs_ve_id:
    mov     x0, #MAKO_OBS_VAL_MISSING_ID
    b       .L_obs_ve_ret
.L_obs_ve_prod:
    mov     x0, #MAKO_OBS_VAL_BAD_PRODUCER
    b       .L_obs_ve_ret
.L_obs_ve_evt:
    mov     x0, #MAKO_OBS_VAL_BAD_EVENT_TYPE
.L_obs_ve_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_obs_validate_envelope

/* ============================================================================
 * 23. mako_obs_event_id_init(u8 *sha_ctx, u64 producer, u64 event_type) -> i64
 *     Exact TransactionEventBuilder::new EventIdBuilder initialization:
 *       validates producer & event_type, initializes SHA-256 ctx, and feeds
 *       .part("producer", producer_str).part("event_type", event_type_str).
 *     Returns MAKO_OK or MAKO_ERR_INVALID (without touching sha_ctx on error).
 * ============================================================================ */
FN_BEGIN mako_obs_event_id_init
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                     /* sha_ctx */
    mov     x20, x1                     /* producer */
    mov     x21, x2                     /* event_type */
    mov     x0, x20
    add     x1, sp, #48                 /* prod Slice */
    bl      SYM(mako_obs_producer_str)
    tbnz    x0, #63, .L_obs_eid_err
    mov     x0, x21
    add     x1, sp, #64                 /* evt Slice */
    bl      SYM(mako_obs_event_type_str)
    tbnz    x0, #63, .L_obs_eid_err
    mov     x0, x19
    bl      SYM(mako_sha256_init)
    mov     x0, x19
    ADR_PAGE(x1, .L_obs_key_producer)
    ADD_PAGEOFF(x1, .L_obs_key_producer)
    mov     x2, #8
    ldr     x3, [sp, #48 + SLICE_PTR]
    ldr     x4, [sp, #48 + SLICE_LEN]
    bl      SYM(mako_sc_event_id_part)
    mov     x0, x19
    ADR_PAGE(x1, .L_obs_key_event_type)
    ADD_PAGEOFF(x1, .L_obs_key_event_type)
    mov     x2, #10
    ldr     x3, [sp, #64 + SLICE_PTR]
    ldr     x4, [sp, #64 + SLICE_LEN]
    bl      SYM(mako_sc_event_id_part)
    mov     x0, #MAKO_OK
    b       .L_obs_eid_ret
.L_obs_eid_err:
    mov     x0, #MAKO_ERR_INVALID
.L_obs_eid_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_obs_event_id_init

/* ============================================================================
 * 24. mako_obs_event_id_finish(u8 *sha_ctx, u8 *out66) -> u64
 *     Exact EventIdBuilder::finish: finalizes SHA-256 digest and writes
 *     "0x" + 64 lowercase hex chars to out66. Returns 66.
 * ============================================================================ */
FN_BEGIN mako_obs_event_id_finish
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1                     /* out66 */
    add     x1, sp, #32                 /* digest[32] */
    bl      SYM(mako_sha256_final)
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_b256_to_hex)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_obs_event_id_finish

/* ============================================================================
 * RODATA string pools & (u16 offset, u16 len) lookup tables
 * ============================================================================ */
SECTION_RODATA
    .balign 4
.L_obs_prod_tbl:
    .hword  0, 14                       /* 0: base-reth-node */
    .hword  14, 12                      /* 1: base-builder */
    .hword  26, 11                      /* 2: ingress-rpc */
    .hword  37, 19                      /* 3: base-routing/proxyd */

.L_obs_prod_pool:
    .ascii  "base-reth-node"
    .ascii  "base-builder"
    .ascii  "ingress-rpc"
    .ascii  "base-routing/proxyd"

    .balign 8
.L_obs_schema_ver:
    .ascii  "transaction-event/v1"

.L_obs_forbid_pool:
    .ascii  "body"
    .ascii  "raw_tx"
    .ascii  "secret"
    .ascii  "api_key"
    .ascii  "secrets"
    .ascii  "headers"
    .ascii  "calldata"
    .ascii  "api_keys"
    .ascii  "raw_tx_bytes"
    .ascii  "request_body"
    .ascii  "authorization"
    .ascii  "raw_transaction"
    .ascii  "x-forwarded-for"
    .ascii  "forwarded_headers"
    .ascii  "raw_transaction_bytes"

.L_obs_key_producer:
    .ascii  "producer"
.L_obs_key_event_type:
    .ascii  "event_type"
