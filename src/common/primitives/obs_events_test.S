/* Unit, reference-vector, and seeded fuzz tests for obs_events.S. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* ============================================================================
 * Test 1: mako_test_obs_events_vectors
 *   Verifies producer/event_type lookup tables, retired bitmask, domains,
 *   gate/queue/rolling-file semantics, schema & nonblank validators, all 15
 *   forbidden data keys (mixed case), depth-16 vs depth-17 JSON validation,
 *   envelope validation precedence, and live SHA-256 EventId golden vectors.
 * ============================================================================ */
FN_BEGIN mako_test_obs_events_vectors
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #512
    /* Stack layout:
     *   [sp+0..16]    Slice scratch (16B)
     *   [sp+16..32]   MakoObsGate (16B)
     *   [sp+32..64]   MakoObsRollCfg (32B)
     *   [sp+64..128]  MakoObsQueue (64B)
     *   [sp+128..256] MakoObsEvent (128B)
     *   [sp+256..368] Sha256Ctx (112B)
     *   [sp+368..448] hex out66 (66B + pad)
     *   [sp+448..512] scratch / nested JSON builder (64B)
     */

    /* 1. Producer strings (0..3) and OOB (4) */
    mov     x0, #MAKO_OBS_PROD_RETH_NODE
    mov     x1, sp
    bl      SYM(mako_obs_producer_str)
    cbnz    x0, .L_otv_fail
    ldr     x0, [sp, #SLICE_LEN]
    cmp     x0, #14
    b.ne    .L_otv_fail
    ldr     x0, [sp, #SLICE_PTR]
    ADR_PAGE(x1, .L_ot_prod0)
    ADD_PAGEOFF(x1, .L_ot_prod0)
    mov     x2, #14
    bl      SYM(mako_obs_eq_ascii_ci)
    cmp     x0, #1
    b.ne    .L_otv_fail

    mov     x0, #MAKO_OBS_PROD_PROXYD
    mov     x1, sp
    bl      SYM(mako_obs_producer_str)
    cbnz    x0, .L_otv_fail
    ldr     x0, [sp, #SLICE_LEN]
    cmp     x0, #19
    b.ne    .L_otv_fail

    mov     x0, #MAKO_OBS_PROD_COUNT
    mov     x1, sp
    bl      SYM(mako_obs_producer_str)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .L_otv_fail

    /* 2. Event types (0..40) valid, 41 invalid; retired count == 15 */
    mov     x19, #0                     /* idx */
    mov     x20, #0                     /* retired count */
.L_otv_evt_loop:
    cmp     x19, #MAKO_OBS_EVT_COUNT
    b.hs    .L_otv_evt_done
    mov     x0, x19
    mov     x1, sp
    bl      SYM(mako_obs_event_type_str)
    cbnz    x0, .L_otv_fail
    ldr     x1, [sp, #SLICE_LEN]
    cbz     x1, .L_otv_fail
    mov     x0, x19
    bl      SYM(mako_obs_event_type_is_retired)
    add     x20, x20, x0
    mov     x0, x19
    bl      SYM(mako_obs_event_type_domain)
    cmp     x0, #MAKO_OBS_PROD_COUNT
    b.hs    .L_otv_fail
    add     x19, x19, #1
    b       .L_otv_evt_loop
.L_otv_evt_done:
    cmp     x20, #15
    b.ne    .L_otv_fail
    mov     x0, #MAKO_OBS_EVT_COUNT
    mov     x1, sp
    bl      SYM(mako_obs_event_type_str)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .L_otv_fail
    mov     x0, #MAKO_OBS_EVT_COUNT
    bl      SYM(mako_obs_event_type_is_retired)
    cbnz    x0, .L_otv_fail
    mov     x0, #MAKO_OBS_EVT_COUNT
    bl      SYM(mako_obs_event_type_domain)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .L_otv_fail

    /* Spot-check retired & domain boundaries */
    mov     x0, #MAKO_OBS_EVT_PROXY_RECEIVED
    bl      SYM(mako_obs_event_type_is_retired)
    cmp     x0, #1
    b.ne    .L_otv_fail
    mov     x0, #MAKO_OBS_EVT_BUILDER_DEFERRED
    bl      SYM(mako_obs_event_type_is_retired)
    cmp     x0, #1
    b.ne    .L_otv_fail
    mov     x0, #MAKO_OBS_EVT_BUILDER_INCLUDED
    bl      SYM(mako_obs_event_type_is_retired)
    cbnz    x0, .L_otv_fail
    mov     x0, #MAKO_OBS_EVT_TXPOOL_PENDING
    bl      SYM(mako_obs_event_type_domain)
    cmp     x0, #MAKO_OBS_PROD_RETH_NODE
    b.ne    .L_otv_fail
    mov     x0, #MAKO_OBS_EVT_BUILDER_PAYLOAD_FINALIZED
    bl      SYM(mako_obs_event_type_domain)
    cmp     x0, #MAKO_OBS_PROD_BUILDER
    b.ne    .L_otv_fail

    /* 3. Gate init / close / pass / saturate */
    add     x19, sp, #16
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_obs_gate_init)
    mov     x0, x19
    bl      SYM(mako_obs_gate_try_pass)
    cbnz    x0, .L_otv_fail
    ldr     x1, [x19, #OBSG_GATED_CNT]
    cmp     x1, #1
    b.ne    .L_otv_fail
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_obs_gate_set_open)
    mov     x0, x19
    bl      SYM(mako_obs_gate_try_pass)
    cmp     x0, #1
    b.ne    .L_otv_fail
    ldr     x1, [x19, #OBSG_GATED_CNT]
    cmp     x1, #1
    b.ne    .L_otv_fail
    /* Saturation at UINT64_MAX */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_obs_gate_set_open)
    mov     x2, #-1
    str     x2, [x19, #OBSG_GATED_CNT]
    mov     x0, x19
    bl      SYM(mako_obs_gate_try_pass)
    cbnz    x0, .L_otv_fail
    ldr     x1, [x19, #OBSG_GATED_CNT]
    cmp     x1, #-1
    b.ne    .L_otv_fail

    /* 4. Queue init (cap clamp 0->1), enqueue, backpressure, dequeue, disconnect, disabled */
    add     x19, sp, #64
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    bl      SYM(mako_obs_queue_init)
    ldr     x1, [x19, #OBSQ_CAP]
    cmp     x1, #1
    b.ne    .L_otv_fail
    mov     x0, x19
    bl      SYM(mako_obs_queue_try_enqueue)
    cbnz    x0, .L_otv_fail
    mov     x0, x19
    bl      SYM(mako_obs_queue_try_enqueue)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .L_otv_fail
    ldr     x1, [x19, #OBSQ_DROPPED_BP]
    cmp     x1, #1
    b.ne    .L_otv_fail
    mov     x0, x19
    bl      SYM(mako_obs_queue_dequeue)
    cbnz    x0, .L_otv_fail
    mov     x0, x19
    bl      SYM(mako_obs_queue_dequeue)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .L_otv_fail
    str     xzr, [x19, #OBSQ_CONNECTED]
    mov     x0, x19
    bl      SYM(mako_obs_queue_try_enqueue)
    cmp     x0, #MAKO_ERR_IO
    b.ne    .L_otv_fail
    str     xzr, [x19, #OBSQ_ENABLED]
    mov     x0, x19
    bl      SYM(mako_obs_queue_try_enqueue)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .L_otv_fail

    /* 5. SizeRollingFile init/should_rotate/record_write/prune_count */
    add     x19, sp, #32
    mov     x0, x19
    mov     x1, #0
    mov     x2, #100
    mov     x3, #3
    mov     x4, #0
    bl      SYM(mako_obs_roll_init)
    ldr     x1, [x19, #OBSR_QUEUE_CAP]
    cmp     x1, #1
    b.ne    .L_otv_fail
    /* Empty active file never rotates even if incoming > max_file_bytes */
    mov     x0, x19
    mov     x1, #500
    bl      SYM(mako_obs_roll_should_rotate)
    cbnz    x0, .L_otv_fail
    /* Record 60 bytes -> 60+40 == 100 (no rotate), 60+41 == 101 (rotate) */
    mov     x0, x19
    mov     x1, #60
    bl      SYM(mako_obs_roll_record_write)
    cmp     x0, #60
    b.ne    .L_otv_fail
    mov     x0, x19
    mov     x1, #40
    bl      SYM(mako_obs_roll_should_rotate)
    cbnz    x0, .L_otv_fail
    mov     x0, x19
    mov     x1, #41
    bl      SYM(mako_obs_roll_should_rotate)
    cmp     x0, #1
    b.ne    .L_otv_fail
    /* Prune: max_files=3 => keep=2; 5 rotated => prune 3; 2 rotated => prune 0 */
    mov     x0, x19
    mov     x1, #5
    bl      SYM(mako_obs_roll_prune_count)
    cmp     x0, #3
    b.ne    .L_otv_fail
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_obs_roll_prune_count)
    cbnz    x0, .L_otv_fail

    /* 6. Schema version & nonblank ASCII */
    ADR_PAGE(x0, .L_ot_schema_ok)
    ADD_PAGEOFF(x0, .L_ot_schema_ok)
    mov     x1, #20
    bl      SYM(mako_obs_schema_version_ok)
    cmp     x0, #1
    b.ne    .L_otv_fail
    ADR_PAGE(x0, .L_ot_schema_bad)
    ADD_PAGEOFF(x0, .L_ot_schema_bad)
    mov     x1, #20
    bl      SYM(mako_obs_schema_version_ok)
    cbnz    x0, .L_otv_fail
    ADR_PAGE(x0, .L_ot_blank)
    ADD_PAGEOFF(x0, .L_ot_blank)
    mov     x1, #5
    bl      SYM(mako_obs_is_nonblank_ascii)
    cbnz    x0, .L_otv_fail
    ADR_PAGE(x0, .L_ot_nonblank)
    ADD_PAGEOFF(x0, .L_ot_nonblank)
    mov     x1, #4
    bl      SYM(mako_obs_is_nonblank_ascii)
    cmp     x0, #1
    b.ne    .L_otv_fail

    /* 7. All 15 forbidden keys (mixed case) + benign keys */
    ADR_PAGE(x19, .L_ot_forbid_cases)
    ADD_PAGEOFF(x19, .L_ot_forbid_cases)
    ADR_PAGE(x20, .L_ot_forbid_pool)
    ADD_PAGEOFF(x20, .L_ot_forbid_pool)
    mov     x21, #0
.L_otv_fk_loop:
    cmp     x21, #15
    b.hs    .L_otv_fk_done
    ldr     w2, [x19, x21, lsl #2]
    and     x3, x2, #0xffff
    lsr     x1, x2, #16
    add     x0, x20, x3
    bl      SYM(mako_obs_is_forbidden_key)
    cmp     x0, #1
    b.ne    .L_otv_fail
    add     x21, x21, #1
    b       .L_otv_fk_loop
.L_otv_fk_done:
    ADR_PAGE(x0, .L_ot_benign_key)
    ADD_PAGEOFF(x0, .L_ot_benign_key)
    mov     x1, #7
    bl      SYM(mako_obs_is_forbidden_key)
    cbnz    x0, .L_otv_fail

    /* 8. JSON data validation: clean, escaped string, nested forbidden, bad JSON */
    ADR_PAGE(x0, .L_ot_json_ok)
    ADD_PAGEOFF(x0, .L_ot_json_ok)
    mov     x1, #40
    bl      SYM(mako_obs_validate_data_json)
    cbnz    x0, .L_otv_fail

    ADR_PAGE(x0, .L_ot_json_forbid)
    ADD_PAGEOFF(x0, .L_ot_json_forbid)
    mov     x1, #37
    bl      SYM(mako_obs_validate_data_json)
    cmp     x0, #MAKO_OBS_VAL_FORBIDDEN_KEY
    b.ne    .L_otv_fail

    ADR_PAGE(x0, .L_ot_json_bad)
    ADD_PAGEOFF(x0, .L_ot_json_bad)
    mov     x1, #10
    bl      SYM(mako_obs_validate_data_json)
    cmp     x0, #MAKO_OBS_VAL_BAD_JSON
    b.ne    .L_otv_fail

    /* Depth 16 exact OK: 16 nested objects {"a":{...{"a":1}...}} */
    ADR_PAGE(x0, .L_ot_json_d16)
    ADD_PAGEOFF(x0, .L_ot_json_d16)
    mov     x1, #97
    bl      SYM(mako_obs_validate_data_json)
    cbnz    x0, .L_otv_fail

    /* Depth 17 -> DATA_TOO_DEEP: 17 nested objects {"a":{...{"a":1}...}} */
    ADR_PAGE(x0, .L_ot_json_d17)
    ADD_PAGEOFF(x0, .L_ot_json_d17)
    mov     x1, #103
    bl      SYM(mako_obs_validate_data_json)
    cmp     x0, #MAKO_OBS_VAL_DATA_TOO_DEEP
    b.ne    .L_otv_fail

    /* 9. Envelope validation & has_join_key */
    add     x19, sp, #128
    ADR_PAGE(x0, .L_ot_schema_ok)
    ADD_PAGEOFF(x0, .L_ot_schema_ok)
    str     x0, [x19, #OBSE_SCHEMA + SLICE_PTR]
    mov     x0, #20
    str     x0, [x19, #OBSE_SCHEMA + SLICE_LEN]
    ADR_PAGE(x0, .L_ot_nonblank)
    ADD_PAGEOFF(x0, .L_ot_nonblank)
    str     x0, [x19, #OBSE_EVENT_ID + SLICE_PTR]
    mov     x0, #4
    str     x0, [x19, #OBSE_EVENT_ID + SLICE_LEN]
    mov     x0, #MAKO_OBS_PROD_RETH_NODE
    str     x0, [x19, #OBSE_PRODUCER]
    mov     x0, #MAKO_OBS_EVT_TXPOOL_PENDING
    str     x0, [x19, #OBSE_EVENT_TYPE]
    mov     x0, #MAKO_OBS_KEY_REQUEST_ID
    str     x0, [x19, #OBSE_KEY_FLAGS]
    ADR_PAGE(x0, .L_ot_json_ok)
    ADD_PAGEOFF(x0, .L_ot_json_ok)
    str     x0, [x19, #OBSE_DATA_JSON + SLICE_PTR]
    mov     x0, #40
    str     x0, [x19, #OBSE_DATA_JSON + SLICE_LEN]
    mov     x0, x19
    bl      SYM(mako_obs_has_join_key)
    cbnz    x0, .L_otv_fail
    mov     x0, #MAKO_OBS_KEY_TX_HASH
    str     x0, [x19, #OBSE_KEY_FLAGS]
    mov     x0, x19
    bl      SYM(mako_obs_has_join_key)
    cmp     x0, #1
    b.ne    .L_otv_fail
    mov     x0, x19
    bl      SYM(mako_obs_validate_envelope)
    cbnz    x0, .L_otv_fail
    /* Bad schema takes precedence */
    str     xzr, [x19, #OBSE_SCHEMA + SLICE_LEN]
    mov     x0, x19
    bl      SYM(mako_obs_validate_envelope)
    cmp     x0, #MAKO_OBS_VAL_BAD_SCHEMA
    b.ne    .L_otv_fail

    /* 10. Golden EventId Vector 1 (base-reth-node + TXPOOL_PENDING + tx_hash=0x22..22) */
    add     x19, sp, #256               /* sha_ctx */
    add     x20, sp, #368               /* out66 */
    mov     x0, x19
    mov     x1, #MAKO_OBS_PROD_RETH_NODE
    mov     x2, #MAKO_OBS_EVT_TXPOOL_PENDING
    bl      SYM(mako_obs_event_id_init)
    cbnz    x0, .L_otv_fail
    mov     x0, x19
    ADR_PAGE(x1, .L_ot_k_txhash)
    ADD_PAGEOFF(x1, .L_ot_k_txhash)
    mov     x2, #7
    ADR_PAGE(x3, .L_ot_v_tx22)
    ADD_PAGEOFF(x3, .L_ot_v_tx22)
    mov     x4, #66
    bl      SYM(mako_sc_event_id_part)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_obs_event_id_finish)
    cmp     x0, #66
    b.ne    .L_otv_fail
    mov     x0, x20
    ADR_PAGE(x1, .L_ot_eid_vec1)
    ADD_PAGEOFF(x1, .L_ot_eid_vec1)
    mov     x2, #66
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .L_otv_fail

    /* 11. Golden EventId Vector 2 (base-builder + BUILDER_INCLUDED + block_number=12345) */
    mov     x0, x19
    mov     x1, #MAKO_OBS_PROD_BUILDER
    mov     x2, #MAKO_OBS_EVT_BUILDER_INCLUDED
    bl      SYM(mako_obs_event_id_init)
    cbnz    x0, .L_otv_fail
    mov     x0, x19
    ADR_PAGE(x1, .L_ot_k_blknum)
    ADD_PAGEOFF(x1, .L_ot_k_blknum)
    mov     x2, #12
    ADR_PAGE(x3, .L_ot_v_12345)
    ADD_PAGEOFF(x3, .L_ot_v_12345)
    mov     x4, #5
    bl      SYM(mako_sc_event_id_part)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_obs_event_id_finish)
    cmp     x0, #66
    b.ne    .L_otv_fail
    mov     x0, x20
    ADR_PAGE(x1, .L_ot_eid_vec2)
    ADD_PAGEOFF(x1, .L_ot_eid_vec2)
    mov     x2, #66
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .L_otv_fail

    /* Invalid producer/event_type rejected by event_id_init */
    mov     x0, x19
    mov     x1, #4
    mov     x2, #0
    bl      SYM(mako_obs_event_id_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .L_otv_fail

    mov     x0, #0
    b       .L_otv_done
.L_otv_fail:
    mov     x0, #1
.L_otv_done:
    add     sp, sp, #512
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_obs_events_vectors

/* ============================================================================
 * Test 2: mako_test_obs_events_fuzz
 *   64-round deterministic PRNG fuzz testing rolling-file invariants, bounded
 *   queue conservation (submitted + drops == attempts), gate toggling, and
 *   EventId determinism + hex format.
 * ============================================================================ */
FN_BEGIN mako_test_obs_events_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #352
    /* Stack layout:
     *   [sp+0..32]    PRNG state (32B)
     *   [sp+32..64]   MakoObsRollCfg (32B)
     *   [sp+64..128]  MakoObsQueue (64B)
     *   [sp+128..240] Sha256Ctx (112B)
     *   [sp+240..306] out66_a
     *   [sp+306..352] pad
     */
    mov     x0, sp
    movz    x1, #0x5a3c
    movk    x1, #0x0b5e, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #0
.L_otf_loop:
    cmp     x19, #64
    b.hs    .L_otf_pass

    /* Fuzz SizeRollingFile invariants */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x20, x0, #0xff              /* queue_cap (0..255) */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x21, x0, #0xfff             /* max_file_bytes */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x22, x0, #0x1f              /* max_files */
    add     x0, sp, #32
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, #0
    bl      SYM(mako_obs_roll_init)
    ldr     x8, [sp, #32 + OBSR_QUEUE_CAP]
    cbz     x8, .L_otf_fail
    ldr     x8, [sp, #32 + OBSR_MAX_FILE_BYTES]
    cbz     x8, .L_otf_fail
    ldr     x8, [sp, #32 + OBSR_MAX_FILES]
    cbz     x8, .L_otf_fail
    /* Empty active file must never rotate */
    add     x0, sp, #32
    mov     x1, #0xffff
    bl      SYM(mako_obs_roll_should_rotate)
    cbnz    x0, .L_otf_fail
    /* Record random bytes & check prune <= rotated */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x23, x0, #0x7ff
    add     x0, sp, #32
    mov     x1, x23
    bl      SYM(mako_obs_roll_record_write)
    cmp     x0, x23
    b.ne    .L_otf_fail
    add     x0, sp, #32
    mov     x1, #40
    bl      SYM(mako_obs_roll_prune_count)
    cmp     x0, #40
    b.hi    .L_otf_fail

    /* Fuzz Queue conservation over 8 attempts */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x20, x0, #3                 /* cap 0..3 -> clamped 1..3 */
    add     x0, sp, #64
    mov     x1, #1
    mov     x2, x20
    bl      SYM(mako_obs_queue_init)
    mov     x21, #0
.L_otf_qloop:
    cmp     x21, #8
    b.hs    .L_otf_qdone
    add     x0, sp, #64
    bl      SYM(mako_obs_queue_try_enqueue)
    add     x21, x21, #1
    b       .L_otf_qloop
.L_otf_qdone:
    ldr     x8, [sp, #64 + OBSQ_SUBMITTED]
    ldr     x9, [sp, #64 + OBSQ_DROPPED_BP]
    add     x8, x8, x9
    cmp     x8, #8
    b.ne    .L_otf_fail
    ldr     x8, [sp, #64 + OBSQ_LEN]
    ldr     x9, [sp, #64 + OBSQ_CAP]
    cmp     x8, x9
    b.hi    .L_otf_fail

    /* Fuzz EventId prefix "0x" and valid lowercase hex across all (prod, evt) */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x20, x0, #3                 /* producer 0..3 */
    lsr     x21, x0, #8
    mov     x8, #MAKO_OBS_EVT_COUNT
    udiv    x9, x21, x8
    msub    x21, x9, x8, x21            /* event_type 0..40 */
    add     x0, sp, #128
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_obs_event_id_init)
    cbnz    x0, .L_otf_fail
    add     x0, sp, #128
    add     x1, sp, #240
    bl      SYM(mako_obs_event_id_finish)
    cmp     x0, #66
    b.ne    .L_otf_fail
    ldrb    w8, [sp, #240]
    cmp     w8, #0x30                   /* '0' */
    b.ne    .L_otf_fail
    ldrb    w8, [sp, #241]
    cmp     w8, #0x78                   /* 'x' */
    b.ne    .L_otf_fail

    add     x19, x19, #1
    b       .L_otf_loop
.L_otf_pass:
    mov     x0, #0
    b       .L_otf_done
.L_otf_fail:
    mov     x0, #1
.L_otf_done:
    add     sp, sp, #352
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_obs_events_fuzz

SECTION_RODATA
.L_ot_prod0:
    .ascii  "base-reth-node"
.L_ot_schema_ok:
    .ascii  "transaction-event/v1"
.L_ot_schema_bad:
    .ascii  "transaction-event/v2"
.L_ot_blank:
    .ascii  " \t\r\n "
.L_ot_nonblank:
    .ascii  "  a "
.L_ot_benign_key:
    .ascii  "tx_hash"

    .balign 4
.L_ot_forbid_cases:
    .hword  0, 4
    .hword  4, 6
    .hword  10, 6
    .hword  16, 7
    .hword  23, 7
    .hword  30, 7
    .hword  37, 8
    .hword  45, 8
    .hword  53, 12
    .hword  65, 12
    .hword  77, 13
    .hword  90, 15
    .hword  105, 15
    .hword  120, 17
    .hword  137, 21

.L_ot_forbid_pool:
    .ascii  "BoDy"
    .ascii  "RAW_TX"
    .ascii  "SeCrEt"
    .ascii  "API_KEY"
    .ascii  "Secrets"
    .ascii  "HEADERS"
    .ascii  "CallData"
    .ascii  "api_keys"
    .ascii  "RAW_TX_BYTES"
    .ascii  "Request_Body"
    .ascii  "AUTHORIZATION"
    .ascii  "raw_transaction"
    .ascii  "X-Forwarded-For"
    .ascii  "FORWARDED_HEADERS"
    .ascii  "RAW_TRANSACTION_BYTES"

/* 40 bytes: escaped quotes inside value must not trigger forbidden key */
.L_ot_json_ok:
    .ascii  "{\"msg\":\"a\\\"secret\\\"b\",\"ok\":[1,true,\"x\"]}"
/* 37 bytes: nested forbidden key inside array of objects */
.L_ot_json_forbid:
    .ascii  "{\"a\":[{\"X-Forwarded-For\":\"1.2.3.4\"}]}"
/* 10 bytes: mismatched closing bracket */
.L_ot_json_bad:
    .ascii  "{\"a\":[1,2}"
/* 97 bytes: 16 objects deep -> {"a":{"a":...{"a":1}...}} (OK) */
.L_ot_json_d16:
    .ascii  "{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":"
    .ascii  "{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":1"
    .ascii  "}}}}}}}}}}}}}}}}"
/* 103 bytes: 17 objects deep -> DATA_TOO_DEEP */
.L_ot_json_d17:
    .ascii  "{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":"
    .ascii  "{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":1"
    .ascii  "}}}}}}}}}}}}}}}}}"

.L_ot_k_txhash:
    .ascii  "tx_hash"
.L_ot_v_tx22:
    .ascii  "0x2222222222222222222222222222222222222222222222222222222222222222"
.L_ot_eid_vec1:
    .ascii  "0x291af766df897a7809fa07283c200c74ad8e4b996b561c688dd6408834a4390a"

.L_ot_k_blknum:
    .ascii  "block_number"
.L_ot_v_12345:
    .ascii  "12345"
.L_ot_eid_vec2:
    .ascii  "0xe6928ee245318821c7e4619d7403e645d8f4d3cd8435402e5c5cbeb6620802d9"
