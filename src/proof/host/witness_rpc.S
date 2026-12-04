/* Fault-proof JSON-RPC witness & prover endpoint codecs (debug_executionWitness preimage
 * ingestor, prover_submitJob / prover_getJobStatus codecs, RpcError classification & truncation).
 * Parity with public base/base crates/proof/{rpc,prover-service}. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/json/json_defs.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

SECTION_RODATA
.p2align 3
L_wrpc_m_ew:   .ascii ",\"method\":\"debug_executionWitness\",\"params\":["
L_wrpc_m_sj:   .ascii ",\"method\":\"prover_submitJob\",\"params\":["
L_wrpc_m_gs:   .ascii ",\"method\":\"prover_getJobStatus\",\"params\":["
L_wrpc_end:    .ascii "]}"
L_wrpc_trunc:  .ascii "... (truncated)"
L_wrpc_k_res:  .ascii "result"
L_wrpc_k_st:   .ascii "state"
L_wrpc_k_cod:  .ascii "codes"
L_wrpc_k_hdr:  .ascii "headers"
L_wrpc_k_sta:  .ascii "status"
L_wrpc_k_att:  .ascii "attempts"

.text
.p2align 2

/* u64 mako_wrpc_classify_err(u64 err_kind) -> 1 (retryable) or 0 (non-retryable).
 * Matches base-proof-rpc RpcError::is_retryable: Transport/Timeout/Connection only. */
FN_BEGIN mako_wrpc_classify_err
    sub     x1, x0, #WRPC_ERR_TRANSPORT
    cmp     x1, #2
    cset    x0, ls
    ret
FN_END mako_wrpc_classify_err

/* i64 mako_wrpc_truncate_err(const u8 *src, u64 src_len, u8 *dst, u64 dst_cap,
 *                            u64 *out_len) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Caps error payload to WRPC_MAX_ERR_LEN (500) + "... (truncated)" (15B) when longer. */
FN_BEGIN mako_wrpc_truncate_err
    mov     x5, #WRPC_MAX_ERR_LEN
    cmp     x1, x5
    b.hi    .Lwte_long
    cmp     x1, x3
    b.hi    .Lwte_bnd
    mov     x6, x1                      /* copy_len = src_len */
    mov     x7, #0                      /* truncated = 0 */
    mov     x8, x1                      /* total_len = src_len */
    b       .Lwte_copy
.Lwte_long:
    mov     x6, #WRPC_MAX_ERR_LEN       /* copy_len = 500 */
    mov     x7, #1                      /* truncated = 1 */
    mov     x8, #(WRPC_MAX_ERR_LEN + WRPC_TRUNC_SUFFIX_LEN)
    cmp     x8, x3
    b.hi    .Lwte_bnd
.Lwte_copy:
    mov     x9, #0
.Lwte_loop:
    cmp     x9, x6
    b.hs    .Lwte_after
    ldrb    w10, [x0, x9]
    strb    w10, [x2, x9]
    add     x9, x9, #1
    b       .Lwte_loop
.Lwte_after:
    cbz     x7, .Lwte_done
    ADR_PAGE(x11, L_wrpc_trunc)
    ADD_PAGEOFF(x11, L_wrpc_trunc)
    ldr     x12, [x11, #0]
    ldr     x13, [x11, #7]
    add     x14, x2, #WRPC_MAX_ERR_LEN
    str     x12, [x14, #0]
    str     x13, [x14, #7]
.Lwte_done:
    str     x8, [x4, #0]
    mov     x0, #MAKO_OK
    ret
.Lwte_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_wrpc_truncate_err

/* i64 mako_wrpc_req_exec_witness(u64 req_id, u64 block_num, u8 *out, u64 cap,
 *                                u64 *out_len) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Builds {"jsonrpc":"2.0","id":<id>,"method":"debug_executionWitness","params":["0x<hex>"]}. */
FN_BEGIN mako_wrpc_req_exec_witness
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp,#48..71] = MakoJsonWriter (24B) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4
    add     x0, sp, #48
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_wrpc_m_ew)
    ADD_PAGEOFF(x2, L_wrpc_m_ew)
    mov     x3, #45
    bl      SYM(mako_proof_rpc_w_hdr)
    cbnz    x0, .Lrew_ret
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lrew_ret
    add     x0, sp, #48
    ADR_PAGE(x1, L_wrpc_end)
    ADD_PAGEOFF(x1, L_wrpc_end)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrew_ret
    ldr     x1, [sp, #48 + JSON_W_LEN]
    str     x1, [x21, #0]
    mov     x0, #MAKO_OK
.Lrew_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_wrpc_req_exec_witness

/* i64 mako_wrpc_req_submit_job(u64 req_id, u64 start_block, u64 num_blocks, u64 proof_type,
 *                              const u8 l1_head[32], u8 *out, u64 cap, u64 *out_len) -> 0/ERR. */
FN_BEGIN mako_wrpc_req_submit_job
    cbz     x2, .Lrsj_inv
    cmp     x3, #1
    b.hi    .Lrsj_inv
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..87] = MakoJsonWriter (24B) */
    mov     x19, x0                     /* req_id */
    mov     x20, x1                     /* start_block */
    mov     x21, x2                     /* num_blocks */
    mov     x22, x3                     /* proof_type */
    mov     x23, x4                     /* l1_head */
    mov     x24, x7                     /* out_len */
    add     x0, sp, #64
    mov     x1, x5
    mov     x2, x6
    bl      SYM(mako_json_w_init)
    add     x0, sp, #64
    mov     x1, x19
    ADR_PAGE(x2, L_wrpc_m_sj)
    ADD_PAGEOFF(x2, L_wrpc_m_sj)
    mov     x3, #39
    bl      SYM(mako_proof_rpc_w_hdr)
    cbnz    x0, .Lrsj_ret
    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lrsj_ret
    add     x0, sp, #64
    mov     x1, #44                     /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lrsj_ret
    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lrsj_ret
    add     x0, sp, #64
    mov     x1, #44
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lrsj_ret
    add     x0, sp, #64
    mov     x1, x22
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lrsj_ret
    add     x0, sp, #64
    mov     x1, #44
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lrsj_ret
    add     x0, sp, #64
    mov     x1, x23
    mov     x2, #32
    bl      SYM(mako_proof_rpc_w_hex_bytes)
    cbnz    x0, .Lrsj_ret
    add     x0, sp, #64
    ADR_PAGE(x1, L_wrpc_end)
    ADD_PAGEOFF(x1, L_wrpc_end)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrsj_ret
    ldr     x1, [sp, #64 + JSON_W_LEN]
    str     x1, [x24, #0]
    mov     x0, #MAKO_OK
.Lrsj_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lrsj_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_wrpc_req_submit_job

/* i64 mako_wrpc_req_job_status(u64 req_id, u64 session_id, u8 *out, u64 cap,
 *                              u64 *out_len) -> MAKO_OK or ERR. */
FN_BEGIN mako_wrpc_req_job_status
    cbz     x1, .Lrjs_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4
    add     x0, sp, #48
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_wrpc_m_gs)
    ADD_PAGEOFF(x2, L_wrpc_m_gs)
    mov     x3, #42
    bl      SYM(mako_proof_rpc_w_hdr)
    cbnz    x0, .Lrjs_ret
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lrjs_ret
    add     x0, sp, #48
    ADR_PAGE(x1, L_wrpc_end)
    ADD_PAGEOFF(x1, L_wrpc_end)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrjs_ret
    ldr     x1, [sp, #48 + JSON_W_LEN]
    str     x1, [x21, #0]
    mov     x0, #MAKO_OK
.Lrjs_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lrjs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_wrpc_req_job_status

/* i64 mako_wrpc_ingest_hex_item(MakoWitnessStore *store, const u8 *elem_ptr, u64 elem_len,
 *                               u8 *scratch, u64 scratch_cap) -> MAKO_OK or ERR.
 * Decodes quoted "0x..." hex element, computes Keccak-256 preimage key (type 2), stores it. */
FN_BEGIN mako_wrpc_ingest_hex_item
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32]=dec_len(8B), [sp,#48..79]=preimage_key(32B) */
    mov     x19, x0                     /* store */
    mov     x20, x3                     /* scratch */
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    add     x4, sp, #32
    bl      SYM(mako_proof_rpc_decode_quoted_hex)
    cbnz    x0, .Lihi_ret
    add     x0, sp, #48
    mov     x1, x20
    ldr     x2, [sp, #32]
    bl      SYM(mako_keccak256)
    mov     w1, #PREIMAGE_KEY_KECCAK256
    strb    w1, [sp, #48]
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    ldr     x3, [sp, #32]
    bl      SYM(mako_mpt_store_put)
.Lihi_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_wrpc_ingest_hex_item

/* i64 mako_wrpc_ingest_witness_array(MakoWitnessStore *store, const u8 *json, u64 json_len,
 *                                    u64 arr_off, u64 max_items, u8 *scratch, u64 scratch_cap,
 *                                    u64 *out_count) -> MAKO_OK or ERR. */
FN_BEGIN mako_wrpc_ingest_witness_array
    cbz     x4, .Liwa_inv
    cmp     x4, #WRPC_MAX_ARRAY_ITEMS
    b.hi    .Liwa_inv
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    str     x27, [sp, #80]
    /* [sp,#96]=cursor, [sp,#104]=elem_off, [sp,#112]=elem_len */
    mov     x19, x0                     /* store */
    mov     x20, x1                     /* json */
    mov     x21, x2                     /* json_len */
    mov     x22, x4                     /* max_items */
    mov     x23, x5                     /* scratch */
    mov     x24, x6                     /* scratch_cap */
    mov     x25, x7                     /* out_count */
    mov     x26, #0                     /* count = 0 */
    mov     x0, x20
    mov     x1, x3                      /* arr_off */
    mov     x2, x21
    add     x3, sp, #96
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Liwa_ret
.Liwa_loop:
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #96
    add     x3, sp, #104
    add     x4, sp, #112
    bl      SYM(mako_json_arr_next)
    cmp     x0, #0
    b.lt    .Liwa_ret
    cbz     x0, .Liwa_ok
    cmp     x26, x22
    b.hs    .Liwa_full
    ldr     x1, [sp, #104]
    ldr     x2, [sp, #112]
    mov     x0, x19
    add     x1, x20, x1
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_wrpc_ingest_hex_item)
    cbnz    x0, .Liwa_ret
    add     x26, x26, #1
    b       .Liwa_loop
.Liwa_ok:
    str     x26, [x25, #0]
    mov     x0, #MAKO_OK
    b       .Liwa_ret
.Liwa_full:
    mov     x0, #MAKO_ERR_FULL
.Liwa_ret:
    ldr     x27, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Liwa_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_wrpc_ingest_witness_array

/* i64 mako_wrpc_ingest_opt_field(MakoWitnessStore *store, const u8 *obj, u64 obj_len,
 *                                const u8 *key, u64 key_len, u8 *scratch, u64 scratch_cap,
 *                                u64 *out_added) -> MAKO_OK or ERR.
 * If key is missing in obj, sets *out_added = 0 and returns MAKO_OK. */
FN_BEGIN mako_wrpc_ingest_opt_field
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=v_off, [sp,#72]=v_len */
    mov     x19, x0                     /* store */
    mov     x20, x1                     /* obj */
    mov     x21, x2                     /* obj_len */
    mov     x22, x5                     /* scratch */
    mov     x23, x6                     /* scratch_cap */
    mov     x24, x7                     /* out_added */
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    /* x3=key, x4=key_len already set */
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Liof_miss
    cbnz    x0, .Liof_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [sp, #64]
    mov     x4, #WRPC_MAX_ARRAY_ITEMS
    mov     x5, x22
    mov     x6, x23
    mov     x7, x24
    bl      SYM(mako_wrpc_ingest_witness_array)
    b       .Liof_ret
.Liof_miss:
    str     xzr, [x24, #0]
    mov     x0, #MAKO_OK
.Liof_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_wrpc_ingest_opt_field

/* i64 mako_wrpc_ingest_exec_witness(MakoWitnessStore *store, const u8 *json, u64 json_len,
 *                                   u8 *scratch, u64 scratch_cap, u64 *out_total) -> 0/ERR.
 * Ingests "state", "codes", and "headers" preimage arrays from debug_executionWitness result. */
FN_BEGIN mako_wrpc_ingest_exec_witness
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80]=r_off, [sp,#88]=r_len, [sp,#96]=added */
    mov     x19, x0                     /* store */
    mov     x20, x1                     /* json */
    mov     x21, x2                     /* json_len */
    mov     x22, x3                     /* scratch */
    mov     x23, x4                     /* scratch_cap */
    mov     x24, x5                     /* out_total */
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    ADR_PAGE(x3, L_wrpc_k_res)
    ADD_PAGEOFF(x3, L_wrpc_k_res)
    mov     x4, #6
    add     x5, sp, #80
    add     x6, sp, #88
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Liew_ret
    ldr     x25, [sp, #80]
    add     x25, x20, x25               /* res_ptr */
    ldr     x26, [sp, #88]              /* res_len */
    /* 1. state */
    mov     x0, x19
    mov     x1, x25
    mov     x2, x26
    ADR_PAGE(x3, L_wrpc_k_st)
    ADD_PAGEOFF(x3, L_wrpc_k_st)
    mov     x4, #5
    mov     x5, x22
    mov     x6, x23
    add     x7, sp, #96
    bl      SYM(mako_wrpc_ingest_opt_field)
    cbnz    x0, .Liew_ret
    ldr     x20, [sp, #96]              /* running total in x20 */
    /* 2. codes */
    mov     x0, x19
    mov     x1, x25
    mov     x2, x26
    ADR_PAGE(x3, L_wrpc_k_cod)
    ADD_PAGEOFF(x3, L_wrpc_k_cod)
    mov     x4, #5
    mov     x5, x22
    mov     x6, x23
    add     x7, sp, #96
    bl      SYM(mako_wrpc_ingest_opt_field)
    cbnz    x0, .Liew_ret
    ldr     x1, [sp, #96]
    add     x20, x20, x1
    /* 3. headers */
    mov     x0, x19
    mov     x1, x25
    mov     x2, x26
    ADR_PAGE(x3, L_wrpc_k_hdr)
    ADD_PAGEOFF(x3, L_wrpc_k_hdr)
    mov     x4, #7
    mov     x5, x22
    mov     x6, x23
    add     x7, sp, #96
    bl      SYM(mako_wrpc_ingest_opt_field)
    cbnz    x0, .Liew_ret
    ldr     x1, [sp, #96]
    add     x20, x20, x1
    str     x20, [x24, #0]
    mov     x0, #MAKO_OK
.Liew_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_wrpc_ingest_exec_witness

/* i64 mako_wrpc_parse_job_status(const u8 *json, u64 json_len, u64 *out_status,
 *                                u64 *out_attempts) -> MAKO_OK or ERR.
 * Parses {"result":{"status":0..4,"attempts":u64}} from prover_getJobStatus response. */
FN_BEGIN mako_wrpc_parse_job_status
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=off, [sp,#72]=len, [sp,#80]=st_val, [sp,#88]=att_val */
    mov     x19, x0                     /* json */
    mov     x20, x1                     /* json_len */
    mov     x21, x2                     /* out_status */
    mov     x22, x3                     /* out_attempts */
    mov     x1, #0
    mov     x2, x20
    ADR_PAGE(x3, L_wrpc_k_res)
    ADD_PAGEOFF(x3, L_wrpc_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpjs_ret
    ldr     x23, [sp, #64]
    add     x23, x19, x23               /* res_ptr */
    ldr     x24, [sp, #72]              /* res_len */
    /* Extract "status" */
    mov     x0, x23
    mov     x1, #0
    mov     x2, x24
    ADR_PAGE(x3, L_wrpc_k_sta)
    ADD_PAGEOFF(x3, L_wrpc_k_sta)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpjs_ret
    ldr     x0, [sp, #64]
    add     x0, x23, x0
    ldr     x1, [sp, #72]
    add     x2, sp, #80
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lpjs_ret
    ldr     x1, [sp, #80]
    cmp     x1, #WRPC_MAX_STATUS
    b.hi    .Lpjs_inv
    /* Extract "attempts" */
    mov     x0, x23
    mov     x1, #0
    mov     x2, x24
    ADR_PAGE(x3, L_wrpc_k_att)
    ADD_PAGEOFF(x3, L_wrpc_k_att)
    mov     x4, #8
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpjs_ret
    ldr     x0, [sp, #64]
    add     x0, x23, x0
    ldr     x1, [sp, #72]
    add     x2, sp, #88
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lpjs_ret
    ldr     x1, [sp, #80]
    ldr     x2, [sp, #88]
    str     x1, [x21, #0]
    str     x2, [x22, #0]
    mov     x0, #MAKO_OK
    b       .Lpjs_ret
.Lpjs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpjs_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_wrpc_parse_job_status
