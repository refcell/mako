/* Zero-alloc JSON-RPC 2.0 client response parser, ID matcher & batch demux in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_defs.inc"

SECTION_RODATA
L_rc_k_ver:     .ascii "jsonrpc"
L_rc_k_id:      .ascii "id"
L_rc_k_res:     .ascii "result"
L_rc_k_err:     .ascii "error"
L_rc_k_code:    .ascii "code"
L_rc_k_msg:     .ascii "message"

.text

/* 1. u64 mako_rpc_resp_is_ok(const MakoRpcResp *resp) -> 1 iff FLAGS == RPC_RESP_FLAG_OK. Leaf. */
FN_BEGIN mako_rpc_resp_is_ok
    ldr     x8, [x0, #RPC_RESP_FLAGS]
    cmp     x8, #RPC_RESP_FLAG_OK
    cset    x0, eq
    ret
FN_END mako_rpc_resp_is_ok

/* 2. u64 mako_rpc_resp_is_err(const MakoRpcResp *resp) -> 1 iff FLAGS == RPC_RESP_FLAG_ERR. */
FN_BEGIN mako_rpc_resp_is_err
    ldr     x8, [x0, #RPC_RESP_FLAGS]
    cmp     x8, #RPC_RESP_FLAG_ERR
    cset    x0, eq
    ret
FN_END mako_rpc_resp_is_err

/* 3. u64 mako_rpc_resp_id_eq(const u8 *buf, const MakoRpcResp *resp,
 *                            const u8 *exp_id, u64 exp_len) -> 1 iff resp.id == exp_id. */
FN_BEGIN mako_rpc_resp_id_eq
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldp     x8, x9, [x1, #RPC_RESP_ID_OFF]  /* id_off, id_len */
    cmp     x9, x3
    b.ne    .Lrc_ie_no
    add     x0, x0, x8                      /* buf + id_off */
    mov     x1, x2                          /* exp_id */
    mov     x2, x3                          /* exp_len */
    bl      SYM(mako_json_bytes_eq)
    ldp     x29, x30, [sp], #16
    ret
.Lrc_ie_no:
    mov     x0, #0
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_rpc_resp_id_eq

/* 4. i64 mako_rpc_resp_id_u64(const u8 *buf, const MakoRpcResp *resp, u64 *id_out)
 *      -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_rpc_resp_id_u64
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldp     x8, x9, [x1, #RPC_RESP_ID_OFF]
    cbz     x9, .Lrc_iu_inv
    add     x0, x0, x8
    mov     x1, x9
    bl      SYM(mako_dec_to_u64)
    ldp     x29, x30, [sp], #16
    ret
.Lrc_iu_inv:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_rpc_resp_id_u64

/* 5. i64 mako_rpc_parse_err_obj(const u8 *buf, u64 err_off, u64 len,
 *                               i64 *code_out, u64 *msg_off_out, u64 *msg_len_out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Parses required "code" (i64) and "message" (string). */
FN_BEGIN mako_rpc_parse_err_obj
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=vo, [sp+72]=vl, [sp+80]=code_tmp */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* err_off */
    mov     x21, x2                     /* len */
    mov     x22, x3                     /* code_out */
    mov     x23, x4                     /* msg_off_out */
    mov     x24, x5                     /* msg_len_out */
    /* Extract "code" */
    ADR_PAGE(x3, L_rc_k_code)
    ADD_PAGEOFF(x3, L_rc_k_code)
    mov     x4, #4
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lrc_pe_inv
    ldp     x8, x9, [sp, #64]           /* code_off, code_len */
    cbz     x9, .Lrc_pe_inv
    add     x0, x19, x8
    mov     x1, x9
    add     x2, sp, #80
    bl      SYM(mako_dec_to_i64)
    cbnz    x0, .Lrc_pe_inv
    /* Extract "message" (must be JSON string: starts with '"' and len >= 2) */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_rc_k_msg)
    ADD_PAGEOFF(x3, L_rc_k_msg)
    mov     x4, #7
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lrc_pe_inv
    ldp     x8, x9, [sp, #64]           /* msg_off, msg_len */
    cmp     x9, #2
    b.lo    .Lrc_pe_inv
    mov     x0, x19
    mov     x1, x8
    mov     x2, x21
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                     /* '"' */
    b.ne    .Lrc_pe_inv
    ldp     x8, x9, [sp, #64]
    add     x8, x8, #1                  /* strip opening '"' */
    sub     x9, x9, #2                  /* strip both quotes */
    ldr     x10, [sp, #80]              /* code */
    str     x10, [x22]
    str     x8, [x23]
    str     x9, [x24]
    mov     x0, #MAKO_OK
    b       .Lrc_pe_ret
.Lrc_pe_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrc_pe_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_rpc_parse_err_obj

/* 6. i64 mako_rpc_parse_resp_body(const u8 *buf, u64 obj_pos, u64 len, MakoRpcResp *out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Enforces JSON-RPC 2.0 §5 result XOR error rule. */
FN_BEGIN mako_rpc_parse_resp_body
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=ro, [sp+72]=rl, [sp+80]=eo, [sp+88]=el */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* obj_pos */
    mov     x21, x2                     /* len */
    mov     x22, x3                     /* out */
    /* Probe "result" */
    ADR_PAGE(x3, L_rc_k_res)
    ADD_PAGEOFF(x3, L_rc_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    mov     x23, x0                     /* res_rc: 0=found, NOT_FOUND=absent, else invalid */
    cmp     x23, #MAKO_OK
    b.eq    .Lrc_pb_err
    cmp     x23, #MAKO_ERR_NOT_FOUND
    b.ne    .Lrc_pb_inv
.Lrc_pb_err:
    /* Probe "error" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_rc_k_err)
    ADD_PAGEOFF(x3, L_rc_k_err)
    mov     x4, #5
    add     x5, sp, #80
    add     x6, sp, #88
    bl      SYM(mako_json_obj_get)
    mov     x24, x0                     /* err_rc */
    cmp     x24, #MAKO_OK
    b.eq    .Lrc_pb_xor
    cmp     x24, #MAKO_ERR_NOT_FOUND
    b.ne    .Lrc_pb_inv
.Lrc_pb_xor:
    cmp     x23, x24                    /* both OK or both NOT_FOUND -> invalid */
    b.eq    .Lrc_pb_inv
    cbnz    x23, .Lrc_pb_do_err
    /* Result branch */
    ldp     x8, x9, [sp, #64]
    stp     x8, x9, [x22, #RPC_RESP_RESULT_OFF]
    stp     xzr, xzr, [x22, #RPC_RESP_ERR_CODE]
    mov     x10, #RPC_RESP_FLAG_OK
    stp     xzr, x10, [x22, #RPC_RESP_ERR_MSG_LEN]
    mov     x0, #MAKO_OK
    b       .Lrc_pb_ret
.Lrc_pb_do_err:
    mov     x0, x19
    ldr     x1, [sp, #80]               /* err_off */
    mov     x2, x21
    add     x3, x22, #RPC_RESP_ERR_CODE
    add     x4, x22, #RPC_RESP_ERR_MSG_OFF
    add     x5, x22, #RPC_RESP_ERR_MSG_LEN
    bl      SYM(mako_rpc_parse_err_obj)
    cbnz    x0, .Lrc_pb_inv
    stp     xzr, xzr, [x22, #RPC_RESP_RESULT_OFF]
    mov     x10, #RPC_RESP_FLAG_ERR
    str     x10, [x22, #RPC_RESP_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lrc_pb_ret
.Lrc_pb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrc_pb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_rpc_parse_resp_body

/* 7. i64 mako_rpc_parse_resp(const u8 *buf, u64 obj_pos, u64 len, MakoRpcResp *out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Parses full JSON-RPC 2.0 response object. */
FN_BEGIN mako_rpc_parse_resp
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48]=vo, [sp+56]=vl, [sp+64]=id_off, [sp+72]=id_len */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* obj_pos */
    mov     x21, x2                     /* len */
    mov     x22, x3                     /* out */
    /* Required "jsonrpc": "2.0" */
    ADR_PAGE(x3, L_rc_k_ver)
    ADD_PAGEOFF(x3, L_rc_k_ver)
    mov     x4, #7
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lrc_pr_inv
    mov     x0, x19
    ldp     x1, x2, [sp, #48]
    bl      SYM(mako_rpc_check_v2)
    cbz     x0, .Lrc_pr_inv
    /* Required "id" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_rc_k_id)
    ADD_PAGEOFF(x3, L_rc_k_id)
    mov     x4, #2
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lrc_pr_inv
    ldr     x8, [sp, #72]
    cbz     x8, .Lrc_pr_inv
    /* Result XOR Error body */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_rpc_parse_resp_body)
    cbnz    x0, .Lrc_pr_inv
    ldp     x8, x9, [sp, #64]
    stp     x8, x9, [x22, #RPC_RESP_ID_OFF]
    mov     x0, #MAKO_OK
    b       .Lrc_pr_ret
.Lrc_pr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrc_pr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_rpc_parse_resp

/* 8. i64 mako_rpc_batch_step(const u8 *buf, u64 *pos_io, u64 len,
 *                            const u8 *exp_id, u64 exp_len, MakoRpcResp *out)
 *      -> 1 (matched), 0 (not matched, *pos_io advanced), 2 (end ']'), or MAKO_ERR_INVALID. */
FN_BEGIN mako_rpc_batch_step
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=item_off, [sp+72]=item_len, [sp+80]=next_pos */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* pos_io */
    mov     x21, x2                     /* len */
    mov     x22, x3                     /* exp_id */
    mov     x23, x4                     /* exp_len */
    mov     x24, x5                     /* out */
    ldr     x1, [x20]
    add     x3, sp, #64
    add     x4, sp, #72
    add     x5, sp, #80
    bl      SYM(mako_rpc_batch_next)
    cmp     x0, #0
    b.lt    .Lrc_bs_inv
    cbz     x0, .Lrc_bs_end
    ldr     x8, [sp, #80]
    str     x8, [x20]                   /* *pos_io = next_pos */
    mov     x0, x19
    ldr     x1, [sp, #64]
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lrc_bs_inv
    mov     x0, x19
    mov     x1, x24
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_rpc_resp_id_eq)
    b       .Lrc_bs_ret                 /* 0 or 1 */
.Lrc_bs_end:
    mov     x0, #2
    b       .Lrc_bs_ret
.Lrc_bs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrc_bs_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_rpc_batch_step

/* 9. i64 mako_rpc_batch_find_id(const u8 *buf, u64 len, const u8 *exp_id,
 *                               u64 exp_len, MakoRpcResp *out)
 *      -> MAKO_OK, MAKO_ERR_NOT_FOUND, or MAKO_ERR_INVALID. Bounded to RPC_MAX_BATCH (64). */
FN_BEGIN mako_rpc_batch_find_id
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=pos */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* exp_id */
    mov     x22, x3                     /* exp_len */
    mov     x23, x4                     /* out */
    mov     x1, #0
    mov     x2, x20
    bl      SYM(mako_json_skip_ws)
    mov     x24, x0                     /* pos */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #91                     /* '[' */
    b.ne    .Lrc_bf_inv
    add     x8, x24, #1
    str     x8, [sp, #64]               /* pos after '[' */
    mov     x24, #0                     /* count = 0..RPC_MAX_BATCH */
.Lrc_bf_loop:
    cmp     x24, #RPC_MAX_BATCH
    b.hs    .Lrc_bf_nf
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_rpc_batch_step)
    cmp     x0, #1
    b.eq    .Lrc_bf_ok
    cmp     x0, #2
    b.eq    .Lrc_bf_nf
    cbnz    x0, .Lrc_bf_inv
    add     x24, x24, #1
    b       .Lrc_bf_loop
.Lrc_bf_ok:
    mov     x0, #MAKO_OK
    b       .Lrc_bf_ret
.Lrc_bf_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lrc_bf_ret
.Lrc_bf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrc_bf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rpc_batch_find_id
