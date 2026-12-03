/* OP Stack Preimage Host JSON-RPC provider (eth_getBlockByNumber, eth_getCode, eth_getProof). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/json/json_defs.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

SECTION_RODATA
L_rpc_pfx:     .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
L_rpc_m_blk:   .ascii ",\"method\":\"eth_getBlockByNumber\",\"params\":["
L_rpc_m_code:  .ascii ",\"method\":\"eth_getCode\",\"params\":["
L_rpc_m_prf:   .ascii ",\"method\":\"eth_getProof\",\"params\":["
L_rpc_blk_end: .ascii ",false]}"
L_rpc_end:     .ascii "]}"
L_rpc_c_lbr:   .ascii ",["
L_rpc_rbr_c:   .ascii "],"
L_rpc_res:     .ascii "result"

.text

/* i64 mako_proof_rpc_w_hex_bytes(MakoJsonWriter *w, const u8 *src, u64 len)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Writes quoted "\"0x<2*len lower hex>\"". */
FN_BEGIN mako_proof_rpc_w_hex_bytes
    mov     x3, #0x40000000
    cmp     x2, x3
    b.hs    .Lrwh_bnd
    ldp     x3, x4, [x0, #JSON_W_BUF]   /* x3 = buf, x4 = cap */
    ldr     x5, [x0, #JSON_W_LEN]       /* x5 = cur_len */
    cmp     x5, x4
    b.hi    .Lrwh_bnd
    sub     x6, x4, x5                  /* avail = cap - cur_len */
    lsl     x7, x2, #1
    add     x7, x7, #4                  /* need = 2*len + 4 */
    cmp     x7, x6
    b.hi    .Lrwh_bnd
    add     x8, x3, x5                  /* dst = buf + cur_len */
    mov     w9, #34                     /* '"' */
    strb    w9, [x8, #0]
    mov     w9, #48                     /* '0' */
    strb    w9, [x8, #1]
    mov     w9, #120                    /* 'x' */
    strb    w9, [x8, #2]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* w */
    mov     x20, x8                     /* dst */
    add     x21, x5, x7                 /* new_len = cur_len + need */
    sub     x22, x7, #1                 /* close_quote_off = 2*len + 3 */
    add     x0, x8, #3
    bl      SYM(mako_hex_encode)
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    mov     x6, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     w8, #34                     /* closing '"' */
    strb    w8, [x4, x6]
    str     x5, [x3, #JSON_W_LEN]
    mov     x0, #MAKO_OK
    ret
.Lrwh_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_proof_rpc_w_hex_bytes

/* i64 mako_proof_rpc_w_hdr(MakoJsonWriter *w, u64 req_id, const u8 *mid, u64 mid_len)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Writes JSON-RPC 2.0 prefix + id + method header. */
FN_BEGIN mako_proof_rpc_w_hdr
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* req_id */
    mov     x21, x2                     /* mid */
    mov     x22, x3                     /* mid_len */
    ADR_PAGE(x1, L_rpc_pfx)
    ADD_PAGEOFF(x1, L_rpc_pfx)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrwhd_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lrwhd_ret
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_json_w_raw)
.Lrwhd_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_proof_rpc_w_hdr

/* i64 mako_proof_rpc_req_block(u64 req_id, u64 block_num, u8 *out, u64 cap, u64 *out_len)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Builds eth_getBlockByNumber(hex(block_num), false). */
FN_BEGIN mako_proof_rpc_req_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..71] = MakoJsonWriter (24B) */
    mov     x19, x0                     /* req_id */
    mov     x20, x1                     /* block_num */
    mov     x21, x4                     /* out_len */
    add     x0, sp, #48
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_rpc_m_blk)
    ADD_PAGEOFF(x2, L_rpc_m_blk)
    mov     x3, #43
    bl      SYM(mako_proof_rpc_w_hdr)
    cbnz    x0, .Lrb_ret
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lrb_ret
    add     x0, sp, #48
    ADR_PAGE(x1, L_rpc_blk_end)
    ADD_PAGEOFF(x1, L_rpc_blk_end)
    mov     x2, #8
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrb_ret
    ldr     x1, [sp, #48 + JSON_W_LEN]
    mov     x2, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_proof_rpc_req_block

/* i64 mako_proof_rpc_req_code(u64 req_id, const u8 addr[20], u64 block_num,
 *                             u8 *out, u64 cap, u64 *out_len) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_proof_rpc_req_code
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..71] = MakoJsonWriter (24B) */
    mov     x19, x0                     /* req_id */
    mov     x20, x1                     /* addr */
    mov     x21, x2                     /* block_num */
    mov     x22, x5                     /* out_len */
    add     x0, sp, #48
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_rpc_m_code)
    ADD_PAGEOFF(x2, L_rpc_m_code)
    mov     x3, #34
    bl      SYM(mako_proof_rpc_w_hdr)
    cbnz    x0, .Lrc_ret
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #20
    bl      SYM(mako_proof_rpc_w_hex_bytes)
    cbnz    x0, .Lrc_ret
    add     x0, sp, #48
    mov     x1, #44                     /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lrc_ret
    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lrc_ret
    add     x0, sp, #48
    ADR_PAGE(x1, L_rpc_end)
    ADD_PAGEOFF(x1, L_rpc_end)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrc_ret
    ldr     x1, [sp, #48 + JSON_W_LEN]
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_proof_rpc_req_code

/* i64 mako_proof_rpc_req_proof(u64 req_id, const u8 addr[20], const u8 slot[32],
 *                              u64 block_num, u8 *out, u64 cap, u64 *out_len) -> 0 / BOUNDS. */
FN_BEGIN mako_proof_rpc_req_proof
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..87] = MakoJsonWriter (24B) */
    mov     x19, x0                     /* req_id */
    mov     x20, x1                     /* addr */
    mov     x21, x2                     /* slot */
    mov     x22, x3                     /* block_num */
    mov     x23, x6                     /* out_len */
    add     x0, sp, #64
    mov     x1, x4
    mov     x2, x5
    bl      SYM(mako_json_w_init)
    add     x0, sp, #64
    mov     x1, x19
    ADR_PAGE(x2, L_rpc_m_prf)
    ADD_PAGEOFF(x2, L_rpc_m_prf)
    mov     x3, #35
    bl      SYM(mako_proof_rpc_w_hdr)
    cbnz    x0, .Lrp_ret
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, #20
    bl      SYM(mako_proof_rpc_w_hex_bytes)
    cbnz    x0, .Lrp_ret
    add     x0, sp, #64
    ADR_PAGE(x1, L_rpc_c_lbr)
    ADD_PAGEOFF(x1, L_rpc_c_lbr)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrp_ret
    add     x0, sp, #64
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_proof_rpc_w_hex_bytes)
    cbnz    x0, .Lrp_ret
    add     x0, sp, #64
    ADR_PAGE(x1, L_rpc_rbr_c)
    ADD_PAGEOFF(x1, L_rpc_rbr_c)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrp_ret
    add     x0, sp, #64
    mov     x1, x22
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lrp_ret
    add     x0, sp, #64
    ADR_PAGE(x1, L_rpc_end)
    ADD_PAGEOFF(x1, L_rpc_end)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrp_ret
    ldr     x1, [sp, #64 + JSON_W_LEN]
    mov     x2, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_proof_rpc_req_proof

/* i64 mako_proof_rpc_decode_quoted_hex(const u8 *src, u64 src_len, u8 *out, u64 cap, u64 *out_len)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Decodes quoted "\"0x...\"" hex slice. */
FN_BEGIN mako_proof_rpc_decode_quoted_hex
    cmp     x1, #4
    b.lo    .Ldqh_inv
    ldrb    w5, [x0, #0]
    cmp     w5, #34                     /* '"' */
    b.ne    .Ldqh_inv
    ldrb    w5, [x0, #1]
    cmp     w5, #48                     /* '0' */
    b.ne    .Ldqh_inv
    ldrb    w5, [x0, #2]
    cmp     w5, #120                    /* 'x' */
    b.ne    .Ldqh_inv
    sub     x6, x1, #1
    ldrb    w5, [x0, x6]
    cmp     w5, #34                     /* closing '"' */
    b.ne    .Ldqh_inv
    sub     x6, x1, #4                  /* hex_len = src_len - 4 */
    tbnz    x6, #0, .Ldqh_inv
    lsr     x7, x6, #1                  /* byte_len = hex_len / 2 */
    cmp     x7, x3
    b.hi    .Ldqh_bnd
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x4                     /* out_len */
    mov     x20, x7                     /* byte_len */
    add     x1, x0, #3                  /* hex_src = src + 3 */
    mov     x0, x2                      /* dst = out */
    mov     x2, x6                      /* hex_len */
    bl      SYM(mako_hex_decode)
    cmp     x0, #0
    b.lt    .Ldqh_ret
    mov     x1, x20
    mov     x2, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Ldqh_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ldqh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ldqh_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_proof_rpc_decode_quoted_hex

/* i64 mako_proof_rpc_parse_hex_field(const u8 *json, u64 json_len, const u8 *field, u64 field_len,
 *                                    u8 *out, u64 cap, u64 *out_len) -> MAKO_OK or ERR.
 * Extracts JSON-RPC "result" (or result[field] when field_len != 0) as quoted "0x..." hex bytes. */
FN_BEGIN mako_proof_rpc_parse_hex_field
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80] = v_off, [sp,#88] = v_len */
    mov     x19, x0                     /* json */
    mov     x20, x1                     /* json_len */
    mov     x21, x2                     /* field */
    mov     x22, x3                     /* field_len */
    mov     x23, x4                     /* out */
    mov     x24, x5                     /* cap */
    mov     x25, x6                     /* out_len */
    mov     x1, #0
    mov     x2, x20
    ADR_PAGE(x3, L_rpc_res)
    ADD_PAGEOFF(x3, L_rpc_res)
    mov     x4, #6
    add     x5, sp, #80
    add     x6, sp, #88
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lph_ret
    ldp     x1, x2, [sp, #80]           /* x1 = v_off, x2 = v_len */
    cmp     x1, x20
    b.hi    .Lph_inv
    sub     x3, x20, x1
    cmp     x2, x3
    b.hi    .Lph_inv
    cbz     x22, .Lph_decode
    mov     x0, x19
    add     x2, x1, x2                  /* end = v_off + v_len */
    mov     x3, x21
    mov     x4, x22
    add     x5, sp, #80
    add     x6, sp, #88
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lph_ret
    ldp     x1, x2, [sp, #80]
    cmp     x1, x20
    b.hi    .Lph_inv
    sub     x3, x20, x1
    cmp     x2, x3
    b.hi    .Lph_inv
.Lph_decode:
    add     x0, x19, x1
    mov     x1, x2
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_proof_rpc_decode_quoted_hex)
    b       .Lph_ret
.Lph_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lph_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_proof_rpc_parse_hex_field

/* i64 mako_proof_rpc_fetch_code_to_store(const MakoIoVtable *rpc_vt, u64 req_id,
 *                                        const u8 addr[20], u64 block_num,
 *                                        MakoWitnessStore *store, u8 *scratch, u64 scratch_cap,
 *                                        u8 out_hash[32]) -> MAKO_OK or ERR.
 * Fetches bytecode via eth_getCode over IoVtable and seeds Keccak256 preimage into WitnessStore. */
FN_BEGIN mako_proof_rpc_fetch_code_to_store
    cmp     x6, #512
    b.lo    .Lfcs_bnd
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80] = req_len, [sp,#88] = code_len */
    mov     x19, x0                     /* rpc_vt */
    mov     x20, x4                     /* store */
    mov     x21, x5                     /* scratch: [0..255]=req */
    sub     x22, x6, #256
    lsr     x22, x22, #1                /* half = (scratch_cap - 256) / 2 >= 128 */
    mov     x23, x7                     /* out_hash */
    add     x24, x21, #256              /* resp_buf = scratch + 256 */
    add     x25, x24, x22               /* code_buf = resp_buf + half */
    /* 1. Build eth_getCode JSON-RPC request. */
    mov     x0, x1                      /* req_id */
    mov     x1, x2                      /* addr */
    mov     x2, x3                      /* block_num */
    mov     x3, x21
    mov     x4, #256
    add     x5, sp, #80
    bl      SYM(mako_proof_rpc_req_code)
    cbnz    x0, .Lfcs_ret
    ldr     x26, [sp, #80]              /* req_len */
    cmp     x26, #256
    b.hi    .Lfcs_io
    /* 2. Write request over IoVtable. */
    ldr     x0, [x19, #IO_VT_CTX]
    mov     x1, x21
    mov     x2, x26
    ldr     x8, [x19, #IO_VT_WRITE]
    blr     x8
    cmp     x0, x26
    b.ne    .Lfcs_io
    /* 3. Read JSON-RPC response over IoVtable. */
    ldr     x0, [x19, #IO_VT_CTX]
    mov     x1, x24
    mov     x2, x22
    ldr     x8, [x19, #IO_VT_READ]
    blr     x8
    cmp     x0, #0
    b.le    .Lfcs_io
    cmp     x0, x22
    b.hi    .Lfcs_io
    /* 4. Parse "result" hex bytecode into code_buf. */
    mov     x1, x0                      /* resp_len */
    mov     x0, x24
    mov     x2, #0
    mov     x3, #0
    mov     x4, x25
    mov     x5, x22
    add     x6, sp, #88
    bl      SYM(mako_proof_rpc_parse_hex_field)
    cbnz    x0, .Lfcs_ret
    ldr     x2, [sp, #88]               /* code_len */
    cmp     x2, x22
    b.hi    .Lfcs_io
    /* 5. Store Keccak256-keyed bytecode in WitnessStore. */
    mov     x0, x20
    mov     x1, x25
    mov     x3, x23
    bl      SYM(mako_proof_host_put_keccak)
.Lfcs_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lfcs_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lfcs_ret
.Lfcs_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_proof_rpc_fetch_code_to_store
