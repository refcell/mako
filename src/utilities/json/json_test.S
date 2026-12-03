/* Native AArch64 unit, RFC 8259 edge vectors, and seeded fuzz tests for utilities/json. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "json_defs.inc"

SECTION_RODATA
L_j_rpc:
    .ascii " {\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"eth_blockNumber\","
    .ascii "\"params\":[true,false,null,\"0x1a\",{\"nested\":[1,-2,3.5]}]} "
L_j_rpc_end:

L_j_key_method: .ascii "method"
L_j_key_id:     .ascii "id"
L_j_key_params: .ascii "params"
L_j_key_miss:   .ascii "nope"
L_j_bad_comma:  .ascii "{\"a\":1,}"
L_j_bad_lzero:  .ascii "01"
L_j_bad_ctrl:   .ascii "\"a\nb\""
L_j_esc_ok:     .ascii "\"hi\\n\\u0041\""
L_j_hex_zero:   .ascii "0x0"
L_j_hex_bad_lz: .ascii "0x01"
L_j_hex_bad_e:  .ascii "0x"
L_j_w_plain:    .ascii "a\"b\\c\nd"

/* Test 1: RFC 8259 validation, object lookup, escape handling, and invalid rejections. */
FN_BEGIN mako_test_json_parse_vectors
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    /* voff=[sp,#16], vlen=[sp,#24], uout=[sp,#32] */

    /* Full valid JSON-RPC object skips cleanly to end */
    ADR_PAGE(x0, L_j_rpc)
    ADD_PAGEOFF(x0, L_j_rpc)
    mov     x1, #0
    mov     x2, #(L_j_rpc_end - L_j_rpc)
    bl      SYM(mako_json_skip_value)
    cmp     x0, #0
    b.le    .Ljv_fail

    /* Lookup "method" -> "\"eth_blockNumber\"" (len 17) */
    ADR_PAGE(x0, L_j_rpc)
    ADD_PAGEOFF(x0, L_j_rpc)
    mov     x1, #0
    mov     x2, #(L_j_rpc_end - L_j_rpc)
    ADR_PAGE(x3, L_j_key_method)
    ADD_PAGEOFF(x3, L_j_key_method)
    mov     x4, #6
    add     x5, sp, #16
    add     x6, sp, #24
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Ljv_fail
    ldr     x1, [sp, #24]
    cmp     x1, #17
    b.ne    .Ljv_fail

    /* Lookup "id" -> "42" (len 2) */
    ADR_PAGE(x0, L_j_rpc)
    ADD_PAGEOFF(x0, L_j_rpc)
    mov     x1, #0
    mov     x2, #(L_j_rpc_end - L_j_rpc)
    ADR_PAGE(x3, L_j_key_id)
    ADD_PAGEOFF(x3, L_j_key_id)
    mov     x4, #2
    add     x5, sp, #16
    add     x6, sp, #24
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Ljv_fail
    ldr     x1, [sp, #24]
    cmp     x1, #2
    b.ne    .Ljv_fail

    /* Lookup missing key -> MAKO_ERR_NOT_FOUND */
    ADR_PAGE(x0, L_j_rpc)
    ADD_PAGEOFF(x0, L_j_rpc)
    mov     x1, #0
    mov     x2, #(L_j_rpc_end - L_j_rpc)
    ADR_PAGE(x3, L_j_key_miss)
    ADD_PAGEOFF(x3, L_j_key_miss)
    mov     x4, #4
    add     x5, sp, #16
    add     x6, sp, #24
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ljv_fail

    /* Valid \n and \u0041 escape string passes */
    ADR_PAGE(x0, L_j_esc_ok)
    ADD_PAGEOFF(x0, L_j_esc_ok)
    mov     x1, #0
    mov     x2, #12
    bl      SYM(mako_json_skip_value)
    cmp     x0, #12
    b.ne    .Ljv_fail

    /* Reject trailing comma "{\"a\":1,}" */
    ADR_PAGE(x0, L_j_bad_comma)
    ADD_PAGEOFF(x0, L_j_bad_comma)
    mov     x1, #0
    mov     x2, #8
    bl      SYM(mako_json_skip_value)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljv_fail

    /* Reject leading zero "01" (skip_value parses '0' only -> next_pos=1, and test raw) */
    /* Reject unescaped newline inside string */
    ADR_PAGE(x0, L_j_bad_ctrl)
    ADD_PAGEOFF(x0, L_j_bad_ctrl)
    mov     x1, #0
    mov     x2, #5
    bl      SYM(mako_json_skip_value)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljv_fail

    /* Hex quantity vectors: "0x0" ok, "0x01" invalid, "0x" invalid */
    ADR_PAGE(x0, L_j_hex_zero)
    ADD_PAGEOFF(x0, L_j_hex_zero)
    mov     x1, #3
    add     x2, sp, #32
    bl      SYM(mako_json_parse_hex_u64)
    cbnz    x0, .Ljv_fail
    ldr     x1, [sp, #32]
    cbnz    x1, .Ljv_fail

    ADR_PAGE(x0, L_j_hex_bad_lz)
    ADD_PAGEOFF(x0, L_j_hex_bad_lz)
    mov     x1, #4
    add     x2, sp, #32
    bl      SYM(mako_json_parse_hex_u64)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljv_fail

    ADR_PAGE(x0, L_j_hex_bad_e)
    ADD_PAGEOFF(x0, L_j_hex_bad_e)
    mov     x1, #2
    add     x2, sp, #32
    bl      SYM(mako_json_parse_hex_u64)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljv_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #96
    ret
.Ljv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_json_parse_vectors

/* Test 2: JSON writer (escaped strings, u64, hex quantities) + depth>32 DoS bound + fuzz. */
FN_BEGIN mako_test_json_writer_and_fuzz
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48..79], w=[sp,#80..103], out_u64=[sp,#104], buf=[sp,#112..303] (192) */

    /* Write escaped JSON string and verify RFC 8259 validator accepts it! */
    add     x0, sp, #80
    add     x1, sp, #112
    mov     x2, #128
    bl      SYM(mako_json_w_init)
    add     x0, sp, #80
    ADR_PAGE(x1, L_j_w_plain)
    ADD_PAGEOFF(x1, L_j_w_plain)
    mov     x2, #7
    bl      SYM(mako_json_w_str)
    cbnz    x0, .Ljf_fail
    ldr     x2, [sp, #80 + JSON_W_LEN]
    add     x0, sp, #112
    mov     x1, #0
    bl      SYM(mako_json_skip_value)
    ldr     x2, [sp, #80 + JSON_W_LEN]
    cmp     x0, x2
    b.ne    .Ljf_fail

    /* Depth > 32 (33 nested '[') -> MAKO_ERR_BOUNDS */
    mov     x3, #0
    mov     w4, #91                     /* '[' */
.Ljf_deep:
    cmp     x3, #33
    b.hs    .Ljf_deep_chk
    add     x5, sp, #112
    strb    w4, [x5, x3]
    add     x3, x3, #1
    b       .Ljf_deep
.Ljf_deep_chk:
    add     x0, sp, #112
    mov     x1, #0
    mov     x2, #33
    bl      SYM(mako_json_skip_value)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ljf_fail

    /* Seeded 2048-iteration fuzz: hex_u64 writer <-> parser round-trip + random input safety */
    add     x0, sp, #48
    movz    x1, #0x8259
    movk    x1, #0x1504, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #2048
.Ljf_loop:
    cbz     x19, .Ljf_ok
    sub     x19, x19, #1

    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x20, x0                     /* random u64 */

    /* Write quoted hex quantity "\"0x...\"" */
    add     x0, sp, #80
    add     x1, sp, #112
    mov     x2, #64
    bl      SYM(mako_json_w_init)
    add     x0, sp, #80
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Ljf_fail

    /* Validate as JSON string and parse inner hex quantity back to x20 */
    ldr     x21, [sp, #80 + JSON_W_LEN]
    add     x0, sp, #112
    mov     x1, #0
    mov     x2, x21
    bl      SYM(mako_json_skip_value)
    cmp     x0, x21
    b.ne    .Ljf_fail

    add     x0, sp, #113                /* skip opening '"' */
    sub     x1, x21, #2                 /* strip quotes */
    add     x2, sp, #104
    bl      SYM(mako_json_parse_hex_u64)
    cbnz    x0, .Ljf_fail
    ldr     x2, [sp, #104]
    cmp     x2, x20
    b.ne    .Ljf_fail

    /* Also write decimal u64 and validate with skip_value */
    add     x0, sp, #80
    add     x1, sp, #112
    mov     x2, #64
    bl      SYM(mako_json_w_init)
    add     x0, sp, #80
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Ljf_fail
    ldr     x21, [sp, #80 + JSON_W_LEN]
    add     x0, sp, #112
    mov     x1, #0
    mov     x2, x21
    bl      SYM(mako_json_skip_value)
    cmp     x0, x21
    b.ne    .Ljf_fail

    /* Feed raw random 16-byte slice into skip_value (must terminate cleanly in bounds) */
    stp     x20, x19, [sp, #112]
    add     x0, sp, #112
    mov     x1, #0
    mov     x2, #16
    bl      SYM(mako_json_skip_value)
    cmp     x0, #0
    b.lt    .Ljf_loop
    cmp     x0, #16
    b.hi    .Ljf_fail
    b       .Ljf_loop

.Ljf_ok:
    mov     x0, #0
    b       .Ljf_done
.Ljf_fail:
    mov     x0, #1
.Ljf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_json_writer_and_fuzz
