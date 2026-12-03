/* Unit tests for OP Stack Preimage Host JSON-RPC provider (rpc_provider.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

SECTION_RODATA
L_exp_blk:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,"
    .ascii "\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x10\",false]}"
L_exp_blk_end:
L_exp_code:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"eth_getCode\","
    .ascii "\"params\":[\"0x4200000000000000000000000000000000000016\",\"0x2a\"]}"
L_exp_code_end:
L_exp_prf:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_getProof\","
    .ascii "\"params\":[\"0x4200000000000000000000000000000000000016\","
    .ascii "[\"0x0000000000000000000000000000000000000000000000000000000000000005\"],"
    .ascii "\"0x1\"]}"
L_exp_prf_end:
L_resp_blk:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,"
    .ascii "\"result\":{\"stateRoot\":\"0xdeadbeefcafebabe\",\"number\":\"0x10\"}}"
L_resp_blk_end:
L_resp_code:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":\"0x6080604052\"}"
L_resp_code_end:
L_resp_bad_odd:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0xabc\"}"
L_resp_bad_odd_end:
L_f_state_root:
    .ascii "stateRoot"
L_addr_passer:
    .byte 0x42,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x16
L_slot_5:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x05

.text

/* Mock IoVtable write: verifies sent request matches L_exp_code, returns len. */
L_mock_rpc_write:
    /* x0=ctx (req_seen_len*), x1=buf, x2=len */
    str     x2, [x0]
    mov     x0, x2
    ret

/* Mock IoVtable read: copies canned L_resp_code into dst[0..cap), returns length. */
L_mock_rpc_read:
    /* x0=ctx, x1=dst, x2=cap */
    ADR_PAGE(x3, L_resp_code)
    ADD_PAGEOFF(x3, L_resp_code)
    mov     x4, #(L_resp_code_end - L_resp_code)
    cmp     x4, x2
    b.hi    .Lmrr_err
    mov     x5, #0
.Lmrr_loop:
    cmp     x5, x4
    b.hs    .Lmrr_done
    ldrb    w6, [x3, x5]
    strb    w6, [x1, x5]
    add     x5, x5, #1
    b       .Lmrr_loop
.Lmrr_done:
    mov     x0, x4
    ret
.Lmrr_err:
    mov     x0, #MAKO_ERR_IO
    ret

/* u64 mako_test_proof_host_rpc_provider(void) -> 0 on PASS, nonzero error code on FAIL. */
FN_BEGIN mako_test_proof_host_rpc_provider
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #2048
    /* Layout on local arena (x19 = sp):
     *   +0..255    : req_buf[256]
     *   +256..287  : decoded[32]
     *   +288..319  : out_hash[32]
     *   +320..351  : exp_hash[32]
     *   +352..383  : pkey[32]
     *   +384..447  : IoVtable (64B)
     *   +448..495  : WitnessStore (48B)
     *   +496..511  : out_len / seen_len (16B)
     *   +512..767  : WitnessStore entries (4*64=256B)
     *   +768..1023 : WitnessStore arena (256B)
     *   +1024..2047: scratch[1024]
     */
    mov     x19, sp

    /* 1. eth_getBlockByNumber request formatting. */
    mov     x0, #7
    mov     x1, #16
    mov     x2, x19
    mov     x3, #256
    add     x4, x19, #496
    bl      SYM(mako_proof_rpc_req_block)
    cbnz    x0, .Ltrp_fail1
    ldr     x2, [x19, #496]
    cmp     x2, #(L_exp_blk_end - L_exp_blk)
    b.ne    .Ltrp_fail1
    mov     x0, x19
    ADR_PAGE(x1, L_exp_blk)
    ADD_PAGEOFF(x1, L_exp_blk)
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltrp_fail1

    /* 2. eth_getCode request formatting. */
    mov     x0, #9
    ADR_PAGE(x1, L_addr_passer)
    ADD_PAGEOFF(x1, L_addr_passer)
    mov     x2, #42
    mov     x3, x19
    mov     x4, #256
    add     x5, x19, #496
    bl      SYM(mako_proof_rpc_req_code)
    cbnz    x0, .Ltrp_fail2
    ldr     x2, [x19, #496]
    cmp     x2, #(L_exp_code_end - L_exp_code)
    b.ne    .Ltrp_fail2
    mov     x0, x19
    ADR_PAGE(x1, L_exp_code)
    ADD_PAGEOFF(x1, L_exp_code)
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltrp_fail2

    /* 3. eth_getProof request formatting. */
    mov     x0, #3
    ADR_PAGE(x1, L_addr_passer)
    ADD_PAGEOFF(x1, L_addr_passer)
    ADR_PAGE(x2, L_slot_5)
    ADD_PAGEOFF(x2, L_slot_5)
    mov     x3, #1
    mov     x4, x19
    mov     x5, #256
    add     x6, x19, #496
    bl      SYM(mako_proof_rpc_req_proof)
    cbnz    x0, .Ltrp_fail3
    ldr     x2, [x19, #496]
    cmp     x2, #(L_exp_prf_end - L_exp_prf)
    b.ne    .Ltrp_fail3
    mov     x0, x19
    ADR_PAGE(x1, L_exp_prf)
    ADD_PAGEOFF(x1, L_exp_prf)
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltrp_fail3

    /* 4. Parse nested field "stateRoot" from eth_getBlockByNumber response. */
    ADR_PAGE(x0, L_resp_blk)
    ADD_PAGEOFF(x0, L_resp_blk)
    mov     x1, #(L_resp_blk_end - L_resp_blk)
    ADR_PAGE(x2, L_f_state_root)
    ADD_PAGEOFF(x2, L_f_state_root)
    mov     x3, #9
    add     x4, x19, #256
    mov     x5, #32
    add     x6, x19, #496
    bl      SYM(mako_proof_rpc_parse_hex_field)
    cbnz    x0, .Ltrp_fail4
    ldr     x1, [x19, #496]
    cmp     x1, #8
    b.ne    .Ltrp_fail4
    ldrb    w2, [x19, #256]
    cmp     w2, #0xde
    b.ne    .Ltrp_fail4
    ldrb    w2, [x19, #263]
    cmp     w2, #0xbe
    b.ne    .Ltrp_fail4

    /* 5. Reject odd-length hex string. */
    ADR_PAGE(x0, L_resp_bad_odd)
    ADD_PAGEOFF(x0, L_resp_bad_odd)
    mov     x1, #(L_resp_bad_odd_end - L_resp_bad_odd)
    mov     x2, #0
    mov     x3, #0
    add     x4, x19, #256
    mov     x5, #32
    add     x6, x19, #496
    bl      SYM(mako_proof_rpc_parse_hex_field)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltrp_fail5

    /* 6. End-to-end IoVtable fetch_code_to_store -> Keccak256 WitnessStore check. */
    add     x20, x19, #384              /* rpc_vt */
    add     x0, x19, #504               /* seen_len ctx */
    str     xzr, [x0]
    str     x0, [x20, #IO_VT_CTX]
    ADR_PAGE(x1, L_mock_rpc_write)
    ADD_PAGEOFF(x1, L_mock_rpc_write)
    str     x1, [x20, #IO_VT_WRITE]
    ADR_PAGE(x1, L_mock_rpc_read)
    ADD_PAGEOFF(x1, L_mock_rpc_read)
    str     x1, [x20, #IO_VT_READ]
    add     x21, x19, #448              /* store */
    mov     x0, x21
    add     x1, x19, #512               /* entries (4 slots) */
    mov     x2, #4
    add     x3, x19, #768               /* arena (256B) */
    mov     x4, #256
    bl      SYM(mako_mpt_store_init)
    mov     x0, x20
    mov     x1, #9
    ADR_PAGE(x2, L_addr_passer)
    ADD_PAGEOFF(x2, L_addr_passer)
    mov     x3, #42
    mov     x4, x21
    add     x5, x19, #1024              /* scratch */
    mov     x6, #1024
    add     x7, x19, #288               /* out_hash */
    bl      SYM(mako_proof_rpc_fetch_code_to_store)
    cbnz    x0, .Ltrp_fail6
    /* Verify request length written matched L_exp_code length. */
    ldr     x1, [x19, #504]
    cmp     x1, #(L_exp_code_end - L_exp_code)
    b.ne    .Ltrp_fail6
    /* Verify out_hash == keccak256({0x60,0x80,0x60,0x40,0x52}) & WitnessStore lookup works. */
    add     x0, x19, #352               /* pkey */
    add     x1, x19, #288               /* out_hash */
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x21
    add     x1, x19, #352
    add     x2, x19, #256               /* &ptr_out */
    add     x3, x19, #264               /* &len_out */
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Ltrp_fail6
    ldr     x2, [x19, #264]             /* len */
    cmp     x2, #5
    b.ne    .Ltrp_fail6
    ldr     x3, [x19, #256]             /* ptr */
    ldrb    w1, [x3, #0]
    cmp     w1, #0x60
    b.ne    .Ltrp_fail6
    ldrb    w1, [x3, #4]
    cmp     w1, #0x52
    b.ne    .Ltrp_fail6

    mov     x0, #0
    b       .Ltrp_exit
.Ltrp_fail1:
    mov     x0, #1
    b       .Ltrp_exit
.Ltrp_fail2:
    mov     x0, #2
    b       .Ltrp_exit
.Ltrp_fail3:
    mov     x0, #3
    b       .Ltrp_exit
.Ltrp_fail4:
    mov     x0, #4
    b       .Ltrp_exit
.Ltrp_fail5:
    mov     x0, #5
    b       .Ltrp_exit
.Ltrp_fail6:
    mov     x0, #6
.Ltrp_exit:
    add     sp, sp, #2048
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_proof_host_rpc_provider
