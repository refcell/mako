/* Phase 2 full-stack AArch64 microbenchmarks: secp256k1, HTTP, JSON, Zlib, Tx, FDG DST. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_bf_ecrec:  .ascii "secp256k1_ecrecover"
L_bf_http:   .ascii "http_parse_req"
L_bf_json:   .ascii "json_obj_get"
L_bf_zlib:   .ascii "zlib_decompress"
L_bf_tx:     .ascii "tx_decode_eip1559"
L_bf_dis:    .ascii "proof_dispute_round"

L_bf_req:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\n"
    .ascii "Authorization: Bearer testtoken123\r\n"
    .ascii "Content-Length: 42\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_bn\"}"
L_bf_req_end:

L_bf_js:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_forkchoiceUpdatedV3\"}"
L_bf_js_end:
L_bf_jkey:   .ascii "method"

/* u64 mako_bench_ecrecover(u64 iters) -> elapsed_ns.
 * Generates one real ECDSA signature via mako_secp_ecdsa_sign, then times ecrecover 0x01. */
FN_BEGIN mako_bench_ecrecover
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63]=h, [64..95]=priv, [96..127]=k, [128..199]=sig65,
     * [208..335]=in128, [336..367]=out32 */
    mov     x20, x0
    mov     x1, #0x1111
    stp     x1, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    mov     x1, #0x2222
    stp     x1, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    mov     x1, #0x3333
    stp     x1, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    add     x0, sp, #128
    add     x1, sp, #32
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_secp_ecdsa_sign)
    /* Build 128-byte precompile 0x01 input: h[32] || v_be32 || r[32] || s[32]. */
    ldp     x1, x2, [sp, #32]
    ldp     x3, x4, [sp, #48]
    stp     x1, x2, [sp, #208]
    stp     x3, x4, [sp, #224]
    stp     xzr, xzr, [sp, #240]
    stp     xzr, xzr, [sp, #256]
    ldrb    w1, [sp, #192]      /* v already 27 or 28 from mako_secp_ecdsa_sign */
    strb    w1, [sp, #271]      /* BE byte 31 of word 1 */
    ldp     x1, x2, [sp, #128]
    ldp     x3, x4, [sp, #144]
    stp     x1, x2, [sp, #272]
    stp     x3, x4, [sp, #288]
    ldp     x1, x2, [sp, #160]
    ldp     x3, x4, [sp, #176]
    stp     x1, x2, [sp, #304]
    stp     x3, x4, [sp, #320]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbec_loop:
    cbz     x20, .Lbec_done
    sub     x20, x20, #1
    add     x0, sp, #336
    add     x1, sp, #208
    bl      SYM(mako_secp_ecrecover_precompile)
    b       .Lbec_loop
.Lbec_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_bench_ecrecover

/* u64 mako_bench_http_parse(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_http_parse
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbht_loop:
    cbz     x20, .Lbht_done
    sub     x20, x20, #1
    ADR_PAGE(x0, L_bf_req)
    ADD_PAGEOFF(x0, L_bf_req)
    mov     x1, #(L_bf_req_end - L_bf_req)
    add     x2, sp, #32         /* MakoHttpReq (80B) */
    bl      SYM(mako_http_parse_request)
    b       .Lbht_loop
.Lbht_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bench_http_parse

/* u64 mako_bench_json_get(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_json_get
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbjs_loop:
    cbz     x20, .Lbjs_done
    sub     x20, x20, #1
    ADR_PAGE(x0, L_bf_js)
    ADD_PAGEOFF(x0, L_bf_js)
    mov     x1, #0
    mov     x2, #(L_bf_js_end - L_bf_js)
    ADR_PAGE(x3, L_bf_jkey)
    ADD_PAGEOFF(x3, L_bf_jkey)
    mov     x4, #6
    add     x5, sp, #32
    add     x6, sp, #40
    bl      SYM(mako_json_obj_get)
    b       .Lbjs_loop
.Lbjs_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_json_get

/* u64 mako_bench_zlib_dec(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_zlib_dec
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [48..175]=comp_buf(128B), [176..303]=out_buf(128B) */
    mov     x20, x0
    ADR_PAGE(x0, L_bf_js)
    ADD_PAGEOFF(x0, L_bf_js)
    mov     x1, #(L_bf_js_end - L_bf_js)
    add     x2, sp, #48
    mov     x3, #128
    bl      SYM(mako_zlib_compress)
    mov     x21, x0             /* comp_len */
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbzl_loop:
    cbz     x20, .Lbzl_done
    sub     x20, x20, #1
    add     x0, sp, #48
    mov     x1, x21
    add     x2, sp, #176
    mov     x3, #128
    bl      SYM(mako_zlib_decompress)
    b       .Lbzl_loop
.Lbzl_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_bench_zlib_dec

/* u64 mako_bench_tx_decode(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_tx_decode
    sub     sp, sp, #1152
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [48..431]=tx_in(384B), [432..815]=tx_out(384B),
     * [816..975]=encoded(160B), [976..1135]=scratch(160B) */
    mov     x20, x0
    add     x0, sp, #48
    mov     x1, #48             /* 384 / 8 */
    bl      SYM(mako_sim_zero_u64s)
    mov     x1, #MAKO_TX_EIP1559
    str     x1, [sp, #48 + TX_TYPE]
    movz    x1, #8453
    str     x1, [sp, #48 + TX_CHAIN_ID]
    mov     x1, #21000
    str     x1, [sp, #48 + TX_GAS_LIMIT]
    mov     x1, #1
    str     x1, [sp, #48 + TX_SIG_R]
    str     x1, [sp, #48 + TX_SIG_S]
    add     x0, sp, #816
    mov     x1, #160
    add     x2, sp, #48
    add     x3, sp, #976
    mov     x4, #160
    bl      SYM(mako_tx_encode)
    mov     x21, x0             /* tx_len */
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbtx_loop:
    cbz     x20, .Lbtx_done
    sub     x20, x20, #1
    add     x0, sp, #432
    add     x1, sp, #816
    mov     x2, x21
    bl      SYM(mako_tx_decode)
    b       .Lbtx_loop
.Lbtx_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1152
    ret
FN_END mako_bench_tx_decode

/* u64 mako_bench_dispute_round(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_dispute_round
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbdr_loop:
    cbz     x20, .Lbdr_done
    sub     x20, x20, #1
    mov     x0, x20
    mov     x1, #1
    add     x2, sp, #32
    bl      SYM(mako_sim_dispute_round)
    b       .Lbdr_loop
.Lbdr_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_dispute_round

/* void mako_bench_run_full(void). Runs and prints all 6 Phase 2 full-stack benchmarks. */
FN_BEGIN mako_bench_run_full
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #64
    bl      SYM(mako_bench_ecrecover)
    mov     x3, x0
    ADR_PAGE(x0, L_bf_ecrec)
    ADD_PAGEOFF(x0, L_bf_ecrec)
    mov     x1, #19
    mov     x2, #64
    bl      SYM(mako_bench_report)
    mov     x0, #262144
    bl      SYM(mako_bench_http_parse)
    mov     x3, x0
    ADR_PAGE(x0, L_bf_http)
    ADD_PAGEOFF(x0, L_bf_http)
    mov     x1, #14
    mov     x2, #262144
    bl      SYM(mako_bench_report)
    mov     x0, #262144
    bl      SYM(mako_bench_json_get)
    mov     x3, x0
    ADR_PAGE(x0, L_bf_json)
    ADD_PAGEOFF(x0, L_bf_json)
    mov     x1, #12
    mov     x2, #262144
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_zlib_dec)
    mov     x3, x0
    ADR_PAGE(x0, L_bf_zlib)
    ADD_PAGEOFF(x0, L_bf_zlib)
    mov     x1, #15
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_tx_decode)
    mov     x3, x0
    ADR_PAGE(x0, L_bf_tx)
    ADD_PAGEOFF(x0, L_bf_tx)
    mov     x1, #17
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #32
    bl      SYM(mako_bench_dispute_round)
    mov     x3, x0
    ADR_PAGE(x0, L_bf_dis)
    ADD_PAGEOFF(x0, L_bf_dis)
    mov     x1, #19
    mov     x2, #32
    bl      SYM(mako_bench_report)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_full
