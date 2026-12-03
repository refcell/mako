/* Native AArch64 tests for L1 head calculator, reorg/staleness tracker & RPC builder. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../rpc/rpc_defs.inc"
#include "l1_head_defs.inc"

SECTION_RODATA
.p2align 3
L_l1t_h1:
    .byte 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11
    .byte 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22
    .byte 0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33
    .byte 0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44
L_l1t_h2:
    .byte 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11
    .byte 0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99
    .byte 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe
    .byte 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
L_l1t_rpc_exp:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_getBlockByNumber\","
    .ascii "\"params\":[\"0x10\",false]}"

.text

FN_BEGIN mako_test_l1_head_calc_and_tracker
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..95]   = MakoL1Head (64B)
     * [sp+96..111]  = out_num (8B) + capped_out (8B)
     * [sp+112..255] = RPC buffer (144B)
     * [sp+256..319] = MakoRpcReq (64B) */

    /* 1. Target calculation: uncapped (origin=100, window=3600, finalized=5000 -> 3700, cap=0) */
    mov     x0, #100
    mov     x1, #3600
    mov     x2, #5000
    add     x3, sp, #96
    add     x4, sp, #104
    bl      SYM(mako_l1_head_calc_target)
    cbnz    x0, .Ll1t_fail
    ldr     x8, [sp, #96]
    mov     x9, #3700
    cmp     x8, x9
    b.ne    .Ll1t_fail
    ldr     x8, [sp, #104]
    cbnz    x8, .Ll1t_fail

    /* 2. Target calculation: capped by finalized (origin=4000, window=3600, fin=5000 -> 5000, 1) */
    mov     x0, #4000
    mov     x1, #3600
    mov     x2, #5000
    add     x3, sp, #96
    add     x4, sp, #104
    bl      SYM(mako_l1_head_calc_target)
    cbnz    x0, .Ll1t_fail
    ldr     x8, [sp, #96]
    mov     x9, #5000
    cmp     x8, x9
    b.ne    .Ll1t_fail
    ldr     x8, [sp, #104]
    cmp     x8, #1
    b.ne    .Ll1t_fail

    /* 3. SequenceWindowOverflow: (UINT64_MAX - 5) + 10 -> MAKO_ERR_OVERFLOW */
    mov     x0, #-6
    mov     x1, #10
    mov     x2, #5000
    add     x3, sp, #96
    add     x4, sp, #104
    bl      SYM(mako_l1_head_calc_target)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ll1t_fail

    /* 4. Tracker init, staleness before init, observe INIT -> SAME -> ADVANCE -> REORG */
    add     x0, sp, #32
    bl      SYM(mako_l1_head_init)
    add     x0, sp, #32
    bl      SYM(mako_l1_head_is_init)
    cbnz    x0, .Ll1t_fail
    add     x0, sp, #32
    mov     x1, #1000
    mov     x2, #500
    bl      SYM(mako_l1_head_is_stale)
    cmp     x0, #1                      /* uninitialized is always stale */
    b.ne    .Ll1t_fail

    ADR_PAGE(x19, L_l1t_h1)
    ADD_PAGEOFF(x19, L_l1t_h1)
    ADR_PAGE(x20, L_l1t_h2)
    ADD_PAGEOFF(x20, L_l1t_h2)

    /* Observe block 100 @ now=1000 -> INIT */
    add     x0, sp, #32
    mov     x1, #100
    mov     x2, x19
    mov     x3, #10000
    mov     x4, #1000
    bl      SYM(mako_l1_head_observe)
    cmp     x0, #L1H_OBS_INIT
    b.ne    .Ll1t_fail

    /* Not stale at now=1499 (age=499 < 500), stale at now=1500 (age=500 >= 500) */
    add     x0, sp, #32
    mov     x1, #1499
    mov     x2, #500
    bl      SYM(mako_l1_head_is_stale)
    cbnz    x0, .Ll1t_fail
    add     x0, sp, #32
    mov     x1, #1500
    mov     x2, #500
    bl      SYM(mako_l1_head_is_stale)
    cmp     x0, #1
    b.ne    .Ll1t_fail

    /* Duplicate block 100 same hash @ now=1400 -> SAME & refreshes seen_ns */
    add     x0, sp, #32
    mov     x1, #100
    mov     x2, x19
    mov     x3, #10000
    mov     x4, #1400
    bl      SYM(mako_l1_head_observe)
    cmp     x0, #L1H_OBS_SAME
    b.ne    .Ll1t_fail
    add     x0, sp, #32
    mov     x1, #1500
    mov     x2, #500
    bl      SYM(mako_l1_head_is_stale)
    cbnz    x0, .Ll1t_fail              /* age is now 100 < 500 */

    /* Same height 100, DIFFERENT hash -> REORG + sets L1H_FLAG_REORGED */
    add     x0, sp, #32
    mov     x1, #100
    mov     x2, x20
    mov     x3, #10012
    mov     x4, #1600
    bl      SYM(mako_l1_head_observe)
    cmp     x0, #L1H_OBS_REORG
    b.ne    .Ll1t_fail
    ldr     x8, [sp, #(32 + L1H_FLAGS)]
    cmp     x8, #(L1H_FLAG_INIT | L1H_FLAG_REORGED)
    b.ne    .Ll1t_fail

    /* Advance to 101 -> ADVANCE & clears L1H_FLAG_REORGED */
    add     x0, sp, #32
    mov     x1, #101
    mov     x2, x19
    mov     x3, #10024
    mov     x4, #1700
    bl      SYM(mako_l1_head_observe)
    cmp     x0, #L1H_OBS_ADVANCE
    b.ne    .Ll1t_fail
    ldr     x8, [sp, #(32 + L1H_FLAGS)]
    cmp     x8, #L1H_FLAG_INIT
    b.ne    .Ll1t_fail

    /* Rollback to 99 -> REORG */
    add     x0, sp, #32
    mov     x1, #99
    mov     x2, x20
    mov     x3, #9988
    mov     x4, #1800
    bl      SYM(mako_l1_head_observe)
    cmp     x0, #L1H_OBS_REORG
    b.ne    .Ll1t_fail

    /* 5. eth_getBlockByNumber JSON-RPC builder & parse back via mako_rpc_parse_req */
    mov     x0, #16                     /* "0x10" */
    mov     x1, #7                      /* id = 7 */
    add     x2, sp, #112
    mov     x3, #144
    bl      SYM(mako_l1_head_format_rpc_block_req)
    cmp     x0, #80
    b.ne    .Ll1t_fail
    /* Byte-compare against expected JSON-RPC request */
    mov     x8, #0
    ADR_PAGE(x9, L_l1t_rpc_exp)
    ADD_PAGEOFF(x9, L_l1t_rpc_exp)
    add     x10, sp, #112
.Ll1t_cmp:
    cmp     x8, #80
    b.hs    .Ll1t_rpc_parse
    ldrb    w11, [x10, x8]
    ldrb    w12, [x9, x8]
    cmp     w11, w12
    b.ne    .Ll1t_fail
    add     x8, x8, #1
    b       .Ll1t_cmp
.Ll1t_rpc_parse:
    add     x0, sp, #112
    mov     x1, #0
    mov     x2, #80
    add     x3, sp, #256
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Ll1t_fail

    mov     x0, #0
    b       .Ll1t_ret
.Ll1t_fail:
    mov     x0, #1
.Ll1t_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_l1_head_calc_and_tracker
