/* Native AArch64 unit + fuzz tests for Stage 4 ChannelBank & Holocene ChannelAssembler. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_BSS
.p2align 4
L_cb_state:
    .space CB_SIZE

/* Test 1: Out-of-order assembly, duplicate/beyond-end rejection, timeout & FIFO size eviction. */
FN_BEGIN mako_test_consensus_channel_bank
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* frame=[sp,#32](40B), dummy_data=[sp,#80](32B) */
    ADR_PAGE(x19, L_cb_state)
    ADD_PAGEOFF(x19, L_cb_state)

    /* Init ChannelBank: max_size = 500 bytes, pre-Holocene (mode=0). */
    mov     x0, x19
    mov     x1, #500
    mov     x2, #0
    bl      SYM(mako_cb_init)
    cbnz    x0, .Lcbt_fail

    /* Prepare frame template: ch=A (id=1), data_len=10 -> frame_size = 210 bytes. */
    mov     x0, #1
    stp     x0, xzr, [sp, #(32 + FRAME_CHANNEL_ID)]
    add     x0, sp, #80
    str     x0, [sp, #(32 + FRAME_DATA_PTR)]
    mov     w0, #10
    str     w0, [sp, #(32 + FRAME_DATA_LEN)]
    strb    wzr, [sp, #(32 + FRAME_PAD)]

    /* Ingest Frame 1 (is_last=1) OUT OF ORDER first at L1 block 100! */
    mov     w0, #1
    strh    w0, [sp, #(32 + FRAME_NUMBER)]
    strb    w0, [sp, #(32 + FRAME_IS_LAST)]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #100
    mov     x3, #50
    bl      SYM(mako_cb_ingest_frame)
    cbnz    x0, .Lcbt_fail

    /* Duplicate Frame 1 -> ignored (total_size stays 210). */
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #100
    mov     x3, #50
    bl      SYM(mako_cb_ingest_frame)
    ldr     x0, [x19, #CB_TOTAL_SIZE]
    cmp     x0, #210
    b.ne    .Lcbt_fail

    /* Frame 2 (beyond end frame 1) -> ignored (total_size stays 210). */
    mov     w0, #2
    strh    w0, [sp, #(32 + FRAME_NUMBER)]
    strb    wzr, [sp, #(32 + FRAME_IS_LAST)]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #100
    mov     x3, #50
    bl      SYM(mako_cb_ingest_frame)
    ldr     x0, [x19, #CB_TOTAL_SIZE]
    cmp     x0, #210
    b.ne    .Lcbt_fail

    /* Channel A is NOT ready yet (missing frame 0) -> find_ready returns -13. */
    mov     x0, x19
    mov     x1, #100
    mov     x2, #50
    mov     x3, #1
    bl      SYM(mako_cb_find_ready)
    cmn     x0, #13
    b.ne    .Lcbt_fail

    /* Ingest Frame 0 of ch=A -> total_size = 420 <= 500, ch=A is NOW READY! */
    strh    wzr, [sp, #(32 + FRAME_NUMBER)]
    strb    wzr, [sp, #(32 + FRAME_IS_LAST)]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #101
    mov     x3, #50
    bl      SYM(mako_cb_ingest_frame)
    ldr     x0, [x19, #CB_TOTAL_SIZE]
    cmp     x0, #420
    b.ne    .Lcbt_fail

    mov     x0, x19
    mov     x1, #101
    mov     x2, #50
    mov     x3, #0                      /* pre-Canyon checks fifo[0] */
    bl      SYM(mako_cb_find_ready)
    cbnz    x0, .Lcbt_fail              /* ready at fifo index 0! */

    /* Ingest Frame 0 of ch=B (size=210 -> 420+210=630 > 500): FIFO evicts ch=A! */
    mov     x0, #2
    stp     x0, xzr, [sp, #(32 + FRAME_CHANNEL_ID)]
    mov     w0, #1
    strb    w0, [sp, #(32 + FRAME_IS_LAST)]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #102
    mov     x3, #50
    bl      SYM(mako_cb_ingest_frame)
    ldr     x0, [x19, #CB_COUNT]
    cmp     x0, #1
    b.ne    .Lcbt_fail
    ldr     x0, [x19, #CB_TOTAL_SIZE]
    cmp     x0, #210
    b.ne    .Lcbt_fail

    /* Timeout test: ch=B opened at 102, timeout=50 -> at L1 block 153 (102+50 < 153), pruned! */
    mov     x0, x19
    mov     x1, #153
    mov     x2, #50
    mov     x3, #1
    bl      SYM(mako_cb_find_ready)
    cmn     x0, #13
    b.ne    .Lcbt_fail
    ldr     x0, [x19, #CB_COUNT]
    cbnz    x0, .Lcbt_fail

    /* Holocene strict FIFO mode: out-of-order frame 1 dropped; frame 0 starts, frame 1 closes. */
    mov     x0, x19
    mov     x1, #1000
    mov     x2, #1                      /* holocene_mode = 1 */
    bl      SYM(mako_cb_init)
    mov     w0, #1
    strh    w0, [sp, #(32 + FRAME_NUMBER)]
    strb    w0, [sp, #(32 + FRAME_IS_LAST)]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #200
    mov     x3, #50
    bl      SYM(mako_cb_ingest_frame)
    ldr     x0, [x19, #CB_COUNT]
    cbnz    x0, .Lcbt_fail              /* frame 1 without frame 0 ignored in Holocene! */

    /* Frame 0 (is_last=0), then Frame 1 (is_last=1) -> ready! */
    strh    wzr, [sp, #(32 + FRAME_NUMBER)]
    strb    wzr, [sp, #(32 + FRAME_IS_LAST)]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #200
    mov     x3, #50
    bl      SYM(mako_cb_ingest_frame)
    mov     w0, #1
    strh    w0, [sp, #(32 + FRAME_NUMBER)]
    strb    w0, [sp, #(32 + FRAME_IS_LAST)]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #201
    mov     x3, #50
    bl      SYM(mako_cb_ingest_frame)
    mov     x0, x19
    mov     x1, #201
    mov     x2, #50
    mov     x3, #1
    bl      SYM(mako_cb_find_ready)
    cbnz    x0, .Lcbt_fail

    mov     x0, #0
    b       .Lcbt_done
.Lcbt_fail:
    mov     x0, #1
.Lcbt_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_test_consensus_channel_bank
