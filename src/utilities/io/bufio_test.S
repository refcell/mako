/* Native AArch64 tests for zero-alloc buffered stream I/O (src/utilities/io/bufio.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "io_defs.inc"

.text

/* Mock IoVtable read context (40 bytes):
 *   [0]: src_ptr, [8]: src_len, [16]: pos, [24]: max_chunk, [32]: calls */
.Lbt_mock_read:
    ldr     x3, [x0, #8]                    /* src_len */
    ldr     x4, [x0, #16]                   /* pos */
    ldr     x5, [x0, #24]                   /* max_chunk */
    ldr     x6, [x0, #32]                   /* calls */
    add     x6, x6, #1
    str     x6, [x0, #32]
    cmp     x4, x3
    b.hs    .Lbt_mr_eof
    sub     x7, x3, x4                      /* rem */
    cmp     x2, x7
    csel    x2, x2, x7, lo
    cmp     x2, x5
    csel    x2, x2, x5, lo                  /* n = min(len, rem, max_chunk) */
    ldr     x8, [x0, #0]
    add     x8, x8, x4
    mov     x9, #0
.Lbt_mr_cp:
    cmp     x9, x2
    b.hs    .Lbt_mr_done
    ldrb    w10, [x8, x9]
    strb    w10, [x1, x9]
    add     x9, x9, #1
    b       .Lbt_mr_cp
.Lbt_mr_done:
    add     x4, x4, x2
    str     x4, [x0, #16]
    mov     x0, x2
    ret
.Lbt_mr_eof:
    mov     x0, #0
    ret

/* Mock IoVtable write context (40 bytes):
 *   [0]: dst_ptr, [8]: dst_cap, [16]: pos, [24]: max_chunk, [32]: calls */
.Lbt_mock_write:
    ldr     x3, [x0, #8]                    /* dst_cap */
    ldr     x4, [x0, #16]                   /* pos */
    ldr     x5, [x0, #24]                   /* max_chunk */
    ldr     x6, [x0, #32]                   /* calls */
    add     x6, x6, #1
    str     x6, [x0, #32]
    cmp     x4, x3
    b.hs    .Lbt_mw_zero
    sub     x7, x3, x4                      /* rem */
    cmp     x2, x7
    csel    x2, x2, x7, lo
    cmp     x2, x5
    csel    x2, x2, x5, lo                  /* n = min(len, rem, max_chunk) */
    ldr     x8, [x0, #0]
    add     x8, x8, x4
    mov     x9, #0
.Lbt_mw_cp:
    cmp     x9, x2
    b.hs    .Lbt_mw_done
    ldrb    w10, [x1, x9]
    strb    w10, [x8, x9]
    add     x9, x9, #1
    b       .Lbt_mw_cp
.Lbt_mw_done:
    add     x4, x4, x2
    str     x4, [x0, #16]
    mov     x0, x2
    ret
.Lbt_mw_zero:
    mov     x0, #0
    ret

/* i64 mako_test_io_bufio(void) -> 0 on pass. */
FN_BEGIN mako_test_io_bufio
    sub     sp, sp, #640
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Layout on stack:
     *   [sp,#32..95]:   IoVtable (64B)
     *   [sp,#96..135]:  mock_ctx (40B)
     *   [sp,#144..191]: MakoBufReader (48B)
     *   [sp,#192..231]: MakoBufWriter (40B)
     *   [sp,#240..255]: u64 out_len
     *   [sp,#256..271]: internal tiny buf (16B)
     *   [sp,#272..399]: out_line / out_sink (128B)
     *   [sp,#400..527]: dst_buf (128B) */

    /* 1. Test mako_bufr_read_line across short 3-byte reads (3 lines: 2 LF + 1 EOF tail). */
    ADR_PAGE(x0, .Lbt_lines_data)
    ADD_PAGEOFF(x0, .Lbt_lines_data)
    str     x0, [sp, #96]                   /* src_ptr */
    mov     x1, #22
    str     x1, [sp, #104]                  /* src_len */
    str     xzr, [sp, #112]                 /* pos = 0 */
    mov     x1, #3
    str     x1, [sp, #120]                  /* max_chunk = 3 */
    str     xzr, [sp, #128]                 /* calls = 0 */

    add     x0, sp, #96
    str     x0, [sp, #(32 + IO_VT_CTX)]
    ADR_PAGE(x1, .Lbt_mock_read)
    ADD_PAGEOFF(x1, .Lbt_mock_read)
    str     x1, [sp, #(32 + IO_VT_READ)]
    ADR_PAGE(x1, .Lbt_mock_write)
    ADD_PAGEOFF(x1, .Lbt_mock_write)
    str     x1, [sp, #(32 + IO_VT_WRITE)]

    add     x0, sp, #144
    add     x1, sp, #32
    add     x2, sp, #256
    mov     x3, #8                          /* tiny 8B reader buffer */
    bl      SYM(mako_bufr_init)
    cbnz    x0, .Lbt_fail

    /* Line 1: "alpha\n" (6 bytes). */
    add     x0, sp, #144
    add     x1, sp, #272
    mov     x2, #64
    add     x3, sp, #240
    mov     x4, #32
    bl      SYM(mako_bufr_read_line)
    cbnz    x0, .Lbt_fail
    ldr     x1, [sp, #240]
    cmp     x1, #6
    b.ne    .Lbt_fail
    ldrb    w1, [sp, #272]
    cmp     w1, #'a'
    b.ne    .Lbt_fail
    ldrb    w1, [sp, #277]
    cmp     w1, #0x0a
    b.ne    .Lbt_fail

    /* Line 2: "beta-long\n" (10 bytes, exceeds 8B reader buffer!). */
    add     x0, sp, #144
    add     x1, sp, #272
    mov     x2, #64
    add     x3, sp, #240
    mov     x4, #32
    bl      SYM(mako_bufr_read_line)
    cbnz    x0, .Lbt_fail
    ldr     x1, [sp, #240]
    cmp     x1, #10
    b.ne    .Lbt_fail
    ldrb    w1, [sp, #272]
    cmp     w1, #'b'
    b.ne    .Lbt_fail
    ldrb    w1, [sp, #281]
    cmp     w1, #0x0a
    b.ne    .Lbt_fail

    /* Line 3: "tail00" (6 bytes, no trailing LF -> returns OK with 6 bytes). */
    add     x0, sp, #144
    add     x1, sp, #272
    mov     x2, #64
    add     x3, sp, #240
    mov     x4, #32
    bl      SYM(mako_bufr_read_line)
    cbnz    x0, .Lbt_fail
    ldr     x1, [sp, #240]
    cmp     x1, #6
    b.ne    .Lbt_fail

    /* Line 4: clean EOF -> MAKO_ERR_NOT_FOUND. */
    add     x0, sp, #144
    add     x1, sp, #272
    mov     x2, #64
    add     x3, sp, #240
    mov     x4, #32
    bl      SYM(mako_bufr_read_line)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lbt_fail

    /* 2. Test mako_bufr_read_exact across 5-byte chunks + unexpected EOF rejection. */
    str     xzr, [sp, #112]                 /* reset mock pos = 0 */
    mov     x1, #5
    str     x1, [sp, #120]                  /* max_chunk = 5 */
    add     x0, sp, #144
    add     x1, sp, #32
    add     x2, sp, #256
    mov     x3, #8
    bl      SYM(mako_bufr_init)
    cbnz    x0, .Lbt_fail

    add     x0, sp, #144
    add     x1, sp, #272
    mov     x2, #22
    mov     x3, #32
    bl      SYM(mako_bufr_read_exact)
    cbnz    x0, .Lbt_fail
    ldrb    w1, [sp, #272]
    cmp     w1, #'a'
    b.ne    .Lbt_fail
    ldrb    w1, [sp, #(272 + 21)]
    cmp     w1, #'0'
    b.ne    .Lbt_fail

    /* Next read_exact(1) at EOF must return MAKO_ERR_IO. */
    add     x0, sp, #144
    add     x1, sp, #272
    mov     x2, #1
    mov     x3, #8
    bl      SYM(mako_bufr_read_exact)
    cmp     x0, #MAKO_ERR_IO
    b.ne    .Lbt_fail

    /* 3. Test mako_bufw_write batching, flush, and bypass on >=cap writes with 4B short writes. */
    add     x0, sp, #400
    str     x0, [sp, #96]                   /* dst_ptr */
    mov     x1, #128
    str     x1, [sp, #104]                  /* dst_cap */
    str     xzr, [sp, #112]                 /* pos = 0 */
    mov     x1, #4
    str     x1, [sp, #120]                  /* max_chunk = 4 */
    str     xzr, [sp, #128]                 /* calls = 0 */

    add     x0, sp, #192
    add     x1, sp, #32
    add     x2, sp, #256
    mov     x3, #12                         /* 12B writer buffer */
    bl      SYM(mako_bufw_init)
    cbnz    x0, .Lbt_fail

    /* Small write of 5B: buffered only, 0 underlying write calls! */
    add     x0, sp, #192
    ADR_PAGE(x1, .Lbt_lines_data)
    ADD_PAGEOFF(x1, .Lbt_lines_data)
    mov     x2, #5
    mov     x3, #16
    bl      SYM(mako_bufw_write)
    cbnz    x0, .Lbt_fail
    ldr     x1, [sp, #128]
    cbnz    x1, .Lbt_fail                   /* must still be 0 calls */

    /* Large write of 17B (>= 12B cap): flushes 5B then bypass-writes 17B directly! */
    add     x0, sp, #192
    ADR_PAGE(x1, .Lbt_lines_data)
    ADD_PAGEOFF(x1, .Lbt_lines_data)
    add     x1, x1, #5
    mov     x2, #17
    mov     x3, #16
    bl      SYM(mako_bufw_write)
    cbnz    x0, .Lbt_fail

    /* Verify all 22 bytes landed intact in dst_buf and written == 22. */
    ldr     x1, [sp, #112]
    cmp     x1, #22
    b.ne    .Lbt_fail
    ldr     x1, [sp, #(192 + BUFW_WRITTEN)]
    cmp     x1, #22
    b.ne    .Lbt_fail
    ldrb    w1, [sp, #400]
    cmp     w1, #'a'
    b.ne    .Lbt_fail
    ldrb    w1, [sp, #(400 + 21)]
    cmp     w1, #'0'
    b.ne    .Lbt_fail

    /* 4. Write-zero stall check: sink at capacity -> MAKO_ERR_IO. */
    mov     x1, #0
    str     x1, [sp, #104]                  /* dst_cap = 0 -> mock returns 0 */
    add     x0, sp, #32
    ADR_PAGE(x1, .Lbt_lines_data)
    ADD_PAGEOFF(x1, .Lbt_lines_data)
    mov     x2, #4
    mov     x3, #8
    bl      SYM(mako_bufio_write_all)
    cmp     x0, #MAKO_ERR_IO
    b.ne    .Lbt_fail

    mov     x0, #0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #640
    ret
.Lbt_fail:
    MAKO_TRAP
FN_END mako_test_io_bufio

SECTION_RODATA
.Lbt_lines_data:
    .ascii "alpha\nbeta-long\ntail00"
