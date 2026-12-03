/* Native AArch64 unit, wraparound, OS kqueue, and seeded fuzz tests for utilities/io. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "io_defs.inc"

SECTION_RODATA
L_ring_msg:  .ascii "base-l2-200ms!!"

/* Mock IoVtable callbacks for unit testing dispatcher routing. */
FN_LOCAL L_mock_clock
    ldr     x0, [x0]
    ret

FN_LOCAL L_mock_rw
    add     x0, x2, #100
    ret

FN_LOCAL L_mock_net
    add     x0, x1, x3
    ret

/* Test 1: IoVtable null safety, dispatch routing, and OS init + kqueue/close smoke check. */
FN_BEGIN mako_test_io_vtable_and_kqueue
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    /* vt=[sp,#16..79], ctx_val=[sp,#80] */
    mov     x0, #12345
    str     x0, [sp, #80]

    /* Zero vtable: all slots return 0 (clock) or MAKO_ERR_UNSUPPORTED. */
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]

    add     x0, sp, #16
    bl      SYM(mako_io_clock_ns)
    cbnz    x0, .Liot_fail

    add     x0, sp, #16
    mov     x1, sp
    mov     x2, #4
    bl      SYM(mako_io_write)
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.ne    .Liot_fail

    add     x0, sp, #16
    mov     x1, #7
    mov     x2, sp
    mov     x3, #8
    bl      SYM(mako_io_net_send)
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.ne    .Liot_fail

    /* Populate mock callbacks and verify ctx + args pass through. */
    add     x0, sp, #80
    str     x0, [sp, #16 + IO_VT_CTX]
    ADR_PAGE(x1, L_mock_clock)
    ADD_PAGEOFF(x1, L_mock_clock)
    str     x1, [sp, #16 + IO_VT_CLOCK_NS]
    ADR_PAGE(x1, L_mock_rw)
    ADD_PAGEOFF(x1, L_mock_rw)
    str     x1, [sp, #16 + IO_VT_WRITE]
    str     x1, [sp, #16 + IO_VT_READ]
    ADR_PAGE(x1, L_mock_net)
    ADD_PAGEOFF(x1, L_mock_net)
    str     x1, [sp, #16 + IO_VT_NET_SEND]
    str     x1, [sp, #16 + IO_VT_NET_RECV]
    str     x1, [sp, #16 + IO_VT_DISK_READ]
    str     x1, [sp, #16 + IO_VT_DISK_WRITE]

    add     x0, sp, #16
    bl      SYM(mako_io_clock_ns)
    mov     x1, #12345
    cmp     x0, x1
    b.ne    .Liot_fail

    add     x0, sp, #16
    mov     x1, sp
    mov     x2, #42
    bl      SYM(mako_io_write)
    cmp     x0, #142
    b.ne    .Liot_fail

    add     x0, sp, #16
    mov     x1, #7
    mov     x2, sp
    mov     x3, #9
    bl      SYM(mako_io_net_send)
    cmp     x0, #16
    b.ne    .Liot_fail

    /* OS vtable init + live monotonic clock check. */
    add     x0, sp, #16
    mov     x1, #1
    bl      SYM(mako_io_vtable_init_os)
    add     x0, sp, #16
    bl      SYM(mako_io_clock_ns)
    cbz     x0, .Liot_fail

    /* Live kqueue() + close() OS shim smoke test. */
    bl      SYM(mako_os_kqueue)
    cmp     x0, #0
    b.lt    .Liot_fail
    bl      SYM(mako_os_close)
    cbnz    x0, .Liot_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #112
    ret
.Liot_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_io_vtable_and_kqueue

/* Test 2: Ring buffer init validation, push/pop wraparound, full/empty bounds. */
FN_BEGIN mako_test_io_ring_wraparound
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* ring=[sp,#16..47], backing=[sp,#48..63] (cap=16), out=[sp,#64..95] */

    /* Reject non-power-of-two and zero capacities. */
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #0
    bl      SYM(mako_ring_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lrt_fail

    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #12
    bl      SYM(mako_ring_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lrt_fail

    /* Valid init cap=16. */
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #16
    bl      SYM(mako_ring_init)
    cbnz    x0, .Lrt_fail

    /* Pop from empty -> UNDERFLOW. */
    add     x0, sp, #16
    add     x1, sp, #64
    bl      SYM(mako_ring_pop_byte)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.ne    .Lrt_fail

    /* Push 10 bytes, pop 6 bytes -> head=6, tail=10, len=4, free=12. */
    add     x0, sp, #16
    ADR_PAGE(x1, L_ring_msg)
    ADD_PAGEOFF(x1, L_ring_msg)
    mov     x2, #10
    bl      SYM(mako_ring_push)
    cmp     x0, #10
    b.ne    .Lrt_fail

    add     x0, sp, #16
    add     x1, sp, #64
    mov     x2, #6
    bl      SYM(mako_ring_pop)
    cmp     x0, #6
    b.ne    .Lrt_fail

    /* Push 15 bytes when free=12 -> wraps around, clamps to 12, fills ring! */
    add     x0, sp, #16
    ADR_PAGE(x1, L_ring_msg)
    ADD_PAGEOFF(x1, L_ring_msg)
    mov     x2, #15
    bl      SYM(mako_ring_push)
    cmp     x0, #12
    b.ne    .Lrt_fail

    /* Push 1 more byte -> FULL. */
    add     x0, sp, #16
    mov     x1, #0x5a
    bl      SYM(mako_ring_push_byte)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lrt_fail

    /* Check len==16 and free==0. */
    add     x0, sp, #16
    bl      SYM(mako_ring_len)
    cmp     x0, #16
    b.ne    .Lrt_fail
    add     x0, sp, #16
    bl      SYM(mako_ring_free)
    cbnz    x0, .Lrt_fail

    /* Pop all 16 bytes across wrap boundary and verify exact FIFO bytes! */
    add     x0, sp, #16
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_ring_pop)
    cmp     x0, #16
    b.ne    .Lrt_fail

    /* Bytes 0..3 must match L_ring_msg[6..9], bytes 4..15 match L_ring_msg[0..11]. */
    ADR_PAGE(x2, L_ring_msg)
    ADD_PAGEOFF(x2, L_ring_msg)
    ldrb    w3, [sp, #64]
    ldrb    w4, [x2, #6]
    cmp     w3, w4
    b.ne    .Lrt_fail
    ldrb    w3, [sp, #68]
    ldrb    w4, [x2, #0]
    cmp     w3, w4
    b.ne    .Lrt_fail
    ldrb    w3, [sp, #79]
    ldrb    w4, [x2, #11]
    cmp     w3, w4
    b.ne    .Lrt_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #144
    ret
.Lrt_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_io_ring_wraparound

/* Test 3: Seeded 4096-step FIFO fuzz verifying exact monotonic byte stream across wraparound. */
FN_BEGIN mako_test_io_ring_fuzz
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* prng=[sp,#64..95], ring=[sp,#96..127], backing=[sp,#128..191] (cap=64), tmp=[sp,#192..223] */

    add     x0, sp, #64
    movz    x1, #0xbeef
    movk    x1, #0x51a0, lsl #16
    bl      SYM(mako_prng_seed)

    add     x0, sp, #96
    add     x1, sp, #128
    mov     x2, #64
    bl      SYM(mako_ring_init)
    cbnz    x0, .Lrf_fail

    mov     x19, #4096                  /* iterations */
    mov     x20, #0                     /* next pushed byte seq */
    mov     x21, #0                     /* next popped byte seq */
.Lrf_loop:
    cbz     x19, .Lrf_ok
    sub     x19, x19, #1

    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x22, x0
    and     x23, x22, #15               /* chunk = 0..15 */
    tbnz    x22, #4, .Lrf_do_pop

    /* Prepare chunk bytes starting at x20 in tmp=[sp,#192]. */
    mov     x24, #0
.Lrf_fill:
    cmp     x24, x23
    b.hs    .Lrf_push
    add     x1, x20, x24
    add     x2, sp, #192
    strb    w1, [x2, x24]
    add     x24, x24, #1
    b       .Lrf_fill
.Lrf_push:
    add     x0, sp, #96
    add     x1, sp, #192
    mov     x2, x23
    bl      SYM(mako_ring_push)
    add     x20, x20, x0
    b       .Lrf_check_inv

.Lrf_do_pop:
    add     x0, sp, #96
    add     x1, sp, #192
    mov     x2, x23
    bl      SYM(mako_ring_pop)
    mov     x24, #0
.Lrf_verify_pop:
    cmp     x24, x0
    b.hs    .Lrf_pop_done
    add     x2, sp, #192
    ldrb    w3, [x2, x24]
    add     x4, x21, x24
    and     x4, x4, #0xff
    cmp     w3, w4
    b.ne    .Lrf_fail
    add     x24, x24, #1
    b       .Lrf_verify_pop
.Lrf_pop_done:
    add     x21, x21, x0

.Lrf_check_inv:
    add     x0, sp, #96
    bl      SYM(mako_ring_len)
    sub     x1, x20, x21
    cmp     x0, x1
    b.ne    .Lrf_fail
    cmp     x0, #64
    b.hi    .Lrf_fail
    b       .Lrf_loop

.Lrf_ok:
    mov     x0, #0
    b       .Lrf_done
.Lrf_fail:
    mov     x0, #1
.Lrf_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_test_io_ring_fuzz
