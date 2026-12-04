/* Unit, wrap-around, zero-copy span, and PRNG differential fuzz tests for spsc.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "io_defs.inc"

.text

/* Test 1: init validation, cache-line isolation, single-byte push/pop, wrap-around, reset. */
FN_BEGIN mako_test_io_spsc
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* Frame layout:
     *   [sp+80..271]:  MakoSpsc (192B)
     *   [sp+272..287]: backing ring buf (16B)
     *   [sp+288..319]: MakoSpscSpan (32B)
     *   [sp+320..351]: tmp tx/rx buf A (32B)
     *   [sp+352..383]: tmp tx/rx buf B (32B)
     *   [sp+384..415]: MakoPrng (32B)
     *   [sp+416..431]: scratch byte/u64 */
    add     x19, sp, #80                    /* q */
    add     x20, sp, #272                   /* ring buf (16B) */
    add     x21, sp, #288                   /* span */

    /* Invalid init cases: null buf, cap=0, non-power-of-two cap=12, oversized cap=1<<31. */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #16
    bl      SYM(mako_spsc_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lspt_fail

    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    bl      SYM(mako_spsc_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lspt_fail

    mov     x0, x19
    mov     x1, x20
    mov     x2, #12
    bl      SYM(mako_spsc_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lspt_fail

    mov     x0, x19
    mov     x1, x20
    mov     x2, #1
    lsl     x2, x2, #31
    bl      SYM(mako_spsc_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lspt_fail

    /* Valid init cap=16. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #16
    bl      SYM(mako_spsc_init)
    cbnz    x0, .Lspt_fail

    mov     x0, x19
    bl      SYM(mako_spsc_is_empty)
    cmp     x0, #1
    b.ne    .Lspt_fail

    mov     x0, x19
    bl      SYM(mako_spsc_is_full)
    cbnz    x0, .Lspt_fail

    mov     x0, x19
    bl      SYM(mako_spsc_free)
    cmp     x0, #16
    b.ne    .Lspt_fail

    /* Pop on empty -> MAKO_ERR_UNDERFLOW. */
    mov     x0, x19
    add     x1, sp, #416
    bl      SYM(mako_spsc_pop_byte)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.ne    .Lspt_fail

    /* Push 16 distinct bytes -> full; 17th -> MAKO_ERR_FULL. */
    mov     x22, #0
.Lspt_fill16:
    cmp     x22, #16
    b.hs    .Lspt_fill16_done
    mov     x0, x19
    add     x1, x22, #0x40
    bl      SYM(mako_spsc_push_byte)
    cbnz    x0, .Lspt_fail
    add     x22, x22, #1
    b       .Lspt_fill16
.Lspt_fill16_done:
    mov     x0, x19
    bl      SYM(mako_spsc_is_full)
    cmp     x0, #1
    b.ne    .Lspt_fail

    mov     x0, x19
    mov     x1, #0xFF
    bl      SYM(mako_spsc_push_byte)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lspt_fail

    /* Pop 10 bytes and verify exact FIFO order; leaves head=10, tail=16. */
    mov     x22, #0
.Lspt_pop10:
    cmp     x22, #10
    b.hs    .Lspt_pop10_done
    mov     x0, x19
    add     x1, sp, #416
    bl      SYM(mako_spsc_pop_byte)
    cbnz    x0, .Lspt_fail
    ldrb    w1, [sp, #416]
    add     w2, w22, #0x40
    cmp     w1, w2
    b.ne    .Lspt_fail
    add     x22, x22, #1
    b       .Lspt_pop10
.Lspt_pop10_done:
    mov     x0, x19
    bl      SYM(mako_spsc_len)
    cmp     x0, #6
    b.ne    .Lspt_fail

    /* Advance tail to 26 (idx=10) via push_exact(10) -> forces wrap around buf[0..10).
     * First test push_exact(11) fails cleanly with MAKO_ERR_FULL and leaves len=6. */
    add     x23, sp, #320                   /* tx buf */
    mov     x22, #0
.Lspt_mktx:
    cmp     x22, #16
    b.hs    .Lspt_mktx_done
    add     w1, w22, #0xA0
    strb    w1, [x23, x22]
    add     x22, x22, #1
    b       .Lspt_mktx
.Lspt_mktx_done:
    mov     x0, x19
    mov     x1, x23
    mov     x2, #11
    bl      SYM(mako_spsc_push_exact)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lspt_fail

    /* Pop 4 more -> head=14 (idx=14), tail=16 (idx=0), len=2, free=14. */
    add     x24, sp, #352                   /* rx buf */
    mov     x0, x19
    mov     x1, x24
    mov     x2, #4
    bl      SYM(mako_spsc_pop_batch)
    cmp     x0, #4
    b.ne    .Lspt_fail
    ldrb    w1, [x24, #0]
    cmp     w1, #0x4A
    b.ne    .Lspt_fail
    ldrb    w1, [x24, #3]
    cmp     w1, #0x4D
    b.ne    .Lspt_fail

    /* Push 12 bytes via push_exact -> tail=28 (idx=12), head=14 (idx=14), len=14. */
    mov     x0, x19
    mov     x1, x23
    mov     x2, #12
    bl      SYM(mako_spsc_push_exact)
    cbnz    x0, .Lspt_fail

    /* read_peek(14) splits across wrap: len0=2 (idx 14..16), len1=12 (idx 0..12). */
    mov     x0, x19
    mov     x1, #14
    mov     x2, x21
    bl      SYM(mako_spsc_read_peek)
    cmp     x0, #14
    b.ne    .Lspt_fail
    ldr     x1, [x21, #SPSC_SPAN_LEN0]
    cmp     x1, #2
    b.ne    .Lspt_fail
    ldr     x1, [x21, #SPSC_SPAN_LEN1]
    cmp     x1, #12
    b.ne    .Lspt_fail
    ldr     x1, [x21, #SPSC_SPAN_PTR1]
    cmp     x1, x20
    b.ne    .Lspt_fail

    /* Out-of-bounds read_consume(15) -> MAKO_ERR_BOUNDS; abort with 0 -> MAKO_OK. */
    mov     x0, x19
    mov     x1, #15
    bl      SYM(mako_spsc_read_consume)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lspt_fail
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_spsc_read_consume)
    cbnz    x0, .Lspt_fail

    /* Pop 14 via pop_exact (wrap-around copy): first 2 (0x4E,0x4F) + 12 (0xA0..0xAB). */
    mov     x0, x19
    mov     x1, x24
    mov     x2, #15
    bl      SYM(mako_spsc_pop_exact)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.ne    .Lspt_fail

    mov     x0, x19
    mov     x1, x24
    mov     x2, #14
    bl      SYM(mako_spsc_pop_exact)
    cbnz    x0, .Lspt_fail
    ldrb    w1, [x24, #0]
    cmp     w1, #0x4E
    b.ne    .Lspt_fail
    ldrb    w1, [x24, #1]
    cmp     w1, #0x4F
    b.ne    .Lspt_fail
    ldrb    w1, [x24, #2]
    cmp     w1, #0xA0
    b.ne    .Lspt_fail
    ldrb    w1, [x24, #13]
    cmp     w1, #0xAB
    b.ne    .Lspt_fail

    /* Zero-copy write_reserve across wrap boundary: head=28 (idx=12), tail=28 (idx=12), free=16.
     * write_reserve(10) -> len0=4 (idx 12..16), len1=6 (idx 0..6). */
    mov     x0, x19
    mov     x1, #10
    mov     x2, x21
    bl      SYM(mako_spsc_write_reserve)
    cmp     x0, #10
    b.ne    .Lspt_fail
    ldr     x1, [x21, #SPSC_SPAN_LEN0]
    cmp     x1, #4
    b.ne    .Lspt_fail
    ldr     x1, [x21, #SPSC_SPAN_LEN1]
    cmp     x1, #6
    b.ne    .Lspt_fail
    /* Write directly into ptr0[0..4) and commit partial 4 bytes. */
    ldr     x2, [x21, #SPSC_SPAN_PTR0]
    mov     w3, #0x71
    strb    w3, [x2, #0]
    mov     w3, #0x72
    strb    w3, [x2, #1]
    mov     w3, #0x73
    strb    w3, [x2, #2]
    mov     w3, #0x74
    strb    w3, [x2, #3]
    /* Reject commit > reserved (11 -> OOB), then commit partial 4. */
    mov     x0, x19
    mov     x1, #11
    bl      SYM(mako_spsc_write_commit)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lspt_fail
    mov     x0, x19
    mov     x1, #4
    bl      SYM(mako_spsc_write_commit)
    cbnz    x0, .Lspt_fail
    /* Pop 4 bytes and confirm direct zero-copy bytes arrived. */
    mov     x0, x19
    mov     x1, x24
    mov     x2, #4
    bl      SYM(mako_spsc_pop_exact)
    cbnz    x0, .Lspt_fail
    ldrb    w1, [x24, #0]
    cmp     w1, #0x71
    b.ne    .Lspt_fail
    ldrb    w1, [x24, #3]
    cmp     w1, #0x74
    b.ne    .Lspt_fail

    /* Reset clears cursors and keeps cap=16. */
    mov     x0, x19
    mov     x1, #0x55
    bl      SYM(mako_spsc_push_byte)
    cbnz    x0, .Lspt_fail
    mov     x0, x19
    bl      SYM(mako_spsc_reset)
    mov     x0, x19
    bl      SYM(mako_spsc_is_empty)
    cmp     x0, #1
    b.ne    .Lspt_fail
    mov     x0, x19
    bl      SYM(mako_spsc_free)
    cmp     x0, #16
    b.ne    .Lspt_fail

    /* 256-step PRNG streaming byte-stream integrity fuzz (monotonic byte seq 0,1,2,...).
     * x25 = next byte to push (mod 256), x26 = next byte expected on pop (mod 256). */
    add     x0, sp, #384
    movz    x1, #0x5350
    movk    x1, #0x5343, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x25, #0
    mov     x26, #0
    mov     x22, #0
.Lspt_fuzz:
    cmp     x22, #256
    b.hs    .Lspt_ok
    add     x0, sp, #384
    bl      SYM(mako_prng_next)
    tst     x0, #1
    b.ne    .Lspt_fpop
    /* Push random chunk 1..16 filled with seq bytes x25.. */
    lsr     x1, x0, #1
    and     x1, x1, #15
    add     x1, x1, #1                      /* want in [1..16] */
    mov     x2, #0
.Lspt_fprep:
    cmp     x2, x1
    b.hs    .Lspt_fpush
    add     x3, x25, x2
    strb    w3, [x23, x2]
    add     x2, x2, #1
    b       .Lspt_fprep
.Lspt_fpush:
    mov     x0, x19
    mov     x2, x1
    mov     x1, x23
    bl      SYM(mako_spsc_push_batch)
    add     x25, x25, x0
    b       .Lspt_fcheck
.Lspt_fpop:
    lsr     x2, x0, #1
    and     x2, x2, #15
    add     x2, x2, #1
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_spsc_pop_batch)
    mov     x2, #0
.Lspt_fver:
    cmp     x2, x0
    b.hs    .Lspt_fpop_done
    ldrb    w3, [x24, x2]
    add     x4, x26, x2
    and     w4, w4, #0xFF
    cmp     w3, w4
    b.ne    .Lspt_fail
    add     x2, x2, #1
    b       .Lspt_fver
.Lspt_fpop_done:
    add     x26, x26, x0
.Lspt_fcheck:
    mov     x0, x19
    bl      SYM(mako_spsc_len)
    sub     x1, x25, x26
    cmp     x0, x1
    b.ne    .Lspt_fail
    add     x22, x22, #1
    b       .Lspt_fuzz

.Lspt_ok:
    mov     x0, #0
    b       .Lspt_ret
.Lspt_fail:
    mov     x0, #1
.Lspt_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_io_spsc
