/* Native AArch64 unit, edge-case, and seeded fuzz tests for uvarint & SpanBatchBits. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* Test 1: uvarint boundary vectors (0, 127, 128, UINT64_MAX, non-minimal, overflow) + fuzz. */
FN_BEGIN mako_test_consensus_uvarint_fuzz
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32](32B), enc=[sp,#64](16B), out_val=[sp,#80](8B), bad=[sp,#96](16B) */

    /* Edge case: val = 0 -> [0x00], 1 byte */
    add     x0, sp, #64
    mov     x1, #16
    mov     x2, #0
    bl      SYM(mako_uvarint_encode)
    cmp     x0, #1
    b.ne    .Luvf_fail
    ldrb    w0, [sp, #64]
    cbnz    w0, .Luvf_fail
    add     x0, sp, #80
    add     x1, sp, #64
    mov     x2, #1
    bl      SYM(mako_uvarint_decode)
    cmp     x0, #1
    b.ne    .Luvf_fail
    ldr     x0, [sp, #80]
    cbnz    x0, .Luvf_fail

    /* Edge case: val = UINT64_MAX -> 10 bytes, last byte = 0x01 */
    add     x0, sp, #64
    mov     x1, #16
    mov     x2, #-1
    bl      SYM(mako_uvarint_encode)
    cmp     x0, #10
    b.ne    .Luvf_fail
    add     x0, sp, #80
    add     x1, sp, #64
    mov     x2, #10
    bl      SYM(mako_uvarint_decode)
    cmp     x0, #10
    b.ne    .Luvf_fail
    ldr     x0, [sp, #80]
    cmn     x0, #1
    b.ne    .Luvf_fail

    /* Overflow on 10th byte = 0x02 -> MAKO_ERR_OVERFLOW (-2) */
    mov     w1, #2
    strb    w1, [sp, #(64 + 9)]
    add     x0, sp, #80
    add     x1, sp, #64
    mov     x2, #10
    bl      SYM(mako_uvarint_decode)
    cmn     x0, #2
    b.ne    .Luvf_fail

    /* Non-minimal encoding [0x80, 0x00] -> MAKO_ERR_INVALID (-1) */
    mov     w1, #0x80
    strb    w1, [sp, #96]
    strb    wzr, [sp, #97]
    add     x0, sp, #80
    add     x1, sp, #96
    mov     x2, #2
    bl      SYM(mako_uvarint_decode)
    cmn     x0, #1
    b.ne    .Luvf_fail

    /* Seeded fuzz: 2048 random u64 values (including shifted bit-widths) round-trip. */
    add     x0, sp, #32
    movz    x1, #0x5556
    movk    x1, #0x4152, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #2048
.Luvf_loop:
    cbz     x19, .Luvf_ok
    sub     x19, x19, #1
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    /* Vary bit-width across 0..63 so all 1..10 byte lengths are fuzzed evenly. */
    and     x1, x19, #63
    lsr     x20, x0, x1
    add     x0, sp, #64
    mov     x1, #16
    mov     x2, x20
    bl      SYM(mako_uvarint_encode)
    cmp     x0, #1
    b.lt    .Luvf_fail
    cmp     x0, #10
    b.gt    .Luvf_fail
    mov     x2, x0
    str     x2, [sp, #112]
    add     x0, sp, #80
    add     x1, sp, #64
    bl      SYM(mako_uvarint_decode)
    ldr     x2, [sp, #112]
    cmp     x0, x2
    b.ne    .Luvf_fail
    ldr     x0, [sp, #80]
    cmp     x0, x20
    b.ne    .Luvf_fail
    b       .Luvf_loop

.Luvf_ok:
    mov     x0, #0
    b       .Luvf_done
.Luvf_fail:
    mov     x0, #1
.Luvf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_consensus_uvarint_fuzz

/* Test 2: SpanBatchBits BE bit get/set, left-padding validation, and popcount. */
FN_BEGIN mako_test_consensus_span_bits
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    /* bits=[sp,#16](16B) */
    stp     xzr, xzr, [sp, #16]

    /* bit_length = 10 -> byte_len = 2 */
    mov     x0, #10
    bl      SYM(mako_span_bits_byte_len)
    cmp     x0, #2
    b.ne    .Lsbt_fail

    /* Set bits 0, 7, 8, 9 in 2-byte BE bitlist -> bytes [0x03, 0x81] */
    add     x0, sp, #16
    mov     x1, #2
    mov     x2, #0
    mov     x3, #1
    bl      SYM(mako_span_bits_set)
    cbnz    x0, .Lsbt_fail

    add     x0, sp, #16
    mov     x1, #2
    mov     x2, #7
    mov     x3, #1
    bl      SYM(mako_span_bits_set)
    cbnz    x0, .Lsbt_fail

    add     x0, sp, #16
    mov     x1, #2
    mov     x2, #8
    mov     x3, #1
    bl      SYM(mako_span_bits_set)
    cbnz    x0, .Lsbt_fail

    add     x0, sp, #16
    mov     x1, #2
    mov     x2, #9
    mov     x3, #1
    bl      SYM(mako_span_bits_set)
    cbnz    x0, .Lsbt_fail

    ldrb    w0, [sp, #16]
    cmp     w0, #0x03
    b.ne    .Lsbt_fail
    ldrb    w0, [sp, #17]
    cmp     w0, #0x81
    b.ne    .Lsbt_fail

    /* Validate passes for bit_length=10, fails for bit_length=9 (bit 9 is set!). */
    add     x0, sp, #16
    mov     x1, #2
    mov     x2, #10
    bl      SYM(mako_span_bits_validate)
    cbnz    x0, .Lsbt_fail

    add     x0, sp, #16
    mov     x1, #2
    mov     x2, #9
    bl      SYM(mako_span_bits_validate)
    cmn     x0, #1
    b.ne    .Lsbt_fail

    /* Popcount must be 4. */
    add     x0, sp, #16
    mov     x1, #2
    bl      SYM(mako_span_bits_popcount)
    cmp     x0, #4
    b.ne    .Lsbt_fail

    /* Get bit 9 == 1, bit 1 == 0, bit 16 == MAKO_ERR_BOUNDS. */
    add     x0, sp, #16
    mov     x1, #2
    mov     x2, #9
    bl      SYM(mako_span_bits_get)
    cmp     x0, #1
    b.ne    .Lsbt_fail

    add     x0, sp, #16
    mov     x1, #2
    mov     x2, #1
    bl      SYM(mako_span_bits_get)
    cbnz    x0, .Lsbt_fail

    add     x0, sp, #16
    mov     x1, #2
    mov     x2, #16
    bl      SYM(mako_span_bits_get)
    cmn     x0, #4
    b.ne    .Lsbt_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #64
    ret
.Lsbt_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_consensus_span_bits
