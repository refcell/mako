/* Native AArch64 unit, base-ref spec vector, and seeded fuzz tests for OP Stack Frame codec. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* Test 1: base-ref Frame vectors (roundtrip, too short, malicious len, invalid is_last, v0). */
FN_BEGIN mako_test_consensus_frame_vectors
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* in_frame=[sp,#16] (40B), out_frame=[sp,#64] (40B), payload=[sp,#112] (64B),
     * wire=[sp,#176] (128B), multi=[sp,#304] (256B), parsed=[sp,#560] (80B = 2*40B) */
    mov     x0, #-1
    stp     x0, x0, [sp, #(16 + FRAME_CHANNEL_ID)]
    add     x1, sp, #112
    str     x1, [sp, #(16 + FRAME_DATA_PTR)]
    mov     w2, #50
    str     w2, [sp, #(16 + FRAME_DATA_LEN)]
    mov     w2, #0xee
    strh    w2, [sp, #(16 + FRAME_NUMBER)]
    mov     w2, #1
    strb    w2, [sp, #(16 + FRAME_IS_LAST)]
    strb    wzr, [sp, #(16 + FRAME_PAD)]

    /* Fill 50 payload bytes with 0xDD (matching base-ref test_encode_frame_roundtrip). */
    mov     x3, #0
    mov     w4, #0xdd
.Lfv_fill:
    strb    w4, [x1, x3]
    add     x3, x3, #1
    cmp     x3, #50
    b.lo    .Lfv_fill

    /* Encode -> 73 bytes. */
    add     x0, sp, #176
    mov     x1, #128
    add     x2, sp, #16
    bl      SYM(mako_frame_encode)
    cmp     x0, #73
    b.ne    .Lfv_fail

    /* Decode -> 73 bytes, exact field match. */
    add     x0, sp, #64
    add     x1, sp, #176
    mov     x2, #73
    bl      SYM(mako_frame_decode)
    cmp     x0, #73
    b.ne    .Lfv_fail
    ldrh    w0, [sp, #(64 + FRAME_NUMBER)]
    cmp     w0, #0xee
    b.ne    .Lfv_fail
    ldr     w0, [sp, #(64 + FRAME_DATA_LEN)]
    cmp     w0, #50
    b.ne    .Lfv_fail
    ldrb    w0, [sp, #(64 + FRAME_IS_LAST)]
    cmp     w0, #1
    b.ne    .Lfv_fail
    ldr     x0, [sp, #(64 + FRAME_WIRE_LEN)]
    cmp     x0, #73
    b.ne    .Lfv_fail

    /* Data too short (22 bytes) -> MAKO_ERR_BOUNDS. */
    add     x0, sp, #64
    add     x1, sp, #176
    mov     x2, #22
    bl      SYM(mako_frame_decode)
    cmn     x0, #4
    b.ne    .Lfv_fail

    /* Malicious data_len = 51 in 73-byte buffer (leaves no is_last byte) -> MAKO_ERR_BOUNDS. */
    mov     w1, #51
    rev     w1, w1
    str     w1, [sp, #(176 + 18)]
    add     x0, sp, #64
    add     x1, sp, #176
    mov     x2, #73
    bl      SYM(mako_frame_decode)
    cmn     x0, #4
    b.ne    .Lfv_fail

    /* Restore data_len = 50, set invalid is_last = 2 -> MAKO_ERR_INVALID. */
    mov     w1, #50
    rev     w1, w1
    str     w1, [sp, #(176 + 18)]
    mov     w1, #2
    strb    w1, [sp, #(176 + 72)]
    add     x0, sp, #64
    add     x1, sp, #176
    mov     x2, #73
    bl      SYM(mako_frame_decode)
    cmn     x0, #1
    b.ne    .Lfv_fail

    /* Multi-frame v0 parse: version byte 0 + 2 frames (73B each = 147B total). */
    strb    wzr, [sp, #304]
    add     x0, sp, #305
    mov     x1, #128
    add     x2, sp, #16
    bl      SYM(mako_frame_encode)
    cmp     x0, #73
    b.ne    .Lfv_fail
    add     x0, sp, #378
    mov     x1, #128
    add     x2, sp, #16
    bl      SYM(mako_frame_encode)
    cmp     x0, #73
    b.ne    .Lfv_fail

    add     x0, sp, #560
    mov     x1, #2
    add     x2, sp, #304
    mov     x3, #147
    bl      SYM(mako_frame_parse_v0)
    cmp     x0, #2
    b.ne    .Lfv_fail

    /* Unsupported derivation version (0x01) -> MAKO_ERR_UNSUPPORTED (-16). */
    mov     w1, #1
    strb    w1, [sp, #304]
    add     x0, sp, #560
    mov     x1, #2
    add     x2, sp, #304
    mov     x3, #147
    bl      SYM(mako_frame_parse_v0)
    cmn     x0, #16
    b.ne    .Lfv_fail

    mov     x0, #0
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
.Lfv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_consensus_frame_vectors

/* Test 2: seeded fuzz over 1024 random frames verifying encode -> decode exact round-trip. */
FN_BEGIN mako_test_consensus_frame_fuzz
    sub     sp, sp, #560
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48](32B), in=[sp,#80](40B), out=[sp,#128](40B),
     * data=[sp,#176](160B), wire=[sp,#336](224B) */
    add     x0, sp, #48
    movz    x1, #0x4652
    movk    x1, #0x4d30, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #1024
.Lff_loop:
    cbz     x19, .Lff_ok
    sub     x19, x19, #1

    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(80 + FRAME_CHANNEL_ID)]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(80 + FRAME_CHANNEL_ID + 8)]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     w1, w0, #0xffff
    strh    w1, [sp, #(80 + FRAME_NUMBER)]
    lsr     x1, x0, #16
    and     x20, x1, #127               /* random data_len in 0..127 */
    str     w20, [sp, #(80 + FRAME_DATA_LEN)]
    lsr     x1, x0, #24
    and     w1, w1, #1
    strb    w1, [sp, #(80 + FRAME_IS_LAST)]
    strb    wzr, [sp, #(80 + FRAME_PAD)]
    add     x1, sp, #176
    str     x1, [sp, #(80 + FRAME_DATA_PTR)]

    /* Fill random payload bytes */
    mov     x21, #0
.Lff_fill:
    cmp     x21, x20
    b.hs    .Lff_enc
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #176
    strb    w0, [x1, x21]
    add     x21, x21, #1
    b       .Lff_fill

.Lff_enc:
    add     x0, sp, #336
    mov     x1, #224
    add     x2, sp, #80
    bl      SYM(mako_frame_encode)
    add     x22, x20, #MAKO_FRAME_OVERHEAD
    cmp     x0, x22
    b.ne    .Lff_fail

    add     x0, sp, #128
    add     x1, sp, #336
    mov     x2, x22
    bl      SYM(mako_frame_decode)
    cmp     x0, x22
    b.ne    .Lff_fail

    /* Compare channel_id, number, data_len, is_last, and every payload byte. */
    ldp     x0, x1, [sp, #(80 + FRAME_CHANNEL_ID)]
    ldp     x2, x3, [sp, #(128 + FRAME_CHANNEL_ID)]
    cmp     x0, x2
    b.ne    .Lff_fail
    cmp     x1, x3
    b.ne    .Lff_fail
    ldrh    w0, [sp, #(80 + FRAME_NUMBER)]
    ldrh    w1, [sp, #(128 + FRAME_NUMBER)]
    cmp     w0, w1
    b.ne    .Lff_fail
    ldr     w0, [sp, #(80 + FRAME_DATA_LEN)]
    ldr     w1, [sp, #(128 + FRAME_DATA_LEN)]
    cmp     w0, w1
    b.ne    .Lff_fail
    ldrb    w0, [sp, #(80 + FRAME_IS_LAST)]
    ldrb    w1, [sp, #(128 + FRAME_IS_LAST)]
    cmp     w0, w1
    b.ne    .Lff_fail

    ldr     x2, [sp, #(128 + FRAME_DATA_PTR)]
    add     x3, sp, #176
    mov     x21, #0
.Lff_cmp:
    cmp     x21, x20
    b.hs    .Lff_loop
    ldrb    w0, [x2, x21]
    ldrb    w1, [x3, x21]
    cmp     w0, w1
    b.ne    .Lff_fail
    add     x21, x21, #1
    b       .Lff_cmp

.Lff_ok:
    mov     x0, #0
    b       .Lff_done
.Lff_fail:
    mov     x0, #1
.Lff_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #560
    ret
FN_END mako_test_consensus_frame_fuzz
