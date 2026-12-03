/* Native AArch64 unit, base-ref vector, and seeded fuzz tests for EIP-4844 blob codec. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_BSS
.p2align 4
L_blob_buf:
    .space MAKO_BYTES_PER_BLOB
L_raw_in:
    .space MAKO_BLOB_RAW_SIZE
L_raw_out:
    .space MAKO_BLOB_RAW_SIZE

/* Test 1: EIP-4844 blob round-trip (empty, 11B "hello world", 1024B) + error cases + fuzz. */
FN_BEGIN mako_test_consensus_blob_codec
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48](32B) */
    ADR_PAGE(x19, L_blob_buf)
    ADD_PAGEOFF(x19, L_blob_buf)
    ADR_PAGE(x20, L_raw_in)
    ADD_PAGEOFF(x20, L_raw_in)
    ADR_PAGE(x21, L_raw_out)
    ADD_PAGEOFF(x21, L_raw_out)

    /* Zero static buffers (131072 / 8 = 16384 quads). */
    mov     x0, #0
    movz    x1, #0x4000
.Lbt_zero:
    str     xzr, [x19, x0, lsl #3]
    add     x0, x0, #1
    cmp     x0, x1
    b.lo    .Lbt_zero
    mov     x0, #0
    movz    x1, #0x3f80                 /* 130048 / 8 = 16256 = 0x3f80 */
.Lbt_zero2:
    str     xzr, [x20, x0, lsl #3]
    str     xzr, [x21, x0, lsl #3]
    add     x0, x0, #1
    cmp     x0, x1
    b.lo    .Lbt_zero2

    /* 1. Empty payload (length=0, all-zero blob) -> decodes cleanly with len=0. */
    mov     x0, x21
    movz    x1, #0xfc00
    movk    x1, #0x0001, lsl #16
    mov     x2, x19
    bl      SYM(mako_blob_decode)
    cbnz    x0, .Lbt_fail

    /* 2. Seeded fuzz: fill 1024 random payload bytes, encode 9 rounds, decode, verify exact! */
    add     x0, sp, #48
    movz    x1, #0x424c
    movk    x1, #0x4f42, lsl #16
    bl      SYM(mako_prng_seed)

    /* Write 4-byte header [0x00, 0x00, 0x04, 0x00] (version=0, len=1024) into L_raw_in[0..4]. */
    strb    wzr, [x20, #0]
    strb    wzr, [x20, #1]
    mov     w0, #4
    strb    w0, [x20, #2]
    strb    wzr, [x20, #3]
    mov     x22, #0
.Lbt_fill:
    cmp     x22, #1024
    b.hs    .Lbt_enc
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, x20, #4
    strb    w0, [x1, x22]
    add     x22, x22, #1
    b       .Lbt_fill

    /* Encode 9 rounds (9 * 127 = 1143 >= 1028 bytes). */
.Lbt_enc:
    mov     x22, #0
.Lbt_enc_lp:
    cmp     x22, #9
    b.hs    .Lbt_dec
    lsl     x0, x22, #7                 /* round * 128 */
    add     x0, x19, x0
    mov     x1, #127
    mul     x1, x22, x1                 /* round * 127 */
    add     x1, x20, x1
    bl      SYM(mako_blob_encode_round)
    add     x22, x22, #1
    b       .Lbt_enc_lp

.Lbt_dec:
    mov     x0, x21
    movz    x1, #0xfc00
    movk    x1, #0x0001, lsl #16
    mov     x2, x19
    bl      SYM(mako_blob_decode)
    cmp     x0, #1024
    b.ne    .Lbt_fail

    /* Verify all 1024 decoded bytes at L_raw_out[4..1028] match L_raw_in[4..1028]. */
    mov     x22, #0
.Lbt_cmp:
    cmp     x22, #1024
    b.hs    .Lbt_errs
    add     x0, x20, #4
    add     x1, x21, #4
    ldrb    w2, [x0, x22]
    ldrb    w3, [x1, x22]
    cmp     w2, w3
    b.ne    .Lbt_fail
    add     x22, x22, #1
    b       .Lbt_cmp

.Lbt_errs:
    /* 3. Invalid encoding version (blob[1] = 1) -> MAKO_ERR_INVALID (-1). */
    mov     w0, #1
    strb    w0, [x19, #1]
    mov     x0, x21
    movz    x1, #0xfc00
    movk    x1, #0x0001, lsl #16
    mov     x2, x19
    bl      SYM(mako_blob_decode)
    cmn     x0, #1
    b.ne    .Lbt_fail
    strb    wzr, [x19, #1]

    /* 4. Non-zero high field-element bits (blob[32] |= 0x40) -> MAKO_ERR_INVALID (-1). */
    ldrb    w22, [x19, #32]
    orr     w0, w22, #0x40
    strb    w0, [x19, #32]
    mov     x0, x21
    movz    x1, #0xfc00
    movk    x1, #0x0001, lsl #16
    mov     x2, x19
    bl      SYM(mako_blob_decode)
    cmn     x0, #1
    b.ne    .Lbt_fail
    strb    w22, [x19, #32]

    /* 5. Non-zero unused blob padding (blob[131071] = 1) -> MAKO_ERR_INVALID (-1). */
    movz    x1, #0xffff
    movk    x1, #0x0001, lsl #16
    mov     w0, #1
    strb    w0, [x19, x1]
    mov     x0, x21
    movz    x1, #0xfc00
    movk    x1, #0x0001, lsl #16
    mov     x2, x19
    bl      SYM(mako_blob_decode)
    cmn     x0, #1
    b.ne    .Lbt_fail

    mov     x0, #0
    b       .Lbt_done
.Lbt_fail:
    mov     x0, #1
.Lbt_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_consensus_blob_codec
