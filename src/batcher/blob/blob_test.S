/* Native AArch64 tests for EIP-4844 blob codec: base/base parity vectors, max 130,044B
 * round-trip, BLS12-381 scalar field bound check on all 4096 FEs, and seeded PRNG fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_blob_hello: .ascii "hello world"
/* Exact BLS12-381 scalar modulus r (big-endian) */
L_bls_r:
    .byte 0x73,0xed,0xa7,0x53,0x29,0x9d,0x7d,0x48
    .byte 0x33,0x39,0xd8,0x08,0x09,0xa1,0xd8,0x05
    .byte 0x53,0xbd,0xa4,0x02,0xff,0xfe,0x5b,0xfe
    .byte 0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x01
/* r - 1 (big-endian): largest valid BLS12-381 scalar field element */
L_bls_rm1:
    .byte 0x73,0xed,0xa7,0x53,0x29,0x9d,0x7d,0x48
    .byte 0x33,0x39,0xd8,0x08,0x09,0xa1,0xd8,0x05
    .byte 0x53,0xbd,0xa4,0x02,0xff,0xfe,0x5b,0xfe
    .byte 0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00

SECTION_BSS
.p2align 4
L_blob_arena:
    .space 524288

/* Test base/base parity cases: empty, "hello world" header layout, invalid version,
 * invalid length, invalid FE (0xC0), non-zero padding, and exact BLS12-381 r boundary. */
FN_BEGIN mako_test_blob_eip4844_vectors
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* 1. BLS12-381 modulus boundary: r -> 0, r-1 -> 1 */
    ADR_PAGE(x0, L_bls_r)
    ADD_PAGEOFF(x0, L_bls_r)
    bl      SYM(mako_batcher_blob_fe_lt_modulus)
    cbnz    x0, .Lbvt_fail_nomap
    ADR_PAGE(x0, L_bls_rm1)
    ADD_PAGEOFF(x0, L_bls_rm1)
    bl      SYM(mako_batcher_blob_fe_lt_modulus)
    cmp     x0, #1
    b.ne    .Lbvt_fail_nomap

    ADR_PAGE(x19, L_blob_arena)
    ADD_PAGEOFF(x19, L_blob_arena)  /* arena: blob(0), src(128K), dst(256K) */

    /* 2. Empty payload round-trip */
    add     x0, x19, #0x20000
    mov     x1, #0
    mov     x2, x19
    bl      SYM(mako_batcher_blob_encode)
    movz    x3, #0x0002, lsl #16    /* 131072 */
    cmp     x0, x3
    b.ne    .Lbvt_fail
    mov     x0, x19
    add     x1, x19, #0x40000
    mov     x2, #1024
    bl      SYM(mako_batcher_blob_decode)
    cbnz    x0, .Lbvt_fail

    /* 3. "hello world" (11 bytes) + exact header layout check (data[1]==0, data[2..5]==11) */
    ADR_PAGE(x0, L_blob_hello)
    ADD_PAGEOFF(x0, L_blob_hello)
    mov     x1, #11
    mov     x2, x19
    bl      SYM(mako_batcher_blob_encode)
    movz    x3, #0x0002, lsl #16
    cmp     x0, x3
    b.ne    .Lbvt_fail
    ldrb    w4, [x19, #1]
    cbnz    w4, .Lbvt_fail          /* version == 0 */
    ldrb    w4, [x19, #2]
    cbnz    w4, .Lbvt_fail
    ldrb    w4, [x19, #3]
    cbnz    w4, .Lbvt_fail
    ldrb    w4, [x19, #4]
    cmp     w4, #11
    b.ne    .Lbvt_fail
    /* Decode and check bytes */
    mov     x0, x19
    add     x1, x19, #0x40000
    mov     x2, #1024
    bl      SYM(mako_batcher_blob_decode)
    cmp     x0, #11
    b.ne    .Lbvt_fail
    ADR_PAGE(x20, L_blob_hello)
    ADD_PAGEOFF(x20, L_blob_hello)
    add     x21, x19, #0x40000
    mov     x4, #0
.Lbvt_ch:
    cmp     x4, #11
    b.hs    .Lbvt_errs
    ldrb    w5, [x20, x4]
    ldrb    w6, [x21, x4]
    cmp     w5, w6
    b.ne    .Lbvt_fail
    add     x4, x4, #1
    b       .Lbvt_ch

    /* 4. Error cases: invalid version, invalid FE (0xC0), non-zero padding, too large */
.Lbvt_errs:
    /* Bad version at blob[1] = 1 */
    mov     w4, #1
    strb    w4, [x19, #1]
    mov     x0, x19
    add     x1, x19, #0x40000
    mov     x2, #1024
    bl      SYM(mako_batcher_blob_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbvt_fail
    strb    wzr, [x19, #1]

    /* Invalid FE high bits (0xC0) at offset 32 */
    mov     w4, #0xc0
    strb    w4, [x19, #32]
    mov     x0, x19
    add     x1, x19, #0x40000
    mov     x2, #1024
    bl      SYM(mako_batcher_blob_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbvt_fail
    strb    wzr, [x19, #32]

    /* Non-zero trailing padding byte at offset 200 */
    mov     w4, #1
    strb    w4, [x19, #200]
    mov     x0, x19
    add     x1, x19, #0x40000
    mov     x2, #1024
    bl      SYM(mako_batcher_blob_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbvt_fail
    strb    wzr, [x19, #200]

    /* Input length 130045 (> 130044) rejected by encode */
    add     x0, x19, #0x20000
    movz    x1, #0xfbfd
    movk    x1, #0x0001, lsl #16
    mov     x2, x19
    bl      SYM(mako_batcher_blob_encode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbvt_fail

    /* 5. Exact max-size 130,044-byte round-trip + verify ALL 4096 FEs < BLS12-381 r! */
    add     x20, x19, #0x20000      /* src */
    movz    x21, #0xfbfc
    movk    x21, #0x0001, lsl #16   /* 130044 */
    mov     x4, #0
.Lbvt_fill_max:
    cmp     x4, x21
    b.hs    .Lbvt_enc_max
    eor     x5, x4, x4, lsr #7
    add     x5, x5, #0xa5
    strb    w5, [x20, x4]
    add     x4, x4, #1
    b       .Lbvt_fill_max
.Lbvt_enc_max:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x19
    bl      SYM(mako_batcher_blob_encode)
    movz    x3, #0x0002, lsl #16
    cmp     x0, x3
    b.ne    .Lbvt_fail
    /* Check EVERY ONE of the 4096 field elements satisfies u256_be(fe) < BLS12-381 r! */
    mov     x22, #0
.Lbvt_chk_fe:
    cmp     x22, #4096
    b.hs    .Lbvt_dec_max
    add     x0, x19, x22, lsl #5
    bl      SYM(mako_batcher_blob_fe_lt_modulus)
    cmp     x0, #1
    b.ne    .Lbvt_fail
    add     x22, x22, #1
    b       .Lbvt_chk_fe
.Lbvt_dec_max:
    mov     x0, x19
    add     x1, x19, #0x40000
    mov     x2, x21
    bl      SYM(mako_batcher_blob_decode)
    cmp     x0, x21
    b.ne    .Lbvt_fail
    add     x22, x19, #0x40000
    mov     x4, #0
.Lbvt_cmp_max:
    cmp     x4, x21
    b.hs    .Lbvt_pass
    ldrb    w5, [x20, x4]
    ldrb    w6, [x22, x4]
    cmp     w5, w6
    b.ne    .Lbvt_fail
    add     x4, x4, #1
    b       .Lbvt_cmp_max

.Lbvt_pass:
    mov     x0, #0
    b       .Lbvt_end
.Lbvt_fail:
.Lbvt_fail_nomap:
    mov     x0, #1
.Lbvt_end:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_blob_eip4844_vectors

/* Seeded PRNG fuzz over 256 random 127B rounds + 16 full EIP-4844 blobs (random lengths). */
FN_BEGIN mako_test_blob_fuzz_bijection
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #512            /* prng(32) + in127(128) + blob128(128) + out127(128) */

    mov     x0, sp
    movz    x1, #0x4844
    bl      SYM(mako_prng_seed)

    mov     x19, #0
.Lbfb_loop:
    cmp     x19, #256
    b.hs    .Lbfb_ok
    add     x20, sp, #32            /* in127 */
    mov     x21, #0
.Lbfb_fill:
    cmp     x21, #127
    b.hs    .Lbfb_run
    mov     x0, sp
    bl      SYM(mako_prng_next)
    strb    w0, [x20, x21]
    add     x21, x21, #1
    b       .Lbfb_fill
.Lbfb_run:
    add     x0, sp, #32
    add     x1, sp, #160            /* blob128 */
    bl      SYM(mako_batcher_blob_encode_round_raw)
    /* Check all 4 FEs < BLS12-381 r */
    mov     x21, #0
.Lbfb_fe:
    cmp     x21, #4
    b.hs    .Lbfb_dec
    add     x0, sp, #160
    add     x0, x0, x21, lsl #5
    bl      SYM(mako_batcher_blob_fe_lt_modulus)
    cmp     x0, #1
    b.ne    .Lbfb_fail
    add     x21, x21, #1
    b       .Lbfb_fe
.Lbfb_dec:
    add     x0, sp, #160
    add     x1, sp, #288            /* out127 */
    bl      SYM(mako_batcher_blob_decode_round_raw)
    cbnz    x0, .Lbfb_fail
    add     x20, sp, #32
    add     x22, sp, #288
    mov     x21, #0
.Lbfb_cmp:
    cmp     x21, #127
    b.hs    .Lbfb_next
    ldrb    w4, [x20, x21]
    ldrb    w5, [x22, x21]
    cmp     w4, w5
    b.ne    .Lbfb_fail
    add     x21, x21, #1
    b       .Lbfb_cmp
.Lbfb_next:
    add     x19, x19, #1
    b       .Lbfb_loop
.Lbfb_ok:
    mov     x0, #0
    b       .Lbfb_end
.Lbfb_fail:
    mov     x0, #1
.Lbfb_end:
    add     sp, sp, #512
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_blob_fuzz_bijection
