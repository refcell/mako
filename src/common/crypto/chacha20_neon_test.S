/* Differential & fuzz tests for 1-block and 4-block NEON SIMD ChaCha20 vs scalar reference. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.Lccn_sizes:
    .quad 0, 1, 63, 64, 65, 255, 256, 257, 320, 511, 512, 575, 768, 1024

.text

/* Fill x1 bytes at x0 using PRNG state at x2. */
.Lccn_fill:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
.Lccn_fill_loop:
    cmp     x22, x20
    b.hs    .Lccn_fill_done
    mov     x0, x21
    bl      SYM(mako_prng_next)
    strb    w0, [x19, x22]
    add     x22, x22, #1
    b       .Lccn_fill_loop
.Lccn_fill_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Compare x2 bytes at x0 vs x1 -> x0 = 1 if equal else 0. */
.Lccn_eq:
    mov     x3, #0
.Lccn_eq_loop:
    cmp     x3, x2
    b.hs    .Lccn_eq_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lccn_eq_no
    add     x3, x3, #1
    b       .Lccn_eq_loop
.Lccn_eq_yes:
    mov     x0, #1
    ret
.Lccn_eq_no:
    mov     x0, #0
    ret

/* Reference scalar ChaCha20 XOR using mako_chacha20_block_scalar (x0=out, x1=in, x2=len,
 * x3=key32, w4=ctr, x5=nonce12). */
.Lccn_scalar_xor:
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    /* ks64 at sp+#80 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     w23, w4
    mov     x24, x5
.Lccn_sx_loop:
    cbz     x21, .Lccn_sx_done
    add     x0, sp, #80
    mov     x1, x22
    mov     w2, w23
    mov     x3, x24
    bl      SYM(mako_chacha20_block_scalar)
    mov     x25, #64
    cmp     x21, x25
    csel    x25, x21, x25, lo
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    mov     x3, x25
    bl      SYM(mako_xor_bytes)
    add     x19, x19, x25
    add     x20, x20, x25
    sub     x21, x21, x25
    add     w23, w23, #1
    b       .Lccn_sx_loop
.Lccn_sx_done:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret

/* Differential test: 1-block NEON vs scalar, 4-block vertical NEON (incl. u32 counter wrap
 * 0xfffffffe and in-place out==in), and streaming mako_chacha20_xor across 14 lengths. */
FN_BEGIN mako_test_chacha20_neon_differential
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #3584
    /* Stack layout (3584 bytes):
     *   #0    prng(32)
     *   #32   key(32)
     *   #64   nonce(16)
     *   #80   blk_neon(64)
     *   #144  blk_ref(64)
     *   #256  pt(1024)
     *   #1280 out_neon(1024)
     *   #2304 out_ref(1024)
     */
    mov     x0, sp
    movz    x1, #0xc4a0
    movk    x1, #0x2099, lsl #16
    bl      SYM(mako_prng_seed)

    /* 1. 16 random 1-block NEON vs scalar comparisons */
    mov     x19, #16
.Lccn_t1:
    add     x0, sp, #32
    mov     x1, #32
    mov     x2, sp
    bl      .Lccn_fill
    add     x0, sp, #64
    mov     x1, #12
    mov     x2, sp
    bl      .Lccn_fill
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     w20, w0

    add     x0, sp, #80
    add     x1, sp, #32
    mov     w2, w20
    add     x3, sp, #64
    bl      SYM(mako_chacha20_block_neon)

    add     x0, sp, #144
    add     x1, sp, #32
    mov     w2, w20
    add     x3, sp, #64
    bl      SYM(mako_chacha20_block_scalar)

    add     x0, sp, #80
    add     x1, sp, #144
    mov     x2, #64
    bl      .Lccn_eq
    cbz     x0, .Lccn_fail
    subs    x19, x19, #1
    b.ne    .Lccn_t1

    /* 2. 4-block vertical NEON with u32 counter wraparound (0xfffffffe -> 0x00000001) + in-place */
    add     x0, sp, #256
    mov     x1, #256
    mov     x2, sp
    bl      .Lccn_fill
    mov     w20, #-2

    add     x0, sp, #1280
    add     x1, sp, #256
    add     x2, sp, #32
    mov     w3, w20
    add     x4, sp, #64
    bl      SYM(mako_chacha20_x4_xor_256)

    add     x0, sp, #2304
    add     x1, sp, #256
    mov     x2, #256
    add     x3, sp, #32
    mov     w4, w20
    add     x5, sp, #64
    bl      .Lccn_scalar_xor

    add     x0, sp, #1280
    add     x1, sp, #2304
    mov     x2, #256
    bl      .Lccn_eq
    cbz     x0, .Lccn_fail

    /* In-place out == in on mako_chacha20_x4_xor_256 */
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #32
    mov     w3, w20
    add     x4, sp, #64
    bl      SYM(mako_chacha20_x4_xor_256)

    add     x0, sp, #256
    add     x1, sp, #2304
    mov     x2, #256
    bl      .Lccn_eq
    cbz     x0, .Lccn_fail

    /* 3. Streaming mako_chacha20_xor across 14 boundary & multi-4-block sizes */
    ADR_PAGE(x21, .Lccn_sizes)
    ADD_PAGEOFF(x21, .Lccn_sizes)
    mov     x22, #0
.Lccn_t3:
    cmp     x22, #14
    b.hs    .Lccn_pass
    ldr     x23, [x21, x22, lsl #3]

    add     x0, sp, #32
    mov     x1, #32
    mov     x2, sp
    bl      .Lccn_fill
    add     x0, sp, #64
    mov     x1, #12
    mov     x2, sp
    bl      .Lccn_fill
    add     x0, sp, #256
    mov     x1, x23
    mov     x2, sp
    bl      .Lccn_fill
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     w20, w0

    add     x0, sp, #1280
    add     x1, sp, #256
    mov     x2, x23
    add     x3, sp, #32
    mov     w4, w20
    add     x5, sp, #64
    bl      SYM(mako_chacha20_xor)

    add     x0, sp, #2304
    add     x1, sp, #256
    mov     x2, x23
    add     x3, sp, #32
    mov     w4, w20
    add     x5, sp, #64
    bl      .Lccn_scalar_xor

    add     x0, sp, #1280
    add     x1, sp, #2304
    mov     x2, x23
    bl      .Lccn_eq
    cbz     x0, .Lccn_fail

    /* In-place mako_chacha20_xor(pt, pt, len, ...) */
    add     x0, sp, #256
    add     x1, sp, #256
    mov     x2, x23
    add     x3, sp, #32
    mov     w4, w20
    add     x5, sp, #64
    bl      SYM(mako_chacha20_xor)

    add     x0, sp, #256
    add     x1, sp, #2304
    mov     x2, x23
    bl      .Lccn_eq
    cbz     x0, .Lccn_fail

    add     x22, x22, #1
    b       .Lccn_t3

.Lccn_pass:
    mov     x0, #MAKO_OK
    b       .Lccn_ret
.Lccn_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Lccn_ret:
    add     sp, sp, #3584
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_chacha20_neon_differential
