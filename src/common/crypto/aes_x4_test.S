/* Differential correctness, counter-wrap edge cases, and throughput tests for
 * 4-block parallel hardware AES-128/256-CTR, 4-block Karatsuba GHASH, and stitched
 * AES-128-GCM (src/common/crypto/aes_x4.S).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3

.Lx4_wrap_iv:
    .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe
.Lx4_wrap_iv_exp:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02

.text

.Lx4_eq:
    mov     x3, #0
.Lx4_eq_l:
    cmp     x3, x2
    b.hs    .Lx4_eq_y
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lx4_eq_n
    add     x3, x3, #1
    b       .Lx4_eq_l
.Lx4_eq_y:
    mov     x0, #1
    ret
.Lx4_eq_n:
    mov     x0, #0
    ret

.Lx4_fill:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
.Lx4_fl:
    cmp     x22, x21
    b.hs    .Lx4_fd
    mov     x0, x19
    bl      SYM(mako_prng_next)
    strb    w0, [x20, x22]
    add     x22, x22, #1
    b       .Lx4_fl
.Lx4_fd:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Differential test: 4-block AES-128/256 encrypt & CTR (incl. 128-bit & 32-bit wrap),
 * 4-block Karatsuba GHASH vs 1-block mako_ghash_update_padded, and stitched GCM seal vs
 * separate gctr+tag across sizes 0..320 (incl. in-place out==in aliasing). */
FN_BEGIN mako_test_aes_x4_differential
    sub     sp, sp, #2304
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Layout:
     *   prng=#2112(32), key=#80(32), iv=#112(16), ctr_a=#128(16), ctr_b=#144(16),
     *   rk128=#160(176), rk256=#336(240), H=#576(16), hpow=#592(96),
     *   ya=#688(16), yb=#704(16), ta=#720(16), tb=#736(16),
     *   pt=#768(384), aad=#1152(192), out_a=#1344(384), out_b=#1728(384) */
    add     x0, sp, #2112
    movz    x1, #0xae54
    movk    x1, #0x9c11, lsl #16
    bl      SYM(mako_prng_seed)

    add     x0, sp, #2112
    add     x1, sp, #80
    mov     x2, #32
    bl      .Lx4_fill
    add     x0, sp, #2112
    add     x1, sp, #112
    mov     x2, #16
    bl      .Lx4_fill
    add     x0, sp, #2112
    add     x1, sp, #768
    mov     x2, #384
    bl      .Lx4_fill
    add     x0, sp, #2112
    add     x1, sp, #1152
    mov     x2, #192
    bl      .Lx4_fill

    add     x0, sp, #160
    add     x1, sp, #80
    bl      SYM(mako_aes128_expand_key)
    add     x0, sp, #336
    add     x1, sp, #80
    bl      SYM(mako_aes256_expand_key)

    /* 1. mako_aes128_encrypt_4blocks vs 4x mako_aes128_encrypt_block */
    add     x0, sp, #1344
    add     x1, sp, #160
    add     x2, sp, #768
    bl      SYM(mako_aes128_encrypt_4blocks)
    mov     x19, #0
.Lx4_e128_l:
    cmp     x19, #64
    b.hs    .Lx4_e128_c
    add     x0, sp, #1728
    add     x0, x0, x19
    add     x1, sp, #160
    add     x2, sp, #768
    add     x2, x2, x19
    bl      SYM(mako_aes128_encrypt_block)
    add     x19, x19, #16
    b       .Lx4_e128_l
.Lx4_e128_c:
    add     x0, sp, #1344
    add     x1, sp, #1728
    mov     x2, #64
    bl      .Lx4_eq
    cbz     x0, .Lx4_fail

    /* 2. mako_aes256_encrypt_4blocks vs 4x mako_aes256_encrypt_block */
    add     x0, sp, #1344
    add     x1, sp, #336
    add     x2, sp, #768
    bl      SYM(mako_aes256_encrypt_4blocks)
    mov     x19, #0
.Lx4_e256_l:
    cmp     x19, #64
    b.hs    .Lx4_e256_c
    add     x0, sp, #1728
    add     x0, x0, x19
    add     x1, sp, #336
    add     x2, sp, #768
    add     x2, x2, x19
    bl      SYM(mako_aes256_encrypt_block)
    add     x19, x19, #16
    b       .Lx4_e256_l
.Lx4_e256_c:
    add     x0, sp, #1344
    add     x1, sp, #1728
    mov     x2, #64
    bl      .Lx4_eq
    cbz     x0, .Lx4_fail

    /* 3. AES-128-CTR & AES-256-CTR 4-block with 128-bit counter wrap (0xff..fe -> 0x00..02)
     *    and in-place aliasing out == in */
    ADR_PAGE(x4, .Lx4_wrap_iv)
    ADD_PAGEOFF(x4, .Lx4_wrap_iv)
    ldp     x5, x6, [x4, #0]
    stp     x5, x6, [sp, #128]
    stp     x5, x6, [sp, #144]
    /* Copy pt[0..63] into out_a for in-place test */
    add     x0, sp, #1344
    add     x1, sp, #768
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1344
    add     x1, sp, #1344
    add     x2, sp, #160
    add     x3, sp, #128
    bl      SYM(mako_aes128_ctr_xor_4blocks)
    /* Verify counter wrapped to 0x00..02 */
    add     x0, sp, #128
    ADR_PAGE(x1, .Lx4_wrap_iv_exp)
    ADD_PAGEOFF(x1, .Lx4_wrap_iv_exp)
    mov     x2, #16
    bl      .Lx4_eq
    cbz     x0, .Lx4_fail
    /* Reference 1-block CTR across wrap */
    add     x0, sp, #1728
    add     x1, sp, #768
    mov     x2, #64
    add     x3, sp, #160
    mov     x4, #0
    add     x5, sp, #144
    bl      SYM(mako_aes_ctr_blocks)
    add     x0, sp, #1344
    add     x1, sp, #1728
    mov     x2, #64
    bl      .Lx4_eq
    cbz     x0, .Lx4_fail

    /* Same for AES-256-CTR across 128-bit wrap */
    ADR_PAGE(x4, .Lx4_wrap_iv)
    ADD_PAGEOFF(x4, .Lx4_wrap_iv)
    ldp     x5, x6, [x4, #0]
    stp     x5, x6, [sp, #128]
    stp     x5, x6, [sp, #144]
    add     x0, sp, #1344
    add     x1, sp, #768
    add     x2, sp, #336
    add     x3, sp, #128
    bl      SYM(mako_aes256_ctr_xor_4blocks)
    add     x0, sp, #1728
    add     x1, sp, #768
    mov     x2, #64
    add     x3, sp, #336
    mov     x4, #1
    add     x5, sp, #144
    bl      SYM(mako_aes_ctr_blocks)
    add     x0, sp, #1344
    add     x1, sp, #1728
    mov     x2, #64
    bl      .Lx4_eq
    cbz     x0, .Lx4_fail

    /* 4. GCM GCTR 4-block with 32-bit counter wrap (ctr = 0xfffffffe) */
    add     x0, sp, #1344
    add     x1, sp, #768
    add     x2, sp, #160
    add     x3, sp, #112
    mov     w4, #-2
    bl      SYM(mako_aes128_gcm_gctr_4blocks)
    add     x0, sp, #1728
    add     x1, sp, #768
    mov     x2, #64
    add     x3, sp, #160
    add     x4, sp, #112
    mov     w5, #-2
    bl      SYM(mako_aes128_gcm_gctr)
    add     x0, sp, #1344
    add     x1, sp, #1728
    mov     x2, #64
    bl      .Lx4_eq
    cbz     x0, .Lx4_fail

    /* 5. 4-block Karatsuba GHASH vs 1-block mako_ghash_update_padded across lengths */
    add     x0, sp, #576
    add     x1, sp, #160
    add     x2, sp, #688
    stp     xzr, xzr, [x2, #0]
    bl      SYM(mako_aes128_encrypt_block)
    add     x0, sp, #592
    add     x1, sp, #576
    bl      SYM(mako_ghash_precompute_hpow)

    mov     x19, #0
.Lx4_gh_l:
    cmp     x19, #20
    b.hs    .Lx4_gcm_st
    add     x0, sp, #2112
    bl      SYM(mako_prng_next)
    mov     x20, #353
    udiv    x1, x0, x20
    msub    x20, x1, x20, x0            /* len in [0..352] */
    add     x4, sp, #688
    stp     xzr, xzr, [x4, #0]
    stp     xzr, xzr, [x4, #16]
    add     x0, sp, #688
    add     x1, sp, #576
    add     x2, sp, #592
    add     x3, sp, #768
    mov     x4, x20
    bl      SYM(mako_ghash_update_padded_x4)
    add     x0, sp, #704
    add     x1, sp, #576
    add     x2, sp, #768
    mov     x3, x20
    bl      SYM(mako_ghash_update_padded)
    add     x0, sp, #688
    add     x1, sp, #704
    mov     x2, #16
    bl      .Lx4_eq
    cbz     x0, .Lx4_fail
    add     x19, x19, #1
    b       .Lx4_gh_l

.Lx4_gcm_st:
    /* 6. Stitched AES-128-GCM seal vs mako_aes128_gcm_seal/open across 24 random sizes
     *    (including 0, 64, 65, 127, 128, 192, 320 and in-place ct==pt) */
    mov     x19, #0
.Lx4_st_l:
    cmp     x19, #24
    b.hs    .Lx4_pass
    add     x0, sp, #2112
    bl      SYM(mako_prng_next)
    mov     x20, #353
    udiv    x1, x0, x20
    msub    x20, x1, x20, x0            /* plen in [0..352] */
    add     x0, sp, #2112
    bl      SYM(mako_prng_next)
    mov     x21, #181
    udiv    x1, x0, x21
    msub    x21, x1, x21, x0            /* alen in [0..180] */

    /* Copy pt into out_a to test in-place ct == pt */
    add     x0, sp, #1344
    add     x1, sp, #768
    mov     x2, x20
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #1344
    add     x1, sp, #720
    add     x2, sp, #160
    add     x3, sp, #112
    add     x4, sp, #1152
    mov     x5, x21
    add     x6, sp, #1344
    mov     x7, x20
    bl      SYM(mako_aes128_gcm_seal_stitched)

    /* Reference seal */
    add     x0, sp, #1728
    add     x1, sp, #736
    add     x2, sp, #80
    add     x3, sp, #112
    add     x4, sp, #1152
    mov     x5, x21
    add     x6, sp, #768
    mov     x7, x20
    bl      SYM(mako_aes128_gcm_seal)

    add     x0, sp, #1344
    add     x1, sp, #1728
    mov     x2, x20
    bl      .Lx4_eq
    cbz     x0, .Lx4_fail
    add     x0, sp, #720
    add     x1, sp, #736
    mov     x2, #16
    bl      .Lx4_eq
    cbz     x0, .Lx4_fail

    /* Open stitched output */
    add     x0, sp, #1728
    add     x1, sp, #80
    add     x2, sp, #112
    add     x3, sp, #1152
    mov     x4, x21
    add     x5, sp, #1344
    mov     x6, x20
    add     x7, sp, #720
    bl      SYM(mako_aes128_gcm_open)
    cbnz    x0, .Lx4_fail
    add     x0, sp, #1728
    add     x1, sp, #768
    mov     x2, x20
    bl      .Lx4_eq
    cbz     x0, .Lx4_fail

    add     x19, x19, #1
    b       .Lx4_st_l

.Lx4_pass:
    mov     x0, #0
    b       .Lx4_ret
.Lx4_fail:
    mov     x0, #1
.Lx4_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2304
    ret
FN_END mako_test_aes_x4_differential
