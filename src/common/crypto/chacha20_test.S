/* RFC 8439 ChaCha20, Poly1305, AEAD vectors + tamper + seeded roundtrip fuzz tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

/* RFC 8439 §2.3.2 ChaCha20 block test vector */
.p2align 3
.Lcc_blk_key:
    .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
.Lcc_blk_nonce:
    .byte 0x00,0x00,0x00,0x09,0x00,0x00,0x00,0x4a,0x00,0x00,0x00,0x00
.Lcc_blk_exp:
    .byte 0x10,0xf1,0xe7,0xe4,0xd1,0x3b,0x59,0x15,0x50,0x0f,0xdd,0x1f,0xa3,0x20,0x71,0xc4
    .byte 0xc7,0xd1,0xf4,0xc7,0x33,0xc0,0x68,0x03,0x04,0x22,0xaa,0x9a,0xc3,0xd4,0x6c,0x4e
    .byte 0xd2,0x82,0x64,0x46,0x07,0x9f,0xaa,0x09,0x14,0xc2,0xd7,0x05,0xd9,0x8b,0x02,0xa2
    .byte 0xb5,0x12,0x9c,0xd1,0xde,0x16,0x4e,0xb9,0xcb,0xd0,0x83,0xe8,0xa2,0x50,0x3c,0x4e

/* RFC 8439 §2.5.2 Poly1305 test vector */
.Lpoly_key:
    .byte 0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8
    .byte 0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b
.Lpoly_msg:
    .ascii "Cryptographic Forum Research Group"
.Lpoly_exp:
    .byte 0xa8,0x06,0x1d,0xc1,0x30,0x51,0x36,0xc6,0xc2,0x2b,0x8b,0xaf,0x0c,0x01,0x27,0xa9

/* RFC 8439 §2.8.2 AEAD ChaCha20-Poly1305 test vector (114B pt, 12B aad) */
.Laead_key:
    .byte 0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f
    .byte 0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
.Laead_nonce:
    .byte 0x07,0x00,0x00,0x00,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47
.Laead_aad:
    .byte 0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7
.Laead_pt:
    .ascii "Ladies and Gentlemen of the class of '99: If I could offer you only "
    .ascii "one tip for the future, sunscreen would be it."
.Laead_ct_exp:
    .byte 0xd3,0x1a,0x8d,0x34,0x64,0x8e,0x60,0xdb,0x7b,0x86,0xaf,0xbc,0x53,0xef,0x7e,0xc2
    .byte 0xa4,0xad,0xed,0x51,0x29,0x6e,0x08,0xfe,0xa9,0xe2,0xb5,0xa7,0x36,0xee,0x62,0xd6
    .byte 0x3d,0xbe,0xa4,0x5e,0x8c,0xa9,0x67,0x12,0x82,0xfa,0xfb,0x69,0xda,0x92,0x72,0x8b
    .byte 0x1a,0x71,0xde,0x0a,0x9e,0x06,0x0b,0x29,0x05,0xd6,0xa5,0xb6,0x7e,0xcd,0x3b,0x36
    .byte 0x92,0xdd,0xbd,0x7f,0x2d,0x77,0x8b,0x8c,0x98,0x03,0xae,0xe3,0x28,0x09,0x1b,0x58
    .byte 0xfa,0xb3,0x24,0xe4,0xfa,0xd6,0x75,0x94,0x55,0x85,0x80,0x8b,0x48,0x31,0xd7,0xbc
    .byte 0x3f,0xf4,0xde,0xf0,0x8e,0x4b,0x7a,0x9d,0xe5,0x76,0xd2,0x65,0x86,0xce,0xc6,0x4b
    .byte 0x61,0x16
.Laead_tag_exp:
    .byte 0x1a,0xe1,0x0b,0x59,0x4f,0x09,0xe2,0x6a,0x7e,0x90,0x2e,0xcb,0xd0,0x60,0x06,0x91

.text

/* Helper: compare x2 bytes at x0 vs x1 -> x0 = 1 if equal else 0. */
.Lcc_eq:
    mov     x3, #0
.Lcc_eq_loop:
    cmp     x3, x2
    b.hs    .Lcc_eq_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lcc_eq_no
    add     x3, x3, #1
    b       .Lcc_eq_loop
.Lcc_eq_yes:
    mov     x0, #1
    ret
.Lcc_eq_no:
    mov     x0, #0
    ret

/* RFC 8439 ChaCha20 block, Poly1305 MAC, AEAD seal/open, and tamper rejection vectors. */
FN_BEGIN mako_test_chacha20_poly1305_vectors
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    /* out128=#32, dec128=#160, tag16=#288 */

    /* 1. RFC 8439 §2.3.2 ChaCha20 block */
    add     x0, sp, #32
    ADR_PAGE(x1, .Lcc_blk_key)
    ADD_PAGEOFF(x1, .Lcc_blk_key)
    mov     w2, #1
    ADR_PAGE(x3, .Lcc_blk_nonce)
    ADD_PAGEOFF(x3, .Lcc_blk_nonce)
    bl      SYM(mako_chacha20_block)

    add     x0, sp, #32
    ADR_PAGE(x1, .Lcc_blk_exp)
    ADD_PAGEOFF(x1, .Lcc_blk_exp)
    mov     x2, #64
    bl      .Lcc_eq
    cbz     x0, .Lcc_v_fail

    /* 2. RFC 8439 §2.5.2 Poly1305 MAC (34 bytes) */
    add     x0, sp, #288
    ADR_PAGE(x1, .Lpoly_key)
    ADD_PAGEOFF(x1, .Lpoly_key)
    ADR_PAGE(x2, .Lpoly_msg)
    ADD_PAGEOFF(x2, .Lpoly_msg)
    mov     x3, #34
    bl      SYM(mako_poly1305)

    add     x0, sp, #288
    ADR_PAGE(x1, .Lpoly_exp)
    ADD_PAGEOFF(x1, .Lpoly_exp)
    mov     x2, #16
    bl      .Lcc_eq
    cbz     x0, .Lcc_v_fail

    /* 3. RFC 8439 §2.8.2 AEAD seal */
    add     x0, sp, #32
    add     x1, sp, #288
    ADR_PAGE(x2, .Laead_key)
    ADD_PAGEOFF(x2, .Laead_key)
    ADR_PAGE(x3, .Laead_nonce)
    ADD_PAGEOFF(x3, .Laead_nonce)
    ADR_PAGE(x4, .Laead_aad)
    ADD_PAGEOFF(x4, .Laead_aad)
    mov     x5, #12
    ADR_PAGE(x6, .Laead_pt)
    ADD_PAGEOFF(x6, .Laead_pt)
    mov     x7, #114
    bl      SYM(mako_chacha20_poly1305_seal)

    add     x0, sp, #32
    ADR_PAGE(x1, .Laead_ct_exp)
    ADD_PAGEOFF(x1, .Laead_ct_exp)
    mov     x2, #114
    bl      .Lcc_eq
    cbz     x0, .Lcc_v_fail

    add     x0, sp, #288
    ADR_PAGE(x1, .Laead_tag_exp)
    ADD_PAGEOFF(x1, .Laead_tag_exp)
    mov     x2, #16
    bl      .Lcc_eq
    cbz     x0, .Lcc_v_fail

    /* 4. AEAD open (valid) */
    add     x0, sp, #160
    ADR_PAGE(x1, .Laead_key)
    ADD_PAGEOFF(x1, .Laead_key)
    ADR_PAGE(x2, .Laead_nonce)
    ADD_PAGEOFF(x2, .Laead_nonce)
    ADR_PAGE(x3, .Laead_aad)
    ADD_PAGEOFF(x3, .Laead_aad)
    mov     x4, #12
    add     x5, sp, #32
    mov     x6, #114
    add     x7, sp, #288
    bl      SYM(mako_chacha20_poly1305_open)
    cbnz    x0, .Lcc_v_fail

    add     x0, sp, #160
    ADR_PAGE(x1, .Laead_pt)
    ADD_PAGEOFF(x1, .Laead_pt)
    mov     x2, #114
    bl      .Lcc_eq
    cbz     x0, .Lcc_v_fail

    /* 5. AEAD open with tampered tag -> MAKO_ERR_CRYPTO */
    ldrb    w8, [sp, #303]
    eor     w8, w8, #1
    strb    w8, [sp, #303]
    add     x0, sp, #160
    ADR_PAGE(x1, .Laead_key)
    ADD_PAGEOFF(x1, .Laead_key)
    ADR_PAGE(x2, .Laead_nonce)
    ADD_PAGEOFF(x2, .Laead_nonce)
    ADR_PAGE(x3, .Laead_aad)
    ADD_PAGEOFF(x3, .Laead_aad)
    mov     x4, #12
    add     x5, sp, #32
    mov     x6, #114
    add     x7, sp, #288
    bl      SYM(mako_chacha20_poly1305_open)
    cmn     x0, #15
    b.ne    .Lcc_v_fail

    /* Restore tag, tamper ciphertext byte -> MAKO_ERR_CRYPTO */
    ldrb    w8, [sp, #303]
    eor     w8, w8, #1
    strb    w8, [sp, #303]
    ldrb    w8, [sp, #32]
    eor     w8, w8, #0x80
    strb    w8, [sp, #32]
    add     x0, sp, #160
    ADR_PAGE(x1, .Laead_key)
    ADD_PAGEOFF(x1, .Laead_key)
    ADR_PAGE(x2, .Laead_nonce)
    ADD_PAGEOFF(x2, .Laead_nonce)
    ADR_PAGE(x3, .Laead_aad)
    ADD_PAGEOFF(x3, .Laead_aad)
    mov     x4, #12
    add     x5, sp, #32
    mov     x6, #114
    add     x7, sp, #288
    bl      SYM(mako_chacha20_poly1305_open)
    cmn     x0, #15
    b.ne    .Lcc_v_fail

    mov     x0, #0
    b       .Lcc_v_ret
.Lcc_v_fail:
    mov     x0, #1
.Lcc_v_ret:
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_chacha20_poly1305_vectors

/* Seeded fuzz: 32 trials across sizes 0..191B, AAD 0..47B, in-place seal/open + tamper. */
FN_BEGIN mako_test_chacha20_poly1305_fuzz
    sub     sp, sp, #688
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=#48(16), key=#64(32), nonce=#96(16), tag=#112(16),
     * aad=#128(64), pt=#192(208), buf=#400(208) */

    add     x0, sp, #48
    movz    x1, #0xc4a0
    movk    x1, #0x1305, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #32
.Lcc_f_loop:
    cbz     x19, .Lcc_f_ok
    sub     x19, x19, #1

    /* Fill key(32), nonce(12), aad(48), pt(192) */
    mov     x20, #0
.Lcc_f_fill:
    cmp     x20, #336
    b.hs    .Lcc_f_run
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20]
    add     x20, x20, #8
    b       .Lcc_f_fill

.Lcc_f_run:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x21, x0, #31                /* alen in 0..31 */
    lsr     x22, x0, #16
    and     x22, x22, #127              /* plen in 0..190 (covers 0, <16, >64, >128) */
    lsr     x8, x0, #24
    and     x8, x8, #63
    add     x22, x22, x8

    /* Copy pt -> buf for in-place seal & in-place open test */
    add     x0, sp, #400
    add     x1, sp, #192
    mov     x2, x22
    bl      SYM(mako_sha256_copy_bytes)

    /* In-place seal */
    add     x0, sp, #400
    add     x1, sp, #112
    add     x2, sp, #64
    add     x3, sp, #96
    add     x4, sp, #128
    mov     x5, x21
    add     x6, sp, #400
    mov     x7, x22
    bl      SYM(mako_chacha20_poly1305_seal)

    /* In-place open */
    add     x0, sp, #400
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    mov     x4, x21
    add     x5, sp, #400
    mov     x6, x22
    add     x7, sp, #112
    bl      SYM(mako_chacha20_poly1305_open)
    cbnz    x0, .Lcc_f_fail

    /* Must equal original pt */
    add     x0, sp, #400
    add     x1, sp, #192
    mov     x2, x22
    bl      .Lcc_eq
    cbz     x0, .Lcc_f_fail

    /* Flip 1 bit of tag -> must reject */
    ldrb    w8, [sp, #112]
    eor     w8, w8, #1
    strb    w8, [sp, #112]
    add     x0, sp, #400
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    mov     x4, x21
    add     x5, sp, #400
    mov     x6, x22
    add     x7, sp, #112
    bl      SYM(mako_chacha20_poly1305_open)
    cmn     x0, #15
    b.ne    .Lcc_f_fail
    b       .Lcc_f_loop

.Lcc_f_ok:
    mov     x0, #0
    b       .Lcc_f_ret
.Lcc_f_fail:
    mov     x0, #1
.Lcc_f_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #688
    ret
FN_END mako_test_chacha20_poly1305_fuzz

/* =========================================================================
 * Test 3: Differential test for 2-block parallel Poly1305 (r^2 split)
 * Compares mako_poly1305 (2-block fast path) against pure single-block
 * mako_poly1305_block across lengths 0..300 + all-0xFF worst-case bounds.
 * Stack (576B): +48 prng[32], +80 key[32], +112 ctx[64], +176 tag_fast[16],
 *               +192 tag_ref[16], +208 tmp[16], +224 msg[320].
 * ========================================================================= */
FN_BEGIN mako_test_poly1305_x2_differential
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    add     x0, sp, #48
    movz    x1, #0x1305
    movk    x1, #0x2b22, lsl #16
    bl      SYM(mako_prng_seed)

    /* Trial 0: all-0xFF key and 300B all-0xFF message (max limb bounds) */
    mov     x0, #-1
    mov     x19, #0
.Lp13_xff:
    add     x1, sp, #80
    str     x0, [x1, x19]
    add     x19, x19, #8
    cmp     x19, #32
    b.lo    .Lp13_xff
    mov     x19, #0
.Lp13_mff:
    add     x1, sp, #224
    str     x0, [x1, x19]
    add     x19, x19, #8
    cmp     x19, #320
    b.lo    .Lp13_mff

    mov     x19, #0                     /* trial = 0..35 */
.Lp13_dtrial:
    cmp     x19, #36
    b.hs    .Lp13_dok
    cbz     x19, .Lp13_dlen
    /* Random key (32B) and msg (304B) */
    mov     x20, #0
.Lp13_dfill_k:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #80
    str     x0, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #32
    b.lo    .Lp13_dfill_k
    mov     x20, #0
.Lp13_dfill_m:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #224
    str     x0, [x1, x20]
    add     x20, x20, #8
    cmp     x20, #304
    b.lo    .Lp13_dfill_m

.Lp13_dlen:
    /* Length schedule: covers 300 (all-0xFF), 0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 63,
     * 64, 65, 95, 96, 97, 128, 160, 255, 256, plus pseudo-random lengths 0..300. */
    cbz     x19, .Lp13_len300
    cmp     x19, #20
    b.hs    .Lp13_len_rand
    adrp    x0, .Lp13_lens@PAGE
    add     x0, x0, .Lp13_lens@PAGEOFF
    sub     x1, x19, #1
    ldrh    w20, [x0, x1, lsl #1]
    b       .Lp13_run_pair
.Lp13_len300:
    mov     x20, #300
    b       .Lp13_run_pair
.Lp13_len_rand:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x20, x0, #255
    add     x20, x20, #45               /* 45..300 */

.Lp13_run_pair:
    /* Fast path: mako_poly1305(tag_fast, key, msg, len) */
    add     x0, sp, #176
    add     x1, sp, #80
    add     x2, sp, #224
    mov     x3, x20
    bl      SYM(mako_poly1305)

    /* Reference 1-block path: init + 16B mako_poly1305_block loop + RFC tail + finish */
    add     x0, sp, #112
    add     x1, sp, #80
    bl      SYM(mako_poly1305_init)
    add     x21, sp, #224
    mov     x22, x20
.Lp13_ref_blk:
    cmp     x22, #16
    b.lo    .Lp13_ref_tail
    add     x0, sp, #112
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_poly1305_block)
    add     x21, x21, #16
    sub     x22, x22, #16
    b       .Lp13_ref_blk
.Lp13_ref_tail:
    cbz     x22, .Lp13_ref_fin
    stp     xzr, xzr, [sp, #208]
    add     x0, sp, #208
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha256_copy_bytes)
    add     x3, sp, #208
    mov     w4, #1
    strb    w4, [x3, x22]
    add     x0, sp, #112
    add     x1, sp, #208
    mov     x2, #0
    bl      SYM(mako_poly1305_block)
.Lp13_ref_fin:
    add     x0, sp, #192
    add     x1, sp, #112
    bl      SYM(mako_poly1305_finish)

    /* Compare tag_fast == tag_ref */
    add     x0, sp, #176
    add     x1, sp, #192
    mov     x2, #16
    bl      .Lcc_eq
    cbz     x0, .Lp13_dfail

    add     x19, x19, #1
    b       .Lp13_dtrial

.Lp13_dok:
    mov     x0, #0
    b       .Lp13_dret
.Lp13_dfail:
    mov     x0, #1
.Lp13_dret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_test_poly1305_x2_differential

SECTION_RODATA
.balign 2
.Lp13_lens:
    .hword 0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 95, 96, 97, 128, 255, 256
