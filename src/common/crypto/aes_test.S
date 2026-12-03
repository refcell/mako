/* NIST FIPS 197, SP 800-38A (AES-128/256-CTR), SP 800-38D (AES-128-GCM) + fuzz tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3

/* FIPS 197 Appendix B (AES-128) & C.3 (AES-256) */
.Laes_k128:
    .byte 0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
.Laes_p128:
    .byte 0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
.Laes_c128:
    .byte 0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32

.Laes_k256_fips:
    .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
.Laes_p256:
    .byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
.Laes_c256:
    .byte 0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89

/* NIST SP 800-38A F.5.1 (AES-128-CTR) & F.5.5 (AES-256-CTR), 64 bytes */
.Lctr_iv:
    .byte 0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff
.Lctr_pt:
    .byte 0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
    .byte 0xae,0x2d,0x8a,0x57,0x1e,0x03,0xac,0x9c,0x9e,0xb7,0x6f,0xac,0x45,0xaf,0x8e,0x51
    .byte 0x30,0xc8,0x1c,0x46,0xa3,0x5c,0xe4,0x11,0xe5,0xfb,0xc1,0x19,0x1a,0x0a,0x52,0xef
    .byte 0xf6,0x9f,0x24,0x45,0xdf,0x4f,0x9b,0x17,0xad,0x2b,0x41,0x7b,0xe6,0x6c,0x37,0x10
.Lctr128_ct:
    .byte 0x87,0x4d,0x61,0x91,0xb6,0x20,0xe3,0x26,0x1b,0xef,0x68,0x64,0x99,0x0d,0xb6,0xce
    .byte 0x98,0x06,0xf6,0x6b,0x79,0x70,0xfd,0xff,0x86,0x17,0x18,0x7b,0xb9,0xff,0xfd,0xff
    .byte 0x5a,0xe4,0xdf,0x3e,0xdb,0xd5,0xd3,0x5e,0x5b,0x4f,0x09,0x02,0x0d,0xb0,0x3e,0xab
    .byte 0x1e,0x03,0x1d,0xda,0x2f,0xbe,0x03,0xd1,0x79,0x21,0x70,0xa0,0xf3,0x00,0x9c,0xee
.Lctr_k256:
    .byte 0x60,0x3d,0xeb,0x10,0x15,0xca,0x71,0xbe,0x2b,0x73,0xae,0xf0,0x85,0x7d,0x77,0x81
    .byte 0x1f,0x35,0x2c,0x07,0x3b,0x61,0x08,0xd7,0x2d,0x98,0x10,0xa3,0x09,0x14,0xdf,0xf4
.Lctr256_ct:
    .byte 0x60,0x1e,0xc3,0x13,0x77,0x57,0x89,0xa5,0xb7,0xa7,0xf5,0x04,0xbb,0xf3,0xd2,0x28
    .byte 0xf4,0x43,0xe3,0xca,0x4d,0x62,0xb5,0x9a,0xca,0x84,0xe9,0x90,0xca,0xca,0xf5,0xc5
    .byte 0x2b,0x09,0x30,0xda,0xa2,0x3d,0xe9,0x4c,0xe8,0x70,0x17,0xba,0x2d,0x84,0x98,0x8d
    .byte 0xdf,0xc9,0xc5,0x8d,0xb6,0x7a,0xad,0xa6,0x13,0xc2,0xdd,0x08,0x45,0x79,0x41,0xa6

/* NIST SP 800-38D AES-128-GCM TC1 (all-zero) & TC4 (60B PT, 20B AAD) */
.Lgcm1_zero:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
.Lgcm1_tag:
    .byte 0x58,0xe2,0xfc,0xce,0xfa,0x7e,0x30,0x61,0x36,0x7f,0x1d,0x57,0xa4,0xe7,0x45,0x5a

.Lgcm4_key:
    .byte 0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08
.Lgcm4_iv:
    .byte 0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,0xde,0xca,0xf8,0x88
.Lgcm4_aad:
    .byte 0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef
    .byte 0xab,0xad,0xda,0xd2
.Lgcm4_pt:
    .byte 0xd9,0x31,0x32,0x25,0xf8,0x84,0x06,0xe5,0xa5,0x59,0x09,0xc5,0xaf,0xf5,0x26,0x9a
    .byte 0x86,0xa7,0xa9,0x53,0x15,0x34,0xf7,0xda,0x2e,0x4c,0x30,0x3d,0x8a,0x31,0x8a,0x72
    .byte 0x1c,0x3c,0x0c,0x95,0x95,0x68,0x09,0x53,0x2f,0xcf,0x0e,0x24,0x49,0xa6,0xb5,0x25
    .byte 0xb1,0x6a,0xed,0xf5,0xaa,0x0d,0xe6,0x57,0xba,0x63,0x7b,0x39
.Lgcm4_ct:
    .byte 0x42,0x83,0x1e,0xc2,0x21,0x77,0x74,0x24,0x4b,0x72,0x21,0xb7,0x84,0xd0,0xd4,0x9c
    .byte 0xe3,0xaa,0x21,0x2f,0x2c,0x02,0xa4,0xe0,0x35,0xc1,0x7e,0x23,0x29,0xac,0xa1,0x2e
    .byte 0x21,0xd5,0x14,0xb2,0x54,0x66,0x93,0x1c,0x7d,0x8f,0x6a,0x5a,0xac,0x84,0xaa,0x05
    .byte 0x1b,0xa3,0x0b,0x39,0x6a,0x0a,0xac,0x97,0x3d,0x58,0xe0,0x91
.Lgcm4_tag:
    .byte 0x5b,0xc9,0x4f,0xbc,0x32,0x21,0xa5,0xdb,0x94,0xfa,0xe9,0x5a,0xe7,0x12,0x1a,0x47

.text

.Laes_eq:
    mov     x3, #0
.Laes_eq_loop:
    cmp     x3, x2
    b.hs    .Laes_eq_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Laes_eq_no
    add     x3, x3, #1
    b       .Laes_eq_loop
.Laes_eq_yes:
    mov     x0, #1
    ret
.Laes_eq_no:
    mov     x0, #0
    ret

/* Official NIST FIPS 197, SP 800-38A (CTR 128/256), and SP 800-38D (GCM TC1 & TC4 + tamper). */
FN_BEGIN mako_test_aes_ctr_gcm_vectors
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* rk=#16(240), out=#256(80), dec=#336(80), tag=#416(16) */

    /* 1. FIPS 197 AES-128 block */
    add     x0, sp, #16
    ADR_PAGE(x1, .Laes_k128)
    ADD_PAGEOFF(x1, .Laes_k128)
    bl      SYM(mako_aes128_expand_key)
    add     x0, sp, #256
    add     x1, sp, #16
    ADR_PAGE(x2, .Laes_p128)
    ADD_PAGEOFF(x2, .Laes_p128)
    bl      SYM(mako_aes128_encrypt_block)
    add     x0, sp, #256
    ADR_PAGE(x1, .Laes_c128)
    ADD_PAGEOFF(x1, .Laes_c128)
    mov     x2, #16
    bl      .Laes_eq
    cbz     x0, .Laes_v_fail

    /* 2. FIPS 197 AES-256 block */
    add     x0, sp, #16
    ADR_PAGE(x1, .Laes_k256_fips)
    ADD_PAGEOFF(x1, .Laes_k256_fips)
    bl      SYM(mako_aes256_expand_key)
    add     x0, sp, #256
    add     x1, sp, #16
    ADR_PAGE(x2, .Laes_p256)
    ADD_PAGEOFF(x2, .Laes_p256)
    bl      SYM(mako_aes256_encrypt_block)
    add     x0, sp, #256
    ADR_PAGE(x1, .Laes_c256)
    ADD_PAGEOFF(x1, .Laes_c256)
    mov     x2, #16
    bl      .Laes_eq
    cbz     x0, .Laes_v_fail

    /* 3. NIST SP 800-38A AES-128-CTR */
    add     x0, sp, #256
    ADR_PAGE(x1, .Lctr_pt)
    ADD_PAGEOFF(x1, .Lctr_pt)
    mov     x2, #64
    ADR_PAGE(x3, .Laes_k128)
    ADD_PAGEOFF(x3, .Laes_k128)
    ADR_PAGE(x4, .Lctr_iv)
    ADD_PAGEOFF(x4, .Lctr_iv)
    bl      SYM(mako_aes128_ctr_xor)
    add     x0, sp, #256
    ADR_PAGE(x1, .Lctr128_ct)
    ADD_PAGEOFF(x1, .Lctr128_ct)
    mov     x2, #64
    bl      .Laes_eq
    cbz     x0, .Laes_v_fail

    /* 4. NIST SP 800-38A AES-256-CTR */
    add     x0, sp, #256
    ADR_PAGE(x1, .Lctr_pt)
    ADD_PAGEOFF(x1, .Lctr_pt)
    mov     x2, #64
    ADR_PAGE(x3, .Lctr_k256)
    ADD_PAGEOFF(x3, .Lctr_k256)
    ADR_PAGE(x4, .Lctr_iv)
    ADD_PAGEOFF(x4, .Lctr_iv)
    bl      SYM(mako_aes256_ctr_xor)
    add     x0, sp, #256
    ADR_PAGE(x1, .Lctr256_ct)
    ADD_PAGEOFF(x1, .Lctr256_ct)
    mov     x2, #64
    bl      .Laes_eq
    cbz     x0, .Laes_v_fail

    /* 5. NIST SP 800-38D GCM TC1 (empty AAD & PT) */
    add     x0, sp, #256
    add     x1, sp, #416
    ADR_PAGE(x2, .Lgcm1_zero)
    ADD_PAGEOFF(x2, .Lgcm1_zero)
    mov     x3, x2
    mov     x4, x2
    mov     x5, #0
    mov     x6, x2
    mov     x7, #0
    bl      SYM(mako_aes128_gcm_seal)
    add     x0, sp, #416
    ADR_PAGE(x1, .Lgcm1_tag)
    ADD_PAGEOFF(x1, .Lgcm1_tag)
    mov     x2, #16
    bl      .Laes_eq
    cbz     x0, .Laes_v_fail

    /* 6. NIST SP 800-38D GCM TC4 (60B PT, 20B AAD) seal + open + tamper */
    add     x0, sp, #256
    add     x1, sp, #416
    ADR_PAGE(x2, .Lgcm4_key)
    ADD_PAGEOFF(x2, .Lgcm4_key)
    ADR_PAGE(x3, .Lgcm4_iv)
    ADD_PAGEOFF(x3, .Lgcm4_iv)
    ADR_PAGE(x4, .Lgcm4_aad)
    ADD_PAGEOFF(x4, .Lgcm4_aad)
    mov     x5, #20
    ADR_PAGE(x6, .Lgcm4_pt)
    ADD_PAGEOFF(x6, .Lgcm4_pt)
    mov     x7, #60
    bl      SYM(mako_aes128_gcm_seal)
    add     x0, sp, #256
    ADR_PAGE(x1, .Lgcm4_ct)
    ADD_PAGEOFF(x1, .Lgcm4_ct)
    mov     x2, #60
    bl      .Laes_eq
    cbz     x0, .Laes_v_fail
    add     x0, sp, #416
    ADR_PAGE(x1, .Lgcm4_tag)
    ADD_PAGEOFF(x1, .Lgcm4_tag)
    mov     x2, #16
    bl      .Laes_eq
    cbz     x0, .Laes_v_fail

    add     x0, sp, #336
    ADR_PAGE(x1, .Lgcm4_key)
    ADD_PAGEOFF(x1, .Lgcm4_key)
    ADR_PAGE(x2, .Lgcm4_iv)
    ADD_PAGEOFF(x2, .Lgcm4_iv)
    ADR_PAGE(x3, .Lgcm4_aad)
    ADD_PAGEOFF(x3, .Lgcm4_aad)
    mov     x4, #20
    add     x5, sp, #256
    mov     x6, #60
    add     x7, sp, #416
    bl      SYM(mako_aes128_gcm_open)
    cbnz    x0, .Laes_v_fail
    add     x0, sp, #336
    ADR_PAGE(x1, .Lgcm4_pt)
    ADD_PAGEOFF(x1, .Lgcm4_pt)
    mov     x2, #60
    bl      .Laes_eq
    cbz     x0, .Laes_v_fail

    /* Tamper tag -> MAKO_ERR_CRYPTO */
    ldrb    w8, [sp, #431]
    eor     w8, w8, #1
    strb    w8, [sp, #431]
    add     x0, sp, #336
    ADR_PAGE(x1, .Lgcm4_key)
    ADD_PAGEOFF(x1, .Lgcm4_key)
    ADR_PAGE(x2, .Lgcm4_iv)
    ADD_PAGEOFF(x2, .Lgcm4_iv)
    ADR_PAGE(x3, .Lgcm4_aad)
    ADD_PAGEOFF(x3, .Lgcm4_aad)
    mov     x4, #20
    add     x5, sp, #256
    mov     x6, #60
    add     x7, sp, #416
    bl      SYM(mako_aes128_gcm_open)
    cmn     x0, #15
    b.ne    .Laes_v_fail

    mov     x0, #0
    b       .Laes_v_ret
.Laes_v_fail:
    mov     x0, #1
.Laes_v_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_aes_ctr_gcm_vectors

/* Seeded fuzz: 32 trials of AES-256-CTR in-place roundtrip + AES-128-GCM seal/open/tamper. */
FN_BEGIN mako_test_aes_ctr_gcm_fuzz
    sub     sp, sp, #688
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=#48(16), key=#64(32), iv=#96(16), tag=#112(16),
     * aad=#128(64), pt=#192(208), buf=#400(208) */

    add     x0, sp, #48
    movz    x1, #0xae51
    movk    x1, #0x2856, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #32
.Laes_f_loop:
    cbz     x19, .Laes_f_ok
    sub     x19, x19, #1

    mov     x20, #0
.Laes_f_fill:
    cmp     x20, #336
    b.hs    .Laes_f_run
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20]
    add     x20, x20, #8
    b       .Laes_f_fill

.Laes_f_run:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x21, x0, #31
    lsr     x22, x0, #16
    and     x22, x22, #127
    lsr     x8, x0, #24
    and     x8, x8, #63
    add     x22, x22, x8                /* plen in 0..190 */

    /* 1. AES-256-CTR involutive in-place roundtrip */
    add     x0, sp, #400
    add     x1, sp, #192
    mov     x2, x22
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #400
    add     x1, sp, #400
    mov     x2, x22
    add     x3, sp, #64
    add     x4, sp, #96
    bl      SYM(mako_aes256_ctr_xor)
    add     x0, sp, #400
    add     x1, sp, #400
    mov     x2, x22
    add     x3, sp, #64
    add     x4, sp, #96
    bl      SYM(mako_aes256_ctr_xor)
    add     x0, sp, #400
    add     x1, sp, #192
    mov     x2, x22
    bl      .Laes_eq
    cbz     x0, .Laes_f_fail

    /* 2. AES-128-GCM in-place seal + open + tamper reject */
    add     x0, sp, #400
    add     x1, sp, #112
    add     x2, sp, #64
    add     x3, sp, #96
    add     x4, sp, #128
    mov     x5, x21
    add     x6, sp, #400
    mov     x7, x22
    bl      SYM(mako_aes128_gcm_seal)

    add     x0, sp, #400
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    mov     x4, x21
    add     x5, sp, #400
    mov     x6, x22
    add     x7, sp, #112
    bl      SYM(mako_aes128_gcm_open)
    cbnz    x0, .Laes_f_fail

    add     x0, sp, #400
    add     x1, sp, #192
    mov     x2, x22
    bl      .Laes_eq
    cbz     x0, .Laes_f_fail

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
    bl      SYM(mako_aes128_gcm_open)
    cmn     x0, #15
    b.ne    .Laes_f_fail
    b       .Laes_f_loop

.Laes_f_ok:
    mov     x0, #0
    b       .Laes_f_ret
.Laes_f_fail:
    mov     x0, #1
.Laes_f_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #688
    ret
FN_END mako_test_aes_ctr_gcm_fuzz
