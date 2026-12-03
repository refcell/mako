/* Native AArch64 NIST FIPS 180-4 SHA-256 + RFC 4231 HMAC-SHA256 + fuzz tests. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_s_abc:
    .ascii "abc"
L_s_448:
    .ascii "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
L_h_tc1_msg:
    .ascii "Hi There"
L_h_tc2_key:
    .ascii "Jefe"
L_h_tc2_msg:
    .ascii "what do ya want for nothing?"
L_h_tc6_msg:
    .ascii "Test Using Larger Than Block-Size Key - Hash Key First"

.p2align 3
L_exp_sha_empty:
    .byte 0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14
    .byte 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24
    .byte 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c
    .byte 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55

L_exp_sha_abc:
    .byte 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea
    .byte 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23
    .byte 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c
    .byte 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad

L_exp_sha_448:
    .byte 0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8
    .byte 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39
    .byte 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67
    .byte 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1

L_exp_sha_55a:
    .byte 0x9f, 0x43, 0x90, 0xf8, 0xd3, 0x0c, 0x2d, 0xd9
    .byte 0x2e, 0xc9, 0xf0, 0x95, 0xb6, 0x5e, 0x2b, 0x9a
    .byte 0xe9, 0xb0, 0xa9, 0x25, 0xa5, 0x25, 0x8e, 0x24
    .byte 0x1c, 0x9f, 0x1e, 0x91, 0x0f, 0x73, 0x43, 0x18

L_exp_sha_56a:
    .byte 0xb3, 0x54, 0x39, 0xa4, 0xac, 0x6f, 0x09, 0x48
    .byte 0xb6, 0xd6, 0xf9, 0xe3, 0xc6, 0xaf, 0x0f, 0x5f
    .byte 0x59, 0x0c, 0xe2, 0x0f, 0x1b, 0xde, 0x70, 0x90
    .byte 0xef, 0x79, 0x70, 0x68, 0x6e, 0xc6, 0x73, 0x8a

L_exp_sha_64a:
    .byte 0xff, 0xe0, 0x54, 0xfe, 0x7a, 0xe0, 0xcb, 0x6d
    .byte 0xc6, 0x5c, 0x3a, 0xf9, 0xb6, 0x1d, 0x52, 0x09
    .byte 0xf4, 0x39, 0x85, 0x1d, 0xb4, 0x3d, 0x0b, 0xa5
    .byte 0x99, 0x73, 0x37, 0xdf, 0x15, 0x46, 0x68, 0xeb

L_exp_sha_128seq:
    .byte 0x47, 0x1f, 0xb9, 0x43, 0xaa, 0x23, 0xc5, 0x11
    .byte 0xf6, 0xf7, 0x2f, 0x8d, 0x16, 0x52, 0xd9, 0xc8
    .byte 0x80, 0xcf, 0xa3, 0x92, 0xad, 0x80, 0x50, 0x31
    .byte 0x20, 0x54, 0x77, 0x03, 0xe5, 0x6a, 0x2b, 0xe5

L_exp_hmac_tc1:
    .byte 0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53
    .byte 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b
    .byte 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7
    .byte 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7

L_exp_hmac_tc2:
    .byte 0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e
    .byte 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7
    .byte 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83
    .byte 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43

L_exp_hmac_tc3:
    .byte 0x77, 0x3e, 0xa9, 0x1e, 0x36, 0x80, 0x0e, 0x46
    .byte 0x85, 0x4d, 0xb8, 0xeb, 0xd0, 0x91, 0x81, 0xa7
    .byte 0x29, 0x59, 0x09, 0x8b, 0x3e, 0xf8, 0xc1, 0x22
    .byte 0xd9, 0x63, 0x55, 0x14, 0xce, 0xd5, 0x65, 0xfe

L_exp_hmac_tc6:
    .byte 0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f
    .byte 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5, 0xb7, 0x7f
    .byte 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14
    .byte 0x05, 0x46, 0x04, 0x0f, 0x0e, 0xe3, 0x7f, 0x54

/* Test 1: NIST FIPS 180-4 SHA-256 vectors and 55/56/64/128-byte block boundaries. */
FN_BEGIN mako_test_sha256_vectors
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    /* out[32] at [sp,#16], buf[128] at [sp,#48] */

    /* "" */
    add     x0, sp, #16
    mov     x1, x0
    mov     x2, #0
    bl      SYM(mako_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_sha_empty)
    ADD_PAGEOFF(x1, L_exp_sha_empty)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail

    /* "abc" */
    add     x0, sp, #16
    ADR_PAGE(x1, L_s_abc)
    ADD_PAGEOFF(x1, L_s_abc)
    mov     x2, #3
    bl      SYM(mako_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_sha_abc)
    ADD_PAGEOFF(x1, L_exp_sha_abc)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail

    /* 448-bit FIPS vector (56 bytes -> forces extra padding block) */
    add     x0, sp, #16
    ADR_PAGE(x1, L_s_448)
    ADD_PAGEOFF(x1, L_s_448)
    mov     x2, #56
    bl      SYM(mako_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_sha_448)
    ADD_PAGEOFF(x1, L_exp_sha_448)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail

    /* Fill buf with 64 x 'a' and test lengths 55, 56, 64. */
    add     x0, sp, #48
    mov     w1, #0x61
    mov     x2, #64
.Lsv_fill_a:
    strb    w1, [x0], #1
    subs    x2, x2, #1
    b.ne    .Lsv_fill_a

    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #55
    bl      SYM(mako_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_sha_55a)
    ADD_PAGEOFF(x1, L_exp_sha_55a)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail

    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #56
    bl      SYM(mako_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_sha_56a)
    ADD_PAGEOFF(x1, L_exp_sha_56a)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail

    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #64
    bl      SYM(mako_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_sha_64a)
    ADD_PAGEOFF(x1, L_exp_sha_64a)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail

    /* 128-byte sequence 0x00..0x7f */
    add     x0, sp, #48
    mov     x1, #0
.Lsv_fill_seq:
    strb    w1, [x0, x1]
    add     x1, x1, #1
    cmp     x1, #128
    b.lo    .Lsv_fill_seq

    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #128
    bl      SYM(mako_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_sha_128seq)
    ADD_PAGEOFF(x1, L_exp_sha_128seq)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsv_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #192
    ret
.Lsv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_sha256_vectors

/* Test 2: RFC 4231 HMAC-SHA256 official test cases 1, 2, 3, and 6 (long key > 64B). */
FN_BEGIN mako_test_hmac_sha256_vectors
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    /* out[32] at [sp,#16], key[144] at [sp,#48], msg[64] at [sp,#192] */

    /* TC1: key = 0x0b * 20, msg = "Hi There" */
    add     x0, sp, #48
    mov     w1, #0x0b
    mov     x2, #20
.Lhv_f1:
    strb    w1, [x0], #1
    subs    x2, x2, #1
    b.ne    .Lhv_f1
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #20
    ADR_PAGE(x3, L_h_tc1_msg)
    ADD_PAGEOFF(x3, L_h_tc1_msg)
    mov     x4, #8
    bl      SYM(mako_hmac_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_hmac_tc1)
    ADD_PAGEOFF(x1, L_exp_hmac_tc1)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lhv_fail

    /* TC2: key = "Jefe", msg = "what do ya want for nothing?" */
    add     x0, sp, #16
    ADR_PAGE(x1, L_h_tc2_key)
    ADD_PAGEOFF(x1, L_h_tc2_key)
    mov     x2, #4
    ADR_PAGE(x3, L_h_tc2_msg)
    ADD_PAGEOFF(x3, L_h_tc2_msg)
    mov     x4, #28
    bl      SYM(mako_hmac_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_hmac_tc2)
    ADD_PAGEOFF(x1, L_exp_hmac_tc2)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lhv_fail

    /* TC3: key = 0xaa * 20, msg = 0xdd * 50 */
    add     x0, sp, #48
    mov     w1, #0xaa
    mov     x2, #131
.Lhv_faa:
    strb    w1, [x0], #1
    subs    x2, x2, #1
    b.ne    .Lhv_faa
    add     x0, sp, #192
    mov     w1, #0xdd
    mov     x2, #50
.Lhv_fdd:
    strb    w1, [x0], #1
    subs    x2, x2, #1
    b.ne    .Lhv_fdd
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #20
    add     x3, sp, #192
    mov     x4, #50
    bl      SYM(mako_hmac_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_hmac_tc3)
    ADD_PAGEOFF(x1, L_exp_hmac_tc3)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lhv_fail

    /* TC6: key = 0xaa * 131 (> block size), msg = 54B */
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #131
    ADR_PAGE(x3, L_h_tc6_msg)
    ADD_PAGEOFF(x3, L_h_tc6_msg)
    mov     x4, #54
    bl      SYM(mako_hmac_sha256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_hmac_tc6)
    ADD_PAGEOFF(x1, L_exp_hmac_tc6)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lhv_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #256
    ret
.Lhv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_hmac_sha256_vectors

/* Test 3: Seeded fuzz verifying SHA-256 streaming-vs-oneshot equivalence (256 trials). */
FN_BEGIN mako_test_sha256_fuzz_streaming
    sub     sp, sp, #800
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* prng=[sp,#64], out1=[sp,#96], out2=[sp,#128], ctx[112]=[sp,#160], buf[512]=[sp,#272] */

    add     x0, sp, #64
    movz    x1, #0x5348
    movk    x1, #0x4132, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #256
.Lsf_iter:
    cbz     x19, .Lsf_ok
    sub     x19, x19, #1

    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x20, x0, #511
    add     x21, sp, #272
    mov     x22, #64
.Lsf_fill:
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [x21], #8
    subs    x22, x22, #1
    b.ne    .Lsf_fill

    add     x0, sp, #96
    add     x1, sp, #272
    mov     x2, x20
    bl      SYM(mako_sha256)

    add     x0, sp, #160
    bl      SYM(mako_sha256_init)
    mov     x21, #0
.Lsf_chunk:
    cmp     x21, x20
    b.hs    .Lsf_chunk_done
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x22, x0, #31
    sub     x23, x20, x21
    cmp     x22, x23
    csel    x22, x22, x23, lo
    add     x0, sp, #160
    add     x1, sp, #272
    add     x1, x1, x21
    mov     x2, x22
    bl      SYM(mako_sha256_update)
    add     x21, x21, x22
    b       .Lsf_chunk
.Lsf_chunk_done:
    add     x0, sp, #160
    add     x1, sp, #128
    bl      SYM(mako_sha256_final)

    add     x0, sp, #96
    add     x1, sp, #128
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsf_fail
    b       .Lsf_iter

.Lsf_ok:
    mov     x0, #0
    b       .Lsf_done
.Lsf_fail:
    mov     x0, #1
.Lsf_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #800
    ret
FN_END mako_test_sha256_fuzz_streaming
