/* Native AArch64 ISO/IEC 10118-3 + EVM precompile 0x03 RIPEMD-160 vector & fuzz tests. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_r_a:
    .ascii "a"
L_r_abc:
    .ascii "abc"
L_r_md:
    .ascii "message digest"
L_r_az:
    .ascii "abcdefghijklmnopqrstuvwxyz"
L_r_56:
    .ascii "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
L_r_alnum:
    .ascii "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

.p2align 3
/* EVM precompile 0x03 format: 12 zero bytes + 20-byte digest (so mako_u256_eq checks all 32B!) */
L_exp_rmd_empty:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x9c, 0x11, 0x85, 0xa5, 0xc5, 0xe9, 0xfc, 0x54, 0x61, 0x28
    .byte 0x08, 0x97, 0x7e, 0xe8, 0xf5, 0x48, 0xb2, 0x25, 0x8d, 0x31

L_exp_rmd_a:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x0b, 0xdc, 0x9d, 0x2d, 0x25, 0x6b, 0x3e, 0xe9, 0xda, 0xae
    .byte 0x34, 0x7b, 0xe6, 0xf4, 0xdc, 0x83, 0x5a, 0x46, 0x7f, 0xfe

L_exp_rmd_abc:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x8e, 0xb2, 0x08, 0xf7, 0xe0, 0x5d, 0x98, 0x7a, 0x9b, 0x04
    .byte 0x4a, 0x8e, 0x98, 0xc6, 0xb0, 0x87, 0xf1, 0x5a, 0x0b, 0xfc

L_exp_rmd_md:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x5d, 0x06, 0x89, 0xef, 0x49, 0xd2, 0xfa, 0xe5, 0x72, 0xb8
    .byte 0x81, 0xb1, 0x23, 0xa8, 0x5f, 0xfa, 0x21, 0x59, 0x5f, 0x36

L_exp_rmd_az:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0xf7, 0x1c, 0x27, 0x10, 0x9c, 0x69, 0x2c, 0x1b, 0x56, 0xbb
    .byte 0xdc, 0xeb, 0x5b, 0x9d, 0x28, 0x65, 0xb3, 0x70, 0x8d, 0xbc

L_exp_rmd_56:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x12, 0xa0, 0x53, 0x38, 0x4a, 0x9c, 0x0c, 0x88, 0xe4, 0x05
    .byte 0xa0, 0x6c, 0x27, 0xdc, 0xf4, 0x9a, 0xda, 0x62, 0xeb, 0x2b

L_exp_rmd_alnum:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0xb0, 0xe2, 0x0b, 0x6e, 0x31, 0x16, 0x64, 0x02, 0x86, 0xed
    .byte 0x3a, 0x87, 0xa5, 0x71, 0x30, 0x79, 0xb2, 0x1f, 0x51, 0x89

L_exp_rmd_128seq:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x7c, 0x4d, 0x36, 0x07, 0x0c, 0x1e, 0x11, 0x76, 0xb2, 0x96
    .byte 0x0a, 0x1b, 0x0d, 0xd2, 0x31, 0x9d, 0x54, 0x7c, 0xf8, 0xeb

/* Test 1: Official RIPEMD-160 vectors via EVM precompile 0x03 (32B zero-left-padded). */
FN_BEGIN mako_test_ripemd160_vectors
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    /* out32 at [sp,#16], buf[128] at [sp,#48] */

    /* "" */
    add     x0, sp, #16
    mov     x1, x0
    mov     x2, #0
    bl      SYM(mako_ripemd160_precompile)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_rmd_empty)
    ADD_PAGEOFF(x1, L_exp_rmd_empty)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lrv_fail

    /* "a" */
    add     x0, sp, #16
    ADR_PAGE(x1, L_r_a)
    ADD_PAGEOFF(x1, L_r_a)
    mov     x2, #1
    bl      SYM(mako_ripemd160_precompile)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_rmd_a)
    ADD_PAGEOFF(x1, L_exp_rmd_a)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lrv_fail

    /* "abc" */
    add     x0, sp, #16
    ADR_PAGE(x1, L_r_abc)
    ADD_PAGEOFF(x1, L_r_abc)
    mov     x2, #3
    bl      SYM(mako_ripemd160_precompile)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_rmd_abc)
    ADD_PAGEOFF(x1, L_exp_rmd_abc)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lrv_fail

    /* "message digest" */
    add     x0, sp, #16
    ADR_PAGE(x1, L_r_md)
    ADD_PAGEOFF(x1, L_r_md)
    mov     x2, #14
    bl      SYM(mako_ripemd160_precompile)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_rmd_md)
    ADD_PAGEOFF(x1, L_exp_rmd_md)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lrv_fail

    /* "a..z" */
    add     x0, sp, #16
    ADR_PAGE(x1, L_r_az)
    ADD_PAGEOFF(x1, L_r_az)
    mov     x2, #26
    bl      SYM(mako_ripemd160_precompile)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_rmd_az)
    ADD_PAGEOFF(x1, L_exp_rmd_az)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lrv_fail

    /* 56-byte padding boundary */
    add     x0, sp, #16
    ADR_PAGE(x1, L_r_56)
    ADD_PAGEOFF(x1, L_r_56)
    mov     x2, #56
    bl      SYM(mako_ripemd160_precompile)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_rmd_56)
    ADD_PAGEOFF(x1, L_exp_rmd_56)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lrv_fail

    /* 62-byte alnum */
    add     x0, sp, #16
    ADR_PAGE(x1, L_r_alnum)
    ADD_PAGEOFF(x1, L_r_alnum)
    mov     x2, #62
    bl      SYM(mako_ripemd160_precompile)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_rmd_alnum)
    ADD_PAGEOFF(x1, L_exp_rmd_alnum)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lrv_fail

    /* 128-byte sequence 0x00..0x7f */
    add     x0, sp, #48
    mov     x1, #0
.Lrv_seq:
    strb    w1, [x0, x1]
    add     x1, x1, #1
    cmp     x1, #128
    b.lo    .Lrv_seq
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #128
    bl      SYM(mako_ripemd160_precompile)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_rmd_128seq)
    ADD_PAGEOFF(x1, L_exp_rmd_128seq)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lrv_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #192
    ret
.Lrv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_ripemd160_vectors

/* Test 2: Seeded fuzz verifying RIPEMD-160 streaming-vs-oneshot equivalence (256 trials). */
FN_BEGIN mako_test_ripemd160_fuzz_streaming
    sub     sp, sp, #800
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* prng=#64, out1=#96, out2=#128, ctx=#160, buf[512]=#256 */

    add     x0, sp, #64
    movz    x1, #0x524d
    movk    x1, #0x4431, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #256
.Lrf_iter:
    cbz     x19, .Lrf_ok
    sub     x19, x19, #1

    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x20, x0, #511
    add     x21, sp, #256
    mov     x22, #64
.Lrf_fill:
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [x21], #8
    subs    x22, x22, #1
    b.ne    .Lrf_fill

    add     x0, sp, #96
    add     x1, sp, #256
    mov     x2, x20
    bl      SYM(mako_ripemd160_precompile)

    stp     xzr, xzr, [sp, #128]
    add     x0, sp, #160
    bl      SYM(mako_ripemd160_init)
    mov     x21, #0
.Lrf_chunk:
    cmp     x21, x20
    b.hs    .Lrf_chunk_done
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x22, x0, #31
    sub     x23, x20, x21
    cmp     x22, x23
    csel    x22, x22, x23, lo
    add     x0, sp, #160
    add     x1, sp, #256
    add     x1, x1, x21
    mov     x2, x22
    bl      SYM(mako_ripemd160_update)
    add     x21, x21, x22
    b       .Lrf_chunk
.Lrf_chunk_done:
    add     x0, sp, #160
    add     x1, sp, #(128 + 12)
    bl      SYM(mako_ripemd160_final)

    add     x0, sp, #96
    add     x1, sp, #128
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lrf_fail
    b       .Lrf_iter

.Lrf_ok:
    mov     x0, #0
    b       .Lrf_done
.Lrf_fail:
    mov     x0, #1
.Lrf_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #800
    ret
FN_END mako_test_ripemd160_fuzz_streaming
