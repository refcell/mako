/* Native AArch64 vector + streaming + seeded fuzz tests for Keccak-256 and SHA3-256. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_msg_abc:
    .ascii "abc"
L_msg_transfer:
    .ascii "Transfer(address,address,uint256)"

.p2align 3
/* keccak256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470 */
L_exp_keccak_empty:
    .byte 0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c
    .byte 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0
    .byte 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b
    .byte 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70

/* keccak256("abc") = 4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45 */
L_exp_keccak_abc:
    .byte 0x4e, 0x03, 0x65, 0x7a, 0xea, 0x45, 0xa9, 0x4f
    .byte 0xc7, 0xd4, 0x7b, 0xa8, 0x26, 0xc8, 0xd6, 0x67
    .byte 0xc0, 0xd1, 0xe6, 0xe3, 0x3a, 0x64, 0xa0, 0x36
    .byte 0xec, 0x44, 0xf5, 0x8f, 0xa1, 0x2d, 0x6c, 0x45

/* keccak256("Transfer(address,address,uint256)") */
L_exp_keccak_transfer:
    .byte 0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b
    .byte 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa
    .byte 0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16
    .byte 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef

/* keccak256("a" * 135) — pad byte lands on last rate byte 135 (0x01 ^ 0x80 = 0x81) */
L_exp_keccak_135a:
    .byte 0x34, 0x36, 0x7d, 0xc2, 0x48, 0xbb, 0xd8, 0x32
    .byte 0xf4, 0xe3, 0xe6, 0x9d, 0xfa, 0xac, 0x2f, 0x92
    .byte 0x63, 0x8b, 0xd0, 0xbb, 0xd1, 0x8f, 0x29, 0x12
    .byte 0xba, 0x4e, 0xf4, 0x54, 0x91, 0x9c, 0xf4, 0x46

/* keccak256("a" * 136) — exact rate boundary (extra padding block) */
L_exp_keccak_136a:
    .byte 0xa6, 0xc4, 0xd4, 0x03, 0x27, 0x9f, 0xe3, 0xe0
    .byte 0xaf, 0x03, 0x72, 0x9c, 0xaa, 0xda, 0x83, 0x74
    .byte 0xb5, 0xca, 0x54, 0xd8, 0x06, 0x53, 0x29, 0xa3
    .byte 0xeb, 0xca, 0xeb, 0x4b, 0x60, 0xaa, 0x38, 0x6e

/* keccak256("a" * 137) — rate + 1 boundary */
L_exp_keccak_137a:
    .byte 0xd8, 0x69, 0xf6, 0x39, 0xc7, 0x04, 0x6b, 0x49
    .byte 0x29, 0xfc, 0x92, 0xa4, 0xd9, 0x88, 0xa8, 0xb2
    .byte 0x2c, 0x55, 0xfb, 0xad, 0xb8, 0x02, 0xc0, 0xc6
    .byte 0x6e, 0xbc, 0xd4, 0x84, 0xf1, 0x91, 0x5f, 0x39

/* keccak256(0x00, 0x01, ..., 0xff, 0x00, ..., 0x0f) (272 bytes = 2 full rate blocks) */
L_exp_keccak_272seq:
    .byte 0xfd, 0xf2, 0xec, 0x49, 0xe7, 0x49, 0x96, 0x0d
    .byte 0x3c, 0x85, 0x21, 0xa0, 0x21, 0x9a, 0xf8, 0xd0
    .byte 0x3e, 0x30, 0xe2, 0xb3, 0xbf, 0x19, 0xbd, 0x16
    .byte 0x15, 0x0e, 0xe0, 0xea, 0xf1, 0x33, 0xd6, 0x6e

/* sha3_256("") = a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a */
L_exp_sha3_empty:
    .byte 0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66
    .byte 0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62
    .byte 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa
    .byte 0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a

/* sha3_256("abc") = 3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532 */
L_exp_sha3_abc:
    .byte 0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2
    .byte 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd
    .byte 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b
    .byte 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32

/* Test 1: Official Ethereum Keccak-256 and NIST FIPS 202 SHA3-256 vectors. */
FN_BEGIN mako_test_keccak256_vectors
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    /* out[32] at [sp, #16] */

    /* 1. keccak256("") */
    add     x0, sp, #16
    mov     x1, x0
    mov     x2, #0
    bl      SYM(mako_keccak256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_keccak_empty)
    ADD_PAGEOFF(x1, L_exp_keccak_empty)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkv_fail

    /* 2. keccak256("abc") */
    add     x0, sp, #16
    ADR_PAGE(x1, L_msg_abc)
    ADD_PAGEOFF(x1, L_msg_abc)
    mov     x2, #3
    bl      SYM(mako_keccak256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_keccak_abc)
    ADD_PAGEOFF(x1, L_exp_keccak_abc)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkv_fail

    /* 3. keccak256("Transfer(address,address,uint256)") */
    add     x0, sp, #16
    ADR_PAGE(x1, L_msg_transfer)
    ADD_PAGEOFF(x1, L_msg_transfer)
    mov     x2, #33
    bl      SYM(mako_keccak256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_keccak_transfer)
    ADD_PAGEOFF(x1, L_exp_keccak_transfer)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkv_fail

    /* 4. sha3_256("") */
    add     x0, sp, #16
    mov     x1, x0
    mov     x2, #0
    bl      SYM(mako_sha3_256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_sha3_empty)
    ADD_PAGEOFF(x1, L_exp_sha3_empty)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkv_fail

    /* 5. sha3_256("abc") */
    add     x0, sp, #16
    ADR_PAGE(x1, L_msg_abc)
    ADD_PAGEOFF(x1, L_msg_abc)
    mov     x2, #3
    bl      SYM(mako_sha3_256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_sha3_abc)
    ADD_PAGEOFF(x1, L_exp_sha3_abc)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkv_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #64
    ret
.Lkv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_keccak256_vectors

/* Test 2: Rate boundaries (135, 136, 137, 272 bytes) & streaming equivalence. */
FN_BEGIN mako_test_keccak256_boundaries
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* out[32] at [sp,#16], buf[272] at [sp,#48], ctx[208] at [sp,#336] */

    /* Fill buf[0..136] with 'a' (0x61). */
    add     x0, sp, #48
    mov     w1, #0x61
    mov     x2, #137
.Lkb_fill_a:
    strb    w1, [x0], #1
    subs    x2, x2, #1
    b.ne    .Lkb_fill_a

    /* len = 135 (pad byte 0x01 collides with 0x80 at byte 135) */
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #135
    bl      SYM(mako_keccak256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_keccak_135a)
    ADD_PAGEOFF(x1, L_exp_keccak_135a)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkb_fail

    /* len = 136 (exact rate boundary) */
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #136
    bl      SYM(mako_keccak256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_keccak_136a)
    ADD_PAGEOFF(x1, L_exp_keccak_136a)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkb_fail

    /* len = 137 (rate + 1) */
    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #137
    bl      SYM(mako_keccak256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_keccak_137a)
    ADD_PAGEOFF(x1, L_exp_keccak_137a)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkb_fail

    /* Fill buf[0..271] with i & 0xFF and test both one-shot & chunked streaming. */
    add     x0, sp, #48
    mov     x1, #0
.Lkb_fill_seq:
    strb    w1, [x0, x1]
    add     x1, x1, #1
    cmp     x1, #272
    b.lo    .Lkb_fill_seq

    add     x0, sp, #16
    add     x1, sp, #48
    mov     x2, #272
    bl      SYM(mako_keccak256)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_keccak_272seq)
    ADD_PAGEOFF(x1, L_exp_keccak_272seq)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkb_fail

    /* Stream same 272 bytes in awkward chunks: 17 + 119 + 1 + 135 = 272. */
    add     x0, sp, #336
    bl      SYM(mako_keccak_init)
    add     x0, sp, #336
    add     x1, sp, #48
    mov     x2, #17
    bl      SYM(mako_keccak_update)
    add     x0, sp, #336
    add     x1, sp, #(48 + 17)
    mov     x2, #119
    bl      SYM(mako_keccak_update)
    add     x0, sp, #336
    add     x1, sp, #(48 + 136)
    mov     x2, #1
    bl      SYM(mako_keccak_update)
    add     x0, sp, #336
    add     x1, sp, #(48 + 137)
    mov     x2, #135
    bl      SYM(mako_keccak_update)
    add     x0, sp, #336
    add     x1, sp, #16
    bl      SYM(mako_keccak_final)
    add     x0, sp, #16
    ADR_PAGE(x1, L_exp_keccak_272seq)
    ADD_PAGEOFF(x1, L_exp_keccak_272seq)
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkb_fail

    mov     x0, #0
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
.Lkb_fail:
    mov     x0, #1
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_test_keccak256_boundaries

/* Test 3: Seeded fuzz verifying streaming-vs-oneshot equivalence across 256 random
 * messages (lengths 0..511) split at arbitrary random chunk boundaries. */
FN_BEGIN mako_test_keccak256_fuzz_streaming
    sub     sp, sp, #896
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* prng=[sp,#64], out1=[sp,#96], out2=[sp,#128], ctx=[sp,#160], buf[512]=[sp,#368] */

    add     x0, sp, #64
    movz    x1, #0x4b45
    movk    x1, #0x4343, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #256
.Lkf_iter:
    cbz     x19, .Lkf_ok
    sub     x19, x19, #1

    /* Choose random length in [0, 511] and fill buf with PRNG words. */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x20, x0, #511
    add     x21, sp, #368
    mov     x22, #64
.Lkf_fill:
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [x21], #8
    subs    x22, x22, #1
    b.ne    .Lkf_fill

    /* One-shot hash -> out1 */
    add     x0, sp, #96
    add     x1, sp, #368
    mov     x2, x20
    bl      SYM(mako_keccak256)

    /* Streaming hash with random chunk sizes -> out2 */
    add     x0, sp, #160
    bl      SYM(mako_keccak_init)
    mov     x21, #0                    /* offset */
.Lkf_chunk:
    cmp     x21, x20
    b.hs    .Lkf_chunk_done
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x22, x0, #63               /* chunk in [0, 63] */
    sub     x23, x20, x21              /* remaining */
    cmp     x22, x23
    csel    x22, x22, x23, lo
    add     x0, sp, #160
    add     x1, sp, #368
    add     x1, x1, x21
    mov     x2, x22
    bl      SYM(mako_keccak_update)
    add     x21, x21, x22
    b       .Lkf_chunk
.Lkf_chunk_done:
    add     x0, sp, #160
    add     x1, sp, #128
    bl      SYM(mako_keccak_final)

    add     x0, sp, #96
    add     x1, sp, #128
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lkf_fail
    b       .Lkf_iter

.Lkf_ok:
    mov     x0, #0
    b       .Lkf_done
.Lkf_fail:
    mov     x0, #1
.Lkf_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #896
    ret
FN_END mako_test_keccak256_fuzz_streaming
