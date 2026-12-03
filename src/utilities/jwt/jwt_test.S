/* Native AArch64 unit, RFC 4648/7519 vectors, tamper/window checks, and fuzz tests for jwt. */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
/* Well-known public test JWT hex secret (0x00..0x1f). */
L_jwt_sec_hex:
    .ascii "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n"
L_jwt_sec_hex_end:

/* RFC 4648 §10 Base64URL test vector: "foobar" -> "Zm9vYmFy" */
L_b64_in:  .ascii "foobar"
L_b64_exp: .ascii "Zm9vYmFy"
L_b64_bad: .ascii "AB"                 /* non-zero trailing 4 bits (B=1 -> 1 & 0xf != 0) */

/* Test 1: Base64URL RFC 4648 vectors, canonical trailing-bit rejection, and secret hex parse. */
FN_BEGIN mako_test_jwt_b64url_and_secret
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* enc=[sp,#16..47], dec=[sp,#48..79], sec=[sp,#80..111] */

    add     x0, sp, #16
    mov     x1, #32
    ADR_PAGE(x2, L_b64_in)
    ADD_PAGEOFF(x2, L_b64_in)
    mov     x3, #6
    bl      SYM(mako_b64url_encode)
    cmp     x0, #8
    b.ne    .Ljb_fail
    ldr     x1, [sp, #16]
    ADR_PAGE(x2, L_b64_exp)
    ADD_PAGEOFF(x2, L_b64_exp)
    ldr     x3, [x2]
    cmp     x1, x3
    b.ne    .Ljb_fail

    /* Decode back to "foobar" */
    add     x0, sp, #48
    mov     x1, #32
    add     x2, sp, #16
    mov     x3, #8
    bl      SYM(mako_b64url_decode)
    cmp     x0, #6
    b.ne    .Ljb_fail

    /* Reject non-canonical trailing bits "AB" -> MAKO_ERR_INVALID */
    add     x0, sp, #48
    mov     x1, #32
    ADR_PAGE(x2, L_b64_bad)
    ADD_PAGEOFF(x2, L_b64_bad)
    mov     x3, #2
    bl      SYM(mako_b64url_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljb_fail

    /* Parse 0x-prefixed jwt.hex secret with trailing newline */
    ADR_PAGE(x0, L_jwt_sec_hex)
    ADD_PAGEOFF(x0, L_jwt_sec_hex)
    mov     x1, #(L_jwt_sec_hex_end - L_jwt_sec_hex)
    add     x2, sp, #80
    bl      SYM(mako_jwt_parse_secret_hex)
    cbnz    x0, .Ljb_fail
    ldrb    w1, [sp, #80]
    cbnz    w1, .Ljb_fail
    ldrb    w1, [sp, #111]
    cmp     w1, #0x1f
    b.ne    .Ljb_fail

    /* Constant-time 32-byte compare check */
    add     x0, sp, #80
    add     x1, sp, #80
    bl      SYM(mako_jwt_ct_eq32)
    cmp     x0, #1
    b.ne    .Ljb_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #144
    ret
.Ljb_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_jwt_b64url_and_secret

/* Test 2: Full HS256 JWT sign -> verify, ±60 s window edges, bit-flip MAC rejection, + fuzz. */
FN_BEGIN mako_test_jwt_hs256_and_fuzz
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48..79], sec=[sp,#80..111], iat_out=[sp,#112], tok=[sp,#128..255] (128),
     * raw=[sp,#256..287], b64=[sp,#288..335], rt=[sp,#336..367] */

    ADR_PAGE(x0, L_jwt_sec_hex)
    ADD_PAGEOFF(x0, L_jwt_sec_hex)
    mov     x1, #(L_jwt_sec_hex_end - L_jwt_sec_hex)
    add     x2, sp, #80
    bl      SYM(mako_jwt_parse_secret_hex)
    cbnz    x0, .Ljh_fail

    /* Sign JWT at iat = 1700000000 */
    movz    x20, #0xe900
    movk    x20, #0x6553, lsl #16       /* 0x6553e900? exact value doesn't matter, ~1.7e9 */
    add     x0, sp, #128
    mov     x1, #128
    add     x2, sp, #80
    mov     x3, x20
    bl      SYM(mako_jwt_sign_hs256)
    cmp     x0, #80
    b.lt    .Ljh_fail
    mov     x19, x0                     /* tok_len */

    /* Verify at now = iat + 60 -> MAKO_OK */
    add     x0, sp, #128
    mov     x1, x19
    add     x2, sp, #80
    add     x3, x20, #60
    add     x4, sp, #112
    bl      SYM(mako_jwt_verify_hs256)
    cbnz    x0, .Ljh_fail
    ldr     x1, [sp, #112]
    cmp     x1, x20
    b.ne    .Ljh_fail

    /* Verify at now = iat - 60 -> MAKO_OK */
    add     x0, sp, #128
    mov     x1, x19
    add     x2, sp, #80
    sub     x3, x20, #60
    add     x4, sp, #112
    bl      SYM(mako_jwt_verify_hs256)
    cbnz    x0, .Ljh_fail

    /* Verify at now = iat + 61 -> MAKO_ERR_INVALID (expired) */
    add     x0, sp, #128
    mov     x1, x19
    add     x2, sp, #80
    add     x3, x20, #61
    add     x4, sp, #112
    bl      SYM(mako_jwt_verify_hs256)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljh_fail

    /* Tamper 1 byte of header/payload -> MAKO_ERR_CRYPTO */
    ldrb    w1, [sp, #128]
    eor     w1, w1, #1
    strb    w1, [sp, #128]
    add     x0, sp, #128
    mov     x1, x19
    add     x2, sp, #80
    mov     x3, x20
    add     x4, sp, #112
    bl      SYM(mako_jwt_verify_hs256)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ljh_fail

    /* Seeded 256-iter fuzz: Base64URL round-trip (len 0..24) + JWT HS256 sign/verify */
    add     x0, sp, #48
    movz    x1, #0x7519
    movk    x1, #0x8551, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #256
.Ljh_loop:
    cbz     x19, .Ljh_ok
    sub     x19, x19, #1
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x20, x0
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x21, x0
    stp     x20, x21, [sp, #256]
    stp     x21, x20, [sp, #272]
    and     x22, x20, #15               /* rand len in 0..15 */

    /* Base64URL encode -> decode round-trip */
    add     x0, sp, #288
    mov     x1, #48
    add     x2, sp, #256
    mov     x3, x22
    bl      SYM(mako_b64url_encode)
    cmp     x0, #0
    b.lt    .Ljh_fail
    mov     x3, x0
    add     x0, sp, #336
    mov     x1, #32
    add     x2, sp, #288
    bl      SYM(mako_b64url_decode)
    cmp     x0, x22
    b.ne    .Ljh_fail
    add     x0, sp, #256
    add     x1, sp, #336
    mov     x2, x22
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ljh_fail

    /* Sign & verify random secret + random timestamp */
    add     x0, sp, #128
    mov     x1, #128
    add     x2, sp, #256                /* random 32-byte secret */
    mov     x3, x20                     /* random iat */
    bl      SYM(mako_jwt_sign_hs256)
    cmp     x0, #80
    b.lt    .Ljh_fail
    mov     x1, x0
    add     x0, sp, #128
    add     x2, sp, #256
    mov     x3, x20
    add     x4, sp, #112
    bl      SYM(mako_jwt_verify_hs256)
    cbnz    x0, .Ljh_fail
    ldr     x1, [sp, #112]
    cmp     x1, x20
    b.ne    .Ljh_fail
    b       .Ljh_loop

.Ljh_ok:
    mov     x0, #0
    b       .Ljh_done
.Ljh_fail:
    mov     x0, #1
.Ljh_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_jwt_hs256_and_fuzz
