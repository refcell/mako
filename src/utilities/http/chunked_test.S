/* Native AArch64 tests & seeded fuzz for RFC 9112 §7.1 HTTP/1.1 chunked codec. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

SECTION_RODATA
.p2align 3
L_cht_wire1:
    .ascii  "7;ext=foo\r\nHello, \r\n5\r\nBase!\r\n0\r\n\r\n"
.set L_cht_wire1_len, . - L_cht_wire1
L_cht_exp1:
    .ascii  "Hello, Base!"
L_cht_trunc:
    .ascii  "5\r\nHel"
.set L_cht_trunc_len, . - L_cht_trunc
L_cht_barelf:
    .ascii  "5\nHello\r\n0\r\n\r\n"
.set L_cht_barelf_len, . - L_cht_barelf
L_cht_badtail:
    .ascii  "5\r\nHelloXX0\r\n\r\n"
.set L_cht_badtail_len, . - L_cht_badtail
L_cht_sign:
    .ascii  "+5\r\nHello\r\n0\r\n\r\n"
.set L_cht_sign_len, . - L_cht_sign
L_cht_big:
    .ascii  "1000001\r\n"
.set L_cht_big_len, . - L_cht_big
L_cht_term_exp:
    .ascii  "0\r\n\r\n"

.text

FN_BEGIN mako_test_http_chunked_codec
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..95]   = MakoPrng (32B)
     * [sp+96..103]  = consumed
     * [sp+112..239] = decoded scratch (128B)
     * [sp+240..367] = input scratch (128B)
     * [sp+368..511] = encoded wire scratch (144B) */

    /* 1. Multi-chunk decode with ;ext=foo -> "Hello, Base!" */
    ADR_PAGE(x0, L_cht_wire1)
    ADD_PAGEOFF(x0, L_cht_wire1)
    mov     x1, #L_cht_wire1_len
    add     x2, sp, #112
    mov     x3, #128
    add     x4, sp, #96
    bl      SYM(mako_http_chunk_decode)
    cmp     x0, #12
    b.ne    .Lcht_fail
    ldr     x8, [sp, #96]
    mov     x9, #L_cht_wire1_len
    cmp     x8, x9
    b.ne    .Lcht_fail
    add     x0, sp, #112
    ADR_PAGE(x1, L_cht_exp1)
    ADD_PAGEOFF(x1, L_cht_exp1)
    mov     x2, #12
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lcht_fail

    /* 2. Anti-smuggling rejections: truncated (BOUNDS), bare LF, bad tail, +sign, >16MiB */
    ADR_PAGE(x0, L_cht_trunc)
    ADD_PAGEOFF(x0, L_cht_trunc)
    mov     x1, #L_cht_trunc_len
    add     x2, sp, #112
    mov     x3, #128
    add     x4, sp, #96
    bl      SYM(mako_http_chunk_decode)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lcht_fail

    ADR_PAGE(x0, L_cht_barelf)
    ADD_PAGEOFF(x0, L_cht_barelf)
    mov     x1, #L_cht_barelf_len
    add     x2, sp, #112
    mov     x3, #128
    add     x4, sp, #96
    bl      SYM(mako_http_chunk_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lcht_fail

    ADR_PAGE(x0, L_cht_badtail)
    ADD_PAGEOFF(x0, L_cht_badtail)
    mov     x1, #L_cht_badtail_len
    add     x2, sp, #112
    mov     x3, #128
    add     x4, sp, #96
    bl      SYM(mako_http_chunk_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lcht_fail

    ADR_PAGE(x0, L_cht_sign)
    ADD_PAGEOFF(x0, L_cht_sign)
    mov     x1, #L_cht_sign_len
    add     x2, sp, #112
    mov     x3, #128
    add     x4, sp, #96
    bl      SYM(mako_http_chunk_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lcht_fail

    ADR_PAGE(x0, L_cht_big)
    ADD_PAGEOFF(x0, L_cht_big)
    mov     x1, #L_cht_big_len
    add     x2, sp, #112
    mov     x3, #128
    add     x4, sp, #96
    bl      SYM(mako_http_chunk_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lcht_fail

    /* 3. Terminal 0-chunk encodes to "0\r\n\r\n" */
    add     x0, sp, #240
    mov     x1, #0
    add     x2, sp, #368
    mov     x3, #144
    bl      SYM(mako_http_chunk_encode)
    cmp     x0, #5
    b.ne    .Lcht_fail
    add     x0, sp, #368
    ADR_PAGE(x1, L_cht_term_exp)
    ADD_PAGEOFF(x1, L_cht_term_exp)
    mov     x2, #5
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lcht_fail

    /* 4. 64-iter seeded fuzz: random payload split into 2 chunks -> encode -> decode roundtrip */
    add     x0, sp, #64
    movz    x1, #0x9112
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Lcht_fuzz:
    cmp     x19, #64
    b.hs    .Lcht_ok
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x20, x0, #63                /* total payload len 0..63 */
    add     x20, x20, #1                /* 1..64 */
    mov     x21, #0
.Lcht_fill:
    cmp     x21, x20
    b.hs    .Lcht_enc
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    add     x8, sp, #240
    strb    w0, [x8, x21]
    add     x21, x21, #1
    b       .Lcht_fill
.Lcht_enc:
    lsr     x21, x20, #1                /* split1 = len / 2 */
    sub     x22, x20, x21               /* split2 = len - split1 */
    mov     x23, #0                     /* wire_len */
    cbz     x21, .Lcht_enc2
    add     x0, sp, #240
    mov     x1, x21
    add     x2, sp, #368
    mov     x3, #144
    bl      SYM(mako_http_chunk_encode)
    cmp     x0, #0
    b.lt    .Lcht_fail
    mov     x23, x0
.Lcht_enc2:
    add     x0, sp, #240
    add     x0, x0, x21
    mov     x1, x22
    add     x2, sp, #368
    add     x2, x2, x23
    mov     x3, #144
    sub     x3, x3, x23
    bl      SYM(mako_http_chunk_encode)
    cmp     x0, #0
    b.lt    .Lcht_fail
    add     x23, x23, x0
    /* Append terminal 0\r\n\r\n */
    add     x0, sp, #240
    mov     x1, #0
    add     x2, sp, #368
    add     x2, x2, x23
    mov     x3, #144
    sub     x3, x3, x23
    bl      SYM(mako_http_chunk_encode)
    cmp     x0, #5
    b.ne    .Lcht_fail
    add     x23, x23, x0
    /* Decode & compare */
    add     x0, sp, #368
    mov     x1, x23
    add     x2, sp, #112
    mov     x3, #128
    add     x4, sp, #96
    bl      SYM(mako_http_chunk_decode)
    cmp     x0, x20
    b.ne    .Lcht_fail
    ldr     x8, [sp, #96]
    cmp     x8, x23
    b.ne    .Lcht_fail
    add     x0, sp, #112
    add     x1, sp, #240
    mov     x2, x20
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lcht_fail
    add     x19, x19, #1
    b       .Lcht_fuzz
.Lcht_ok:
    mov     x0, #0
    b       .Lcht_ret
.Lcht_fail:
    mov     x0, #1
.Lcht_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_http_chunked_codec
