/* Native AArch64 tests for RFC 8259 JSON string unescaper & array iterator. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "json_defs.inc"

SECTION_RODATA
/* Test vector 1: simple escapes + BMP \u00e9 ('é'=C3 A9) + \u20ac ('€'=E2 82 AC)
 * + UTF-16 surrogate pair \uD83D\uDE80 ('🚀'=F0 9F 9A 80). */
L_ja_esc:
    .ascii "a\\\"b\\\\c\\/d\\n\\r\\t\\b\\f\\u00e9\\u20ac\\uD83D\\uDE80" /* 46 bytes */
L_ja_exp:
    .byte 'a', '"', 'b', '\\', 'c', '/', 'd', 0x0a, 0x0d, 0x09, 0x08, 0x0c
    .byte 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x9a, 0x80         /* 21 bytes */
L_ja_bad_sur:  .ascii "\\uD83D"                                        /*  6 bytes */
L_ja_bad_low:  .ascii "\\uDC00"                                        /*  6 bytes */
L_ja_bad_ctl:  .byte 'o', 'k', 0x01                                    /*  3 bytes */
L_ja_bad_esc:  .ascii "\\x"                                            /*  2 bytes */
L_ja_arr:      .ascii " [ 10 , {\"k\":\"v\"} , [true,null] , \"hi\" ] " /* 40 bytes */
L_ja_arr_e1:   .ascii "10"                                             /*  2 bytes */
L_ja_arr_e2:   .ascii "{\"k\":\"v\"}"                                  /*  9 bytes */
L_ja_arr_e3:   .ascii "[true,null]"                                    /* 11 bytes */
L_ja_arr_e4:   .ascii "\"hi\""                                         /*  4 bytes */
L_ja_arr_emp:  .ascii " [  ] "                                         /*  6 bytes */
L_ja_arr_trl:  .ascii "[1,]"                                           /*  4 bytes */

.text
/* i64 mako_test_json_unescape_and_arr(void) -> 0 on pass.
 * Stack: [0..47] save, [48..71] cursor/off/len, [72..103] MakoJsonWriter,
 *        [104..135] MakoPrng (32B), [136..263] raw (128B), [264..519] enc (256B),
 *        [520..647] dec (128B). */
FN_BEGIN mako_test_json_unescape_and_arr
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #656

    /* 1. Unescape vector with all RFC 8259 escapes + 2B/3B/4B UTF-8 */
    ADR_PAGE(x0, L_ja_esc)
    ADD_PAGEOFF(x0, L_ja_esc)
    mov     x1, #44
    add     x2, sp, #520
    mov     x3, #128
    bl      SYM(mako_json_unescape_str)
    cmp     x0, #21
    b.ne    .Ljat_fail
    add     x0, sp, #520
    ADR_PAGE(x1, L_ja_exp)
    ADD_PAGEOFF(x1, L_ja_exp)
    mov     x2, #21
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ljat_fail

    /* 2. Reject lone high surrogate, lone low surrogate, raw control byte, bad escape */
    ADR_PAGE(x0, L_ja_bad_sur)
    ADD_PAGEOFF(x0, L_ja_bad_sur)
    mov     x1, #6
    add     x2, sp, #520
    mov     x3, #128
    bl      SYM(mako_json_unescape_str)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljat_fail

    ADR_PAGE(x0, L_ja_bad_low)
    ADD_PAGEOFF(x0, L_ja_bad_low)
    mov     x1, #6
    add     x2, sp, #520
    mov     x3, #128
    bl      SYM(mako_json_unescape_str)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljat_fail

    ADR_PAGE(x0, L_ja_bad_ctl)
    ADD_PAGEOFF(x0, L_ja_bad_ctl)
    mov     x1, #3
    add     x2, sp, #520
    mov     x3, #128
    bl      SYM(mako_json_unescape_str)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljat_fail

    ADR_PAGE(x0, L_ja_bad_esc)
    ADD_PAGEOFF(x0, L_ja_bad_esc)
    mov     x1, #2
    add     x2, sp, #520
    mov     x3, #128
    bl      SYM(mako_json_unescape_str)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljat_fail

    /* 3. Capacity bounds rejection */
    ADR_PAGE(x0, L_ja_esc)
    ADD_PAGEOFF(x0, L_ja_esc)
    mov     x1, #44
    add     x2, sp, #520
    mov     x3, #10
    bl      SYM(mako_json_unescape_str)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ljat_fail

    /* 4. Streaming array iterator over 4 heterogeneous nested elements */
    ADR_PAGE(x19, L_ja_arr)
    ADD_PAGEOFF(x19, L_ja_arr)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #41
    add     x3, sp, #48
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Ljat_fail

    /* Elem 1: "10" */
    mov     x0, x19
    mov     x1, #41
    add     x2, sp, #48
    add     x3, sp, #56
    add     x4, sp, #64
    bl      SYM(mako_json_arr_next)
    cmp     x0, #1
    b.ne    .Ljat_fail
    ldp     x1, x2, [sp, #56]
    cmp     x2, #2
    b.ne    .Ljat_fail
    add     x0, x19, x1
    ADR_PAGE(x1, L_ja_arr_e1)
    ADD_PAGEOFF(x1, L_ja_arr_e1)
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ljat_fail

    /* Elem 2: "{\"k\":\"v\"}" */
    mov     x0, x19
    mov     x1, #41
    add     x2, sp, #48
    add     x3, sp, #56
    add     x4, sp, #64
    bl      SYM(mako_json_arr_next)
    cmp     x0, #1
    b.ne    .Ljat_fail
    ldp     x1, x2, [sp, #56]
    cmp     x2, #9
    b.ne    .Ljat_fail
    add     x0, x19, x1
    ADR_PAGE(x1, L_ja_arr_e2)
    ADD_PAGEOFF(x1, L_ja_arr_e2)
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ljat_fail

    /* Elem 3: "[true,null]" */
    mov     x0, x19
    mov     x1, #41
    add     x2, sp, #48
    add     x3, sp, #56
    add     x4, sp, #64
    bl      SYM(mako_json_arr_next)
    cmp     x0, #1
    b.ne    .Ljat_fail
    ldp     x1, x2, [sp, #56]
    cmp     x2, #11
    b.ne    .Ljat_fail
    add     x0, x19, x1
    ADR_PAGE(x1, L_ja_arr_e3)
    ADD_PAGEOFF(x1, L_ja_arr_e3)
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ljat_fail

    /* Elem 4: "\"hi\"" */
    mov     x0, x19
    mov     x1, #41
    add     x2, sp, #48
    add     x3, sp, #56
    add     x4, sp, #64
    bl      SYM(mako_json_arr_next)
    cmp     x0, #1
    b.ne    .Ljat_fail
    ldp     x1, x2, [sp, #56]
    cmp     x2, #4
    b.ne    .Ljat_fail
    add     x0, x19, x1
    ADR_PAGE(x1, L_ja_arr_e4)
    ADD_PAGEOFF(x1, L_ja_arr_e4)
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ljat_fail

    /* End of array -> returns 0 */
    mov     x0, x19
    mov     x1, #41
    add     x2, sp, #48
    add     x3, sp, #56
    add     x4, sp, #64
    bl      SYM(mako_json_arr_next)
    cbnz    x0, .Ljat_fail

    /* 5. Empty array " [  ] " -> 0 immediately; trailing comma "[1,]" -> MAKO_ERR_INVALID */
    ADR_PAGE(x19, L_ja_arr_emp)
    ADD_PAGEOFF(x19, L_ja_arr_emp)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #6
    add     x3, sp, #48
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Ljat_fail
    mov     x0, x19
    mov     x1, #6
    add     x2, sp, #48
    add     x3, sp, #56
    add     x4, sp, #64
    bl      SYM(mako_json_arr_next)
    cbnz    x0, .Ljat_fail

    ADR_PAGE(x19, L_ja_arr_trl)
    ADD_PAGEOFF(x19, L_ja_arr_trl)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #4
    add     x3, sp, #48
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Ljat_fail
    mov     x0, x19
    mov     x1, #4
    add     x2, sp, #48
    add     x3, sp, #56
    add     x4, sp, #64
    bl      SYM(mako_json_arr_next)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ljat_fail

    /* 6. 512-iteration seeded round-trip fuzz: mako_json_w_str -> mako_json_unescape_str! */
    add     x0, sp, #104
    movz    x1, #0x7777
    bl      SYM(mako_prng_seed)
    mov     x19, #512
.Ljat_fuzz:
    cbz     x19, .Ljat_ok
    add     x0, sp, #104
    bl      SYM(mako_prng_next)
    and     x20, x0, #31                /* raw_len in [0, 31] */
    mov     x21, #0
.Ljat_fill:
    cmp     x21, x20
    b.hs    .Ljat_rt
    add     x0, sp, #104
    bl      SYM(mako_prng_next)
    and     x0, x0, #0x7f               /* map controls <0x20 to \n/\r/\t/\"/\\ or space */
    cmp     x0, #0x20
    b.hs    .Ljat_ch_ok
    and     x2, x0, #3
    mov     x0, #0x0a                   /* '\n' */
    cmp     x2, #1
    mov     x3, #0x0d                   /* '\r' */
    csel    x0, x3, x0, eq
    cmp     x2, #2
    mov     x3, #0x09                   /* '\t' */
    csel    x0, x3, x0, eq
    cmp     x2, #3
    mov     x3, #'\\'
    csel    x0, x3, x0, eq
.Ljat_ch_ok:
    add     x1, sp, #136
    strb    w0, [x1, x21]
    add     x21, x21, #1
    b       .Ljat_fill
.Ljat_rt:
    add     x0, sp, #72
    add     x1, sp, #264
    mov     x2, #256
    bl      SYM(mako_json_w_init)
    add     x0, sp, #72
    add     x1, sp, #136
    mov     x2, x20
    bl      SYM(mako_json_w_str)
    cbnz    x0, .Ljat_fail
    /* Strip outer quotes [264+1 .. 264+w.len-1) and unescape back into [sp+520] */
    ldr     x1, [sp, #72 + JSON_W_LEN]
    cmp     x1, #2
    b.lo    .Ljat_fail
    sub     x1, x1, #2
    add     x0, sp, #265
    add     x2, sp, #520
    mov     x3, #128
    bl      SYM(mako_json_unescape_str)
    cmp     x0, x20
    b.ne    .Ljat_fail
    add     x0, sp, #136
    add     x1, sp, #520
    mov     x2, x20
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ljat_fail
    sub     x19, x19, #1
    b       .Ljat_fuzz

.Ljat_ok:
    mov     x0, #0
    b       .Ljat_ret
.Ljat_fail:
    mov     x0, #1
.Ljat_ret:
    add     sp, sp, #656
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_json_unescape_and_arr
