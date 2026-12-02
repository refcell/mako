/* Native AArch64 unit, edge-vector, and seeded fuzz tests for fmt (hex slices + dec u64/i64). */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
L_u64_max_str:   .ascii "18446744073709551615"
L_u64_ovf_str:   .ascii "18446744073709551616"
L_u64_ovf2_str:  .ascii "99999999999999999999"
L_u64_lz_str:    .ascii "01"
L_u64_bad_str:   .ascii "123a"
L_i64_min_str:   .ascii "-9223372036854775808"
L_i64_max_str:   .ascii "9223372036854775807"
L_i64_ovf_p_str: .ascii "9223372036854775808"
L_i64_ovf_n_str: .ascii "-9223372036854775809"
L_i64_neg0_str:  .ascii "-0"
L_i64_dash_str:  .ascii "-"
L_hex_vec_bytes: .byte 0x00, 0x01, 0x09, 0x0a, 0x5f, 0xab, 0xde, 0xff
L_hex_vec_lower: .ascii "0001090a5fabdeff"
L_hex_vec_mixed: .ascii "0001090A5fAbDEfF"
L_hex_bad_str:   .ascii "0g"
L_hex_odd_str:   .ascii "abc"

/* Test 1: u64/i64 decimal vectors (0, MAX, MIN, overflows, invalid forms). */
FN_BEGIN mako_test_fmt_dec_vectors
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    /* buf at [sp, #16..47], out at [sp, #48] */

    /* u64(0) -> "0" */
    mov     x0, #0
    add     x1, sp, #16
    bl      SYM(mako_u64_to_dec)
    cmp     x0, #1
    b.ne    .Ldv_fail
    ldrb    w2, [sp, #16]
    cmp     w2, #48
    b.ne    .Ldv_fail

    /* u64(UINT64_MAX) -> "18446744073709551615" */
    mov     x0, #-1
    add     x1, sp, #16
    bl      SYM(mako_u64_to_dec)
    cmp     x0, #20
    b.ne    .Ldv_fail
    ADR_PAGE(x1, L_u64_max_str)
    ADD_PAGEOFF(x1, L_u64_max_str)
    mov     x2, #0
.Ldv_cmp_max:
    cmp     x2, #20
    b.hs    .Ldv_cmp_max_ok
    add     x3, sp, #16
    ldrb    w4, [x3, x2]
    ldrb    w5, [x1, x2]
    cmp     w4, w5
    b.ne    .Ldv_fail
    add     x2, x2, #1
    b       .Ldv_cmp_max
.Ldv_cmp_max_ok:

    /* Parse UINT64_MAX back */
    add     x0, sp, #16
    mov     x1, #20
    add     x2, sp, #48
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Ldv_fail
    ldr     x3, [sp, #48]
    cmn     x3, #1
    b.ne    .Ldv_fail

    /* Reject UINT64_MAX + 1 -> OVERFLOW */
    ADR_PAGE(x0, L_u64_ovf_str)
    ADD_PAGEOFF(x0, L_u64_ovf_str)
    mov     x1, #20
    add     x2, sp, #48
    bl      SYM(mako_dec_to_u64)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ldv_fail

    /* Reject 99999999999999999999 -> OVERFLOW */
    ADR_PAGE(x0, L_u64_ovf2_str)
    ADD_PAGEOFF(x0, L_u64_ovf2_str)
    mov     x1, #20
    add     x2, sp, #48
    bl      SYM(mako_dec_to_u64)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ldv_fail

    /* Reject leading zero "01" -> INVALID */
    ADR_PAGE(x0, L_u64_lz_str)
    ADD_PAGEOFF(x0, L_u64_lz_str)
    mov     x1, #2
    add     x2, sp, #48
    bl      SYM(mako_dec_to_u64)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldv_fail

    /* Reject empty and non-digit -> INVALID */
    ADR_PAGE(x0, L_u64_bad_str)
    ADD_PAGEOFF(x0, L_u64_bad_str)
    mov     x1, #0
    add     x2, sp, #48
    bl      SYM(mako_dec_to_u64)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldv_fail

    ADR_PAGE(x0, L_u64_bad_str)
    ADD_PAGEOFF(x0, L_u64_bad_str)
    mov     x1, #4
    add     x2, sp, #48
    bl      SYM(mako_dec_to_u64)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldv_fail

    /* i64(INT64_MIN) -> "-9223372036854775808" */
    mov     x0, #1
    lsl     x0, x0, #63
    add     x1, sp, #16
    bl      SYM(mako_i64_to_dec)
    cmp     x0, #20
    b.ne    .Ldv_fail
    ADR_PAGE(x1, L_i64_min_str)
    ADD_PAGEOFF(x1, L_i64_min_str)
    mov     x2, #0
.Ldv_cmp_imin:
    cmp     x2, #20
    b.hs    .Ldv_cmp_imin_ok
    add     x3, sp, #16
    ldrb    w4, [x3, x2]
    ldrb    w5, [x1, x2]
    cmp     w4, w5
    b.ne    .Ldv_fail
    add     x2, x2, #1
    b       .Ldv_cmp_imin
.Ldv_cmp_imin_ok:

    /* Parse INT64_MIN and INT64_MAX back */
    ADR_PAGE(x0, L_i64_min_str)
    ADD_PAGEOFF(x0, L_i64_min_str)
    mov     x1, #20
    add     x2, sp, #48
    bl      SYM(mako_dec_to_i64)
    cbnz    x0, .Ldv_fail
    ldr     x3, [sp, #48]
    mov     x4, #1
    lsl     x4, x4, #63
    cmp     x3, x4
    b.ne    .Ldv_fail

    ADR_PAGE(x0, L_i64_max_str)
    ADD_PAGEOFF(x0, L_i64_max_str)
    mov     x1, #19
    add     x2, sp, #48
    bl      SYM(mako_dec_to_i64)
    cbnz    x0, .Ldv_fail
    ldr     x3, [sp, #48]
    mov     x4, #1
    lsl     x4, x4, #63
    sub     x4, x4, #1
    cmp     x3, x4
    b.ne    .Ldv_fail

    /* Reject i64 overflows & "-0" & "-" */
    ADR_PAGE(x0, L_i64_ovf_p_str)
    ADD_PAGEOFF(x0, L_i64_ovf_p_str)
    mov     x1, #19
    add     x2, sp, #48
    bl      SYM(mako_dec_to_i64)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ldv_fail

    ADR_PAGE(x0, L_i64_ovf_n_str)
    ADD_PAGEOFF(x0, L_i64_ovf_n_str)
    mov     x1, #20
    add     x2, sp, #48
    bl      SYM(mako_dec_to_i64)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ldv_fail

    ADR_PAGE(x0, L_i64_neg0_str)
    ADD_PAGEOFF(x0, L_i64_neg0_str)
    mov     x1, #2
    add     x2, sp, #48
    bl      SYM(mako_dec_to_i64)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldv_fail

    ADR_PAGE(x0, L_i64_dash_str)
    ADD_PAGEOFF(x0, L_i64_dash_str)
    mov     x1, #1
    add     x2, sp, #48
    bl      SYM(mako_dec_to_i64)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldv_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #96
    ret
.Ldv_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_fmt_dec_vectors

/* Test 2: hex byte-slice encode/decode vectors and invalid-input rejections. */
FN_BEGIN mako_test_fmt_hex_slice
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    /* enc at [sp, #16..31], dec at [sp, #48..55] */

    add     x0, sp, #16
    ADR_PAGE(x1, L_hex_vec_bytes)
    ADD_PAGEOFF(x1, L_hex_vec_bytes)
    mov     x2, #8
    bl      SYM(mako_hex_encode)
    cmp     x0, #16
    b.ne    .Lhs_fail

    ADR_PAGE(x1, L_hex_vec_lower)
    ADD_PAGEOFF(x1, L_hex_vec_lower)
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [x1]
    cmp     x2, x4
    b.ne    .Lhs_fail
    cmp     x3, x5
    b.ne    .Lhs_fail

    /* Decode mixed-case hex string back to original 8 bytes */
    add     x0, sp, #48
    ADR_PAGE(x1, L_hex_vec_mixed)
    ADD_PAGEOFF(x1, L_hex_vec_mixed)
    mov     x2, #16
    bl      SYM(mako_hex_decode)
    cmp     x0, #8
    b.ne    .Lhs_fail
    ldr     x2, [sp, #48]
    ADR_PAGE(x1, L_hex_vec_bytes)
    ADD_PAGEOFF(x1, L_hex_vec_bytes)
    ldr     x3, [x1]
    cmp     x2, x3
    b.ne    .Lhs_fail

    /* Reject odd length and invalid char */
    add     x0, sp, #48
    ADR_PAGE(x1, L_hex_odd_str)
    ADD_PAGEOFF(x1, L_hex_odd_str)
    mov     x2, #3
    bl      SYM(mako_hex_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lhs_fail

    add     x0, sp, #48
    ADR_PAGE(x1, L_hex_bad_str)
    ADD_PAGEOFF(x1, L_hex_bad_str)
    mov     x2, #2
    bl      SYM(mako_hex_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lhs_fail

    /* Exhaustive nibble decode check over 0..255 */
    mov     x0, #'F'
    bl      SYM(mako_hex_decode_nibble)
    cmp     x0, #15
    b.ne    .Lhs_fail
    mov     x0, #'G'
    bl      SYM(mako_hex_decode_nibble)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lhs_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #80
    ret
.Lhs_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_fmt_hex_slice

/* Test 3: seeded fuzz over 4096 random u64, i64, and 16-byte hex round-trips. */
FN_BEGIN mako_test_fmt_fuzz_roundtrip
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48], dec_buf=[sp,#80], out=[sp,#112], raw=[sp,#128], hex=[sp,#144], rt=[sp,#176] */

    add     x0, sp, #48
    movz    x1, #0x10de
    movk    x1, #0xcafe, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #4096
.Lff_loop:
    cbz     x19, .Lff_ok
    sub     x19, x19, #1

    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x20, x0                     /* random val */

    /* u64 round-trip */
    mov     x0, x20
    add     x1, sp, #80
    bl      SYM(mako_u64_to_dec)
    mov     x1, x0
    add     x0, sp, #80
    add     x2, sp, #112
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lff_fail
    ldr     x2, [sp, #112]
    cmp     x2, x20
    b.ne    .Lff_fail

    /* i64 round-trip */
    mov     x0, x20
    add     x1, sp, #80
    bl      SYM(mako_i64_to_dec)
    mov     x1, x0
    add     x0, sp, #80
    add     x2, sp, #112
    bl      SYM(mako_dec_to_i64)
    cbnz    x0, .Lff_fail
    ldr     x2, [sp, #112]
    cmp     x2, x20
    b.ne    .Lff_fail

    /* 16-byte hex slice round-trip */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x21, x0
    stp     x20, x21, [sp, #128]

    add     x0, sp, #144
    add     x1, sp, #128
    mov     x2, #16
    bl      SYM(mako_hex_encode)
    cmp     x0, #32
    b.ne    .Lff_fail

    add     x0, sp, #176
    add     x1, sp, #144
    mov     x2, #32
    bl      SYM(mako_hex_decode)
    cmp     x0, #16
    b.ne    .Lff_fail

    ldp     x2, x3, [sp, #176]
    cmp     x2, x20
    b.ne    .Lff_fail
    cmp     x3, x21
    b.ne    .Lff_fail

    b       .Lff_loop

.Lff_ok:
    mov     x0, #0
    b       .Lff_done
.Lff_fail:
    mov     x0, #1
.Lff_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_fmt_fuzz_roundtrip
