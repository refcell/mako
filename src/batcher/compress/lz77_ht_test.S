/* Native AArch64 tests for O(1) 32KiB-window hash-table LZ77 DEFLATE encoder. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_BSS
.p2align 4
L_ht_tbl: .space 65536
L_ht_src: .space 16384
L_ht_cmp: .space 20480
L_ht_dec: .space 16384

/* Verify full 32KiB window: 2 identical 8192B pseudorandom halves (distance = 8192 > 512!)
 * MUST compress by > 40% via hash-table LZ77 AND round-trip identically via mako_deflate_decode! */
FN_BEGIN mako_test_deflate_ht_32k_window
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng(32B) at sp+0? No, use sp-32 */
    sub     sp, sp, #48

    mov     x0, sp
    movz    x1, #0x3276
    bl      SYM(mako_prng_seed)

    /* Fill first 8192 bytes with pseudorandom bytes, duplicate at offset +8192 (dist = 8192!) */
    ADR_PAGE(x19, L_ht_src)
    ADD_PAGEOFF(x19, L_ht_src)
    mov     x20, #0
.Lhtw_fill:
    cmp     x20, #8192
    b.hs    .Lhtw_enc
    mov     x0, sp
    bl      SYM(mako_prng_next)
    strb    w0, [x19, x20]
    add     x1, x20, #8192
    strb    w0, [x19, x1]
    add     x20, x20, #1
    b       .Lhtw_fill

.Lhtw_enc:
    mov     x0, x19
    movz    x1, #16384
    ADR_PAGE(x2, L_ht_cmp)
    ADD_PAGEOFF(x2, L_ht_cmp)
    movz    x3, #20480
    ADR_PAGE(x4, L_ht_tbl)
    ADD_PAGEOFF(x4, L_ht_tbl)
    bl      SYM(mako_deflate_fixed_encode_fast)
    cmp     x0, #0
    b.le    .Lhtw_fail
    /* Second 8192B half matches at distance 8192 -> total must be < 10000 bytes (< 62%!) */
    movz    x1, #10000
    cmp     x0, x1
    b.hs    .Lhtw_fail
    mov     x21, x0

    /* Decode back with mako_deflate_decode and verify all 16,384 bytes identical! */
    ADR_PAGE(x0, L_ht_cmp)
    ADD_PAGEOFF(x0, L_ht_cmp)
    mov     x1, x21
    ADR_PAGE(x2, L_ht_dec)
    ADD_PAGEOFF(x2, L_ht_dec)
    movz    x3, #16384
    add     x4, sp, #32
    bl      SYM(mako_deflate_decode)
    movz    x1, #16384
    cmp     x0, x1
    b.ne    .Lhtw_fail

    ADR_PAGE(x22, L_ht_dec)
    ADD_PAGEOFF(x22, L_ht_dec)
    mov     x4, #0
.Lhtw_cmp:
    cmp     x4, #16384
    b.hs    .Lhtw_ok
    ldrb    w5, [x19, x4]
    ldrb    w6, [x22, x4]
    cmp     w5, w6
    b.ne    .Lhtw_fail
    add     x4, x4, #1
    b       .Lhtw_cmp

.Lhtw_ok:
    mov     x0, #0
    b       .Lhtw_end
.Lhtw_fail:
    mov     x0, #1
.Lhtw_end:
    add     sp, sp, #48
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_deflate_ht_32k_window
