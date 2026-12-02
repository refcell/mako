/* Branchless, constant-time hex formatting in pure AArch64 assembly. */
#include "mako/abi.inc"

/* u64 mako_hex_encode_u64(u64 val, u8 dst[16]) -> 16.
 * Writes 16 lowercase ASCII hex digits (MSB first) into dst[0..15]. */
FN_BEGIN mako_hex_encode_u64
    mov     x2, #16
.Lhex64_loop:
    ror     x0, x0, #60
    and     x3, x0, #0xf
    cmp     x3, #10
    add     x4, x3, #48
    add     x5, x3, #87
    csel    x4, x4, x5, lo
    strb    w4, [x1], #1
    subs    x2, x2, #1
    b.ne    .Lhex64_loop
    mov     x0, #16
    ret
FN_END mako_hex_encode_u64

/* u64 mako_cstr_len_bounded(const char *s, u64 max_len) -> len <= max_len. */
FN_BEGIN mako_cstr_len_bounded
    mov     x2, #0
.Lcstrlen_loop:
    cmp     x2, x1
    b.hs    .Lcstrlen_done
    ldrb    w3, [x0, x2]
    cbz     w3, .Lcstrlen_done
    add     x2, x2, #1
    b       .Lcstrlen_loop
.Lcstrlen_done:
    mov     x0, x2
    ret
FN_END mako_cstr_len_bounded
