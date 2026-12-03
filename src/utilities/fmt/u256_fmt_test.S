/* Native AArch64 unit vectors & 1024-iter fuzz tests for U256/B256/Address hex formatting. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
L_uf_zero:
    .ascii "0x0"
L_uf_one:
    .ascii "0x1"
L_uf_2p64:
    .ascii "0x10000000000000000"
L_uf_max:
    .ascii "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
L_uf_lead0:
    .ascii "0x00"
L_uf_lead01:
    .ascii "0x01"
L_uf_bad_pfx:
    .ascii "0X1"
L_uf_bad_ch:
    .ascii "0x1g"
L_uf_too_long:
    .ascii "0x10000000000000000000000000000000000000000000000000000000000000000"
L_uf_b256_hex:
    .ascii "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
L_uf_addr_hex:
    .ascii "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"

.text

/* Helper: compare len bytes at x0 and x1 -> 0 if equal, 1 otherwise. */
FN_BEGIN L_uf_memeq
    mov     x3, #0
.Luf_me_loop:
    cmp     x3, x2
    b.hs    .Luf_me_eq
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Luf_me_ne
    add     x3, x3, #1
    b       .Luf_me_loop
.Luf_me_eq:
    mov     x0, #0
    ret
.Luf_me_ne:
    mov     x0, #1
    ret
FN_END L_uf_memeq

/* Test 1: Canonical Ethereum U256 quantity, B256, and Address vectors & rejections. */
FN_BEGIN mako_test_u256_fmt_vectors
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..63]   = U256 in (32B)
     * [sp+64..95]   = U256 out (32B)
     * [sp+96..175]  = hex buf (80B)
     * [sp+176..207] = B256/Addr buf (32B) */

    /* 1. U256 = 0 -> "0x0" (3 bytes) */
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    add     x0, sp, #32
    bl      SYM(mako_u256_hex_digits)
    cmp     x0, #1
    b.ne    .Lufv_fail
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #2                      /* too small -> MAKO_ERR_BOUNDS */
    bl      SYM(mako_u256_to_hex_qty)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lufv_fail
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #80
    bl      SYM(mako_u256_to_hex_qty)
    cmp     x0, #3
    b.ne    .Lufv_fail
    add     x0, sp, #96
    ADR_PAGE(x1, L_uf_zero)
    ADD_PAGEOFF(x1, L_uf_zero)
    mov     x2, #3
    bl      SYM(L_uf_memeq)
    cbnz    x0, .Lufv_fail

    /* 2. U256 = 2^64 -> "0x10000000000000000" (19 bytes) */
    mov     x8, #1
    stp     xzr, x8, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #80
    bl      SYM(mako_u256_to_hex_qty)
    cmp     x0, #19
    b.ne    .Lufv_fail
    add     x0, sp, #96
    ADR_PAGE(x1, L_uf_2p64)
    ADD_PAGEOFF(x1, L_uf_2p64)
    mov     x2, #19
    bl      SYM(L_uf_memeq)
    cbnz    x0, .Lufv_fail
    /* Decode back and verify exact limb match */
    add     x0, sp, #96
    mov     x1, #19
    add     x2, sp, #64
    bl      SYM(mako_hex_qty_to_u256)
    cbnz    x0, .Lufv_fail
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(L_uf_memeq)
    cbnz    x0, .Lufv_fail

    /* 3. U256 = 2^256 - 1 -> 66 bytes "0xffff...ffff" */
    mov     x8, #-1
    stp     x8, x8, [sp, #32]
    stp     x8, x8, [sp, #48]
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #65                     /* too small */
    bl      SYM(mako_u256_to_hex_qty)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lufv_fail
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #66
    bl      SYM(mako_u256_to_hex_qty)
    cmp     x0, #66
    b.ne    .Lufv_fail
    add     x0, sp, #96
    ADR_PAGE(x1, L_uf_max)
    ADD_PAGEOFF(x1, L_uf_max)
    mov     x2, #66
    bl      SYM(L_uf_memeq)
    cbnz    x0, .Lufv_fail
    add     x0, sp, #96
    mov     x1, #66
    add     x2, sp, #64
    bl      SYM(mako_hex_qty_to_u256)
    cbnz    x0, .Lufv_fail
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(L_uf_memeq)
    cbnz    x0, .Lufv_fail

    /* 4. Reject non-canonical / malformed quantities */
    ADR_PAGE(x0, L_uf_lead0)
    ADD_PAGEOFF(x0, L_uf_lead0)
    mov     x1, #4
    add     x2, sp, #64
    bl      SYM(mako_hex_qty_to_u256)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lufv_fail

    ADR_PAGE(x0, L_uf_lead01)
    ADD_PAGEOFF(x0, L_uf_lead01)
    mov     x1, #4
    add     x2, sp, #64
    bl      SYM(mako_hex_qty_to_u256)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lufv_fail

    ADR_PAGE(x0, L_uf_bad_pfx)
    ADD_PAGEOFF(x0, L_uf_bad_pfx)
    mov     x1, #3
    add     x2, sp, #64
    bl      SYM(mako_hex_qty_to_u256)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lufv_fail

    ADR_PAGE(x0, L_uf_bad_ch)
    ADD_PAGEOFF(x0, L_uf_bad_ch)
    mov     x1, #4
    add     x2, sp, #64
    bl      SYM(mako_hex_qty_to_u256)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lufv_fail

    ADR_PAGE(x0, L_uf_too_long)
    ADD_PAGEOFF(x0, L_uf_too_long)
    mov     x1, #67
    add     x2, sp, #64
    bl      SYM(mako_hex_qty_to_u256)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lufv_fail

    /* 5. B256 decode -> re-encode exact round-trip + short cap rejection */
    ADR_PAGE(x19, L_uf_b256_hex)
    ADD_PAGEOFF(x19, L_uf_b256_hex)
    mov     x0, x19
    mov     x1, #66
    add     x2, sp, #176
    bl      SYM(mako_fmt_parse_b256_0x)
    cbnz    x0, .Lufv_fail
    add     x0, sp, #176
    add     x1, sp, #96
    mov     x2, #65
    bl      SYM(mako_fmt_b256_0x)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lufv_fail
    add     x0, sp, #176
    add     x1, sp, #96
    mov     x2, #66
    bl      SYM(mako_fmt_b256_0x)
    cmp     x0, #66
    b.ne    .Lufv_fail
    add     x0, sp, #96
    mov     x1, x19
    mov     x2, #66
    bl      SYM(L_uf_memeq)
    cbnz    x0, .Lufv_fail

    /* 6. Address decode -> re-encode exact round-trip + wrong len rejection */
    ADR_PAGE(x19, L_uf_addr_hex)
    ADD_PAGEOFF(x19, L_uf_addr_hex)
    mov     x0, x19
    mov     x1, #40                     /* missing 0x */
    add     x2, sp, #176
    bl      SYM(mako_fmt_parse_addr_0x)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lufv_fail
    mov     x0, x19
    mov     x1, #42
    add     x2, sp, #176
    bl      SYM(mako_fmt_parse_addr_0x)
    cbnz    x0, .Lufv_fail
    add     x0, sp, #176
    add     x1, sp, #96
    mov     x2, #41
    bl      SYM(mako_fmt_addr_0x)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lufv_fail
    add     x0, sp, #176
    add     x1, sp, #96
    mov     x2, #42
    bl      SYM(mako_fmt_addr_0x)
    cmp     x0, #42
    b.ne    .Lufv_fail
    add     x0, sp, #96
    mov     x1, x19
    mov     x2, #42
    bl      SYM(L_uf_memeq)
    cbnz    x0, .Lufv_fail

    mov     x0, #0
    b       .Lufv_ret
.Lufv_fail:
    mov     x0, #1
.Lufv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_u256_fmt_vectors

/* Test 2: 1024-iteration seeded PRNG round-trip fuzz for U256, B256, and Address. */
FN_BEGIN mako_test_u256_fmt_fuzz
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..63]   = MakoPrng (32B)
     * [sp+64..95]   = U256/B256 in (32B)
     * [sp+96..127]  = U256/B256 out (32B)
     * [sp+128..207] = hex buf (80B) */
    add     x0, sp, #32
    movz    x1, #0x256f
    movk    x1, #0xbeef, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Luff_loop:
    cmp     x19, #1024
    b.hs    .Luff_pass
    /* Generate 4 random limbs; randomly zero upper limbs to hit 0..4 limb widths. */
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    mov     x20, x0                     /* mask selector in x20[2:0] */
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #64]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #72]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #80]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #88]
    and     x8, x20, #7
    cmp     x8, #0
    b.ne    .Luff_m1
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    b       .Luff_run
.Luff_m1:
    cmp     x8, #1
    b.ne    .Luff_m2
    str     xzr, [sp, #72]
    stp     xzr, xzr, [sp, #80]
    b       .Luff_run
.Luff_m2:
    cmp     x8, #2
    b.ne    .Luff_m3
    stp     xzr, xzr, [sp, #80]
    b       .Luff_run
.Luff_m3:
    cmp     x8, #3
    b.ne    .Luff_run
    str     xzr, [sp, #88]
.Luff_run:
    /* U256 encode -> decode round-trip */
    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, #80
    bl      SYM(mako_u256_to_hex_qty)
    cmp     x0, #3
    b.lo    .Luff_fail
    cmp     x0, #66
    b.hi    .Luff_fail
    mov     x1, x0
    add     x0, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_hex_qty_to_u256)
    cbnz    x0, .Luff_fail
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(L_uf_memeq)
    cbnz    x0, .Luff_fail
    /* B256 encode -> decode round-trip */
    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, #80
    bl      SYM(mako_fmt_b256_0x)
    cmp     x0, #66
    b.ne    .Luff_fail
    add     x0, sp, #128
    mov     x1, #66
    add     x2, sp, #96
    bl      SYM(mako_fmt_parse_b256_0x)
    cbnz    x0, .Luff_fail
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(L_uf_memeq)
    cbnz    x0, .Luff_fail
    /* Address encode -> decode round-trip */
    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, #80
    bl      SYM(mako_fmt_addr_0x)
    cmp     x0, #42
    b.ne    .Luff_fail
    add     x0, sp, #128
    mov     x1, #42
    add     x2, sp, #96
    bl      SYM(mako_fmt_parse_addr_0x)
    cbnz    x0, .Luff_fail
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #20
    bl      SYM(L_uf_memeq)
    cbnz    x0, .Luff_fail
    add     x19, x19, #1
    b       .Luff_loop
.Luff_pass:
    mov     x0, #0
    b       .Luff_ret
.Luff_fail:
    mov     x0, #1
.Luff_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_u256_fmt_fuzz
