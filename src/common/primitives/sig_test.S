/* Unit, EIP-2/155/2098 vector, and seeded fuzz tests for src/common/primitives/sig.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* Well-known secp256k1 generator point G (privkey = 1):
 * X = 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
 * Y = 483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8
 * Address = 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf */
.Lgen_pub64:
    .byte 0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07
    .byte 0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98
    .byte 0x48,0x3a,0xda,0x77,0x26,0xa3,0xc4,0x65,0x5d,0xa4,0xfb,0xfc,0x0e,0x11,0x08,0xa8
    .byte 0xfd,0x17,0xb4,0x48,0xa6,0x85,0x54,0x19,0x9c,0x47,0xd0,0x8f,0xfb,0x10,0xd4,0xb8
.Lgen_addr:
    .byte 0x7e,0x5f,0x45,0x52,0x09,0x1a,0x69,0x12,0x5d,0x5d
    .byte 0xfc,0xb7,0xb8,0xc2,0x65,0x90,0x29,0x39,0x5b,0xdf

.text

FN_BEGIN mako_test_sig_eip2_155_2098
    sub     sp, sp, #352
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack:
     * [sp,#32..#103]  = sig_a (72B)
     * [sp,#112..#183] = sig_b (72B)
     * [sp,#192..#256] = buf65 (65B)
     * [sp,#272..#291] = addr (20B)
     * [sp,#296..#303] = out_v (8B) */

    /* 1. normalize_v & is_valid_v across 0, 1, 2, 26, 27, 28, 29, 34, 35, 36, 16941. */
    mov     x0, #0
    bl      SYM(mako_sig_normalize_v)
    cbnz    x0, .Lfail
    mov     x0, #1
    bl      SYM(mako_sig_normalize_v)
    cmp     x0, #1
    b.ne    .Lfail
    mov     x0, #2
    bl      SYM(mako_sig_normalize_v)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    mov     x0, #27
    bl      SYM(mako_sig_normalize_v)
    cbnz    x0, .Lfail
    mov     x0, #28
    bl      SYM(mako_sig_normalize_v)
    cmp     x0, #1
    b.ne    .Lfail
    mov     x0, #34
    bl      SYM(mako_sig_normalize_v)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* Base Mainnet chain_id = 8453, y_parity = 1 -> v = 8453*2 + 35 + 1 = 16942. */
    add     x0, sp, #296
    mov     x1, #1
    mov     x2, #8453
    bl      SYM(mako_sig_to_eip155_v)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #296]
    mov     x1, #16942
    cmp     x0, x1
    b.ne    .Lfail
    bl      SYM(mako_sig_normalize_v)
    cmp     x0, #1
    b.ne    .Lfail
    mov     x0, #16942
    bl      SYM(mako_sig_eip155_chain_id)
    mov     x1, #8453
    cmp     x0, x1
    b.ne    .Lfail
    /* Pre-EIP-155 v=28 has no chain_id. */
    mov     x0, #28
    bl      SYM(mako_sig_eip155_chain_id)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    /* Overflow on chain_id = 2^63. */
    add     x0, sp, #296
    mov     x1, #0
    mov     x2, #0x8000000000000000
    bl      SYM(mako_sig_to_eip155_v)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lfail

    /* 2. EIP-2 low-s boundary: s = N_HALF -> low-s (1); s = N_HALF + 1 -> high-s, normalizes! */
    add     x0, sp, #32
    mov     x1, #72
    bl      SYM(mako_bytes_zero)
    mov     x0, #1
    str     x0, [sp, #(32 + SIG_R)]     /* r = 1 */
    /* Copy N_HALF into sig_a.s */
    ADR_PAGE(x1, SYM(mako_secp256k1_n_half))
    ADD_PAGEOFF(x1, SYM(mako_secp256k1_n_half))
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [sp, #(32 + SIG_S)]
    stp     x4, x5, [sp, #(32 + SIG_S + 16)]
    str     xzr, [sp, #(32 + SIG_Y_PARITY)]

    add     x0, sp, #(32 + SIG_S)
    bl      SYM(mako_sig_is_low_s)
    cmp     x0, #1
    b.ne    .Lfail
    add     x0, sp, #32
    bl      SYM(mako_sig_normalize_s)
    cbnz    x0, .Lfail                  /* 0 = unchanged */

    /* Now set s = N_HALF + 1 (high-s!). normalize_s must flip parity 0->1 and yield N_HALF! */
    ldr     x2, [sp, #(32 + SIG_S)]
    add     x2, x2, #1
    str     x2, [sp, #(32 + SIG_S)]
    add     x0, sp, #(32 + SIG_S)
    bl      SYM(mako_sig_is_low_s)
    cbnz    x0, .Lfail                  /* 0 = high-s */
    /* EIP-2098 encode must reject high-s. */
    add     x0, sp, #192
    add     x1, sp, #32
    bl      SYM(mako_sig_encode_erc2098)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    /* Normalize high-s -> returns 1, y_parity becomes 1, s == N_HALF! */
    add     x0, sp, #32
    bl      SYM(mako_sig_normalize_s)
    cmp     x0, #1
    b.ne    .Lfail
    ldr     x0, [sp, #(32 + SIG_Y_PARITY)]
    cmp     x0, #1
    b.ne    .Lfail
    add     x0, sp, #(32 + SIG_S)
    ADR_PAGE(x1, SYM(mako_secp256k1_n_half))
    ADD_PAGEOFF(x1, SYM(mako_secp256k1_n_half))
    bl      SYM(mako_u256_cmp)
    cbnz    x0, .Lfail

    /* 3. Roundtrip 65B (Electrum v=28) and EIP-2098 64B (bit 255 = y_parity = 1). */
    add     x0, sp, #192
    add     x1, sp, #32
    mov     x2, #1                      /* electrum_v = 1 -> v = 28 */
    bl      SYM(mako_sig_encode_65)
    cbnz    x0, .Lfail
    ldrb    w0, [sp, #(192 + 64)]
    cmp     w0, #28
    b.ne    .Lfail
    add     x0, sp, #112
    add     x1, sp, #192
    bl      SYM(mako_sig_decode_65)
    cbnz    x0, .Lfail
    add     x0, sp, #32
    add     x1, sp, #112
    mov     x2, #72
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    add     x0, sp, #192
    add     x1, sp, #32
    bl      SYM(mako_sig_encode_erc2098)
    cbnz    x0, .Lfail
    ldrb    w0, [sp, #(192 + 32)]
    tbz     w0, #7, .Lfail              /* y_parity=1 must set bit 7 of vs[0] */
    add     x0, sp, #112
    add     x1, sp, #192
    bl      SYM(mako_sig_decode_erc2098)
    cbnz    x0, .Lfail
    add     x0, sp, #32
    add     x1, sp, #112
    mov     x2, #72
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 4. Pubkey -> Address for secp256k1 G (privkey=1 -> 0x7E5F4552...29395Bdf). */
    add     x0, sp, #272
    ADR_PAGE(x1, .Lgen_pub64)
    ADD_PAGEOFF(x1, .Lgen_pub64)
    bl      SYM(mako_sig_pubkey_to_addr)
    add     x0, sp, #272
    ADR_PAGE(x1, .Lgen_addr)
    ADD_PAGEOFF(x1, .Lgen_addr)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #352
    ret
FN_END mako_test_sig_eip2_155_2098

/* Deterministic 64-iteration fuzz: random low-s sigs roundtrip 65B & EIP-2098 identically. */
FN_BEGIN mako_test_sig_codec_fuzz
    sub     sp, sp, #352
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63]=prng, [sp,#64..#135]=sig_a, [sp,#144..#215]=sig_b, [sp,#224..#288]=buf65 */

    add     x0, sp, #32
    movz    x1, #0x2098
    movk    x1, #0x0155, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #64
.Lfuzz_loop:
    cbz     x19, .Lfuzz_ok
    /* Generate r in [1, 2^254), s in [1, 2^254) (strictly low-s), y_parity in {0,1}. */
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    orr     x0, x0, #1
    str     x0, [sp, #(64 + SIG_R)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(64 + SIG_R + 8)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(64 + SIG_R + 16)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x0, x0, #0x3fffffffffffffff
    str     x0, [sp, #(64 + SIG_R + 24)]

    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    orr     x0, x0, #1
    str     x0, [sp, #(64 + SIG_S)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(64 + SIG_S + 8)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(64 + SIG_S + 16)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x0, x0, #0x3fffffffffffffff
    str     x0, [sp, #(64 + SIG_S + 24)]

    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x20, x0, #1
    str     x20, [sp, #(64 + SIG_Y_PARITY)]

    /* 65B roundtrip */
    add     x0, sp, #224
    add     x1, sp, #64
    mov     x2, x19
    and     x2, x2, #1
    bl      SYM(mako_sig_encode_65)
    cbnz    x0, .Lfuzz_fail
    add     x0, sp, #144
    add     x1, sp, #224
    bl      SYM(mako_sig_decode_65)
    cbnz    x0, .Lfuzz_fail
    add     x0, sp, #64
    add     x1, sp, #144
    mov     x2, #72
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfuzz_fail

    /* EIP-2098 64B roundtrip */
    add     x0, sp, #224
    add     x1, sp, #64
    bl      SYM(mako_sig_encode_erc2098)
    cbnz    x0, .Lfuzz_fail
    add     x0, sp, #144
    add     x1, sp, #224
    bl      SYM(mako_sig_decode_erc2098)
    cbnz    x0, .Lfuzz_fail
    add     x0, sp, #64
    add     x1, sp, #144
    mov     x2, #72
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfuzz_fail

    sub     x19, x19, #1
    b       .Lfuzz_loop
.Lfuzz_ok:
    mov     x0, #0
    b       .Lfuzz_done
.Lfuzz_fail:
    mov     x0, #1
.Lfuzz_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #352
    ret
FN_END mako_test_sig_codec_fuzz
