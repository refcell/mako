/* Ethereum ECDSA signature primitives: EIP-2 low-s malleability check & normalization,
 * EIP-155 v / chain_id / y_parity conversions, 65B (r||s||v) & EIP-2098 compact 64B
 * (r||vs) wire codecs, and raw 64B uncompressed pubkey -> 20B Ethereum Address. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* secp256k1 group order N (U256 LE limbs):
 * 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 */
.globl SYM(mako_secp256k1_n)
SYM(mako_secp256k1_n):
    .quad 0xbfd25e8cd0364141
    .quad 0xbaaedce6af48a03b
    .quad 0xfffffffffffffffe
    .quad 0xffffffffffffffff

/* secp256k1 half group order floor(N / 2) (EIP-2 low-s bound, U256 LE limbs):
 * 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0 */
.globl SYM(mako_secp256k1_n_half)
SYM(mako_secp256k1_n_half):
    .quad 0xdfe92f46681b20a0
    .quad 0x5d576e7357a4501d
    .quad 0xffffffffffffffff
    .quad 0x7fffffffffffffff

.text

/* u64 mako_sig_is_valid_v(u64 v) -> 1 iff v in {0, 1, 27, 28} or v >= 35, else 0. */
FN_BEGIN mako_sig_is_valid_v
    cmp     x0, #1
    b.ls    .Lsvv_yes
    cmp     x0, #27
    b.eq    .Lsvv_yes
    cmp     x0, #28
    b.eq    .Lsvv_yes
    cmp     x0, #35
    b.hs    .Lsvv_yes
    mov     x0, #0
    ret
.Lsvv_yes:
    mov     x0, #1
    ret
FN_END mako_sig_is_valid_v

/* i64 mako_sig_normalize_v(u64 v) -> y_parity (0 or 1) or MAKO_ERR_INVALID (-1).
 * Exact alloy-primitives::normalize_v: 0->0, 1->1, 27->0, 28->1, 35+2c+p->p. */
FN_BEGIN mako_sig_normalize_v
    cmp     x0, #1
    b.ls    .Lsnv_ret
    cmp     x0, #27
    b.eq    .Lsnv_odd_inv
    cmp     x0, #28
    b.eq    .Lsnv_odd_inv
    cmp     x0, #35
    b.hs    .Lsnv_odd_inv
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsnv_odd_inv:
    eor     x0, x0, #1
    and     x0, x0, #1
.Lsnv_ret:
    ret
FN_END mako_sig_normalize_v

/* i64 mako_sig_to_eip155_v(u64 *out_v, u64 y_parity, u64 chain_id) -> OK|INVALID|OVERFLOW.
 * Computes *out_v = chain_id * 2 + 35 + y_parity with exact u64 overflow detection. */
FN_BEGIN mako_sig_to_eip155_v
    cmp     x1, #1
    b.hi    .Lste_inv
    lsr     x3, x2, #63
    cbnz    x3, .Lste_ovf
    lsl     x3, x2, #1              /* 2 * chain_id */
    add     x4, x1, #35             /* 35 + y_parity */
    adds    x3, x3, x4
    b.cs    .Lste_ovf
    str     x3, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Lste_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lste_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_sig_to_eip155_v

/* i64 mako_sig_eip155_chain_id(u64 v) -> chain_id in [0, 2^63-18] or MAKO_ERR_INVALID.
 * Inverse of to_eip155_v for v >= 35: chain_id = (v - 35) >> 1. */
FN_BEGIN mako_sig_eip155_chain_id
    cmp     x0, #35
    b.lo    .Lsec_inv
    sub     x0, x0, #35
    lsr     x0, x0, #1
    ret
.Lsec_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sig_eip155_chain_id

/* u64 mako_sig_is_low_s(const U256 *s) -> 1 iff 1 <= s <= floor(SECP256K1_N / 2). */
FN_BEGIN mako_sig_is_low_s
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lsls_no
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_secp256k1_n_half))
    ADD_PAGEOFF(x1, SYM(mako_secp256k1_n_half))
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    b.gt    .Lsls_no
    mov     x0, #1
    b       .Lsls_ret
.Lsls_no:
    mov     x0, #0
.Lsls_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_sig_is_low_s

/* u64 mako_sig_is_valid_rs(const U256 *r, const U256 *s, u64 enforce_low_s) -> 0 | 1.
 * Validates 1 <= r < N, and 1 <= s <= N/2 (enforce_low_s != 0) or 1 <= s < N (== 0). */
FN_BEGIN mako_sig_is_valid_rs
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                 /* r */
    mov     x20, x1                 /* s */
    mov     x21, x2                 /* enforce_low_s */

    mov     x0, x19
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lsvr_no
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_secp256k1_n))
    ADD_PAGEOFF(x1, SYM(mako_secp256k1_n))
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    b.ge    .Lsvr_no                /* r >= N invalid */

    cbnz    x21, .Lsvr_low
    mov     x0, x20
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lsvr_no
    mov     x0, x20
    ADR_PAGE(x1, SYM(mako_secp256k1_n))
    ADD_PAGEOFF(x1, SYM(mako_secp256k1_n))
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    b.ge    .Lsvr_no                /* s >= N invalid */
    mov     x0, #1
    b       .Lsvr_ret
.Lsvr_low:
    mov     x0, x20
    bl      SYM(mako_sig_is_low_s)
    b       .Lsvr_ret
.Lsvr_no:
    mov     x0, #0
.Lsvr_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sig_is_valid_rs

/* i64 mako_sig_normalize_s(MakoSig *sig) -> 0 (already low-s) | 1 (normalized) | INVALID.
 * Enforces y_parity in {0,1} and 1 <= r,s < N; if s > N/2 sets s = N - s, flips y_parity. */
FN_BEGIN mako_sig_normalize_s
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                 /* sig */

    ldr     x1, [x19, #SIG_Y_PARITY]
    cmp     x1, #1
    b.hi    .Lsns_inv

    add     x0, x19, #SIG_R
    add     x1, x19, #SIG_S
    mov     x2, #0                  /* allow any 1 <= s < N */
    bl      SYM(mako_sig_is_valid_rs)
    cbz     x0, .Lsns_inv

    add     x0, x19, #SIG_S
    bl      SYM(mako_sig_is_low_s)
    cbnz    x0, .Lsns_unchanged

    add     x0, x19, #SIG_S
    ADR_PAGE(x1, SYM(mako_secp256k1_n))
    ADD_PAGEOFF(x1, SYM(mako_secp256k1_n))
    add     x2, x19, #SIG_S
    bl      SYM(mako_u256_sub)      /* sig->s = N - sig->s */

    ldr     x1, [x19, #SIG_Y_PARITY]
    eor     x1, x1, #1
    str     x1, [x19, #SIG_Y_PARITY]
    mov     x0, #1
    b       .Lsns_ret
.Lsns_unchanged:
    mov     x0, #0
    b       .Lsns_ret
.Lsns_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsns_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_sig_normalize_s

/* i64 mako_sig_encode_65(u8 out65[65], const MakoSig *sig, u64 electrum_v) -> OK|INVALID.
 * Encodes r(32B BE) || s(32B BE) || v(1B), where v = (electrum_v ? 27 : 0) + y_parity. */
FN_BEGIN mako_sig_encode_65
    ldr     x3, [x1, #SIG_Y_PARITY]
    cmp     x3, #1
    b.hi    .Lse65_inv
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out65 */
    mov     x20, x1                 /* sig */
    mov     x21, x2                 /* electrum_v */
    mov     x22, x3                 /* y_parity in {0,1} */

    mov     x0, x19
    add     x1, x20, #SIG_R
    bl      SYM(mako_u256_to_be)

    add     x0, x19, #32
    add     x1, x20, #SIG_S
    bl      SYM(mako_u256_to_be)

    cbz     x21, .Lse65_raw
    add     x22, x22, #27
.Lse65_raw:
    strb    w22, [x19, #64]
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lse65_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sig_encode_65

/* i64 mako_sig_decode_65(MakoSig *out, const u8 in65[65]) -> MAKO_OK | MAKO_ERR_INVALID.
 * Decodes 65B r||s||v accepting bare (0/1), Electrum (27/28), or EIP-155 (>=35) v byte. */
FN_BEGIN mako_sig_decode_65
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* in65 */

    ldrb    w0, [x20, #64]
    bl      SYM(mako_sig_normalize_v)
    tbnz    x0, #63, .Lsd65_inv
    mov     x21, x0                 /* parity */

    add     x0, x19, #SIG_R
    mov     x1, x20
    bl      SYM(mako_u256_from_be)

    add     x0, x19, #SIG_S
    add     x1, x20, #32
    bl      SYM(mako_u256_from_be)

    str     x21, [x19, #SIG_Y_PARITY]
    mov     x0, #MAKO_OK
    b       .Lsd65_ret
.Lsd65_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lsd65_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sig_decode_65

/* i64 mako_sig_encode_erc2098(u8 out64[64], const MakoSig *sig) -> OK | INVALID.
 * EIP-2098 compact 64B encoding: requires valid low-s (bit 255 clear) & y_parity in {0,1}. */
FN_BEGIN mako_sig_encode_erc2098
    ldr     x2, [x1, #SIG_Y_PARITY]
    cmp     x2, #1
    b.hi    .Lse98_inv_leaf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                 /* out64 */
    mov     x20, x1                 /* sig */
    mov     x21, x2                 /* y_parity */

    add     x0, x20, #SIG_R
    add     x1, x20, #SIG_S
    mov     x2, #1                  /* enforce EIP-2 low-s */
    bl      SYM(mako_sig_is_valid_rs)
    cbz     x0, .Lse98_inv

    mov     x0, x19
    add     x1, x20, #SIG_R
    bl      SYM(mako_u256_to_be)

    add     x0, x19, #32
    add     x1, x20, #SIG_S
    bl      SYM(mako_u256_to_be)

    ldrb    w3, [x19, #32]
    lsl     w4, w21, #7
    orr     w3, w3, w4
    strb    w3, [x19, #32]
    mov     x0, #MAKO_OK
    b       .Lse98_ret
.Lse98_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lse98_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lse98_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sig_encode_erc2098

/* i64 mako_sig_decode_erc2098(MakoSig *out, const u8 in64[64]) -> MAKO_OK.
 * EIP-2098 compact 64B decoder: y_parity = in64[32] >> 7, clears bit 255 of s. */
FN_BEGIN mako_sig_decode_erc2098
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* in64 */

    ldrb    w21, [x20, #32]
    lsr     x21, x21, #7            /* y_parity in {0,1} */

    add     x0, x19, #SIG_R
    mov     x1, x20
    bl      SYM(mako_u256_from_be)

    add     x0, x19, #SIG_S
    add     x1, x20, #32
    bl      SYM(mako_u256_from_be)

    /* Clear bit 63 of top limb SIG_S + 24 (bit 255 of s). */
    ldr     x2, [x19, #(SIG_S + U256_W3)]
    and     x2, x2, #0x7fffffffffffffff
    str     x2, [x19, #(SIG_S + U256_W3)]
    str     x21, [x19, #SIG_Y_PARITY]

    mov     x0, #MAKO_OK
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sig_decode_erc2098

/* void mako_sig_pubkey_to_addr(u8 out20[20], const u8 pubkey64[64]).
 * Ethereum Address::from_raw_public_key: keccak256(pubkey64)[12..32]. */
FN_BEGIN mako_sig_pubkey_to_addr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                 /* out20 */
    /* hash[32] at [sp,#32..#63] */
    add     x0, sp, #32
    /* x1 = pubkey64 */
    mov     x2, #64
    bl      SYM(mako_keccak256)

    /* Copy hash[12..31] (20 bytes) to out20[0..19]. */
    ldr     w2, [sp, #44]
    ldr     w3, [sp, #48]
    ldr     w4, [sp, #52]
    ldr     w5, [sp, #56]
    ldr     w6, [sp, #60]
    str     w2, [x19, #0]
    str     w3, [x19, #4]
    str     w4, [x19, #8]
    str     w5, [x19, #12]
    str     w6, [x19, #16]

    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sig_pubkey_to_addr
