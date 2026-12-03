/* Pure AArch64 BIP-32 / BIP-39 secp256k1 HD key derivation.
 *
 * Implements:
 *   - BIP-32 master key generation from 128..512-bit seed (HMAC-SHA512("Bitcoin seed", S))
 *   - BIP-32 CKDpriv hardened (i >= 2^31) and normal (i < 2^31) child derivation (alias-safe)
 *   - BIP-32 multi-level path derivation
 *   - BIP-39 mnemonic + optional passphrase -> 64-byte seed (PBKDF2-HMAC-SHA512, 2048 rounds)
 *   - Ethereum m/44'/60'/0'/0/<index> private key + 20-byte address derivation
 *
 * Constant-time secp256k1 scalar arithmetic & generator multiplication; all sensitive
 * stack temporaries (seeds, keys, chain codes, Jacobian/affine points) are zeroed before
 * return.
 *
 * Register ABI (AAPCS64):
 *   void mako_bip32_compress_pub(u8 out33[33], const SecpAffine *pub)
 *   i64  mako_bip32_priv_to_pub33(u8 out33[33], const u8 priv32[32])
 *   i64  mako_bip32_master_from_seed(u8 out_k[32], u8 out_c[32], const u8 *seed, u64 slen)
 *   i64  mako_bip32_ckd_priv(u8 out_k[32], u8 out_c[32], const u8 par_k[32],
 *                            const u8 par_c[32], u32 child_idx)
 *   i64  mako_bip32_derive_path(u8 out_k[32], u8 out_c[32], const u8 *seed, u64 slen,
 *                               const u32 *path, u64 depth)
 *   i64  mako_bip39_mnemonic_to_seed(u8 seed64[64], const u8 *mn, u64 mlen,
 *                                    const u8 *pp, u64 plen)
 *   i64  mako_bip39_eth_account(u8 out_priv[32], u8 out_addr[20], const u8 *mn, u64 mlen,
 *                               const u8 *pp, u64 plen, u32 account_idx)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_bip32_seed_key)
SYM(mako_bip32_seed_key):
    .ascii "Bitcoin seed"

.p2align 3
.globl SYM(mako_bip39_salt_prefix)
SYM(mako_bip39_salt_prefix):
    .ascii "mnemonic"

.text

/* void mako_bip32_compress_pub(u8 out33[33], const SecpAffine *pub).
 * out33[0] = 0x02 | (pub->y.w0 & 1), out33[1..32] = BE(pub->x). */
FN_BEGIN mako_bip32_compress_pub
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    add     x0, x19, #1
    mov     x1, x20
    bl      SYM(mako_u256_to_be)

    ldr     x2, [x20, #32]
    and     x2, x2, #1
    orr     x2, x2, #2
    strb    w2, [x19, #0]

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bip32_compress_pub

/* i64 mako_bip32_priv_to_pub33(u8 out33[33], const u8 priv32[32]). */
FN_BEGIN mako_bip32_priv_to_pub33
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* k=#32(32), jac=#64(96), aff=#160(64) */
    mov     x19, x0

    add     x0, sp, #32
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #32
    bl      SYM(mako_secp_fn_is_valid_scalar)
    cbz     x0, .Lb32_p2p_err

    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_secp_jac_to_affine)
    cbz     x0, .Lb32_p2p_err

    mov     x0, x19
    add     x1, sp, #160
    bl      SYM(mako_bip32_compress_pub)
    mov     x20, #MAKO_OK
    b       .Lb32_p2p_zero

.Lb32_p2p_err:
    mov     x20, #MAKO_ERR_CRYPTO

.Lb32_p2p_zero:
    add     x0, sp, #32
    mov     x1, #192
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_bip32_priv_to_pub33

/* i64 mako_bip32_master_from_seed(u8 out_k[32], u8 out_c[32],
 *                                 const u8 *seed, u64 slen). */
FN_BEGIN mako_bip32_master_from_seed
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* I=#64(64), k=#128(32) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    cmp     x22, #16
    b.lo    .Lb32_m_bad_len
    cmp     x22, #64
    b.hi    .Lb32_m_bad_len

    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_bip32_seed_key))
    ADD_PAGEOFF(x1, SYM(mako_bip32_seed_key))
    mov     x2, #12
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_hmac_sha512)

    add     x0, sp, #128
    add     x1, sp, #64
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #128
    bl      SYM(mako_secp_fn_is_valid_scalar)
    cbz     x0, .Lb32_m_err

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, x20
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    mov     x23, #MAKO_OK
    b       .Lb32_m_zero

.Lb32_m_err:
    mov     x23, #MAKO_ERR_CRYPTO

.Lb32_m_zero:
    add     x0, sp, #64
    mov     x1, #96
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x23
    b       .Lb32_m_ret

.Lb32_m_bad_len:
    mov     x0, #MAKO_ERR_CRYPTO

.Lb32_m_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_bip32_master_from_seed

/* i64 mako_bip32_ckd_priv(u8 out_k[32], u8 out_c[32], const u8 par_k[32],
 *                         const u8 par_c[32], u32 child_idx). Alias-safe. */
FN_BEGIN mako_bip32_ckd_priv
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* k_par=#64(32), il=#96(32), k_ch=#128(32), data=#160(48: 37B used), I=#208(64) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     w23, w4

    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #64
    bl      SYM(mako_secp_fn_is_valid_scalar)
    cbz     x0, .Lb32_ckd_err

    tst     w23, #0x80000000
    b.eq    .Lb32_ckd_normal
    strb    wzr, [sp, #160]
    add     x0, sp, #161
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    b       .Lb32_ckd_idx

.Lb32_ckd_normal:
    add     x0, sp, #160
    mov     x1, x21
    bl      SYM(mako_bip32_priv_to_pub33)
    cbnz    x0, .Lb32_ckd_err

.Lb32_ckd_idx:
    lsr     w0, w23, #24
    strb    w0, [sp, #193]
    lsr     w0, w23, #16
    strb    w0, [sp, #194]
    lsr     w0, w23, #8
    strb    w0, [sp, #195]
    strb    w23, [sp, #196]

    add     x0, sp, #208
    mov     x1, x22
    mov     x2, #32
    add     x3, sp, #160
    mov     x4, #37
    bl      SYM(mako_hmac_sha512)

    add     x0, sp, #96
    add     x1, sp, #208
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #96
    bl      SYM(mako_secp_fn_is_canonical)
    cbz     x0, .Lb32_ckd_err

    add     x0, sp, #128
    add     x1, sp, #96
    add     x2, sp, #64
    bl      SYM(mako_secp_fn_add)
    add     x0, sp, #128
    bl      SYM(mako_secp_fn_is_valid_scalar)
    cbz     x0, .Lb32_ckd_err

    mov     x0, x19
    add     x1, sp, #128
    bl      SYM(mako_u256_to_be)
    mov     x0, x20
    add     x1, sp, #240
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    mov     x24, #MAKO_OK
    b       .Lb32_ckd_zero

.Lb32_ckd_err:
    mov     x24, #MAKO_ERR_CRYPTO

.Lb32_ckd_zero:
    add     x0, sp, #64
    mov     x1, #208
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_bip32_ckd_priv

/* i64 mako_bip32_derive_path(u8 out_k[32], u8 out_c[32], const u8 *seed, u64 slen,
 *                            const u32 *path, u64 depth). */
FN_BEGIN mako_bip32_derive_path
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* cur_k=#80(32), cur_c=#112(32) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4
    mov     x22, x5
    mov     x23, #0

    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_bip32_master_from_seed)
    cbnz    x0, .Lb32_dp_fail

.Lb32_dp_loop:
    cmp     x23, x22
    b.hs    .Lb32_dp_ok
    ldr     w4, [x21, x23, lsl #2]
    add     x0, sp, #80
    add     x1, sp, #112
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_bip32_ckd_priv)
    cbnz    x0, .Lb32_dp_fail
    add     x23, x23, #1
    b       .Lb32_dp_loop

.Lb32_dp_ok:
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, x20
    add     x1, sp, #112
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    mov     x24, #MAKO_OK
    b       .Lb32_dp_zero

.Lb32_dp_fail:
    mov     x24, x0

.Lb32_dp_zero:
    add     x0, sp, #80
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bip32_derive_path

/* i64 mako_bip39_mnemonic_to_seed(u8 seed64[64], const u8 *mn, u64 mlen,
 *                                 const u8 *pp, u64 plen). */
FN_BEGIN mako_bip39_mnemonic_to_seed
    stp     x29, x30, [sp, #-336]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* salt=#64(264: "mnemonic" || passphrase[0..256]) */
    cmp     x4, #256
    b.hi    .Lb39_bad_pp

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4

    ADR_PAGE(x5, SYM(mako_bip39_salt_prefix))
    ADD_PAGEOFF(x5, SYM(mako_bip39_salt_prefix))
    ldr     x6, [x5]
    str     x6, [sp, #64]

    cbz     x23, .Lb39_pbkdf2
    add     x0, sp, #72
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_sha256_copy_bytes)

.Lb39_pbkdf2:
    mov     x0, x19
    mov     x1, #64
    mov     x2, x20
    mov     x3, x21
    add     x4, sp, #64
    add     x5, x23, #8
    mov     w6, #2048
    bl      SYM(mako_pbkdf2_hmac_sha512)

    add     x0, sp, #64
    mov     x1, #264
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, #MAKO_OK
    b       .Lb39_ret

.Lb39_bad_pp:
    mov     x0, #MAKO_ERR_CRYPTO

.Lb39_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #336
    ret
FN_END mako_bip39_mnemonic_to_seed

/* i64 mako_bip39_eth_account(u8 out_priv[32], u8 out_addr[20], const u8 *mn, u64 mlen,
 *                            const u8 *pp, u64 plen, u32 account_idx).
 * Derives Ethereum m/44'/60'/0'/0/<account_idx> private key and 20-byte address. */
FN_BEGIN mako_bip39_eth_account
    stp     x29, x30, [sp, #-416]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* seed=#48(64), priv=#112(32), chain=#144(32), k=#176(32),
     * jac=#208(96), aff=#304(64), path=#368(32: 5 x u32) */
    mov     x19, x0
    mov     x20, x1
    mov     w21, w6

    add     x0, sp, #48
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4, x5
    bl      SYM(mako_bip39_mnemonic_to_seed)
    cbnz    x0, .Lb39_ea_fail

    mov     w0, #44
    orr     w0, w0, #0x80000000
    str     w0, [sp, #368]
    mov     w0, #60
    orr     w0, w0, #0x80000000
    str     w0, [sp, #372]
    mov     w0, #0x80000000
    str     w0, [sp, #376]
    str     wzr, [sp, #380]
    str     w21, [sp, #384]

    add     x0, sp, #112
    add     x1, sp, #144
    add     x2, sp, #48
    mov     x3, #64
    add     x4, sp, #368
    mov     x5, #5
    bl      SYM(mako_bip32_derive_path)
    cbnz    x0, .Lb39_ea_fail

    add     x0, sp, #176
    add     x1, sp, #112
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #208
    add     x1, sp, #176
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #304
    add     x1, sp, #208
    bl      SYM(mako_secp_jac_to_affine)
    cbz     x0, .Lb39_ea_err

    mov     x0, x20
    add     x1, sp, #304
    bl      SYM(mako_secp_pub_to_addr)
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    mov     x22, #MAKO_OK
    b       .Lb39_ea_zero

.Lb39_ea_err:
    mov     x22, #MAKO_ERR_CRYPTO
    b       .Lb39_ea_zero

.Lb39_ea_fail:
    mov     x22, x0

.Lb39_ea_zero:
    add     x0, sp, #48
    mov     x1, #352
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #416
    ret
FN_END mako_bip39_eth_account
