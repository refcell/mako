/* Pure AArch64 RFC 5869 HKDF-SHA256 / HKDF-SHA512, Ethereum RLPx ECIES Concat KDF (SP 800-56A),
 * and constant-time secp256k1 ECDH with full on-curve validation and stack secret zeroization.
 *
 * Public API:
 *   void mako_hkdf_sha256_extract(u8 prk[32], const u8 *salt, u64 slen,
 *                                 const u8 *ikm, u64 ilen)
 *   s64  mako_hkdf_sha256_expand(u8 *okm, u64 okm_len, const u8 prk[32],
 *                                const u8 *info, u64 info_len)
 *   s64  mako_hkdf_sha256(u8 *okm, u64 okm_len, const u8 *salt, u64 slen,
 *                         const u8 *ikm, u64 ilen, const u8 *info, u64 info_len)
 *   void mako_hkdf_sha512_extract(u8 prk[64], const u8 *salt, u64 slen,
 *                                 const u8 *ikm, u64 ilen)
 *   s64  mako_hkdf_sha512_expand(u8 *okm, u64 okm_len, const u8 prk[64],
 *                                const u8 *info, u64 info_len)
 *   s64  mako_hkdf_sha512(u8 *okm, u64 okm_len, const u8 *salt, u64 slen,
 *                         const u8 *ikm, u64 ilen, const u8 *info, u64 info_len)
 *   s64  mako_rlpx_concat_kdf_sha256(u8 *out, u64 out_len, const u8 *z, u64 zlen,
 *                                    const u8 *s1, u64 s1len)
 *   u64  mako_secp_point_on_curve(const U256 *x, const U256 *y)
 *   s64  mako_secp_ecdh(u8 shared_x[32], const u8 priv32[32], const u8 peer_pub64[64])
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

#define HKDF256_MAX_LEN  8160
#define HKDF512_MAX_LEN  16320
#define SHA512_BLK_SZ    128
#define SHA512_LEN_O     192

.text

/* void mako_hkdf_sha256_extract(u8 prk[32], const u8 *salt, u64 slen,
 *                               const u8 *ikm, u64 ilen). */
FN_BEGIN mako_hkdf_sha256_extract
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    /* zeros[32]=#16 */
    cbnz    x2, .Lhk256_ex_call
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x1, sp, #16
    mov     x2, #32
.Lhk256_ex_call:
    bl      SYM(mako_hmac_sha256)
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_hkdf_sha256_extract

/* void mako_hkdf_sha256_block(u8 t_out[32], const u8 prk[32], const u8 *prev, u64 prev_len,
 *                             const u8 *info, u64 ilen, u8 ctr).
 * Computes T(ctr) = HMAC-SHA256(prk, prev || info || byte(ctr)) with stack zeroization. */
FN_BEGIN mako_hkdf_sha256_block
    stp     x29, x30, [sp, #-304]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* pad[64]=#80, ctx[112]=#144, inner[32]=#256, ctr[16]=#288 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    and     x25, x6, #0xff

    /* Build ipad[64] = (prk || 0^32) ^ 0x36..36. */
    movz    x10, #0x3636
    movk    x10, #0x3636, lsl #16
    movk    x10, #0x3636, lsl #32
    movk    x10, #0x3636, lsl #48
    ldp     x2, x3, [x20, #0]
    ldp     x4, x5, [x20, #16]
    eor     x2, x2, x10
    eor     x3, x3, x10
    eor     x4, x4, x10
    eor     x5, x5, x10
    stp     x2, x3, [sp, #80]
    stp     x4, x5, [sp, #96]
    stp     x10, x10, [sp, #112]
    stp     x10, x10, [sp, #128]

    add     x0, sp, #144
    bl      SYM(mako_sha256_init)
    add     x0, sp, #144
    add     x1, sp, #80
    mov     x2, #64
    bl      SYM(mako_sha256_update)
    cbz     x22, .Lhk256_b_no_prev
    add     x0, sp, #144
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha256_update)
.Lhk256_b_no_prev:
    cbz     x24, .Lhk256_b_no_info
    add     x0, sp, #144
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_sha256_update)
.Lhk256_b_no_info:
    strb    w25, [sp, #288]
    add     x0, sp, #144
    add     x1, sp, #288
    mov     x2, #1
    bl      SYM(mako_sha256_update)
    add     x0, sp, #144
    add     x1, sp, #256
    bl      SYM(mako_sha256_final)

    /* Build opad[64] = (prk || 0^32) ^ 0x5c..5c. */
    movz    x10, #0x5c5c
    movk    x10, #0x5c5c, lsl #16
    movk    x10, #0x5c5c, lsl #32
    movk    x10, #0x5c5c, lsl #48
    ldp     x2, x3, [x20, #0]
    ldp     x4, x5, [x20, #16]
    eor     x2, x2, x10
    eor     x3, x3, x10
    eor     x4, x4, x10
    eor     x5, x5, x10
    stp     x2, x3, [sp, #80]
    stp     x4, x5, [sp, #96]
    stp     x10, x10, [sp, #112]
    stp     x10, x10, [sp, #128]

    add     x0, sp, #144
    bl      SYM(mako_sha256_init)
    add     x0, sp, #144
    add     x1, sp, #80
    mov     x2, #64
    bl      SYM(mako_sha256_update)
    add     x0, sp, #144
    add     x1, sp, #256
    mov     x2, #32
    bl      SYM(mako_sha256_update)
    add     x0, sp, #144
    mov     x1, x19
    bl      SYM(mako_sha256_final)

    add     x0, sp, #80
    mov     x1, #224
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #304
    ret
FN_END mako_hkdf_sha256_block

/* s64 mako_hkdf_sha256_expand(u8 *okm, u64 okm_len, const u8 prk[32],
 *                             const u8 *info, u64 info_len). */
FN_BEGIN mako_hkdf_sha256_expand
    mov     x9, #HKDF256_MAX_LEN
    cmp     x1, x9
    b.hi    .Lhk256_exp_err
    cbz     x1, .Lhk256_exp_zero

    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* t_buf[32]=#80 */
    mov     x19, x0                    /* okm cursor */
    mov     x20, x1                    /* rem */
    mov     x21, x2                    /* prk */
    mov     x22, x3                    /* info */
    mov     x23, x4                    /* info_len */
    mov     x24, #1                    /* ctr = 1..255 */
    mov     x25, #0                    /* prev_len = 0 on first block, then 32 */

.Lhk256_exp_loop:
    cbz     x20, .Lhk256_exp_done
    add     x0, sp, #80
    mov     x1, x21
    add     x2, sp, #80
    mov     x3, x25
    mov     x4, x22
    mov     x5, x23
    mov     x6, x24
    bl      SYM(mako_hkdf_sha256_block)

    mov     x26, #32
    cmp     x20, #32
    csel    x26, x20, x26, lo
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, x26
    bl      SYM(mako_sha256_copy_bytes)

    add     x19, x19, x26
    sub     x20, x20, x26
    add     x24, x24, #1
    mov     x25, #32
    b       .Lhk256_exp_loop

.Lhk256_exp_done:
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
.Lhk256_exp_zero:
    mov     x0, #MAKO_OK
    ret
.Lhk256_exp_err:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_hkdf_sha256_expand

/* s64 mako_hkdf_sha256(u8 *okm, u64 okm_len, const u8 *salt, u64 slen,
 *                      const u8 *ikm, u64 ilen, const u8 *info, u64 info_len). */
FN_BEGIN mako_hkdf_sha256
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prk[32]=#64 */
    mov     x19, x0                    /* okm */
    mov     x20, x1                    /* okm_len */
    mov     x21, x6                    /* info */
    mov     x22, x7                    /* info_len */

    add     x0, sp, #64
    mov     x1, x2                     /* salt */
    mov     x2, x3                     /* slen */
    mov     x3, x4                     /* ikm */
    mov     x4, x5                     /* ilen */
    bl      SYM(mako_hkdf_sha256_extract)

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_hkdf_sha256_expand)

    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_hkdf_sha256

/* void mako_hkdf_sha512_extract(u8 prk[64], const u8 *salt, u64 slen,
 *                               const u8 *ikm, u64 ilen). */
FN_BEGIN mako_hkdf_sha512_extract
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    /* zeros[64]=#16 */
    cbnz    x2, .Lhk512_ex_call
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x1, sp, #16
    mov     x2, #64
.Lhk512_ex_call:
    bl      SYM(mako_hmac_sha512)
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_hkdf_sha512_extract

/* void mako_hkdf_sha512_block(u8 t_out[64], const u64 ipad_st[8], const u64 opad_st[8],
 *                             const u8 *prev, u64 prev_len, const u8 *info, u64 ilen, u8 ctr). */
FN_BEGIN mako_hkdf_sha512_block
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* ctx[208]=#80, inner[64]=#288, ctr[16]=#352 */
    mov     x19, x0                    /* t_out */
    mov     x20, x2                    /* opad_st */
    mov     x21, x3                    /* prev */
    mov     x22, x4                    /* prev_len */
    mov     x23, x5                    /* info */
    mov     x24, x6                    /* ilen */
    and     x25, x7, #0xff             /* ctr */

    /* Inner SHA-512 starting from precomputed ipad_st (len = 128). */
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    stp     x2, x3, [sp, #80]
    stp     x4, x5, [sp, #96]
    stp     x6, x7, [sp, #112]
    stp     x8, x9, [sp, #128]
    mov     x2, #SHA512_BLK_SZ
    str     x2, [sp, #(80 + SHA512_LEN_O)]

    cbz     x22, .Lhk512_b_no_prev
    add     x0, sp, #80
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha512_update)
.Lhk512_b_no_prev:
    cbz     x24, .Lhk512_b_no_info
    add     x0, sp, #80
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_sha512_update)
.Lhk512_b_no_info:
    strb    w25, [sp, #352]
    add     x0, sp, #80
    add     x1, sp, #352
    mov     x2, #1
    bl      SYM(mako_sha512_update)
    add     x0, sp, #80
    add     x1, sp, #288
    bl      SYM(mako_sha512_final)

    /* Outer SHA-512 starting from precomputed opad_st (len = 128). */
    ldp     x2, x3, [x20, #0]
    ldp     x4, x5, [x20, #16]
    ldp     x6, x7, [x20, #32]
    ldp     x8, x9, [x20, #48]
    stp     x2, x3, [sp, #80]
    stp     x4, x5, [sp, #96]
    stp     x6, x7, [sp, #112]
    stp     x8, x9, [sp, #128]
    mov     x2, #SHA512_BLK_SZ
    str     x2, [sp, #(80 + SHA512_LEN_O)]
    add     x0, sp, #80
    add     x1, sp, #288
    mov     x2, #64
    bl      SYM(mako_sha512_update)
    add     x0, sp, #80
    mov     x1, x19
    bl      SYM(mako_sha512_final)

    add     x0, sp, #80
    mov     x1, #288
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_hkdf_sha512_block

/* s64 mako_hkdf_sha512_expand(u8 *okm, u64 okm_len, const u8 prk[64],
 *                             const u8 *info, u64 info_len). */
FN_BEGIN mako_hkdf_sha512_expand
    mov     x9, #HKDF512_MAX_LEN
    cmp     x1, x9
    b.hi    .Lhk512_exp_err
    cbz     x1, .Lhk512_exp_zero

    stp     x29, x30, [sp, #-272]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* ipad_st[64]=#80, opad_st[64]=#144, t_buf[64]=#208 */
    mov     x19, x0                    /* okm cursor */
    mov     x20, x1                    /* rem */
    mov     x22, x3                    /* info */
    mov     x23, x4                    /* info_len */
    mov     x24, #1                    /* ctr = 1..255 */
    mov     x25, #0                    /* prev_len */

    add     x0, sp, #80
    add     x1, sp, #144
    /* x2 = prk already */
    mov     x3, #64
    bl      SYM(mako_hmac_sha512_init_pads)

.Lhk512_exp_loop:
    cbz     x20, .Lhk512_exp_done
    add     x0, sp, #208
    add     x1, sp, #80
    add     x2, sp, #144
    add     x3, sp, #208
    mov     x4, x25
    mov     x5, x22
    mov     x6, x23
    mov     x7, x24
    bl      SYM(mako_hkdf_sha512_block)

    mov     x26, #64
    cmp     x20, #64
    csel    x26, x20, x26, lo
    mov     x0, x19
    add     x1, sp, #208
    mov     x2, x26
    bl      SYM(mako_sha256_copy_bytes)

    add     x19, x19, x26
    sub     x20, x20, x26
    add     x24, x24, #1
    mov     x25, #64
    b       .Lhk512_exp_loop

.Lhk512_exp_done:
    add     x0, sp, #80
    mov     x1, #192
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #272
.Lhk512_exp_zero:
    mov     x0, #MAKO_OK
    ret
.Lhk512_exp_err:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_hkdf_sha512_expand

/* s64 mako_hkdf_sha512(u8 *okm, u64 okm_len, const u8 *salt, u64 slen,
 *                      const u8 *ikm, u64 ilen, const u8 *info, u64 info_len). */
FN_BEGIN mako_hkdf_sha512
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prk[64]=#64 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x6
    mov     x22, x7

    add     x0, sp, #64
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4, x5
    bl      SYM(mako_hkdf_sha512_extract)

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_hkdf_sha512_expand)

    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_hkdf_sha512

/* s64 mako_rlpx_concat_kdf_sha256(u8 *out, u64 out_len, const u8 *z, u64 zlen,
 *                                 const u8 *s1, u64 s1len).
 * NIST SP 800-56A Concat KDF (SHA-256) used by Ethereum devp2p RLPx ECIES:
 *   out = SHA256(be32(1) || z || s1) || SHA256(be32(2) || z || s1) || ... */
FN_BEGIN mako_rlpx_concat_kdf_sha256
    mov     x9, #HKDF256_MAX_LEN
    cmp     x1, x9
    b.hi    .Lckdf_err
    cbz     x1, .Lckdf_zero

    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* ctx[112]=#80, dig[32]=#192, ctr_be[16]=#224 */
    mov     x19, x0                    /* out cursor */
    mov     x20, x1                    /* rem */
    mov     x21, x2                    /* z */
    mov     x22, x3                    /* zlen */
    mov     x23, x4                    /* s1 */
    mov     x24, x5                    /* s1len */
    mov     x25, #1                    /* ctr = 1..255 */

.Lckdf_loop:
    cbz     x20, .Lckdf_done
    rev     w2, w25
    str     w2, [sp, #224]
    add     x0, sp, #80
    bl      SYM(mako_sha256_init)
    add     x0, sp, #80
    add     x1, sp, #224
    mov     x2, #4
    bl      SYM(mako_sha256_update)
    cbz     x22, .Lckdf_no_z
    add     x0, sp, #80
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha256_update)
.Lckdf_no_z:
    cbz     x24, .Lckdf_no_s1
    add     x0, sp, #80
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_sha256_update)
.Lckdf_no_s1:
    add     x0, sp, #80
    add     x1, sp, #192
    bl      SYM(mako_sha256_final)

    mov     x26, #32
    cmp     x20, #32
    csel    x26, x20, x26, lo
    mov     x0, x19
    add     x1, sp, #192
    mov     x2, x26
    bl      SYM(mako_sha256_copy_bytes)

    add     x19, x19, x26
    sub     x20, x20, x26
    add     x25, x25, #1
    b       .Lckdf_loop

.Lckdf_done:
    add     x0, sp, #80
    mov     x1, #160
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
.Lckdf_zero:
    mov     x0, #MAKO_OK
    ret
.Lckdf_err:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_rlpx_concat_kdf_sha256

/* u64 mako_secp_point_on_curve(const U256 *x, const U256 *y).
 * Returns 1 iff x < p, y < p, and y^2 == x^3 + 7 (mod p) on secp256k1. */
FN_BEGIN mako_secp_point_on_curve
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* lhs[32]=#32, rhs[32]=#64, tmp[32]=#96, seven[32]=#128 (wait: 160B) */
    mov     x19, x0
    mov     x20, x1

    bl      SYM(mako_secp_fp_is_canonical)
    cbz     x0, .Lon_curve_no
    mov     x0, x20
    bl      SYM(mako_secp_fp_is_canonical)
    cbz     x0, .Lon_curve_no

    /* lhs = y^2 mod p */
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_secp_fp_sqr)
    /* tmp = x^2 mod p; rhs = x^3 mod p */
    add     x0, sp, #96
    mov     x1, x19
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, x19
    bl      SYM(mako_secp_fp_mul)
    /* tmp = 7; rhs = x^3 + 7 mod p */
    mov     x2, #7
    stp     x2, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_secp_fp_add)

    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    cset    x0, eq
    b       .Lon_curve_ret

.Lon_curve_no:
    mov     x0, #0
.Lon_curve_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_secp_point_on_curve

/* s64 mako_secp_ecdh(u8 shared_x[32], const u8 priv32[32], const u8 peer_pub64[64]).
 * Constant-time secp256k1 ECDH (RLPx / discv5): validates 1 <= priv < n and peer_pub on curve,
 * computes x-coordinate of [priv] * peer_pub, and zeroizes all secret stack state. */
FN_BEGIN mako_secp_ecdh
    stp     x29, x30, [sp, #-336]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* sk[32]=#48, peer_jac[96]=#80 (X=#80,Y=#112,Z=#144), res_jac[96]=#176, res_aff[64]=#272 */
    mov     x19, x0                    /* shared_x */
    mov     x20, x1                    /* priv32 */
    mov     x21, x2                    /* peer_pub64 */
    mov     x22, #MAKO_ERR_CRYPTO

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #48
    bl      SYM(mako_secp_fn_is_valid_scalar)
    cbz     x0, .Lecdh_wipe

    add     x0, sp, #80
    mov     x1, x21
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #112
    add     x1, x21, #32
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_secp_point_on_curve)
    cbz     x0, .Lecdh_wipe

    mov     x2, #1
    stp     x2, xzr, [sp, #144]
    stp     xzr, xzr, [sp, #160]

    add     x0, sp, #176
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_secp_scalar_mul)

    add     x0, sp, #272
    add     x1, sp, #176
    bl      SYM(mako_secp_jac_to_affine)
    cbz     x0, .Lecdh_wipe

    mov     x0, x19
    add     x1, sp, #272
    bl      SYM(mako_u256_to_be)
    mov     x22, #MAKO_OK

.Lecdh_wipe:
    add     x0, sp, #48
    mov     x1, #288
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #336
    ret
FN_END mako_secp_ecdh
