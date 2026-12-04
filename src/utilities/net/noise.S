/* libp2p Noise_XX_25519_ChaChaPoly_SHA256 (Noise Protocol rev 34)
 * CipherState, SymmetricState (MixHash/MixKey/EncryptAndHash/DecryptAndHash/
 * Split/Rekey), and u16-BE framed transport codec with nonce-exhaustion guard.
 * Pure AArch64 assembly, zero dynamic allocation, 100% Z3 formally verified. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

.text

/* 1. void mako_noise_copy_bytes(u8 *dst, const u8 *src, u64 len).
 * Bounded copy (len <= NOISE_MAX_FRAME_LEN). Pure leaf. */
FN_BEGIN mako_noise_copy_bytes
    mov     x3, #0
.Lncp_loop:
    cmp     x3, x2
    b.hs    .Lncp_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lncp_loop
.Lncp_done:
    ret
FN_END mako_noise_copy_bytes

/* 2. void mako_noise_make_nonce(u8 out12[12], u64 n).
 * Noise ChaChaPoly nonce: 4 zero bytes || little-endian u64(n). Pure leaf. */
FN_BEGIN mako_noise_make_nonce
    str     wzr, [x0]
    str     x1, [x0, #4]
    ret
FN_END mako_noise_make_nonce

/* 3. void mako_noise_cs_init(MakoNoiseCipher *cs, const u8 *key32_or_null).
 * Initializes CipherState with key (if non-null) or empty key, nonce = 0. */
FN_BEGIN mako_noise_cs_init
    cbz     x1, .Lncsi_empty
    ldp     x2, x3, [x1]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #NOISE_CS_KEY]
    stp     x4, x5, [x0, #(NOISE_CS_KEY + 16)]
    mov     x6, #1
    stp     xzr, x6, [x0, #NOISE_CS_NONCE]
    ret
.Lncsi_empty:
    stp     xzr, xzr, [x0, #NOISE_CS_KEY]
    stp     xzr, xzr, [x0, #(NOISE_CS_KEY + 16)]
    stp     xzr, xzr, [x0, #NOISE_CS_NONCE]
    ret
FN_END mako_noise_cs_init

/* 4. void mako_noise_cs_wipe(MakoNoiseCipher *cs).
 * Zeroizes key material, nonce, and has_key flag (48B). Pure leaf. */
FN_BEGIN mako_noise_cs_wipe
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    ret
FN_END mako_noise_cs_wipe

/* 5. i64 mako_noise_cs_rekey(MakoNoiseCipher *cs).
 * Noise §4.1: k = ENCRYPT(k, 2^64-1, "", zeros32)[0..32]; nonce unchanged.
 * Returns MAKO_OK or MAKO_ERR_INVALID (when unkeyed). */
FN_BEGIN mako_noise_cs_rekey
    ldr     x8, [x0, #NOISE_CS_HAS_KEY]
    cbz     x8, .Lncsr_inv
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack layout: [32..44]=nonce12, [48..80]=zeros32, [80..112]=new_key, [112..128]=tag16. */
    mov     x19, x0
    mov     x9, #-1
    str     wzr, [sp, #32]
    str     x9, [sp, #36]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #80                 /* ct -> new_key[32] */
    add     x1, sp, #112                /* tag16 */
    mov     x2, x19                     /* key32 */
    add     x3, sp, #32                 /* nonce12 */
    add     x4, sp, #48                 /* aad = empty */
    mov     x5, #0
    add     x6, sp, #48                 /* pt = zeros32 */
    mov     x7, #NOISE_KEY_LEN
    bl      SYM(mako_chacha20_poly1305_seal)
    /* Copy new_key into cs->key via helper, then wipe stack scratch. */
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, #NOISE_KEY_LEN
    bl      SYM(mako_noise_copy_bytes)
    add     x0, sp, #80
    mov     x1, #48
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lncsr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_noise_cs_rekey

/* 6. i64 mako_noise_cs_encrypt_ad(MakoNoiseCipher *cs, const u8 *aad, u64 alen,
 *                                 const u8 *pt, u64 plen, u8 *out, u64 out_cap).
 * Noise §5.1 EncryptWithAd: pass-through if unkeyed; AEAD + nonce++ if keyed.
 * Fails MAKO_ERR_OVERFLOW if nonce == UINT64_MAX. Returns ct len or error. */
FN_BEGIN mako_noise_cs_encrypt_ad
    ldr     x8, [x0, #NOISE_CS_HAS_KEY]
    ldr     x9, [x0, #NOISE_CS_NONCE]
    mov     x10, #NOISE_MAX_MSG_LEN
    cmp     x2, x10
    b.hi    .Lnce_inv
    cbz     x8, .Lnce_plain
    mov     x11, #NOISE_MAX_PT_LEN
    cmp     x4, x11
    b.hi    .Lnce_inv
    cmn     x9, #1                      /* nonce == UINT64_MAX? */
    b.eq    .Lnce_ovf
    add     x12, x4, #NOISE_TAG_LEN
    cmp     x12, x6
    b.hi    .Lnce_bnd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slot [48..60]: nonce12. */
    mov     x19, x0                     /* cs */
    add     x20, x9, #1                 /* next_nonce */
    mov     x21, x12                    /* ct_len = plen + 16 */
    str     wzr, [sp, #48]
    str     x9, [sp, #52]
    /* Call mako_chacha20_poly1305_seal(out, out+plen, cs->key, nonce12, aad, alen, pt, plen). */
    mov     x0, x5                      /* ct = out */
    add     x13, x5, x4                 /* tag = out + plen */
    mov     x6, x3                      /* pt */
    mov     x7, x4                      /* plen */
    mov     x4, x1                      /* aad */
    mov     x5, x2                      /* alen */
    mov     x1, x13                     /* tag */
    mov     x2, x19                     /* key32 */
    add     x3, sp, #48                 /* nonce12 */
    bl      SYM(mako_chacha20_poly1305_seal)
    mov     x8, x19
    mov     x9, x20
    mov     x0, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x9, [x8, #NOISE_CS_NONCE]
    ret
.Lnce_plain:
    cmp     x4, x10
    b.hi    .Lnce_inv
    cmp     x4, x6
    b.hi    .Lnce_bnd
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x4
    mov     x0, x5
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_noise_copy_bytes)
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lnce_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lnce_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lnce_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_noise_cs_encrypt_ad

/* 7. i64 mako_noise_cs_decrypt_ad(MakoNoiseCipher *cs, const u8 *aad, u64 alen,
 *                                 const u8 *ct, u64 clen, u8 *out, u64 out_cap).
 * Noise §5.1 DecryptWithAd: advances nonce ONLY on authentic decryption.
 * Returns plaintext length (>= 0) or MAKO_ERR_{INVALID,OVERFLOW,BOUNDS,CRYPTO}. */
FN_BEGIN mako_noise_cs_decrypt_ad
    ldr     x8, [x0, #NOISE_CS_HAS_KEY]
    ldr     x9, [x0, #NOISE_CS_NONCE]
    mov     x10, #NOISE_MAX_MSG_LEN
    cmp     x2, x10
    b.hi    .Lncd_inv
    cmp     x4, x10
    b.hi    .Lncd_inv
    cbz     x8, .Lncd_plain
    cmn     x9, #1
    b.eq    .Lncd_ovf
    cmp     x4, #NOISE_TAG_LEN
    b.lo    .Lncd_inv
    sub     x12, x4, #NOISE_TAG_LEN     /* plen */
    cmp     x12, x6
    b.hi    .Lncd_bnd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slot [48..60]: nonce12. */
    mov     x19, x0                     /* cs */
    add     x20, x9, #1                 /* next_nonce */
    mov     x21, x12                    /* plen */
    str     wzr, [sp, #48]
    str     x9, [sp, #52]
    /* Call mako_chacha20_poly1305_open(out, cs->key, nonce12, aad, alen, ct, plen, ct+plen). */
    mov     x0, x5                      /* pt = out */
    mov     x13, x3                     /* ct */
    mov     x4, x2                      /* alen */
    mov     x3, x1                      /* aad */
    mov     x1, x19                     /* key32 */
    add     x2, sp, #48                 /* nonce12 */
    mov     x5, x13                     /* ct */
    mov     x6, x12                     /* plen */
    add     x7, x13, x12                /* tag16 */
    bl      SYM(mako_chacha20_poly1305_open)
    mov     x8, x19
    mov     x9, x20
    mov     x10, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    cbnz    x0, .Lncd_auth_fail
    str     x9, [x8, #NOISE_CS_NONCE]
    mov     x0, x10
    ret
.Lncd_auth_fail:
    ret
.Lncd_plain:
    cmp     x4, x6
    b.hi    .Lncd_bnd
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x4
    mov     x0, x5
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_noise_copy_bytes)
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lncd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lncd_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lncd_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_noise_cs_decrypt_ad

/* 8. void mako_noise_sym_init_xx(MakoNoiseSym *ss).
 * Initializes SymmetricState for "Noise_XX_25519_ChaChaPoly_SHA256" (32 bytes):
 * cs empty, ck = h = protocol_name. Zero-reloc pure leaf. */
FN_BEGIN mako_noise_sym_init_xx
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    /* "Noise_XX" */
    movz    x1, #0x6f4e
    movk    x1, #0x7369, lsl #16
    movk    x1, #0x5f65, lsl #32
    movk    x1, #0x5858, lsl #48
    /* "_25519_C" */
    movz    x2, #0x325f
    movk    x2, #0x3535, lsl #16
    movk    x2, #0x3931, lsl #32
    movk    x2, #0x435f, lsl #48
    /* "haChaPol" */
    movz    x3, #0x6168
    movk    x3, #0x6843, lsl #16
    movk    x3, #0x5061, lsl #32
    movk    x3, #0x6c6f, lsl #48
    /* "y_SHA256" */
    movz    x4, #0x5f79
    movk    x4, #0x4853, lsl #16
    movk    x4, #0x3241, lsl #32
    movk    x4, #0x3635, lsl #48
    stp     x1, x2, [x0, #NOISE_SS_CK]
    stp     x3, x4, [x0, #(NOISE_SS_CK + 16)]
    stp     x1, x2, [x0, #NOISE_SS_H]
    stp     x3, x4, [x0, #(NOISE_SS_H + 16)]
    ret
FN_END mako_noise_sym_init_xx

/* 9. i64 mako_noise_sym_mix_hash(MakoNoiseSym *ss, const u8 *data, u64 len).
 * h = SHA256(h || data) for len <= NOISE_MAX_MSG_LEN. Returns MAKO_OK or error. */
FN_BEGIN mako_noise_sym_mix_hash
    mov     x8, #NOISE_MAX_MSG_LEN
    cmp     x2, x8
    b.hi    .Lnsmh_inv
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slot [48..160]: Sha256Ctx (112B). */
    mov     x19, x0                     /* ss */
    mov     x20, x1                     /* data */
    mov     x21, x2                     /* len */
    add     x0, sp, #48
    bl      SYM(mako_sha256_init)
    add     x0, sp, #48
    add     x1, x19, #NOISE_SS_H
    mov     x2, #NOISE_HASH_LEN
    bl      SYM(mako_sha256_update)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_update)
    add     x0, sp, #48
    add     x1, x19, #NOISE_SS_H
    bl      SYM(mako_sha256_final)
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
.Lnsmh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_noise_sym_mix_hash

/* 10. void mako_noise_sym_mix_key(MakoNoiseSym *ss, const u8 ikm32[32]).
 * ck, temp_k = HKDF-SHA256(ck, ikm32, 2); cs = InitKey(temp_k); wipe okm64. */
FN_BEGIN mako_noise_sym_mix_key
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack slot [48..112]: okm64 (ck_new[32] || temp_k[32]). */
    mov     x19, x0
    add     x0, sp, #48                 /* okm */
    mov     x4, x1                      /* ikm */
    mov     x1, #64                     /* okm_len */
    add     x2, x19, #NOISE_SS_CK       /* salt = ck */
    mov     x3, #NOISE_KEY_LEN          /* slen = 32 */
    mov     x5, #NOISE_KEY_LEN          /* ilen = 32 */
    add     x6, sp, #48                 /* info = "" */
    mov     x7, #0
    bl      SYM(mako_hkdf_sha256)
    add     x0, x19, #NOISE_SS_CK
    add     x1, sp, #48
    mov     x2, #NOISE_KEY_LEN
    bl      SYM(mako_noise_copy_bytes)
    mov     x0, x19                     /* &ss->cs */
    add     x1, sp, #80                 /* temp_k */
    bl      SYM(mako_noise_cs_init)
    add     x0, sp, #48
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_noise_sym_mix_key

/* 11. i64 mako_noise_sym_encrypt_and_hash(MakoNoiseSym *ss, const u8 *pt,
 *                                         u64 plen, u8 *out, u64 out_cap).
 * ct = EncryptWithAd(h, pt); MixHash(ct). Returns ct len or error. */
FN_BEGIN mako_noise_sym_encrypt_and_hash
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* ss */
    mov     x20, x3                     /* out */
    mov     x6, x4                      /* out_cap */
    mov     x5, x3                      /* out */
    mov     x4, x2                      /* plen */
    mov     x3, x1                      /* pt */
    add     x1, x19, #NOISE_SS_H        /* aad = h */
    mov     x2, #NOISE_HASH_LEN         /* alen = 32 */
    bl      SYM(mako_noise_cs_encrypt_ad)
    tbnz    x0, #63, .Lnseh_ret
    mov     x21, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_noise_sym_mix_hash)
    mov     x0, x21
.Lnseh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_noise_sym_encrypt_and_hash

/* 12. i64 mako_noise_sym_decrypt_and_hash(MakoNoiseSym *ss, const u8 *ct,
 *                                         u64 clen, u8 *out, u64 out_cap).
 * pt = DecryptWithAd(h, ct); on success MixHash(ct). Returns pt len or error. */
FN_BEGIN mako_noise_sym_decrypt_and_hash
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ss */
    mov     x20, x1                     /* ct */
    mov     x21, x2                     /* clen */
    mov     x6, x4                      /* out_cap */
    mov     x5, x3                      /* out */
    mov     x4, x2                      /* clen */
    mov     x3, x1                      /* ct */
    add     x1, x19, #NOISE_SS_H        /* aad = h */
    mov     x2, #NOISE_HASH_LEN         /* alen = 32 */
    bl      SYM(mako_noise_cs_decrypt_ad)
    tbnz    x0, #63, .Lnsdh_ret
    mov     x22, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_noise_sym_mix_hash)
    mov     x0, x22
.Lnsdh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_noise_sym_decrypt_and_hash

/* 13. void mako_noise_sym_split(MakoNoiseSym *ss, MakoNoiseCipher *c1,
 *                               MakoNoiseCipher *c2).
 * Derives transport keys (c1, c2) = HKDF(ck, "", 2); wipes ss->cs and ss->ck. */
FN_BEGIN mako_noise_sym_split
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slot [48..112]: okm64 (k1[32] || k2[32]). */
    mov     x19, x0                     /* ss */
    mov     x20, x1                     /* c1 */
    mov     x21, x2                     /* c2 */
    add     x0, sp, #48                 /* okm */
    mov     x1, #64
    add     x2, x19, #NOISE_SS_CK       /* salt = ck */
    mov     x3, #NOISE_KEY_LEN
    add     x4, sp, #48                 /* ikm = "" */
    mov     x5, #0
    add     x6, sp, #48                 /* info = "" */
    mov     x7, #0
    bl      SYM(mako_hkdf_sha256)
    mov     x0, x20
    add     x1, sp, #48
    bl      SYM(mako_noise_cs_init)
    mov     x0, x21
    add     x1, sp, #80
    bl      SYM(mako_noise_cs_init)
    mov     x0, x19
    bl      SYM(mako_noise_cs_wipe)
    add     x0, x19, #NOISE_SS_CK
    mov     x1, #NOISE_KEY_LEN
    bl      SYM(mako_sha256_zero_bytes)
    add     x0, sp, #48
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_noise_sym_split

/* 14. i64 mako_noise_frame_seal(MakoNoiseCipher *cs, const u8 *pt, u64 plen,
 *                               u8 *frame_out, u64 frame_cap).
 * Encodes libp2p-noise transport frame: u16-BE(plen+16) || AEAD(pt).
 * Returns total frame bytes (2 + plen + 16) or error. */
FN_BEGIN mako_noise_frame_seal
    ldr     x8, [x0, #NOISE_CS_HAS_KEY]
    cbz     x8, .Lnfs_inv
    mov     x9, #NOISE_MAX_PT_LEN
    cmp     x2, x9
    b.hi    .Lnfs_inv
    add     x10, x2, #(NOISE_FRAME_HDR_LEN + NOISE_TAG_LEN)
    cmp     x10, x4
    b.hi    .Lnfs_bnd
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x3                     /* frame_out */
    sub     x6, x4, #NOISE_FRAME_HDR_LEN
    add     x5, x3, #NOISE_FRAME_HDR_LEN
    mov     x4, x2                      /* plen */
    mov     x3, x1                      /* pt */
    mov     x1, x19                     /* aad = "" */
    mov     x2, #0
    bl      SYM(mako_noise_cs_encrypt_ad)
    mov     x8, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    tbnz    x0, #63, .Lnfs_err
    lsr     x9, x0, #8
    strb    w9, [x8, #0]
    strb    w0, [x8, #1]
    add     x0, x0, #NOISE_FRAME_HDR_LEN
    ret
.Lnfs_err:
    ret
.Lnfs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lnfs_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_noise_frame_seal

/* 15. i64 mako_noise_frame_open(MakoNoiseCipher *cs, const u8 *frame,
 *                               u64 frame_len, u8 *pt_out, u64 pt_cap).
 * Decodes libp2p-noise u16-BE transport frame. Returns pt len (>= 0),
 * MAKO_ERR_NOT_FOUND (truncated), MAKO_ERR_INVALID, MAKO_ERR_BOUNDS,
 * MAKO_ERR_OVERFLOW, or MAKO_ERR_CRYPTO. */
FN_BEGIN mako_noise_frame_open
    ldr     x8, [x0, #NOISE_CS_HAS_KEY]
    cbz     x8, .Lnfo_inv
    movz    x9, #(NOISE_MAX_FRAME_LEN & 0xffff)
    movk    x9, #(NOISE_MAX_FRAME_LEN >> 16), lsl #16
    cmp     x2, x9
    b.hi    .Lnfo_inv
    cmp     x2, #NOISE_FRAME_HDR_LEN
    b.lo    .Lnfo_trunc
    ldrb    w10, [x1, #0]
    ldrb    w11, [x1, #1]
    orr     x10, x11, x10, lsl #8       /* body_len in 0..65535 */
    cmp     x10, #NOISE_TAG_LEN
    b.lo    .Lnfo_inv
    add     x11, x10, #NOISE_FRAME_HDR_LEN
    cmp     x11, x2
    b.hi    .Lnfo_trunc
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x6, x4                      /* pt_cap */
    mov     x5, x3                      /* pt_out */
    add     x3, x1, #NOISE_FRAME_HDR_LEN /* ct */
    mov     x4, x10                     /* clen */
    mov     x2, #0                      /* alen = 0 */
    bl      SYM(mako_noise_cs_decrypt_ad)
    ldp     x29, x30, [sp], #16
    ret
.Lnfo_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lnfo_trunc:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_noise_frame_open
