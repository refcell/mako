/* ============================================================================
 * src/utilities/net/rlpx.S — Ethereum DevP2P RLPx v5 transport frame codec
 *
 * Implements RLPx v5 framing (ethereum/devp2p/rlpx.md):
 *   - 24-bit header encode/decode with canonical [0xC2, 0x80, 0x80] header-data
 *   - 16-byte alignment padding & wire-length calculation
 *   - Keccak-256 session secret derivation (shared-secret, aes-secret, mac-secret)
 *   - Running Keccak-256 ingress/egress MAC seed, non-destructive digest, and
 *     AES-256-ECB MAC update for headers and padded frame ciphertexts
 *   - Hardware-accelerated stateful AES-256-CTR frame seal/open with constant-
 *     time 16-byte MAC verification (mako_ct_eq16)
 *   - Canonical RLP capability packet ID framing (encode_pkt / decode_pkt)
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

.text

/* u64 mako_rlpx_padded_len(u64 frame_size) -> aligned multiple of 16, or 0 if invalid. */
FN_BEGIN mako_rlpx_padded_len
    cbz     x0, .Lrlpx_pl_zero
    movz    x1, #0x100, lsl #16         /* 0x01000000 = RLPX_MAX_FRAME_SIZE + 1 */
    cmp     x0, x1
    b.hs    .Lrlpx_pl_zero
    add     x0, x0, #15
    lsr     x0, x0, #4
    lsl     x0, x0, #4
    ret
.Lrlpx_pl_zero:
    mov     x0, #0
    ret
FN_END mako_rlpx_padded_len

/* u64 mako_rlpx_wire_len(u64 frame_size) -> 48 + padded_len, or 0 if invalid. */
FN_BEGIN mako_rlpx_wire_len
    cbz     x0, .Lrlpx_wl_zero
    movz    x1, #0x100, lsl #16
    cmp     x0, x1
    b.hs    .Lrlpx_wl_zero
    add     x0, x0, #15
    lsr     x0, x0, #4
    lsl     x0, x0, #4
    add     x0, x0, #RLPX_OVERHEAD
    ret
.Lrlpx_wl_zero:
    mov     x0, #0
    ret
FN_END mako_rlpx_wire_len

/* i64 mako_rlpx_encode_header(u8 out16[16], u64 frame_size) -> MAKO_OK | MAKO_ERR_INVALID. */
FN_BEGIN mako_rlpx_encode_header
    cbz     x1, .Lrlpx_eh_inv
    movz    x2, #0x100, lsl #16
    cmp     x1, x2
    b.hs    .Lrlpx_eh_inv
    stp     xzr, xzr, [x0, #0]
    lsr     x2, x1, #16
    strb    w2, [x0, #0]
    lsr     x2, x1, #8
    strb    w2, [x0, #1]
    strb    w1, [x0, #2]
    mov     w2, #RLPX_HDR_DATA0
    strb    w2, [x0, #3]
    mov     w2, #RLPX_HDR_DATA1
    strb    w2, [x0, #4]
    mov     w2, #RLPX_HDR_DATA2
    strb    w2, [x0, #5]
    mov     x0, #MAKO_OK
    ret
.Lrlpx_eh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rlpx_encode_header

/* i64 mako_rlpx_decode_header(const u8 hdr16[16], u64 *out_size)
 * -> MAKO_OK | MAKO_ERR_RLP_SYNTAX | MAKO_ERR_INVALID. */
FN_BEGIN mako_rlpx_decode_header
    ldrb    w2, [x0, #3]
    cmp     w2, #RLPX_HDR_DATA0
    b.ne    .Lrlpx_dh_rlp
    ldrb    w2, [x0, #4]
    cmp     w2, #RLPX_HDR_DATA1
    b.ne    .Lrlpx_dh_rlp
    ldrb    w2, [x0, #5]
    cmp     w2, #RLPX_HDR_DATA2
    b.ne    .Lrlpx_dh_rlp
    ldrb    w2, [x0, #0]
    ldrb    w3, [x0, #1]
    ldrb    w4, [x0, #2]
    lsl     x2, x2, #16
    lsl     x3, x3, #8
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbz     x2, .Lrlpx_dh_inv
    str     x2, [x1, #0]
    mov     x0, #MAKO_OK
    ret
.Lrlpx_dh_rlp:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Lrlpx_dh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rlpx_decode_header

/* void mako_rlpx_clone_keccak(Keccak256Ctx *dst, const Keccak256Ctx *src). Copies 208B. */
FN_BEGIN mako_rlpx_clone_keccak
    mov     x2, #0
.Lrlpx_ck_loop:
    cmp     x2, #KECCAK_CTX_SIZE
    b.hs    .Lrlpx_ck_done
    ldr     x3, [x1, x2]
    str     x3, [x0, x2]
    add     x2, x2, #8
    b       .Lrlpx_ck_loop
.Lrlpx_ck_done:
    ret
FN_END mako_rlpx_clone_keccak

/* void mako_rlpx_copy_bytes(u8 *dst, const u8 *src, u64 len). */
FN_BEGIN mako_rlpx_copy_bytes
    mov     x3, #0
.Lrlpx_cb_loop:
    cmp     x3, x2
    b.hs    .Lrlpx_cb_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lrlpx_cb_loop
.Lrlpx_cb_done:
    ret
FN_END mako_rlpx_copy_bytes

/* void mako_rlpx_zero_pad(u8 *dst, u64 start, u64 end). Zeroes dst[start..end). */
FN_BEGIN mako_rlpx_zero_pad
.Lrlpx_zp_loop:
    cmp     x1, x2
    b.hs    .Lrlpx_zp_done
    strb    wzr, [x0, x1]
    add     x1, x1, #1
    b       .Lrlpx_zp_loop
.Lrlpx_zp_done:
    ret
FN_END mako_rlpx_zero_pad

/* void mako_rlpx_set_snappy(MakoRlpxState *st, u64 enable). */
FN_BEGIN mako_rlpx_set_snappy
    ldr     x2, [x0, #RLPX_FLAGS_OFF]
    mov     x3, #RLPX_FLAG_SNAPPY
    bic     x4, x2, x3
    orr     x5, x2, x3
    cmp     x1, #0
    csel    x2, x5, x4, ne
    str     x2, [x0, #RLPX_FLAGS_OFF]
    ret
FN_END mako_rlpx_set_snappy

/* void mako_rlpx_wipe(MakoRlpxState *st). Zeroizes keys, counters, and MAC sponges. */
FN_BEGIN mako_rlpx_wipe
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, #RLPX_STATE_SIZE
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_rlpx_wipe

/* void mako_rlpx_derive_secrets(MakoRlpxSecrets *out, const u8 ecdhe[32],
 *                               const u8 init_nonce[32], const u8 resp_nonce[32]).
 * RLPx v5:
 *   nonce_hash    = keccak256(resp_nonce || init_nonce)
 *   shared_secret = keccak256(ecdhe || nonce_hash)
 *   aes_secret    = keccak256(ecdhe || shared_secret)
 *   mac_secret    = keccak256(ecdhe || aes_secret) */
FN_BEGIN mako_rlpx_derive_secrets
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* buf64=#32(64), tmp32=#96(32), aes32=#128(32) */
    mov     x19, x0                     /* out */
    mov     x20, x1                     /* ecdhe */

    /* buf64 = resp_nonce || init_nonce */
    ldp     x4, x5, [x3, #0]
    ldp     x6, x7, [x3, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    ldp     x4, x5, [x2, #0]
    ldp     x6, x7, [x2, #16]
    stp     x4, x5, [sp, #64]
    stp     x6, x7, [sp, #80]
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)         /* tmp32 = nonce_hash */

    /* buf64 = ecdhe || nonce_hash */
    ldp     x4, x5, [x20, #0]
    ldp     x6, x7, [x20, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    ldp     x4, x5, [sp, #96]
    ldp     x6, x7, [sp, #112]
    stp     x4, x5, [sp, #64]
    stp     x6, x7, [sp, #80]
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)         /* tmp32 = shared_secret */

    /* buf64 = ecdhe || shared_secret */
    ldp     x4, x5, [sp, #96]
    ldp     x6, x7, [sp, #112]
    stp     x4, x5, [sp, #64]
    stp     x6, x7, [sp, #80]
    add     x0, sp, #128
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)         /* aes32 = aes_secret */

    /* buf64 = ecdhe || aes_secret */
    ldp     x4, x5, [sp, #128]
    ldp     x6, x7, [sp, #144]
    stp     x4, x5, [sp, #64]
    stp     x6, x7, [sp, #80]
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)         /* tmp32 = mac_secret */

    /* Copy aes32 and mac_secret to out, then wipe stack. */
    ldp     x4, x5, [sp, #128]
    ldp     x6, x7, [sp, #144]
    stp     x4, x5, [x19, #RLPX_SEC_AES_OFF]
    stp     x6, x7, [x19, #RLPX_SEC_AES_OFF + 16]
    ldp     x4, x5, [sp, #96]
    ldp     x6, x7, [sp, #112]
    stp     x4, x5, [x19, #RLPX_SEC_MAC_OFF]
    stp     x6, x7, [x19, #RLPX_SEC_MAC_OFF + 16]

    add     x0, sp, #32
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_rlpx_derive_secrets

/* void mako_rlpx_seed_mac(Keccak256Ctx *mac_ctx, const u8 mac_secret[32],
 *                         const u8 peer_nonce[32], const u8 *raw, u64 raw_len).
 * Initializes mac_ctx and absorbs (mac_secret XOR peer_nonce) || raw[0..raw_len). */
FN_BEGIN mako_rlpx_seed_mac
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* xored32=#48(32) */
    mov     x19, x0                     /* mac_ctx */
    mov     x20, x3                     /* raw */
    mov     x21, x4                     /* raw_len */

    add     x0, sp, #48
    mov     x3, #32
    bl      SYM(mako_xor_bytes)         /* xored32 = mac_secret ^ peer_nonce */

    mov     x0, x19
    bl      SYM(mako_keccak_init)

    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_keccak_update)

    cbz     x21, .Lrlpx_sm_wipe
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak_update)

.Lrlpx_sm_wipe:
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rlpx_seed_mac

/* void mako_rlpx_init_keys(MakoRlpxState *st, const MakoRlpxSecrets *sec, u64 is_initiator). */
FN_BEGIN mako_rlpx_init_keys
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* sec */
    mov     x21, x2                     /* is_initiator */

    add     x0, x19, #RLPX_AES_RK_OFF
    add     x1, x20, #RLPX_SEC_AES_OFF
    bl      SYM(mako_aes256_expand_key)

    add     x0, x19, #RLPX_MAC_RK_OFF
    add     x1, x20, #RLPX_SEC_MAC_OFF
    bl      SYM(mako_aes256_expand_key)

    stp     xzr, xzr, [x19, #RLPX_EGRESS_CTR_OFF]
    stp     xzr, xzr, [x19, #RLPX_INGRESS_CTR_OFF]
    cmp     x21, #0
    cset    x2, ne
    str     x2, [x19, #RLPX_FLAGS_OFF]
    str     xzr, [x19, #RLPX_RESERVED_OFF]

    add     x0, x19, #RLPX_EGRESS_MAC_OFF
    bl      SYM(mako_keccak_init)

    add     x0, x19, #RLPX_INGRESS_MAC_OFF
    bl      SYM(mako_keccak_init)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rlpx_init_keys

/* void mako_rlpx_seed_macs(MakoRlpxState *st, const u8 mac_secret[32],
 *                          const u8 init_nonce[32], const u8 resp_nonce[32],
 *                          const u8 *auth_raw, u64 auth_len,
 *                          const u8 *ack_raw, u64 ack_len).
 * Branchless role selection:
 *   initiator: egress=(resp_nonce, auth_raw), ingress=(init_nonce, ack_raw)
 *   responder: egress=(init_nonce, ack_raw),  ingress=(resp_nonce, auth_raw) */
FN_BEGIN mako_rlpx_seed_macs
    ldr     x8, [x0, #RLPX_FLAGS_OFF]   /* hoist before prologue stp */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* mac_secret */

    tst     x8, #RLPX_FLAG_INITIATOR
    csel    x9, x3, x2, ne              /* egress nonce */
    csel    x10, x4, x6, ne             /* egress raw */
    csel    x11, x5, x7, ne             /* egress raw_len */
    csel    x21, x2, x3, ne             /* ingress nonce */
    csel    x22, x6, x4, ne             /* ingress raw */
    csel    x23, x7, x5, ne             /* ingress raw_len */

    add     x0, x19, #RLPX_EGRESS_MAC_OFF
    mov     x1, x20
    mov     x2, x9
    mov     x3, x10
    mov     x4, x11
    bl      SYM(mako_rlpx_seed_mac)

    add     x0, x19, #RLPX_INGRESS_MAC_OFF
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_rlpx_seed_mac)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rlpx_seed_macs

/* void mako_rlpx_mac_digest(u8 tag16[16], const Keccak256Ctx *mac_ctx).
 * Non-destructively clones mac_ctx, finalizes Keccak-256, copies first 16 bytes. */
FN_BEGIN mako_rlpx_mac_digest
    sub     sp, sp, #288
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* tmp_ctx=#32(208), digest32=#240(32) */
    mov     x19, x0                     /* tag16 */
    mov     x20, x1                     /* mac_ctx */

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_rlpx_clone_keccak)

    add     x0, sp, #32
    add     x1, sp, #240
    bl      SYM(mako_keccak_final)

    ldp     x2, x3, [sp, #240]
    stp     x2, x3, [x19, #0]

    add     x0, sp, #32
    mov     x1, #240
    bl      SYM(mako_sha256_zero_bytes)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #288
    ret
FN_END mako_rlpx_mac_digest

/* void mako_rlpx_mac_update_header(u8 tag16[16], Keccak256Ctx *mac_ctx,
 *                                  const u8 mac_rk[240], const u8 hdr_ct16[16]).
 * RLPx v5: mac.update(AES256(mac_rk, digest(mac)[0..16]) ^ hdr_ct16); tag = digest(mac)[0..16]. */
FN_BEGIN mako_rlpx_mac_update_header
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* seed16=#48(16), enc16=#64(16) */
    mov     x19, x0                     /* tag16 */
    mov     x20, x1                     /* mac_ctx */
    mov     x21, x2                     /* mac_rk */
    mov     x22, x3                     /* hdr_ct16 */

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_rlpx_mac_digest)

    add     x0, sp, #64
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_aes256_encrypt_block)

    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [x22, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    stp     x2, x3, [sp, #64]

    mov     x0, x20
    add     x1, sp, #64
    mov     x2, #16
    bl      SYM(mako_keccak_update)

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_rlpx_mac_digest)

    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_rlpx_mac_update_header

/* void mako_rlpx_mac_update_frame(u8 tag16[16], Keccak256Ctx *mac_ctx,
 *                                 const u8 mac_rk[240], const u8 *frame_ct, u64 padded_len).
 * RLPx v5: mac.update(frame_ct); seed = digest(mac)[0..16];
 *          mac.update(AES256(mac_rk, seed) XOR seed); tag = digest(mac)[0..16]. */
FN_BEGIN mako_rlpx_mac_update_frame
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* seed16=#48(16), enc16=#64(16) */
    mov     x19, x0                     /* tag16 */
    mov     x20, x1                     /* mac_ctx */
    mov     x21, x2                     /* mac_rk */

    mov     x0, x20
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_keccak_update)

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_rlpx_mac_digest)

    add     x0, sp, #64
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_aes256_encrypt_block)

    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #48]
    eor     x2, x2, x4
    eor     x3, x3, x5
    stp     x2, x3, [sp, #64]

    mov     x0, x20
    add     x1, sp, #64
    mov     x2, #16
    bl      SYM(mako_keccak_update)

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_rlpx_mac_digest)

    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_rlpx_mac_update_frame

/* i64 mako_rlpx_seal_header(MakoRlpxState *st, u8 hdr_wire[32], u64 frame_size)
 * -> MAKO_OK | MAKO_ERR_INVALID. */
FN_BEGIN mako_rlpx_seal_header
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* hdr_pt=#32(16) */
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* hdr_wire */

    add     x0, sp, #32
    mov     x1, x2
    bl      SYM(mako_rlpx_encode_header)
    cbnz    x0, .Lrlpx_sh_ret

    mov     x0, x20
    add     x1, sp, #32
    mov     x2, #RLPX_HDR_LEN
    add     x3, x19, #RLPX_AES_RK_OFF
    mov     x4, #1
    add     x5, x19, #RLPX_EGRESS_CTR_OFF
    bl      SYM(mako_aes_ctr_blocks)

    add     x0, x20, #RLPX_HDR_LEN
    add     x1, x19, #RLPX_EGRESS_MAC_OFF
    add     x2, x19, #RLPX_MAC_RK_OFF
    mov     x3, x20
    bl      SYM(mako_rlpx_mac_update_header)

    stp     xzr, xzr, [sp, #32]
    mov     x0, #MAKO_OK
.Lrlpx_sh_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rlpx_seal_header

/* void mako_rlpx_seal_body(MakoRlpxState *st, u8 *body_wire, const u8 *payload,
 *                          u64 payload_len, u64 padded_len).
 * Writes padded_len ciphertext bytes followed by 16B frame MAC. */
FN_BEGIN mako_rlpx_seal_body
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* body_wire */
    mov     x21, x2                     /* payload */
    mov     x22, x3                     /* payload_len */
    mov     x23, x4                     /* padded_len */

    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_rlpx_copy_bytes)

    mov     x0, x20
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_rlpx_zero_pad)

    mov     x0, x20
    mov     x1, x20
    mov     x2, x23
    add     x3, x19, #RLPX_AES_RK_OFF
    mov     x4, #1
    add     x5, x19, #RLPX_EGRESS_CTR_OFF
    bl      SYM(mako_aes_ctr_blocks)

    add     x0, x20, x23
    add     x1, x19, #RLPX_EGRESS_MAC_OFF
    add     x2, x19, #RLPX_MAC_RK_OFF
    mov     x3, x20
    mov     x4, x23
    bl      SYM(mako_rlpx_mac_update_frame)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rlpx_seal_body

/* i64 mako_rlpx_seal_frame(MakoRlpxState *st, u8 *out, u64 out_cap,
 *                          const u8 *payload, u64 payload_len)
 * -> wire_len (48 + padded_len) | MAKO_ERR_INVALID | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rlpx_seal_frame
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* out */
    mov     x21, x2                     /* out_cap */
    mov     x22, x3                     /* payload */
    mov     x23, x4                     /* payload_len */

    mov     x0, x23
    bl      SYM(mako_rlpx_padded_len)
    cbz     x0, .Lrlpx_sf_inv
    mov     x24, x0                     /* padded_len */
    add     x25, x24, #RLPX_OVERHEAD    /* wire_len */
    cmp     x21, x25
    b.lo    .Lrlpx_sf_bounds

    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_rlpx_seal_header)
    cbnz    x0, .Lrlpx_sf_ret

    mov     x0, x19
    add     x1, x20, #RLPX_HDR_WIRE_LEN
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_rlpx_seal_body)

    mov     x0, x25
    b       .Lrlpx_sf_ret
.Lrlpx_sf_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lrlpx_sf_ret
.Lrlpx_sf_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrlpx_sf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rlpx_seal_frame

/* i64 mako_rlpx_open_header(MakoRlpxState *st, const u8 hdr_wire[32], u64 *out_size)
 * -> MAKO_OK | MAKO_ERR_CRYPTO | MAKO_ERR_RLP_SYNTAX | MAKO_ERR_INVALID. */
FN_BEGIN mako_rlpx_open_header
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* exp_mac=#48(16), hdr_pt=#64(16), size_tmp=#80(8) */
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* hdr_wire */
    mov     x21, x2                     /* out_size */

    add     x0, sp, #48
    add     x1, x19, #RLPX_INGRESS_MAC_OFF
    add     x2, x19, #RLPX_MAC_RK_OFF
    mov     x3, x20
    bl      SYM(mako_rlpx_mac_update_header)

    add     x0, sp, #48
    add     x1, x20, #RLPX_HDR_LEN
    bl      SYM(mako_ct_eq16)
    cbz     x0, .Lrlpx_oh_crypto

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, #RLPX_HDR_LEN
    add     x3, x19, #RLPX_AES_RK_OFF
    mov     x4, #1
    add     x5, x19, #RLPX_INGRESS_CTR_OFF
    bl      SYM(mako_aes_ctr_blocks)

    add     x0, sp, #64
    add     x1, sp, #80
    bl      SYM(mako_rlpx_decode_header)
    cbnz    x0, .Lrlpx_oh_err

    ldr     x2, [sp, #80]
    mov     x3, x21
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    str     xzr, [sp, #80]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x2, [x3, #0]                /* deferred external store after ldp */
    mov     x0, #MAKO_OK
    ret
.Lrlpx_oh_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lrlpx_oh_err:
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    str     xzr, [sp, #80]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_rlpx_open_header

/* void mako_rlpx_decrypt_body(MakoRlpxState *st, u8 *out, const u8 *body_ct, u64 frame_size).
 * Decrypts padded_len bytes via ingress AES-256-CTR, writing exactly frame_size bytes to out. */
FN_BEGIN mako_rlpx_decrypt_body
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* tail16=#64(16) */
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* out */
    mov     x21, x2                     /* body_ct */
    lsr     x22, x3, #4
    lsl     x22, x22, #4                /* full_len = frame_size & ~15 */
    and     x23, x3, #15                /* rem = frame_size & 15 */

    cbz     x22, .Lrlpx_db_tail
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, x19, #RLPX_AES_RK_OFF
    mov     x4, #1
    add     x5, x19, #RLPX_INGRESS_CTR_OFF
    bl      SYM(mako_aes_ctr_blocks)

.Lrlpx_db_tail:
    cbz     x23, .Lrlpx_db_done
    add     x0, sp, #64
    add     x1, x21, x22
    mov     x2, #RLPX_BLOCK_LEN
    add     x3, x19, #RLPX_AES_RK_OFF
    mov     x4, #1
    add     x5, x19, #RLPX_INGRESS_CTR_OFF
    bl      SYM(mako_aes_ctr_blocks)

    add     x0, x20, x22
    add     x1, sp, #64
    mov     x2, x23
    bl      SYM(mako_rlpx_copy_bytes)
    stp     xzr, xzr, [sp, #64]

.Lrlpx_db_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rlpx_decrypt_body

/* i64 mako_rlpx_open_body(MakoRlpxState *st, u8 *out, u64 out_cap,
 *                         const u8 *body_wire, u64 frame_size)
 * -> MAKO_OK | MAKO_ERR_INVALID | MAKO_ERR_BOUNDS | MAKO_ERR_CRYPTO. */
FN_BEGIN mako_rlpx_open_body
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* exp_mac=#64(16) */
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* out */
    mov     x21, x2                     /* out_cap */
    mov     x22, x3                     /* body_wire */
    mov     x23, x4                     /* frame_size */

    mov     x0, x23
    bl      SYM(mako_rlpx_padded_len)
    cbz     x0, .Lrlpx_ob_inv
    mov     x24, x0                     /* padded_len */
    cmp     x21, x23
    b.lo    .Lrlpx_ob_bounds

    add     x0, sp, #64
    add     x1, x19, #RLPX_INGRESS_MAC_OFF
    add     x2, x19, #RLPX_MAC_RK_OFF
    mov     x3, x22
    mov     x4, x24
    bl      SYM(mako_rlpx_mac_update_frame)

    add     x0, sp, #64
    add     x1, x22, x24
    bl      SYM(mako_ct_eq16)
    cbz     x0, .Lrlpx_ob_crypto

    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_rlpx_decrypt_body)

    stp     xzr, xzr, [sp, #64]
    mov     x0, #MAKO_OK
    b       .Lrlpx_ob_ret
.Lrlpx_ob_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lrlpx_ob_ret
.Lrlpx_ob_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lrlpx_ob_ret
.Lrlpx_ob_crypto:
    stp     xzr, xzr, [sp, #64]
    mov     x0, #MAKO_ERR_CRYPTO
.Lrlpx_ob_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_rlpx_open_body

/* i64 mako_rlpx_open_frame(MakoRlpxState *st, u8 *out, u64 out_cap,
 *                          const u8 *wire, u64 wire_len, u64 *out_consumed)
 * -> frame_size (>= 1) on success, or negative MAKO_ERR_*. */
FN_BEGIN mako_rlpx_open_frame
    cmp     x4, #RLPX_MIN_WIRE_LEN
    b.lo    .Lrlpx_of_underflow_early
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* frame_size_slot=#80(8) */
    mov     x19, x0                     /* st */
    mov     x20, x1                     /* out */
    mov     x21, x2                     /* out_cap */
    mov     x22, x3                     /* wire */
    mov     x23, x4                     /* wire_len */
    mov     x24, x5                     /* out_consumed */

    mov     x0, x19
    mov     x1, x22
    add     x2, sp, #80
    bl      SYM(mako_rlpx_open_header)
    cbnz    x0, .Lrlpx_of_err

    ldr     x25, [sp, #80]              /* frame_size */
    mov     x0, x25
    bl      SYM(mako_rlpx_wire_len)
    cbz     x0, .Lrlpx_of_inv
    mov     x26, x0                     /* total_wire */
    cmp     x23, x26
    b.lo    .Lrlpx_of_underflow

    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, x22, #RLPX_HDR_WIRE_LEN
    mov     x4, x25
    bl      SYM(mako_rlpx_open_body)
    cbnz    x0, .Lrlpx_of_err

    mov     x0, x25
    mov     x1, x24
    mov     x2, x26
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x2, [x1, #0]                /* deferred external store after ldp */
    ret
.Lrlpx_of_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lrlpx_of_err
.Lrlpx_of_underflow:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lrlpx_of_err:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lrlpx_of_underflow_early:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_rlpx_open_frame

/* i64 mako_rlpx_encode_pkt(u8 *dst, u64 dst_cap, u64 msg_id,
 *                          const u8 *body, u64 body_len)
 * -> frame_len (rlp(msg_id) || body) | MAKO_ERR_INVALID | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rlpx_encode_pkt
    movz    x5, #0x100, lsl #16
    cmp     x4, x5
    b.hs    .Lrlpx_ep_inv_early
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* dst_cap */
    mov     x21, x3                     /* body */
    mov     x22, x4                     /* body_len */

    bl      SYM(mako_rlp_encode_u64)    /* (dst, dst_cap, msg_id) -> 1..9 or err */
    tbnz    x0, #63, .Lrlpx_ep_ret
    mov     x23, x0                     /* id_len in 1..9 */
    add     x24, x23, x22               /* total = id_len + body_len */
    movz    x5, #0x100, lsl #16
    cmp     x24, x5
    b.hs    .Lrlpx_ep_inv
    cmp     x20, x24
    b.lo    .Lrlpx_ep_bounds

    add     x0, x19, x23
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_rlpx_copy_bytes)

    mov     x0, x24
    b       .Lrlpx_ep_ret
.Lrlpx_ep_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lrlpx_ep_ret
.Lrlpx_ep_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrlpx_ep_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lrlpx_ep_inv_early:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rlpx_encode_pkt

/* i64 mako_rlpx_decode_pkt(const u8 *frame, u64 frame_len, MakoRlpxPkt *out)
 * -> MAKO_OK | MAKO_ERR_UNDERFLOW | MAKO_ERR_RLP_SYNTAX | MAKO_ERR_RLP_CANON | OVERFLOW. */
FN_BEGIN mako_rlpx_decode_pkt
    cbz     x1, .Lrlpx_dp_underflow
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* cur=#32(16), msg_id=#48(8) */
    mov     x19, x2                     /* out */
    stp     x0, x1, [sp, #32]           /* cur = { frame, frame_len } */

    add     x0, sp, #48
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lrlpx_dp_err

    ldr     x1, [sp, #48]               /* msg_id */
    ldp     x2, x3, [sp, #32]           /* rem_ptr, rem_len */
    mov     x4, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x4, #RLPX_PKT_ID_OFF]  /* deferred external stores after ldp */
    stp     x2, x3, [x4, #RLPX_PKT_DATA_PTR]
    mov     x0, #MAKO_OK
    ret
.Lrlpx_dp_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lrlpx_dp_underflow:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_rlpx_decode_pkt
