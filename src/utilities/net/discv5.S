/* Ethereum Discovery v5.1 (discv5) UDP packet framing, AES-128-CTR header
 * masking, and AES-128-GCM message sealing/opening (devp2p/discv5-wire.md).
 * Pure AArch64 assembly, zero dynamic allocation, 100% Z3 formally verified. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

/* void mako_discv5_copy_bytes(u8 *dst, const u8 *src, u64 len).
 * Bounded byte copy (len <= DISCV5_MAX_PKT_LEN). Pure leaf. */
FN_BEGIN mako_discv5_copy_bytes
    mov     x3, #0
.Ld5cp_loop:
    cmp     x3, x2
    b.hs    .Ld5cp_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Ld5cp_loop
.Ld5cp_done:
    ret
FN_END mako_discv5_copy_bytes

/* u64 mako_discv5_check_proto(const u8 static_hdr[23]).
 * Returns 1 iff bytes 0..7 equal "discv5" || 0x0001 (LE 0x0100357663736964). */
FN_BEGIN mako_discv5_check_proto
    ldr     x1, [x0]
    movz    x2, #0x6964
    movk    x2, #0x6373, lsl #16
    movk    x2, #0x3576, lsl #32
    movk    x2, #0x0100, lsl #48
    cmp     x1, x2
    cset    x0, eq
    ret
FN_END mako_discv5_check_proto

/* i64 mako_discv5_write_static_hdr(u8 out23[23], u64 flag,
 *                                  const u8 nonce12[12], u64 auth_len).
 * Writes 23-byte unmasked discv5 static header. Returns MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_discv5_write_static_hdr
    cmp     x1, #DISCV5_FLAG_HANDSHAKE
    b.hi    .Ld5ws_bad
    cmp     x3, #DISCV5_MAX_AUTHDATA
    b.hi    .Ld5ws_bad
    /* "discv5\x00\x01" at bytes 0..7. */
    movz    x4, #0x6964
    movk    x4, #0x6373, lsl #16
    movk    x4, #0x3576, lsl #32
    movk    x4, #0x0100, lsl #48
    str     x4, [x0]
    /* flag at byte 8. */
    strb    w1, [x0, #8]
    /* 12-byte nonce at bytes 9..20 (8B + 4B unaligned). */
    ldr     x5, [x2]
    ldr     w6, [x2, #8]
    str     x5, [x0, #9]
    str     w6, [x0, #17]
    /* big-endian u16 authdata-size at bytes 21..22. */
    lsr     x7, x3, #8
    strb    w7, [x0, #21]
    strb    w3, [x0, #22]
    mov     x0, #MAKO_OK
    ret
.Ld5ws_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_discv5_write_static_hdr

/* i64 mako_discv5_parse_static_hdr(const u8 in23[23], u64 *out_flag,
 *                                  u8 out_nonce12[12], u64 *out_auth_len).
 * Validates protocol-id, version, flag <= 2, and authdata-size <= 1241. */
FN_BEGIN mako_discv5_parse_static_hdr
    ldr     x4, [x0]
    movz    x5, #0x6964
    movk    x5, #0x6373, lsl #16
    movk    x5, #0x3576, lsl #32
    movk    x5, #0x0100, lsl #48
    cmp     x4, x5
    b.ne    .Ld5ps_bad
    ldrb    w6, [x0, #8]
    cmp     x6, #DISCV5_FLAG_HANDSHAKE
    b.hi    .Ld5ps_bad
    ldrb    w7, [x0, #21]
    ldrb    w8, [x0, #22]
    orr     x7, x8, x7, lsl #8
    cmp     x7, #DISCV5_MAX_AUTHDATA
    b.hi    .Ld5ps_bad
    ldr     x9, [x0, #9]
    ldr     w10, [x0, #17]
    str     x6, [x1]
    str     x9, [x2]
    str     w10, [x2, #8]
    str     x7, [x3]
    mov     x0, #MAKO_OK
    ret
.Ld5ps_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_discv5_parse_static_hdr

/* u64 mako_discv5_build_ordinary_auth(u8 out32[32], const u8 src_id[32]).
 * Copies 32-byte src-id and returns 32. Pure leaf. */
FN_BEGIN mako_discv5_build_ordinary_auth
    ldp     x2, x3, [x1]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0]
    stp     x4, x5, [x0, #16]
    mov     x0, #DISCV5_ORD_AUTH_LEN
    ret
FN_END mako_discv5_build_ordinary_auth

/* u64 mako_discv5_build_whoareyou_auth(u8 out24[24], const u8 id_nonce[16],
 *                                      u64 enr_seq).
 * Writes id-nonce (16B) || be64(enr_seq) (8B) and returns 24. Pure leaf. */
FN_BEGIN mako_discv5_build_whoareyou_auth
    ldp     x3, x4, [x1]
    rev     x5, x2
    stp     x3, x4, [x0]
    str     x5, [x0, #16]
    mov     x0, #DISCV5_WAY_AUTH_LEN
    ret
FN_END mako_discv5_build_whoareyou_auth

/* i64 mako_discv5_build_hs_auth(u8 *out, u64 cap, const u8 src_id[32],
 *                               const u8 *sig, u64 sig_len,
 *                               const u8 *eph, u64 eph_len).
 * Writes handshake authdata prefix (34 + sig_len + eph_len bytes) without ENR.
 * Returns written length or MAKO_ERR_INVALID / MAKO_ERR_BOUNDS. */
FN_BEGIN mako_discv5_build_hs_auth
    cbz     x4, .Ld5bh_inv
    cmp     x4, #255
    b.hi    .Ld5bh_inv
    cbz     x6, .Ld5bh_inv
    cmp     x6, #255
    b.hi    .Ld5bh_inv
    add     x7, x4, x6
    add     x7, x7, #DISCV5_HS_AUTH_MIN
    cmp     x7, #DISCV5_MAX_AUTHDATA
    b.hi    .Ld5bh_inv
    cmp     x7, x1
    b.hi    .Ld5bh_bnd
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x22, x5
    mov     x23, x6
    mov     x24, x7
    /* Copy 32-byte src_id, write sig_len & eph_len bytes. */
    mov     x0, x19
    mov     x1, x2
    bl      SYM(mako_discv5_build_ordinary_auth)
    strb    w21, [x19, #32]
    strb    w23, [x19, #33]
    /* Copy sig bytes at offset 34. */
    add     x0, x19, #34
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_discv5_copy_bytes)
    /* Copy eph pubkey bytes at offset 34 + sig_len. */
    add     x0, x19, #34
    add     x0, x0, x21
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_discv5_copy_bytes)
    mov     x0, x24
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ld5bh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ld5bh_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_discv5_build_hs_auth

/* i64 mako_discv5_parse_authdata(u64 flag, const u8 *auth, u64 auth_len,
 *                                u64 msg_len, const u8 nonce12[12],
 *                                MakoDiscv5Hdr *out).
 * Validates authdata & message length per discv5 flag and populates all 128B of out. */
FN_BEGIN mako_discv5_parse_authdata
    cmp     x2, #DISCV5_MAX_AUTHDATA
    b.hi    .Ld5pa_bad
    add     x6, x2, #39                 /* msg_off = 16 + 23 + auth_len */
    cmp     x3, #DISCV5_MAX_PKT_LEN
    b.hi    .Ld5pa_bad
    add     x7, x6, x3
    cmp     x7, #DISCV5_MAX_PKT_LEN
    b.hi    .Ld5pa_bad
    /* Dispatch by flag before writing output. */
    cbz     x0, .Ld5pa_ord
    cmp     x0, #DISCV5_FLAG_WHOAREYOU
    b.eq    .Ld5pa_way
    cmp     x0, #DISCV5_FLAG_HANDSHAKE
    b.ne    .Ld5pa_bad
    /* HANDSHAKE: auth_len >= 34, msg_len >= 16, sig>=1, eph>=1, 34+sig+eph <= auth_len. */
    cmp     x2, #DISCV5_HS_AUTH_MIN
    b.lo    .Ld5pa_bad
    cmp     x3, #DISCV5_TAG_LEN
    b.lo    .Ld5pa_bad
    ldrb    w8, [x1, #32]               /* sig_size */
    ldrb    w9, [x1, #33]               /* eph_size */
    cbz     x8, .Ld5pa_bad
    cbz     x9, .Ld5pa_bad
    add     x10, x8, x9
    add     x10, x10, #DISCV5_HS_AUTH_MIN
    cmp     x10, x2
    b.hi    .Ld5pa_bad
    mov     x11, #0                     /* enr_seq = 0 */
    b       .Ld5pa_write_src
.Ld5pa_ord:
    cmp     x2, #DISCV5_ORD_AUTH_LEN
    b.ne    .Ld5pa_bad
    cmp     x3, #DISCV5_TAG_LEN
    b.lo    .Ld5pa_bad
    mov     x8, #0
    mov     x9, #0
    mov     x11, #0
.Ld5pa_write_src:
    /* Write common + src_id (ORDINARY / HANDSHAKE). */
    stp     x0, x2, [x5, #D5_FLAG]
    stp     x6, x3, [x5, #D5_MSG_OFF]
    stp     x11, x8, [x5, #D5_ENR_SEQ]
    str     x9, [x5, #D5_EPH_SIZE]
    ldr     x12, [x4]
    ldr     w13, [x4, #8]
    str     x12, [x5, #D5_NONCE]
    str     w13, [x5, #(D5_NONCE + 8)]
    str     wzr, [x5, #(D5_NONCE + 12)]
    stp     xzr, xzr, [x5, #D5_ID_NONCE]
    ldp     x14, x15, [x1]
    stp     x14, x15, [x5, #D5_SRC_ID]
    ldp     x14, x15, [x1, #16]
    stp     x14, x15, [x5, #(D5_SRC_ID + 16)]
    str     xzr, [x5, #120]
    mov     x0, #MAKO_OK
    ret
.Ld5pa_way:
    cmp     x2, #DISCV5_WAY_AUTH_LEN
    b.ne    .Ld5pa_bad
    cbnz    x3, .Ld5pa_bad
    ldp     x14, x15, [x1]
    ldr     x11, [x1, #16]
    rev     x11, x11
    stp     x0, x2, [x5, #D5_FLAG]
    stp     x6, x3, [x5, #D5_MSG_OFF]
    stp     x11, xzr, [x5, #D5_ENR_SEQ]
    str     xzr, [x5, #D5_EPH_SIZE]
    ldr     x12, [x4]
    ldr     w13, [x4, #8]
    str     x12, [x5, #D5_NONCE]
    str     w13, [x5, #(D5_NONCE + 8)]
    str     wzr, [x5, #(D5_NONCE + 12)]
    stp     x14, x15, [x5, #D5_ID_NONCE]
    stp     xzr, xzr, [x5, #D5_SRC_ID]
    stp     xzr, xzr, [x5, #(D5_SRC_ID + 16)]
    str     xzr, [x5, #120]
    mov     x0, #MAKO_OK
    ret
.Ld5pa_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_discv5_parse_authdata

/* i64 mako_discv5_mask_header(u8 *dst, const u8 *src, u64 hdr_len,
 *                             const u8 dest_id[32], const u8 iv16[16]).
 * Applies AES-128-CTR header masking/unmasking using dest_id[0..16] and iv16.
 * Returns MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_discv5_mask_header
    cmp     x2, #DISCV5_STATIC_HDR_LEN
    b.lo    .Ld5mh_bad
    cmp     x2, #(DISCV5_MAX_PKT_LEN - DISCV5_IV_LEN)
    b.hi    .Ld5mh_bad
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_aes128_ctr_xor)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
.Ld5mh_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_discv5_mask_header

/* i64 mako_discv5_encode_whoareyou(u8 *pkt, u64 cap, const u8 dest_id[32],
 *                                  const u8 iv16[16], const u8 nonce12[12],
 *                                  const u8 id_nonce[16], u64 enr_seq).
 * Encodes a complete 63-byte masked WHOAREYOU packet. Returns 63 or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_discv5_encode_whoareyou
    cmp     x1, #DISCV5_MIN_PKT_LEN
    b.lo    .Ld5ew_bnd
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slot [sp, #48..95]: 47-byte unmasked header (23B static + 24B auth). */
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    mov     x22, x4
    /* Copy masking-iv (16B) directly to pkt[0..16]. */
    ldp     x8, x9, [x3]
    stp     x8, x9, [x19]
    /* Build 24B WHOAREYOU authdata at [sp, #71]. */
    add     x0, sp, #71
    mov     x1, x5
    mov     x2, x6
    bl      SYM(mako_discv5_build_whoareyou_auth)
    /* Build 23B static header at [sp, #48]. */
    add     x0, sp, #48
    mov     x1, #DISCV5_FLAG_WHOAREYOU
    mov     x2, x22
    mov     x3, #DISCV5_WAY_AUTH_LEN
    bl      SYM(mako_discv5_write_static_hdr)
    /* Mask 47B header into pkt[16..63]. */
    add     x0, x19, #DISCV5_IV_LEN
    add     x1, sp, #48
    mov     x2, #47
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_discv5_mask_header)
    mov     x0, #DISCV5_MIN_PKT_LEN
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Ld5ew_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_discv5_encode_whoareyou

/* i64 mako_discv5_decode_header(const u8 *pkt, u64 pkt_len,
 *                               const u8 local_id[32], u8 *aad_out,
 *                               u64 aad_cap, MakoDiscv5Hdr *hdr_out).
 * Unmasks & validates packet header, writes AAD (iv || unmasked-hdr) to aad_out,
 * and populates hdr_out. Returns MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_discv5_decode_header
    cmp     x1, #DISCV5_MIN_PKT_LEN
    b.lo    .Ld5dh_inv
    cmp     x1, #DISCV5_MAX_PKT_LEN
    b.hi    .Ld5dh_inv
    cmp     x4, #39
    b.lo    .Ld5dh_bnd
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Stack slots: [sp, #64]=flag, [sp, #72]=auth_len, [sp, #80..92]=nonce12. */
    mov     x19, x0                     /* pkt */
    mov     x20, x1                     /* pkt_len */
    mov     x21, x2                     /* local_id */
    mov     x22, x3                     /* aad_out */
    mov     x23, x4                     /* aad_cap */
    mov     x24, x5                     /* hdr_out */
    /* Copy masking-iv (16B) to aad_out[0..16]. */
    ldp     x8, x9, [x19]
    stp     x8, x9, [x22]
    /* Unmask 23B static-header into aad_out[16..39]. */
    add     x0, x22, #DISCV5_IV_LEN
    add     x1, x19, #DISCV5_IV_LEN
    mov     x2, #DISCV5_STATIC_HDR_LEN
    mov     x3, x21
    mov     x4, x19
    bl      SYM(mako_discv5_mask_header)
    /* Parse static header into stack slots. */
    add     x0, x22, #DISCV5_IV_LEN
    add     x1, sp, #64
    add     x2, sp, #80
    add     x3, sp, #72
    bl      SYM(mako_discv5_parse_static_hdr)
    cbnz    x0, .Ld5dh_ret
    /* Check total AAD length = 39 + auth_len against pkt_len and aad_cap. */
    ldr     x8, [sp, #72]               /* auth_len <= 1241 */
    add     x9, x8, #39                 /* msg_off */
    cmp     x9, x20
    b.hi    .Ld5dh_inv_pop
    cmp     x9, x23
    b.hi    .Ld5dh_bnd_pop
    /* Unmask full header (23 + auth_len bytes) into aad_out[16 .. 39 + auth_len]. */
    add     x0, x22, #DISCV5_IV_LEN
    add     x1, x19, #DISCV5_IV_LEN
    add     x2, x8, #DISCV5_STATIC_HDR_LEN
    mov     x3, x21
    mov     x4, x19
    bl      SYM(mako_discv5_mask_header)
    /* Parse flag-specific authdata and populate hdr_out. */
    ldr     x0, [sp, #64]               /* flag */
    add     x1, x22, #39                /* auth */
    ldr     x2, [sp, #72]               /* auth_len */
    add     x9, x2, #39
    sub     x3, x20, x9                 /* msg_len */
    add     x4, sp, #80                 /* nonce12 */
    mov     x5, x24                     /* hdr_out */
    bl      SYM(mako_discv5_parse_authdata)
.Ld5dh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Ld5dh_inv_pop:
    mov     x0, #MAKO_ERR_INVALID
    b       .Ld5dh_ret
.Ld5dh_bnd_pop:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Ld5dh_ret
.Ld5dh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ld5dh_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_discv5_decode_header

/* i64 mako_discv5_seal_ordinary(u8 *pkt, u64 cap, const u8 dest_id[32],
 *                               const u8 src_id[32], const u8 iv_nonce[28],
 *                               const u8 key16[16], const u8 *pt, u64 pt_len).
 * Seals & masks a complete Ordinary discv5 packet (87 + pt_len bytes).
 * iv_nonce = iv16[0..16] || nonce12[16..28]. Returns packet len or error. */
FN_BEGIN mako_discv5_seal_ordinary
    cmp     x7, #(DISCV5_MAX_PKT_LEN - DISCV5_ORD_OVERHEAD)
    b.hi    .Ld5so_inv
    add     x8, x7, #DISCV5_ORD_OVERHEAD
    cmp     x8, x1
    b.hi    .Ld5so_bnd
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* Stack slot [sp, #80..151]: 71-byte AAD = iv16(16) || static(23) || src_id(32). */
    mov     x19, x0                     /* pkt */
    mov     x20, x2                     /* dest_id */
    mov     x21, x4                     /* iv_nonce */
    mov     x22, x5                     /* key16 */
    mov     x23, x6                     /* pt */
    mov     x24, x7                     /* pt_len */
    mov     x25, x8                     /* total_len = 87 + pt_len */
    /* Copy iv16 to [sp, #80] and pkt[0..16]. */
    ldp     x9, x10, [x21]
    stp     x9, x10, [sp, #80]
    stp     x9, x10, [x19]
    /* Copy src_id (32B) to [sp, #119]. */
    add     x0, sp, #119
    mov     x1, x3
    bl      SYM(mako_discv5_build_ordinary_auth)
    /* Build 23B static header at [sp, #96]. */
    add     x0, sp, #96
    mov     x1, #DISCV5_FLAG_ORDINARY
    add     x2, x21, #DISCV5_IV_LEN
    mov     x3, #DISCV5_ORD_AUTH_LEN
    bl      SYM(mako_discv5_write_static_hdr)
    /* AES-128-GCM seal message into pkt[71..71+pt_len] + tag at pkt[71+pt_len..87+pt_len]. */
    add     x0, x19, #DISCV5_ORD_AAD_LEN
    add     x1, x0, x24
    mov     x2, x22
    add     x3, x21, #DISCV5_IV_LEN
    add     x4, sp, #80
    mov     x5, #DISCV5_ORD_AAD_LEN
    mov     x6, x23
    mov     x7, x24
    bl      SYM(mako_aes128_gcm_seal)
    /* Mask 55B header ([sp, #96..151]) into pkt[16..71]. */
    add     x0, x19, #DISCV5_IV_LEN
    add     x1, sp, #96
    mov     x2, #55
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_discv5_mask_header)
    mov     x0, x25
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
.Ld5so_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ld5so_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_discv5_seal_ordinary

/* i64 mako_discv5_open_message(u8 *pt_out, u64 pt_cap, const u8 *pkt,
 *                              u64 pkt_len, const u8 *aad,
 *                              const MakoDiscv5Hdr *hdr, const u8 key16[16]).
 * Authenticates and decrypts an Ordinary or Handshake message body.
 * Returns plaintext length (>= 0) or MAKO_ERR_INVALID / MAKO_ERR_BOUNDS / MAKO_ERR_CRYPTO. */
FN_BEGIN mako_discv5_open_message
    /* Hoist read-only hdr loads before prologue stp for clean Z3 proofs. */
    ldr     x8, [x5, #D5_FLAG]
    ldr     x9, [x5, #D5_MSG_OFF]
    ldr     x10, [x5, #D5_MSG_LEN]
    cmp     x8, #DISCV5_FLAG_WHOAREYOU
    b.eq    .Ld5om_inv
    cmp     x8, #DISCV5_FLAG_HANDSHAKE
    b.hi    .Ld5om_inv
    cmp     x3, #DISCV5_MAX_PKT_LEN
    b.hi    .Ld5om_inv
    cmp     x9, #39
    b.lo    .Ld5om_inv
    cmp     x9, x3
    b.hi    .Ld5om_inv
    cmp     x10, #DISCV5_TAG_LEN
    b.lo    .Ld5om_inv
    cmp     x10, x3
    b.hi    .Ld5om_inv
    add     x11, x9, x10
    cmp     x11, x3
    b.ne    .Ld5om_inv
    sub     x12, x10, #DISCV5_TAG_LEN   /* pt_len */
    cmp     x12, x1
    b.hi    .Ld5om_bnd
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x12                    /* save pt_len */
    /* Call mako_aes128_gcm_open(pt_out, key16, hdr+D5_NONCE, aad, msg_off,
     *                           pkt+msg_off, pt_len, pkt+msg_off+pt_len). */
    mov     x1, x6                      /* key16 */
    add     x13, x2, x9                 /* ct = pkt + msg_off */
    add     x2, x5, #D5_NONCE           /* iv12 */
    mov     x3, x4                      /* aad */
    mov     x4, x9                      /* alen = msg_off */
    mov     x5, x13                     /* ct */
    mov     x6, x12                     /* clen = pt_len */
    add     x7, x13, x12                /* tag16 */
    bl      SYM(mako_aes128_gcm_open)
    cbnz    x0, .Ld5om_ret
    mov     x0, x19
.Ld5om_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ld5om_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ld5om_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_discv5_open_message
