/* RFC 6455 §4 WebSocket HTTP Upgrade handshake + RFC 3174 SHA-1 + standard Base64 in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

.text

/* 1. void mako_ws_sha1_schedule(u32 W[80], const u8 blk[64]).
 * Loads 16 big-endian 32-bit words and expands W[16..79] per RFC 3174 §6.1. Pure leaf. */
FN_BEGIN mako_ws_sha1_schedule
    mov     x2, #0
.Lwh_sc_ld:
    cmp     x2, #16
    b.hs    .Lwh_sc_ex
    ldr     w3, [x1, x2, lsl #2]
    rev     w3, w3
    str     w3, [x0, x2, lsl #2]
    add     x2, x2, #1
    b       .Lwh_sc_ld
.Lwh_sc_ex:
    cmp     x2, #80
    b.hs    .Lwh_sc_done
    sub     x3, x2, #3
    ldr     w4, [x0, x3, lsl #2]
    sub     x3, x2, #8
    ldr     w5, [x0, x3, lsl #2]
    eor     w4, w4, w5
    sub     x3, x2, #14
    ldr     w5, [x0, x3, lsl #2]
    eor     w4, w4, w5
    sub     x3, x2, #16
    ldr     w5, [x0, x3, lsl #2]
    eor     w4, w4, w5
    ror     w4, w4, #31                 /* rol32(x, 1) */
    str     w4, [x0, x2, lsl #2]
    add     x2, x2, #1
    b       .Lwh_sc_ex
.Lwh_sc_done:
    ret
FN_END mako_ws_sha1_schedule

/* 2. void mako_ws_sha1_round(u32 s[5], u32 w_i, u32 t).
 * Executes one exact RFC 3174 §6.1 SHA-1 round (t in 0..79) in place on s[0..4]. Pure leaf. */
FN_BEGIN mako_ws_sha1_round
    ldr     w3, [x0, #0]                /* a */
    ldr     w4, [x0, #4]                /* b */
    ldr     w5, [x0, #8]                /* c */
    ldr     w6, [x0, #12]               /* d */
    ldr     w7, [x0, #16]               /* e */
    cmp     w2, #20
    b.lo    .Lwh_r0
    cmp     w2, #40
    b.lo    .Lwh_r1
    cmp     w2, #60
    b.lo    .Lwh_r2
    /* 60..79: f = b ^ c ^ d, K = 0xCA62C1D6 */
    eor     w8, w4, w5
    eor     w8, w8, w6
    movz    w9, #0xC1D6
    movk    w9, #0xCA62, lsl #16
    b       .Lwh_rmix
.Lwh_r0:
    /* 0..19: f = (b & c) | ((~b) & d), K = 0x5A827999 */
    and     w8, w4, w5
    bic     w10, w6, w4
    orr     w8, w8, w10
    movz    w9, #0x7999
    movk    w9, #0x5A82, lsl #16
    b       .Lwh_rmix
.Lwh_r1:
    /* 20..39: f = b ^ c ^ d, K = 0x6ED9EBA1 */
    eor     w8, w4, w5
    eor     w8, w8, w6
    movz    w9, #0xEBA1
    movk    w9, #0x6ED9, lsl #16
    b       .Lwh_rmix
.Lwh_r2:
    /* 40..59: f = (b & c) | (b & d) | (c & d), K = 0x8F1BBCDC */
    and     w8, w4, w5
    and     w10, w4, w6
    orr     w8, w8, w10
    and     w10, w5, w6
    orr     w8, w8, w10
    movz    w9, #0xBCDC
    movk    w9, #0x8F1B, lsl #16
.Lwh_rmix:
    ror     w10, w3, #27                /* rol32(a, 5) */
    add     w10, w10, w8
    add     w10, w10, w7
    add     w10, w10, w9
    add     w10, w10, w1                /* temp = rol5(a) + f + e + K + w_i */
    ror     w11, w4, #2                 /* rol32(b, 30) */
    str     w10, [x0, #0]               /* a' = temp */
    str     w3, [x0, #4]                /* b' = a */
    str     w11, [x0, #8]               /* c' = rol30(b) */
    str     w5, [x0, #12]               /* d' = c */
    str     w6, [x0, #16]               /* e' = d */
    ret
FN_END mako_ws_sha1_round

/* 3. void mako_ws_sha1_compress(u32 h[5], const u8 blk[64]).
 * Runs all 80 RFC 3174 SHA-1 rounds and adds working state back into h[0..4]. */
FN_BEGIN mako_ws_sha1_compress
    sub     sp, sp, #400
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..51]  = working state s[5] (20B)
     * [sp+64..383] = message schedule W[80] (320B) */
    mov     x19, x0                     /* h */
    /* Copy h[0..4] -> s[0..4] */
    ldp     x8, x9, [x19, #0]
    ldr     w10, [x19, #16]
    stp     x8, x9, [sp, #32]
    str     w10, [sp, #48]
    /* Expand W[0..79] */
    add     x0, sp, #64
    bl      SYM(mako_ws_sha1_schedule)
    mov     x20, #0
.Lwh_cp_loop:
    cmp     x20, #80
    b.hs    .Lwh_cp_add
    add     x8, sp, #64
    ldr     w1, [x8, x20, lsl #2]
    add     x0, sp, #32
    mov     w2, w20
    bl      SYM(mako_ws_sha1_round)
    add     x20, x20, #1
    b       .Lwh_cp_loop
.Lwh_cp_add:
    /* Load h and s into regs, restore frame, then write updated h[0..4] */
    ldr     w0, [x19, #0]
    ldr     w8, [sp, #32]
    add     w0, w0, w8
    ldr     w1, [x19, #4]
    ldr     w8, [sp, #36]
    add     w1, w1, w8
    ldr     w2, [x19, #8]
    ldr     w8, [sp, #40]
    add     w2, w2, w8
    ldr     w3, [x19, #12]
    ldr     w8, [sp, #44]
    add     w3, w3, w8
    ldr     w4, [x19, #16]
    ldr     w8, [sp, #48]
    add     w4, w4, w8
    mov     x5, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #400
    str     w0, [x5, #0]
    str     w1, [x5, #4]
    str     w2, [x5, #8]
    str     w3, [x5, #12]
    str     w4, [x5, #16]
    ret
FN_END mako_ws_sha1_compress

/* 4. void mako_ws_sha1_60(const u8 msg60[60], u8 out20[20]).
 * SHA-1 of an exact 60-byte message (24B WS key + 36B RFC 6455 GUID). */
FN_BEGIN mako_ws_sha1_60
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..51]  = h[5] (20B)
     * [sp+64..127] = 64B padded block buffer */
    mov     x19, x0                     /* msg60 */
    mov     x20, x1                     /* out20 */
    /* Initialize RFC 3174 SHA-1 IV */
    movz    w8, #0x2301
    movk    w8, #0x6745, lsl #16
    str     w8, [sp, #32]
    movz    w8, #0xAB89
    movk    w8, #0xEFCD, lsl #16
    str     w8, [sp, #36]
    movz    w8, #0xDCFE
    movk    w8, #0x98BA, lsl #16
    str     w8, [sp, #40]
    movz    w8, #0x5476
    movk    w8, #0x1032, lsl #16
    str     w8, [sp, #44]
    movz    w8, #0xE1F0
    movk    w8, #0xC3D2, lsl #16
    str     w8, [sp, #48]
    /* Block 0: msg60[0..59] || 0x80, 0x00, 0x00, 0x00 */
    add     x0, sp, #64
    mov     x1, #64
    bl      SYM(mako_http_zero_bytes)
    add     x0, sp, #64
    mov     x1, x19
    mov     x2, #WS_SHA1_MSG_LEN
    bl      SYM(mako_http_copy_bytes)
    mov     w8, #0x80
    strb    w8, [sp, #124]              /* blk[60] = 0x80 */
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_ws_sha1_compress)
    /* Block 1: 56 zero bytes || be64(480 = 0x01E0) */
    add     x0, sp, #64
    mov     x1, #64
    bl      SYM(mako_http_zero_bytes)
    mov     w8, #0x01
    strb    w8, [sp, #126]              /* blk[62] = 0x01 */
    mov     w8, #0xE0
    strb    w8, [sp, #127]              /* blk[63] = 0xE0 */
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_ws_sha1_compress)
    /* Read 5 big-endian words, restore frame, then write out20 */
    ldr     w0, [sp, #32]
    rev     w0, w0
    ldr     w1, [sp, #36]
    rev     w1, w1
    ldr     w2, [sp, #40]
    rev     w2, w2
    ldr     w3, [sp, #44]
    rev     w3, w3
    ldr     w4, [sp, #48]
    rev     w4, w4
    mov     x5, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    str     w0, [x5, #0]
    str     w1, [x5, #4]
    str     w2, [x5, #8]
    str     w3, [x5, #12]
    str     w4, [x5, #16]
    ret
FN_END mako_ws_sha1_60

/* 5. u64 mako_ws_b64_char(u64 idx6) -> standard RFC 4648 Base64 char (low 6 bits). Pure leaf. */
FN_BEGIN mako_ws_b64_char
    and     x0, x0, #63
    cmp     x0, #26
    b.lo    .Lwh_bc_up
    cmp     x0, #52
    b.lo    .Lwh_bc_lo
    cmp     x0, #62
    b.lo    .Lwh_bc_dg
    cmp     x0, #62
    b.eq    .Lwh_bc_pl
    mov     x0, #'/'
    ret
.Lwh_bc_up:
    add     x0, x0, #'A'
    ret
.Lwh_bc_lo:
    add     x0, x0, #('a' - 26)
    ret
.Lwh_bc_dg:
    sub     x0, x0, #52
    add     x0, x0, #'0'
    ret
.Lwh_bc_pl:
    mov     x0, #'+'
    ret
FN_END mako_ws_b64_char

/* 6. void mako_ws_b64_encode_20(const u8 in20[20], u8 out28[28]).
 * Encodes 20-byte SHA-1 digest into 28-byte standard Base64 with '=' padding. */
FN_BEGIN mako_ws_b64_encode_20
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48..75] = 28-byte local staging buffer (copied out cleanly at epilogue) */
    mov     x19, x0                     /* in20 */
    mov     x20, x1                     /* out28 */
    mov     x21, #0                     /* g = 0..5 (6 groups of 3 -> 4 bytes) */
.Lwh_b6_loop:
    cmp     x21, #6
    b.hs    .Lwh_b6_tail
    add     x8, x21, x21, lsl #1        /* 3*g */
    ldrb    w9, [x19, x8]
    add     x10, x8, #1
    ldrb    w10, [x19, x10]
    add     x11, x8, #2
    ldrb    w11, [x19, x11]
    lsl     x22, x9, #16
    orr     x22, x22, x10, lsl #8
    orr     x22, x22, x11               /* 24-bit triple */
    lsr     x0, x22, #18
    bl      SYM(mako_ws_b64_char)
    add     x8, sp, #48
    add     x8, x8, x21, lsl #2         /* &tmp[4*g] */
    strb    w0, [x8, #0]
    lsr     x0, x22, #12
    bl      SYM(mako_ws_b64_char)
    add     x8, sp, #48
    add     x8, x8, x21, lsl #2
    strb    w0, [x8, #1]
    lsr     x0, x22, #6
    bl      SYM(mako_ws_b64_char)
    add     x8, sp, #48
    add     x8, x8, x21, lsl #2
    strb    w0, [x8, #2]
    mov     x0, x22
    bl      SYM(mako_ws_b64_char)
    add     x8, sp, #48
    add     x8, x8, x21, lsl #2
    strb    w0, [x8, #3]
    add     x21, x21, #1
    b       .Lwh_b6_loop
.Lwh_b6_tail:
    ldrb    w9, [x19, #18]
    ldrb    w10, [x19, #19]
    lsl     x22, x9, #10
    orr     x22, x22, x10, lsl #2       /* 18 bits: [b18:8][b19:8][00] */
    lsr     x0, x22, #12
    bl      SYM(mako_ws_b64_char)
    strb    w0, [sp, #72]               /* tmp[24] */
    lsr     x0, x22, #6
    bl      SYM(mako_ws_b64_char)
    strb    w0, [sp, #73]               /* tmp[25] */
    mov     x0, x22
    bl      SYM(mako_ws_b64_char)
    strb    w0, [sp, #74]               /* tmp[26] */
    mov     w8, #'='
    strb    w8, [sp, #75]               /* tmp[27] = '=' */
    mov     x0, x20
    add     x1, sp, #48
    mov     x2, #WS_ACCEPT_LEN
    bl      SYM(mako_http_copy_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ws_b64_encode_20

/* 7. i64 mako_ws_validate_key(const u8 *key, u64 len) -> MAKO_OK or MAKO_ERR_INVALID.
 * RFC 6455 §4.1: exact 24-byte Base64(16-byte nonce): [A-Za-z0-9+/]{22}==. Pure leaf. */
FN_BEGIN mako_ws_validate_key
    cmp     x1, #WS_KEY_LEN
    b.ne    .Lwh_vk_inv
    ldrb    w8, [x0, #22]
    cmp     w8, #'='
    b.ne    .Lwh_vk_inv
    ldrb    w8, [x0, #23]
    cmp     w8, #'='
    b.ne    .Lwh_vk_inv
    mov     x2, #0
.Lwh_vk_loop:
    cmp     x2, #22
    b.hs    .Lwh_vk_ok
    ldrb    w3, [x0, x2]
    sub     w4, w3, #'A'
    cmp     w4, #26
    b.lo    .Lwh_vk_next
    sub     w4, w3, #'a'
    cmp     w4, #26
    b.lo    .Lwh_vk_next
    sub     w4, w3, #'0'
    cmp     w4, #10
    b.lo    .Lwh_vk_next
    cmp     w3, #'+'
    b.eq    .Lwh_vk_next
    cmp     w3, #'/'
    b.ne    .Lwh_vk_inv
.Lwh_vk_next:
    add     x2, x2, #1
    b       .Lwh_vk_loop
.Lwh_vk_ok:
    mov     x0, #MAKO_OK
    ret
.Lwh_vk_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ws_validate_key

/* 8. i64 mako_ws_compute_accept(const u8 *key, u64 key_len, u8 out28[28])
 *      -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_ws_compute_accept
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..91]  = 60B msg buffer (24B key + 36B RFC 6455 GUID)
     * [sp+96..115] = 20B SHA-1 digest */
    mov     x19, x0                     /* key */
    mov     x20, x2                     /* out28 */
    bl      SYM(mako_ws_validate_key)
    cbnz    x0, .Lwh_ca_ret
    add     x0, sp, #32
    mov     x1, x19
    mov     x2, #WS_KEY_LEN
    bl      SYM(mako_http_copy_bytes)
    add     x0, sp, #(32 + WS_KEY_LEN)
    ADR_PAGE(x1, L_wh_guid)
    ADD_PAGEOFF(x1, L_wh_guid)
    mov     x2, #WS_GUID_LEN
    bl      SYM(mako_http_copy_bytes)
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_ws_sha1_60)
    add     x0, sp, #96
    mov     x1, x20
    bl      SYM(mako_ws_b64_encode_20)
    mov     x0, #MAKO_OK
.Lwh_ca_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_ws_compute_accept

/* 9. u64 mako_ws_ct_eq_28(const u8 a[28], const u8 b[28]) -> 1 if equal else 0. Pure leaf. */
FN_BEGIN mako_ws_ct_eq_28
    mov     x2, #0
    mov     w3, #0
.Lwh_ct_loop:
    cmp     x2, #WS_ACCEPT_LEN
    b.hs    .Lwh_ct_done
    ldrb    w4, [x0, x2]
    ldrb    w5, [x1, x2]
    eor     w4, w4, w5
    orr     w3, w3, w4
    add     x2, x2, #1
    b       .Lwh_ct_loop
.Lwh_ct_done:
    cmp     w3, #0
    cset    x0, eq
    ret
FN_END mako_ws_ct_eq_28

/* 10. i64 mako_ws_verify_accept(const u8 *key, u64 key_len, const u8 *accept, u64 accept_len)
 *       -> MAKO_OK, MAKO_ERR_CRYPTO (mismatch), or MAKO_ERR_INVALID. */
FN_BEGIN mako_ws_verify_accept
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..59] = expected 28B Sec-WebSocket-Accept */
    mov     x19, x2                     /* accept */
    cmp     x3, #WS_ACCEPT_LEN
    b.ne    .Lwh_va_inv
    add     x2, sp, #32
    bl      SYM(mako_ws_compute_accept)
    cbnz    x0, .Lwh_va_ret
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_ws_ct_eq_28)
    cbz     x0, .Lwh_va_bad
    mov     x0, #MAKO_OK
    b       .Lwh_va_ret
.Lwh_va_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lwh_va_ret
.Lwh_va_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lwh_va_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ws_verify_accept

/* 11. i64 mako_ws_write_101_response(u8 *dst, u64 cap, const u8 *key, u64 key_len)
 *       -> 129 (WS_RESP_101_LEN) or MAKO_ERR_BOUNDS / MAKO_ERR_INVALID. */
FN_BEGIN mako_ws_write_101_response
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..59] = 28B accept */
    mov     x19, x0                     /* dst */
    cmp     x1, #WS_RESP_101_LEN
    b.lo    .Lwh_101_bds
    mov     x0, x2                      /* key */
    mov     x1, x3                      /* key_len */
    add     x2, sp, #32
    bl      SYM(mako_ws_compute_accept)
    cbnz    x0, .Lwh_101_ret
    mov     x0, x19
    ADR_PAGE(x1, L_wh_101_pfx)
    ADD_PAGEOFF(x1, L_wh_101_pfx)
    mov     x2, #97
    bl      SYM(mako_http_copy_bytes)
    add     x0, x19, #97
    add     x1, sp, #32
    mov     x2, #WS_ACCEPT_LEN
    bl      SYM(mako_http_copy_bytes)
    add     x0, x19, #125
    ADR_PAGE(x1, L_wh_crlf2)
    ADD_PAGEOFF(x1, L_wh_crlf2)
    mov     x2, #4
    bl      SYM(mako_http_copy_bytes)
    mov     x0, #WS_RESP_101_LEN
    b       .Lwh_101_ret
.Lwh_101_bds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lwh_101_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ws_write_101_response

/* 12. void mako_ws_write_upgrade_tail(u8 *dst117, const u8 key24[24]).
 * Writes 117B upgrade headers + key24 + Version: 13 + CRLFCRLF. */
FN_BEGIN mako_ws_write_upgrade_tail
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* dst117 */
    mov     x20, x1                     /* key24 */
    ADR_PAGE(x1, L_wh_upg_mid)
    ADD_PAGEOFF(x1, L_wh_upg_mid)
    mov     x2, #62
    bl      SYM(mako_http_copy_bytes)
    add     x0, x19, #62
    mov     x1, x20
    mov     x2, #WS_KEY_LEN
    bl      SYM(mako_http_copy_bytes)
    add     x0, x19, #86
    ADR_PAGE(x1, L_wh_upg_end)
    ADD_PAGEOFF(x1, L_wh_upg_end)
    mov     x2, #31
    bl      SYM(mako_http_copy_bytes)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ws_write_upgrade_tail

/* 13. i64 mako_ws_write_upgrade_req(u8 *dst, u64 cap, const u8 *host, u64 host_len,
 *                                   const u8 *path, u64 path_len, const u8 *key24)
 *       -> total bytes written (138 + host_len + path_len) or err. */
FN_BEGIN mako_ws_write_upgrade_req
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* cap */
    mov     x21, x2                     /* host */
    mov     x22, x3                     /* host_len */
    mov     x23, x4                     /* path */
    mov     x24, x5                     /* path_len */
    mov     x25, x6                     /* key24 */
    cbz     x22, .Lwh_ur_inv
    cmp     x22, #HTTP_MAX_HOST_LEN
    b.hi    .Lwh_ur_inv
    cbz     x24, .Lwh_ur_inv
    cmp     x24, #HTTP_MAX_PATH_LEN
    b.hi    .Lwh_ur_inv
    add     x26, x22, x24
    add     x26, x26, #WS_UPGRADE_FIXED_LEN
    cmp     x26, x20
    b.hi    .Lwh_ur_bds
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_http_no_ctl)
    cbz     x0, .Lwh_ur_inv
    mov     x0, x23
    mov     x1, x24
    bl      SYM(mako_http_no_ctl)
    cbz     x0, .Lwh_ur_inv
    mov     x0, x25
    mov     x1, #WS_KEY_LEN
    bl      SYM(mako_ws_validate_key)
    cbnz    x0, .Lwh_ur_ret
    /* Write "GET " + path + " HTTP/1.1\r\nHost: " + host + tail(117B) */
    mov     x0, x19
    ADR_PAGE(x1, L_wh_get)
    ADD_PAGEOFF(x1, L_wh_get)
    mov     x2, #4
    bl      SYM(mako_http_copy_bytes)
    add     x0, x19, #4
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_http_copy_bytes)
    add     x8, x24, #4
    add     x0, x19, x8
    ADR_PAGE(x1, L_wh_host_hdr)
    ADD_PAGEOFF(x1, L_wh_host_hdr)
    mov     x2, #17
    bl      SYM(mako_http_copy_bytes)
    add     x8, x24, #21
    add     x0, x19, x8
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_http_copy_bytes)
    add     x8, x24, x22
    add     x8, x8, #21
    add     x0, x19, x8
    mov     x1, x25
    bl      SYM(mako_ws_write_upgrade_tail)
    mov     x0, x26
    b       .Lwh_ur_ret
.Lwh_ur_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lwh_ur_ret
.Lwh_ur_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lwh_ur_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ws_write_upgrade_req

SECTION_RODATA
L_wh_guid:
    .ascii "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
L_wh_101_pfx:
    .ascii "HTTP/1.1 101 Switching Protocols\r\n"
    .ascii "Upgrade: websocket\r\n"
    .ascii "Connection: Upgrade\r\n"
    .ascii "Sec-WebSocket-Accept: "
L_wh_crlf2:
    .ascii "\r\n\r\n"
L_wh_get:
    .ascii "GET "
L_wh_host_hdr:
    .ascii " HTTP/1.1\r\nHost: "
L_wh_upg_mid:
    .ascii "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
L_wh_upg_end:
    .ascii "\r\nSec-WebSocket-Version: 13\r\n\r\n"
