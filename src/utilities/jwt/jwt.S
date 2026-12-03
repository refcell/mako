/* HS256 JWT (RFC 7519) Engine API bearer token generator & verifier in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"

#define JWT_MAX_TOK_LEN  512
#define JWT_IAT_WINDOW   60
#define JWT_SECRET_LEN   32
#define JWT_MAC_B64_LEN  43

SECTION_RODATA
/* Canonical Engine API HS256 header: Base64URL('{"alg":"HS256","typ":"JWT"}') (36 bytes). */
L_jwt_hdr_b64: .ascii "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
L_jwt_pay_pfx: .ascii "{\"iat\":"
L_jwt_k_alg:   .ascii "alg"
L_jwt_v_hs256: .ascii "\"HS256\""
L_jwt_k_iat:   .ascii "iat"

/* u64 mako_jwt_ct_eq32(const u8 a[32], const u8 b[32]) -> 1 iff a == b, 0 otherwise.
 * Branchless constant-time 256-bit comparison (timing side-channel safe). */
FN_BEGIN mako_jwt_ct_eq32
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x2, x2, x3
    orr     x6, x6, x2
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_jwt_ct_eq32

/* i64 mako_jwt_check_iat(u64 iat_secs, u64 now_secs) -> MAKO_OK or MAKO_ERR_INVALID.
 * Overflow-safe Engine API ±60 s issued-at window: |now_secs - iat_secs| <= 60. */
FN_BEGIN mako_jwt_check_iat
    sub     x2, x1, x0                  /* now - iat */
    sub     x3, x0, x1                  /* iat - now */
    cmp     x1, x0
    csel    x2, x2, x3, hs              /* abs(now - iat) */
    cmp     x2, #JWT_IAT_WINDOW
    b.hi    .Ljwt_iat_bad
    mov     x0, #MAKO_OK
    ret
.Ljwt_iat_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_jwt_check_iat

/* i64 mako_jwt_parse_secret_hex(const u8 *src, u64 len, u8 out_secret[32])
 *   -> MAKO_OK or MAKO_ERR_INVALID. Accepts 64 hex chars with optional "0x"/"0X" prefix
 * and optional trailing ASCII whitespace (\r, \n, ' ', '\t'). */
FN_BEGIN mako_jwt_parse_secret_hex
.Ljwt_sh_trim:
    cbz     x1, .Ljwt_sh_inv
    sub     x3, x1, #1
    ldrb    w4, [x0, x3]
    cmp     w4, #10                     /* '\n' */
    b.eq    .Ljwt_sh_dec
    cmp     w4, #13                     /* '\r' */
    b.eq    .Ljwt_sh_dec
    cmp     w4, #32                     /* ' ' */
    b.eq    .Ljwt_sh_dec
    cmp     w4, #9                      /* '\t' */
    b.ne    .Ljwt_sh_pfx
.Ljwt_sh_dec:
    mov     x1, x3
    b       .Ljwt_sh_trim
.Ljwt_sh_pfx:
    cmp     x1, #66
    b.ne    .Ljwt_sh_64
    ldrb    w4, [x0, #0]
    cmp     w4, #48                     /* '0' */
    b.ne    .Ljwt_sh_inv
    ldrb    w4, [x0, #1]
    orr     w4, w4, #0x20
    cmp     w4, #120                    /* 'x' or 'X' */
    b.ne    .Ljwt_sh_inv
    add     x0, x0, #2
    mov     x1, #64
.Ljwt_sh_64:
    cmp     x1, #64
    b.ne    .Ljwt_sh_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x0                      /* hex src */
    mov     x0, x2                      /* dst = out_secret */
    mov     x1, x3
    mov     x2, #64
    bl      SYM(mako_hex_decode)
    cmp     x0, #JWT_SECRET_LEN
    b.ne    .Ljwt_sh_err_pop
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
.Ljwt_sh_err_pop:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x29, x30, [sp], #16
    ret
.Ljwt_sh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_jwt_parse_secret_hex

/* i64 mako_jwt_sign_hs256(u8 *dst, u64 dst_cap, const u8 secret[32], u64 iat_secs)
 *   -> token_len (<= 128) or MAKO_ERR_BOUNDS.
 * Emits "<b64(hdr)>.<b64({"iat":<iat>})>.<b64(HMAC-SHA256)>"; zeroizes MAC scratch. */
FN_BEGIN mako_jwt_sign_hs256
    cmp     x1, #128                    /* max token len: 36 + 1 + 38 + 1 + 43 = 119 <= 128 */
    b.lo    .Ljwt_sg_bnd
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* pay_json=[sp,#48..79] (32), mac=[sp,#80..111] (32) */
    mov     x19, x0                     /* dst */
    mov     x20, x2                     /* secret */
    mov     x21, x3                     /* iat_secs */
    /* 1. Copy fixed HS256 header (36 bytes) + '.' */
    ADR_PAGE(x1, L_jwt_hdr_b64)
    ADD_PAGEOFF(x1, L_jwt_hdr_b64)
    mov     x2, #36
    bl      SYM(mako_http_copy_bytes)
    mov     w2, #46                     /* '.' */
    strb    w2, [x19, #36]
    /* 2. Build payload JSON "{\"iat\":<dec>}" on stack at [sp,#48] */
    add     x0, sp, #48
    ADR_PAGE(x1, L_jwt_pay_pfx)
    ADD_PAGEOFF(x1, L_jwt_pay_pfx)
    mov     x2, #7
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x21
    add     x1, sp, #55                 /* [sp,#48+7] */
    bl      SYM(mako_u64_to_dec)        /* dec_len in [1..20] */
    add     x22, x0, #7                 /* 7 + dec_len */
    mov     w2, #125                    /* '}' */
    add     x3, sp, #48
    strb    w2, [x3, x22]
    add     x22, x22, #1                /* json_len in [9..28] */
    /* 3. Base64URL encode payload into dst[37..] */
    add     x0, x19, #37
    mov     x1, #48
    add     x2, sp, #48
    mov     x3, x22
    bl      SYM(mako_b64url_encode)     /* pay_b64_len in [12..38] */
    add     x22, x0, #37                /* sig_in_len = 37 + pay_b64_len <= 75 */
    /* 4. Compute HMAC-SHA256 over dst[0..sig_in_len) */
    add     x0, sp, #80
    mov     x1, x20
    mov     x2, #JWT_SECRET_LEN
    mov     x3, x19
    mov     x4, x22
    bl      SYM(mako_hmac_sha256)
    /* 5. Append '.' + Base64URL(mac[32]) (43 bytes) */
    mov     w2, #46
    strb    w2, [x19, x22]
    add     x22, x22, #1
    add     x0, x19, x22
    mov     x1, #48
    add     x2, sp, #80
    mov     x3, #32
    bl      SYM(mako_b64url_encode)     /* returns 43 */
    add     x22, x22, x0                /* total_len <= 119 */
    /* Zeroize MAC buffer on stack before return. */
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Ljwt_sg_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_jwt_sign_hs256

/* i64 mako_jwt_verify_claims(const u8 *tok, u64 dot1, u64 dot2, u64 now_secs, u64 *iat_out)
 *   -> MAKO_OK or MAKO_ERR_INVALID.
 * Decodes header/payload Base64URL segments, checks alg=="HS256" and |now - iat| <= 60. */
FN_BEGIN mako_jwt_verify_claims
    stp     x29, x30, [sp, #-480]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* vo=[sp,#64], vl=[sp,#72], iat_tmp=[sp,#80], dec_buf=[sp,#96..479] (384 bytes) */
    mov     x19, x0                     /* tok */
    mov     x20, x1                     /* dot1 */
    mov     x21, x2                     /* dot2 */
    mov     x22, x3                     /* now_secs */
    mov     x23, x4                     /* iat_out */
    /* 1. Decode header tok[0..dot1) into dec_buf[0..383] */
    add     x0, sp, #96
    mov     x1, #384
    mov     x2, x19
    mov     x3, x20
    bl      SYM(mako_b64url_decode)
    cmp     x0, #2
    b.lt    .Ljwt_vc_inv
    mov     x24, x0                     /* hdr_json_len */
    /* Verify "alg": "HS256" */
    add     x0, sp, #96
    mov     x1, #0
    mov     x2, x24
    ADR_PAGE(x3, L_jwt_k_alg)
    ADD_PAGEOFF(x3, L_jwt_k_alg)
    mov     x4, #3
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Ljwt_vc_inv
    ldp     x1, x2, [sp, #64]           /* alg_off, alg_len */
    cmp     x2, #7                      /* "\"HS256\"" = 7 bytes */
    b.ne    .Ljwt_vc_inv
    add     x0, sp, #96
    add     x0, x0, x1
    ADR_PAGE(x1, L_jwt_v_hs256)
    ADD_PAGEOFF(x1, L_jwt_v_hs256)
    mov     x2, #7
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Ljwt_vc_inv
    /* 2. Decode payload tok[dot1+1..dot2) into dec_buf[0..383] */
    add     x0, sp, #96
    mov     x1, #384
    add     x2, x19, x20
    add     x2, x2, #1
    sub     x3, x21, x20
    sub     x3, x3, #1
    bl      SYM(mako_b64url_decode)
    cmp     x0, #2
    b.lt    .Ljwt_vc_inv
    mov     x24, x0                     /* pay_json_len */
    /* Extract "iat" integer and verify ±60 s window */
    add     x0, sp, #96
    mov     x1, #0
    mov     x2, x24
    ADR_PAGE(x3, L_jwt_k_iat)
    ADD_PAGEOFF(x3, L_jwt_k_iat)
    mov     x4, #3
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Ljwt_vc_inv
    ldp     x1, x2, [sp, #64]           /* iat_off, iat_len */
    add     x0, sp, #96
    add     x0, x0, x1
    mov     x1, x2
    add     x2, sp, #80
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Ljwt_vc_inv
    ldr     x24, [sp, #80]              /* iat_secs */
    mov     x0, x24
    mov     x1, x22
    bl      SYM(mako_jwt_check_iat)
    cbnz    x0, .Ljwt_vc_inv
    mov     x1, x23
    mov     x2, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #480
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Ljwt_vc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #480
    ret
FN_END mako_jwt_verify_claims

/* i64 mako_jwt_verify_hs256(const u8 *tok, u64 tok_len, const u8 secret[32],
 *                           u64 now_secs, u64 *iat_out)
 *   -> MAKO_OK, MAKO_ERR_INVALID (format/alg/iat), or MAKO_ERR_CRYPTO (bad MAC). */
FN_BEGIN mako_jwt_verify_hs256
    cmp     x1, #JWT_MAX_TOK_LEN
    b.hi    .Ljwt_vf_inv
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* sig_dec=[sp,#80..111] (32), mac_exp=[sp,#112..143] (32) */
    mov     x19, x0                     /* tok */
    mov     x20, x1                     /* tok_len */
    mov     x21, x2                     /* secret */
    mov     x22, x3                     /* now_secs */
    mov     x23, x4                     /* iat_out */
    /* Find dot1 and dot2 */
    mov     x1, #0
    mov     x2, x20
    mov     w3, #46                     /* '.' */
    bl      SYM(mako_http_find_byte)
    cmp     x0, #1
    b.lt    .Ljwt_vf_inv_pop
    mov     x24, x0                     /* dot1 >= 1 */
    mov     x0, x19
    add     x1, x24, #1
    mov     x2, x20
    mov     w3, #46
    bl      SYM(mako_http_find_byte)
    cmp     x0, #0
    b.lt    .Ljwt_vf_inv_pop
    add     x1, x24, #2
    cmp     x0, x1                      /* payload len >= 1 */
    b.lo    .Ljwt_vf_inv_pop
    mov     x25, x0                     /* dot2 */
    /* Signature segment must be exact 43 Base64URL chars (32 bytes, no 3rd dot). */
    sub     x1, x20, x25
    sub     x1, x1, #1
    cmp     x1, #JWT_MAC_B64_LEN
    b.ne    .Ljwt_vf_inv_pop
    add     x0, sp, #80
    mov     x1, #32
    add     x2, x19, x25
    add     x2, x2, #1
    mov     x3, #JWT_MAC_B64_LEN
    bl      SYM(mako_b64url_decode)
    cmp     x0, #32
    b.ne    .Ljwt_vf_inv_pop
    /* Compute expected HMAC-SHA256 over tok[0..dot2) and compare constant-time! */
    add     x0, sp, #112
    mov     x1, x21
    mov     x2, #JWT_SECRET_LEN
    mov     x3, x19
    mov     x4, x25
    bl      SYM(mako_hmac_sha256)
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_jwt_ct_eq32)
    /* Zeroize expected MAC on stack immediately. */
    stp     xzr, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    cbz     x0, .Ljwt_vf_crypto
    /* MAC valid: verify header alg=="HS256" and payload iat within ±60 s. */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x25
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_jwt_verify_claims)
    b       .Ljwt_vf_ret
.Ljwt_vf_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Ljwt_vf_ret
.Ljwt_vf_inv_pop:
    mov     x0, #MAKO_ERR_INVALID
.Ljwt_vf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Ljwt_vf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_jwt_verify_hs256
