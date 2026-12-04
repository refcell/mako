/* Unit, RFC 7617 / RFC 6750 / RFC 4648 golden-vector, and PRNG fuzz tests for http/auth.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

.text

FN_BEGIN mako_test_http_auth_codec
    sub     sp, sp, #2048
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack layout:
     *   [sp+64..719]    = MakoAuthKeyring (656B)
     *   [sp+720..751]   = MakoAuthHdr (32B)
     *   [sp+752..1007]  = buf1 (256B)
     *   [sp+1008..1263] = buf2 (256B)
     *   [sp+1264..1519] = buf3 (256B)
     *   [sp+1520..1551] = MakoPrng (32B)
     *   [sp+1552..1615] = out lengths / scratch */

    /* 1. RFC 7617 §2 vector: "Aladdin":"open sesame" -> "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==" */
    ADR_PAGE(x0, L_at_user)
    ADD_PAGEOFF(x0, L_at_user)
    mov     x1, #7
    ADR_PAGE(x2, L_at_pass)
    ADD_PAGEOFF(x2, L_at_pass)
    mov     x3, #11
    add     x4, sp, #752
    mov     x5, #256
    add     x6, sp, #1552
    bl      SYM(mako_auth_basic_encode)
    cbnz    x0, .Lat_fail
    ldr     x8, [sp, #1552]
    cmp     x8, #(L_at_basic_exp_end - L_at_basic_exp)
    b.ne    .Lat_fail
    add     x0, sp, #752
    mov     x1, x8
    ADR_PAGE(x2, L_at_basic_exp)
    ADD_PAGEOFF(x2, L_at_basic_exp)
    mov     x3, #(L_at_basic_exp_end - L_at_basic_exp)
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Lat_fail

    /* 2. Basic constant-time verify: exact match passes, wrong pass / wrong user fail. */
    add     x0, sp, #752
    ldr     x1, [sp, #1552]
    ADR_PAGE(x2, L_at_user)
    ADD_PAGEOFF(x2, L_at_user)
    mov     x3, #7
    ADR_PAGE(x4, L_at_pass)
    ADD_PAGEOFF(x4, L_at_pass)
    mov     x5, #11
    bl      SYM(mako_auth_basic_verify)
    cbnz    x0, .Lat_fail

    /* Case-insensitive scheme ("bAsIc ...") must also pass RFC 7235. */
    ADR_PAGE(x0, L_at_basic_ci)
    ADD_PAGEOFF(x0, L_at_basic_ci)
    mov     x1, #(L_at_basic_ci_end - L_at_basic_ci)
    ADR_PAGE(x2, L_at_user)
    ADD_PAGEOFF(x2, L_at_user)
    mov     x3, #7
    ADR_PAGE(x4, L_at_pass)
    ADD_PAGEOFF(x4, L_at_pass)
    mov     x5, #11
    bl      SYM(mako_auth_basic_verify)
    cbnz    x0, .Lat_fail

    /* Wrong password MUST fail. */
    add     x0, sp, #752
    ldr     x1, [sp, #1552]
    ADR_PAGE(x2, L_at_user)
    ADD_PAGEOFF(x2, L_at_user)
    mov     x3, #7
    ADR_PAGE(x4, L_at_bad_pass)
    ADD_PAGEOFF(x4, L_at_bad_pass)
    mov     x5, #11
    bl      SYM(mako_auth_basic_verify)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lat_fail

    /* Non-canonical Base64 trailing bits ("AQ==" ok, "AR==" has non-zero low 4 bits -> INVALID). */
    ADR_PAGE(x0, L_at_b64_noncanon)
    ADD_PAGEOFF(x0, L_at_b64_noncanon)
    mov     x1, #4
    add     x2, sp, #1008
    mov     x3, #256
    add     x4, sp, #1560
    bl      SYM(mako_auth_b64_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lat_fail

    /* Colon inside username MUST be rejected per RFC 7617 §2. */
    ADR_PAGE(x0, L_at_bad_user)
    ADD_PAGEOFF(x0, L_at_bad_user)
    mov     x1, #4
    ADR_PAGE(x2, L_at_pass)
    ADD_PAGEOFF(x2, L_at_pass)
    mov     x3, #11
    add     x4, sp, #752
    mov     x5, #256
    add     x6, sp, #1552
    bl      SYM(mako_auth_basic_encode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lat_fail

    /* 3. RFC 6750 Bearer encode + constant-time verify + CRLF rejection. */
    ADR_PAGE(x0, L_at_tok1)
    ADD_PAGEOFF(x0, L_at_tok1)
    mov     x1, #(L_at_tok1_end - L_at_tok1)
    add     x2, sp, #752
    mov     x3, #256
    add     x4, sp, #1552
    bl      SYM(mako_auth_bearer_encode)
    cbnz    x0, .Lat_fail

    add     x0, sp, #752
    ldr     x1, [sp, #1552]
    ADR_PAGE(x2, L_at_tok1)
    ADD_PAGEOFF(x2, L_at_tok1)
    mov     x3, #(L_at_tok1_end - L_at_tok1)
    bl      SYM(mako_auth_bearer_verify)
    cbnz    x0, .Lat_fail

    /* CRLF injection in header MUST fail. */
    ADR_PAGE(x0, L_at_crlf_hdr)
    ADD_PAGEOFF(x0, L_at_crlf_hdr)
    mov     x1, #(L_at_crlf_hdr_end - L_at_crlf_hdr)
    add     x2, sp, #720
    bl      SYM(mako_auth_parse_header)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lat_fail

    /* 4. Constant-time SHA-256 API-Key / Bearer allowlist keyring. */
    add     x19, sp, #64                /* kr */
    mov     x0, x19
    bl      SYM(mako_auth_keyring_init)

    mov     x0, x19
    ADR_PAGE(x1, L_at_tok1)
    ADD_PAGEOFF(x1, L_at_tok1)
    mov     x2, #(L_at_tok1_end - L_at_tok1)
    bl      SYM(mako_auth_keyring_add)
    cbnz    x0, .Lat_fail

    mov     x0, x19
    ADR_PAGE(x1, L_at_tok2)
    ADD_PAGEOFF(x1, L_at_tok2)
    mov     x2, #(L_at_tok2_end - L_at_tok2)
    bl      SYM(mako_auth_keyring_add)
    cbnz    x0, .Lat_fail

    /* Verify Bearer header with tok1 passes. */
    mov     x0, x19
    add     x1, sp, #752
    ldr     x2, [sp, #1552]
    bl      SYM(mako_auth_keyring_verify_hdr)
    cbnz    x0, .Lat_fail

    /* Verify ApiKey header with tok2 passes. */
    mov     x0, x19
    ADR_PAGE(x1, L_at_apikey_hdr)
    ADD_PAGEOFF(x1, L_at_apikey_hdr)
    mov     x2, #(L_at_apikey_hdr_end - L_at_apikey_hdr)
    bl      SYM(mako_auth_keyring_verify_hdr)
    cbnz    x0, .Lat_fail

    /* Unknown token MUST fail. */
    mov     x0, x19
    ADR_PAGE(x1, L_at_tok_bad)
    ADD_PAGEOFF(x1, L_at_tok_bad)
    mov     x2, #(L_at_tok_bad_end - L_at_tok_bad)
    bl      SYM(mako_auth_keyring_verify)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lat_fail

    /* 5. WWW-Authenticate challenge formatter & quote-injection guard. */
    mov     x0, #AUTH_SCHEME_BEARER
    ADR_PAGE(x1, L_at_realm)
    ADD_PAGEOFF(x1, L_at_realm)
    mov     x2, #8
    add     x3, sp, #752
    mov     x4, #256
    add     x5, sp, #1552
    bl      SYM(mako_auth_write_challenge)
    cbnz    x0, .Lat_fail
    ldr     x8, [sp, #1552]
    cmp     x8, #(L_at_ch_exp_end - L_at_ch_exp)
    b.ne    .Lat_fail
    add     x0, sp, #752
    mov     x1, x8
    ADR_PAGE(x2, L_at_ch_exp)
    ADD_PAGEOFF(x2, L_at_ch_exp)
    mov     x3, #(L_at_ch_exp_end - L_at_ch_exp)
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Lat_fail

    /* Quote inside realm MUST fail. */
    mov     x0, #AUTH_SCHEME_BASIC
    ADR_PAGE(x1, L_at_bad_realm)
    ADD_PAGEOFF(x1, L_at_bad_realm)
    mov     x2, #5
    add     x3, sp, #752
    mov     x4, #256
    add     x5, sp, #1552
    bl      SYM(mako_auth_write_challenge)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lat_fail

    /* 6. Seeded PRNG Base64 round-trip fuzz: 128 iterations across lengths 0..64. */
    add     x0, sp, #1520
    movz    x1, #0xa074
    bl      SYM(mako_prng_seed)
    mov     x20, #0
.Lat_fuzz:
    cmp     x20, #128
    b.hs    .Lat_pass
    add     x0, sp, #1520
    bl      SYM(mako_prng_next)
    and     x21, x0, #63                /* len = 0..63 */
    mov     x22, #0
.Lat_fgen:
    cmp     x22, x21
    b.hs    .Lat_fenc
    add     x0, sp, #1520
    bl      SYM(mako_prng_next)
    add     x8, sp, #752
    strb    w0, [x8, x22]
    add     x22, x22, #1
    b       .Lat_fgen
.Lat_fenc:
    add     x0, sp, #752
    mov     x1, x21
    add     x2, sp, #1008
    mov     x3, #256
    add     x4, sp, #1552
    bl      SYM(mako_auth_b64_encode)
    cbnz    x0, .Lat_fail
    add     x0, sp, #1008
    ldr     x1, [sp, #1552]
    add     x2, sp, #1264
    mov     x3, #256
    add     x4, sp, #1560
    bl      SYM(mako_auth_b64_decode)
    cbnz    x0, .Lat_fail
    add     x0, sp, #752
    mov     x1, x21
    add     x2, sp, #1264
    ldr     x3, [sp, #1560]
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Lat_fail
    add     x20, x20, #1
    b       .Lat_fuzz

.Lat_pass:
    mov     x0, #0
    b       .Lat_ret
.Lat_fail:
    mov     x0, #1
.Lat_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #2048
    ret
FN_END mako_test_http_auth_codec

SECTION_RODATA
L_at_user:         .ascii "Aladdin"
L_at_pass:         .ascii "open sesame"
L_at_bad_pass:     .ascii "open sesamf"
L_at_bad_user:     .ascii "a:bc"
L_at_basic_exp:    .ascii "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
L_at_basic_exp_end:
L_at_basic_ci:     .ascii "  bAsIc   QWxhZGRpbjpvcGVuIHNlc2FtZQ==  "
L_at_basic_ci_end:
L_at_b64_noncanon: .ascii "AR=="
L_at_tok1:         .ascii "mako_live_0123456789abcdef"
L_at_tok1_end:
L_at_tok2:         .ascii "mako_rpc_key_9876543210"
L_at_tok2_end:
L_at_tok_bad:      .ascii "mako_rpc_key_9876543211"
L_at_tok_bad_end:
L_at_apikey_hdr:   .ascii "apikey mako_rpc_key_9876543210"
L_at_apikey_hdr_end:
L_at_crlf_hdr:     .ascii "Bearer good\r\nX-Injected: 1"
L_at_crlf_hdr_end:
L_at_realm:        .ascii "mako-rpc"
L_at_bad_realm:    .ascii "ab\"cd"
L_at_ch_exp:       .ascii "WWW-Authenticate: Bearer realm=\"mako-rpc\"\r\n"
L_at_ch_exp_end:
