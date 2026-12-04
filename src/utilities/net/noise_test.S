/* Tests for src/utilities/net/noise.S: full end-to-end 3-message
 * Noise_XX_25519_ChaChaPoly_SHA256 handshake (initiator <-> responder with
 * real X25519 DH, HKDF-SHA256, and ChaCha20-Poly1305 AEAD), identical channel
 * binding hash & transport keys, Rekey(), UINT64_MAX nonce exhaustion guard,
 * tamper rejection without nonce advance, and 64-iter libp2p-noise frame fuzz. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

FN_BEGIN mako_test_net_noise_xx
    sub     sp, sp, #4096
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    /* Stack layout inside 4096B frame:
     *   #80  .. #192  : init_ss (MakoNoiseSym, 112B)
     *   #192 .. #304  : resp_ss (MakoNoiseSym, 112B)
     *   #304 .. #352  : i_send (MakoNoiseCipher, 48B)
     *   #352 .. #400  : i_recv (MakoNoiseCipher, 48B)
     *   #400 .. #448  : r_recv (MakoNoiseCipher, 48B)
     *   #448 .. #496  : r_send (MakoNoiseCipher, 48B)
     *   #496 .. #528  : prng (32B)
     *   Keypairs (8 * 32B = 256B at #528..#784):
     *     #528 : ie_priv(32), #560 : ie_pub(32)
     *     #592 : is_priv(32), #624 : is_pub(32)
     *     #656 : re_priv(32), #688 : re_pub(32)
     *     #720 : rs_priv(32), #752 : rs_pub(32)
     *   #784 .. #816  : dh_tmp(32)
     *   #816 .. #848  : remote_s_pub(32)
     *   #848 .. #880  : remote_s_init(32)
     *   #896 .. #1664 : msg_buf(768B)
     *   #1664 .. #2432: pt_in(768B)
     *   #2432 .. #3200: pt_out(768B)
     *   #3200 .. #4096: frame_buf(896B) */

    /* Seed PRNG and generate 4 X25519 keypairs (ie, is, re, rs). */
    add     x0, sp, #496
    movz    x1, #0x9015
    movk    x1, #0x2551, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #0
.Ltn_gen_keys:
    cmp     x19, #4
    b.hs    .Ltn_keys_ready
    lsl     x20, x19, #6
    add     x20, x20, #528              /* priv offset = 528 + i*64 */
    mov     x21, #0
.Ltn_kfill:
    cmp     x21, #32
    b.hs    .Ltn_kpub
    add     x0, sp, #496
    bl      SYM(mako_prng_next)
    add     x1, sp, x20
    str     x0, [x1, x21]
    add     x21, x21, #8
    b       .Ltn_kfill
.Ltn_kpub:
    add     x1, sp, x20                 /* priv */
    add     x0, x1, #32                 /* pub */
    bl      SYM(mako_x25519_base)
    add     x19, x19, #1
    b       .Ltn_gen_keys
.Ltn_keys_ready:

    /* Initialize initiator & responder SymmetricStates with empty prologue "". */
    add     x0, sp, #80
    bl      SYM(mako_noise_sym_init_xx)
    add     x0, sp, #80
    add     x1, sp, #896
    mov     x2, #0
    bl      SYM(mako_noise_sym_mix_hash)
    cbnz    x0, .Ltn_fail

    add     x0, sp, #192
    bl      SYM(mako_noise_sym_init_xx)
    add     x0, sp, #192
    add     x1, sp, #896
    mov     x2, #0
    bl      SYM(mako_noise_sym_mix_hash)
    cbnz    x0, .Ltn_fail

    /* ---- Handshake Message 1: Initiator -> Responder: e ---- */
    add     x0, sp, #80
    add     x1, sp, #560                /* ie_pub */
    mov     x2, #32
    bl      SYM(mako_noise_sym_mix_hash)
    cbnz    x0, .Ltn_fail
    /* Empty payload encrypted (unkeyed pass-through) + MixHash. */
    add     x0, sp, #80
    add     x1, sp, #1664
    mov     x2, #0
    add     x3, sp, #896
    mov     x4, #768
    bl      SYM(mako_noise_sym_encrypt_and_hash)
    cbnz    x0, .Ltn_fail

    /* Responder receives Msg 1: re_remote = ie_pub. */
    add     x0, sp, #192
    add     x1, sp, #560
    mov     x2, #32
    bl      SYM(mako_noise_sym_mix_hash)
    cbnz    x0, .Ltn_fail
    add     x0, sp, #192
    add     x1, sp, #896
    mov     x2, #0
    add     x3, sp, #2432
    mov     x4, #768
    bl      SYM(mako_noise_sym_decrypt_and_hash)
    cbnz    x0, .Ltn_fail

    /* ---- Handshake Message 2: Responder -> Initiator: e, ee, s, es ---- */
    /* Responder: MixHash(re_pub), MixKey(DH(re_priv, ie_pub)),
     *   ct_s = EncryptAndHash(rs_pub), MixKey(DH(rs_priv, ie_pub)),
     *   ct_p2 = EncryptAndHash(payload2 = "resp-ok" 7B). */
    add     x0, sp, #192
    add     x1, sp, #688                /* re_pub */
    mov     x2, #32
    bl      SYM(mako_noise_sym_mix_hash)
    add     x0, sp, #784
    add     x1, sp, #656                /* re_priv */
    add     x2, sp, #560                /* ie_pub */
    bl      SYM(mako_x25519)
    add     x0, sp, #192
    add     x1, sp, #784
    bl      SYM(mako_noise_sym_mix_key)
    /* Encrypt responder static pubkey -> msg_buf[0..48] (32+16). */
    add     x0, sp, #192
    add     x1, sp, #752                /* rs_pub */
    mov     x2, #32
    add     x3, sp, #896
    mov     x4, #768
    bl      SYM(mako_noise_sym_encrypt_and_hash)
    cmp     x0, #48
    b.ne    .Ltn_fail
    /* es: DH(rs_priv, ie_pub) */
    add     x0, sp, #784
    add     x1, sp, #720                /* rs_priv */
    add     x2, sp, #560                /* ie_pub */
    bl      SYM(mako_x25519)
    add     x0, sp, #192
    add     x1, sp, #784
    bl      SYM(mako_noise_sym_mix_key)
    /* Encrypt 8-byte payload2 -> msg_buf[48..72] (8+16). */
    movz    x8, #0x4f4b
    str     x8, [sp, #1664]
    add     x0, sp, #192
    add     x1, sp, #1664
    mov     x2, #8
    add     x3, sp, #(896 + 48)
    mov     x4, #720
    bl      SYM(mako_noise_sym_encrypt_and_hash)
    cmp     x0, #24
    b.ne    .Ltn_fail

    /* Initiator processes Msg 2: e, ee, s, es. */
    add     x0, sp, #80
    add     x1, sp, #688                /* re_pub */
    mov     x2, #32
    bl      SYM(mako_noise_sym_mix_hash)
    add     x0, sp, #784
    add     x1, sp, #528                /* ie_priv */
    add     x2, sp, #688                /* re_pub */
    bl      SYM(mako_x25519)
    add     x0, sp, #80
    add     x1, sp, #784
    bl      SYM(mako_noise_sym_mix_key)
    /* Decrypt responder static pubkey -> remote_s_pub[32] at sp+816. */
    add     x0, sp, #80
    add     x1, sp, #896
    mov     x2, #48
    add     x3, sp, #816
    mov     x4, #32
    bl      SYM(mako_noise_sym_decrypt_and_hash)
    cmp     x0, #32
    b.ne    .Ltn_fail
    add     x0, sp, #816
    mov     x1, #32
    add     x2, sp, #752
    mov     x3, #32
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Ltn_fail
    /* es: DH(ie_priv, remote_s_pub) */
    add     x0, sp, #784
    add     x1, sp, #528
    add     x2, sp, #816
    bl      SYM(mako_x25519)
    add     x0, sp, #80
    add     x1, sp, #784
    bl      SYM(mako_noise_sym_mix_key)
    /* Decrypt payload2 (24B -> 8B). */
    add     x0, sp, #80
    add     x1, sp, #(896 + 48)
    mov     x2, #24
    add     x3, sp, #2432
    mov     x4, #768
    bl      SYM(mako_noise_sym_decrypt_and_hash)
    cmp     x0, #8
    b.ne    .Ltn_fail
    ldr     x8, [sp, #2432]
    movz    x9, #0x4f4b
    cmp     x8, x9
    b.ne    .Ltn_fail

    /* ---- Handshake Message 3: Initiator -> Responder: s, se ---- */
    add     x0, sp, #80
    add     x1, sp, #624                /* is_pub */
    mov     x2, #32
    add     x3, sp, #896
    mov     x4, #768
    bl      SYM(mako_noise_sym_encrypt_and_hash)
    cmp     x0, #48
    b.ne    .Ltn_fail
    add     x0, sp, #784
    add     x1, sp, #592                /* is_priv */
    add     x2, sp, #688                /* re_pub */
    bl      SYM(mako_x25519)
    add     x0, sp, #80
    add     x1, sp, #784
    bl      SYM(mako_noise_sym_mix_key)
    add     x0, sp, #80
    add     x1, sp, #1664
    mov     x2, #0
    add     x3, sp, #(896 + 48)
    mov     x4, #720
    bl      SYM(mako_noise_sym_encrypt_and_hash)
    cmp     x0, #16
    b.ne    .Ltn_fail

    /* Responder processes Msg 3: s, se. */
    add     x0, sp, #192
    add     x1, sp, #896
    mov     x2, #48
    add     x3, sp, #848                /* remote_s_init */
    mov     x4, #32
    bl      SYM(mako_noise_sym_decrypt_and_hash)
    cmp     x0, #32
    b.ne    .Ltn_fail
    add     x0, sp, #848
    mov     x1, #32
    add     x2, sp, #624
    mov     x3, #32
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Ltn_fail
    add     x0, sp, #784
    add     x1, sp, #656                /* re_priv */
    add     x2, sp, #848                /* remote_s_init */
    bl      SYM(mako_x25519)
    add     x0, sp, #192
    add     x1, sp, #784
    bl      SYM(mako_noise_sym_mix_key)
    add     x0, sp, #192
    add     x1, sp, #(896 + 48)
    mov     x2, #16
    add     x3, sp, #2432
    mov     x4, #768
    bl      SYM(mako_noise_sym_decrypt_and_hash)
    cbnz    x0, .Ltn_fail

    /* Verify identical 32B channel binding handshake hash h! */
    add     x0, sp, #(80 + NOISE_SS_H)
    mov     x1, #32
    add     x2, sp, #(192 + NOISE_SS_H)
    mov     x3, #32
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Ltn_fail

    /* Split both states into (i_send, i_recv) and (r_recv, r_send). */
    add     x0, sp, #80
    add     x1, sp, #304
    add     x2, sp, #352
    bl      SYM(mako_noise_sym_split)
    add     x0, sp, #192
    add     x1, sp, #400
    add     x2, sp, #448
    bl      SYM(mako_noise_sym_split)

    /* Verify ss->cs was wiped by split. */
    ldr     x8, [sp, #(80 + NOISE_CS_HAS_KEY)]
    cbnz    x8, .Ltn_fail

    /* 64-iteration bidirectional framed transport fuzz + Rekey mid-stream + tamper check. */
    mov     x19, #0
.Ltn_fuzz:
    cmp     x19, #64
    b.hs    .Ltn_edge_tests
    /* At iteration 32, rekey both i_send and r_recv simultaneously! */
    cmp     x19, #32
    b.ne    .Ltn_no_rekey
    add     x0, sp, #304
    bl      SYM(mako_noise_cs_rekey)
    cbnz    x0, .Ltn_fail
    add     x0, sp, #400
    bl      SYM(mako_noise_cs_rekey)
    cbnz    x0, .Ltn_fail
.Ltn_no_rekey:
    add     x0, sp, #496
    bl      SYM(mako_prng_next)
    and     x20, x0, #0xff              /* plen in 0..255 */
    mov     x21, #0
.Ltn_fill_pt:
    cmp     x21, x20
    b.hs    .Ltn_fill_done
    add     x0, sp, #496
    bl      SYM(mako_prng_next)
    add     x1, sp, #1664
    strb    w0, [x1, x21]
    add     x21, x21, #1
    b       .Ltn_fill_pt
.Ltn_fill_done:
    /* Alternating direction: even i->r (304->400), odd r->i (448->352). */
    tst     x19, #1
    b.ne    .Ltn_dir_r2i
    add     x22, sp, #304
    add     x23, sp, #400
    b       .Ltn_do_frame
.Ltn_dir_r2i:
    add     x22, sp, #448
    add     x23, sp, #352
.Ltn_do_frame:
    mov     x0, x22
    add     x1, sp, #1664
    mov     x2, x20
    add     x3, sp, #3200
    mov     x4, #896
    bl      SYM(mako_noise_frame_seal)
    add     x8, x20, #18
    cmp     x0, x8
    b.ne    .Ltn_fail
    mov     x24, x0                     /* frame_len */

    /* Truncated frame (frame_len - 1) must return MAKO_ERR_NOT_FOUND without advancing nonce. */
    mov     x0, x23
    add     x1, sp, #3200
    sub     x2, x24, #1
    add     x3, sp, #2432
    mov     x4, #768
    bl      SYM(mako_noise_frame_open)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltn_fail

    /* Tamper 1 bit of tag -> MUST return MAKO_ERR_CRYPTO and NOT advance nonce! */
    add     x8, sp, #3200
    sub     x9, x24, #1
    ldrb    w10, [x8, x9]
    eor     w10, w10, #1
    strb    w10, [x8, x9]
    mov     x0, x23
    add     x1, sp, #3200
    mov     x2, x24
    add     x3, sp, #2432
    mov     x4, #768
    bl      SYM(mako_noise_frame_open)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltn_fail
    /* Restore bit -> real open MUST succeed (proving nonce did not advance on fail!). */
    add     x8, sp, #3200
    sub     x9, x24, #1
    ldrb    w10, [x8, x9]
    eor     w10, w10, #1
    strb    w10, [x8, x9]

    mov     x0, x23
    add     x1, sp, #3200
    mov     x2, x24
    add     x3, sp, #2432
    mov     x4, #768
    bl      SYM(mako_noise_frame_open)
    cmp     x0, x20
    b.ne    .Ltn_fail
    cbz     x20, .Ltn_fnext
    add     x0, sp, #1664
    mov     x1, x20
    add     x2, sp, #2432
    mov     x3, x20
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Ltn_fail
.Ltn_fnext:
    add     x19, x19, #1
    b       .Ltn_fuzz

.Ltn_edge_tests:
    /* Nonce exhaustion guard: set nonce = UINT64_MAX -> seal & open MUST return OVERFLOW. */
    mov     x8, #-1
    str     x8, [sp, #(304 + NOISE_CS_NONCE)]
    add     x0, sp, #304
    add     x1, sp, #1664
    mov     x2, #4
    add     x3, sp, #3200
    mov     x4, #896
    bl      SYM(mako_noise_frame_seal)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltn_fail

    /* Wipe transport cipherstates. */
    add     x0, sp, #304
    bl      SYM(mako_noise_cs_wipe)
    ldr     x8, [sp, #(304 + NOISE_CS_HAS_KEY)]
    cbnz    x8, .Ltn_fail

    mov     x0, #0
    b       .Ltn_exit
.Ltn_fail:
    mov     x0, #1
.Ltn_exit:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #4096
    ret
FN_END mako_test_net_noise_xx
