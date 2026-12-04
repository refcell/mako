/* Tests for src/utilities/net/discv5.S: Ethereum Discovery v5.1 packet
 * framing, AES-128-CTR header masking, AES-128-GCM seal/open, tamper checks,
 * WHOAREYOU/Ordinary/Handshake vectors, and 64-iter PRNG round-trip fuzz. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

FN_BEGIN mako_test_net_discv5_codec
    sub     sp, sp, #4096
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    /* Stack layout inside 4096B frame:
     *   #80  .. #112 : dest_id (32B)
     *   #112 .. #144 : src_id (32B)
     *   #144 .. #176 : iv_nonce (28B: iv16 || nonce12) + 4B pad
     *   #176 .. #192 : key16 (16B)
     *   #192 .. #208 : id_nonce (16B)
     *   #208 .. #336 : MakoDiscv5Hdr (128B)
     *   #336 .. #368 : MakoPrng (32B)
     *   #368 .. #496 : sig(64B) + eph(33B) + pad (128B)
     *   #512 .. #1792: pkt buf (1280B)
     *   #1792 .. #3072: aad buf (1280B)
     *   #3072 .. #3584: pt_in (512B)
     *   #3584 .. #4096: pt_out (512B) */

    /* Seed deterministic PRNG & populate test keys/IDs. */
    add     x0, sp, #336
    movz    x1, #0xd501
    movk    x1, #0xba5e, lsl #16
    bl      SYM(mako_prng_seed)

    /* Fill dest_id, src_id, iv_nonce, key16, id_nonce (128B at sp+80..208). */
    mov     x19, #0
.Ltd5_init:
    cmp     x19, #128
    b.hs    .Ltd5_init_done
    add     x0, sp, #336
    bl      SYM(mako_prng_next)
    add     x1, sp, #80
    str     x0, [x1, x19]
    add     x19, x19, #8
    b       .Ltd5_init
.Ltd5_init_done:

    /* 1. WHOAREYOU encode (63B) -> decode_header -> verify flag/enr_seq/id_nonce/nonce. */
    add     x0, sp, #512                /* pkt */
    mov     x1, #1280
    add     x2, sp, #80                 /* dest_id */
    add     x3, sp, #144                /* iv16 */
    add     x4, sp, #160                /* nonce12 */
    add     x5, sp, #192                /* id_nonce */
    movz    x6, #0x4242
    movk    x6, #0x0001, lsl #16        /* enr_seq = 0x14242 */
    bl      SYM(mako_discv5_encode_whoareyou)
    cmp     x0, #DISCV5_MIN_PKT_LEN
    b.ne    .Ltd5_fail

    /* Decode WHOAREYOU header with matching dest_id. */
    add     x0, sp, #512
    mov     x1, #DISCV5_MIN_PKT_LEN
    add     x2, sp, #80
    add     x3, sp, #1792
    mov     x4, #1280
    add     x5, sp, #208
    bl      SYM(mako_discv5_decode_header)
    cbnz    x0, .Ltd5_fail

    ldr     x8, [sp, #(208 + D5_FLAG)]
    cmp     x8, #DISCV5_FLAG_WHOAREYOU
    b.ne    .Ltd5_fail
    ldr     x8, [sp, #(208 + D5_AUTHDATA_LEN)]
    cmp     x8, #DISCV5_WAY_AUTH_LEN
    b.ne    .Ltd5_fail
    ldr     x8, [sp, #(208 + D5_MSG_LEN)]
    cbnz    x8, .Ltd5_fail
    ldr     x8, [sp, #(208 + D5_ENR_SEQ)]
    movz    x9, #0x4242
    movk    x9, #0x0001, lsl #16
    cmp     x8, x9
    b.ne    .Ltd5_fail
    /* Check id_nonce matched. */
    ldp     x8, x9, [sp, #(208 + D5_ID_NONCE)]
    ldp     x10, x11, [sp, #192]
    cmp     x8, x10
    b.ne    .Ltd5_fail
    cmp     x9, x11
    b.ne    .Ltd5_fail

    /* Wrong dest_id must fail unmasking ("discv5" magic mismatch). */
    add     x0, sp, #512
    mov     x1, #DISCV5_MIN_PKT_LEN
    add     x2, sp, #112                /* wrong node id */
    add     x3, sp, #1792
    mov     x4, #1280
    add     x5, sp, #208
    bl      SYM(mako_discv5_decode_header)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltd5_fail

    /* open_message on WHOAREYOU header must fail MAKO_ERR_INVALID. */
    add     x0, sp, #3584
    mov     x1, #512
    add     x2, sp, #512
    mov     x3, #DISCV5_MIN_PKT_LEN
    add     x4, sp, #1792
    add     x5, sp, #208
    add     x6, sp, #176
    bl      SYM(mako_discv5_open_message)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltd5_fail

    /* 2. Ordinary packet: seal -> decode -> open -> exact byte match + tamper check. */
    add     x0, sp, #3072
    mov     x1, #0
.Ltd5_pt_fill:
    cmp     x1, #37
    b.hs    .Ltd5_pt_done
    add     x2, x1, #0x30
    strb    w2, [x0, x1]
    add     x1, x1, #1
    b       .Ltd5_pt_fill
.Ltd5_pt_done:

    add     x0, sp, #512
    mov     x1, #1280
    add     x2, sp, #80                 /* dest_id */
    add     x3, sp, #112                /* src_id */
    add     x4, sp, #144                /* iv_nonce */
    add     x5, sp, #176                /* key16 */
    add     x6, sp, #3072               /* pt */
    mov     x7, #37                     /* pt_len */
    bl      SYM(mako_discv5_seal_ordinary)
    cmp     x0, #(DISCV5_ORD_OVERHEAD + 37)
    b.ne    .Ltd5_fail
    mov     x20, x0                     /* pkt_len = 124 */

    add     x0, sp, #512
    mov     x1, x20
    add     x2, sp, #80
    add     x3, sp, #1792
    mov     x4, #1280
    add     x5, sp, #208
    bl      SYM(mako_discv5_decode_header)
    cbnz    x0, .Ltd5_fail
    ldr     x8, [sp, #(208 + D5_FLAG)]
    cbnz    x8, .Ltd5_fail
    ldr     x8, [sp, #(208 + D5_MSG_OFF)]
    cmp     x8, #DISCV5_ORD_AAD_LEN
    b.ne    .Ltd5_fail
    /* Check src_id decoded accurately. */
    ldp     x8, x9, [sp, #(208 + D5_SRC_ID)]
    ldp     x10, x11, [sp, #112]
    cmp     x8, x10
    b.ne    .Ltd5_fail
    cmp     x9, x11
    b.ne    .Ltd5_fail

    /* Open message and compare 37 bytes. */
    add     x0, sp, #3584
    mov     x1, #512
    add     x2, sp, #512
    mov     x3, x20
    add     x4, sp, #1792
    add     x5, sp, #208
    add     x6, sp, #176
    bl      SYM(mako_discv5_open_message)
    cmp     x0, #37
    b.ne    .Ltd5_fail
    add     x0, sp, #3072
    mov     x1, #37
    add     x2, sp, #3584
    mov     x3, #37
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Ltd5_fail

    /* Flip 1 bit in ciphertext -> open_message MUST return MAKO_ERR_CRYPTO. */
    add     x8, sp, #512
    ldrb    w9, [x8, #80]
    eor     w9, w9, #1
    strb    w9, [x8, #80]
    add     x0, sp, #3584
    mov     x1, #512
    add     x2, sp, #512
    mov     x3, x20
    add     x4, sp, #1792
    add     x5, sp, #208
    add     x6, sp, #176
    bl      SYM(mako_discv5_open_message)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltd5_fail

    /* 3. Handshake packet: build_hs_auth(sig=64, eph=33) -> mask -> GCM seal -> decode -> open. */
    add     x0, sp, #368
    mov     x1, #0
.Ltd5_hs_fill:
    cmp     x1, #97
    b.hs    .Ltd5_hs_filled
    add     x2, x1, #0x11
    strb    w2, [x0, x1]
    add     x1, x1, #1
    b       .Ltd5_hs_fill
.Ltd5_hs_filled:
    /* Build unmasked AAD in aad_buf[0..170]: iv16 || static(23) || hs_auth(131). */
    add     x19, sp, #1792
    ldp     x8, x9, [sp, #144]
    stp     x8, x9, [x19]               /* iv16 */
    add     x0, x19, #39                /* auth out */
    mov     x1, #200
    add     x2, sp, #112                /* src_id */
    add     x3, sp, #368                /* sig (64B) */
    mov     x4, #64
    add     x5, sp, #(368 + 64)         /* eph (33B) */
    mov     x6, #33
    bl      SYM(mako_discv5_build_hs_auth)
    cmp     x0, #131                    /* 34 + 64 + 33 */
    b.ne    .Ltd5_fail
    add     x0, x19, #16                /* static hdr */
    mov     x1, #DISCV5_FLAG_HANDSHAKE
    add     x2, sp, #160                /* nonce12 */
    mov     x3, #131
    bl      SYM(mako_discv5_write_static_hdr)
    cbnz    x0, .Ltd5_fail
    /* Copy iv16 + mask 154B header into pkt[0..170], GCM seal 19B pt at pkt[170..205]. */
    add     x20, sp, #512
    ldp     x8, x9, [x19]
    stp     x8, x9, [x20]
    add     x0, x20, #16
    add     x1, x19, #16
    mov     x2, #154
    add     x3, sp, #80
    add     x4, sp, #144
    bl      SYM(mako_discv5_mask_header)
    cbnz    x0, .Ltd5_fail
    add     x0, x20, #170
    add     x1, x20, #189
    add     x2, sp, #176
    add     x3, sp, #160
    mov     x4, x19
    mov     x5, #170
    add     x6, sp, #3072
    mov     x7, #19
    bl      SYM(mako_aes128_gcm_seal)
    /* Decode Handshake header & open 19B message. */
    mov     x0, x20
    mov     x1, #205                    /* 170 + 19 + 16 */
    add     x2, sp, #80
    add     x3, sp, #1792
    mov     x4, #1280
    add     x5, sp, #208
    bl      SYM(mako_discv5_decode_header)
    cbnz    x0, .Ltd5_fail
    ldr     x8, [sp, #(208 + D5_FLAG)]
    cmp     x8, #DISCV5_FLAG_HANDSHAKE
    b.ne    .Ltd5_fail
    ldr     x8, [sp, #(208 + D5_SIG_SIZE)]
    cmp     x8, #64
    b.ne    .Ltd5_fail
    ldr     x8, [sp, #(208 + D5_EPH_SIZE)]
    cmp     x8, #33
    b.ne    .Ltd5_fail
    add     x0, sp, #3584
    mov     x1, #512
    mov     x2, x20
    mov     x3, #205
    add     x4, sp, #1792
    add     x5, sp, #208
    add     x6, sp, #176
    bl      SYM(mako_discv5_open_message)
    cmp     x0, #19
    b.ne    .Ltd5_fail
    add     x0, sp, #3072
    mov     x1, #19
    add     x2, sp, #3584
    mov     x3, #19
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Ltd5_fail

    /* 4. 64-iteration PRNG fuzz: random iv/nonce/key/pt (0..255B) round-trip. */
    mov     x19, #0
.Ltd5_fuzz:
    cmp     x19, #64
    b.hs    .Ltd5_pass
    add     x0, sp, #336
    bl      SYM(mako_prng_next)
    str     x0, [sp, #144]
    add     x0, sp, #336
    bl      SYM(mako_prng_next)
    str     x0, [sp, #152]
    add     x0, sp, #336
    bl      SYM(mako_prng_next)
    str     x0, [sp, #160]
    add     x0, sp, #336
    bl      SYM(mako_prng_next)
    str     w0, [sp, #168]
    and     x21, x0, #0xff              /* pt_len in 0..255 */
    mov     x22, #0
.Ltd5_fpt:
    cmp     x22, x21
    b.hs    .Ltd5_fpt_done
    add     x0, sp, #336
    bl      SYM(mako_prng_next)
    add     x1, sp, #3072
    strb    w0, [x1, x22]
    add     x22, x22, #1
    b       .Ltd5_fpt
.Ltd5_fpt_done:
    add     x0, sp, #512
    mov     x1, #1280
    add     x2, sp, #80
    add     x3, sp, #112
    add     x4, sp, #144
    add     x5, sp, #176
    add     x6, sp, #3072
    mov     x7, x21
    bl      SYM(mako_discv5_seal_ordinary)
    add     x8, x21, #DISCV5_ORD_OVERHEAD
    cmp     x0, x8
    b.ne    .Ltd5_fail
    mov     x23, x0
    add     x0, sp, #512
    mov     x1, x23
    add     x2, sp, #80
    add     x3, sp, #1792
    mov     x4, #1280
    add     x5, sp, #208
    bl      SYM(mako_discv5_decode_header)
    cbnz    x0, .Ltd5_fail
    add     x0, sp, #3584
    mov     x1, #512
    add     x2, sp, #512
    mov     x3, x23
    add     x4, sp, #1792
    add     x5, sp, #208
    add     x6, sp, #176
    bl      SYM(mako_discv5_open_message)
    cmp     x0, x21
    b.ne    .Ltd5_fail
    cbz     x21, .Ltd5_fnext
    add     x0, sp, #3072
    mov     x1, x21
    add     x2, sp, #3584
    mov     x3, x21
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    b.ne    .Ltd5_fail
.Ltd5_fnext:
    add     x19, x19, #1
    b       .Ltd5_fuzz

.Ltd5_pass:
    mov     x0, #0
    b       .Ltd5_exit
.Ltd5_fail:
    mov     x0, #1
.Ltd5_exit:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #4096
    ret
FN_END mako_test_net_discv5_codec
