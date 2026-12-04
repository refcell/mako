/* ============================================================================
 * src/utilities/net/rlpx_test.S — Unit, vector, tamper & fuzz tests for RLPx v5
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

.text

/* Helper: .Lrlpx_t_eq(const u8 *a, const u8 *b, u64 len) -> 1 iff equal. */
.Lrlpx_t_eq:
    mov     x3, #0
.Lrlpx_t_eq_loop:
    cmp     x3, x2
    b.hs    .Lrlpx_t_eq_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lrlpx_t_eq_no
    add     x3, x3, #1
    b       .Lrlpx_t_eq_loop
.Lrlpx_t_eq_yes:
    mov     x0, #1
    ret
.Lrlpx_t_eq_no:
    mov     x0, #0
    ret

/* Helper: .Lrlpx_t_fill_seq(u8 *dst, u64 len, u64 start_byte). */
.Lrlpx_t_fill_seq:
    mov     x3, #0
.Lrlpx_t_fs_loop:
    cmp     x3, x1
    b.hs    .Lrlpx_t_fs_done
    add     w4, w2, w3
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lrlpx_t_fs_loop
.Lrlpx_t_fs_done:
    ret

/* Main test entry: mako_test_net_rlpx() -> 0 on pass, nonzero fail code on error. */
FN_BEGIN mako_test_net_rlpx
    sub     sp, sp, #4096
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    /* Stack layout (4096B):
     *   +80   (944)  init_state  (MakoRlpxState)
     *   +1024 (944)  resp_state  (MakoRlpxState)
     *   +1968 (64)   secrets     (MakoRlpxSecrets)
     *   +2032 (32)   ecdhe
     *   +2064 (32)   init_nonce
     *   +2096 (32)   resp_nonce
     *   +2128 (512)  wire_buf
     *   +2640 (256)  plain_buf
     *   +2896 (256)  dec_buf
     *   +3152 (32)   hdr16 + pkt24 / scratch
     *   +3200 (32)   prng (MakoPrng)
     *   +3232 (8)    consumed_slot / size_slot
     */

    /* --- 1. padded_len & wire_len boundary checks --- */
    mov     x0, #0
    bl      SYM(mako_rlpx_padded_len)
    cbnz    x0, .Lrt_fail1

    mov     x0, #1
    bl      SYM(mako_rlpx_padded_len)
    cmp     x0, #16
    b.ne    .Lrt_fail1

    mov     x0, #16
    bl      SYM(mako_rlpx_padded_len)
    cmp     x0, #16
    b.ne    .Lrt_fail1

    mov     x0, #17
    bl      SYM(mako_rlpx_padded_len)
    cmp     x0, #32
    b.ne    .Lrt_fail1

    movz    x0, #0x100, lsl #16         /* 0x1000000 = MAX+1 -> 0 */
    bl      SYM(mako_rlpx_padded_len)
    cbnz    x0, .Lrt_fail1

    mov     x0, #6
    bl      SYM(mako_rlpx_wire_len)
    cmp     x0, #64
    b.ne    .Lrt_fail1

    mov     x0, #17
    bl      SYM(mako_rlpx_wire_len)
    cmp     x0, #80
    b.ne    .Lrt_fail1

    /* --- 2. Header encode / decode & rejection --- */
    add     x0, sp, #3152
    mov     x1, #0
    bl      SYM(mako_rlpx_encode_header)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lrt_fail2

    add     x0, sp, #3152
    movz    x1, #0x1234
    movk    x1, #0x00ab, lsl #16        /* 0xab1234 */
    bl      SYM(mako_rlpx_encode_header)
    cbnz    x0, .Lrt_fail2

    add     x0, sp, #3152
    add     x1, sp, #3232
    bl      SYM(mako_rlpx_decode_header)
    cbnz    x0, .Lrt_fail2
    ldr     x2, [sp, #3232]
    movz    x3, #0x1234
    movk    x3, #0x00ab, lsl #16
    cmp     x2, x3
    b.ne    .Lrt_fail2

    /* Corrupt header-data byte -> MAKO_ERR_RLP_SYNTAX */
    mov     w4, #0xC3
    strb    w4, [sp, #3155]
    add     x0, sp, #3152
    add     x1, sp, #3232
    bl      SYM(mako_rlpx_decode_header)
    cmp     x0, #MAKO_ERR_RLP_SYNTAX
    b.ne    .Lrt_fail2

    /* Zero size with valid header-data -> MAKO_ERR_INVALID */
    mov     w4, #0xC2
    strb    w4, [sp, #3155]
    strb    wzr, [sp, #3152]
    strb    wzr, [sp, #3153]
    strb    wzr, [sp, #3154]
    add     x0, sp, #3152
    add     x1, sp, #3232
    bl      SYM(mako_rlpx_decode_header)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lrt_fail2

    /* --- 3. Independent RLPx v5 golden vector (secrets + wire frame) --- */
    add     x0, sp, #2032
    mov     x1, #32
    mov     x2, #0x01
    bl      .Lrlpx_t_fill_seq           /* ecdhe = 0x01..0x20 */
    add     x0, sp, #2064
    mov     x1, #32
    mov     x2, #0x21
    bl      .Lrlpx_t_fill_seq           /* init_nonce = 0x21..0x40 */
    add     x0, sp, #2096
    mov     x1, #32
    mov     x2, #0x41
    bl      .Lrlpx_t_fill_seq           /* resp_nonce = 0x41..0x60 */

    add     x0, sp, #1968               /* secrets */
    add     x1, sp, #2032               /* ecdhe */
    add     x2, sp, #2064               /* init_nonce */
    add     x3, sp, #2096               /* resp_nonce */
    bl      SYM(mako_rlpx_derive_secrets)

    /* Compare aes_secret (32B) and mac_secret (32B) with golden vector */
    add     x0, sp, #1968
    ADR_PAGE(x1, .Lrlpx_vec_secrets)
    ADD_PAGEOFF(x1, .Lrlpx_vec_secrets)
    mov     x2, #64
    bl      .Lrlpx_t_eq
    cmp     x0, #1
    b.ne    .Lrt_fail3

    /* Init initiator and responder states */
    add     x0, sp, #80
    add     x1, sp, #1968
    mov     x2, #1                      /* initiator */
    bl      SYM(mako_rlpx_init_keys)

    add     x0, sp, #80
    add     x1, sp, #1968 + RLPX_SEC_MAC_OFF
    add     x2, sp, #2064
    add     x3, sp, #2096
    ADR_PAGE(x4, .Lrlpx_vec_auth)
    ADD_PAGEOFF(x4, .Lrlpx_vec_auth)
    mov     x5, #11
    ADR_PAGE(x6, .Lrlpx_vec_ack)
    ADD_PAGEOFF(x6, .Lrlpx_vec_ack)
    mov     x7, #10
    bl      SYM(mako_rlpx_seed_macs)

    add     x0, sp, #1024
    add     x1, sp, #1968
    mov     x2, #0                      /* responder */
    bl      SYM(mako_rlpx_init_keys)

    add     x0, sp, #1024
    add     x1, sp, #1968 + RLPX_SEC_MAC_OFF
    add     x2, sp, #2064
    add     x3, sp, #2096
    ADR_PAGE(x4, .Lrlpx_vec_auth)
    ADD_PAGEOFF(x4, .Lrlpx_vec_auth)
    mov     x5, #11
    ADR_PAGE(x6, .Lrlpx_vec_ack)
    ADD_PAGEOFF(x6, .Lrlpx_vec_ack)
    mov     x7, #10
    bl      SYM(mako_rlpx_seed_macs)

    /* Seal golden 6B payload from initiator & match exact 64B wire output */
    add     x0, sp, #80
    add     x1, sp, #2128
    mov     x2, #512
    ADR_PAGE(x3, .Lrlpx_vec_pay)
    ADD_PAGEOFF(x3, .Lrlpx_vec_pay)
    mov     x4, #6
    bl      SYM(mako_rlpx_seal_frame)
    cmp     x0, #64
    b.ne    .Lrt_fail4

    add     x0, sp, #2128
    ADR_PAGE(x1, .Lrlpx_vec_wire64)
    ADD_PAGEOFF(x1, .Lrlpx_vec_wire64)
    mov     x2, #64
    bl      .Lrlpx_t_eq
    cmp     x0, #1
    b.ne    .Lrt_fail4

    /* Responder opens the 64B wire frame and recovers exact 6B payload */
    add     x0, sp, #1024
    add     x1, sp, #2896
    mov     x2, #6                      /* exact frame_size cap (no pad slack!) */
    add     x3, sp, #2128
    mov     x4, #64
    add     x5, sp, #3232
    bl      SYM(mako_rlpx_open_frame)
    cmp     x0, #6
    b.ne    .Lrt_fail5
    ldr     x2, [sp, #3232]
    cmp     x2, #64
    b.ne    .Lrt_fail5

    add     x0, sp, #2896
    ADR_PAGE(x1, .Lrlpx_vec_pay)
    ADD_PAGEOFF(x1, .Lrlpx_vec_pay)
    mov     x2, #6
    bl      .Lrlpx_t_eq
    cmp     x0, #1
    b.ne    .Lrt_fail5

    /* --- 4. Capability packet encode / decode & Snappy flag --- */
    add     x0, sp, #80
    mov     x1, #1
    bl      SYM(mako_rlpx_set_snappy)
    ldr     x2, [sp, #80 + RLPX_FLAGS_OFF]
    cmp     x2, #(RLPX_FLAG_INITIATOR | RLPX_FLAG_SNAPPY)
    b.ne    .Lrt_fail6
    add     x0, sp, #80
    mov     x1, #0
    bl      SYM(mako_rlpx_set_snappy)
    ldr     x2, [sp, #80 + RLPX_FLAGS_OFF]
    cmp     x2, #RLPX_FLAG_INITIATOR
    b.ne    .Lrt_fail6

    add     x0, sp, #2640
    mov     x1, #256
    mov     x2, #0x10                   /* eth Status msg id */
    ADR_PAGE(x3, .Lrlpx_vec_auth)
    ADD_PAGEOFF(x3, .Lrlpx_vec_auth)
    mov     x4, #11
    bl      SYM(mako_rlpx_encode_pkt)
    cmp     x0, #12
    b.ne    .Lrt_fail6

    add     x0, sp, #2640
    mov     x1, #12
    add     x2, sp, #3152               /* MakoRlpxPkt (24B) */
    bl      SYM(mako_rlpx_decode_pkt)
    cbnz    x0, .Lrt_fail6
    ldr     x2, [sp, #3152 + RLPX_PKT_ID_OFF]
    cmp     x2, #0x10
    b.ne    .Lrt_fail6
    ldr     x2, [sp, #3152 + RLPX_PKT_DATA_LEN]
    cmp     x2, #11
    b.ne    .Lrt_fail6

    /* Multi-byte RLP msg id (0x123 -> 3B RLP: 0x82, 0x01, 0x23) */
    add     x0, sp, #2640
    mov     x1, #256
    mov     x2, #0x123
    ADR_PAGE(x3, .Lrlpx_vec_ack)
    ADD_PAGEOFF(x3, .Lrlpx_vec_ack)
    mov     x4, #10
    bl      SYM(mako_rlpx_encode_pkt)
    cmp     x0, #13
    b.ne    .Lrt_fail6

    add     x0, sp, #2640
    mov     x1, #13
    add     x2, sp, #3152
    bl      SYM(mako_rlpx_decode_pkt)
    cbnz    x0, .Lrt_fail6
    ldr     x2, [sp, #3152 + RLPX_PKT_ID_OFF]
    cmp     x2, #0x123
    b.ne    .Lrt_fail6

    /* --- 5. Multi-frame bidirectional PRNG fuzz (32 frames each way) --- */
    add     x0, sp, #3200
    movz    x1, #0x51a7
    movk    x1, #0xc0de, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #0                     /* iter = 0..31 */
.Lrt_fuzz_loop:
    cmp     x19, #32
    b.hs    .Lrt_tamper

    /* Pick payload length in 1..200 */
    add     x0, sp, #3200
    bl      SYM(mako_prng_next)
    mov     x1, #200
    udiv    x2, x0, x1
    msub    x20, x2, x1, x0
    add     x20, x20, #1                /* plen in 1..200 */

    /* Fill plain_buf with PRNG bytes */
    mov     x21, #0
.Lrt_fill_pay:
    cmp     x21, x20
    b.hs    .Lrt_fill_done
    add     x0, sp, #3200
    bl      SYM(mako_prng_next)
    add     x1, sp, #2640
    strb    w0, [x1, x21]
    add     x21, x21, #1
    b       .Lrt_fill_pay
.Lrt_fill_done:

    /* Alternate direction: even = init->resp, odd = resp->init */
    tst     x19, #1
    add     x22, sp, #80
    add     x23, sp, #1024
    csel    x24, x23, x22, ne           /* sender */
    csel    x25, x22, x23, ne           /* receiver */

    mov     x0, x24
    add     x1, sp, #2128
    mov     x2, #512
    add     x3, sp, #2640
    mov     x4, x20
    bl      SYM(mako_rlpx_seal_frame)
    tbnz    x0, #63, .Lrt_fail7
    mov     x26, x0                     /* wire_len */

    mov     x0, x25
    add     x1, sp, #2896
    mov     x2, #256
    add     x3, sp, #2128
    mov     x4, x26
    add     x5, sp, #3232
    bl      SYM(mako_rlpx_open_frame)
    cmp     x0, x20
    b.ne    .Lrt_fail7
    ldr     x2, [sp, #3232]
    cmp     x2, x26
    b.ne    .Lrt_fail7

    add     x0, sp, #2640
    add     x1, sp, #2896
    mov     x2, x20
    bl      .Lrlpx_t_eq
    cmp     x0, #1
    b.ne    .Lrt_fail7

    add     x19, x19, #1
    b       .Lrt_fuzz_loop

.Lrt_tamper:
    /* --- 6. Tamper rejection: header MAC tamper & body MAC tamper --- */
    /* Seal a 33-byte frame (multi-block + partial tail) from init */
    add     x0, sp, #2640
    mov     x1, #33
    mov     x2, #0x5a
    bl      .Lrlpx_t_fill_seq

    add     x0, sp, #80
    add     x1, sp, #2128
    mov     x2, #512
    add     x3, sp, #2640
    mov     x4, #33
    bl      SYM(mako_rlpx_seal_frame)
    cmp     x0, #96                     /* 48 + 48 */
    b.ne    .Lrt_fail8

    /* Flip a bit in body MAC (offset 95) -> open_header ok, open_body MAKO_ERR_CRYPTO */
    ldrb    w1, [sp, #2128 + 95]
    eor     w1, w1, #1
    strb    w1, [sp, #2128 + 95]

    add     x0, sp, #1024
    add     x1, sp, #2896
    mov     x2, #256
    add     x3, sp, #2128
    mov     x4, #96
    add     x5, sp, #3232
    bl      SYM(mako_rlpx_open_frame)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lrt_fail8

    /* Flip a bit in header MAC -> MAKO_ERR_CRYPTO immediately */
    ldrb    w1, [sp, #2128 + 16]
    eor     w1, w1, #0x80
    strb    w1, [sp, #2128 + 16]
    add     x0, sp, #1024
    add     x1, sp, #2128
    add     x2, sp, #3232
    bl      SYM(mako_rlpx_open_header)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lrt_fail8

    /* Short buffer (< 64B) -> MAKO_ERR_UNDERFLOW */
    add     x0, sp, #1024
    add     x1, sp, #2896
    mov     x2, #256
    add     x3, sp, #2128
    mov     x4, #63
    add     x5, sp, #3232
    bl      SYM(mako_rlpx_open_frame)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.ne    .Lrt_fail8

    /* Wipe states and confirm zeroized */
    add     x0, sp, #80
    bl      SYM(mako_rlpx_wipe)
    ldr     x1, [sp, #80]
    cbnz    x1, .Lrt_fail9
    ldr     x1, [sp, #80 + RLPX_FLAGS_OFF]
    cbnz    x1, .Lrt_fail9
    add     x0, sp, #1024
    bl      SYM(mako_rlpx_wipe)

    mov     x0, #0
    b       .Lrt_done
.Lrt_fail1:
    mov     x0, #1
    b       .Lrt_done
.Lrt_fail2:
    mov     x0, #2
    b       .Lrt_done
.Lrt_fail3:
    mov     x0, #3
    b       .Lrt_done
.Lrt_fail4:
    mov     x0, #4
    b       .Lrt_done
.Lrt_fail5:
    mov     x0, #5
    b       .Lrt_done
.Lrt_fail6:
    mov     x0, #6
    b       .Lrt_done
.Lrt_fail7:
    mov     x0, #7
    b       .Lrt_done
.Lrt_fail8:
    mov     x0, #8
    b       .Lrt_done
.Lrt_fail9:
    mov     x0, #9
.Lrt_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #4096
    ret
FN_END mako_test_net_rlpx

SECTION_RODATA
.Lrlpx_vec_auth:
    .ascii  "auth-msg-v5"
.Lrlpx_vec_ack:
    .ascii  "ack-msg-v5"
.Lrlpx_vec_pay:
    .byte   0x80, 0xc4, 0x05, 0x82, 0x68, 0x69
.Lrlpx_vec_secrets:
    /* aes_secret (32B) */
    .byte   0x64, 0x8f, 0xcf, 0xdf, 0x79, 0xaf, 0x38, 0xc0
    .byte   0x1e, 0x2e, 0xae, 0xa9, 0xe5, 0x11, 0x46, 0xdb
    .byte   0x66, 0x65, 0x44, 0x5e, 0xfc, 0xaf, 0xc1, 0x15
    .byte   0xc2, 0xde, 0x3f, 0xfd, 0x2f, 0x02, 0xa4, 0x2c
    /* mac_secret (32B) */
    .byte   0xd2, 0x08, 0xa3, 0xac, 0x6b, 0xd2, 0x25, 0x69
    .byte   0xad, 0xed, 0x67, 0xcd, 0x29, 0xa6, 0x50, 0x16
    .byte   0x83, 0xe3, 0x95, 0x67, 0x68, 0x6b, 0x42, 0x49
    .byte   0x46, 0x5d, 0xe0, 0x59, 0xd0, 0x86, 0xe3, 0x33
.Lrlpx_vec_wire64:
    .byte   0x38, 0x23, 0xb7, 0x15, 0x1d, 0xaa, 0xf7, 0x38
    .byte   0xfd, 0x4f, 0x47, 0xdd, 0x84, 0x4a, 0xc2, 0xc8
    .byte   0x65, 0x61, 0x7e, 0x9e, 0x82, 0xbf, 0xf1, 0xaa
    .byte   0x83, 0x38, 0x0d, 0x81, 0xa2, 0xdd, 0xa5, 0xe2
    .byte   0x21, 0x75, 0x4f, 0x6d, 0x57, 0xd4, 0xb9, 0x15
    .byte   0xfe, 0xd9, 0x90, 0xc5, 0x69, 0xb1, 0xdf, 0x2d
    .byte   0x0b, 0x4d, 0xc4, 0x92, 0x65, 0x78, 0x38, 0x7a
    .byte   0x47, 0xd9, 0x23, 0x01, 0x03, 0x99, 0x50, 0x0c
