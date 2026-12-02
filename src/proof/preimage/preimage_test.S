/* Native AArch64 unit, spec-vector, and seeded fuzz tests for src/proof/preimage/. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "preimage_defs.inc"

/* Mock in-memory pipe context layout (48 bytes):
 *  [0]  tx_buf   [8]  tx_len  [16] tx_cap
 *  [24] rx_buf   [32] rx_pos  [40] rx_len
 *  Returns at most 3 bytes per call to stress partial-I/O framing loops! */
#define PIPE_TX_BUF 0
#define PIPE_TX_LEN 8
#define PIPE_TX_CAP 16
#define PIPE_RX_BUF 24
#define PIPE_RX_POS 32
#define PIPE_RX_LEN 40

FN_LOCAL L_mock_pipe_write
    ldr     x3, [x0, #PIPE_TX_LEN]
    ldr     x4, [x0, #PIPE_TX_CAP]
    sub     x5, x4, x3
    cbz     x5, .Lmpw_err
    cmp     x2, x5
    csel    x2, x2, x5, lo
    mov     x6, #3
    cmp     x2, x6
    csel    x2, x2, x6, lo
    ldr     x4, [x0, #PIPE_TX_BUF]
    add     x4, x4, x3
    mov     x7, #0
.Lmpw_cp:
    cmp     x7, x2
    b.hs    .Lmpw_done
    ldrb    w5, [x1, x7]
    strb    w5, [x4, x7]
    add     x7, x7, #1
    b       .Lmpw_cp
.Lmpw_done:
    add     x3, x3, x2
    str     x3, [x0, #PIPE_TX_LEN]
    mov     x0, x2
    ret
.Lmpw_err:
    mov     x0, #MAKO_ERR_IO
    ret

FN_LOCAL L_mock_pipe_read
    ldr     x3, [x0, #PIPE_RX_POS]
    ldr     x4, [x0, #PIPE_RX_LEN]
    sub     x5, x4, x3
    cbz     x5, .Lmpr_eof
    cmp     x2, x5
    csel    x2, x2, x5, lo
    mov     x6, #3
    cmp     x2, x6
    csel    x2, x2, x6, lo
    ldr     x4, [x0, #PIPE_RX_BUF]
    add     x4, x4, x3
    mov     x7, #0
.Lmpr_cp:
    cmp     x7, x2
    b.hs    .Lmpr_done
    ldrb    w5, [x4, x7]
    strb    w5, [x1, x7]
    add     x7, x7, #1
    b       .Lmpr_cp
.Lmpr_done:
    add     x3, x3, x2
    str     x3, [x0, #PIPE_RX_POS]
    mov     x0, x2
    ret
.Lmpr_eof:
    mov     x0, #0
    ret

/* Test OP Stack PreimageKey vectors from base/base/crates/proof/preimage/src/key.rs. */
FN_BEGIN mako_test_preimage_key_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* key=[sp,#32..63], digest=[sp,#64..95], u256=[sp,#96..127] */

    /* 1. new_local(0xFF) -> byte[0]=1, byte[31]=0xFF, u256=0xFF. */
    add     x0, sp, #32
    mov     x1, #0xff
    bl      SYM(mako_preimage_key_local)
    add     x0, sp, #32
    bl      SYM(mako_preimage_key_type)
    cmp     x0, #PREIMAGE_KEY_LOCAL
    b.ne    .Ltkv_fail
    ldrb    w0, [sp, #63]
    cmp     w0, #0xff
    b.ne    .Ltkv_fail
    add     x0, sp, #96
    add     x1, sp, #32
    bl      SYM(mako_preimage_key_to_u256)
    cbnz    x0, .Ltkv_fail
    ldr     x0, [sp, #96]
    cmp     x0, #0xff
    b.ne    .Ltkv_fail
    ldr     x0, [sp, #104]
    ldr     x1, [sp, #112]
    ldr     x2, [sp, #120]
    orr     x0, x0, x1
    orr     x0, x0, x2
    cbnz    x0, .Ltkv_fail

    /* 2. PreimageKey::new([0xFF; 32], type) for all types 1..6 + invalid 0 and 7. */
    mov     x0, #-1
    stp     x0, x0, [sp, #64]
    stp     x0, x0, [sp, #80]
    mov     x19, #1
.Ltkv_type_loop:
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, x19
    bl      SYM(mako_preimage_key_encode)
    cbnz    x0, .Ltkv_fail
    add     x0, sp, #32
    bl      SYM(mako_preimage_key_type)
    cmp     x0, x19
    b.ne    .Ltkv_fail
    /* Check key_value == 2^248 - 1 (w0=w1=w2=~0, w3=0x00FFFFFFFFFFFFFF). */
    add     x0, sp, #96
    add     x1, sp, #32
    bl      SYM(mako_preimage_key_to_u256)
    cbnz    x0, .Ltkv_fail
    ldr     x0, [sp, #96]
    cmp     x0, #-1
    b.ne    .Ltkv_fail
    ldr     x0, [sp, #120]
    mov     x1, #-1
    lsr     x1, x1, #8
    cmp     x0, x1
    b.ne    .Ltkv_fail
    add     x19, x19, #1
    cmp     x19, #6
    b.ls    .Ltkv_type_loop

    /* Reject type 0 and type 7. */
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #0
    bl      SYM(mako_preimage_key_encode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltkv_fail
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #7
    bl      SYM(mako_preimage_key_encode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltkv_fail

    /* In-place encode and equality check. */
    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, #PREIMAGE_KEY_BLOB
    bl      SYM(mako_preimage_key_encode)
    cbnz    x0, .Ltkv_fail
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_preimage_key_eq)
    cmp     x0, #1
    b.ne    .Ltkv_fail
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_preimage_key_eq)
    cbnz    x0, .Ltkv_fail

    mov     x0, #0
    b       .Ltkv_done
.Ltkv_fail:
    mov     x0, #1
.Ltkv_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_preimage_key_vectors

/* Test hint & preimage wire framing and chunked IoVtable client/server round-trips. */
FN_BEGIN mako_test_preimage_protocol_roundtrip
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Layout on stack:
     *  [32..95]   IoVtable (64B)
     *  [96..143]  PipeCtx (48B)
     *  [144..207] tx_wire (64B)
     *  [208..271] rx_wire (64B)
     *  [272..303] key_in (32B)
     *  [304..335] key_out (32B)
     *  [336..399] payload_buf (64B)
     *  [400..407] out_len (8B)
     *  [408..439] payload_src (32B) */

    /* Populate payload_src = "l1-block-header 0x1234" (22 bytes). */
    movz    x0, #0x316c
    movk    x0, #0x622d, lsl #16
    movk    x0, #0x6f6c, lsl #32
    movk    x0, #0x6b63, lsl #48
    str     x0, [sp, #408]
    movz    x0, #0x682d
    movk    x0, #0x6165, lsl #16
    movk    x0, #0x6564, lsl #32
    movk    x0, #0x2072, lsl #48
    str     x0, [sp, #416]
    movz    x0, #0x7830
    movk    x0, #0x3231, lsl #16
    movk    x0, #0x3433, lsl #32
    str     x0, [sp, #424]

    /* 1. Hint frame encode/decode + bounds checks. */
    add     x0, sp, #144
    mov     x1, #64
    add     x2, sp, #408
    mov     x3, #22
    bl      SYM(mako_preimage_hint_frame_encode)
    cmp     x0, #26
    b.ne    .Ltpr_fail
    add     x0, sp, #144
    mov     x1, #26
    add     x2, sp, #400
    bl      SYM(mako_preimage_hint_frame_decode)
    cbnz    x0, .Ltpr_fail
    ldr     x0, [sp, #400]
    cmp     x0, #22
    b.ne    .Ltpr_fail
    /* Truncated hint frame must fail. */
    add     x0, sp, #144
    mov     x1, #25
    add     x2, sp, #400
    bl      SYM(mako_preimage_hint_frame_decode)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltpr_fail

    /* 2. Response frame encode/decode + bounds checks. */
    add     x0, sp, #144
    mov     x1, #64
    add     x2, sp, #408
    mov     x3, #22
    bl      SYM(mako_preimage_resp_frame_encode)
    cmp     x0, #30
    b.ne    .Ltpr_fail
    add     x0, sp, #144
    mov     x1, #30
    add     x2, sp, #400
    bl      SYM(mako_preimage_resp_frame_decode)
    cbnz    x0, .Ltpr_fail
    ldr     x0, [sp, #400]
    cmp     x0, #22
    b.ne    .Ltpr_fail

    /* 3. Streaming HintWriter -> HintReader + HintAck over 3-byte chunked mock IoVtable. */
    add     x0, sp, #96
    str     x0, [sp, #32 + IO_VT_CTX]
    adr     x1, L_mock_pipe_write
    str     x1, [sp, #32 + IO_VT_WRITE]
    adr     x1, L_mock_pipe_read
    str     x1, [sp, #32 + IO_VT_READ]

    /* Configure pipe: tx -> tx_wire (cap 64), rx -> rx_wire with 1-byte ack 0x00. */
    add     x0, sp, #144
    str     x0, [sp, #96 + PIPE_TX_BUF]
    str     xzr, [sp, #96 + PIPE_TX_LEN]
    mov     x0, #64
    str     x0, [sp, #96 + PIPE_TX_CAP]
    strb    wzr, [sp, #208]
    add     x0, sp, #208
    str     x0, [sp, #96 + PIPE_RX_BUF]
    str     xzr, [sp, #96 + PIPE_RX_POS]
    mov     x0, #1
    str     x0, [sp, #96 + PIPE_RX_LEN]

    add     x0, sp, #32
    add     x1, sp, #408
    mov     x2, #22
    bl      SYM(mako_preimage_hint_write)
    cbnz    x0, .Ltpr_fail
    ldr     x0, [sp, #96 + PIPE_TX_LEN]
    cmp     x0, #26
    b.ne    .Ltpr_fail

    /* Feed tx_wire into host HintReader and verify payload + HintAck. */
    add     x0, sp, #144
    str     x0, [sp, #96 + PIPE_RX_BUF]
    str     xzr, [sp, #96 + PIPE_RX_POS]
    mov     x0, #26
    str     x0, [sp, #96 + PIPE_RX_LEN]
    add     x0, sp, #208
    str     x0, [sp, #96 + PIPE_TX_BUF]
    str     xzr, [sp, #96 + PIPE_TX_LEN]

    add     x0, sp, #32
    add     x1, sp, #336
    mov     x2, #64
    add     x3, sp, #400
    bl      SYM(mako_preimage_hint_read)
    cbnz    x0, .Ltpr_fail
    ldr     x0, [sp, #400]
    cmp     x0, #22
    b.ne    .Ltpr_fail
    add     x0, sp, #32
    bl      SYM(mako_preimage_hint_ack)
    cbnz    x0, .Ltpr_fail
    ldr     x0, [sp, #96 + PIPE_TX_LEN]
    cmp     x0, #1
    b.ne    .Ltpr_fail

    /* Compare received hint bytes against source. */
    mov     x19, #0
.Ltpr_cmp_hint:
    cmp     x19, #22
    b.hs    .Ltpr_oracle_test
    add     x0, sp, #336
    ldrb    w1, [x0, x19]
    add     x0, sp, #408
    ldrb    w2, [x0, x19]
    cmp     w1, w2
    b.ne    .Ltpr_fail
    add     x19, x19, #1
    b       .Ltpr_cmp_hint

.Ltpr_oracle_test:
    /* 4. Preimage Oracle write_resp -> oracle_get & oracle_get_exact + read_req. */
    add     x0, sp, #272
    mov     x1, #LOCAL_IDENT_L1_HEAD
    bl      SYM(mako_preimage_key_local)

    /* Host encodes response into rx_wire via oracle_write_resp. */
    add     x0, sp, #208
    str     x0, [sp, #96 + PIPE_TX_BUF]
    str     xzr, [sp, #96 + PIPE_TX_LEN]
    mov     x0, #64
    str     x0, [sp, #96 + PIPE_TX_CAP]
    add     x0, sp, #32
    add     x1, sp, #408
    mov     x2, #22
    bl      SYM(mako_preimage_oracle_write_resp)
    cbnz    x0, .Ltpr_fail
    ldr     x0, [sp, #96 + PIPE_TX_LEN]
    cmp     x0, #30
    b.ne    .Ltpr_fail

    /* Client calls oracle_get: writes key to tx_wire, reads response from rx_wire. */
    add     x0, sp, #144
    str     x0, [sp, #96 + PIPE_TX_BUF]
    str     xzr, [sp, #96 + PIPE_TX_LEN]
    add     x0, sp, #208
    str     x0, [sp, #96 + PIPE_RX_BUF]
    str     xzr, [sp, #96 + PIPE_RX_POS]
    mov     x0, #30
    str     x0, [sp, #96 + PIPE_RX_LEN]

    add     x0, sp, #32
    add     x1, sp, #272
    add     x2, sp, #336
    mov     x3, #64
    add     x4, sp, #400
    bl      SYM(mako_preimage_oracle_get)
    cbnz    x0, .Ltpr_fail
    ldr     x0, [sp, #400]
    cmp     x0, #22
    b.ne    .Ltpr_fail

    /* Host reads client's 32-byte key from tx_wire via oracle_read_req. */
    add     x0, sp, #144
    str     x0, [sp, #96 + PIPE_RX_BUF]
    str     xzr, [sp, #96 + PIPE_RX_POS]
    mov     x0, #32
    str     x0, [sp, #96 + PIPE_RX_LEN]
    add     x0, sp, #32
    add     x1, sp, #304
    bl      SYM(mako_preimage_oracle_read_req)
    cbnz    x0, .Ltpr_fail
    add     x0, sp, #272
    add     x1, sp, #304
    bl      SYM(mako_preimage_key_eq)
    cmp     x0, #1
    b.ne    .Ltpr_fail

    /* Client oracle_get_exact with wrong length fails with MAKO_ERR_BOUNDS. */
    add     x0, sp, #144
    str     x0, [sp, #96 + PIPE_TX_BUF]
    str     xzr, [sp, #96 + PIPE_TX_LEN]
    add     x0, sp, #208
    str     x0, [sp, #96 + PIPE_RX_BUF]
    str     xzr, [sp, #96 + PIPE_RX_POS]
    mov     x0, #30
    str     x0, [sp, #96 + PIPE_RX_LEN]
    add     x0, sp, #32
    add     x1, sp, #272
    add     x2, sp, #336
    mov     x3, #21
    bl      SYM(mako_preimage_oracle_get_exact)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltpr_fail

    /* Client oracle_get_exact with exact length 22 succeeds. */
    add     x0, sp, #144
    str     x0, [sp, #96 + PIPE_TX_BUF]
    str     xzr, [sp, #96 + PIPE_TX_LEN]
    str     xzr, [sp, #96 + PIPE_RX_POS]
    add     x0, sp, #32
    add     x1, sp, #272
    add     x2, sp, #336
    mov     x3, #22
    bl      SYM(mako_preimage_oracle_get_exact)
    cbnz    x0, .Ltpr_fail

    mov     x0, #0
    b       .Ltpr_done
.Ltpr_fail:
    mov     x0, #1
.Ltpr_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_test_preimage_protocol_roundtrip

/* Seeded deterministic fuzz test for key encoding, u256 conversion, and frame round-trips. */
FN_BEGIN mako_test_preimage_fuzz
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..79]   prng (32B)
     * [80..111]  raw digest (32B)
     * [112..143] key (32B)
     * [144..175] u256 (32B)
     * [176..255] frame (80B)
     * [256..263] decoded_len (8B) */
    add     x0, sp, #48
    movz    x1, #0xbeef
    movk    x1, #0xcafe, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #128
.Lpfz_loop:
    cbz     x19, .Lpfz_ok
    sub     x19, x19, #1

    /* Fill 32-byte random digest. */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #80]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #88]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #96]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #104]

    /* Pick key type in [0..7]: 1..6 must succeed, 0 and 7 must fail. */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x20, x0, #7
    add     x0, sp, #112
    add     x1, sp, #80
    mov     x2, x20
    bl      SYM(mako_preimage_key_encode)
    sub     x1, x20, #1
    cmp     x1, #5
    b.hi    .Lpfz_expect_bad
    cbnz    x0, .Lpfz_fail
    add     x0, sp, #112
    bl      SYM(mako_preimage_key_type)
    cmp     x0, x20
    b.ne    .Lpfz_fail
    add     x0, sp, #144
    add     x1, sp, #112
    bl      SYM(mako_preimage_key_to_u256)
    cbnz    x0, .Lpfz_fail
    /* Top byte of w3 must always be 0. */
    ldr     x0, [sp, #168]
    lsr     x0, x0, #56
    cbnz    x0, .Lpfz_fail
    b       .Lpfz_frame
.Lpfz_expect_bad:
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpfz_fail

.Lpfz_frame:
    /* Fuzz hint & response frames with length in [0..32]. */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x21, x0, #31
    add     x0, sp, #176
    mov     x1, #80
    add     x2, sp, #80
    mov     x3, x21
    bl      SYM(mako_preimage_hint_frame_encode)
    add     x1, x21, #4
    cmp     x0, x1
    b.ne    .Lpfz_fail
    add     x0, sp, #176
    add     x2, sp, #256
    bl      SYM(mako_preimage_hint_frame_decode)
    cbnz    x0, .Lpfz_fail
    ldr     x0, [sp, #256]
    cmp     x0, x21
    b.ne    .Lpfz_fail

    add     x0, sp, #176
    mov     x1, #80
    add     x2, sp, #80
    mov     x3, x21
    bl      SYM(mako_preimage_resp_frame_encode)
    add     x1, x21, #8
    cmp     x0, x1
    b.ne    .Lpfz_fail
    add     x0, sp, #176
    add     x2, sp, #256
    bl      SYM(mako_preimage_resp_frame_decode)
    cbnz    x0, .Lpfz_fail
    ldr     x0, [sp, #256]
    cmp     x0, x21
    b.ne    .Lpfz_fail
    b       .Lpfz_loop

.Lpfz_ok:
    mov     x0, #0
    b       .Lpfz_done
.Lpfz_fail:
    mov     x0, #1
.Lpfz_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_preimage_fuzz
