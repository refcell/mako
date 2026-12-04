/* Unit, base-ref golden vector, and seeded fuzz tests for payload_id.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
/* op-geth / base-ref golden PayloadId vector (attributes.rs:test_payload_id_parity_op_geth):
 * parent = 0x3533bf30edaf9505d0810bf475cbe4e5f4b9889904b9845e83efdeab4e92eb1e
 * timestamp = 1728933301, version = 3, gas_limit = 30000000, withdrawals = Some([])
 * expected PayloadId = 0x03d2dae446d2a86a */
.Lvec_parent:
    .byte 0x35,0x33,0xbf,0x30,0xed,0xaf,0x95,0x05,0xd0,0x81,0x0b,0xf4,0x75,0xcb,0xe4,0xe5
    .byte 0xf4,0xb9,0x88,0x99,0x04,0xb9,0x84,0x5e,0x83,0xef,0xde,0xab,0x4e,0x92,0xeb,0x1e
.Lvec_randao:
    .byte 0x91,0x58,0x59,0x5a,0xbb,0xda,0xb2,0xc9,0x06,0x35,0x08,0x76,0x19,0xaa,0x70,0x42
    .byte 0xbb,0xeb,0xe4,0x76,0x42,0xdf,0xab,0x3c,0x9b,0xfb,0x93,0x4f,0x6b,0x08,0x27,0x65
.Lvec_fee_rec:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x11
.Lvec_beacon:
    .byte 0x8f,0xe0,0x19,0x3b,0x9b,0xf8,0x3c,0xb7,0xe5,0xa0,0x85,0x38,0xe4,0x94,0xfe,0xcc
    .byte 0x23,0x04,0x6a,0xab,0x9a,0x49,0x7a,0xf3,0x70,0x4f,0x4a,0xfd,0xae,0x32,0x50,0xff
.Lvec_tx0:
    .byte 0x7e,0xf8,0xf8,0xa0,0xdc,0x19,0xcf,0xa7,0x77,0xd9,0x09,0x80,0xe4,0x87,0x5d,0x0a
    .byte 0x54,0x8a,0x88,0x1b,0xaa,0xa3,0xf8,0x3f,0x14,0xd1,0xbc,0x0d,0x30,0x38,0xbc,0x32
    .byte 0x93,0x50,0xe5,0x41,0x94,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde
    .byte 0xad,0xde,0xad,0xde,0xad,0xde,0xad,0x00,0x01,0x94,0x42,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x15,0x80,0x80
    .byte 0x83,0x0f,0x42,0x40,0x80,0xb8,0xa4,0x44,0x0a,0x5e,0x20,0x00,0x0f,0x42,0x40,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x67
    .byte 0x0d,0x6d,0x89,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x25,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x4b,0xf9,0x18,0x1d,0xb6
    .byte 0xe3,0x81,0xd4,0x38,0x4b,0xbf,0x69,0xc4,0x8b,0x0e,0xe0,0xee,0xd2,0x3c,0x6c,0xa2
    .byte 0x61,0x43,0xc6,0xd2,0x54,0x4f,0x9d,0x39,0x99,0x7a,0x59,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7f,0x83,0xd6,0x59,0x68,0x3c,0xaf,0x27,0x67
    .byte 0xfd,0x3c,0x72,0x09,0x81,0xd5,0x1f,0x5b,0xc3,0x65,0xbc
/* base-ref envelope.rs:test_signature_message:
 * inner = 0x99*32, payload_hash = keccak256(inner), chain_id = 10
 * expected = 0x44a0e2b1aba1aae1771eddae1dcd2ad18a8cdac8891517153f03253e49d3f206 */
.Lvec_sig_inner:
    .fill 32, 1, 0x99
.Lvec_sig_exp:
    .byte 0x44,0xa0,0xe2,0xb1,0xab,0xa1,0xaa,0xe1,0x77,0x1e,0xdd,0xae,0x1d,0xcd,0x2a,0xd1
    .byte 0x8a,0x8c,0xda,0xc8,0x89,0x15,0x17,0x15,0x3f,0x03,0x25,0x3e,0x49,0xd3,0xf2,0x06
.Lvec_eip1559_88:
    .byte 0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08
.Lvec_hol_exp_88:
    .byte 0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08
.Lvec_hol_exp_def:
    .byte 0x00,0x00,0x00,0x00,0x50,0x00,0x00,0x00,0x3c
.Lvec_jov_exp_88:
    .byte 0x01,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x08
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x01
.Lvec_tx_good:
    .byte 0x02,0xf8,0x00
.Lvec_tx_blob:
    .byte 0x03,0xf8,0x00

.text
.p2align 2

FN_BEGIN mako_test_payload_id_vectors
    stp     x29, x30, [sp, #-384]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* Stack layout:
     * [sp,#48..#207]  attrs (BPATTR_SIZE=160)
     * [sp,#208..#239] txs[2] (32B)
     * [sp,#240..#247] out_id[8]
     * [sp,#248..#279] tmp_hash[32]
     * [sp,#280..#311] sig_msg[32]
     * [sp,#312..#343] extra_buf[32] */

    /* Zero attrs[160] */
    add     x0, sp, #48
    mov     x1, #BPATTR_SIZE
    bl      SYM(mako_bytes_zero)

    /* 1. op-geth / base-ref golden PayloadId test vector */
    /* flags = HAS_WITHDRAWALS | HAS_BEACON_ROOT | HAS_GAS_LIMIT = 1|2|8 = 11 */
    mov     x0, #11
    str     x0, [sp, #(48 + BPATTR_FLAGS)]
    movz    x0, #0x6db5
    movk    x0, #0x670d, lsl #16    /* 1728933301 = 0x670d6db5 */
    str     x0, [sp, #(48 + BPATTR_TIMESTAMP)]

    add     x0, sp, #(48 + BPATTR_PREV_RANDAO)
    ADR_PAGE(x1, .Lvec_randao)
    ADD_PAGEOFF(x1, .Lvec_randao)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #(48 + BPATTR_FEE_RECIPIENT)
    ADR_PAGE(x1, .Lvec_fee_rec)
    ADD_PAGEOFF(x1, .Lvec_fee_rec)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #(48 + BPATTR_BEACON_ROOT)
    ADR_PAGE(x1, .Lvec_beacon)
    ADD_PAGEOFF(x1, .Lvec_beacon)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    ADR_PAGE(x0, .Lvec_tx0)
    ADD_PAGEOFF(x0, .Lvec_tx0)
    mov     x1, #251
    stp     x0, x1, [sp, #208]
    add     x0, sp, #208
    str     x0, [sp, #(48 + BPATTR_TXS_PTR)]
    mov     x0, #1
    str     x0, [sp, #(48 + BPATTR_TXS_COUNT)]

    movz    x0, #0xc380
    movk    x0, #0x01c9, lsl #16    /* 30000000 = 0x01c9c380 */
    str     x0, [sp, #(48 + BPATTR_GAS_LIMIT)]

    add     x0, sp, #240
    ADR_PAGE(x1, .Lvec_parent)
    ADD_PAGEOFF(x1, .Lvec_parent)
    add     x2, sp, #48
    mov     x3, #3                  /* PAYLOAD_VERSION = 3 */
    bl      SYM(mako_pattr_payload_id)
    cbnz    x0, .Lpid_fail

    add     x0, sp, #240
    bl      SYM(mako_pattr_id_to_u64)
    movz    x1, #0xa86a
    movk    x1, #0x46d2, lsl #16
    movk    x1, #0xdae4, lsl #32
    movk    x1, #0x03d2, lsl #48    /* 0x03d2dae446d2a86a */
    cmp     x0, x1
    b.ne    .Lpid_fail

    /* 2. PayloadHash::from & signature_message(10) golden vector */
    add     x0, sp, #248
    ADR_PAGE(x1, .Lvec_sig_inner)
    ADD_PAGEOFF(x1, .Lvec_sig_inner)
    mov     x2, #32
    bl      SYM(mako_payload_hash_from_ssz)

    add     x0, sp, #280
    add     x1, sp, #248
    mov     x2, #10
    bl      SYM(mako_payload_hash_sig_msg)

    add     x0, sp, #280
    ADR_PAGE(x1, .Lvec_sig_exp)
    ADD_PAGEOFF(x1, .Lvec_sig_exp)
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lpid_fail

    /* 3. Holocene & Jovian extraData vectors (explicit + defaults + errors) */
    mov     x0, #BPATTR_F_HAS_EIP1559
    str     x0, [sp, #(48 + BPATTR_FLAGS)]
    ADR_PAGE(x1, .Lvec_eip1559_88)
    ADD_PAGEOFF(x1, .Lvec_eip1559_88)
    ldr     x2, [x1, #0]
    str     x2, [sp, #(48 + BPATTR_EIP1559_PARAMS)]

    add     x0, sp, #312
    add     x1, sp, #48
    mov     x2, #80
    mov     x3, #60
    bl      SYM(mako_pattr_holocene_extra_data)
    cmp     x0, #9
    b.ne    .Lpid_fail
    add     x0, sp, #312
    ADR_PAGE(x1, .Lvec_hol_exp_88)
    ADD_PAGEOFF(x1, .Lvec_hol_exp_88)
    mov     x2, #9
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lpid_fail

    /* Holocene with B64::ZERO falls back to defaults (80, 60) */
    str     xzr, [sp, #(48 + BPATTR_EIP1559_PARAMS)]
    add     x0, sp, #312
    add     x1, sp, #48
    mov     x2, #80
    mov     x3, #60
    bl      SYM(mako_pattr_holocene_extra_data)
    cmp     x0, #9
    b.ne    .Lpid_fail
    add     x0, sp, #312
    ADR_PAGE(x1, .Lvec_hol_exp_def)
    ADD_PAGEOFF(x1, .Lvec_hol_exp_def)
    mov     x2, #9
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lpid_fail

    /* Default denominator overflow > u32::MAX returns MAKO_ERR_OVERFLOW */
    add     x0, sp, #312
    add     x1, sp, #48
    mov     x2, #1
    lsl     x2, x2, #32
    mov     x3, #60
    bl      SYM(mako_pattr_holocene_extra_data)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lpid_fail

    /* Jovian requires HAS_MIN_BF; missing -> MAKO_ERR_INVALID */
    add     x0, sp, #312
    add     x1, sp, #48
    mov     x2, #80
    mov     x3, #60
    bl      SYM(mako_pattr_jovian_extra_data)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpid_fail

    /* Jovian explicit (8, 8) + min_base_fee=257 */
    mov     x0, #(BPATTR_F_HAS_EIP1559 | BPATTR_F_HAS_MIN_BF)
    str     x0, [sp, #(48 + BPATTR_FLAGS)]
    ADR_PAGE(x1, .Lvec_eip1559_88)
    ADD_PAGEOFF(x1, .Lvec_eip1559_88)
    ldr     x2, [x1, #0]
    str     x2, [sp, #(48 + BPATTR_EIP1559_PARAMS)]
    mov     x0, #257
    str     x0, [sp, #(48 + BPATTR_MIN_BASE_FEE)]

    /* Holocene rejects when HAS_MIN_BF is set */
    add     x0, sp, #312
    add     x1, sp, #48
    mov     x2, #80
    mov     x3, #60
    bl      SYM(mako_pattr_holocene_extra_data)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpid_fail

    add     x0, sp, #312
    add     x1, sp, #48
    mov     x2, #80
    mov     x3, #60
    bl      SYM(mako_pattr_jovian_extra_data)
    cmp     x0, #17
    b.ne    .Lpid_fail
    add     x0, sp, #312
    ADR_PAGE(x1, .Lvec_jov_exp_88)
    ADD_PAGEOFF(x1, .Lvec_jov_exp_88)
    mov     x2, #17
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lpid_fail

    /* 4. Base ExecutionPayload V1..V5 bounds validator */
    mov     x0, #5
    mov     x1, #100
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #MAKO_MAX_DECOMP_ENVELOPE_BYTES
    bl      SYM(mako_payload_validate_base_bounds)
    cbnz    x0, .Lpid_fail

    /* V2+ non-empty withdrawals rejected */
    mov     x0, #2
    mov     x1, #0
    mov     x2, #1
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_payload_validate_base_bounds)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpid_fail

    /* V3+ non-empty blob hashes rejected */
    mov     x0, #3
    mov     x1, #0
    mov     x2, #0
    mov     x3, #1
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_payload_validate_base_bounds)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpid_fail

    /* V4+ non-empty EL requests rejected */
    mov     x0, #4
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    mov     x4, #1
    mov     x5, #0
    bl      SYM(mako_payload_validate_base_bounds)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpid_fail

    /* Oversized decompressed envelope rejected */
    mov     x0, #4
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #MAKO_MAX_DECOMP_ENVELOPE_BYTES
    add     x5, x5, #1
    bl      SYM(mako_payload_validate_base_bounds)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lpid_fail

    /* 5. Blob tx rejection scan */
    ADR_PAGE(x0, .Lvec_tx_good)
    ADD_PAGEOFF(x0, .Lvec_tx_good)
    mov     x1, #3
    stp     x0, x1, [sp, #208]
    add     x0, sp, #208
    mov     x1, #1
    bl      SYM(mako_payload_check_no_blob_txs)
    cbnz    x0, .Lpid_fail

    ADR_PAGE(x0, .Lvec_tx_blob)
    ADD_PAGEOFF(x0, .Lvec_tx_blob)
    mov     x1, #3
    stp     x0, x1, [sp, #224]
    add     x0, sp, #208
    mov     x1, #2
    bl      SYM(mako_payload_check_no_blob_txs)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpid_fail

    mov     x0, #0
    b       .Lpid_exit
.Lpid_fail:
    mov     x0, #1
.Lpid_exit:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #384
    ret
FN_END mako_test_payload_id_vectors

/* Seeded PRNG fuzz test: PayloadId version byte, determinism, domain sensitivity,
 * Holocene/Jovian encode/decode round-trip via header.S. */
FN_BEGIN mako_test_payload_id_fuzz
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* [sp,#64..#71] prng state
     * [sp,#80..#239] attrs (160B)
     * [sp,#240..#271] parent (32B)
     * [sp,#272..#279] id_a, [sp,#280..#287] id_b
     * [sp,#288..#319] extra_buf + decoded outputs */
    movz    x0, #0x51a7
    movk    x0, #0x9e37, lsl #16
    movk    x0, #0x7f4a, lsl #32
    movk    x0, #0xc13f, lsl #48
    str     x0, [sp, #64]
    mov     x19, #32

.Lpfz_loop:
    cbz     x19, .Lpfz_ok
    add     x0, sp, #80
    mov     x1, #BPATTR_SIZE
    bl      SYM(mako_bytes_zero)

    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x20, x0                 /* random flags + version source */
    and     x21, x20, #0x3f         /* valid 6-bit BPATTR_FLAGS */
    str     x21, [sp, #(80 + BPATTR_FLAGS)]

    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(80 + BPATTR_TIMESTAMP)]
    str     x0, [sp, #240]
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(80 + BPATTR_GAS_LIMIT)]
    str     x0, [sp, #(80 + BPATTR_EIP1559_PARAMS)]
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(80 + BPATTR_MIN_BASE_FEE)]

    /* Compute PayloadId with version v = (x20 >> 8) & 0xff */
    lsr     x22, x20, #8
    and     x22, x22, #0xff
    add     x0, sp, #272
    add     x1, sp, #240
    add     x2, sp, #80
    mov     x3, x22
    bl      SYM(mako_pattr_payload_id)
    cbnz    x0, .Lpfz_fail

    /* Version byte matches exactly */
    ldrb    w0, [sp, #272]
    cmp     x0, x22
    b.ne    .Lpfz_fail

    /* Different version byte produces identical bytes 1..7 and flipped byte 0 */
    eor     x23, x22, #1
    add     x0, sp, #280
    add     x1, sp, #240
    add     x2, sp, #80
    mov     x3, x23
    bl      SYM(mako_pattr_payload_id)
    cbnz    x0, .Lpfz_fail
    ldrb    w0, [sp, #280]
    cmp     x0, x23
    b.ne    .Lpfz_fail
    add     x0, sp, #273
    add     x1, sp, #281
    mov     x2, #7
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lpfz_fail

    /* Jovian extraData round-trip against mako_header_decode_jovian_extra */
    mov     x0, #(BPATTR_F_HAS_EIP1559 | BPATTR_F_HAS_MIN_BF)
    str     x0, [sp, #(80 + BPATTR_FLAGS)]
    add     x0, sp, #288
    add     x1, sp, #80
    mov     x2, #50
    mov     x3, #6
    bl      SYM(mako_pattr_jovian_extra_data)
    cmp     x0, #17
    b.ne    .Lpfz_fail

    add     x0, sp, #308            /* out denom (u32) */
    add     x1, sp, #312            /* out elast (u32) */
    add     x2, sp, #272            /* out min_bf (8-byte aligned) */
    add     x3, sp, #288
    mov     x4, #17
    bl      SYM(mako_header_decode_jovian_extra)
    cbnz    x0, .Lpfz_fail
    ldr     x0, [sp, #272]
    ldr     x1, [sp, #(80 + BPATTR_MIN_BASE_FEE)]
    cmp     x0, x1
    b.ne    .Lpfz_fail

    sub     x19, x19, #1
    b       .Lpfz_loop

.Lpfz_ok:
    mov     x0, #0
    b       .Lpfz_exit
.Lpfz_fail:
    mov     x0, #1
.Lpfz_exit:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_payload_id_fuzz
