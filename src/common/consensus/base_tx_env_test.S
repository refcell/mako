/* Unit, spec-vector, and seeded fuzz tests for src/common/consensus/base_tx_env.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.align 3
.Laddr_sender:
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa
    .byte 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05
.Laddr_payer:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb2
.Laddr_target:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xdd
.Laddr_k1:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
.Laddr_zero:
    .space 20
.Lmeta_bytes:
    .byte 0xde, 0xad, 0xbe, 0xef
/* Canonical RLP of 1-Call phase: 0xd8 || [0x94||20B, 0x80, 0x80] (1 + 24 = 25B). */
.Lsingle_call_phase:
    .byte 0xd8, 0xd7, 0x94
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xdd
    .byte 0x80, 0x80
/* Reserved AccountChange type 0x00: rlp([0x00]) = 0xc1 0x80. */
.Lbad_ac_zero:
    .byte 0xc1, 0x80
/* Non-canonical 20B zero payer: 0x94 || 20 * 0x00. */
.Lbad_payer_zero20:
    .byte 0x94
    .space 20
/* Malformed 1B non-zero payer: 0x01. */
.Lbad_payer_one:
    .byte 0x01
/* Non-canonical trailing byte after outer list. */
.Lgood_sig65_v27:
    .space 64, 0x42
    .byte 27
.Lgood_sig65_v28:
    .space 64, 0x42
    .byte 28
.Lbad_sig65_v0:
    .space 64, 0x42
    .byte 0
.Lbad_sig65_v29:
    .space 64, 0x42
    .byte 29

.text

/* u64 mako_test_base_tx_env_vectors(void) -> 0 on pass. */
FN_BEGIN mako_test_base_tx_env_vectors
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Allocate 2048B scratch frame:
     * +0:    MakoBaseTx tx_in (288B)
     * +288:  MakoBaseTx tx_out (288B)
     * +576:  u8 enc[512]
     * +1088: u8 scratch[512]
     * +1600: u8 named_auth[96], ac_buf[48], h1[32], h2[32], h3[32], tmp[128]
     */
    sub     sp, sp, #2048
    add     x22, sp, #1800          /* temp base: +0(w),+16(cur),+32(lo),+40(hi),+56(tmp) */

    /* 1. u128 RLP roundtrip + overflow check (>16B rejected). */
    add     x0, sp, #576
    mov     x1, #64
    stp     x0, x1, [x22, #0]
    mov     x0, x22
    movz    x1, #0xbeef
    movk    x1, #0xdead, lsl #16
    movz    x2, #0x1234
    movk    x2, #0x5678, lsl #48
    bl      SYM(mako_btx_w_u128)
    cbnz    x0, .Lfail

    add     x0, sp, #576
    ldr     x2, [x22, #8]
    mov     x1, #64
    sub     x1, x1, x2
    stp     x0, x1, [x22, #16]
    add     x0, x22, #32
    add     x1, x22, #40
    add     x2, x22, #16
    bl      SYM(mako_btx_decode_u128)
    cbnz    x0, .Lfail
    ldr     x0, [x22, #32]
    movz    x1, #0xbeef
    movk    x1, #0xdead, lsl #16
    cmp     x0, x1
    b.ne    .Lfail
    ldr     x0, [x22, #40]
    movz    x1, #0x1234
    movk    x1, #0x5678, lsl #48
    cmp     x0, x1
    b.ne    .Lfail
    ldr     x0, [x22, #24]
    cbnz    x0, .Lfail

    /* 17-byte U256 must fail decode_u128 with OVERFLOW. */
    add     x0, sp, #576
    mov     x1, #64
    stp     x0, x1, [x22, #0]
    stp     xzr, xzr, [x22, #56]
    mov     x2, #1
    stp     x2, xzr, [x22, #72]
    mov     x0, x22
    add     x1, x22, #56
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Lfail
    add     x0, sp, #576
    ldr     x2, [x22, #8]
    mov     x1, #64
    sub     x1, x1, x2
    stp     x0, x1, [x22, #16]
    add     x0, x22, #32
    add     x1, x22, #40
    add     x2, x22, #16
    bl      SYM(mako_btx_decode_u128)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lfail

    /* 2. Payer wire format: NONE -> 0x80, OPEN -> 0x00, NAMED -> 20B, zero20 -> err. */
    add     x0, sp, #576
    mov     x1, #64
    stp     x0, x1, [x22, #0]
    mov     x0, x22
    mov     x1, #MAKO_BTX_PAYER_NONE
    mov     x2, #0
    bl      SYM(mako_btx_w_payer)
    cbnz    x0, .Lfail
    ldrb    w0, [sp, #576]
    cmp     w0, #0x80
    b.ne    .Lfail

    add     x0, sp, #1800
    mov     x1, #MAKO_BTX_PAYER_OPEN
    mov     x2, #0
    bl      SYM(mako_btx_w_payer)
    cbnz    x0, .Lfail
    ldrb    w0, [sp, #577]
    cbnz    w0, .Lfail

    add     x0, sp, #1800
    mov     x1, #MAKO_BTX_PAYER_NAMED
    ADR_PAGE(x2, .Laddr_zero)
    ADD_PAGEOFF(x2, .Laddr_zero)
    bl      SYM(mako_btx_w_payer)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    add     x0, sp, #1800
    mov     x1, #MAKO_BTX_PAYER_NAMED
    ADR_PAGE(x2, .Laddr_payer)
    ADD_PAGEOFF(x2, .Laddr_payer)
    bl      SYM(mako_btx_w_payer)
    cbnz    x0, .Lfail

    /* Decode back NONE, OPEN, NAMED. */
    add     x0, sp, #576
    mov     x1, #23                 /* 1 + 1 + 21 */
    stp     x0, x1, [x22, #16]
    add     x0, x22, #32
    add     x1, x22, #56
    add     x2, x22, #16
    bl      SYM(mako_btx_decode_payer)
    cbnz    x0, .Lfail
    ldr     x0, [x22, #32]
    cmp     x0, #MAKO_BTX_PAYER_NONE
    b.ne    .Lfail

    add     x0, x22, #32
    add     x1, x22, #56
    add     x2, x22, #16
    bl      SYM(mako_btx_decode_payer)
    cbnz    x0, .Lfail
    ldr     x0, [x22, #32]
    cmp     x0, #MAKO_BTX_PAYER_OPEN
    b.ne    .Lfail

    add     x0, x22, #32
    add     x1, x22, #56
    add     x2, x22, #16
    bl      SYM(mako_btx_decode_payer)
    cbnz    x0, .Lfail
    ldr     x0, [x22, #32]
    cmp     x0, #MAKO_BTX_PAYER_NAMED
    b.ne    .Lfail
    add     x0, x22, #56
    ADR_PAGE(x1, .Laddr_payer)
    ADD_PAGEOFF(x1, .Laddr_payer)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* Reject 20B zero payer (RLP_CANON) and [0x01] payer (INVALID). */
    ADR_PAGE(x0, .Lbad_payer_zero20)
    ADD_PAGEOFF(x0, .Lbad_payer_zero20)
    mov     x1, #21
    stp     x0, x1, [x22, #16]
    add     x0, x22, #32
    add     x1, x22, #56
    add     x2, x22, #16
    bl      SYM(mako_btx_decode_payer)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lfail

    ADR_PAGE(x0, .Lbad_payer_one)
    ADD_PAGEOFF(x0, .Lbad_payer_one)
    mov     x1, #1
    stp     x0, x1, [x22, #16]
    add     x0, x22, #32
    add     x1, x22, #56
    add     x2, x22, #16
    bl      SYM(mako_btx_decode_payer)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 3. AccountChanges validator: 0 entries -> 0, 1 delegation -> 1, 2 -> err, 0x00 -> err. */
    mov     x0, sp
    mov     x1, #0
    bl      SYM(mako_btx_validate_acct_changes)
    cbnz    x0, .Lfail

    add     x0, sp, #1696           /* ac_buf (48B) */
    mov     x1, #48
    ADR_PAGE(x2, .Laddr_target)
    ADD_PAGEOFF(x2, .Laddr_target)
    bl      SYM(mako_btx_acct_change_encode)
    cmp     x0, #23
    b.ne    .Lfail
    add     x0, sp, #1696
    mov     x1, #23
    bl      SYM(mako_btx_validate_acct_changes)
    cmp     x0, #1
    b.ne    .Lfail

    /* Duplicate entry (46B) rejected with INVALID. */
    add     x0, sp, #1719
    add     x1, sp, #1696
    mov     x2, #23
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #1696
    mov     x1, #46
    bl      SYM(mako_btx_validate_acct_changes)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    ADR_PAGE(x0, .Lbad_ac_zero)
    ADD_PAGEOFF(x0, .Lbad_ac_zero)
    mov     x1, #2
    bl      SYM(mako_btx_validate_acct_changes)
    tbnz    x0, #63, .Lac_bad_ok
    b       .Lfail
.Lac_bad_ok:

    /* 4. Calls validator: 1 phase with 1 Call -> 1; 1025 empty phases -> INVALID. */
    ADR_PAGE(x0, .Lsingle_call_phase)
    ADD_PAGEOFF(x0, .Lsingle_call_phase)
    mov     x1, #25
    bl      SYM(mako_btx_validate_calls)
    cmp     x0, #1
    b.ne    .Lfail

    /* Fill 1025 bytes of 0xc0 (empty phase lists) in enc+scratch (1024+1). */
    add     x0, sp, #576
    mov     x1, #1025
    mov     w2, #0xc0
.Lfill_1025:
    sub     x1, x1, #1
    strb    w2, [x0, x1]
    cbnz    x1, .Lfill_1025
    add     x0, sp, #576
    mov     x1, #1024
    bl      SYM(mako_btx_validate_calls)
    cmp     x0, #1024
    b.ne    .Lfail
    add     x0, sp, #576
    mov     x1, #1025
    bl      SYM(mako_btx_validate_calls)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 5. Full SignedBaseTx encode -> decode -> metered_payload -> signing hashes -> checks. */
    mov     x0, sp
    mov     x1, #BTX_SIZE
    bl      SYM(mako_bytes_zero)

    movz    x0, #8453
    str     x0, [sp, #BTX_CHAIN_ID]
    mov     x0, #7
    str     x0, [sp, #BTX_NONCE_SEQ]
    movz    x0, #1000
    str     x0, [sp, #BTX_VALID_AFTER]
    movz    x0, #2000
    str     x0, [sp, #BTX_VALID_BEFORE]
    movz    x0, #21000
    str     x0, [sp, #BTX_GAS_LIMIT]
    mov     x0, #1                  /* Named sender */
    str     x0, [sp, #BTX_HAS_SENDER]
    mov     x0, #MAKO_BTX_PAYER_NAMED
    str     x0, [sp, #BTX_PAYER_MODE]
    mov     x0, #42
    str     x0, [sp, #BTX_NONCE_KEY]
    mov     x0, #100
    str     x0, [sp, #BTX_MAX_PRIO_LO]
    mov     x0, #1
    str     x0, [sp, #BTX_MAX_PRIO_HI]
    mov     x0, #500
    str     x0, [sp, #BTX_MAX_FEE_LO]
    mov     x0, #1
    str     x0, [sp, #BTX_MAX_FEE_HI]

    add     x0, sp, #BTX_SENDER
    ADR_PAGE(x1, .Laddr_sender)
    ADD_PAGEOFF(x1, .Laddr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #BTX_PAYER
    ADR_PAGE(x1, .Laddr_payer)
    ADD_PAGEOFF(x1, .Laddr_payer)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)

    /* acct_changes = 1 delegation (23B), calls = 1 phase (25B), metadata = 4B. */
    add     x0, sp, #1696
    mov     x1, #23
    stp     x0, x1, [sp, #BTX_ACCT_CHANGES]
    ADR_PAGE(x0, .Lsingle_call_phase)
    ADD_PAGEOFF(x0, .Lsingle_call_phase)
    mov     x1, #25
    stp     x0, x1, [sp, #BTX_CALLS]
    ADR_PAGE(x0, .Lmeta_bytes)
    ADD_PAGEOFF(x0, .Lmeta_bytes)
    mov     x1, #4
    stp     x0, x1, [sp, #BTX_METADATA]

    /* Build named_auth = address(1)(20B) || sig65_v27(65B) = 85B at [sp,#1600]. */
    add     x0, sp, #1600
    ADR_PAGE(x1, .Laddr_k1)
    ADD_PAGEOFF(x1, .Laddr_k1)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #1620
    ADR_PAGE(x1, .Lgood_sig65_v27)
    ADD_PAGEOFF(x1, .Lgood_sig65_v27)
    mov     x2, #65
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #1600
    mov     x1, #MAKO_BTX_NAMED_K1_LEN
    stp     x0, x1, [sp, #BTX_SENDER_AUTH]
    stp     x0, x1, [sp, #BTX_PAYER_AUTH]

    /* Encode signed envelope. */
    add     x0, sp, #576
    mov     x1, #512
    mov     x2, sp
    add     x3, sp, #1088
    mov     x4, #512
    bl      SYM(mako_btx_encode_signed)
    tbnz    x0, #63, .Lfail
    mov     x19, x0                 /* encoded_len */
    ldrb    w1, [sp, #576]
    cmp     w1, #MAKO_TX_BASE_AA
    b.ne    .Lfail

    /* Decode back into tx_out at [sp,#288]. */
    add     x0, sp, #288
    add     x1, sp, #576
    mov     x2, x19
    bl      SYM(mako_btx_decode_signed)
    cbnz    x0, .Lfail

    /* Verify decoded fields, metered_payload length = (1+23)+(1+25)+(1+4) = 55B. */
    ldr     x0, [sp, #(288 + BTX_CHAIN_ID)]
    movz    x1, #8453
    cmp     x0, x1
    b.ne    .Lfail
    ldr     x0, [sp, #(288 + BTX_ACCT_CHG_COUNT)]
    cmp     x0, #1
    b.ne    .Lfail
    ldr     x0, [sp, #(288 + BTX_CALL_PHASES)]
    cmp     x0, #1
    b.ne    .Lfail
    ldr     x0, [sp, #(288 + BTX_METERED_PAYLOAD + SLICE_LEN)]
    cmp     x0, #55
    b.ne    .Lfail

    /* Trailing byte after envelope rejected with RLP_CANON. */
    add     x0, sp, #576
    strb    wzr, [x0, x19]
    add     x0, sp, #288
    add     x1, sp, #576
    add     x2, x19, #1
    bl      SYM(mako_btx_decode_signed)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Lfail

    /* Re-decode clean tx_out for admission, structure, and domain hashes. */
    add     x0, sp, #288
    add     x1, sp, #576
    mov     x2, x19
    bl      SYM(mako_btx_decode_signed)
    cbnz    x0, .Lfail

    /* 6. Domain signing hashes (SENDER, PAYER, REPLAY_ID) must all succeed & differ. */
    add     x0, sp, #1744           /* h1 */
    mov     x1, #MAKO_BTX_DOMAIN_SENDER
    add     x2, sp, #288
    mov     x3, #0
    add     x4, sp, #1088
    mov     x5, #512
    bl      SYM(mako_btx_signing_hash)
    cbnz    x0, .Lfail

    add     x0, sp, #1776           /* h2 */
    mov     x1, #MAKO_BTX_DOMAIN_PAYER
    add     x2, sp, #288
    ADR_PAGE(x3, .Laddr_sender)
    ADD_PAGEOFF(x3, .Laddr_sender)
    add     x4, sp, #1088
    mov     x5, #512
    bl      SYM(mako_btx_signing_hash)
    cbnz    x0, .Lfail

    add     x0, sp, #1904           /* h3 */
    mov     x1, #MAKO_BTX_DOMAIN_REPLAY_ID
    add     x2, sp, #288
    ADR_PAGE(x3, .Laddr_sender)
    ADD_PAGEOFF(x3, .Laddr_sender)
    add     x4, sp, #1088
    mov     x5, #512
    bl      SYM(mako_btx_signing_hash)
    cbnz    x0, .Lfail

    add     x0, sp, #1744
    add     x1, sp, #1776
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lfail
    add     x0, sp, #1744
    add     x1, sp, #1904
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbnz    x0, .Lfail

    /* PAYER domain with NULL resolved_sender rejected. */
    add     x0, sp, #1776
    mov     x1, #MAKO_BTX_DOMAIN_PAYER
    add     x2, sp, #288
    mov     x3, #0
    add     x4, sp, #1088
    mov     x5, #512
    bl      SYM(mako_btx_signing_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 7. validate_admission (all 5 outcomes) & validate_structure & strict_v. */
    add     x0, sp, #288
    movz    x1, #8453
    bl      SYM(mako_btx_validate_admission)
    cbnz    x0, .Lfail

    add     x0, sp, #288
    movz    x1, #0x4a34
    movk    x1, #0x0001, lsl #16
    bl      SYM(mako_btx_validate_admission)
    cmp     x0, #MAKO_BTX_STATIC_CHAIN_ID
    b.ne    .Lfail

    /* Tip > cap via high u128 limb. */
    mov     x2, #2
    str     x2, [sp, #(288 + BTX_MAX_PRIO_HI)]
    add     x0, sp, #288
    movz    x1, #8453
    bl      SYM(mako_btx_validate_admission)
    cmp     x0, #MAKO_BTX_STATIC_TIP_GT_CAP
    b.ne    .Lfail
    mov     x2, #1
    str     x2, [sp, #(288 + BTX_MAX_PRIO_HI)]

    /* Zero gas_limit. */
    str     xzr, [sp, #(288 + BTX_GAS_LIMIT)]
    add     x0, sp, #288
    movz    x1, #8453
    bl      SYM(mako_btx_validate_admission)
    cmp     x0, #MAKO_BTX_STATIC_ZERO_GAS
    b.ne    .Lfail
    movz    x2, #21000
    str     x2, [sp, #(288 + BTX_GAS_LIMIT)]

    /* Zero max_fee (with zero max_prio so tip<=cap). */
    stp     xzr, xzr, [sp, #(288 + BTX_MAX_PRIO_LO)]
    stp     xzr, xzr, [sp, #(288 + BTX_MAX_FEE_LO)]
    add     x0, sp, #288
    movz    x1, #8453
    bl      SYM(mako_btx_validate_admission)
    cmp     x0, #MAKO_BTX_STATIC_ZERO_FEE
    b.ne    .Lfail

    /* Structure: valid named sender + named payer. */
    add     x0, sp, #288
    bl      SYM(mako_btx_validate_structure)
    cbnz    x0, .Lfail

    /* Bad phase count (>1024). */
    mov     x2, #1025
    str     x2, [sp, #(288 + BTX_CALL_PHASES)]
    add     x0, sp, #288
    bl      SYM(mako_btx_validate_structure)
    cmp     x0, #MAKO_BTX_STRUCT_TOO_MANY_PHASES
    b.ne    .Lfail
    mov     x2, #1
    str     x2, [sp, #(288 + BTX_CALL_PHASES)]

    /* Strict v check: 27/28 -> 1, 0/29/wrong len -> 0. */
    ADR_PAGE(x0, .Lgood_sig65_v27)
    ADD_PAGEOFF(x0, .Lgood_sig65_v27)
    mov     x1, #65
    bl      SYM(mako_btx_k1_sig_has_strict_v)
    cmp     x0, #1
    b.ne    .Lfail
    ADR_PAGE(x0, .Lgood_sig65_v28)
    ADD_PAGEOFF(x0, .Lgood_sig65_v28)
    mov     x1, #65
    bl      SYM(mako_btx_k1_sig_has_strict_v)
    cmp     x0, #1
    b.ne    .Lfail
    ADR_PAGE(x0, .Lbad_sig65_v0)
    ADD_PAGEOFF(x0, .Lbad_sig65_v0)
    mov     x1, #65
    bl      SYM(mako_btx_k1_sig_has_strict_v)
    cbnz    x0, .Lfail
    ADR_PAGE(x0, .Lbad_sig65_v29)
    ADD_PAGEOFF(x0, .Lbad_sig65_v29)
    mov     x1, #65
    bl      SYM(mako_btx_k1_sig_has_strict_v)
    cbnz    x0, .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    add     sp, sp, #2048
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_base_tx_env_vectors

/* u64 mako_test_base_tx_env_fuzz(void) -> 0 on pass.
 * 64-iteration seeded fuzz: encode -> decode -> re-encode byte-for-byte identity
 * across EOA/Named senders, Self/Open/Named payers, and random u128 fees. */
FN_BEGIN mako_test_base_tx_env_fuzz
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #2048
    /* +0: prng(32B), +32: tx_in(288B), +320: tx_out(288B),
     * +608: enc1(512B), +1120: enc2(512B), +1632: scratch(416B) */
    mov     x0, sp
    movz    x1, #0x7979
    movk    x1, #0xba5e, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Lfuzz_loop:
    cmp     x19, #64
    b.hs    .Lfuzz_ok

    add     x0, sp, #32
    mov     x1, #BTX_SIZE
    bl      SYM(mako_bytes_zero)

    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(32 + BTX_CHAIN_ID)]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(32 + BTX_NONCE_SEQ)]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(32 + BTX_VALID_AFTER)]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(32 + BTX_VALID_BEFORE)]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    orr     x0, x0, #1
    str     x0, [sp, #(32 + BTX_GAS_LIMIT)]

    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x1, x0, #1
    str     x1, [sp, #(32 + BTX_HAS_SENDER)]
    lsr     x2, x0, #1
    mov     x3, #3
    udiv    x4, x2, x3
    msub    x2, x4, x3, x2          /* payer_mode in 0..2 */
    str     x2, [sp, #(32 + BTX_PAYER_MODE)]

    /* Populate non-zero sender & payer addresses + random u128 fees. */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    orr     x0, x0, #1
    str     x0, [sp, #(32 + BTX_SENDER)]
    str     x0, [sp, #(32 + BTX_PAYER)]
    str     x0, [sp, #(32 + BTX_NONCE_KEY)]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(32 + BTX_MAX_PRIO_LO)]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(32 + BTX_MAX_FEE_LO)]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(32 + BTX_MAX_PRIO_HI)]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(32 + BTX_MAX_FEE_HI)]

    /* Use 1 valid call phase on odd iterations, 0 on even. */
    tst     x19, #1
    b.eq    .Lfuzz_no_calls
    ADR_PAGE(x0, .Lsingle_call_phase)
    ADD_PAGEOFF(x0, .Lsingle_call_phase)
    mov     x1, #25
    stp     x0, x1, [sp, #(32 + BTX_CALLS)]
.Lfuzz_no_calls:
    ADR_PAGE(x0, .Lgood_sig65_v27)
    ADD_PAGEOFF(x0, .Lgood_sig65_v27)
    mov     x1, #65
    stp     x0, x1, [sp, #(32 + BTX_SENDER_AUTH)]

    /* Encode -> Decode -> Re-encode must match byte-for-byte. */
    add     x0, sp, #608
    mov     x1, #512
    add     x2, sp, #32
    add     x3, sp, #1632
    mov     x4, #416
    bl      SYM(mako_btx_encode_signed)
    tbnz    x0, #63, .Lfuzz_fail
    mov     x20, x0

    add     x0, sp, #320
    add     x1, sp, #608
    mov     x2, x20
    bl      SYM(mako_btx_decode_signed)
    cbnz    x0, .Lfuzz_fail

    add     x0, sp, #1120
    mov     x1, #512
    add     x2, sp, #320
    add     x3, sp, #1632
    mov     x4, #416
    bl      SYM(mako_btx_encode_signed)
    cmp     x0, x20
    b.ne    .Lfuzz_fail

    add     x0, sp, #608
    add     x1, sp, #1120
    mov     x2, x20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfuzz_fail

    add     x19, x19, #1
    b       .Lfuzz_loop
.Lfuzz_ok:
    mov     x0, #0
    b       .Lfuzz_done
.Lfuzz_fail:
    mov     x0, #1
.Lfuzz_done:
    add     sp, sp, #2048
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_base_tx_env_fuzz
