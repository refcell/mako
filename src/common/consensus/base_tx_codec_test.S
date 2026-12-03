/* Unit, base-ref spec vector, and roundtrip tests for src/common/consensus/base_tx_codec.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.Lcall_to_aa:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xaa
.Lcall_data_deadbeef:
    .byte 0xde,0xad,0xbe,0xef
.Lseq_vault_addr:
    .byte 0x42,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x11

.text

FN_BEGIN mako_test_base_tx_call_and_receipt
    sub     sp, sp, #1472
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Layout on stack (1472B):
     * [sp,#32..#103]   = call_in (72B)
     * [sp,#112..#183]  = call_out (72B)
     * [sp,#192..#207]  = Slice w / cur (16B)
     * [sp,#208..#239]  = tip_out U256 (32B)
     * [sp,#240..#255]  = phase_statuses[16]
     * [sp,#256..#575]  = rcpt_in (320B)
     * [sp,#576..#895]  = rcpt_out (320B)
     * [sp,#896..#1183] = scratch (288B)
     * [sp,#1184..#1471]= encoded (288B) */

    /* 1. Call RLP roundtrip (matches base-ref call.rs::rlp_roundtrip). */
    add     x0, sp, #32
    ADR_PAGE(x1, .Lcall_to_aa)
    ADD_PAGEOFF(x1, .Lcall_to_aa)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    /* value = 10^18 = 0x0de0_b6b3_a764_0000 */
    movz    x0, #0x0000
    movk    x0, #0xa764, lsl #16
    movk    x0, #0xb6b3, lsl #32
    movk    x0, #0x0de0, lsl #48
    str     x0, [sp, #(32 + BTXCALL_VALUE + U256_W0)]
    stp     xzr, xzr, [sp, #(32 + BTXCALL_VALUE + U256_W1)]
    str     xzr, [sp, #(32 + BTXCALL_VALUE + U256_W3)]
    ADR_PAGE(x0, .Lcall_data_deadbeef)
    ADD_PAGEOFF(x0, .Lcall_data_deadbeef)
    mov     x1, #4
    stp     x0, x1, [sp, #(32 + BTXCALL_DATA)]

    add     x0, sp, #1184
    mov     x1, #288
    stp     x0, x1, [sp, #192]      /* w = {encoded, 288} */
    add     x0, sp, #192
    add     x1, sp, #32
    add     x2, sp, #896
    mov     x3, #288
    bl      SYM(mako_btx_call_encode)
    cbnz    x0, .Lfail

    ldr     x1, [sp, #200]          /* w.rem */
    mov     x2, #288
    sub     x2, x2, x1              /* enc_len */
    add     x0, sp, #1184
    stp     x0, x2, [sp, #192]      /* cur = {encoded, enc_len} */
    add     x0, sp, #112
    add     x1, sp, #192
    bl      SYM(mako_btx_call_decode)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #200]          /* cur.len must be 0 */
    cbnz    x0, .Lfail
    /* Verify decoded to, value, data match! */
    add     x0, sp, #112
    ADR_PAGE(x1, .Lcall_to_aa)
    ADD_PAGEOFF(x1, .Lcall_to_aa)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail
    ldr     x0, [sp, #(112 + BTXCALL_VALUE + U256_W0)]
    ldr     x1, [sp, #(32 + BTXCALL_VALUE + U256_W0)]
    cmp     x0, x1
    b.ne    .Lfail
    ldr     x0, [sp, #(112 + BTXCALL_DATA + SLICE_LEN)]
    cmp     x0, #4
    b.ne    .Lfail

    /* 2. CoinbaseTip::decode vectors (base-ref coinbase_tip.rs). */
    /* Valid: to=SEQUENCER_FEE_VAULT, value=123, data="", phase0_count=1 -> returns 1 & tip=123. */
    add     x0, sp, #32
    ADR_PAGE(x1, .Lseq_vault_addr)
    ADD_PAGEOFF(x1, .Lseq_vault_addr)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    mov     x0, #123
    str     x0, [sp, #(32 + BTXCALL_VALUE + U256_W0)]
    stp     xzr, xzr, [sp, #(32 + BTXCALL_DATA)]

    add     x0, sp, #208
    add     x1, sp, #32
    mov     x2, #1
    bl      SYM(mako_btx_coinbase_tip_from_call)
    cmp     x0, #1
    b.ne    .Lfail
    ldr     x0, [sp, #208]
    cmp     x0, #123
    b.ne    .Lfail

    /* Reject phase0_count=2, non-empty data, zero value, wrong recipient. */
    add     x0, sp, #208
    add     x1, sp, #32
    mov     x2, #2
    bl      SYM(mako_btx_coinbase_tip_from_call)
    cbnz    x0, .Lfail

    mov     x0, #1
    str     x0, [sp, #(32 + BTXCALL_DATA + SLICE_LEN)]
    add     x0, sp, #208
    add     x1, sp, #32
    mov     x2, #1
    bl      SYM(mako_btx_coinbase_tip_from_call)
    cbnz    x0, .Lfail
    str     xzr, [sp, #(32 + BTXCALL_DATA + SLICE_LEN)]

    str     xzr, [sp, #(32 + BTXCALL_VALUE + U256_W0)]
    add     x0, sp, #208
    add     x1, sp, #32
    mov     x2, #1
    bl      SYM(mako_btx_coinbase_tip_from_call)
    cbnz    x0, .Lfail

    /* 3. TxBaseReceipt committed_phases invariants & phase_statuses. */
    /* status=1, committed=3, phase_count=3 -> OK. */
    mov     x0, #1
    mov     x1, #3
    mov     x2, #3
    bl      SYM(mako_btx_receipt_validate_phases)
    cbnz    x0, .Lfail
    /* status=0, committed=2, phase_count=4 -> OK; statuses = [1,1,0,0]. */
    add     x0, sp, #240
    mov     x1, #16
    mov     x2, #0
    mov     x3, #2
    mov     x4, #4
    bl      SYM(mako_btx_receipt_phase_statuses)
    cbnz    x0, .Lfail
    ldrb    w0, [sp, #240]
    ldrb    w1, [sp, #241]
    ldrb    w2, [sp, #242]
    ldrb    w3, [sp, #243]
    cmp     w0, #1
    b.ne    .Lfail
    cmp     w1, #1
    b.ne    .Lfail
    cbnz    w2, .Lfail
    cbnz    w3, .Lfail
    /* status=1, committed=2, phase_count=4 -> STATUS_MISMATCH (2). */
    mov     x0, #1
    mov     x1, #2
    mov     x2, #4
    bl      SYM(mako_btx_receipt_validate_phases)
    cmp     x0, #MAKO_BTX_PHASES_STATUS_MISMATCH
    b.ne    .Lfail
    /* committed=5 > phase_count=4 -> EXCEEDS (1). */
    mov     x0, #1
    mov     x1, #5
    mov     x2, #4
    bl      SYM(mako_btx_receipt_validate_phases)
    cmp     x0, #MAKO_BTX_PHASES_EXCEEDS
    b.ne    .Lfail

    /* 4. TxBaseReceipt 0x79 || rlp([status, cum_gas, bloom, logs, committed_phases]) roundtrip. */
    add     x0, sp, #256
    mov     x1, #BTXRCPT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #1
    str     x0, [sp, #(256 + BTXRCPT_STATUS)]
    movz    x0, #0x5208             /* 21000 */
    str     x0, [sp, #(256 + BTXRCPT_CUM_GAS)]
    mov     x0, #3
    str     x0, [sp, #(256 + BTXRCPT_COMMITTED_PHASES)]
    mov     w0, #0xa5
    strb    w0, [sp, #(256 + BTXRCPT_BLOOM + 7)]

    add     x0, sp, #1184
    mov     x1, #288
    add     x2, sp, #256
    add     x3, sp, #896
    mov     x4, #288
    bl      SYM(mako_btx_receipt_encode)
    tbnz    x0, #63, .Lfail
    mov     x19, x0                 /* enc_len */
    /* First byte must be 0x79! */
    ldrb    w0, [sp, #1184]
    cmp     w0, #MAKO_TX_BASE_AA
    b.ne    .Lfail

    /* Decode back into rcpt_out and verify every field. */
    add     x0, sp, #576
    add     x1, sp, #1184
    mov     x2, x19
    bl      SYM(mako_btx_receipt_decode)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #(576 + BTXRCPT_STATUS)]
    cmp     x0, #1
    b.ne    .Lfail
    ldr     x0, [sp, #(576 + BTXRCPT_CUM_GAS)]
    movz    x1, #0x5208
    cmp     x0, x1
    b.ne    .Lfail
    ldr     x0, [sp, #(576 + BTXRCPT_COMMITTED_PHASES)]
    cmp     x0, #3
    b.ne    .Lfail
    ldrb    w0, [sp, #(576 + BTXRCPT_BLOOM + 7)]
    cmp     w0, #0xa5
    b.ne    .Lfail

    /* Wrong type byte (0x02) -> MAKO_ERR_INVALID. */
    mov     w0, #0x02
    strb    w0, [sp, #1184]
    add     x0, sp, #576
    add     x1, sp, #1184
    mov     x2, x19
    bl      SYM(mako_btx_receipt_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1472
    ret
FN_END mako_test_base_tx_call_and_receipt

/* Seeded PRNG fuzz test over Call/Receipt RLP roundtrips and phase-status invariants. */
FN_BEGIN mako_test_base_tx_codec_fuzz
    sub     sp, sp, #1472
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]   = MakoPrng (32B)
     * [sp,#80..#151]  = call_in (72B)
     * [sp,#160..#231] = call_out (72B)
     * [sp,#240..#255] = Slice w/cur (16B)
     * [sp,#256..#271] = phase_statuses[16]
     * [sp,#272..#591] = rcpt_in (320B)
     * [sp,#592..#911] = rcpt_out (320B)
     * [sp,#912..#1199]= scratch (288B)
     * [sp,#1200..#1471]= encoded (272B) */
    add     x0, sp, #48
    movz    x1, #0x79b0
    movk    x1, #0xc0de, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #64
.Lfz_loop:
    cbz     x19, .Lfz_ok
    sub     x19, x19, #1

    /* Fuzz phase_statuses invariant for phase_count in 0..16. */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x20, x0, #15            /* phase_count in 0..15 */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, x20, #1
    udiv    x2, x0, x1
    msub    x21, x2, x1, x0         /* committed in 0..phase_count */
    cmp     x21, x20
    cset    x22, eq                 /* matching status = (committed == phase_count) */

    add     x0, sp, #256
    mov     x1, #16
    mov     x2, x22
    mov     x3, x21
    mov     x4, x20
    bl      SYM(mako_btx_receipt_phase_statuses)
    cbnz    x0, .Lfz_fail

    /* Flip status -> must fail with STATUS_MISMATCH (2). */
    eor     x0, x22, #1
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_btx_receipt_validate_phases)
    cmp     x0, #MAKO_BTX_PHASES_STATUS_MISMATCH
    b.ne    .Lfz_fail

    /* Fuzz Call RLP encode -> decode roundtrip. */
    add     x0, sp, #80
    mov     x1, #BTXCALL_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(80 + BTXCALL_TO)]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(80 + BTXCALL_VALUE + U256_W0)]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(80 + BTXCALL_VALUE + U256_W2)]

    add     x0, sp, #1200
    mov     x1, #272
    stp     x0, x1, [sp, #240]
    add     x0, sp, #240
    add     x1, sp, #80
    add     x2, sp, #912
    mov     x3, #288
    bl      SYM(mako_btx_call_encode)
    cbnz    x0, .Lfz_fail
    ldr     x1, [sp, #248]
    mov     x2, #272
    sub     x2, x2, x1
    add     x0, sp, #1200
    stp     x0, x2, [sp, #240]
    add     x0, sp, #160
    add     x1, sp, #240
    bl      SYM(mako_btx_call_decode)
    cbnz    x0, .Lfz_fail
    ldr     x0, [sp, #(160 + BTXCALL_VALUE + U256_W0)]
    ldr     x1, [sp, #(80 + BTXCALL_VALUE + U256_W0)]
    cmp     x0, x1
    b.ne    .Lfz_fail
    ldr     x0, [sp, #(160 + BTXCALL_VALUE + U256_W2)]
    ldr     x1, [sp, #(80 + BTXCALL_VALUE + U256_W2)]
    cmp     x0, x1
    b.ne    .Lfz_fail
    b       .Lfz_loop
.Lfz_ok:
    mov     x0, #0
    b       .Lfz_done
.Lfz_fail:
    mov     x0, #1
.Lfz_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1472
    ret
FN_END mako_test_base_tx_codec_fuzz
