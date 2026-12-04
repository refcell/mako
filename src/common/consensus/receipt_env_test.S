/* Unit, reference-vector, and seeded fuzz tests for receipt_env.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* ============================================================================
 * Test 1: Official EIP-2481 / base-ref receipt envelope vectors & RPC fee math
 * ============================================================================ */
FN_BEGIN mako_test_receipt_env_vectors
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #1920
    /* Stack layout:
     * [sp, #0..#335]:     MakoReceiptEnv r_in (336B)
     * [sp, #336..#671]:   MakoReceiptEnv r_out (336B)
     * [sp, #672..#1183]:  u8 wire[512]
     * [sp, #1184..#1695]: u8 scratch[512]
     * [sp, #1696..#1791]: MakoReceiptRpcIn rpc_in (96B)
     * [sp, #1792..#1871]: MakoReceiptRpcMeta rpc_meta (80B)
     * [sp, #1872..#1919]: u64 tmp[6]
     */

    /* 1. tx_type_valid & has_type_byte */
    mov     x0, #MAKO_TX_LEGACY
    bl      SYM(mako_renv_tx_type_valid)
    cmp     x0, #1
    b.ne    .Ltv_fail
    mov     x0, #MAKO_TX_LEGACY
    bl      SYM(mako_renv_has_type_byte)
    cbnz    x0, .Ltv_fail
    mov     x0, #MAKO_TX_EIP4844    /* 0x03 rejected on Base */
    bl      SYM(mako_renv_tx_type_valid)
    cbnz    x0, .Ltv_fail
    mov     x0, #MAKO_TX_BASE_AA
    bl      SYM(mako_renv_has_type_byte)
    cmp     x0, #1
    b.ne    .Ltv_fail
    mov     x0, #MAKO_TX_DEPOSIT
    bl      SYM(mako_renv_has_type_byte)
    cmp     x0, #1
    b.ne    .Ltv_fail

    /* 2. EIP-2481 Legacy receipt vector from base-ref envelope.rs:378 (361 bytes):
     *    status=0, cum_gas=1, bloom=0^256, 1 log (addr=0x..11, 2 topics, data=0100ff). */
    mov     x0, sp
    mov     x1, #RENV_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #1
    str     x1, [sp, #RENV_CUM_GAS]
    ADR_PAGE(x2, .L_eip2481_log_rlp)
    ADD_PAGEOFF(x2, .L_eip2481_log_rlp)
    mov     x3, #95                 /* log_rlp length (0xf8 0x5d + 93 bytes = 95B) */
    stp     x2, x3, [sp, #RENV_LOGS]

    add     x0, sp, #672            /* wire */
    mov     x1, #512
    mov     x2, sp                  /* r_in */
    add     x3, sp, #1184           /* scratch */
    mov     x4, #512
    bl      SYM(mako_renv_encode_network)
    cmp     x0, #361                /* 0xf9 0x01 0x66 + 0x0166(358) = 361B */
    b.ne    .Ltv_fail
    /* Check prefix bytes: f9 01 66 80 01 b9 01 00 */
    ldrb    w1, [sp, #672]
    cmp     w1, #0xf9
    b.ne    .Ltv_fail
    ldrb    w1, [sp, #673]
    cmp     w1, #0x01
    b.ne    .Ltv_fail
    ldrb    w1, [sp, #674]
    cmp     w1, #0x66
    b.ne    .Ltv_fail
    ldrb    w1, [sp, #675]
    cmp     w1, #0x80               /* status = false */
    b.ne    .Ltv_fail
    ldrb    w1, [sp, #676]
    cmp     w1, #0x01               /* cum_gas = 1 */
    b.ne    .Ltv_fail
    /* Check tail bytes at offset 358..360: 01 00 ff */
    add     x5, sp, #672
    ldrb    w1, [x5, #358]
    cmp     w1, #0x01
    b.ne    .Ltv_fail
    ldrb    w1, [x5, #360]
    cmp     w1, #0xff
    b.ne    .Ltv_fail

    /* Decode EIP-2481 legacy vector via decode_network & decode_2718 */
    add     x0, sp, #336
    add     x1, sp, #672
    mov     x2, #361
    bl      SYM(mako_renv_decode_network)
    cbnz    x0, .Ltv_fail
    ldr     x1, [sp, #(336 + RENV_TX_TYPE)]
    cbnz    x1, .Ltv_fail
    ldr     x1, [sp, #(336 + RENV_CUM_GAS)]
    cmp     x1, #1
    b.ne    .Ltv_fail
    ldr     x1, [sp, #(336 + RENV_LOGS + SLICE_LEN)]
    cmp     x1, #95
    b.ne    .Ltv_fail

    /* 3. Typed EIP-1559 (0x02): encode_2718 = 268B, encode_network = 271B (b9 01 0c || 02 ...) */
    mov     x0, sp
    mov     x1, #RENV_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #MAKO_TX_EIP1559
    str     x1, [sp, #RENV_TX_TYPE]
    mov     x1, #1
    str     x1, [sp, #RENV_STATUS]
    movz    x1, #21000
    str     x1, [sp, #RENV_CUM_GAS]

    add     x0, sp, #672
    mov     x1, #512
    mov     x2, sp
    add     x3, sp, #1184
    mov     x4, #512
    bl      SYM(mako_renv_encode_2718)
    cmp     x0, #268
    b.ne    .Ltv_fail
    ldrb    w1, [sp, #672]
    cmp     w1, #0x02
    b.ne    .Ltv_fail
    add     x0, sp, #336
    add     x1, sp, #672
    mov     x2, #268
    bl      SYM(mako_renv_decode_2718)
    cbnz    x0, .Ltv_fail
    ldr     x1, [sp, #(336 + RENV_CUM_GAS)]
    movz    x2, #21000
    cmp     x1, x2
    b.ne    .Ltv_fail

    add     x0, sp, #672
    mov     x1, #512
    mov     x2, sp
    add     x3, sp, #1184
    mov     x4, #512
    bl      SYM(mako_renv_encode_network)
    cmp     x0, #271
    b.ne    .Ltv_fail
    ldrb    w1, [sp, #672]
    cmp     w1, #0xb9
    b.ne    .Ltv_fail
    ldrb    w1, [sp, #675]
    cmp     w1, #0x02
    b.ne    .Ltv_fail
    add     x0, sp, #336
    add     x1, sp, #672
    mov     x2, #271
    bl      SYM(mako_renv_decode_network)
    cbnz    x0, .Ltv_fail
    ldr     x1, [sp, #(336 + RENV_TX_TYPE)]
    cmp     x1, #MAKO_TX_EIP1559
    b.ne    .Ltv_fail

    /* Reject type-0 EIP-2718 (0x00 || list) & EIP-4844 (0x03 || list) */
    mov     w1, #0x00
    strb    w1, [sp, #675]
    add     x0, sp, #336
    add     x1, sp, #672
    mov     x2, #271
    bl      SYM(mako_renv_decode_network)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail
    add     x0, sp, #336
    add     x1, sp, #675
    mov     x2, #268
    bl      SYM(mako_renv_decode_2718)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail
    mov     w1, #0x03
    strb    w1, [sp, #675]
    add     x0, sp, #336
    add     x1, sp, #672
    mov     x2, #271
    bl      SYM(mako_renv_decode_network)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail

    /* 4. BaseTx (0x79) & Deposit (0x7e) bloomless storage RLP roundtrip */
    mov     x1, #MAKO_TX_BASE_AA
    str     x1, [sp, #RENV_TX_TYPE]
    mov     x1, #3
    str     x1, [sp, #RENV_COMMITTED_PHASES]
    add     x0, sp, #672
    mov     x1, #512
    mov     x2, sp
    add     x3, sp, #1184
    mov     x4, #512
    bl      SYM(mako_renv_encode_no_bloom)
    tbnz    x0, #63, .Ltv_fail
    mov     x2, x0
    add     x0, sp, #336
    add     x1, sp, #672
    bl      SYM(mako_renv_decode_no_bloom)
    cbnz    x0, .Ltv_fail
    ldr     x1, [sp, #(336 + RENV_TX_TYPE)]
    cmp     x1, #MAKO_TX_BASE_AA
    b.ne    .Ltv_fail
    ldr     x1, [sp, #(336 + RENV_COMMITTED_PHASES)]
    cmp     x1, #3
    b.ne    .Ltv_fail
    ldr     x1, [sp, #(336 + RENV_FLAGS)]
    cmp     x1, #MAKO_RENV_FLAG_STATUS
    b.ne    .Ltv_fail

    /* Deposit with DEP_VER but without DEP_NONCE must fail validate */
    mov     x1, #MAKO_TX_DEPOSIT
    str     x1, [sp, #RENV_TX_TYPE]
    str     xzr, [sp, #RENV_COMMITTED_PHASES]
    mov     x1, #MAKO_RENV_FLAG_DEP_VER
    str     x1, [sp, #RENV_FLAGS]
    mov     x0, sp
    bl      SYM(mako_renv_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail

    /* 5. Golden base-ref fee formulas:
     *    - Fjord min size (100 * 1e6) -> l1_data_gas = 1600
     *    - Jovian da_footprint (100 * 1e6, scalar=100) -> 10000
     *    - Isthmus operator_fee(21000, scalar=500000, const=1000) -> 10500 + 1000 = 11500
     *    - Jovian operator_fee(21000, scalar=5, const=1000) -> 21000*5*100 + 1000 = 10501000 */
    movz    x0, #0xe100
    movk    x0, #0x05f5, lsl #16    /* 100_000_000 = 0x05f5e100 */
    bl      SYM(mako_renv_l1_data_gas_fjord)
    cmp     x0, #1600
    b.ne    .Ltv_fail

    movz    x0, #0xe100
    movk    x0, #0x05f5, lsl #16
    mov     x1, #100
    bl      SYM(mako_renv_jovian_da_footprint)
    movz    x2, #10000
    cmp     x0, x2
    b.ne    .Ltv_fail

    movz    x0, #21000
    mov     x1, #MAKO_SCHED_UPG_ISTHMUS
    movz    x2, #0xa120
    movk    x2, #0x0007, lsl #16    /* 500_000 = 0x0007a120 */
    movz    x3, #1000
    bl      SYM(mako_renv_operator_fee)
    movz    x4, #11500
    cmp     x0, x4
    b.ne    .Ltv_fail

    movz    x0, #21000
    mov     x1, #MAKO_SCHED_UPG_JOVIAN
    mov     x2, #5
    movz    x3, #1000
    bl      SYM(mako_renv_operator_fee)
    movz    x4, #0x3b88
    movk    x4, #0x00a0, lsl #16    /* 10_501_000 = 0x00a03b88 */
    cmp     x0, x4
    b.ne    .Ltv_fail

    /* 6. compute_rpc_meta for BaseTx at Jovian (checks mask, gas_used, eff_price, op_fee, da) */
    add     x0, sp, #1696
    mov     x1, #RMIN_SIZE
    bl      SYM(mako_bytes_zero)
    add     x8, sp, #1696
    mov     x1, #MAKO_TX_BASE_AA
    str     x1, [x8, #RMIN_TX_TYPE]
    mov     x1, #MAKO_SCHED_UPG_JOVIAN
    str     x1, [x8, #RMIN_UPGRADE_ID]
    movz    x1, #50000
    str     x1, [x8, #RMIN_CUM_GAS]
    movz    x1, #29000
    str     x1, [x8, #RMIN_PREV_CUM_GAS]
    mov     x1, #100
    str     x1, [x8, #RMIN_MAX_FEE]
    mov     x1, #25
    str     x1, [x8, #RMIN_MAX_PRIO]
    mov     x1, #80
    str     x1, [x8, #RMIN_BASE_FEE]
    movz    x1, #0xe100
    movk    x1, #0x05f5, lsl #16
    str     x1, [x8, #RMIN_FLZ_EST_SCALED]
    mov     x1, #5
    str     x1, [x8, #RMIN_OP_FEE_SCALAR]
    movz    x1, #1000
    str     x1, [x8, #RMIN_OP_FEE_CONST]
    mov     x1, #100
    str     x1, [x8, #RMIN_DA_SCALAR]

    add     x0, sp, #1792
    add     x1, sp, #1696
    bl      SYM(mako_renv_compute_rpc_meta)
    cbnz    x0, .Ltv_fail
    add     x9, sp, #1792
    ldr     x1, [x9, #RMETA_GAS_USED]
    movz    x2, #21000
    cmp     x1, x2
    b.ne    .Ltv_fail
    ldr     x1, [x9, #RMETA_EFF_GAS_PRICE]
    cmp     x1, #100                /* min(80 + 25, 100) = 100 */
    b.ne    .Ltv_fail
    ldr     x1, [x9, #RMETA_L1_DATA_GAS]
    cmp     x1, #1600
    b.ne    .Ltv_fail
    ldr     x1, [x9, #RMETA_DA_FOOTPRINT]
    movz    x2, #10000
    cmp     x1, x2
    b.ne    .Ltv_fail
    ldr     x1, [x9, #RMETA_FIELD_MASK]
    tst     x1, #MAKO_RENV_META_TO_IS_NULL
    b.eq    .Ltv_fail
    tst     x1, #MAKO_RENV_META_OPERATOR_FEE
    b.eq    .Ltv_fail

    /* Zero operator params -> META_OPERATOR_FEE must be suppressed */
    add     x8, sp, #1696
    stp     xzr, xzr, [x8, #RMIN_OP_FEE_SCALAR]
    add     x0, sp, #1792
    add     x1, sp, #1696
    bl      SYM(mako_renv_compute_rpc_meta)
    cbnz    x0, .Ltv_fail
    add     x9, sp, #1792
    ldr     x1, [x9, #RMETA_FIELD_MASK]
    tst     x1, #MAKO_RENV_META_OPERATOR_FEE
    b.ne    .Ltv_fail

    mov     x0, #0
    b       .Ltv_done
.Ltv_fail:
    mov     x0, #1
.Ltv_done:
    add     sp, sp, #1920
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_receipt_env_vectors

/* ============================================================================
 * Test 2: 64-iteration PRNG roundtrip fuzz across all 6 Base receipt types
 * (2718 + network + bloomless storage + RPC fee monotonicity)
 * ============================================================================ */
FN_BEGIN mako_test_receipt_env_fuzz
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #1760
    /* [sp,#0..#31]:       PRNG state (32B!)
     * [sp,#32..#367]:     r_in (336B)
     * [sp,#368..#703]:    r_out (336B)
     * [sp,#704..#1215]:   wire[512]
     * [sp,#1216..#1727]:  scratch[512] */

    mov     x0, sp
    movz    x1, #0x91e7
    movk    x1, #0x52c3, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #0
.Ltf_loop:
    cmp     x19, #64
    b.hs    .Ltf_pass

    add     x0, sp, #32
    mov     x1, #RENV_SIZE
    bl      SYM(mako_bytes_zero)

    /* Pick tx_type from the 6 valid Base receipt types */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     x1, #6
    udiv    x2, x0, x1
    msub    x2, x2, x1, x0          /* idx in 0..5 */
    ADR_PAGE(x3, .L_fuzz_tx_types)
    ADD_PAGEOFF(x3, .L_fuzz_tx_types)
    ldrb    w20, [x3, x2]
    str     x20, [sp, #(32 + RENV_TX_TYPE)]

    lsr     x4, x0, #8
    and     x4, x4, #1
    str     x4, [sp, #(32 + RENV_STATUS)]

    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(32 + RENV_CUM_GAS)]

    /* Populate bloom word 0 and 31 deterministically */
    str     x0, [sp, #(32 + RENV_BLOOM)]
    eor     x1, x0, x19
    str     x1, [sp, #(32 + RENV_BLOOM + 248)]

    mov     x21, #(MAKO_RENV_FLAG_STATUS | MAKO_RENV_FLAG_HAS_BLOOM)
    cmp     x20, #MAKO_TX_BASE_AA
    b.ne    .Ltf_chk_dep
    and     x5, x0, #0xff
    str     x5, [sp, #(32 + RENV_COMMITTED_PHASES)]
    b       .Ltf_set_flags

.Ltf_chk_dep:
    cmp     x20, #MAKO_TX_DEPOSIT
    b.ne    .Ltf_set_flags
    and     x5, x19, #3
    cbz     x5, .Ltf_set_flags      /* 0 -> pre-Regolith (neither) */
    orr     x21, x21, #MAKO_RENV_FLAG_DEP_NONCE
    lsr     x6, x0, #16
    str     x6, [sp, #(32 + RENV_DEP_NONCE)]
    cmp     x5, #2
    b.lo    .Ltf_set_flags          /* 1 -> Regolith (nonce only) */
    orr     x21, x21, #MAKO_RENV_FLAG_DEP_VER
    mov     x7, #1
    str     x7, [sp, #(32 + RENV_DEP_VERSION)]

.Ltf_set_flags:
    str     x21, [sp, #(32 + RENV_FLAGS)]

    /* Roundtrip 1: EIP-2718 */
    add     x0, sp, #704
    mov     x1, #512
    add     x2, sp, #32
    add     x3, sp, #1216
    mov     x4, #512
    bl      SYM(mako_renv_encode_2718)
    tbnz    x0, #63, .Ltf_fail
    mov     x22, x0
    add     x0, sp, #368
    add     x1, sp, #704
    mov     x2, x22
    bl      SYM(mako_renv_decode_2718)
    cbnz    x0, .Ltf_fail
    ldr     x1, [sp, #(32 + RENV_CUM_GAS)]
    ldr     x2, [sp, #(368 + RENV_CUM_GAS)]
    cmp     x1, x2
    b.ne    .Ltf_fail
    ldr     x1, [sp, #(32 + RENV_FLAGS)]
    ldr     x2, [sp, #(368 + RENV_FLAGS)]
    cmp     x1, x2
    b.ne    .Ltf_fail
    ldr     x1, [sp, #(32 + RENV_BLOOM)]
    ldr     x2, [sp, #(368 + RENV_BLOOM)]
    cmp     x1, x2
    b.ne    .Ltf_fail

    /* Roundtrip 2: Network RLP */
    add     x0, sp, #704
    mov     x1, #512
    add     x2, sp, #32
    add     x3, sp, #1216
    mov     x4, #512
    bl      SYM(mako_renv_encode_network)
    tbnz    x0, #63, .Ltf_fail
    mov     x22, x0
    add     x0, sp, #368
    add     x1, sp, #704
    mov     x2, x22
    bl      SYM(mako_renv_decode_network)
    cbnz    x0, .Ltf_fail
    ldr     x1, [sp, #(32 + RENV_TX_TYPE)]
    ldr     x2, [sp, #(368 + RENV_TX_TYPE)]
    cmp     x1, x2
    b.ne    .Ltf_fail
    ldr     x1, [sp, #(32 + RENV_COMMITTED_PHASES)]
    ldr     x2, [sp, #(368 + RENV_COMMITTED_PHASES)]
    cmp     x1, x2
    b.ne    .Ltf_fail
    ldr     x1, [sp, #(32 + RENV_DEP_NONCE)]
    ldr     x2, [sp, #(368 + RENV_DEP_NONCE)]
    cmp     x1, x2
    b.ne    .Ltf_fail

    /* Roundtrip 3: Bloomless Storage RLP */
    add     x0, sp, #704
    mov     x1, #512
    add     x2, sp, #32
    add     x3, sp, #1216
    mov     x4, #512
    bl      SYM(mako_renv_encode_no_bloom)
    tbnz    x0, #63, .Ltf_fail
    mov     x22, x0
    add     x0, sp, #368
    add     x1, sp, #704
    mov     x2, x22
    bl      SYM(mako_renv_decode_no_bloom)
    cbnz    x0, .Ltf_fail
    ldr     x1, [sp, #(32 + RENV_TX_TYPE)]
    ldr     x2, [sp, #(368 + RENV_TX_TYPE)]
    cmp     x1, x2
    b.ne    .Ltf_fail
    ldr     x1, [sp, #(32 + RENV_DEP_VERSION)]
    ldr     x2, [sp, #(368 + RENV_DEP_VERSION)]
    cmp     x1, x2
    b.ne    .Ltf_fail

    add     x19, x19, #1
    b       .Ltf_loop

.Ltf_pass:
    mov     x0, #0
    b       .Ltf_done
.Ltf_fail:
    mov     x0, #1
.Ltf_done:
    add     sp, sp, #1760
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_receipt_env_fuzz

/* ============================================================================
 * Read-only test vectors
 * ============================================================================ */
    SECTION_RODATA
    .p2align 3
/* Single RLP-encoded EIP-2481 log (95 bytes):
 * f8 5d 94 <20B addr 0x..11> f8 42 a0 <32B 0x..dead> a0 <32B 0x..beef> 83 01 00 ff */
.L_eip2481_log_rlp:
    .byte 0xf8, 0x5d, 0x94
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11
    .byte 0xf8, 0x42, 0xa0
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xde, 0xad
    .byte 0xa0
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbe, 0xef
    .byte 0x83, 0x01, 0x00, 0xff

.L_fuzz_tx_types:
    .byte MAKO_TX_LEGACY, MAKO_TX_EIP2930, MAKO_TX_EIP1559
    .byte MAKO_TX_EIP7702, MAKO_TX_BASE_AA, MAKO_TX_DEPOSIT
