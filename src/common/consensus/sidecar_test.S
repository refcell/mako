/* ============================================================================
 * src/common/consensus/sidecar_test.S — Vectors & Fuzz Tests for sidecar.S
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.Lsc_key1:
    .ascii  "block"
.Lsc_val1:
    .ascii  "8453"
.Lsc_key2:
    .ascii  "tx"
.Lsc_val2:
    .ascii  "0xab"
.Lsc_zero32:
    .space  32, 0
.Lsc_nz32:
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42
.Lsc_empty_req_hash:
    /* SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 */
    .byte   0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14
    .byte   0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24
    .byte   0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c
    .byte   0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
.Lsc_evid_expected:
    /* SHA-256(part("block","8453"), part("tx","0xab")) */
    .byte   0x01, 0x45, 0x7e, 0xca, 0x62, 0x99, 0xcd, 0xd1
    .byte   0xd2, 0x41, 0x79, 0x99, 0xd6, 0xee, 0xc8, 0x90
    .byte   0x8c, 0xf3, 0x27, 0xc3, 0x79, 0x74, 0xea, 0x0c
    .byte   0xdc, 0xe9, 0x4c, 0x3d, 0x5a, 0x6b, 0xe9, 0xcf

.text

/* --------------------------------------------------------------------------
 * mako_test_sidecar_vectors
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_test_sidecar_vectors
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Scratch frame: 1024 bytes (container 640 + view 48 + sidecar 72 +
     * ready 40 + sha_ctx 112 + digest 32 + root 32 + raw 16) */
    sub     sp, sp, #1024

    /* 1-4. Version metadata */
    mov     x0, #0
    bl      SYM(mako_sc_version_fixed_len)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail
    mov     x0, #1
    bl      SYM(mako_sc_version_fixed_len)
    cmp     x0, #508
    b.ne    .Ltv_fail
    mov     x0, #2
    bl      SYM(mako_sc_version_fixed_len)
    cmp     x0, #512
    b.ne    .Ltv_fail
    mov     x0, #3
    bl      SYM(mako_sc_version_fixed_len)
    cmp     x0, #528
    b.ne    .Ltv_fail
    mov     x0, #4
    bl      SYM(mako_sc_version_fixed_len)
    cmp     x0, #560
    b.ne    .Ltv_fail
    mov     x0, #5
    bl      SYM(mako_sc_version_fixed_len)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail

    mov     x0, #2
    bl      SYM(mako_sc_version_prefix_len)
    cmp     x0, #65
    b.ne    .Ltv_fail
    mov     x0, #3
    bl      SYM(mako_sc_version_prefix_len)
    cmp     x0, #97
    b.ne    .Ltv_fail
    mov     x0, #1
    bl      SYM(mako_sc_version_has_withdrawals)
    cbnz    x0, .Ltv_fail
    mov     x0, #2
    bl      SYM(mako_sc_version_has_withdrawals)
    cmp     x0, #1
    b.ne    .Ltv_fail
    mov     x0, #2
    bl      SYM(mako_sc_version_has_beacon_root)
    cbnz    x0, .Ltv_fail
    mov     x0, #4
    bl      SYM(mako_sc_version_has_beacon_root)
    cmp     x0, #1
    b.ne    .Ltv_fail

    /* 5. Decompressed length bounds */
    mov     x0, #4
    mov     x1, #656
    bl      SYM(mako_sc_check_decompressed_len)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltv_fail
    mov     x0, #4
    mov     x1, #657
    bl      SYM(mako_sc_check_decompressed_len)
    cbnz    x0, .Ltv_fail
    mov     x0, #1
    movz    x1, #0x00a0, lsl #16
    bl      SYM(mako_sc_check_decompressed_len)
    cbnz    x0, .Ltv_fail
    mov     x0, #1
    movz    x1, #0x00a0, lsl #16
    add     x1, x1, #1
    bl      SYM(mako_sc_check_decompressed_len)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltv_fail

    /* 6. Withdrawals pre-allocation bound */
    mov     x0, #0
    bl      SYM(mako_sc_validate_ssz_withdrawals)
    cbnz    x0, .Ltv_fail
    mov     x0, #44
    bl      SYM(mako_sc_validate_ssz_withdrawals)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail

    /* 7. BoundedTransactions header check */
    mov     x0, sp
    mov     x1, #0
    bl      SYM(mako_sc_validate_ssz_txs_header)
    cbnz    x0, .Ltv_fail
    mov     w8, #12                  /* 3 txs */
    str     w8, [sp]
    mov     x0, sp
    mov     x1, #12
    bl      SYM(mako_sc_validate_ssz_txs_header)
    cmp     x0, #3
    b.ne    .Ltv_fail
    mov     w8, #10                  /* unaligned offset */
    str     w8, [sp]
    mov     x0, sp
    mov     x1, #16
    bl      SYM(mako_sc_validate_ssz_txs_header)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail
    movz    x8, #0x0040, lsl #16     /* (1<<20)+1 txs -> 4*(1<<20)+4 */
    add     x8, x8, #4
    str     w8, [sp]
    mov     x0, sp
    movz    x1, #0x00a0, lsl #16
    bl      SYM(mako_sc_validate_ssz_txs_header)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltv_fail

    /* 8. Full V4 SSZ container parse: fixed=560, extra=9, txs=8 (2 empty txs), wd=0 */
    mov     x0, sp
    mov     x1, #640
    bl      SYM(mako_bytes_zero)
    mov     w8, #560
    str     w8, [sp, #MAKO_SC_EXTRA_DATA_OFF]
    mov     w8, #569
    str     w8, [sp, #MAKO_SC_TXS_OFF]
    mov     w8, #577
    str     w8, [sp, #MAKO_SC_WITHDRAWALS_OFF]
    mov     w8, #8
    add     x9, sp, #569
    str     w8, [x9]                 /* 2 txs */
    add     x19, sp, #640            /* MakoSszEnvView */
    mov     x0, x19
    mov     x1, sp
    mov     x2, #577
    mov     x3, #4
    bl      SYM(mako_sc_parse_ssz_container)
    cbnz    x0, .Ltv_fail
    ldr     x8, [x19, #SSZENV_FIXED_LEN]
    cmp     x8, #560
    b.ne    .Ltv_fail
    ldr     x8, [x19, #SSZENV_EXTRA_LEN]
    cmp     x8, #9
    b.ne    .Ltv_fail
    ldr     x8, [x19, #SSZENV_TXS_LEN]
    cmp     x8, #8
    b.ne    .Ltv_fail
    ldr     x8, [x19, #SSZENV_TX_COUNT]
    cmp     x8, #2
    b.ne    .Ltv_fail

    /* Non-empty withdrawals on V4 rejected */
    mov     x0, x19
    mov     x1, sp
    mov     x2, #621                 /* +44B withdrawal */
    mov     x3, #4
    bl      SYM(mako_sc_parse_ssz_container)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail

    /* 9. Envelope beacon root decode */
    add     x20, sp, #960            /* root_out */
    mov     x0, x20
    ADR_PAGE(x1, .Lsc_zero32)
    ADD_PAGEOFF(x1, .Lsc_zero32)
    mov     x2, #32
    bl      SYM(mako_sc_decode_env_beacon_root)
    cbnz    x0, .Ltv_fail
    mov     x0, x20
    ADR_PAGE(x1, .Lsc_nz32)
    ADD_PAGEOFF(x1, .Lsc_nz32)
    mov     x2, #32
    bl      SYM(mako_sc_decode_env_beacon_root)
    cmp     x0, #1
    b.ne    .Ltv_fail

    /* 10-14. Sidecar builders + Base validation */
    add     x21, sp, #688            /* MakoPayloadSidecar */
    mov     x0, x21
    mov     x1, #0
    ADR_PAGE(x2, .Lsc_nz32)
    ADD_PAGEOFF(x2, .Lsc_nz32)
    mov     x3, #1
    ADR_PAGE(x4, .Lsc_empty_req_hash)
    ADD_PAGEOFF(x4, .Lsc_empty_req_hash)
    bl      SYM(mako_sc_sidecar_from_flags)
    cbnz    x0, .Ltv_fail            /* (None, Some) -> Default(0) */
    mov     x0, x21
    mov     x1, #2
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sc_sidecar_validate_base)
    cbnz    x0, .Ltv_fail

    mov     x0, x21
    mov     x1, #1
    ADR_PAGE(x2, .Lsc_nz32)
    ADD_PAGEOFF(x2, .Lsc_nz32)
    mov     x3, #1
    ADR_PAGE(x4, .Lsc_empty_req_hash)
    ADD_PAGEOFF(x4, .Lsc_empty_req_hash)
    bl      SYM(mako_sc_sidecar_from_flags)
    cmp     x0, #2
    b.ne    .Ltv_fail
    mov     x0, x21
    mov     x1, #4
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sc_sidecar_validate_base)
    cbnz    x0, .Ltv_fail
    /* Non-empty blobs rejected */
    mov     x0, x21
    mov     x1, #4
    mov     x2, #1
    mov     x3, #0
    bl      SYM(mako_sc_sidecar_validate_base)
    cmp     x0, #MAKO_SC_VALID_NONEMPTY_BLOBS
    b.ne    .Ltv_fail
    /* Bad requests hash rejected */
    mov     x0, x21
    ADR_PAGE(x1, .Lsc_nz32)
    ADD_PAGEOFF(x1, .Lsc_nz32)
    ADR_PAGE(x2, .Lsc_nz32)
    ADD_PAGEOFF(x2, .Lsc_nz32)
    bl      SYM(mako_sc_sidecar_init_v4)
    mov     x0, x21
    mov     x1, #4
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sc_sidecar_validate_base)
    cmp     x0, #MAKO_SC_VALID_BAD_REQ_HASH
    b.ne    .Ltv_fail

    /* 15. PayloadReady matching */
    add     x22, sp, #760            /* MakoPayloadReady */
    mov     x8, #0x1234
    str     x8, [x22, #PREADY_ID]
    ADR_PAGE(x1, .Lsc_nz32)
    ADD_PAGEOFF(x1, .Lsc_nz32)
    ldp     x3, x4, [x1]
    ldp     x5, x6, [x1, #16]
    stp     x3, x4, [x22, #PREADY_PARENT]
    stp     x5, x6, [x22, #(PREADY_PARENT + 16)]
    mov     x0, x22
    mov     x1, #0x1234
    ADR_PAGE(x2, .Lsc_nz32)
    ADD_PAGEOFF(x2, .Lsc_nz32)
    bl      SYM(mako_sc_payload_ready_matches)
    cmp     x0, #1
    b.ne    .Ltv_fail
    mov     x0, x22
    mov     x1, #0x1234
    ADR_PAGE(x2, .Lsc_zero32)
    ADD_PAGEOFF(x2, .Lsc_zero32)
    bl      SYM(mako_sc_payload_ready_matches)
    cbnz    x0, .Ltv_fail

    /* 16-19. Tx type classifiers & canonical 2718 prefix */
    mov     x0, #3                   /* EIP-4844 blob rejected */
    bl      SYM(mako_sc_tx_type_is_base_valid)
    cbnz    x0, .Ltv_fail
    mov     x0, #0x7e
    bl      SYM(mako_sc_tx_type_is_base_valid)
    cmp     x0, #1
    b.ne    .Ltv_fail
    mov     x0, #0x7e
    bl      SYM(mako_sc_tx_type_is_pooled)
    cbnz    x0, .Ltv_fail
    mov     x0, #0x79
    bl      SYM(mako_sc_tx_type_is_pooled)
    cmp     x0, #1
    b.ne    .Ltv_fail
    mov     x0, #0x79
    bl      SYM(mako_sc_tx_type_has_single_ecdsa)
    cbnz    x0, .Ltv_fail

    add     x19, sp, #992            /* raw 16B */
    mov     w8, #0xc0
    strb    w8, [x19]
    mov     x0, x19
    mov     x1, #1
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sc_check_2718_canonical_prefix)
    cbnz    x0, .Ltv_fail
    /* Type-tagged legacy 0x00 || 0xc0 rejected */
    strb    wzr, [x19]
    mov     w8, #0xc0
    strb    w8, [x19, #1]
    mov     x0, x19
    mov     x1, #2
    mov     x2, #1
    mov     x3, #1
    bl      SYM(mako_sc_check_2718_canonical_prefix)
    cmp     x0, #MAKO_ERR_RLP_CANON
    b.ne    .Ltv_fail
    /* 0x79 gated by Everest */
    mov     w8, #0x79
    strb    w8, [x19]
    mov     x0, x19
    mov     x1, #2
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sc_check_2718_canonical_prefix)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail
    mov     x0, x19
    mov     x1, #2
    mov     x2, #1
    mov     x3, #0
    bl      SYM(mako_sc_check_2718_canonical_prefix)
    cmp     x0, #0x79
    b.ne    .Ltv_fail

    /* 20. EventIdBuilder::part exact SHA-256 vector */
    add     x19, sp, #800            /* sha_ctx (112B) */
    add     x20, sp, #920            /* digest (32B) */
    mov     x0, x19
    bl      SYM(mako_sha256_init)

    mov     x0, x19
    ADR_PAGE(x1, .Lsc_key1)
    ADD_PAGEOFF(x1, .Lsc_key1)
    mov     x2, #5
    ADR_PAGE(x3, .Lsc_val1)
    ADD_PAGEOFF(x3, .Lsc_val1)
    mov     x4, #4
    bl      SYM(mako_sc_event_id_part)

    mov     x0, x19
    ADR_PAGE(x1, .Lsc_key2)
    ADD_PAGEOFF(x1, .Lsc_key2)
    mov     x2, #2
    ADR_PAGE(x3, .Lsc_val2)
    ADD_PAGEOFF(x3, .Lsc_val2)
    mov     x4, #4
    bl      SYM(mako_sc_event_id_part)

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_sha256_final)

    mov     x0, x20
    ADR_PAGE(x1, .Lsc_evid_expected)
    ADD_PAGEOFF(x1, .Lsc_evid_expected)
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Ltv_fail

    mov     x0, #0
    b       .Ltv_done
.Ltv_fail:
    mov     x0, #1
.Ltv_done:
    add     sp, sp, #1024
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_sidecar_vectors

/* --------------------------------------------------------------------------
 * mako_test_sidecar_fuzz
 *   Deterministic PRNG fuzzing of bounds, tx classification, and SSZ parsing.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_test_sidecar_fuzz
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #832

    /* Seed PRNG (32B state at [sp + 768..800]) */
    movz    x8, #0x5c1d
    add     x9, sp, #768
    stp     x8, xzr, [x9]
    stp     xzr, xzr, [x9, #16]
    mov     x19, #256                /* iterations */

.Ltf_loop:
    add     x0, sp, #768
    bl      SYM(mako_prng_next)
    mov     x20, x0

    /* Invariant: has_single_ecdsa(t) => is_pooled(t) => is_base_valid(t) */
    and     x21, x20, #0xff
    mov     x0, x21
    bl      SYM(mako_sc_tx_type_has_single_ecdsa)
    mov     x22, x0
    mov     x0, x21
    bl      SYM(mako_sc_tx_type_is_pooled)
    cmp     x22, x0
    b.hi    .Ltf_fail
    mov     x22, x0
    mov     x0, x21
    bl      SYM(mako_sc_tx_type_is_base_valid)
    cmp     x22, x0
    b.hi    .Ltf_fail

    /* Invariant: valid V1..V4 container with extra_len in 0..32 and tx_cnt in 0..4 parses */
    and     x8, x20, #3
    add     x21, x8, #1              /* version in 1..4 */
    mov     x0, x21
    bl      SYM(mako_sc_version_fixed_len)
    mov     x22, x0                  /* fixed_len */

    lsr     x8, x20, #8
    and     x8, x8, #31              /* extra_len in 0..31 */
    lsr     x9, x20, #16
    and     x9, x9, #3               /* tx_cnt in 0..3 */
    lsl     x10, x9, #2              /* txs_len = 4 * tx_cnt */

    add     x11, x22, x8             /* txs_off */
    add     x12, x11, x10            /* total_len */
    str     w22, [sp, #MAKO_SC_EXTRA_DATA_OFF]
    str     w11, [sp, #MAKO_SC_TXS_OFF]
    str     w12, [sp, #MAKO_SC_WITHDRAWALS_OFF]
    cbz     x9, .Ltf_no_tx
    str     w10, [sp, x11]
.Ltf_no_tx:
    add     x0, sp, #704             /* MakoSszEnvView */
    mov     x1, sp
    mov     x2, x12
    mov     x3, x21
    bl      SYM(mako_sc_parse_ssz_container)
    cbnz    x0, .Ltf_fail

    subs    x19, x19, #1
    b.ne    .Ltf_loop

    mov     x0, #0
    b       .Ltf_done
.Ltf_fail:
    mov     x0, #1
.Ltf_done:
    add     sp, sp, #832
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_sidecar_fuzz
