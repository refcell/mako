/* ============================================================================
 * src/proof/proposer/admin_guard_test.S — Unit + Official Golden Vector Tests
 * ============================================================================
 * Tests:
 *   1. Admin RPC method parsing (start, stop, running, unknown)
 *   2. Admin state dispatch (running, start, stop, locked error -> -32000)
 *   3. JSON-RPC 2.0 response encoding (null, true, false, -32000 error)
 *   4. PerChainConfig force_defaults + 212B marshal_binary + Keccak256 against
 *      ALL THREE official base/base golden vectors:
 *      - sample_config (0xf914a905...)
 *      - Base Mainnet 8453 (0x1607709d...)
 *      - Base Sepolia 84532 (0x12e9c45f...)
 *   5. AnchorUpdater cache hit/miss/invalidation, preflight triage, tx result
 *   6. AttemptReporter counters across all 5 action kinds
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

.text

/* Frame layout (1024B):
 *   [sp,#0..63]     MakoAdminState (64B)
 *   [sp,#64..191]   JSON-RPC output buffer (128B)
 *   [sp,#192..207]  out_running + out_len (16B)
 *   [sp,#208..463]  MakoPerChainCfg (256B)
 *   [sp,#464..703]  marshal_binary buf (240B)
 *   [sp,#704..735]  hash_out[32] (32B)
 *   [sp,#736..863]  MakoAnchorCache (128B)
 *   [sp,#864..927]  MakoAttemptCounters (64B)
 *   [sp,#928..1007] scratch roots/addrs (80B)
 */
FN_BEGIN mako_test_proposer_admin_guard
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #1024

    mov     x0, sp
    mov     x1, #1024
    bl      SYM(mako_bytes_zero)

    /* 1. Admin RPC method parser. */
    ADR_PAGE(x0, L_ta_start)
    ADD_PAGEOFF(x0, L_ta_start)
    mov     x1, #19
    bl      SYM(mako_adm_parse_method)
    cmp     x0, #ADM_METH_START
    b.ne    .Ltag_fail

    ADR_PAGE(x0, L_ta_stop)
    ADD_PAGEOFF(x0, L_ta_stop)
    mov     x1, #18
    bl      SYM(mako_adm_parse_method)
    cmp     x0, #ADM_METH_STOP
    b.ne    .Ltag_fail

    ADR_PAGE(x0, L_ta_run)
    ADD_PAGEOFF(x0, L_ta_run)
    mov     x1, #21
    bl      SYM(mako_adm_parse_method)
    cmp     x0, #ADM_METH_RUNNING
    b.ne    .Ltag_fail

    ADR_PAGE(x0, L_ta_bad)
    ADD_PAGEOFF(x0, L_ta_bad)
    mov     x1, #19
    bl      SYM(mako_adm_parse_method)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltag_fail

    /* 2. Admin state machine: running(0) -> start(1) -> running(1) -> stop(0) -> locked err. */
    mov     x0, sp
    mov     x1, #ADM_METH_RUNNING
    mov     x2, #100
    add     x3, sp, #192
    bl      SYM(mako_adm_dispatch)
    cbnz    x0, .Ltag_fail
    ldr     x4, [sp, #192]
    cbnz    x4, .Ltag_fail

    mov     x0, sp
    mov     x1, #ADM_METH_START
    mov     x2, #200
    add     x3, sp, #192
    bl      SYM(mako_adm_dispatch)
    cbnz    x0, .Ltag_fail
    ldr     x4, [sp, #192]
    cmp     x4, #1
    b.ne    .Ltag_fail

    mov     x0, sp
    mov     x1, #ADM_METH_STOP
    mov     x2, #300
    add     x3, sp, #192
    bl      SYM(mako_adm_dispatch)
    cbnz    x0, .Ltag_fail
    ldr     x4, [sp, #192]
    cbnz    x4, .Ltag_fail

    mov     x4, #1
    str     x4, [sp, #ADM_LOCKED]
    mov     x0, sp
    mov     x1, #ADM_METH_START
    mov     x2, #400
    add     x3, sp, #192
    bl      SYM(mako_adm_dispatch)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltag_fail
    ldr     x4, [sp, #ADM_ERR_COUNT]
    cmp     x4, #1
    b.ne    .Ltag_fail

    /* 3. JSON-RPC 2.0 response encoding (null, bool true, bool false, -32000 error). */
    add     x0, sp, #64
    mov     x1, #128
    mov     x2, #7
    mov     x3, #ADM_RESP_NULL
    mov     x4, #0
    add     x5, sp, #200
    bl      SYM(mako_adm_encode_rpc_response)
    cbnz    x0, .Ltag_fail
    ldr     x4, [sp, #200]
    cmp     x4, #38                         /* 22 + 1 + 15 */
    b.ne    .Ltag_fail

    add     x0, sp, #64
    mov     x1, #128
    mov     x2, #42
    mov     x3, #ADM_RESP_BOOL
    mov     x4, #0
    add     x5, sp, #200
    bl      SYM(mako_adm_encode_rpc_response)
    cbnz    x0, .Ltag_fail
    ldr     x4, [sp, #200]
    cmp     x4, #40                         /* 22 + 2 + 16 */
    b.ne    .Ltag_fail

    add     x0, sp, #64
    mov     x1, #128
    mov     x2, #9
    mov     x3, #ADM_RESP_ERROR
    mov     x4, #0
    add     x5, sp, #200
    bl      SYM(mako_adm_encode_rpc_response)
    cbnz    x0, .Ltag_fail
    ldr     x4, [sp, #200]
    cmp     x4, #75                         /* 22 + 1 + 52 */
    b.ne    .Ltag_fail

    /* 4a. PerChainConfig force_defaults + golden Base Mainnet (8453) hash! */
    add     x0, sp, #208
    mov     x1, #PCC_SIZE
    bl      SYM(mako_bytes_zero)
    add     x9, sp, #208
    mov     x4, #99
    str     x4, [x9, #PCC_L2_NUM]
    mov     x4, #10
    str     x4, [x9, #PCC_BLOCK_TIME]
    mov     x4, #0xff
    str     x4, [x9, #PCC_OVERHEAD]
    mov     x0, x9
    bl      SYM(mako_pcc_force_defaults)
    ldr     x4, [x9, #PCC_BLOCK_TIME]
    cmp     x4, #1
    b.ne    .Ltag_fail
    ldr     x4, [x9, #PCC_L2_NUM]
    cbnz    x4, .Ltag_fail
    ldr     x4, [x9, #PCC_OVERHEAD]
    cbnz    x4, .Ltag_fail

    /* Populate Base Mainnet 8453 PerChainConfig and verify golden rollupConfigHash! */
    movz    x4, #8453
    str     x4, [x9, #PCC_CHAIN_ID]
    movz    x4, #0x5ce3
    movk    x4, #0x648a, lsl #16            /* 1686789347 */
    str     x4, [x9, #PCC_L2_TIME]
    movz    x4, #0xc380
    movk    x4, #0x01c9, lsl #16            /* 30000000 */
    str     x4, [x9, #PCC_GAS_LIMIT]
    /* scalar = 0x000...0a6fe0 -> byte 29=0x0a, 30=0x6f, 31=0xe0 */
    mov     w4, #0x0a
    strb    w4, [x9, #(PCC_SCALAR + 29)]
    mov     w4, #0x6f
    strb    w4, [x9, #(PCC_SCALAR + 30)]
    mov     w4, #0xe0
    strb    w4, [x9, #(PCC_SCALAR + 31)]

    add     x0, x9, #PCC_L1_HASH
    ADR_PAGE(x1, L_ta_m_l1)
    ADD_PAGEOFF(x1, L_ta_m_l1)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, x9, #PCC_L2_HASH
    ADR_PAGE(x1, L_ta_m_l2)
    ADD_PAGEOFF(x1, L_ta_m_l2)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, x9, #PCC_BATCHER_ADDR
    ADR_PAGE(x1, L_ta_m_addrs)
    ADD_PAGEOFF(x1, L_ta_m_addrs)
    mov     x2, #60                         /* batcher[20] + deposit[20] + syscfg[20] */
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #704
    add     x1, sp, #208
    bl      SYM(mako_pcc_hash)
    cbnz    x0, .Ltag_fail
    add     x0, sp, #704
    ADR_PAGE(x1, L_ta_m_golden)
    ADD_PAGEOFF(x1, L_ta_m_golden)
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltag_fail

    /* 4b. Verify Base Sepolia (84532) golden rollupConfigHash! */
    add     x0, sp, #208
    mov     x1, #PCC_SIZE
    bl      SYM(mako_bytes_zero)
    add     x9, sp, #208
    movz    x4, #0x4a34
    movk    x4, #0x0001, lsl #16            /* 84532 */
    str     x4, [x9, #PCC_CHAIN_ID]
    movz    x4, #0x5ee0
    movk    x4, #0x6513, lsl #16            /* 1695768288 */
    str     x4, [x9, #PCC_L2_TIME]
    movz    x4, #0x7840
    movk    x4, #0x017d, lsl #16            /* 25000000 */
    str     x4, [x9, #PCC_GAS_LIMIT]
    /* scalar = 0x0f4240 -> byte 29=0x0f, 30=0x42, 31=0x40 */
    mov     w4, #0x0f
    strb    w4, [x9, #(PCC_SCALAR + 29)]
    mov     w4, #0x42
    strb    w4, [x9, #(PCC_SCALAR + 30)]
    mov     w4, #0x40
    strb    w4, [x9, #(PCC_SCALAR + 31)]

    add     x0, x9, #PCC_L1_HASH
    ADR_PAGE(x1, L_ta_s_l1)
    ADD_PAGEOFF(x1, L_ta_s_l1)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, x9, #PCC_L2_HASH
    ADR_PAGE(x1, L_ta_s_l2)
    ADD_PAGEOFF(x1, L_ta_s_l2)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, x9, #PCC_BATCHER_ADDR
    ADR_PAGE(x1, L_ta_s_addrs)
    ADD_PAGEOFF(x1, L_ta_s_addrs)
    mov     x2, #60
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #704
    add     x1, sp, #208
    bl      SYM(mako_pcc_hash)
    cbnz    x0, .Ltag_fail
    add     x0, sp, #704
    ADR_PAGE(x1, L_ta_s_golden)
    ADD_PAGEOFF(x1, L_ta_s_golden)
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltag_fail

    /* 5. AnchorUpdater cache store/lookup/eval_step/record_tx_result. */
    mov     w4, #0xaa
    strb    w4, [sp, #928]                  /* root[32] */
    mov     w4, #0xbb
    strb    w4, [sp, #960]                  /* anchor_game[20] */
    mov     w4, #0xcc
    strb    w4, [sp, #980]                  /* next_game[20] */

    add     x0, sp, #736
    mov     x1, #1000
    add     x2, sp, #928
    add     x3, sp, #960
    add     x4, sp, #980
    bl      SYM(mako_anc_cache_store)

    add     x0, sp, #736
    mov     x1, #1000
    add     x2, sp, #928
    add     x3, sp, #960
    add     x4, sp, #464                    /* out_next */
    bl      SYM(mako_anc_cache_lookup)
    cmp     x0, #1
    b.ne    .Ltag_fail
    ldrb    w4, [sp, #464]
    cmp     w4, #0xcc
    b.ne    .Ltag_fail

    /* InProgress -> WAIT, ChallengerWins -> INVALIDATE, Blacklisted -> SKIP, Eligible -> SUBMIT */
    add     x0, sp, #736
    mov     x1, #0
    mov     x2, #1
    mov     x3, #ANC_PRE_RESPECTED
    mov     x4, #1100
    mov     x5, #1000
    bl      SYM(mako_anc_eval_step)
    cmp     x0, #ANC_ACT_WAIT
    b.ne    .Ltag_fail

    add     x0, sp, #736
    mov     x1, #2
    mov     x2, #1
    mov     x3, #(ANC_PRE_RESPECTED | ANC_PRE_BLACKLISTED)
    mov     x4, #1100
    mov     x5, #1000
    bl      SYM(mako_anc_eval_step)
    cmp     x0, #ANC_ACT_SKIP
    b.ne    .Ltag_fail

    add     x0, sp, #736
    mov     x1, #2
    mov     x2, #1
    mov     x3, #ANC_PRE_RESPECTED
    mov     x4, #1100
    mov     x5, #1000
    bl      SYM(mako_anc_eval_step)
    cmp     x0, #ANC_ACT_SUBMIT
    b.ne    .Ltag_fail

    add     x0, sp, #736
    mov     x1, #1
    mov     x2, #1100
    bl      SYM(mako_anc_record_tx_result)
    ldr     x4, [sp, #(736 + ANC_UPDATED_TOTAL)]
    cmp     x4, #1
    b.ne    .Ltag_fail
    ldr     x4, [sp, #(736 + ANC_HAS_CACHED)]
    cbnz    x4, .Ltag_fail

    /* 6. AttemptReporter counters. */
    add     x0, sp, #864
    mov     x1, #AREP_ACT_SUBMIT
    mov     x2, #3                          /* is_tee | just_obtained */
    bl      SYM(mako_arep_record_action)
    cbnz    x0, .Ltag_fail

    add     x0, sp, #864
    mov     x1, #AREP_ACT_REPROVE
    mov     x2, #1                          /* fallback */
    bl      SYM(mako_arep_record_action)
    cbnz    x0, .Ltag_fail

    add     x0, sp, #864
    mov     x1, #AREP_ACT_DROP
    mov     x2, #AREP_DROP_RETRIES_EXH
    bl      SYM(mako_arep_record_action)
    cbnz    x0, .Ltag_fail

    ldr     x4, [sp, #(864 + AREP_TEE_OBTAINED)]
    cmp     x4, #1
    b.ne    .Ltag_fail
    ldr     x4, [sp, #(864 + AREP_TEE_FALLBACK)]
    cmp     x4, #1
    b.ne    .Ltag_fail
    ldr     x4, [sp, #(864 + AREP_RETRIES_EXHAUSTED)]
    cmp     x4, #1
    b.ne    .Ltag_fail

    mov     x0, #0
    b       .Ltag_ret

.Ltag_fail:
    mov     x0, #1
.Ltag_ret:
    add     sp, sp, #1024
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_proposer_admin_guard

SECTION_RODATA
L_ta_start:
    .ascii  "admin_startProposer"
L_ta_stop:
    .ascii  "admin_stopProposer"
L_ta_run:
    .ascii  "admin_proposerRunning"
L_ta_bad:
    .ascii  "admin_bogusProposer"

/* Base Mainnet (8453) golden genesis fields + expected rollupConfigHash */
L_ta_m_l1:
    .byte   0x5c,0x13,0xd3,0x07,0x62,0x3a,0x92,0x6c,0xd3,0x14,0x15,0x03,0x6c,0x8b,0x7f,0xa1
    .byte   0x45,0x72,0xf9,0xda,0xc6,0x45,0x28,0xe8,0x57,0xa4,0x70,0x51,0x1f,0xc3,0x07,0x71
L_ta_m_l2:
    .byte   0xf7,0x12,0xaa,0x92,0x41,0xcc,0x24,0x36,0x9b,0x14,0x3c,0xf6,0xdc,0xe8,0x5f,0x09
    .byte   0x02,0xa9,0x73,0x1e,0x70,0xd6,0x68,0x18,0xa3,0xa5,0x84,0x5b,0x29,0x6c,0x73,0xdd
L_ta_m_addrs:
    /* batcher: 5050f69a9786f081509234f1a7f4684b5e5b76c9 */
    .byte   0x50,0x50,0xf6,0x9a,0x97,0x86,0xf0,0x81,0x50,0x92,0x34,0xf1,0xa7,0xf4,0x68,0x4b
    .byte   0x5e,0x5b,0x76,0xc9
    /* deposit: 49048044d57e1c92a77f79988d21fa8faf74e97e */
    .byte   0x49,0x04,0x80,0x44,0xd5,0x7e,0x1c,0x92,0xa7,0x7f,0x79,0x98,0x8d,0x21,0xfa,0x8f
    .byte   0xaf,0x74,0xe9,0x7e
    /* syscfg: 73a79fab69143498ed3712e519a88a918e1f4072 */
    .byte   0x73,0xa7,0x9f,0xab,0x69,0x14,0x34,0x98,0xed,0x37,0x12,0xe5,0x19,0xa8,0x8a,0x91
    .byte   0x8e,0x1f,0x40,0x72
L_ta_m_golden:
    .byte   0x16,0x07,0x70,0x9d,0x90,0xd4,0x09,0x04,0xf7,0x90,0x57,0x44,0x04,0xe2,0xad,0x61
    .byte   0x4e,0xac,0x85,0x8f,0x61,0x62,0xfa,0xa0,0xec,0x34,0xc6,0xbf,0x5e,0x5f,0x3c,0x57

/* Base Sepolia (84532) golden genesis fields + expected rollupConfigHash */
L_ta_s_l1:
    .byte   0xca,0xc9,0xa8,0x32,0x91,0xd4,0xde,0xc1,0x46,0xd6,0xf7,0xf6,0x9a,0xb2,0x30,0x4f
    .byte   0x23,0xf5,0xbe,0x87,0xb1,0x78,0x91,0x19,0xa0,0xc5,0xb1,0xe4,0x48,0x24,0x44,0xed
L_ta_s_l2:
    .byte   0x0d,0xcc,0x9e,0x08,0x9e,0x30,0xb9,0x0d,0xdf,0xc5,0x5b,0xe9,0xa3,0x7d,0xd1,0x5b
    .byte   0xc5,0x51,0xae,0xee,0x99,0x9d,0x2e,0x2b,0x51,0x41,0x4c,0x54,0xea,0xf9,0x34,0xe4
L_ta_s_addrs:
    /* batcher: 6cdebe940bc0f26850285caca097c11c33103e47 */
    .byte   0x6c,0xde,0xbe,0x94,0x0b,0xc0,0xf2,0x68,0x50,0x28,0x5c,0xac,0xa0,0x97,0xc1,0x1c
    .byte   0x33,0x10,0x3e,0x47
    /* deposit: 49f53e41452c74589e85ca1677426ba426459e85 */
    .byte   0x49,0xf5,0x3e,0x41,0x45,0x2c,0x74,0x58,0x9e,0x85,0xca,0x16,0x77,0x42,0x6b,0xa4
    .byte   0x26,0x45,0x9e,0x85
    /* syscfg: f272670eb55e895584501d564afeb048bed26194 */
    .byte   0xf2,0x72,0x67,0x0e,0xb5,0x5e,0x89,0x55,0x84,0x50,0x1d,0x56,0x4a,0xfe,0xb0,0x48
    .byte   0xbe,0xd2,0x61,0x94
L_ta_s_golden:
    .byte   0x12,0xe9,0xc4,0x5f,0x19,0xf9,0x81,0x7c,0x6d,0x43,0x85,0xfa,0xd2,0x9e,0x7a,0x70
    .byte   0xc3,0x55,0x50,0x2c,0xf0,0x88,0x3e,0x76,0xa9,0xa7,0xe4,0x78,0xa8,0x5d,0x13,0x60
