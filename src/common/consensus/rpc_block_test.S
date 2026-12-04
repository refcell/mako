/* Unit, base/base vector, and seeded fuzz tests for src/common/consensus/rpc_block.S. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.Ltk_bedrock:   .ascii "bedrockBlock"
.Ltk_regolith:  .ascii "regolithTime"
.Ltk_canyon:    .ascii "canyonTime"
.Ltk_ecotone:   .ascii "ecotoneTime"
.Ltk_fjord:     .ascii "fjordTime"
.Ltk_granite:   .ascii "graniteTime"
.Ltk_holocene:  .ascii "holoceneTime"
.Ltk_isthmus:   .ascii "isthmusTime"
.Ltk_jovian:    .ascii "jovianTime"
.Ltk_bad:       .ascii "unknownTime"
.Lua_azul:      .ascii "azul"
.Lua_v1:        .ascii "v1"
.Lua_beryl:     .ascii "beryl"
.Lua_v2:        .ascii "v2"
.Lua_cobalt:    .ascii "cobalt"
.Lua_v3:        .ascii "v3"
.Lua_denim:     .ascii "denim"
.Lua_everest:   .ascii "everest"
.Lua_zenith:    .ascii "zenith"
.Lua_future:    .ascii "future"
.Lua_bad:       .ascii "v4"

.text

/* Test 1: Official base/base rpc-types & rpc-types-engine vectors */
FN_BEGIN mako_test_rpc_block_vectors
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    sub     sp, sp, #2048           /* hdr(720), hm/lm/txm/gi/fp/sc/env/buf scratch */

    /* --- 1. timestampMs consistency (1_700_000_000_200 ms <-> 1_700_000_000 s) --- */
    movz    x0, #0xf100
    movk    x0, #0x6553, lsl #16    /* 1_700_000_000 */
    movz    x1, #0x68c8
    movk    x1, #0xcfe5, lsl #16
    movk    x1, #0x018b, lsl #32    /* 1_700_000_000_200 = 0x18bcfe568c8 */
    mov     x2, #1
    bl      SYM(mako_rpcb_ts_ms_consistent)
    cbnz    x0, .Ltv_fail
    /* Mismatched ms (1_700_000_001_000) must fail */
    movz    x0, #0xf100
    movk    x0, #0x6553, lsl #16
    movz    x1, #0x6be8
    movk    x1, #0xcfe5, lsl #16
    movk    x1, #0x018b, lsl #32
    mov     x2, #1
    bl      SYM(mako_rpcb_ts_ms_consistent)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail
    /* has_ts_ms=0 ignores ts_ms */
    mov     x0, #42
    movz    x1, #0x423f
    movk    x1, #0xf, lsl #16
    mov     x2, #0
    bl      SYM(mako_rpcb_ts_ms_consistent)
    cbnz    x0, .Ltv_fail

    /* --- 2. header_meta_from_hdr --- */
    mov     x19, sp                 /* hdr: 0..719 */
    mov     x0, x19
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #12345
    str     x1, [x19, #HDR_NUMBER]
    movz    x1, #0xf100
    movk    x1, #0x6553, lsl #16
    str     x1, [x19, #HDR_TIMESTAMP]
    movz    x1, #0x0000
    movk    x1, #0x01c9, lsl #16
    str     x1, [x19, #HDR_GAS_LIMIT]
    mov     x1, #21000
    str     x1, [x19, #HDR_GAS_USED]
    mov     x1, #51                 /* BASE_FEE|WITHDRAWALS|BEACON_ROOT|REQUESTS_HASH */
    str     x1, [x19, #HDR_FLAGS]
    add     x20, sp, #720           /* hm: 720..767 */
    mov     x0, x20
    mov     x1, x19
    movz    x2, #0x68c8
    movk    x2, #0xcfe5, lsl #16
    movk    x2, #0x018b, lsl #32
    mov     x3, #1
    bl      SYM(mako_rpcb_header_meta_from_hdr)
    cbnz    x0, .Ltv_fail
    ldr     x1, [x20, #RPCB_HM_NUMBER]
    mov     x2, #12345
    cmp     x1, x2
    b.ne    .Ltv_fail
    ldr     x1, [x20, #RPCB_HM_FLAGS]
    cmp     x1, #31
    b.ne    .Ltv_fail

    /* --- 3. log_meta_init --- */
    add     x21, sp, #768           /* lm: 768..815 */
    mov     x0, x21
    mov     x1, #77
    mov     x2, #3
    mov     x3, #9
    movz    x4, #0xf100
    movk    x4, #0x6553, lsl #16
    movz    x5, #0x68c8
    movk    x5, #0xcfe5, lsl #16
    movk    x5, #0x018b, lsl #32
    mov     x6, #31                 /* BLOCK_NUM|TX_IDX|LOG_IDX|TS|TS_MS */
    bl      SYM(mako_rpcb_log_meta_init)
    cbnz    x0, .Ltv_fail
    ldr     x1, [x21, #RPCB_LM_LOG_IDX]
    cmp     x1, #9
    b.ne    .Ltv_fail
    /* HAS_TS_MS without HAS_TS must fail */
    mov     x0, x21
    mov     x6, #MAKO_RPCB_LM_HAS_TS_MS
    bl      SYM(mako_rpcb_log_meta_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail

    /* --- 4. effective_gas_price, tx_serde_flags, tx_validate_serde --- */
    mov     x0, #MAKO_TX_DEPOSIT
    mov     x1, #500
    mov     x2, #100
    mov     x3, #50
    mov     x4, #1
    bl      SYM(mako_rpcb_tx_effective_gas_price)
    cbnz    x0, .Ltv_fail
    mov     x0, #MAKO_TX_EIP1559
    mov     x1, #500
    mov     x2, #100
    mov     x3, #50
    mov     x4, #1
    bl      SYM(mako_rpcb_tx_effective_gas_price)
    cmp     x0, #150
    b.ne    .Ltv_fail
    mov     x0, #MAKO_TX_BASE_AA
    mov     x1, #(MAKO_RPCB_TX_HAS_EFF_PRICE | MAKO_RPCB_TX_HAS_TS_MS)
    bl      SYM(mako_rpcb_tx_serde_flags)
    cmp     x0, #39                 /* FROM|HASH|GAS_PRICE|TS_MS */
    b.ne    .Ltv_fail
    /* Deposit serde flags: omits FROM, emits DEP_NONCE & DEP_VER */
    mov     x0, #MAKO_TX_DEPOSIT
    mov     x1, #56                 /* DEP_NONCE|DEP_VER|EFF_PRICE */
    bl      SYM(mako_rpcb_tx_serde_flags)
    cmp     x0, #28                 /* DEP_NONCE|DEP_VER|GAS_PRICE */
    b.ne    .Ltv_fail

    add     x22, sp, #816           /* txm: 816..919 */
    mov     x0, x22
    mov     x1, #RPCB_TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #MAKO_TX_DEPOSIT
    str     x1, [x22, #RPCB_TX_TYPE]
    mov     x0, x22
    bl      SYM(mako_rpcb_tx_validate_serde)
    cbnz    x0, .Ltv_fail
    /* Non-deposit missing FROM must fail */
    mov     x1, #MAKO_TX_EIP1559
    str     x1, [x22, #RPCB_TX_TYPE]
    mov     x0, x22
    bl      SYM(mako_rpcb_tx_validate_serde)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail
    mov     x1, #MAKO_RPCB_TX_HAS_FROM
    str     x1, [x22, #RPCB_TX_FLAGS]
    mov     x0, x22
    bl      SYM(mako_rpcb_tx_validate_serde)
    cbnz    x0, .Ltv_fail

    /* --- 5. GenesisInfo & UpgradeInfo key resolvers --- */
    ADR_PAGE(x0, .Ltk_bedrock)
    ADD_PAGEOFF(x0, .Ltk_bedrock)
    mov     x1, #12
    bl      SYM(mako_rpcb_gen_top_key_idx)
    cbnz    x0, .Ltv_fail
    ADR_PAGE(x0, .Ltk_regolith)
    ADD_PAGEOFF(x0, .Ltk_regolith)
    mov     x1, #12
    bl      SYM(mako_rpcb_gen_top_key_idx)
    cmp     x0, #1
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Ltk_canyon)
    ADD_PAGEOFF(x0, .Ltk_canyon)
    mov     x1, #10
    bl      SYM(mako_rpcb_gen_top_key_idx)
    cmp     x0, #2
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Ltk_ecotone)
    ADD_PAGEOFF(x0, .Ltk_ecotone)
    mov     x1, #11
    bl      SYM(mako_rpcb_gen_top_key_idx)
    cmp     x0, #3
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Ltk_fjord)
    ADD_PAGEOFF(x0, .Ltk_fjord)
    mov     x1, #9
    bl      SYM(mako_rpcb_gen_top_key_idx)
    cmp     x0, #4
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Ltk_granite)
    ADD_PAGEOFF(x0, .Ltk_granite)
    mov     x1, #11
    bl      SYM(mako_rpcb_gen_top_key_idx)
    cmp     x0, #5
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Ltk_holocene)
    ADD_PAGEOFF(x0, .Ltk_holocene)
    mov     x1, #12
    bl      SYM(mako_rpcb_gen_top_key_idx)
    cmp     x0, #6
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Ltk_isthmus)
    ADD_PAGEOFF(x0, .Ltk_isthmus)
    mov     x1, #11
    bl      SYM(mako_rpcb_gen_top_key_idx)
    cmp     x0, #7
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Ltk_jovian)
    ADD_PAGEOFF(x0, .Ltk_jovian)
    mov     x1, #10
    bl      SYM(mako_rpcb_gen_top_key_idx)
    cmp     x0, #8
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Ltk_bad)
    ADD_PAGEOFF(x0, .Ltk_bad)
    mov     x1, #11
    bl      SYM(mako_rpcb_gen_top_key_idx)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltv_fail

    /* UpgradeInfo aliases: azul/v1=9, beryl/v2=10, cobalt/v3=11, denim=12, everest=13, zenith=14 */
    ADR_PAGE(x0, .Lua_v1)
    ADD_PAGEOFF(x0, .Lua_v1)
    mov     x1, #2
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #9
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Lua_azul)
    ADD_PAGEOFF(x0, .Lua_azul)
    mov     x1, #4
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #9
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Lua_v2)
    ADD_PAGEOFF(x0, .Lua_v2)
    mov     x1, #2
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #10
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Lua_beryl)
    ADD_PAGEOFF(x0, .Lua_beryl)
    mov     x1, #5
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #10
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Lua_v3)
    ADD_PAGEOFF(x0, .Lua_v3)
    mov     x1, #2
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #11
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Lua_cobalt)
    ADD_PAGEOFF(x0, .Lua_cobalt)
    mov     x1, #6
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #11
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Lua_denim)
    ADD_PAGEOFF(x0, .Lua_denim)
    mov     x1, #5
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #12
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Lua_everest)
    ADD_PAGEOFF(x0, .Lua_everest)
    mov     x1, #7
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #13
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Lua_zenith)
    ADD_PAGEOFF(x0, .Lua_zenith)
    mov     x1, #6
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #14
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Lua_future)
    ADD_PAGEOFF(x0, .Lua_future)
    mov     x1, #6
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #14
    b.ne    .Ltv_fail
    ADR_PAGE(x0, .Lua_bad)
    ADD_PAGEOFF(x0, .Lua_bad)
    mov     x1, #2
    bl      SYM(mako_rpcb_gen_upgrade_alias_idx)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltv_fail

    /* --- 6. GenInfo init, set_time, set_fee, to_fee_params --- */
    add     x23, sp, #920           /* gi: 920..1087 */
    mov     x0, x23
    bl      SYM(mako_rpcb_gen_info_init)
    cbnz    x0, .Ltv_fail
    add     x24, sp, #1088          /* fp: 1088..1119 */
    mov     x0, x24
    mov     x1, x23
    bl      SYM(mako_rpcb_gen_info_to_fee_params)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltv_fail
    mov     x0, x23
    mov     x1, #14
    movz    x2, #0x4240
    movk    x2, #0xf, lsl #16
    bl      SYM(mako_rpcb_gen_info_set_time)
    cbnz    x0, .Ltv_fail
    mov     x0, x23
    mov     x1, #6
    mov     x2, #50
    mov     x3, #250
    mov     x4, #14                 /* HAS_ELAST|HAS_DENOM|HAS_CANYON */
    bl      SYM(mako_rpcb_gen_info_set_fee)
    cbnz    x0, .Ltv_fail
    mov     x0, x24
    mov     x1, x23
    bl      SYM(mako_rpcb_gen_info_to_fee_params)
    cbnz    x0, .Ltv_fail
    ldr     x1, [x24, #CCFG_FP_DENOM_CANYON]
    cmp     x1, #250
    b.ne    .Ltv_fail

    /* --- 7. Payload classification, version from header, sidecar validation --- */
    mov     x0, #3
    bl      SYM(mako_rpcb_classify_payload_fields)
    cmp     x0, #MAKO_RPCB_PV_V2
    b.ne    .Ltv_fail
    mov     x0, #15
    bl      SYM(mako_rpcb_classify_payload_fields)
    cmp     x0, #MAKO_RPCB_PV_V3
    b.ne    .Ltv_fail
    mov     x0, #31
    bl      SYM(mako_rpcb_classify_payload_fields)
    cmp     x0, #MAKO_RPCB_PV_V4
    b.ne    .Ltv_fail
    mov     x0, #7                  /* blobGasUsed without excessBlobGas -> invalid */
    bl      SYM(mako_rpcb_classify_payload_fields)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail

    mov     x0, #(HDR_FLAG_WITHDRAWALS | HDR_FLAG_BEACON_ROOT | HDR_FLAG_REQUESTS_HASH)
    bl      SYM(mako_rpcb_payload_ver_from_hdr)
    cmp     x0, #MAKO_RPCB_PV_V4
    b.ne    .Ltv_fail

    /* Sidecar + payload validation & apply_sidecar_hdr & v4_set_wd_root */
    add     x25, sp, #1120          /* sc: 1120..1191 */
    mov     x0, x25
    mov     x1, #SC_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #MAKO_SC_SIDECAR_V4
    str     x1, [x25, #SC_KIND]
    add     x0, x25, #SC_REQUESTS_HASH
    bl      SYM(mako_empty_requests_hash)
    mov     x0, #MAKO_RPCB_PV_V4
    mov     x1, #0                  /* wd_count */
    mov     x2, #0                  /* has_blob_tx */
    mov     x3, x25
    mov     x4, #0                  /* blob_hash_cnt */
    bl      SYM(mako_rpcb_validate_payload_with_sidecar)
    cbnz    x0, .Ltv_fail
    /* Non-empty withdrawals rejected */
    mov     x0, #MAKO_RPCB_PV_V4
    mov     x1, #1
    mov     x2, #0
    mov     x3, x25
    mov     x4, #0
    bl      SYM(mako_rpcb_validate_payload_with_sidecar)
    cmp     x0, #MAKO_RPCB_PERR_NONEMPTY_WD
    b.ne    .Ltv_fail

    mov     x0, x19
    mov     x1, x25
    bl      SYM(mako_rpcb_payload_apply_sidecar_hdr)
    cbnz    x0, .Ltv_fail
    add     x1, x25, #SC_REQUESTS_HASH
    mov     x0, x19
    bl      SYM(mako_rpcb_payload_v4_set_wd_root)
    cbnz    x0, .Ltv_fail

    /* --- 8. SSZ envelope length, decode_ssz, net_env encode/decode, V5 validate --- */
    mov     x0, #MAKO_RPCB_PV_V4
    mov     x1, #MAKO_SC_V4_FIXED
    bl      SYM(mako_rpcb_payload_ssz_env_len)
    cmp     x0, #(MAKO_SC_V4_FIXED + 32)
    b.ne    .Ltv_fail

    add     x26, sp, #1200          /* env: 1200..1351; buf: 1360..2031 (672B) */
    add     x20, sp, #1360
    mov     x0, x20
    mov     x1, #672
    bl      SYM(mako_bytes_zero)
    /* Build V4 network envelope hdr: 65B sig (v=27->0) + 32B beacon + 560B payload */
    mov     w1, #27
    strb    w1, [x20, #64]
    mov     w1, #0xde
    strb    w1, [x20, #65]
    mov     x0, x20
    mov     x1, #672
    mov     x2, #MAKO_RPCB_PV_V4
    mov     x3, x20                 /* sig65 */
    add     x4, x20, #65            /* beacon_root */
    mov     x5, #1
    bl      SYM(mako_rpcb_net_env_encode_hdr)
    cmp     x0, #97
    b.ne    .Ltv_fail
    ldrb    w1, [x20, #64]
    cbnz    w1, .Ltv_fail           /* normalized v=27 -> 0 */

    mov     x0, x26
    mov     x1, #MAKO_RPCB_PV_V4
    mov     x2, x20
    mov     x3, #(97 + MAKO_SC_V4_FIXED)
    bl      SYM(mako_rpcb_net_env_decode)
    cbnz    x0, .Ltv_fail
    ldr     x1, [x26, #RPCB_ENV_SSZ_OFF]
    cmp     x1, #97
    b.ne    .Ltv_fail
    ldr     x1, [x26, #RPCB_ENV_SSZ_LEN]
    cmp     x1, #MAKO_SC_V4_FIXED
    b.ne    .Ltv_fail
    /* Set IS_V5 flag and validate V5 envelope */
    ldr     x1, [x26, #RPCB_ENV_FLAGS]
    orr     x1, x1, #MAKO_RPCB_ENV_IS_V5
    str     x1, [x26, #RPCB_ENV_FLAGS]
    mov     x0, x26
    bl      SYM(mako_rpcb_env_v5_validate)
    cbnz    x0, .Ltv_fail

    /* Decode BaseExecutionPayloadEnvelope SSZ (32B beacon_root + 560B payload at x20+65) */
    mov     x0, x26
    add     x1, x20, #65
    mov     x2, #(32 + MAKO_SC_V4_FIXED)
    bl      SYM(mako_rpcb_payload_env_decode_ssz)
    cbnz    x0, .Ltv_fail
    ldr     x1, [x26, #RPCB_ENV_FLAGS]
    tst     x1, #MAKO_RPCB_ENV_HAS_BEACON
    b.eq    .Ltv_fail

    /* Base fee U256 saturation & pattr_extra_mode */
    mov     x1, #999
    stp     x1, xzr, [x20, #0]
    stp     xzr, xzr, [x20, #16]
    mov     x0, x20
    bl      SYM(mako_rpcb_hdr_base_fee_sat_u64)
    cmp     x0, #999
    b.ne    .Ltv_fail
    mov     x1, #1
    str     x1, [x20, #8]
    mov     x0, x20
    bl      SYM(mako_rpcb_hdr_base_fee_sat_u64)
    cmn     x0, #1
    b.ne    .Ltv_fail

    mov     x0, #0
    mov     x1, #1
    bl      SYM(mako_rpcb_pattr_extra_mode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail
    mov     x0, #1
    mov     x1, #1
    bl      SYM(mako_rpcb_pattr_extra_mode)
    cmp     x0, #MAKO_RPCB_PATTR_JOVIAN
    b.ne    .Ltv_fail

    mov     x0, #0
    b       .Ltv_done
.Ltv_fail:
    mov     x0, #1
.Ltv_done:
    add     sp, sp, #2048
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_rpc_block_vectors

/* Test 2: Deterministic PRNG fuzz across rpc_block codecs */
FN_BEGIN mako_test_rpc_block_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #256            /* prng(32), gi(168), fp(32), u256(32) */

    mov     x19, sp                 /* prng */
    mov     x0, x19
    movz    x1, #0x9101
    movk    x1, #0x5250, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x20, #64
.Ltf_loop:
    cbz     x20, .Ltf_pass
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x21, x0
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x22, x0

    /* Property 1: ts_ms = sec * 1000 + (rem % 1000) is always consistent */
    and     x1, x21, #0xffffffff
    mov     x2, #1000
    udiv    x3, x22, x2
    msub    x4, x3, x2, x22         /* rem in 0..999 */
    mul     x5, x1, x2
    add     x5, x5, x4
    mov     x0, x1
    mov     x1, x5
    mov     x2, #1
    bl      SYM(mako_rpcb_ts_ms_consistent)
    cbnz    x0, .Ltf_fail

    /* Property 2: effective_gas_price for EIP-1559 with max_fee >= base_fee stays in [base, max] */
    and     x23, x21, #0xffff       /* base_fee */
    and     x24, x22, #0xffff
    add     x24, x24, x23           /* max_fee >= base_fee */
    lsr     x2, x22, #16
    and     x2, x2, #0xffff         /* max_prio */
    mov     x0, #MAKO_TX_EIP1559
    mov     x1, x24
    mov     x3, x23
    mov     x4, #1
    bl      SYM(mako_rpcb_tx_effective_gas_price)
    cmp     x0, x23
    b.lo    .Ltf_fail
    cmp     x0, x24
    b.hi    .Ltf_fail

    /* Property 3: payload_ver_from_hdr always in [1..4] */
    mov     x0, x21
    bl      SYM(mako_rpcb_payload_ver_from_hdr)
    cmp     x0, #MAKO_RPCB_PV_V1
    b.lo    .Ltf_fail
    cmp     x0, #MAKO_RPCB_PV_V4
    b.hi    .Ltf_fail

    /* Property 4: gen_info set_time/set_fee/to_fee_params roundtrip */
    add     x23, sp, #32            /* gi */
    mov     x0, x23
    bl      SYM(mako_rpcb_gen_info_init)
    cbnz    x0, .Ltf_fail
    mov     x2, #15
    udiv    x3, x21, x2
    msub    x1, x3, x2, x21         /* idx in 0..14 */
    mov     x0, x23
    mov     x2, x22
    bl      SYM(mako_rpcb_gen_info_set_time)
    cbnz    x0, .Ltf_fail
    mov     x0, x23
    and     x1, x21, #0xffff
    and     x2, x22, #0xffff
    lsr     x3, x21, #16
    and     x3, x3, #0xffff
    mov     x4, #15
    bl      SYM(mako_rpcb_gen_info_set_fee)
    cbnz    x0, .Ltf_fail
    add     x0, sp, #200            /* fp */
    mov     x1, x23
    bl      SYM(mako_rpcb_gen_info_to_fee_params)
    cbnz    x0, .Ltf_fail

    sub     x20, x20, #1
    b       .Ltf_loop

.Ltf_pass:
    mov     x0, #0
    b       .Ltf_done
.Ltf_fail:
    mov     x0, #1
.Ltf_done:
    add     sp, sp, #256
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_rpc_block_fuzz
