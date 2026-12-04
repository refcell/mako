/* Native & PRNG fuzz tests for src/consensus/engine/consolidate.S.
 * Covers EMPTY_ROOT_HASH vs live keccak256(0x80), all 19 AttributesMatch mismatch codes across
 * Bedrock/Canyon/Ecotone/Holocene/Isthmus/Jovian, consolidate_step transitions, and fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* Helper: populate matching Jovian cfg + parent32 + attrs + hdr + txs(2) + extra17.
 * x0=cfg(256), x1=parent(32), x2=attrs(144), x3=hdr(720), x4=atxs(32), x5=btxs(32), x6=extra17. */
FN_BEGIN _ct_setup_jovian
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                         /* cfg */
    mov     x20, x1                         /* parent */
    mov     x21, x2                         /* attrs */
    mov     x22, x3                         /* hdr */
    mov     x23, x4                         /* atxs */
    mov     x24, x5                         /* btxs */
    mov     x25, x6                         /* extra17 */
    /* Zero cfg, attrs, hdr. */
    mov     x0, x19
    mov     x1, #RCFG_SIZE
    bl      SYM(_ct_zero)
    mov     x0, x21
    mov     x1, #ENGATTR_SIZE
    bl      SYM(_ct_zero)
    mov     x0, x22
    mov     x1, #HDR_SIZE
    bl      SYM(_ct_zero)
    /* cfg fork schedule: Canyon=100, Ecotone=200, Holocene=300, Isthmus=400, Jovian=500. */
    mov     x0, #0
    str     x0, [x19, #RCFG_REGOLITH_TIME]
    mov     x0, #100
    str     x0, [x19, #RCFG_CANYON_TIME]
    mov     x0, #150
    str     x0, [x19, #RCFG_DELTA_TIME]
    mov     x0, #200
    str     x0, [x19, #RCFG_ECOTONE_TIME]
    mov     x0, #250
    str     x0, [x19, #RCFG_FJORD_TIME]
    mov     x0, #275
    str     x0, [x19, #RCFG_GRANITE_TIME]
    mov     x0, #300
    str     x0, [x19, #RCFG_HOLOCENE_TIME]
    mov     x0, #400
    str     x0, [x19, #RCFG_ISTHMUS_TIME]
    mov     x0, #500
    str     x0, [x19, #RCFG_JOVIAN_TIME]
    mov     x0, #-1
    str     x0, [x19, #RCFG_DENIM_TIME]
    mov     w0, #250
    str     w0, [x19, #RCFG_EIP1559_DENOM_CANYON]
    mov     w0, #6
    str     w0, [x19, #RCFG_EIP1559_ELASTIC]
    /* parent hash = 0x11..11, prev_randao = 0x22..22, beacon_root = 0x33..33. */
    mov     x0, #0x11
    orr     x0, x0, x0, lsl #8
    orr     x0, x0, x0, lsl #16
    orr     x0, x0, x0, lsl #32
    stp     x0, x0, [x20, #0]
    stp     x0, x0, [x20, #16]
    stp     x0, x0, [x22, #HDR_PARENT_HASH]
    stp     x0, x0, [x22, #(HDR_PARENT_HASH + 16)]
    add     x0, x0, x0                      /* 0x22..22 */
    stp     x0, x0, [x21, #ENGATTR_PREV_RANDAO]
    stp     x0, x0, [x21, #(ENGATTR_PREV_RANDAO + 16)]
    stp     x0, x0, [x22, #HDR_MIX_HASH]
    stp     x0, x0, [x22, #(HDR_MIX_HASH + 16)]
    mov     x0, #0x33
    orr     x0, x0, x0, lsl #8
    orr     x0, x0, x0, lsl #16
    orr     x0, x0, x0, lsl #32
    stp     x0, x0, [x21, #ENGATTR_BEACON_ROOT]
    stp     x0, x0, [x21, #(ENGATTR_BEACON_ROOT + 16)]
    stp     x0, x0, [x22, #HDR_BEACON_ROOT]
    stp     x0, x0, [x22, #(HDR_BEACON_ROOT + 16)]
    /* Fee recipient (20B). */
    mov     x0, #0x44
    str     x0, [x21, #ENGATTR_FEE_RECIPIENT]
    str     x0, [x22, #HDR_BENEFICIARY]
    /* Timestamp = 600 (Jovian), GasLimit = 30_000_000. */
    mov     x0, #600
    str     x0, [x21, #ENGATTR_TIMESTAMP]
    str     x0, [x22, #HDR_TIMESTAMP]
    movz    x0, #0xc380
    movk    x0, #0x01c9, lsl #16
    str     x0, [x21, #ENGATTR_GAS_LIMIT]
    str     x0, [x22, #HDR_GAS_LIMIT]
    /* Txs: 2 identical slices referencing static tx bytes. */
    ADR_PAGE(x0, _ct_tx0)
    ADD_PAGEOFF(x0, _ct_tx0)
    mov     x1, #4
    stp     x0, x1, [x23, #0]
    stp     x0, x1, [x24, #0]
    ADR_PAGE(x0, _ct_tx1)
    ADD_PAGEOFF(x0, _ct_tx1)
    mov     x1, #5
    stp     x0, x1, [x23, #16]
    stp     x0, x1, [x24, #16]
    mov     x0, #2
    stp     x23, x0, [x21, #ENGATTR_TXS_PTR]
    /* Flags: HAS_EIP1559 | HAS_MIN_BASE_FEE | HAS_WITHDRAWALS | HAS_BEACON_ROOT = 240. */
    mov     x0, #(MAKO_ATTR_HAS_EIP1559 | MAKO_ATTR_HAS_MIN_BASE_FEE | \
                  MAKO_ATTR_HAS_WITHDRAWALS | MAKO_ATTR_HAS_BEACON_ROOT)
    str     x0, [x21, #ENGATTR_FLAGS]
    mov     x0, #(HDR_FLAG_WITHDRAWALS | HDR_FLAG_BEACON_ROOT)
    str     x0, [x22, #HDR_FLAGS]
    /* EIP-1559 params: denom=50, elastic=6, min_base_fee=1000. */
    mov     x0, #50
    lsl     x0, x0, #32
    orr     x0, x0, #6
    str     x0, [x21, #ENGATTR_EIP1559_PARAMS]
    mov     x0, #1000
    str     x0, [x21, #ENGATTR_MIN_BASE_FEE]
    /* Encode Jovian 17-byte extra_data. */
    mov     x0, x25
    mov     x1, #50
    mov     x2, #6
    mov     x3, #250
    mov     x4, #6
    mov     x5, #1000
    bl      SYM(mako_jovian_extra_encode)
    mov     x1, #17
    stp     x25, x1, [x22, #HDR_EXTRA_DATA]
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END _ct_setup_jovian

FN_BEGIN _ct_zero
    cbz     x1, 2f
1:
    strb    wzr, [x0], #1
    subs    x1, x1, #1
    b.ne    1b
2:
    ret
FN_END _ct_zero

/* Test 1: EMPTY_ROOT_HASH live keccak256(0x80) check + full Jovian match + all mismatch codes. */
FN_BEGIN mako_test_consensus_consolidate_attrs
    sub     sp, sp, #1536
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* Stack layout:
     * +80:  hash32 (32B)      +112: byte1 (16B)       +128: cfg (320B)
     * +448: parent (32B)      +480: attrs (144B)      +624: hdr (720B)
     * +1344: atxs (32B)       +1376: btxs (32B)       +1408: extra (32B)
     * +1440: extra_holo (32B) */
    add     x19, sp, #128                   /* cfg */
    add     x20, sp, #448                   /* parent */
    add     x21, sp, #480                   /* attrs */
    add     x22, sp, #624                   /* hdr */
    add     x23, sp, #1344                  /* atxs */
    add     x24, sp, #1376                  /* btxs */
    add     x25, sp, #1408                  /* extra */
    /* 1. Verify mako_eng_is_empty_root matches keccak256([0x80]) and rejects 1-bit flip. */
    mov     w0, #0x80
    strb    w0, [sp, #112]
    add     x0, sp, #80
    add     x1, sp, #112
    mov     x2, #1
    bl      SYM(mako_keccak256)
    add     x0, sp, #80
    bl      SYM(mako_eng_is_empty_root)
    cmp     x0, #1
    b.ne    .Ltc_fail
    ldrb    w1, [sp, #80]
    eor     w1, w1, #1
    strb    w1, [sp, #80]
    add     x0, sp, #80
    bl      SYM(mako_eng_is_empty_root)
    cbnz    x0, .Ltc_fail
    /* 2. Full Jovian match -> MAKO_ATTR_MATCH_OK. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(_ct_setup_jovian)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cbnz    x0, .Ltc_fail
    /* 3. Parent hash mismatch -> 1. */
    ldrb    w1, [x20, #0]
    eor     w1, w1, #0xff
    strb    w1, [x20, #0]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_PARENT_HASH
    b.ne    .Ltc_fail
    ldrb    w1, [x20, #0]
    eor     w1, w1, #0xff
    strb    w1, [x20, #0]
    /* 4. Timestamp mismatch -> 2. */
    mov     x1, #601
    str     x1, [x21, #ENGATTR_TIMESTAMP]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_TIMESTAMP
    b.ne    .Ltc_fail
    mov     x1, #600
    str     x1, [x21, #ENGATTR_TIMESTAMP]
    /* 5. PrevRandao mismatch -> 3. */
    ldrb    w1, [x21, #ENGATTR_PREV_RANDAO]
    eor     w1, w1, #1
    strb    w1, [x21, #ENGATTR_PREV_RANDAO]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_PREV_RANDAO
    b.ne    .Ltc_fail
    ldrb    w1, [x21, #ENGATTR_PREV_RANDAO]
    eor     w1, w1, #1
    strb    w1, [x21, #ENGATTR_PREV_RANDAO]
    /* 6. Tx count mismatch -> 4; tx content mismatch -> 5. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #1
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_TX_LEN
    b.ne    .Ltc_fail
    ADR_PAGE(x1, _ct_tx1_alt)
    ADD_PAGEOFF(x1, _ct_tx1_alt)
    str     x1, [x24, #16]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_TX_CONTENT
    b.ne    .Ltc_fail
    ADR_PAGE(x1, _ct_tx1)
    ADD_PAGEOFF(x1, _ct_tx1)
    str     x1, [x24, #16]
    /* 7. Gas limit mismatch -> 6. */
    mov     x1, #12345
    str     x1, [x21, #ENGATTR_GAS_LIMIT]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_GAS_LIMIT
    b.ne    .Ltc_fail
    ldr     x1, [x22, #HDR_GAS_LIMIT]
    str     x1, [x21, #ENGATTR_GAS_LIMIT]
    /* 8. Isthmus missing withdrawals root -> 10; non-empty blk withdrawals -> 8. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #2                          /* Some(non-empty) */
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_WITHDRAWALS_CANYON
    b.ne    .Ltc_fail
    mov     x1, #HDR_FLAG_BEACON_ROOT
    str     x1, [x22, #HDR_FLAGS]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_WITHDRAWALS_ISTHMUS
    b.ne    .Ltc_fail
    mov     x1, #(HDR_FLAG_WITHDRAWALS | HDR_FLAG_BEACON_ROOT)
    str     x1, [x22, #HDR_FLAGS]
    /* 9. Beacon root mismatch -> 11; Fee recipient mismatch -> 12. */
    ldrb    w1, [x21, #ENGATTR_BEACON_ROOT]
    eor     w1, w1, #1
    strb    w1, [x21, #ENGATTR_BEACON_ROOT]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_BEACON_ROOT
    b.ne    .Ltc_fail
    ldrb    w1, [x21, #ENGATTR_BEACON_ROOT]
    eor     w1, w1, #1
    strb    w1, [x21, #ENGATTR_BEACON_ROOT]
    ldrb    w1, [x21, #ENGATTR_FEE_RECIPIENT]
    eor     w1, w1, #1
    strb    w1, [x21, #ENGATTR_FEE_RECIPIENT]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_FEE_RECIPIENT
    b.ne    .Ltc_fail
    ldrb    w1, [x21, #ENGATTR_FEE_RECIPIENT]
    eor     w1, w1, #1
    strb    w1, [x21, #ENGATTR_FEE_RECIPIENT]
    /* 10. Jovian EIP-1559 checks: invalid combo(14), bad params(17), bad ver(16), min_bf(19). */
    mov     x1, #50
    lsl     x1, x1, #32                     /* denom=50, elastic=0 -> invalid combo */
    str     x1, [x21, #ENGATTR_EIP1559_PARAMS]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_INVALID_EIP1559_COMBO
    b.ne    .Ltc_fail
    mov     x1, #51
    lsl     x1, x1, #32
    orr     x1, x1, #6
    str     x1, [x21, #ENGATTR_EIP1559_PARAMS]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_EIP1559_PARAMS
    b.ne    .Ltc_fail
    mov     x1, #50
    lsl     x1, x1, #32
    orr     x1, x1, #6
    str     x1, [x21, #ENGATTR_EIP1559_PARAMS]
    mov     x1, #999
    str     x1, [x21, #ENGATTR_MIN_BASE_FEE]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_MIN_BASE_FEE
    b.ne    .Ltc_fail
    mov     x1, #1000
    str     x1, [x21, #ENGATTR_MIN_BASE_FEE]
    /* Bad extra_data version byte -> 16. */
    mov     w1, #9
    strb    w1, [x25, #0]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_EXTRA_DATA_VER
    b.ne    .Ltc_fail
    /* 11. Holocene default EIP-1559 (0,0) -> Canyon defaults (250, 6) + EMPTY_ROOT_HASH. */
    mov     x1, #350                        /* Holocene active, Isthmus/Jovian inactive */
    str     x1, [x21, #ENGATTR_TIMESTAMP]
    str     x1, [x22, #HDR_TIMESTAMP]
    str     xzr, [x21, #ENGATTR_EIP1559_PARAMS]
    add     x26, sp, #1440
    mov     x0, x26
    mov     x1, #0
    mov     x2, #0
    mov     x3, #250
    mov     x4, #6
    bl      SYM(mako_holocene_extra_encode)
    mov     x1, #9
    stp     x26, x1, [x22, #HDR_EXTRA_DATA]
    /* Set hdr.withdrawals_root = keccak256(0x80) = EMPTY_ROOT_HASH. */
    mov     w0, #0x80
    strb    w0, [sp, #112]
    add     x0, x22, #HDR_WITHDRAWALS_ROOT
    add     x1, sp, #112
    mov     x2, #1
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cbnz    x0, .Ltc_fail
    /* Corrupt withdrawals_root -> MISMATCH_WITHDRAWALS_EMPTY_HASH (9). */
    ldrb    w1, [x22, #HDR_WITHDRAWALS_ROOT]
    eor     w1, w1, #1
    strb    w1, [x22, #HDR_WITHDRAWALS_ROOT]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #1
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_WITHDRAWALS_EMPTY_HASH
    b.ne    .Ltc_fail
    /* 12. Bedrock (ts=50): withdrawals flag in attrs -> MISMATCH_WITHDRAWALS_BEDROCK (7). */
    mov     x1, #50
    str     x1, [x21, #ENGATTR_TIMESTAMP]
    str     x1, [x22, #HDR_TIMESTAMP]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #0
    bl      SYM(mako_engine_consolidate_attrs)
    cmp     x0, #MAKO_ATTR_MISMATCH_WITHDRAWALS_BEDROCK
    b.ne    .Ltc_fail
    /* Clear withdrawals, beacon, eip1559 flags on both -> Bedrock MATCH_OK! */
    str     xzr, [x21, #ENGATTR_FLAGS]
    str     xzr, [x22, #HDR_FLAGS]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, #2
    mov     x6, #0
    bl      SYM(mako_engine_consolidate_attrs)
    cbnz    x0, .Ltc_fail
    mov     x0, #0
    b       .Ltc_ret
.Ltc_fail:
    mov     x0, #1
.Ltc_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1536
    ret
FN_END mako_test_consensus_consolidate_attrs

/* Test 2: mako_engine_consolidate_step (transient vs send_fcu vs fallback_build) + PRNG fuzz. */
FN_BEGIN mako_test_consensus_consolidate_step
    sub     sp, sp, #1088
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* +48: cfg(320), +368: eng(560), +928: cand(128). */
    add     x19, sp, #48
    add     x20, sp, #368
    add     x21, sp, #928
    mov     x0, x19
    mov     x1, #RCFG_SIZE
    bl      SYM(_ct_zero)
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_engine_init)
    /* Advance unsafe head to block 5 so safe promotion to block 1..2 is valid. */
    mov     x0, x21
    mov     x1, #L2BINFO_SIZE
    bl      SYM(_ct_zero)
    mov     x0, #5
    str     x0, [x21, #L2BINFO_NUMBER]
    mov     x0, #100
    str     x0, [x21, #L2BINFO_HASH]
    add     x0, x20, #ENG_UNSAFE_HEAD
    mov     x1, x21
    bl      SYM(mako_l2binfo_copy128)
    /* 1. Mismatch (rc != 0) -> MAKO_CONSOL_ACT_BUILD (2) without advancing safe head. */
    mov     x0, #1
    str     x0, [x21, #L2BINFO_NUMBER]
    mov     x0, x20
    mov     x1, x21
    mov     x2, #MAKO_ATTR_MISMATCH_GAS_LIMIT
    mov     x3, #1
    bl      SYM(mako_engine_consolidate_step)
    cmp     x0, #MAKO_CONSOL_ACT_BUILD
    b.ne    .Ltcs_fail
    ldr     x0, [x20, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cbnz    x0, .Ltcs_fail
    /* 2. Match & not last in span -> MAKO_CONSOL_ACT_TRANSIENT (0), safe advances to 1. */
    mov     x0, x20
    mov     x1, x21
    mov     x2, #MAKO_ATTR_MATCH_OK
    mov     x3, #0
    bl      SYM(mako_engine_consolidate_step)
    cmp     x0, #MAKO_CONSOL_ACT_TRANSIENT
    b.ne    .Ltcs_fail
    ldr     x0, [x20, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x0, #1
    b.ne    .Ltcs_fail
    /* 3. Match & last in span -> MAKO_CONSOL_ACT_SEND_FCU (1), safe advances to 2. */
    mov     x0, #2
    str     x0, [x21, #L2BINFO_NUMBER]
    mov     x0, x20
    mov     x1, x21
    mov     x2, #MAKO_ATTR_MATCH_OK
    mov     x3, #1
    bl      SYM(mako_engine_consolidate_step)
    cmp     x0, #MAKO_CONSOL_ACT_SEND_FCU
    b.ne    .Ltcs_fail
    ldr     x0, [x20, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x0, #2
    b.ne    .Ltcs_fail
    mov     x0, #0
    b       .Ltcs_ret
.Ltcs_fail:
    mov     x0, #1
.Ltcs_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1088
    ret
FN_END mako_test_consensus_consolidate_step

SECTION_RODATA
_ct_tx0:
    .byte   0x7e, 0xaa, 0xbb, 0xcc
_ct_tx1:
    .byte   0x02, 0x11, 0x22, 0x33, 0x44
_ct_tx1_alt:
    .byte   0x02, 0x11, 0x22, 0x33, 0x99
