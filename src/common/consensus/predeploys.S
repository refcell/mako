/*
 * src/common/consensus/predeploys.S — OP Stack & Base L2 predeploy registry,
 * O(1) address classifier, EIP-1967 code-namespace derivation, fee-vault &
 * system depositor predicates, and protocol upgrade deployer registry.
 *
 * Matches base/base crates/common/consensus/src/predeploys.rs (25 predeploys,
 * SystemAddresses::DEPOSITOR_ACCOUNT, and 8 Deployers).
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

/* Special 20-byte addresses outside 0x4200...00XX (60 bytes total):
 *   +0:  LEGACY_ERC20_ETH  0xDeadDeAddeAddEAddeadDEaDDEAdDeaDDeAD0000
 *   +20: BEACON_BLOCK_ROOT 0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02
 *   +40: DEPOSITOR_ACCOUNT 0xDeaDDEaDDeAdDeAdDEAdDEaddeAddEAdDEAd0001
 */
        .balign 8
SYM(mako_predeploy_special):
        .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad
        .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0x00,0x00
        .byte 0x00,0x0f,0x3d,0xf6,0xd7,0x32,0x80,0x7e,0xf1,0x31
        .byte 0x9f,0xb7,0xb8,0xbb,0x85,0x22,0xd0,0xbe,0xac,0x02
        .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad
        .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0x00,0x01

/* Low byte of 0x4200...00XX for each Predeploys::ALL ID 0..24 (2 & 20 special). */
        .balign 8
SYM(mako_predeploy_id_to_lo):
        .byte 0x00,0x02,0x00,0x06,0x07,0x10,0x11,0x12
        .byte 0x13,0x0f,0x42,0x15,0x16,0x14,0x17,0x18
        .byte 0x19,0x1a,0x20,0x21,0x00,0x1b,0x22,0x23
        .byte 0x30

/* O(1) lookup table for 0x4200...00XX (indices 0x00..0x42, 0xff = none). */
        .balign 8
SYM(mako_predeploy_lut42):
        /* 0x00..0x07 */
        .byte 0x00,0xff,0x01,0xff,0xff,0xff,0x03,0x04
        /* 0x08..0x0f */
        .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x09
        /* 0x10..0x17 */
        .byte 0x05,0x06,0x07,0x08,0x0d,0x0b,0x0c,0x0e
        /* 0x18..0x1f */
        .byte 0x0f,0x10,0x11,0x15,0xff,0xff,0xff,0xff
        /* 0x20..0x27 */
        .byte 0x12,0x13,0x16,0x17,0xff,0xff,0xff,0xff
        /* 0x28..0x2f */
        .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
        /* 0x30..0x37 */
        .byte 0x18,0xff,0xff,0xff,0xff,0xff,0xff,0xff
        /* 0x38..0x3f */
        .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
        /* 0x40..0x42 */
        .byte 0xff,0xff,0x0a

.text

/* --------------------------------------------------------------------------
 * mako_predeploy_addr(u8 *out20, u64 id) -> i64
 * Copies canonical 20-byte predeploy address for id < 25 into out20.
 * Returns MAKO_OK or MAKO_ERR_BOUNDS.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_predeploy_addr
        cmp     x1, #MAKO_PREDEPLOY_COUNT
        b.hs    .Lpa_oob
        cmp     x1, #MAKO_PREDEPLOY_LEGACY_ERC20_ETH
        b.eq    .Lpa_legacy_eth
        cmp     x1, #MAKO_PREDEPLOY_BEACON_BLOCK_ROOT
        b.eq    .Lpa_beacon
        ADR_PAGE(x3, SYM(mako_predeploy_id_to_lo))
        ADD_PAGEOFF(x3, SYM(mako_predeploy_id_to_lo))
        ldrb    w2, [x3, x1]
        mov     x4, #0x42
        lsl     w2, w2, #24
        str     x4, [x0, #0]
        str     xzr, [x0, #8]
        str     w2, [x0, #16]
        mov     x0, #MAKO_OK
        ret
.Lpa_legacy_eth:
        ADR_PAGE(x3, SYM(mako_predeploy_special))
        ADD_PAGEOFF(x3, SYM(mako_predeploy_special))
        ldr     x4, [x3, #0]
        ldr     x5, [x3, #8]
        ldr     w6, [x3, #16]
        str     x4, [x0, #0]
        str     x5, [x0, #8]
        str     w6, [x0, #16]
        mov     x0, #MAKO_OK
        ret
.Lpa_beacon:
        ADR_PAGE(x3, SYM(mako_predeploy_special))
        ADD_PAGEOFF(x3, SYM(mako_predeploy_special))
        ldr     x4, [x3, #20]
        ldr     x5, [x3, #28]
        ldr     w6, [x3, #36]
        str     x4, [x0, #0]
        str     x5, [x0, #8]
        str     w6, [x0, #16]
        mov     x0, #MAKO_OK
        ret
.Lpa_oob:
        mov     x0, #MAKO_ERR_BOUNDS
        ret
FN_END mako_predeploy_addr

/* --------------------------------------------------------------------------
 * mako_predeploy_classify(const u8 *addr20) -> i64
 * O(1) classifier: returns predeploy ID 0..24 if addr20 matches one of the
 * 25 Base/OP Stack predeploys in Predeploys::ALL, else MAKO_ERR_INVALID (-1).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_predeploy_classify
        ldr     x1, [x0, #0]
        ldr     x2, [x0, #8]
        ldr     w3, [x0, #16]
        sub     x4, x1, #0x42
        orr     x4, x4, x2
        ubfx    w5, w3, #0, #24
        orr     x4, x4, x5
        cbnz    x4, .Lpc_special
        lsr     w5, w3, #24
        cmp     w5, #0x42
        b.hi    .Lpc_none
        ADR_PAGE(x6, SYM(mako_predeploy_lut42))
        ADD_PAGEOFF(x6, SYM(mako_predeploy_lut42))
        ldrb    w0, [x6, x5]
        cmp     w0, #0xff
        b.eq    .Lpc_none
        ret
.Lpc_special:
        ADR_PAGE(x6, SYM(mako_predeploy_special))
        ADD_PAGEOFF(x6, SYM(mako_predeploy_special))
        /* +0: LEGACY_ERC20_ETH */
        ldr     x7, [x6, #0]
        eor     x4, x1, x7
        ldr     x7, [x6, #8]
        eor     x5, x2, x7
        orr     x4, x4, x5
        ldr     w7, [x6, #16]
        eor     w5, w3, w7
        orr     x4, x4, x5
        cbnz    x4, .Lpc_beacon
        mov     x0, #MAKO_PREDEPLOY_LEGACY_ERC20_ETH
        ret
.Lpc_beacon:
        /* +20: BEACON_BLOCK_ROOT */
        ldr     x7, [x6, #20]
        eor     x4, x1, x7
        ldr     x7, [x6, #28]
        eor     x5, x2, x7
        orr     x4, x4, x5
        ldr     w7, [x6, #36]
        eor     w5, w3, w7
        orr     x4, x4, x5
        cbnz    x4, .Lpc_none
        mov     x0, #MAKO_PREDEPLOY_BEACON_BLOCK_ROOT
        ret
.Lpc_none:
        mov     x0, #MAKO_ERR_INVALID
        ret
FN_END mako_predeploy_classify

/* --------------------------------------------------------------------------
 * mako_predeploy_is_in_namespace(const u8 *addr20) -> u64
 * Branchless O(1) check: returns 1 iff addr20 is inside the 2048-address
 * OP Stack predeploy proxy range 0x4200...0000 .. 0x4200...07ff, else 0.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_predeploy_is_in_namespace
        ldr     x1, [x0, #0]
        ldr     x2, [x0, #8]
        ldr     w3, [x0, #16]
        sub     x4, x1, #0x42
        orr     x4, x4, x2
        ubfx    w5, w3, #0, #16
        orr     x4, x4, x5
        ubfx    w5, w3, #19, #5
        orr     x4, x4, x5
        cmp     x4, #0
        cset    x0, eq
        ret
FN_END mako_predeploy_is_in_namespace

/* --------------------------------------------------------------------------
 * mako_predeploy_code_addr(u8 *out20, const u8 *proxy20) -> i64
 * Derives the EIP-1967 implementation code-namespace address
 * 0xc0d3c0d3c0d3c0d3c0d3c0d3c0d3c0d3c0d3XXXX for proxy20 in 0x4200...0000..07ff.
 * Alias-safe (out20 == proxy20 allowed). Returns MAKO_OK or MAKO_ERR_INVALID.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_predeploy_code_addr
        ldr     x2, [x1, #0]
        ldr     x3, [x1, #8]
        ldr     w4, [x1, #16]
        sub     x5, x2, #0x42
        orr     x5, x5, x3
        ubfx    w6, w4, #0, #16
        orr     x5, x5, x6
        ubfx    w6, w4, #19, #5
        orr     x5, x5, x6
        cbnz    x5, .Lca_bad
        movz    x5, #0xd3c0
        movk    x5, #0xd3c0, lsl #16
        movk    x5, #0xd3c0, lsl #32
        movk    x5, #0xd3c0, lsl #48
        lsr     w4, w4, #16
        lsl     w4, w4, #16
        movz    w6, #0xd3c0
        orr     w4, w4, w6
        str     x5, [x0, #0]
        str     x5, [x0, #8]
        str     w4, [x0, #16]
        mov     x0, #MAKO_OK
        ret
.Lca_bad:
        mov     x0, #MAKO_ERR_INVALID
        ret
FN_END mako_predeploy_code_addr

/* --------------------------------------------------------------------------
 * mako_predeploy_is_fee_vault(const u8 *addr20) -> u64
 * O(1) predicate: returns 1 iff addr20 is SEQUENCER_FEE_VAULT (0x11),
 * BASE_FEE_VAULT (0x19), L1_FEE_VAULT (0x1a), or OPERATOR_FEE_VAULT (0x1b).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_predeploy_is_fee_vault
        ldr     x1, [x0, #0]
        ldr     x2, [x0, #8]
        ldr     w3, [x0, #16]
        sub     x4, x1, #0x42
        orr     x4, x4, x2
        ubfx    w5, w3, #0, #24
        orr     x4, x4, x5
        cbnz    x4, .Lfv_no
        lsr     w5, w3, #24
        cmp     w5, #31
        b.hi    .Lfv_no
        /* Bitmask for {0x11, 0x19, 0x1a, 0x1b} = 0x0e020000 */
        movz    w6, #0x0e02, lsl #16
        lsr     w6, w6, w5
        and     w0, w6, #1
        ret
.Lfv_no:
        mov     x0, #0
        ret
FN_END mako_predeploy_is_fee_vault

/* --------------------------------------------------------------------------
 * mako_predeploy_is_depositor(const u8 *addr20) -> u64
 * Branchless O(1) check: returns 1 iff addr20 == DEPOSITOR_ACCOUNT
 * (0xDeaDDEaDDeAdDeAdDEAdDEaddeAddEAdDEAd0001), else 0.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_predeploy_is_depositor
        ADR_PAGE(x6, SYM(mako_predeploy_special))
        ADD_PAGEOFF(x6, SYM(mako_predeploy_special))
        ldr     x1, [x0, #0]
        ldr     x2, [x0, #8]
        ldr     w3, [x0, #16]
        ldr     x7, [x6, #40]
        eor     x4, x1, x7
        ldr     x7, [x6, #48]
        eor     x5, x2, x7
        orr     x4, x4, x5
        ldr     w7, [x6, #56]
        eor     w5, w3, w7
        orr     x4, x4, x5
        cmp     x4, #0
        cset    x0, eq
        ret
FN_END mako_predeploy_is_depositor

/* --------------------------------------------------------------------------
 * mako_predeploy_depositor_addr(u8 *out20) -> void
 * Writes SystemAddresses::DEPOSITOR_ACCOUNT (20 bytes) to out20.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_predeploy_depositor_addr
        ADR_PAGE(x1, SYM(mako_predeploy_special))
        ADD_PAGEOFF(x1, SYM(mako_predeploy_special))
        ldr     x2, [x1, #40]
        ldr     x3, [x1, #48]
        ldr     w4, [x1, #56]
        str     x2, [x0, #0]
        str     x3, [x0, #8]
        str     w4, [x0, #16]
        ret
FN_END mako_predeploy_depositor_addr

/* --------------------------------------------------------------------------
 * mako_deployer_addr(u8 *out20, u64 id) -> i64
 * Writes protocol upgrade deployer address 0x4210...0000 | id for id < 8.
 * Returns MAKO_OK or MAKO_ERR_BOUNDS.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_deployer_addr
        cmp     x1, #MAKO_DEPLOYER_COUNT
        b.hs    .Lda_oob
        movz    x2, #0x1042
        lsl     w3, w1, #24
        str     x2, [x0, #0]
        str     xzr, [x0, #8]
        str     w3, [x0, #16]
        mov     x0, #MAKO_OK
        ret
.Lda_oob:
        mov     x0, #MAKO_ERR_BOUNDS
        ret
FN_END mako_deployer_addr

/* --------------------------------------------------------------------------
 * mako_deployer_classify(const u8 *addr20) -> i64
 * O(1) classifier for Deployers::{ECOTONE_L1_BLOCK..JOVIAN_GAS_PRICE_ORACLE}.
 * Returns 0..7 or MAKO_ERR_INVALID (-1).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_deployer_classify
        ldr     x1, [x0, #0]
        ldr     x2, [x0, #8]
        ldr     w3, [x0, #16]
        movz    x5, #0x1042
        eor     x4, x1, x5
        orr     x4, x4, x2
        ubfx    w5, w3, #0, #24
        orr     x4, x4, x5
        cbnz    x4, .Ldc_none
        lsr     w0, w3, #24
        cmp     w0, #MAKO_DEPLOYER_COUNT
        b.hs    .Ldc_none
        ret
.Ldc_none:
        mov     x0, #MAKO_ERR_INVALID
        ret
FN_END mako_deployer_classify
