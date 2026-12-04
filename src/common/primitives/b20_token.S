/* Base B-20 token, EIP-2612 permit, ERC-7201 namespace & ERC-8056 multiplier primitives.
 *
 * Pure AArch64 assembly matching public base/base crates/common/precompiles:
 *   - common/ops/{roles,permit,credit_recipient}.rs
 *   - common/{core_storage,token_accounting}.rs
 *   - b20_asset/{storage,logic/v2}.rs, b20_stablecoin/storage.rs
 *   - policy/storage.rs, activation/storage.rs, nonce/storage.rs
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

    SECTION_RODATA

/* 9 canonical B-20 AccessControl role IDs (32 bytes each). */
    .p2align 5
    .globl SYM(mako_b20_role_tbl)
SYM(mako_b20_role_tbl):
    /* 0: DEFAULT_ADMIN_ROLE = 0x00..00 */
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    /* 1: keccak256("MINT_ROLE") */
    .byte 0x15, 0x4c, 0x00, 0x81, 0x98, 0x33, 0xda, 0xc6
    .byte 0x01, 0xee, 0x5d, 0xdd, 0xed, 0x6f, 0xda, 0x79
    .byte 0xd9, 0xd8, 0xb5, 0x06, 0xb9, 0x11, 0xb3, 0xdb
    .byte 0xd5, 0x4c, 0xdb, 0x95, 0xfe, 0x6c, 0x36, 0x86
    /* 2: keccak256("BURN_ROLE") */
    .byte 0xe9, 0x7b, 0x13, 0x72, 0x54, 0x05, 0x8b, 0xd9
    .byte 0x4f, 0x28, 0xd2, 0xf3, 0xeb, 0x79, 0xe2, 0xd3
    .byte 0x40, 0x74, 0xff, 0xb4, 0x88, 0xd0, 0x42, 0xe3
    .byte 0xbc, 0x95, 0x8e, 0x0a, 0x57, 0xd2, 0xfa, 0x22
    /* 3: keccak256("BURN_BLOCKED_ROLE") */
    .byte 0x74, 0x08, 0xfd, 0xc0, 0xd3, 0x1c, 0x7b, 0xcb
    .byte 0x34, 0x9e, 0xab, 0x61, 0x1f, 0x5d, 0x11, 0x68
    .byte 0xac, 0xd4, 0x30, 0x35, 0x74, 0x99, 0x3f, 0x8c
    .byte 0xdc, 0x98, 0xb1, 0xcd, 0x18, 0xc4, 0x1c, 0xae
    /* 4: keccak256("SEIZE_ROLE") */
    .byte 0x34, 0x69, 0xb8, 0xb0, 0xd8, 0x9e, 0x96, 0x04
    .byte 0xf8, 0x51, 0x0e, 0xd1, 0x43, 0xf7, 0x4a, 0x83
    .byte 0x36, 0xd2, 0x29, 0x55, 0xd4, 0xf8, 0x3e, 0x23
    .byte 0xbf, 0x53, 0xd9, 0x41, 0x4e, 0x27, 0xf4, 0x32
    /* 5: keccak256("PAUSE_ROLE") */
    .byte 0x13, 0x9c, 0x28, 0x98, 0x04, 0x0e, 0xf1, 0x69
    .byte 0x10, 0xdc, 0x9f, 0x44, 0xdc, 0x69, 0x7d, 0xf7
    .byte 0x93, 0x63, 0xda, 0x76, 0x7d, 0x8b, 0xc9, 0x2f
    .byte 0x2e, 0x31, 0x03, 0x12, 0xb8, 0x16, 0xe4, 0x6d
    /* 6: keccak256("UNPAUSE_ROLE") */
    .byte 0x26, 0x5b, 0x22, 0x0c, 0x5a, 0x88, 0x91, 0xef
    .byte 0xdd, 0x9e, 0x1b, 0x1b, 0x7f, 0xa7, 0x2f, 0x25
    .byte 0x7b, 0xd5, 0x16, 0x9f, 0x8d, 0x87, 0xe3, 0x19
    .byte 0xcf, 0x3d, 0xad, 0x6f, 0xf5, 0x2b, 0x94, 0xae
    /* 7: keccak256("METADATA_ROLE") */
    .byte 0x6b, 0xd6, 0xb5, 0x31, 0x8a, 0x46, 0xe5, 0xff
    .byte 0xf5, 0x72, 0xd5, 0xe4, 0x25, 0x8a, 0x20, 0x77
    .byte 0x4a, 0xab, 0x40, 0xcc, 0x35, 0xac, 0x76, 0x80
    .byte 0x65, 0x4b, 0x90, 0x81, 0xfc, 0xc8, 0x2f, 0x80
    /* 8: keccak256("OPERATOR_ROLE") */
    .byte 0x97, 0x66, 0x70, 0x70, 0xc5, 0x4e, 0xf1, 0x82
    .byte 0xb0, 0xf5, 0x85, 0x8b, 0x03, 0x4b, 0xea, 0xc1
    .byte 0xb6, 0xf3, 0x08, 0x9a, 0xa2, 0xd3, 0x18, 0x8b
    .byte 0xb1, 0xe8, 0x92, 0x9f, 0x4f, 0xa9, 0xb9, 0x29

/* 6 canonical ERC-7201 namespace storage roots (32 bytes big-endian each). */
    .p2align 5
    .globl SYM(mako_b20_ns_tbl)
SYM(mako_b20_ns_tbl):
    /* 0: erc7201("base.b20") */
    .byte 0xc7, 0x8b, 0x71, 0xfe, 0xe7, 0x95, 0xdd, 0xd7
    .byte 0x4a, 0xff, 0x64, 0xea, 0x9b, 0x24, 0x74, 0x19
    .byte 0x4c, 0x93, 0x8c, 0x31, 0x96, 0x43, 0x0e, 0x10
    .byte 0xbb, 0x5f, 0x01, 0xed, 0x48, 0x43, 0x40, 0x00
    /* 1: erc7201("base.b20.asset") */
    .byte 0xfd, 0xc6, 0xd4, 0x55, 0x2d, 0x12, 0x86, 0xad
    .byte 0xe4, 0xd9, 0xfa, 0xcd, 0xbf, 0x0f, 0xb5, 0x0d
    .byte 0x2e, 0xc9, 0xb8, 0x9a, 0x90, 0xe1, 0x04, 0xf2
    .byte 0x6f, 0xd2, 0x77, 0x58, 0x5e, 0x37, 0x4b, 0x00
    /* 2: erc7201("base.b20.stablecoin") */
    .byte 0x35, 0x82, 0x79, 0x75, 0xa0, 0x6c, 0xa0, 0xe9
    .byte 0x36, 0x7e, 0xa3, 0x12, 0x9b, 0x19, 0x44, 0x1d
    .byte 0x45, 0xd0, 0xca, 0x58, 0xe3, 0x0b, 0x76, 0x93
    .byte 0xf0, 0x9e, 0x73, 0xd0, 0x94, 0x3d, 0x62, 0x00
    /* 3: erc7201("base.policy_registry") */
    .byte 0x00, 0x50, 0x3a, 0xeb, 0x06, 0x98, 0x2f, 0xa1
    .byte 0xfe, 0x31, 0x51, 0xdc, 0x68, 0xf9, 0x0b, 0x39
    .byte 0x46, 0xc5, 0x5c, 0x44, 0x9d, 0xfd, 0x44, 0x7e
    .byte 0x49, 0xdc, 0xae, 0xce, 0x71, 0xba, 0x4a, 0x00
    /* 4: erc7201("base.activation_registry") */
    .byte 0x43, 0xee, 0x1b, 0xbe, 0x25, 0xe9, 0x88, 0x52
    .byte 0x1c, 0xcc, 0xd8, 0xb2, 0xc8, 0xfb, 0xd3, 0x8c
    .byte 0x82, 0x87, 0xeb, 0xff, 0x8e, 0x07, 0x4e, 0x82
    .byte 0x5a, 0x70, 0xdf, 0xd3, 0x88, 0x5c, 0xce, 0x00
    /* 5: erc7201("base.nonce_manager") */
    .byte 0x9d, 0x3e, 0xa3, 0x2a, 0xd2, 0x57, 0x74, 0xa4
    .byte 0x64, 0x82, 0xeb, 0xba, 0xe0, 0x19, 0xe8, 0xda
    .byte 0x42, 0x42, 0x10, 0x9d, 0x16, 0x4d, 0x32, 0x4a
    .byte 0x59, 0xaa, 0x78, 0x75, 0x15, 0xb9, 0xfe, 0x00

/* EIP-712 / EIP-2612 B-20 domain & permit typehash constants. */
    .p2align 5
    .globl SYM(mako_b20_domain_typehash)
SYM(mako_b20_domain_typehash):
    /* keccak256("EIP712Domain(string name,string version,"
       "uint256 chainId,address verifyingContract)") */
    .byte 0x8b, 0x73, 0xc3, 0xc6, 0x9b, 0xb8, 0xfe, 0x3d
    .byte 0x51, 0x2e, 0xcc, 0x4c, 0xf7, 0x59, 0xcc, 0x79
    .byte 0x23, 0x9f, 0x7b, 0x17, 0x9b, 0x0f, 0xfa, 0xca
    .byte 0xa9, 0xa7, 0x5d, 0x52, 0x2b, 0x39, 0x40, 0x0f

    .p2align 5
    .globl SYM(mako_b20_version1_hash)
SYM(mako_b20_version1_hash):
    /* keccak256("1") */
    .byte 0xc8, 0x9e, 0xfd, 0xaa, 0x54, 0xc0, 0xf2, 0x0c
    .byte 0x7a, 0xdf, 0x61, 0x28, 0x82, 0xdf, 0x09, 0x50
    .byte 0xf5, 0xa9, 0x51, 0x63, 0x7e, 0x03, 0x07, 0xcd
    .byte 0xcb, 0x4c, 0x67, 0x2f, 0x29, 0x8b, 0x8b, 0xc6

    .p2align 5
    .globl SYM(mako_b20_permit_typehash)
SYM(mako_b20_permit_typehash):
    /* keccak256("Permit(address owner,address spender,"
       "uint256 value,uint256 nonce,uint256 deadline)") */
    .byte 0x6e, 0x71, 0xed, 0xae, 0x12, 0xb1, 0xb9, 0x7f
    .byte 0x4d, 0x1f, 0x60, 0x37, 0x0f, 0xef, 0x10, 0x10
    .byte 0x5f, 0xa2, 0xfa, 0xae, 0x01, 0x26, 0x11, 0x4a
    .byte 0x16, 0x9c, 0x64, 0x84, 0x5d, 0x61, 0x26, 0xc9

    .text

/* 1. i64 mako_b20_role_id(u8 out32[32], u64 role) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_b20_role_id
    cmp     x1, #MAKO_B20_ROLE_COUNT
    b.hs    .Lb20_role_inv
    ADR_PAGE(x2, SYM(mako_b20_role_tbl))
    ADD_PAGEOFF(x2, SYM(mako_b20_role_tbl))
    add     x2, x2, x1, lsl #5
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Lb20_role_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_b20_role_id

/* 2. i64 mako_b20_ns_root(u8 out32[32], u64 ns) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_b20_ns_root
    cmp     x1, #MAKO_B20_NS_COUNT
    b.hs    .Lb20_nsr_inv
    ADR_PAGE(x2, SYM(mako_b20_ns_tbl))
    ADD_PAGEOFF(x2, SYM(mako_b20_ns_tbl))
    add     x2, x2, x1, lsl #5
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Lb20_nsr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_b20_ns_root

/* 3. i64 mako_b20_ns_slot(u8 out32[32], u64 ns, u64 offset) -> MAKO_OK or MAKO_ERR_INVALID.
 * Computes big-endian 256-bit (erc7201_root(ns) + offset) mod 2^256. */
FN_BEGIN mako_b20_ns_slot
    cmp     x1, #MAKO_B20_NS_COUNT
    b.hs    .Lb20_nss_inv
    mov     x7, x2
    ADR_PAGE(x2, SYM(mako_b20_ns_tbl))
    ADD_PAGEOFF(x2, SYM(mako_b20_ns_tbl))
    add     x2, x2, x1, lsl #5
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    rev     x6, x6
    rev     x5, x5
    rev     x4, x4
    rev     x3, x3
    adds    x6, x6, x7
    adcs    x5, x5, xzr
    adcs    x4, x4, xzr
    adc     x3, x3, xzr
    rev     x6, x6
    rev     x5, x5
    rev     x4, x4
    rev     x3, x3
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Lb20_nss_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_b20_ns_slot

/* 4. void mako_b20_transfer_policies_pack(MakoU256 *out, u64 sender, u64 receiver,
 *                                         u64 executor, u64 reserved). */
FN_BEGIN mako_b20_transfer_policies_pack
    stp     x1, x2, [x0, #U256_W0]
    stp     x3, x4, [x0, #U256_W2]
    ret
FN_END mako_b20_transfer_policies_pack

/* 5. void mako_b20_transfer_policies_unpack(u64 out4[4], const MakoU256 *word). */
FN_BEGIN mako_b20_transfer_policies_unpack
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_b20_transfer_policies_unpack

/* 6. void mako_b20_pending_mult_pack(MakoU256 *out, const MakoU256 *cur,
 *                                    u64 mult_lo, u64 mult_hi, u64 effective_at).
 * Preserves cur->w3 (upper 64 reserved bits); alias-safe when out == cur. */
FN_BEGIN mako_b20_pending_mult_pack
    ldr     x5, [x1, #U256_W3]
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_b20_pending_mult_pack

/* 7. void mako_b20_pending_mult_unpack(u64 out3[3], const MakoU256 *word). */
FN_BEGIN mako_b20_pending_mult_unpack
    ldp     x2, x3, [x1, #U256_W0]
    ldr     x4, [x1, #U256_W2]
    stp     x2, x3, [x0, #0]
    str     x4, [x0, #16]
    ret
FN_END mako_b20_pending_mult_unpack

/* 8. u64 mako_b20_is_valid_decimals(u64 variant, u64 decimals) -> 1 valid, 0 invalid.
 * Asset: [6, 18]; Stablecoin: 6; other variant: 0. */
FN_BEGIN mako_b20_is_valid_decimals
    cmp     x0, #MAKO_B20_VARIANT_ASSET
    b.eq    .Lb20_dec_asset
    cmp     x0, #MAKO_B20_VARIANT_STABLECOIN
    b.eq    .Lb20_dec_stable
    mov     x0, #0
    ret
.Lb20_dec_asset:
    sub     x2, x1, #MAKO_B20_MIN_DECIMALS
    cmp     x2, #(MAKO_B20_MAX_DECIMALS - MAKO_B20_MIN_DECIMALS)
    cset    x0, ls
    ret
.Lb20_dec_stable:
    cmp     x1, #MAKO_B20_STABLECOIN_DECIMALS
    cset    x0, eq
    ret
FN_END mako_b20_is_valid_decimals

/* 9. u64 mako_b20_effective_decimals(u64 stored_decimals) -> stored==0 ? 6 : stored. */
FN_BEGIN mako_b20_effective_decimals
    mov     x1, #MAKO_B20_MIN_DECIMALS
    cmp     x0, #0
    csel    x0, x1, x0, eq
    ret
FN_END mako_b20_effective_decimals

/* 10. i64 mako_b20_validate_currency(const u8 *ptr, u64 len) -> MAKO_OK or MAKO_ERR_INVALID.
 * Non-empty and every byte in ASCII uppercase 'A'..'Z' (0x41..=0x5a). */
FN_BEGIN mako_b20_validate_currency
    cbz     x1, .Lb20_cur_inv
    mov     x2, #0
.Lb20_cur_loop:
    cmp     x2, x1
    b.hs    .Lb20_cur_ok
    ldrb    w3, [x0, x2]
    sub     w3, w3, #0x41
    cmp     w3, #25
    b.hi    .Lb20_cur_inv
    add     x2, x2, #1
    b       .Lb20_cur_loop
.Lb20_cur_ok:
    mov     x0, #MAKO_OK
    ret
.Lb20_cur_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_b20_validate_currency

/* 11. u64 mako_b20_is_valid_credit_recipient(const u8 addr[20], const u8 token[20]).
 * ExcludingZeroAndSelf: returns 1 iff addr != 0 && addr != token, else 0. */
FN_BEGIN mako_b20_is_valid_credit_recipient
    ldr     x2, [x0, #0]
    ldr     x3, [x0, #8]
    ldr     w4, [x0, #16]
    orr     x5, x2, x3
    orr     x5, x5, x4
    cbz     x5, .Lb20_cr_no
    ldr     x6, [x1, #0]
    ldr     x7, [x1, #8]
    ldr     w8, [x1, #16]
    eor     x2, x2, x6
    eor     x3, x3, x7
    eor     x4, x4, x8
    orr     x2, x2, x3
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, ne
    ret
.Lb20_cr_no:
    mov     x0, #0
    ret
FN_END mako_b20_is_valid_credit_recipient

/* 12. u64 mako_b20_is_valid_supply_cap(const MakoU256 *cap) -> 1 iff cap <= u128::MAX. */
FN_BEGIN mako_b20_is_valid_supply_cap
    ldp     x1, x2, [x0, #U256_W2]
    orr     x1, x1, x2
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_b20_is_valid_supply_cap

/* 13. u64 mako_b20_is_valid_ui_multiplier(const MakoU256 *mult) -> 1 iff 0 < mult <= u128::MAX. */
FN_BEGIN mako_b20_is_valid_ui_multiplier
    ldp     x1, x2, [x0, #U256_W0]
    ldp     x3, x4, [x0, #U256_W2]
    orr     x1, x1, x2
    orr     x3, x3, x4
    cmp     x1, #0
    cset    x5, ne
    cmp     x3, #0
    cset    x6, eq
    and     x0, x5, x6
    ret
FN_END mako_b20_is_valid_ui_multiplier

/* 14. void mako_b20_effective_multiplier(MakoU256 *out, const MakoU256 *cur_mult,
 *                                        const MakoU256 *pending_slot, u64 now_ts).
 * If pending.effective_at != 0 && now_ts >= pending.effective_at -> pending_mult (u128).
 * Otherwise -> cur_mult, or WAD (1e18) when cur_mult == 0. Alias-safe. */
FN_BEGIN mako_b20_effective_multiplier
    ldp     x4, x5, [x2, #U256_W0]
    ldr     x6, [x2, #U256_W2]
    cbz     x6, .Lb20_em_cur
    cmp     x3, x6
    b.lo    .Lb20_em_cur
    stp     x4, x5, [x0, #U256_W0]
    stp     xzr, xzr, [x0, #U256_W2]
    ret
.Lb20_em_cur:
    ldp     x4, x5, [x1, #U256_W0]
    ldp     x6, x7, [x1, #U256_W2]
    orr     x8, x4, x5
    orr     x9, x6, x7
    orr     x8, x8, x9
    cbnz    x8, .Lb20_em_store
    movz    x4, #0x0000
    movk    x4, #0xa764, lsl #16
    movk    x4, #0xb6b3, lsl #32
    movk    x4, #0x0de0, lsl #48
    mov     x5, #0
    mov     x6, #0
    mov     x7, #0
.Lb20_em_store:
    stp     x4, x5, [x0, #U256_W0]
    stp     x6, x7, [x0, #U256_W2]
    ret
FN_END mako_b20_effective_multiplier

/* 15. i64 mako_b20_to_ui_amount(MakoU256 *out, const MakoU256 *raw_bal, const MakoU256 *mult).
 * Computes checked_mul(raw_bal, mult) / WAD (1e18). Returns MAKO_ERR_OVERFLOW if >= 2^256. */
FN_BEGIN mako_b20_to_ui_amount
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    ldp     x7, x8, [x2, #U256_W0]
    ldp     x9, x10, [x2, #U256_W2]
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    stp     x3, x4, [sp, #32]
    stp     x5, x6, [sp, #48]
    stp     x7, x8, [sp, #64]
    stp     x9, x10, [sp, #80]
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_u256_mul_wide)
    ldp     x3, x4, [sp, #128]
    ldp     x5, x6, [sp, #144]
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x3, x3, x5
    cbnz    x3, .Lb20_toui_ovf
    movz    x3, #0x0000
    movk    x3, #0xa764, lsl #16
    movk    x3, #0xb6b3, lsl #32
    movk    x3, #0x0de0, lsl #48
    stp     x3, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    add     x0, sp, #160
    add     x1, sp, #192
    add     x2, sp, #96
    add     x3, sp, #32
    bl      SYM(mako_u256_udivmod)
    ldp     x2, x3, [sp, #160]
    ldp     x4, x5, [sp, #176]
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #224
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lb20_toui_ovf:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #224
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_b20_to_ui_amount

/* 16. i64 mako_b20_from_ui_amount(MakoU256 *out, const MakoU256 *ui_bal, const MakoU256 *mult).
 * Computes checked_mul(ui_bal, WAD) / mult. Returns MAKO_ERR_INVALID if mult == 0,
 * MAKO_ERR_OVERFLOW if ui_bal * WAD >= 2^256. */
FN_BEGIN mako_b20_from_ui_amount
    ldp     x7, x8, [x2, #U256_W0]
    ldp     x9, x10, [x2, #U256_W2]
    orr     x11, x7, x8
    orr     x12, x9, x10
    orr     x11, x11, x12
    cbz     x11, .Lb20_frui_inv
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    stp     x3, x4, [sp, #32]
    stp     x5, x6, [sp, #48]
    stp     x7, x8, [sp, #64]
    stp     x9, x10, [sp, #80]
    movz    x3, #0x0000
    movk    x3, #0xa764, lsl #16
    movk    x3, #0xb6b3, lsl #32
    movk    x3, #0x0de0, lsl #48
    stp     x3, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #160
    bl      SYM(mako_u256_mul_wide)
    ldp     x3, x4, [sp, #128]
    ldp     x5, x6, [sp, #144]
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x3, x3, x5
    cbnz    x3, .Lb20_frui_ovf
    add     x0, sp, #160
    add     x1, sp, #192
    add     x2, sp, #96
    add     x3, sp, #64
    bl      SYM(mako_u256_udivmod)
    ldp     x2, x3, [sp, #160]
    ldp     x4, x5, [sp, #176]
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #224
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lb20_frui_ovf:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #224
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lb20_frui_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_b20_from_ui_amount

/* 17. void mako_b20_domain_separator(u8 out32[32], const u8 name_hash[32],
 *                                    u64 chain_id, const u8 token_addr[20]).
 * keccak256(DOMAIN_TYPEHASH || name_hash || keccak256("1") || u256(chain_id) || addr32(token)). */
FN_BEGIN mako_b20_domain_separator
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    ldr     x8, [x3, #0]
    ldr     x9, [x3, #8]
    ldr     w10, [x3, #16]
    rev     x11, x2
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    ADR_PAGE(x12, SYM(mako_b20_domain_typehash))
    ADD_PAGEOFF(x12, SYM(mako_b20_domain_typehash))
    ldp     x13, x14, [x12, #0]
    ldp     x15, x16, [x12, #16]
    stp     x13, x14, [sp, #32]
    stp     x15, x16, [sp, #48]
    stp     x4, x5, [sp, #64]
    stp     x6, x7, [sp, #80]
    ADR_PAGE(x12, SYM(mako_b20_version1_hash))
    ADD_PAGEOFF(x12, SYM(mako_b20_version1_hash))
    ldp     x13, x14, [x12, #0]
    ldp     x15, x16, [x12, #16]
    stp     x13, x14, [sp, #96]
    stp     x15, x16, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, x11, [sp, #144]
    str     xzr, [sp, #160]
    str     wzr, [sp, #168]
    stur    x8, [sp, #172]
    stur    x9, [sp, #180]
    str     w10, [sp, #188]
    add     x0, sp, #192
    add     x1, sp, #32
    mov     x2, #160
    bl      SYM(mako_keccak256)
    ldp     x2, x3, [sp, #192]
    ldp     x4, x5, [sp, #208]
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #224
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_b20_domain_separator

/* 18. void mako_b20_permit_struct_hash(u8 out32[32], const MakoB20Permit *p).
 * keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonce, deadline)). */
FN_BEGIN mako_b20_permit_struct_hash
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    ADR_PAGE(x2, SYM(mako_b20_permit_typehash))
    ADD_PAGEOFF(x2, SYM(mako_b20_permit_typehash))
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [sp, #32]
    stp     x5, x6, [sp, #48]
    /* owner -> [sp+64..96] */
    ldr     x3, [x1, #B20PERMIT_OWNER]
    ldr     x4, [x1, #(B20PERMIT_OWNER + 8)]
    ldr     w5, [x1, #(B20PERMIT_OWNER + 16)]
    str     xzr, [sp, #64]
    str     wzr, [sp, #72]
    stur    x3, [sp, #76]
    stur    x4, [sp, #84]
    str     w5, [sp, #92]
    /* spender -> [sp+96..128] */
    ldur    x3, [x1, #B20PERMIT_SPENDER]
    ldur    x4, [x1, #(B20PERMIT_SPENDER + 8)]
    ldr     w5, [x1, #(B20PERMIT_SPENDER + 16)]
    str     xzr, [sp, #96]
    str     wzr, [sp, #104]
    stur    x3, [sp, #108]
    stur    x4, [sp, #116]
    str     w5, [sp, #124]
    /* value (LE limbs -> BE32) -> [sp+128..160] */
    ldp     x3, x4, [x1, #B20PERMIT_VALUE]
    ldp     x5, x6, [x1, #(B20PERMIT_VALUE + 16)]
    rev     x6, x6
    rev     x5, x5
    rev     x4, x4
    rev     x3, x3
    stp     x6, x5, [sp, #128]
    stp     x4, x3, [sp, #144]
    /* nonce (LE limbs -> BE32) -> [sp+160..192] */
    ldp     x3, x4, [x1, #B20PERMIT_NONCE]
    ldp     x5, x6, [x1, #(B20PERMIT_NONCE + 16)]
    rev     x6, x6
    rev     x5, x5
    rev     x4, x4
    rev     x3, x3
    stp     x6, x5, [sp, #160]
    stp     x4, x3, [sp, #176]
    /* deadline (LE limbs -> BE32) -> [sp+192..224] */
    ldp     x3, x4, [x1, #B20PERMIT_DEADLINE]
    ldp     x5, x6, [x1, #(B20PERMIT_DEADLINE + 16)]
    rev     x6, x6
    rev     x5, x5
    rev     x4, x4
    rev     x3, x3
    stp     x6, x5, [sp, #192]
    stp     x4, x3, [sp, #208]
    add     x0, sp, #224
    add     x1, sp, #32
    mov     x2, #192
    bl      SYM(mako_keccak256)
    ldp     x2, x3, [sp, #224]
    ldp     x4, x5, [sp, #240]
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #256
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_b20_permit_struct_hash

/* 19. void mako_b20_permit_signing_hash(u8 out32[32], const u8 domain_sep[32],
 *                                       const MakoB20Permit *p). */
FN_BEGIN mako_b20_permit_signing_hash
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #32
    mov     x1, x2
    bl      SYM(mako_b20_permit_struct_hash)
    add     x0, sp, #64
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_eip712_signing_hash)
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_b20_permit_signing_hash

/* 20. i64 mako_b20_permit_validate_meta(u64 v, const u8 recovered[20], const u8 owner[20],
 *                                       const MakoU256 *deadline, u64 now_ts).
 * Requires v in {27, 28}, recovered != 0, recovered == owner, and deadline >= U256(now_ts). */
FN_BEGIN mako_b20_permit_validate_meta
    sub     x5, x0, #27
    cmp     x5, #1
    b.hi    .Lb20_pvm_inv
    ldr     x5, [x1, #0]
    ldr     x6, [x1, #8]
    ldr     w7, [x1, #16]
    orr     x8, x5, x6
    orr     x8, x8, x7
    cbz     x8, .Lb20_pvm_inv
    ldr     x9, [x2, #0]
    ldr     x10, [x2, #8]
    ldr     w11, [x2, #16]
    eor     x5, x5, x9
    eor     x6, x6, x10
    eor     x7, x7, x11
    orr     x5, x5, x6
    orr     x5, x5, x7
    cbnz    x5, .Lb20_pvm_inv
    ldp     x5, x6, [x3, #U256_W0]
    ldp     x7, x8, [x3, #U256_W2]
    orr     x6, x6, x7
    orr     x6, x6, x8
    cbnz    x6, .Lb20_pvm_ok
    cmp     x5, x4
    b.lo    .Lb20_pvm_inv
.Lb20_pvm_ok:
    mov     x0, #MAKO_OK
    ret
.Lb20_pvm_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_b20_permit_validate_meta
