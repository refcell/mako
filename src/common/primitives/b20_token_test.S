/* Tests for Base B-20 token, permit, ERC-7201 namespace & ERC-8056 primitives (`b20_token.S`). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

    SECTION_RODATA

.Lb20_name_base_usd:
    .ascii "Base USD"
.Lb20_cur_usd:
    .ascii "USD"
.Lb20_cur_bad:
    .ascii "US1"
.Lb20_ns_b20_str:
    .ascii "base.b20"
.Lb20_ns_asset_str:
    .ascii "base.b20.asset"
.Lb20_ns_stable_str:
    .ascii "base.b20.stablecoin"
.Lb20_role_mint_str:
    .ascii "MINT_ROLE"
.Lb20_role_op_str:
    .ascii "OPERATOR_ROLE"

    .p2align 3
.Lb20_vec_token_addr:
    .byte 0xb2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0xf4, 0xf6, 0x9b, 0xa1, 0x08
    .byte 0xf6, 0x50, 0x4d, 0xc5

    .p2align 3
.Lb20_vec_owner:
    .byte 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
    .byte 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
    .byte 0x11, 0x11, 0x11, 0x11

    .p2align 3
.Lb20_vec_spender:
    .byte 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22
    .byte 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22
    .byte 0x22, 0x22, 0x22, 0x22

    .p2align 3
.Lb20_vec_zero20:
    .space 20, 0

    .p2align 3
.Lb20_vec_dom_sep:
    /* domain_separator("Base USD", 8453, 0xb200...4dc5) */
    .byte 0x6d, 0x94, 0x2c, 0x9d, 0xfc, 0x6e, 0xb6, 0x36
    .byte 0xd9, 0x51, 0xad, 0xa0, 0x74, 0xe4, 0xf3, 0x4b
    .byte 0x47, 0xc6, 0x61, 0x47, 0x74, 0x88, 0x45, 0xa9
    .byte 0x21, 0x88, 0x3d, 0x28, 0x54, 0x0d, 0x05, 0xc8

    .p2align 3
.Lb20_vec_struct_hash:
    /* permit_struct_hash(owner=0x11*20, spender=0x22*20, val=1e6, nonce=7, deadline=1700000000) */
    .byte 0x6b, 0xef, 0x16, 0xcd, 0x6b, 0xbb, 0x61, 0x26
    .byte 0x59, 0x07, 0x9d, 0xe5, 0x2d, 0x17, 0xde, 0x90
    .byte 0x7f, 0x5b, 0xf5, 0x0c, 0x9b, 0x29, 0x6c, 0xd0
    .byte 0x5a, 0xcb, 0xce, 0x68, 0xe5, 0xe6, 0x40, 0x00

    .p2align 3
.Lb20_vec_sign_hash:
    /* permit_signing_hash(dom_sep, permit) */
    .byte 0xbb, 0xe7, 0xc6, 0xda, 0x6e, 0xe0, 0x02, 0x2e
    .byte 0x7b, 0x39, 0xbe, 0xa9, 0xe0, 0x30, 0xe4, 0xfa
    .byte 0x47, 0x25, 0x60, 0x86, 0xaa, 0xd2, 0xf3, 0xa8
    .byte 0x55, 0xfc, 0x70, 0xfc, 0x83, 0xbb, 0xc1, 0x76

    .text

.Lb20_eq32:
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x2, x2, x3
    ldp     x4, x5, [x0, #16]
    ldp     x6, x7, [x1, #16]
    eor     x4, x4, x6
    eor     x5, x5, x7
    orr     x4, x4, x5
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, eq
    ret

/* Test 1: canonical vectors for roles, ERC-7201 roots, slots, decimals, currency,
 * credit recipient, supply cap, ERC-8056 multiplier/WAD math, EIP-712 & EIP-2612 Permit. */
FN_BEGIN mako_test_b20_token_vectors
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    /* 1. Roles: DEFAULT_ADMIN == 0; MINT & OPERATOR match live keccak256; OOB rejected. */
    add     x0, sp, #32
    mov     x1, #MAKO_B20_ROLE_DEFAULT_ADMIN
    bl      SYM(mako_b20_role_id)
    cbnz    x0, .Lb20t_fail
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    orr     x2, x2, x3
    orr     x4, x4, x5
    orr     x2, x2, x4
    cbnz    x2, .Lb20t_fail

    add     x0, sp, #32
    mov     x1, #MAKO_B20_ROLE_MINT
    bl      SYM(mako_b20_role_id)
    cbnz    x0, .Lb20t_fail
    add     x0, sp, #64
    ADR_PAGE(x1, .Lb20_role_mint_str)
    ADD_PAGEOFF(x1, .Lb20_role_mint_str)
    mov     x2, #9
    bl      SYM(mako_keccak256)
    add     x0, sp, #32
    add     x1, sp, #64
    bl      .Lb20_eq32
    cmp     x0, #1
    b.ne    .Lb20t_fail

    add     x0, sp, #32
    mov     x1, #MAKO_B20_ROLE_OPERATOR
    bl      SYM(mako_b20_role_id)
    cbnz    x0, .Lb20t_fail
    add     x0, sp, #64
    ADR_PAGE(x1, .Lb20_role_op_str)
    ADD_PAGEOFF(x1, .Lb20_role_op_str)
    mov     x2, #13
    bl      SYM(mako_keccak256)
    add     x0, sp, #32
    add     x1, sp, #64
    bl      .Lb20_eq32
    cmp     x0, #1
    b.ne    .Lb20t_fail

    add     x0, sp, #32
    mov     x1, #MAKO_B20_ROLE_COUNT
    bl      SYM(mako_b20_role_id)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lb20t_fail

    /* 2. ERC-7201 namespace roots match live mako_sslot_erc7201! */
    add     x0, sp, #32
    mov     x1, #MAKO_B20_NS_CORE
    bl      SYM(mako_b20_ns_root)
    cbnz    x0, .Lb20t_fail
    add     x0, sp, #96
    ADR_PAGE(x1, .Lb20_ns_b20_str)
    ADD_PAGEOFF(x1, .Lb20_ns_b20_str)
    mov     x2, #8
    bl      SYM(mako_sslot_erc7201)
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #32
    add     x1, sp, #64
    bl      .Lb20_eq32
    cmp     x0, #1
    b.ne    .Lb20t_fail

    add     x0, sp, #32
    mov     x1, #MAKO_B20_NS_ASSET
    bl      SYM(mako_b20_ns_root)
    cbnz    x0, .Lb20t_fail
    add     x0, sp, #96
    ADR_PAGE(x1, .Lb20_ns_asset_str)
    ADD_PAGEOFF(x1, .Lb20_ns_asset_str)
    mov     x2, #14
    bl      SYM(mako_sslot_erc7201)
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #32
    add     x1, sp, #64
    bl      .Lb20_eq32
    cmp     x0, #1
    b.ne    .Lb20t_fail

    add     x0, sp, #32
    mov     x1, #MAKO_B20_NS_STABLECOIN
    bl      SYM(mako_b20_ns_root)
    cbnz    x0, .Lb20t_fail
    add     x0, sp, #96
    ADR_PAGE(x1, .Lb20_ns_stable_str)
    ADD_PAGEOFF(x1, .Lb20_ns_stable_str)
    mov     x2, #19
    bl      SYM(mako_sslot_erc7201)
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #32
    add     x1, sp, #64
    bl      .Lb20_eq32
    cmp     x0, #1
    b.ne    .Lb20t_fail

    /* ns_slot(CORE, 9): last byte becomes 0x09. */
    add     x0, sp, #32
    mov     x1, #MAKO_B20_NS_CORE
    mov     x2, #9
    bl      SYM(mako_b20_ns_slot)
    cbnz    x0, .Lb20t_fail
    ldrb    w2, [sp, #63]
    cmp     w2, #9
    b.ne    .Lb20t_fail

    /* 3. Decimals & currency & credit recipient & supply cap & multiplier validators. */
    mov     x0, #MAKO_B20_VARIANT_ASSET
    mov     x1, #6
    bl      SYM(mako_b20_is_valid_decimals)
    cmp     x0, #1
    b.ne    .Lb20t_fail
    mov     x0, #MAKO_B20_VARIANT_ASSET
    mov     x1, #19
    bl      SYM(mako_b20_is_valid_decimals)
    cbnz    x0, .Lb20t_fail
    mov     x0, #MAKO_B20_VARIANT_STABLECOIN
    mov     x1, #6
    bl      SYM(mako_b20_is_valid_decimals)
    cmp     x0, #1
    b.ne    .Lb20t_fail
    mov     x0, #MAKO_B20_VARIANT_STABLECOIN
    mov     x1, #8
    bl      SYM(mako_b20_is_valid_decimals)
    cbnz    x0, .Lb20t_fail

    mov     x0, #0
    bl      SYM(mako_b20_effective_decimals)
    cmp     x0, #6
    b.ne    .Lb20t_fail
    mov     x0, #18
    bl      SYM(mako_b20_effective_decimals)
    cmp     x0, #18
    b.ne    .Lb20t_fail

    ADR_PAGE(x0, .Lb20_cur_usd)
    ADD_PAGEOFF(x0, .Lb20_cur_usd)
    mov     x1, #3
    bl      SYM(mako_b20_validate_currency)
    cbnz    x0, .Lb20t_fail
    ADR_PAGE(x0, .Lb20_cur_bad)
    ADD_PAGEOFF(x0, .Lb20_cur_bad)
    mov     x1, #3
    bl      SYM(mako_b20_validate_currency)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lb20t_fail
    ADR_PAGE(x0, .Lb20_cur_usd)
    ADD_PAGEOFF(x0, .Lb20_cur_usd)
    mov     x1, #0
    bl      SYM(mako_b20_validate_currency)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lb20t_fail

    ADR_PAGE(x0, .Lb20_vec_owner)
    ADD_PAGEOFF(x0, .Lb20_vec_owner)
    ADR_PAGE(x1, .Lb20_vec_token_addr)
    ADD_PAGEOFF(x1, .Lb20_vec_token_addr)
    bl      SYM(mako_b20_is_valid_credit_recipient)
    cmp     x0, #1
    b.ne    .Lb20t_fail
    ADR_PAGE(x0, .Lb20_vec_token_addr)
    ADD_PAGEOFF(x0, .Lb20_vec_token_addr)
    ADR_PAGE(x1, .Lb20_vec_token_addr)
    ADD_PAGEOFF(x1, .Lb20_vec_token_addr)
    bl      SYM(mako_b20_is_valid_credit_recipient)
    cbnz    x0, .Lb20t_fail
    ADR_PAGE(x0, .Lb20_vec_zero20)
    ADD_PAGEOFF(x0, .Lb20_vec_zero20)
    ADR_PAGE(x1, .Lb20_vec_token_addr)
    ADD_PAGEOFF(x1, .Lb20_vec_token_addr)
    bl      SYM(mako_b20_is_valid_credit_recipient)
    cbnz    x0, .Lb20t_fail

    /* 4. ERC-8056 effective_multiplier & to_ui_amount / from_ui_amount. */
    /* cur_mult = 0 (defaults to WAD), pending = (3*WAD, eff_at=1000). */
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    movz    x2, #0x0000
    movk    x2, #0xa764, lsl #16
    movk    x2, #0xb6b3, lsl #32
    movk    x2, #0x0de0, lsl #48
    mov     x3, #3
    mul     x4, x2, x3                      /* 3e18 */
    mov     x5, #1000
    stp     x4, xzr, [sp, #64]
    stp     x5, xzr, [sp, #80]
    /* now = 999 -> cur_mult==0 -> WAD. */
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    mov     x3, #999
    bl      SYM(mako_b20_effective_multiplier)
    ldr     x6, [sp, #96]
    movz    x20, #0x0000
    movk    x20, #0xa764, lsl #16
    movk    x20, #0xb6b3, lsl #32
    movk    x20, #0x0de0, lsl #48
    cmp     x6, x20
    b.ne    .Lb20t_fail
    /* now = 1000 -> matured pending = 3e18. */
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    mov     x3, #1000
    bl      SYM(mako_b20_effective_multiplier)
    ldr     x6, [sp, #96]
    mov     x3, #3
    mul     x7, x20, x3
    cmp     x6, x7
    b.ne    .Lb20t_fail
    /* to_ui_amount(500, 3*WAD) == 1500; from_ui_amount(1500, 3*WAD) == 500. */
    mov     x2, #500
    stp     x2, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    add     x0, sp, #160
    add     x1, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_b20_to_ui_amount)
    cbnz    x0, .Lb20t_fail
    ldr     x2, [sp, #160]
    cmp     x2, #1500
    b.ne    .Lb20t_fail
    add     x0, sp, #192
    add     x1, sp, #160
    add     x2, sp, #96
    bl      SYM(mako_b20_from_ui_amount)
    cbnz    x0, .Lb20t_fail
    ldr     x2, [sp, #192]
    cmp     x2, #500
    b.ne    .Lb20t_fail
    /* from_ui_amount with mult=0 -> MAKO_ERR_INVALID. */
    add     x0, sp, #192
    add     x1, sp, #160
    add     x2, sp, #32
    bl      SYM(mako_b20_from_ui_amount)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lb20t_fail

    /* 5. EIP-712 domain_separator & EIP-2612 permit struct_hash / signing_hash! */
    add     x0, sp, #32                     /* name_hash = keccak256("Base USD") */
    ADR_PAGE(x1, .Lb20_name_base_usd)
    ADD_PAGEOFF(x1, .Lb20_name_base_usd)
    mov     x2, #8
    bl      SYM(mako_keccak256)

    add     x0, sp, #64                     /* domain_sep */
    add     x1, sp, #32
    mov     x2, #8453
    ADR_PAGE(x3, .Lb20_vec_token_addr)
    ADD_PAGEOFF(x3, .Lb20_vec_token_addr)
    bl      SYM(mako_b20_domain_separator)
    add     x0, sp, #64
    ADR_PAGE(x1, .Lb20_vec_dom_sep)
    ADD_PAGEOFF(x1, .Lb20_vec_dom_sep)
    bl      .Lb20_eq32
    cmp     x0, #1
    b.ne    .Lb20t_fail

    /* Build MakoB20Permit at sp+256..392. */
    ADR_PAGE(x2, .Lb20_vec_owner)
    ADD_PAGEOFF(x2, .Lb20_vec_owner)
    ldr     x3, [x2, #0]
    ldr     x4, [x2, #8]
    ldr     w5, [x2, #16]
    str     x3, [sp, #256]
    str     x4, [sp, #264]
    str     w5, [sp, #272]
    ADR_PAGE(x2, .Lb20_vec_spender)
    ADD_PAGEOFF(x2, .Lb20_vec_spender)
    ldr     x3, [x2, #0]
    ldr     x4, [x2, #8]
    ldr     w5, [x2, #16]
    add     x19, sp, #256
    stur    x3, [x19, #20]
    stur    x4, [x19, #28]
    str     w5, [x19, #36]
    movz    x3, #0x4240
    movk    x3, #0x000f, lsl #16            /* 1_000_000 */
    stp     x3, xzr, [sp, #296]
    stp     xzr, xzr, [sp, #312]
    mov     x3, #7
    stp     x3, xzr, [sp, #328]
    stp     xzr, xzr, [sp, #344]
    movz    x3, #0xf100
    movk    x3, #0x6553, lsl #16
    stp     x3, xzr, [sp, #360]
    stp     xzr, xzr, [sp, #376]

    add     x0, sp, #96
    add     x1, sp, #256
    bl      SYM(mako_b20_permit_struct_hash)
    add     x0, sp, #96
    ADR_PAGE(x1, .Lb20_vec_struct_hash)
    ADD_PAGEOFF(x1, .Lb20_vec_struct_hash)
    bl      .Lb20_eq32
    cmp     x0, #1
    b.ne    .Lb20t_fail

    add     x0, sp, #128
    add     x1, sp, #64
    add     x2, sp, #256
    bl      SYM(mako_b20_permit_signing_hash)
    add     x0, sp, #128
    ADR_PAGE(x1, .Lb20_vec_sign_hash)
    ADD_PAGEOFF(x1, .Lb20_vec_sign_hash)
    bl      .Lb20_eq32
    cmp     x0, #1
    b.ne    .Lb20t_fail

    /* 6. permit_validate_meta: v=27 OK, v=26 fail, deadline < now fail. */
    mov     x0, #27
    ADR_PAGE(x1, .Lb20_vec_owner)
    ADD_PAGEOFF(x1, .Lb20_vec_owner)
    ADR_PAGE(x2, .Lb20_vec_owner)
    ADD_PAGEOFF(x2, .Lb20_vec_owner)
    add     x3, sp, #360
    movz    x4, #0xf100
    movk    x4, #0x6553, lsl #16
    bl      SYM(mako_b20_permit_validate_meta)
    cbnz    x0, .Lb20t_fail

    mov     x0, #27
    ADR_PAGE(x1, .Lb20_vec_owner)
    ADD_PAGEOFF(x1, .Lb20_vec_owner)
    ADR_PAGE(x2, .Lb20_vec_owner)
    ADD_PAGEOFF(x2, .Lb20_vec_owner)
    add     x3, sp, #360
    movz    x4, #0xf101
    movk    x4, #0x6553, lsl #16
    bl      SYM(mako_b20_permit_validate_meta)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lb20t_fail

    mov     x0, #26
    ADR_PAGE(x1, .Lb20_vec_owner)
    ADD_PAGEOFF(x1, .Lb20_vec_owner)
    ADR_PAGE(x2, .Lb20_vec_owner)
    ADD_PAGEOFF(x2, .Lb20_vec_owner)
    add     x3, sp, #360
    mov     x4, #0
    bl      SYM(mako_b20_permit_validate_meta)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lb20t_fail

    mov     x0, #0
    b       .Lb20t_done
.Lb20t_fail:
    mov     x0, #1
.Lb20t_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_test_b20_token_vectors

/* Test 2: 128-round seeded PRNG fuzz for transfer_policies pack/unpack,
 * pending_mult pack/unpack (preserving reserved w3), supply_cap / ui_multiplier predicates. */
FN_BEGIN mako_test_b20_token_fuzz
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    movz    x1, #0x20f2
    movk    x1, #0xb200, lsl #16
    str     x1, [sp, #64]                   /* prng state */
    mov     x19, #128

.Lb20f_loop:
    cbz     x19, .Lb20f_ok
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x20, x0
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x21, x0
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x22, x0
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x23, x0

    /* Transfer policies pack -> unpack roundtrip. */
    add     x0, sp, #96
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_b20_transfer_policies_pack)
    add     x0, sp, #128
    add     x1, sp, #96
    bl      SYM(mako_b20_transfer_policies_unpack)
    ldp     x2, x3, [sp, #128]
    ldp     x4, x5, [sp, #144]
    cmp     x2, x20
    b.ne    .Lb20f_fail
    cmp     x3, x21
    b.ne    .Lb20f_fail
    cmp     x4, x22
    b.ne    .Lb20f_fail
    cmp     x5, x23
    b.ne    .Lb20f_fail

    /* pending_mult_pack in-place preserves cur->w3 (== x23) & unpacks cleanly. */
    add     x0, sp, #96
    add     x1, sp, #96
    mov     x2, x22
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_b20_pending_mult_pack)
    ldr     x6, [sp, #120]                  /* w3 preserved */
    cmp     x6, x23
    b.ne    .Lb20f_fail
    add     x0, sp, #128
    add     x1, sp, #96
    bl      SYM(mako_b20_pending_mult_unpack)
    ldp     x2, x3, [sp, #128]
    ldr     x4, [sp, #144]
    cmp     x2, x22
    b.ne    .Lb20f_fail
    cmp     x3, x20
    b.ne    .Lb20f_fail
    cmp     x4, x21
    b.ne    .Lb20f_fail

    /* supply_cap <= u128::MAX iff w2 == 0 && w3 == 0. */
    stp     x20, x21, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    add     x0, sp, #96
    bl      SYM(mako_b20_is_valid_supply_cap)
    cmp     x0, #1
    b.ne    .Lb20f_fail

    orr     x24, x22, #1
    stp     x24, xzr, [sp, #112]
    add     x0, sp, #96
    bl      SYM(mako_b20_is_valid_supply_cap)
    cbnz    x0, .Lb20f_fail

    sub     x19, x19, #1
    b       .Lb20f_loop

.Lb20f_ok:
    mov     x0, #0
    b       .Lb20f_done
.Lb20f_fail:
    mov     x0, #1
.Lb20f_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_b20_token_fuzz
