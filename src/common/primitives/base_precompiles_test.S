/* Tests for Base native precompile primitives (`base_precompiles.S`). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.balign 8
.Lbp_t_creator11:
    .byte 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11
    .byte 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11
.balign 8
.Lbp_t_salt22:
    .byte 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22
    .byte 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22
/* Expected B20Variant::Asset.compute_address(0x11*20, 0x22*32) */
.balign 8
.Lbp_t_exp_asset:
    .byte 0xb2,0,0,0,0,0,0,0,0,0,0x00,0xf4,0xf6,0x9b,0xa1,0x08,0xf6,0x50,0x4d,0xc5
/* Expected B20Variant::Stablecoin.compute_address(0x11*20, 0x22*32) */
.balign 8
.Lbp_t_exp_stable:
    .byte 0xb2,0,0,0,0,0,0,0,0,0,0x01,0xf4,0xf6,0x9b,0xa1,0x08,0xf6,0x50,0x4d,0xc5
/* Expected admin address for PackedPolicy vector */
.balign 8
.Lbp_t_admin:
    .byte 0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0,0x11,0x22
    .byte 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc
.balign 8
.Lbp_t_nonzero_hash:
    .quad 1, 2, 3, 4
.balign 8
.Lbp_t_zero_hash:
    .quad 0, 0, 0, 0

.text

/* Helper: 20-byte equality -> 1 if equal else 0. */
.Lbp_eq20:
    ldr     x2, [x0, #0]
    ldr     x3, [x0, #8]
    ldr     w4, [x0, #16]
    ldr     x5, [x1, #0]
    ldr     x6, [x1, #8]
    ldr     w7, [x1, #16]
    eor     x2, x2, x5
    eor     x3, x3, x6
    eor     x4, x4, x7
    orr     x2, x2, x3
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, eq
    ret

/* Test 1: canonical vectors for addresses, feature IDs, B-20, policies, caps & ERC-8056. */
FN_BEGIN mako_test_base_precompiles_vectors
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* 1. System precompile addresses (0..4 valid, 5 invalid). */
    add     x0, sp, #64
    mov     x1, #MAKO_BPREC_ACTIVATION_REGISTRY
    bl      SYM(mako_bprec_address)
    cbnz    x0, .Lbp_v_fail
    ldrb    w1, [sp, #64]
    cmp     w1, #0x84
    b.ne    .Lbp_v_fail
    ldrb    w1, [sp, #83]
    cmp     w1, #0x01
    b.ne    .Lbp_v_fail

    add     x0, sp, #64
    mov     x1, #MAKO_BPREC_TX_CONTEXT
    bl      SYM(mako_bprec_address)
    cbnz    x0, .Lbp_v_fail
    ldrb    w1, [sp, #82]
    cmp     w1, #0xaa
    b.ne    .Lbp_v_fail
    ldrb    w1, [sp, #83]
    cmp     w1, #0x02
    b.ne    .Lbp_v_fail

    add     x0, sp, #64
    mov     x1, #MAKO_BPREC_ADDR_COUNT
    bl      SYM(mako_bprec_address)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbp_v_fail

    /* 2. ActivationFeature IDs (0..2 valid, 3 invalid). */
    add     x0, sp, #96
    mov     x1, #MAKO_BPREC_ACT_POLICY_REGISTRY
    bl      SYM(mako_bprec_activation_feature_id)
    cbnz    x0, .Lbp_v_fail
    ldrb    w1, [sp, #96]
    cmp     w1, #0xb5
    b.ne    .Lbp_v_fail
    add     x0, sp, #96
    mov     x1, #MAKO_BPREC_ACT_COUNT
    bl      SYM(mako_bprec_activation_feature_id)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbp_v_fail

    /* 3. B-20 compute_addr exact vectors for Asset(0) and Stablecoin(1). */
    add     x0, sp, #64
    ADR_PAGE(x1, .Lbp_t_creator11)
    ADD_PAGEOFF(x1, .Lbp_t_creator11)
    mov     x2, #MAKO_B20_VARIANT_ASSET
    ADR_PAGE(x3, .Lbp_t_salt22)
    ADD_PAGEOFF(x3, .Lbp_t_salt22)
    bl      SYM(mako_bprec_b20_compute_addr)
    cbnz    x0, .Lbp_v_fail
    add     x0, sp, #64
    ADR_PAGE(x1, .Lbp_t_exp_asset)
    ADD_PAGEOFF(x1, .Lbp_t_exp_asset)
    bl      .Lbp_eq20
    cmp     x0, #1
    b.ne    .Lbp_v_fail

    add     x0, sp, #64
    bl      SYM(mako_bprec_b20_has_prefix)
    cmp     x0, #1
    b.ne    .Lbp_v_fail
    add     x0, sp, #64
    bl      SYM(mako_bprec_b20_variant_from_addr)
    cmp     x0, #MAKO_B20_VARIANT_ASSET
    b.ne    .Lbp_v_fail

    add     x0, sp, #64
    ADR_PAGE(x1, .Lbp_t_creator11)
    ADD_PAGEOFF(x1, .Lbp_t_creator11)
    mov     x2, #MAKO_B20_VARIANT_STABLECOIN
    ADR_PAGE(x3, .Lbp_t_salt22)
    ADD_PAGEOFF(x3, .Lbp_t_salt22)
    bl      SYM(mako_bprec_b20_compute_addr)
    cbnz    x0, .Lbp_v_fail
    add     x0, sp, #64
    ADR_PAGE(x1, .Lbp_t_exp_stable)
    ADD_PAGEOFF(x1, .Lbp_t_exp_stable)
    bl      .Lbp_eq20
    cmp     x0, #1
    b.ne    .Lbp_v_fail
    add     x0, sp, #64
    bl      SYM(mako_bprec_b20_variant_from_addr)
    cmp     x0, #MAKO_B20_VARIANT_STABLECOIN
    b.ne    .Lbp_v_fail

    /* Unknown discriminant 2 has prefix=1, variant_from_addr=-1. */
    mov     w1, #2
    strb    w1, [sp, #74]
    add     x0, sp, #64
    bl      SYM(mako_bprec_b20_has_prefix)
    cmp     x0, #1
    b.ne    .Lbp_v_fail
    add     x0, sp, #64
    bl      SYM(mako_bprec_b20_variant_from_addr)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbp_v_fail

    /* Discriminant 256 rejected by compute_addr & addr_from_hash. */
    add     x0, sp, #64
    mov     x1, #256
    ADR_PAGE(x2, .Lbp_t_salt22)
    ADD_PAGEOFF(x2, .Lbp_t_salt22)
    bl      SYM(mako_bprec_b20_addr_from_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbp_v_fail

    /* 4. variant_feature & pausable helpers. */
    mov     x0, #MAKO_B20_VARIANT_ASSET
    bl      SYM(mako_bprec_b20_variant_feature)
    cmp     x0, #MAKO_BPREC_ACT_B20_ASSET
    b.ne    .Lbp_v_fail
    mov     x0, #MAKO_B20_VARIANT_STABLECOIN
    bl      SYM(mako_bprec_b20_variant_feature)
    cmp     x0, #MAKO_BPREC_ACT_B20_STABLECOIN
    b.ne    .Lbp_v_fail
    mov     x0, #MAKO_B20_PAUSE_SEIZE
    bl      SYM(mako_bprec_pausable_mask)
    cmp     x0, #8
    b.ne    .Lbp_v_fail
    mov     x0, #MAKO_B20_PAUSE_SEIZE
    mov     x1, #1
    bl      SYM(mako_bprec_pausable_allowed)
    cbnz    x0, .Lbp_v_fail
    mov     x0, #MAKO_B20_PAUSE_SEIZE
    mov     x1, #2
    bl      SYM(mako_bprec_pausable_allowed)
    cmp     x0, #1
    b.ne    .Lbp_v_fail

    /* 5. All 6 B20PolicyType scopes round-trip scope -> id -> scope. */
    mov     x19, #0
.Lbp_v_scope_loop:
    add     x0, sp, #96
    mov     x1, x19
    bl      SYM(mako_bprec_policy_scope_id)
    cbnz    x0, .Lbp_v_fail
    add     x0, sp, #96
    bl      SYM(mako_bprec_policy_scope_from_id)
    cmp     x0, x19
    b.ne    .Lbp_v_fail
    add     x19, x19, #1
    cmp     x19, #MAKO_B20_POLICY_SCOPE_COUNT
    b.lo    .Lbp_v_scope_loop
    ADR_PAGE(x0, .Lbp_t_zero_hash)
    ADD_PAGEOFF(x0, .Lbp_t_zero_hash)
    bl      SYM(mako_bprec_policy_scope_from_id)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbp_v_fail

    /* 6. PackedPolicy encode/decode round-trip + bit 255 exists check. */
    add     x0, sp, #96
    ADR_PAGE(x1, .Lbp_t_admin)
    ADD_PAGEOFF(x1, .Lbp_t_admin)
    bl      SYM(mako_bprec_packed_policy_encode)
    ldr     x1, [sp, #120]          /* limb 3 == 1<<63 */
    movz    x2, #0x8000, lsl #48
    cmp     x1, x2
    b.ne    .Lbp_v_fail
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_bprec_packed_policy_decode)
    cmp     x0, #1
    b.ne    .Lbp_v_fail
    add     x0, sp, #64
    ADR_PAGE(x1, .Lbp_t_admin)
    ADD_PAGEOFF(x1, .Lbp_t_admin)
    bl      .Lbp_eq20
    cmp     x0, #1
    b.ne    .Lbp_v_fail

    /* 7. PolicyRegistryV3 policy_id_make & policy_id_info. */
    add     x0, sp, #144
    mov     x1, #MAKO_POL_TYPE_ALLOWLIST
    mov     x2, #1
    bl      SYM(mako_bprec_policy_id_make)
    cbnz    x0, .Lbp_v_fail
    ldr     x0, [sp, #144]
    bl      SYM(mako_bprec_policy_id_info)
    /* base_type=1, well_formed(0x200) | builtin(0x800) = 0x0a01 */
    movz    x1, #0x0a01
    cmp     x0, x1
    b.ne    .Lbp_v_fail

    /* Inverted custom UNION (type=2, counter=7, bit63=1). */
    add     x0, sp, #144
    mov     x1, #MAKO_POL_TYPE_UNION
    mov     x2, #7
    bl      SYM(mako_bprec_policy_id_make)
    cbnz    x0, .Lbp_v_fail
    ldr     x0, [sp, #144]
    movz    x1, #0x8000, lsl #48
    orr     x0, x0, x1
    bl      SYM(mako_bprec_policy_id_info)
    /* base_type=2, inverted(0x100) | well_formed(0x200) | composite(0x400) = 0x0702 */
    movz    x1, #0x0702
    cmp     x0, x1
    b.ne    .Lbp_v_fail

    /* Custom ALLOWLIST (type=1, counter=2) -> valid child (0x1201). */
    add     x0, sp, #144
    mov     x1, #MAKO_POL_TYPE_ALLOWLIST
    mov     x2, #2
    bl      SYM(mako_bprec_policy_id_make)
    cbnz    x0, .Lbp_v_fail
    ldr     x0, [sp, #144]
    bl      SYM(mako_bprec_policy_id_info)
    movz    x1, #0x1201
    cmp     x0, x1
    b.ne    .Lbp_v_fail

    /* 8. Precompile input caps, code presence, factory marker, storage features, ERC-8056. */
    mov     x0, #MAKO_BPREC_CAP_BN254_PAIR
    mov     x1, #MAKO_UPG_GRANITE
    bl      SYM(mako_bprec_input_max_size)
    movz    x1, #0xb82f
    movk    x1, #0x1, lsl #16
    cmp     x0, x1
    b.ne    .Lbp_v_fail
    mov     x0, #MAKO_BPREC_CAP_BLS_PAIRING
    mov     x1, #MAKO_UPG_JOVIAN
    bl      SYM(mako_bprec_input_max_size)
    movz    x1, #0x6400
    movk    x1, #0x2, lsl #16
    cmp     x0, x1
    b.ne    .Lbp_v_fail

    ADR_PAGE(x0, SYM(mako_bprec_empty_code_hash))
    ADD_PAGEOFF(x0, SYM(mako_bprec_empty_code_hash))
    mov     x1, #0
    bl      SYM(mako_bprec_validate_code_presence)
    cbnz    x0, .Lbp_v_fail
    ADR_PAGE(x0, SYM(mako_bprec_empty_code_hash))
    ADD_PAGEOFF(x0, SYM(mako_bprec_empty_code_hash))
    mov     x1, #1
    bl      SYM(mako_bprec_validate_code_presence)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbp_v_fail
    ADR_PAGE(x0, .Lbp_t_nonzero_hash)
    ADD_PAGEOFF(x0, .Lbp_t_nonzero_hash)
    mov     x1, #10
    bl      SYM(mako_bprec_validate_code_presence)
    cbnz    x0, .Lbp_v_fail

    ADR_PAGE(x0, SYM(mako_bprec_factory_marker_hash))
    ADD_PAGEOFF(x0, SYM(mako_bprec_factory_marker_hash))
    bl      SYM(mako_bprec_is_factory_marker_hash)
    cmp     x0, #1
    b.ne    .Lbp_v_fail
    ADR_PAGE(x0, .Lbp_t_nonzero_hash)
    ADD_PAGEOFF(x0, .Lbp_t_nonzero_hash)
    bl      SYM(mako_bprec_is_factory_marker_hash)
    cbnz    x0, .Lbp_v_fail

    mov     x0, #MAKO_UPG_BERYL
    bl      SYM(mako_bprec_storage_features)
    cbnz    x0, .Lbp_v_fail
    mov     x0, #MAKO_UPG_COBALT
    bl      SYM(mako_bprec_storage_features)
    cmp     x0, #1
    b.ne    .Lbp_v_fail

    movz    x0, #0x4fc3
    movk    x0, #0x5785, lsl #16
    mov     x1, #2
    bl      SYM(mako_bprec_asset_supports_interface)
    cmp     x0, #1
    b.ne    .Lbp_v_fail
    movz    x0, #0x4fc3
    movk    x0, #0x5785, lsl #16
    mov     x1, #1
    bl      SYM(mako_bprec_asset_supports_interface)
    cbnz    x0, .Lbp_v_fail

    mov     x0, #0
    b       .Lbp_v_ret
.Lbp_v_fail:
    mov     x0, #1
.Lbp_v_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_base_precompiles_vectors

/* Test 2: 128-round deterministic PRNG fuzz over PackedPolicy, PolicyId & B20 addr derivation. */
FN_BEGIN mako_test_base_precompiles_fuzz
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    movz    x0, #0x8453
    movk    x0, #0xb20f, lsl #16
    str     x0, [sp, #48]           /* PRNG state */
    mov     x19, #128
.Lbp_f_loop:
    cbz     x19, .Lbp_f_pass

    /* Generate random 20-byte admin at [sp+64..84], encode & decode PackedPolicy. */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #64]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     x0, [sp, #72]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    str     w0, [sp, #80]

    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_bprec_packed_policy_encode)
    add     x0, sp, #128
    add     x1, sp, #96
    bl      SYM(mako_bprec_packed_policy_decode)
    cmp     x0, #1
    b.ne    .Lbp_f_fail
    add     x0, sp, #64
    add     x1, sp, #128
    bl      .Lbp_eq20
    cmp     x0, #1
    b.ne    .Lbp_f_fail

    /* Random valid policy_type (0..3) and counter (0..2^56-1): make -> info consistency. */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x20, x0, #3             /* policy_type in 0..3 */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    lsr     x21, x0, #8             /* 56-bit counter */
    add     x0, sp, #160
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bprec_policy_id_make)
    cbnz    x0, .Lbp_f_fail
    ldr     x0, [sp, #160]
    bl      SYM(mako_bprec_policy_id_info)
    and     x1, x0, #0x7f
    cmp     x1, x20
    b.ne    .Lbp_f_fail
    tst     x0, #MAKO_BPREC_POLF_WELL_FORMED
    b.eq    .Lbp_f_fail

    /* Random B20 variant (0..1) + hash32: addr_from_hash -> variant_from_addr == variant. */
    and     x22, x20, #1
    add     x0, sp, #128
    mov     x1, x22
    add     x2, sp, #96             /* 32-byte random-ish word */
    bl      SYM(mako_bprec_b20_addr_from_hash)
    cbnz    x0, .Lbp_f_fail
    add     x0, sp, #128
    bl      SYM(mako_bprec_b20_variant_from_addr)
    cmp     x0, x22
    b.ne    .Lbp_f_fail

    sub     x19, x19, #1
    b       .Lbp_f_loop
.Lbp_f_pass:
    mov     x0, #0
    b       .Lbp_f_ret
.Lbp_f_fail:
    mov     x0, #1
.Lbp_f_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_base_precompiles_fuzz
