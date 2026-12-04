/* Tests & deterministic fuzz suite for Base PolicyRegistry V1..V3, Precompile Versions,
 * NonceManager, TxContext & ActivationRegistry primitives (src/common/primitives/policy_tree.S). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.align 3

.Lpt_admin_a:
    .byte 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
.Lpt_admin_b:
    .byte 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
.Lpt_zero20:
    .space 20, 0
.Lpt_alice:
    .byte 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
.Lpt_zero32:
    .space 32, 0
.Lpt_word_alice:
    .space 12, 0
    .byte 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
.Lpt_replay_id:
    .byte 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04
    .byte 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    .byte 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x42

.text

/* Helper macro-like local failure return */
FN_BEGIN mako_test_policy_tree_vectors
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* 1-3. ALWAYS_BLOCK_ID, base_id, invert_id */
    bl      SYM(mako_pol_always_block_id)
    movz    x1, #0x0100, lsl #48
    orr     x1, x1, #1
    cmp     x0, x1
    b.ne    .Lpt_fail
    mov     x19, x0                     /* ALWAYS_BLOCK_ID */

    bl      SYM(mako_pol_invert_id)
    movz    x2, #0x8100, lsl #48
    orr     x2, x2, #1
    cmp     x0, x2
    b.ne    .Lpt_fail

    bl      SYM(mako_pol_base_id)
    cmp     x0, x19
    b.ne    .Lpt_fail

    /* 4. mako_pol_is_well_formed_v across V1/V2/V3 */
    movz    x0, #0x0200, lsl #48        /* UNION counter=5 */
    add     x0, x0, #5
    mov     x1, #1                      /* V1 rejects UNION */
    bl      SYM(mako_pol_is_well_formed_v)
    cbnz    x0, .Lpt_fail

    movz    x0, #0x0200, lsl #48
    add     x0, x0, #5
    mov     x1, #2                      /* V2 accepts UNION */
    bl      SYM(mako_pol_is_well_formed_v)
    cmp     x0, #1
    b.ne    .Lpt_fail

    movz    x0, #0x8300, lsl #48        /* inverted INTERSECT */
    add     x0, x0, #9
    mov     x1, #2                      /* V2 rejects inverted */
    bl      SYM(mako_pol_is_well_formed_v)
    cbnz    x0, .Lpt_fail

    movz    x0, #0x8300, lsl #48
    add     x0, x0, #9
    mov     x1, #3                      /* V3 accepts inverted INTERSECT */
    bl      SYM(mako_pol_is_well_formed_v)
    cmp     x0, #1
    b.ne    .Lpt_fail

    movz    x0, #0x8400, lsl #48        /* inverted malformed type 4 */
    mov     x1, #3
    bl      SYM(mako_pol_is_well_formed_v)
    cbnz    x0, .Lpt_fail

    /* 5. mako_pol_next_id: cold start counter=0 -> eff=2, next=3; overflow at 2^56-1 */
    add     x0, sp, #48                 /* out_id */
    add     x1, sp, #56                 /* out_next */
    mov     x2, #MAKO_POL_TYPE_ALLOWLIST
    mov     x3, #0
    bl      SYM(mako_pol_next_id)
    cbnz    x0, .Lpt_fail
    ldr     x4, [sp, #48]
    ldr     x5, [sp, #56]
    movz    x6, #0x0100, lsl #48
    orr     x6, x6, #2
    cmp     x4, x6
    b.ne    .Lpt_fail
    cmp     x5, #3
    b.ne    .Lpt_fail

    add     x0, sp, #48
    add     x1, sp, #56
    mov     x2, #MAKO_POL_TYPE_BLOCKLIST
    movz    x3, #0x00ff, lsl #48
    movk    x3, #0xffff, lsl #32
    movk    x3, #0xffff, lsl #16
    movk    x3, #0xffff                 /* COUNTER_MASK -> overflow */
    bl      SYM(mako_pol_next_id)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lpt_fail

    /* 6. mako_pol_validate_simple_create: V1 vs V2/V3 revert precedence! */
    ADR_PAGE(x0, .Lpt_zero20)
    ADD_PAGEOFF(x0, .Lpt_zero20)
    mov     x1, #MAKO_POL_TYPE_UNION
    mov     x2, #1                      /* V1 checks type BEFORE zero admin */
    bl      SYM(mako_pol_validate_simple_create)
    cmp     x0, #MAKO_POL_CREATE_BAD_TYPE
    b.ne    .Lpt_fail

    ADR_PAGE(x0, .Lpt_zero20)
    ADD_PAGEOFF(x0, .Lpt_zero20)
    mov     x1, #MAKO_POL_TYPE_UNION
    mov     x2, #2                      /* V2 checks zero admin BEFORE type */
    bl      SYM(mako_pol_validate_simple_create)
    cmp     x0, #MAKO_POL_CREATE_ZERO_ADMIN
    b.ne    .Lpt_fail

    ADR_PAGE(x0, .Lpt_admin_a)
    ADD_PAGEOFF(x0, .Lpt_admin_a)
    mov     x1, #MAKO_POL_TYPE_BLOCKLIST
    mov     x2, #3
    bl      SYM(mako_pol_validate_simple_create)
    cbnz    x0, .Lpt_fail

    /* 7. mako_pol_validate_composite_create */
    ADR_PAGE(x0, .Lpt_admin_a)
    ADD_PAGEOFF(x0, .Lpt_admin_a)
    mov     x1, #MAKO_POL_TYPE_INTERSECT
    mov     x2, #2
    bl      SYM(mako_pol_validate_composite_create)
    cbnz    x0, .Lpt_fail

    ADR_PAGE(x0, .Lpt_admin_a)
    ADD_PAGEOFF(x0, .Lpt_admin_a)
    mov     x1, #MAKO_POL_TYPE_UNION
    mov     x2, #5                      /* > 4 -> range error */
    bl      SYM(mako_pol_validate_composite_create)
    cmp     x0, #MAKO_POL_CREATE_BAD_RANGE
    b.ne    .Lpt_fail

    /* 8-9. pack_children + unpack_children roundtrip (count=3) */
    mov     x2, #2                      /* custom BLOCKLIST #2 */
    movz    x3, #0x0100, lsl #48
    orr     x3, x3, #3                  /* custom ALLOWLIST #3 */
    movz    x4, #0x8000, lsl #48
    orr     x4, x4, #4                  /* inverted BLOCKLIST #4 */
    mov     x5, #0xdead
    stp     x2, x3, [sp, #64]
    stp     x4, x5, [sp, #80]
    add     x0, sp, #96                 /* U256 word */
    add     x1, sp, #64
    mov     x2, #3
    bl      SYM(mako_pol_pack_children)
    cbnz    x0, .Lpt_fail
    /* High limb W3 must be 0 */
    ldr     x6, [sp, #120]
    cbnz    x6, .Lpt_fail

    add     x0, sp, #128                /* out_ids[4] */
    add     x1, sp, #96
    mov     x2, #3
    bl      SYM(mako_pol_unpack_children)
    cbnz    x0, .Lpt_fail
    ldr     x6, [sp, #128]
    cmp     x6, #2
    b.ne    .Lpt_fail
    ldr     x6, [sp, #136]
    movz    x7, #0x0100, lsl #48
    orr     x7, x7, #3
    cmp     x6, x7
    b.ne    .Lpt_fail
    ldr     x6, [sp, #144]
    movz    x7, #0x8000, lsl #48
    orr     x7, x7, #4
    cmp     x6, x7
    b.ne    .Lpt_fail
    ldr     x6, [sp, #152]
    cbnz    x6, .Lpt_fail

    /* 10. validate_children_v: 2-pass precedence & V2 vs V3 inverted child */
    /* children[0..3] in [sp+64..88]: [2, ALLOW#3, inv(BLK#4)] */
    mov     w6, #1
    strb    w6, [sp, #160]
    strb    w6, [sp, #161]
    strb    w6, [sp, #162]
    /* V3 allows inverted custom child */
    add     x0, sp, #64
    add     x1, sp, #160
    mov     x2, #3
    mov     x3, #3
    bl      SYM(mako_pol_validate_children_v)
    cbnz    x0, .Lpt_fail
    /* V2 rejects inverted custom child */
    add     x0, sp, #64
    add     x1, sp, #160
    mov     x2, #3
    mov     x3, #2
    bl      SYM(mako_pol_validate_children_v)
    cmp     x0, #MAKO_POL_CHILD_INVALID
    b.ne    .Lpt_fail
    /* Two-pass precedence: child[0]=builtin(0) invalid, child[1]=missing -> NOT_FOUND wins! */
    str     xzr, [sp, #64]
    strb    wzr, [sp, #161]
    add     x0, sp, #64
    add     x1, sp, #160
    mov     x2, #2
    mov     x3, #3
    bl      SYM(mako_pol_validate_children_v)
    cmp     x0, #MAKO_POL_CHILD_NOT_FOUND
    b.ne    .Lpt_fail

    /* 11. mako_pol_eval_leaf: builtins, inverted builtins, nonexistent inverted, allow/block */
    mov     x0, #0                      /* ALWAYS_ALLOW */
    mov     x1, #1
    mov     x2, #0
    mov     x3, #1
    bl      SYM(mako_pol_eval_leaf)
    cmp     x0, #1
    b.ne    .Lpt_fail

    mov     x0, x19                     /* inv(ALWAYS_BLOCK) in V3 -> 1 even if exists=0 */
    bl      SYM(mako_pol_invert_id)
    mov     x1, #0
    mov     x2, #0
    mov     x3, #3
    bl      SYM(mako_pol_eval_leaf)
    cmp     x0, #1
    b.ne    .Lpt_fail

    movz    x0, #0x8100, lsl #48        /* inv(ALLOW #2), exists=0 -> 0 in V3 */
    orr     x0, x0, #2
    mov     x1, #0
    mov     x2, #0
    mov     x3, #3
    bl      SYM(mako_pol_eval_leaf)
    cbnz    x0, .Lpt_fail

    movz    x0, #0x8100, lsl #48        /* inv(ALLOW #2), exists=1, is_member=0 -> 1 */
    orr     x0, x0, #2
    mov     x1, #0
    mov     x2, #1
    mov     x3, #3
    bl      SYM(mako_pol_eval_leaf)
    cmp     x0, #1
    b.ne    .Lpt_fail

    /* 12. mako_pol_eval_composite: UNION, INTERSECT, inverted UNION, empty sets */
    mov     w6, #0
    strb    w6, [sp, #160]
    mov     w6, #1
    strb    w6, [sp, #161]
    movz    x0, #0x0200, lsl #48        /* UNION [0, 1] -> 1 */
    add     x0, x0, #10
    mov     x1, #1
    add     x2, sp, #160
    mov     x3, #2
    mov     x4, #2
    bl      SYM(mako_pol_eval_composite)
    cmp     x0, #1
    b.ne    .Lpt_fail

    movz    x0, #0x0300, lsl #48        /* INTERSECT [0, 1] -> 0 */
    add     x0, x0, #11
    mov     x1, #1
    add     x2, sp, #160
    mov     x3, #2
    mov     x4, #2
    bl      SYM(mako_pol_eval_composite)
    cbnz    x0, .Lpt_fail

    movz    x0, #0x8300, lsl #48        /* inv(INTERSECT [0, 1]), exists=1, V3 -> 1 */
    add     x0, x0, #11
    mov     x1, #1
    add     x2, sp, #160
    mov     x3, #2
    mov     x4, #3
    bl      SYM(mako_pol_eval_composite)
    cmp     x0, #1
    b.ne    .Lpt_fail

    /* 13-15. Cross-check PolicyRegistry slots against mako_sslot_* + mako_b20_ns_slot */
    /* 13: policies[42] == mapping_word(key=u256(42), base=ns_slot(POLICY_REGISTRY, 0)) */
    add     x0, sp, #176                /* got slot (32B BE) */
    mov     x1, #MAKO_POL_SLOT_POLICIES
    mov     x2, #42
    bl      SYM(mako_pol_slot_key_u64)
    cbnz    x0, .Lpt_fail

    /* Build expected via mako_sslot_mapping_word (LE U256) -> mako_u256_to_be */
    add     x0, sp, #208                /* base_be */
    mov     x1, #MAKO_B20_NS_POLICY_REGISTRY
    mov     x2, #MAKO_POL_SLOT_POLICIES
    bl      SYM(mako_b20_ns_slot)
    add     x0, sp, #240                /* base_u256 */
    add     x1, sp, #208
    bl      SYM(mako_u256_from_be)
    mov     x6, #42
    stp     x6, xzr, [sp, #96]          /* key_u256 = 42 */
    stp     xzr, xzr, [sp, #112]
    add     x0, sp, #128                /* exp_u256 */
    add     x1, sp, #96
    add     x2, sp, #240
    bl      SYM(mako_sslot_mapping_word)
    add     x0, sp, #208                /* exp_be */
    add     x1, sp, #128
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #176
    add     x1, sp, #208
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lpt_fail

    /* 14: member_slot(42, alice) == mapping_addr(alice, outer_slot(MEMBERS, 42)) */
    add     x0, sp, #176
    mov     x1, #42
    ADR_PAGE(x2, .Lpt_alice)
    ADD_PAGEOFF(x2, .Lpt_alice)
    bl      SYM(mako_pol_member_slot)
    cbnz    x0, .Lpt_fail

    add     x0, sp, #208
    mov     x1, #MAKO_POL_SLOT_MEMBERS
    mov     x2, #42
    bl      SYM(mako_pol_slot_key_u64)
    add     x0, sp, #240
    add     x1, sp, #208
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #128
    ADR_PAGE(x1, .Lpt_alice)
    ADD_PAGEOFF(x1, .Lpt_alice)
    add     x2, sp, #240
    bl      SYM(mako_sslot_mapping_addr)
    add     x0, sp, #208
    add     x1, sp, #128
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #176
    add     x1, sp, #208
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lpt_fail

    /* 15: children_data_slot(42) == data_base(slot_key_u64(CHILDREN, 42)) */
    add     x0, sp, #176
    mov     x1, #42
    bl      SYM(mako_pol_children_data_slot)
    cbnz    x0, .Lpt_fail

    add     x0, sp, #208
    mov     x1, #MAKO_POL_SLOT_CHILDREN
    mov     x2, #42
    bl      SYM(mako_pol_slot_key_u64)
    add     x0, sp, #240
    add     x1, sp, #208
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #128
    add     x1, sp, #240
    bl      SYM(mako_sslot_data_base)
    add     x0, sp, #208
    add     x1, sp, #128
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #176
    add     x1, sp, #208
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lpt_fail

    /* 16. mako_pol_precompile_version */
    mov     x0, #MAKO_PREC_TARGET_POLICY
    mov     x1, #MAKO_UPG_AZUL
    bl      SYM(mako_pol_precompile_version)
    cbnz    x0, .Lpt_fail
    mov     x0, #MAKO_PREC_TARGET_ASSET
    mov     x1, #MAKO_UPG_COBALT
    bl      SYM(mako_pol_precompile_version)
    cmp     x0, #2
    b.ne    .Lpt_fail
    mov     x0, #MAKO_PREC_TARGET_STABLECOIN
    mov     x1, #MAKO_UPG_DENIM
    bl      SYM(mako_pol_precompile_version)
    cmp     x0, #3
    b.ne    .Lpt_fail
    mov     x0, #MAKO_PREC_TARGET_FACTORY
    mov     x1, #MAKO_UPG_DENIM
    bl      SYM(mako_pol_precompile_version)
    cmp     x0, #1
    b.ne    .Lpt_fail

    /* 17-18. NonceManager expiring validation & ring wrap */
    ADR_PAGE(x0, .Lpt_zero32)
    ADD_PAGEOFF(x0, .Lpt_zero32)
    mov     x1, #1000
    mov     x2, #500
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_pol_nm_validate_expiring)
    cmp     x0, #MAKO_NM_EXP_ZERO_HASH
    b.ne    .Lpt_fail

    ADR_PAGE(x0, .Lpt_replay_id)
    ADD_PAGEOFF(x0, .Lpt_replay_id)
    movz    x1, #30500                  /* now=500, vb=30500 == now+30000 -> OK */
    mov     x2, #500
    mov     x3, #500                    /* seen == now -> expired, OK */
    mov     x4, #1
    mov     x5, #500                    /* old == now -> reclaimable, OK */
    bl      SYM(mako_pol_nm_validate_expiring)
    cbnz    x0, .Lpt_fail

    ADR_PAGE(x0, .Lpt_replay_id)
    ADD_PAGEOFF(x0, .Lpt_replay_id)
    movz    x1, #30501                  /* > now+30000 -> BAD_WINDOW */
    mov     x2, #500
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_pol_nm_validate_expiring)
    cmp     x0, #MAKO_NM_EXP_BAD_WINDOW
    b.ne    .Lpt_fail

    ADR_PAGE(x0, .Lpt_replay_id)
    ADD_PAGEOFF(x0, .Lpt_replay_id)
    mov     x1, #1000
    mov     x2, #500
    mov     x3, #501                    /* seen > now -> REPLAY */
    mov     x4, #1
    mov     x5, #999
    bl      SYM(mako_pol_nm_validate_expiring)
    cmp     x0, #MAKO_NM_EXP_REPLAY
    b.ne    .Lpt_fail

    ADR_PAGE(x0, .Lpt_replay_id)
    ADD_PAGEOFF(x0, .Lpt_replay_id)
    mov     x1, #1000
    mov     x2, #500
    mov     x3, #0
    mov     x4, #1
    mov     x5, #501                    /* old > now -> RING_FULL */
    bl      SYM(mako_pol_nm_validate_expiring)
    cmp     x0, #MAKO_NM_EXP_RING_FULL
    b.ne    .Lpt_fail

    movz    x0, #0x301f
    movk    x0, #0x5, lsl #16           /* 339999 -> wraps to 0 */
    bl      SYM(mako_pol_nm_ring_next_ptr)
    cbnz    x0, .Lpt_fail

    movz    x0, #0x3020
    movk    x0, #0x5, lsl #16           /* corrupted 340000 -> reset 0 -> next 1 */
    bl      SYM(mako_pol_nm_ring_next_ptr)
    cmp     x0, #1
    b.ne    .Lpt_fail

    /* 19. TxContext fallback & non-zero extraction */
    add     x0, sp, #176
    ADR_PAGE(x1, .Lpt_zero32)
    ADD_PAGEOFF(x1, .Lpt_zero32)
    ADR_PAGE(x2, .Lpt_admin_a)
    ADD_PAGEOFF(x2, .Lpt_admin_a)
    bl      SYM(mako_pol_txctx_resolve_addr)
    add     x0, sp, #176
    ADR_PAGE(x1, .Lpt_admin_a)
    ADD_PAGEOFF(x1, .Lpt_admin_a)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lpt_fail

    add     x0, sp, #176
    ADR_PAGE(x1, .Lpt_word_alice)
    ADD_PAGEOFF(x1, .Lpt_word_alice)
    ADR_PAGE(x2, .Lpt_admin_a)
    ADD_PAGEOFF(x2, .Lpt_admin_a)
    bl      SYM(mako_pol_txctx_resolve_addr)
    add     x0, sp, #176
    ADR_PAGE(x1, .Lpt_alice)
    ADD_PAGEOFF(x1, .Lpt_alice)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lpt_fail

    /* 20. ActivationRegistry effective admin */
    add     x0, sp, #176
    ADR_PAGE(x1, .Lpt_admin_b)
    ADD_PAGEOFF(x1, .Lpt_admin_b)
    ADR_PAGE(x2, .Lpt_admin_a)
    ADD_PAGEOFF(x2, .Lpt_admin_a)
    mov     x3, #0                      /* state_enabled=0 -> fallback */
    bl      SYM(mako_pol_act_effective_admin)
    add     x0, sp, #176
    ADR_PAGE(x1, .Lpt_admin_a)
    ADD_PAGEOFF(x1, .Lpt_admin_a)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lpt_fail

    add     x0, sp, #176
    ADR_PAGE(x1, .Lpt_admin_b)
    ADD_PAGEOFF(x1, .Lpt_admin_b)
    ADR_PAGE(x2, .Lpt_admin_a)
    ADD_PAGEOFF(x2, .Lpt_admin_a)
    mov     x3, #1                      /* state_enabled=1 & non-zero -> stored */
    bl      SYM(mako_pol_act_effective_admin)
    add     x0, sp, #176
    ADR_PAGE(x1, .Lpt_admin_b)
    ADD_PAGEOFF(x1, .Lpt_admin_b)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lpt_fail

    mov     x0, #0
    b       .Lpt_done
.Lpt_fail:
    mov     x0, #1
.Lpt_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_policy_tree_vectors

/* Deterministic 128-iteration PRNG fuzz: inversion involution, De Morgan composite duality,
 * pack/unpack roundtrip, and ring-pointer range invariant. */
FN_BEGIN mako_test_policy_tree_fuzz
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* Seed PRNG at [sp+64] */
    movz    x1, #0x9e37
    movk    x1, #0x79b9, lsl #16
    movk    x1, #0x2026, lsl #32
    str     x1, [sp, #64]
    mov     x19, #128

.Lptf_loop:
    /* Draw random policy_id & check invert_id involution */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x20, x0
    bl      SYM(mako_pol_invert_id)
    bl      SYM(mako_pol_invert_id)
    cmp     x0, x20
    b.ne    .Lptf_fail

    /* De Morgan duality for V3 existing composites:
     * eval_composite(inv(UNION), 1, [a,b,c], 3, 3) ==
     * eval_composite(INTERSECT, 1, [!a,!b,!c], 3, 3) */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x21, x0, #1
    lsr     x22, x0, #1
    and     x22, x22, #1
    lsr     x23, x0, #2
    and     x23, x23, #1
    strb    w21, [sp, #80]
    strb    w22, [sp, #81]
    strb    w23, [sp, #82]
    eor     w1, w21, #1
    eor     w2, w22, #1
    eor     w3, w23, #1
    strb    w1, [sp, #84]
    strb    w2, [sp, #85]
    strb    w3, [sp, #86]

    movz    x0, #0x8200, lsl #48        /* inv(UNION #7) */
    orr     x0, x0, #7
    mov     x1, #1
    add     x2, sp, #80
    mov     x3, #3
    mov     x4, #3
    bl      SYM(mako_pol_eval_composite)
    mov     x24, x0

    movz    x0, #0x0300, lsl #48        /* INTERSECT #8 */
    orr     x0, x0, #8
    mov     x1, #1
    add     x2, sp, #84
    mov     x3, #3
    mov     x4, #3
    bl      SYM(mako_pol_eval_composite)
    cmp     x0, x24
    b.ne    .Lptf_fail

    /* Pack/unpack roundtrip for random 4 children */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #96]
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #104]
    add     x0, sp, #96                 /* use 2 entries -> pack -> unpack */
    add     x0, sp, #112                /* U256 */
    add     x1, sp, #96
    mov     x2, #2
    bl      SYM(mako_pol_pack_children)
    cbnz    x0, .Lptf_fail
    add     x0, sp, #144                /* out[4] */
    add     x1, sp, #112
    mov     x2, #2
    bl      SYM(mako_pol_unpack_children)
    cbnz    x0, .Lptf_fail
    ldr     x1, [sp, #96]
    ldr     x2, [sp, #144]
    cmp     x1, x2
    b.ne    .Lptf_fail
    ldr     x1, [sp, #104]
    ldr     x2, [sp, #152]
    cmp     x1, x2
    b.ne    .Lptf_fail
    ldr     x1, [sp, #160]
    ldr     x2, [sp, #168]
    orr     x1, x1, x2
    cbnz    x1, .Lptf_fail

    /* Ring pointer always strictly < 340000 */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    bl      SYM(mako_pol_nm_ring_next_ptr)
    movz    x1, #0x3020
    movk    x1, #0x5, lsl #16
    cmp     x0, x1
    b.hs    .Lptf_fail

    subs    x19, x19, #1
    b.ne    .Lptf_loop

    mov     x0, #0
    b       .Lptf_done
.Lptf_fail:
    mov     x0, #1
.Lptf_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_test_policy_tree_fuzz
