/* Base PolicyRegistry V1..V3, Precompile Version Routing, NonceManager,
 * TxContext & ActivationRegistry primitives (pure AArch64 assembly).
 *
 * Matches public base/base crates/common/precompiles:
 *   - policy/{logic/{v1,v2,v3},storage,versions}.rs
 *   - b20_{asset,stablecoin,factory}/versions.rs
 *   - nonce/storage.rs, tx_context/storage.rs, activation/storage.rs
 *
 * All 20 functions are formally verified under proofs/specs/common/policy_tree_spec.py. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* 1. u64 mako_pol_always_block_id(void) -> (1ULL << 56) | 1. */
FN_BEGIN mako_pol_always_block_id
    movz    x0, #0x0100, lsl #48
    orr     x0, x0, #1
    ret
FN_END mako_pol_always_block_id

/* 2. u64 mako_pol_base_id(u64 policy_id) -> policy_id & ~(1ULL << 63). */
FN_BEGIN mako_pol_base_id
    movz    x1, #0x8000, lsl #48
    bic     x0, x0, x1
    ret
FN_END mako_pol_base_id

/* 3. u64 mako_pol_invert_id(u64 policy_id) -> policy_id ^ (1ULL << 63). */
FN_BEGIN mako_pol_invert_id
    movz    x1, #0x8000, lsl #48
    eor     x0, x0, x1
    ret
FN_END mako_pol_invert_id

/* 4. u64 mako_pol_is_well_formed_v(u64 policy_id, u64 version)
 * V1: top byte <= 1 (no inversion, no composites).
 * V2: top byte <= 3 (no inversion, composites allowed).
 * V3: strip bit 63, base top byte <= 3. Others: 0. */
FN_BEGIN mako_pol_is_well_formed_v
    cmp     x1, #1
    b.eq    .Lpol_wf_v1
    cmp     x1, #2
    b.eq    .Lpol_wf_v2
    cmp     x1, #3
    b.eq    .Lpol_wf_v3
    mov     x0, #0
    ret
.Lpol_wf_v1:
    lsr     x2, x0, #56
    cmp     x2, #MAKO_POL_TYPE_ALLOWLIST
    cset    x0, ls
    ret
.Lpol_wf_v2:
    lsr     x2, x0, #56
    cmp     x2, #MAKO_POL_TYPE_INTERSECT
    cset    x0, ls
    ret
.Lpol_wf_v3:
    movz    x3, #0x8000, lsl #48
    bic     x2, x0, x3
    lsr     x2, x2, #56
    cmp     x2, #MAKO_POL_TYPE_INTERSECT
    cset    x0, ls
    ret
FN_END mako_pol_is_well_formed_v

/* 5. i64 mako_pol_next_id(u64 *out_id, u64 *out_next_counter, u64 policy_type, u64 counter)
 * Mirrors ensure_initialized_and_get_counter + create_policy_inner:
 *   eff = (counter < 2) ? 2 : counter
 *   if policy_type > 3 -> MAKO_ERR_INVALID
 *   if eff >= ((1<<56) - 1) -> MAKO_ERR_OVERFLOW
 *   *out_id = (policy_type << 56) | eff; *out_next_counter = eff + 1. */
FN_BEGIN mako_pol_next_id
    cmp     x2, #MAKO_POL_TYPE_INTERSECT
    b.hi    .Lpol_nid_inv
    mov     x4, #MAKO_POL_BUILTIN_COUNT
    cmp     x3, x4
    csel    x5, x4, x3, lo
    movz    x6, #0x00ff, lsl #48
    movk    x6, #0xffff, lsl #32
    movk    x6, #0xffff, lsl #16
    movk    x6, #0xffff
    cmp     x5, x6
    b.hs    .Lpol_nid_ovf
    orr     x7, x5, x2, lsl #56
    add     x8, x5, #1
    str     x7, [x0, #0]
    str     x8, [x1, #0]
    mov     x0, #MAKO_OK
    ret
.Lpol_nid_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lpol_nid_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_pol_next_id

/* 6. u64 mako_pol_validate_simple_create(const u8 admin[20], u64 policy_type, u64 version)
 * Exact V1 vs V2/V3 revert precedence:
 *   V1 checks policy_type <= 1 BEFORE admin != 0.
 *   V2/V3 check admin != 0 BEFORE policy_type <= 1.
 * Returns: 0 OK, 1 ZeroAddress, 2 BadType, 3 BadVersion. */
FN_BEGIN mako_pol_validate_simple_create
    ldr     x3, [x0, #0]
    ldr     x4, [x0, #8]
    ldr     w5, [x0, #16]
    orr     x3, x3, x4
    orr     x3, x3, x5
    cmp     x2, #1
    b.eq    .Lpol_sc_v1
    cmp     x2, #2
    b.eq    .Lpol_sc_v23
    cmp     x2, #3
    b.eq    .Lpol_sc_v23
    mov     x0, #MAKO_POL_CREATE_BAD_VERSION
    ret
.Lpol_sc_v1:
    cmp     x1, #MAKO_POL_TYPE_ALLOWLIST
    b.hi    .Lpol_sc_bad_type
    cbz     x3, .Lpol_sc_zero_admin
    mov     x0, #MAKO_POL_CREATE_OK
    ret
.Lpol_sc_v23:
    cbz     x3, .Lpol_sc_zero_admin
    cmp     x1, #MAKO_POL_TYPE_ALLOWLIST
    b.hi    .Lpol_sc_bad_type
    mov     x0, #MAKO_POL_CREATE_OK
    ret
.Lpol_sc_zero_admin:
    mov     x0, #MAKO_POL_CREATE_ZERO_ADMIN
    ret
.Lpol_sc_bad_type:
    mov     x0, #MAKO_POL_CREATE_BAD_TYPE
    ret
FN_END mako_pol_validate_simple_create

/* 7. u64 mako_pol_validate_composite_create(const u8 admin[20], u64 policy_type, u64 child_count)
 * Exact V2/V3 revert precedence for create_composite_policy:
 *   1) admin == 0 -> 1 (ZeroAddress)
 *   2) policy_type not in {2, 3} -> 2 (IncompatiblePolicyType)
 *   3) child_count not in [2, 4] -> 3 (ChildPoliciesOutsideOfRange)
 *   else -> 0 (OK). */
FN_BEGIN mako_pol_validate_composite_create
    ldr     x3, [x0, #0]
    ldr     x4, [x0, #8]
    ldr     w5, [x0, #16]
    orr     x3, x3, x4
    orr     x3, x3, x5
    cbz     x3, .Lpol_cc_zero_admin
    cmp     x1, #MAKO_POL_TYPE_UNION
    b.lo    .Lpol_cc_bad_type
    cmp     x1, #MAKO_POL_TYPE_INTERSECT
    b.hi    .Lpol_cc_bad_type
    cmp     x2, #MAKO_POL_MIN_CHILDREN
    b.lo    .Lpol_cc_bad_range
    cmp     x2, #MAKO_POL_MAX_CHILDREN
    b.hi    .Lpol_cc_bad_range
    mov     x0, #MAKO_POL_CREATE_OK
    ret
.Lpol_cc_zero_admin:
    mov     x0, #MAKO_POL_CREATE_ZERO_ADMIN
    ret
.Lpol_cc_bad_type:
    mov     x0, #MAKO_POL_CREATE_BAD_TYPE
    ret
.Lpol_cc_bad_range:
    mov     x0, #MAKO_POL_CREATE_BAD_RANGE
    ret
FN_END mako_pol_validate_composite_create

/* 8. i64 mako_pol_pack_children(MakoU256 *out_word, const u64 *child_ids, u64 count)
 * Packs 0..4 u64 child policy IDs into Solidity packed element slot U256 (W0..W3).
 * Unused high limbs are zeroed. Rejects count > 4 with MAKO_ERR_INVALID. */
FN_BEGIN mako_pol_pack_children
    cmp     x2, #MAKO_POL_MAX_CHILDREN
    b.hi    .Lpol_pk_inv
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    cbz     x2, .Lpol_pk_store
    ldr     x3, [x1, #0]
    cmp     x2, #1
    b.eq    .Lpol_pk_store
    ldr     x4, [x1, #8]
    cmp     x2, #2
    b.eq    .Lpol_pk_store
    ldr     x5, [x1, #16]
    cmp     x2, #3
    b.eq    .Lpol_pk_store
    ldr     x6, [x1, #24]
.Lpol_pk_store:
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lpol_pk_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pol_pack_children

/* 9. i64 mako_pol_unpack_children(u64 out_ids[4], const MakoU256 *word, u64 count)
 * Unpacks count (0..4) child policy IDs from Solidity packed element slot U256,
 * zeroing unused trailing entries in out_ids[count..4]. Alias-safe. */
FN_BEGIN mako_pol_unpack_children
    cmp     x2, #MAKO_POL_MAX_CHILDREN
    b.hi    .Lpol_upk_inv
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    cmp     x2, #1
    csel    x3, xzr, x3, lo
    cmp     x2, #2
    csel    x4, xzr, x4, lo
    cmp     x2, #3
    csel    x5, xzr, x5, lo
    cmp     x2, #4
    csel    x6, xzr, x6, lo
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Lpol_upk_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pol_unpack_children

/* 10. u64 mako_pol_validate_children_v(const u64 *child_ids, const u8 *exists_flags,
 *                                      u64 count, u64 version)
 * Exact two-pass validate_composite_child_policies (V2 vs V3):
 *   1) count not in [2, 4] -> MAKO_POL_CHILD_RANGE (1)
 *   2) version not in {2, 3} -> MAKO_POL_CHILD_INVALID (3)
 *   3) Pass 1: any exists_flags[i] == 0 -> MAKO_POL_CHILD_NOT_FOUND (2)
 *   4) Pass 2: each child (base in V3, raw in V2) must be custom simple
 *      (type <= 1 && !builtin) -> else MAKO_POL_CHILD_INVALID (3). */
FN_BEGIN mako_pol_validate_children_v
    cmp     x2, #MAKO_POL_MIN_CHILDREN
    b.lo    .Lpol_vc_range
    cmp     x2, #MAKO_POL_MAX_CHILDREN
    b.hi    .Lpol_vc_range
    cmp     x3, #2
    b.lo    .Lpol_vc_inv
    cmp     x3, #3
    b.hi    .Lpol_vc_inv
    /* Pass 1: existence precedence across all count children. */
    ldrb    w4, [x1, #0]
    cbz     w4, .Lpol_vc_nf
    ldrb    w4, [x1, #1]
    cbz     w4, .Lpol_vc_nf
    cmp     x2, #3
    b.lo    .Lpol_vc_pass2
    ldrb    w4, [x1, #2]
    cbz     w4, .Lpol_vc_nf
    cmp     x2, #4
    b.lo    .Lpol_vc_pass2
    ldrb    w4, [x1, #3]
    cbz     w4, .Lpol_vc_nf
.Lpol_vc_pass2:
    /* Build mask: 0 for V2 (bit 63 kept), (1<<63) for V3 (bit 63 cleared). */
    movz    x5, #0x8000, lsl #48
    cmp     x3, #3
    csel    x5, x5, xzr, eq
    movz    x6, #0x0100, lsl #48
    orr     x6, x6, #1                  /* ALWAYS_BLOCK_ID */
    /* Child 0 */
    ldr     x7, [x0, #0]
    bic     x7, x7, x5
    cbz     x7, .Lpol_vc_inv
    cmp     x7, x6
    b.eq    .Lpol_vc_inv
    lsr     x8, x7, #56
    cmp     x8, #MAKO_POL_TYPE_ALLOWLIST
    b.hi    .Lpol_vc_inv
    /* Child 1 */
    ldr     x7, [x0, #8]
    bic     x7, x7, x5
    cbz     x7, .Lpol_vc_inv
    cmp     x7, x6
    b.eq    .Lpol_vc_inv
    lsr     x8, x7, #56
    cmp     x8, #MAKO_POL_TYPE_ALLOWLIST
    b.hi    .Lpol_vc_inv
    cmp     x2, #3
    b.lo    .Lpol_vc_ok
    /* Child 2 */
    ldr     x7, [x0, #16]
    bic     x7, x7, x5
    cbz     x7, .Lpol_vc_inv
    cmp     x7, x6
    b.eq    .Lpol_vc_inv
    lsr     x8, x7, #56
    cmp     x8, #MAKO_POL_TYPE_ALLOWLIST
    b.hi    .Lpol_vc_inv
    cmp     x2, #4
    b.lo    .Lpol_vc_ok
    /* Child 3 */
    ldr     x7, [x0, #24]
    bic     x7, x7, x5
    cbz     x7, .Lpol_vc_inv
    cmp     x7, x6
    b.eq    .Lpol_vc_inv
    lsr     x8, x7, #56
    cmp     x8, #MAKO_POL_TYPE_ALLOWLIST
    b.hi    .Lpol_vc_inv
.Lpol_vc_ok:
    mov     x0, #MAKO_POL_CHILD_OK
    ret
.Lpol_vc_range:
    mov     x0, #MAKO_POL_CHILD_RANGE
    ret
.Lpol_vc_nf:
    mov     x0, #MAKO_POL_CHILD_NOT_FOUND
    ret
.Lpol_vc_inv:
    mov     x0, #MAKO_POL_CHILD_INVALID
    ret
FN_END mako_pol_validate_children_v

/* 11. u64 mako_pol_eval_leaf(u64 policy_id, u64 is_member, u64 exists, u64 version)
 * Evaluates simple/builtin/inverted-leaf PolicyRegistryV{1,2,3}::is_authorized.
 * Returns 1 (authorized) or 0 (unauthorized). */
FN_BEGIN mako_pol_eval_leaf
    cmp     x3, #1
    b.lo    .Lpol_el_deny
    cmp     x3, #3
    b.hi    .Lpol_el_deny
    /* Built-in short-circuits precede existence/storage reads. */
    cbz     x0, .Lpol_el_allow
    movz    x4, #0x0100, lsl #48
    orr     x4, x4, #1                  /* ALWAYS_BLOCK_ID */
    cmp     x0, x4
    b.eq    .Lpol_el_deny
    /* Inversion bit (V3 only). */
    lsr     x5, x0, #63
    cbz     x5, .Lpol_el_plain
    cmp     x3, #3
    b.lo    .Lpol_el_deny
    movz    x6, #0x8000, lsl #48
    bic     x7, x0, x6                  /* base = policy_id & ~(1<<63) */
    cbz     x7, .Lpol_el_deny           /* !ALWAYS_ALLOW = false */
    cmp     x7, x4
    b.eq    .Lpol_el_allow              /* !ALWAYS_BLOCK = true */
    cbz     x2, .Lpol_el_deny           /* V3: !exists(base) -> false */
    lsr     x8, x7, #56
    cbz     x8, .Lpol_el_inv_blk
    cmp     x8, #MAKO_POL_TYPE_ALLOWLIST
    b.eq    .Lpol_el_inv_alw
    b       .Lpol_el_deny
.Lpol_el_inv_blk:
    /* Base is BLOCKLIST (!member), inverted -> member != 0. */
    cmp     x1, #0
    cset    x0, ne
    ret
.Lpol_el_inv_alw:
    /* Base is ALLOWLIST (member), inverted -> member == 0. */
    cmp     x1, #0
    cset    x0, eq
    ret
.Lpol_el_plain:
    lsr     x8, x0, #56
    cbz     x8, .Lpol_el_blk
    cmp     x8, #MAKO_POL_TYPE_ALLOWLIST
    b.eq    .Lpol_el_alw
    b       .Lpol_el_deny
.Lpol_el_blk:
    cmp     x1, #0
    cset    x0, eq
    ret
.Lpol_el_alw:
    cmp     x1, #0
    cset    x0, ne
    ret
.Lpol_el_allow:
    mov     x0, #1
    ret
.Lpol_el_deny:
    mov     x0, #0
    ret
FN_END mako_pol_eval_leaf

/* 12. u64 mako_pol_eval_composite(u64 policy_id, u64 exists, const u8 *child_auth,
 *                                 u64 count, u64 version)
 * Evaluates UNION (OR) / INTERSECT (AND) composite over child_auth[0..count] (count <= 4),
 * including V3 inversion (which requires exists != 0). Returns 1 or 0. */
FN_BEGIN mako_pol_eval_composite
    cmp     x4, #2
    b.lo    .Lpol_ec_deny
    cmp     x4, #3
    b.hi    .Lpol_ec_deny
    cmp     x3, #MAKO_POL_MAX_CHILDREN
    b.hi    .Lpol_ec_deny
    lsr     x5, x0, #63                 /* inv */
    cbz     x5, .Lpol_ec_noinv
    cmp     x4, #3
    b.lo    .Lpol_ec_deny
    cbz     x1, .Lpol_ec_deny           /* V3 inverted nonexistent -> false */
.Lpol_ec_noinv:
    movz    x6, #0x8000, lsl #48
    bic     x7, x0, x6
    lsr     x8, x7, #56
    cmp     x8, #MAKO_POL_TYPE_UNION
    b.eq    .Lpol_ec_union
    cmp     x8, #MAKO_POL_TYPE_INTERSECT
    b.eq    .Lpol_ec_inter
    b       .Lpol_ec_deny
.Lpol_ec_union:
    mov     x9, #0                      /* empty union -> false */
    cbz     x3, .Lpol_ec_done
    ldrb    w10, [x2, #0]
    cmp     w10, #0
    cset    x11, ne
    orr     x9, x9, x11
    cmp     x3, #1
    b.eq    .Lpol_ec_done
    ldrb    w10, [x2, #1]
    cmp     w10, #0
    cset    x11, ne
    orr     x9, x9, x11
    cmp     x3, #2
    b.eq    .Lpol_ec_done
    ldrb    w10, [x2, #2]
    cmp     w10, #0
    cset    x11, ne
    orr     x9, x9, x11
    cmp     x3, #3
    b.eq    .Lpol_ec_done
    ldrb    w10, [x2, #3]
    cmp     w10, #0
    cset    x11, ne
    orr     x9, x9, x11
    b       .Lpol_ec_done
.Lpol_ec_inter:
    mov     x9, #1                      /* empty intersect -> true */
    cbz     x3, .Lpol_ec_done
    ldrb    w10, [x2, #0]
    cmp     w10, #0
    cset    x11, ne
    and     x9, x9, x11
    cmp     x3, #1
    b.eq    .Lpol_ec_done
    ldrb    w10, [x2, #1]
    cmp     w10, #0
    cset    x11, ne
    and     x9, x9, x11
    cmp     x3, #2
    b.eq    .Lpol_ec_done
    ldrb    w10, [x2, #2]
    cmp     w10, #0
    cset    x11, ne
    and     x9, x9, x11
    cmp     x3, #3
    b.eq    .Lpol_ec_done
    ldrb    w10, [x2, #3]
    cmp     w10, #0
    cset    x11, ne
    and     x9, x9, x11
.Lpol_ec_done:
    eor     x0, x9, x5
    ret
.Lpol_ec_deny:
    mov     x0, #0
    ret
FN_END mako_pol_eval_composite

/* 13. i64 mako_pol_slot_key_u64(u8 out32[32], u64 map_slot_offset, u64 policy_id)
 * Computes keccak256(u256_be(policy_id) || ns_slot(POLICY_REGISTRY, map_slot_offset)).
 * Rejects map_slot_offset > MAKO_POL_SLOT_CHILDREN (4) with MAKO_ERR_INVALID. */
FN_BEGIN mako_pol_slot_key_u64
    cmp     x1, #MAKO_POL_SLOT_CHILDREN
    b.hi    .Lpol_sk_inv
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* out32 */
    mov     x20, x2                     /* policy_id */
    /* Derive base slot into [sp+64..96]. */
    add     x0, sp, #64
    mov     x2, x1                      /* slot_offset */
    mov     x1, #MAKO_B20_NS_POLICY_REGISTRY
    bl      SYM(mako_b20_ns_slot)
    /* Build 32B big-endian key u256_be(policy_id) in [sp+32..64]. */
    rev     x3, x20
    stp     xzr, xzr, [sp, #32]
    stp     xzr, x3, [sp, #48]
    /* Hash 64B [sp+32..96] -> out32. */
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x0, #MAKO_OK
    ret
.Lpol_sk_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pol_slot_key_u64

/* 14. i64 mako_pol_member_slot(u8 out32[32], u64 policy_id, const u8 account[20])
 * Computes nested Solidity slot for members[policy_id][account]:
 *   outer = mako_pol_slot_key_u64(MAKO_POL_SLOT_MEMBERS, policy_id)
 *   out32 = keccak256(zero12 || account[0..20] || outer[0..32]). */
FN_BEGIN mako_pol_member_slot
    ldr     x3, [x2, #0]
    ldr     x4, [x2, #8]
    ldr     w5, [x2, #16]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* out32 */
    /* Populate [sp+32..64] = zero12 || account20 before calls. */
    str     xzr, [sp, #32]
    str     wzr, [sp, #40]
    stur    x3, [sp, #44]
    stur    x4, [sp, #52]
    str     w5, [sp, #60]
    /* Compute outer mapping slot into [sp+64..96]. */
    add     x0, sp, #64
    mov     x2, x1                      /* policy_id */
    mov     x1, #MAKO_POL_SLOT_MEMBERS
    bl      SYM(mako_pol_slot_key_u64)
    /* Hash 64B [sp+32..96] -> out32. */
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x0, #MAKO_OK
    ret
FN_END mako_pol_member_slot

/* 15. i64 mako_pol_children_data_slot(u8 out32[32], u64 policy_id)
 * Computes Solidity dynamic-array element slot 0 for children[policy_id]:
 *   len_slot = mako_pol_slot_key_u64(MAKO_POL_SLOT_CHILDREN, policy_id)
 *   out32 = keccak256(len_slot[0..32]). */
FN_BEGIN mako_pol_children_data_slot
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* out32 */
    add     x0, sp, #32
    mov     x2, x1                      /* policy_id */
    mov     x1, #MAKO_POL_SLOT_CHILDREN
    bl      SYM(mako_pol_slot_key_u64)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #32
    bl      SYM(mako_keccak256)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_OK
    ret
FN_END mako_pol_children_data_slot

/* 16. u64 mako_pol_precompile_version(u64 target, u64 base_upgrade)
 * Unified fork version router for Policy(0), Asset(1), Stablecoin(2), Factory(3):
 *   Policy/Asset/Stablecoin: >=Denim -> 3, >=Cobalt -> 2, >=Beryl -> 1, else 0.
 *   Factory: >=Beryl -> 1, else 0. Unknown target -> 0. */
FN_BEGIN mako_pol_precompile_version
    cmp     x0, #MAKO_PREC_TARGET_FACTORY
    b.eq    .Lpol_pv_factory
    b.hi    .Lpol_pv_none
    cmp     x1, #MAKO_UPG_DENIM
    b.hs    .Lpol_pv_v3
    cmp     x1, #MAKO_UPG_COBALT
    b.hs    .Lpol_pv_v2
    cmp     x1, #MAKO_UPG_BERYL
    b.hs    .Lpol_pv_v1
    b       .Lpol_pv_none
.Lpol_pv_factory:
    cmp     x1, #MAKO_UPG_BERYL
    cset    x0, hs
    ret
.Lpol_pv_v3:
    mov     x0, #3
    ret
.Lpol_pv_v2:
    mov     x0, #2
    ret
.Lpol_pv_v1:
    mov     x0, #1
    ret
.Lpol_pv_none:
    mov     x0, #0
    ret
FN_END mako_pol_precompile_version

/* 17. u64 mako_pol_nm_validate_expiring(const u8 replay_id[32], u64 valid_before_ms,
 *                                       u64 now_ms, u64 seen_expiry_ms,
 *                                       u64 old_hash_nonzero, u64 old_expiry_ms)
 * Exact NonceManagerStorage::check_and_mark_expiring_nonce checks:
 *   1) replay_id == 0 -> MAKO_NM_EXP_ZERO_HASH (1)
 *   2) valid_before_ms <= now_ms || valid_before_ms > sat_add(now_ms, 30000) -> 2
 *   3) seen_expiry_ms != 0 && seen_expiry_ms > now_ms -> MAKO_NM_EXP_REPLAY (3)
 *   4) old_hash_nonzero != 0 && old_expiry_ms != 0 && old_expiry_ms > now_ms -> 4
 *   else -> MAKO_NM_EXP_OK (0). */
FN_BEGIN mako_pol_nm_validate_expiring
    ldp     x6, x7, [x0, #0]
    ldp     x8, x9, [x0, #16]
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    cbz     x6, .Lpol_nm_zero
    cmp     x1, x2
    b.ls    .Lpol_nm_win
    movz    x10, #MAKO_NM_EXPIRY_WINDOW_MS
    adds    x11, x2, x10
    mov     x12, #-1
    csel    x11, x12, x11, cs           /* sat_add(now_ms, 30000) */
    cmp     x1, x11
    b.hi    .Lpol_nm_win
    cbz     x3, .Lpol_nm_ring
    cmp     x3, x2
    b.hi    .Lpol_nm_replay
.Lpol_nm_ring:
    cbz     x4, .Lpol_nm_ok
    cbz     x5, .Lpol_nm_ok
    cmp     x5, x2
    b.hi    .Lpol_nm_full
.Lpol_nm_ok:
    mov     x0, #MAKO_NM_EXP_OK
    ret
.Lpol_nm_zero:
    mov     x0, #MAKO_NM_EXP_ZERO_HASH
    ret
.Lpol_nm_win:
    mov     x0, #MAKO_NM_EXP_BAD_WINDOW
    ret
.Lpol_nm_replay:
    mov     x0, #MAKO_NM_EXP_REPLAY
    ret
.Lpol_nm_full:
    mov     x0, #MAKO_NM_EXP_RING_FULL
    ret
FN_END mako_pol_nm_validate_expiring

/* 18. u64 mako_pol_nm_ring_next_ptr(u64 cur_ptr)
 * Normalizes corrupted ptr >= 340000 to 0, then returns (ptr + 1) % 340000. */
FN_BEGIN mako_pol_nm_ring_next_ptr
    movz    x1, #0x3020
    movk    x1, #0x5, lsl #16           /* 340000 = 0x53020 */
    cmp     x0, x1
    csel    x2, x0, xzr, lo             /* eff = (cur < 340000) ? cur : 0 */
    add     x3, x2, #1
    cmp     x3, x1
    csel    x0, xzr, x3, hs             /* (eff + 1) % 340000 */
    ret
FN_END mako_pol_nm_ring_next_ptr

/* 19. void mako_pol_txctx_resolve_addr(u8 out20[20], const u8 raw_word32[32],
 *                                      const u8 origin20[20])
 * TxContextStorage::{sender,payer}: returns origin20 if raw_word32 == 0,
 * else raw_word32[12..32]. Alias-safe. */
FN_BEGIN mako_pol_txctx_resolve_addr
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    orr     x7, x3, x4
    orr     x8, x5, x6
    orr     x7, x7, x8
    cbz     x7, .Lpol_txc_origin
    ldur    x9, [x1, #12]
    ldur    x10, [x1, #20]
    ldr     w11, [x1, #28]
    str     x9, [x0, #0]
    str     x10, [x0, #8]
    str     w11, [x0, #16]
    ret
.Lpol_txc_origin:
    ldr     x9, [x2, #0]
    ldr     x10, [x2, #8]
    ldr     w11, [x2, #16]
    str     x9, [x0, #0]
    str     x10, [x0, #8]
    str     w11, [x0, #16]
    ret
FN_END mako_pol_txctx_resolve_addr

/* 20. void mako_pol_act_effective_admin(u8 out20[20], const u8 stored_admin[20],
 *                                       const u8 fallback_admin[20], u64 state_enabled)
 * ActivationRegistryStorage::admin: if state_enabled != 0 && stored_admin != 0,
 * copies stored_admin; else copies fallback_admin. Alias-safe. */
FN_BEGIN mako_pol_act_effective_admin
    ldr     x4, [x1, #0]
    ldr     x5, [x1, #8]
    ldr     w6, [x1, #16]
    ldr     x7, [x2, #0]
    ldr     x8, [x2, #8]
    ldr     w9, [x2, #16]
    cbz     x3, .Lpol_act_fb
    orr     x10, x4, x5
    orr     x10, x10, x6
    cbz     x10, .Lpol_act_fb
    str     x4, [x0, #0]
    str     x5, [x0, #8]
    str     w6, [x0, #16]
    ret
.Lpol_act_fb:
    str     x7, [x0, #0]
    str     x8, [x0, #8]
    str     w9, [x0, #16]
    ret
FN_END mako_pol_act_effective_admin
