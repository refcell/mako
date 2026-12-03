/* Unit, negative-security, and differential fuzz tests for stateless MPT witness transitions. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

.macro WD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

#define WD_MAX_NODES   512
#define WD_MAX_WIT     512
#define WD_ARENA_CAP   (128 * 1024)
#define WD_MAX_KEYS    32
#define WD_MAX_UPDS    16

SECTION_BSS
.p2align 4
L_wd_full_mpt:   .space MPT_SIZE
L_wd_full_nodes: .space (WD_MAX_NODES * MPT_NODE_SIZE)
L_wd_sp_mpt:     .space MPT_SIZE
L_wd_sp_nodes:   .space (WD_MAX_NODES * MPT_NODE_SIZE)
L_wd_witness:    .space (WD_MAX_WIT * 16)
L_wd_arena:      .space WD_ARENA_CAP
L_wd_updates:    .space (WD_MAX_UPDS * TRIE_ENT_SIZE)
L_wd_keys:       .space (WD_MAX_KEYS * 32)
L_wd_klens:      .space (WD_MAX_KEYS * 8)
L_wd_vals:       .space (WD_MAX_KEYS * 64)
L_wd_vlens:      .space (WD_MAX_KEYS * 8)
L_wd_ukeys:      .space (WD_MAX_UPDS * 32)
L_wd_uvals:      .space (WD_MAX_UPDS * 64)
L_wd_pre:        .space 32
L_wd_post:       .space 32
L_wd_bad_post:   .space 32
L_wd_out:        .space 256
L_wd_prng:       .space 32
L_wd_tmp_nodes:  .space (64 * 16)
L_wd_tmp_arena:  .space (16 * 1024)

SECTION_RODATA
.p2align 3
L_wd_k0: .byte 0x10, 0x01, 0xaa, 0x01
L_wd_k1: .byte 0x10, 0x02, 0xbb, 0x02
L_wd_k2: .byte 0x10, 0x03, 0xcc, 0x03
L_wd_k3: .byte 0x20, 0x11, 0xdd, 0x04
L_wd_k4: .byte 0x20, 0x12, 0xee, 0x05
L_wd_k5: .byte 0x30, 0x44, 0xff, 0x06
L_wd_k6: .byte 0x10, 0x04, 0x99, 0x07
L_wd_k_abs: .byte 0x10, 0x09, 0x00, 0x00
L_wd_v0: .ascii "val_short_0"
L_wd_v1: .ascii "val_medium_account_payload_0123456789abcdef"
L_wd_v2: .ascii "v2"
L_wd_v3: .ascii "blinded_subtree_value_alpha_0000000000000001"
L_wd_v4: .ascii "blinded_subtree_value_beta_00000000000000002"
L_wd_v5: .ascii "blinded_subtree_value_gamma_0000000000000003"
L_wd_v6: .ascii "new_inserted_value_6"
L_wd_v0_new: .ascii "updated_val_0_long_payload_fedcba9876543210"
/* Two-key branch collapse test keys: share first byte 0x55, differ in nibble 2 */
L_wd_ck0: .byte 0x55, 0x10, 0xaa, 0xaa
L_wd_ck1: .byte 0x55, 0x20, 0xbb, 0xbb
L_wd_cv0: .ascii "collapse_target_value_long_enough_to_hash_32b"
L_wd_cv1: .ascii "collapse_sibling_value_long_enough_to_hash_32"

.text

/* Helper: u64 .Lwd_append_proof(MakoMpt *full_mpt, const u8 *key, u64 klen,
 *                               u64 wcount, u64 *io_arena_off) -> new_wcount or -1. */
FN_LOCAL .Lwd_append_proof
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x3                  /* wcount */
    mov     x20, x4                  /* io_arena_off */
    WD_ADDR x3, L_wd_tmp_nodes
    mov     x4, #64
    WD_ADDR x5, L_wd_tmp_arena
    mov     x6, #(16 * 1024)
    bl      SYM(mako_trie_generate_proof)
    tbnz    x0, #63, .Lwap_err
    mov     x21, x0                  /* pcnt */
    mov     x22, #0                  /* i = 0 */
    WD_ADDR x23, L_wd_tmp_nodes
    WD_ADDR x24, L_wd_witness
    WD_ADDR x25, L_wd_arena
.Lwap_copy:
    cmp     x22, x21
    b.hs    .Lwap_ok
    cmp     x19, #WD_MAX_WIT
    b.hs    .Lwap_err
    add     x9, x23, x22, lsl #4
    ldp     x1, x2, [x9, #0]         /* ptr, len */
    ldr     x26, [x20]               /* arena_off */
    add     x10, x26, x2
    mov     x11, #WD_ARENA_CAP
    cmp     x10, x11
    b.hi    .Lwap_err
    add     x0, x25, x26
    mov     x9, x0                   /* dst */
    mov     x12, x2                  /* len */
    add     x11, x24, x19, lsl #4
    stp     x9, x12, [x11, #0]
    str     x10, [x20]
    bl      SYM(mako_trie_memcpy)
    add     x19, x19, #1
    add     x22, x22, #1
    b       .Lwap_copy
.Lwap_ok:
    mov     x0, x19
    b       .Lwap_ret
.Lwap_err:
    mov     x0, #-1
.Lwap_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END .Lwd_append_proof

/* Helper: reset full and sparse MPTs. */
FN_LOCAL .Lwd_reset_mpts
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    WD_ADDR x0, L_wd_full_mpt
    WD_ADDR x1, L_wd_full_nodes
    mov     x2, #WD_MAX_NODES
    bl      SYM(mako_mpt_init)
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_sp_nodes
    mov     x2, #WD_MAX_NODES
    bl      SYM(mako_mpt_init)
    ldp     x29, x30, [sp], #16
    ret
FN_END .Lwd_reset_mpts

/* Test 1: unit vectors, blinded partial witnesses, branch collapse, and fail-closed security. */
FN_BEGIN mako_test_trie_witness_diff_vectors
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp, #80]: u64 arena_off */

    /* 1. Empty pre-state -> 0 updates -> EMPTY_TRIE_ROOT */
    bl      .Lwd_reset_mpts
    WD_ADDR x0, L_wd_pre
    bl      SYM(mako_trie_empty_root)
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_pre
    WD_ADDR x3, L_wd_witness
    mov     x4, #0
    WD_ADDR x5, L_wd_updates
    mov     x6, #0
    bl      SYM(mako_trie_witness_verify_transition)
    cbnz    x0, .Lwtv_fail1

    /* 2. Empty pre-state -> insert 2 keys -> matches full MPT root */
    WD_ADDR x0, L_wd_full_mpt
    WD_ADDR x1, L_wd_k0
    mov     x2, #4
    WD_ADDR x3, L_wd_v0
    mov     x4, #11
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lwtv_fail2
    WD_ADDR x0, L_wd_full_mpt
    WD_ADDR x1, L_wd_k1
    mov     x2, #4
    WD_ADDR x3, L_wd_v1
    mov     x4, #43
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lwtv_fail2
    WD_ADDR x0, L_wd_full_mpt
    WD_ADDR x1, L_wd_post
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lwtv_fail2

    WD_ADDR x9, L_wd_updates
    WD_ADDR x10, L_wd_k0
    mov     x11, #4
    stp     x10, x11, [x9, #0]
    WD_ADDR x10, L_wd_v0
    mov     x11, #11
    stp     x10, x11, [x9, #16]
    WD_ADDR x10, L_wd_k1
    mov     x11, #4
    stp     x10, x11, [x9, #32]
    WD_ADDR x10, L_wd_v1
    mov     x11, #43
    stp     x10, x11, [x9, #48]

    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_post
    WD_ADDR x3, L_wd_witness
    mov     x4, #0
    WD_ADDR x5, L_wd_updates
    mov     x6, #2
    bl      SYM(mako_trie_witness_verify_transition)
    cbnz    x0, .Lwtv_fail2

    /* 3. Build 6-key full MPT (0x10.. revealed; 0x20../0x30.. BLINDED) */
    bl      .Lwd_reset_mpts
    WD_ADDR x19, L_wd_full_mpt
    mov     x0, x19
    WD_ADDR x1, L_wd_k0
    mov     x2, #4
    WD_ADDR x3, L_wd_v0
    mov     x4, #11
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_k1
    mov     x2, #4
    WD_ADDR x3, L_wd_v1
    mov     x4, #43
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_k2
    mov     x2, #4
    WD_ADDR x3, L_wd_v2
    mov     x4, #2                   /* inline <32B leaf! */
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_k3
    mov     x2, #4
    WD_ADDR x3, L_wd_v3
    mov     x4, #44
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_k4
    mov     x2, #4
    WD_ADDR x3, L_wd_v4
    mov     x4, #44
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_k5
    mov     x2, #4
    WD_ADDR x3, L_wd_v5
    mov     x4, #44
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_pre
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lwtv_fail3

    /* 3a. Non-empty pre-state + 0 updates + empty witness -> MAKO_OK */
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_pre
    WD_ADDR x3, L_wd_witness
    mov     x4, #0
    WD_ADDR x5, L_wd_updates
    mov     x6, #0
    bl      SYM(mako_trie_witness_verify_transition)
    cbnz    x0, .Lwtv_fail3

    /* 3b. Non-empty pre-state + insert with empty witness -> MAKO_ERR_INVALID */
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_pre
    WD_ADDR x3, L_wd_witness
    mov     x4, #0
    WD_ADDR x5, L_wd_updates
    mov     x6, #1
    bl      SYM(mako_trie_witness_verify_transition)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lwtv_fail3

    /* 4. Collect compact witness ONLY for k0, k1, k2, k6, k_abs (k3, k4, k5 stay BLINDED!) */
    str     xzr, [sp, #80]
    mov     x20, #0                  /* wcount */
    mov     x0, x19
    WD_ADDR x1, L_wd_k0
    mov     x2, #4
    mov     x3, x20
    add     x4, sp, #80
    bl      .Lwd_append_proof
    tbnz    x0, #63, .Lwtv_fail4
    mov     x20, x0
    mov     x0, x19
    WD_ADDR x1, L_wd_k1
    mov     x2, #4
    mov     x3, x20
    add     x4, sp, #80
    bl      .Lwd_append_proof
    tbnz    x0, #63, .Lwtv_fail4
    mov     x20, x0
    mov     x0, x19
    WD_ADDR x1, L_wd_k2
    mov     x2, #4
    mov     x3, x20
    add     x4, sp, #80
    bl      .Lwd_append_proof
    tbnz    x0, #63, .Lwtv_fail4
    mov     x20, x0
    mov     x0, x19
    WD_ADDR x1, L_wd_k6
    mov     x2, #4
    mov     x3, x20
    add     x4, sp, #80
    bl      .Lwd_append_proof
    tbnz    x0, #63, .Lwtv_fail4
    mov     x20, x0

    /* Hydrate sparse MPT and test witness_get: revealed hit, revealed miss, blinded fail */
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_witness
    mov     x3, x20
    bl      SYM(mako_trie_witness_hydrate)
    cbnz    x0, .Lwtv_fail4

    /* Revealed existing key k2 (inline leaf, 2B) */
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_k2
    mov     x2, #4
    WD_ADDR x3, L_wd_out
    mov     x4, #256
    bl      SYM(mako_trie_witness_get)
    cmp     x0, #2
    b.ne    .Lwtv_fail4
    /* Proven-absent key k_abs under revealed 0x10 branch -> MAKO_ERR_NOT_FOUND */
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_k_abs
    mov     x2, #4
    WD_ADDR x3, L_wd_out
    mov     x4, #256
    bl      SYM(mako_trie_witness_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lwtv_fail4
    /* Unrevealed key k3 under blinded 0x20 subtree -> MAKO_ERR_INVALID */
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_k3
    mov     x2, #4
    WD_ADDR x3, L_wd_out
    mov     x4, #256
    bl      SYM(mako_trie_witness_get)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lwtv_fail4

    /* Apply mixed updates on full MPT: update k0, delete k1, insert k6, no-op delete k_abs */
    mov     x0, x19
    WD_ADDR x1, L_wd_k0
    mov     x2, #4
    WD_ADDR x3, L_wd_v0_new
    mov     x4, #43
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_k1
    mov     x2, #4
    bl      SYM(mako_mpt_delete)
    mov     x0, x19
    WD_ADDR x1, L_wd_k6
    mov     x2, #4
    WD_ADDR x3, L_wd_v6
    mov     x4, #20
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_post
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lwtv_fail5

    /* Build same 4-entry update batch */
    WD_ADDR x9, L_wd_updates
    WD_ADDR x10, L_wd_k0
    mov     x11, #4
    stp     x10, x11, [x9, #0]
    WD_ADDR x10, L_wd_v0_new
    mov     x11, #43
    stp     x10, x11, [x9, #16]
    WD_ADDR x10, L_wd_k1
    mov     x11, #4
    stp     x10, x11, [x9, #32]
    stp     xzr, xzr, [x9, #48]
    WD_ADDR x10, L_wd_k6
    mov     x11, #4
    stp     x10, x11, [x9, #64]
    WD_ADDR x10, L_wd_v6
    mov     x11, #20
    stp     x10, x11, [x9, #80]
    WD_ADDR x10, L_wd_k_abs
    mov     x11, #4
    stp     x10, x11, [x9, #96]
    stp     xzr, xzr, [x9, #112]

    /* Verify stateless transition matches post_root BIT-FOR-BIT with k3/k4/k5 blinded! */
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_post
    WD_ADDR x3, L_wd_witness
    mov     x4, x20
    WD_ADDR x5, L_wd_updates
    mov     x6, #4
    bl      SYM(mako_trie_witness_verify_transition)
    cbnz    x0, .Lwtv_fail5

    /* 5a. Wrong post_root (1-bit flip) -> MAKO_ERR_CRYPTO */
    WD_ADDR x0, L_wd_bad_post
    WD_ADDR x1, L_wd_post
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    WD_ADDR x9, L_wd_bad_post
    ldrb    w10, [x9, #17]
    eor     w10, w10, #1
    strb    w10, [x9, #17]
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_bad_post
    WD_ADDR x3, L_wd_witness
    mov     x4, x20
    WD_ADDR x5, L_wd_updates
    mov     x6, #4
    bl      SYM(mako_trie_witness_verify_transition)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lwtv_fail5

    /* 5b. Tamper witness root node byte (wcount=1) -> hash mismatch -> MAKO_ERR_INVALID */
    WD_ADDR x9, L_wd_witness
    ldr     x21, [x9, #0]
    ldrb    w11, [x21, #0]
    eor     w11, w11, #0xff
    strb    w11, [x21, #0]
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_post
    WD_ADDR x3, L_wd_witness
    mov     x4, #1
    WD_ADDR x5, L_wd_updates
    mov     x6, #4
    bl      SYM(mako_trie_witness_verify_transition)
    ldrb    w11, [x21, #0]
    eor     w11, w11, #0xff
    strb    w11, [x21, #0]
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lwtv_fail5

    /* 6. Branch-collapse delete: missing sibling MUST fail closed; revealed sibling MUST pass */
    bl      .Lwd_reset_mpts
    mov     x0, x19
    WD_ADDR x1, L_wd_ck0
    mov     x2, #4
    WD_ADDR x3, L_wd_cv0
    mov     x4, #45
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_ck1
    mov     x2, #4
    WD_ADDR x3, L_wd_cv1
    mov     x4, #45
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_pre
    bl      SYM(mako_mpt_root)

    /* Collect proof ONLY for ck0 (ck1 is a >=32B hashed leaf -> stays blinded!) */
    str     xzr, [sp, #80]
    mov     x0, x19
    WD_ADDR x1, L_wd_ck0
    mov     x2, #4
    mov     x3, #0
    add     x4, sp, #80
    bl      .Lwd_append_proof
    tbnz    x0, #63, .Lwtv_fail6
    mov     x20, x0                  /* wcount without sibling */

    /* Compute post_root after deleting ck0 */
    mov     x0, x19
    WD_ADDR x1, L_wd_ck0
    mov     x2, #4
    bl      SYM(mako_mpt_delete)
    mov     x0, x19
    WD_ADDR x1, L_wd_post
    bl      SYM(mako_mpt_root)

    WD_ADDR x9, L_wd_updates
    WD_ADDR x10, L_wd_ck0
    mov     x11, #4
    stp     x10, x11, [x9, #0]
    stp     xzr, xzr, [x9, #16]

    /* Without sibling ck1 revealed -> MUST fail closed with MAKO_ERR_INVALID! */
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_post
    WD_ADDR x3, L_wd_witness
    mov     x4, x20
    WD_ADDR x5, L_wd_updates
    mov     x6, #1
    bl      SYM(mako_trie_witness_verify_transition)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lwtv_fail6

    /* Now re-insert ck0 into full_mpt, append ck1 proof (reveals sibling!), and verify! */
    mov     x0, x19
    WD_ADDR x1, L_wd_ck0
    mov     x2, #4
    WD_ADDR x3, L_wd_cv0
    mov     x4, #45
    bl      SYM(mako_mpt_insert)
    mov     x0, x19
    WD_ADDR x1, L_wd_ck1
    mov     x2, #4
    mov     x3, x20
    add     x4, sp, #80
    bl      .Lwd_append_proof
    tbnz    x0, #63, .Lwtv_fail6
    mov     x20, x0

    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_post
    WD_ADDR x3, L_wd_witness
    mov     x4, x20
    WD_ADDR x5, L_wd_updates
    mov     x6, #1
    bl      SYM(mako_trie_witness_verify_transition)
    cbnz    x0, .Lwtv_fail6

    /* 7. Delete BOTH ck0 and ck1 -> post_root == EMPTY_TRIE_ROOT */
    WD_ADDR x0, L_wd_post
    bl      SYM(mako_trie_empty_root)
    WD_ADDR x9, L_wd_updates
    WD_ADDR x10, L_wd_ck1
    mov     x11, #4
    stp     x10, x11, [x9, #32]
    stp     xzr, xzr, [x9, #48]
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_post
    WD_ADDR x3, L_wd_witness
    mov     x4, x20
    WD_ADDR x5, L_wd_updates
    mov     x6, #2
    bl      SYM(mako_trie_witness_verify_transition)
    cbnz    x0, .Lwtv_fail7

    mov     x0, #0
    b       .Lwtv_ret
.Lwtv_fail1:
    mov     x0, #1
    b       .Lwtv_ret
.Lwtv_fail2:
    mov     x0, #2
    b       .Lwtv_ret
.Lwtv_fail3:
    mov     x0, #3
    b       .Lwtv_ret
.Lwtv_fail4:
    mov     x0, #4
    b       .Lwtv_ret
.Lwtv_fail5:
    mov     x0, #5
    b       .Lwtv_ret
.Lwtv_fail6:
    mov     x0, #6
    b       .Lwtv_ret
.Lwtv_fail7:
    mov     x0, #7
.Lwtv_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_trie_witness_diff_vectors

/* Test 2: 32-round differential fuzz comparing blinded sparse witness transitions vs full MPT.
 * Keys 0..7 live in revealed prefixes (0x10.., 0x11..); keys 8..15 live in blinded prefixes
 * (0x20.., 0x30..) whose subtrees are NEVER included in the witness! */
FN_BEGIN mako_test_trie_witness_diff_fuzz
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp, #80]: u64 arena_off */
    WD_ADDR x0, L_wd_prng
    mov     x1, #0x5744
    movk    x1, #0x1337, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #0                  /* round = 0..31 */
.Lwtf_round:
    cmp     x19, #32
    b.hs    .Lwtf_pass
    bl      .Lwd_reset_mpts

    /* Populate 16 keys: 0..7 in {0x10, 0x11} (revealed); 8..15 in {0x20, 0x30} (blinded). */
    mov     x20, #0                  /* i = 0..15 */
.Lwtf_init_k:
    cmp     x20, #16
    b.hs    .Lwtf_pre
    WD_ADDR x0, L_wd_prng
    bl      SYM(mako_prng_next)
    mov     x21, x0                  /* r1 */
    WD_ADDR x0, L_wd_prng
    bl      SYM(mako_prng_next)
    mov     x22, x0                  /* r2 */
    /* Key length 4..8 bytes, value length 2..48 bytes */
    and     x23, x21, #3
    add     x23, x23, #4             /* klen = 4..7 */
    and     x24, x22, #31
    add     x24, x24, #2             /* vlen = 2..33 (mix of inline & hashed!) */
    WD_ADDR x9, L_wd_keys
    add     x25, x9, x20, lsl #5     /* key ptr */
    /* Byte 0: bucket prefix */
    cmp     x20, #8
    b.hs    .Lwtf_blind_pfx
    and     x10, x20, #1
    add     x10, x10, #0x10          /* 0x10 or 0x11 */
    b       .Lwtf_fill_k
.Lwtf_blind_pfx:
    and     x10, x20, #1
    mov     x11, #0x20
    mov     x12, #0x30
    cmp     x10, #0
    csel    x10, x11, x12, eq
.Lwtf_fill_k:
    strb    w10, [x25, #0]
    /* Make key[1] unique per i so all 16 keys are distinct */
    strb    w20, [x25, #1]
    lsr     x10, x21, #8
    strb    w10, [x25, #2]
    lsr     x10, x21, #16
    strb    w10, [x25, #3]
    lsr     x10, x21, #24
    str     w10, [x25, #4]
    WD_ADDR x9, L_wd_klens
    str     x23, [x9, x20, lsl #3]
    WD_ADDR x9, L_wd_vals
    add     x26, x9, x20, lsl #6     /* val ptr */
    stp     x21, x22, [x26, #0]
    eor     x10, x21, x22
    stp     x10, x21, [x26, #16]
    str     x22, [x26, #32]
    WD_ADDR x9, L_wd_vlens
    str     x24, [x9, x20, lsl #3]

    WD_ADDR x0, L_wd_full_mpt
    mov     x1, x25
    mov     x2, x23
    mov     x3, x26
    mov     x4, x24
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lwtf_fail1
    add     x20, x20, #1
    b       .Lwtf_init_k

.Lwtf_pre:
    WD_ADDR x0, L_wd_full_mpt
    WD_ADDR x1, L_wd_pre
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lwtf_fail1

    /* Collect witness ONLY for keys 0..7 (keys 8..15 in 0x20/0x30 stay BLINDED!) */
    str     xzr, [sp, #80]
    mov     x21, #0                  /* wcount */
    mov     x20, #0
.Lwtf_col:
    cmp     x20, #8
    b.hs    .Lwtf_upds
    WD_ADDR x0, L_wd_full_mpt
    WD_ADDR x9, L_wd_keys
    add     x1, x9, x20, lsl #5
    WD_ADDR x9, L_wd_klens
    ldr     x2, [x9, x20, lsl #3]
    mov     x3, x21
    add     x4, sp, #80
    bl      .Lwd_append_proof
    tbnz    x0, #63, .Lwtf_fail2
    mov     x21, x0
    add     x20, x20, #1
    b       .Lwtf_col

    /* Generate 6 random updates in revealed buckets 0x10/0x11: overwrites, deletes, inserts */
.Lwtf_upds:
    mov     x20, #0                  /* u = 0..5 */
.Lwtf_u_loop:
    cmp     x20, #6
    b.hs    .Lwtf_verify
    WD_ADDR x0, L_wd_prng
    bl      SYM(mako_prng_next)
    mov     x22, x0                  /* rng */
    and     x23, x22, #3             /* op: 0=overwrite, 1=delete, 2=insert new, 3=overwrite */
    WD_ADDR x9, L_wd_updates
    add     x24, x9, x20, lsl #5     /* &updates[u] */
    cmp     x23, #2
    b.eq    .Lwtf_u_new
    /* Target existing revealed key idx = (rng>>4) & 7 */
    lsr     x10, x22, #4
    and     x10, x10, #7
    WD_ADDR x9, L_wd_keys
    add     x25, x9, x10, lsl #5     /* key ptr */
    WD_ADDR x9, L_wd_klens
    ldr     x26, [x9, x10, lsl #3]   /* klen */
    stp     x25, x26, [x24, #TRIE_ENT_KEY_PTR]
    cmp     x23, #1
    b.eq    .Lwtf_u_del
    /* Overwrite with fresh value (len 3..42) */
    WD_ADDR x9, L_wd_uvals
    add     x11, x9, x20, lsl #6
    stp     x22, x19, [x11, #0]
    add     x12, x22, x20
    stp     x12, x22, [x11, #16]
    stp     x19, x12, [x11, #32]
    lsr     x13, x22, #12
    and     x13, x13, #31
    add     x13, x13, #3             /* vlen */
    stp     x11, x13, [x24, #TRIE_ENT_VAL_PTR]
    WD_ADDR x0, L_wd_full_mpt
    mov     x1, x25
    mov     x2, x26
    mov     x3, x11
    mov     x4, x13
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lwtf_fail3
    b       .Lwtf_u_next
.Lwtf_u_del:
    stp     xzr, xzr, [x24, #TRIE_ENT_VAL_PTR]
    WD_ADDR x0, L_wd_full_mpt
    mov     x1, x25
    mov     x2, x26
    bl      SYM(mako_mpt_delete)
    cbnz    x0, .Lwtf_fail3
    b       .Lwtf_u_next
.Lwtf_u_new:
    /* New key in revealed bucket 0x10 or 0x11 with byte1 = 0x80 + u */
    WD_ADDR x9, L_wd_ukeys
    add     x25, x9, x20, lsl #5
    and     x10, x22, #1
    add     x10, x10, #0x10
    strb    w10, [x25, #0]
    add     x10, x20, #0x80
    strb    w10, [x25, #1]
    lsr     x10, x22, #8
    str     w10, [x25, #2]
    mov     x26, #5                  /* klen = 5 */
    stp     x25, x26, [x24, #TRIE_ENT_KEY_PTR]
    WD_ADDR x9, L_wd_uvals
    add     x11, x9, x20, lsl #6
    stp     x22, x20, [x11, #0]
    stp     x19, x22, [x11, #16]
    lsr     x13, x22, #16
    and     x13, x13, #31
    add     x13, x13, #1
    stp     x11, x13, [x24, #TRIE_ENT_VAL_PTR]
    WD_ADDR x0, L_wd_full_mpt
    mov     x1, x25
    mov     x2, x26
    mov     x3, x11
    mov     x4, x13
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lwtf_fail3
.Lwtf_u_next:
    add     x20, x20, #1
    b       .Lwtf_u_loop

.Lwtf_verify:
    WD_ADDR x0, L_wd_full_mpt
    WD_ADDR x1, L_wd_post
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lwtf_fail4

    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_post
    WD_ADDR x3, L_wd_witness
    mov     x4, x21
    WD_ADDR x5, L_wd_updates
    mov     x6, #6
    bl      SYM(mako_trie_witness_verify_transition)
    cbnz    x0, .Lwtf_fail4

    /* Confirm blinded key #8 (0x20/0x30) is genuinely blinded -> MAKO_ERR_INVALID */
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x9, L_wd_keys
    add     x1, x9, #(8 * 32)
    WD_ADDR x9, L_wd_klens
    ldr     x2, [x9, #(8 * 8)]
    WD_ADDR x3, L_wd_out
    mov     x4, #256
    bl      SYM(mako_trie_witness_get)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lwtf_fail5

    /* Confirm 1-bit flip on post_root is rejected with MAKO_ERR_CRYPTO */
    WD_ADDR x0, L_wd_bad_post
    WD_ADDR x1, L_wd_post
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    WD_ADDR x9, L_wd_bad_post
    and     x10, x19, #31
    ldrb    w11, [x9, x10]
    eor     w11, w11, #1
    strb    w11, [x9, x10]
    WD_ADDR x0, L_wd_sp_mpt
    WD_ADDR x1, L_wd_pre
    WD_ADDR x2, L_wd_bad_post
    WD_ADDR x3, L_wd_witness
    mov     x4, x21
    WD_ADDR x5, L_wd_updates
    mov     x6, #6
    bl      SYM(mako_trie_witness_verify_transition)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lwtf_fail6

    add     x19, x19, #1
    b       .Lwtf_round

.Lwtf_pass:
    mov     x0, #0
    b       .Lwtf_ret
.Lwtf_fail1:
    mov     x0, #1
    b       .Lwtf_ret
.Lwtf_fail2:
    mov     x0, #2
    b       .Lwtf_ret
.Lwtf_fail3:
    mov     x0, #3
    b       .Lwtf_ret
.Lwtf_fail4:
    mov     x0, #4
    b       .Lwtf_ret
.Lwtf_fail5:
    mov     x0, #5
    b       .Lwtf_ret
.Lwtf_fail6:
    mov     x0, #6
.Lwtf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_trie_witness_diff_fuzz
