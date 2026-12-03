/* L1 ConfDepth provider filter & EIP-4844 Beacon blob sidecar KZG versioned-hash validator.
 * Matches base/base crates/consensus/providers/src/{conf_depth.rs,blobs.rs}. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* i64 mako_confdepth_init(MakoConfDepth *cd, u64 conf_depth) -> MAKO_OK. */
FN_BEGIN mako_confdepth_init
    stp     xzr, x1, [x0, #CDEPTH_L1_HEAD]
    str     xzr, [x0, #CDEPTH_FILTERED]
    mov     x0, #MAKO_OK
    ret
FN_END mako_confdepth_init

/* i64 mako_confdepth_set_head(MakoConfDepth *cd, u64 l1_head) -> MAKO_OK. */
FN_BEGIN mako_confdepth_set_head
    str     x1, [x0, #CDEPTH_L1_HEAD]
    mov     x0, #MAKO_OK
    ret
FN_END mako_confdepth_set_head

/* i64 mako_confdepth_set_depth(MakoConfDepth *cd, u64 conf_depth) -> MAKO_OK. */
FN_BEGIN mako_confdepth_set_depth
    str     x1, [x0, #CDEPTH_DEPTH]
    mov     x0, #MAKO_OK
    ret
FN_END mako_confdepth_set_depth

/* u64 mako_confdepth_safe_tip(const MakoConfDepth *cd) -> highest confirmed L1 number (or 0). */
FN_BEGIN mako_confdepth_safe_tip
    ldp     x1, x2, [x0, #CDEPTH_L1_HEAD]
    cbz     x1, .Lcdst_zero
    cmp     x1, x2
    b.lo    .Lcdst_zero
    sub     x0, x1, x2
    ret
.Lcdst_zero:
    mov     x0, #0
    ret
FN_END mako_confdepth_safe_tip

/* u64 mako_confdepth_allow_number(const MakoConfDepth *cd, u64 number) -> 1 allowed, 0 gated.
 * Exact ConfDepthProvider rule: allowed when depth==0 or l1_head==0 or l1_head-number >= depth. */
FN_BEGIN mako_confdepth_allow_number
    ldp     x2, x3, [x0, #CDEPTH_L1_HEAD]
    cbz     x3, .Lcdan_allow
    cbz     x2, .Lcdan_allow
    cmp     x2, x1
    b.lo    .Lcdan_deny
    sub     x4, x2, x1
    cmp     x4, x3
    cset    x0, hs
    ret
.Lcdan_allow:
    mov     x0, #1
    ret
.Lcdan_deny:
    mov     x0, #0
    ret
FN_END mako_confdepth_allow_number

/* i64 mako_confdepth_check_number(MakoConfDepth *cd, u64 number) -> MAKO_OK or NOT_FOUND.
 * Increments cd->filtered when gated by confirmation depth. */
FN_BEGIN mako_confdepth_check_number
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_confdepth_allow_number)
    cbnz    x0, .Lcdcn_ok
    ldr     x1, [x19, #CDEPTH_FILTERED]
    add     x1, x1, #1
    str     x1, [x19, #CDEPTH_FILTERED]
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lcdcn_ret
.Lcdcn_ok:
    mov     x0, #MAKO_OK
.Lcdcn_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_confdepth_check_number

/* i64 mako_confdepth_check_block(MakoConfDepth *cd, const BlockInfo *blk) -> OK or NOT_FOUND. */
FN_BEGIN mako_confdepth_check_block
    ldr     x1, [x1, #BINFO_NUMBER]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_confdepth_check_number)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_confdepth_check_block

/* (i64 err, u64 slot) mako_beacon_slot_for_time(u64 genesis_time, u64 slot_interval, u64 ts)
 * Pure register-to-register Beacon slot derivation: (ts - genesis_time) / slot_interval. */
FN_BEGIN mako_beacon_slot_for_time
    cbz     x1, .Lbsft_inv
    cmp     x2, x0
    b.lo    .Lbsft_inv
    sub     x3, x2, x0
    udiv    x1, x3, x1
    mov     x0, #MAKO_OK
    ret
.Lbsft_inv:
    mov     x0, #MAKO_ERR_INVALID
    mov     x1, #0
    ret
FN_END mako_beacon_slot_for_time

/* u64 mako_blob_vhash_is_kzg(const u8 vhash[32]) -> 1 iff byte[0] == 0x01 (EIP-4844 KZG). */
FN_BEGIN mako_blob_vhash_is_kzg
    ldrb    w1, [x0, #0]
    cmp     w1, #MAKO_BLOB_KZG_VERSION
    cset    x0, eq
    ret
FN_END mako_blob_vhash_is_kzg

/* i64 mako_blob_sidecar_verify_hash(const MakoBlobSidecar *sidecar, const u8 expected[32])
 * Checks expected[0] == 0x01 and kzg_to_versioned_hash(sidecar->commitment) == expected. */
FN_BEGIN mako_blob_sidecar_verify_hash
    ldrb    w2, [x1, #0]
    cmp     w2, #MAKO_BLOB_KZG_VERSION
    b.ne    .Lbsvh_inv_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1
    /* computed[32] at [sp, #32..#63] */
    add     x1, x0, #BSIDE_COMMITMENT
    add     x0, sp, #32
    bl      SYM(mako_eip4844_kzg_to_versioned_hash)
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_u256_eq)
    cmp     x0, #0
    mov     x1, #MAKO_ERR_INVALID
    csel    x0, xzr, x1, ne
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lbsvh_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blob_sidecar_verify_hash

/* const u8 *mako_blob_sidecar_get_ptr(const MakoBlobSidecar *sidecars, u64 count, u64 idx)
 * Safe indexed accessor returning sidecars[idx].blob_ptr or NULL if idx >= count or OOB. */
FN_BEGIN mako_blob_sidecar_get_ptr
    cmp     x1, #MAKO_BEACON_MAX_BLOBS
    b.hi    .Lbsgp_null
    cmp     x2, x1
    b.hs    .Lbsgp_null
    /* offset = idx * 112 = (idx << 6) + (idx << 5) + (idx << 4) */
    lsl     x3, x2, #6
    add     x3, x3, x2, lsl #5
    add     x3, x3, x2, lsl #4
    ldr     x0, [x0, x3]
    ret
.Lbsgp_null:
    mov     x0, #0
    ret
FN_END mako_blob_sidecar_get_ptr

/* i64 mako_blob_sidecar_find_match(const MakoBlobSidecar *sidecars, u64 count,
 *                                  const u8 expected[32]) -> match index (0..count-1) or < 0. */
FN_BEGIN mako_blob_sidecar_find_match
    cmp     x1, #MAKO_BEACON_MAX_BLOBS
    b.hi    .Lbsfm_bounds
    ldrb    w3, [x2, #0]
    cmp     w3, #MAKO_BLOB_KZG_VERSION
    b.ne    .Lbsfm_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* sidecars */
    mov     x20, x1                     /* count */
    mov     x21, x2                     /* expected */
    mov     x22, #0                     /* idx */
    mov     x23, x0                     /* cur */
.Lbsfm_loop:
    cmp     x22, x20
    b.hs    .Lbsfm_nf
    mov     x0, x23
    mov     x1, x21
    bl      SYM(mako_blob_sidecar_verify_hash)
    cbz     x0, .Lbsfm_found
    add     x22, x22, #1
    add     x23, x23, #BSIDE_SIZE
    b       .Lbsfm_loop
.Lbsfm_found:
    mov     x0, x22
    b       .Lbsfm_ret
.Lbsfm_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lbsfm_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lbsfm_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lbsfm_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blob_sidecar_find_match

/* i64 mako_blob_filter_and_validate(const u8 **out_blobs, const MakoBlobSidecar *sidecars,
 *                                   u64 sidecar_count, const u8 *expected_hashes, u64 hash_count)
 * Matches every expected versioned hash in order against sidecars, verifying KZG hash & non-NULL
 * blob pointer. Returns hash_count on success or < 0 (failing closed on missing/invalid blob). */
FN_BEGIN mako_blob_filter_and_validate
    cmp     x2, #MAKO_BEACON_MAX_BLOBS
    b.hi    .Lbfv_bounds
    cmp     x4, #MAKO_BEACON_MAX_BLOBS
    b.hi    .Lbfv_bounds
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* out_blobs */
    mov     x20, x1                     /* sidecars */
    mov     x21, x2                     /* sidecar_count */
    mov     x22, x3                     /* expected_hashes */
    mov     x23, x4                     /* hash_count */
    mov     x24, #0                     /* j */
    mov     x25, x0                     /* cur_out */
    mov     x26, x3                     /* cur_hash */
.Lbfv_loop:
    cmp     x24, x23
    b.hs    .Lbfv_done
    mov     x0, x20
    mov     x1, x21
    mov     x2, x26
    bl      SYM(mako_blob_sidecar_find_match)
    tbnz    x0, #63, .Lbfv_ret
    mov     x2, x0
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_blob_sidecar_get_ptr)
    cbz     x0, .Lbfv_inv
    str     x0, [x25, #0]
    add     x24, x24, #1
    add     x25, x25, #8
    add     x26, x26, #MAKO_BLOB_VHASH_LEN
    b       .Lbfv_loop
.Lbfv_done:
    mov     x0, x23
    b       .Lbfv_ret
.Lbfv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbfv_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbfv_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_blob_filter_and_validate

/* i64 mako_blob_sidecar_decode(u8 *out_raw, u64 out_cap, const MakoBlobSidecar *sidecar,
 *                              const u8 expected[32]) -> payload len or < 0.
 * Verifies sidecar KZG versioned hash + non-NULL blob pointer, then decodes OP Stack v0 blob. */
FN_BEGIN mako_blob_sidecar_decode
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* out_raw */
    mov     x20, x1                     /* out_cap */
    mov     x21, x2                     /* sidecar */
    mov     x0, x2
    mov     x1, x3
    bl      SYM(mako_blob_sidecar_verify_hash)
    tbnz    x0, #63, .Lbsd_ret
    ldr     x2, [x21, #BSIDE_BLOB_PTR]
    cbz     x2, .Lbsd_inv
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_blob_decode)
    b       .Lbsd_ret
.Lbsd_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbsd_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_blob_sidecar_decode
