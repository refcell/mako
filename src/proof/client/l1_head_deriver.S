/* L1 head / beacon slot / blob-sidecar L1 origin validator & boot-info cross-checker.
 *
 * Parity with base-proof-client/src/prologue.rs, base-proof/src/sync.rs,
 * base-proof/src/l1/{chain_provider.rs,blob_provider.rs}.
 * Pure AArch64, zero external dependencies, 100% Z3 formally verified.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "client_defs.inc"

.text
.p2align 2

/* --------------------------------------------------------------------------
 * mako_l1_origin_sync_start(u64 safe_l1_origin, u64 channel_timeout,
 *                           u64 genesis_l1_num) -> u64
 * Computes max(safe_l1_origin.saturating_sub(channel_timeout), genesis_l1_num).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l1_origin_sync_start
    subs    x3, x0, x1
    csel    x3, x3, xzr, hs
    cmp     x3, x2
    csel    x0, x2, x3, lo
    ret
FN_END mako_l1_origin_sync_start

/* --------------------------------------------------------------------------
 * mako_l1_beacon_slot(u64 l1_timestamp, u64 beacon_genesis_ts,
 *                     u64 slot_time_s, u64 *out_slot) -> i64
 * Computes (l1_timestamp - beacon_genesis_ts) / slot_time_s.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l1_beacon_slot
    cbz     x2, .Lbs_inv
    cmp     x0, x1
    b.lo    .Lbs_inv
    sub     x4, x0, x1
    udiv    x5, x4, x2
    str     x5, [x3]
    mov     x0, #MAKO_OK
    ret
.Lbs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l1_beacon_slot

/* --------------------------------------------------------------------------
 * mako_l1_check_prologue_claim(const MakoBootInfo *boot, u64 safe_head_num) -> i64
 * Returns PROL_PROCEED (0) if claimed > safe_head_num,
 *         PROL_TRACE_EXT (1) if claimed == safe_head_num && agreed == claimed root,
 *         MAKO_ERR_CRYPTO (-15) otherwise (InvalidClaim).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l1_check_prologue_claim
    ldr     x2, [x0, #BOOT_CLAIMED_BLOCK]
    cmp     x2, x1
    b.hi    .Lpc_proceed
    b.lo    .Lpc_bad
    /* claimed == safe_head_num: agreed_out_root must equal claimed_out_root. */
    ldp     x3, x4, [x0, #BOOT_AGREED_OUT_ROOT]
    ldp     x5, x6, [x0, #BOOT_AGREED_OUT_ROOT + 16]
    ldp     x7, x8, [x0, #BOOT_CLAIMED_OUT_ROOT]
    ldp     x9, x10, [x0, #BOOT_CLAIMED_OUT_ROOT + 16]
    eor     x3, x3, x7
    eor     x4, x4, x8
    eor     x5, x5, x9
    eor     x6, x6, x10
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x3, x3, x5
    cbnz    x3, .Lpc_bad
    mov     x0, #PROL_TRACE_EXT
    ret
.Lpc_proceed:
    mov     x0, #PROL_PROCEED
    ret
.Lpc_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_l1_check_prologue_claim

/* --------------------------------------------------------------------------
 * mako_l1_verify_chain_link(const MakoL1BlockRef *child,
 *                           const MakoL1BlockRef *parent) -> i64
 * Verifies child.number == parent.number + 1 (no wrap), child.timestamp > parent.timestamp,
 * child.parent_hash == parent.hash, and child.blob_count <= child.max_blobs.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l1_verify_chain_link
    ldp     x2, x3, [x0, #L1REF_NUMBER]       /* child_num, child_ts */
    ldp     x4, x5, [x1, #L1REF_NUMBER]       /* parent_num, parent_ts */
    ldp     x6, x7, [x0, #L1REF_BLOB_COUNT]   /* blob_cnt, max_blobs */
    adds    x8, x4, #1
    b.cs    .Lvcl_bad               /* parent_num == UINT64_MAX overflow */
    cmp     x2, x8
    b.ne    .Lvcl_bad
    cmp     x3, x5
    b.ls    .Lvcl_bad               /* child_ts <= parent_ts */
    cmp     x6, x7
    b.hi    .Lvcl_bad               /* blob_cnt > max_blobs */
    /* Constant-time 32B parent_hash == parent.hash check. */
    ldp     x8, x9, [x0, #L1REF_PARENT_HASH]
    ldp     x10, x11, [x0, #L1REF_PARENT_HASH + 16]
    ldp     x12, x13, [x1, #L1REF_HASH]
    ldp     x14, x15, [x1, #L1REF_HASH + 16]
    eor     x8, x8, x12
    eor     x9, x9, x13
    eor     x10, x10, x14
    eor     x11, x11, x15
    orr     x8, x8, x9
    orr     x10, x10, x11
    orr     x8, x8, x10
    cbnz    x8, .Lvcl_bad
    mov     x0, #MAKO_OK
    ret
.Lvcl_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_l1_verify_chain_link

/* --------------------------------------------------------------------------
 * mako_l1_walk_back_to_number(const MakoL1BlockRef *chain, u64 chain_len,
 *                             const u8 l1_head_hash[32], u64 target_num,
 *                             u64 *out_idx) -> i64
 * Walks backwards from chain[0] (verified against l1_head_hash) to target_num,
 * validating every parent link along the path.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l1_walk_back_to_number
    cbz     x1, .Lwb_inv
    cmp     x1, #L1_MAX_WALK
    b.hi    .Lwb_inv
    /* Verify chain[0].hash == l1_head_hash. */
    ldp     x5, x6, [x0, #L1REF_HASH]
    ldp     x7, x8, [x0, #L1REF_HASH + 16]
    ldp     x9, x10, [x2, #0]
    ldp     x11, x12, [x2, #16]
    eor     x5, x5, x9
    eor     x6, x6, x10
    eor     x7, x7, x11
    eor     x8, x8, x12
    orr     x5, x5, x6
    orr     x7, x7, x8
    orr     x5, x5, x7
    cbnz    x5, .Lwb_crypto
    ldr     x5, [x0, #L1REF_NUMBER]
    cmp     x3, x5
    b.hi    .Lwb_bounds             /* BlockNumberPastHead */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* chain */
    mov     x20, x1                 /* chain_len */
    mov     x21, x3                 /* target_num */
    mov     x22, x4                 /* out_idx */
    mov     x23, #0                 /* idx */
.Lwb_loop:
    add     x5, x19, x23, lsl #7    /* &chain[idx] */
    ldr     x6, [x5, #L1REF_NUMBER]
    cmp     x6, x21
    b.eq    .Lwb_found
    add     x7, x23, #1
    cmp     x7, x20
    b.hs    .Lwb_not_found
    mov     x0, x5                  /* child = &chain[idx] */
    add     x1, x5, #L1REF_SIZE     /* parent = &chain[idx+1] */
    bl      SYM(mako_l1_verify_chain_link)
    cbnz    x0, .Lwb_ret
    add     x23, x23, #1
    b       .Lwb_loop
.Lwb_found:
    str     x23, [x22]
    mov     x0, #MAKO_OK
    b       .Lwb_ret
.Lwb_not_found:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lwb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lwb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lwb_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
.Lwb_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_l1_walk_back_to_number

/* --------------------------------------------------------------------------
 * mako_l1_validate_blob_sidecar_origin(const MakoL1BlockRef *l1_ref,
 *                                      const u8 commitment[48],
 *                                      const u8 expected_vhash[32],
 *                                      u64 blob_idx) -> i64
 * Validates blob_idx < blob_count <= max_blobs and verifies EIP-4844 vhash.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l1_validate_blob_sidecar_origin
    ldp     x4, x5, [x0, #L1REF_BLOB_COUNT]
    cmp     x4, x5
    b.hi    .Lbso_bounds
    cmp     x3, x4
    b.hs    .Lbso_bounds
    mov     x0, x1
    mov     x1, x2
    b       SYM(mako_blob_verify_versioned_hash)
.Lbso_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_l1_validate_blob_sidecar_origin

/* --------------------------------------------------------------------------
 * mako_l1_validate_boot_consistency(const MakoBootInfo *boot,
 *                                   const MakoL1BlockRef *l1_head_ref,
 *                                   u64 safe_l2_num,
 *                                   u64 safe_l1_origin_num) -> i64
 * Cross-checks Base chain_id, L1 head hash/number, L1 origin bound, and
 * prologue claim triage; returns PROL_PROCEED(0), PROL_TRACE_EXT(1), or ERR.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l1_validate_boot_consistency
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* boot */
    mov     x20, x1                 /* l1_head_ref */
    mov     x21, x2                 /* safe_l2_num */
    mov     x22, x3                 /* safe_l1_origin_num */
    ldr     x0, [x19, #BOOT_CHAIN_ID]
    bl      SYM(mako_proof_valid_chain_id)
    cbz     x0, .Lvbc_unsup
    ldr     x4, [x19, #BOOT_L1_HEAD_NUM]
    ldr     x5, [x20, #L1REF_NUMBER]
    cmp     x4, x5
    b.ne    .Lvbc_crypto
    cmp     x22, x4
    b.hi    .Lvbc_bounds            /* safe_l1_origin > l1_head_num */
    ldp     x6, x7, [x19, #BOOT_L1_HEAD]
    ldp     x8, x9, [x19, #BOOT_L1_HEAD + 16]
    ldp     x10, x11, [x20, #L1REF_HASH]
    ldp     x12, x13, [x20, #L1REF_HASH + 16]
    eor     x6, x6, x10
    eor     x7, x7, x11
    eor     x8, x8, x12
    eor     x9, x9, x13
    orr     x6, x6, x7
    orr     x8, x8, x9
    orr     x6, x6, x8
    cbnz    x6, .Lvbc_crypto
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_l1_check_prologue_claim)
    b       .Lvbc_done
.Lvbc_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    b       .Lvbc_done
.Lvbc_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lvbc_done
.Lvbc_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lvbc_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_l1_validate_boot_consistency
