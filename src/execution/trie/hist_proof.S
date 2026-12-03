/* Historical EIP-1186 eth_getProof materializer & verifier at arbitrary past blocks.
 *
 * Pure AArch64, zero dynamic allocation, zero recursion. Given a MakoProofHistory populated
 * via mako_db_hist_archive_block (full baselines + dirty-only per-block diffs), materializes
 * point-in-time historical account & storage MPTs at any target_block inside ProofWindow,
 * generates EIP-1186 inclusion/exclusion proofs, and verifies them against historical state_root.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"
#include "../db/db.inc"

.text

/* i64 mako_trie_hist_check_window(const MakoProofHistory *h, u64 target_block) -> OK or BOUNDS.
 * Succeeds iff h has a non-empty ProofWindow and earliest_block <= target_block <= latest_block. */
FN_BEGIN mako_trie_hist_check_window
    ldr     x9, [x0, #HIST_EARLIEST]
    ldp     x10, x11, [x0, #HIST_LATEST]    /* x10=latest, x11=has_win */
    cbz     x11, .Lthcw_bounds
    cmp     x1, x9
    b.lo    .Lthcw_bounds
    cmp     x1, x10
    b.hi    .Lthcw_bounds
    mov     x0, #MAKO_OK
    ret
.Lthcw_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_trie_hist_check_window

/* void mako_trie_hist_reset_mpt(MakoMpt *mpt).
 * Resets an already-bound MakoMpt to empty while preserving its (nodes_ptr, max_nodes) slab. */
FN_BEGIN mako_trie_hist_reset_mpt
    mov     x9, #MPT_NULL
    stp     xzr, x9, [x0, #MPT_USED_NODES]  /* used_nodes=0, root_idx=-1 */
    stp     x9, xzr, [x0, #MPT_FREE_HEAD]   /* free_head=-1, free_count=0 */
    stp     xzr, xzr, [x0, #MPT_COUNT]      /* count=0, root_valid=0 */
    ret
FN_END mako_trie_hist_reset_mpt

/* u64 mako_trie_hist_body_is_empty(const u8 body[104]) -> 1 if EIP-161 empty, else 0.
 * body layout: nonce(8) || balance(32) || storage_root(32) || code_hash(32). */
FN_BEGIN mako_trie_hist_body_is_empty
    ldr     x9, [x0, #0]                    /* nonce */
    cbnz    x9, .Lthbe_no_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..#63]: KECCAK_EMPTY[32] */
    mov     x19, x0
    add     x0, x19, #8                     /* balance */
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Lthbe_no
    add     x0, sp, #32
    bl      SYM(mako_db_empty_code_hash)
    add     x0, x19, #72                    /* code_hash */
    add     x1, sp, #32
    bl      SYM(mako_trie_eq32)
    b       .Lthbe_ret
.Lthbe_no:
    mov     x0, #0
.Lthbe_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lthbe_no_fast:
    mov     x0, #0
    ret
FN_END mako_trie_hist_body_is_empty

/* i64 mako_trie_hist_account_live_at(const MakoProofHistory *h, u64 target_block,
 *                                    const u8 addr[20]) -> 1 (non-empty), 0 (absent/empty), err. */
FN_BEGIN mako_trie_hist_account_live_at
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* [sp,#16..#119]: body[104] (padded to 128B) */
    add     x3, sp, #16
    bl      SYM(mako_db_hist_get_account_at)
    tbnz    x0, #63, .Lthala_ret
    cbz     x0, .Lthala_ret                 /* 0 = absent / deleted tombstone */
    add     x0, sp, #16
    bl      SYM(mako_trie_hist_body_is_empty)
    eor     x0, x0, #1                      /* 1 if non-empty, 0 if EIP-161 empty */
.Lthala_ret:
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_trie_hist_account_live_at

/* i64 mako_trie_hist_insert_slot(MakoMpt *stor_mpt, const u8 key_le[32],
 *                                const u8 val_le[32]) -> MAKO_OK or err.
 * Skips zero values; otherwise inserts (keccak256(key_be32), rlp_u256(val)) into stor_mpt. */
FN_BEGIN mako_trie_hist_insert_slot
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#79]: key_be[32]; [sp,#80..#111]: key_hash[32]; [sp,#112..#159]: rlp_val[48] */
    mov     x19, x0                         /* stor_mpt */
    mov     x20, x1                         /* key_le */
    mov     x21, x2                         /* val_le */
    mov     x0, x21
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lthis_ok
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #80
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_keccak256)
    add     x0, sp, #112
    mov     x1, #48
    mov     x2, x21
    bl      SYM(mako_rlp_encode_u256)
    tbnz    x0, #63, .Lthis_ret
    mov     x4, x0                          /* rlp_len */
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, #32
    add     x3, sp, #112
    bl      SYM(mako_mpt_insert)
    b       .Lthis_ret
.Lthis_ok:
    mov     x0, #MAKO_OK
.Lthis_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_trie_hist_insert_slot

/* i64 mako_trie_hist_last_acc_tomb(const MakoProofHistory *h, u64 target_block,
 *                                  const u8 addr[20]) -> max tombstone block <= target_block or -1.
 * Finds the most recent deletion tombstone for addr at or before target_block so storage slots
 * predating a SELFDESTRUCT do not resurrect when addr is later recreated. */
FN_BEGIN mako_trie_hist_last_acc_tomb
    ldr     x9, [x0, #HIST_ENTRIES]
    ldr     x10, [x0, #HIST_LEN]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x9                         /* entries */
    mov     x20, x10                        /* len */
    mov     x21, x1                         /* target_block */
    mov     x22, x2                         /* addr */
    mov     x23, #0                         /* i */
    mov     x24, #-1                        /* best_tomb (-1 = none) */
.Lthlt_loop:
    cmp     x23, x20
    b.hs    .Lthlt_done
    add     x25, x19, x23, lsl #HIST_ENT_SHIFT
    ldp     x26, x9, [x25, #HIST_ENT_BLOCK] /* x26=eblk, x9=eklen */
    cmp     x9, #DB_P_ACC_KLEN
    b.ne    .Lthlt_next
    cmp     x26, x21
    b.hi    .Lthlt_next
    ldr     x10, [x25, #HIST_ENT_VLEN]
    cbnz    x10, .Lthlt_next                /* only 0B tombstones */
    ldrb    w11, [x25, #HIST_ENT_KEY]
    cmp     w11, #DB_P_TAG_ACC
    b.ne    .Lthlt_next
    tbnz    x24, #63, .Lthlt_cmp
    cmp     x26, x24
    b.ls    .Lthlt_next
.Lthlt_cmp:
    add     x0, x25, #(HIST_ENT_KEY + 1)
    mov     x1, x22
    bl      SYM(mako_db_addr_eq)
    cbz     x0, .Lthlt_next
    mov     x24, x26
.Lthlt_next:
    add     x23, x23, #1
    b       .Lthlt_loop
.Lthlt_done:
    mov     x0, x24
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_hist_last_acc_tomb

/* i64 mako_trie_hist_build_storage_mpt(const MakoProofHistory *h, u64 target_block,
 *                                      const u8 addr[20], MakoMpt *stor_mpt,
 *                                      u8 out_sroot[32]) -> MAKO_OK or err.
 * Materializes exact point-in-time storage MPT for addr at target_block and writes root. */
FN_BEGIN mako_trie_hist_build_storage_mpt
    ldr     x9, [x0, #HIST_ENTRIES]
    ldr     x10, [x0, #HIST_LEN]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                         /* h */
    mov     x20, x1                         /* target_block */
    mov     x21, x2                         /* addr */
    mov     x22, x3                         /* stor_mpt */
    mov     x23, x4                         /* out_sroot */
    mov     x24, x9                         /* entries */
    mov     x25, x10                        /* len */
    bl      SYM(mako_trie_hist_check_window)
    tbnz    x0, #63, .Lthbs_ret
    mov     x0, x22
    bl      SYM(mako_trie_hist_reset_mpt)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_hist_last_acc_tomb)
    mov     x28, x0                         /* last_tomb (-1 = none) */
    mov     x26, #0                         /* i */
.Lthbs_loop:
    cmp     x26, x25
    b.hs    .Lthbs_root
    add     x27, x24, x26, lsl #HIST_ENT_SHIFT
    ldp     x9, x10, [x27, #HIST_ENT_BLOCK] /* x9=eblk, x10=eklen */
    cmp     x10, #DB_P_SLOT_KLEN
    b.ne    .Lthbs_next
    cmp     x9, x20
    b.hi    .Lthbs_next
    tbnz    x28, #63, .Lthbs_tag
    cmp     x9, x28
    b.ls    .Lthbs_next                     /* slot predates SELFDESTRUCT tombstone */
.Lthbs_tag:
    ldrb    w11, [x27, #HIST_ENT_KEY]
    cmp     w11, #DB_P_TAG_SLOT
    b.ne    .Lthbs_next
    add     x0, x27, #(HIST_ENT_KEY + 1)
    mov     x1, x21
    bl      SYM(mako_db_addr_eq)
    cbz     x0, .Lthbs_next
    mov     x0, x19
    mov     x1, x20
    add     x2, x27, #HIST_ENT_KEY
    mov     x3, #DB_P_SLOT_KLEN
    bl      SYM(mako_hist_find_latest_le)
    cmp     x0, x26
    b.ne    .Lthbs_next                     /* superseded by newer entry <= target_block */
    ldr     x9, [x27, #HIST_ENT_VLEN]
    cbz     x9, .Lthbs_next                 /* deletion tombstone */
    cmp     x9, #DB_P_SLOT_VLEN
    b.ne    .Lthbs_invalid
    mov     x0, x22
    add     x1, x27, #(HIST_ENT_KEY + 21)   /* slot_key_le[32] */
    add     x2, x27, #HIST_ENT_VAL          /* val_le[32] */
    bl      SYM(mako_trie_hist_insert_slot)
    tbnz    x0, #63, .Lthbs_ret
.Lthbs_next:
    add     x26, x26, #1
    b       .Lthbs_loop
.Lthbs_root:
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_mpt_root)
    b       .Lthbs_ret
.Lthbs_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lthbs_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_hist_build_storage_mpt

/* i64 mako_trie_hist_insert_account(const MakoProofHistory *h, u64 target_block,
 *                                   const u8 addr[20], const u8 body[104],
 *                                   MakoMpt *acct_mpt, MakoMpt *stor_mpt) -> MAKO_OK or err.
 * Prunes EIP-161 empty accounts, refreshes exact historical storage_root from h, encodes
 * canonical account RLP, and inserts under keccak256(addr) into acct_mpt. */
FN_BEGIN mako_trie_hist_insert_account
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#191]: tmp_acc[128] (MakoDbAccount);
     * [sp,#192..#319]: rlp_buf[128]; [sp,#320..#351]: addr_hash[32] */
    mov     x19, x0                         /* h */
    mov     x20, x1                         /* target_block */
    mov     x21, x2                         /* addr */
    mov     x22, x3                         /* body */
    mov     x23, x4                         /* acct_mpt */
    mov     x24, x5                         /* stor_mpt */
    mov     x0, x22
    bl      SYM(mako_trie_hist_body_is_empty)
    cbnz    x0, .Lthia_ok
    add     x0, sp, #(64 + DB_ACC_NONCE)
    mov     x1, x22
    mov     x2, #DB_P_ACC_VLEN
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x24
    add     x4, sp, #(64 + DB_ACC_SROOT)
    bl      SYM(mako_trie_hist_build_storage_mpt)
    tbnz    x0, #63, .Lthia_ret
    add     x0, sp, #64
    add     x1, sp, #192
    mov     x2, #128
    bl      SYM(mako_db_encode_account_rlp)
    tbnz    x0, #63, .Lthia_ret
    mov     x22, x0                         /* rlp_len */
    add     x0, sp, #320
    mov     x1, x21
    mov     x2, #20
    bl      SYM(mako_keccak256)
    mov     x0, x23
    add     x1, sp, #320
    mov     x2, #32
    add     x3, sp, #192
    mov     x4, x22
    bl      SYM(mako_mpt_insert)
    b       .Lthia_ret
.Lthia_ok:
    mov     x0, #MAKO_OK
.Lthia_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
FN_END mako_trie_hist_insert_account

/* i64 mako_trie_hist_build_account_mpt(const MakoProofHistory *h, u64 target_block,
 *                                      MakoMpt *acct_mpt, MakoMpt *stor_mpt,
 *                                      u8 out_state_root[32]) -> MAKO_OK or err.
 * Materializes the full point-in-time account state MPT at target_block and writes state_root. */
FN_BEGIN mako_trie_hist_build_account_mpt
    ldr     x9, [x0, #HIST_ENTRIES]
    ldr     x10, [x0, #HIST_LEN]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                         /* h */
    mov     x20, x1                         /* target_block */
    mov     x21, x2                         /* acct_mpt */
    mov     x22, x3                         /* stor_mpt */
    mov     x23, x4                         /* out_state_root */
    mov     x24, x9                         /* entries */
    mov     x25, x10                        /* len */
    bl      SYM(mako_trie_hist_check_window)
    tbnz    x0, #63, .Lthba_ret
    mov     x0, x21
    bl      SYM(mako_trie_hist_reset_mpt)
    mov     x26, #0                         /* i */
.Lthba_loop:
    cmp     x26, x25
    b.hs    .Lthba_root
    add     x27, x24, x26, lsl #HIST_ENT_SHIFT
    ldp     x9, x10, [x27, #HIST_ENT_BLOCK] /* x9=eblk, x10=eklen */
    cmp     x10, #DB_P_ACC_KLEN
    b.ne    .Lthba_next
    cmp     x9, x20
    b.hi    .Lthba_next
    ldrb    w11, [x27, #HIST_ENT_KEY]
    cmp     w11, #DB_P_TAG_ACC
    b.ne    .Lthba_next
    mov     x0, x19
    mov     x1, x20
    add     x2, x27, #HIST_ENT_KEY
    mov     x3, #DB_P_ACC_KLEN
    bl      SYM(mako_hist_find_latest_le)
    cmp     x0, x26
    b.ne    .Lthba_next                     /* superseded by newer entry <= target_block */
    ldr     x9, [x27, #HIST_ENT_VLEN]
    cbz     x9, .Lthba_next                 /* deletion tombstone */
    cmp     x9, #DB_P_ACC_VLEN
    b.ne    .Lthba_invalid
    mov     x0, x19
    mov     x1, x20
    add     x2, x27, #(HIST_ENT_KEY + 1)    /* addr[20] */
    add     x3, x27, #HIST_ENT_VAL          /* body[104] */
    mov     x4, x21                         /* acct_mpt */
    mov     x5, x22                         /* stor_mpt */
    bl      SYM(mako_trie_hist_insert_account)
    tbnz    x0, #63, .Lthba_ret
.Lthba_next:
    add     x26, x26, #1
    b       .Lthba_loop
.Lthba_root:
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_mpt_root)
    b       .Lthba_ret
.Lthba_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lthba_ret:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_hist_build_account_mpt

/* i64 mako_trie_hist_get_proof(const MakoProofHistory *h, u64 target_block,
 *                              MakoMpt *acct_mpt, MakoMpt *stor_mpt,
 *                              MakoEthAccountProof *ap, MakoEthStorageProof *slots,
 *                              u64 slot_count, u8 out_state_root[32]) -> MAKO_OK or err.
 * Materializes historical state at target_block, generates EIP-1186 account + storage proofs,
 * populates decoded fields, and cryptographically verifies all proofs against out_state_root. */
FN_BEGIN mako_trie_hist_get_proof
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]: tmp_sroot[32] */
    mov     x19, x0                         /* h */
    mov     x20, x1                         /* target_block */
    mov     x21, x2                         /* acct_mpt */
    mov     x22, x3                         /* stor_mpt */
    mov     x23, x4                         /* ap */
    mov     x24, x5                         /* slots */
    mov     x25, x6                         /* slot_count */
    mov     x26, x7                         /* out_state_root */
    mov     x4, x26
    bl      SYM(mako_trie_hist_build_account_mpt)
    tbnz    x0, #63, .Lthgp_ret
    mov     x0, x19
    mov     x1, x20
    add     x2, x23, #EP_ACC_ADDR
    bl      SYM(mako_trie_hist_account_live_at)
    tbnz    x0, #63, .Lthgp_ret
    cbz     x0, .Lthgp_empty_stor
    mov     x0, x19
    mov     x1, x20
    add     x2, x23, #EP_ACC_ADDR
    mov     x3, x22
    add     x4, sp, #80
    bl      SYM(mako_trie_hist_build_storage_mpt)
    tbnz    x0, #63, .Lthgp_ret
    b       .Lthgp_gen
.Lthgp_empty_stor:
    mov     x0, x22
    bl      SYM(mako_trie_hist_reset_mpt)
.Lthgp_gen:
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_trie_gen_eth_proof)
    tbnz    x0, #63, .Lthgp_ret
    mov     x0, x26
    mov     x1, x23
    mov     x2, x24
    mov     x3, x25
    bl      SYM(mako_trie_verify_eth_proof)
.Lthgp_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_trie_hist_get_proof
