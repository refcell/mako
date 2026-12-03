/* Ethereum & Base mainnet StateDB state-root computation (with EIP-161 / EIP-6780 pruning).
 *
 * Updates per-account storage MPT roots (keccak256(slot_be32) -> rlp(val)), encodes
 * canonical 4-element account RLP([nonce, balance, storage_root, code_hash]), prunes
 * EIP-161 empty and EIP-6780 destroyed accounts, and computes the account state MPT root.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

/* u64 mako_db_account_is_empty(const MakoDbAccount *acc) -> 1 if EIP-161 empty, else 0.
 * EIP-161 empty iff nonce == 0 && balance == 0 && code_hash == KECCAK_EMPTY. */
FN_BEGIN mako_db_account_is_empty
    ldr     x1, [x0, #DB_ACC_NONCE]
    cbnz    x1, .Ldaie_no_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp, #32..#63]: KECCAK_EMPTY[32] */
    mov     x19, x0
    add     x0, x19, #DB_ACC_BALANCE
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Ldaie_no
    add     x0, sp, #32
    bl      SYM(mako_db_empty_code_hash)
    add     x0, x19, #DB_ACC_CHASH
    add     x1, sp, #32
    bl      SYM(mako_trie_eq32)
    b       .Ldaie_ret
.Ldaie_no:
    mov     x0, #0
.Ldaie_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Ldaie_no_fast:
    mov     x0, #0
    ret
FN_END mako_db_account_is_empty

/* i64 mako_db_encode_account_rlp(const MakoDbAccount *acc, u8 *dst, u64 cap) -> 70..110 or err.
 * Encodes canonical Ethereum RLP([nonce, balance, storage_root, code_hash]). */
FN_BEGIN mako_db_encode_account_rlp
    ldr     x9, [x0, #DB_ACC_NONCE]
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp, #64..#191]: tmp_rlp[128] (payload starts at sp+66, header [0xf8, plen] at sp+64) */
    mov     x19, x0                  /* acc */
    mov     x20, x1                  /* dst */
    mov     x21, x2                  /* cap */
    add     x0, sp, #66
    mov     x1, #16
    mov     x2, x9
    bl      SYM(mako_rlp_encode_u64)
    mov     x22, x0                  /* n_len (1..9) */
    add     x0, sp, #66
    add     x0, x0, x22
    mov     x1, #40
    add     x2, x19, #DB_ACC_BALANCE
    bl      SYM(mako_rlp_encode_u256)
    add     x22, x22, x0             /* n_len + b_len (2..42) */
    /* Append 0xa0 || storage_root[32] (33B) and 0xa0 || code_hash[32] (33B). */
    add     x23, sp, #66
    add     x23, x23, x22
    mov     w9, #0xa0
    strb    w9, [x23]
    add     x0, x23, #1
    add     x1, x19, #DB_ACC_SROOT
    bl      SYM(mako_db_copy32)
    mov     w9, #0xa0
    strb    w9, [x23, #33]
    add     x0, x23, #34
    add     x1, x19, #DB_ACC_CHASH
    bl      SYM(mako_db_copy32)
    add     x22, x22, #66            /* payload_len in 68..108 */
    mov     w9, #0xf8
    strb    w9, [sp, #64]
    strb    w22, [sp, #65]
    add     x22, x22, #2             /* total_len in 70..110 */
    cmp     x21, x22
    b.lo    .Ldear_bounds
    mov     x0, x20
    add     x1, sp, #64
    mov     x2, x22
    bl      SYM(mako_trie_memcpy)
    mov     x0, x22
    b       .Ldear_ret
.Ldear_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Ldear_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_db_encode_account_rlp

/* i64 mako_db_insert_storage_slot(MakoMpt *stor_mpt, const MakoDbSlot *slot) -> MAKO_OK or err.
 * Skips zero value; otherwise inserts (keccak256(key_be32), rlp_u256(val)) into stor_mpt. */
FN_BEGIN mako_db_insert_storage_slot
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63]: key_be[32], [sp,#64..#95]: key_hash[32], [sp,#96..#143]: rlp_val[48] */
    mov     x19, x0                  /* stor_mpt */
    mov     x20, x1                  /* slot */
    add     x0, x20, #DB_SLOT_VAL
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ldiss_ok
    add     x0, sp, #32
    add     x1, x20, #DB_SLOT_KEY
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #32
    bl      SYM(mako_keccak256)
    add     x0, sp, #96
    mov     x1, #48
    add     x2, x20, #DB_SLOT_VAL
    bl      SYM(mako_rlp_encode_u256)
    tbnz    x0, #63, .Ldiss_ret
    mov     x4, x0                   /* rlp_len */
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #32
    add     x3, sp, #96
    bl      SYM(mako_mpt_insert)
    b       .Ldiss_ret
.Ldiss_ok:
    mov     x0, #MAKO_OK
.Ldiss_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_db_insert_storage_slot

/* i64 mako_db_compute_storage_root(const MakoStateDb *db, const u8 addr[20], u8 out_root[32],
 *                                  MakoMpt *stor_mpt, MakoMptNode *stor_nodes, u64 stor_max). */
FN_BEGIN mako_db_compute_storage_root
    ldr     x9, [x0, #DB_SLOT_PTR]
    ldr     x10, [x0, #DB_SLOT_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x1                  /* addr */
    mov     x20, x2                  /* out_root */
    mov     x21, x3                  /* stor_mpt */
    mov     x22, x9                  /* slot_ptr */
    mov     x23, x10                 /* slot_len */
    mov     x0, x21
    mov     x1, x4                   /* stor_nodes */
    mov     x2, x5                   /* stor_max */
    bl      SYM(mako_mpt_init)
    mov     x24, #0                  /* i = 0 */
.Ldcsr_loop:
    cmp     x24, x23
    b.hs    .Ldcsr_root
    add     x25, x22, x24, lsl #DB_SLOT_SHIFT
    ldrb    w9, [x25, #DB_SLOT_FLAGS]
    tbz     w9, #0, .Ldcsr_next              /* skip dead slots (DB_SLOT_F_LIVE == 0) */
    mov     x0, x25
    mov     x1, x19
    bl      SYM(mako_db_addr_eq)
    cbz     x0, .Ldcsr_next
    mov     x0, x21
    mov     x1, x25
    bl      SYM(mako_db_insert_storage_slot)
    tbnz    x0, #63, .Ldcsr_ret
.Ldcsr_next:
    add     x24, x24, #1
    b       .Ldcsr_loop
.Ldcsr_root:
    mov     x0, x21
    mov     x1, x20
    bl      SYM(mako_mpt_root)
.Ldcsr_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_compute_storage_root

/* i64 mako_db_process_account_root(MakoStateDb *db, u64 acc_idx,
 *                                  const MakoStateRootScratch *scr) -> MAKO_OK or err.
 * Prunes EIP-161 empty & EIP-6780 destroyed accounts; updates storage_root & inserts into mpt. */
FN_BEGIN mako_db_process_account_root
    ldr     x9, [x0, #DB_ACC_PTR]
    add     x10, x9, x1, lsl #DB_ACC_SHIFT    /* acc ptr */
    ldrb    w11, [x10, #DB_ACC_FLAGS]
    tbz     w11, #0, .Ldpar_skip_fast         /* skip dead accounts (DB_ACC_F_LIVE == 0) */
    tbnz    w11, #3, .Ldpar_skip_fast         /* DB_ACC_F_DESTROYED (bit 3) */
    ldr     x12, [x2, #DB_SR_ACCT_MPT]
    ldr     x13, [x2, #DB_SR_STOR_MPT]
    ldp     x14, x15, [x2, #DB_SR_STOR_NODES]
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#111]: hashed_addr[32], [sp,#112..#239]: acct_rlp[128] */
    mov     x19, x0                  /* db */
    mov     x20, x10                 /* acc */
    mov     x21, x12                 /* acct_mpt */
    mov     x22, x13                 /* stor_mpt */
    mov     x23, x14                 /* stor_nodes */
    mov     x24, x15                 /* stor_max */
    mov     x0, x20
    bl      SYM(mako_db_account_is_empty)
    cbnz    x0, .Ldpar_ok
    mov     x0, x19
    mov     x1, x20                  /* acc->addr */
    add     x2, x20, #DB_ACC_SROOT
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_db_compute_storage_root)
    tbnz    x0, #63, .Ldpar_ret
    mov     x0, x20
    add     x1, sp, #112
    mov     x2, #128
    bl      SYM(mako_db_encode_account_rlp)
    tbnz    x0, #63, .Ldpar_ret
    mov     x25, x0                  /* rlp_len */
    add     x0, sp, #80
    mov     x1, x20                  /* acc->addr */
    mov     x2, #20
    bl      SYM(mako_keccak256)
    mov     x0, x21
    add     x1, sp, #80
    mov     x2, #32
    add     x3, sp, #112
    mov     x4, x25
    bl      SYM(mako_mpt_insert)
    b       .Ldpar_ret
.Ldpar_ok:
    mov     x0, #MAKO_OK
.Ldpar_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
.Ldpar_skip_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_process_account_root

/* i64 mako_db_compute_state_root(MakoStateDb *db, u8 out_state_root[32],
 *                                const MakoStateRootScratch *scr) -> MAKO_OK or err. */
FN_BEGIN mako_db_compute_state_root
    ldr     x9, [x0, #DB_ACC_LEN]
    ldp     x10, x11, [x2, #DB_SR_ACCT_MPT]   /* x10=acct_mpt, x11=acct_nodes */
    ldr     x12, [x2, #DB_SR_ACCT_MAX]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* out_state_root */
    mov     x21, x2                  /* scr */
    mov     x22, x9                  /* acc_len */
    mov     x23, x10                 /* acct_mpt */
    mov     x0, x23
    mov     x1, x11
    mov     x2, x12
    bl      SYM(mako_mpt_init)
    mov     x24, #0                  /* i = 0 */
.Ldstr_loop:
    cmp     x24, x22
    b.hs    .Ldstr_fin
    mov     x0, x19
    mov     x1, x24
    mov     x2, x21
    bl      SYM(mako_db_process_account_root)
    tbnz    x0, #63, .Ldstr_ret
    add     x24, x24, #1
    b       .Ldstr_loop
.Ldstr_fin:
    mov     x0, x23
    mov     x1, x20
    bl      SYM(mako_mpt_root)
.Ldstr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_compute_state_root
