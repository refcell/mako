/* Base L2 block-start system-contract state transitions & fee-vault crediting over StateDB.
 *
 * Implements EIP-2935 (parent block hash ring buffer, mod 8191), EIP-4788 (beacon block root
 * ring buffer, mod 8191), and atomic Base L2 / OP Stack fee-vault crediting (Sequencer, Base,
 * L1, Operator fee vaults) over the journaled MakoStateDb with full snapshot/revert atomicity.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

SECTION_RODATA
.balign 32
/* 6 x 32-byte padded canonical 20-byte addresses (power-of-2 stride 32 for single-shift lookup): */
SYM(mako_db_sys_addr_table):
    /* 0: EIP-2935 HISTORY_STORAGE_ADDRESS = 0x0000F90827F1C53a10cb7A02335B175320002935 */
    .byte 0x00,0x00,0xf9,0x08,0x27,0xf1,0xc5,0x3a,0x10,0xcb
    .byte 0x7a,0x02,0x33,0x5b,0x17,0x53,0x20,0x00,0x29,0x35
    .space 12, 0
    /* 1: EIP-4788 BEACON_ROOTS_ADDRESS = 0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02 */
    .byte 0x00,0x0f,0x3d,0xf6,0xd7,0x32,0x80,0x7e,0xf1,0x31
    .byte 0x9f,0xb7,0xb8,0xbb,0x85,0x22,0xd0,0xbe,0xac,0x02
    .space 12, 0
    /* 2: SEQUENCER_FEE_VAULT = 0x4200000000000000000000000000000000000011 */
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x11
    .space 12, 0
    /* 3: BASE_FEE_VAULT = 0x4200000000000000000000000000000000000019 */
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x19
    .space 12, 0
    /* 4: L1_FEE_VAULT = 0x420000000000000000000000000000000000001a */
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1a
    .space 12, 0
    /* 5: OPERATOR_FEE_VAULT = 0x420000000000000000000000000000000000001b */
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1b
    .space 12, 0

.text

/* i64 mako_db_sys_addr(u8 out20[20], u64 sys_id) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Copies canonical 20-byte system contract or Base L2 fee-vault address into out20. */
FN_BEGIN mako_db_sys_addr
    cmp     x1, #DB_SYS_ADDR_COUNT
    b.hs    .Ldsa_oob
    ADR_PAGE(x2, SYM(mako_db_sys_addr_table))
    ADD_PAGEOFF(x2, SYM(mako_db_sys_addr_table))
    add     x2, x2, x1, lsl #5
    ldp     x3, x4, [x2, #0]
    ldr     w5, [x2, #16]
    stp     x3, x4, [x0, #0]
    str     w5, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Ldsa_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_sys_addr

/* u64 mako_db_sys_ring_slot(u64 value) -> value % 8191.
 * Exact ring-buffer slot index for EIP-2935 and EIP-4788 (window = 8191). */
FN_BEGIN mako_db_sys_ring_slot
    mov     x1, #DB_SYS_RING_WINDOW
    udiv    x2, x0, x1
    msub    x0, x2, x1, x0
    ret
FN_END mako_db_sys_ring_slot

/* void mako_db_sys_u256_from_u64(U256 *dst, u64 v).
 * Encodes a 64-bit unsigned integer into canonical 32-byte little-endian U256. */
FN_BEGIN mako_db_sys_u256_from_u64
    stp     x1, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    ret
FN_END mako_db_sys_u256_from_u64

/* i64 mako_db_sys_sload_ro(const MakoStateDb *db, const u8 addr[20],
 *                          const U256 *key, U256 *val_out) -> MAKO_OK or MAKO_ERR_NOT_FOUND.
 * Pure read-only slot lookup (never allocates or warms). Zeroes val_out if not found. */
FN_BEGIN mako_db_sys_sload_ro
    ldr     x9, [x0, #DB_SLOT_PTR]
    ldr     x10, [x0, #DB_SLOT_LEN]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x9                          /* slot_ptr */
    mov     x20, x3                          /* val_out */
    mov     x0, x9
    mov     x3, x2                           /* key */
    mov     x2, x1                           /* addr */
    mov     x1, x10                          /* slot_len */
    bl      SYM(mako_db_find_slot_entry)
    tbnz    x0, #63, .Ldss_nf
    add     x1, x19, x0, lsl #DB_SLOT_SHIFT
    add     x1, x1, #DB_SLOT_VAL
    mov     x0, x20
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
    b       .Ldss_ret
.Ldss_nf:
    stp     xzr, xzr, [x20, #0]
    stp     xzr, xzr, [x20, #16]
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ldss_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_sys_sload_ro

/* i64 mako_db_sys_apply_eip2935(MakoStateDb *db, u64 block_number,
 *                               const u8 parent_hash[32]) -> MAKO_OK or err.
 * Per EIP-2935: genesis (block_number == 0) is a no-op; otherwise writes
 * HISTORY_STORAGE_ADDRESS slot[(block_number - 1) % 8191] = parent_hash via journaled StateDB. */
FN_BEGIN mako_db_sys_apply_eip2935
    cbz     x1, .Lds2935_zero
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..67] = addr[20], [sp,#80..111] = key U256, [sp,#112..143] = val U256. */
    mov     x19, x0                          /* db */
    sub     x20, x1, #1                      /* block_number - 1 */
    mov     x21, x2                          /* parent_hash (BE32) */
    add     x0, sp, #48
    mov     x1, #DB_SYS_ADDR_EIP2935
    bl      SYM(mako_db_sys_addr)
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Lds2935_ret
    mov     x0, x20
    bl      SYM(mako_db_sys_ring_slot)
    mov     x1, x0
    add     x0, sp, #80
    bl      SYM(mako_db_sys_u256_from_u64)
    add     x0, sp, #112
    mov     x1, x21
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_j_sstore)
.Lds2935_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lds2935_zero:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_sys_apply_eip2935

/* i64 mako_db_sys_get_eip2935_hash(const MakoStateDb *db, u64 cur_block, u64 query_block,
 *                                  u8 out_hash[32]) -> MAKO_OK or MAKO_ERR_NOT_FOUND.
 * Exact EIP-2935 contract lookup: requires query_block < cur_block and
 * (cur_block - query_block) <= 8191; unwritten in-window slots return bytes32(0). */
FN_BEGIN mako_db_sys_get_eip2935_hash
    cmp     x2, x1
    b.hs    .Ldg2935_oob
    sub     x9, x1, x2                       /* age = cur_block - query_block >= 1 */
    mov     x10, #DB_SYS_RING_WINDOW
    cmp     x9, x10
    b.hi    .Ldg2935_oob
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..67] = addr[20], [sp,#80..111] = key U256, [sp,#112..143] = val U256. */
    mov     x19, x0                          /* db */
    mov     x20, x2                          /* query_block */
    mov     x21, x3                          /* out_hash */
    add     x0, sp, #48
    mov     x1, #DB_SYS_ADDR_EIP2935
    bl      SYM(mako_db_sys_addr)
    mov     x0, x20
    bl      SYM(mako_db_sys_ring_slot)
    mov     x1, x0
    add     x0, sp, #80
    bl      SYM(mako_db_sys_u256_from_u64)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_sys_sload_ro)
    /* sload_ro already zeroed [sp,#112..143] if unwritten; emit BE32 into out_hash. */
    mov     x0, x21
    add     x1, sp, #112
    bl      SYM(mako_u256_to_be)
    mov     x0, #MAKO_OK
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Ldg2935_oob:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_db_sys_get_eip2935_hash

/* i64 mako_db_sys_apply_eip4788(MakoStateDb *db, u64 timestamp,
 *                               const u8 beacon_root[32]) -> MAKO_OK or err.
 * Per EIP-4788: writes BEACON_ROOTS slot[ts % 8191] = ts and
 * slot[(ts % 8191) + 8191] = beacon_root via journaled StateDB. */
FN_BEGIN mako_db_sys_apply_eip4788
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..67] = addr[20], [sp,#80..111] = key U256, [sp,#112..143] = val U256. */
    mov     x19, x0                          /* db */
    mov     x20, x1                          /* timestamp */
    mov     x21, x2                          /* beacon_root */
    add     x0, sp, #48
    mov     x1, #DB_SYS_ADDR_EIP4788
    bl      SYM(mako_db_sys_addr)
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Lds4788_ret
    mov     x0, x20
    bl      SYM(mako_db_sys_ring_slot)
    mov     x22, x0                          /* ts_idx = ts % 8191 */
    add     x0, sp, #80
    mov     x1, x22
    bl      SYM(mako_db_sys_u256_from_u64)
    add     x0, sp, #112
    mov     x1, x20
    bl      SYM(mako_db_sys_u256_from_u64)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_j_sstore)
    tbnz    x0, #63, .Lds4788_ret
    mov     x9, #DB_SYS_RING_WINDOW
    add     x1, x22, x9                      /* root_idx = ts_idx + 8191 */
    add     x0, sp, #80
    bl      SYM(mako_db_sys_u256_from_u64)
    add     x0, sp, #112
    mov     x1, x21
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_j_sstore)
.Lds4788_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_db_sys_apply_eip4788

/* i64 mako_db_sys_get_eip4788_root(const MakoStateDb *db, u64 query_ts,
 *                                  u8 out_root[32]) -> MAKO_OK, INVALID (ts==0), or NOT_FOUND.
 * Exact EIP-4788 contract lookup: rejects ts == 0, verifies slot[ts % 8191] == ts,
 * then returns slot[(ts % 8191) + 8191] as BE32. */
FN_BEGIN mako_db_sys_get_eip4788_root
    cbz     x1, .Ldg4788_inv
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..67]=addr, [sp,#80..111]=key, [sp,#112..143]=val, [sp,#144..175]=expected_ts. */
    mov     x19, x0                          /* db */
    mov     x20, x1                          /* query_ts */
    mov     x21, x2                          /* out_root */
    add     x0, sp, #48
    mov     x1, #DB_SYS_ADDR_EIP4788
    bl      SYM(mako_db_sys_addr)
    mov     x0, x20
    bl      SYM(mako_db_sys_ring_slot)
    mov     x22, x0                          /* ts_idx */
    add     x0, sp, #80
    mov     x1, x22
    bl      SYM(mako_db_sys_u256_from_u64)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_sys_sload_ro)
    tbnz    x0, #63, .Ldg4788_nf
    add     x0, sp, #144
    mov     x1, x20
    bl      SYM(mako_db_sys_u256_from_u64)
    add     x0, sp, #112
    add     x1, sp, #144
    bl      SYM(mako_u256_eq)
    cbz     x0, .Ldg4788_nf
    mov     x9, #DB_SYS_RING_WINDOW
    add     x1, x22, x9
    add     x0, sp, #80
    bl      SYM(mako_db_sys_u256_from_u64)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_sys_sload_ro)
    mov     x0, x21
    add     x1, sp, #112
    bl      SYM(mako_u256_to_be)
    mov     x0, #MAKO_OK
    b       .Ldg4788_ret
.Ldg4788_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ldg4788_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
.Ldg4788_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_sys_get_eip4788_root

/* i64 mako_db_sys_credit_balance(MakoStateDb *db, const u8 addr[20],
 *                                const U256 *delta) -> MAKO_OK, OVERFLOW, or FULL.
 * EIP-161 safe: zero delta is a no-op (never creates/touches an empty account).
 * Fail-closed on 256-bit unsigned balance overflow. */
FN_BEGIN mako_db_sys_credit_balance
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64..95] = new_bal U256. */
    mov     x19, x0                          /* db */
    mov     x20, x1                          /* addr */
    mov     x21, x2                          /* delta */
    mov     x22, x9                          /* acc_ptr */
    mov     x0, x21
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ldscb_ok
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Ldscb_ret
    add     x23, x22, x0, lsl #DB_ACC_SHIFT  /* acc */
    add     x0, sp, #64
    add     x1, x23, #DB_ACC_BALANCE
    mov     x2, x21
    bl      SYM(mako_u256_add)
    cbnz    x0, .Ldscb_ovf
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    bl      SYM(mako_db_j_set_balance)
    b       .Ldscb_ret
.Ldscb_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Ldscb_ret
.Ldscb_ok:
    mov     x0, #MAKO_OK
.Ldscb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_db_sys_credit_balance

/* i64 mako_db_sys_credit_vault(MakoStateDb *db, u64 vault_sys_id,
 *                              const U256 *delta) -> MAKO_OK, BOUNDS, OVERFLOW, or FULL.
 * Credits one canonical Base L2 fee vault (DB_SYS_ADDR_{SEQ,BASE,L1,OP}_VAULT = 2..5). */
FN_BEGIN mako_db_sys_credit_vault
    cmp     x1, #DB_SYS_ADDR_SEQ_VAULT
    b.lo    .Ldscv_oob
    cmp     x1, #DB_SYS_ADDR_OP_VAULT
    b.hi    .Ldscv_oob
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..51] = addr[20]. */
    mov     x19, x0                          /* db */
    mov     x20, x2                          /* delta */
    add     x0, sp, #32
    bl      SYM(mako_db_sys_addr)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_db_sys_credit_balance)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Ldscv_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_sys_credit_vault

/* i64 mako_db_sys_credit_fee_vaults(MakoStateDb *db, const MakoFeeCredits *credits) -> OK|err.
 * Atomically credits Sequencer, Base, L1, and Operator fee vaults; reverts all partial credits
 * via journal snapshot on any overflow or arena-full failure. */
FN_BEGIN mako_db_sys_credit_fee_vaults
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* db */
    mov     x20, x1                          /* credits */
    bl      SYM(mako_db_snapshot)
    mov     x21, x0                          /* snap_id */
    mov     x0, x19
    mov     x1, #DB_SYS_ADDR_SEQ_VAULT
    add     x2, x20, #DB_FEE_SEQ
    bl      SYM(mako_db_sys_credit_vault)
    tbnz    x0, #63, .Ldscfv_revert
    mov     x0, x19
    mov     x1, #DB_SYS_ADDR_BASE_VAULT
    add     x2, x20, #DB_FEE_BASE
    bl      SYM(mako_db_sys_credit_vault)
    tbnz    x0, #63, .Ldscfv_revert
    mov     x0, x19
    mov     x1, #DB_SYS_ADDR_L1_VAULT
    add     x2, x20, #DB_FEE_L1
    bl      SYM(mako_db_sys_credit_vault)
    tbnz    x0, #63, .Ldscfv_revert
    mov     x0, x19
    mov     x1, #DB_SYS_ADDR_OP_VAULT
    add     x2, x20, #DB_FEE_OP
    bl      SYM(mako_db_sys_credit_vault)
    tbnz    x0, #63, .Ldscfv_revert
    mov     x0, x19
    bl      SYM(mako_db_commit)
    b       .Ldscfv_ret
.Ldscfv_revert:
    mov     x22, x0
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_revert)
    mov     x0, x22
.Ldscfv_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_sys_credit_fee_vaults

/* i64 mako_db_sys_total_fee_credits(const MakoFeeCredits *credits, U256 *total_out) -> OK|OVF.
 * Computes exact 256-bit sum sequencer + base + l1 + operator; fails closed on carry. */
FN_BEGIN mako_db_sys_total_fee_credits
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          /* credits */
    mov     x20, x1                          /* total_out */
    mov     x0, x20
    add     x1, x19, #DB_FEE_SEQ
    add     x2, x19, #DB_FEE_BASE
    bl      SYM(mako_u256_add)
    cbnz    x0, .Ldstf_ovf
    mov     x0, x20
    mov     x1, x20
    add     x2, x19, #DB_FEE_L1
    bl      SYM(mako_u256_add)
    cbnz    x0, .Ldstf_ovf
    mov     x0, x20
    mov     x1, x20
    add     x2, x19, #DB_FEE_OP
    bl      SYM(mako_u256_add)
    cbnz    x0, .Ldstf_ovf
    mov     x0, #MAKO_OK
    b       .Ldstf_ret
.Ldstf_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Ldstf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_sys_total_fee_credits

/* i64 mako_db_sys_get_vault_balance(const MakoStateDb *db, u64 vault_sys_id,
 *                                   U256 *bal_out) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Read-only vault balance query; zeroes bal_out if vault account has not been created yet. */
FN_BEGIN mako_db_sys_get_vault_balance
    cmp     x1, #DB_SYS_ADDR_SEQ_VAULT
    b.lo    .Ldgvb_oob
    cmp     x1, #DB_SYS_ADDR_OP_VAULT
    b.hi    .Ldgvb_oob
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..67] = addr[20]. */
    mov     x19, x0                          /* db */
    mov     x20, x2                          /* bal_out */
    mov     x21, x9                          /* acc_ptr */
    add     x0, sp, #48
    bl      SYM(mako_db_sys_addr)
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Ldgvb_zero
    add     x1, x21, x0, lsl #DB_ACC_SHIFT
    add     x1, x1, #DB_ACC_BALANCE
    mov     x0, x20
    bl      SYM(mako_db_copy32)
    b       .Ldgvb_ok
.Ldgvb_zero:
    stp     xzr, xzr, [x20, #0]
    stp     xzr, xzr, [x20, #16]
.Ldgvb_ok:
    mov     x0, #MAKO_OK
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ldgvb_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_sys_get_vault_balance

/* i64 mako_db_sys_apply_block_start(MakoStateDb *db, const MakoBlockSysInput *in) -> OK|err.
 * Atomically executes enabled pre-block system calls (EIP-4788, EIP-2935) under a journal
 * snapshot, reverting on any error; optionally runs mako_db_end_tx (DB_SYS_F_END_SYS_TX)
 * so user tx #0 sees cold committed storage with synced EIP-2200 orig_value. */
FN_BEGIN mako_db_sys_apply_block_start
    ldr     x9, [x1, #DB_SYS_IN_FLAGS]
    ldr     x10, [x1, #DB_SYS_IN_BLKNUM]
    ldr     x11, [x1, #DB_SYS_IN_TS]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                          /* db */
    mov     x20, x1                          /* in */
    mov     x21, x9                          /* flags */
    mov     x22, x10                         /* blknum */
    mov     x23, x11                         /* ts */
    bl      SYM(mako_db_snapshot)
    mov     x24, x0                          /* snap_id */
    tbz     x21, #0, .Ldsbs_chk_2935         /* DB_SYS_F_EIP4788 */
    mov     x0, x19
    mov     x1, x23
    add     x2, x20, #DB_SYS_IN_BEACON
    bl      SYM(mako_db_sys_apply_eip4788)
    tbnz    x0, #63, .Ldsbs_revert
.Ldsbs_chk_2935:
    tbz     x21, #1, .Ldsbs_commit           /* DB_SYS_F_EIP2935 */
    mov     x0, x19
    mov     x1, x22
    add     x2, x20, #DB_SYS_IN_PARENT
    bl      SYM(mako_db_sys_apply_eip2935)
    tbnz    x0, #63, .Ldsbs_revert
.Ldsbs_commit:
    mov     x0, x19
    bl      SYM(mako_db_commit)
    tbnz    x0, #63, .Ldsbs_ret
    tbz     x21, #2, .Ldsbs_ok               /* DB_SYS_F_END_SYS_TX */
    mov     x0, x19
    bl      SYM(mako_db_end_tx)
.Ldsbs_ok:
    mov     x0, #MAKO_OK
    b       .Ldsbs_ret
.Ldsbs_revert:
    mov     x25, x0
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_db_revert)
    mov     x0, x25
.Ldsbs_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_sys_apply_block_start
