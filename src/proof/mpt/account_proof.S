/* Ethereum Yellow Paper RLP Account & nested Storage-Slot MPT proof verifier.
 * Verifies state trie account proofs (incl. OP Stack L2ToL1MessagePasser withdrawals root)
 * and storage trie slot proofs against MakoWitnessStore using real mako_keccak256. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "mpt_defs.inc"

SECTION_RODATA
/* OP Stack L2ToL1MessagePasser predeploy address: 0x4200...0016 (20 bytes). */
L_l2_msg_passer_addr:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x16

/* i64 mako_mpt_decode_account(const u8 *rlp, u64 rlp_len, MakoMptAccount *out) -> 0 / ERR.
 * Decodes canonical RLP list [nonce: u64, balance: U256, storageRoot: B256, codeHash: B256]. */
FN_BEGIN mako_mpt_decode_account
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [sp,#32..47] = outer Slice, [sp,#48..63] = inner list Slice */
    mov     x19, x2
    stp     x0, x1, [sp, #32]
    add     x0, sp, #48
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lmda_ret
    add     x0, sp, #32
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lmda_ret
    add     x0, x19, #MPT_ACCT_NONCE
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lmda_ret
    add     x0, x19, #MPT_ACCT_BALANCE
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Lmda_ret
    add     x0, x19, #MPT_ACCT_STORAGE_ROOT
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lmda_ret
    add     x0, x19, #MPT_ACCT_CODE_HASH
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lmda_ret
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lmda_ret
    mov     x1, #1
    str     x1, [x19, #MPT_ACCT_EXISTS]
    mov     x0, #MAKO_OK
.Lmda_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mpt_decode_account

/* i64 mako_mpt_verify_account(state_root[32], addr[20], store, MakoMptAccount *out) -> 0 / ERR.
 * Verifies account inclusion or exclusion in state trie (sets exists=0 on proven absence). */
FN_BEGIN mako_mpt_verify_account
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79] = key_hash[32], [sp,#80] = val_ptr, [sp,#88] = val_len */
    mov     x19, x0             /* state_root */
    mov     x20, x2             /* store */
    mov     x21, x3             /* out */
    add     x0, sp, #48
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    ADR_PAGE(x3, SYM(mako_keccak256))
    ADD_PAGEOFF(x3, SYM(mako_keccak256))
    add     x4, sp, #80
    add     x5, sp, #88
    bl      SYM(mako_mpt_verify_proof)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lmva_absent
    cbnz    x0, .Lmva_ret
    ldp     x0, x1, [sp, #80]
    mov     x2, x21
    bl      SYM(mako_mpt_decode_account)
    b       .Lmva_ret
.Lmva_absent:
    str     xzr, [x21, #MPT_ACCT_NONCE]
    stp     xzr, xzr, [x21, #MPT_ACCT_BALANCE]
    stp     xzr, xzr, [x21, #MPT_ACCT_BALANCE + 16]
    str     xzr, [x21, #MPT_ACCT_EXISTS]
    add     x0, x21, #MPT_ACCT_STORAGE_ROOT
    bl      SYM(mako_trie_empty_root)
    mov     x0, #MAKO_OK
.Lmva_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_mpt_verify_account

/* i64 mako_mpt_verify_storage(storage_root[32], slot32[32], store, out_u256[32]) -> 0 / ERR.
 * Verifies storage slot inclusion or exclusion (outputs 0 U256 on proven absence). */
FN_BEGIN mako_mpt_verify_storage
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79] = key_hash[32], [sp,#80..95] = Slice(val_ptr, val_len) */
    mov     x19, x0             /* storage_root */
    mov     x20, x2             /* store */
    mov     x21, x3             /* out_u256 */
    add     x0, sp, #48
    mov     x2, #32
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    ADR_PAGE(x3, SYM(mako_keccak256))
    ADD_PAGEOFF(x3, SYM(mako_keccak256))
    add     x4, sp, #80
    add     x5, sp, #88
    bl      SYM(mako_mpt_verify_proof)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lmvs_zero
    cbnz    x0, .Lmvs_ret
    mov     x0, x21
    add     x1, sp, #80
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Lmvs_ret
    add     x0, sp, #80
    bl      SYM(mako_rlp_expect_empty)
    b       .Lmvs_ret
.Lmvs_zero:
    stp     xzr, xzr, [x21, #0]
    stp     xzr, xzr, [x21, #16]
    mov     x0, #MAKO_OK
.Lmvs_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_mpt_verify_storage

/* i64 mako_mpt_verify_l2_withdrawals_root(state_root[32], store, out_wroot[32]) -> 0 / ERR.
 * Extracts verified storageRoot of L2ToL1MessagePasser (0x4200...0016) for OutputV0 validation. */
FN_BEGIN mako_mpt_verify_l2_withdrawals_root
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [sp,#32..143] = MakoMptAccount (112B) */
    mov     x19, x2
    mov     x2, x1
    ADR_PAGE(x1, L_l2_msg_passer_addr)
    ADD_PAGEOFF(x1, L_l2_msg_passer_addr)
    add     x3, sp, #32
    bl      SYM(mako_mpt_verify_account)
    cbnz    x0, .Lmvw_ret
    ldp     x1, x2, [sp, #32 + MPT_ACCT_STORAGE_ROOT]
    ldp     x3, x4, [sp, #32 + MPT_ACCT_STORAGE_ROOT + 16]
    stp     x1, x2, [x19, #0]
    stp     x3, x4, [x19, #16]
    mov     x0, #MAKO_OK
.Lmvw_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_mpt_verify_l2_withdrawals_root
