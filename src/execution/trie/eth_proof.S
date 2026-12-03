/* EIP-1186 eth_getProof account + multi-slot storage proof generator & verifier.
 *
 * Pure AArch64, zero dynamic allocation, zero recursion. Verifies account inclusion/exclusion
 * against state_root, decodes canonical 4-item account RLP [nonce, balance, storageHash, codeHash],
 * and verifies arbitrary batches of storage slot inclusion/exclusion proofs against storageHash.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"

/* void mako_trie_set_empty_account(MakoEthAccountProof *ap).
 * Populates canonical EIP-1186 non-existent account fields (exists=0, nonce=0, balance=0,
 * storage_hash=EMPTY_TRIE_ROOT, code_hash=KECCAK_EMPTY). */
FN_BEGIN mako_trie_set_empty_account
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    str     xzr, [x19, #EP_ACC_EXISTS]
    str     xzr, [x19, #EP_ACC_NONCE]
    stp     xzr, xzr, [x19, #EP_ACC_BALANCE]
    stp     xzr, xzr, [x19, #(EP_ACC_BALANCE + 16)]
    add     x0, x19, #EP_ACC_SHASH
    bl      SYM(mako_trie_empty_root)
    /* KECCAK_EMPTY = keccak256("") = c5d2460186f7233c...5d85a470. */
    add     x0, x19, #EP_ACC_CHASH
    mov     x1, x19
    mov     x2, #0
    bl      SYM(mako_keccak256)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_trie_set_empty_account

/* i64 mako_trie_decode_account_rlp(const u8 *rlp, u64 rlp_len, MakoEthAccountProof *out) -> OK|err.
 * Decodes canonical Ethereum account RLP [nonce, balance, storage_hash, code_hash], rejecting
 * trailing bytes in either the outer slice or inner list payload. */
FN_BEGIN mako_trie_decode_account_rlp
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..#47]: outer Slice cur; [sp,#48..#63]: inner Slice list_cur */
    mov     x19, x2                  /* out */
    stp     x0, x1, [sp, #32]
    add     x0, sp, #48
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Ldar_ret
    ldr     x9, [sp, #40]            /* outer cur.len must be 0 */
    cbnz    x9, .Ldar_syntax
    add     x0, x19, #EP_ACC_NONCE
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ldar_ret
    add     x0, x19, #EP_ACC_BALANCE
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Ldar_ret
    add     x0, x19, #EP_ACC_SHASH
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Ldar_ret
    add     x0, x19, #EP_ACC_CHASH
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Ldar_ret
    ldr     x9, [sp, #56]            /* inner list_cur.len must be 0 */
    cbnz    x9, .Ldar_syntax
    mov     x9, #1
    str     x9, [x19, #EP_ACC_EXISTS]
    mov     x0, #MAKO_OK
    b       .Ldar_ret
.Ldar_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Ldar_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_decode_account_rlp

/* i64 mako_trie_decode_storage_val(const u8 *rlp, u64 rlp_len, U256 *out_val) -> MAKO_OK or err.
 * Decodes canonical non-zero RLP U256 storage value (zero slots cannot appear in Ethereum MPT). */
FN_BEGIN mako_trie_decode_storage_val
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..#47]: Slice cur */
    mov     x19, x2                  /* out_val */
    stp     x0, x1, [sp, #32]
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Ldsv_ret
    ldr     x9, [sp, #40]            /* cur.len must be 0 */
    cbnz    x9, .Ldsv_syntax
    mov     x0, x19
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ldsv_canon
    mov     x0, #MAKO_OK
    b       .Ldsv_ret
.Ldsv_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    b       .Ldsv_ret
.Ldsv_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
.Ldsv_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_decode_storage_val

/* i64 mako_trie_verify_account_proof(const u8 root[32], MakoEthAccountProof *ap) -> OK|err. */
FN_BEGIN mako_trie_verify_account_proof
    ldr     x9, [x1, #EP_ACC_PNODES]
    ldr     x10, [x1, #EP_ACC_PCOUNT]
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: addr_hash[32]; [sp,#80..#207]: rlp_buf[128] */
    mov     x19, x0                  /* state_root */
    mov     x20, x1                  /* ap */
    mov     x21, x9                  /* proof_nodes */
    mov     x22, x10                 /* proof_count */
    add     x0, sp, #48
    add     x1, x20, #EP_ACC_ADDR
    mov     x2, #20
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #32
    mov     x3, x21
    mov     x4, x22
    add     x5, sp, #80
    mov     x6, #128
    bl      SYM(mako_trie_verify_proof)
    tbnz    x0, #63, .Lvap_ret
    cbz     x0, .Lvap_excl
    mov     x1, x0
    add     x0, sp, #80
    mov     x2, x20
    bl      SYM(mako_trie_decode_account_rlp)
    b       .Lvap_ret
.Lvap_excl:
    mov     x0, x20
    bl      SYM(mako_trie_set_empty_account)
    mov     x0, #MAKO_OK
.Lvap_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_trie_verify_account_proof

/* i64 mako_trie_verify_storage_proof(const u8 shash[32], MakoEthStorageProof *sp) -> OK|err. */
FN_BEGIN mako_trie_verify_storage_proof
    ldr     x9, [x1, #EP_STOR_PNODES]
    ldr     x10, [x1, #EP_STOR_PCOUNT]
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: key_be[32]; [sp,#80..#111]: key_hash[32]; [sp,#112..#175]: rlp_buf[64] */
    mov     x19, x0                  /* storage_hash */
    mov     x20, x1                  /* sp */
    mov     x21, x9                  /* proof_nodes */
    mov     x22, x10                 /* proof_count */
    add     x0, sp, #48
    add     x1, x20, #EP_STOR_KEY
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #80
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, #32
    mov     x3, x21
    mov     x4, x22
    add     x5, sp, #112
    mov     x6, #64
    bl      SYM(mako_trie_verify_proof)
    tbnz    x0, #63, .Lvsp_ret
    cbz     x0, .Lvsp_excl
    mov     x1, x0
    add     x0, sp, #112
    add     x2, x20, #EP_STOR_VAL
    bl      SYM(mako_trie_decode_storage_val)
    cbnz    x0, .Lvsp_ret
    mov     x9, #1
    str     x9, [x20, #EP_STOR_EXISTS]
    mov     x0, #MAKO_OK
    b       .Lvsp_ret
.Lvsp_excl:
    stp     xzr, xzr, [x20, #EP_STOR_VAL]
    stp     xzr, xzr, [x20, #(EP_STOR_VAL + 16)]
    str     xzr, [x20, #EP_STOR_EXISTS]
    mov     x0, #MAKO_OK
.Lvsp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_trie_verify_storage_proof

/* i64 mako_trie_verify_eth_proof(const u8 state_root[32], MakoEthAccountProof *ap,
 *                                MakoEthStorageProof *slots, u64 slot_count) -> MAKO_OK or err. */
FN_BEGIN mako_trie_verify_eth_proof
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x1                  /* ap */
    mov     x20, x2                  /* slots */
    mov     x21, x3                  /* slot_count */
    bl      SYM(mako_trie_verify_account_proof)
    cbnz    x0, .Lvep_ret
    add     x22, x19, #EP_ACC_SHASH  /* storage_hash ptr */
    mov     x23, #0                  /* i */
.Lvep_loop:
    cmp     x23, x21
    b.hs    .Lvep_ok
    mov     x0, x22
    add     x1, x20, x23, lsl #EP_STOR_SHIFT
    bl      SYM(mako_trie_verify_storage_proof)
    cbnz    x0, .Lvep_ret
    add     x23, x23, #1
    b       .Lvep_loop
.Lvep_ok:
    mov     x0, #MAKO_OK
.Lvep_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_verify_eth_proof

/* i64 mako_trie_gen_account_proof(MakoMpt *acct_mpt, MakoEthAccountProof *ap) -> count or err. */
FN_BEGIN mako_trie_gen_account_proof
    ldp     x9, x10, [x1, #EP_ACC_PNODES]     /* x9=pnodes, x10=max_nodes */
    ldp     x11, x12, [x1, #EP_ACC_ARENA]     /* x11=arena, x12=arena_cap */
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: addr_hash[32] */
    mov     x19, x0                  /* acct_mpt */
    mov     x20, x1                  /* ap */
    mov     x21, x9                  /* pnodes */
    mov     x22, x10                 /* max_nodes */
    mov     x23, x11                 /* arena */
    mov     x24, x12                 /* arena_cap */
    add     x0, sp, #64
    add     x1, x20, #EP_ACC_ADDR
    mov     x2, #20
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #32
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    mov     x6, x24
    bl      SYM(mako_trie_generate_proof)
    tbnz    x0, #63, .Lgap_ret
    str     x0, [x20, #EP_ACC_PCOUNT]
.Lgap_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_trie_gen_account_proof

/* i64 mako_trie_gen_storage_proof(MakoMpt *stor_mpt, MakoEthStorageProof *sp) -> count or err. */
FN_BEGIN mako_trie_gen_storage_proof
    ldp     x9, x10, [x1, #EP_STOR_PNODES]    /* x9=pnodes, x10=max_nodes */
    ldp     x11, x12, [x1, #EP_STOR_ARENA]    /* x11=arena, x12=arena_cap */
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: key_be[32]; [sp,#96..#127]: key_hash[32] */
    mov     x19, x0                  /* stor_mpt */
    mov     x20, x1                  /* sp */
    mov     x21, x9                  /* pnodes */
    mov     x22, x10                 /* max_nodes */
    mov     x23, x11                 /* arena */
    mov     x24, x12                 /* arena_cap */
    add     x0, sp, #64
    add     x1, x20, #EP_STOR_KEY
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #96
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #32
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    mov     x6, x24
    bl      SYM(mako_trie_generate_proof)
    tbnz    x0, #63, .Lgsp_ret
    str     x0, [x20, #EP_STOR_PCOUNT]
.Lgsp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_trie_gen_storage_proof

/* i64 mako_trie_gen_eth_proof(MakoMpt *acct_mpt, MakoMpt *stor_mpt, MakoEthAccountProof *ap,
 *                             MakoEthStorageProof *slots, u64 slot_count) -> MAKO_OK or err. */
FN_BEGIN mako_trie_gen_eth_proof
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                  /* stor_mpt */
    mov     x20, x3                  /* slots */
    mov     x21, x4                  /* slot_count */
    mov     x1, x2                   /* ap */
    bl      SYM(mako_trie_gen_account_proof)
    tbnz    x0, #63, .Lgep_ret
    mov     x22, #0                  /* i */
.Lgep_loop:
    cmp     x22, x21
    b.hs    .Lgep_ok
    mov     x0, x19
    add     x1, x20, x22, lsl #EP_STOR_SHIFT
    bl      SYM(mako_trie_gen_storage_proof)
    tbnz    x0, #63, .Lgep_ret
    add     x22, x22, #1
    b       .Lgep_loop
.Lgep_ok:
    mov     x0, #MAKO_OK
.Lgep_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_gen_eth_proof
