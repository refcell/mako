/* OP Stack deposit source_hash (domains 0..3) and Ethereum/OP Stack EIP-155/2930/1559/
 * 4844/7702 transaction & authorization signing digests in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* void mako_source_hash_domain(u8 out[32], u64 domain_id, const u8 id_hash[32]).
 * Computes keccak256([0u8; 24] || be64(domain_id) || id_hash[0..31]). */
FN_BEGIN mako_source_hash_domain
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    rev     x7, x1
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    /* domain_input[64] at [sp,#32..#95] */
    stp     xzr, xzr, [sp, #32]
    stp     xzr, x7, [sp, #48]
    stp     x3, x4, [sp, #64]
    stp     x5, x6, [sp, #80]
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_source_hash_domain

/* void mako_source_hash_user(u8 out[32], const u8 l1_block_hash[32], u64 log_index).
 * Domain 0 (UserDepositSource): keccak256(0_u256 || keccak256(l1_hash || log_index_u256)). */
FN_BEGIN mako_source_hash_user
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    rev     x7, x2
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* id_hash[32]=[sp,#32..#63], input[64]=[sp,#64..#127] */
    stp     x3, x4, [sp, #64]
    stp     x5, x6, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, x7, [sp, #112]
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #64
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, #0
    add     x2, sp, #32
    bl      SYM(mako_source_hash_domain)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_source_hash_user

/* void mako_source_hash_l1_info(u8 out[32], const u8 l1_block_hash[32], u64 seq_number).
 * Domain 1 (L1InfoDepositSource): keccak256(1_u256 || keccak256(l1_hash || seq_u256)). */
FN_BEGIN mako_source_hash_l1_info
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    rev     x7, x2
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    stp     x3, x4, [sp, #64]
    stp     x5, x6, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, x7, [sp, #112]
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #64
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, #1
    add     x2, sp, #32
    bl      SYM(mako_source_hash_domain)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_source_hash_l1_info

/* void mako_source_hash_upgrade(u8 out[32], const u8 *intent, u64 intent_len).
 * Domain 2 (UpgradeDepositSource): keccak256(2_u256 || keccak256(intent)). */
FN_BEGIN mako_source_hash_upgrade
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* id_hash[32] at [sp,#32..#63] */
    add     x0, sp, #32
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, #2
    add     x2, sp, #32
    bl      SYM(mako_source_hash_domain)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_source_hash_upgrade

/* void mako_source_hash_base_time(u8 out[32], u64 block_number).
 * Domain 3 (BaseTimeDepositSource): keccak256(3_u256 || keccak256(block_number_u256)). */
FN_BEGIN mako_source_hash_base_time
    rev     x7, x1
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* id_hash[32]=[sp,#32..#63], input[32]=[sp,#64..#95] */
    stp     xzr, xzr, [sp, #64]
    stp     xzr, x7, [sp, #80]
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, #3
    add     x2, sp, #32
    bl      SYM(mako_source_hash_domain)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_source_hash_base_time

/* i64 mako_tx_signing_legacy_fields(Slice *w, const MakoTx *tx) -> MAKO_OK or err.
 * Encodes [nonce, gas_price, gas_limit, to, value, input] (+ [chain_id, 0, 0] if EIP-155). */
FN_BEGIN mako_tx_signing_legacy_fields
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    ldr     x1, [x20, #TX_NONCE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lsl_err
    mov     x0, x19
    ldr     x1, [x20, #TX_MAX_FEE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lsl_err
    mov     x0, x19
    ldr     x1, [x20, #TX_GAS_LIMIT]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lsl_err
    mov     x0, x19
    add     x1, x20, #TX_TO
    ldr     x2, [x20, #TX_FLAGS]
    and     x2, x2, #TX_FLAGS_HAS_TO
    bl      SYM(mako_rlp_w_opt_addr)
    cbnz    x0, .Lsl_err
    mov     x0, x19
    add     x1, x20, #TX_VALUE
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Lsl_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_INPUT]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Lsl_err

    ldr     x2, [x20, #TX_FLAGS]
    tbz     x2, #1, .Lsl_ok         /* TX_FLAGS_HAS_CHAIN_ID == 0 -> pre-EIP-155 */
    mov     x0, x19
    ldr     x1, [x20, #TX_CHAIN_ID]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lsl_err
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lsl_err
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_rlp_w_u64)
    b       .Lsl_err
.Lsl_ok:
    mov     x0, #MAKO_OK
.Lsl_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_signing_legacy_fields

/* i64 mako_tx_signing_eip2930_fields(Slice *w, const MakoTx *tx) -> MAKO_OK or err. */
FN_BEGIN mako_tx_signing_eip2930_fields
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    ldr     x1, [x20, #TX_CHAIN_ID]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Ls2930_err
    mov     x0, x19
    ldr     x1, [x20, #TX_NONCE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Ls2930_err
    mov     x0, x19
    ldr     x1, [x20, #TX_MAX_FEE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Ls2930_err
    mov     x0, x19
    ldr     x1, [x20, #TX_GAS_LIMIT]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Ls2930_err
    mov     x0, x19
    add     x1, x20, #TX_TO
    ldr     x2, [x20, #TX_FLAGS]
    and     x2, x2, #TX_FLAGS_HAS_TO
    bl      SYM(mako_rlp_w_opt_addr)
    cbnz    x0, .Ls2930_err
    mov     x0, x19
    add     x1, x20, #TX_VALUE
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Ls2930_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_INPUT]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Ls2930_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_ACCESS_LIST]
    bl      SYM(mako_rlp_w_list)
.Ls2930_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_signing_eip2930_fields

/* i64 mako_tx_signing_dispatch(Slice *w, const MakoTx *tx, u64 tx_type) -> 0 or err. */
FN_BEGIN mako_tx_signing_dispatch
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    cbz     x2, .Lsd_leg
    cmp     x2, #MAKO_TX_EIP2930
    b.eq    .Lsd_2930
    cmp     x2, #MAKO_TX_EIP1559
    b.eq    .Lsd_1559
    cmp     x2, #MAKO_TX_EIP4844
    b.eq    .Lsd_4844
    cmp     x2, #MAKO_TX_EIP7702
    b.eq    .Lsd_7702
    mov     x0, #MAKO_ERR_UNSUPPORTED
    b       .Lsd_ret
.Lsd_leg:
    bl      SYM(mako_tx_signing_legacy_fields)
    b       .Lsd_ret
.Lsd_2930:
    bl      SYM(mako_tx_signing_eip2930_fields)
    b       .Lsd_ret
.Lsd_1559:
    bl      SYM(mako_tx_encode_1559_prefix)
    b       .Lsd_ret
.Lsd_4844:
    bl      SYM(mako_tx_encode_1559_prefix)
    cbnz    x0, .Lsd_ret
    mov     x0, x19
    ldr     x1, [x20, #TX_MAX_BLOB_FEE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lsd_ret
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_BLOB_HASHES]
    bl      SYM(mako_rlp_w_list)
    b       .Lsd_ret
.Lsd_7702:
    bl      SYM(mako_tx_encode_1559_prefix)
    cbnz    x0, .Lsd_ret
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_AUTH_LIST]
    bl      SYM(mako_rlp_w_list)
.Lsd_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_signing_dispatch

/* i64 mako_tx_signing_hash(u8 out_hash[32], const MakoTx *tx,
 *                          u8 *fbuf, u64 fcap, u8 *rbuf, u64 rcap) -> MAKO_OK or err. */
FN_BEGIN mako_tx_signing_hash
    ldr     x6, [x1, #TX_TYPE]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                 /* out_hash */
    mov     x20, x2                 /* fbuf */
    mov     x21, x3                 /* fcap */
    mov     x22, x4                 /* rbuf */
    mov     x23, x5                 /* rcap */
    mov     x24, x6                 /* tx_type */
    /* w[16] at [sp,#80..#95] */
    stp     x20, x21, [sp, #80]

    add     x0, sp, #80
    mov     x2, x24
    bl      SYM(mako_tx_signing_dispatch)
    cbnz    x0, .Lsh_ret

    ldr     x25, [sp, #88]          /* w.rem */
    sub     x25, x21, x25           /* fields_len */
    cbz     x24, .Lsh_leg
    cbz     x23, .Lsh_bounds
    strb    w24, [x22, #0]
    add     x0, x22, #1
    sub     x1, x23, #1
    mov     x2, x20
    mov     x3, x25
    bl      SYM(mako_rlp_encode_list)
    tbnz    x0, #63, .Lsh_ret
    add     x2, x0, #1
    b       .Lsh_hash
.Lsh_leg:
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    mov     x3, x25
    bl      SYM(mako_rlp_encode_list)
    tbnz    x0, #63, .Lsh_ret
    mov     x2, x0
.Lsh_hash:
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    b       .Lsh_ret
.Lsh_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lsh_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_tx_signing_hash

/* i64 mako_auth_signing_hash(u8 out_hash[32], const U256 *chain_id,
 *                            const u8 addr[20], u64 nonce) -> MAKO_OK or err.
 * EIP-7702 authorization signing digest: keccak256(0x05 || rlp([chain_id, addr, nonce])). */
FN_BEGIN mako_auth_signing_hash
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out_hash */
    mov     x20, x1                 /* chain_id */
    mov     x21, x2                 /* addr */
    mov     x22, x3                 /* nonce */
    /* w[16]=[sp,#48], fbuf[80]=[sp,#64..#143], rbuf[80]=[sp,#144..#223] */
    add     x0, sp, #64
    mov     x1, #80
    stp     x0, x1, [sp, #48]

    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Lash_ret
    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_rlp_w_addr)
    cbnz    x0, .Lash_ret
    add     x0, sp, #48
    mov     x1, x22
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lash_ret

    ldr     x3, [sp, #56]
    mov     x4, #80
    sub     x3, x4, x3              /* flen */
    mov     w5, #0x05               /* EIP-7702 MAGIC */
    strb    w5, [sp, #144]
    add     x0, sp, #145
    mov     x1, #79
    add     x2, sp, #64
    bl      SYM(mako_rlp_encode_list)
    tbnz    x0, #63, .Lash_ret
    add     x2, x0, #1
    mov     x0, x19
    add     x1, sp, #144
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
.Lash_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_auth_signing_hash
