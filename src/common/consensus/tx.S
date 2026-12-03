/* OP Stack & Ethereum EIP-2718 transaction decoder in pure AArch64 assembly.
 * Supports Legacy (0x00), EIP-2930 (0x01), EIP-1559 (0x02), EIP-4844 (0x03),
 * EIP-7702 (0x04), and OP Stack Deposit (0x7e) with strict canonical RLP. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* i64 mako_tx_detect_type(const u8 *src, u64 len) -> tx_type or error. */
FN_BEGIN mako_tx_detect_type
    cbz     x1, .Ldt_syntax
    ldrb    w2, [x0, #0]
    cmp     w2, #0xc0
    b.hs    .Ldt_legacy
    cmp     w2, #MAKO_TX_EIP2930
    b.eq    .Ldt_typed
    cmp     w2, #MAKO_TX_EIP1559
    b.eq    .Ldt_typed
    cmp     w2, #MAKO_TX_EIP4844
    b.eq    .Ldt_typed
    cmp     w2, #MAKO_TX_EIP7702
    b.eq    .Ldt_typed
    cmp     w2, #MAKO_TX_DEPOSIT
    b.eq    .Ldt_typed
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
.Ldt_legacy:
    mov     x0, #MAKO_TX_LEGACY
    ret
.Ldt_typed:
    mov     x0, x2
    ret
.Ldt_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
FN_END mako_tx_detect_type

/* i64 mako_tx_decode_bool(u64 *out_bool, Slice *cur) -> MAKO_OK or err.
 * Accepts canonical RLP 0 (0x80) or 1 (0x01); rejects >1 with MAKO_ERR_RLP_CANON. */
FN_BEGIN mako_tx_decode_bool
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* tmp u64 at [sp,#32] */
    add     x0, sp, #32
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ldb_err
    ldr     x2, [sp, #32]
    cmp     x2, #1
    b.hi    .Ldb_canon
    mov     x3, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x2, [x3, #0]
    mov     x0, #MAKO_OK
    ret
.Ldb_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
.Ldb_err:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_tx_decode_bool

/* i64 mako_tx_decode_opt_addr(u8 out_addr[20], u64 *out_has, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_tx_decode_opt_addr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* out_addr */
    mov     x20, x1                 /* out_has */
    /* sl[16] at [sp,#32..#47] */
    add     x0, sp, #32
    mov     x1, x2
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Ldoa_err
    ldp     x2, x3, [sp, #32]       /* sl.ptr, sl.len */
    cbz     x3, .Ldoa_none
    cmp     x3, #ADDR_SIZE
    b.ne    .Ldoa_syntax
    mov     x0, x19
    mov     x1, x2
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x4, #1
    str     x4, [x20, #0]
    mov     x0, #MAKO_OK
    b       .Ldoa_err
.Ldoa_none:
    stp     xzr, xzr, [x19, #0]
    str     wzr, [x19, #16]
    str     xzr, [x20, #0]
    mov     x0, #MAKO_OK
    b       .Ldoa_err
.Ldoa_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Ldoa_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_tx_decode_opt_addr

/* i64 mako_tx_decode_sig(MakoTx *tx, Slice *cur, u64 is_legacy) -> MAKO_OK or err. */
FN_BEGIN mako_tx_decode_sig
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* tx */
    mov     x20, x1                 /* cur */
    mov     x21, x2                 /* is_legacy */

    cbnz    x21, .Ldsig_legacy
    add     x0, x19, #TX_V
    mov     x1, x20
    bl      SYM(mako_tx_decode_bool)
    cbnz    x0, .Ldsig_err
    b       .Ldsig_rs

.Ldsig_legacy:
    add     x0, x19, #TX_V
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ldsig_err
    ldr     x2, [x19, #TX_V]
    cmp     x2, #27
    b.eq    .Ldsig_rs
    cmp     x2, #28
    b.eq    .Ldsig_rs
    cmp     x2, #35
    b.lo    .Ldsig_inv
    sub     x3, x2, #35
    lsr     x3, x3, #1              /* EIP-155 chain_id = (v - 35) / 2 */
    str     x3, [x19, #TX_CHAIN_ID]
    ldr     x4, [x19, #TX_FLAGS]
    orr     x4, x4, #TX_FLAGS_HAS_CHAIN_ID
    str     x4, [x19, #TX_FLAGS]

.Ldsig_rs:
    add     x0, x19, #TX_SIG_R
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Ldsig_err
    add     x0, x19, #TX_SIG_S
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u256)
    b       .Ldsig_err

.Ldsig_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldsig_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_tx_decode_sig

/* i64 mako_tx_decode_1559_prefix(MakoTx *tx, Slice *cur, u64 require_to) -> MAKO_OK or err.
 * Decodes [chain_id, nonce, max_prio, max_fee, gas_limit, to, value, input, access_list]. */
FN_BEGIN mako_tx_decode_1559_prefix
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* tx */
    mov     x20, x1                 /* cur */
    mov     x21, x2                 /* require_to */
    /* has_to at [sp,#48] */

    add     x0, x19, #TX_CHAIN_ID
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ld1559p_err
    ldr     x2, [x19, #TX_FLAGS]
    orr     x2, x2, #TX_FLAGS_HAS_CHAIN_ID
    str     x2, [x19, #TX_FLAGS]

    add     x0, x19, #TX_NONCE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ld1559p_err

    add     x0, x19, #TX_MAX_PRIO_FEE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ld1559p_err

    add     x0, x19, #TX_MAX_FEE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ld1559p_err

    add     x0, x19, #TX_GAS_LIMIT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ld1559p_err

    cbnz    x21, .Ld1559p_req_to
    add     x0, x19, #TX_TO
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_tx_decode_opt_addr)
    cbnz    x0, .Ld1559p_err
    ldr     x2, [sp, #48]
    cbz     x2, .Ld1559p_val
    ldr     x3, [x19, #TX_FLAGS]
    orr     x3, x3, #TX_FLAGS_HAS_TO
    str     x3, [x19, #TX_FLAGS]
    b       .Ld1559p_val

.Ld1559p_req_to:
    add     x0, x19, #TX_TO
    mov     x1, x20
    bl      SYM(mako_rlp_decode_addr)
    cbnz    x0, .Ld1559p_err
    ldr     x3, [x19, #TX_FLAGS]
    orr     x3, x3, #TX_FLAGS_HAS_TO
    str     x3, [x19, #TX_FLAGS]

.Ld1559p_val:
    add     x0, x19, #TX_VALUE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Ld1559p_err

    add     x0, x19, #TX_INPUT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Ld1559p_err

    add     x0, x19, #TX_ACCESS_LIST
    mov     x1, x20
    bl      SYM(mako_rlp_decode_list)
.Ld1559p_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_tx_decode_1559_prefix

/* i64 mako_tx_decode_legacy(MakoTx *tx, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_tx_decode_legacy
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* has_to at [sp,#32] */

    add     x0, x19, #TX_NONCE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ldleg_err

    add     x0, x19, #TX_MAX_FEE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ldleg_err

    add     x0, x19, #TX_GAS_LIMIT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ldleg_err

    add     x0, x19, #TX_TO
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_tx_decode_opt_addr)
    cbnz    x0, .Ldleg_err
    ldr     x2, [sp, #32]
    cbz     x2, .Ldleg_val
    ldr     x3, [x19, #TX_FLAGS]
    orr     x3, x3, #TX_FLAGS_HAS_TO
    str     x3, [x19, #TX_FLAGS]

.Ldleg_val:
    add     x0, x19, #TX_VALUE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Ldleg_err

    add     x0, x19, #TX_INPUT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Ldleg_err

    mov     x0, x19
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_tx_decode_sig)
    cbnz    x0, .Ldleg_err

    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
.Ldleg_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_tx_decode_legacy

/* i64 mako_tx_decode_eip2930(MakoTx *tx, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_tx_decode_eip2930
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    add     x0, x19, #TX_CHAIN_ID
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ld2930_err
    ldr     x2, [x19, #TX_FLAGS]
    orr     x2, x2, #TX_FLAGS_HAS_CHAIN_ID
    str     x2, [x19, #TX_FLAGS]

    add     x0, x19, #TX_NONCE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ld2930_err

    add     x0, x19, #TX_MAX_FEE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ld2930_err

    add     x0, x19, #TX_GAS_LIMIT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ld2930_err

    add     x0, x19, #TX_TO
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_tx_decode_opt_addr)
    cbnz    x0, .Ld2930_err
    ldr     x2, [sp, #32]
    cbz     x2, .Ld2930_val
    ldr     x3, [x19, #TX_FLAGS]
    orr     x3, x3, #TX_FLAGS_HAS_TO
    str     x3, [x19, #TX_FLAGS]

.Ld2930_val:
    add     x0, x19, #TX_VALUE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Ld2930_err

    add     x0, x19, #TX_INPUT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Ld2930_err

    add     x0, x19, #TX_ACCESS_LIST
    mov     x1, x20
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Ld2930_err

    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    bl      SYM(mako_tx_decode_sig)
    cbnz    x0, .Ld2930_err

    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
.Ld2930_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_tx_decode_eip2930

/* i64 mako_tx_decode_eip1559(MakoTx *tx, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_tx_decode_eip1559
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    mov     x2, #0                  /* to is optional (CREATE allowed) */
    bl      SYM(mako_tx_decode_1559_prefix)
    cbnz    x0, .Ld1559_err
    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    bl      SYM(mako_tx_decode_sig)
    cbnz    x0, .Ld1559_err
    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
.Ld1559_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_decode_eip1559

/* i64 mako_tx_decode_eip4844(MakoTx *tx, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_tx_decode_eip4844
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    mov     x2, #1                  /* EIP-4844 forbids CREATE (to must be 20B) */
    bl      SYM(mako_tx_decode_1559_prefix)
    cbnz    x0, .Ld4844_err
    add     x0, x19, #TX_MAX_BLOB_FEE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ld4844_err
    add     x0, x19, #TX_BLOB_HASHES
    mov     x1, x20
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Ld4844_err
    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    bl      SYM(mako_tx_decode_sig)
    cbnz    x0, .Ld4844_err
    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
.Ld4844_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_decode_eip4844

/* i64 mako_tx_decode_eip7702(MakoTx *tx, Slice *cur) -> MAKO_OK or err. */
FN_BEGIN mako_tx_decode_eip7702
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    mov     x2, #1                  /* EIP-7702 forbids CREATE (to must be 20B) */
    bl      SYM(mako_tx_decode_1559_prefix)
    cbnz    x0, .Ld7702_err
    add     x0, x19, #TX_AUTH_LIST
    mov     x1, x20
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Ld7702_err
    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    bl      SYM(mako_tx_decode_sig)
    cbnz    x0, .Ld7702_err
    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
.Ld7702_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_decode_eip7702

/* i64 mako_tx_decode_deposit(MakoTx *tx, Slice *cur) -> MAKO_OK or err.
 * OP Stack 0x7e: [source_hash, from, to, mint, value, gas_limit, is_system_tx, input]. */
FN_BEGIN mako_tx_decode_deposit
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* tmp_u256[32] at [sp,#32..#63], flag_tmp at [sp,#64] */

    add     x0, x19, #TX_SOURCE_HASH
    mov     x1, x20
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lddep_err

    add     x0, x19, #TX_FROM
    mov     x1, x20
    bl      SYM(mako_rlp_decode_addr)
    cbnz    x0, .Lddep_err

    add     x0, x19, #TX_TO
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_tx_decode_opt_addr)
    cbnz    x0, .Lddep_err
    ldr     x2, [sp, #64]
    cbz     x2, .Lddep_mint
    ldr     x3, [x19, #TX_FLAGS]
    orr     x3, x3, #TX_FLAGS_HAS_TO
    str     x3, [x19, #TX_FLAGS]

.Lddep_mint:
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Lddep_err
    ldp     x2, x3, [sp, #48]       /* upper 128 bits must be 0 (mint is u128) */
    orr     x2, x2, x3
    cbnz    x2, .Lddep_ovf
    ldp     x2, x3, [sp, #32]
    stp     x2, x3, [x19, #TX_MINT_LO]

    add     x0, x19, #TX_VALUE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Lddep_err

    add     x0, x19, #TX_GAS_LIMIT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lddep_err

    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_tx_decode_bool)
    cbnz    x0, .Lddep_err
    ldr     x2, [sp, #64]
    cbz     x2, .Lddep_inp
    ldr     x3, [x19, #TX_FLAGS]
    orr     x3, x3, #TX_FLAGS_IS_SYSTEM_TX
    str     x3, [x19, #TX_FLAGS]

.Lddep_inp:
    add     x0, x19, #TX_INPUT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lddep_err

    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
    b       .Lddep_err

.Lddep_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lddep_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_tx_decode_deposit

/* i64 mako_tx_decode(MakoTx *tx, const u8 *src, u64 len) -> MAKO_OK or err.
 * Decodes EIP-2718 envelope (Legacy/2930/1559/4844/7702/Deposit) & computes tx_hash. */
FN_BEGIN mako_tx_decode
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* tx */
    mov     x20, x1                 /* src */
    mov     x21, x2                 /* len */
    /* outer_cur[16] at [sp,#48], list_cur[16] at [sp,#64] */

    mov     x0, x19
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)

    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_tx_detect_type)
    tbnz    x0, #63, .Ltxd_err
    mov     x22, x0                 /* tx_type */
    str     x22, [x19, #TX_TYPE]

    cbz     x22, .Ltxd_leg_cur
    add     x2, x20, #1
    sub     x3, x21, #1
    stp     x2, x3, [sp, #48]
    b       .Ltxd_list
.Ltxd_leg_cur:
    stp     x20, x21, [sp, #48]

.Ltxd_list:
    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Ltxd_err
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Ltxd_err

    mov     x0, x19
    add     x1, sp, #64
    cbz     x22, .Ltxd_do_leg
    cmp     x22, #MAKO_TX_EIP2930
    b.eq    .Ltxd_do_2930
    cmp     x22, #MAKO_TX_EIP1559
    b.eq    .Ltxd_do_1559
    cmp     x22, #MAKO_TX_EIP4844
    b.eq    .Ltxd_do_4844
    cmp     x22, #MAKO_TX_EIP7702
    b.eq    .Ltxd_do_7702
    bl      SYM(mako_tx_decode_deposit)
    b       .Ltxd_hash
.Ltxd_do_leg:
    bl      SYM(mako_tx_decode_legacy)
    b       .Ltxd_hash
.Ltxd_do_2930:
    bl      SYM(mako_tx_decode_eip2930)
    b       .Ltxd_hash
.Ltxd_do_1559:
    bl      SYM(mako_tx_decode_eip1559)
    b       .Ltxd_hash
.Ltxd_do_4844:
    bl      SYM(mako_tx_decode_eip4844)
    b       .Ltxd_hash
.Ltxd_do_7702:
    bl      SYM(mako_tx_decode_eip7702)

.Ltxd_hash:
    cbnz    x0, .Ltxd_err
    add     x0, x19, #TX_HASH
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
.Ltxd_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_tx_decode
