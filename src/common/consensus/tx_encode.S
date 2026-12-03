/* OP Stack & Ethereum EIP-2718 canonical transaction encoder in pure AArch64 assembly.
 * Uses a zero-allocation Slice writer cursor { ptr, rem } shared across consensus codecs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* i64 mako_rlp_w_u64(Slice *w, u64 val) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rlp_w_u64
    ldp     x3, x4, [x0, #SLICE_PTR]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x2, x1
    mov     x0, x3
    mov     x1, x4
    bl      SYM(mako_rlp_encode_u64)
    tbnz    x0, #63, .Lwu64_err
    add     x20, x20, x0
    sub     x21, x21, x0
    mov     x2, x19
    mov     x3, x20
    mov     x4, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x3, x4, [x2, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lwu64_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rlp_w_u64

/* i64 mako_rlp_w_u256(Slice *w, const U256 *val) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rlp_w_u256
    ldp     x3, x4, [x0, #SLICE_PTR]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x2, x1
    mov     x0, x3
    mov     x1, x4
    bl      SYM(mako_rlp_encode_u256)
    tbnz    x0, #63, .Lwu256_err
    add     x20, x20, x0
    sub     x21, x21, x0
    mov     x2, x19
    mov     x3, x20
    mov     x4, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x3, x4, [x2, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lwu256_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rlp_w_u256

/* i64 mako_rlp_w_addr(Slice *w, const u8 addr[20]) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rlp_w_addr
    ldp     x3, x4, [x0, #SLICE_PTR]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x2, x1
    mov     x0, x3
    mov     x1, x4
    bl      SYM(mako_rlp_encode_addr)
    tbnz    x0, #63, .Lwaddr_err
    add     x20, x20, x0
    sub     x21, x21, x0
    mov     x2, x19
    mov     x3, x20
    mov     x4, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x3, x4, [x2, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lwaddr_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rlp_w_addr

/* i64 mako_rlp_w_opt_addr(Slice *w, const u8 addr[20], u64 has_to) -> MAKO_OK or err. */
FN_BEGIN mako_rlp_w_opt_addr
    cbnz    x2, .Lwoa_some
    ldp     x3, x4, [x0, #SLICE_PTR]
    cbz     x4, .Lwoa_bounds
    mov     w5, #0x80
    strb    w5, [x3, #0]
    add     x3, x3, #1
    sub     x4, x4, #1
    stp     x3, x4, [x0, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lwoa_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lwoa_some:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_rlp_w_addr)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_rlp_w_opt_addr

/* i64 mako_rlp_w_b256(Slice *w, const u8 hash[32]) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rlp_w_b256
    ldp     x3, x4, [x0, #SLICE_PTR]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x2, x1
    mov     x0, x3
    mov     x1, x4
    bl      SYM(mako_rlp_encode_b256)
    tbnz    x0, #63, .Lwb256_err
    add     x20, x20, x0
    sub     x21, x21, x0
    mov     x2, x19
    mov     x3, x20
    mov     x4, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x3, x4, [x2, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lwb256_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rlp_w_b256

/* i64 mako_rlp_w_bytes(Slice *w, const u8 *src, u64 len) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rlp_w_bytes
    ldp     x4, x5, [x0, #SLICE_PTR]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x4
    mov     x21, x5
    mov     x3, x2
    mov     x2, x1
    mov     x0, x4
    mov     x1, x5
    bl      SYM(mako_rlp_encode_bytes)
    tbnz    x0, #63, .Lwb_err
    add     x20, x20, x0
    sub     x21, x21, x0
    mov     x2, x19
    mov     x3, x20
    mov     x4, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x3, x4, [x2, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lwb_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rlp_w_bytes

/* i64 mako_rlp_w_list(Slice *w, const u8 *pay, u64 len) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rlp_w_list
    ldp     x4, x5, [x0, #SLICE_PTR]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x4
    mov     x21, x5
    mov     x3, x2
    mov     x2, x1
    mov     x0, x4
    mov     x1, x5
    bl      SYM(mako_rlp_encode_list)
    tbnz    x0, #63, .Lwl_err
    add     x20, x20, x0
    sub     x21, x21, x0
    mov     x2, x19
    mov     x3, x20
    mov     x4, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x3, x4, [x2, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lwl_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rlp_w_list

/* i64 mako_tx_encode_sig(Slice *w, const MakoTx *tx) -> MAKO_OK or err. */
FN_BEGIN mako_tx_encode_sig
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    ldr     x1, [x20, #TX_V]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lesig_err
    mov     x0, x19
    add     x1, x20, #TX_SIG_R
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Lesig_err
    mov     x0, x19
    add     x1, x20, #TX_SIG_S
    bl      SYM(mako_rlp_w_u256)
.Lesig_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_encode_sig

/* i64 mako_tx_encode_1559_prefix(Slice *w, const MakoTx *tx) -> MAKO_OK or err. */
FN_BEGIN mako_tx_encode_1559_prefix
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    ldr     x1, [x20, #TX_CHAIN_ID]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Le1559p_err
    mov     x0, x19
    ldr     x1, [x20, #TX_NONCE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Le1559p_err
    mov     x0, x19
    ldr     x1, [x20, #TX_MAX_PRIO_FEE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Le1559p_err
    mov     x0, x19
    ldr     x1, [x20, #TX_MAX_FEE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Le1559p_err
    mov     x0, x19
    ldr     x1, [x20, #TX_GAS_LIMIT]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Le1559p_err
    mov     x0, x19
    add     x1, x20, #TX_TO
    ldr     x2, [x20, #TX_FLAGS]
    and     x2, x2, #TX_FLAGS_HAS_TO
    bl      SYM(mako_rlp_w_opt_addr)
    cbnz    x0, .Le1559p_err
    mov     x0, x19
    add     x1, x20, #TX_VALUE
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Le1559p_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_INPUT]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Le1559p_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_ACCESS_LIST]
    bl      SYM(mako_rlp_w_list)
.Le1559p_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_encode_1559_prefix

/* i64 mako_tx_encode_legacy_fields(Slice *w, const MakoTx *tx) -> MAKO_OK or err. */
FN_BEGIN mako_tx_encode_legacy_fields
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    ldr     x1, [x20, #TX_NONCE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Leleg_err
    mov     x0, x19
    ldr     x1, [x20, #TX_MAX_FEE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Leleg_err
    mov     x0, x19
    ldr     x1, [x20, #TX_GAS_LIMIT]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Leleg_err
    mov     x0, x19
    add     x1, x20, #TX_TO
    ldr     x2, [x20, #TX_FLAGS]
    and     x2, x2, #TX_FLAGS_HAS_TO
    bl      SYM(mako_rlp_w_opt_addr)
    cbnz    x0, .Leleg_err
    mov     x0, x19
    add     x1, x20, #TX_VALUE
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Leleg_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_INPUT]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Leleg_err
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_tx_encode_sig)
.Leleg_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_encode_legacy_fields

/* i64 mako_tx_encode_eip2930_fields(Slice *w, const MakoTx *tx) -> MAKO_OK or err. */
FN_BEGIN mako_tx_encode_eip2930_fields
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    ldr     x1, [x20, #TX_CHAIN_ID]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Le2930_err
    mov     x0, x19
    ldr     x1, [x20, #TX_NONCE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Le2930_err
    mov     x0, x19
    ldr     x1, [x20, #TX_MAX_FEE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Le2930_err
    mov     x0, x19
    ldr     x1, [x20, #TX_GAS_LIMIT]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Le2930_err
    mov     x0, x19
    add     x1, x20, #TX_TO
    ldr     x2, [x20, #TX_FLAGS]
    and     x2, x2, #TX_FLAGS_HAS_TO
    bl      SYM(mako_rlp_w_opt_addr)
    cbnz    x0, .Le2930_err
    mov     x0, x19
    add     x1, x20, #TX_VALUE
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Le2930_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_INPUT]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Le2930_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_ACCESS_LIST]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Le2930_err
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_tx_encode_sig)
.Le2930_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_encode_eip2930_fields

/* i64 mako_tx_encode_eip1559_fields(Slice *w, const MakoTx *tx) -> MAKO_OK or err. */
FN_BEGIN mako_tx_encode_eip1559_fields
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_tx_encode_1559_prefix)
    cbnz    x0, .Le1559_err
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_tx_encode_sig)
.Le1559_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_encode_eip1559_fields

/* i64 mako_tx_encode_eip4844_fields(Slice *w, const MakoTx *tx) -> MAKO_OK or err. */
FN_BEGIN mako_tx_encode_eip4844_fields
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_tx_encode_1559_prefix)
    cbnz    x0, .Le4844_err
    mov     x0, x19
    ldr     x1, [x20, #TX_MAX_BLOB_FEE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Le4844_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_BLOB_HASHES]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Le4844_err
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_tx_encode_sig)
.Le4844_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_encode_eip4844_fields

/* i64 mako_tx_encode_eip7702_fields(Slice *w, const MakoTx *tx) -> MAKO_OK or err. */
FN_BEGIN mako_tx_encode_eip7702_fields
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_tx_encode_1559_prefix)
    cbnz    x0, .Le7702_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_AUTH_LIST]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Le7702_err
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_tx_encode_sig)
.Le7702_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_tx_encode_eip7702_fields

/* i64 mako_tx_encode_deposit_fields(Slice *w, const MakoTx *tx) -> MAKO_OK or err. */
FN_BEGIN mako_tx_encode_deposit_fields
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* mint_u256[32] at [sp,#32..#63] */

    add     x1, x20, #TX_SOURCE_HASH
    bl      SYM(mako_rlp_w_b256)
    cbnz    x0, .Ledep_err
    mov     x0, x19
    add     x1, x20, #TX_FROM
    bl      SYM(mako_rlp_w_addr)
    cbnz    x0, .Ledep_err
    mov     x0, x19
    add     x1, x20, #TX_TO
    ldr     x2, [x20, #TX_FLAGS]
    and     x2, x2, #TX_FLAGS_HAS_TO
    bl      SYM(mako_rlp_w_opt_addr)
    cbnz    x0, .Ledep_err
    ldp     x2, x3, [x20, #TX_MINT_LO]
    stp     x2, x3, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Ledep_err
    mov     x0, x19
    add     x1, x20, #TX_VALUE
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Ledep_err
    mov     x0, x19
    ldr     x1, [x20, #TX_GAS_LIMIT]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Ledep_err
    mov     x0, x19
    ldr     x1, [x20, #TX_FLAGS]
    lsr     x1, x1, #2
    and     x1, x1, #1
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Ledep_err
    mov     x0, x19
    ldp     x1, x2, [x20, #TX_INPUT]
    bl      SYM(mako_rlp_w_bytes)
.Ledep_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_tx_encode_deposit_fields

/* i64 mako_tx_encode_fields_dispatch(Slice *w, const MakoTx *tx, u64 tx_type) -> 0 or err. */
FN_BEGIN mako_tx_encode_fields_dispatch
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x2, .Ltxd_e_leg
    cmp     x2, #MAKO_TX_EIP2930
    b.eq    .Ltxd_e_2930
    cmp     x2, #MAKO_TX_EIP1559
    b.eq    .Ltxd_e_1559
    cmp     x2, #MAKO_TX_EIP4844
    b.eq    .Ltxd_e_4844
    cmp     x2, #MAKO_TX_EIP7702
    b.eq    .Ltxd_e_7702
    cmp     x2, #MAKO_TX_DEPOSIT
    b.eq    .Ltxd_e_dep
    mov     x0, #MAKO_ERR_UNSUPPORTED
    b       .Ltxd_e_done
.Ltxd_e_leg:
    bl      SYM(mako_tx_encode_legacy_fields)
    b       .Ltxd_e_done
.Ltxd_e_2930:
    bl      SYM(mako_tx_encode_eip2930_fields)
    b       .Ltxd_e_done
.Ltxd_e_1559:
    bl      SYM(mako_tx_encode_eip1559_fields)
    b       .Ltxd_e_done
.Ltxd_e_4844:
    bl      SYM(mako_tx_encode_eip4844_fields)
    b       .Ltxd_e_done
.Ltxd_e_7702:
    bl      SYM(mako_tx_encode_eip7702_fields)
    b       .Ltxd_e_done
.Ltxd_e_dep:
    bl      SYM(mako_tx_encode_deposit_fields)
.Ltxd_e_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_tx_encode_fields_dispatch

/* i64 mako_tx_encode(u8 *dst, u64 cap, const MakoTx *tx, u8 *scratch, u64 scratch_cap).
 * Encodes canonical EIP-2718 transaction bytes into dst using caller-owned scratch. */
FN_BEGIN mako_tx_encode
    ldr     x5, [x2, #TX_TYPE]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* dst */
    mov     x20, x1                 /* cap */
    mov     x21, x3                 /* scratch */
    mov     x22, x4                 /* scratch_cap */
    mov     x23, x5                 /* tx_type */
    /* writer cursor w[16] at [sp,#64..#79] */
    stp     x21, x22, [sp, #64]

    add     x0, sp, #64
    mov     x1, x2                  /* tx */
    mov     x2, x23
    bl      SYM(mako_tx_encode_fields_dispatch)
    cbnz    x0, .Ltxe_ret

    ldr     x24, [sp, #72]          /* w.rem */
    sub     x24, x22, x24           /* fields_len = scratch_cap - w.rem */
    cbz     x23, .Ltxe_wrap_leg
    cbz     x20, .Ltxe_bounds
    strb    w23, [x19, #0]
    add     x0, x19, #1
    sub     x1, x20, #1
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_rlp_encode_list)
    tbnz    x0, #63, .Ltxe_ret
    add     x0, x0, #1
    b       .Ltxe_ret
.Ltxe_wrap_leg:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_rlp_encode_list)
    b       .Ltxe_ret
.Ltxe_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Ltxe_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_tx_encode
