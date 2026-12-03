/* EIP-7702 delegation designator (0xef0100 || address) resolution, EIP-7623/7702
 * intrinsic gas, and OP-Stack deposit tx (0x7E) / system call execution hooks. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* u64 mako_evm_eip7702_parse(const u8 *code, u64 code_len, u8 target_out[20]) -> 0 or 1.
 * Returns 1 and extracts target_out iff code_len == 23 and code[0..2] == 0xEF, 0x01, 0x00. */
FN_BEGIN mako_evm_eip7702_parse
    cmp     x1, #EVM_EIP7702_CODE_LEN
    b.ne    .Lp77_no
    ldrb    w3, [x0, #0]
    cmp     w3, #0xEF
    b.ne    .Lp77_no
    ldrb    w3, [x0, #1]
    cmp     w3, #0x01
    b.ne    .Lp77_no
    ldrb    w3, [x0, #2]
    cbnz    w3, .Lp77_no
    ldur    x4, [x0, #3]
    ldur    x5, [x0, #11]
    ldur    w6, [x0, #19]
    str     x4, [x2, #0]
    str     x5, [x2, #8]
    str     w6, [x2, #16]
    mov     x0, #1
    ret
.Lp77_no:
    mov     x0, #0
    ret
FN_END mako_evm_eip7702_parse

/* u64 mako_evm_eip7702_encode(const u8 target[20], u8 out23[23]) -> 0 (cleared) or 23.
 * Per EIP-7702, delegating to address(0) clears code (returns 0); else writes 0xef0100||addr. */
FN_BEGIN mako_evm_eip7702_encode
    ldp     x2, x3, [x0, #0]
    ldr     w4, [x0, #16]
    orr     x5, x2, x3
    orr     x5, x5, x4
    cbz     x5, .Le77_clear
    mov     w5, #0xEF
    strb    w5, [x1, #0]
    mov     w5, #0x01
    strb    w5, [x1, #1]
    strb    wzr, [x1, #2]
    stur    x2, [x1, #3]
    stur    x3, [x1, #11]
    stur    w4, [x1, #19]
    mov     x0, #EVM_EIP7702_CODE_LEN
    ret
.Le77_clear:
    mov     x0, #0
    ret
FN_END mako_evm_eip7702_encode

/* i64 mako_evm_eip7702_resolve(EvmFrame *frame, const u8 target[20], EvmAccountInfo *acct).
 * Loads target account; if Isthmus+ and target code is a 0xef0100||delegate designator,
 * charges warm(100)/cold(2600) access for delegate and resolves its code (single-hop only). */
FN_BEGIN mako_evm_eip7702_resolve
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // frame
    mov     x20, x2                          // acct_out
    /* delegate_addr=[sp,#48..67], del_acct=[sp,#80..159] */

    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    ldr     x10, [x9, #EVM_HVT_ACCOUNT_LOAD]
    blr     x10
    cbnz    x0, .Lr77_done

    ldr     x2, [x19, #EVM_F_SPEC_ID]
    cmp     x2, #EVM_SPEC_ISTHMUS
    b.lo    .Lr77_ok

    ldr     x0, [x20, #EVM_AI_CODE_PTR]
    ldr     x1, [x20, #EVM_AI_CODE_LEN]
    add     x2, sp, #48
    bl      SYM(mako_evm_eip7702_parse)
    cbz     x0, .Lr77_ok

    /* Single-hop resolution: load delegated account and charge EIP-2929 access gas. */
    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, sp, #48
    add     x2, sp, #80
    ldr     x10, [x9, #EVM_HVT_ACCOUNT_LOAD]
    blr     x10
    cbnz    x0, .Lr77_done

    ldr     x2, [sp, #(80 + EVM_AI_IS_COLD)]
    mov     x3, #EVM_GAS_WARM_ACCESS
    mov     x4, #EVM_GAS_COLD_ACCOUNT
    cmp     x2, #0
    csel    x1, x4, x3, ne
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lr77_done

    ldp     x2, x3, [sp, #(80 + EVM_AI_CODE_PTR)]
    mov     x4, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    stp     x2, x3, [x4, #EVM_AI_CODE_PTR]
    mov     x5, #1
    str     x5, [x4, #EVM_AI_FLAGS]          // mark resolved via EIP-7702 delegation
    mov     x0, #MAKO_OK
    ret

.Lr77_ok:
    mov     x0, #MAKO_OK
.Lr77_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_evm_eip7702_resolve

/* i64 mako_evm_op_validate_deposit(u64 spec_id, u64 tx_type, u64 is_system_tx).
 * Rejects OP-Stack system deposit transactions (is_system_tx != 0) after Regolith activation. */
FN_BEGIN mako_evm_op_validate_deposit
    cmp     x1, #EVM_TX_TYPE_DEPOSIT
    b.ne    .Lvd_ok
    cbz     x2, .Lvd_ok
    cmp     x0, #EVM_SPEC_REGOLITH
    b.hs    .Lvd_err
.Lvd_ok:
    mov     x0, #MAKO_OK
    ret
.Lvd_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_op_validate_deposit

/* u64 mako_evm_calldata_tokens(const u8 *data, u64 len) -> zero_bytes + 4 * nonzero_bytes.
 * EIP-7623 calldata token count (bounded len < 2^60 so tokens <= 4*len < 2^62). */
FN_BEGIN mako_evm_calldata_tokens
    mov     x2, #0                           // idx
    mov     x3, #0                           // tokens
.Lctok_loop:
    cmp     x2, x1
    b.hs    .Lctok_done
    ldrb    w4, [x0, x2]
    mov     x5, #1
    mov     x6, #4
    cmp     w4, #0
    csel    x5, x6, x5, ne
    add     x3, x3, x5
    add     x2, x2, #1
    b       .Lctok_loop
.Lctok_done:
    mov     x0, x3
    ret
FN_END mako_evm_calldata_tokens

/* i64 mako_evm_tx_intrinsic_gas(
 *     const EvmTxGasInput *in, u64 *init_gas_out, u64 *floor_gas_out) -> MAKO_OK / INVALID / OOG.
 * Computes exact EIP-2028 + EIP-2930 + EIP-3860 + EIP-7623 (Prague floor) + EIP-7702 gas. */
FN_BEGIN mako_evm_tx_intrinsic_gas
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // in
    mov     x20, x1                          // init_gas_out
    mov     x21, x2                          // floor_gas_out

    /* Enforce EIP-3860 initcode limit (49152) on Canyon+ CREATE transactions. */
    ldr     x3, [x19, #EVM_TXG_DATA_LEN]
    lsr     x4, x3, #48
    cbnz    x4, .Ltig_oog
    ldr     x4, [x19, #EVM_TXG_IS_CREATE]
    ldr     x5, [x19, #EVM_TXG_SPEC_ID]
    cbz     x4, .Ltig_tokens
    cmp     x5, #EVM_SPEC_CANYON
    b.lo    .Ltig_tokens
    mov     x6, #EVM_MAX_INITCODE_SIZE
    cmp     x3, x6
    b.hi    .Ltig_inv

.Ltig_tokens:
    ldr     x0, [x19, #EVM_TXG_DATA_PTR]
    mov     x1, x3
    bl      SYM(mako_evm_calldata_tokens)
    mov     x22, x0                          // tokens

    /* Base (21000 + 32000 if create) + 4 * tokens. */
    movz    x4, #EVM_GAS_TX_BASE
    ldr     x5, [x19, #EVM_TXG_IS_CREATE]
    movz    x6, #EVM_GAS_CREATE
    cmp     x5, #0
    csel    x6, x6, xzr, ne
    add     x4, x4, x6
    add     x4, x4, x22, lsl #2

    /* Initcode word gas (2 * ceil(data_len/32)) if create && spec >= CANYON. */
    ldr     x6, [x19, #EVM_TXG_SPEC_ID]
    cbz     x5, .Ltig_acl
    cmp     x6, #EVM_SPEC_CANYON
    b.lo    .Ltig_acl
    ldr     x7, [x19, #EVM_TXG_DATA_LEN]
    add     x7, x7, #31
    lsr     x7, x7, #5
    add     x4, x4, x7, lsl #1

.Ltig_acl:
    /* EIP-2930 access list (2400*addrs + 1900*keys) + EIP-7702 (25000*auths). */
    ldr     x7, [x19, #EVM_TXG_ACCESS_ADDRS]
    ldr     x8, [x19, #EVM_TXG_ACCESS_KEYS]
    ldr     x9, [x19, #EVM_TXG_AUTH_COUNT]
    orr     x10, x7, x8
    orr     x10, x10, x9
    lsr     x10, x10, #32
    cbnz    x10, .Ltig_oog
    mov     x10, #EVM_GAS_ACCESS_ADDR
    madd    x4, x7, x10, x4
    mov     x10, #EVM_GAS_ACCESS_KEY
    madd    x4, x8, x10, x4
    cmp     x6, #EVM_SPEC_ISTHMUS
    b.lo    .Ltig_floor_zero
    movz    x10, #EVM_GAS_EIP7702_EMPTY
    madd    x4, x9, x10, x4

    /* EIP-7623 floor gas (21000 + 10 * tokens) for non-deposit Isthmus+ txs. */
    ldr     x7, [x19, #EVM_TXG_IS_DEPOSIT]
    cbnz    x7, .Ltig_floor_zero
    mov     x8, #10
    movz    x9, #EVM_GAS_TX_BASE
    madd    x5, x22, x8, x9
    b       .Ltig_store
.Ltig_floor_zero:
    mov     x5, #0

.Ltig_store:
    mov     x1, x20
    mov     x2, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x4, [x1]
    str     x5, [x2]
    mov     x0, #MAKO_OK
    ret
.Ltig_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Ltig_fail
.Ltig_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
.Ltig_fail:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_tx_intrinsic_gas

/* void mako_evm_frame_set_call_ctx(
 *     EvmFrame *frame, const u8 caller[20], const u8 target[20],
 *     const U256 *value, const u8 *cd_ptr, u64 cd_len, u64 flags).
 * Populates caller, target address, callvalue, calldata slice, and flags on EvmFrame. */
FN_BEGIN mako_evm_frame_set_call_ctx
    ldp     x8, x9, [x1, #0]
    ldr     w10, [x1, #16]
    stp     x8, x9, [x0, #EVM_F_CALLER]
    str     x10, [x0, #(EVM_F_CALLER + 16)]

    ldp     x8, x9, [x2, #0]
    ldr     w10, [x2, #16]
    stp     x8, x9, [x0, #EVM_F_ADDRESS]
    str     x10, [x0, #(EVM_F_ADDRESS + 16)]

    ldp     x8, x9, [x3, #U256_W0]
    ldp     x10, x11, [x3, #U256_W2]
    stp     x8, x9, [x0, #EVM_F_CALLVALUE]
    stp     x10, x11, [x0, #(EVM_F_CALLVALUE + 16)]

    stp     x4, x5, [x0, #EVM_F_CD_PTR]
    str     x6, [x0, #EVM_F_FLAGS]
    ret
FN_END mako_evm_frame_set_call_ctx

/* i64 mako_evm_op_deposit_prepare(EvmFrame *frame, const EvmDepositTx *dep) -> MAKO_OK or err.
 * Validates OP-Stack deposit tx (0x7E), deducts intrinsic gas, and binds frame call context. */
FN_BEGIN mako_evm_op_deposit_prepare
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          // frame
    mov     x20, x1                          // dep
    /* txg=[sp,#32..95], init_gas=[sp,#96], floor_gas=[sp,#104] */

    ldr     x0, [x19, #EVM_F_SPEC_ID]
    mov     x1, #EVM_TX_TYPE_DEPOSIT
    ldr     x2, [x20, #EVM_DEP_IS_SYSTEM]
    bl      SYM(mako_evm_op_validate_deposit)
    cbnz    x0, .Ldp_done

    ldr     x2, [x19, #EVM_F_SPEC_ID]
    str     x2, [sp, #(32 + EVM_TXG_SPEC_ID)]
    ldp     x2, x3, [x20, #EVM_DEP_DATA_PTR]
    stp     x2, x3, [sp, #(32 + EVM_TXG_DATA_PTR)]
    ldr     x2, [x20, #EVM_DEP_IS_CREATE]
    str     x2, [sp, #(32 + EVM_TXG_IS_CREATE)]
    stp     xzr, xzr, [sp, #(32 + EVM_TXG_ACCESS_ADDRS)]
    mov     x2, #1
    stp     xzr, x2, [sp, #(32 + EVM_TXG_AUTH_COUNT)]

    add     x0, sp, #32
    add     x1, sp, #96
    add     x2, sp, #104
    bl      SYM(mako_evm_tx_intrinsic_gas)
    cbnz    x0, .Ldp_done

    mov     x0, x19
    ldr     x1, [sp, #96]
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Ldp_done

    mov     x0, x19
    add     x1, x20, #EVM_DEP_FROM
    add     x2, x20, #EVM_DEP_TO
    add     x3, x20, #EVM_DEP_VALUE
    ldp     x4, x5, [x20, #EVM_DEP_DATA_PTR]
    ldr     x7, [x20, #EVM_DEP_IS_CREATE]
    mov     x8, #EVM_FLAG_CREATE
    cmp     x7, #0
    csel    x6, x8, xzr, ne
    bl      SYM(mako_evm_frame_set_call_ctx)
    mov     x0, #MAKO_OK

.Ldp_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_op_deposit_prepare
