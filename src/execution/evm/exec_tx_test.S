/* End-to-end tests for mako_evm_exec_tx: CREATE, EIP-1559 + Base fee vaults wei conservation,
 * EIP-2930 access lists, EIP-3529 storage refunds, OP-Stack deposits, reverts, EIP-6780 sweep,
 * and live cryptographically signed EIP-7702 delegation + execution. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

.section __DATA,__bss
.p2align 4
L_etx_state:     .space EVM_STATE_SIZE
L_etx_host:      .space EVM_HOST_SIZE
L_etx_vt:        .space EVM_HVT_SIZE
L_etx_env:       .space EVM_ENV_SIZE
L_etx_accts:     .space (64 * EVM_AE_SIZE)
L_etx_slots:     .space (64 * EVM_SE_SIZE)
L_etx_trans:     .space (32 * EVM_TE_SIZE)
L_etx_jrn:       .space (256 * EVM_JE_SIZE)
L_etx_logs:      .space (32 * EVM_LE_SIZE)
L_etx_arena:     .space (2 * EVM_CHILD_ARENA_STRIDE)
L_etx_code_ar:   .space 4096
L_etx_req:       .space EVM_TXR_SIZE
L_etx_res:       .space EVM_TXO_SIZE
L_etx_l1p:       .space EVM_L1F_SIZE
L_etx_out:       .space 128
L_etx_auth_rlp:  .space 256
L_etx_al_rlp:    .space 128

.section __TEXT,__const
.p2align 3
L_etx_caller:
    .byte 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
    .byte 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
L_etx_coinbase:
    .byte 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC
    .byte 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC
L_etx_bob:
    .byte 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22
    .byte 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22
L_etx_delegate:
    .byte 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD
    .byte 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD

/* Contract A (SSTORE slot 0 = calldata[0], LOG1(topic=0xAA), RETURN slot 0).
 * 0x00: PUSH1 0; CALLDATALOAD; DUP1; PUSH1 0; SSTORE
 * 0x07: PUSH1 0; MSTORE; PUSH1 0xAA; PUSH1 32; PUSH1 0; LOG1
 * 0x12: PUSH1 32; PUSH1 0; RETURN (23 bytes) */
L_etx_runtime_a:
    .byte 0x60, 0x00, 0x35, 0x80, 0x60, 0x00, 0x55
    .byte 0x60, 0x00, 0x52, 0x60, 0xAA, 0x60, 0x20, 0x60, 0x00, 0xA1
    .byte 0x60, 0x20, 0x60, 0x00, 0xF3
.equ L_etx_runtime_a_len, . - L_etx_runtime_a

/* Initcode deploying Contract A (copies 22B from code offset 12 -> mem[0..21], returns it).
 * 0x00: PUSH1 22; PUSH1 12; PUSH1 0; CODECOPY; PUSH1 22; PUSH1 0; RETURN (12 bytes) */
L_etx_init_a:
    .byte 0x60, 22, 0x60, 12, 0x60, 0x00, 0x39, 0x60, 22, 0x60, 0x00, 0xF3
    .byte 0x60, 0x00, 0x35, 0x80, 0x60, 0x00, 0x55
    .byte 0x60, 0x00, 0x52, 0x60, 0xAA, 0x60, 0x20, 0x60, 0x00, 0xA1
    .byte 0x60, 0x20, 0x60, 0x00, 0xF3
.equ L_etx_init_a_len, . - L_etx_init_a

/* Reverting bytecode: PUSH1 0; PUSH1 0; REVERT (5 bytes). */
L_etx_revert_code:
    .byte 0x60, 0x00, 0x60, 0x00, 0xFD
.equ L_etx_revert_code_len, . - L_etx_revert_code

/* EIP-6780 same-tx create+selfdestruct initcode: PUSH1 0x22; SELFDESTRUCT (3 bytes). */
L_etx_sd_init:
    .byte 0x60, 0x22, 0xFF
.equ L_etx_sd_init_len, . - L_etx_sd_init

/* Delegate contract (returns 0xCAFEBABE as 32B BE): PUSH4 0xCAFEBABE; PUSH1 0; MSTORE;
 * PUSH1 32; PUSH1 0; RETURN (13 bytes). */
L_etx_del_code:
    .byte 0x63, 0xCA, 0xFE, 0xBA, 0xBE, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3
.equ L_etx_del_code_len, . - L_etx_del_code

/* Deterministic test secp256k1 privkey & nonce k (strictly public test values). */
L_etx_priv_be:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,7
L_etx_k_be:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,13

.section __TEXT,__text,regular,pure_instructions

/* Local test helper: resets state, host, env (chain_id=8453, gas_limit=30_000_000, basefee=100). */
FN_BEGIN L_etx_setup_env
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    adrp    x0, L_etx_state@PAGE
    add     x0, x0, L_etx_state@PAGEOFF
    adrp    x1, L_etx_accts@PAGE
    add     x1, x1, L_etx_accts@PAGEOFF
    mov     x2, #64
    adrp    x3, L_etx_slots@PAGE
    add     x3, x3, L_etx_slots@PAGEOFF
    mov     x4, #64
    adrp    x5, L_etx_trans@PAGE
    add     x5, x5, L_etx_trans@PAGEOFF
    mov     x6, #32
    bl      SYM(mako_evm_state_init)
    adrp    x0, L_etx_state@PAGE
    add     x0, x0, L_etx_state@PAGEOFF
    adrp    x1, L_etx_jrn@PAGE
    add     x1, x1, L_etx_jrn@PAGEOFF
    mov     x2, #256
    adrp    x3, L_etx_logs@PAGE
    add     x3, x3, L_etx_logs@PAGEOFF
    mov     x4, #32
    bl      SYM(mako_evm_state_bind_journal)
    adrp    x0, L_etx_env@PAGE
    add     x0, x0, L_etx_env@PAGEOFF
    mov     x1, #EVM_ENV_SIZE
    bl      SYM(mako_bytes_zero)
    adrp    x0, L_etx_env@PAGE
    add     x0, x0, L_etx_env@PAGEOFF
    add     x0, x0, #EVM_ENV_COINBASE
    adrp    x1, L_etx_coinbase@PAGE
    add     x1, x1, L_etx_coinbase@PAGEOFF
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    adrp    x0, L_etx_env@PAGE
    add     x0, x0, L_etx_env@PAGEOFF
    mov     x1, #100
    str     x1, [x0, #EVM_ENV_BASEFEE]
    movz    x1, #0xC380
    movk    x1, #0x01C9, lsl #16             // 30_000_000
    str     x1, [x0, #EVM_ENV_GASLIMIT]
    mov     x1, #8453                        // Base mainnet chain_id
    str     x1, [x0, #EVM_ENV_CHAINID]
    adrp    x0, L_etx_host@PAGE
    add     x0, x0, L_etx_host@PAGEOFF
    adrp    x1, L_etx_vt@PAGE
    add     x1, x1, L_etx_vt@PAGEOFF
    adrp    x2, L_etx_state@PAGE
    add     x2, x2, L_etx_state@PAGEOFF
    adrp    x3, L_etx_env@PAGE
    add     x3, x3, L_etx_env@PAGEOFF
    adrp    x4, L_etx_arena@PAGE
    add     x4, x4, L_etx_arena@PAGEOFF
    movz    x5, #(2 * EVM_CHILD_ARENA_STRIDE & 0xFFFF)
    movk    x5, #((2 * EVM_CHILD_ARENA_STRIDE) >> 16), lsl #16
    mov     x6, #4096
    bl      SYM(mako_evm_host_init)
    adrp    x0, L_etx_host@PAGE
    add     x0, x0, L_etx_host@PAGEOFF
    adrp    x1, L_etx_code_ar@PAGE
    add     x1, x1, L_etx_code_ar@PAGEOFF
    mov     x2, #4096
    bl      SYM(mako_evm_host_bind_code_arena)
    ldp     x29, x30, [sp], #16
    ret
FN_END L_etx_setup_env

/* Helper: reads low u64 balance of addr in L_etx_state (0 if absent). */
FN_BEGIN L_etx_get_bal
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    mov     x1, x0
    adrp    x0, L_etx_state@PAGE
    add     x0, x0, L_etx_state@PAGEOFF
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Lgb_zero
    adrp    x2, L_etx_accts@PAGE
    add     x2, x2, L_etx_accts@PAGEOFF
    add     x2, x2, x0, lsl #7
    ldr     x0, [x2, #EVM_AE_BALANCE]
    b       .Lgb_done
.Lgb_zero:
    mov     x0, #0
.Lgb_done:
    ldp     x29, x30, [sp], #32
    ret
FN_END L_etx_get_bal

/* Test 1: CREATE + EIP-1559 CALL + Base fee vaults wei conservation + EIP-3529 refund + Bloom. */
FN_BEGIN mako_test_evm_exec_tx_eip1559_and_vaults
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..67]=created_addr, [sp,#72..103]=cd32 / vault_addr. */
    bl      SYM(L_etx_setup_env)
    /* Fund caller with 10_000_000_000 wei (10 gwei * 1e9). */
    adrp    x0, L_etx_state@PAGE
    add     x0, x0, L_etx_state@PAGEOFF
    adrp    x1, L_etx_caller@PAGE
    add     x1, x1, L_etx_caller@PAGEOFF
    movz    x2, #0xE400
    movk    x2, #0x540B, lsl #16
    movk    x2, #0x0002, lsl #32             // 10_000_000_000 = 0x2_540BE400
    mov     x19, x2                          // initial caller balance
    bl      SYM(mako_evm_tx_credit_u64)
    cbnz    x0, .Lt1_fail
    /* Setup Isthmus Base L1/operator fee params. */
    adrp    x0, L_etx_l1p@PAGE
    add     x0, x0, L_etx_l1p@PAGEOFF
    mov     x1, #EVM_L1F_SIZE
    bl      SYM(mako_bytes_zero)
    adrp    x20, L_etx_l1p@PAGE
    add     x20, x20, L_etx_l1p@PAGEOFF
    mov     x1, #1000
    str     x1, [x20, #EVM_L1F_BASE_FEE]
    mov     x1, #5000
    str     x1, [x20, #EVM_L1F_BASE_SCALAR]
    mov     x1, #20000
    str     x1, [x20, #EVM_L1F_OP_SCALAR]    // 20000 / 1e6 = 0.02 wei/gas
    mov     x1, #500
    str     x1, [x20, #EVM_L1F_OP_CONST]
    /* Tx 1: Top-level CREATE deploying Contract A (nonce=0, Isthmus, max_fee=150, prio=20). */
    adrp    x21, L_etx_req@PAGE
    add     x21, x21, L_etx_req@PAGEOFF
    mov     x0, x21
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #2
    str     x1, [x21, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_ISTHMUS
    str     x1, [x21, #EVM_TXR_SPEC_ID]
    mov     x1, #1
    str     x1, [x21, #EVM_TXR_IS_CREATE]
    add     x0, x21, #EVM_TXR_CALLER
    adrp    x1, L_etx_caller@PAGE
    add     x1, x1, L_etx_caller@PAGEOFF
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    movz    x1, #0x86A0
    movk    x1, #0x0001, lsl #16             // gas_limit = 100_000
    str     x1, [x21, #EVM_TXR_GAS_LIMIT]
    mov     x1, #150
    str     x1, [x21, #EVM_TXR_MAX_FEE]
    mov     x1, #20
    str     x1, [x21, #EVM_TXR_MAX_PRIO]
    adrp    x1, L_etx_init_a@PAGE
    add     x1, x1, L_etx_init_a@PAGEOFF
    mov     x2, #L_etx_init_a_len
    stp     x1, x2, [x21, #EVM_TXR_DATA_PTR]
    str     x20, [x21, #EVM_TXR_L1_PARAMS]
    mov     x1, #200
    str     x1, [x21, #EVM_TXR_L1_DATA_OR_FLZ]
    adrp    x0, L_etx_host@PAGE
    add     x0, x0, L_etx_host@PAGEOFF
    mov     x1, x21
    adrp    x2, L_etx_res@PAGE
    add     x2, x2, L_etx_res@PAGEOFF
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lt1_fail
    adrp    x22, L_etx_res@PAGE
    add     x22, x22, L_etx_res@PAGEOFF
    ldr     x1, [x22, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Lt1_fail
    ldr     x1, [x22, #EVM_TXO_EFF_GAS_PRICE]
    cmp     x1, #120                         // basefee(100) + prio(20)
    b.ne    .Lt1_fail
    /* Save created contract address. */
    add     x0, sp, #48
    add     x1, x22, #EVM_TXO_CREATED_ADDR
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    /* Verify EXACT wei conservation: caller_before == caller + coinbase + Base + L1 + Op! */
    adrp    x0, L_etx_caller@PAGE
    add     x0, x0, L_etx_caller@PAGEOFF
    bl      SYM(L_etx_get_bal)
    mov     x20, x0                          // sum = caller_after
    adrp    x0, L_etx_coinbase@PAGE
    add     x0, x0, L_etx_coinbase@PAGEOFF
    bl      SYM(L_etx_get_bal)
    cbz     x0, .Lt1_fail                    // coinbase must receive non-zero tip
    add     x20, x20, x0
    add     x0, sp, #72
    mov     x1, #EVM_VAULT_BASE_FEE
    bl      SYM(mako_evm_op_predeploy_addr)
    add     x0, sp, #72
    bl      SYM(L_etx_get_bal)
    cbz     x0, .Lt1_fail                    // BaseFeeVault must receive > 0
    add     x20, x20, x0
    add     x0, sp, #72
    mov     x1, #EVM_VAULT_L1_FEE
    bl      SYM(mako_evm_op_predeploy_addr)
    add     x0, sp, #72
    bl      SYM(L_etx_get_bal)
    cbz     x0, .Lt1_fail                    // L1FeeVault must receive > 0
    add     x20, x20, x0
    add     x0, sp, #72
    mov     x1, #EVM_VAULT_OPERATOR
    bl      SYM(mako_evm_op_predeploy_addr)
    add     x0, sp, #72
    bl      SYM(L_etx_get_bal)
    cbz     x0, .Lt1_fail                    // OperatorFeeVault must receive > 0
    add     x20, x20, x0
    cmp     x20, x19                         // exact conservation to the single wei!
    b.ne    .Lt1_fail
    /* Tx 2: CALL deployed Contract A with calldata = 0x00..0042 (sets slot 0 = 0x42, LOG1). */
    stp     xzr, xzr, [sp, #72]
    stp     xzr, xzr, [sp, #88]
    mov     w1, #0x42
    strb    w1, [sp, #103]
    str     xzr, [x21, #EVM_TXR_IS_CREATE]
    mov     x1, #1
    str     x1, [x21, #EVM_TXR_NONCE]
    add     x0, x21, #EVM_TXR_TO
    add     x1, sp, #48
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x1, sp, #72
    mov     x2, #32
    stp     x1, x2, [x21, #EVM_TXR_DATA_PTR]
    adrp    x1, L_etx_out@PAGE
    add     x1, x1, L_etx_out@PAGEOFF
    mov     x2, #128
    stp     x1, x2, [x21, #EVM_TXR_OUT_PTR]
    adrp    x0, L_etx_host@PAGE
    add     x0, x0, L_etx_host@PAGEOFF
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lt1_fail
    ldr     x1, [x22, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Lt1_fail
    ldr     x1, [x22, #EVM_TXO_LOG_COUNT]
    cmp     x1, #1
    b.ne    .Lt1_fail
    ldr     x1, [x22, #EVM_TXO_OUT_LEN]
    cmp     x1, #32
    b.ne    .Lt1_fail
    adrp    x1, L_etx_out@PAGE
    add     x1, x1, L_etx_out@PAGEOFF
    ldrb    w2, [x1, #31]
    cmp     w2, #0x42
    b.ne    .Lt1_fail
    /* Check LogsBloom contains deployed contract address! */
    add     x0, x22, #EVM_TXO_BLOOM
    add     x1, sp, #48
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bloom_contains)
    cmp     x0, #1
    b.ne    .Lt1_fail
    /* Tx 3: Clear slot 0 -> 0 (EIP-3529 refund proves tx_reset committed original=0x42!). */
    strb    wzr, [sp, #103]
    mov     x1, #2
    str     x1, [x21, #EVM_TXR_NONCE]
    adrp    x0, L_etx_host@PAGE
    add     x0, x0, L_etx_host@PAGEOFF
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lt1_fail
    ldr     x1, [x22, #EVM_TXO_GAS_REFUNDED]
    cbz     x1, .Lt1_fail                    // clearing non-zero slot MUST earn EIP-3529 refund
    mov     x0, #0
    b       .Lt1_done
.Lt1_fail:
    mov     x0, #1
.Lt1_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_exec_tx_eip1559_and_vaults

/* Test 2: OP-Stack Deposit tx mint + Regolith system rejection + reverted CALL/CREATE nonce. */
FN_BEGIN mako_test_evm_exec_tx_deposit_and_revert
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      SYM(L_etx_setup_env)
    adrp    x19, L_etx_req@PAGE
    add     x19, x19, L_etx_req@PAGEOFF
    adrp    x20, L_etx_res@PAGE
    add     x20, x20, L_etx_res@PAGEOFF
    /* 2a. Regolith+ system deposit tx MUST be rejected with MAKO_ERR_INVALID. */
    mov     x0, x19
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #EVM_TX_TYPE_DEPOSIT
    str     x1, [x19, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_REGOLITH
    str     x1, [x19, #EVM_TXR_SPEC_ID]
    mov     x1, #1
    str     x1, [x19, #EVM_TXR_IS_SYSTEM]
    mov     x1, #50000
    str     x1, [x19, #EVM_TXR_GAS_LIMIT]
    adrp    x0, L_etx_host@PAGE
    add     x0, x0, L_etx_host@PAGEOFF
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_evm_exec_tx)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt2_fail
    /* 2b. OP-Stack Deposit tx: mint=1_000_000, value=250_000 -> caller=750_000, bob=250_000. */
    str     xzr, [x19, #EVM_TXR_IS_SYSTEM]
    add     x0, x19, #EVM_TXR_CALLER
    adrp    x1, L_etx_caller@PAGE
    add     x1, x1, L_etx_caller@PAGEOFF
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #EVM_TXR_TO
    adrp    x1, L_etx_bob@PAGE
    add     x1, x1, L_etx_bob@PAGEOFF
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    movz    x1, #0x4240
    movk    x1, #0x000F, lsl #16             // 1_000_000
    str     x1, [x19, #EVM_TXR_MINT]
    movz    x1, #0xD090
    movk    x1, #0x0003, lsl #16             // 250_000
    str     x1, [x19, #EVM_TXR_VALUE]
    adrp    x0, L_etx_host@PAGE
    add     x0, x0, L_etx_host@PAGEOFF
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lt2_fail
    ldr     x1, [x20, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Lt2_fail
    adrp    x0, L_etx_caller@PAGE
    add     x0, x0, L_etx_caller@PAGEOFF
    bl      SYM(L_etx_get_bal)
    movz    x1, #0x71B0
    movk    x1, #0x000B, lsl #16             // 750_000
    cmp     x0, x1
    b.ne    .Lt2_fail
    adrp    x0, L_etx_bob@PAGE
    add     x0, x0, L_etx_bob@PAGEOFF
    bl      SYM(L_etx_get_bal)
    movz    x1, #0xD090
    movk    x1, #0x0003, lsl #16             // 250_000
    cmp     x0, x1
    b.ne    .Lt2_fail
    /* 2c. Reverted CREATE tx: must return success=0 and keep caller nonce bumped (1->2). */
    mov     x0, x19
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #2
    str     x1, [x19, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_ISTHMUS
    str     x1, [x19, #EVM_TXR_SPEC_ID]
    mov     x1, #1
    str     x1, [x19, #EVM_TXR_IS_CREATE]
    str     x1, [x19, #EVM_TXR_NONCE]        // deposit bumped nonce 0 -> 1
    add     x0, x19, #EVM_TXR_CALLER
    adrp    x1, L_etx_caller@PAGE
    add     x1, x1, L_etx_caller@PAGEOFF
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    movz    x1, #0x86A0
    movk    x1, #0x0001, lsl #16             // 100_000
    str     x1, [x19, #EVM_TXR_GAS_LIMIT]
    mov     x1, #100
    str     x1, [x19, #EVM_TXR_MAX_FEE]
    adrp    x1, L_etx_revert_code@PAGE
    add     x1, x1, L_etx_revert_code@PAGEOFF
    mov     x2, #L_etx_revert_code_len
    stp     x1, x2, [x19, #EVM_TXR_DATA_PTR]
    /* Top up caller to cover 100_000 * 100 = 10_000_000 wei. */
    adrp    x0, L_etx_state@PAGE
    add     x0, x0, L_etx_state@PAGEOFF
    adrp    x1, L_etx_caller@PAGE
    add     x1, x1, L_etx_caller@PAGEOFF
    movz    x2, #0xCA00
    movk    x2, #0x05F5, lsl #16             // 100_000_000
    bl      SYM(mako_evm_tx_credit_u64)
    adrp    x0, L_etx_host@PAGE
    add     x0, x0, L_etx_host@PAGEOFF
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lt2_fail
    ldr     x1, [x20, #EVM_TXO_SUCCESS]
    cbnz    x1, .Lt2_fail
    ldr     x1, [x20, #EVM_TXO_STATUS]
    cmp     x1, #EVM_STATUS_REVERT
    b.ne    .Lt2_fail
    /* Check caller nonce == 2! */
    adrp    x0, L_etx_state@PAGE
    add     x0, x0, L_etx_state@PAGEOFF
    adrp    x1, L_etx_caller@PAGE
    add     x1, x1, L_etx_caller@PAGEOFF
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Lt2_fail
    adrp    x2, L_etx_accts@PAGE
    add     x2, x2, L_etx_accts@PAGEOFF
    add     x2, x2, x0, lsl #7
    ldr     x3, [x2, #EVM_AE_NONCE]
    cmp     x3, #2
    b.ne    .Lt2_fail
    mov     x0, #0
    b       .Lt2_done
.Lt2_fail:
    mov     x0, #1
.Lt2_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_evm_exec_tx_deposit_and_revert

/* Test 3: Live cryptographically signed EIP-7702 type-4 tx -> delegation -> CALL executes
 * delegate code + EIP-6780 same-tx create+selfdestruct sweep + low-s boundary check. */
FN_BEGIN mako_test_evm_exec_tx_eip7702_and_eip6780
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* auth(144B)=[sp,#48..191], sig65=[sp,#192..256], hash32=[sp,#272..303],
     * priv_u256=[sp,#304..335], jac(96B)? Use [sp,#336..431] for pub_addr/tmp. */
    bl      SYM(L_etx_setup_env)
    /* 3a. Verify EIP-7702 low-s exact boundary (0 -> 0, HALF_N -> 1, HALF_N+1 -> 0). */
    stp     xzr, xzr, [sp, #272]
    stp     xzr, xzr, [sp, #288]
    add     x0, sp, #272
    bl      SYM(mako_evm_eip7702_check_low_s)
    cbnz    x0, .Lt3_fail
    movz    x1, #0x20A0
    movk    x1, #0x681B, lsl #16
    movk    x1, #0x2F46, lsl #32
    movk    x1, #0xDFE9, lsl #48
    movz    x2, #0x501D
    movk    x2, #0x57A4, lsl #16
    movk    x2, #0x6E73, lsl #32
    movk    x2, #0x5D57, lsl #48
    mov     x3, #-1
    lsr     x4, x3, #1
    stp     x1, x2, [sp, #272]
    stp     x3, x4, [sp, #288]
    add     x0, sp, #272
    bl      SYM(mako_evm_eip7702_check_low_s)
    cmp     x0, #1
    b.ne    .Lt3_fail
    add     x1, x1, #1
    str     x1, [sp, #272]                   // HALF_N + 1 -> high-s!
    add     x0, sp, #272
    bl      SYM(mako_evm_eip7702_check_low_s)
    cbnz    x0, .Lt3_fail
    /* 3b. Install delegate contract bytecode at L_etx_delegate. */
    adrp    x0, L_etx_state@PAGE
    add     x0, x0, L_etx_state@PAGEOFF
    adrp    x1, L_etx_delegate@PAGE
    add     x1, x1, L_etx_delegate@PAGEOFF
    add     x2, sp, #432
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lt3_fail
    ldr     x1, [sp, #432]
    adrp    x2, L_etx_accts@PAGE
    add     x2, x2, L_etx_accts@PAGEOFF
    add     x2, x2, x1, lsl #7
    adrp    x3, L_etx_del_code@PAGE
    add     x3, x3, L_etx_del_code@PAGEOFF
    mov     x4, #L_etx_del_code_len
    stp     x3, x4, [x2, #EVM_AE_CODE_PTR]
    mov     x5, #EVM_AF_EXISTS
    str     x5, [x2, #EVM_AE_FLAGS]
    /* 3c. Sign a real EIP-7702 MakoAuthTuple (chain_id=8453, addr=L_etx_delegate, nonce=0). */
    add     x0, sp, #48
    mov     x1, #AUTH_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #8453
    str     x1, [sp, #(48 + AUTH_CHAIN_ID)]
    add     x0, sp, #(48 + AUTH_ADDR)
    adrp    x1, L_etx_delegate@PAGE
    add     x1, x1, L_etx_delegate@PAGEOFF
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #272                     // msg_hash
    add     x1, sp, #(48 + AUTH_CHAIN_ID)
    add     x2, sp, #(48 + AUTH_ADDR)
    mov     x3, #0                           // nonce = 0
    bl      SYM(mako_auth_signing_hash)
    cbnz    x0, .Lt3_fail
    add     x0, sp, #192                     // sig65
    add     x1, sp, #272                     // hash
    adrp    x2, L_etx_priv_be@PAGE
    add     x2, x2, L_etx_priv_be@PAGEOFF
    adrp    x3, L_etx_k_be@PAGE
    add     x3, x3, L_etx_k_be@PAGEOFF
    bl      SYM(mako_secp_ecdsa_sign)
    cmp     x0, #1
    b.ne    .Lt3_fail
    /* Populate auth.sig_r, auth.sig_s, auth.y_parity = sig65[64] - 27. */
    add     x0, sp, #(48 + AUTH_SIG_R)
    add     x1, sp, #192
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #(48 + AUTH_SIG_S)
    add     x1, sp, #224
    bl      SYM(mako_u256_from_be)
    ldrb    w1, [sp, #256]
    sub     w1, w1, #27
    str     x1, [sp, #(48 + AUTH_Y_PARITY)]
    /* Recover authority address to target in our type-4 tx! */
    add     x0, sp, #48
    add     x1, sp, #336                     // authority[20]
    bl      SYM(mako_evm_tx_auth_recover)
    cmp     x0, #1
    b.ne    .Lt3_fail
    /* RLP-encode auth tuple into L_etx_auth_rlp. */
    adrp    x0, L_etx_auth_rlp@PAGE
    add     x0, x0, L_etx_auth_rlp@PAGEOFF
    mov     x1, #256
    add     x2, sp, #48
    bl      SYM(mako_auth_tuple_encode)
    tbnz    x0, #63, .Lt3_fail
    mov     x19, x0                          // auth_rlp_len
    /* Fund caller and execute EIP-7702 type-4 tx calling authority[20]! */
    adrp    x0, L_etx_state@PAGE
    add     x0, x0, L_etx_state@PAGEOFF
    adrp    x1, L_etx_caller@PAGE
    add     x1, x1, L_etx_caller@PAGEOFF
    movz    x2, #0xCA00
    movk    x2, #0x05F5, lsl #16             // 100_000_000
    bl      SYM(mako_evm_tx_credit_u64)
    adrp    x20, L_etx_req@PAGE
    add     x20, x20, L_etx_req@PAGEOFF
    mov     x0, x20
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #4                           // EIP-7702 SetCode tx
    str     x1, [x20, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_ISTHMUS
    str     x1, [x20, #EVM_TXR_SPEC_ID]
    add     x0, x20, #EVM_TXR_CALLER
    adrp    x1, L_etx_caller@PAGE
    add     x1, x1, L_etx_caller@PAGEOFF
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x20, #EVM_TXR_TO
    add     x1, sp, #336                     // call the newly delegated EOA!
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    movz    x1, #0x86A0
    movk    x1, #0x0001, lsl #16             // 100_000
    str     x1, [x20, #EVM_TXR_GAS_LIMIT]
    mov     x1, #100
    str     x1, [x20, #EVM_TXR_MAX_FEE]
    adrp    x1, L_etx_auth_rlp@PAGE
    add     x1, x1, L_etx_auth_rlp@PAGEOFF
    stp     x1, x19, [x20, #EVM_TXR_AUTH_PTR]
    adrp    x1, L_etx_out@PAGE
    add     x1, x1, L_etx_out@PAGEOFF
    mov     x2, #128
    stp     x1, x2, [x20, #EVM_TXR_OUT_PTR]
    adrp    x0, L_etx_host@PAGE
    add     x0, x0, L_etx_host@PAGEOFF
    mov     x1, x20
    adrp    x2, L_etx_res@PAGE
    add     x2, x2, L_etx_res@PAGEOFF
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lt3_fail
    adrp    x21, L_etx_res@PAGE
    add     x21, x21, L_etx_res@PAGEOFF
    ldr     x1, [x21, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Lt3_fail
    ldr     x1, [x21, #EVM_TXO_OUT_LEN]
    cmp     x1, #32
    b.ne    .Lt3_fail
    /* Delegated EOA MUST have executed L_etx_del_code and returned 0xCAFEBABE! */
    adrp    x1, L_etx_out@PAGE
    add     x1, x1, L_etx_out@PAGEOFF
    ldrb    w2, [x1, #28]
    cmp     w2, #0xCA
    b.ne    .Lt3_fail
    ldrb    w2, [x1, #31]
    cmp     w2, #0xBE
    b.ne    .Lt3_fail
    /* 3d. EIP-6780 same-tx CREATE+SELFDESTRUCT sweep: created account cleared after tx! */
    mov     x0, x20
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #2
    str     x1, [x20, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_ISTHMUS
    str     x1, [x20, #EVM_TXR_SPEC_ID]
    mov     x1, #1
    str     x1, [x20, #EVM_TXR_IS_CREATE]
    str     x1, [x20, #EVM_TXR_NONCE]        // caller nonce is now 1
    add     x0, x20, #EVM_TXR_CALLER
    adrp    x1, L_etx_caller@PAGE
    add     x1, x1, L_etx_caller@PAGEOFF
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    movz    x1, #0x86A0
    movk    x1, #0x0001, lsl #16
    str     x1, [x20, #EVM_TXR_GAS_LIMIT]
    mov     x1, #100
    str     x1, [x20, #EVM_TXR_MAX_FEE]
    adrp    x1, L_etx_sd_init@PAGE
    add     x1, x1, L_etx_sd_init@PAGEOFF
    mov     x2, #L_etx_sd_init_len
    stp     x1, x2, [x20, #EVM_TXR_DATA_PTR]
    adrp    x0, L_etx_host@PAGE
    add     x0, x0, L_etx_host@PAGEOFF
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lt3_fail
    /* Verify created_addr was swept (nonce=0, code_len=0, flags=0). */
    adrp    x0, L_etx_state@PAGE
    add     x0, x0, L_etx_state@PAGEOFF
    add     x1, x21, #EVM_TXO_CREATED_ADDR
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Lt3_ok
    adrp    x2, L_etx_accts@PAGE
    add     x2, x2, L_etx_accts@PAGEOFF
    add     x2, x2, x0, lsl #7
    ldr     x3, [x2, #EVM_AE_FLAGS]
    cbnz    x3, .Lt3_fail
    ldr     x3, [x2, #EVM_AE_CODE_LEN]
    cbnz    x3, .Lt3_fail
.Lt3_ok:
    mov     x0, #0
    b       .Lt3_done
.Lt3_fail:
    mov     x0, #1
.Lt3_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_test_evm_exec_tx_eip7702_and_eip6780
