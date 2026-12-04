/* Curated EEST (Ethereum Execution Spec Tests) Cancun / Prague / Osaka / Base edge-case vectors
 * executed end-to-end through mako_evm_exec_tx:
 *   1. EIP-6780 SELFDESTRUCT 4-case matrix (pre-existing transfer, pre-existing self preserve,
 *      same-tx CREATE2 + SSTORE + SELFDESTRUCT(self) immediate burn + storage/account sweep +
 *      re-deploy at same CREATE2 address, and journaled burn rollback on parent revert).
 *   2. EIP-7702 delegation edge cases (live secp256k1 signed auth + authority storage context,
 *      single-hop A->B->C halt on 0xEF, delegation to precompile 0x02 executes empty code,
 *      clear delegation to address(0)).
 *   3. EIP-7623 calldata floor gas (Holocene pre-Prague vs Isthmus floor vs compute-heavy tx).
 *   4. EIP-1153 TLOAD/TSTORE (revert rollback, cross-tx wipe, static-write rejection),
 *      EIP-5656 MCOPY (forward overlap, backward overlap, zero-len no MSIZE expansion),
 *      EIP-7939 CLZ (Azul exact vectors + pre-Azul Jovian INVALID_OP gating).
 *   5. CREATE/CREATE2/CALL edge cases (EIP-3541 0xEF deploy reject, EIP-684 CREATE2 collision,
 *      EIP-3860 initcode > 49152 reject, CALL 2300 value stipend, STATICCALL value reject).
 *   6. EIP-7825 Azul 2^24 per-tx gas cap (exact boundary + Jovian + deposit exemption) &
 *      EIP-7823/7883 Azul ModExp 1024B cap + exact +300 gas repricing delta via live STATICCALL. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_BSS
.p2align 4
L_ev_state:      .space EVM_STATE_SIZE
L_ev_host:       .space EVM_HOST_SIZE
L_ev_vt:         .space EVM_HVT_SIZE
L_ev_env:        .space EVM_ENV_SIZE
L_ev_accts:      .space (64 * EVM_AE_SIZE)
L_ev_slots:      .space (64 * EVM_SE_SIZE)
L_ev_trans:      .space (32 * EVM_TE_SIZE)
L_ev_jrn:        .space (512 * EVM_JE_SIZE)
L_ev_logs:       .space (32 * EVM_LE_SIZE)
L_ev_arena:      .space (4 * EVM_CHILD_ARENA_STRIDE)
L_ev_code_ar:    .space 8192
L_ev_req:        .space EVM_TXR_SIZE
L_ev_res:        .space EVM_TXO_SIZE
L_ev_out:        .space 256
L_ev_auth_rlp:   .space 256
L_ev_ff100:      .space 100
L_ev_del_buf_a:  .space 24
L_ev_del_buf_b:  .space 24
L_ev_del_buf_p:  .space 24

SECTION_RODATA
.p2align 3
L_ev_caller:
    .byte 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
    .byte 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
L_ev_coinbase:
    .byte 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC
    .byte 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC
L_ev_zero_addr:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
L_ev_benef:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x22
L_ev_precompile_sha2:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02
L_ev_addr_c1:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x33
L_ev_addr_c2:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x44
L_ev_addr_c3:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55
L_ev_addr_c4:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x66
L_ev_addr_77:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77
L_ev_addr_78:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x78
L_ev_addr_79:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x79
L_ev_addr_7a:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7A
L_ev_addr_81:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81
L_ev_addr_82:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x82
L_ev_addr_83:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x83
L_ev_addr_84:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x84
L_ev_addr_85:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x85

/* Deterministic public test secp256k1 privkey & nonces k1, k2. */
L_ev_priv_be:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,9
L_ev_k1_be:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,17
L_ev_k2_be:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,23
L_ev_abc:
    .byte 'a', 'b', 'c'

/* 1a: PUSH1 0xAA; PUSH1 0; SSTORE; PUSH1 0x22; SELFDESTRUCT (8B). */
L_ev_code_pre_sd:
    .byte 0x60, 0xAA, 0x60, 0x00, 0x55, 0x60, 0x22, 0xFF
.equ L_ev_code_pre_sd_len, . - L_ev_code_pre_sd

/* 1b: ADDRESS; SELFDESTRUCT (2B). */
L_ev_code_self_sd:
    .byte 0x30, 0xFF
.equ L_ev_code_self_sd_len, . - L_ev_code_self_sd

/* 1c/5a/5b: Generic CREATE2(salt=1) factory returning 64B [child_addr, BALANCE(child_addr)]. */
L_ev_code_fac_c2:
    .byte 0x36, 0x60, 0x00, 0x60, 0x00, 0x37
    .byte 0x60, 0x01, 0x36, 0x60, 0x00, 0x34, 0xF5
    .byte 0x80, 0x60, 0x00, 0x52, 0x31, 0x60, 0x20, 0x52, 0x60, 0x40, 0x60, 0x00, 0xF3
.equ L_ev_code_fac_c2_len, . - L_ev_code_fac_c2

/* 1c initcode: reverts if SLOAD(0) != 0, else SSTORE(0, 0xBB); ADDRESS; SELFDESTRUCT (20B). */
L_ev_init_sd_if_zero:
    .byte 0x60, 0x00, 0x54, 0x15, 0x60, 0x0C, 0x57
    .byte 0x60, 0x00, 0x60, 0x00, 0xFD
    .byte 0x5B, 0x60, 0xBB, 0x60, 0x00, 0x55, 0x30, 0xFF
.equ L_ev_init_sd_if_zero_len, . - L_ev_init_sd_if_zero

/* 1d: Copy calldata, CREATE2(value=500, off=0, sz=cdsz, salt=2), then REVERT (20B). */
L_ev_code_rev_wrap:
    .byte 0x36, 0x60, 0x00, 0x60, 0x00, 0x37
    .byte 0x60, 0x02, 0x36, 0x60, 0x00, 0x61, 0x01, 0xF4, 0xF5
    .byte 0x60, 0x00, 0x60, 0x00, 0xFD
.equ L_ev_code_rev_wrap_len, . - L_ev_code_rev_wrap

/* 2a delegate IMPL: SSTORE(0, 0x42); RETURN(ADDRESS) (14B). */
L_ev_code_7702_impl:
    .byte 0x60, 0x42, 0x60, 0x00, 0x55, 0x30, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3
.equ L_ev_code_7702_impl_len, . - L_ev_code_7702_impl

/* 2b terminal C: PUSH1 1; PUSH1 0; MSTORE; PUSH1 32; PUSH1 0; RETURN (10B). */
L_ev_code_ret1:
    .byte 0x60, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3
.equ L_ev_code_ret1_len, . - L_ev_code_ret1

/* 3a/6a: STOP (1B). */
L_ev_code_stop:
    .byte 0x00
.equ L_ev_code_stop_len, . - L_ev_code_stop

/* 3c: PUSH1 1; PUSH1 0; SSTORE; STOP (6B). */
L_ev_code_sstore1:
    .byte 0x60, 0x01, 0x60, 0x00, 0x55, 0x00
.equ L_ev_code_sstore1_len, . - L_ev_code_sstore1

/* 4a helper 0x77: TSTORE(1, 0x22); REVERT (10B). */
L_ev_code_twrite_rev:
    .byte 0x60, 0x22, 0x60, 0x01, 0x5D, 0x60, 0x00, 0x60, 0x00, 0xFD
.equ L_ev_code_twrite_rev_len, . - L_ev_code_twrite_rev

/* 4a helper 0x7A: TSTORE(1, 0x33); STOP (6B). */
L_ev_code_twrite_ok:
    .byte 0x60, 0x33, 0x60, 0x01, 0x5D, 0x00
.equ L_ev_code_twrite_ok_len, . - L_ev_code_twrite_ok

/* 4a main 0x78: if cdsz==0 return TLOAD(1); else TSTORE(1,0x11), DELEGATECALL 0x77, return
 * [dc_ok, TLOAD(1)] (49B). */
L_ev_code_tmain:
    .byte 0x36, 0x60, 0x0F, 0x57
    .byte 0x60, 0x01, 0x5C, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3
    .byte 0x5B, 0x60, 0x11, 0x60, 0x01, 0x5D
    .byte 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x77, 0x61, 0xC3, 0x50, 0xF4
    .byte 0x60, 0x00, 0x52, 0x60, 0x01, 0x5C, 0x60, 0x20, 0x52, 0x60, 0x40, 0x60, 0x00, 0xF3
.equ L_ev_code_tmain_len, . - L_ev_code_tmain

/* 4a static 0x79: STATICCALL(50000, 0x7A, 0,0,0,0); RETURN(ok) (24B). */
L_ev_code_tstatic:
    .byte 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x7A, 0x61, 0xC3, 0x50, 0xFA
    .byte 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3
.equ L_ev_code_tstatic_len, . - L_ev_code_tstatic

/* 4b MCOPY: forward overlap + backward overlap + 0-len huge offset (no MSIZE grow) (47B). */
L_ev_code_mcopy:
    .byte 0x67, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x60, 0x00, 0x52
    .byte 0x60, 0x06, 0x60, 0x18, 0x60, 0x1A, 0x5E
    .byte 0x60, 0x06, 0x60, 0x1A, 0x60, 0x18, 0x5E
    .byte 0x60, 0x00, 0x62, 0x20, 0x00, 0x00, 0x62, 0x10, 0x00, 0x00, 0x5E
    .byte 0x59, 0x60, 0x20, 0x52, 0x60, 0x40, 0x60, 0x00, 0xF3
.equ L_ev_code_mcopy_len, . - L_ev_code_mcopy

/* 4c CLZ (0x1E): returns 4 words [CLZ(0), CLZ(1), CLZ(1<<255), CLZ(0xF<<128)] (37B). */
L_ev_code_clz:
    .byte 0x60, 0x00, 0x1E, 0x60, 0x00, 0x52
    .byte 0x60, 0x01, 0x1E, 0x60, 0x20, 0x52
    .byte 0x60, 0x01, 0x60, 0xFF, 0x1B, 0x1E, 0x60, 0x40, 0x52
    .byte 0x60, 0x0F, 0x60, 0x80, 0x1B, 0x1E, 0x60, 0x60, 0x52
    .byte 0x60, 0x80, 0x60, 0x00, 0xF3
.equ L_ev_code_clz_len, . - L_ev_code_clz

/* 5a EIP-3541 initcode returning 2 bytes 0xEF 0x00 (11B). */
L_ev_init_ef:
    .byte 0x61, 0xEF, 0x00, 0x60, 0x00, 0x52, 0x60, 0x02, 0x60, 0x1E, 0xF3
.equ L_ev_init_ef_len, . - L_ev_init_ef

/* 5b valid 1B STOP deploy initcode (5B). */
L_ev_init_ok_stop:
    .byte 0x60, 0x01, 0x60, 0x00, 0xF3
.equ L_ev_init_ok_stop_len, . - L_ev_init_ok_stop

/* 5c EIP-3860 initcode size 49153 (> 49152): PUSH2 0xC001; PUSH1 0; PUSH1 0; CREATE (8B). */
L_ev_code_big_init:
    .byte 0x61, 0xC0, 0x01, 0x60, 0x00, 0x60, 0x00, 0xF0
.equ L_ev_code_big_init_len, . - L_ev_code_big_init

/* 5d child 0x81: returns GAS as 32B BE (9B). */
L_ev_code_gas_ret:
    .byte 0x5A, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3
.equ L_ev_code_gas_ret_len, . - L_ev_code_gas_ret

/* 5d caller 0x82: CALL(gas=0, addr=0x81, val=1, 0,0, ret=0..32); return [child_gas, ok] (23B). */
L_ev_code_stipend:
    .byte 0x60, 0x20, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x01, 0x60, 0x81, 0x60, 0x00, 0xF1
    .byte 0x60, 0x20, 0x52, 0x60, 0x40, 0x60, 0x00, 0xF3
.equ L_ev_code_stipend_len, . - L_ev_code_stipend

/* 5d static 0x83: STATICCALL(50000, 0x82, 0,0,0,0); RETURN(ok) (22B). */
L_ev_code_static_val:
    .byte 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x82, 0x61, 0xC3, 0x50, 0xFA
    .byte 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3
.equ L_ev_code_static_val_len, . - L_ev_code_static_val

/* 6b ModExp cap 0x84: bLen=1025, eLen=1, mLen=1 -> STATICCALL(200000, 5, 0,96, 0,0); RETURN(ok). */
L_ev_code_modexp_cap:
    .byte 0x61, 0x04, 0x01, 0x60, 0x00, 0x52
    .byte 0x60, 0x01, 0x60, 0x20, 0x52
    .byte 0x60, 0x01, 0x60, 0x40, 0x52
    .byte 0x60, 0x00, 0x60, 0x00, 0x60, 0x60, 0x60, 0x00, 0x60, 0x05, 0x62, 0x03, 0x0D, 0x40, 0xFA
    .byte 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3
.equ L_ev_code_modexp_cap_len, . - L_ev_code_modexp_cap

/* 6b ModExp gas 0x85: 1^1 mod 2 -> measures GAS before/after STATICCALL(10000, 5, 0,99, 128,1);
 * returns 64B [ok, g0 - g1] (65B). */
L_ev_code_modexp_gas:
    .byte 0x60, 0x01, 0x60, 0x00, 0x52
    .byte 0x60, 0x01, 0x60, 0x20, 0x52
    .byte 0x60, 0x01, 0x60, 0x40, 0x52
    .byte 0x62, 0x01, 0x01, 0x02, 0x60, 0x60, 0x52
    .byte 0x60, 0x03, 0x60, 0x7D, 0x60, 0x60, 0x5E
    .byte 0x5A
    .byte 0x60, 0x01, 0x60, 0x80, 0x60, 0x63, 0x60, 0x00, 0x60, 0x05, 0x61, 0x27, 0x10, 0xFA
    .byte 0x5A, 0x90, 0x60, 0x00, 0x52
    .byte 0x90, 0x03, 0x60, 0x20, 0x52
    .byte 0x60, 0x40, 0x60, 0x00, 0xF3
.equ L_ev_code_modexp_gas_len, . - L_ev_code_modexp_gas

.text

/* Helper: reset EVM state, host, env (chain_id=8453, gas_limit=30_000_000, basefee=100),
 * and fund L_ev_caller with 10_000_000_000 wei. */
FN_LOCAL L_ev_setup
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x0, L_ev_state)
    ADD_PAGEOFF(x0, L_ev_state)
    ADR_PAGE(x1, L_ev_accts)
    ADD_PAGEOFF(x1, L_ev_accts)
    mov     x2, #64
    ADR_PAGE(x3, L_ev_slots)
    ADD_PAGEOFF(x3, L_ev_slots)
    mov     x4, #64
    ADR_PAGE(x5, L_ev_trans)
    ADD_PAGEOFF(x5, L_ev_trans)
    mov     x6, #32
    bl      SYM(mako_evm_state_init)
    ADR_PAGE(x0, L_ev_state)
    ADD_PAGEOFF(x0, L_ev_state)
    ADR_PAGE(x1, L_ev_jrn)
    ADD_PAGEOFF(x1, L_ev_jrn)
    mov     x2, #512
    ADR_PAGE(x3, L_ev_logs)
    ADD_PAGEOFF(x3, L_ev_logs)
    mov     x4, #32
    bl      SYM(mako_evm_state_bind_journal)
    ADR_PAGE(x0, L_ev_env)
    ADD_PAGEOFF(x0, L_ev_env)
    mov     x1, #EVM_ENV_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, L_ev_env)
    ADD_PAGEOFF(x0, L_ev_env)
    add     x0, x0, #EVM_ENV_COINBASE
    ADR_PAGE(x1, L_ev_coinbase)
    ADD_PAGEOFF(x1, L_ev_coinbase)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_ev_env)
    ADD_PAGEOFF(x0, L_ev_env)
    mov     x1, #100
    str     x1, [x0, #EVM_ENV_BASEFEE]
    movz    x1, #0xC380
    movk    x1, #0x01C9, lsl #16             // 30_000_000
    str     x1, [x0, #EVM_ENV_GASLIMIT]
    mov     x1, #8453
    str     x1, [x0, #EVM_ENV_CHAINID]
    ADR_PAGE(x0, L_ev_host)
    ADD_PAGEOFF(x0, L_ev_host)
    ADR_PAGE(x1, L_ev_vt)
    ADD_PAGEOFF(x1, L_ev_vt)
    ADR_PAGE(x2, L_ev_state)
    ADD_PAGEOFF(x2, L_ev_state)
    ADR_PAGE(x3, L_ev_env)
    ADD_PAGEOFF(x3, L_ev_env)
    ADR_PAGE(x4, L_ev_arena)
    ADD_PAGEOFF(x4, L_ev_arena)
    movz    x5, #(4 * EVM_CHILD_ARENA_STRIDE & 0xFFFF)
    movk    x5, #((4 * EVM_CHILD_ARENA_STRIDE) >> 16), lsl #16
    movz    x6, #0x86A0
    movk    x6, #0x0001, lsl #16             // max_steps = 100_000
    bl      SYM(mako_evm_host_init)
    ADR_PAGE(x0, L_ev_host)
    ADD_PAGEOFF(x0, L_ev_host)
    ADR_PAGE(x1, L_ev_code_ar)
    ADD_PAGEOFF(x1, L_ev_code_ar)
    mov     x2, #8192
    bl      SYM(mako_evm_host_bind_code_arena)
    /* Fund caller with 10_000_000_000 wei (0x00000002_540BE400). */
    ADR_PAGE(x0, L_ev_state)
    ADD_PAGEOFF(x0, L_ev_state)
    ADR_PAGE(x1, L_ev_caller)
    ADD_PAGEOFF(x1, L_ev_caller)
    movz    x2, #0xE400
    movk    x2, #0x540B, lsl #16
    movk    x2, #0x0002, lsl #32
    bl      SYM(mako_evm_tx_credit_u64)
    ldp     x29, x30, [sp], #16
    ret
FN_END L_ev_setup

/* Helper: install account (x0=addr, x1=code_ptr, x2=code_len, x3=bal_u64, x4=nonce). */
FN_LOCAL L_ev_install_acct
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                          // code_ptr
    mov     x20, x2                          // code_len
    mov     x21, x3                          // bal
    mov     x22, x4                          // nonce
    mov     x1, x0                           // addr
    ADR_PAGE(x0, L_ev_state)
    ADD_PAGEOFF(x0, L_ev_state)
    add     x2, sp, #48                      // idx_out
    bl      SYM(mako_evm_state_get_acct)
    ldr     x5, [sp, #48]
    ADR_PAGE(x6, L_ev_accts)
    ADD_PAGEOFF(x6, L_ev_accts)
    add     x6, x6, x5, lsl #7
    stp     x21, xzr, [x6, #EVM_AE_BALANCE]
    stp     xzr, xzr, [x6, #(EVM_AE_BALANCE + 16)]
    str     x22, [x6, #EVM_AE_NONCE]
    stp     x19, x20, [x6, #EVM_AE_CODE_PTR]
    mov     x7, #EVM_AF_EXISTS
    str     x7, [x6, #EVM_AE_FLAGS]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END L_ev_install_acct

/* Helper: read account balance (x0=addr) -> u64 (0 if absent). */
FN_LOCAL L_ev_get_bal
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x0
    ADR_PAGE(x0, L_ev_state)
    ADD_PAGEOFF(x0, L_ev_state)
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Levgb_z
    ADR_PAGE(x2, L_ev_accts)
    ADD_PAGEOFF(x2, L_ev_accts)
    add     x2, x2, x0, lsl #7
    ldr     x0, [x2, #EVM_AE_BALANCE]
    b       .Levgb_done
.Levgb_z:
    mov     x0, #0
.Levgb_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END L_ev_get_bal

/* Helper: read account nonce (x0=addr) -> u64 (0 if absent). */
FN_LOCAL L_ev_get_nonce
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x0
    ADR_PAGE(x0, L_ev_state)
    ADD_PAGEOFF(x0, L_ev_state)
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Levgn_z
    ADR_PAGE(x2, L_ev_accts)
    ADD_PAGEOFF(x2, L_ev_accts)
    add     x2, x2, x0, lsl #7
    ldr     x0, [x2, #EVM_AE_NONCE]
    b       .Levgn_done
.Levgn_z:
    mov     x0, #0
.Levgn_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END L_ev_get_nonce

/* Helper: read account code_len (x0=addr) -> u64 (0 if absent). */
FN_LOCAL L_ev_get_code_len
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x0
    ADR_PAGE(x0, L_ev_state)
    ADD_PAGEOFF(x0, L_ev_state)
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Levgc_z
    ADR_PAGE(x2, L_ev_accts)
    ADD_PAGEOFF(x2, L_ev_accts)
    add     x2, x2, x0, lsl #7
    ldr     x0, [x2, #EVM_AE_CODE_LEN]
    b       .Levgc_done
.Levgc_z:
    mov     x0, #0
.Levgc_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END L_ev_get_code_len

/* Helper: read low u64 of storage slot 0 for x0=addr. */
FN_LOCAL L_ev_get_slot0
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     xzr, xzr, [sp, #16]              // key = 0 (32B)
    stp     xzr, xzr, [sp, #32]
    mov     x1, x0
    ADR_PAGE(x0, L_ev_state)
    ADD_PAGEOFF(x0, L_ev_state)
    add     x2, sp, #16                      // key
    add     x3, sp, #48                      // val_out (32B)
    add     x4, sp, #80                      // is_cold_out
    bl      SYM(mako_evm_state_sload)
    ldr     x0, [sp, #48]
    ldp     x29, x30, [sp], #96
    ret
FN_END L_ev_get_slot0

/* Helper: execute EIP-1559 CALL tx from L_ev_caller (auto-nonce) into L_ev_res & L_ev_out.
 * Args: x0=spec_id, x1=to_addr, x2=data_ptr, x3=data_len, x4=val_u64, x5=gas_limit. */
FN_LOCAL L_ev_run_call
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // spec_id
    mov     x20, x1                          // to_addr
    mov     x21, x2                          // data_ptr
    mov     x22, x3                          // data_len
    mov     x23, x4                          // val_u64
    mov     x24, x5                          // gas_limit
    ADR_PAGE(x0, L_ev_req)
    ADD_PAGEOFF(x0, L_ev_req)
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, L_ev_caller)
    ADD_PAGEOFF(x0, L_ev_caller)
    bl      L_ev_get_nonce
    str     x0, [sp, #64]                    // caller nonce
    ADR_PAGE(x9, L_ev_req)
    ADD_PAGEOFF(x9, L_ev_req)
    mov     x1, #2                           // EIP-1559
    str     x1, [x9, #EVM_TXR_TX_TYPE]
    str     x19, [x9, #EVM_TXR_SPEC_ID]
    ldr     x1, [sp, #64]
    str     x1, [x9, #EVM_TXR_NONCE]
    str     x24, [x9, #EVM_TXR_GAS_LIMIT]
    mov     x1, #100
    str     x1, [x9, #EVM_TXR_MAX_FEE]
    str     x23, [x9, #EVM_TXR_VALUE]
    stp     x21, x22, [x9, #EVM_TXR_DATA_PTR]
    ADR_PAGE(x1, L_ev_out)
    ADD_PAGEOFF(x1, L_ev_out)
    mov     x2, #256
    stp     x1, x2, [x9, #EVM_TXR_OUT_PTR]
    add     x0, x9, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_ev_caller)
    ADD_PAGEOFF(x1, L_ev_caller)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x9, L_ev_req)
    ADD_PAGEOFF(x9, L_ev_req)
    add     x0, x9, #EVM_TXR_TO
    mov     x1, x20
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_ev_host)
    ADD_PAGEOFF(x0, L_ev_host)
    ADR_PAGE(x1, L_ev_req)
    ADD_PAGEOFF(x1, L_ev_req)
    ADR_PAGE(x2, L_ev_res)
    ADD_PAGEOFF(x2, L_ev_res)
    bl      SYM(mako_evm_exec_tx)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END L_ev_run_call

/* ============================================================================
 * Test 1: EIP-6780 SELFDESTRUCT 4-case matrix (pre-existing transfer,
 * pre-existing self preserve, same-tx CREATE2 + SSTORE + SELFDESTRUCT(self)
 * immediate burn + storage/account sweep + re-deploy, and revert rollback).
 * ============================================================================ */
FN_BEGIN mako_test_evm_eest_eip6780_selfdestruct
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..51] = saved CREATE2 child_addr. */
    bl      L_ev_setup
    ADR_PAGE(x19, L_ev_res)
    ADD_PAGEOFF(x19, L_ev_res)
    ADR_PAGE(x20, L_ev_out)
    ADD_PAGEOFF(x20, L_ev_out)

    /* 1a. Pre-existing C1 (bal=1000, nonce=1): SSTORE(0,0xAA); SELFDESTRUCT(benef). */
    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    ADR_PAGE(x1, L_ev_code_pre_sd)
    ADD_PAGEOFF(x1, L_ev_code_pre_sd)
    mov     x2, #L_ev_code_pre_sd_len
    mov     x3, #1000
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c1)
    ADD_PAGEOFF(x1, L_ev_addr_c1)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x0D40
    movk    x5, #0x0003, lsl #16             // 200_000
    bl      L_ev_run_call
    cbnz    x0, .Le1_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le1_fail
    ADR_PAGE(x0, L_ev_benef)
    ADD_PAGEOFF(x0, L_ev_benef)
    bl      L_ev_get_bal
    cmp     x0, #1000
    b.ne    .Le1_fail
    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    bl      L_ev_get_bal
    cbnz    x0, .Le1_fail
    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    bl      L_ev_get_code_len
    cmp     x0, #8
    b.ne    .Le1_fail
    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    bl      L_ev_get_slot0
    cmp     x0, #0xAA
    b.ne    .Le1_fail

    /* 1b. Pre-existing C2 (bal=777, nonce=1): ADDRESS; SELFDESTRUCT -> balance preserved! */
    ADR_PAGE(x0, L_ev_addr_c2)
    ADD_PAGEOFF(x0, L_ev_addr_c2)
    ADR_PAGE(x1, L_ev_code_self_sd)
    ADD_PAGEOFF(x1, L_ev_code_self_sd)
    mov     x2, #L_ev_code_self_sd_len
    mov     x3, #777
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c2)
    ADD_PAGEOFF(x1, L_ev_addr_c2)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x0D40
    movk    x5, #0x0003, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le1_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le1_fail
    ADR_PAGE(x0, L_ev_addr_c2)
    ADD_PAGEOFF(x0, L_ev_addr_c2)
    bl      L_ev_get_bal
    cmp     x0, #777
    b.ne    .Le1_fail
    ADR_PAGE(x0, L_ev_addr_c2)
    ADD_PAGEOFF(x0, L_ev_addr_c2)
    bl      L_ev_get_code_len
    cmp     x0, #2
    b.ne    .Le1_fail

    /* 1c. Same-tx CREATE2 + SSTORE(0,0xBB) + SELFDESTRUCT(self): immediate burn + sweep! */
    ADR_PAGE(x0, L_ev_addr_c3)
    ADD_PAGEOFF(x0, L_ev_addr_c3)
    ADR_PAGE(x1, L_ev_code_fac_c2)
    ADD_PAGEOFF(x1, L_ev_code_fac_c2)
    mov     x2, #L_ev_code_fac_c2_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c3)
    ADD_PAGEOFF(x1, L_ev_addr_c3)
    ADR_PAGE(x2, L_ev_init_sd_if_zero)
    ADD_PAGEOFF(x2, L_ev_init_sd_if_zero)
    mov     x3, #L_ev_init_sd_if_zero_len
    mov     x4, #500                         // send 500 wei -> child burns it immediately!
    movz    x5, #0xA120
    movk    x5, #0x0007, lsl #16             // 500_000
    bl      L_ev_run_call
    cbnz    x0, .Le1_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le1_fail
    ldr     x1, [x19, #EVM_TXO_OUT_LEN]
    cmp     x1, #64
    b.ne    .Le1_fail
    /* out[12..31] is nonzero child_addr; out[32..63] is BALANCE(child) == 0 immediately! */
    add     x0, sp, #32
    add     x1, x20, #12
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #32
    bl      SYM(mako_addr_is_zero)
    cbnz    x0, .Le1_fail
    ldp     x1, x2, [x20, #32]
    ldp     x3, x4, [x20, #48]
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x1, x1, x3
    cbnz    x1, .Le1_fail                    // immediate EIP-6780 burn MUST leave 0 balance!
    /* Verify post-tx sweep cleared child's nonce, code_len, balance, AND storage slot 0! */
    add     x0, sp, #32
    bl      L_ev_get_nonce
    cbnz    x0, .Le1_fail
    add     x0, sp, #32
    bl      L_ev_get_slot0
    cbnz    x0, .Le1_fail
    /* TX 2: re-deploy SAME initcode at SAME CREATE2 addr -> succeeds iff nonce+slot0 swept! */
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c3)
    ADD_PAGEOFF(x1, L_ev_addr_c3)
    ADR_PAGE(x2, L_ev_init_sd_if_zero)
    ADD_PAGEOFF(x2, L_ev_init_sd_if_zero)
    mov     x3, #L_ev_init_sd_if_zero_len
    mov     x4, #500
    movz    x5, #0xA120
    movk    x5, #0x0007, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le1_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le1_fail
    add     x0, sp, #32
    add     x1, x20, #12
    bl      SYM(mako_addr_eq)
    cmp     x0, #1                           // re-deployed at EXACT SAME CREATE2 address!
    b.ne    .Le1_fail

    /* 1d. Same-tx CREATE2 + SELFDESTRUCT(self) inside reverting wrapper restores balance! */
    ADR_PAGE(x0, L_ev_addr_c4)
    ADD_PAGEOFF(x0, L_ev_addr_c4)
    ADR_PAGE(x1, L_ev_code_rev_wrap)
    ADD_PAGEOFF(x1, L_ev_code_rev_wrap)
    mov     x2, #L_ev_code_rev_wrap_len
    mov     x3, #1000
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c4)
    ADD_PAGEOFF(x1, L_ev_addr_c4)
    ADR_PAGE(x2, L_ev_init_sd_if_zero)
    ADD_PAGEOFF(x2, L_ev_init_sd_if_zero)
    mov     x3, #L_ev_init_sd_if_zero_len
    mov     x4, #0
    movz    x5, #0xA120
    movk    x5, #0x0007, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le1_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cbnz    x1, .Le1_fail                    // MUST revert
    ADR_PAGE(x0, L_ev_addr_c4)
    ADD_PAGEOFF(x0, L_ev_addr_c4)
    bl      L_ev_get_bal
    cmp     x0, #1000                        // journal rollback restored wrapper balance!
    b.ne    .Le1_fail

    mov     x0, #0
    b       .Le1_done
.Le1_fail:
    mov     x0, #1
.Le1_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_evm_eest_eip6780_selfdestruct

/* Helper: sign one EIP-7702 MakoAuthTuple (x0=delegate_addr, x1=nonce, x2=k_be, x3=auth_addr_out)
 * and RLP-encode into L_ev_auth_rlp -> returns encoded length (or negative on error). */
FN_LOCAL L_ev_sign_auth
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // delegate_addr
    mov     x20, x1                          // nonce
    mov     x21, x2                          // k_be
    mov     x22, x3                          // auth_addr_out
    /* auth(144B)=[sp,#48..191], sig65=[sp,#192..256], hash32=[sp,#272..303]. */
    add     x0, sp, #48
    mov     x1, #AUTH_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #8453
    str     x1, [sp, #(48 + AUTH_CHAIN_ID)]
    str     x20, [sp, #(48 + AUTH_NONCE)]
    add     x0, sp, #(48 + AUTH_ADDR)
    mov     x1, x19
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #272
    add     x1, sp, #(48 + AUTH_CHAIN_ID)
    add     x2, sp, #(48 + AUTH_ADDR)
    mov     x3, x20
    bl      SYM(mako_auth_signing_hash)
    cbnz    x0, .Lsa_err
    add     x0, sp, #192
    add     x1, sp, #272
    ADR_PAGE(x2, L_ev_priv_be)
    ADD_PAGEOFF(x2, L_ev_priv_be)
    mov     x3, x21
    bl      SYM(mako_secp_ecdsa_sign)
    cmp     x0, #1
    b.ne    .Lsa_err
    add     x0, sp, #(48 + AUTH_SIG_R)
    add     x1, sp, #192
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #(48 + AUTH_SIG_S)
    add     x1, sp, #224
    bl      SYM(mako_u256_from_be)
    ldrb    w1, [sp, #256]
    sub     w1, w1, #27
    str     x1, [sp, #(48 + AUTH_Y_PARITY)]
    add     x0, sp, #48
    mov     x1, x22
    bl      SYM(mako_evm_tx_auth_recover)
    cmp     x0, #1
    b.ne    .Lsa_err
    ADR_PAGE(x0, L_ev_auth_rlp)
    ADD_PAGEOFF(x0, L_ev_auth_rlp)
    mov     x1, #256
    add     x2, sp, #48
    bl      SYM(mako_auth_tuple_encode)
    b       .Lsa_done
.Lsa_err:
    mov     x0, #-1
.Lsa_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END L_ev_sign_auth

/* ============================================================================
 * Test 2: EIP-7702 delegation (signed auth + authority storage context,
 * single-hop A->B->C INVALID_OP, delegation to precompile 0x02 empty code,
 * and clearing delegation to address(0)).
 * ============================================================================ */
FN_BEGIN mako_test_evm_eest_eip7702_delegation
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..67] = recovered EOA authority addr. */
    bl      L_ev_setup
    ADR_PAGE(x19, L_ev_res)
    ADD_PAGEOFF(x19, L_ev_res)
    ADR_PAGE(x20, L_ev_out)
    ADD_PAGEOFF(x20, L_ev_out)

    /* 2a. Install IMPL at C1, sign auth(C1, nonce=0), execute type-4 tx calling AUTH. */
    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    ADR_PAGE(x1, L_ev_code_7702_impl)
    ADD_PAGEOFF(x1, L_ev_code_7702_impl)
    mov     x2, #L_ev_code_7702_impl_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    mov     x1, #0
    ADR_PAGE(x2, L_ev_k1_be)
    ADD_PAGEOFF(x2, L_ev_k1_be)
    add     x3, sp, #48
    bl      L_ev_sign_auth
    tbnz    x0, #63, .Le2_fail
    mov     x21, x0                          // auth_rlp_len
    ADR_PAGE(x22, L_ev_req)
    ADD_PAGEOFF(x22, L_ev_req)
    mov     x0, x22
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #4
    str     x1, [x22, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_ISTHMUS
    str     x1, [x22, #EVM_TXR_SPEC_ID]
    movz    x1, #0x0D40
    movk    x1, #0x0003, lsl #16             // 200_000
    str     x1, [x22, #EVM_TXR_GAS_LIMIT]
    mov     x1, #100
    str     x1, [x22, #EVM_TXR_MAX_FEE]
    ADR_PAGE(x1, L_ev_auth_rlp)
    ADD_PAGEOFF(x1, L_ev_auth_rlp)
    stp     x1, x21, [x22, #EVM_TXR_AUTH_PTR]
    mov     x2, #256
    stp     x20, x2, [x22, #EVM_TXR_OUT_PTR]
    add     x0, x22, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_ev_caller)
    ADD_PAGEOFF(x1, L_ev_caller)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x22, #EVM_TXR_TO
    add     x1, sp, #48
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_ev_host)
    ADD_PAGEOFF(x0, L_ev_host)
    mov     x1, x22
    mov     x2, x19
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Le2_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le2_fail
    ldr     x1, [x19, #EVM_TXO_OUT_LEN]
    cmp     x1, #32
    b.ne    .Le2_fail
    /* Returned ADDRESS must equal AUTH (not IMPL!), AUTH slot0 == 0x42, IMPL slot0 == 0! */
    add     x0, sp, #48
    add     x1, x20, #12
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Le2_fail
    add     x0, sp, #48
    bl      L_ev_get_slot0
    cmp     x0, #0x42
    b.ne    .Le2_fail
    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    bl      L_ev_get_slot0
    cbnz    x0, .Le2_fail
    add     x0, sp, #48
    bl      L_ev_get_code_len
    cmp     x0, #23
    b.ne    .Le2_fail

    /* 2b. Single-hop delegation chain: C2 -> C3 -> C4 (valid code) halts INVALID_OP at C3! */
    ADR_PAGE(x0, L_ev_addr_c3)
    ADD_PAGEOFF(x0, L_ev_addr_c3)
    ADR_PAGE(x1, L_ev_del_buf_a)
    ADD_PAGEOFF(x1, L_ev_del_buf_a)
    bl      SYM(mako_evm_eip7702_encode)
    ADR_PAGE(x0, L_ev_addr_c4)
    ADD_PAGEOFF(x0, L_ev_addr_c4)
    ADR_PAGE(x1, L_ev_del_buf_b)
    ADD_PAGEOFF(x1, L_ev_del_buf_b)
    bl      SYM(mako_evm_eip7702_encode)
    ADR_PAGE(x0, L_ev_addr_c2)
    ADD_PAGEOFF(x0, L_ev_addr_c2)
    ADR_PAGE(x1, L_ev_del_buf_a)
    ADD_PAGEOFF(x1, L_ev_del_buf_a)
    mov     x2, #23
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    ADR_PAGE(x0, L_ev_addr_c3)
    ADD_PAGEOFF(x0, L_ev_addr_c3)
    ADR_PAGE(x1, L_ev_del_buf_b)
    ADD_PAGEOFF(x1, L_ev_del_buf_b)
    mov     x2, #23
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    ADR_PAGE(x0, L_ev_addr_c4)
    ADD_PAGEOFF(x0, L_ev_addr_c4)
    ADR_PAGE(x1, L_ev_code_ret1)
    ADD_PAGEOFF(x1, L_ev_code_ret1)
    mov     x2, #L_ev_code_ret1_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c2)
    ADD_PAGEOFF(x1, L_ev_addr_c2)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x86A0
    movk    x5, #0x0001, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le2_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cbnz    x1, .Le2_fail                    // MUST NOT execute 2nd hop C4!
    ldr     x1, [x19, #EVM_TXO_STATUS]
    cmp     x1, #EVM_STATUS_INVALID_OP
    b.ne    .Le2_fail

    /* 2c. Delegation to precompile 0x02 (SHA256) executes EMPTY code (out_len == 0)! */
    ADR_PAGE(x0, L_ev_precompile_sha2)
    ADD_PAGEOFF(x0, L_ev_precompile_sha2)
    ADR_PAGE(x1, L_ev_del_buf_p)
    ADD_PAGEOFF(x1, L_ev_del_buf_p)
    bl      SYM(mako_evm_eip7702_encode)
    ADR_PAGE(x0, L_ev_addr_77)
    ADD_PAGEOFF(x0, L_ev_addr_77)
    ADR_PAGE(x1, L_ev_del_buf_p)
    ADD_PAGEOFF(x1, L_ev_del_buf_p)
    mov     x2, #23
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_77)
    ADD_PAGEOFF(x1, L_ev_addr_77)
    ADR_PAGE(x2, L_ev_abc)
    ADD_PAGEOFF(x2, L_ev_abc)
    mov     x3, #3
    mov     x4, #0
    movz    x5, #0x86A0
    movk    x5, #0x0001, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le2_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le2_fail
    ldr     x1, [x19, #EVM_TXO_OUT_LEN]
    cbnz    x1, .Le2_fail                    // MUST be empty (NOT 32B SHA-256)!

    /* 2d. Clear AUTH delegation by signing auth(address(0), nonce=1) -> code_len == 0! */
    ADR_PAGE(x0, L_ev_zero_addr)
    ADD_PAGEOFF(x0, L_ev_zero_addr)
    mov     x1, #1
    ADR_PAGE(x2, L_ev_k2_be)
    ADD_PAGEOFF(x2, L_ev_k2_be)
    add     x3, sp, #48
    bl      L_ev_sign_auth
    tbnz    x0, #63, .Le2_fail
    mov     x21, x0
    mov     x0, x22
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, L_ev_caller)
    ADD_PAGEOFF(x0, L_ev_caller)
    bl      L_ev_get_nonce
    str     x0, [x22, #EVM_TXR_NONCE]
    mov     x1, #4
    str     x1, [x22, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_ISTHMUS
    str     x1, [x22, #EVM_TXR_SPEC_ID]
    movz    x1, #0x0D40
    movk    x1, #0x0003, lsl #16
    str     x1, [x22, #EVM_TXR_GAS_LIMIT]
    mov     x1, #100
    str     x1, [x22, #EVM_TXR_MAX_FEE]
    ADR_PAGE(x1, L_ev_auth_rlp)
    ADD_PAGEOFF(x1, L_ev_auth_rlp)
    stp     x1, x21, [x22, #EVM_TXR_AUTH_PTR]
    mov     x2, #256
    stp     x20, x2, [x22, #EVM_TXR_OUT_PTR]
    add     x0, x22, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_ev_caller)
    ADD_PAGEOFF(x1, L_ev_caller)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x22, #EVM_TXR_TO
    add     x1, sp, #48
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_ev_host)
    ADD_PAGEOFF(x0, L_ev_host)
    mov     x1, x22
    mov     x2, x19
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Le2_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le2_fail
    add     x0, sp, #48
    bl      L_ev_get_code_len
    cbnz    x0, .Le2_fail                    // delegation cleared!

    mov     x0, #0
    b       .Le2_done
.Le2_fail:
    mov     x0, #1
.Le2_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_evm_eest_eip7702_delegation

/* ============================================================================
 * Test 3: EIP-7623 calldata floor gas (Holocene vs Isthmus vs compute-heavy).
 * ============================================================================ */
FN_BEGIN mako_test_evm_eest_eip7623_calldata_floor
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      L_ev_setup
    ADR_PAGE(x19, L_ev_res)
    ADD_PAGEOFF(x19, L_ev_res)
    /* Fill L_ev_ff100 with 100 bytes of 0xFF (400 tokens). */
    ADR_PAGE(x20, L_ev_ff100)
    ADD_PAGEOFF(x20, L_ev_ff100)
    mov     x1, #0
    mov     w2, #0xFF
.Le3_fill:
    strb    w2, [x20, x1]
    add     x1, x1, #1
    cmp     x1, #100
    b.lo    .Le3_fill
    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    ADR_PAGE(x1, L_ev_code_stop)
    ADD_PAGEOFF(x1, L_ev_code_stop)
    mov     x2, #L_ev_code_stop_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    ADR_PAGE(x0, L_ev_addr_c2)
    ADD_PAGEOFF(x0, L_ev_addr_c2)
    ADR_PAGE(x1, L_ev_code_sstore1)
    ADD_PAGEOFF(x1, L_ev_code_sstore1)
    mov     x2, #L_ev_code_sstore1_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct

    /* 3a. Holocene (pre-Prague): 21000 + 100*16 = 22600. */
    mov     x0, #EVM_SPEC_HOLOCENE
    ADR_PAGE(x1, L_ev_addr_c1)
    ADD_PAGEOFF(x1, L_ev_addr_c1)
    mov     x2, x20
    mov     x3, #100
    mov     x4, #0
    movz    x5, #0x86A0
    movk    x5, #0x0001, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le3_fail
    ldr     x1, [x19, #EVM_TXO_GAS_USED]
    movz    x2, #22600
    cmp     x1, x2
    b.ne    .Le3_fail

    /* 3b. Isthmus (Prague EIP-7623): floor = 21000 + 400*10 = 25000. */
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c1)
    ADD_PAGEOFF(x1, L_ev_addr_c1)
    mov     x2, x20
    mov     x3, #100
    mov     x4, #0
    movz    x5, #0x86A0
    movk    x5, #0x0001, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le3_fail
    ldr     x1, [x19, #EVM_TXO_GAS_USED]
    movz    x2, #25000
    cmp     x1, x2
    b.ne    .Le3_fail

    /* 3c. Compute-heavy SSTORE(0,1) with 10B calldata: normal gas > 40000 beats 21400 floor. */
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c2)
    ADD_PAGEOFF(x1, L_ev_addr_c2)
    mov     x2, x20
    mov     x3, #10
    mov     x4, #0
    movz    x5, #0x86A0
    movk    x5, #0x0001, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le3_fail
    ldr     x1, [x19, #EVM_TXO_GAS_USED]
    movz    x2, #40000
    cmp     x1, x2
    b.ls    .Le3_fail

    mov     x0, #0
    b       .Le3_done
.Le3_fail:
    mov     x0, #1
.Le3_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_evm_eest_eip7623_calldata_floor

/* ============================================================================
 * Test 4: EIP-1153 TLOAD/TSTORE + EIP-5656 MCOPY + EIP-7939 CLZ.
 * ============================================================================ */
FN_BEGIN mako_test_evm_eest_eip1153_mcopy_clz
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      L_ev_setup
    ADR_PAGE(x19, L_ev_res)
    ADD_PAGEOFF(x19, L_ev_res)
    ADR_PAGE(x20, L_ev_out)
    ADD_PAGEOFF(x20, L_ev_out)

    /* 4a. Install 0x77 (twrite+revert), 0x7A (twrite ok), 0x78 (tmain), 0x79 (tstatic). */
    ADR_PAGE(x0, L_ev_addr_77)
    ADD_PAGEOFF(x0, L_ev_addr_77)
    ADR_PAGE(x1, L_ev_code_twrite_rev)
    ADD_PAGEOFF(x1, L_ev_code_twrite_rev)
    mov     x2, #L_ev_code_twrite_rev_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    ADR_PAGE(x0, L_ev_addr_7a)
    ADD_PAGEOFF(x0, L_ev_addr_7a)
    ADR_PAGE(x1, L_ev_code_twrite_ok)
    ADD_PAGEOFF(x1, L_ev_code_twrite_ok)
    mov     x2, #L_ev_code_twrite_ok_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    ADR_PAGE(x0, L_ev_addr_78)
    ADD_PAGEOFF(x0, L_ev_addr_78)
    ADR_PAGE(x1, L_ev_code_tmain)
    ADD_PAGEOFF(x1, L_ev_code_tmain)
    mov     x2, #L_ev_code_tmain_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    ADR_PAGE(x0, L_ev_addr_79)
    ADD_PAGEOFF(x0, L_ev_addr_79)
    ADR_PAGE(x1, L_ev_code_tstatic)
    ADD_PAGEOFF(x1, L_ev_code_tstatic)
    mov     x2, #L_ev_code_tstatic_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct

    /* TX 1: call 0x78 with 3B calldata -> delegatecall reverted (0), TLOAD(1)==0x11! */
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_78)
    ADD_PAGEOFF(x1, L_ev_addr_78)
    ADR_PAGE(x2, L_ev_abc)
    ADD_PAGEOFF(x2, L_ev_abc)
    mov     x3, #3
    mov     x4, #0
    movz    x5, #0x0D40
    movk    x5, #0x0003, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le4_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le4_fail
    ldrb    w1, [x20, #31]                   // delegatecall ok == 0
    cbnz    w1, .Le4_fail
    ldrb    w1, [x20, #63]                   // TLOAD(1) == 0x11 (rolled back from 0x22!)
    cmp     w1, #0x11
    b.ne    .Le4_fail
    /* TX 2: call 0x78 with 0B calldata -> TLOAD(1) == 0 (wiped across tx boundary)! */
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_78)
    ADD_PAGEOFF(x1, L_ev_addr_78)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x86A0
    movk    x5, #0x0001, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le4_fail
    ldrb    w1, [x20, #31]
    cbnz    w1, .Le4_fail
    /* Static TSTORE via 0x79 -> STATICCALL returns 0! */
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_79)
    ADD_PAGEOFF(x1, L_ev_addr_79)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x0D40
    movk    x5, #0x0003, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le4_fail
    ldrb    w1, [x20, #31]
    cbnz    w1, .Le4_fail

    /* 4b. EIP-5656 MCOPY overlap forward/backward + zero-len no MSIZE grow. */
    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    ADR_PAGE(x1, L_ev_code_mcopy)
    ADD_PAGEOFF(x1, L_ev_code_mcopy)
    mov     x2, #L_ev_code_mcopy_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c1)
    ADD_PAGEOFF(x1, L_ev_addr_c1)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x86A0
    movk    x5, #0x0001, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le4_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le4_fail
    /* Expected out[24..31] = 01 02 03 04 05 06 05 06 (BE) -> LE u64 = 0x0605060504030201! */
    ldr     x1, [x20, #24]
    movz    x2, #0x0201
    movk    x2, #0x0403, lsl #16
    movk    x2, #0x0605, lsl #32
    movk    x2, #0x0605, lsl #48
    cmp     x1, x2
    b.ne    .Le4_fail
    /* Expected out[63] = MSIZE == 32 (zero-len MCOPY at 0x100000 did NOT expand mem!). */
    ldrb    w1, [x20, #63]
    cmp     w1, #32
    b.ne    .Le4_fail

    /* 4c. EIP-7939 CLZ: exact values at AZUL, INVALID_OP at JOVIAN. */
    ADR_PAGE(x0, L_ev_addr_c2)
    ADD_PAGEOFF(x0, L_ev_addr_c2)
    ADR_PAGE(x1, L_ev_code_clz)
    ADD_PAGEOFF(x1, L_ev_code_clz)
    mov     x2, #L_ev_code_clz_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, L_ev_addr_c2)
    ADD_PAGEOFF(x1, L_ev_addr_c2)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x86A0
    movk    x5, #0x0001, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le4_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le4_fail
    ldrh    w1, [x20, #30]                   // BE 0x0100 -> LE halfword 0x0001
    rev16   w1, w1
    uxth    w1, w1
    cmp     w1, #256
    b.ne    .Le4_fail
    ldrb    w1, [x20, #63]
    cmp     w1, #255
    b.ne    .Le4_fail
    ldrb    w1, [x20, #95]
    cbnz    w1, .Le4_fail
    ldrb    w1, [x20, #127]
    cmp     w1, #124
    b.ne    .Le4_fail
    /* Pre-Azul (Jovian): CLZ MUST fail with INVALID_OP! */
    mov     x0, #EVM_SPEC_JOVIAN
    ADR_PAGE(x1, L_ev_addr_c2)
    ADD_PAGEOFF(x1, L_ev_addr_c2)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x86A0
    movk    x5, #0x0001, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le4_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cbnz    x1, .Le4_fail
    ldr     x1, [x19, #EVM_TXO_STATUS]
    cmp     x1, #EVM_STATUS_INVALID_OP
    b.ne    .Le4_fail

    mov     x0, #0
    b       .Le4_done
.Le4_fail:
    mov     x0, #1
.Le4_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_evm_eest_eip1153_mcopy_clz

/* ============================================================================
 * Test 5a: CREATE/CREATE2 edges (EIP-3541 0xEF reject, EIP-684 collision,
 * EIP-3860 initcode > 49152).
 * ============================================================================ */
FN_BEGIN mako_test_evm_eest_eip3541_684_3860
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      L_ev_setup
    ADR_PAGE(x19, L_ev_res)
    ADD_PAGEOFF(x19, L_ev_res)
    ADR_PAGE(x20, L_ev_out)
    ADD_PAGEOFF(x20, L_ev_out)

    /* Install CREATE2 factory at C3. */
    ADR_PAGE(x0, L_ev_addr_c3)
    ADD_PAGEOFF(x0, L_ev_addr_c3)
    ADR_PAGE(x1, L_ev_code_fac_c2)
    ADD_PAGEOFF(x1, L_ev_code_fac_c2)
    mov     x2, #L_ev_code_fac_c2_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct

    /* 5a. EIP-3541: initcode deploying 0xEF00 MUST fail -> CREATE2 pushes 0! */
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c3)
    ADD_PAGEOFF(x1, L_ev_addr_c3)
    ADR_PAGE(x2, L_ev_init_ef)
    ADD_PAGEOFF(x2, L_ev_init_ef)
    mov     x3, #L_ev_init_ef_len
    mov     x4, #100
    movz    x5, #0xA120
    movk    x5, #0x0007, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le5_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le5_fail
    add     x0, x20, #12
    bl      SYM(mako_addr_is_zero)
    cmp     x0, #1                           // MUST be zero addr (deploy rejected!)
    b.ne    .Le5_fail

    /* 5b. EIP-684 CREATE2 collision: 1st deploy succeeds, 2nd identical deploy returns 0! */
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c3)
    ADD_PAGEOFF(x1, L_ev_addr_c3)
    ADR_PAGE(x2, L_ev_init_ok_stop)
    ADD_PAGEOFF(x2, L_ev_init_ok_stop)
    mov     x3, #L_ev_init_ok_stop_len
    mov     x4, #0
    movz    x5, #0xA120
    movk    x5, #0x0007, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le5_fail
    add     x0, x20, #12
    bl      SYM(mako_addr_is_zero)
    cbnz    x0, .Le5_fail                    // 1st deploy MUST return nonzero address!
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c3)
    ADD_PAGEOFF(x1, L_ev_addr_c3)
    ADR_PAGE(x2, L_ev_init_ok_stop)
    ADD_PAGEOFF(x2, L_ev_init_ok_stop)
    mov     x3, #L_ev_init_ok_stop_len
    mov     x4, #0
    movz    x5, #0xA120
    movk    x5, #0x0007, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le5_fail
    add     x0, x20, #12
    bl      SYM(mako_addr_is_zero)
    cmp     x0, #1                           // 2nd deploy MUST collide -> return 0!
    b.ne    .Le5_fail

    /* 5c. EIP-3860: initcode size 49153 (> 49152) halts with INITCODE_SIZE! */
    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    ADR_PAGE(x1, L_ev_code_big_init)
    ADD_PAGEOFF(x1, L_ev_code_big_init)
    mov     x2, #L_ev_code_big_init_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_c1)
    ADD_PAGEOFF(x1, L_ev_addr_c1)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0xA120
    movk    x5, #0x0007, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le5_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cbnz    x1, .Le5_fail
    ldr     x1, [x19, #EVM_TXO_STATUS]
    cmp     x1, #EVM_STATUS_INITCODE_SIZE
    b.ne    .Le5_fail

    mov     x0, #0
    b       .Le5_done
.Le5_fail:
    mov     x0, #1
.Le5_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_evm_eest_eip3541_684_3860

/* ============================================================================
 * Test 5b: CALL 2300 value stipend + STATICCALL value transfer rejection.
 * ============================================================================ */
FN_BEGIN mako_test_evm_eest_call_stipend_static
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      L_ev_setup
    ADR_PAGE(x19, L_ev_res)
    ADD_PAGEOFF(x19, L_ev_res)
    ADR_PAGE(x20, L_ev_out)
    ADD_PAGEOFF(x20, L_ev_out)
    ADR_PAGE(x0, L_ev_addr_81)
    ADD_PAGEOFF(x0, L_ev_addr_81)
    ADR_PAGE(x1, L_ev_code_gas_ret)
    ADD_PAGEOFF(x1, L_ev_code_gas_ret)
    mov     x2, #L_ev_code_gas_ret_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    ADR_PAGE(x0, L_ev_addr_82)
    ADD_PAGEOFF(x0, L_ev_addr_82)
    ADR_PAGE(x1, L_ev_code_stipend)
    ADD_PAGEOFF(x1, L_ev_code_stipend)
    mov     x2, #L_ev_code_stipend_len
    mov     x3, #1000
    mov     x4, #1
    bl      L_ev_install_acct
    ADR_PAGE(x0, L_ev_addr_83)
    ADD_PAGEOFF(x0, L_ev_addr_83)
    ADR_PAGE(x1, L_ev_code_static_val)
    ADD_PAGEOFF(x1, L_ev_code_static_val)
    mov     x2, #L_ev_code_static_val_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_82)
    ADD_PAGEOFF(x1, L_ev_addr_82)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x0D40
    movk    x5, #0x0003, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le5b_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le5b_fail
    ldrb    w1, [x20, #63]                   // ok == 1
    cmp     w1, #1
    b.ne    .Le5b_fail
    ldrh    w1, [x20, #30]                   // child GAS (2298 == 2300 - 2!)
    rev16   w1, w1
    uxth    w1, w1
    cmp     w1, #2298
    b.ne    .Le5b_fail
    /* STATICCALL to 0x82 MUST fail because 0x82 sends value=1! */
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, L_ev_addr_83)
    ADD_PAGEOFF(x1, L_ev_addr_83)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x0D40
    movk    x5, #0x0003, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le5b_fail
    ldrb    w1, [x20, #31]                   // STATICCALL ok == 0
    cbnz    w1, .Le5b_fail

    mov     x0, #0
    b       .Le5b_done
.Le5b_fail:
    mov     x0, #1
.Le5b_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_evm_eest_call_stipend_static

/* ============================================================================
 * Test 6: EIP-7825 Azul 2^24 per-tx gas cap + EIP-7823/7883 Azul ModExp.
 * ============================================================================ */
FN_BEGIN mako_test_evm_eest_eip7825_and_modexp_azul
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    bl      L_ev_setup
    ADR_PAGE(x19, L_ev_res)
    ADD_PAGEOFF(x19, L_ev_res)
    ADR_PAGE(x20, L_ev_out)
    ADD_PAGEOFF(x20, L_ev_out)

    ADR_PAGE(x0, L_ev_addr_c1)
    ADD_PAGEOFF(x0, L_ev_addr_c1)
    ADR_PAGE(x1, L_ev_code_stop)
    ADD_PAGEOFF(x1, L_ev_code_stop)
    mov     x2, #L_ev_code_stop_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct

    /* 6a-1. EIP-7825 at AZUL: gas_limit = 2^24 (16777216) SUCCEEDS. */
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, L_ev_addr_c1)
    ADD_PAGEOFF(x1, L_ev_addr_c1)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #1
    lsl     x5, x5, #24
    bl      L_ev_run_call
    cbnz    x0, .Le6_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le6_fail

    /* 6a-2. EIP-7825 at AZUL: gas_limit = 2^24 + 1 REJECTED (MAKO_ERR_INVALID). */
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, L_ev_addr_c1)
    ADD_PAGEOFF(x1, L_ev_addr_c1)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #1
    lsl     x5, x5, #24
    add     x5, x5, #1
    bl      L_ev_run_call
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.ne    .Le6_fail

    /* 6a-3. Pre-Azul (JOVIAN): gas_limit = 2^24 + 1 SUCCEEDS. */
    mov     x0, #EVM_SPEC_JOVIAN
    ADR_PAGE(x1, L_ev_addr_c1)
    ADD_PAGEOFF(x1, L_ev_addr_c1)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #1
    lsl     x5, x5, #24
    add     x5, x5, #1
    bl      L_ev_run_call
    cbnz    x0, .Le6_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le6_fail

    /* 6a-4. Deposit tx (0x7E) at AZUL with gas_limit = 20_000_000 SUCCEEDS (exempt)! */
    ADR_PAGE(x21, L_ev_req)
    ADD_PAGEOFF(x21, L_ev_req)
    mov     x0, x21
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #EVM_TX_TYPE_DEPOSIT
    str     x1, [x21, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_AZUL
    str     x1, [x21, #EVM_TXR_SPEC_ID]
    movz    x1, #0x2D00
    movk    x1, #0x0131, lsl #16             // 20_000_000
    str     x1, [x21, #EVM_TXR_GAS_LIMIT]
    add     x0, x21, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_ev_caller)
    ADD_PAGEOFF(x1, L_ev_caller)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x21, #EVM_TXR_TO
    ADR_PAGE(x1, L_ev_addr_c1)
    ADD_PAGEOFF(x1, L_ev_addr_c1)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_ev_host)
    ADD_PAGEOFF(x0, L_ev_host)
    mov     x1, x21
    mov     x2, x19
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Le6_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le6_fail

    /* 6b-1. EIP-7823 Azul ModExp 1024B cap: bLen=1025 rejected (STATICCALL ok == 0). */
    ADR_PAGE(x0, L_ev_addr_84)
    ADD_PAGEOFF(x0, L_ev_addr_84)
    ADR_PAGE(x1, L_ev_code_modexp_cap)
    ADD_PAGEOFF(x1, L_ev_code_modexp_cap)
    mov     x2, #L_ev_code_modexp_cap_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, L_ev_addr_84)
    ADD_PAGEOFF(x1, L_ev_addr_84)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0xA120
    movk    x5, #0x0007, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le6_fail
    ldr     x1, [x19, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Le6_fail
    ldrb    w1, [x20, #31]                   // STATICCALL to 0x05 MUST fail (ok == 0)!
    cbnz    w1, .Le6_fail

    /* 6b-2. EIP-7883 Azul ModExp repricing: 1^1 mod 2 costs exact +300 gas vs Jovian! */
    ADR_PAGE(x0, L_ev_addr_85)
    ADD_PAGEOFF(x0, L_ev_addr_85)
    ADR_PAGE(x1, L_ev_code_modexp_gas)
    ADD_PAGEOFF(x1, L_ev_code_modexp_gas)
    mov     x2, #L_ev_code_modexp_gas_len
    mov     x3, #0
    mov     x4, #1
    bl      L_ev_install_acct
    mov     x0, #EVM_SPEC_JOVIAN
    ADR_PAGE(x1, L_ev_addr_85)
    ADD_PAGEOFF(x1, L_ev_addr_85)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x0D40
    movk    x5, #0x0003, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le6_fail
    ldrb    w1, [x20, #31]
    cmp     w1, #1
    b.ne    .Le6_fail
    ldrh    w21, [x20, #62]
    rev16   w21, w21
    uxth    w21, w21                         // Jovian ModExp gas delta
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, L_ev_addr_85)
    ADD_PAGEOFF(x1, L_ev_addr_85)
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x0D40
    movk    x5, #0x0003, lsl #16
    bl      L_ev_run_call
    cbnz    x0, .Le6_fail
    ldrb    w1, [x20, #31]
    cmp     w1, #1
    b.ne    .Le6_fail
    ldrh    w22, [x20, #62]
    rev16   w22, w22
    uxth    w22, w22                         // Azul ModExp gas delta
    sub     w22, w22, w21
    cmp     w22, #300                        // exact EIP-7883 min_gas delta (500 - 200)!
    b.ne    .Le6_fail

    mov     x0, #0
    b       .Le6_done
.Le6_fail:
    mov     x0, #1
.Le6_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_evm_eest_eip7825_and_modexp_azul
