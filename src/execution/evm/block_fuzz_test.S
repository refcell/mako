/* Live bytecode CALL e2e tests for BLS12-381 (0x10/0x11) & P256VERIFY (0x100), plus
 * a 20-block multi-tx stateful Base/OP-Stack block fuzzer asserting 256-bit wei conservation,
 * journal/transient cleanliness, gas/DA-footprint bounds, bloom OR, and ring buffers. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"
#include "../../consensus/consensus.inc"

SECTION_RODATA
.balign 16
/* Universal 38B precompile caller:
 *   calldata[0..31]=target_addr, [32..63]=out_sz, [64..95]=call_gas, [96..]=input.
 *   Returns [call_ok (32B) || returndatasize (32B) || returndata]. */
L_bf_call_precompile:
    .byte 0x60, 0x60, 0x36, 0x03             // in_len = CALLDATASIZE - 96
    .byte 0x80, 0x60, 0x60, 0x5F, 0x37       // CALLDATACOPY(0, 96, in_len)
    .byte 0x60, 0x20, 0x35                   // outSz = CALLDATALOAD(32)
    .byte 0x61, 0x01, 0x00                   // outOff = 256
    .byte 0x82, 0x5F, 0x5F                   // inSz=in_len, inOff=0, val=0
    .byte 0x5F, 0x35                         // addr = CALLDATALOAD(0)
    .byte 0x60, 0x40, 0x35, 0xF1             // CALL(gas=CALLDATALOAD(64), addr, ...)
    .byte 0x60, 0xC0, 0x52                   // mem[192..223] = call_ok
    .byte 0x3D, 0x60, 0xE0, 0x52             // mem[224..255] = rdsize
    .byte 0x3D, 0x60, 0x40, 0x01             // ret_len = 64 + rdsize
    .byte 0x60, 0xC0, 0xF3                   // RETURN(192, 64 + rdsize)
L_bf_call_precompile_end:

/* Stateful fuzz contract (53B): SSTORE(v&3, (v&4)?v:0), TSTORE(7,v), LOG1(0,32,v),
 * REVERT if (v&3)==3 else RETURN(0,32). */
.balign 8
L_bf_fuzz_contract:
    .byte 0x5F, 0x35                         // 0x00: v = CALLDATALOAD(0)
    .byte 0x80, 0x5F, 0x52                   // 0x02: MSTORE(0, v)
    .byte 0x80, 0x60, 0x07, 0x5D             // 0x05: TSTORE(7, v)
    .byte 0x80, 0x60, 0x20, 0x5F, 0xA1       // 0x09: LOG1(0, 32, v)
    .byte 0x80, 0x60, 0x04, 0x16, 0x15       // 0x0E: (v & 4) == 0
    .byte 0x60, 0x1A, 0x57                   // 0x13: JUMPI 0x1A
    .byte 0x80                               // 0x16: DUP1 -> v
    .byte 0x60, 0x1C, 0x56                   // 0x17: JUMP 0x1C
    .byte 0x5B, 0x5F                         // 0x1A: JUMPDEST; PUSH0
    .byte 0x5B                               // 0x1C: JUMPDEST
    .byte 0x81, 0x60, 0x03, 0x16, 0x55       // 0x1D: SSTORE(v & 3, val)
    .byte 0x60, 0x03, 0x16, 0x60, 0x03, 0x14 // 0x22: (v & 3) == 3
    .byte 0x60, 0x30, 0x57                   // 0x28: JUMPI 0x30 (revert)
    .byte 0x60, 0x20, 0x5F, 0xF3             // 0x2B: RETURN(0, 32)
    .byte 0x00                               // 0x2F: STOP
    .byte 0x5B, 0x60, 0x20, 0x5F, 0xFD       // 0x30: JUMPDEST; REVERT(0, 32)
L_bf_fuzz_contract_end:

/* Official EIP-2537 MAP_FP_TO_G1 (0x10) vector. */
.balign 16
L_bf_map1_in:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x15,0x6c,0x8a,0x6a,0x2c,0x18,0x45,0x69,0xd6,0x9a,0x76,0xbe,0x14,0x4b,0x5c,0xdc
    .byte 0x51,0x41,0xd2,0xd2,0xca,0x4f,0xe3,0x41,0xf0,0x11,0xe2,0x5e,0x39,0x69,0xc5,0x5a
    .byte 0xd9,0xe9,0xb9,0xce,0x2e,0xb8,0x33,0xc8,0x1a,0x90,0x8e,0x5f,0xa4,0xac,0x5f,0x03
L_bf_map1_exp:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x18,0x4b,0xb6,0x65,0xc3,0x7f,0xf5,0x61,0xa8,0x9e,0xc2,0x12,0x2d,0xd3,0x43,0xf2
    .byte 0x0e,0x0f,0x4c,0xbc,0xae,0xc8,0x4e,0x3c,0x30,0x52,0xea,0x81,0xd1,0x83,0x4e,0x19
    .byte 0x2c,0x42,0x60,0x74,0xb0,0x2e,0xd3,0xdc,0xa4,0xe7,0x67,0x6c,0xe4,0xce,0x48,0xba
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x04,0x40,0x7b,0x8d,0x35,0xaf,0x4d,0xac,0xc8,0x09,0x92,0x70,0x71,0xfc,0x04,0x05
    .byte 0x21,0x8f,0x14,0x01,0xa6,0xd1,0x5a,0xf7,0x75,0x81,0x0e,0x4e,0x46,0x00,0x64,0xbc
    .byte 0xc9,0x46,0x8b,0xee,0xba,0x82,0xfd,0xc7,0x51,0xbe,0x70,0x47,0x6c,0x88,0x8b,0xf3

/* Official EIP-2537 MAP_FP2_TO_G2 (0x11) vector. */
L_bf_map2_in:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x07,0x35,0x5d,0x25,0xca,0xf6,0xe7,0xf2,0xf0,0xcb,0x28,0x12,0xca,0x0e,0x51,0x3b
    .byte 0xd0,0x26,0xed,0x09,0xdd,0xa6,0x5b,0x17,0x75,0x00,0xfa,0x31,0x71,0x4e,0x09,0xea
    .byte 0x0d,0xed,0x3a,0x07,0x8b,0x52,0x6b,0xed,0x33,0x07,0xf8,0x04,0xd4,0xb9,0x3b,0x04
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x02,0x82,0x9c,0xe3,0xc0,0x21,0x33,0x9c,0xcb,0x5c,0xaf,0x3e,0x18,0x7f,0x63,0x70
    .byte 0xe1,0xe2,0xa3,0x11,0xde,0xc9,0xb7,0x53,0x63,0x11,0x70,0x63,0xab,0x20,0x15,0x60
    .byte 0x3f,0xf5,0x2c,0x3d,0x3b,0x98,0xf1,0x9c,0x2f,0x65,0x57,0x5e,0x99,0xe8,0xb7,0x8c
L_bf_map2_exp:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0xe7,0xf4,0x56,0x8a,0x82,0xb4,0xb7,0xdc,0x1f,0x14,0xc6,0xaa,0xa0,0x55,0xed
    .byte 0xf5,0x15,0x02,0x31,0x9c,0x72,0x3c,0x4d,0xc2,0x68,0x8c,0x7f,0xe5,0x94,0x4c,0x21
    .byte 0x3f,0x51,0x03,0x28,0x08,0x23,0x96,0x51,0x57,0x34,0xb6,0x61,0x2c,0x4e,0x7b,0xb7
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x12,0x6b,0x85,0x5e,0x9e,0x69,0xb1,0xf6,0x91,0xf8,0x16,0xe4,0x8a,0xc6,0x97,0x76
    .byte 0x64,0xd2,0x4d,0x99,0xf8,0x72,0x48,0x68,0xa1,0x84,0x18,0x64,0x69,0xdd,0xfd,0x46
    .byte 0x17,0x36,0x7e,0x94,0x52,0x7d,0x4b,0x74,0xfc,0x86,0x41,0x34,0x83,0xaf,0xb3,0x5b
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x0c,0xae,0xad,0x0f,0xd7,0xb6,0x17,0x6c,0x01,0x43,0x68,0x33,0xc7,0x9d,0x30,0x5c
    .byte 0x78,0xbe,0x30,0x7d,0xa5,0xf6,0xaf,0x6c,0x13,0x3c,0x47,0x31,0x1d,0xef,0x6f,0xf1
    .byte 0xe0,0xba,0xbf,0x57,0xa0,0xfb,0x55,0x39,0xfc,0xe7,0xee,0x12,0x40,0x7b,0x0a,0x42
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x14,0x98,0xaa,0xdc,0xf7,0xae,0x2b,0x34,0x52,0x43,0xe2,0x81,0xae,0x07,0x6d,0xf6
    .byte 0xde,0x84,0x45,0x5d,0x76,0x6a,0xb6,0xfc,0xda,0xad,0x71,0xfa,0xb6,0x0a,0xbb,0x2e
    .byte 0x8b,0x98,0x0a,0x44,0x00,0x43,0xcd,0x30,0x5d,0xb0,0x9d,0x28,0x3c,0x89,0x5e,0x3d

/* Official RFC 6979 A.2.5 P-256 SHA-256("sample") vector (160B). */
L_bf_p256_in:
    .byte 0xaf,0x2b,0xdb,0xe1,0xaa,0x9b,0x6e,0xc1,0xe2,0xad,0xe1,0xd6,0x94,0xf4,0x1f,0xc7
    .byte 0x1a,0x83,0x1d,0x02,0x68,0xe9,0x89,0x15,0x62,0x11,0x3d,0x8a,0x62,0xad,0xd1,0xbf
    .byte 0xef,0xd4,0x8b,0x2a,0xac,0xb6,0xa8,0xfd,0x11,0x40,0xdd,0x9c,0xd4,0x5e,0x81,0xd6
    .byte 0x9d,0x2c,0x87,0x7b,0x56,0xaa,0xf9,0x91,0xc3,0x4d,0x0e,0xa8,0x4e,0xaf,0x37,0x16
    .byte 0xf7,0xcb,0x1c,0x94,0x2d,0x65,0x7c,0x41,0xd4,0x36,0xc7,0xa1,0xb6,0xe2,0x9f,0x65
    .byte 0xf3,0xe9,0x00,0xdb,0xb9,0xaf,0xf4,0x06,0x4d,0xc4,0xab,0x2f,0x84,0x3a,0xcd,0xa8
    .byte 0x60,0xfe,0xd4,0xba,0x25,0x5a,0x9d,0x31,0xc9,0x61,0xeb,0x74,0xc6,0x35,0x6d,0x68
    .byte 0xc0,0x49,0xb8,0x92,0x3b,0x61,0xfa,0x6c,0xe6,0x69,0x62,0x2e,0x60,0xf2,0x9f,0xb6
    .byte 0x79,0x03,0xfe,0x10,0x08,0xb8,0xbc,0x99,0xa4,0x1a,0xe9,0xe9,0x56,0x28,0xbc,0x64
    .byte 0xf2,0xf1,0xb2,0x0c,0x2d,0x7e,0x9f,0x51,0x77,0xa3,0xc2,0x94,0xd4,0x46,0x22,0x99

.balign 8
L_bf_beacon_addr:
    .byte 0x00,0x0f,0x3d,0xf6,0xd7,0x32,0x80,0x7e,0xf1,0x31
    .byte 0x9f,0xb7,0xb8,0xbb,0x85,0x22,0xd0,0xbe,0xac,0x02
L_bf_hist_addr:
    .byte 0x00,0x00,0xf9,0x08,0x27,0xf1,0xc5,0x3a,0x10,0xcb
    .byte 0x7a,0x02,0x33,0x5b,0x17,0x53,0x20,0x00,0x29,0x35
L_bf_l1block_addr:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x15
L_bf_depositor_addr:
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0x00,0x01
L_bf_specs:
    .byte EVM_SPEC_BEDROCK, EVM_SPEC_REGOLITH, EVM_SPEC_ECOTONE, EVM_SPEC_ISTHMUS
    .byte EVM_SPEC_JOVIAN, EVM_SPEC_AZUL, EVM_SPEC_DENIM, EVM_SPEC_EVEREST
L_bf_l1_vars:
    .byte MAKO_L1INFO_BEDROCK, MAKO_L1INFO_BEDROCK, MAKO_L1INFO_ECOTONE, MAKO_L1INFO_ISTHMUS
    .byte MAKO_L1INFO_JOVIAN, MAKO_L1INFO_JOVIAN, MAKO_L1INFO_JOVIAN, MAKO_L1INFO_JOVIAN

    .bss
    .balign 16
L_bf_accts:    .skip (64 * EVM_AE_SIZE)
L_bf_slots:    .skip (256 * EVM_SE_SIZE)
L_bf_trans:    .skip (32 * EVM_TE_SIZE)
L_bf_jrn:      .skip (512 * EVM_JE_SIZE)
L_bf_logs:     .skip (128 * EVM_LE_SIZE)
L_bf_arena:    .skip (2 * EVM_CHILD_ARENA_STRIDE)
L_bf_code:     .skip 4096
L_bf_state:    .skip EVM_STATE_SIZE
L_bf_vt:       .skip EVM_HVT_SIZE
L_bf_env:      .skip EVM_ENV_SIZE
L_bf_host:     .skip EVM_HOST_SIZE
L_bf_txs:      .skip (4 * EVM_TXR_SIZE)
L_bf_recs:     .skip (4 * EVM_TXO_SIZE)
L_bf_breq:     .skip EVM_BREQ_SIZE
L_bf_bres:     .skip EVM_BRES_SIZE
L_bf_l1_info:  .skip L1INFO_SIZE
L_bf_l1_fee:   .skip EVM_L1F_SIZE
L_bf_l1_cd:    .skip 288
L_bf_cd:       .skip 384
L_bf_out:      .skip 512
L_bf_bloom:    .skip 256
L_bf_cd1:      .skip 32
L_bf_cd2:      .skip 32
L_bf_prng:     .skip 32
L_bf_addr_a1:  .skip 24
L_bf_addr_a2:  .skip 24
L_bf_addr_c1:  .skip 24

    .text

/* Helper: L_bf_init_host(code_ptr=x0, code_len=x1) -> sets up state, host, env, a1/a2/c1. */
L_bf_init_host:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x21, x0
    mov     x22, x1

    ADR_PAGE(x19, L_bf_state)
    ADD_PAGEOFF(x19, L_bf_state)
    mov     x0, x19
    ADR_PAGE(x1, L_bf_accts)
    ADD_PAGEOFF(x1, L_bf_accts)
    mov     x2, #64
    ADR_PAGE(x3, L_bf_slots)
    ADD_PAGEOFF(x3, L_bf_slots)
    mov     x4, #256
    ADR_PAGE(x5, L_bf_trans)
    ADD_PAGEOFF(x5, L_bf_trans)
    mov     x6, #32
    bl      SYM(mako_evm_state_init)
    mov     x0, x19
    ADR_PAGE(x1, L_bf_jrn)
    ADD_PAGEOFF(x1, L_bf_jrn)
    mov     x2, #512
    ADR_PAGE(x3, L_bf_logs)
    ADD_PAGEOFF(x3, L_bf_logs)
    mov     x4, #128
    bl      SYM(mako_evm_state_bind_journal)

    ADR_PAGE(x20, L_bf_env)
    ADD_PAGEOFF(x20, L_bf_env)
    mov     x0, x20
    mov     x1, #EVM_ENV_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x4, #0x4240
    movk    x4, #0x6700, lsl #16
    str     x4, [x20, #EVM_ENV_TIMESTAMP]
    mov     x4, #8190
    str     x4, [x20, #EVM_ENV_NUMBER]
    movz    x4, #0x9680
    movk    x4, #0x0098, lsl #16             // 10_000_000 block gas limit
    str     x4, [x20, #EVM_ENV_GASLIMIT]
    mov     x4, #8453
    str     x4, [x20, #EVM_ENV_CHAINID]
    mov     x4, #10
    str     x4, [x20, #EVM_ENV_BASEFEE]
    mov     w4, #0xCC
    strb    w4, [x20, #(EVM_ENV_COINBASE + 19)]

    ADR_PAGE(x23, L_bf_host)
    ADD_PAGEOFF(x23, L_bf_host)
    mov     x0, x23
    ADR_PAGE(x1, L_bf_vt)
    ADD_PAGEOFF(x1, L_bf_vt)
    mov     x2, x19
    mov     x3, x20
    ADR_PAGE(x4, L_bf_arena)
    ADD_PAGEOFF(x4, L_bf_arena)
    movz    x5, #0x8400
    movk    x5, #0x0001, lsl #16             // 2 * 49664
    mov     x6, #4096
    bl      SYM(mako_evm_host_init)
    mov     x0, x23
    ADR_PAGE(x1, L_bf_code)
    ADD_PAGEOFF(x1, L_bf_code)
    mov     x2, #4096
    bl      SYM(mako_evm_host_bind_code_arena)

    /* Addresses: a1=0x..A1, a2=0x..A2, c1=0x..B1 (outside precompile ranges). */
    ADR_PAGE(x0, L_bf_addr_a1)
    ADD_PAGEOFF(x0, L_bf_addr_a1)
    mov     x1, #72
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, L_bf_addr_a1)
    ADD_PAGEOFF(x0, L_bf_addr_a1)
    mov     w4, #0xA1
    strb    w4, [x0, #19]
    ADR_PAGE(x0, L_bf_addr_a2)
    ADD_PAGEOFF(x0, L_bf_addr_a2)
    mov     w4, #0xA2
    strb    w4, [x0, #19]
    ADR_PAGE(x0, L_bf_addr_c1)
    ADD_PAGEOFF(x0, L_bf_addr_c1)
    mov     w4, #0xB1
    strb    w4, [x0, #19]

    /* Seed a1 & a2 with 10^16 wei each, and c1 with contract code. */
    sub     sp, sp, #16
    mov     x0, x19
    ADR_PAGE(x1, L_bf_addr_a1)
    ADD_PAGEOFF(x1, L_bf_addr_a1)
    mov     x2, sp
    bl      SYM(mako_evm_state_get_acct)
    ldr     x24, [sp]
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x4, x4, x24, lsl #7
    movz    x5, #0x4000
    movk    x5, #0x86F2, lsl #16
    movk    x5, #0x0023, lsl #32             // ~1e16 wei
    str     x5, [x4, #EVM_AE_BALANCE]
    mov     x5, #EVM_AF_EXISTS
    str     x5, [x4, #EVM_AE_FLAGS]

    mov     x0, x19
    ADR_PAGE(x1, L_bf_addr_a2)
    ADD_PAGEOFF(x1, L_bf_addr_a2)
    mov     x2, sp
    bl      SYM(mako_evm_state_get_acct)
    ldr     x24, [sp]
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x4, x4, x24, lsl #7
    movz    x5, #0x4000
    movk    x5, #0x86F2, lsl #16
    movk    x5, #0x0023, lsl #32
    str     x5, [x4, #EVM_AE_BALANCE]
    mov     x5, #EVM_AF_EXISTS
    str     x5, [x4, #EVM_AE_FLAGS]

    mov     x0, x19
    ADR_PAGE(x1, L_bf_addr_c1)
    ADD_PAGEOFF(x1, L_bf_addr_c1)
    mov     x2, sp
    bl      SYM(mako_evm_state_get_acct)
    ldr     x24, [sp]
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x4, x4, x24, lsl #7
    stp     x21, x22, [x4, #EVM_AE_CODE_PTR]
    mov     x5, #EVM_AF_EXISTS
    str     x5, [x4, #EVM_AE_FLAGS]
    add     sp, sp, #16

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Helper: L_bf_sum_balances(EvmState *st=x0, u64 out256[4]=x1). */
L_bf_sum_balances:
    ldr     x2, [x0, #EVM_ST_ACCTS_PTR]
    ldr     x3, [x0, #EVM_ST_ACCTS_LEN]
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    mov     x7, #0
    mov     x8, #0
.Lbs_loop:
    cmp     x8, x3
    b.hs    .Lbs_done
    add     x9, x2, x8, lsl #7
    ldp     x10, x11, [x9, #EVM_AE_BALANCE]
    ldp     x12, x13, [x9, #(EVM_AE_BALANCE + 16)]
    adds    x4, x4, x10
    adcs    x5, x5, x11
    adcs    x6, x6, x12
    adc     x7, x7, x13
    add     x8, x8, #1
    b       .Lbs_loop
.Lbs_done:
    stp     x4, x5, [x1]
    stp     x6, x7, [x1, #16]
    ret

/* Helper: L_bf_run_precompile_tx(target=x0, out_sz=x1, in_ptr=x2, in_len=x3,
 *                                nonce=x4, spec=x5, call_gas=x6) -> gas_used or -1. */
L_bf_run_precompile_tx:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                          // target addr (u16)
    mov     x20, x1                          // out_sz
    mov     x21, x2                          // in_ptr
    mov     x22, x3                          // in_len
    mov     x23, x4                          // nonce
    mov     x24, x5                          // spec
    mov     x27, x6                          // call_gas (u24)

    ADR_PAGE(x25, L_bf_cd)
    ADD_PAGEOFF(x25, L_bf_cd)
    mov     x0, x25
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    /* Store big-endian target[30..31], out_sz[62..63], call_gas[93..95]. */
    lsr     x4, x19, #8
    strb    w4, [x25, #30]
    strb    w19, [x25, #31]
    lsr     x4, x20, #8
    strb    w4, [x25, #62]
    strb    w20, [x25, #63]
    lsr     x4, x27, #16
    strb    w4, [x25, #93]
    lsr     x4, x27, #8
    strb    w4, [x25, #94]
    strb    w27, [x25, #95]
    add     x0, x25, #96
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bytes_copy)

    ADR_PAGE(x26, L_bf_txs)
    ADD_PAGEOFF(x26, L_bf_txs)
    mov     x0, x26
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x4, #2
    str     x4, [x26, #EVM_TXR_TX_TYPE]
    str     x24, [x26, #EVM_TXR_SPEC_ID]
    add     x0, x26, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_bf_addr_a1)
    ADD_PAGEOFF(x1, L_bf_addr_a1)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x26, #EVM_TXR_TO
    ADR_PAGE(x1, L_bf_addr_c1)
    ADD_PAGEOFF(x1, L_bf_addr_c1)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    str     x23, [x26, #EVM_TXR_NONCE]
    movz    x4, #0x4240
    movk    x4, #0x000F, lsl #16             // 1_000_000 gas
    str     x4, [x26, #EVM_TXR_GAS_LIMIT]
    mov     x4, #20
    str     x4, [x26, #EVM_TXR_MAX_FEE]
    mov     x4, #5
    str     x4, [x26, #EVM_TXR_MAX_PRIO]
    str     x25, [x26, #EVM_TXR_DATA_PTR]
    add     x4, x22, #96
    str     x4, [x26, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x4, L_bf_out)
    ADD_PAGEOFF(x4, L_bf_out)
    str     x4, [x26, #EVM_TXR_OUT_PTR]
    mov     x4, #512
    str     x4, [x26, #EVM_TXR_OUT_CAP]

    ADR_PAGE(x0, L_bf_host)
    ADD_PAGEOFF(x0, L_bf_host)
    mov     x1, x26
    ADR_PAGE(x2, L_bf_recs)
    ADD_PAGEOFF(x2, L_bf_recs)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lrpt_err
    ADR_PAGE(x0, L_bf_state)
    ADD_PAGEOFF(x0, L_bf_state)
    bl      SYM(mako_evm_state_commit_tx)
    ADR_PAGE(x4, L_bf_recs)
    ADD_PAGEOFF(x4, L_bf_recs)
    ldr     x0, [x4, #EVM_TXO_SUCCESS]
    cmp     x0, #1
    b.ne    .Lrpt_err
    ldr     x0, [x4, #EVM_TXO_GAS_USED]
    b       .Lrpt_done
.Lrpt_err:
    mov     x0, #-1
.Lrpt_done:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

/* Test 1: Live EVM bytecode CALL e2e for BLS12-381 0x10/0x11 and P256VERIFY 0x100. */
FN_BEGIN mako_test_evm_precompiles_live_call_e2e
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    ADR_PAGE(x0, L_bf_call_precompile)
    ADD_PAGEOFF(x0, L_bf_call_precompile)
    mov     x1, #(L_bf_call_precompile_end - L_bf_call_precompile)
    bl      L_bf_init_host
    ADR_PAGE(x19, L_bf_out)
    ADD_PAGEOFF(x19, L_bf_out)
    ADR_PAGE(x20, L_bf_recs)
    ADD_PAGEOFF(x20, L_bf_recs)

    /* 1a. Live CALL -> 0x10 (BLS12_MAP_FP_TO_G1): exact 128B G1 output match. */
    mov     x0, #0x10
    mov     x1, #128
    ADR_PAGE(x2, L_bf_map1_in)
    ADD_PAGEOFF(x2, L_bf_map1_in)
    mov     x3, #64
    mov     x4, #0
    mov     x5, #EVM_SPEC_ISTHMUS
    movz    x6, #0x8000
    bl      L_bf_run_precompile_tx
    tbnz    x0, #63, .Lplc_fail
    ldr     x1, [x20, #EVM_TXO_OUT_LEN]
    cmp     x1, #192
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #31]
    cmp     w1, #1                           // CALL pushed 1
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #63]
    cmp     w1, #128                         // RETURNDATASIZE == 128
    b.ne    .Lplc_fail
    add     x0, x19, #64
    ADR_PAGE(x1, L_bf_map1_exp)
    ADD_PAGEOFF(x1, L_bf_map1_exp)
    mov     x2, #128
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lplc_fail

    /* 1b. Live CALL -> 0x11 (BLS12_MAP_FP2_TO_G2): exact 256B G2 output match. */
    mov     x0, #0x11
    mov     x1, #256
    ADR_PAGE(x2, L_bf_map2_in)
    ADD_PAGEOFF(x2, L_bf_map2_in)
    mov     x3, #128
    mov     x4, #1
    mov     x5, #EVM_SPEC_ISTHMUS
    movz    x6, #0x0003, lsl #16
    bl      L_bf_run_precompile_tx
    tbnz    x0, #63, .Lplc_fail
    ldr     x1, [x20, #EVM_TXO_OUT_LEN]
    cmp     x1, #320
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #31]
    cmp     w1, #1
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #62]
    cmp     w1, #1                           // 0x0100 == 256
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #63]
    cbnz    w1, .Lplc_fail
    add     x0, x19, #64
    ADR_PAGE(x1, L_bf_map2_exp)
    ADD_PAGEOFF(x1, L_bf_map2_exp)
    mov     x2, #256
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lplc_fail

    /* 1c. Live CALL(gas=5000) -> 0x100 (P256VERIFY, Isthmus RIP-7212 = 3450): SUCCEEDS! */
    mov     x0, #0x100
    mov     x1, #32
    ADR_PAGE(x2, L_bf_p256_in)
    ADD_PAGEOFF(x2, L_bf_p256_in)
    mov     x3, #160
    mov     x4, #2
    mov     x5, #EVM_SPEC_ISTHMUS
    movz    x6, #5000
    bl      L_bf_run_precompile_tx
    tbnz    x0, #63, .Lplc_fail
    ldr     x1, [x20, #EVM_TXO_OUT_LEN]
    cmp     x1, #96
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #31]
    cmp     w1, #1
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #63]
    cmp     w1, #32
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #95]
    cmp     w1, #1                           // valid signature -> 1
    b.ne    .Lplc_fail

    /* 1d. Live CALL(gas=5000) -> 0x100 (Azul EIP-7951 = 6900): OOG (call_ok == 0)! */
    mov     x0, #0x100
    mov     x1, #32
    ADR_PAGE(x2, L_bf_p256_in)
    ADD_PAGEOFF(x2, L_bf_p256_in)
    mov     x3, #160
    mov     x4, #3
    mov     x5, #EVM_SPEC_AZUL
    movz    x6, #5000
    bl      L_bf_run_precompile_tx
    tbnz    x0, #63, .Lplc_fail
    ldrb    w1, [x19, #31]
    cbnz    w1, .Lplc_fail                   // OOG inside precompile -> CALL pushes 0!
    ldrb    w1, [x19, #63]
    cbnz    w1, .Lplc_fail                   // RETURNDATASIZE == 0

    /* 1e. Live CALL(gas=10000) -> 0x100 (Azul EIP-7951 = 6900): SUCCEEDS! */
    mov     x0, #0x100
    mov     x1, #32
    ADR_PAGE(x2, L_bf_p256_in)
    ADD_PAGEOFF(x2, L_bf_p256_in)
    mov     x3, #160
    mov     x4, #4
    mov     x5, #EVM_SPEC_AZUL
    movz    x6, #10000
    bl      L_bf_run_precompile_tx
    tbnz    x0, #63, .Lplc_fail
    ldrb    w1, [x19, #31]
    cmp     w1, #1
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #95]
    cmp     w1, #1
    b.ne    .Lplc_fail

    /* 1f. Invalid P-256 sig (1-bit flip): CALL still pushes 1, RETURNDATASIZE == 0! */
    ADR_PAGE(x22, L_bf_l1_cd)                // scratch copy for mutated 160B sig
    ADD_PAGEOFF(x22, L_bf_l1_cd)
    mov     x0, x22
    ADR_PAGE(x1, L_bf_p256_in)
    ADD_PAGEOFF(x1, L_bf_p256_in)
    mov     x2, #160
    bl      SYM(mako_bytes_copy)
    ldrb    w1, [x22, #0]
    eor     w1, w1, #1
    strb    w1, [x22, #0]
    mov     x0, #0x100
    mov     x1, #32
    mov     x2, x22
    mov     x3, #160
    mov     x4, #5
    mov     x5, #EVM_SPEC_ISTHMUS
    movz    x6, #10000
    bl      L_bf_run_precompile_tx
    tbnz    x0, #63, .Lplc_fail
    ldr     x1, [x20, #EVM_TXO_OUT_LEN]
    cmp     x1, #64                          // 64 + 0 returndata
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #31]
    cmp     w1, #1                           // CALL returns 1 (never reverts!)
    b.ne    .Lplc_fail
    ldrb    w1, [x19, #63]
    cbnz    w1, .Lplc_fail                   // RETURNDATASIZE == 0

    mov     x0, #0
    b       .Lplc_done
.Lplc_fail:
    mov     x0, #1
.Lplc_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_evm_precompiles_live_call_e2e

/* Test 2: 20-block multi-tx stateful Base/OP-Stack fuzzer across all 5 hardforks. */
FN_BEGIN mako_test_evm_multitx_stateful_fuzz
    sub     sp, sp, #240
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* Stack locals:
     *   [sp,#96..127]  = sum_before[4]
     *   [sp,#128..159] = sum_after[4]
     *   [sp,#160..191] = tmp_key[32]
     *   [sp,#192..223] = tmp_val[32]
     *   [sp,#224..231] = tmp_cold */

    ADR_PAGE(x0, L_bf_fuzz_contract)
    ADD_PAGEOFF(x0, L_bf_fuzz_contract)
    mov     x1, #(L_bf_fuzz_contract_end - L_bf_fuzz_contract)
    bl      L_bf_init_host

    ADR_PAGE(x0, L_bf_prng)
    ADD_PAGEOFF(x0, L_bf_prng)
    movz    x1, #0x5678
    movk    x1, #0x1234, lsl #16
    movk    x1, #0x0FFE, lsl #32
    movk    x1, #0xBADC, lsl #48
    bl      SYM(mako_prng_seed)

    ADR_PAGE(x19, L_bf_state)
    ADD_PAGEOFF(x19, L_bf_state)
    ADR_PAGE(x20, L_bf_env)
    ADD_PAGEOFF(x20, L_bf_env)
    mov     x21, #0                          // block index 0..19 (num = 8190 + b)
    mov     x22, #0                          // sender1 nonce
    mov     x23, #0                          // sender2 nonce

.Lmf_block_loop:
    cmp     x21, #24
    b.hs    .Lmf_pass

    /* Snapshot 256-bit total wei before block. */
    mov     x0, x19
    add     x1, sp, #96
    bl      L_bf_sum_balances

    /* Select hardfork spec (cycles all 8 eras BEDROCK..EVEREST) & advance block/ts. */
    and     x24, x21, #7                     // idx = b % 8
    ADR_PAGE(x6, L_bf_specs)
    ADD_PAGEOFF(x6, L_bf_specs)
    ldrb    w25, [x6, x24]                   // spec_id
    movz    x4, #8190                        // crosses 8191 -> 8192 wrap!
    add     x4, x21, x4
    str     x4, [x20, #EVM_ENV_NUMBER]
    ldr     x5, [x20, #EVM_ENV_TIMESTAMP]
    add     x5, x5, #2
    str     x5, [x20, #EVM_ENV_TIMESTAMP]

    /* Encode L1Block attributes calldata matching hardfork variant. */
    ADR_PAGE(x26, L_bf_l1_info)
    ADD_PAGEOFF(x26, L_bf_l1_info)
    mov     x0, x26
    mov     x1, #L1INFO_SIZE
    bl      SYM(mako_bytes_zero)
    add     x4, x21, #500
    str     x4, [x26, #L1INFO_NUMBER]
    ADR_PAGE(x0, L_bf_prng)
    ADD_PAGEOFF(x0, L_bf_prng)
    bl      SYM(mako_prng_next)
    and     x4, x0, #0xFF
    add     x4, x4, #10
    str     x4, [x26, #L1INFO_BASE_FEE]
    mov     w4, #500
    str     w4, [x26, #L1INFO_BASE_FEE_SCALAR]
    mov     w4, #100
    str     w4, [x26, #L1INFO_OP_FEE_SCALAR]
    mov     x4, #200
    str     x4, [x26, #L1INFO_OP_FEE_CONST]
    mov     w4, #400
    strh    w4, [x26, #L1INFO_DA_FOOTPRINT_SCALAR]
    ADR_PAGE(x6, L_bf_l1_vars)
    ADD_PAGEOFF(x6, L_bf_l1_vars)
    ldrb    w4, [x6, x24]
    strb    w4, [x26, #L1INFO_VARIANT]
    ADR_PAGE(x0, L_bf_l1_cd)
    ADD_PAGEOFF(x0, L_bf_l1_cd)
    mov     x1, #288
    mov     x2, x26
    bl      SYM(mako_l1info_encode_calldata)
    tbnz    x0, #63, .Lmf_fail
    mov     x27, x0                          // l1_cd_len

    /* Zero 4 EvmTxExecReq entries. */
    ADR_PAGE(x28, L_bf_txs)
    ADD_PAGEOFF(x28, L_bf_txs)
    mov     x0, x28
    mov     x1, #(4 * EVM_TXR_SIZE)
    bl      SYM(mako_bytes_zero)

    /* Tx 0: L1Block attributes deposit tx (from depositor -> L1Block, mint=0). */
    mov     x4, #EVM_TX_TYPE_DEPOSIT
    str     x4, [x28, #EVM_TXR_TX_TYPE]
    str     x25, [x28, #EVM_TXR_SPEC_ID]
    add     x0, x28, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_bf_depositor_addr)
    ADD_PAGEOFF(x1, L_bf_depositor_addr)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x28, #EVM_TXR_TO
    ADR_PAGE(x1, L_bf_l1block_addr)
    ADD_PAGEOFF(x1, L_bf_l1block_addr)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    movz    x4, #0x4240
    movk    x4, #0x000F, lsl #16             // 1_000_000 gas
    str     x4, [x28, #EVM_TXR_GAS_LIMIT]
    ADR_PAGE(x4, L_bf_l1_cd)
    ADD_PAGEOFF(x4, L_bf_l1_cd)
    str     x4, [x28, #EVM_TXR_DATA_PTR]
    str     x27, [x28, #EVM_TXR_DATA_LEN]

    /* Tx 1: EIP-1559 stateful contract call from a1 -> c1 (random calldata & value). */
    add     x26, x28, #EVM_TXR_SIZE
    ADR_PAGE(x0, L_bf_prng)
    ADD_PAGEOFF(x0, L_bf_prng)
    bl      SYM(mako_prng_next)
    ADR_PAGE(x4, L_bf_cd1)
    ADD_PAGEOFF(x4, L_bf_cd1)
    stp     xzr, xzr, [x4]
    stp     xzr, xzr, [x4, #16]
    strb    w0, [x4, #31]                    // random byte drives slot/zero/revert
    mov     x5, #2
    str     x5, [x26, #EVM_TXR_TX_TYPE]
    str     x25, [x26, #EVM_TXR_SPEC_ID]
    add     x0, x26, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_bf_addr_a1)
    ADD_PAGEOFF(x1, L_bf_addr_a1)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x26, #EVM_TXR_TO
    ADR_PAGE(x1, L_bf_addr_c1)
    ADD_PAGEOFF(x1, L_bf_addr_c1)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_bf_prng)
    ADD_PAGEOFF(x0, L_bf_prng)
    bl      SYM(mako_prng_next)
    and     x4, x0, #0xFFF
    str     x4, [x26, #EVM_TXR_VALUE]
    str     x22, [x26, #EVM_TXR_NONCE]
    add     x22, x22, #1
    movz    x4, #0xD400
    movk    x4, #0x0003, lsl #16             // 250_880 gas
    str     x4, [x26, #EVM_TXR_GAS_LIMIT]
    mov     x4, #25
    str     x4, [x26, #EVM_TXR_MAX_FEE]
    mov     x4, #5
    str     x4, [x26, #EVM_TXR_MAX_PRIO]
    ADR_PAGE(x4, L_bf_cd1)
    ADD_PAGEOFF(x4, L_bf_cd1)
    str     x4, [x26, #EVM_TXR_DATA_PTR]
    mov     x4, #32
    str     x4, [x26, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x4, L_bf_l1_fee)
    ADD_PAGEOFF(x4, L_bf_l1_fee)
    str     x4, [x26, #EVM_TXR_L1_PARAMS]
    mov     x4, #140
    str     x4, [x26, #EVM_TXR_L1_DATA_OR_FLZ]

    /* Tx 2: EIP-1559 stateful contract call from a2 -> c1. */
    add     x26, x28, #(2 * EVM_TXR_SIZE)
    ADR_PAGE(x0, L_bf_prng)
    ADD_PAGEOFF(x0, L_bf_prng)
    bl      SYM(mako_prng_next)
    ADR_PAGE(x4, L_bf_cd2)
    ADD_PAGEOFF(x4, L_bf_cd2)
    stp     xzr, xzr, [x4]
    stp     xzr, xzr, [x4, #16]
    strb    w0, [x4, #31]
    mov     x5, #2
    str     x5, [x26, #EVM_TXR_TX_TYPE]
    str     x25, [x26, #EVM_TXR_SPEC_ID]
    add     x0, x26, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_bf_addr_a2)
    ADD_PAGEOFF(x1, L_bf_addr_a2)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x26, #EVM_TXR_TO
    ADR_PAGE(x1, L_bf_addr_c1)
    ADD_PAGEOFF(x1, L_bf_addr_c1)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    str     x23, [x26, #EVM_TXR_NONCE]
    add     x23, x23, #1
    movz    x4, #0xD400
    movk    x4, #0x0003, lsl #16
    str     x4, [x26, #EVM_TXR_GAS_LIMIT]
    mov     x4, #30
    str     x4, [x26, #EVM_TXR_MAX_FEE]
    mov     x4, #7
    str     x4, [x26, #EVM_TXR_MAX_PRIO]
    ADR_PAGE(x4, L_bf_cd2)
    ADD_PAGEOFF(x4, L_bf_cd2)
    str     x4, [x26, #EVM_TXR_DATA_PTR]
    mov     x4, #32
    str     x4, [x26, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x4, L_bf_l1_fee)
    ADD_PAGEOFF(x4, L_bf_l1_fee)
    str     x4, [x26, #EVM_TXR_L1_PARAMS]
    mov     x4, #140
    str     x4, [x26, #EVM_TXR_L1_DATA_OR_FLZ]

    /* Tx 3: OP-Stack user deposit tx with random mint >= value (sent to a1). */
    add     x26, x28, #(3 * EVM_TXR_SIZE)
    ADR_PAGE(x0, L_bf_prng)
    ADD_PAGEOFF(x0, L_bf_prng)
    bl      SYM(mako_prng_next)
    and     x27, x0, #0xFFFF
    add     x27, x27, #1000                  // block_deposit_mint in [1000..66535]
    lsr     x4, x27, #1                      // value = mint / 2
    mov     x5, #EVM_TX_TYPE_DEPOSIT
    str     x5, [x26, #EVM_TXR_TX_TYPE]
    str     x25, [x26, #EVM_TXR_SPEC_ID]
    add     x0, x26, #EVM_TXR_CALLER
    ADR_PAGE(x1, L_bf_addr_a2)
    ADD_PAGEOFF(x1, L_bf_addr_a2)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x26, #EVM_TXR_TO
    ADR_PAGE(x1, L_bf_addr_a1)
    ADD_PAGEOFF(x1, L_bf_addr_a1)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    str     x27, [x26, #EVM_TXR_MINT]
    str     x4, [x26, #EVM_TXR_VALUE]
    movz    x4, #50000
    str     x4, [x26, #EVM_TXR_GAS_LIMIT]
    add     x23, x23, #1                     // deposit tx also bumps caller a2 nonce!

    /* Build EvmBlockReq with deterministic beacon_root & parent_hash. */
    ADR_PAGE(x26, L_bf_breq)
    ADD_PAGEOFF(x26, L_bf_breq)
    mov     x0, x26
    mov     x1, #EVM_BREQ_SIZE
    bl      SYM(mako_bytes_zero)
    str     x25, [x26, #EVM_BREQ_SPEC_ID]
    mov     x4, #1
    str     x4, [x26, #EVM_BREQ_HAS_BEACON]
    str     x4, [x26, #EVM_BREQ_HAS_PARENT_HASH]
    add     x4, x21, #0x100
    rev     x4, x4
    str     x4, [x26, #(EVM_BREQ_BEACON_ROOT + 24)]
    add     x4, x21, #0x200
    rev     x4, x4
    str     x4, [x26, #(EVM_BREQ_PARENT_HASH + 24)]
    str     x28, [x26, #EVM_BREQ_TXS_PTR]
    mov     x4, #4
    str     x4, [x26, #EVM_BREQ_TX_COUNT]
    ADR_PAGE(x4, L_bf_recs)
    ADD_PAGEOFF(x4, L_bf_recs)
    str     x4, [x26, #EVM_BREQ_RECEIPTS_PTR]
    ADR_PAGE(x4, L_bf_l1_fee)
    ADD_PAGEOFF(x4, L_bf_l1_fee)
    str     x4, [x26, #EVM_BREQ_L1_FEE_OUT]

    /* Execute full block! */
    ADR_PAGE(x0, L_bf_host)
    ADD_PAGEOFF(x0, L_bf_host)
    mov     x1, x26
    ADR_PAGE(x2, L_bf_bres)
    ADD_PAGEOFF(x2, L_bf_bres)
    bl      SYM(mako_evm_exec_block)
    cbnz    x0, .Lmf_fail

    /* Invariant 1: Exact 256-bit wei conservation (after == before + mint). */
    mov     x0, x19
    add     x1, sp, #128
    bl      L_bf_sum_balances
    ldp     x4, x5, [sp, #96]
    ldp     x6, x7, [sp, #112]
    adds    x4, x4, x27
    adcs    x5, x5, xzr
    adcs    x6, x6, xzr
    adc     x7, x7, xzr
    ldp     x8, x9, [sp, #128]
    ldp     x10, x11, [sp, #144]
    cmp     x4, x8
    b.ne    .Lmf_fail
    cmp     x5, x9
    b.ne    .Lmf_fail
    cmp     x6, x10
    b.ne    .Lmf_fail
    cmp     x7, x11
    b.ne    .Lmf_fail

    /* Invariant 2: Journal, transient storage, account flags, and slot orig==curr clean. */
    ldr     x4, [x19, #EVM_ST_JRN_LEN]
    cbnz    x4, .Lmf_fail
    ldr     x4, [x19, #EVM_ST_TRANS_LEN]
    cbnz    x4, .Lmf_fail
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    ldr     x5, [x19, #EVM_ST_ACCTS_LEN]
    mov     x6, #0
.Lmf_chk_acct:
    cmp     x6, x5
    b.hs    .Lmf_chk_slots_init
    add     x7, x4, x6, lsl #7
    ldr     x8, [x7, #EVM_AE_FLAGS]
    bic     x8, x8, #EVM_AF_EXISTS
    cbnz    x8, .Lmf_fail
    add     x6, x6, #1
    b       .Lmf_chk_acct
.Lmf_chk_slots_init:
    ldr     x4, [x19, #EVM_ST_SLOTS_PTR]
    ldr     x5, [x19, #EVM_ST_SLOTS_LEN]
    mov     x6, #0
.Lmf_chk_slot:
    cmp     x6, x5
    b.hs    .Lmf_chk_gas
    add     x7, x4, x6, lsl #7
    ldr     x8, [x7, #EVM_SE_FLAGS]
    cbnz    x8, .Lmf_fail
    ldp     x8, x9, [x7, #EVM_SE_CURRENT]
    ldp     x10, x11, [x7, #EVM_SE_ORIGINAL]
    cmp     x8, x10
    b.ne    .Lmf_fail
    cmp     x9, x11
    b.ne    .Lmf_fail
    ldp     x8, x9, [x7, #(EVM_SE_CURRENT + 16)]
    ldp     x10, x11, [x7, #(EVM_SE_ORIGINAL + 16)]
    cmp     x8, x10
    b.ne    .Lmf_fail
    cmp     x9, x11
    b.ne    .Lmf_fail
    add     x6, x6, #1
    b       .Lmf_chk_slot

.Lmf_chk_gas:
    /* Invariants 3 & 4: Block gas == sum(tx gas), logs == sum(tx logs), bloom == OR. */
    ADR_PAGE(x27, L_bf_bres)
    ADD_PAGEOFF(x27, L_bf_bres)
    ldr     x4, [x27, #EVM_BRES_TXS_EXECUTED]
    cmp     x4, #4
    b.ne    .Lmf_fail
    ADR_PAGE(x0, L_bf_bloom)
    ADD_PAGEOFF(x0, L_bf_bloom)
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
    mov     x24, #0                          // gas_sum
    mov     x26, #0                          // log_sum
    mov     x4, #0
    ADR_PAGE(x28, L_bf_recs)
    ADD_PAGEOFF(x28, L_bf_recs)
.Lmf_agg_recs:
    cmp     x4, #4
    b.hs    .Lmf_agg_done
    mov     x5, #EVM_TXO_SIZE
    mul     x5, x4, x5
    add     x5, x28, x5
    ldr     x6, [x5, #EVM_TXO_GAS_USED]
    add     x24, x24, x6
    ldr     x6, [x5, #EVM_TXO_LOG_COUNT]
    add     x26, x26, x6
    stp     x4, x5, [sp, #160]
    ADR_PAGE(x0, L_bf_bloom)
    ADD_PAGEOFF(x0, L_bf_bloom)
    add     x1, x5, #EVM_TXO_BLOOM
    bl      SYM(mako_evm_bloom_or_inplace)
    ldp     x4, x5, [sp, #160]
    add     x4, x4, #1
    b       .Lmf_agg_recs
.Lmf_agg_done:
    /* Invariant 3b: Everest GasLimitBilling bills gas_limit on EIP-1559, metered deposit. */
    cmp     x25, #EVM_SPEC_EVEREST
    b.lo    .Lmf_chk_pre_everest
    mov     x5, #EVM_TXO_SIZE
    add     x6, x28, x5                      // tx1 receipt (EIP-1559)
    ldr     x7, [x6, #EVM_TXO_GAS_USED]
    movz    x8, #0xD400
    movk    x8, #0x0003, lsl #16             // 250_880 gas_limit
    cmp     x7, x8
    b.ne    .Lmf_fail
    ldr     x7, [x6, #EVM_TXO_GAS_REFUNDED]
    cbnz    x7, .Lmf_fail
    add     x6, x28, #(3 * EVM_TXO_SIZE)     // tx3 receipt (deposit stays metered)
    ldr     x7, [x6, #EVM_TXO_GAS_USED]
    movz    x8, #50000
    cmp     x7, x8
    b.hs    .Lmf_fail
    b       .Lmf_chk_blk_gas
.Lmf_chk_pre_everest:
    cmp     x25, #EVM_SPEC_ECOTONE           // pre-Ecotone TSTORE -> INVALID_OP burns all gas
    b.lo    .Lmf_chk_blk_gas
    mov     x5, #EVM_TXO_SIZE
    add     x6, x28, x5                      // Ecotone..Denim EIP-1559 gas_used < gas_limit
    ldr     x7, [x6, #EVM_TXO_GAS_USED]
    movz    x8, #0xD400
    movk    x8, #0x0003, lsl #16
    cmp     x7, x8
    b.hs    .Lmf_fail
.Lmf_chk_blk_gas:
    ldr     x4, [x27, #EVM_BRES_GAS_USED]
    cmp     x4, x24
    b.ne    .Lmf_fail
    ldr     x5, [x20, #EVM_ENV_GASLIMIT]
    cmp     x4, x5
    b.hi    .Lmf_fail
    ldr     x4, [x27, #EVM_BRES_DA_FOOTPRINT]
    cmp     x4, x5
    b.hi    .Lmf_fail
    ldr     x4, [x27, #EVM_BRES_TOTAL_LOGS]
    cmp     x4, x26
    b.ne    .Lmf_fail
    ADR_PAGE(x0, L_bf_bloom)
    ADD_PAGEOFF(x0, L_bf_bloom)
    add     x1, x27, #EVM_BRES_BLOOM
    mov     x2, #256
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lmf_fail

    /* Invariant 5: System-call ring buffers (EIP-4788 Ecotone+, EIP-2935 Isthmus+). */
    cmp     x25, #EVM_SPEC_ECOTONE
    b.lo    .Lmf_next_blk
    ldr     x4, [x27, #EVM_BRES_BEACON_APPLIED]
    cmp     x4, #1
    b.ne    .Lmf_fail
    ldr     x4, [x20, #EVM_ENV_TIMESTAMP]
    movz    x5, #EVM_SYS_RING_WINDOW
    udiv    x6, x4, x5
    msub    x6, x6, x5, x4                   // ts % 8191
    stp     x6, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]
    mov     x0, x19
    ADR_PAGE(x1, L_bf_beacon_addr)
    ADD_PAGEOFF(x1, L_bf_beacon_addr)
    add     x2, sp, #160
    add     x3, sp, #192
    add     x4, sp, #224
    bl      SYM(mako_evm_state_sload)
    cbnz    x0, .Lmf_fail
    ldr     x4, [sp, #192]
    ldr     x5, [x20, #EVM_ENV_TIMESTAMP]
    cmp     x4, x5
    b.ne    .Lmf_fail
    cmp     x25, #EVM_SPEC_ISTHMUS
    b.lo    .Lmf_next_blk
    ldr     x4, [x27, #EVM_BRES_EIP2935_APPLIED]
    cmp     x4, #1
    b.ne    .Lmf_fail
    ldr     x4, [x20, #EVM_ENV_NUMBER]
    sub     x4, x4, #1
    movz    x5, #EVM_SYS_RING_WINDOW
    udiv    x6, x4, x5
    msub    x6, x6, x5, x4                   // (num - 1) % 8191
    stp     x6, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]
    mov     x0, x19
    ADR_PAGE(x1, L_bf_hist_addr)
    ADD_PAGEOFF(x1, L_bf_hist_addr)
    add     x2, sp, #160
    add     x3, sp, #192
    add     x4, sp, #224
    bl      SYM(mako_evm_state_sload)
    cbnz    x0, .Lmf_fail
    ldr     x4, [sp, #192]
    add     x5, x21, #0x200
    cmp     x4, x5
    b.ne    .Lmf_fail

.Lmf_next_blk:
    /* Re-clear warm flags touched by our verification SLOADs before next block. */
    mov     x0, x19
    bl      SYM(mako_evm_state_commit_tx)
    add     x21, x21, #1
    b       .Lmf_block_loop

.Lmf_pass:
    mov     x0, #0
    b       .Lmf_done
.Lmf_fail:
    mov     x0, #1
.Lmf_done:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #240
    ret
FN_END mako_test_evm_multitx_stateful_fuzz
