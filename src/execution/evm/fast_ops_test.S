#include "mako/abi.inc"
#include "mako/errno.inc"
#include "evm_layout.inc"

/* ============================================================================
 * Differential & edge-case tests for src/execution/evm/fast_ops.S:
 *   1. Deterministic edge cases (PUSH0 pre/post-Canyon, PUSH1..PUSH8 normal &
 *      EOF-truncated, POP, JUMPDEST, DUP1..16, SWAP1..16, ADD/SUB/EQ/ISZERO/
 *      AND/OR/XOR/NOT, JUMP/JUMPI valid & invalid, OOG, stack underflow).
 *   2. 128 seeded random hot-opcode programs executed differentially through
 *      both mako_evm_run (fast dispatch) and canonical mako_evm_step loop.
 *   3. 10,000-iteration tight countdown loop verifying exact gas & result.
 * ============================================================================ */

    .bss
    .p2align 4
L_fo_frame_fast: .space EVM_FRAME_SIZE
L_fo_frame_slow: .space EVM_FRAME_SIZE
L_fo_stack_fast: .space EVM_STACK_BYTES
L_fo_stack_slow: .space EVM_STACK_BYTES
L_fo_mem_fast:   .space 1024
L_fo_mem_slow:   .space 1024
L_fo_jd:         .space 64
L_fo_code:       .space 64
L_fo_env_mut:    .space EVM_ENV_SIZE

    SECTION_RODATA
    .p2align 3
/* Table of 128 hot opcodes for seeded differential fuzzing (v1/v2/v3/v4 fast ops). */
L_fo_hot_ops:
    .byte 0x5F, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    .byte 0x67, 0x68, 0x6B, 0x6F, 0x70, 0x77, 0x78, 0x7F
    .byte 0x80, 0x81, 0x82, 0x8F, 0x90, 0x91, 0x92, 0x9F
    .byte 0x01, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11, 0x12
    .byte 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A
    .byte 0x1B, 0x1C, 0x1D, 0x1E, 0x30, 0x32, 0x33, 0x34
    .byte 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3D, 0x3E
    .byte 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x48, 0x4A
    .byte 0x50, 0x51, 0x52, 0x53, 0x56, 0x57, 0x58, 0x59
    .byte 0x5A, 0x5B, 0x5E, 0x60, 0x61, 0x63, 0x67, 0x6F
    .byte 0x7F, 0x80, 0x81, 0x90, 0x01, 0x02, 0x03, 0x04
    .byte 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x1E
    .byte 0x35, 0x37, 0x39, 0x3E, 0x42, 0x48, 0x49, 0x4A
    .byte 0x50, 0x51, 0x52, 0x53, 0x5E, 0x60, 0x60, 0x60
    .byte 0x61, 0x80, 0x81, 0x90, 0x04, 0x06, 0x1E, 0x37
    .byte 0x39, 0x3E, 0x5E, 0x5F, 0x5B, 0x50, 0x80, 0x00

/* 48-byte deterministic calldata fixture for CALLDATALOAD fast/partial/EOF tests. */
L_fo_calldata:
    .byte 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    .byte 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    .byte 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00
    .byte 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE
    .byte 0x13, 0x37, 0xC0, 0xDE, 0x42, 0x42, 0x99, 0x88
L_fo_calldata_end:

/* 48-byte deterministic returndata fixture for RETURNDATACOPY fast/EIP-211 tests. */
L_fo_retdata:
    .byte 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18
    .byte 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90
    .byte 0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87
    .byte 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F
    .byte 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC
    .byte 0xDD, 0xEE, 0xFF, 0x11, 0x22, 0x33, 0x44, 0x77
L_fo_retdata_end:

/* 224-byte EvmEnv fixture with distinct non-zero fields for all 13 env/block opcodes. */
    .p2align 3
L_fo_env:
    /* +0: ORIGIN (20B BE + 4B pad) */
    .byte 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22
    .byte 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00
    .byte 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00
    /* +24: COINBASE (20B BE + 4B pad) */
    .byte 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00
    /* +48: GASPRICE (U256 LE) */
    .quad 0x000000003B9ACA00, 0x1111222233334444, 0, 0
    /* +80: BASEFEE (U256 LE) */
    .quad 0x0000000000989680, 0x0000000000000007, 0, 0
    /* +112: BLOBBASEFEE (U256 LE) */
    .quad 0x0000000000000001, 0x0000000000000002, 0x0000000000000003, 0
    /* +144: PREVRANDAO (U256 LE) */
    .quad 0x0123456789ABCDEF, 0xFEDCBA9876543210, 0xCAFEBABEDEADBEEF, 0x1337C0DE42429988
    /* +176: TIMESTAMP, +184: NUMBER, +192: GASLIMIT, +200: CHAINID */
    .quad 1735689600, 25000000, 30000000, 8453
    /* +208: BLOBS_PTR, +216: BLOBS_LEN */
    .quad 0, 0

/* Frame ADDRESS (20B), CALLER (20B), CALLVALUE (32B) fixtures. */
L_fo_self_addr:
    .byte 0x13, 0xB0, 0xD8, 0x5C, 0xCB, 0x8B, 0xF8, 0x60
    .byte 0xB6, 0xB7, 0x9A, 0xF3, 0x02, 0x9F, 0xCA, 0x08
    .byte 0x1A, 0xE9, 0xBE, 0xF2
L_fo_caller_addr:
    .byte 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    .byte 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    .byte 0xC0, 0xFF, 0xEE, 0x42
    .p2align 3
L_fo_callvalue:
    .quad 0x0DE0B6B3A7640000, 0x0000000000000005, 0, 0
/* Two deterministic 32-byte EIP-4844 versioned blob hashes for BLOBHASH tests. */
L_fo_blobs:
    .byte 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77
    .byte 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    .byte 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80
    .byte 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01
    .byte 0x01, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32
    .byte 0x10, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA
    .byte 0xBE, 0x13, 0x37, 0xC0, 0xDE, 0x42, 0x42, 0x99
    .byte 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x02

/* Edge case 1: PUSH0 + PUSH1..PUSH8 + ADD/SUB/XOR/OR/AND/EQ/ISZERO/NOT + DUP/SWAP/POP. */
L_fo_edge_ops:
    .byte 0x5F                               // PUSH0
    .byte 0x60, 0xAA                         // PUSH1 0xAA
    .byte 0x61, 0x12, 0x34                   // PUSH2 0x1234
    .byte 0x63, 0xDE, 0xAD, 0xBE, 0xEF       // PUSH4 0xDEADBEEF
    .byte 0x67, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    .byte 0x80, 0x91, 0x01, 0x03, 0x16, 0x17, 0x18, 0x19, 0x15, 0x14
    .byte 0x5B, 0x50, 0x00
L_fo_edge_ops_end:

/* Edge case 2: Truncated PUSH8 at EOF (4 bytes total -> 5 zero-padded trailing bytes). */
L_fo_edge_trunc:
    .byte 0x67, 0xAB, 0xCD, 0xEF
L_fo_edge_trunc_end:

/* Edge case 3: Pre-Canyon PUSH0 must halt with INVALID_OP and zero remaining gas. */
L_fo_edge_push0:
    .byte 0x5F, 0x00
L_fo_edge_push0_end:

/* Edge case 4: Invalid JUMP into PUSH immediate must halt with BAD_JUMP. */
L_fo_edge_badjmp:
    .byte 0x60, 0x04, 0x56, 0x60, 0x5B, 0x00
L_fo_edge_badjmp_end:

/* Edge case 5: Stack underflow on fast ALU ADD must halt with STACK_UNDERFLOW. */
L_fo_edge_uflow:
    .byte 0x60, 0x01, 0x01, 0x00
L_fo_edge_uflow_end:

/* 10,000-iteration countdown loop (18 bytes, exact gas = 400,024). */
L_fo_loop10k:
    .byte 0x61, 0x27, 0x10                   // 0x00: PUSH2 10000
    .byte 0x5B                               // 0x03: JUMPDEST (loop)
    .byte 0x80                               // 0x04: DUP1
    .byte 0x15                               // 0x05: ISZERO
    .byte 0x60, 0x10                         // 0x06: PUSH1 0x10 (done)
    .byte 0x57                               // 0x08: JUMPI
    .byte 0x60, 0x01                         // 0x09: PUSH1 1
    .byte 0x90                               // 0x0B: SWAP1
    .byte 0x03                               // 0x0C: SUB
    .byte 0x60, 0x03                         // 0x0D: PUSH1 0x03 (loop)
    .byte 0x56                               // 0x0F: JUMP
    .byte 0x5B                               // 0x10: JUMPDEST (done)
    .byte 0x00                               // 0x11: STOP
L_fo_loop10k_end:

/* Edge case v2-a: PUSH9, PUSH12, PUSH16 + LT/GT/SLT/SGT (incl. MIN_INT256 & -1). */
L_fo_v2_cmp_push:
    .byte 0x68, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99
    .byte 0x6B, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
    .byte 0x6F, 0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87
    .byte 0x78, 0x69, 0x5A, 0x4B, 0x3C, 0x2D, 0x1E, 0x0F
    .byte 0x81, 0x81, 0x10                   // DUP2, DUP2, LT
    .byte 0x82, 0x82, 0x11                   // DUP3, DUP3, GT
    .byte 0x5F, 0x19                         // PUSH0, NOT (= -1 = 2^256 - 1)
    .byte 0x5F, 0x81, 0x12                   // PUSH0, DUP2, SLT (-1 <s 0 -> 1)
    .byte 0x5F, 0x82, 0x13                   // PUSH0, DUP3, SGT (-1 >s 0 -> 0)
    .byte 0x60, 0x01, 0x60, 0xFF, 0x1B       // 1 << 255 = MIN_INT256
    .byte 0x80, 0x19                         // DUP1, NOT (= MAX_INT256)
    .byte 0x81, 0x81, 0x12                   // MIN_INT256 <s MAX_INT256 -> 1
    .byte 0x82, 0x82, 0x13                   // MIN_INT256 >s MAX_INT256 -> 0
    .byte 0x82, 0x83, 0x13                   // MAX_INT256 >s MIN_INT256 -> 1
    .byte 0x00
L_fo_v2_cmp_push_end:

/* Edge case v2-b: Truncated PUSH16 at EOF (only 10 bytes left -> fallback). */
L_fo_v2_trunc16:
    .byte 0x6F, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99
L_fo_v2_trunc16_end:

/* Edge case v2-c: BYTE, SHL, SHR across limb boundaries (0,1,63,64,65,128,192,255,256,2^100). */
L_fo_v2_bits:
    .byte 0x6F, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    .byte 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    .byte 0x80, 0x60, 0x00, 0x1B             // SHL 0
    .byte 0x81, 0x60, 0x01, 0x1B             // SHL 1
    .byte 0x82, 0x60, 0x3F, 0x1B             // SHL 63
    .byte 0x83, 0x60, 0x40, 0x1B             // SHL 64
    .byte 0x84, 0x60, 0x41, 0x1B             // SHL 65
    .byte 0x85, 0x60, 0x80, 0x1B             // SHL 128
    .byte 0x86, 0x60, 0xC0, 0x1B             // SHL 192
    .byte 0x87, 0x60, 0xFF, 0x1B             // SHL 255
    .byte 0x88, 0x61, 0x01, 0x00, 0x1B       // SHL 256 -> 0
    .byte 0x89, 0x60, 0x01, 0x60, 0x64, 0x1B, 0x1B // SHL (1<<100) -> 0
    .byte 0x89, 0x60, 0x80, 0x1B             // base << 128 (populates upper 2 limbs)
    .byte 0x80, 0x60, 0x00, 0x1C             // SHR 0
    .byte 0x81, 0x60, 0x07, 0x1C             // SHR 7
    .byte 0x82, 0x60, 0x40, 0x1C             // SHR 64
    .byte 0x83, 0x60, 0x81, 0x1C             // SHR 129
    .byte 0x84, 0x61, 0x01, 0x00, 0x1C       // SHR 256 -> 0
    .byte 0x85, 0x60, 0x00, 0x1A             // BYTE 0 (MSB)
    .byte 0x86, 0x60, 0x0F, 0x1A             // BYTE 15
    .byte 0x87, 0x60, 0x1F, 0x1A             // BYTE 31 (LSB)
    .byte 0x88, 0x60, 0x20, 0x1A             // BYTE 32 -> 0
    .byte 0x89, 0x60, 0x01, 0x60, 0x64, 0x1B, 0x1A // BYTE (1<<100) -> 0
    .byte 0x00
L_fo_v2_bits_end:

/* Edge case v2-d: MSTORE/MLOAD (expand + in-bounds fast) & CALLDATALOAD (full/tail/EOF). */
L_fo_v2_mem_cdl:
    .byte 0x60, 0x00, 0x35                   // CALLDATALOAD(0) -> full 32B fast path
    .byte 0x60, 0x00, 0x52                   // MSTORE(0, cd[0..32]) -> expands mem 0->32 (fallback)
    .byte 0x60, 0x10, 0x35                   // CALLDATALOAD(16) -> boundary 48-32=16 fast
    .byte 0x60, 0x20, 0x52                   // MSTORE(32, cd[16..48]) -> expand 32->64
    .byte 0x60, 0x00, 0x51                   // MLOAD(0) -> in-bounds fast path
    .byte 0x60, 0x10, 0x51                   // MLOAD(16) -> unaligned in-bounds fast path
    .byte 0x60, 0x20, 0x51                   // MLOAD(32) -> exact boundary in-bounds fast path
    .byte 0x6F, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22
    .byte 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00
    .byte 0x60, 0x08, 0x52                   // MSTORE(8, val) -> unaligned in-bounds fast path!
    .byte 0x60, 0x08, 0x51                   // MLOAD(8) -> reads back exact val via fast path!
    .byte 0x60, 0x14, 0x35                   // CALLDATALOAD(20) -> partial tail fallback
    .byte 0x60, 0x30, 0x35                   // CALLDATALOAD(48) -> past EOF -> fast-path 0
    .byte 0x60, 0x01, 0x60, 0x80, 0x1B, 0x35 // CALLDATALOAD(1<<128) -> high limbs -> fast-path 0
    .byte 0x00
L_fo_v2_mem_cdl_end:

/* Edge case v3-a: MUL (64x64->128 fast + >=2^64 wide fallback) & SAR across all boundaries. */
L_fo_v3_mul_sar:
    .byte 0x67, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    .byte 0x80, 0x02                         // (2^64-1)*(2^64-1) -> fast 128-bit product
    .byte 0x60, 0x00, 0x67, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x02
    .byte 0x60, 0x01, 0x60, 0x64, 0x1B       // 1 << 100 (>= 2^64)
    .byte 0x80, 0x02                         // (1<<100)*(1<<100) = 1<<200 (fallback)
    .byte 0x5F, 0x19, 0x60, 0x02, 0x02       // (-1) * 2 = -2 mod 2^256 (fallback)
    .byte 0x7F
    .byte 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77
    .byte 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    .byte 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    .byte 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    .byte 0x80, 0x60, 0x00, 0x1D             // SAR neg by 0
    .byte 0x81, 0x60, 0x01, 0x1D             // SAR neg by 1
    .byte 0x82, 0x60, 0x3F, 0x1D             // SAR neg by 63
    .byte 0x83, 0x60, 0x40, 0x1D             // SAR neg by 64
    .byte 0x84, 0x60, 0x41, 0x1D             // SAR neg by 65
    .byte 0x85, 0x60, 0x80, 0x1D             // SAR neg by 128
    .byte 0x86, 0x60, 0xBF, 0x1D             // SAR neg by 191
    .byte 0x87, 0x60, 0xFF, 0x1D             // SAR neg by 255 -> -1
    .byte 0x88, 0x61, 0x01, 0x00, 0x1D       // SAR neg by 256 -> -1
    .byte 0x89, 0x60, 0x01, 0x60, 0x64, 0x1B, 0x1D // SAR neg by 2^100 -> -1
    .byte 0x60, 0x01, 0x60, 0xFE, 0x1B       // positive 1 << 254
    .byte 0x80, 0x60, 0x40, 0x1D             // SAR pos by 64
    .byte 0x81, 0x61, 0x01, 0x00, 0x1D       // SAR pos by 256 -> 0
    .byte 0x00
L_fo_v3_mul_sar_end:

/* Edge case v3-b: PUSH17/24/25/32 + PC/MSIZE/GAS/CALLDATASIZE/CODESIZE/RETURNDATASIZE. */
L_fo_v3_push_info:
    .byte 0x58, 0x59, 0x5A, 0x36, 0x38, 0x3D
    .byte 0x70, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    .byte 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x12, 0x34
    .byte 0x77, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    .byte 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11
    .byte 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    .byte 0x78, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7
    .byte 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0
    .byte 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8
    .byte 0x7F, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE
    .byte 0x13, 0x37, 0xC0, 0xDE, 0x01, 0x23, 0x45, 0x67, 0x89
    .byte 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54
    .byte 0x32, 0x10, 0x42, 0x42, 0x99, 0x88
    .byte 0x58, 0x5A, 0x00
L_fo_v3_push_info_end:

/* Edge case v3-c: EOF-adjacent PUSH17 (<33B left -> clean fallback to mako_evm_step). */
L_fo_v3_trunc17:
    .byte 0x70, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    .byte 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0xAB, 0xCD, 0x00
L_fo_v3_trunc17_end:

/* Edge case v3-d: MSTORE8 (expand fallback + in-bounds fast overwrite + MSIZE check). */
L_fo_v3_mstore8:
    .byte 0x60, 0xAA, 0x60, 0x00, 0x53       // MSTORE8(0, 0xAA) -> expand 0->32 (fallback)
    .byte 0x59                               // MSIZE -> 32 (fast)
    .byte 0x61, 0x12, 0x34, 0x60, 0x05, 0x53 // MSTORE8(5, 0x1234 -> 0x34) in-bounds (fast!)
    .byte 0x60, 0xFF, 0x60, 0x1F, 0x53       // MSTORE8(31, 0xFF) boundary in-bounds (fast!)
    .byte 0x60, 0x00, 0x51                   // MLOAD(0) (fast!)
    .byte 0x60, 0xCD, 0x60, 0x40, 0x53       // MSTORE8(64, 0xCD) -> expand 32->96 (fallback)
    .byte 0x59                               // MSIZE -> 96 (fast)
    .byte 0x60, 0x20, 0x51, 0x60, 0x40, 0x51 // MLOAD(32), MLOAD(64)
    .byte 0x00
L_fo_v3_mstore8_end:

/* Edge case v4-a: DIV/MOD (64-bit fast, div-by-zero fast, wide >=2^64 fallback). */
L_fo_v4_divmod:
    .byte 0x60, 0x07, 0x60, 0x64, 0x04       // 100 / 7 = 14 (fast)
    .byte 0x60, 0x07, 0x60, 0x64, 0x06       // 100 % 7 = 2 (fast)
    .byte 0x60, 0x64, 0x60, 0x07, 0x04       // 7 / 100 = 0 (fast)
    .byte 0x60, 0x64, 0x60, 0x07, 0x06       // 7 % 100 = 7 (fast)
    .byte 0x5F, 0x67, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x04 // MAX64 / 0 = 0
    .byte 0x5F, 0x67, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x06 // MAX64 % 0 = 0
    .byte 0x67, 0x00, 0x00, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89
    .byte 0x67, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x04       // MAX64 / 0x123456789
    .byte 0x67, 0x00, 0x00, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89
    .byte 0x67, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x06       // MAX64 % 0x123456789
    .byte 0x60, 0x01, 0x60, 0x32, 0x1B       // 1 << 50
    .byte 0x60, 0x01, 0x60, 0x64, 0x1B, 0x04 // (1<<100) / (1<<50) = 1<<50 (wide fallback)
    .byte 0x60, 0x07, 0x60, 0x01, 0x60, 0x64, 0x1B, 0x06 // (1<<100) % 7 (wide fallback)
    .byte 0x60, 0x01, 0x60, 0x40, 0x1B, 0x5F, 0x19, 0x04 // (-1) / (1<<64) (wide fallback)
    .byte 0x00
L_fo_v4_divmod_end:

/* Edge case v4-b: CLZ (0x1E, EIP-7939) across all 4 limbs + 0 + MSB=1. */
L_fo_v4_clz:
    .byte 0x5F, 0x1E                         // CLZ(0) = 256
    .byte 0x60, 0x01, 0x1E                   // CLZ(1) = 255
    .byte 0x60, 0x01, 0x60, 0x3F, 0x1B, 0x1E // CLZ(1<<63) = 192
    .byte 0x60, 0x01, 0x60, 0x40, 0x1B, 0x1E // CLZ(1<<64) = 191
    .byte 0x60, 0x01, 0x60, 0x80, 0x1B, 0x1E // CLZ(1<<128) = 127
    .byte 0x60, 0x01, 0x60, 0xC0, 0x1B, 0x1E // CLZ(1<<192) = 63
    .byte 0x60, 0x01, 0x60, 0xFF, 0x1B, 0x1E // CLZ(1<<255) = 0
    .byte 0x5F, 0x19, 0x1E                   // CLZ(-1) = 0
    .byte 0x00
L_fo_v4_clz_end:

/* Edge case v4-c: All 13 env/block getters (incl. BLOBBASEFEE Ecotone+ gate). */
L_fo_v4_env:
    .byte 0x30, 0x32, 0x33, 0x41             // ADDRESS, ORIGIN, CALLER, COINBASE
    .byte 0x34, 0x3A, 0x44, 0x48, 0x4A       // CALLVALUE, GASPRICE, PREVRANDAO, BASEFEE, BLOBBF
    .byte 0x42, 0x43, 0x45, 0x46             // TIMESTAMP, NUMBER, GASLIMIT, CHAINID
    .byte 0x00
L_fo_v4_env_end:
L_fo_v4_frame_env:
    .byte 0x30, 0x33, 0x34, 0x00             // ADDRESS, CALLER, CALLVALUE (env_ptr==NULL ok)
L_fo_v4_frame_env_end:

/* Edge case v4-d: CALLDATACOPY/CODECOPY/RETURNDATACOPY/MCOPY (0B/32B/N/overlap/expand). */
L_fo_v4_copy:
    .byte 0x60, 0xAA, 0x60, 0x60, 0x52       // MSTORE(96, 0xAA) -> expand mem to 128B
    .byte 0x5F, 0x5F, 0x5F, 0x37             // CALLDATACOPY(0, 0, 0) -> sz==0 leaf
    .byte 0x5F, 0x5F, 0x5F, 0x39             // CODECOPY(0, 0, 0) -> sz==0 leaf
    .byte 0x5F, 0x60, 0x30, 0x5F, 0x3E       // RETURNDATACOPY(0, 48, 0) -> exact boundary leaf
    .byte 0x5F, 0x5F, 0x5F, 0x5E             // MCOPY(0, 0, 0) -> sz==0 leaf
    .byte 0x60, 0x20, 0x60, 0x08, 0x60, 0x00, 0x37 // CALLDATACOPY(0, 8, 32) -> 32B leaf
    .byte 0x60, 0x20, 0x60, 0x00, 0x60, 0x20, 0x39 // CODECOPY(32, 0, 32) -> 32B leaf
    .byte 0x60, 0x20, 0x60, 0x10, 0x60, 0x40, 0x3E // RETURNDATACOPY(64, 16, 32) -> 32B leaf
    .byte 0x60, 0x20, 0x60, 0x00, 0x60, 0x10, 0x5E // MCOPY(16, 0, 32) -> overlap fwd 32B leaf
    .byte 0x60, 0x20, 0x60, 0x10, 0x60, 0x00, 0x5E // MCOPY(0, 16, 32) -> overlap bwd 32B leaf
    .byte 0x60, 0x0D, 0x60, 0x03, 0x60, 0x05, 0x37 // CALLDATACOPY(5, 3, 13) -> bytes_copy
    .byte 0x60, 0x11, 0x60, 0x04, 0x60, 0x14, 0x39 // CODECOPY(20, 4, 17) -> bytes_copy
    .byte 0x60, 0x13, 0x60, 0x02, 0x60, 0x28, 0x3E // RETURNDATACOPY(40, 2, 19) -> bytes_copy
    .byte 0x60, 0x2D, 0x60, 0x00, 0x60, 0x0A, 0x5E // MCOPY(10, 0, 45) -> overlap fwd mem_copy
    .byte 0x60, 0x2D, 0x60, 0x0A, 0x60, 0x00, 0x5E // MCOPY(0, 10, 45) -> overlap bwd mem_copy
    .byte 0x60, 0x14, 0x60, 0x28, 0x60, 0x78, 0x37 // CALLDATACOPY(120, 40, 20) -> pad+expand fb
    .byte 0x60, 0x20, 0x60, 0xC8, 0x60, 0x80, 0x39 // CODECOPY(128, 200, 32) -> EOF zero+expand fb
    .byte 0x60, 0x20, 0x60, 0x00, 0x60, 0xA0, 0x5E // MCOPY(160, 0, 32) -> expand fallback
    .byte 0x00
L_fo_v4_copy_end:

/* Edge case v4-e: EIP-211 RETURNDATACOPY OOB (sz==0 with off=49>48; off=40+sz=10>48). */
L_fo_v4_rd_oob1:
    .byte 0x5F, 0x60, 0x31, 0x5F, 0x3E, 0x00
L_fo_v4_rd_oob1_end:
L_fo_v4_rd_oob2:
    .byte 0x60, 0x0A, 0x60, 0x28, 0x5F, 0x3E, 0x00
L_fo_v4_rd_oob2_end:

/* Edge case v4-f: Pre-Ecotone MCOPY must halt INVALID_OP. */
L_fo_v4_mcopy_pre:
    .byte 0x5F, 0x5F, 0x5F, 0x5E, 0x00
L_fo_v4_mcopy_pre_end:

/* Edge case v5-a: SDIV/SMOD (signs, zero divisor, INT64_MIN/-1, INT256_MIN/-1, wide). */
L_fo_v5_sdivmod:
    .byte 0x60, 0x03, 0x60, 0x07, 0x05       // 7 / 3 = 2
    .byte 0x60, 0x03, 0x60, 0x07, 0x07       // 7 % 3 = 1
    .byte 0x60, 0x03, 0x60, 0x06, 0x19, 0x05 // -7 / 3 = -2 (NOT(6) = -7)
    .byte 0x60, 0x03, 0x60, 0x06, 0x19, 0x07 // -7 % 3 = -1
    .byte 0x60, 0x02, 0x19, 0x60, 0x07, 0x05 // 7 / -3 = -2
    .byte 0x60, 0x02, 0x19, 0x60, 0x07, 0x07 // 7 % -3 = 1
    .byte 0x60, 0x02, 0x19, 0x60, 0x06, 0x19, 0x05 // -7 / -3 = 2
    .byte 0x60, 0x02, 0x19, 0x60, 0x06, 0x19, 0x07 // -7 % -3 = -1
    .byte 0x5F, 0x60, 0x06, 0x19, 0x05       // -7 / 0 = 0
    .byte 0x5F, 0x60, 0x06, 0x19, 0x07       // -7 % 0 = 0
    /* INT64_MIN (sign-extended = -2^63) / -1 -> fallback (+2^63) & % -1 -> 0 */
    .byte 0x5F, 0x19                         // -1
    .byte 0x60, 0x01, 0x60, 0x3F, 0x1B, 0x60, 0x07, 0x0B // SIGNEXTEND(7, 1<<63) = -2^63
    .byte 0x05                               // (-2^63) / (-1) = +2^63 (fallback)
    /* INT256_MIN (-2^255) / -1 -> fallback (-2^255) */
    .byte 0x5F, 0x19                         // -1
    .byte 0x60, 0x01, 0x60, 0xFF, 0x1B, 0x05 // (-2^255) / (-1) = -2^255 (fallback)
    /* Wide 128-bit positive / negative fallback */
    .byte 0x60, 0x05, 0x68, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x05
    .byte 0x60, 0x05, 0x68, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x07
    .byte 0x00
L_fo_v5_sdivmod_end:

/* Edge case v5-b: ADDMOD/MULMOD (N=0, fast u64/u32, u64 add carry fb, wide mul/add fb). */
L_fo_v5_mod3:
    .byte 0x5F, 0x60, 0x0A, 0x60, 0x0B, 0x08 // ADDMOD(11, 10, 0) = 0
    .byte 0x5F, 0x60, 0x0A, 0x60, 0x0B, 0x09 // MULMOD(11, 10, 0) = 0
    .byte 0x60, 0x07, 0x60, 0x0A, 0x60, 0x0B, 0x08 // ADDMOD(11, 10, 7) = 0
    .byte 0x60, 0x0D, 0x63, 0x12, 0x34, 0x56, 0x78, 0x63, 0x01, 0x02, 0x03, 0x04, 0x09
    /* 64-bit carry ADDMOD: (2^64 - 1 + 5) % 7 -> fallback */
    .byte 0x60, 0x07, 0x60, 0x05, 0x67, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x08
    /* >2^32 MULMOD: (2^33 * 2^33) % 97 -> fallback */
    .byte 0x60, 0x61, 0x64, 0x02, 0x00, 0x00, 0x00, 0x00, 0x80, 0x09
    /* Wide 256-bit ADDMOD & MULMOD -> fallback */
    .byte 0x60, 0x11, 0x5F, 0x19, 0x5F, 0x19, 0x08
    .byte 0x60, 0x11, 0x5F, 0x19, 0x5F, 0x19, 0x09
    .byte 0x00
L_fo_v5_mod3_end:

/* Edge case v5-c: SIGNEXTEND across all 4 limbs (b=0,1,7,8,15,16,23,24,30,31,100,2^64). */
L_fo_v5_signextend:
    .byte 0x60, 0x7F, 0x5F, 0x0B             // b=0, pos -> 0x7F
    .byte 0x60, 0x80, 0x5F, 0x0B             // b=0, neg -> -128
    .byte 0x61, 0x80, 0x01, 0x60, 0x01, 0x0B // b=1, neg
    .byte 0x67, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x60, 0x07, 0x0B // b=7 neg
    .byte 0x68, 0x80, 0,0,0,0,0,0,0, 0x01, 0x60, 0x08, 0x0B // b=8 neg
    .byte 0x6F, 0x80, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77
    .byte 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x60, 0x0F, 0x0B // b=15 neg
    .byte 0x70, 0x80, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16, 0x60, 0x10, 0x0B // b=16
    .byte 0x77, 0x7F, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA
    .byte 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 1,2,3,4,5,6,7, 0x60, 0x17, 0x0B // b=23 pos
    .byte 0x78, 0x80, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 1
    .byte 0x60, 0x18, 0x0B // b=24 neg
    .byte 0x7E, 0x80, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 1
    .byte 0x60, 0x1E, 0x0B // b=30 neg
    .byte 0x60, 0x80, 0x60, 0x1F, 0x0B       // b=31 -> unchanged
    .byte 0x60, 0x80, 0x60, 0x64, 0x0B       // b=100 -> unchanged
    .byte 0x60, 0x80, 0x68, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0B // b=2^64
    .byte 0x00
L_fo_v5_signextend_end:

/* Edge case v5-d: EXP (exp=0,1,2, base=0/1 multi-byte gas, 2**k limbs 0..3, fallback). */
L_fo_v5_exp:
    .byte 0x5F, 0x5F, 0x0A                   // 0**0 = 1 (10 gas)
    .byte 0x5F, 0x5F, 0x19, 0x0A             // (-1)**0 = 1 (10 gas)
    .byte 0x60, 0x01, 0x5F, 0x19, 0x0A       // (-1)**1 = -1 (60 gas)
    .byte 0x61, 0x01, 0x00, 0x5F, 0x0A       // 0**256 = 0 (110 gas)
    .byte 0x63, 0x12, 0x34, 0x56, 0x78, 0x60, 0x01, 0x0A // 1**0x12345678 = 1 (210 gas)
    .byte 0x60, 0x02, 0x67, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x0A // (2^64-1)^2
    .byte 0x60, 0x02, 0x60, 0x02, 0x0A       // 2**2 = 4
    .byte 0x60, 0x3F, 0x60, 0x02, 0x0A       // 2**63 (limb 0)
    .byte 0x60, 0x40, 0x60, 0x02, 0x0A       // 2**64 (limb 1)
    .byte 0x60, 0xA0, 0x60, 0x02, 0x0A       // 2**160 (limb 2)
    .byte 0x60, 0xFF, 0x60, 0x02, 0x0A       // 2**255 (limb 3)
    .byte 0x61, 0x01, 0x00, 0x60, 0x02, 0x0A // 2**256 = 0 (fallback)
    .byte 0x60, 0x12, 0x60, 0x0A, 0x0A       // 10**18 (fallback)
    .byte 0x00
L_fo_v5_exp_end:

/* Edge case v5-e: BLOBHASH (idx=0, idx=1, OOB idx=2, wide idx=2^64). */
L_fo_v5_blobhash:
    .byte 0x5F, 0x49                         // BLOBHASH(0) -> L_fo_blobs[0]
    .byte 0x60, 0x01, 0x49                   // BLOBHASH(1) -> L_fo_blobs[1]
    .byte 0x60, 0x02, 0x49                   // BLOBHASH(2) -> 0 (OOB)
    .byte 0x68, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x49 // wide OOB -> 0
    .byte 0x00
L_fo_v5_blobhash_end:

/* Edge case v6-a: KECCAK256 (empty, huge-off empty, 32B in-bounds, unaligned 20B, OOB expand). */
L_fo_v6_keccak:
    .byte 0x5F, 0x5F, 0x20                   // KECCAK256(0, 0) -> pure leaf
    .byte 0x5F, 0x5F, 0x19, 0x20             // KECCAK256(2^256-1, 0) -> pure leaf
    .byte 0x67, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x5F, 0x52 // MSTORE(0, ...)
    .byte 0x60, 0x20, 0x5F, 0x20             // KECCAK256(0, 32) -> in-bounds fast path
    .byte 0x60, 0x14, 0x60, 0x04, 0x20       // KECCAK256(4, 20) -> unaligned in-bounds fast
    .byte 0x60, 0x20, 0x60, 0x40, 0x20       // KECCAK256(64, 32) -> OOB expansion fallback
    .byte 0x00
L_fo_v6_keccak_end:

/* Edge case v6-b: in-bounds RETURN(0, 32). */
L_fo_v6_ret_in:
    .byte 0x63, 0xCA, 0xFE, 0xBA, 0xBE, 0x5F, 0x52
    .byte 0x60, 0x20, 0x5F, 0xF3
L_fo_v6_ret_in_end:

/* Edge case v6-c: zero-length RETURN with 256-bit off (off=2^256-1, sz=0 -> 0,0). */
L_fo_v6_ret_zero:
    .byte 0x5F, 0x5F, 0x19, 0xF3
L_fo_v6_ret_zero_end:

/* Edge case v6-d: out-of-bounds RETURN(32, 64) triggering memory expansion fallback. */
L_fo_v6_ret_exp:
    .byte 0x60, 0x40, 0x60, 0x20, 0xF3
L_fo_v6_ret_exp_end:

/* Edge case v6-e: in-bounds REVERT(0, 32) & zero-length REVERT. */
L_fo_v6_rev_in:
    .byte 0x61, 0xDE, 0xAD, 0x5F, 0x52
    .byte 0x60, 0x20, 0x5F, 0xFD
L_fo_v6_rev_in_end:

L_fo_v6_rev_zero:
    .byte 0x5F, 0x5F, 0xFD
L_fo_v6_rev_zero_end:

/* Edge case v6-f: implicit end-of-code STOP (no trailing 0x00 byte). */
L_fo_v6_imp_stop:
    .byte 0x60, 0x07, 0x60, 0x09, 0x01
L_fo_v6_imp_stop_end:

    .text

/* Helper: L_fo_init_frame(frame=x0, stack=x1, mem=x2, code=x3, clen=x4, gas=x5, spec=x6) */
L_fo_init_frame:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x22, x5
    mov     x23, x6
    mov     x3, #1024
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_evm_frame_init)
    str     x20, [x19, #EVM_F_CODE_PTR]
    str     x21, [x19, #EVM_F_CODE_LEN]
    ADR_PAGE(x0, L_fo_jd)
    ADD_PAGEOFF(x0, L_fo_jd)
    str     x0, [x19, #EVM_F_JUMPDEST]
    ADR_PAGE(x0, L_fo_calldata)
    ADD_PAGEOFF(x0, L_fo_calldata)
    str     x0, [x19, #EVM_F_CD_PTR]
    mov     x0, #(L_fo_calldata_end - L_fo_calldata)
    str     x0, [x19, #EVM_F_CD_LEN]
    str     x23, [x19, #EVM_F_SPEC_ID]
    ADR_PAGE(x0, L_fo_retdata)
    ADD_PAGEOFF(x0, L_fo_retdata)
    str     x0, [x19, #EVM_F_RD_PTR]
    mov     x0, #(L_fo_retdata_end - L_fo_retdata)
    str     x0, [x19, #EVM_F_RD_LEN]
    ADR_PAGE(x0, L_fo_env_mut)
    ADD_PAGEOFF(x0, L_fo_env_mut)
    ADR_PAGE(x1, L_fo_env)
    ADD_PAGEOFF(x1, L_fo_env)
    mov     x2, #EVM_ENV_SIZE
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_fo_env_mut)
    ADD_PAGEOFF(x0, L_fo_env_mut)
    ADR_PAGE(x1, L_fo_blobs)
    ADD_PAGEOFF(x1, L_fo_blobs)
    str     x1, [x0, #EVM_ENV_BLOBS_PTR]
    mov     x1, #2
    str     x1, [x0, #EVM_ENV_BLOBS_LEN]
    str     x0, [x19, #EVM_F_ENV_PTR]
    add     x0, x19, #EVM_F_ADDRESS
    ADR_PAGE(x1, L_fo_self_addr)
    ADD_PAGEOFF(x1, L_fo_self_addr)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #EVM_F_CALLER
    ADR_PAGE(x1, L_fo_caller_addr)
    ADD_PAGEOFF(x1, L_fo_caller_addr)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #EVM_F_CALLVALUE
    ADR_PAGE(x1, L_fo_callvalue)
    ADD_PAGEOFF(x1, L_fo_callvalue)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Helper: L_fo_diff_run(code=x0, clen=x1, gas=x2, spec=x3) -> 0 if fast==slow else 1. */
L_fo_diff_run:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    /* Analyze jumpdest bitmap once for both frames. */
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_fo_jd)
    ADD_PAGEOFF(x2, L_fo_jd)
    mov     x3, #64
    bl      SYM(mako_evm_analyze_jumpdests)

    /* Init fast frame & run via mako_evm_run. */
    ADR_PAGE(x23, L_fo_frame_fast)
    ADD_PAGEOFF(x23, L_fo_frame_fast)
    mov     x0, x23
    ADR_PAGE(x1, L_fo_stack_fast)
    ADD_PAGEOFF(x1, L_fo_stack_fast)
    ADR_PAGE(x2, L_fo_mem_fast)
    ADD_PAGEOFF(x2, L_fo_mem_fast)
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    mov     x6, x22
    bl      L_fo_init_frame
    mov     x0, x23
    mov     x1, #2048
    bl      SYM(mako_evm_run)
    mov     x25, x0                          // fast_ret

    /* Init slow frame & run via canonical step-by-step mako_evm_step loop. */
    ADR_PAGE(x24, L_fo_frame_slow)
    ADD_PAGEOFF(x24, L_fo_frame_slow)
    mov     x0, x24
    ADR_PAGE(x1, L_fo_stack_slow)
    ADD_PAGEOFF(x1, L_fo_stack_slow)
    ADR_PAGE(x2, L_fo_mem_slow)
    ADD_PAGEOFF(x2, L_fo_mem_slow)
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    mov     x6, x22
    bl      L_fo_init_frame
    mov     x26, #2048
.Lfdr_slow:
    ldr     x0, [x24, #EVM_F_STATUS]
    cbnz    x0, .Lfdr_slow_done
    cbz     x26, .Lfdr_slow_oob
    sub     x26, x26, #1
    mov     x0, x24
    bl      SYM(mako_evm_step)
    cbz     x0, .Lfdr_slow
    mov     x26, x0
    b       .Lfdr_cmp
.Lfdr_slow_done:
    mov     x26, #0
    b       .Lfdr_cmp
.Lfdr_slow_oob:
    mov     x0, x24
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
    mov     x26, x0

.Lfdr_cmp:
    cmp     x25, x26
    b.ne    .Lfdr_fail
    ldr     x0, [x23, #EVM_F_STATUS]
    ldr     x1, [x24, #EVM_F_STATUS]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    ldr     x0, [x23, #EVM_F_OUT_OFF]
    ldr     x1, [x24, #EVM_F_OUT_OFF]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    ldr     x0, [x23, #EVM_F_OUT_LEN]
    ldr     x1, [x24, #EVM_F_OUT_LEN]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    ldr     x0, [x23, #EVM_F_GAS_REM]
    ldr     x1, [x24, #EVM_F_GAS_REM]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    ldr     x0, [x23, #EVM_F_PC]
    ldr     x1, [x24, #EVM_F_PC]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    ldr     x0, [x23, #EVM_F_STACK_LEN]
    ldr     x1, [x24, #EVM_F_STACK_LEN]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    cbz     x0, .Lfdr_mem
    lsl     x2, x0, #5
    ADR_PAGE(x0, L_fo_stack_fast)
    ADD_PAGEOFF(x0, L_fo_stack_fast)
    ADR_PAGE(x1, L_fo_stack_slow)
    ADD_PAGEOFF(x1, L_fo_stack_slow)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfdr_fail
.Lfdr_mem:
    ldr     x0, [x23, #EVM_F_MEM_LEN]
    ldr     x1, [x24, #EVM_F_MEM_LEN]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    cbz     x0, .Lfdr_ok
    mov     x2, x0
    ADR_PAGE(x0, L_fo_mem_fast)
    ADD_PAGEOFF(x0, L_fo_mem_fast)
    ADR_PAGE(x1, L_fo_mem_slow)
    ADD_PAGEOFF(x1, L_fo_mem_slow)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfdr_fail
.Lfdr_ok:
    mov     x0, #0
    b       .Lfdr_done
.Lfdr_fail:
    mov     x0, #1
.Lfdr_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Test: differential fast vs slow dispatch + edge cases + 10k-iteration tight loop. */
FN_BEGIN mako_test_evm_fast_path_differential
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* 1. Targeted edge cases (fast vs slow bit-for-bit differential). */
    ADR_PAGE(x0, L_fo_edge_ops)
    ADD_PAGEOFF(x0, L_fo_edge_ops)
    mov     x1, #(L_fo_edge_ops_end - L_fo_edge_ops)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 1b. Same program with tight OOG budget (gas=15 -> OOG mid fast-op). */
    ADR_PAGE(x0, L_fo_edge_ops)
    ADD_PAGEOFF(x0, L_fo_edge_ops)
    mov     x1, #(L_fo_edge_ops_end - L_fo_edge_ops)
    mov     x2, #15
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 2. Truncated PUSH8 at EOF. */
    ADR_PAGE(x0, L_fo_edge_trunc)
    ADD_PAGEOFF(x0, L_fo_edge_trunc)
    mov     x1, #(L_fo_edge_trunc_end - L_fo_edge_trunc)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 3. Pre-Canyon PUSH0 must fall back and halt with INVALID_OP. */
    ADR_PAGE(x0, L_fo_edge_push0)
    ADD_PAGEOFF(x0, L_fo_edge_push0)
    mov     x1, #(L_fo_edge_push0_end - L_fo_edge_push0)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_REGOLITH
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 4. Invalid JUMP into PUSH immediate. */
    ADR_PAGE(x0, L_fo_edge_badjmp)
    ADD_PAGEOFF(x0, L_fo_edge_badjmp)
    mov     x1, #(L_fo_edge_badjmp_end - L_fo_edge_badjmp)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 5. Stack underflow on fast ADD. */
    ADR_PAGE(x0, L_fo_edge_uflow)
    ADD_PAGEOFF(x0, L_fo_edge_uflow)
    mov     x1, #(L_fo_edge_uflow_end - L_fo_edge_uflow)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 6. 128 seeded random hot-opcode programs (fast vs slow differential). */
    add     x0, sp, #64
    movz    x1, #0xCAFE
    movk    x1, #0x1337, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x20, #256
    ADR_PAGE(x21, L_fo_code)
    ADD_PAGEOFF(x21, L_fo_code)
    ADR_PAGE(x22, L_fo_hot_ops)
    ADD_PAGEOFF(x22, L_fo_hot_ops)
.Lft_fuzz:
    mov     x23, #0
.Lft_gen:
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x1, x0, #127
    ldrb    w2, [x22, x1]
    strb    w2, [x21, x23]
    add     x23, x23, #1
    cmp     x23, #24
    b.lo    .Lft_gen
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x2, x0, #127
    add     x2, x2, #8                       // gas in [8..135] to trigger OOG too
    mov     x0, x21
    mov     x1, #24
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail
    subs    x20, x20, #1
    b.ne    .Lft_fuzz

    /* 7. 10,000-iteration tight countdown loop: exact gas = 400,024, stack=[0]. */
    ADR_PAGE(x19, L_fo_loop10k)
    ADD_PAGEOFF(x19, L_fo_loop10k)
    mov     x0, x19
    mov     x1, #(L_fo_loop10k_end - L_fo_loop10k)
    ADR_PAGE(x2, L_fo_jd)
    ADD_PAGEOFF(x2, L_fo_jd)
    mov     x3, #64
    bl      SYM(mako_evm_analyze_jumpdests)
    ADR_PAGE(x20, L_fo_frame_fast)
    ADD_PAGEOFF(x20, L_fo_frame_fast)
    mov     x0, x20
    ADR_PAGE(x1, L_fo_stack_fast)
    ADD_PAGEOFF(x1, L_fo_stack_fast)
    ADR_PAGE(x2, L_fo_mem_fast)
    ADD_PAGEOFF(x2, L_fo_mem_fast)
    mov     x3, x19
    mov     x4, #(L_fo_loop10k_end - L_fo_loop10k)
    movz    x5, #0xA120
    movk    x5, #0x0007, lsl #16             // 500,000 gas
    mov     x6, #EVM_SPEC_ISTHMUS
    bl      L_fo_init_frame
    mov     x0, x20
    movz    x1, #0x0003, lsl #16             // 196,608 step budget (> 100,008 steps)
    bl      SYM(mako_evm_run)
    cbnz    x0, .Lft_fail
    ldr     x0, [x20, #EVM_F_STATUS]
    cmp     x0, #EVM_STATUS_STOP
    b.ne    .Lft_fail
    ldr     x0, [x20, #EVM_F_GAS_REM]
    movz    x1, #0x8688
    movk    x1, #0x0001, lsl #16             // 500,000 - 400,024 = 99,976
    cmp     x0, x1
    b.ne    .Lft_fail
    ldr     x0, [x20, #EVM_F_STACK_LEN]
    cmp     x0, #1
    b.ne    .Lft_fail
    ADR_PAGE(x0, L_fo_stack_fast)
    ADD_PAGEOFF(x0, L_fo_stack_fast)
    ldp     x1, x2, [x0]
    ldp     x3, x4, [x0, #16]
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x1, x1, x3
    cbnz    x1, .Lft_fail

    mov     x0, #0
    b       .Lft_done
.Lft_fail:
    mov     x0, #1
.Lft_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_evm_fast_path_differential

/* Test: v2 fast-path diff (PUSH9..16, cmp, BYTE, SHL/SHR, MLOAD/MSTORE, CALLDATALOAD). */
FN_BEGIN mako_test_evm_fast_path_v2_ops
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp

    /* 1. PUSH9/12/16 + LT/GT/SLT/SGT incl. MIN_INT256 / MAX_INT256 / -1. */
    ADR_PAGE(x0, L_fo_v2_cmp_push)
    ADD_PAGEOFF(x0, L_fo_v2_cmp_push)
    mov     x1, #(L_fo_v2_cmp_push_end - L_fo_v2_cmp_push)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv2_fail

    /* 2. Truncated PUSH16 at EOF -> fallback exact match. */
    ADR_PAGE(x0, L_fo_v2_trunc16)
    ADD_PAGEOFF(x0, L_fo_v2_trunc16)
    mov     x1, #(L_fo_v2_trunc16_end - L_fo_v2_trunc16)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv2_fail

    /* 3. BYTE, SHL, SHR across every limb/bit boundary + out-of-range. */
    ADR_PAGE(x0, L_fo_v2_bits)
    ADD_PAGEOFF(x0, L_fo_v2_bits)
    mov     x1, #(L_fo_v2_bits_end - L_fo_v2_bits)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv2_fail

    /* 4. MSTORE/MLOAD (expand + in-bounds) + CALLDATALOAD (full/partial/EOF). */
    ADR_PAGE(x0, L_fo_v2_mem_cdl)
    ADD_PAGEOFF(x0, L_fo_v2_mem_cdl)
    mov     x1, #(L_fo_v2_mem_cdl_end - L_fo_v2_mem_cdl)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv2_fail

    /* 4b. Same memory/calldata program with tight OOG budget (gas=25). */
    ADR_PAGE(x0, L_fo_v2_mem_cdl)
    ADD_PAGEOFF(x0, L_fo_v2_mem_cdl)
    mov     x1, #(L_fo_v2_mem_cdl_end - L_fo_v2_mem_cdl)
    mov     x2, #25
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv2_fail

    mov     x0, #0
    b       .Lfv2_done
.Lfv2_fail:
    mov     x0, #1
.Lfv2_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_evm_fast_path_v2_ops

/* Test: v3 fast-path diff (MUL, SAR, PUSH17..32, MSTORE8, PC/MSIZE/GAS/CD/CODE/RDSIZE). */
FN_BEGIN mako_test_evm_fast_path_v3_ops
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp

    /* 1. MUL (64x64 fast + wide fallback) & SAR across all bit/limb boundaries. */
    ADR_PAGE(x0, L_fo_v3_mul_sar)
    ADD_PAGEOFF(x0, L_fo_v3_mul_sar)
    mov     x1, #(L_fo_v3_mul_sar_end - L_fo_v3_mul_sar)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv3_fail

    /* 2. PUSH17/24/25/32 + PC/MSIZE/GAS/CALLDATASIZE/CODESIZE/RETURNDATASIZE. */
    ADR_PAGE(x0, L_fo_v3_push_info)
    ADD_PAGEOFF(x0, L_fo_v3_push_info)
    mov     x1, #(L_fo_v3_push_info_end - L_fo_v3_push_info)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv3_fail

    /* 3. EOF-adjacent PUSH17 (<33B remaining -> fallback exact match). */
    ADR_PAGE(x0, L_fo_v3_trunc17)
    ADD_PAGEOFF(x0, L_fo_v3_trunc17)
    mov     x1, #(L_fo_v3_trunc17_end - L_fo_v3_trunc17)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv3_fail

    /* 4. MSTORE8 (expand fallback + in-bounds fast byte writes + MSIZE + MLOAD). */
    ADR_PAGE(x0, L_fo_v3_mstore8)
    ADD_PAGEOFF(x0, L_fo_v3_mstore8)
    mov     x1, #(L_fo_v3_mstore8_end - L_fo_v3_mstore8)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv3_fail

    /* 4b. Tight OOG budget on MSTORE8/MLOAD/MSIZE program (gas=20). */
    ADR_PAGE(x0, L_fo_v3_mstore8)
    ADD_PAGEOFF(x0, L_fo_v3_mstore8)
    mov     x1, #(L_fo_v3_mstore8_end - L_fo_v3_mstore8)
    mov     x2, #20
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv3_fail

    mov     x0, #0
    b       .Lfv3_done
.Lfv3_fail:
    mov     x0, #1
.Lfv3_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_evm_fast_path_v3_ops

/* Helper: L_fo_diff_run_null_env(code=x0, clen=x1, gas=x2, spec=x3) with env_ptr=NULL. */
L_fo_diff_run_null_env:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ADR_PAGE(x2, L_fo_jd)
    ADD_PAGEOFF(x2, L_fo_jd)
    mov     x3, #64
    bl      SYM(mako_evm_analyze_jumpdests)
    ADR_PAGE(x23, L_fo_frame_fast)
    ADD_PAGEOFF(x23, L_fo_frame_fast)
    mov     x0, x23
    ADR_PAGE(x1, L_fo_stack_fast)
    ADD_PAGEOFF(x1, L_fo_stack_fast)
    ADR_PAGE(x2, L_fo_mem_fast)
    ADD_PAGEOFF(x2, L_fo_mem_fast)
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    mov     x6, x22
    bl      L_fo_init_frame
    str     xzr, [x23, #EVM_F_ENV_PTR]
    mov     x0, x23
    mov     x1, #256
    bl      SYM(mako_evm_run)
    mov     x25, x0
    ADR_PAGE(x24, L_fo_frame_slow)
    ADD_PAGEOFF(x24, L_fo_frame_slow)
    mov     x0, x24
    ADR_PAGE(x1, L_fo_stack_slow)
    ADD_PAGEOFF(x1, L_fo_stack_slow)
    ADR_PAGE(x2, L_fo_mem_slow)
    ADD_PAGEOFF(x2, L_fo_mem_slow)
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    mov     x6, x22
    bl      L_fo_init_frame
    str     xzr, [x24, #EVM_F_ENV_PTR]
    mov     x26, #256
.Lfn_slow:
    ldr     x0, [x24, #EVM_F_STATUS]
    cbnz    x0, .Lfn_slow_done
    cbz     x26, .Lfn_fail
    sub     x26, x26, #1
    mov     x0, x24
    bl      SYM(mako_evm_step)
    cbz     x0, .Lfn_slow
    mov     x26, x0
    b       .Lfn_cmp
.Lfn_slow_done:
    mov     x26, #0
.Lfn_cmp:
    cmp     x25, x26
    b.ne    .Lfn_fail
    ldr     x0, [x23, #EVM_F_STATUS]
    ldr     x1, [x24, #EVM_F_STATUS]
    cmp     x0, x1
    b.ne    .Lfn_fail
    ldr     x0, [x23, #EVM_F_GAS_REM]
    ldr     x1, [x24, #EVM_F_GAS_REM]
    cmp     x0, x1
    b.ne    .Lfn_fail
    ldr     x0, [x23, #EVM_F_STACK_LEN]
    ldr     x1, [x24, #EVM_F_STACK_LEN]
    cmp     x0, x1
    b.ne    .Lfn_fail
    cbz     x0, .Lfn_ok
    lsl     x2, x0, #5
    ADR_PAGE(x0, L_fo_stack_fast)
    ADD_PAGEOFF(x0, L_fo_stack_fast)
    ADR_PAGE(x1, L_fo_stack_slow)
    ADD_PAGEOFF(x1, L_fo_stack_slow)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfn_fail
.Lfn_ok:
    mov     x0, #0
    b       .Lfn_done
.Lfn_fail:
    mov     x0, #1
.Lfn_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Test: v4 fast-path diff (DIV/MOD, CLZ, 13 env/block getters, DATA/CODE/RD/MCOPY). */
FN_BEGIN mako_test_evm_fast_path_v4_ops
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp

    /* 1. DIV/MOD (64-bit fast, div-by-zero fast, wide >=2^64 fallback, OOG). */
    ADR_PAGE(x0, L_fo_v4_divmod)
    ADD_PAGEOFF(x0, L_fo_v4_divmod)
    mov     x1, #(L_fo_v4_divmod_end - L_fo_v4_divmod)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail
    ADR_PAGE(x0, L_fo_v4_divmod)
    ADD_PAGEOFF(x0, L_fo_v4_divmod)
    mov     x1, #(L_fo_v4_divmod_end - L_fo_v4_divmod)
    mov     x2, #30
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail

    /* 2. CLZ (EIP-7939): Azul+ fast path + pre-Azul Jovian INVALID_OP fallback. */
    ADR_PAGE(x0, L_fo_v4_clz)
    ADD_PAGEOFF(x0, L_fo_v4_clz)
    mov     x1, #(L_fo_v4_clz_end - L_fo_v4_clz)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail
    ADR_PAGE(x0, L_fo_v4_clz)
    ADD_PAGEOFF(x0, L_fo_v4_clz)
    mov     x1, #(L_fo_v4_clz_end - L_fo_v4_clz)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_JOVIAN
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail

    /* 3. All 13 env/block getters (Azul+, pre-Ecotone BLOBBASEFEE, NULL env_ptr). */
    ADR_PAGE(x0, L_fo_v4_env)
    ADD_PAGEOFF(x0, L_fo_v4_env)
    mov     x1, #(L_fo_v4_env_end - L_fo_v4_env)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail
    ADR_PAGE(x0, L_fo_v4_env)
    ADD_PAGEOFF(x0, L_fo_v4_env)
    mov     x1, #(L_fo_v4_env_end - L_fo_v4_env)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_CANYON
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail
    ADR_PAGE(x0, L_fo_v4_frame_env)
    ADD_PAGEOFF(x0, L_fo_v4_frame_env)
    mov     x1, #(L_fo_v4_frame_env_end - L_fo_v4_frame_env)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run_null_env
    cbnz    x0, .Lfv4_fail

    /* 4. CALLDATACOPY/CODECOPY/RETURNDATACOPY/MCOPY (0B, 32B, N, overlap, expand, OOG). */
    ADR_PAGE(x0, L_fo_v4_copy)
    ADD_PAGEOFF(x0, L_fo_v4_copy)
    mov     x1, #(L_fo_v4_copy_end - L_fo_v4_copy)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail
    ADR_PAGE(x0, L_fo_v4_copy)
    ADD_PAGEOFF(x0, L_fo_v4_copy)
    mov     x1, #(L_fo_v4_copy_end - L_fo_v4_copy)
    mov     x2, #90
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail

    /* 5. EIP-211 RETURNDATACOPY OOB (sz==0 and sz>0) + pre-Ecotone MCOPY INVALID_OP. */
    ADR_PAGE(x0, L_fo_v4_rd_oob1)
    ADD_PAGEOFF(x0, L_fo_v4_rd_oob1)
    mov     x1, #(L_fo_v4_rd_oob1_end - L_fo_v4_rd_oob1)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail
    ADR_PAGE(x0, L_fo_v4_rd_oob2)
    ADD_PAGEOFF(x0, L_fo_v4_rd_oob2)
    mov     x1, #(L_fo_v4_rd_oob2_end - L_fo_v4_rd_oob2)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail
    ADR_PAGE(x0, L_fo_v4_mcopy_pre)
    ADD_PAGEOFF(x0, L_fo_v4_mcopy_pre)
    mov     x1, #(L_fo_v4_mcopy_pre_end - L_fo_v4_mcopy_pre)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_CANYON
    bl      L_fo_diff_run
    cbnz    x0, .Lfv4_fail

    mov     x0, #0
    b       .Lfv4_done
.Lfv4_fail:
    mov     x0, #1
.Lfv4_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_evm_fast_path_v4_ops

/* Test: v5 fast-path diff (SDIV/SMOD, ADDMOD/MULMOD, SIGNEXTEND, EXP, BLOBHASH). */
FN_BEGIN mako_test_evm_fast_path_v5_ops
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp

    /* 1. SDIV/SMOD (all sign combos, zero divisor, INT64_MIN/-1, INT256_MIN/-1, wide, OOG). */
    ADR_PAGE(x0, L_fo_v5_sdivmod)
    ADD_PAGEOFF(x0, L_fo_v5_sdivmod)
    mov     x1, #(L_fo_v5_sdivmod_end - L_fo_v5_sdivmod)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail
    ADR_PAGE(x0, L_fo_v5_sdivmod)
    ADD_PAGEOFF(x0, L_fo_v5_sdivmod)
    mov     x1, #(L_fo_v5_sdivmod_end - L_fo_v5_sdivmod)
    mov     x2, #45
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail

    /* 2. ADDMOD/MULMOD (N=0, fast u64/u32, carry/wide fallback, tight OOG). */
    ADR_PAGE(x0, L_fo_v5_mod3)
    ADD_PAGEOFF(x0, L_fo_v5_mod3)
    mov     x1, #(L_fo_v5_mod3_end - L_fo_v5_mod3)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail
    ADR_PAGE(x0, L_fo_v5_mod3)
    ADD_PAGEOFF(x0, L_fo_v5_mod3)
    mov     x1, #(L_fo_v5_mod3_end - L_fo_v5_mod3)
    mov     x2, #50
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail

    /* 3. SIGNEXTEND across all 4 limbs + >=31 + wide b + tight OOG. */
    ADR_PAGE(x0, L_fo_v5_signextend)
    ADD_PAGEOFF(x0, L_fo_v5_signextend)
    mov     x1, #(L_fo_v5_signextend_end - L_fo_v5_signextend)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail
    ADR_PAGE(x0, L_fo_v5_signextend)
    ADD_PAGEOFF(x0, L_fo_v5_signextend)
    mov     x1, #(L_fo_v5_signextend_end - L_fo_v5_signextend)
    mov     x2, #40
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail

    /* 4. EXP (exp=0/1/2, base=0/1 EIP-160 gas, 2**k all limbs, wide fb, tight OOG). */
    ADR_PAGE(x0, L_fo_v5_exp)
    ADD_PAGEOFF(x0, L_fo_v5_exp)
    mov     x1, #(L_fo_v5_exp_end - L_fo_v5_exp)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail
    ADR_PAGE(x0, L_fo_v5_exp)
    ADD_PAGEOFF(x0, L_fo_v5_exp)
    mov     x1, #(L_fo_v5_exp_end - L_fo_v5_exp)
    mov     x2, #55
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail

    /* 5. BLOBHASH (Ecotone+/Azul in-bounds & OOB, tight OOG, pre-Ecotone INVALID_OP). */
    ADR_PAGE(x0, L_fo_v5_blobhash)
    ADD_PAGEOFF(x0, L_fo_v5_blobhash)
    mov     x1, #(L_fo_v5_blobhash_end - L_fo_v5_blobhash)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail
    ADR_PAGE(x0, L_fo_v5_blobhash)
    ADD_PAGEOFF(x0, L_fo_v5_blobhash)
    mov     x1, #(L_fo_v5_blobhash_end - L_fo_v5_blobhash)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_CANYON
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail
    ADR_PAGE(x0, L_fo_v5_blobhash)
    ADD_PAGEOFF(x0, L_fo_v5_blobhash)
    mov     x1, #(L_fo_v5_blobhash_end - L_fo_v5_blobhash)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_ECOTONE
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail
    ADR_PAGE(x0, L_fo_v5_blobhash)
    ADD_PAGEOFF(x0, L_fo_v5_blobhash)
    mov     x1, #(L_fo_v5_blobhash_end - L_fo_v5_blobhash)
    mov     x2, #4
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv5_fail

    mov     x0, #0
    b       .Lfv5_done
.Lfv5_fail:
    mov     x0, #1
.Lfv5_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_evm_fast_path_v5_ops

/* Test: v6 fast-path differential (STOP, implicit STOP, RETURN, REVERT, KECCAK256). */
FN_BEGIN mako_test_evm_fast_path_v6_ops
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp

    /* 1. KECCAK256: full gas + tight OOG boundaries (29 gas, 36 gas). */
    ADR_PAGE(x0, L_fo_v6_keccak)
    ADD_PAGEOFF(x0, L_fo_v6_keccak)
    mov     x1, #(L_fo_v6_keccak_end - L_fo_v6_keccak)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv6_fail
    ADR_PAGE(x0, L_fo_v6_keccak)
    ADD_PAGEOFF(x0, L_fo_v6_keccak)
    mov     x1, #(L_fo_v6_keccak_end - L_fo_v6_keccak)
    mov     x2, #29
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv6_fail
    ADR_PAGE(x0, L_fo_v6_keccak)
    ADD_PAGEOFF(x0, L_fo_v6_keccak)
    mov     x1, #(L_fo_v6_keccak_end - L_fo_v6_keccak)
    mov     x2, #115
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv6_fail

    /* 2. RETURN: in-bounds, zero-size huge-off, OOB memory expansion, OOG on expansion. */
    ADR_PAGE(x0, L_fo_v6_ret_in)
    ADD_PAGEOFF(x0, L_fo_v6_ret_in)
    mov     x1, #(L_fo_v6_ret_in_end - L_fo_v6_ret_in)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv6_fail
    ADR_PAGE(x0, L_fo_v6_ret_zero)
    ADD_PAGEOFF(x0, L_fo_v6_ret_zero)
    mov     x1, #(L_fo_v6_ret_zero_end - L_fo_v6_ret_zero)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv6_fail
    ADR_PAGE(x0, L_fo_v6_ret_exp)
    ADD_PAGEOFF(x0, L_fo_v6_ret_exp)
    mov     x1, #(L_fo_v6_ret_exp_end - L_fo_v6_ret_exp)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv6_fail
    ADR_PAGE(x0, L_fo_v6_ret_exp)
    ADD_PAGEOFF(x0, L_fo_v6_ret_exp)
    mov     x1, #(L_fo_v6_ret_exp_end - L_fo_v6_ret_exp)
    mov     x2, #8
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv6_fail

    /* 3. REVERT: in-bounds and zero-length. */
    ADR_PAGE(x0, L_fo_v6_rev_in)
    ADD_PAGEOFF(x0, L_fo_v6_rev_in)
    mov     x1, #(L_fo_v6_rev_in_end - L_fo_v6_rev_in)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv6_fail
    ADR_PAGE(x0, L_fo_v6_rev_zero)
    ADD_PAGEOFF(x0, L_fo_v6_rev_zero)
    mov     x1, #(L_fo_v6_rev_zero_end - L_fo_v6_rev_zero)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv6_fail

    /* 4. Implicit end-of-code STOP. */
    ADR_PAGE(x0, L_fo_v6_imp_stop)
    ADD_PAGEOFF(x0, L_fo_v6_imp_stop)
    mov     x1, #(L_fo_v6_imp_stop_end - L_fo_v6_imp_stop)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_fo_diff_run
    cbnz    x0, .Lfv6_fail

    mov     x0, #0
    b       .Lfv6_done
.Lfv6_fail:
    mov     x0, #1
.Lfv6_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_evm_fast_path_v6_ops
