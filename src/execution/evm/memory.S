/* EVM memory expansion, quadratic gas formula, MLOAD/MSTORE/MSTORE8/MCOPY (EIP-5656). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* i64 mako_evm_mem_cost(u64 num_words, u64 *cost_out) -> MAKO_OK / OVERFLOW.
 * Exact Yellow Paper formula: 3 * num_words + floor(num_words^2 / 512).
 * Matches revm/geth u32-word bound (num_words < 2^32, i.e. 128 GiB / 3.6e16 gas). */
FN_BEGIN mako_evm_mem_cost
    lsr     x2, x0, #32
    cbnz    x2, .Lmcost_ovf
    mul     x2, x0, x0
    lsr     x2, x2, #9
    add     x3, x0, x0, lsl #1
    add     x2, x2, x3
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lmcost_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_evm_mem_cost

/* void mako_evm_mem_store8(u8 *dst, u64 val) -> stores low byte of val at dst. */
FN_BEGIN mako_evm_mem_store8
    strb    w1, [x0]
    ret
FN_END mako_evm_mem_store8

/* void mako_evm_mem_zero32(u8 *dst, u64 nbytes).
 * Zeroes nbytes (caller guarantees nbytes % 32 == 0) starting at dst. */
FN_BEGIN mako_evm_mem_zero32
    mov     x2, #0
.Lzero32_loop:
    cmp     x2, x1
    b.hs    .Lzero32_done
    add     x3, x0, x2
    stp     xzr, xzr, [x3, #0]
    stp     xzr, xzr, [x3, #16]
    add     x2, x2, #32
    b       .Lzero32_loop
.Lzero32_done:
    ret
FN_END mako_evm_mem_zero32

/* void mako_evm_mem_copy_bytes(u8 *dst, const u8 *src, u64 len).
 * Overlap-safe byte copy (memmove semantics for EIP-5656 MCOPY and data copies). */
FN_BEGIN mako_evm_mem_copy_bytes
    cbz     x2, .Lmcpy_done
    cmp     x0, x1
    b.eq    .Lmcpy_done
    b.hi    .Lmcpy_bwd
    mov     x3, #0
.Lmcpy_fwd_loop:
    cmp     x3, x2
    b.hs    .Lmcpy_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lmcpy_fwd_loop
.Lmcpy_bwd:
    mov     x3, x2
.Lmcpy_bwd_loop:
    cbz     x3, .Lmcpy_done
    sub     x3, x3, #1
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    b       .Lmcpy_bwd_loop
.Lmcpy_done:
    ret
FN_END mako_evm_mem_copy_bytes

/* i64 mako_evm_mem_expand(EvmFrame *frame, u64 offset, u64 size) -> MAKO_OK / OOG / BOUNDS.
 * Expands linear memory to word-aligned ceil((offset+size)/32)*32, charges quadratic gas
 * delta (OOG checked before mem_cap), and zeroes newly exposed words. */
FN_BEGIN mako_evm_mem_expand
    cbz     x2, .Lmexp_ok
    adds    x3, x1, x2
    b.cs    .Lmexp_oog_leaf
    ldr     x4, [x0, #EVM_F_MEM_LEN]
    cmp     x3, x4
    b.ls    .Lmexp_ok
    adds    x5, x3, #31
    b.cs    .Lmexp_oog_leaf
    lsr     x5, x5, #5

    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x4
    lsl     x21, x5, #5

    mov     x0, x5
    add     x1, sp, #48
    bl      SYM(mako_evm_mem_cost)
    cbnz    x0, .Lmexp_oog

    ldr     x22, [sp, #48]
    ldr     x6, [x19, #EVM_F_MEM_GAS]
    subs    x7, x22, x6
    csel    x7, xzr, x7, lo

    ldr     x8, [x19, #EVM_F_GAS_REM]
    subs    x9, x8, x7
    b.lo    .Lmexp_oog

    ldr     x10, [x19, #EVM_F_MEM_CAP]
    cmp     x21, x10
    b.hi    .Lmexp_oob

    str     x9, [x19, #EVM_F_GAS_REM]
    cmp     x22, x6
    csel    x6, x22, x6, hi
    str     x6, [x19, #EVM_F_MEM_GAS]
    str     x21, [x19, #EVM_F_MEM_LEN]

    ldr     x11, [x19, #EVM_F_MEM_PTR]
    add     x0, x11, x20
    sub     x1, x21, x20
    bl      SYM(mako_evm_mem_zero32)

    mov     x0, #MAKO_OK
    b       .Lmexp_epilog
.Lmexp_oog:
    str     xzr, [x19, #EVM_F_GAS_REM]
    mov     x4, #EVM_STATUS_OUT_OF_GAS
    str     x4, [x19, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    b       .Lmexp_epilog
.Lmexp_oob:
    mov     x4, #EVM_STATUS_MEM_OOB
    str     x4, [x19, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_BOUNDS
.Lmexp_epilog:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lmexp_oog_leaf:
    str     xzr, [x0, #EVM_F_GAS_REM]
    mov     x4, #EVM_STATUS_OUT_OF_GAS
    str     x4, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
.Lmexp_ok:
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm_mem_expand

/* i64 mako_evm_op_mload(EvmFrame *frame) -> MAKO_OK or error (EVM MLOAD 0x51). */
FN_BEGIN mako_evm_op_mload
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0

    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lmload_done

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lmload_done

    ldp     x20, x2, [sp, #32]
    ldp     x3, x4, [sp, #48]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lmload_oog

    mov     x0, x19
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lmload_done

    ldr     x5, [x19, #EVM_F_MEM_PTR]
    add     x0, sp, #64
    add     x1, x5, x20
    bl      SYM(mako_u256_from_be)

    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)
    b       .Lmload_done
.Lmload_oog:
    str     xzr, [x19, #EVM_F_GAS_REM]
    mov     x2, #EVM_STATUS_OUT_OF_GAS
    str     x2, [x19, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_OUT_OF_GAS
.Lmload_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_op_mload

/* i64 mako_evm_op_mstore(EvmFrame *frame) -> MAKO_OK or error (EVM MSTORE 0x52). */
FN_BEGIN mako_evm_op_mstore
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0

    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lmstore_done

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lmstore_done

    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lmstore_done

    ldp     x20, x2, [sp, #32]
    ldp     x3, x4, [sp, #48]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lmstore_oog

    mov     x0, x19
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lmstore_done

    ldr     x5, [x19, #EVM_F_MEM_PTR]
    add     x0, x5, x20
    add     x1, sp, #64
    bl      SYM(mako_u256_to_be)

    mov     x0, #MAKO_OK
    b       .Lmstore_done
.Lmstore_oog:
    str     xzr, [x19, #EVM_F_GAS_REM]
    mov     x2, #EVM_STATUS_OUT_OF_GAS
    str     x2, [x19, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_OUT_OF_GAS
.Lmstore_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_op_mstore

/* i64 mako_evm_op_mstore8(EvmFrame *frame) -> MAKO_OK or error (EVM MSTORE8 0x53). */
FN_BEGIN mako_evm_op_mstore8
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0

    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lmstore8_done

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lmstore8_done

    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lmstore8_done

    ldp     x20, x2, [sp, #32]
    ldp     x3, x4, [sp, #48]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lmstore8_oog

    mov     x0, x19
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lmstore8_done

    ldr     x5, [x19, #EVM_F_MEM_PTR]
    add     x0, x5, x20
    ldrb    w1, [sp, #64]
    bl      SYM(mako_evm_mem_store8)

    mov     x0, #MAKO_OK
    b       .Lmstore8_done
.Lmstore8_oog:
    str     xzr, [x19, #EVM_F_GAS_REM]
    mov     x2, #EVM_STATUS_OUT_OF_GAS
    str     x2, [x19, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_OUT_OF_GAS
.Lmstore8_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_op_mstore8

/* i64 mako_evm_op_mcopy(EvmFrame *frame) -> MAKO_OK or error (EIP-5656 MCOPY 0x5E). */
FN_BEGIN mako_evm_op_mcopy
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0

    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lmcopy_done

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lmcopy_done

    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lmcopy_done

    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lmcopy_done

    ldp     x22, x2, [sp, #112]
    ldp     x3, x4, [sp, #128]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lmcopy_oog
    cbz     x22, .Lmcopy_ok

    ldp     x20, x2, [sp, #48]
    ldp     x3, x4, [sp, #64]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lmcopy_oog

    ldp     x21, x2, [sp, #80]
    ldp     x3, x4, [sp, #96]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lmcopy_oog

    adds    x1, x22, #31
    b.cs    .Lmcopy_oog
    lsr     x1, x1, #5
    add     x1, x1, x1, lsl #1
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lmcopy_done

    cmp     x20, x21
    csel    x1, x20, x21, hi
    mov     x0, x19
    mov     x2, x22
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lmcopy_done

    ldr     x5, [x19, #EVM_F_MEM_PTR]
    add     x0, x5, x20
    add     x1, x5, x21
    mov     x2, x22
    bl      SYM(mako_evm_mem_copy_bytes)
.Lmcopy_ok:
    mov     x0, #MAKO_OK
    b       .Lmcopy_done
.Lmcopy_oog:
    str     xzr, [x19, #EVM_F_GAS_REM]
    mov     x2, #EVM_STATUS_OUT_OF_GAS
    str     x2, [x19, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_OUT_OF_GAS
.Lmcopy_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_evm_op_mcopy
