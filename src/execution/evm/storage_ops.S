/* EVM storage (SLOAD/SSTORE EIP-2200/2929/3529), transient storage (EIP-1153),
 * LOG0..LOG4, and KECCAK256 opcodes in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* Bit flags for mako_evm_sstore_calc:
 * bit 0: orig == 0, bit 1: curr == 0, bit 2: new == 0,
 * bit 3: curr == new, bit 4: orig == curr, bit 5: orig == new, bit 6: is_cold. */
#define SS_ORIG_ZERO    1
#define SS_CURR_ZERO    2
#define SS_NEW_ZERO     4
#define SS_CURR_EQ_NEW  8
#define SS_ORIG_EQ_CURR 16
#define SS_ORIG_EQ_NEW  32
#define SS_IS_COLD      64

/* void mako_evm_sstore_calc(u64 flags, u64 *gas_out, i64 *refund_out).
 * Exact EIP-2200 + EIP-2929 + EIP-3529 SSTORE gas cost and signed refund delta. */
FN_BEGIN mako_evm_sstore_calc
    mov     x3, #0                           // cold_surcharge
    mov     x4, #EVM_GAS_COLD_SLOAD
    tst     x0, #SS_IS_COLD
    csel    x3, x4, x3, ne

    mov     x5, #0                           // refund = 0
    tst     x0, #SS_CURR_EQ_NEW
    b.ne    .Lssc_noop

    tst     x0, #SS_ORIG_EQ_CURR
    b.eq    .Lssc_dirty

    /* Clean slot (orig == curr, curr != new). */
    tst     x0, #SS_ORIG_ZERO
    b.ne    .Lssc_set
    mov     x6, #EVM_GAS_SSTORE_RESET
    add     x3, x3, x6
    mov     x7, #EVM_GAS_SSTORE_CLEAR_REF
    tst     x0, #SS_NEW_ZERO
    csel    x5, x7, x5, ne
    b       .Lssc_store

.Lssc_set:
    mov     x6, #EVM_GAS_SSTORE_SET
    add     x3, x3, x6
    b       .Lssc_store

.Lssc_dirty:
    /* Dirty slot (orig != curr, curr != new): warm access + refund adjustments. */
    add     x3, x3, #EVM_GAS_WARM_ACCESS
    tst     x0, #SS_ORIG_ZERO
    b.ne    .Lssc_dirty_restore
    mov     x7, #EVM_GAS_SSTORE_CLEAR_REF
    tst     x0, #SS_CURR_ZERO
    b.ne    .Lssc_unclear
    tst     x0, #SS_NEW_ZERO
    b.eq    .Lssc_dirty_restore
    add     x5, x5, x7                       // +4800 (newly cleared)
    b       .Lssc_dirty_restore
.Lssc_unclear:
    sub     x5, x5, x7                       // -4800 (reversed previous clear)
.Lssc_dirty_restore:
    tst     x0, #SS_ORIG_EQ_NEW
    b.eq    .Lssc_store
    mov     x8, #19900                       // SSTORE_SET - WARM_ACCESS
    mov     x9, #2800                        // SSTORE_RESET - WARM_ACCESS
    tst     x0, #SS_ORIG_ZERO
    csel    x8, x8, x9, ne
    add     x5, x5, x8
    b       .Lssc_store

.Lssc_noop:
    add     x3, x3, #EVM_GAS_WARM_ACCESS

.Lssc_store:
    str     x3, [x1]
    str     x5, [x2]
    ret
FN_END mako_evm_sstore_calc

/* u64 mako_evm_sstore_flags(const U256 *orig, const U256 *curr, const U256 *new_v, u64 cold).
 * Packs the 7 boolean predicates into the bitmask expected by mako_evm_sstore_calc. */
FN_BEGIN mako_evm_sstore_flags
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          // orig
    mov     x20, x1                          // curr
    mov     x21, x2                          // new_v
    cmp     x3, #0
    cset    x22, ne
    lsl     x22, x22, #6                     // bit 6: is_cold

    mov     x0, x19
    bl      SYM(mako_u256_is_zero)
    orr     x22, x22, x0                     // bit 0: orig == 0

    mov     x0, x20
    bl      SYM(mako_u256_is_zero)
    orr     x22, x22, x0, lsl #1             // bit 1: curr == 0

    mov     x0, x21
    bl      SYM(mako_u256_is_zero)
    orr     x22, x22, x0, lsl #2             // bit 2: new == 0

    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_u256_eq)
    orr     x22, x22, x0, lsl #3             // bit 3: curr == new

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_u256_eq)
    orr     x22, x22, x0, lsl #4             // bit 4: orig == curr

    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_u256_eq)
    orr     x0, x22, x0, lsl #5              // bit 5: orig == new

    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_sstore_flags

/* i64 mako_evm_op_keccak256(EvmFrame *frame) -> MAKO_OK or error (0x20). */
FN_BEGIN mako_evm_op_keccak256
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    /* off=[sp,#48], sz=[sp,#80], hash32=[sp,#112] */

    mov     x1, #EVM_GAS_KECCAK_BASE
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lk256_done

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lk256_done
    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lk256_done

    ldp     x21, x2, [sp, #80]               // sz
    ldp     x3, x4, [sp, #96]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lk256_oog
    cbz     x21, .Lk256_empty

    ldp     x20, x2, [sp, #48]               // off
    ldp     x3, x4, [sp, #64]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lk256_oog

    adds    x1, x21, #31
    b.cs    .Lk256_oog
    lsr     x1, x1, #5
    add     x2, x1, x1, lsl #1               // 3 * words
    lsl     x1, x2, #1                       // 6 * words
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lk256_done

    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lk256_done

    ldr     x1, [x19, #EVM_F_MEM_PTR]
    add     x1, x1, x20
    b       .Lk256_hash

.Lk256_empty:
    ldr     x1, [x19, #EVM_F_MEM_PTR]
.Lk256_hash:
    add     x0, sp, #112
    mov     x2, x21
    bl      SYM(mako_keccak256)

    add     x0, sp, #48
    add     x1, sp, #112
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_push)
    b       .Lk256_done

.Lk256_oog:
    mov     x0, x19
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
.Lk256_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_evm_op_keccak256

/* i64 mako_evm_op_sload(EvmFrame *frame) -> MAKO_OK or error (0x54, EIP-2929). */
FN_BEGIN mako_evm_op_sload
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* key=[sp,#32..63], val=[sp,#64..95], is_cold=[sp,#96] */

    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lsload_done

    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, x19, #EVM_F_ADDRESS
    add     x2, sp, #32
    add     x3, sp, #64
    add     x4, sp, #96
    ldr     x10, [x9, #EVM_HVT_SLOAD]
    blr     x10
    cbnz    x0, .Lsload_done

    ldr     x2, [sp, #96]
    mov     x3, #EVM_GAS_WARM_ACCESS
    mov     x4, #EVM_GAS_COLD_SLOAD
    cmp     x2, #0
    csel    x1, x4, x3, ne
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lsload_done

    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)
.Lsload_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_op_sload

/* i64 mako_evm_op_sstore(EvmFrame *frame) -> MAKO_OK or error (0x55, EIP-2200/2929/3529). */
FN_BEGIN mako_evm_op_sstore
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* key=[sp,#32..63], new_v=[sp,#64..95], info=[sp,#96..167], gas=[sp,#176], ref=[sp,#184] */

    ldr     x2, [x19, #EVM_F_FLAGS]
    tst     x2, #EVM_FLAG_STATIC
    b.ne    .Lsstore_static

    ldr     x2, [x19, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_SSTORE_STIPEND
    b.ls    .Lsstore_oog

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lsstore_done
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lsstore_done

    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, x19, #EVM_F_ADDRESS
    add     x2, sp, #32
    add     x3, sp, #64
    add     x4, sp, #96
    ldr     x10, [x9, #EVM_HVT_SSTORE]
    blr     x10
    cbnz    x0, .Lsstore_done

    add     x0, sp, #96                      // orig
    add     x1, sp, #128                     // curr
    add     x2, sp, #64                      // new_v
    ldr     x3, [sp, #160]                   // is_cold
    bl      SYM(mako_evm_sstore_flags)

    add     x1, sp, #176
    add     x2, sp, #184
    bl      SYM(mako_evm_sstore_calc)

    mov     x0, x19
    ldr     x1, [sp, #176]
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lsstore_done

    mov     x0, x19
    ldr     x1, [sp, #184]
    bl      SYM(mako_evm_gas_refund)
    b       .Lsstore_done

.Lsstore_static:
    mov     x0, x19
    mov     x1, #EVM_STATUS_STATIC_WRITE
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
    b       .Lsstore_done

.Lsstore_oog:
    mov     x0, x19
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
.Lsstore_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_evm_op_sstore

/* i64 mako_evm_exec_transient(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes TLOAD (0x5C) and TSTORE (0x5D) per EIP-1153 (Ecotone+). */
FN_BEGIN mako_evm_exec_transient
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* key=[sp,#32..63], val=[sp,#64..95] */

    ldr     x2, [x19, #EVM_F_SPEC_ID]
    cmp     x2, #EVM_SPEC_ECOTONE
    b.lo    .Ltr_invalid

    cmp     x20, #0x5C
    b.eq    .Ltr_tload
    cmp     x20, #0x5D
    b.eq    .Ltr_tstore
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Ltr_done

.Ltr_tload:
    mov     x0, x19
    mov     x1, #EVM_GAS_TLOAD
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Ltr_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Ltr_done
    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, x19, #EVM_F_ADDRESS
    add     x2, sp, #32
    add     x3, sp, #64
    ldr     x10, [x9, #EVM_HVT_TLOAD]
    blr     x10
    cbnz    x0, .Ltr_done
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)
    b       .Ltr_done

.Ltr_tstore:
    ldr     x2, [x19, #EVM_F_FLAGS]
    tst     x2, #EVM_FLAG_STATIC
    b.ne    .Ltr_static
    mov     x0, x19
    mov     x1, #EVM_GAS_TSTORE
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Ltr_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Ltr_done
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Ltr_done
    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, x19, #EVM_F_ADDRESS
    add     x2, sp, #32
    add     x3, sp, #64
    ldr     x10, [x9, #EVM_HVT_TSTORE]
    blr     x10
    b       .Ltr_done

.Ltr_static:
    mov     x0, x19
    mov     x1, #EVM_STATUS_STATIC_WRITE
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
    b       .Ltr_done

.Ltr_invalid:
    mov     x0, x19
    mov     x1, #EVM_STATUS_INVALID_OP
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
.Ltr_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_exec_transient

/* i64 mako_evm_log_pop_topics(EvmFrame *frame, u64 ntopics, u8 topics_be[128]) -> err. */
FN_BEGIN mako_evm_log_pop_topics
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1                          // ntopics <= 4
    mov     x21, x2                          // topics_be
    mov     x22, #0
.Llog_tloop:
    cmp     x22, x20
    b.hs    .Llog_tok
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Llog_tdone
    add     x0, x21, x22, lsl #5
    add     x1, sp, #48
    bl      SYM(mako_u256_to_be)
    add     x22, x22, #1
    b       .Llog_tloop
.Llog_tok:
    mov     x0, #MAKO_OK
.Llog_tdone:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_log_pop_topics

/* i64 mako_evm_op_log(EvmFrame *frame, u64 ntopics) -> MAKO_OK or error (LOG0..LOG4). */
FN_BEGIN mako_evm_op_log
    cmp     x1, #4
    b.hi    .Llog_bad_arg
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    /* off=[sp,#48], sz=[sp,#80], topics_be[4]=[sp,#112..239] */
    ldr     x2, [x19, #EVM_F_FLAGS]
    tst     x2, #EVM_FLAG_STATIC
    b.ne    .Llog_static
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Llog_done
    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Llog_done
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #112
    bl      SYM(mako_evm_log_pop_topics)
    cbnz    x0, .Llog_done
    ldp     x22, x2, [sp, #80]
    ldp     x3, x4, [sp, #96]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Llog_oog
    lsr     x2, x22, #61
    cbnz    x2, .Llog_oog
    mov     x2, #EVM_GAS_LOG_TOPIC
    add     x3, x20, #1
    mul     x1, x3, x2
    adds    x1, x1, x22, lsl #3
    b.cs    .Llog_oog
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Llog_done
    cbz     x22, .Llog_empty_data
    ldp     x21, x2, [sp, #48]
    ldp     x3, x4, [sp, #64]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Llog_oog
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Llog_done
    ldr     x4, [x19, #EVM_F_MEM_PTR]
    add     x4, x4, x21
    b       .Llog_emit
.Llog_empty_data:
    ldr     x4, [x19, #EVM_F_MEM_PTR]
.Llog_emit:
    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, x19, #EVM_F_ADDRESS
    add     x2, sp, #112
    mov     x3, x20
    mov     x5, x22
    ldr     x10, [x9, #EVM_HVT_LOG]
    blr     x10
    b       .Llog_done
.Llog_static:
    mov     x0, x19
    mov     x1, #EVM_STATUS_STATIC_WRITE
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
    b       .Llog_done
.Llog_oog:
    mov     x0, x19
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
.Llog_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
.Llog_bad_arg:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_op_log
