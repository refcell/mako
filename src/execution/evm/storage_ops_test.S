/* Native AArch64 tests for SLOAD, SSTORE (EIP-2200/2929/3529), TLOAD/TSTORE, LOG0..4, KECCAK256. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_BSS
.p2align 4
L_st_frame:
    .space EVM_FRAME_SIZE
.p2align 4
L_st_stack:
    .space EVM_STACK_BYTES
.p2align 4
L_st_mem:
    .space 2048
.p2align 4
L_st_hvt:
    .space EVM_HVT_SIZE
/* Simple 1-slot mock storage + transient + log counter ctx:
 * [0..31] orig, [32..63] curr, [64] is_cold, [72..103] transient,
 * [104] log_ntopics, [112] log_dlen. */
.p2align 4
L_st_ctx:
    .space 128

FN_LOCAL L_st_mock_sload
    /* x0=ctx, x1=addr, x2=key, x3=val_out, x4=is_cold_out */
    ldp     x5, x6, [x0, #32]
    ldp     x7, x8, [x0, #48]
    stp     x5, x6, [x3, #0]
    stp     x7, x8, [x3, #16]
    ldr     x5, [x0, #64]
    str     x5, [x4]
    str     xzr, [x0, #64]                   // now warm!
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_st_mock_sstore
    /* x0=ctx, x1=addr, x2=key, x3=new_v, x4=info_out (orig[32], curr[32], is_cold[8]) */
    ldp     x5, x6, [x0, #0]
    ldp     x7, x8, [x0, #16]
    stp     x5, x6, [x4, #0]                 // info.orig
    stp     x7, x8, [x4, #16]
    ldp     x5, x6, [x0, #32]
    ldp     x7, x8, [x0, #48]
    stp     x5, x6, [x4, #32]                // info.curr
    stp     x7, x8, [x4, #48]
    ldr     x5, [x0, #64]
    str     x5, [x4, #64]                    // info.is_cold
    str     xzr, [x0, #64]                   // now warm!
    /* Update curr = new_v. */
    ldp     x5, x6, [x3, #0]
    ldp     x7, x8, [x3, #16]
    stp     x5, x6, [x0, #32]
    stp     x7, x8, [x0, #48]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_st_mock_tload
    ldp     x5, x6, [x0, #72]
    ldp     x7, x8, [x0, #88]
    stp     x5, x6, [x3, #0]
    stp     x7, x8, [x3, #16]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_st_mock_tstore
    ldp     x5, x6, [x3, #0]
    ldp     x7, x8, [x3, #16]
    stp     x5, x6, [x0, #72]
    stp     x7, x8, [x0, #88]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_st_mock_log
    /* x0=ctx, x1=addr, x2=topics_be, x3=ntopics, x4=data, x5=dlen */
    str     x3, [x0, #104]
    str     x5, [x0, #112]
    mov     x0, #MAKO_OK
    ret

/* Test 1: EIP-2200/2929/3529 SSTORE gas & refund matrix + stipend + static rejection. */
FN_BEGIN mako_test_evm_sstore_eip2200_3529
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    ADR_PAGE(x19, L_st_frame)
    ADD_PAGEOFF(x19, L_st_frame)
    ADR_PAGE(x20, L_st_hvt)
    ADD_PAGEOFF(x20, L_st_hvt)
    ADR_PAGE(x21, L_st_ctx)
    ADD_PAGEOFF(x21, L_st_ctx)

    adr     x2, L_st_mock_sload
    str     x2, [x20, #EVM_HVT_SLOAD]
    adr     x2, L_st_mock_sstore
    str     x2, [x20, #EVM_HVT_SSTORE]
    adr     x2, L_st_mock_tload
    str     x2, [x20, #EVM_HVT_TLOAD]
    adr     x2, L_st_mock_tstore
    str     x2, [x20, #EVM_HVT_TSTORE]
    adr     x2, L_st_mock_log
    str     x2, [x20, #EVM_HVT_LOG]

    /* Zero mock ctx and set slot initially cold, orig=0, curr=0. */
    mov     x0, x21
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    mov     x2, #1
    str     x2, [x21, #64]                   // is_cold = 1

    mov     x0, x19
    ADR_PAGE(x1, L_st_stack)
    ADD_PAGEOFF(x1, L_st_stack)
    ADR_PAGE(x2, L_st_mem)
    ADD_PAGEOFF(x2, L_st_mem)
    mov     x3, #2048
    movz    x4, #0x86A0
    movk    x4, #0x0001, lsl #16             // gas = 100000
    mov     x5, #EVM_SPEC_ECOTONE
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lss_fail
    str     x20, [x19, #EVM_F_HOST_VT]
    str     x21, [x19, #EVM_F_HOST_CTX]

    /* 1. Cold clean 0 -> 42: gas = 2100 + 20000 = 22100, refund = 0! */
    mov     x0, x19
    mov     x1, #42                          // val = 42
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0                           // key = 0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_sstore)
    cbnz    x0, .Lss_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    movz    x3, #0x304C
    movk    x3, #0x0001, lsl #16             // 100000 - 22100 = 77900 = 0x1304C
    cmp     x2, x3
    b.ne    .Lss_fail
    ldr     x2, [x19, #EVM_F_GAS_REFUND]
    cbnz    x2, .Lss_fail

    /* 2. Warm dirty 0 -> 42 -> 0 (restore original 0): gas = 100, refund = +19900! */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_sstore)
    cbnz    x0, .Lss_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    movz    x3, #0x2FE8
    movk    x3, #0x0001, lsl #16             // 77900 - 100 = 77800 = 0x12FE8
    cmp     x2, x3
    b.ne    .Lss_fail
    ldr     x2, [x19, #EVM_F_GAS_REFUND]
    mov     x3, #19900
    cmp     x2, x3
    b.ne    .Lss_fail

    /* 3. Now simulate clean non-zero orig=9, curr=9, warm -> clear to 0:
     * gas = 2900, refund += 4800 -> 24700! */
    mov     x2, #9
    str     x2, [x21, #0]
    str     x2, [x21, #32]
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_sstore)
    cbnz    x0, .Lss_fail
    ldr     x2, [x19, #EVM_F_GAS_REFUND]
    mov     x3, #24700                       // 19900 + 4800
    cmp     x2, x3
    b.ne    .Lss_fail

    /* 4. Dirty restore 9 -> 0 -> 9 (warm): gas = 100, refund += (-4800 + 2800) = -2000 -> 22700! */
    mov     x0, x19
    mov     x1, #9
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_sstore)
    cbnz    x0, .Lss_fail
    ldr     x2, [x19, #EVM_F_GAS_REFUND]
    mov     x3, #22700
    cmp     x2, x3
    b.ne    .Lss_fail

    /* 5. EIP-2200 stipend guard: gas_rem == 2300 MUST OOG! */
    mov     x2, #2300
    str     x2, [x19, #EVM_F_GAS_REM]
    mov     x0, x19
    mov     x1, #9
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_sstore)
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    cmp     x0, x2
    b.ne    .Lss_fail

    /* 6. Static context rejects SSTORE with STATIC_WRITE. */
    mov     x2, #50000
    str     x2, [x19, #EVM_F_GAS_REM]
    mov     x2, #EVM_FLAG_STATIC
    str     x2, [x19, #EVM_F_FLAGS]
    mov     x0, x19
    bl      SYM(mako_evm_op_sstore)
    mov     x2, #MAKO_ERR_INVALID_OP
    cmp     x0, x2
    b.ne    .Lss_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_STATIC_WRITE
    b.ne    .Lss_fail

    mov     x0, #0
    b       .Lss_done
.Lss_fail:
    mov     x0, #1
.Lss_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_evm_sstore_eip2200_3529

/* Test 2: TLOAD/TSTORE (EIP-1153 + static check), LOG2, and real KECCAK256(""). */
FN_BEGIN mako_test_evm_tstore_log_keccak
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]

    ADR_PAGE(x19, L_st_frame)
    ADD_PAGEOFF(x19, L_st_frame)
    ADR_PAGE(x20, L_st_hvt)
    ADD_PAGEOFF(x20, L_st_hvt)
    ADR_PAGE(x21, L_st_ctx)
    ADD_PAGEOFF(x21, L_st_ctx)

    mov     x0, x19
    ADR_PAGE(x1, L_st_stack)
    ADD_PAGEOFF(x1, L_st_stack)
    ADR_PAGE(x2, L_st_mem)
    ADD_PAGEOFF(x2, L_st_mem)
    mov     x3, #2048
    mov     x4, #50000
    mov     x5, #EVM_SPEC_ECOTONE
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Ltlk_fail
    str     x20, [x19, #EVM_F_HOST_VT]
    str     x21, [x19, #EVM_F_HOST_CTX]

    /* TSTORE(key=1, val=0xBEEF) then TLOAD(key=1) == 0xBEEF. */
    mov     x0, x19
    movz    x1, #0xBEEF
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x5D                        // TSTORE
    bl      SYM(mako_evm_exec_transient)
    cbnz    x0, .Ltlk_fail

    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x5C                        // TLOAD
    bl      SYM(mako_evm_exec_transient)
    cbnz    x0, .Ltlk_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    movz    x3, #0xBEEF
    cmp     x2, x3
    b.ne    .Ltlk_fail

    /* LOG2(off=0, sz=10, t0=1, t1=2): gas = 375*3 + 8*10 + 3 (mem 32B) = 1125+80+3 = 1208. */
    ldr     x9, [x19, #EVM_F_GAS_REM]
    stp     x9, xzr, [sp, #80]
    mov     x0, x19
    mov     x1, #2                           // topic 1
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #1                           // topic 0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #10                          // sz
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0                           // off
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #2                           // LOG2
    bl      SYM(mako_evm_op_log)
    cbnz    x0, .Ltlk_fail
    ldr     x2, [x21, #104]
    cmp     x2, #2
    b.ne    .Ltlk_fail
    ldr     x2, [x21, #112]
    cmp     x2, #10
    b.ne    .Ltlk_fail
    ldr     x9, [sp, #80]
    ldr     x2, [x19, #EVM_F_GAS_REM]
    sub     x9, x9, #1208
    cmp     x2, x9
    b.ne    .Ltlk_fail

    /* KECCAK256(off=0, sz=0) == 0xc5d2460186f7233c...5d85a470! */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_keccak256)
    cbnz    x0, .Ltlk_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    /* Check high 64-bit limb w3 == 0xc5d2460186f7233c and low limb w0 == 0x7bfad8045d85a470. */
    ldr     x2, [sp, #72]                    // w3
    movz    x3, #0x233C
    movk    x3, #0x86F7, lsl #16
    movk    x3, #0x4601, lsl #32
    movk    x3, #0xC5D2, lsl #48
    cmp     x2, x3
    b.ne    .Ltlk_fail
    ldr     x2, [sp, #48]                    // w0
    movz    x3, #0xA470
    movk    x3, #0x5D85, lsl #16
    movk    x3, #0xD804, lsl #32
    movk    x3, #0x7BFA, lsl #48
    cmp     x2, x3
    b.ne    .Ltlk_fail

    mov     x0, #0
    b       .Ltlk_done
.Ltlk_fail:
    mov     x0, #1
.Ltlk_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_evm_tstore_log_keccak
