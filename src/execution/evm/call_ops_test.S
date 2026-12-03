/* Native AArch64 tests for CALL/CREATE/CREATE2/SELFDESTRUCT, EIP-1014/150/170/3541/3860/6780. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_RODATA
/* Official Ethereum CREATE address vector:
 * sender = 0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0, nonce = 0
 * expected = 0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d */
L_cr_sender:
    .byte 0x6a, 0xc7, 0xea, 0x33, 0xf8, 0x83, 0x1e, 0xa9, 0xdc, 0xc5
    .byte 0x33, 0x93, 0xaa, 0xa8, 0x8b, 0x25, 0xa7, 0x85, 0xdb, 0xf0
L_cr_exp_n0:
    .byte 0xcd, 0x23, 0x4a, 0x47, 0x1b, 0x72, 0xba, 0x2f, 0x1c, 0xcf
    .byte 0x0a, 0x70, 0xfc, 0xab, 0xa6, 0x48, 0xa5, 0xee, 0xcd, 0x8d

/* Official EIP-1014 CREATE2 vector:
 * sender = 0x00..00, salt = 0x00..00, initcode = 0x00
 * expected = 0x4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38 */
L_cr2_zero32:
    .fill 32, 1, 0x00
L_cr2_init0:
    .byte 0x00
L_cr2_exp0:
    .byte 0x4d, 0x1a, 0x2e, 0x2b, 0xb4, 0xf8, 0x8f, 0x02, 0x50, 0xf2
    .byte 0x6f, 0xff, 0xf0, 0x98, 0xb0, 0xb3, 0x0b, 0x26, 0xbf, 0x38

L_bad_ef_code:
    .byte 0xEF, 0x00
L_ok_code:
    .byte 0x60, 0x00

SECTION_BSS
.p2align 4
L_cl_frame:
    .space EVM_FRAME_SIZE
.p2align 4
L_cl_stack:
    .space EVM_STACK_BYTES
.p2align 4
L_cl_mem:
    .space 2048
.p2align 4
L_cl_rd:
    .space 256
.p2align 4
L_cl_hvt:
    .space EVM_HVT_SIZE
/* Mock ctx: [0]=is_cold, [8]=is_empty, [16]=ret_status, [24]=child_gas_seen, [32]=child_static */
.p2align 4
L_cl_ctx:
    .space 64

FN_LOCAL L_cl_mock_acct_load
    /* x0=ctx, x1=addr, x2=acct_info_out */
    ldr     x3, [x0, #0]
    ldr     x4, [x0, #8]
    str     x3, [x2, #EVM_AI_IS_COLD]
    str     x4, [x2, #EVM_AI_IS_EMPTY]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_cl_mock_call
    /* x0=ctx, x1=params, x2=res_out */
    ldr     x3, [x1, #EVM_CP_GAS]
    str     x3, [x0, #24]                    // record gas passed to child
    ldr     x3, [x1, #EVM_CP_IS_STATIC]
    str     x3, [x0, #32]                    // record is_static passed to child
    /* Write 2-byte returndata {0xCA, 0xFE} to params.out_ptr. */
    ldr     x4, [x1, #EVM_CP_OUT_PTR]
    mov     w5, #0xCA
    strb    w5, [x4, #0]
    mov     w5, #0xFE
    strb    w5, [x4, #1]
    ldr     x5, [x0, #16]
    str     x5, [x2, #EVM_CRES_STATUS]
    mov     x5, #500
    str     x5, [x2, #EVM_CRES_GAS_USED]
    mov     x5, #100
    str     x5, [x2, #EVM_CRES_GAS_REFUND]
    mov     x5, #2
    str     x5, [x2, #EVM_CRES_OUT_LEN]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_cl_mock_create
    /* x0=ctx, x1=params, x2=res_out */
    ldr     x3, [x1, #EVM_CR_GAS]
    str     x3, [x0, #24]
    mov     x5, #EVM_STATUS_RETURN
    str     x5, [x2, #EVM_CRES_STATUS]
    mov     x5, #1000
    str     x5, [x2, #EVM_CRES_GAS_USED]
    str     xzr, [x2, #EVM_CRES_GAS_REFUND]
    str     xzr, [x2, #EVM_CRES_OUT_LEN]
    /* Set created addr low byte = 0x77. */
    stp     xzr, xzr, [x2, #EVM_CRES_CREATED_ADDR]
    str     xzr, [x2, #(EVM_CRES_CREATED_ADDR + 16)]
    mov     w5, #0x77
    strb    w5, [x2, #(EVM_CRES_CREATED_ADDR + 19)]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_cl_mock_selfdestruct
    /* x0=ctx, x1=addr, x2=benef, x3=sd_info_out */
    mov     x4, #1
    str     x4, [x3, #EVM_SD_IS_COLD]        // cold (+2600)
    str     x4, [x3, #EVM_SD_BENEF_EMPTY]    // empty benef
    str     x4, [x3, #EVM_SD_HAS_BALANCE]    // has balance (+25000)
    str     xzr, [x3, #EVM_SD_CREATED_SAME_TX]
    mov     x0, #MAKO_OK
    ret

/* Test 1: Official CREATE + EIP-1014 CREATE2 address vectors & EIP-170/3541 code checks. */
FN_BEGIN mako_test_evm_create_addr_vectors
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    /* init_hash=[sp,#16..47], addr_out=[sp,#48..67] */

    /* CREATE(0x6ac7..dbf0, nonce=0) == 0xcd23..cd8d */
    ADR_PAGE(x0, L_cr_sender)
    ADD_PAGEOFF(x0, L_cr_sender)
    mov     x1, #0
    add     x2, sp, #48
    bl      SYM(mako_evm_create_addr)
    add     x0, sp, #48
    ADR_PAGE(x1, L_cr_exp_n0)
    ADD_PAGEOFF(x1, L_cr_exp_n0)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lcav_fail

    /* CREATE2(0x00..00, 0x00..00, keccak(0x00)) == 0x4d1a..bf38 */
    add     x0, sp, #16
    ADR_PAGE(x1, L_cr2_init0)
    ADD_PAGEOFF(x1, L_cr2_init0)
    mov     x2, #1
    bl      SYM(mako_keccak256)

    ADR_PAGE(x0, L_cr2_zero32)
    ADD_PAGEOFF(x0, L_cr2_zero32)
    mov     x1, x0
    add     x2, sp, #16
    add     x3, sp, #48
    bl      SYM(mako_evm_create2_addr)
    add     x0, sp, #48
    ADR_PAGE(x1, L_cr2_exp0)
    ADD_PAGEOFF(x1, L_cr2_exp0)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lcav_fail

    /* EIP-170 (>24576 -> BOUNDS) and EIP-3541 (0xEF prefix -> INVALID). */
    ADR_PAGE(x0, L_ok_code)
    ADD_PAGEOFF(x0, L_ok_code)
    mov     x1, #24577
    bl      SYM(mako_evm_validate_deployed_code)
    mov     x2, #MAKO_ERR_BOUNDS
    cmp     x0, x2
    b.ne    .Lcav_fail

    ADR_PAGE(x0, L_bad_ef_code)
    ADD_PAGEOFF(x0, L_bad_ef_code)
    mov     x1, #2
    bl      SYM(mako_evm_validate_deployed_code)
    cmn     x0, #1
    b.ne    .Lcav_fail

    ADR_PAGE(x0, L_ok_code)
    ADD_PAGEOFF(x0, L_ok_code)
    mov     x1, #2
    bl      SYM(mako_evm_validate_deployed_code)
    cbnz    x0, .Lcav_fail

    mov     x0, #0
    b       .Lcav_done
.Lcav_fail:
    mov     x0, #1
.Lcav_done:
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_evm_create_addr_vectors

/* Test 2: CALL (EIP-150 63/64 + 2300 stipend + returndata), STATICCALL, CREATE/EIP-3860, SD. */
FN_BEGIN mako_test_evm_call_create_selfdestruct
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    ADR_PAGE(x19, L_cl_frame)
    ADD_PAGEOFF(x19, L_cl_frame)
    ADR_PAGE(x20, L_cl_hvt)
    ADD_PAGEOFF(x20, L_cl_hvt)
    ADR_PAGE(x21, L_cl_ctx)
    ADD_PAGEOFF(x21, L_cl_ctx)
    ADR_PAGE(x22, L_cl_mem)
    ADD_PAGEOFF(x22, L_cl_mem)

    adr     x2, L_cl_mock_acct_load
    str     x2, [x20, #EVM_HVT_ACCOUNT_LOAD]
    adr     x2, L_cl_mock_call
    str     x2, [x20, #EVM_HVT_CALL]
    adr     x2, L_cl_mock_create
    str     x2, [x20, #EVM_HVT_CREATE]
    adr     x2, L_cl_mock_selfdestruct
    str     x2, [x20, #EVM_HVT_SELFDESTRUCT]

    mov     x0, x19
    ADR_PAGE(x1, L_cl_stack)
    ADD_PAGEOFF(x1, L_cl_stack)
    mov     x2, x22
    mov     x3, #2048
    movz    x4, #0x86A0
    movk    x4, #0x0001, lsl #16             // gas = 100000
    mov     x5, #EVM_SPEC_ECOTONE
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lccs_fail

    str     x20, [x19, #EVM_F_HOST_VT]
    str     x21, [x19, #EVM_F_HOST_CTX]
    ADR_PAGE(x2, L_cl_rd)
    ADD_PAGEOFF(x2, L_cl_rd)
    str     x2, [x19, #EVM_F_RD_PTR]
    mov     x2, #256
    str     x2, [x19, #EVM_F_RD_CAP]

    /* Configure mock: warm, non-empty, child returns RETURN. */
    str     xzr, [x21, #0]
    str     xzr, [x21, #8]
    mov     x2, #EVM_STATUS_RETURN
    str     x2, [x21, #16]

    /* CALL(gas=5000, addr=0xAA, val=1, inOff=0, inSz=0, retOff=0, retSz=2).
     * Push bottom-to-top: retSz, retOff, inSz, inOff, val, addr, gas. */
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #1                           // value = 1 -> +9000 gas, +2300 stipend!
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0xAA
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #5000
    bl      SYM(mako_evm_stack_push_u64)

    mov     x0, x19
    mov     x1, #EVM_CALL_KIND_CALL
    bl      SYM(mako_evm_op_call)
    cbnz    x0, .Lccs_fail

    /* Child must have received 5000 + 2300 = 7300 gas! */
    ldr     x2, [x21, #24]
    mov     x3, #7300
    cmp     x2, x3
    b.ne    .Lccs_fail
    /* Parent mem[0..1] must contain child returndata {0xCA, 0xFE}. */
    ldrb    w2, [x22, #0]
    cmp     w2, #0xCA
    b.ne    .Lccs_fail
    ldrb    w2, [x22, #1]
    cmp     w2, #0xFE
    b.ne    .Lccs_fail
    /* Stack top == 1 (success), refund == 100. */
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    cmp     x2, #1
    b.ne    .Lccs_fail
    ldr     x2, [x19, #EVM_F_GAS_REFUND]
    cmp     x2, #100
    b.ne    .Lccs_fail

    /* CREATE(val=0, off=0, sz=49153) -> EIP-3860 initcode too big! */
    mov     x0, x19
    movz    x1, #0xC001                      // 49153 > 49152
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0                           // CREATE
    bl      SYM(mako_evm_op_create)
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    cmp     x0, x2
    b.ne    .Lccs_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_INITCODE_SIZE
    b.ne    .Lccs_fail

    /* Restore gas and run valid CREATE2(val=0, off=0, sz=4, salt=1) -> pushes 0x77. */
    movz    x2, #0x86A0
    movk    x2, #0x0001, lsl #16
    str     x2, [x19, #EVM_F_GAS_REM]
    str     xzr, [x19, #EVM_F_STATUS]
    mov     x0, x19
    mov     x1, #1                           // salt
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #4                           // sz
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0                           // off
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0                           // val
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #1                           // CREATE2
    bl      SYM(mako_evm_op_create)
    cbnz    x0, .Lccs_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    cmp     x2, #0x77
    b.ne    .Lccs_fail

    /* SELFDESTRUCT(benef=0xBB): 5000 + 2600 (cold) + 25000 (empty+bal) = 32600 gas, halts! */
    movz    x2, #0xC350                      // 50000 gas
    str     x2, [x19, #EVM_F_GAS_REM]
    mov     x0, x19
    mov     x1, #0xBB
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_selfdestruct)
    cbnz    x0, .Lccs_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_SELFDESTRUCT
    b.ne    .Lccs_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    mov     x3, #17400                       // 50000 - 32600 = 17400
    cmp     x2, x3
    b.ne    .Lccs_fail

    mov     x0, #0
    b       .Lccs_done
.Lccs_fail:
    mov     x0, #1
.Lccs_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_evm_call_create_selfdestruct
