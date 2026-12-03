/* Native AArch64 tests for EIP-7702 delegation designators, EIP-7623/7702 gas, OP deposits. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_RODATA
/* Delegation target address 0x1122..3344. */
L_77_target:
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA
    .byte 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05
L_77_zero_addr:
    .fill 20, 1, 0x00
/* Delegate implementation bytecode: PUSH1 0x42, STOP */
L_77_impl_code:
    .byte 0x60, 0x42, 0x00
/* Calldata sample: {0x00, 0x01, 0x00, 0xFF} -> 2 zeros + 2 nonzeros -> tokens = 2 + 8 = 10. */
L_77_cd_sample:
    .byte 0x00, 0x01, 0x00, 0xFF

SECTION_BSS
.p2align 4
L_77_frame:
    .space EVM_FRAME_SIZE
.p2align 4
L_77_stack:
    .space EVM_STACK_BYTES
.p2align 4
L_77_mem:
    .space 1024
.p2align 4
L_77_hvt:
    .space EVM_HVT_SIZE
.p2align 4
L_77_desig_code:
    .space 32
.p2align 4
L_77_acct_out:
    .space EVM_ACCT_INFO_SIZE
.p2align 4
L_77_dep:
    .space EVM_DEP_SIZE

/* Mock account_load: addr[0]==0xAA returns delegation code; 0x11 returns impl. */
FN_LOCAL L_77_mock_acct_load
    /* x0=ctx, x1=addr, x2=acct_out */
    ldrb    w3, [x1, #0]
    cmp     w3, #0x11
    b.eq    .Lm77_impl
    ADR_PAGE(x4, L_77_desig_code)
    ADD_PAGEOFF(x4, L_77_desig_code)
    str     x4, [x2, #EVM_AI_CODE_PTR]
    mov     x4, #EVM_EIP7702_CODE_LEN
    str     x4, [x2, #EVM_AI_CODE_LEN]
    str     xzr, [x2, #EVM_AI_IS_COLD]
    str     xzr, [x2, #EVM_AI_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lm77_impl:
    ADR_PAGE(x4, L_77_impl_code)
    ADD_PAGEOFF(x4, L_77_impl_code)
    str     x4, [x2, #EVM_AI_CODE_PTR]
    mov     x4, #3
    str     x4, [x2, #EVM_AI_CODE_LEN]
    mov     x4, #1                           // cold delegate (+2600 gas)!
    str     x4, [x2, #EVM_AI_IS_COLD]
    str     xzr, [x2, #EVM_AI_FLAGS]
    mov     x0, #MAKO_OK
    ret

/* Test 1: EIP-7702 encode/clear/parse and single-hop cold delegation resolution. */
FN_BEGIN mako_test_evm_eip7702_delegation
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* parsed_addr=[sp,#48..67] */

    ADR_PAGE(x19, L_77_frame)
    ADD_PAGEOFF(x19, L_77_frame)
    ADR_PAGE(x20, L_77_desig_code)
    ADD_PAGEOFF(x20, L_77_desig_code)
    ADR_PAGE(x21, L_77_acct_out)
    ADD_PAGEOFF(x21, L_77_acct_out)
    ADR_PAGE(x22, L_77_hvt)
    ADD_PAGEOFF(x22, L_77_hvt)

    /* Encode zero address -> returns 0 (clears delegation!). */
    ADR_PAGE(x0, L_77_zero_addr)
    ADD_PAGEOFF(x0, L_77_zero_addr)
    mov     x1, x20
    bl      SYM(mako_evm_eip7702_encode)
    cbnz    x0, .Lt77_fail

    /* Encode non-zero target -> returns 23, starts with 0xEF 0x01 0x00. */
    ADR_PAGE(x0, L_77_target)
    ADD_PAGEOFF(x0, L_77_target)
    mov     x1, x20
    bl      SYM(mako_evm_eip7702_encode)
    cmp     x0, #23
    b.ne    .Lt77_fail
    ldrb    w2, [x20, #0]
    cmp     w2, #0xEF
    b.ne    .Lt77_fail
    ldrb    w2, [x20, #1]
    cmp     w2, #0x01
    b.ne    .Lt77_fail
    ldrb    w2, [x20, #2]
    cbnz    w2, .Lt77_fail

    /* Parse back -> returns 1 and exact target match; wrong length 22 -> returns 0. */
    mov     x0, x20
    mov     x1, #22
    add     x2, sp, #48
    bl      SYM(mako_evm_eip7702_parse)
    cbnz    x0, .Lt77_fail

    mov     x0, x20
    mov     x1, #23
    add     x2, sp, #48
    bl      SYM(mako_evm_eip7702_parse)
    cmp     x0, #1
    b.ne    .Lt77_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_77_target)
    ADD_PAGEOFF(x1, L_77_target)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lt77_fail

    /* Resolve delegation in Isthmus: charges 2600 cold gas and loads 3-byte impl code! */
    adr     x2, L_77_mock_acct_load
    str     x2, [x22, #EVM_HVT_ACCOUNT_LOAD]
    mov     x0, x19
    ADR_PAGE(x1, L_77_stack)
    ADD_PAGEOFF(x1, L_77_stack)
    ADR_PAGE(x2, L_77_mem)
    ADD_PAGEOFF(x2, L_77_mem)
    mov     x3, #1024
    mov     x4, #10000
    mov     x5, #EVM_SPEC_ISTHMUS
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lt77_fail
    str     x22, [x19, #EVM_F_HOST_VT]

    mov     w2, #0xAA
    strb    w2, [sp, #48]
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x21
    bl      SYM(mako_evm_eip7702_resolve)
    cbnz    x0, .Lt77_fail
    ldr     x2, [x21, #EVM_AI_CODE_LEN]
    cmp     x2, #3
    b.ne    .Lt77_fail
    ldr     x2, [x21, #EVM_AI_FLAGS]
    cmp     x2, #1
    b.ne    .Lt77_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    mov     x3, #7400                        // 10000 - 2600 cold delegate load
    cmp     x2, x3
    b.ne    .Lt77_fail

    mov     x0, #0
    b       .Lt77_done
.Lt77_fail:
    mov     x0, #1
.Lt77_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_evm_eip7702_delegation

/* Test 2: EIP-7623/7702 intrinsic gas + OP-Stack Regolith deposit & system-tx validation. */
FN_BEGIN mako_test_evm_op_deposit_and_intrinsic_gas
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* txg=[sp,#32..95], init_gas=[sp,#96], floor_gas=[sp,#104] */

    ADR_PAGE(x19, L_77_frame)
    ADD_PAGEOFF(x19, L_77_frame)
    ADR_PAGE(x20, L_77_dep)
    ADD_PAGEOFF(x20, L_77_dep)

    /* System deposit tx allowed in Bedrock, REJECTED in Regolith+! */
    mov     x0, #EVM_SPEC_BEDROCK
    mov     x1, #EVM_TX_TYPE_DEPOSIT
    mov     x2, #1
    bl      SYM(mako_evm_op_validate_deposit)
    cbnz    x0, .Lodi_fail

    mov     x0, #EVM_SPEC_REGOLITH
    mov     x1, #EVM_TX_TYPE_DEPOSIT
    mov     x2, #1
    bl      SYM(mako_evm_op_validate_deposit)
    cmn     x0, #1
    b.ne    .Lodi_fail

    /* EIP-7623 + EIP-7702 intrinsic gas: Isthmus regular tx with 4B sample (tokens=10),
     * 1 access addr (+2400), 1 key (+1900), 2 auths (+50000):
     * init_gas = 21000 + 4*10 + 2400 + 1900 + 50000 = 75340
     * floor_gas = 21000 + 10*10 = 21100 */
    mov     x2, #EVM_SPEC_ISTHMUS
    str     x2, [sp, #(32 + EVM_TXG_SPEC_ID)]
    ADR_PAGE(x2, L_77_cd_sample)
    ADD_PAGEOFF(x2, L_77_cd_sample)
    str     x2, [sp, #(32 + EVM_TXG_DATA_PTR)]
    mov     x2, #4
    str     x2, [sp, #(32 + EVM_TXG_DATA_LEN)]
    str     xzr, [sp, #(32 + EVM_TXG_IS_CREATE)]
    mov     x2, #1
    str     x2, [sp, #(32 + EVM_TXG_ACCESS_ADDRS)]
    str     x2, [sp, #(32 + EVM_TXG_ACCESS_KEYS)]
    mov     x2, #2
    str     x2, [sp, #(32 + EVM_TXG_AUTH_COUNT)]
    str     xzr, [sp, #(32 + EVM_TXG_IS_DEPOSIT)]

    add     x0, sp, #32
    add     x1, sp, #96
    add     x2, sp, #104
    bl      SYM(mako_evm_tx_intrinsic_gas)
    cbnz    x0, .Lodi_fail
    ldr     x2, [sp, #96]
    movz    x3, #0x264C
    movk    x3, #0x0001, lsl #16             // 75340 = 0x1264C
    cmp     x2, x3
    b.ne    .Lodi_fail
    ldr     x2, [sp, #104]
    movz    x3, #21100
    cmp     x2, x3
    b.ne    .Lodi_fail

    /* Prepare valid deposit tx on frame: gas_limit=50000, 4B data -> deducts 21040 -> 28960! */
    mov     x0, x19
    ADR_PAGE(x1, L_77_stack)
    ADD_PAGEOFF(x1, L_77_stack)
    ADR_PAGE(x2, L_77_mem)
    ADD_PAGEOFF(x2, L_77_mem)
    mov     x3, #1024
    movz    x4, #50000
    mov     x5, #EVM_SPEC_ISTHMUS
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lodi_fail

    mov     x0, x20
    mov     x1, #EVM_DEP_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x2, L_77_cd_sample)
    ADD_PAGEOFF(x2, L_77_cd_sample)
    str     x2, [x20, #EVM_DEP_DATA_PTR]
    mov     x2, #4
    str     x2, [x20, #EVM_DEP_DATA_LEN]
    mov     x2, #123
    str     x2, [x20, #EVM_DEP_VALUE]

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_op_deposit_prepare)
    cbnz    x0, .Lodi_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    movz    x3, #28960                       // 50000 - 21040
    cmp     x2, x3
    b.ne    .Lodi_fail
    ldr     x2, [x19, #EVM_F_CALLVALUE]
    cmp     x2, #123
    b.ne    .Lodi_fail

    mov     x0, #0
    b       .Lodi_done
.Lodi_fail:
    mov     x0, #1
.Lodi_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_test_evm_op_deposit_and_intrinsic_gas
