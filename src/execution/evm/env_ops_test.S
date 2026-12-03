/* Native AArch64 tests for EVM environment, calldata, returndata (EIP-211), extcode, block. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_RODATA
L_env_cd:
    .byte 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22
L_env_rd:
    .byte 0xAA, 0xBB, 0xCC, 0xDD
L_env_blob0:
    .byte 0x01
    .fill 30, 1, 0x00
    .byte 0x42

SECTION_BSS
.p2align 4
L_env_frame:
    .space EVM_FRAME_SIZE
.p2align 4
L_env_stack:
    .space EVM_STACK_BYTES
.p2align 4
L_env_mem:
    .space 2048
.p2align 4
L_env_struct:
    .space EVM_ENV_SIZE
.p2align 4
L_env_hvt:
    .space EVM_HVT_SIZE

/* Local mock host callbacks for env_ops tests. */
FN_LOCAL L_mock_balance
    /* x0=ctx (cold flag), x1=addr, x2=bal_out, x3=is_cold_out */
    mov     x4, #777
    stp     x4, xzr, [x2, #0]
    stp     xzr, xzr, [x2, #16]
    ldr     x5, [x0]
    str     x5, [x3]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_mock_extcodesize
    mov     x4, #42
    str     x4, [x2]
    ldr     x5, [x0]
    str     x5, [x3]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_mock_extcodehash
    stp     xzr, xzr, [x2, #0]
    stp     xzr, xzr, [x2, #16]
    mov     w4, #0x99
    strb    w4, [x2, #31]
    ldr     x5, [x0]
    str     x5, [x3]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_mock_warm_acct
    ldr     x5, [x0]
    str     x5, [x2]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_mock_extcodecopy
    /* x0=ctx, x1=addr, x2=dst, x3=code_off, x4=len, x5=is_cold */
    mov     x6, #0
.Lm_ecc_loop:
    cmp     x6, x4
    b.hs    .Lm_ecc_done
    mov     w7, #0x5A
    strb    w7, [x2, x6]
    add     x6, x6, #1
    b       .Lm_ecc_loop
.Lm_ecc_done:
    str     xzr, [x5]
    mov     x0, #MAKO_OK
    ret

FN_LOCAL L_mock_blockhash
    /* x0=ctx, x1=bnum, x2=hash32 */
    stp     xzr, xzr, [x2, #0]
    stp     xzr, xzr, [x2, #16]
    strb    w1, [x2, #31]                    // low byte == bnum
    mov     x0, #MAKO_OK
    ret

/* Test 1: CALLDATALOAD/COPY, RETURNDATACOPY (EIP-211 OOB even at size=0), CHAINID, BLOBHASH. */
FN_BEGIN mako_test_evm_env_and_block_ops
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    ADR_PAGE(x19, L_env_frame)
    ADD_PAGEOFF(x19, L_env_frame)
    ADR_PAGE(x20, L_env_stack)
    ADD_PAGEOFF(x20, L_env_stack)
    ADR_PAGE(x21, L_env_mem)
    ADD_PAGEOFF(x21, L_env_mem)
    ADR_PAGE(x22, L_env_struct)
    ADD_PAGEOFF(x22, L_env_struct)

    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #2048
    mov     x4, #50000
    mov     x5, #EVM_SPEC_ECOTONE
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Leb_fail

    /* Attach env, calldata (6B), returndata (4B), and 1 blob hash. */
    str     x22, [x19, #EVM_F_ENV_PTR]
    ADR_PAGE(x2, L_env_cd)
    ADD_PAGEOFF(x2, L_env_cd)
    str     x2, [x19, #EVM_F_CD_PTR]
    mov     x2, #6
    str     x2, [x19, #EVM_F_CD_LEN]
    ADR_PAGE(x2, L_env_rd)
    ADD_PAGEOFF(x2, L_env_rd)
    str     x2, [x19, #EVM_F_RD_PTR]
    mov     x2, #4
    str     x2, [x19, #EVM_F_RD_LEN]

    mov     x2, #8453                        // Base mainnet ChainID!
    str     x2, [x22, #EVM_ENV_CHAINID]
    mov     x2, #500
    str     x2, [x22, #EVM_ENV_NUMBER]
    ADR_PAGE(x2, L_env_blob0)
    ADD_PAGEOFF(x2, L_env_blob0)
    str     x2, [x22, #EVM_ENV_BLOBS_PTR]
    mov     x2, #1
    str     x2, [x22, #EVM_ENV_BLOBS_LEN]

    /* CHAINID (0x46) -> pushes 8453. */
    mov     x0, x19
    mov     x1, #0x46
    bl      SYM(mako_evm_exec_block_41_48)
    cbnz    x0, .Leb_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    mov     x3, #8453
    cmp     x2, x3
    b.ne    .Leb_fail

    /* BLOBHASH(0) -> low byte 0x42, high byte 0x01; BLOBHASH(1) -> 0. */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x49
    bl      SYM(mako_evm_exec_blob_49_4a)
    cbnz    x0, .Leb_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    cmp     x2, #0x42
    b.ne    .Leb_fail

    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x49
    bl      SYM(mako_evm_exec_blob_49_4a)
    cbnz    x0, .Leb_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    add     x0, sp, #48
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Leb_fail

    /* CALLDATALOAD(2) -> bytes [0xBE, 0xEF, 0x11, 0x22, 0, ...] -> w3 == 0xBEEF1122 << 32. */
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_calldataload)
    cbnz    x0, .Leb_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #72]                    // w3
    movz    x3, #0x1122, lsl #32
    movk    x3, #0xBEEF, lsl #48
    cmp     x2, x3
    b.ne    .Leb_fail

    /* RETURNDATACOPY(dst=0, src=1, sz=2) -> mem[0..1] == {0xBB, 0xCC}. */
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_returndatacopy)
    cbnz    x0, .Leb_fail
    ldrb    w2, [x21, #0]
    cmp     w2, #0xBB
    b.ne    .Leb_fail
    ldrb    w2, [x21, #1]
    cmp     w2, #0xCC
    b.ne    .Leb_fail

    /* EIP-211 strict check: RETURNDATACOPY(dst=0, src=5, sz=0) with rd_len=4 MUST OOG! */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #5
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_returndatacopy)
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    cmp     x0, x2
    b.ne    .Leb_fail

    mov     x0, #0
    b       .Leb_done
.Leb_fail:
    mov     x0, #1
.Leb_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_env_and_block_ops

/* Test 2: BALANCE/EXTCODESIZE/EXTCODEHASH/EXTCODECOPY (EIP-2929 warm/cold) + BLOCKHASH. */
FN_BEGIN mako_test_evm_host_env_ops
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    ADR_PAGE(x19, L_env_frame)
    ADD_PAGEOFF(x19, L_env_frame)
    ADR_PAGE(x20, L_env_hvt)
    ADD_PAGEOFF(x20, L_env_hvt)
    ADR_PAGE(x21, L_env_mem)
    ADD_PAGEOFF(x21, L_env_mem)
    ADR_PAGE(x22, L_env_struct)
    ADD_PAGEOFF(x22, L_env_struct)

    /* Populate mock EvmHostVtable. */
    adr     x2, L_mock_balance
    str     x2, [x20, #EVM_HVT_BALANCE]
    adr     x2, L_mock_extcodesize
    str     x2, [x20, #EVM_HVT_EXTCODESIZE]
    adr     x2, L_mock_extcodehash
    str     x2, [x20, #EVM_HVT_EXTCODEHASH]
    adr     x2, L_mock_extcodecopy
    str     x2, [x20, #EVM_HVT_EXTCODECOPY]
    adr     x2, L_mock_warm_acct
    str     x2, [x20, #EVM_HVT_WARM_ACCOUNT]
    adr     x2, L_mock_blockhash
    str     x2, [x20, #EVM_HVT_BLOCKHASH]

    mov     x0, x19
    ADR_PAGE(x1, L_env_stack)
    ADD_PAGEOFF(x1, L_env_stack)
    mov     x2, x21
    mov     x3, #2048
    mov     x4, #20000
    mov     x5, #EVM_SPEC_ISTHMUS
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lhe_fail

    str     x22, [x19, #EVM_F_ENV_PTR]
    str     x20, [x19, #EVM_F_HOST_VT]
    add     x2, sp, #88                      // ctx = &is_cold_flag on stack
    str     x2, [x19, #EVM_F_HOST_CTX]
    mov     x3, #1                           // cold!
    str     x3, [sp, #88]
    mov     x3, #300
    str     x3, [x22, #EVM_ENV_NUMBER]

    /* Cold BALANCE (0x31) -> charges 2600 gas, pushes 777. */
    mov     x0, x19
    mov     x1, #0x1234
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x31
    bl      SYM(mako_evm_exec_ext_acct)
    cbnz    x0, .Lhe_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    mov     x3, #17400                       // 20000 - 2600
    cmp     x2, x3
    b.ne    .Lhe_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    cmp     x2, #777
    b.ne    .Lhe_fail

    /* Warm EXTCODESIZE (0x3B) -> charges 100 gas, pushes 42. */
    str     xzr, [sp, #88]                   // warm!
    mov     x0, x19
    mov     x1, #0x1234
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x3B
    bl      SYM(mako_evm_exec_ext_acct)
    cbnz    x0, .Lhe_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    mov     x3, #17300
    cmp     x2, x3
    b.ne    .Lhe_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    cmp     x2, #42
    b.ne    .Lhe_fail

    /* BLOCKHASH(299) -> 299 (low byte); BLOCKHASH(300) -> 0; BLOCKHASH(43) (>256 old) -> 0. */
    mov     x0, x19
    mov     x1, #299
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_blockhash)
    cbnz    x0, .Lhe_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    cmp     x2, #0x2B                        // 299 & 0xFF == 0x2B
    b.ne    .Lhe_fail

    mov     x0, x19
    mov     x1, #43                          // 300 - 43 = 257 > 256 -> must be 0!
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_blockhash)
    cbnz    x0, .Lhe_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    cbnz    x2, .Lhe_fail

    /* EXTCODECOPY(addr=1, dst=0, off=0, sz=4) -> writes 0x5A into mem[0..3]. */
    mov     x0, x19
    mov     x1, #4
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_extcodecopy)
    cbnz    x0, .Lhe_fail
    ldrb    w2, [x21, #0]
    cmp     w2, #0x5A
    b.ne    .Lhe_fail
    ldrb    w2, [x21, #3]
    cmp     w2, #0x5A
    b.ne    .Lhe_fail

    mov     x0, #0
    b       .Lhe_done
.Lhe_fail:
    mov     x0, #1
.Lhe_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_host_env_ops
