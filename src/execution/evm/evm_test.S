/* End-to-end Ethereum GeneralStateTests bytecode vectors and seeded EVM fuzz harness. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_RODATA
/* Vector 1: Iterative Fibonacci(10) == 55 in raw EVM bytecode!
 * Stack invariant at loop (pc=6): [n_rem, a, b] (top = b, second = a, third = n_rem)
 *  0: 60 0A  PUSH1 10   -> [10]
 *  2: 60 00  PUSH1 0    -> [10, 0]
 *  4: 60 01  PUSH1 1    -> [10, 0, 1]
 *  6: 5B     JUMPDEST   (loop head)
 *  7: 82     DUP3       -> [n, a, b, n]
 *  8: 15     ISZERO     -> [n, a, b, n==0]
 *  9: 60 1C  PUSH1 28   -> exit label
 * 11: 57     JUMPI      -> if n==0 goto 28
 * 12: 81     DUP2       -> [n, a, b, a]
 * 13: 81     DUP2       -> [n, a, b, a, b]
 * 14: 01     ADD        -> [n, a, b, a+b]
 * 15: 91     SWAP2      -> [n, a+b, b, a]
 * 16: 50     POP        -> [n, a+b, b]
 * 17: 90     SWAP1      -> [n, b, a+b]
 * 18: 92     SWAP3? No, only 3 items! Use SWAP2 -> [a+b, b, n]:
 * Let's decrement n cleanly on [n, b, a+b]:
 * 18: 91     SWAP2      -> [a+b, b, n]
 * 19: 60 01  PUSH1 1    -> [a+b, b, n, 1]
 * 21: 90     SWAP1      -> [a+b, b, 1, n]
 * 22: 03     SUB        -> [a+b, b, n-1]
 * 23: 91     SWAP2      -> [n-1, b, a+b]
 * 24: 60 06  PUSH1 6
 * 26: 56     JUMP
 * 27: FE     INVALID    (never reached)
 * 28: 5B     JUMPDEST   (exit: stack is [0, fib(10), fib(11)])
 * 29: 50     POP        -> [0, fib(10)]
 * 30: 60 00  PUSH1 0
 * 32: 52     MSTORE     -> mem[0..31] = fib(10)
 * 33: 60 20  PUSH1 32
 * 35: 60 00  PUSH1 0
 * 37: F3     RETURN     -> returns 32 bytes == 55! */
L_gst_fib10:
    .byte 0x60, 0x0A, 0x60, 0x00, 0x60, 0x01
    .byte 0x5B, 0x82, 0x15, 0x60, 0x1C, 0x57
    .byte 0x81, 0x81, 0x01, 0x91, 0x50, 0x90
    .byte 0x91, 0x60, 0x01, 0x90, 0x03, 0x91
    .byte 0x60, 0x06, 0x56, 0xFE
    .byte 0x5B, 0x50, 0x60, 0x00, 0x52
    .byte 0x60, 0x20, 0x60, 0x00, 0xF3

/* Vector 2: Cancun/Osaka (PUSH0 + MSTORE + MCOPY + KECCAK256 + CLZ + RETURN).
 *  0: 63 12345678  PUSH4 0x12345678
 *  5: 5F           PUSH0
 *  6: 52           MSTORE       (mem[0..31] = 0x12345678)
 *  7: 60 20        PUSH1 32     (size=32)
 *  9: 5F           PUSH0        (src=0)
 * 10: 60 20        PUSH1 32     (dst=32)
 * 12: 5E           MCOPY        (mem[32..63] = mem[0..31])
 * 13: 60 20        PUSH1 32
 * 15: 51           MLOAD        (loads 0x12345678 from mem[32..63])
 * 16: 1E           CLZ          (EIP-7939: 0x12345678 has bit 28 set -> 256-29 = 227)
 * 17: 5F           PUSH0
 * 18: 52           MSTORE
 * 19: 60 20        PUSH1 32
 * 21: 5F           PUSH0
 * 22: F3           RETURN       -> returns 227! */
L_gst_cancun_osaka:
    .byte 0x63, 0x12, 0x34, 0x56, 0x78, 0x5F, 0x52
    .byte 0x60, 0x20, 0x5F, 0x60, 0x20, 0x5E
    .byte 0x60, 0x20, 0x51, 0x1E
    .byte 0x5F, 0x52, 0x60, 0x20, 0x5F, 0xF3

/* Vector 3: Invalid jump into PUSH1 immediate 0x5B (pc=4 is data byte of PUSH1 0x5B).
 *  0: 60 04  PUSH1 4
 *  2: 56     JUMP
 *  3: 60 5B  PUSH1 0x5B
 *  5: 00     STOP */
L_gst_bad_jump:
    .byte 0x60, 0x04, 0x56, 0x60, 0x5B, 0x00

/* Vector 4: REVERT preserving remaining gas and returning {0xAA}.
 *  0: 60 AA  PUSH1 0xAA
 *  2: 5F     PUSH0
 *  3: 53     MSTORE8
 *  4: 60 01  PUSH1 1
 *  6: 5F     PUSH0
 *  7: FD     REVERT */
L_gst_revert:
    .byte 0x60, 0xAA, 0x5F, 0x53, 0x60, 0x01, 0x5F, 0xFD

/* Vector 5: Implicit STOP at end of code + stack result (PUSH1 19; PUSH1 23; ADD -> 42). */
L_gst_implicit_stop:
    .byte 0x60, 0x13, 0x60, 0x17, 0x01

/* Vector 6: End-to-end TSTORE -> TLOAD -> SSTORE -> SLOAD -> MSTORE -> LOG0 -> RETURN.
 *  0: 60 77  PUSH1 0x77     (val)
 *  2: 5F     PUSH0          (key=0)
 *  3: 5D     TSTORE         (transient[0] = 0x77)
 *  4: 5F     PUSH0          (key=0)
 *  5: 5C     TLOAD          (pushes 0x77)
 *  6: 60 01  PUSH1 1        (slot=1)
 *  8: 55     SSTORE         (storage[1] = 0x77)
 *  9: 60 01  PUSH1 1        (slot=1)
 * 11: 54     SLOAD          (pushes 0x77)
 * 12: 5F     PUSH0          (mem off=0)
 * 13: 52     MSTORE         (mem[0..31] = 0x77)
 * 14: 60 20  PUSH1 32       (log len)
 * 16: 5F     PUSH0          (log off)
 * 17: A0     LOG0           (emits 32B log)
 * 18: 60 20  PUSH1 32       (ret len)
 * 20: 5F     PUSH0          (ret off)
 * 21: F3     RETURN         -> returns 0x77! */
L_gst_storage_contract:
    .byte 0x60, 0x77, 0x5F, 0x5D, 0x5F, 0x5C, 0x60, 0x01, 0x55
    .byte 0x60, 0x01, 0x54, 0x5F, 0x52, 0x60, 0x20, 0x5F, 0xA0
    .byte 0x60, 0x20, 0x5F, 0xF3

SECTION_BSS
.p2align 4
L_evm_frame:
    .space EVM_FRAME_SIZE
.p2align 4
L_evm_stack:
    .space EVM_STACK_BYTES
.p2align 4
L_evm_mem:
    .space 4096
.p2align 4
L_evm_bmp:
    .space 64
.p2align 4
L_evm_env:
    .space EVM_ENV_SIZE
.p2align 4
L_evm_fuzz_code:
    .space 64
.p2align 4
L_evm_hvt:
    .space EVM_HVT_SIZE
.p2align 4
L_evm_hctx:
    .space 96                                // [0..31] slot, [32..63] tslot, [64] logs

FN_LOCAL L_evm_mock_sload
    ldp     x5, x6, [x0, #0]
    ldp     x7, x8, [x0, #16]
    stp     x5, x6, [x3, #0]
    stp     x7, x8, [x3, #16]
    str     xzr, [x4]                        // warm
    mov     x0, #MAKO_OK
    ret
FN_LOCAL L_evm_mock_sstore
    stp     xzr, xzr, [x4, #0]               // orig = 0
    stp     xzr, xzr, [x4, #16]
    ldp     x5, x6, [x0, #0]
    ldp     x7, x8, [x0, #16]
    stp     x5, x6, [x4, #32]                // curr
    stp     x7, x8, [x4, #48]
    str     xzr, [x4, #64]                   // warm
    ldp     x5, x6, [x3, #0]
    ldp     x7, x8, [x3, #16]
    stp     x5, x6, [x0, #0]
    stp     x7, x8, [x0, #16]
    mov     x0, #MAKO_OK
    ret
FN_LOCAL L_evm_mock_tload
    ldp     x5, x6, [x0, #32]
    ldp     x7, x8, [x0, #48]
    stp     x5, x6, [x3, #0]
    stp     x7, x8, [x3, #16]
    mov     x0, #MAKO_OK
    ret
FN_LOCAL L_evm_mock_tstore
    ldp     x5, x6, [x3, #0]
    ldp     x7, x8, [x3, #16]
    stp     x5, x6, [x0, #32]
    stp     x7, x8, [x0, #48]
    mov     x0, #MAKO_OK
    ret
FN_LOCAL L_evm_mock_log
    ldr     x6, [x0, #64]
    add     x6, x6, #1
    str     x6, [x0, #64]
    mov     x0, #MAKO_OK
    ret

/* Helper: initialize frame with code + jumpdest analysis.
 * x0=code, x1=code_len, x2=gas, x3=spec_id -> returns frame ptr in x0. */
FN_LOCAL L_evm_setup_run
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          // code
    mov     x20, x1                          // code_len
    mov     x21, x2                          // gas
    mov     x22, x3                          // spec_id

    ADR_PAGE(x23, L_evm_frame)
    ADD_PAGEOFF(x23, L_evm_frame)
    mov     x0, x23
    ADR_PAGE(x1, L_evm_stack)
    ADD_PAGEOFF(x1, L_evm_stack)
    ADR_PAGE(x2, L_evm_mem)
    ADD_PAGEOFF(x2, L_evm_mem)
    mov     x3, #4096
    mov     x4, x21
    mov     x5, x22
    bl      SYM(mako_evm_frame_init)

    ADR_PAGE(x2, L_evm_bmp)
    ADD_PAGEOFF(x2, L_evm_bmp)
    mov     x0, x19
    mov     x1, x20
    mov     x3, #64
    bl      SYM(mako_evm_analyze_jumpdests)

    str     x19, [x23, #EVM_F_CODE_PTR]
    str     x20, [x23, #EVM_F_CODE_LEN]
    ADR_PAGE(x2, L_evm_bmp)
    ADD_PAGEOFF(x2, L_evm_bmp)
    str     x2, [x23, #EVM_F_JUMPDEST]
    ADR_PAGE(x2, L_evm_env)
    ADD_PAGEOFF(x2, L_evm_env)
    str     x2, [x23, #EVM_F_ENV_PTR]

    mov     x0, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Test 1: Full EVM GeneralStateTests bytecode execution vectors. */
FN_BEGIN mako_test_evm_general_state_vectors
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    ADR_PAGE(x20, L_evm_mem)
    ADD_PAGEOFF(x20, L_evm_mem)

    /* Vector 1: Fibonacci(10) == 55 via full EVM loop! */
    ADR_PAGE(x0, L_gst_fib10)
    ADD_PAGEOFF(x0, L_gst_fib10)
    mov     x1, #38
    movz    x2, #50000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_evm_setup_run
    mov     x19, x0
    mov     x1, #1000
    bl      SYM(mako_evm_run)
    cbnz    x0, .Lgst_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lgst_fail
    ldr     x2, [x19, #EVM_F_OUT_LEN]
    cmp     x2, #32
    b.ne    .Lgst_fail
    ldrb    w2, [x20, #31]                   // BE low byte of 32-byte word == 55!
    cmp     w2, #55
    b.ne    .Lgst_fail

    /* Vector 2: Cancun/Osaka (PUSH0 + MCOPY + CLZ) -> returns 227! */
    ADR_PAGE(x0, L_gst_cancun_osaka)
    ADD_PAGEOFF(x0, L_gst_cancun_osaka)
    mov     x1, #23
    movz    x2, #50000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_evm_setup_run
    mov     x19, x0
    mov     x1, #100
    bl      SYM(mako_evm_run)
    cbnz    x0, .Lgst_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lgst_fail
    ldrb    w2, [x20, #31]
    cmp     w2, #227
    b.ne    .Lgst_fail

    /* Vector 3: Invalid jump into PUSH1 immediate 0x5B -> INVALID_JUMP & gas_rem == 0! */
    ADR_PAGE(x0, L_gst_bad_jump)
    ADD_PAGEOFF(x0, L_gst_bad_jump)
    mov     x1, #6
    mov     x2, #10000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_evm_setup_run
    mov     x19, x0
    mov     x1, #100
    bl      SYM(mako_evm_run)
    cbz     x0, .Lgst_fail                   // must return error
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_INVALID_JUMP
    b.ne    .Lgst_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    cbnz    x2, .Lgst_fail

    /* Vector 4: REVERT returns {0xAA} and preserves remaining gas (> 9000)! */
    ADR_PAGE(x0, L_gst_revert)
    ADD_PAGEOFF(x0, L_gst_revert)
    mov     x1, #8
    mov     x2, #10000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_evm_setup_run
    mov     x19, x0
    mov     x1, #100
    bl      SYM(mako_evm_run)
    cbnz    x0, .Lgst_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_REVERT
    b.ne    .Lgst_fail
    ldr     x2, [x19, #EVM_F_OUT_LEN]
    cmp     x2, #1
    b.ne    .Lgst_fail
    ldrb    w2, [x20, #0]
    cmp     w2, #0xAA
    b.ne    .Lgst_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    mov     x3, #9000
    cmp     x2, x3
    b.ls    .Lgst_fail

    /* Vector 5: Implicit STOP past end of code (19 + 23 == 42). */
    ADR_PAGE(x0, L_gst_implicit_stop)
    ADD_PAGEOFF(x0, L_gst_implicit_stop)
    mov     x1, #5
    mov     x2, #10000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_evm_setup_run
    mov     x19, x0
    mov     x1, #100
    bl      SYM(mako_evm_run)
    cbnz    x0, .Lgst_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_STOP
    b.ne    .Lgst_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lgst_fail
    ldr     x2, [sp, #32]
    cmp     x2, #42
    b.ne    .Lgst_fail

    /* Vector 6: End-to-end TSTORE -> TLOAD -> SSTORE -> SLOAD -> LOG0 -> RETURN 0x77! */
    ADR_PAGE(x0, L_gst_storage_contract)
    ADD_PAGEOFF(x0, L_gst_storage_contract)
    mov     x1, #22
    movz    x2, #50000
    mov     x3, #EVM_SPEC_ECOTONE
    bl      L_evm_setup_run
    mov     x19, x0
    ADR_PAGE(x2, L_evm_hvt)
    ADD_PAGEOFF(x2, L_evm_hvt)
    adr     x3, L_evm_mock_sload
    str     x3, [x2, #EVM_HVT_SLOAD]
    adr     x3, L_evm_mock_sstore
    str     x3, [x2, #EVM_HVT_SSTORE]
    adr     x3, L_evm_mock_tload
    str     x3, [x2, #EVM_HVT_TLOAD]
    adr     x3, L_evm_mock_tstore
    str     x3, [x2, #EVM_HVT_TSTORE]
    adr     x3, L_evm_mock_log
    str     x3, [x2, #EVM_HVT_LOG]
    str     x2, [x19, #EVM_F_HOST_VT]
    ADR_PAGE(x2, L_evm_hctx)
    ADD_PAGEOFF(x2, L_evm_hctx)
    str     x2, [x19, #EVM_F_HOST_CTX]
    mov     x0, x2
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    mov     x1, #100
    bl      SYM(mako_evm_run)
    cbnz    x0, .Lgst_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lgst_fail
    ldrb    w2, [x20, #31]
    cmp     w2, #0x77
    b.ne    .Lgst_fail
    ADR_PAGE(x2, L_evm_hctx)
    ADD_PAGEOFF(x2, L_evm_hctx)
    ldr     x3, [x2, #64]                    // log count == 1
    cmp     x3, #1
    b.ne    .Lgst_fail

    mov     x0, #0
    b       .Lgst_done
.Lgst_fail:
    mov     x0, #1
.Lgst_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_evm_general_state_vectors

/* Test 2: Deterministic seeded fuzz over 256 random EVM bytecode programs checking
 * stack, memory, gas, and Yellow Paper halt invariants on every run! */
FN_BEGIN mako_test_evm_interpreter_fuzz
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48..79] */

    ADR_PAGE(x20, L_evm_fuzz_code)
    ADD_PAGEOFF(x20, L_evm_fuzz_code)
    add     x0, sp, #48
    movz    x1, #0xE077
    bl      SYM(mako_prng_seed)

    mov     x21, #256
.Lief_iter:
    cbz     x21, .Lief_ok
    sub     x21, x21, #1

    /* Generate 64 bytes of random non-host EVM opcodes (arith/bit/stack/mem/ctrl). */
    mov     x22, #0
.Lief_gen:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x2, x0, #0x7F                    // 0x00..0x7F
    /* Avoid host-dependent opcodes 0x31, 0x3B..0x3F, 0x40, 0x47, 0x54, 0x55, 0x5C, 0x5D. */
    cmp     x2, #0x30
    b.lo    .Lief_put
    cmp     x2, #0x50
    b.lo    .Lief_map_push
    cmp     x2, #0x54
    b.eq    .Lief_map_push
    cmp     x2, #0x55
    b.eq    .Lief_map_push
    cmp     x2, #0x5C
    b.eq    .Lief_map_push
    cmp     x2, #0x5D
    b.eq    .Lief_map_push
    b       .Lief_put
.Lief_map_push:
    and     x2, x2, #0x0F
    add     x2, x2, #0x80                    // DUP1..DUP16
.Lief_put:
    strb    w2, [x20, x22]
    add     x22, x22, #1
    cmp     x22, #64
    b.lo    .Lief_gen

    mov     x0, x20
    mov     x1, #64
    mov     x2, #20000
    mov     x3, #EVM_SPEC_AZUL
    bl      L_evm_setup_run
    mov     x19, x0
    mov     x1, #256
    bl      SYM(mako_evm_run)

    /* Verify universal EVM safety invariants on every single fuzzed program! */
    ldr     x2, [x19, #EVM_F_STATUS]
    cbz     x2, .Lief_fail                   // must have halted!
    ldr     x3, [x19, #EVM_F_STACK_LEN]
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lief_fail                       // stack_len <= 1024
    ldr     x3, [x19, #EVM_F_MEM_LEN]
    tst     x3, #31
    b.ne    .Lief_fail                       // mem_len 32B aligned
    ldr     x4, [x19, #EVM_F_MEM_CAP]
    cmp     x3, x4
    b.hi    .Lief_fail                       // mem_len <= mem_cap
    ldr     x3, [x19, #EVM_F_GAS_REM]
    ldr     x4, [x19, #EVM_F_GAS_LIMIT]
    cmp     x3, x4
    b.hi    .Lief_fail                       // gas_rem <= gas_limit
    /* Exceptional halt (status >= 5) must have zeroed gas_rem! */
    cmp     x2, #EVM_STATUS_OUT_OF_GAS
    b.lo    .Lief_iter
    cbnz    x3, .Lief_fail
    b       .Lief_iter

.Lief_ok:
    mov     x0, #0
    b       .Lief_done
.Lief_fail:
    mov     x0, #1
.Lief_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_evm_interpreter_fuzz
