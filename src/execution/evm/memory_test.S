/* Native AArch64 unit, EIP-5656 vector, and fuzz tests for EVM memory & gas expansion. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_BSS
.p2align 4
L_mem_test_frame:
    .space EVM_FRAME_SIZE
.p2align 4
L_mem_test_stack:
    .space EVM_STACK_BYTES
.p2align 4
L_mem_test_arena:
    .space 8192

/* Test 1: Yellow Paper quadratic memory cost vectors and overflow boundary. */
FN_BEGIN mako_test_evm_mem_cost_vectors
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp

    /* w = 0 -> 0 */
    mov     x0, #0
    add     x1, sp, #16
    bl      SYM(mako_evm_mem_cost)
    cbnz    x0, .Lmc_fail
    ldr     x2, [sp, #16]
    cbnz    x2, .Lmc_fail

    /* w = 1 -> 3 */
    mov     x0, #1
    add     x1, sp, #16
    bl      SYM(mako_evm_mem_cost)
    cbnz    x0, .Lmc_fail
    ldr     x2, [sp, #16]
    cmp     x2, #3
    b.ne    .Lmc_fail

    /* w = 32 -> 3*32 + 1024/512 = 98 */
    mov     x0, #32
    add     x1, sp, #16
    bl      SYM(mako_evm_mem_cost)
    cbnz    x0, .Lmc_fail
    ldr     x2, [sp, #16]
    cmp     x2, #98
    b.ne    .Lmc_fail

    /* w = 1024 -> 3*1024 + 1048576/512 = 3072 + 2048 = 5120 */
    mov     x0, #1024
    add     x1, sp, #16
    bl      SYM(mako_evm_mem_cost)
    cbnz    x0, .Lmc_fail
    ldr     x2, [sp, #16]
    mov     x3, #5120
    cmp     x2, x3
    b.ne    .Lmc_fail

    /* w = 65536 -> 3*65536 + 65536^2/512 = 196608 + 8388608 = 8585216 = 0x830000 */
    mov     x0, #1
    lsl     x0, x0, #16
    add     x1, sp, #16
    bl      SYM(mako_evm_mem_cost)
    cbnz    x0, .Lmc_fail
    ldr     x2, [sp, #16]
    movz    x3, #0x0083, lsl #16
    cmp     x2, x3
    b.ne    .Lmc_fail

    /* w = 2^32 -> exceeds u32 word cap -> OVERFLOW! */
    mov     x0, #1
    lsl     x0, x0, #32
    add     x1, sp, #16
    bl      SYM(mako_evm_mem_cost)
    mov     x2, #MAKO_ERR_OVERFLOW
    cmp     x0, x2
    b.ne    .Lmc_fail

    mov     x0, #0
    b       .Lmc_done
.Lmc_fail:
    mov     x0, #1
.Lmc_done:
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_evm_mem_cost_vectors

/* Test 2: MSTORE, MSTORE8, MLOAD, zero-init on expansion, and OOG precedence. */
FN_BEGIN mako_test_evm_mload_mstore
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    ADR_PAGE(x19, L_mem_test_frame)
    ADD_PAGEOFF(x19, L_mem_test_frame)
    ADR_PAGE(x20, L_mem_test_stack)
    ADD_PAGEOFF(x20, L_mem_test_stack)
    ADR_PAGE(x21, L_mem_test_arena)
    ADD_PAGEOFF(x21, L_mem_test_arena)

    /* Dirty arena with 0xAA to prove expansion zeroes memory! */
    mov     w2, #0xAA
    mov     x3, #0
.Lms_dirty:
    strb    w2, [x21, x3]
    add     x3, x3, #1
    cmp     x3, #128
    b.lo    .Lms_dirty

    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #8192
    mov     x4, #10000
    mov     x5, #EVM_SPEC_ECOTONE
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lms_fail

    /* Push value = 0x0102030405060708 (low limb), then offset = 0 -> MSTORE. */
    movz    x2, #0x0708
    movk    x2, #0x0506, lsl #16
    movk    x2, #0x0304, lsl #32
    movk    x2, #0x0102, lsl #48
    mov     x0, x19
    mov     x1, x2
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lms_fail
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lms_fail
    mov     x0, x19
    bl      SYM(mako_evm_op_mstore)
    cbnz    x0, .Lms_fail

    /* Verify mem_len == 32, gas_rem == 10000 - 3 (MSTORE) - 3 (1 word) = 9994. */
    ldr     x2, [x19, #EVM_F_MEM_LEN]
    cmp     x2, #32
    b.ne    .Lms_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    mov     x3, #9994
    cmp     x2, x3
    b.ne    .Lms_fail

    /* Verify byte [31] == 0x08 and byte [24] == 0x01 (big-endian!). */
    ldrb    w2, [x21, #31]
    cmp     w2, #0x08
    b.ne    .Lms_fail
    ldrb    w2, [x21, #24]
    cmp     w2, #0x01
    b.ne    .Lms_fail

    /* MSTORE8 value 0x1FF (truncates to 0xFF) at offset 32 -> expands to 64, zeroes 33..63. */
    mov     x0, x19
    mov     x1, #0x1FF
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lms_fail
    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lms_fail
    mov     x0, x19
    bl      SYM(mako_evm_op_mstore8)
    cbnz    x0, .Lms_fail

    ldr     x2, [x19, #EVM_F_MEM_LEN]
    cmp     x2, #64
    b.ne    .Lms_fail
    ldrb    w2, [x21, #32]
    cmp     w2, #0xFF
    b.ne    .Lms_fail
    ldrb    w2, [x21, #63]
    cbnz    w2, .Lms_fail

    /* MLOAD at offset 32 -> high byte of word is 0xFF (w3 == 0xFF << 56), rest 0. */
    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lms_fail
    mov     x0, x19
    bl      SYM(mako_evm_op_mload)
    cbnz    x0, .Lms_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lms_fail
    ldr     x2, [sp, #48]
    cbnz    x2, .Lms_fail
    ldr     x2, [sp, #72]
    movz    x3, #0xFF00, lsl #48
    cmp     x2, x3
    b.ne    .Lms_fail

    /* MLOAD at offset 0xFFFFFFFF -> OOG (even though > mem_cap!). */
    mov     x0, x19
    movz    x1, #0xFFFF
    movk    x1, #0xFFFF, lsl #16
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lms_fail
    mov     x0, x19
    bl      SYM(mako_evm_op_mload)
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    cmp     x0, x2
    b.ne    .Lms_fail

    mov     x0, #0
    b       .Lms_done
.Lms_fail:
    mov     x0, #1
.Lms_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_mload_mstore

/* Test 3: EIP-5656 MCOPY overlapping forward/backward, zero-len huge-offset, and fuzz. */
FN_BEGIN mako_test_evm_mcopy_eip5656
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    ADR_PAGE(x19, L_mem_test_frame)
    ADD_PAGEOFF(x19, L_mem_test_frame)
    ADR_PAGE(x20, L_mem_test_stack)
    ADD_PAGEOFF(x20, L_mem_test_stack)
    ADR_PAGE(x21, L_mem_test_arena)
    ADD_PAGEOFF(x21, L_mem_test_arena)

    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #8192
    mov     x4, #50000
    mov     x5, #EVM_SPEC_ECOTONE
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lmcy_fail

    /* EIP-5656 zero-length MCOPY with 256-bit huge offsets must succeed & not expand! */
    mov     x0, x19
    mov     x1, #0                           // size = 0
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lmcy_fail
    mov     x2, #-1
    stp     x2, x2, [sp, #48]
    stp     x2, x2, [sp, #64]
    mov     x0, x19
    add     x1, sp, #48                      // src = MAX_U256
    bl      SYM(mako_evm_stack_push)
    cbnz    x0, .Lmcy_fail
    mov     x0, x19
    add     x1, sp, #48                      // dst = MAX_U256
    bl      SYM(mako_evm_stack_push)
    cbnz    x0, .Lmcy_fail
    mov     x0, x19
    bl      SYM(mako_evm_op_mcopy)
    cbnz    x0, .Lmcy_fail
    ldr     x2, [x19, #EVM_F_MEM_LEN]
    cbnz    x2, .Lmcy_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    mov     x3, #49997                       // only 3 static gas charged!
    cmp     x2, x3
    b.ne    .Lmcy_fail

    /* Expand 64 bytes and write pattern [0..15] at [0..15]. */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #64
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lmcy_fail
    mov     x3, #0
.Lmcy_pat:
    add     w4, w3, #0x10
    strb    w4, [x21, x3]
    add     x3, x3, #1
    cmp     x3, #16
    b.lo    .Lmcy_pat

    /* Overlapping backward copy: dst=4, src=0, len=16 -> [4..19] must equal [0x10..0x1F]. */
    mov     x0, x19
    mov     x1, #16
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #4
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_mcopy)
    cbnz    x0, .Lmcy_fail

    mov     x3, #0
.Lmcy_chk_bwd:
    add     x5, x3, #4
    ldrb    w4, [x21, x5]
    add     w6, w3, #0x10
    cmp     w4, w6
    b.ne    .Lmcy_fail
    add     x3, x3, #1
    cmp     x3, #16
    b.lo    .Lmcy_chk_bwd

    /* Overlapping forward copy: dst=0, src=4, len=16 -> [0..15] restored to [0x10..0x1F]. */
    mov     x0, x19
    mov     x1, #16
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #4
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    bl      SYM(mako_evm_op_mcopy)
    cbnz    x0, .Lmcy_fail

    mov     x3, #0
.Lmcy_chk_fwd:
    ldrb    w4, [x21, x3]
    add     w6, w3, #0x10
    cmp     w4, w6
    b.ne    .Lmcy_fail
    add     x3, x3, #1
    cmp     x3, #16
    b.lo    .Lmcy_chk_fwd

    /* Seeded fuzz: 256 random MSTORE/MLOAD roundtrips across offsets 0..4000. */
    add     x0, sp, #80
    movz    x1, #0x5656
    bl      SYM(mako_prng_seed)

    mov     x22, #256
.Lmcy_fuzz:
    cbz     x22, .Lmcy_ok
    sub     x22, x22, #1
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    and     x9, x0, #0x7FF                   // offset in 0..2047
    stp     x9, xzr, [sp, #112]
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    stp     x0, xzr, [sp, #128]
    ldp     x9, xzr, [sp, #112]

    /* MSTORE(offset=x9, val=x0) then MLOAD(offset=x9) == x0 */
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lmcy_fail
    ldp     x9, xzr, [sp, #112]
    mov     x0, x19
    mov     x1, x9
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lmcy_fail
    mov     x0, x19
    bl      SYM(mako_evm_op_mstore)
    cbnz    x0, .Lmcy_fail

    ldp     x9, xzr, [sp, #112]
    mov     x0, x19
    mov     x1, x9
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lmcy_fail
    mov     x0, x19
    bl      SYM(mako_evm_op_mload)
    cbnz    x0, .Lmcy_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lmcy_fail

    ldr     x2, [sp, #48]
    ldr     x3, [sp, #128]
    cmp     x2, x3
    b.ne    .Lmcy_fail
    b       .Lmcy_fuzz

.Lmcy_ok:
    mov     x0, #0
    b       .Lmcy_done
.Lmcy_fail:
    mov     x0, #1
.Lmcy_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_evm_mcopy_eip5656
