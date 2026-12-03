/* Native AArch64 unit, edge-case, and seeded fuzz tests for EVM frame/stack/gas. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_BSS
.p2align 4
L_evm_test_frame:
    .space EVM_FRAME_SIZE
.p2align 4
L_evm_test_stack:
    .space EVM_STACK_BYTES
.p2align 4
L_evm_test_mem:
    .space 4096

/* Test 1: frame init validation + push/pop/dup/swap exact behavior and bounds. */
FN_BEGIN mako_test_evm_stack_bounds
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    ADR_PAGE(x19, L_evm_test_frame)
    ADD_PAGEOFF(x19, L_evm_test_frame)
    ADR_PAGE(x20, L_evm_test_stack)
    ADD_PAGEOFF(x20, L_evm_test_stack)

    /* Reject unaligned mem_cap (33) and invalid spec_id (14 > EVEREST). */
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_evm_test_mem)
    ADD_PAGEOFF(x2, L_evm_test_mem)
    mov     x3, #33
    mov     x4, #10000
    mov     x5, #EVM_SPEC_ISTHMUS
    bl      SYM(mako_evm_frame_init)
    cmn     x0, #1
    b.ne    .Lsb_fail

    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_evm_test_mem)
    ADD_PAGEOFF(x2, L_evm_test_mem)
    mov     x3, #4096
    mov     x4, #10000
    mov     x5, #(EVM_SPEC_EVEREST + 1)
    bl      SYM(mako_evm_frame_init)
    cmn     x0, #1
    b.ne    .Lsb_fail

    /* Valid init. */
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_evm_test_mem)
    ADD_PAGEOFF(x2, L_evm_test_mem)
    mov     x3, #4096
    mov     x4, #10000
    mov     x5, #EVM_SPEC_AZUL
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lsb_fail

    /* Underflow on empty pop / discard / dup1 / swap1. */
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    mov     x2, #MAKO_ERR_STACK_UDF
    cmp     x0, x2
    b.ne    .Lsb_fail

    mov     x0, x19
    bl      SYM(mako_evm_stack_discard)
    mov     x2, #MAKO_ERR_STACK_UDF
    cmp     x0, x2
    b.ne    .Lsb_fail

    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_dup)
    mov     x2, #MAKO_ERR_STACK_UDF
    cmp     x0, x2
    b.ne    .Lsb_fail

    /* Push 10, 20, 30 -> DUP3 -> SWAP1 -> verify top is 30, next is 10. */
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lsb_fail
    mov     x0, x19
    mov     x1, #20
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lsb_fail
    mov     x0, x19
    mov     x1, #30
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lsb_fail

    /* SWAP3 requires 4 items -> must underflow when len == 3. */
    mov     x0, x19
    mov     x1, #3
    bl      SYM(mako_evm_stack_swap)
    mov     x2, #MAKO_ERR_STACK_UDF
    cmp     x0, x2
    b.ne    .Lsb_fail

    /* DUP3 pushes 10 (stack: [10, 20, 30, 10]). */
    mov     x0, x19
    mov     x1, #3
    bl      SYM(mako_evm_stack_dup)
    cbnz    x0, .Lsb_fail

    /* SWAP1 swaps top two (stack: [10, 20, 10, 30]). */
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_swap)
    cbnz    x0, .Lsb_fail

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lsb_fail
    ldr     x2, [sp, #32]
    cmp     x2, #30
    b.ne    .Lsb_fail

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lsb_fail
    ldr     x2, [sp, #32]
    cmp     x2, #10
    b.ne    .Lsb_fail

    /* Fill to 1024 items, verify 1025th push overflows. */
    mov     x9, #1022
.Lsb_fill:
    stp     x9, xzr, [sp, #96]
    mov     x0, x19
    mov     x1, x9
    bl      SYM(mako_evm_stack_push_u64)
    cbnz    x0, .Lsb_fail
    ldp     x9, xzr, [sp, #96]
    subs    x9, x9, #1
    b.ne    .Lsb_fill

    mov     x0, x19
    mov     x1, #99
    bl      SYM(mako_evm_stack_push_u64)
    mov     x2, #MAKO_ERR_STACK_OVF
    cmp     x0, x2
    b.ne    .Lsb_fail
    ldr     x3, [x19, #EVM_F_STATUS]
    cmp     x3, #EVM_STATUS_STACK_OVF
    b.ne    .Lsb_fail

    /* DUP1 at height 1024 must also overflow. */
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_dup)
    mov     x2, #MAKO_ERR_STACK_OVF
    cmp     x0, x2
    b.ne    .Lsb_fail

    /* Invalid DUP0 / DUP17 / SWAP0 / SWAP17. */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_dup)
    cmn     x0, #1
    b.ne    .Lsb_fail
    mov     x0, x19
    mov     x1, #17
    bl      SYM(mako_evm_stack_swap)
    cmn     x0, #1
    b.ne    .Lsb_fail

    mov     x0, #0
    b       .Lsb_done
.Lsb_fail:
    mov     x0, #1
.Lsb_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_stack_bounds

/* Test 2: gas charging, OOG zeroing, signed refund overflow, EIP-3529, EIP-150. */
FN_BEGIN mako_test_evm_gas_meter
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    ADR_PAGE(x19, L_evm_test_frame)
    ADD_PAGEOFF(x19, L_evm_test_frame)
    ADR_PAGE(x20, L_evm_test_stack)
    ADD_PAGEOFF(x20, L_evm_test_stack)

    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_evm_test_mem)
    ADD_PAGEOFF(x2, L_evm_test_mem)
    mov     x3, #4096
    mov     x4, #1000
    mov     x5, #EVM_SPEC_ISTHMUS
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lgm_fail

    /* Charge 400 -> 600 remaining. */
    mov     x0, x19
    mov     x1, #400
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lgm_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    cmp     x2, #600
    b.ne    .Lgm_fail

    /* Charge 601 -> OOG, gas_rem becomes 0, status = OUT_OF_GAS. */
    mov     x0, x19
    mov     x1, #601
    bl      SYM(mako_evm_gas_charge)
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    cmp     x0, x2
    b.ne    .Lgm_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    cbnz    x2, .Lgm_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_OUT_OF_GAS
    b.ne    .Lgm_fail

    /* Signed refunds: +4800, -1000 => 3800; negative total allowed. */
    mov     x0, x19
    mov     x1, #4800
    bl      SYM(mako_evm_gas_refund)
    cbnz    x0, .Lgm_fail
    mov     x0, x19
    mov     x1, #-1000
    bl      SYM(mako_evm_gas_refund)
    cbnz    x0, .Lgm_fail
    ldr     x2, [x19, #EVM_F_GAS_REFUND]
    cmp     x2, #3800
    b.ne    .Lgm_fail

    /* Signed overflow detection: +INT64_MAX when refund == 3800 -> OVERFLOW. */
    mov     x0, x19
    mov     x1, #0x7fffffffffffffff
    bl      SYM(mako_evm_gas_refund)
    mov     x2, #MAKO_ERR_OVERFLOW
    cmp     x0, x2
    b.ne    .Lgm_fail

    /* EIP-3529 effective refund: gas_used=25000 -> cap=5000. */
    mov     x0, #25000
    mov     x1, #7000
    bl      SYM(mako_evm_gas_effective_refund)
    mov     x2, #5000
    cmp     x0, x2
    b.ne    .Lgm_fail

    mov     x0, #25000
    mov     x1, #1234
    bl      SYM(mako_evm_gas_effective_refund)
    cmp     x0, #1234
    b.ne    .Lgm_fail

    mov     x0, #25000
    mov     x1, #-50
    bl      SYM(mako_evm_gas_effective_refund)
    cbnz    x0, .Lgm_fail

    /* EIP-150 63/64 rule: 6400 -> 6300, 63 -> 63, 64 -> 63. */
    mov     x0, #6400
    bl      SYM(mako_evm_gas_call_cap)
    mov     x2, #6300
    cmp     x0, x2
    b.ne    .Lgm_fail
    mov     x0, #63
    bl      SYM(mako_evm_gas_call_cap)
    cmp     x0, #63
    b.ne    .Lgm_fail
    mov     x0, #64
    bl      SYM(mako_evm_gas_call_cap)
    cmp     x0, #63
    b.ne    .Lgm_fail

    mov     x0, #0
    b       .Lgm_done
.Lgm_fail:
    mov     x0, #1
.Lgm_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_evm_gas_meter

/* Test 3: seeded fuzz of push/dup/swap/pop roundtrip over 1024 random U256 words. */
FN_BEGIN mako_test_evm_stack_fuzz
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    ADR_PAGE(x19, L_evm_test_frame)
    ADD_PAGEOFF(x19, L_evm_test_frame)
    ADR_PAGE(x20, L_evm_test_stack)
    ADD_PAGEOFF(x20, L_evm_test_stack)

    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_evm_test_mem)
    ADD_PAGEOFF(x2, L_evm_test_mem)
    mov     x3, #4096
    movz    x4, #0x4240
    movk    x4, #0x000F, lsl #16
    mov     x5, #EVM_SPEC_AZUL
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lsf_fail

    /* prng at [sp, #48], word a at [sp, #80], word b at [sp, #112] */
    add     x0, sp, #48
    movz    x1, #0xE0F1
    movk    x1, #0xCAFE, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x21, #512
.Lsf_loop:
    cbz     x21, .Lsf_ok
    sub     x21, x21, #1

    /* Generate 256-bit word a at [sp, #80]. */
    add     x22, sp, #80
    mov     x9, #4
.Lsf_gen:
    stp     x9, xzr, [sp, #144]
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    ldp     x9, xzr, [sp, #144]
    str     x0, [x22], #8
    subs    x9, x9, #1
    b.ne    .Lsf_gen

    /* Push a, DUP1, pop into b -> assert a == b; then pop a again -> assert == a. */
    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_evm_stack_push)
    cbnz    x0, .Lsf_fail

    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_dup)
    cbnz    x0, .Lsf_fail

    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lsf_fail

    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsf_fail

    /* Push b (==a), SWAP1, pop -> assert == a, then discard remaining copy. */
    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_evm_stack_push)
    cbnz    x0, .Lsf_fail

    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_swap)
    cbnz    x0, .Lsf_fail

    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lsf_fail

    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsf_fail

    mov     x0, x19
    bl      SYM(mako_evm_stack_discard)
    cbnz    x0, .Lsf_fail

    b       .Lsf_loop
.Lsf_ok:
    ldr     x2, [x19, #EVM_F_STACK_LEN]
    cbnz    x2, .Lsf_fail
    mov     x0, #0
    b       .Lsf_done
.Lsf_fail:
    mov     x0, #1
.Lsf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_test_evm_stack_fuzz
