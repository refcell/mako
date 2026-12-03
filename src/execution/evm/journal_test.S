/* Native AArch64 tests for static-arena journaled EVM state, EIP-2929/1153, and revert. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_RODATA
L_j_addr1:
    .fill 19, 1, 0x00
    .byte 0x11
L_j_addr2:
    .fill 19, 1, 0x00
    .byte 0x22

SECTION_BSS
.p2align 4
L_j_state:
    .space EVM_STATE_SIZE
.p2align 4
L_j_accts:
    .space (EVM_AE_SIZE * 8)
.p2align 4
L_j_slots:
    .space (EVM_SE_SIZE * 8)
.p2align 4
L_j_trans:
    .space (EVM_TE_SIZE * 8)
.p2align 4
L_j_jrn:
    .space (EVM_JE_SIZE * 32)
.p2align 4
L_j_logs:
    .space (EVM_LE_SIZE * 8)

/* Test 1: SLOAD/SSTORE cold->warm->dirty, TLOAD/TSTORE, and full checkpoint/revert rollback! */
FN_BEGIN mako_test_evm_journal_rollback
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* key=[sp,#48..79], val=[sp,#80..111], info=[sp,#112..183], cold=[sp,#184] */

    ADR_PAGE(x19, L_j_state)
    ADD_PAGEOFF(x19, L_j_state)
    ADR_PAGE(x20, L_j_addr1)
    ADD_PAGEOFF(x20, L_j_addr1)

    mov     x0, x19
    ADR_PAGE(x1, L_j_accts)
    ADD_PAGEOFF(x1, L_j_accts)
    mov     x2, #8
    ADR_PAGE(x3, L_j_slots)
    ADD_PAGEOFF(x3, L_j_slots)
    mov     x4, #8
    ADR_PAGE(x5, L_j_trans)
    ADD_PAGEOFF(x5, L_j_trans)
    mov     x6, #8
    bl      SYM(mako_evm_state_init)

    mov     x0, x19
    ADR_PAGE(x1, L_j_jrn)
    ADD_PAGEOFF(x1, L_j_jrn)
    mov     x2, #32
    ADR_PAGE(x3, L_j_logs)
    ADD_PAGEOFF(x3, L_j_logs)
    mov     x4, #8
    bl      SYM(mako_evm_state_bind_journal)

    /* Take checkpoint cp0 = 0. */
    mov     x0, x19
    bl      SYM(mako_evm_journal_checkpoint)
    cbnz    x0, .Ljr_fail

    /* Warm addr1 -> cold (1), second call -> warm (0). */
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #184
    bl      SYM(mako_evm_state_warm_acct)
    cbnz    x0, .Ljr_fail
    ldr     x2, [sp, #184]
    cmp     x2, #1
    b.ne    .Ljr_fail

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #184
    bl      SYM(mako_evm_state_warm_acct)
    cbnz    x0, .Ljr_fail
    ldr     x2, [sp, #184]
    cbnz    x2, .Ljr_fail

    /* SSTORE(addr1, key=5, val=99) -> cold=1, orig=0, curr=0 -> sets curr=99. */
    mov     x2, #5
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x2, #99
    stp     x2, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    add     x4, sp, #112
    bl      SYM(mako_evm_state_sstore)
    cbnz    x0, .Ljr_fail
    ldr     x2, [sp, #(112 + EVM_SS_IS_COLD)]
    cmp     x2, #1
    b.ne    .Ljr_fail

    /* Take checkpoint cp1 before nested frame mutation! */
    mov     x0, x19
    bl      SYM(mako_evm_journal_checkpoint)
    mov     x21, x0                          // cp1

    /* Nested SSTORE(addr1, key=5, val=777) + TSTORE(addr1, key=5, val=555). */
    mov     x2, #777
    str     x2, [sp, #80]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    add     x4, sp, #112
    bl      SYM(mako_evm_state_sstore)
    cbnz    x0, .Ljr_fail
    ldr     x2, [sp, #(112 + EVM_SS_IS_COLD)]
    cbnz    x2, .Ljr_fail                    // warm!

    mov     x2, #555
    str     x2, [sp, #80]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_state_tstore)
    cbnz    x0, .Ljr_fail

    /* Verify TLOAD sees 555 BEFORE revert. */
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_state_tload)
    cbnz    x0, .Ljr_fail
    ldr     x2, [sp, #80]
    cmp     x2, #555
    b.ne    .Ljr_fail

    /* REVERT nested frame back to cp1 -> SLOAD must see 99, TLOAD must see 0! */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_evm_journal_revert)
    cbnz    x0, .Ljr_fail

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    add     x4, sp, #184
    bl      SYM(mako_evm_state_sload)
    cbnz    x0, .Ljr_fail
    ldr     x2, [sp, #80]
    cmp     x2, #99
    b.ne    .Ljr_fail
    ldr     x2, [sp, #184]
    cbnz    x2, .Ljr_fail                    // still warm from before cp1!

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_state_tload)
    cbnz    x0, .Ljr_fail
    ldr     x2, [sp, #80]
    cbnz    x2, .Ljr_fail                    // TSTORE rolled back to 0!

    /* REVERT all the way back to cp0 = 0 -> SLOAD must see 0 AND cold=1, acct cold=1! */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_journal_revert)
    cbnz    x0, .Ljr_fail

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #184
    bl      SYM(mako_evm_state_warm_acct)
    cbnz    x0, .Ljr_fail
    ldr     x2, [sp, #184]
    cmp     x2, #1                           // un-warmed by revert!
    b.ne    .Ljr_fail

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #80
    add     x4, sp, #184
    bl      SYM(mako_evm_state_sload)
    cbnz    x0, .Ljr_fail
    ldr     x2, [sp, #80]
    cbnz    x2, .Ljr_fail                    // restored to 0!
    ldr     x2, [sp, #184]
    cmp     x2, #1                           // slot un-warmed by revert!
    b.ne    .Ljr_fail

    mov     x0, #0
    b       .Ljr_done
.Ljr_fail:
    mov     x0, #1
.Ljr_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_evm_journal_rollback
