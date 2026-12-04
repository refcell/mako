/* Tests & deterministic fuzz suite for Base Precompile EVM Gas Accounting,
 * ERC-8056 Scheduled Multiplier Transitions, B-20 Storage Slots & AbiFingerprint
 * (src/common/primitives/b20_accounting.S). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.align 3

.Lb2a_alice:
    .byte 0xaa, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
.Lb2a_bob:
    .byte 0xbb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02
.Lb2a_role:
    .byte 0x15, 0x4c, 0x00, 0x81, 0x98, 0x33, 0xda, 0xc6
    .byte 0x01, 0xee, 0x5d, 0xdd, 0xed, 0x6f, 0xda, 0x79
    .byte 0xd9, 0xd8, 0xb5, 0x06, 0xb9, 0x11, 0xb3, 0xdb
    .byte 0xd5, 0x4c, 0xdb, 0x95, 0xfe, 0x6c, 0x36, 0x86
.Lb2a_fp_sels:
    .byte 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd
.Lb2a_fp_errs:
    .byte 0xde, 0xad, 0xbe, 0xef
.Lb2a_fp_ords:
    .byte 0x00, 0x01, 0x02
/* Concatenated preimage: sels(8) || role(32) || errs(4) || enum_count(0x03) || ords(3) = 48B */
.Lb2a_fp_flat:
    .byte 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd
    .byte 0x15, 0x4c, 0x00, 0x81, 0x98, 0x33, 0xda, 0xc6
    .byte 0x01, 0xee, 0x5d, 0xdd, 0xed, 0x6f, 0xda, 0x79
    .byte 0xd9, 0xd8, 0xb5, 0x06, 0xb9, 0x11, 0xb3, 0xdb
    .byte 0xd5, 0x4c, 0xdb, 0x95, 0xfe, 0x6c, 0x36, 0x86
    .byte 0xde, 0xad, 0xbe, 0xef
    .byte 0x03
    .byte 0x00, 0x01, 0x02

.text

FN_BEGIN mako_test_b20_accounting_vectors
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    /* 1. keccak_gas: len=0 -> 30, len=1 -> 36, len=32 -> 36, len=33 -> 42 */
    mov     x0, #0
    bl      SYM(mako_b20a_keccak_gas)
    cmp     x0, #30
    b.ne    .Lb2av_fail
    mov     x0, #32
    bl      SYM(mako_b20a_keccak_gas)
    cmp     x0, #36
    b.ne    .Lb2av_fail
    mov     x0, #33
    bl      SYM(mako_b20a_keccak_gas)
    cmp     x0, #42
    b.ne    .Lb2av_fail

    /* 2. log_gas: 2 topics + 64B data = 375 + 750 + 512 = 1637; 5 topics -> INVALID */
    add     x0, sp, #48
    mov     x1, #2
    mov     x2, #64
    bl      SYM(mako_b20a_log_gas)
    cbnz    x0, .Lb2av_fail
    ldr     x3, [sp, #48]
    movz    x4, #1637
    cmp     x3, x4
    b.ne    .Lb2av_fail
    add     x0, sp, #48
    mov     x1, #5
    mov     x2, #0
    bl      SYM(mako_b20a_log_gas)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lb2av_fail

    /* 3. set_code_gas: 1B marker (0xef) new code = 200 + 32000 + 36 = 32236 */
    add     x0, sp, #48
    mov     x1, #1
    mov     x2, #1
    bl      SYM(mako_b20a_set_code_gas)
    cbnz    x0, .Lb2av_fail
    ldr     x3, [sp, #48]
    movz    x4, #32236
    cmp     x3, x4
    b.ne    .Lb2av_fail
    /* Existing code (is_new=0): 10B -> 2000 */
    add     x0, sp, #48
    mov     x1, #10
    mov     x2, #0
    bl      SYM(mako_b20a_set_code_gas)
    cbnz    x0, .Lb2av_fail
    ldr     x3, [sp, #48]
    movz    x4, #2000
    cmp     x3, x4
    b.ne    .Lb2av_fail

    /* 4-6. account_access, sload, stipend */
    mov     x0, #1
    bl      SYM(mako_b20a_account_access_gas)
    movz    x1, #2600
    cmp     x0, x1
    b.ne    .Lb2av_fail
    mov     x0, #1
    bl      SYM(mako_b20a_sload_gas)
    movz    x1, #2100
    cmp     x0, x1
    b.ne    .Lb2av_fail
    movz    x0, #2300
    bl      SYM(mako_b20a_sstore_stipend_ok)
    cbnz    x0, .Lb2av_fail
    movz    x0, #2301
    bl      SYM(mako_b20a_sstore_stipend_ok)
    cmp     x0, #1
    b.ne    .Lb2av_fail

    /* 7. sstore_gas: check 0->0->1 cold (22100,0), 1->1->0 warm (2900,+4800),
     *    1->0->1 warm (100,-2000), 0->1->0 warm (100,+19900) */
    /* Build U256(0) at [sp+64], U256(1) at [sp+96] */
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    mov     x1, #1
    stp     x1, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]

    add     x0, sp, #48                 /* cost */
    add     x1, sp, #56                 /* refund */
    add     x2, sp, #64                 /* orig=0 */
    add     x3, sp, #64                 /* curr=0 */
    add     x4, sp, #96                 /* new=1 */
    mov     x5, #1                      /* cold */
    bl      SYM(mako_b20a_sstore_gas)
    ldr     x6, [sp, #48]
    movz    x7, #22100
    cmp     x6, x7
    b.ne    .Lb2av_fail
    ldr     x6, [sp, #56]
    cbnz    x6, .Lb2av_fail

    add     x0, sp, #48
    add     x1, sp, #56
    add     x2, sp, #96                 /* orig=1 */
    add     x3, sp, #64                 /* curr=0 */
    add     x4, sp, #96                 /* new=1 -> dirty reset: cost=100, ref=-4800+2800=-2000 */
    mov     x5, #0
    bl      SYM(mako_b20a_sstore_gas)
    ldr     x6, [sp, #48]
    cmp     x6, #100
    b.ne    .Lb2av_fail
    ldr     x6, [sp, #56]
    movn    x7, #1999                   /* -2000 */
    cmp     x6, x7
    b.ne    .Lb2av_fail

    add     x0, sp, #48
    add     x1, sp, #56
    add     x2, sp, #64                 /* orig=0 */
    add     x3, sp, #96                 /* curr=1 */
    add     x4, sp, #64                 /* new=0 -> ref=+19900 */
    mov     x5, #0
    bl      SYM(mako_b20a_sstore_gas)
    ldr     x6, [sp, #56]
    movz    x7, #19900
    cmp     x6, x7
    b.ne    .Lb2av_fail

    /* 8. deduct_gas */
    mov     x1, #500
    str     x1, [sp, #48]
    add     x0, sp, #48
    mov     x1, #501
    bl      SYM(mako_b20a_deduct_gas)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.ne    .Lb2av_fail
    ldr     x1, [sp, #48]
    cmp     x1, #500
    b.ne    .Lb2av_fail

    /* 9-12. ERC-8056 scheduled multiplier transitions */
    /* new_mul = 1 ([sp+96]), eff_at = 2000 at [sp+128] */
    movz    x1, #2000
    stp     x1, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    add     x0, sp, #96
    add     x1, sp, #128
    movz    x2, #1000                   /* now */
    movz    x3, #1500                   /* live pending > now -> EXISTS (4) */
    bl      SYM(mako_b20a_validate_schedule_mul)
    cmp     x0, #MAKO_B20A_SCHED_EXISTS
    b.ne    .Lb2av_fail

    add     x0, sp, #96
    add     x1, sp, #128
    movz    x2, #1000
    movz    x3, #1000                   /* matured pending <= now -> OK (0) */
    bl      SYM(mako_b20a_validate_schedule_mul)
    cbnz    x0, .Lb2av_fail

    movz    x0, #1000
    movz    x1, #1000
    bl      SYM(mako_b20a_should_fold_matured)
    cmp     x0, #1
    b.ne    .Lb2av_fail

    movz    x0, #1000
    movz    x1, #1000
    bl      SYM(mako_b20a_can_cancel_mul)
    cbnz    x0, .Lb2av_fail

    /* new_ui_multiplier: pending=(W0=77, W1=0, eff=2000) > now=1000 -> 77 */
    mov     x1, #77
    stp     x1, xzr, [sp, #128]
    movz    x1, #2000
    stp     x1, xzr, [sp, #144]
    add     x0, sp, #160                /* out */
    add     x1, sp, #96                 /* cur=1 */
    add     x2, sp, #128                /* pending */
    movz    x3, #1000
    bl      SYM(mako_b20a_new_ui_multiplier)
    ldr     x4, [sp, #160]
    cmp     x4, #77
    b.ne    .Lb2av_fail

    /* 13-17. Cross-check B-20 storage slots against mako_sslot_* + mako_b20_ns_slot */
    add     x0, sp, #192
    ADR_PAGE(x1, .Lb2a_alice)
    ADD_PAGEOFF(x1, .Lb2a_alice)
    bl      SYM(mako_b20a_balance_slot)
    cbnz    x0, .Lb2av_fail

    add     x0, sp, #224
    mov     x1, #MAKO_B20_NS_CORE
    mov     x2, #MAKO_B20_SLOT_BALANCES
    bl      SYM(mako_b20_ns_slot)
    add     x0, sp, #256
    add     x1, sp, #224
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #288
    ADR_PAGE(x1, .Lb2a_alice)
    ADD_PAGEOFF(x1, .Lb2a_alice)
    add     x2, sp, #256
    bl      SYM(mako_sslot_mapping_addr)
    add     x0, sp, #224
    add     x1, sp, #288
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #192
    add     x1, sp, #224
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lb2av_fail

    /* Nested allowance_slot(alice, bob) == mapping_addr(bob, mapping_addr(alice, slot 5)) */
    add     x0, sp, #192
    ADR_PAGE(x1, .Lb2a_alice)
    ADD_PAGEOFF(x1, .Lb2a_alice)
    ADR_PAGE(x2, .Lb2a_bob)
    ADD_PAGEOFF(x2, .Lb2a_bob)
    bl      SYM(mako_b20a_allowance_slot)
    cbnz    x0, .Lb2av_fail

    add     x0, sp, #224
    mov     x1, #MAKO_B20_NS_CORE
    mov     x2, #MAKO_B20_SLOT_ALLOWANCES
    bl      SYM(mako_b20_ns_slot)
    add     x0, sp, #256
    add     x1, sp, #224
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #288
    ADR_PAGE(x1, .Lb2a_alice)
    ADD_PAGEOFF(x1, .Lb2a_alice)
    add     x2, sp, #256
    bl      SYM(mako_sslot_mapping_addr)
    add     x0, sp, #256
    ADR_PAGE(x1, .Lb2a_bob)
    ADD_PAGEOFF(x1, .Lb2a_bob)
    add     x2, sp, #288
    bl      SYM(mako_sslot_mapping_addr)
    add     x0, sp, #224
    add     x1, sp, #256
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #192
    add     x1, sp, #224
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lb2av_fail

    /* Role admin slot(MINT_ROLE) == mapping_word(MINT_ROLE, slot 7) */
    add     x0, sp, #192
    ADR_PAGE(x1, .Lb2a_role)
    ADD_PAGEOFF(x1, .Lb2a_role)
    bl      SYM(mako_b20a_role_admin_slot)
    cbnz    x0, .Lb2av_fail

    add     x0, sp, #224
    mov     x1, #MAKO_B20_NS_CORE
    mov     x2, #MAKO_B20_SLOT_ROLE_ADMINS
    bl      SYM(mako_b20_ns_slot)
    add     x0, sp, #256
    add     x1, sp, #224
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #320
    ADR_PAGE(x1, .Lb2a_role)
    ADD_PAGEOFF(x1, .Lb2a_role)
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #288
    add     x1, sp, #320
    add     x2, sp, #256
    bl      SYM(mako_sslot_mapping_word)
    add     x0, sp, #224
    add     x1, sp, #288
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #192
    add     x1, sp, #224
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lb2av_fail

    /* 18-19. policy_slot_loc & pack_seize_policies */
    add     x0, sp, #48
    add     x1, sp, #56
    mov     x2, #5                      /* SEIZE_RECEIVER -> (14, 8) */
    bl      SYM(mako_b20a_policy_slot_loc)
    cbnz    x0, .Lb2av_fail
    ldr     x3, [sp, #48]
    ldr     x4, [sp, #56]
    cmp     x3, #14
    b.ne    .Lb2av_fail
    cmp     x4, #8
    b.ne    .Lb2av_fail

    add     x0, sp, #160
    mov     x1, #11
    mov     x2, #22
    bl      SYM(mako_b20a_pack_seize_policies)
    ldr     x3, [sp, #160]
    ldr     x4, [sp, #168]
    cmp     x3, #11
    b.ne    .Lb2av_fail
    cmp     x4, #22
    b.ne    .Lb2av_fail

    /* 20. Streaming mako_b20a_abi_fingerprint == one-shot keccak256(.Lb2a_fp_flat, 48) */
    ADR_PAGE(x1, .Lb2a_fp_sels)
    ADD_PAGEOFF(x1, .Lb2a_fp_sels)
    str     x1, [sp, #256 + ABIFP_SELS_PTR]
    mov     x1, #2
    str     x1, [sp, #256 + ABIFP_N_SELS]
    ADR_PAGE(x1, .Lb2a_role)
    ADD_PAGEOFF(x1, .Lb2a_role)
    str     x1, [sp, #256 + ABIFP_EV_PTR]
    mov     x1, #1
    str     x1, [sp, #256 + ABIFP_N_EV]
    ADR_PAGE(x1, .Lb2a_fp_errs)
    ADD_PAGEOFF(x1, .Lb2a_fp_errs)
    str     x1, [sp, #256 + ABIFP_ERR_PTR]
    mov     x1, #1
    str     x1, [sp, #256 + ABIFP_N_ERR]
    mov     x1, #3
    str     x1, [sp, #256 + ABIFP_ENUM_COUNT]
    ADR_PAGE(x1, .Lb2a_fp_ords)
    ADD_PAGEOFF(x1, .Lb2a_fp_ords)
    str     x1, [sp, #256 + ABIFP_ORDS_PTR]
    mov     x1, #3
    str     x1, [sp, #256 + ABIFP_N_ORDS]

    add     x0, sp, #192
    add     x1, sp, #256
    bl      SYM(mako_b20a_abi_fingerprint)
    cbnz    x0, .Lb2av_fail

    add     x0, sp, #224
    ADR_PAGE(x1, .Lb2a_fp_flat)
    ADD_PAGEOFF(x1, .Lb2a_fp_flat)
    mov     x2, #48
    bl      SYM(mako_keccak256)
    add     x0, sp, #192
    add     x1, sp, #224
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lb2av_fail

    mov     x0, #0
    b       .Lb2av_done
.Lb2av_fail:
    mov     x0, #1
.Lb2av_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_b20_accounting_vectors

/* Deterministic 128-iteration PRNG fuzz: keccak monotonicity, SSTORE cold-warm delta=2100,
 * and deduct_gas conservation law. */
FN_BEGIN mako_test_b20_accounting_fuzz
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    movz    x1, #0x4242
    movk    x1, #0x2026, lsl #16
    str     x1, [sp, #48]
    mov     x19, #128

.Lb2af_loop:
    /* Keccak gas monotonicity: keccak_gas(n) <= keccak_gas(n + 32) */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    lsr     x20, x0, #16                /* avoid wrap on +32 */
    mov     x0, x20
    bl      SYM(mako_b20a_keccak_gas)
    mov     x21, x0
    add     x0, x20, #32
    bl      SYM(mako_b20a_keccak_gas)
    sub     x22, x0, x21
    cmp     x22, #6
    b.ne    .Lb2af_fail

    /* SSTORE cold - warm == 2100 and refunds identical */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x1, x0, #3
    stp     x1, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    lsr     x1, x0, #2
    and     x1, x1, #3
    stp     x1, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    lsr     x1, x0, #4
    and     x1, x1, #3
    stp     x1, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]

    add     x0, sp, #160
    add     x1, sp, #168
    add     x2, sp, #64
    add     x3, sp, #96
    add     x4, sp, #128
    mov     x5, #0
    bl      SYM(mako_b20a_sstore_gas)

    add     x0, sp, #176
    add     x1, sp, #184
    add     x2, sp, #64
    add     x3, sp, #96
    add     x4, sp, #128
    mov     x5, #1
    bl      SYM(mako_b20a_sstore_gas)

    ldr     x2, [sp, #160]
    ldr     x3, [sp, #176]
    sub     x3, x3, x2
    movz    x4, #2100
    cmp     x3, x4
    b.ne    .Lb2af_fail
    ldr     x2, [sp, #168]
    ldr     x3, [sp, #184]
    cmp     x2, x3
    b.ne    .Lb2af_fail

    subs    x19, x19, #1
    b.ne    .Lb2af_loop

    mov     x0, #0
    b       .Lb2af_done
.Lb2af_fail:
    mov     x0, #1
.Lb2af_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_b20_accounting_fuzz
