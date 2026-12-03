/* Native AArch64 tests for EVM precompile IDs, Cancun/Prague/Base gas, SHA256/RIPEMD/ID/BLAKE2F. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_RODATA
/* Test addresses: 0x02 (SHA256), 0x0A (KZG), 0x0B (BLS G1ADD), 0x100 (P256VERIFY). */
L_pc_addr_02:
    .fill 19, 1, 0x00
    .byte 0x02
L_pc_addr_0a:
    .fill 19, 1, 0x00
    .byte 0x0A
L_pc_addr_0b:
    .fill 19, 1, 0x00
    .byte 0x0B
L_pc_addr_100:
    .fill 18, 1, 0x00
    .byte 0x01, 0x00
L_pc_msg_abc:
    .ascii "abc"
/* SHA256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad */
L_pc_sha256_abc:
    .byte 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea
    .byte 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23
    .byte 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c
    .byte 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad

/* ModExp oversized header for EIP-7823 Azul test: base_len=1025, exp_len=0, mod_len=1. */
L_pc_modexp_big:
    .fill 30, 1, 0x00
    .byte 0x04, 0x01                         // base_len = 1025
    .fill 32, 1, 0x00                        // exp_len = 0
    .fill 31, 1, 0x00
    .byte 0x01                               // mod_len = 1

SECTION_BSS
.p2align 4
L_pc_out:
    .space 128

/* Test 1: Hardfork activation gates, Base Granite/Jovian/Isthmus/Azul limits & gas schedules. */
FN_BEGIN mako_test_evm_precompile_gas_rules
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    /* gas_out=[sp,#16] */

    /* 0x0A KZG inactive in Canyon, active in Ecotone. */
    ADR_PAGE(x0, L_pc_addr_0a)
    ADD_PAGEOFF(x0, L_pc_addr_0a)
    mov     x1, #EVM_SPEC_CANYON
    bl      SYM(mako_evm_precompile_id)
    cbnz    x0, .Lpcg_fail
    ADR_PAGE(x0, L_pc_addr_0a)
    ADD_PAGEOFF(x0, L_pc_addr_0a)
    mov     x1, #EVM_SPEC_ECOTONE
    bl      SYM(mako_evm_precompile_id)
    cmp     x0, #0x0A
    b.ne    .Lpcg_fail

    /* 0x100 P256VERIFY inactive in Ecotone, active in Fjord (3450 gas) and Azul (6900 gas). */
    ADR_PAGE(x0, L_pc_addr_100)
    ADD_PAGEOFF(x0, L_pc_addr_100)
    mov     x1, #EVM_SPEC_ECOTONE
    bl      SYM(mako_evm_precompile_id)
    cbnz    x0, .Lpcg_fail
    ADR_PAGE(x0, L_pc_addr_100)
    ADD_PAGEOFF(x0, L_pc_addr_100)
    mov     x1, #EVM_SPEC_FJORD
    bl      SYM(mako_evm_precompile_id)
    cmp     x0, #0x100
    b.ne    .Lpcg_fail

    mov     x0, #0x100
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, #0
    mov     x3, #0
    add     x4, sp, #16
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Lpcg_fail
    ldr     x2, [sp, #16]
    mov     x3, #3450
    cmp     x2, x3
    b.ne    .Lpcg_fail

    mov     x0, #0x100
    mov     x1, #EVM_SPEC_AZUL
    mov     x2, #0
    mov     x3, #0
    add     x4, sp, #16
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Lpcg_fail
    ldr     x2, [sp, #16]
    mov     x3, #6900
    cmp     x2, x3
    b.ne    .Lpcg_fail

    /* BN254 pairing (0x08) Base Jovian limit: 81984 ok, 81984 + 192 rejected! */
    mov     x0, #0x08
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, #0
    movz    x3, #0x4040
    movk    x3, #0x0001, lsl #16             // 81984 = 427 * 192
    add     x4, sp, #16
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Lpcg_fail

    mov     x0, #0x08
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, #0
    movz    x3, #0x4100
    movk    x3, #0x0001, lsl #16             // 82176 > 81984 -> INVALID!
    add     x4, sp, #16
    bl      SYM(mako_evm_precompile_gas)
    cmn     x0, #1
    b.ne    .Lpcg_fail

    /* BLS12-381 G1MSM (0x0C): k=2 (320B) -> 12 * 2 * 949 = 22776 gas! */
    mov     x0, #0x0C
    mov     x1, #EVM_SPEC_ISTHMUS
    mov     x2, #0
    mov     x3, #320
    add     x4, sp, #16
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Lpcg_fail
    ldr     x2, [sp, #16]
    movz    x3, #22776
    cmp     x2, x3
    b.ne    .Lpcg_fail

    /* BLS12-381 Pairing (0x0F): k=1 (384B) -> 37700 + 32600 = 70300; Jovian cap 156672. */
    mov     x0, #0x0F
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, #0
    mov     x3, #384
    add     x4, sp, #16
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Lpcg_fail
    ldr     x2, [sp, #16]
    movz    x3, #0x129C
    movk    x3, #0x0001, lsl #16             // 70300 = 0x1129C
    cmp     x2, x3
    b.ne    .Lpcg_fail

    /* EIP-7823 ModExp limit: base_len=1025 accepted in Jovian, rejected in Azul! */
    mov     x0, #0x05
    mov     x1, #EVM_SPEC_JOVIAN
    ADR_PAGE(x2, L_pc_modexp_big)
    ADD_PAGEOFF(x2, L_pc_modexp_big)
    mov     x3, #96
    add     x4, sp, #16
    bl      SYM(mako_evm_precompile_gas)
    cbnz    x0, .Lpcg_fail

    mov     x0, #0x05
    mov     x1, #EVM_SPEC_AZUL
    ADR_PAGE(x2, L_pc_modexp_big)
    ADD_PAGEOFF(x2, L_pc_modexp_big)
    mov     x3, #96
    add     x4, sp, #16
    bl      SYM(mako_evm_precompile_gas)
    cmn     x0, #1
    b.ne    .Lpcg_fail

    mov     x0, #0
    b       .Lpcg_done
.Lpcg_fail:
    mov     x0, #1
.Lpcg_done:
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_evm_precompile_gas_rules

/* Test 2: End-to-end native SHA256 (0x02), RIPEMD160 (0x03), IDENTITY (0x04) execution. */
FN_BEGIN mako_test_evm_precompile_exec
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* req=[sp,#32..95], res=[sp,#96..111] */

    ADR_PAGE(x19, L_pc_out)
    ADD_PAGEOFF(x19, L_pc_out)
    ADR_PAGE(x20, L_pc_msg_abc)
    ADD_PAGEOFF(x20, L_pc_msg_abc)

    /* Execute SHA256("abc") via precompile 0x02: gas = 60 + 12*1 = 72. */
    mov     x2, #0x02
    str     x2, [sp, #(32 + EVM_PC_ID)]
    mov     x2, #EVM_SPEC_ISTHMUS
    str     x2, [sp, #(32 + EVM_PC_SPEC_ID)]
    str     x20, [sp, #(32 + EVM_PC_IN_PTR)]
    mov     x2, #3
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    mov     x2, #1000
    str     x2, [sp, #(32 + EVM_PC_GAS_LIMIT)]
    str     x19, [sp, #(32 + EVM_PC_OUT_PTR)]
    mov     x2, #128
    str     x2, [sp, #(32 + EVM_PC_OUT_CAP)]
    str     xzr, [sp, #(32 + EVM_PC_EXT_FN)]

    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpce_fail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    cmp     x2, #72
    b.ne    .Lpce_fail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #32
    b.ne    .Lpce_fail
    mov     x0, x19
    ADR_PAGE(x1, L_pc_sha256_abc)
    ADD_PAGEOFF(x1, L_pc_sha256_abc)
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lpce_fail

    /* OOG check: SHA256("abc") with gas_limit = 71 -> MAKO_ERR_OUT_OF_GAS! */
    mov     x2, #71
    str     x2, [sp, #(32 + EVM_PC_GAS_LIMIT)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    cmp     x0, x2
    b.ne    .Lpce_fail

    /* Execute IDENTITY("abc") via precompile 0x04: gas = 15 + 3*1 = 18, out = "abc". */
    mov     x2, #0x04
    str     x2, [sp, #(32 + EVM_PC_ID)]
    mov     x2, #100
    str     x2, [sp, #(32 + EVM_PC_GAS_LIMIT)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpce_fail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    cmp     x2, #18
    b.ne    .Lpce_fail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #3
    b.ne    .Lpce_fail
    ldrb    w2, [x19, #0]
    cmp     w2, #'a'
    b.ne    .Lpce_fail
    ldrb    w2, [x19, #2]
    cmp     w2, #'c'
    b.ne    .Lpce_fail

    /* Execute RIPEMD160("abc") via precompile 0x03: gas = 600 + 120 = 720, out_len = 32. */
    mov     x2, #0x03
    str     x2, [sp, #(32 + EVM_PC_ID)]
    mov     x2, #1000
    str     x2, [sp, #(32 + EVM_PC_GAS_LIMIT)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpce_fail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    cmp     x2, #720
    b.ne    .Lpce_fail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #32
    b.ne    .Lpce_fail

    mov     x0, #0
    b       .Lpce_done
.Lpce_fail:
    mov     x0, #1
.Lpce_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_precompile_exec

/* Test 3: U256 modular exponentiation (powmod): 3^13 mod 100 == 23, 0^0 mod 7 == 1. */
FN_BEGIN mako_test_evm_powmod_vectors
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* base=[sp,#16], exp=[sp,#48], mod=[sp,#80], out=[sp,#112] */
    mov     x2, #3
    stp     x2, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    mov     x2, #13
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x2, #100
    stp     x2, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_u256_powmod)
    ldr     x2, [sp, #112]
    cmp     x2, #23
    b.ne    .Lpmt_fail
    ldr     x2, [sp, #120]
    cbnz    x2, .Lpmt_fail

    /* 0^0 mod 7 == 1. */
    str     xzr, [sp, #16]
    str     xzr, [sp, #48]
    mov     x2, #7
    str     x2, [sp, #80]
    add     x0, sp, #112
    add     x1, sp, #16
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_evm_u256_powmod)
    ldr     x2, [sp, #112]
    cmp     x2, #1
    b.ne    .Lpmt_fail

    mov     x0, #0
    b       .Lpmt_done
.Lpmt_fail:
    mov     x0, #1
.Lpmt_done:
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_evm_powmod_vectors
