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
/* ModExp 0x05 vector: base_len=1, exp_len=1, mod_len=1, base=3, exp=13, mod=100 -> 23 (0x17). */
L_pc_modexp_3_13_100:
    .fill 31, 1, 0x00
    .byte 0x01                               // base_len = 1
    .fill 31, 1, 0x00
    .byte 0x01                               // exp_len = 1
    .fill 31, 1, 0x00
    .byte 0x01                               // mod_len = 1
    .byte 0x03, 0x0D, 0x64                   // base=3, exp=13, mod=100
/* secp256k1 privkey=1, msg hash=0x01..01, nonce k=2 for ECRECOVER 0x01 roundtrip. */
L_pc_ec_priv1:
    .fill 31, 1, 0x00
    .byte 0x01
L_pc_ec_k2:
    .fill 31, 1, 0x00
    .byte 0x02
L_pc_ec_hash:
    .fill 32, 1, 0x42
/* Expected Ethereum address for secp256k1 privkey == 1:
 * 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf */
L_pc_ec_addr1:
    .byte 0x7e, 0x5f, 0x45, 0x52, 0x09, 0x1a, 0x69, 0x12, 0x5d, 0x5d
    .byte 0xfc, 0xb7, 0xb8, 0xc2, 0x65, 0x90, 0x29, 0x39, 0x5b, 0xdf
/* BN254 G1 generator (1, 2) + (1, 2) == 2*G1; scalar mul 2 * (1, 2) must match! */
L_pc_bn254_add_g1_g1:
    .fill 31, 1, 0x00
    .byte 0x01                               // P1.x = 1
    .fill 31, 1, 0x00
    .byte 0x02                               // P1.y = 2
    .fill 31, 1, 0x00
    .byte 0x01                               // P2.x = 1
    .fill 31, 1, 0x00
    .byte 0x02                               // P2.y = 2
L_pc_bn254_mul_g1_2:
    .fill 31, 1, 0x00
    .byte 0x01                               // P.x = 1
    .fill 31, 1, 0x00
    .byte 0x02                               // P.y = 2
    .fill 31, 1, 0x00
    .byte 0x02                               // s = 2
/* Official Ethereum mainnet EIP-4844 KZG vector (verify_kzg_proof_case_correct_proof_4_4, 192B). */
L_pc_kzg_4_4:
    .byte 0x01,0xe7,0x98,0x15,0x47,0x08,0xfe,0x77,0x89,0x42,0x96,0x34
    .byte 0x05,0x3c,0xbf,0x9f,0x99,0xb6,0x19,0xf9,0xf0,0x84,0x04,0x89
    .byte 0x27,0x33,0x3f,0xce,0x63,0x7f,0x54,0x9b
    .byte 0x73,0xed,0xa7,0x53,0x29,0x9d,0x7d,0x48,0x33,0x39,0xd8,0x08
    .byte 0x09,0xa1,0xd8,0x05,0x53,0xbd,0xa4,0x02,0xff,0xfe,0x5b,0xfe
    .byte 0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00
    .byte 0x15,0x22,0xa4,0xa7,0xf3,0x4e,0x1e,0xa3,0x50,0xae,0x07,0xc2
    .byte 0x9c,0x96,0xc7,0xe7,0x96,0x55,0xaa,0x92,0x61,0x22,0xe9,0x5f
    .byte 0xe6,0x9f,0xcb,0xd9,0x32,0xca,0x49,0xe9
    .byte 0x8f,0x59,0xa8,0xd2,0xa1,0xa6,0x25,0xa1,0x7f,0x3f,0xea,0x0f
    .byte 0xe5,0xeb,0x8c,0x89,0x6d,0xb3,0x76,0x4f,0x31,0x85,0x48,0x1b
    .byte 0xc2,0x2f,0x91,0xb4,0xaa,0xff,0xcc,0xa2,0x5f,0x26,0x93,0x68
    .byte 0x57,0xbc,0x3a,0x7c,0x25,0x39,0xea,0x8e,0xc3,0xa9,0x52,0xb7
    .byte 0xa6,0x2a,0xd7,0x1d,0x14,0xc5,0x71,0x93,0x85,0xc0,0x68,0x6f
    .byte 0x18,0x71,0x43,0x04,0x75,0xbf,0x3a,0x00,0xf0,0xaa,0x3f,0x7b
    .byte 0x8d,0xd9,0x9a,0x9a,0xbc,0x21,0x60,0x74,0x4f,0xaf,0x00,0x70
    .byte 0x72,0x5e,0x00,0xb6,0x0a,0xd9,0xa0,0x26,0xa1,0x5b,0x1a,0x8c

SECTION_BSS
.p2align 4
L_pc_out:
    .space 512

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

/* Test 4: Native precompile 0x01 (ECRECOVER) and 0x05 (MODEXP256) end-to-end execution. */
FN_BEGIN mako_test_evm_precompile_ecrecover_modexp
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* sig65=[sp,#32..96], in128=[sp,#112..239], req=[sp,#240..303], res=[sp,#304..319] */
    ADR_PAGE(x19, L_pc_out)
    ADD_PAGEOFF(x19, L_pc_out)

    /* Sign L_pc_ec_hash with privkey=1, k=2 -> sig65 = r[32]||s[32]||v[1]. */
    add     x0, sp, #32
    ADR_PAGE(x1, L_pc_ec_hash)
    ADD_PAGEOFF(x1, L_pc_ec_hash)
    ADR_PAGE(x2, L_pc_ec_priv1)
    ADD_PAGEOFF(x2, L_pc_ec_priv1)
    ADR_PAGE(x3, L_pc_ec_k2)
    ADD_PAGEOFF(x3, L_pc_ec_k2)
    bl      SYM(mako_secp_ecdsa_sign)
    cmp     x0, #1
    b.ne    .Lpem_fail

    /* Build 128-byte ECRECOVER input: hash(32) || 0x00..00||v(1) || r(32) || s(32). */
    add     x0, sp, #112
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #112
    ADR_PAGE(x1, L_pc_ec_hash)
    ADD_PAGEOFF(x1, L_pc_ec_hash)
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    ldrb    w2, [sp, #96]                    // v in {27, 28}
    strb    w2, [sp, #175]                   // in128[63] = v
    add     x0, sp, #176                     // in128[64..127] = r || s
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_bytes_copy)

    /* Execute precompile 0x01 via mako_evm_precompile_exec! */
    mov     x2, #0x01
    str     x2, [sp, #(240 + EVM_PC_ID)]
    mov     x2, #EVM_SPEC_ISTHMUS
    str     x2, [sp, #(240 + EVM_PC_SPEC_ID)]
    add     x2, sp, #112
    str     x2, [sp, #(240 + EVM_PC_IN_PTR)]
    mov     x2, #128
    str     x2, [sp, #(240 + EVM_PC_IN_LEN)]
    mov     x2, #5000
    str     x2, [sp, #(240 + EVM_PC_GAS_LIMIT)]
    str     x19, [sp, #(240 + EVM_PC_OUT_PTR)]
    mov     x2, #128
    str     x2, [sp, #(240 + EVM_PC_OUT_CAP)]
    str     xzr, [sp, #(240 + EVM_PC_EXT_FN)]
    add     x0, sp, #240
    add     x1, sp, #304
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpem_fail
    ldr     x2, [sp, #(304 + EVM_PCR_GAS_USED)]
    mov     x3, #3000
    cmp     x2, x3
    b.ne    .Lpem_fail
    ldr     x2, [sp, #(304 + EVM_PCR_OUT_LEN)]
    cmp     x2, #32
    b.ne    .Lpem_fail
    add     x0, x19, #12                     // recovered 20B address == 0x7E5F..5Bdf!
    ADR_PAGE(x1, L_pc_ec_addr1)
    ADD_PAGEOFF(x1, L_pc_ec_addr1)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lpem_fail

    /* Execute precompile 0x05 (MODEXP 3^13 mod 100 == 23 = 0x17), Isthmus gas=200. */
    mov     x2, #0x05
    str     x2, [sp, #(240 + EVM_PC_ID)]
    ADR_PAGE(x2, L_pc_modexp_3_13_100)
    ADD_PAGEOFF(x2, L_pc_modexp_3_13_100)
    str     x2, [sp, #(240 + EVM_PC_IN_PTR)]
    mov     x2, #99
    str     x2, [sp, #(240 + EVM_PC_IN_LEN)]
    add     x0, sp, #240
    add     x1, sp, #304
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpem_fail
    ldr     x2, [sp, #(304 + EVM_PCR_GAS_USED)]
    cmp     x2, #200
    b.ne    .Lpem_fail
    ldr     x2, [sp, #(304 + EVM_PCR_OUT_LEN)]
    cmp     x2, #1
    b.ne    .Lpem_fail
    ldrb    w2, [x19, #0]
    cmp     w2, #23
    b.ne    .Lpem_fail

    /* Execute BN254 ECADD (0x06): G1 + G1 (150 gas) and ECMUL (0x07): 2 * G1 (6000 gas)
     * and verify exact 64-byte equality! */
    mov     x2, #0x06
    str     x2, [sp, #(240 + EVM_PC_ID)]
    ADR_PAGE(x2, L_pc_bn254_add_g1_g1)
    ADD_PAGEOFF(x2, L_pc_bn254_add_g1_g1)
    str     x2, [sp, #(240 + EVM_PC_IN_PTR)]
    mov     x2, #128
    str     x2, [sp, #(240 + EVM_PC_IN_LEN)]
    movz    x2, #10000
    str     x2, [sp, #(240 + EVM_PC_GAS_LIMIT)]
    add     x0, sp, #240
    add     x1, sp, #304
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpem_fail
    ldr     x2, [sp, #(304 + EVM_PCR_GAS_USED)]
    cmp     x2, #150
    b.ne    .Lpem_fail
    ldr     x2, [sp, #(304 + EVM_PCR_OUT_LEN)]
    cmp     x2, #64
    b.ne    .Lpem_fail
    /* Copy ECADD output to [sp,#112..175], then run ECMUL 2*G1 into x19 and compare! */
    add     x0, sp, #112
    mov     x1, x19
    mov     x2, #64
    bl      SYM(mako_bytes_copy)
    mov     x2, #0x07
    str     x2, [sp, #(240 + EVM_PC_ID)]
    ADR_PAGE(x2, L_pc_bn254_mul_g1_2)
    ADD_PAGEOFF(x2, L_pc_bn254_mul_g1_2)
    str     x2, [sp, #(240 + EVM_PC_IN_PTR)]
    mov     x2, #96
    str     x2, [sp, #(240 + EVM_PC_IN_LEN)]
    add     x0, sp, #240
    add     x1, sp, #304
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpem_fail
    ldr     x2, [sp, #(304 + EVM_PCR_GAS_USED)]
    movz    x3, #6000
    cmp     x2, x3
    b.ne    .Lpem_fail
    add     x0, sp, #112
    mov     x1, x19
    mov     x2, #64
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lpem_fail

    mov     x0, #0
    b       .Lpem_done
.Lpem_fail:
    mov     x0, #1
.Lpem_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_evm_precompile_ecrecover_modexp

/* Test 5: Native EIP-197 BN254 pairing (0x08) and EIP-2537 BLS12-381 G1ADD/G1MSM (0x0b/0x0c). */
FN_BEGIN mako_test_evm_precompile_pairing_bls
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* req=[sp,#32..95], res=[sp,#96..111], in256=[sp,#112..367] */
    ADR_PAGE(x19, L_pc_out)
    ADD_PAGEOFF(x19, L_pc_out)
    add     x0, sp, #112
    mov     x1, #256
    bl      SYM(mako_bytes_zero)

    /* 1) BN254 ECPAIRING (0x08) empty input: gas = 45000, out_len = 32, out[31] == 1. */
    mov     x2, #0x08
    str     x2, [sp, #(32 + EVM_PC_ID)]
    mov     x2, #EVM_SPEC_ISTHMUS
    str     x2, [sp, #(32 + EVM_PC_SPEC_ID)]
    add     x2, sp, #112
    str     x2, [sp, #(32 + EVM_PC_IN_PTR)]
    str     xzr, [sp, #(32 + EVM_PC_IN_LEN)]
    movz    x2, #50000
    str     x2, [sp, #(32 + EVM_PC_GAS_LIMIT)]
    str     x19, [sp, #(32 + EVM_PC_OUT_PTR)]
    mov     x2, #128
    str     x2, [sp, #(32 + EVM_PC_OUT_CAP)]
    str     xzr, [sp, #(32 + EVM_PC_EXT_FN)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lppbt_fail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    movz    x3, #45000
    cmp     x2, x3
    b.ne    .Lppbt_fail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #32
    b.ne    .Lppbt_fail
    ldrb    w2, [x19, #31]
    cmp     w2, #1
    b.ne    .Lppbt_fail

    /* 2) BLS12-381 G1ADD (0x0b) O + O = O: gas = 375, out_len = 128, all zero. */
    mov     x2, #0x0b
    str     x2, [sp, #(32 + EVM_PC_ID)]
    mov     x2, #256
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lppbt_fail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    cmp     x2, #375
    b.ne    .Lppbt_fail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #128
    b.ne    .Lppbt_fail
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, #128
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lppbt_fail

    /* 3) BLS12-381 G1MSM (0x0c) 1 * O = O (160B): gas = 12000, out_len = 128, all zero. */
    mov     x2, #0x0c
    str     x2, [sp, #(32 + EVM_PC_ID)]
    mov     x2, #160
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    mov     w2, #1
    strb    w2, [sp, #(112 + 159)]           // scalar = 1 (BE)
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lppbt_fail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    movz    x3, #12000
    cmp     x2, x3
    b.ne    .Lppbt_fail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #128
    b.ne    .Lppbt_fail
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, #128
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lppbt_fail

    mov     x0, #0
    b       .Lppbt_done
.Lppbt_fail:
    mov     x0, #1
.Lppbt_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_evm_precompile_pairing_bls

/* Test 6: Native EIP-4844 KZG (0x0a) & EIP-2537 BLS12-381 G2ADD/G2MSM/PAIRING (0x0d..0x0f). */
FN_BEGIN mako_test_evm_precompile_kzg_bls_g2
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* req=[sp,#32..95], res=[sp,#96..111], in512=[sp,#112..623] */
    ADR_PAGE(x19, L_pc_out)
    ADD_PAGEOFF(x19, L_pc_out)
    add     x0, sp, #112
    mov     x1, #512
    bl      SYM(mako_bytes_zero)

    /* 1) EIP-4844 KZG (0x0a) mainnet vector: gas = 50000, out_len = 64. */
    mov     x2, #0x0a
    str     x2, [sp, #(32 + EVM_PC_ID)]
    mov     x2, #EVM_SPEC_ISTHMUS
    str     x2, [sp, #(32 + EVM_PC_SPEC_ID)]
    ADR_PAGE(x2, L_pc_kzg_4_4)
    ADD_PAGEOFF(x2, L_pc_kzg_4_4)
    str     x2, [sp, #(32 + EVM_PC_IN_PTR)]
    mov     x2, #192
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    movz    x2, #0x86A0
    movk    x2, #0x0001, lsl #16             // gas_limit = 100000
    str     x2, [sp, #(32 + EVM_PC_GAS_LIMIT)]
    str     x19, [sp, #(32 + EVM_PC_OUT_PTR)]
    mov     x2, #512
    str     x2, [sp, #(32 + EVM_PC_OUT_CAP)]
    str     xzr, [sp, #(32 + EVM_PC_EXT_FN)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpkb_fail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    movz    x3, #50000
    cmp     x2, x3
    b.ne    .Lpkb_fail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #64
    b.ne    .Lpkb_fail
    ldrb    w2, [x19, #30]                   // FIELD_ELEMENTS_PER_BLOB = 0x1000
    cmp     w2, #0x10
    b.ne    .Lpkb_fail
    ldrb    w2, [x19, #32]                   // BLS_MODULUS MSB = 0x73
    cmp     w2, #0x73
    b.ne    .Lpkb_fail
    ldrb    w2, [x19, #63]                   // BLS_MODULUS LSB = 0x01
    cmp     w2, #0x01
    b.ne    .Lpkb_fail

    /* 2) BLS12-381 G2ADD (0x0d) O + O = O (512B): gas = 600, out_len = 256, all zero. */
    mov     x2, #0x0d
    str     x2, [sp, #(32 + EVM_PC_ID)]
    add     x2, sp, #112
    str     x2, [sp, #(32 + EVM_PC_IN_PTR)]
    mov     x2, #512
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpkb_fail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    cmp     x2, #600
    b.ne    .Lpkb_fail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #256
    b.ne    .Lpkb_fail
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, #256
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lpkb_fail

    /* 3) BLS12-381 G2MSM (0x0e) 1 * O = O (288B): gas = 22500, out_len = 256, all zero. */
    mov     x2, #0x0e
    str     x2, [sp, #(32 + EVM_PC_ID)]
    mov     x2, #288
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    mov     w2, #1
    strb    w2, [sp, #(112 + 287)]           // scalar = 1 (BE)
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpkb_fail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    movz    x3, #22500
    cmp     x2, x3
    b.ne    .Lpkb_fail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #256
    b.ne    .Lpkb_fail
    strb    wzr, [sp, #(112 + 287)]
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, #256
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lpkb_fail

    /* 4) BLS12-381 PAIRING (0x0f) e(O, O) == 1 (384B): gas = 70300, out_len = 32, out[31]=1. */
    mov     x2, #0x0f
    str     x2, [sp, #(32 + EVM_PC_ID)]
    mov     x2, #384
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpkb_fail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    movz    x3, #0x129C
    movk    x3, #0x0001, lsl #16             // 37700 + 32600 = 70300 = 0x1129C
    cmp     x2, x3
    b.ne    .Lpkb_fail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #32
    b.ne    .Lpkb_fail
    ldrb    w2, [x19, #31]
    cmp     w2, #1
    b.ne    .Lpkb_fail

    mov     x0, #0
    b       .Lpkb_done
.Lpkb_fail:
    mov     x0, #1
.Lpkb_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_evm_precompile_kzg_bls_g2

/* Official EIP-2537 MAP_FP_TO_G1 (0x10) and MAP_FP2_TO_G2 (0x11) vectors. */
SECTION_RODATA
.balign 16
L_evm_map1_in:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x15,0x6c,0x8a,0x6a,0x2c,0x18,0x45,0x69,0xd6,0x9a,0x76,0xbe,0x14,0x4b,0x5c,0xdc
    .byte 0x51,0x41,0xd2,0xd2,0xca,0x4f,0xe3,0x41,0xf0,0x11,0xe2,0x5e,0x39,0x69,0xc5,0x5a
    .byte 0xd9,0xe9,0xb9,0xce,0x2e,0xb8,0x33,0xc8,0x1a,0x90,0x8e,0x5f,0xa4,0xac,0x5f,0x03
L_evm_map1_exp:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x18,0x4b,0xb6,0x65,0xc3,0x7f,0xf5,0x61,0xa8,0x9e,0xc2,0x12,0x2d,0xd3,0x43,0xf2
    .byte 0x0e,0x0f,0x4c,0xbc,0xae,0xc8,0x4e,0x3c,0x30,0x52,0xea,0x81,0xd1,0x83,0x4e,0x19
    .byte 0x2c,0x42,0x60,0x74,0xb0,0x2e,0xd3,0xdc,0xa4,0xe7,0x67,0x6c,0xe4,0xce,0x48,0xba
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x04,0x40,0x7b,0x8d,0x35,0xaf,0x4d,0xac,0xc8,0x09,0x92,0x70,0x71,0xfc,0x04,0x05
    .byte 0x21,0x8f,0x14,0x01,0xa6,0xd1,0x5a,0xf7,0x75,0x81,0x0e,0x4e,0x46,0x00,0x64,0xbc
    .byte 0xc9,0x46,0x8b,0xee,0xba,0x82,0xfd,0xc7,0x51,0xbe,0x70,0x47,0x6c,0x88,0x8b,0xf3
L_evm_map2_in:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x07,0x35,0x5d,0x25,0xca,0xf6,0xe7,0xf2,0xf0,0xcb,0x28,0x12,0xca,0x0e,0x51,0x3b
    .byte 0xd0,0x26,0xed,0x09,0xdd,0xa6,0x5b,0x17,0x75,0x00,0xfa,0x31,0x71,0x4e,0x09,0xea
    .byte 0x0d,0xed,0x3a,0x07,0x8b,0x52,0x6b,0xed,0x33,0x07,0xf8,0x04,0xd4,0xb9,0x3b,0x04
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x02,0x82,0x9c,0xe3,0xc0,0x21,0x33,0x9c,0xcb,0x5c,0xaf,0x3e,0x18,0x7f,0x63,0x70
    .byte 0xe1,0xe2,0xa3,0x11,0xde,0xc9,0xb7,0x53,0x63,0x11,0x70,0x63,0xab,0x20,0x15,0x60
    .byte 0x3f,0xf5,0x2c,0x3d,0x3b,0x98,0xf1,0x9c,0x2f,0x65,0x57,0x5e,0x99,0xe8,0xb7,0x8c
L_evm_map2_exp:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0xe7,0xf4,0x56,0x8a,0x82,0xb4,0xb7,0xdc,0x1f,0x14,0xc6,0xaa,0xa0,0x55,0xed
    .byte 0xf5,0x15,0x02,0x31,0x9c,0x72,0x3c,0x4d,0xc2,0x68,0x8c,0x7f,0xe5,0x94,0x4c,0x21
    .byte 0x3f,0x51,0x03,0x28,0x08,0x23,0x96,0x51,0x57,0x34,0xb6,0x61,0x2c,0x4e,0x7b,0xb7
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x12,0x6b,0x85,0x5e,0x9e,0x69,0xb1,0xf6,0x91,0xf8,0x16,0xe4,0x8a,0xc6,0x97,0x76
    .byte 0x64,0xd2,0x4d,0x99,0xf8,0x72,0x48,0x68,0xa1,0x84,0x18,0x64,0x69,0xdd,0xfd,0x46
    .byte 0x17,0x36,0x7e,0x94,0x52,0x7d,0x4b,0x74,0xfc,0x86,0x41,0x34,0x83,0xaf,0xb3,0x5b
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x0c,0xae,0xad,0x0f,0xd7,0xb6,0x17,0x6c,0x01,0x43,0x68,0x33,0xc7,0x9d,0x30,0x5c
    .byte 0x78,0xbe,0x30,0x7d,0xa5,0xf6,0xaf,0x6c,0x13,0x3c,0x47,0x31,0x1d,0xef,0x6f,0xf1
    .byte 0xe0,0xba,0xbf,0x57,0xa0,0xfb,0x55,0x39,0xfc,0xe7,0xee,0x12,0x40,0x7b,0x0a,0x42
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x14,0x98,0xaa,0xdc,0xf7,0xae,0x2b,0x34,0x52,0x43,0xe2,0x81,0xae,0x07,0x6d,0xf6
    .byte 0xde,0x84,0x45,0x5d,0x76,0x6a,0xb6,0xfc,0xda,0xad,0x71,0xfa,0xb6,0x0a,0xbb,0x2e
    .byte 0x8b,0x98,0x0a,0x44,0x00,0x43,0xcd,0x30,0x5d,0xb0,0x9d,0x28,0x3c,0x89,0x5e,0x3d
.text

/* i64 mako_test_evm_precompile_bls_map(void) -> 0 on pass.
 * Tests native EIP-2537 0x10 (MAP_FP_TO_G1) and 0x11 (MAP_FP2_TO_G2) through dispatcher. */
FN_BEGIN mako_test_evm_precompile_bls_map
    sub     sp, sp, #400
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* req=[sp,#32..95], res=[sp,#96..111], out=[sp,#112..367] */
    add     x0, sp, #32
    mov     x1, #336
    bl      SYM(mako_bytes_zero)
    add     x19, sp, #112                    // out[256]
    mov     x2, #EVM_SPEC_ISTHMUS
    str     x2, [sp, #(32 + EVM_PC_SPEC_ID)]
    movz    x2, #0x4240
    movk    x2, #0x000F, lsl #16             // 1_000_000 gas
    str     x2, [sp, #(32 + EVM_PC_GAS_LIMIT)]
    str     x19, [sp, #(32 + EVM_PC_OUT_PTR)]
    mov     x2, #256
    str     x2, [sp, #(32 + EVM_PC_OUT_CAP)]

    /* 1) MAP_FP_TO_G1 (0x10): gas=5500, out_len=128, exact match L_evm_map1_exp. */
    mov     x2, #0x10
    str     x2, [sp, #(32 + EVM_PC_ID)]
    ADR_PAGE(x2, L_evm_map1_in)
    ADD_PAGEOFF(x2, L_evm_map1_in)
    str     x2, [sp, #(32 + EVM_PC_IN_PTR)]
    mov     x2, #64
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpbm_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    movz    x3, #5500
    cmp     x2, x3
    b.ne    .Lpbm_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #128
    b.ne    .Lpbm_tfail
    mov     x0, x19
    ADR_PAGE(x1, L_evm_map1_exp)
    ADD_PAGEOFF(x1, L_evm_map1_exp)
    mov     x2, #128
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lpbm_tfail

    /* 2) MAP_FP2_TO_G2 (0x11): gas=23800, out_len=256, exact match L_evm_map2_exp. */
    mov     x2, #0x11
    str     x2, [sp, #(32 + EVM_PC_ID)]
    ADR_PAGE(x2, L_evm_map2_in)
    ADD_PAGEOFF(x2, L_evm_map2_in)
    str     x2, [sp, #(32 + EVM_PC_IN_PTR)]
    mov     x2, #128
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpbm_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    movz    x3, #23800
    cmp     x2, x3
    b.ne    .Lpbm_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #256
    b.ne    .Lpbm_tfail
    mov     x0, x19
    ADR_PAGE(x1, L_evm_map2_exp)
    ADD_PAGEOFF(x1, L_evm_map2_exp)
    mov     x2, #256
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lpbm_tfail

    /* 3) Non-zero top padding byte in 0x10 must fail with MAKO_ERR_CRYPTO (-15). */
    mov     x2, #0x10
    str     x2, [sp, #(32 + EVM_PC_ID)]
    mov     w2, #1
    strb    w2, [x19, #0]                    // reuse out as bad 64B input
    str     x19, [sp, #(32 + EVM_PC_IN_PTR)]
    mov     x2, #64
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cmn     x0, #15                          // MAKO_ERR_CRYPTO
    b.ne    .Lpbm_tfail

    mov     x0, #0
    b       .Lpbm_tdone
.Lpbm_tfail:
    mov     x0, #1
.Lpbm_tdone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #400
    ret
FN_END mako_test_evm_precompile_bls_map

/* Official RFC 6979 A.2.5 P-256 SHA-256("sample") vector (160B: h||r||s||qx||qy, high-s). */
SECTION_RODATA
.balign 16
L_evm_p256_valid:
    .byte 0xaf,0x2b,0xdb,0xe1,0xaa,0x9b,0x6e,0xc1,0xe2,0xad,0xe1,0xd6,0x94,0xf4,0x1f,0xc7
    .byte 0x1a,0x83,0x1d,0x02,0x68,0xe9,0x89,0x15,0x62,0x11,0x3d,0x8a,0x62,0xad,0xd1,0xbf
    .byte 0xef,0xd4,0x8b,0x2a,0xac,0xb6,0xa8,0xfd,0x11,0x40,0xdd,0x9c,0xd4,0x5e,0x81,0xd6
    .byte 0x9d,0x2c,0x87,0x7b,0x56,0xaa,0xf9,0x91,0xc3,0x4d,0x0e,0xa8,0x4e,0xaf,0x37,0x16
    .byte 0xf7,0xcb,0x1c,0x94,0x2d,0x65,0x7c,0x41,0xd4,0x36,0xc7,0xa1,0xb6,0xe2,0x9f,0x65
    .byte 0xf3,0xe9,0x00,0xdb,0xb9,0xaf,0xf4,0x06,0x4d,0xc4,0xab,0x2f,0x84,0x3a,0xcd,0xa8
    .byte 0x60,0xfe,0xd4,0xba,0x25,0x5a,0x9d,0x31,0xc9,0x61,0xeb,0x74,0xc6,0x35,0x6d,0x68
    .byte 0xc0,0x49,0xb8,0x92,0x3b,0x61,0xfa,0x6c,0xe6,0x69,0x62,0x2e,0x60,0xf2,0x9f,0xb6
    .byte 0x79,0x03,0xfe,0x10,0x08,0xb8,0xbc,0x99,0xa4,0x1a,0xe9,0xe9,0x56,0x28,0xbc,0x64
    .byte 0xf2,0xf1,0xb2,0x0c,0x2d,0x7e,0x9f,0x51,0x77,0xa3,0xc2,0x94,0xd4,0x46,0x22,0x99
.text

/* i64 mako_test_evm_precompile_p256(void) -> 0 on pass.
 * Tests native RIP-7212 (3450 gas) & EIP-7951 Azul (6900 gas) P256VERIFY (0x100) + rejection. */
FN_BEGIN mako_test_evm_precompile_p256
    sub     sp, sp, #352
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* req=[sp,#32..95], res=[sp,#96..111], out=[sp,#112..143], mut_in=[sp,#160..319] */
    add     x0, sp, #32
    mov     x1, #304
    bl      SYM(mako_bytes_zero)
    add     x19, sp, #112                    // out[32]
    add     x20, sp, #160                    // mut_in[160]
    mov     x2, #0x100
    str     x2, [sp, #(32 + EVM_PC_ID)]
    movz    x2, #0x4240
    movk    x2, #0x000F, lsl #16
    str     x2, [sp, #(32 + EVM_PC_GAS_LIMIT)]
    str     x19, [sp, #(32 + EVM_PC_OUT_PTR)]
    mov     x2, #32
    str     x2, [sp, #(32 + EVM_PC_OUT_CAP)]
    mov     x0, x20
    ADR_PAGE(x1, L_evm_p256_valid)
    ADD_PAGEOFF(x1, L_evm_p256_valid)
    mov     x2, #160
    bl      SYM(mako_bytes_copy)
    str     x20, [sp, #(32 + EVM_PC_IN_PTR)]
    mov     x2, #160
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]

    /* 1) Isthmus (RIP-7212): valid high-s RFC 6979 sig -> gas=3450, out_len=32, out[31]=1. */
    mov     x2, #EVM_SPEC_ISTHMUS
    str     x2, [sp, #(32 + EVM_PC_SPEC_ID)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpp_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    movz    x3, #3450
    cmp     x2, x3
    b.ne    .Lpp_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #32
    b.ne    .Lpp_tfail
    ldrb    w2, [x19, #31]
    cmp     w2, #1
    b.ne    .Lpp_tfail

    /* 2) Azul (EIP-7951): same valid sig -> gas=6900, out_len=32, out[31]=1. */
    mov     x2, #EVM_SPEC_AZUL
    str     x2, [sp, #(32 + EVM_PC_SPEC_ID)]
    str     xzr, [x19, #24]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpp_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    movz    x3, #6900
    cmp     x2, x3
    b.ne    .Lpp_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cmp     x2, #32
    b.ne    .Lpp_tfail
    ldrb    w2, [x19, #31]
    cmp     w2, #1
    b.ne    .Lpp_tfail

    /* 3) 1-bit flip in message hash -> MAKO_OK, gas=3450, out_len=0 (invalid sig). */
    mov     x2, #EVM_SPEC_ISTHMUS
    str     x2, [sp, #(32 + EVM_PC_SPEC_ID)]
    ldrb    w2, [x20, #0]
    eor     w2, w2, #1
    strb    w2, [x20, #0]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpp_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_GAS_USED)]
    movz    x3, #3450
    cmp     x2, x3
    b.ne    .Lpp_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cbnz    x2, .Lpp_tfail

    /* 4) Wrong input length (159B) -> MAKO_OK, out_len=0. */
    mov     x2, #159
    str     x2, [sp, #(32 + EVM_PC_IN_LEN)]
    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lpp_tfail
    ldr     x2, [sp, #(96 + EVM_PCR_OUT_LEN)]
    cbnz    x2, .Lpp_tfail

    mov     x0, #0
    b       .Lpp_tdone
.Lpp_tfail:
    mov     x0, #1
.Lpp_tdone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #352
    ret
FN_END mako_test_evm_precompile_p256
