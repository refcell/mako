/* End-to-end multi-contract EVM GeneralStateTests executing live nested CALL/REVERT,
 * DELEGATECALL proxy, STATICCALL enforcement, CREATE2 factory, and live precompile CALL! */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_RODATA
/* Addresses: caller=0x..01, contractA=0x..A0, contractB=0x..B0, factory=0x..F0 */
L_ht_caller:
    .fill 19, 1, 0x00
    .byte 0x01
L_ht_addr_a:
    .fill 19, 1, 0x00
    .byte 0xA0
L_ht_addr_b:
    .fill 19, 1, 0x00
    .byte 0xB0
L_ht_addr_c:
    .fill 19, 1, 0x00
    .byte 0xC0
L_ht_addr_d:
    .fill 19, 1, 0x00
    .byte 0xD0

/* Contract B (reverter): writes storage[1]=0x99, tstore[2]=0x88, emits LOG0, REVERTs {0xEE}!
 *  0: 60 99 60 01 55       PUSH1 0x99; PUSH1 1; SSTORE
 *  5: 60 88 60 02 5D       PUSH1 0x88; PUSH1 2; TSTORE
 * 10: 60 EE 5F 53          PUSH1 0xEE; PUSH0; MSTORE8
 * 14: 60 01 5F A0          PUSH1 1; PUSH0; LOG0
 * 18: 60 01 5F FD          PUSH1 1; PUSH0; REVERT */
L_ht_code_reverter:
    .byte 0x60, 0x99, 0x60, 0x01, 0x55
    .byte 0x60, 0x88, 0x60, 0x02, 0x5D
    .byte 0x60, 0xEE, 0x5F, 0x53
    .byte 0x60, 0x01, 0x5F, 0xA0
    .byte 0x60, 0x01, 0x5F, 0xFD

/* Contract A (caller): SSTORE(1, 0x42), CALL(B), verify return=0, SLOAD(1), TLOAD(2), RETURN!
 *  0: 60 42 60 01 55       PUSH1 0x42; PUSH1 1; SSTORE
 *  5: 60 01 5F 5F 5F 5F    retSz=1, retOff=0, inSz=0, inOff=0, val=0
 * 11: 60 B0 61 5000 F1     addr=0xB0, gas=0x5000, CALL -> pushes 0 (reverted!)
 * 16: 60 01 54             SLOAD(1) -> must still be 0x42!
 * 19: 60 02 5C             TLOAD(2) -> must be 0 (rolled back!)
 * 22: 01                   ADD(tload, sload) -> 0x42
 * 23: 01                   ADD(call_ok=0, 0x42) -> 0x42
 * 24: 60 20 52             MSTORE(32, 0x42)
 * 27: 60 40 5F F3          RETURN(0, 64): mem[0]==0xEE (returndata), mem[63]==0x42! */
L_ht_code_caller_rev:
    .byte 0x60, 0x42, 0x60, 0x01, 0x55
    .byte 0x60, 0x01, 0x5F, 0x5F, 0x5F, 0x5F
    .byte 0x60, 0xB0, 0x61, 0x80, 0x00, 0xF1
    .byte 0x60, 0x01, 0x54
    .byte 0x60, 0x02, 0x5C
    .byte 0x01, 0x01
    .byte 0x60, 0x20, 0x52
    .byte 0x60, 0x40, 0x5F, 0xF3

/* Contract B2 (DELEGATECALL impl): writes storage[1]=0x77, STOP.
 *  0: 60 77 60 01 55 00 */
L_ht_code_impl:
    .byte 0x60, 0x77, 0x60, 0x01, 0x55, 0x00

/* Proxy A2: DELEGATECALL(B), then SLOAD(1) -> must read 0x77 from Proxy's OWN storage!
 *  0: 5F 5F 5F 5F 60 B0 61 5000 F4   DELEGATECALL(gas=0x5000, addr=0xB0, 0,0,0,0) -> pushes 1
 * 10: 50                              POP
 * 11: 60 01 54 5F 52 60 20 5F F3      SLOAD(1); MSTORE(0); RETURN(0, 32) -> 0x77! */
L_ht_code_proxy:
    .byte 0x5F, 0x5F, 0x5F, 0x5F, 0x60, 0xB0, 0x61, 0x80, 0x00, 0xF4
    .byte 0x50, 0x60, 0x01, 0x54, 0x5F, 0x52, 0x60, 0x20, 0x5F, 0xF3

/* Precompile caller: CALLs SHA256 (0x02) on "abc" from live EVM bytecode!
 *  0: 62 616263 60 E8 1B 5F 52   PUSH3 "abc"; SHL(232) -> 0x61626300..; MSTORE(0)
 * 10: 60 20 60 20 60 03 5F 5F    retSz=32, retOff=32, inSz=3, inOff=0, val=0
 * 18: 60 02 61 1000 F1           CALL(gas=0x1000, addr=0x02) -> pushes 1
 * 24: 50                         POP
 * 25: 60 20 60 20 F3             RETURN(32, 32) -> exact SHA256("abc")! */
L_ht_code_call_sha256:
    .byte 0x62, 0x61, 0x62, 0x63, 0x60, 0xE8, 0x1B, 0x5F, 0x52
    .byte 0x60, 0x20, 0x60, 0x20, 0x60, 0x03, 0x5F, 0x5F
    .byte 0x60, 0x02, 0x61, 0x10, 0x00, 0xF1
    .byte 0x50, 0x60, 0x20, 0x60, 0x20, 0xF3

/* Expected SHA256("abc") = ba7816bf...f20015ad */
L_ht_sha256_abc:
    .byte 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea
    .byte 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23
    .byte 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c
    .byte 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad

/* Factory contract: uses CREATE2 to deploy minimal runtime `PUSH1 0x2A; PUSH0; MSTORE; PUSH1 32;
 * PUSH0; RETURN` (9 bytes: 60 2A 5F 52 60 20 5F F3? Wait 8B: 60 2A 5F 52 60 20 5F F3),
 * then CALLs the newly created address and returns its 32-byte result == 0x2A!
 * Initcode (13 bytes): PUSH8 602A5F5260205FF3; PUSH0; MSTORE; PUSH1 8; PUSH1 24; RETURN
 * = 67 60 2A 5F 52 60 20 5F F3 5F 52 60 08 60 18 F3 (16 bytes!)
 * Factory bytecode:
 *  0: 6F 67602A5F5260205FF35F5260086018F3   PUSH16 <initcode>
 * 17: 5F 52                                  MSTORE(0) -> initcode sits at mem[16..31]!
 * 19: 60 01                                  salt = 1
 * 21: 60 10                                  sz = 16
 * 23: 60 10                                  off = 16
 * 25: 5F                                     val = 0
 * 26: F5                                     CREATE2 -> pushes new_addr!
 * 27: 60 20 60 40 5F 5F 5F 85 61 5000 F1     CALL(gas=0x5000, new_addr, 0,0,0, retOff=64, retSz=32)
 * 39: 50                                     POP
 * 40: 60 20 60 40 F3                         RETURN(64, 32) -> 0x2A! */
L_ht_code_factory:
    .byte 0x6F, 0x67, 0x60, 0x2A, 0x5F, 0x52, 0x60, 0x20, 0x5F
    .byte 0xF3, 0x5F, 0x52, 0x60, 0x08, 0x60, 0x18, 0xF3
    .byte 0x5F, 0x52, 0x60, 0x01, 0x60, 0x10, 0x60, 0x10, 0x5F, 0xF5
    .byte 0x60, 0x20, 0x60, 0x40, 0x5F, 0x5F, 0x5F, 0x85, 0x61, 0x50, 0x00, 0xF1
    .byte 0x50, 0x60, 0x20, 0x60, 0x40, 0xF3

/* Scenario 5: STATICCALL write rejection (B0) + read success (C0). */
L_ht_code_static_writer:
    .byte 0x60, 0x99, 0x60, 0x01, 0x55, 0x00
L_ht_code_static_reader:
    .byte 0x60, 0x01, 0x54, 0x5F, 0x52, 0x60, 0x20, 0x5F, 0xF3
L_ht_code_static_caller:
    .byte 0x5F, 0x5F, 0x5F, 0x5F, 0x60, 0xB0, 0x61, 0x80, 0x00, 0xFA
    .byte 0x60, 0x20, 0x5F, 0x5F, 0x5F, 0x60, 0xC0, 0x61, 0x80, 0x00, 0xFA
    .byte 0x60, 0x20, 0x52, 0x60, 0x40, 0x52, 0x60, 0x60, 0x5F, 0xF3

/* Scenario 6: EIP-6780 SELFDESTRUCT to 0xD0 (3 bytes). */
L_ht_code_sd:
    .byte 0x60, 0xD0, 0xFF

/* Scenario 7: EIP-7702 delegation designator 0xef0100 || 0xC0 (23B) + impl (13B) + caller (17B). */
L_ht_code_7702_deleg:
    .byte 0xEF, 0x01, 0x00
    .fill 19, 1, 0x00
    .byte 0xC0
L_ht_code_7702_impl:
    .byte 0x60, 0x77, 0x60, 0x01, 0x55, 0x60, 0x77, 0x5F, 0x52, 0x60, 0x20, 0x5F, 0xF3
L_ht_code_7702_caller:
    .byte 0x60, 0x20, 0x5F, 0x5F, 0x5F, 0x5F, 0x60, 0xB0, 0x61, 0x80, 0x00, 0xF1
    .byte 0x50, 0x60, 0x20, 0x5F, 0xF3

/* Scenario 8: Live CALL to BN254 ECADD (0x06) computing G1 + G1 = 2*G1 (39 bytes). */
L_ht_code_call_ecadd:
    .byte 0x60, 0x01, 0x5F, 0x52, 0x60, 0x02, 0x60, 0x20, 0x52
    .byte 0x60, 0x01, 0x60, 0x40, 0x52, 0x60, 0x02, 0x60, 0x60, 0x52
    .byte 0x60, 0x40, 0x60, 0x80, 0x60, 0x80, 0x5F, 0x5F, 0x60, 0x06, 0x61, 0x20, 0x00, 0xF1
    .byte 0x50, 0x60, 0x40, 0x60, 0x80, 0xF3

SECTION_BSS
.p2align 4
L_ht_host:
    .space EVM_HOST_SIZE
.p2align 4
L_ht_vt:
    .space EVM_HVT_SIZE
.p2align 4
L_ht_state:
    .space EVM_STATE_SIZE
.p2align 4
L_ht_env:
    .space EVM_ENV_SIZE
.p2align 4
L_ht_accts:
    .space (EVM_AE_SIZE * 16)
.p2align 4
L_ht_slots:
    .space (EVM_SE_SIZE * 16)
.p2align 4
L_ht_trans:
    .space (EVM_TE_SIZE * 16)
.p2align 4
L_ht_jrn:
    .space (EVM_JE_SIZE * 64)
.p2align 4
L_ht_logs:
    .space (EVM_LE_SIZE * 16)
.p2align 4
L_ht_arena:
    .space (EVM_CHILD_ARENA_STRIDE * 4)
.p2align 4
L_ht_code_arena:
    .space 4096
.p2align 4
L_ht_out:
    .space 128

/* Helper: reset EvmState + EvmHost cleanly. Returns EvmHost* in x0. */
FN_LOCAL L_ht_reset_host
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    ADR_PAGE(x19, L_ht_state)
    ADD_PAGEOFF(x19, L_ht_state)
    mov     x0, x19
    ADR_PAGE(x1, L_ht_accts)
    ADD_PAGEOFF(x1, L_ht_accts)
    mov     x2, #16
    ADR_PAGE(x3, L_ht_slots)
    ADD_PAGEOFF(x3, L_ht_slots)
    mov     x4, #16
    ADR_PAGE(x5, L_ht_trans)
    ADD_PAGEOFF(x5, L_ht_trans)
    mov     x6, #16
    bl      SYM(mako_evm_state_init)

    mov     x0, x19
    ADR_PAGE(x1, L_ht_jrn)
    ADD_PAGEOFF(x1, L_ht_jrn)
    mov     x2, #64
    ADR_PAGE(x3, L_ht_logs)
    ADD_PAGEOFF(x3, L_ht_logs)
    mov     x4, #16
    bl      SYM(mako_evm_state_bind_journal)

    ADR_PAGE(x20, L_ht_host)
    ADD_PAGEOFF(x20, L_ht_host)
    mov     x0, x20
    ADR_PAGE(x1, L_ht_vt)
    ADD_PAGEOFF(x1, L_ht_vt)
    mov     x2, x19
    ADR_PAGE(x3, L_ht_env)
    ADD_PAGEOFF(x3, L_ht_env)
    ADR_PAGE(x4, L_ht_arena)
    ADD_PAGEOFF(x4, L_ht_arena)
    movz    x5, #0x0800
    movk    x5, #0x0003, lsl #16             // 4 * 49664 = 198656 = 0x30800
    bl      SYM(mako_evm_host_init)

    mov     x0, x20
    ADR_PAGE(x1, L_ht_code_arena)
    ADD_PAGEOFF(x1, L_ht_code_arena)
    mov     x2, #4096
    bl      SYM(mako_evm_host_bind_code_arena)

    mov     x0, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: install bytecode at address in L_ht_state. x0=addr, x1=code, x2=code_len. */
FN_LOCAL L_ht_deploy_acct
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1
    mov     x20, x2
    mov     x1, x0
    ADR_PAGE(x0, L_ht_state)
    ADD_PAGEOFF(x0, L_ht_state)
    add     x2, sp, #32
    bl      SYM(mako_evm_state_get_acct)
    ldr     x2, [sp, #32]
    ADR_PAGE(x3, L_ht_accts)
    ADD_PAGEOFF(x3, L_ht_accts)
    add     x3, x3, x2, lsl #7
    stp     x19, x20, [x3, #EVM_AE_CODE_PTR]
    mov     x4, #EVM_AF_EXISTS
    str     x4, [x3, #EVM_AE_FLAGS]
    mov     x0, x3
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* End-to-end Multi-Contract Test: CALL+REVERT rollback, DELEGATECALL proxy,
 * live SHA256 precompile CALL, and CREATE2 factory deploy+call — ZERO MOCKS! */
FN_BEGIN mako_test_evm_multicontract_e2e
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* cs=[sp,#32..191], res=[sp,#192..255] */

    ADR_PAGE(x20, L_ht_out)
    ADD_PAGEOFF(x20, L_ht_out)

    /* === Scenario 1: A -> CALL B (SSTORE+TSTORE+LOG0+REVERT) -> full state rollback! === */
    bl      L_ht_reset_host
    mov     x19, x0

    ADR_PAGE(x0, L_ht_addr_b)
    ADD_PAGEOFF(x0, L_ht_addr_b)
    ADR_PAGE(x1, L_ht_code_reverter)
    ADD_PAGEOFF(x1, L_ht_code_reverter)
    mov     x2, #22
    bl      L_ht_deploy_acct

    add     x0, sp, #32
    mov     x1, #EVM_CS_TOTAL_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #(32 + EVM_CS_CALLER)
    ADR_PAGE(x1, L_ht_caller)
    ADD_PAGEOFF(x1, L_ht_caller)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #(32 + EVM_CS_ADDR)
    ADR_PAGE(x1, L_ht_addr_a)
    ADD_PAGEOFF(x1, L_ht_addr_a)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x2, L_ht_code_caller_rev)
    ADD_PAGEOFF(x2, L_ht_code_caller_rev)
    mov     x3, #32
    stp     x2, x3, [sp, #(32 + EVM_CS_CODE_PTR)]
    mov     x2, #128
    stp     x20, x2, [sp, #(32 + EVM_CS_OUT_PTR)]
    movz    x2, #0x0003, lsl #16             // gas = 196608
    str     x2, [sp, #(32 + EVM_CS_GAS)]
    mov     x2, #EVM_SPEC_ECOTONE
    str     x2, [sp, #(32 + EVM_CS_SPEC_ID)]

    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #192
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lmce_fail
    ldr     x2, [sp, #(192 + EVM_CRES_STATUS)]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lmce_fail
    ldrb    w2, [x20, #0]                    // B's revert byte 0xEE in A's mem[0]!
    cmp     w2, #0xEE
    b.ne    .Lmce_fail
    ldrb    w2, [x20, #63]                   // A's SLOAD(1)+TLOAD(2)+call_ok == 0x42!
    cmp     w2, #0x42
    b.ne    .Lmce_fail
    ADR_PAGE(x2, L_ht_state)
    ADD_PAGEOFF(x2, L_ht_state)
    ldr     x3, [x2, #EVM_ST_LOGS_LEN]       // B's LOG0 was rolled back -> 0 logs!
    cbnz    x3, .Lmce_fail

    /* === Scenario 2: Proxy A -> DELEGATECALL B -> modifies A's storage to 0x77! === */
    bl      L_ht_reset_host
    mov     x19, x0
    ADR_PAGE(x0, L_ht_addr_b)
    ADD_PAGEOFF(x0, L_ht_addr_b)
    ADR_PAGE(x1, L_ht_code_impl)
    ADD_PAGEOFF(x1, L_ht_code_impl)
    mov     x2, #6
    bl      L_ht_deploy_acct
    ADR_PAGE(x2, L_ht_code_proxy)
    ADD_PAGEOFF(x2, L_ht_code_proxy)
    mov     x3, #20
    stp     x2, x3, [sp, #(32 + EVM_CS_CODE_PTR)]
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #192
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lmce_fail
    ldr     x2, [sp, #(192 + EVM_CRES_STATUS)]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lmce_fail
    ldrb    w2, [x20, #31]
    cmp     w2, #0x77
    b.ne    .Lmce_fail

    /* === Scenario 3: Live EVM bytecode CALLing precompile 0x02 (SHA256("abc"))! === */
    bl      L_ht_reset_host
    mov     x19, x0
    ADR_PAGE(x2, L_ht_code_call_sha256)
    ADD_PAGEOFF(x2, L_ht_code_call_sha256)
    mov     x3, #29
    stp     x2, x3, [sp, #(32 + EVM_CS_CODE_PTR)]
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #192
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lmce_fail
    ldr     x2, [sp, #(192 + EVM_CRES_STATUS)]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lmce_fail
    mov     x0, x20
    ADR_PAGE(x1, L_ht_sha256_abc)
    ADD_PAGEOFF(x1, L_ht_sha256_abc)
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lmce_fail

    /* === Scenario 4: Factory CREATE2 deploys runtime contract, then CALLs it -> 0x2A! === */
    bl      L_ht_reset_host
    mov     x19, x0
    ADR_PAGE(x2, L_ht_code_factory)
    ADD_PAGEOFF(x2, L_ht_code_factory)
    mov     x3, #45
    stp     x2, x3, [sp, #(32 + EVM_CS_CODE_PTR)]
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #192
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lmce_fail
    ldr     x2, [sp, #(192 + EVM_CRES_STATUS)]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lmce_fail
    ldrb    w2, [x20, #31]
    cmp     w2, #0x2A
    b.ne    .Lmce_fail

    mov     x0, #0
    b       .Lmce_done
.Lmce_fail:
    mov     x0, #1
.Lmce_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_evm_multicontract_e2e

/* Test 2: STATICCALL write rejection + EIP-6780 SELFDESTRUCT + EIP-7702 + BN254 ECADD CALL. */
FN_BEGIN mako_test_evm_multicontract_security_e2e
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* spec=[sp,#48..207], res=[sp,#208..271], tmp=[sp,#272..447] (176B), out=L_ht_out(128B). */
    ADR_PAGE(x20, L_ht_out)
    ADD_PAGEOFF(x20, L_ht_out)
    ADR_PAGE(x21, L_ht_state)
    ADD_PAGEOFF(x21, L_ht_state)

    /* === Scenario 5: STATICCALL rejects SSTORE on B0, allows SLOAD on C0 (returns 0x55). === */
    bl      L_ht_reset_host
    mov     x19, x0
    ADR_PAGE(x0, L_ht_addr_b)
    ADD_PAGEOFF(x0, L_ht_addr_b)
    ADR_PAGE(x1, L_ht_code_static_writer)
    ADD_PAGEOFF(x1, L_ht_code_static_writer)
    mov     x2, #6
    bl      L_ht_deploy_acct
    ADR_PAGE(x0, L_ht_addr_c)
    ADD_PAGEOFF(x0, L_ht_addr_c)
    ADR_PAGE(x1, L_ht_code_static_reader)
    ADD_PAGEOFF(x1, L_ht_code_static_reader)
    mov     x2, #9
    bl      L_ht_deploy_acct
    /* Seed storage[C0, slot 1] = 0x55 (info_out at [sp,#336..415]) */
    add     x0, sp, #272
    mov     x1, #1
    bl      SYM(mako_u256_from_u64)
    add     x0, sp, #304
    mov     x1, #0x55
    bl      SYM(mako_u256_from_u64)
    mov     x0, x21
    ADR_PAGE(x1, L_ht_addr_c)
    ADD_PAGEOFF(x1, L_ht_addr_c)
    add     x2, sp, #272
    add     x3, sp, #304
    add     x4, sp, #336
    bl      SYM(mako_evm_state_sstore)
    /* Build spec for static caller at A0 */
    add     x0, sp, #48
    mov     x1, #EVM_CS_TOTAL_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #(48 + EVM_CS_CALLER)
    ADR_PAGE(x1, L_ht_caller)
    ADD_PAGEOFF(x1, L_ht_caller)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #(48 + EVM_CS_ADDR)
    ADR_PAGE(x1, L_ht_addr_a)
    ADD_PAGEOFF(x1, L_ht_addr_a)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x2, L_ht_code_static_caller)
    ADD_PAGEOFF(x2, L_ht_code_static_caller)
    mov     x3, #31
    stp     x2, x3, [sp, #(48 + EVM_CS_CODE_PTR)]
    movz    x2, #0x0000
    movk    x2, #0x0010, lsl #16
    str     x2, [sp, #(48 + EVM_CS_GAS)]
    mov     x2, #EVM_SPEC_ISTHMUS
    str     x2, [sp, #(48 + EVM_CS_SPEC_ID)]
    mov     x3, #128
    stp     x20, x3, [sp, #(48 + EVM_CS_OUT_PTR)]
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #208
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lmse_fail
    ldr     x2, [sp, #(208 + EVM_CRES_STATUS)]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lmse_fail
    ldrb    w2, [x20, #31]
    cmp     w2, #0x55
    b.ne    .Lmse_fail
    ldrb    w2, [x20, #63]
    cmp     w2, #1
    b.ne    .Lmse_fail
    ldrb    w2, [x20, #95]
    cbnz    w2, .Lmse_fail
    /* Verify B0 slot 1 stayed 0! */
    mov     x0, x21
    ADR_PAGE(x1, L_ht_addr_b)
    ADD_PAGEOFF(x1, L_ht_addr_b)
    add     x2, sp, #272
    add     x3, sp, #304
    add     x4, sp, #336
    bl      SYM(mako_evm_state_sload)
    add     x0, sp, #304
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lmse_fail

    /* === Scenario 6: EIP-6780 SELFDESTRUCT (existing stays live, created gets DESTROYED). === */
    bl      L_ht_reset_host
    mov     x19, x0
    ADR_PAGE(x0, L_ht_addr_a)
    ADD_PAGEOFF(x0, L_ht_addr_a)
    ADR_PAGE(x1, L_ht_code_sd)
    ADD_PAGEOFF(x1, L_ht_code_sd)
    mov     x2, #3
    bl      L_ht_deploy_acct
    mov     x22, x0
    add     x0, x22, #EVM_AE_BALANCE
    mov     x1, #1000
    bl      SYM(mako_u256_from_u64)
    ADR_PAGE(x2, L_ht_code_sd)
    ADD_PAGEOFF(x2, L_ht_code_sd)
    mov     x3, #3
    stp     x2, x3, [sp, #(48 + EVM_CS_CODE_PTR)]
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #208
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lmse_fail
    ldr     x2, [sp, #(208 + EVM_CRES_STATUS)]
    cmp     x2, #EVM_STATUS_SELFDESTRUCT
    b.ne    .Lmse_fail
    /* Existing A0 MUST NOT have EVM_AF_SELFDESTRUCT set; D0 balance MUST be 1000! */
    ldr     x2, [x22, #EVM_AE_FLAGS]
    tst     x2, #EVM_AF_SELFDESTRUCT
    b.ne    .Lmse_fail
    mov     x0, x21
    ADR_PAGE(x1, L_ht_addr_d)
    ADD_PAGEOFF(x1, L_ht_addr_d)
    bl      SYM(mako_evm_state_find_acct)
    cmp     x0, #0
    b.lt    .Lmse_fail
    ADR_PAGE(x3, L_ht_accts)
    ADD_PAGEOFF(x3, L_ht_accts)
    add     x0, x3, x0, lsl #7
    ldr     x2, [x0, #EVM_AE_BALANCE]
    cmp     x2, #1000
    b.ne    .Lmse_fail
    /* Now mark B0 as CREATED in same tx with balance 777 -> MUST set SELFDESTRUCT! */
    ADR_PAGE(x0, L_ht_addr_b)
    ADD_PAGEOFF(x0, L_ht_addr_b)
    ADR_PAGE(x1, L_ht_code_sd)
    ADD_PAGEOFF(x1, L_ht_code_sd)
    mov     x2, #3
    bl      L_ht_deploy_acct
    mov     x22, x0
    mov     x2, #(EVM_AF_EXISTS | EVM_AF_CREATED)
    str     x2, [x22, #EVM_AE_FLAGS]
    add     x0, x22, #EVM_AE_BALANCE
    mov     x1, #777
    bl      SYM(mako_u256_from_u64)
    add     x0, sp, #(48 + EVM_CS_ADDR)
    ADR_PAGE(x1, L_ht_addr_b)
    ADD_PAGEOFF(x1, L_ht_addr_b)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #208
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lmse_fail
    ldr     x2, [x22, #EVM_AE_FLAGS]
    tst     x2, #EVM_AF_SELFDESTRUCT
    b.eq    .Lmse_fail
    mov     x0, x21
    ADR_PAGE(x1, L_ht_addr_d)
    ADD_PAGEOFF(x1, L_ht_addr_d)
    bl      SYM(mako_evm_state_find_acct)
    ADR_PAGE(x3, L_ht_accts)
    ADD_PAGEOFF(x3, L_ht_accts)
    add     x0, x3, x0, lsl #7
    ldr     x2, [x0, #EVM_AE_BALANCE]
    cmp     x2, #1777
    b.ne    .Lmse_fail

    /* === Scenario 7: EIP-7702 single-hop delegated CALL (B0 -> C0, writes B0 slot 1). === */
    bl      L_ht_reset_host
    mov     x19, x0
    ADR_PAGE(x0, L_ht_addr_b)
    ADD_PAGEOFF(x0, L_ht_addr_b)
    ADR_PAGE(x1, L_ht_code_7702_deleg)
    ADD_PAGEOFF(x1, L_ht_code_7702_deleg)
    mov     x2, #23
    bl      L_ht_deploy_acct
    ADR_PAGE(x0, L_ht_addr_c)
    ADD_PAGEOFF(x0, L_ht_addr_c)
    ADR_PAGE(x1, L_ht_code_7702_impl)
    ADD_PAGEOFF(x1, L_ht_code_7702_impl)
    mov     x2, #13
    bl      L_ht_deploy_acct
    add     x0, sp, #(48 + EVM_CS_ADDR)
    ADR_PAGE(x1, L_ht_addr_a)
    ADD_PAGEOFF(x1, L_ht_addr_a)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x2, L_ht_code_7702_caller)
    ADD_PAGEOFF(x2, L_ht_code_7702_caller)
    mov     x3, #17
    stp     x2, x3, [sp, #(48 + EVM_CS_CODE_PTR)]
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #208
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lmse_fail
    ldr     x2, [sp, #(208 + EVM_CRES_STATUS)]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lmse_fail
    ldrb    w2, [x20, #31]
    cmp     w2, #0x77
    b.ne    .Lmse_fail
    /* Verify slot 1 of B0 == 0x77 and slot 1 of C0 == 0! */
    add     x0, sp, #272
    mov     x1, #1
    bl      SYM(mako_u256_from_u64)
    mov     x0, x21
    ADR_PAGE(x1, L_ht_addr_b)
    ADD_PAGEOFF(x1, L_ht_addr_b)
    add     x2, sp, #272
    add     x3, sp, #304
    add     x4, sp, #336
    bl      SYM(mako_evm_state_sload)
    ldr     x2, [sp, #304]
    cmp     x2, #0x77
    b.ne    .Lmse_fail
    mov     x0, x21
    ADR_PAGE(x1, L_ht_addr_c)
    ADD_PAGEOFF(x1, L_ht_addr_c)
    add     x2, sp, #272
    add     x3, sp, #304
    add     x4, sp, #336
    bl      SYM(mako_evm_state_sload)
    add     x0, sp, #304
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lmse_fail

    /* === Scenario 8: Live CALL to BN254 ECADD (0x06) from EVM bytecode (G1+G1=2*G1)! === */
    bl      L_ht_reset_host
    mov     x19, x0
    ADR_PAGE(x2, L_ht_code_call_ecadd)
    ADD_PAGEOFF(x2, L_ht_code_call_ecadd)
    mov     x3, #39
    stp     x2, x3, [sp, #(48 + EVM_CS_CODE_PTR)]
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #208
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lmse_fail
    ldr     x2, [sp, #(208 + EVM_CRES_STATUS)]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lmse_fail
    ldr     x2, [sp, #(208 + EVM_CRES_OUT_LEN)]
    cmp     x2, #64
    b.ne    .Lmse_fail
    /* Compare 64-byte EVM return against direct mako_bn254_ecadd_precompile(G1, G1)! */
    add     x0, sp, #272
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    mov     w2, #1
    strb    w2, [sp, #(272 + 31)]
    strb    w2, [sp, #(272 + 95)]
    mov     w2, #2
    strb    w2, [sp, #(272 + 63)]
    strb    w2, [sp, #(272 + 127)]
    add     x0, x20, #64
    add     x1, sp, #272
    mov     x2, #128
    bl      SYM(mako_bn254_ecadd_precompile)
    cbnz    x0, .Lmse_fail
    mov     x0, x20
    add     x1, x20, #64
    mov     x2, #64
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lmse_fail

    mov     x0, #0
    b       .Lmse_done
.Lmse_fail:
    mov     x0, #1
.Lmse_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_test_evm_multicontract_security_e2e
