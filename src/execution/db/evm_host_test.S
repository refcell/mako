/* End-to-end EVM bytecode -> journaled StateDB -> Ethereum Yellow Paper state_root tests! */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../trie/trie.inc"
#include "db.inc"
#include "../evm/evm_layout.inc"

#define EH_CAP 32

SECTION_BSS
.p2align 4
L_eh_db:        .space DB_STATE_SIZE
L_eh_accts:     .space (EH_CAP * DB_ACC_SIZE)
L_eh_slots:     .space (EH_CAP * DB_SLOT_SIZE)
L_eh_ts:        .space (EH_CAP * DB_TS_SIZE)
L_eh_codes:     .space (EH_CAP * DB_CODE_SIZE)
L_eh_cbuf:      .space 1024
L_eh_jrn:       .space (128 * DB_JRN_SIZE)
L_eh_hctx:      .space DB_HOST_SIZE
L_eh_hvt:       .space EVM_HVT_SIZE
L_eh_frame:     .space EVM_FRAME_SIZE
L_eh_stack:     .space EVM_STACK_BYTES
L_eh_mem:       .space 4096
L_eh_bmp:       .space 64
L_eh_env:       .space EVM_ENV_SIZE
L_eh_ampt:      .space MPT_SIZE
L_eh_anodes:    .space (64 * MPT_NODE_SIZE)
L_eh_smpt:      .space MPT_SIZE
L_eh_snodes:    .space (64 * MPT_NODE_SIZE)
L_eh_scr:       .space DB_SR_SIZE
L_eh_bhashes:   .space (256 * 32)

SECTION_RODATA
/* Contract 1: TSTORE(0,0x42)->TLOAD(0)->SSTORE(1,0x42)->SLOAD(1)->SELFBALANCE->ADD->LOG0->RETURN */
L_eh_code1:
    .byte 0x60, 0x42, 0x5F, 0x5D            /* PUSH1 0x42, PUSH0, TSTORE */
    .byte 0x5F, 0x5C, 0x60, 0x01, 0x55      /* PUSH0, TLOAD, PUSH1 1, SSTORE */
    .byte 0x60, 0x01, 0x54                  /* PUSH1 1, SLOAD -> 0x42 */
    .byte 0x47, 0x01                        /* SELFBALANCE(1000), ADD -> 1066 (0x42A) */
    .byte 0x5F, 0x52                        /* PUSH0, MSTORE */
    .byte 0x60, 0x20, 0x5F, 0xA0            /* PUSH1 32, PUSH0, LOG0 */
    .byte 0x60, 0x20, 0x5F, 0xF3            /* PUSH1 32, PUSH0, RETURN */
L_eh_code1_end:

/* Contract 2: mutates slot 1 to 0x99 and SELFDESTRUCTs to beneficiary 0xBB..BB! */
L_eh_code2:
    .byte 0x60, 0x99, 0x60, 0x01, 0x55      /* PUSH1 0x99, PUSH1 1, SSTORE */
    .byte 0x73                              /* PUSH20 benef (20 bytes of 0xBB) */
    .byte 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB
    .byte 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB
    .byte 0xFF                              /* SELFDESTRUCT */
L_eh_code2_end:

L_eh_addr_c:
    .byte 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA
    .byte 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA
L_eh_addr_b:
    .byte 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB
    .byte 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB
L_eh_addr_e:
    .byte 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC
    .byte 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC

/* End-to-end test: real EVM bytecode on journaled StateDB + state_root + snapshot revert! */
FN_BEGIN mako_test_db_evm_host_e2e
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#111]: root1, [sp,#112..#143]: root2, [sp,#144..#175]: root3,
     * [sp,#176..#207]: u256_tmp, [sp,#208]: is_cold */

    /* 1. Initialize StateDB, HostCtx, and EvmHostVtable */
    ADR_PAGE(x19, L_eh_db)
    ADD_PAGEOFF(x19, L_eh_db)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, L_eh_accts)
    ADD_PAGEOFF(x1, L_eh_accts)
    mov     x2, #EH_CAP
    ADR_PAGE(x3, L_eh_slots)
    ADD_PAGEOFF(x3, L_eh_slots)
    mov     x4, #EH_CAP
    ADR_PAGE(x5, L_eh_ts)
    ADD_PAGEOFF(x5, L_eh_ts)
    mov     x6, #EH_CAP
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, L_eh_codes)
    ADD_PAGEOFF(x1, L_eh_codes)
    mov     x2, #EH_CAP
    ADR_PAGE(x3, L_eh_cbuf)
    ADD_PAGEOFF(x3, L_eh_cbuf)
    mov     x4, #1024
    ADR_PAGE(x5, L_eh_jrn)
    ADD_PAGEOFF(x5, L_eh_jrn)
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)

    ADR_PAGE(x20, L_eh_scr)
    ADD_PAGEOFF(x20, L_eh_scr)
    ADR_PAGE(x9, L_eh_ampt)
    ADD_PAGEOFF(x9, L_eh_ampt)
    ADR_PAGE(x10, L_eh_anodes)
    ADD_PAGEOFF(x10, L_eh_anodes)
    stp     x9, x10, [x20, #DB_SR_ACCT_MPT]
    mov     x11, #64
    str     x11, [x20, #DB_SR_ACCT_MAX]
    ADR_PAGE(x9, L_eh_smpt)
    ADD_PAGEOFF(x9, L_eh_smpt)
    ADR_PAGE(x10, L_eh_snodes)
    ADD_PAGEOFF(x10, L_eh_snodes)
    stp     x9, x10, [x20, #DB_SR_STOR_MPT]
    str     x11, [x20, #DB_SR_STOR_MAX]

    /* Fund contract 0xAA..AA with balance = 1000 and deploy L_eh_code1 */
    mov     x25, #1
    mov     x9, #1000
    stp     x9, xzr, [sp, #176]
    stp     xzr, xzr, [sp, #192]
    mov     x0, x19
    ADR_PAGE(x1, L_eh_addr_c)
    ADD_PAGEOFF(x1, L_eh_addr_c)
    add     x2, sp, #176
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Leh_fail
    mov     x25, #2
    mov     x0, x19
    ADR_PAGE(x1, L_eh_addr_c)
    ADD_PAGEOFF(x1, L_eh_addr_c)
    ADR_PAGE(x2, L_eh_code1)
    ADD_PAGEOFF(x2, L_eh_code1)
    mov     x3, #(L_eh_code1_end - L_eh_code1)
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Leh_fail

    ADR_PAGE(x21, L_eh_hctx)
    ADD_PAGEOFF(x21, L_eh_hctx)
    mov     x0, x21
    mov     x1, x19
    ADR_PAGE(x2, L_eh_bhashes)
    ADD_PAGEOFF(x2, L_eh_bhashes)
    mov     x3, #100
    bl      SYM(mako_db_host_init)

    ADR_PAGE(x22, L_eh_hvt)
    ADD_PAGEOFF(x22, L_eh_hvt)
    mov     x0, x22
    bl      SYM(mako_db_host_fill_vtable)

    /* 2. Run Contract 1 through real mako_evm_run! */
    mov     x25, #3
    ADR_PAGE(x23, L_eh_frame)
    ADD_PAGEOFF(x23, L_eh_frame)
    mov     x0, x23
    ADR_PAGE(x1, L_eh_stack)
    ADD_PAGEOFF(x1, L_eh_stack)
    ADR_PAGE(x2, L_eh_mem)
    ADD_PAGEOFF(x2, L_eh_mem)
    mov     x3, #4096
    movz    x4, #0x86A0
    movk    x4, #0x0001, lsl #16     /* 100,000 gas */
    mov     x5, #EVM_SPEC_AZUL
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Leh_fail

    ADR_PAGE(x0, L_eh_code1)
    ADD_PAGEOFF(x0, L_eh_code1)
    mov     x1, #(L_eh_code1_end - L_eh_code1)
    ADR_PAGE(x2, L_eh_bmp)
    ADD_PAGEOFF(x2, L_eh_bmp)
    mov     x3, #64
    bl      SYM(mako_evm_analyze_jumpdests)

    ADR_PAGE(x9, L_eh_code1)
    ADD_PAGEOFF(x9, L_eh_code1)
    mov     x10, #(L_eh_code1_end - L_eh_code1)
    stp     x9, x10, [x23, #EVM_F_CODE_PTR]
    ADR_PAGE(x9, L_eh_bmp)
    ADD_PAGEOFF(x9, L_eh_bmp)
    str     x9, [x23, #EVM_F_JUMPDEST]
    ADR_PAGE(x9, L_eh_env)
    ADD_PAGEOFF(x9, L_eh_env)
    str     x9, [x23, #EVM_F_ENV_PTR]
    stp     x22, x21, [x23, #EVM_F_HOST_VT]
    add     x0, x23, #EVM_F_ADDRESS
    ADR_PAGE(x1, L_eh_addr_c)
    ADD_PAGEOFF(x1, L_eh_addr_c)
    bl      SYM(mako_db_copy20)

    mov     x25, #4
    mov     x0, x23
    mov     x1, #500
    bl      SYM(mako_evm_run)
    cbnz    x0, .Leh_fail
    mov     x25, #5
    ldr     x9, [x23, #EVM_F_STATUS]
    cmp     x9, #EVM_STATUS_RETURN
    b.ne    .Leh_fail
    mov     x25, #6
    ADR_PAGE(x9, L_eh_mem)
    ADD_PAGEOFF(x9, L_eh_mem)
    ldrb    w10, [x9, #30]
    ldrb    w11, [x9, #31]
    cmp     w10, #0x04
    b.ne    .Leh_fail
    cmp     w11, #0x2A
    b.ne    .Leh_fail
    mov     x25, #7
    ldr     x9, [x21, #DB_HOST_LOGS]
    cmp     x9, #1
    b.ne    .Leh_fail

    mov     x25, #8
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Leh_fail

    /* 3. Snapshot StateDB, run Contract 2 (SSTORE + SELFDESTRUCT -> 0xBB..BB) */
    mov     x0, x19
    bl      SYM(mako_db_snapshot)
    mov     x24, x0

    mov     x0, x23
    ADR_PAGE(x1, L_eh_stack)
    ADD_PAGEOFF(x1, L_eh_stack)
    ADR_PAGE(x2, L_eh_mem)
    ADD_PAGEOFF(x2, L_eh_mem)
    mov     x3, #4096
    movz    x4, #0x86A0
    movk    x4, #0x0001, lsl #16
    mov     x5, #EVM_SPEC_AZUL
    bl      SYM(mako_evm_frame_init)
    ADR_PAGE(x9, L_eh_code2)
    ADD_PAGEOFF(x9, L_eh_code2)
    mov     x10, #(L_eh_code2_end - L_eh_code2)
    stp     x9, x10, [x23, #EVM_F_CODE_PTR]
    ADR_PAGE(x9, L_eh_bmp)
    ADD_PAGEOFF(x9, L_eh_bmp)
    str     x9, [x23, #EVM_F_JUMPDEST]
    ADR_PAGE(x9, L_eh_env)
    ADD_PAGEOFF(x9, L_eh_env)
    str     x9, [x23, #EVM_F_ENV_PTR]
    stp     x22, x21, [x23, #EVM_F_HOST_VT]
    add     x0, x23, #EVM_F_ADDRESS
    ADR_PAGE(x1, L_eh_addr_c)
    ADD_PAGEOFF(x1, L_eh_addr_c)
    bl      SYM(mako_db_copy20)

    mov     x25, #9
    mov     x0, x23
    mov     x1, #500
    bl      SYM(mako_evm_run)
    cbnz    x0, .Leh_fail
    mov     x25, #10
    ldr     x9, [x23, #EVM_F_STATUS]
    cmp     x9, #EVM_STATUS_SELFDESTRUCT
    b.ne    .Leh_fail

    /* Verify beneficiary 0xBB..BB received 1000 wei via host_balance! */
    mov     x25, #11
    mov     x0, x21
    ADR_PAGE(x1, L_eh_addr_b)
    ADD_PAGEOFF(x1, L_eh_addr_b)
    add     x2, sp, #176
    add     x3, sp, #208
    bl      SYM(mako_db_host_balance)
    cbnz    x0, .Leh_fail
    mov     x25, #12
    ldr     x9, [sp, #176]
    cmp     x9, #1000
    b.ne    .Leh_fail

    mov     x25, #13
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Leh_fail
    mov     x25, #14
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_trie_eq32)
    cbnz    x0, .Leh_fail

    /* 4. Revert snapshot -> root3 MUST equal root1 bit-for-bit! */
    mov     x25, #15
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_db_revert)
    cbnz    x0, .Leh_fail
    mov     x25, #16
    mov     x0, x19
    add     x1, sp, #144
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Leh_fail
    mov     x25, #17
    add     x0, sp, #80
    add     x1, sp, #144
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Leh_fail

    mov     x0, #0
    b       .Leh_ret
.Leh_fail:
    mov     x0, x25
.Leh_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_test_db_evm_host_e2e

/* Unit test for extcodesize, EIP-1052 extcodehash, extcodecopy, account_load, blockhash, etc. */
FN_BEGIN mako_test_db_evm_host_callbacks
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#127]: EvmAccountInfo(80B), [sp,#128..#159]: buf32,
     * [sp,#160]: tmp_u64, [sp,#168]: is_cold */

    ADR_PAGE(x19, L_eh_db)
    ADD_PAGEOFF(x19, L_eh_db)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, L_eh_accts)
    ADD_PAGEOFF(x1, L_eh_accts)
    mov     x2, #EH_CAP
    ADR_PAGE(x3, L_eh_slots)
    ADD_PAGEOFF(x3, L_eh_slots)
    mov     x4, #EH_CAP
    ADR_PAGE(x5, L_eh_ts)
    ADD_PAGEOFF(x5, L_eh_ts)
    mov     x6, #EH_CAP
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, L_eh_codes)
    ADD_PAGEOFF(x1, L_eh_codes)
    mov     x2, #EH_CAP
    ADR_PAGE(x3, L_eh_cbuf)
    ADD_PAGEOFF(x3, L_eh_cbuf)
    mov     x4, #1024
    ADR_PAGE(x5, L_eh_jrn)
    ADD_PAGEOFF(x5, L_eh_jrn)
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)

    /* Seed blockhash ring slot 99 = 0x5A..5A, cur_block = 100 */
    ADR_PAGE(x20, L_eh_bhashes)
    ADD_PAGEOFF(x20, L_eh_bhashes)
    mov     x9, #(99 * 32)
    mov     x10, #0x5A
    strb    w10, [x20, x9]
    ADR_PAGE(x21, L_eh_hctx)
    ADD_PAGEOFF(x21, L_eh_hctx)
    mov     x0, x21
    mov     x1, x19
    mov     x2, x20
    mov     x3, #100
    bl      SYM(mako_db_host_init)

    /* Deploy L_eh_code1 on addr_c; leave addr_e empty */
    mov     x0, x19
    ADR_PAGE(x1, L_eh_addr_c)
    ADD_PAGEOFF(x1, L_eh_addr_c)
    ADR_PAGE(x2, L_eh_code1)
    ADD_PAGEOFF(x2, L_eh_code1)
    mov     x3, #(L_eh_code1_end - L_eh_code1)
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lehc_fail

    /* 1. extcodesize(addr_c) == len, first call cold(1), second call warm(0) */
    mov     x0, x21
    ADR_PAGE(x1, L_eh_addr_c)
    ADD_PAGEOFF(x1, L_eh_addr_c)
    add     x2, sp, #160
    add     x3, sp, #168
    bl      SYM(mako_db_host_extcodesize)
    cbnz    x0, .Lehc_fail
    ldr     x9, [sp, #160]
    cmp     x9, #(L_eh_code1_end - L_eh_code1)
    b.ne    .Lehc_fail
    ldr     x9, [sp, #168]
    cmp     x9, #1
    b.ne    .Lehc_fail

    mov     x0, x21
    ADR_PAGE(x1, L_eh_addr_c)
    ADD_PAGEOFF(x1, L_eh_addr_c)
    add     x2, sp, #160
    add     x3, sp, #168
    bl      SYM(mako_db_host_extcodesize)
    cbnz    x0, .Lehc_fail
    ldr     x9, [sp, #168]
    cbnz    x9, .Lehc_fail

    /* 2. EIP-1052: extcodehash(empty addr_e) == 32 zero bytes */
    mov     x0, x21
    ADR_PAGE(x1, L_eh_addr_e)
    ADD_PAGEOFF(x1, L_eh_addr_e)
    add     x2, sp, #128
    add     x3, sp, #168
    bl      SYM(mako_db_host_extcodehash)
    cbnz    x0, .Lehc_fail
    add     x0, sp, #128
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lehc_fail

    /* 3. extcodecopy(addr_c, off=1, sz=4) -> 0x42, 0x5F, 0x5D, 0x5F */
    mov     x0, x21
    ADR_PAGE(x1, L_eh_addr_c)
    ADD_PAGEOFF(x1, L_eh_addr_c)
    add     x2, sp, #128
    mov     x3, #1
    mov     x4, #4
    add     x5, sp, #168
    bl      SYM(mako_db_host_extcodecopy)
    cbnz    x0, .Lehc_fail
    ldrb    w9, [sp, #128]
    cmp     w9, #0x42
    b.ne    .Lehc_fail

    /* 4. account_load(addr_c) -> code_len matches, is_empty == 0 */
    mov     x0, x21
    ADR_PAGE(x1, L_eh_addr_c)
    ADD_PAGEOFF(x1, L_eh_addr_c)
    add     x2, sp, #48
    bl      SYM(mako_db_host_account_load)
    cbnz    x0, .Lehc_fail
    ldr     x9, [sp, #(48 + EVM_AI_CODE_LEN)]
    cmp     x9, #(L_eh_code1_end - L_eh_code1)
    b.ne    .Lehc_fail
    ldr     x9, [sp, #(48 + EVM_AI_IS_EMPTY)]
    cbnz    x9, .Lehc_fail

    /* 5. blockhash(99) -> 0x5A..., blockhash(100) -> 0 (out of window) */
    mov     x0, x21
    mov     x1, #99
    add     x2, sp, #128
    bl      SYM(mako_db_host_blockhash)
    cbnz    x0, .Lehc_fail
    ldrb    w9, [sp, #128]
    cmp     w9, #0x5A
    b.ne    .Lehc_fail
    mov     x0, x21
    mov     x1, #100
    add     x2, sp, #128
    bl      SYM(mako_db_host_blockhash)
    cbnz    x0, .Lehc_fail
    ldrb    w9, [sp, #128]
    cbnz    w9, .Lehc_fail

    /* 6. unsupported callback returns MAKO_ERR_UNSUPPORTED */
    mov     x0, x21
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_db_host_unsupported)
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.ne    .Lehc_fail

    mov     x0, #0
    b       .Lehc_ret
.Lehc_fail:
    mov     x0, #1
.Lehc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_db_evm_host_callbacks
