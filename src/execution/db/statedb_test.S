/* Native AArch64 unit & seeded fuzz tests for static-arena StateDB (EIP-2929 / EIP-1153). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

SECTION_BSS
.p2align 4
L_sdb_hdr:      .space DB_STATE_SIZE
L_sdb_accs:     .space (32 * DB_ACC_SIZE)
L_sdb_slots:    .space (64 * DB_SLOT_SIZE)
L_sdb_ts:       .space (32 * DB_TS_SIZE)
L_sdb_codes:    .space (16 * DB_CODE_SIZE)
L_sdb_cbuf:     .space 4096
L_sdb_jrn:      .space (64 * DB_JRN_SIZE)

SECTION_RODATA
/* KECCAK_EMPTY = keccak256("") */
L_exp_keccak_empty:
    .byte 0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c
    .byte 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0
    .byte 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b
    .byte 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70

L_addr_alice:
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa
    .byte 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05
L_addr_bob:
    .byte 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33
    .byte 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x01, 0x02, 0x03

L_sample_code:
    .byte 0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3

FN_LOCAL .Lsdb_setup
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    ADR_PAGE(x19, L_sdb_hdr)
    ADD_PAGEOFF(x19, L_sdb_hdr)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, L_sdb_accs)
    ADD_PAGEOFF(x1, L_sdb_accs)
    mov     x2, #32
    ADR_PAGE(x3, L_sdb_slots)
    ADD_PAGEOFF(x3, L_sdb_slots)
    mov     x4, #64
    ADR_PAGE(x5, L_sdb_ts)
    ADD_PAGEOFF(x5, L_sdb_ts)
    mov     x6, #32
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, L_sdb_codes)
    ADD_PAGEOFF(x1, L_sdb_codes)
    mov     x2, #16
    ADR_PAGE(x3, L_sdb_cbuf)
    ADD_PAGEOFF(x3, L_sdb_cbuf)
    mov     x4, #4096
    ADR_PAGE(x5, L_sdb_jrn)
    ADD_PAGEOFF(x5, L_sdb_jrn)
    mov     x6, #64
    bl      SYM(mako_db_bind_code_journal)
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Test 1: Accounts, bytecode dedup, storage EIP-2929 warm/cold, EIP-1153 tstore & tx reset. */
FN_BEGIN mako_test_db_statedb_core
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63]: w1(32B), [sp,#64..#95]: w2(32B), [sp,#96..#127]: w3(32B), [sp,#128]: ptr */
    bl      .Lsdb_setup
    mov     x19, x0

    /* 1. Verify KECCAK_EMPTY matches real mako_keccak256("", 0) */
    add     x0, sp, #32
    bl      SYM(mako_db_empty_code_hash)
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #0
    bl      SYM(mako_keccak256)
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lsdb_fail

    /* 2. Account nonce & balance + EIP-2929 cold -> warm transition */
    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    mov     x2, #7
    bl      SYM(mako_db_set_nonce)
    cbnz    x0, .Lsdb_fail

    mov     x1, #1000
    stp     x1, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    add     x2, sp, #32
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Lsdb_fail

    /* First warm_account -> 0 (was cold); second -> 1 (already warm) */
    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    bl      SYM(mako_db_warm_account)
    cbnz    x0, .Lsdb_fail
    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    bl      SYM(mako_db_warm_account)
    cmp     x0, #1
    b.ne    .Lsdb_fail

    /* 3. Bytecode store + dedup + get_code */
    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    ADR_PAGE(x2, L_sample_code)
    ADD_PAGEOFF(x2, L_sample_code)
    mov     x3, #10
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lsdb_fail

    /* Store same bytecode again on Bob -> code_len_f must remain 1 (dedup!) */
    mov     x0, x19
    ADR_PAGE(x1, L_addr_bob)
    ADD_PAGEOFF(x1, L_addr_bob)
    ADR_PAGE(x2, L_sample_code)
    ADD_PAGEOFF(x2, L_sample_code)
    mov     x3, #10
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lsdb_fail
    ldr     x0, [x19, #DB_CODE_LEN_F]
    cmp     x0, #1
    b.ne    .Lsdb_fail

    /* Fetch bytecode by hash and verify length == 10 and first byte == 0x60 */
    add     x0, sp, #32
    ADR_PAGE(x1, L_sample_code)
    ADD_PAGEOFF(x1, L_sample_code)
    mov     x2, #10
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #128
    bl      SYM(mako_db_get_code)
    cmp     x0, #10
    b.ne    .Lsdb_fail
    ldr     x1, [sp, #128]
    ldrb    w2, [x1]
    cmp     w2, #0x60
    b.ne    .Lsdb_fail

    /* 4. Persistent storage SLOAD (cold=0 -> warm=1) + SSTORE */
    mov     x1, #42
    stp     x1, xzr, [sp, #32]       /* key = 42 */
    stp     xzr, xzr, [sp, #48]
    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    add     x2, sp, #32
    add     x3, sp, #64
    bl      SYM(mako_db_sload)
    cbnz    x0, .Lsdb_fail           /* cold */
    add     x0, sp, #64
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lsdb_fail

    mov     x1, #9999
    stp     x1, xzr, [sp, #96]       /* val = 9999 */
    stp     xzr, xzr, [sp, #112]
    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    add     x2, sp, #32
    add     x3, sp, #96
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lsdb_fail

    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    add     x2, sp, #32
    add     x3, sp, #64
    bl      SYM(mako_db_sload)
    cmp     x0, #1                   /* warm! */
    b.ne    .Lsdb_fail
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsdb_fail

    /* 5. EIP-1153 transient storage TSTORE -> TLOAD -> end_tx_reset clears TLOAD + warm! */
    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    add     x2, sp, #32
    add     x3, sp, #96
    bl      SYM(mako_db_tstore)
    cbnz    x0, .Lsdb_fail

    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    add     x2, sp, #32
    add     x3, sp, #64
    bl      SYM(mako_db_tload)
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsdb_fail

    /* End tx reset -> transient storage becomes 0 AND Alice account/slot become cold again! */
    mov     x0, x19
    bl      SYM(mako_db_end_tx_reset)

    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    add     x2, sp, #32
    add     x3, sp, #64
    bl      SYM(mako_db_tload)
    add     x0, sp, #64
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lsdb_fail

    /* Alice account must now be cold (0) again! */
    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    bl      SYM(mako_db_warm_account)
    cbnz    x0, .Lsdb_fail

    /* Persistent storage value 9999 MUST survive end_tx_reset, but return cold (0)! */
    mov     x0, x19
    ADR_PAGE(x1, L_addr_alice)
    ADD_PAGEOFF(x1, L_addr_alice)
    add     x2, sp, #32
    add     x3, sp, #64
    bl      SYM(mako_db_sload)
    cbnz    x0, .Lsdb_fail           /* cold again! */
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsdb_fail

    mov     x0, #0
    b       .Lsdb_ret
.Lsdb_fail:
    mov     x0, #1
.Lsdb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_test_db_statedb_core

/* Test 2: Seeded fuzz over 256 random SSTORE/SLOAD/TSTORE/TLOAD ops across 4 accounts x 8 slots. */
FN_BEGIN mako_test_db_statedb_fuzz
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: prng, [sp,#80..#99]: addr(20B), [sp,#112..#143]: key(32B),
     * [sp,#144..#175]: val(32B), [sp,#176]: scratch */
    add     x0, sp, #48
    movz    x1, #0x4442
    movk    x1, #0x5354, lsl #16
    bl      SYM(mako_prng_seed)

    bl      .Lsdb_setup
    mov     x19, x0

    mov     x20, #256
.Lsdbf_loop:
    cbz     x20, .Lsdbf_ok
    sub     x20, x20, #1

    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x21, x0

    /* Build deterministic addr (0..3) and slot key (0..7) */
    stp     xzr, xzr, [sp, #80]
    str     wzr, [sp, #96]
    and     x1, x21, #3
    strb    w1, [sp, #80]
    stp     xzr, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    lsr     x2, x21, #2
    and     x2, x2, #7
    str     x2, [sp, #112]

    /* Build random U256 val */
    stp     x21, x20, [sp, #144]
    eor     x3, x21, x20
    stp     x3, xzr, [sp, #160]

    /* SSTORE then SLOAD -> must return warm (1) and exact value! */
    mov     x0, x19
    add     x1, sp, #80
    add     x2, sp, #112
    add     x3, sp, #144
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lsdbf_fail

    /* Reuse [sp,#48..#79]? No, stack out at [sp,#80]? Save prng, use L_sdb_cbuf as temp out_val */
    ADR_PAGE(x22, L_sdb_cbuf)
    ADD_PAGEOFF(x22, L_sdb_cbuf)
    mov     x0, x19
    add     x1, sp, #80
    add     x2, sp, #112
    mov     x3, x22
    bl      SYM(mako_db_sload)
    cmp     x0, #1
    b.ne    .Lsdbf_fail
    mov     x0, x22
    add     x1, sp, #144
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsdbf_fail

    /* TSTORE then TLOAD -> must return exact value! */
    mov     x0, x19
    add     x1, sp, #80
    add     x2, sp, #112
    add     x3, sp, #144
    bl      SYM(mako_db_tstore)
    cbnz    x0, .Lsdbf_fail
    mov     x0, x19
    add     x1, sp, #80
    add     x2, sp, #112
    mov     x3, x22
    bl      SYM(mako_db_tload)
    mov     x0, x22
    add     x1, sp, #144
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lsdbf_fail
    b       .Lsdbf_loop

.Lsdbf_ok:
    mov     x0, #0
    b       .Lsdbf_ret
.Lsdbf_fail:
    mov     x0, #1
.Lsdbf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_db_statedb_fuzz
