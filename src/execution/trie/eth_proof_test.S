/* Native AArch64 E2E + tamper-rejection + fuzz tests for EIP-1186 eth_getProof bundles. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"
#include "../db/db.inc"

#define EP_TEST_ACCS     32
#define EP_TEST_SLOTS    128
#define EP_TEST_NODES    512
#define EP_TEST_MAX_P    64
#define EP_TEST_ARENA    16384

SECTION_BSS
.p2align 4
L_ep_db:         .space DB_STATE_SIZE
L_ep_accs:       .space (EP_TEST_ACCS * DB_ACC_SIZE)
L_ep_slots:      .space (EP_TEST_SLOTS * DB_SLOT_SIZE)
L_ep_codes:      .space (16 * DB_CODE_SIZE)
L_ep_cbuf:       .space 4096
L_ep_tslot:      .space (16 * DB_TS_SIZE)
L_ep_jents:      .space (32 * DB_JRN_SIZE)

L_ep_scr:        .space DB_SR_SIZE
L_ep_ampt:       .space MPT_SIZE
L_ep_anodes:     .space (EP_TEST_NODES * MPT_NODE_SIZE)
L_ep_smpt:       .space MPT_SIZE
L_ep_snodes:     .space (EP_TEST_NODES * MPT_NODE_SIZE)

L_ep_ap:         .space EP_ACC_SIZE
L_ep_ap_slices:  .space (EP_TEST_MAX_P * SLICE_SIZE)
L_ep_ap_arena:   .space EP_TEST_ARENA

L_ep_sps:        .space (4 * EP_STOR_SIZE)
L_ep_sp_slices:  .space (4 * EP_TEST_MAX_P * SLICE_SIZE)
L_ep_sp_arenas:  .space (4 * EP_TEST_ARENA)

SECTION_RODATA
L_ep_addr_a:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa
    .byte 0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05
L_ep_addr_b:
    .byte 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x11,0x22,0x33,0x44
    .byte 0x55,0x66,0x77,0x88,0x99,0x00,0x10,0x20,0x30,0x40
L_ep_addr_c:
    .byte 0xde,0xad,0xbe,0xef,0x00,0x11,0x22,0x33,0x44,0x55
    .byte 0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
L_ep_code_a:
    .byte 0x60,0x2a,0x60,0x00,0x55,0x00
L_ep_bad_zero_rlp:
    .byte 0x80
L_ep_bad_trail_rlp:
    .byte 0x05, 0x00

.text
/* Helper: reset StateDB and scratch MPT handles, returns db in x0, scr in x1. */
FN_LOCAL .Lep_init_env
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    ADR_PAGE(x19, L_ep_db)
    ADD_PAGEOFF(x19, L_ep_db)
    mov     x0, x19
    bl      SYM(mako_db_init)

    mov     x0, x19
    ADR_PAGE(x1, L_ep_accs)
    ADD_PAGEOFF(x1, L_ep_accs)
    mov     x2, #EP_TEST_ACCS
    ADR_PAGE(x3, L_ep_slots)
    ADD_PAGEOFF(x3, L_ep_slots)
    mov     x4, #EP_TEST_SLOTS
    ADR_PAGE(x5, L_ep_tslot)
    ADD_PAGEOFF(x5, L_ep_tslot)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)

    mov     x0, x19
    ADR_PAGE(x1, L_ep_codes)
    ADD_PAGEOFF(x1, L_ep_codes)
    mov     x2, #16
    ADR_PAGE(x3, L_ep_cbuf)
    ADD_PAGEOFF(x3, L_ep_cbuf)
    mov     x4, #4096
    ADR_PAGE(x5, L_ep_jents)
    ADD_PAGEOFF(x5, L_ep_jents)
    mov     x6, #32
    bl      SYM(mako_db_bind_code_journal)

    ADR_PAGE(x20, L_ep_scr)
    ADD_PAGEOFF(x20, L_ep_scr)
    ADR_PAGE(x9, L_ep_ampt)
    ADD_PAGEOFF(x9, L_ep_ampt)
    ADR_PAGE(x10, L_ep_anodes)
    ADD_PAGEOFF(x10, L_ep_anodes)
    stp     x9, x10, [x20, #DB_SR_ACCT_MPT]
    mov     x11, #EP_TEST_NODES
    str     x11, [x20, #DB_SR_ACCT_MAX]
    ADR_PAGE(x9, L_ep_smpt)
    ADD_PAGEOFF(x9, L_ep_smpt)
    ADR_PAGE(x10, L_ep_snodes)
    ADD_PAGEOFF(x10, L_ep_snodes)
    stp     x9, x10, [x20, #DB_SR_STOR_MPT]
    str     x11, [x20, #DB_SR_STOR_MAX]

    /* Wire proof buffers for L_ep_ap and L_ep_sps[0..3]. */
    ADR_PAGE(x21, L_ep_ap)
    ADD_PAGEOFF(x21, L_ep_ap)
    ADR_PAGE(x9, L_ep_ap_slices)
    ADD_PAGEOFF(x9, L_ep_ap_slices)
    mov     x10, #EP_TEST_MAX_P
    stp     x9, x10, [x21, #EP_ACC_PNODES]
    ADR_PAGE(x9, L_ep_ap_arena)
    ADD_PAGEOFF(x9, L_ep_ap_arena)
    mov     x10, #EP_TEST_ARENA
    stp     x9, x10, [x21, #EP_ACC_ARENA]

    mov     x11, #0
.Lep_wire_sp:
    cmp     x11, #4
    b.hs    .Lep_init_done
    ADR_PAGE(x12, L_ep_sps)
    ADD_PAGEOFF(x12, L_ep_sps)
    add     x12, x12, x11, lsl #EP_STOR_SHIFT
    ADR_PAGE(x9, L_ep_sp_slices)
    ADD_PAGEOFF(x9, L_ep_sp_slices)
    mov     x13, #(EP_TEST_MAX_P * SLICE_SIZE)
    madd    x9, x11, x13, x9
    mov     x10, #EP_TEST_MAX_P
    stp     x9, x10, [x12, #EP_STOR_PNODES]
    ADR_PAGE(x9, L_ep_sp_arenas)
    ADD_PAGEOFF(x9, L_ep_sp_arenas)
    mov     x13, #EP_TEST_ARENA
    madd    x9, x11, x13, x9
    mov     x10, #EP_TEST_ARENA
    stp     x9, x10, [x12, #EP_STOR_ARENA]
    add     x11, x11, #1
    b       .Lep_wire_sp
.Lep_init_done:
    mov     x0, x19
    mov     x1, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Test 1: Full EIP-1186 account + 4-slot storage proof (3 inclusion + 1 exclusion),
 * non-existent account exclusion proof, and cryptographic tamper rejection! */
FN_BEGIN mako_test_trie_eth_proof_e2e
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: state_root[32]; [sp,#96..#127]: u256_k; [sp,#128..#159]: u256_v;
     * [sp,#160..#191]: tmp_hash[32] */

    bl      .Lep_init_env
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* scr */

    /* Create Contract A: nonce=7, balance=1000, code=L_ep_code_a (6B), 3 storage slots. */
    mov     x0, x19
    ADR_PAGE(x1, L_ep_addr_a)
    ADD_PAGEOFF(x1, L_ep_addr_a)
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Lepe_fail
    mov     x21, x0                  /* idx_a */
    ADR_PAGE(x9, L_ep_accs)
    ADD_PAGEOFF(x9, L_ep_accs)
    add     x9, x9, x21, lsl #DB_ACC_SHIFT
    mov     x10, #7
    str     x10, [x9, #DB_ACC_NONCE]
    mov     x10, #1000
    str     x10, [x9, #DB_ACC_BALANCE]

    mov     x0, x19
    ADR_PAGE(x1, L_ep_addr_a)
    ADD_PAGEOFF(x1, L_ep_addr_a)
    ADR_PAGE(x2, L_ep_code_a)
    ADD_PAGEOFF(x2, L_ep_code_a)
    mov     x3, #6
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lepe_fail

    /* Set 3 storage slots on A: (1->0x1111), (2->0x2222), (42->0x4242). */
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    mov     x9, #1
    str     x9, [sp, #96]
    mov     x9, #0x1111
    str     x9, [sp, #128]
    mov     x0, x19
    ADR_PAGE(x1, L_ep_addr_a)
    ADD_PAGEOFF(x1, L_ep_addr_a)
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lepe_fail

    mov     x9, #2
    str     x9, [sp, #96]
    mov     x9, #0x2222
    str     x9, [sp, #128]
    mov     x0, x19
    ADR_PAGE(x1, L_ep_addr_a)
    ADD_PAGEOFF(x1, L_ep_addr_a)
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lepe_fail

    mov     x9, #42
    str     x9, [sp, #96]
    mov     x9, #0x4242
    str     x9, [sp, #128]
    mov     x0, x19
    ADR_PAGE(x1, L_ep_addr_a)
    ADD_PAGEOFF(x1, L_ep_addr_a)
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lepe_fail

    /* Create EOA B: nonce=2, balance=5000. */
    mov     x0, x19
    ADR_PAGE(x1, L_ep_addr_b)
    ADD_PAGEOFF(x1, L_ep_addr_b)
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Lepe_fail
    ADR_PAGE(x9, L_ep_accs)
    ADD_PAGEOFF(x9, L_ep_accs)
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    mov     x10, #2
    str     x10, [x9, #DB_ACC_NONCE]
    mov     x10, #5000
    str     x10, [x9, #DB_ACC_BALANCE]

    /* Compute state_root -> leaves L_ep_ampt populated with full account trie! */
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lepe_fail

    /* Rebuild Contract A's storage trie in L_ep_smpt so we can generate storage proofs. */
    mov     x0, x19
    ADR_PAGE(x1, L_ep_addr_a)
    ADD_PAGEOFF(x1, L_ep_addr_a)
    add     x2, sp, #160
    ADR_PAGE(x3, L_ep_smpt)
    ADD_PAGEOFF(x3, L_ep_smpt)
    ADR_PAGE(x4, L_ep_snodes)
    ADD_PAGEOFF(x4, L_ep_snodes)
    mov     x5, #EP_TEST_NODES
    bl      SYM(mako_db_compute_storage_root)
    cbnz    x0, .Lepe_fail

    /* Populate request: ap.address = A, slots = {1, 2, 42, 99 (absent)}. */
    ADR_PAGE(x22, L_ep_ap)
    ADD_PAGEOFF(x22, L_ep_ap)
    mov     x0, x22
    ADR_PAGE(x1, L_ep_addr_a)
    ADD_PAGEOFF(x1, L_ep_addr_a)
    mov     x2, #20
    bl      SYM(mako_trie_memcpy)

    ADR_PAGE(x23, L_ep_sps)
    ADD_PAGEOFF(x23, L_ep_sps)
    /* Zero all 4 keys first, then set low limb to 1, 2, 42, 99. */
    mov     x9, #0
.Lepe_zkeys:
    cmp     x9, #4
    b.hs    .Lepe_skeys
    add     x10, x23, x9, lsl #EP_STOR_SHIFT
    stp     xzr, xzr, [x10, #EP_STOR_KEY]
    stp     xzr, xzr, [x10, #(EP_STOR_KEY + 16)]
    add     x9, x9, #1
    b       .Lepe_zkeys
.Lepe_skeys:
    mov     x9, #1
    str     x9, [x23, #(0 * EP_STOR_SIZE + EP_STOR_KEY)]
    mov     x9, #2
    str     x9, [x23, #(1 * EP_STOR_SIZE + EP_STOR_KEY)]
    mov     x9, #42
    str     x9, [x23, #(2 * EP_STOR_SIZE + EP_STOR_KEY)]
    mov     x9, #99
    str     x9, [x23, #(3 * EP_STOR_SIZE + EP_STOR_KEY)]

    /* Generate full EIP-1186 bundle for A + 4 storage keys! */
    ADR_PAGE(x0, L_ep_ampt)
    ADD_PAGEOFF(x0, L_ep_ampt)
    ADR_PAGE(x1, L_ep_smpt)
    ADD_PAGEOFF(x1, L_ep_smpt)
    mov     x2, x22
    mov     x3, x23
    mov     x4, #4
    bl      SYM(mako_trie_gen_eth_proof)
    cbnz    x0, .Lepe_fail

    /* Verify full EIP-1186 bundle against state_root! */
    add     x0, sp, #64
    mov     x1, x22
    mov     x2, x23
    mov     x3, #4
    bl      SYM(mako_trie_verify_eth_proof)
    cbnz    x0, .Lepe_fail

    /* Check decoded account fields: exists=1, nonce=7, balance=1000, shash==[sp+160]. */
    ldr     x9, [x22, #EP_ACC_EXISTS]
    cmp     x9, #1
    b.ne    .Lepe_fail
    ldr     x9, [x22, #EP_ACC_NONCE]
    cmp     x9, #7
    b.ne    .Lepe_fail
    ldr     x9, [x22, #EP_ACC_BALANCE]
    cmp     x9, #1000
    b.ne    .Lepe_fail
    add     x0, x22, #EP_ACC_SHASH
    add     x1, sp, #160
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lepe_fail

    /* Check 3 present storage slots + 1 absent slot (key 99 -> exists=0, val=0). */
    ldr     x9, [x23, #(0 * EP_STOR_SIZE + EP_STOR_EXISTS)]
    cmp     x9, #1
    b.ne    .Lepe_fail
    ldr     x9, [x23, #(0 * EP_STOR_SIZE + EP_STOR_VAL)]
    mov     x10, #0x1111
    cmp     x9, x10
    b.ne    .Lepe_fail
    ldr     x9, [x23, #(1 * EP_STOR_SIZE + EP_STOR_VAL)]
    mov     x10, #0x2222
    cmp     x9, x10
    b.ne    .Lepe_fail
    ldr     x9, [x23, #(2 * EP_STOR_SIZE + EP_STOR_VAL)]
    mov     x10, #0x4242
    cmp     x9, x10
    b.ne    .Lepe_fail
    ldr     x9, [x23, #(3 * EP_STOR_SIZE + EP_STOR_EXISTS)]
    cbnz    x9, .Lepe_fail
    ldr     x9, [x23, #(3 * EP_STOR_SIZE + EP_STOR_VAL)]
    cbnz    x9, .Lepe_fail

    /* Tamper test 1: flip 1 bit in state_root -> MUST fail! */
    ldrb    w9, [sp, #64]
    eor     w9, w9, #1
    strb    w9, [sp, #64]
    add     x0, sp, #64
    mov     x1, x22
    mov     x2, x23
    mov     x3, #4
    bl      SYM(mako_trie_verify_eth_proof)
    tbz     x0, #63, .Lepe_fail
    ldrb    w9, [sp, #64]
    eor     w9, w9, #1
    strb    w9, [sp, #64]

    /* Tamper test 2: flip 1 bit in storage proof 0 arena -> MUST fail! */
    ldr     x24, [x23, #EP_STOR_ARENA]
    ldrb    w9, [x24]
    eor     w9, w9, #0x80
    strb    w9, [x24]
    add     x0, sp, #64
    mov     x1, x22
    mov     x2, x23
    mov     x3, #4
    bl      SYM(mako_trie_verify_eth_proof)
    tbz     x0, #63, .Lepe_fail
    ldrb    w9, [x24]
    eor     w9, w9, #0x80
    strb    w9, [x24]

    /* Tamper test 3: explicit 0x80 zero storage value & trailing garbage MUST be rejected! */
    ADR_PAGE(x0, L_ep_bad_zero_rlp)
    ADD_PAGEOFF(x0, L_ep_bad_zero_rlp)
    mov     x1, #1
    add     x2, sp, #128
    bl      SYM(mako_trie_decode_storage_val)
    tbz     x0, #63, .Lepe_fail

    ADR_PAGE(x0, L_ep_bad_trail_rlp)
    ADD_PAGEOFF(x0, L_ep_bad_trail_rlp)
    mov     x1, #2
    add     x2, sp, #128
    bl      SYM(mako_trie_decode_storage_val)
    tbz     x0, #63, .Lepe_fail

    /* Non-existent address C exclusion proof + empty storage trie exclusion! */
    mov     x0, x22
    ADR_PAGE(x1, L_ep_addr_c)
    ADD_PAGEOFF(x1, L_ep_addr_c)
    mov     x2, #20
    bl      SYM(mako_trie_memcpy)

    ADR_PAGE(x0, L_ep_smpt)
    ADD_PAGEOFF(x0, L_ep_smpt)
    ADR_PAGE(x1, L_ep_snodes)
    ADD_PAGEOFF(x1, L_ep_snodes)
    mov     x2, #EP_TEST_NODES
    bl      SYM(mako_mpt_init)

    ADR_PAGE(x0, L_ep_ampt)
    ADD_PAGEOFF(x0, L_ep_ampt)
    ADR_PAGE(x1, L_ep_smpt)
    ADD_PAGEOFF(x1, L_ep_smpt)
    mov     x2, x22
    mov     x3, x23
    mov     x4, #2
    bl      SYM(mako_trie_gen_eth_proof)
    cbnz    x0, .Lepe_fail

    add     x0, sp, #64
    mov     x1, x22
    mov     x2, x23
    mov     x3, #2
    bl      SYM(mako_trie_verify_eth_proof)
    cbnz    x0, .Lepe_fail
    ldr     x9, [x22, #EP_ACC_EXISTS]
    cbnz    x9, .Lepe_fail
    ldr     x9, [x22, #EP_ACC_NONCE]
    cbnz    x9, .Lepe_fail
    add     x0, sp, #160
    bl      SYM(mako_trie_empty_root)
    add     x0, x22, #EP_ACC_SHASH
    add     x1, sp, #160
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Lepe_fail

    mov     x0, #0
    b       .Lepe_ret
.Lepe_fail:
    mov     x0, #1
.Lepe_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_trie_eth_proof_e2e

/* Test 2: Seeded fuzz across 12 random accounts + 3 slots each verifying EIP-1186 bundles! */
FN_BEGIN mako_test_trie_eth_proof_fuzz
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#111]: prng[4]; [sp,#112..#135]: addr[20]; [sp,#144..#175]: state_root[32];
     * [sp,#176..#207]: tmp_u256[32] */

    bl      .Lep_init_env
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* scr */

    add     x0, sp, #80
    movz    x1, #0x1186
    movk    x1, #0xbeef, lsl #16
    bl      SYM(mako_prng_seed)

    /* Insert 12 random accounts with deterministic addresses & 1 storage slot each. */
    mov     x21, #0
.Lepf_pop:
    cmp     x21, #12
    b.hs    .Lepf_root
    stp     xzr, xzr, [sp, #112]
    str     wzr, [sp, #128]
    add     x9, x21, #0x10
    strb    w9, [sp, #112]
    strb    w9, [sp, #131]
    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Lepf_fail
    mov     x22, x0
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    ADR_PAGE(x9, L_ep_accs)
    ADD_PAGEOFF(x9, L_ep_accs)
    add     x9, x9, x22, lsl #DB_ACC_SHIFT
    and     x10, x0, #0xff
    add     x10, x10, #1             /* non-zero nonce so never EIP-161 pruned */
    str     x10, [x9, #DB_ACC_NONCE]
    lsr     x10, x0, #8
    and     x10, x10, #0xffff
    str     x10, [x9, #DB_ACC_BALANCE]
    /* Store slot k=x21+1 -> val=(x21+1)*0x101. */
    stp     xzr, xzr, [sp, #176]
    stp     xzr, xzr, [sp, #192]
    add     x10, x21, #1
    str     x10, [sp, #176]
    lsl     x11, x10, #8
    add     x11, x11, x10
    ADR_PAGE(x23, L_ep_sps)
    ADD_PAGEOFF(x23, L_ep_sps)
    stp     xzr, xzr, [x23, #EP_STOR_VAL]
    stp     xzr, xzr, [x23, #(EP_STOR_VAL + 16)]
    str     x11, [x23, #EP_STOR_VAL]
    mov     x0, x19
    add     x1, sp, #112
    add     x2, sp, #176
    add     x3, x23, #EP_STOR_VAL
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lepf_fail
    add     x21, x21, #1
    b       .Lepf_pop

.Lepf_root:
    mov     x0, x19
    add     x1, sp, #144
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lepf_fail

    /* Generate & verify EIP-1186 proof for all 12 accounts (present slot + absent slot). */
    ADR_PAGE(x22, L_ep_ap)
    ADD_PAGEOFF(x22, L_ep_ap)
    ADR_PAGE(x23, L_ep_sps)
    ADD_PAGEOFF(x23, L_ep_sps)
    mov     x21, #0
.Lepf_chk:
    cmp     x21, #12
    b.hs    .Lepf_ok
    stp     xzr, xzr, [sp, #112]
    str     wzr, [sp, #128]
    add     x9, x21, #0x10
    strb    w9, [sp, #112]
    strb    w9, [sp, #131]

    mov     x0, x22
    add     x1, sp, #112
    mov     x2, #20
    bl      SYM(mako_trie_memcpy)

    mov     x0, x19
    add     x1, sp, #112
    add     x2, sp, #176
    ADR_PAGE(x3, L_ep_smpt)
    ADD_PAGEOFF(x3, L_ep_smpt)
    ADR_PAGE(x4, L_ep_snodes)
    ADD_PAGEOFF(x4, L_ep_snodes)
    mov     x5, #EP_TEST_NODES
    bl      SYM(mako_db_compute_storage_root)
    cbnz    x0, .Lepf_fail

    /* Slot 0 = present (x21+1), Slot 1 = absent (x21+100). */
    stp     xzr, xzr, [x23, #EP_STOR_KEY]
    stp     xzr, xzr, [x23, #(EP_STOR_KEY + 16)]
    add     x10, x21, #1
    str     x10, [x23, #EP_STOR_KEY]
    add     x24, x23, #EP_STOR_SIZE
    stp     xzr, xzr, [x24, #EP_STOR_KEY]
    stp     xzr, xzr, [x24, #(EP_STOR_KEY + 16)]
    add     x10, x21, #100
    str     x10, [x24, #EP_STOR_KEY]

    ADR_PAGE(x0, L_ep_ampt)
    ADD_PAGEOFF(x0, L_ep_ampt)
    ADR_PAGE(x1, L_ep_smpt)
    ADD_PAGEOFF(x1, L_ep_smpt)
    mov     x2, x22
    mov     x3, x23
    mov     x4, #2
    bl      SYM(mako_trie_gen_eth_proof)
    cbnz    x0, .Lepf_fail

    add     x0, sp, #144
    mov     x1, x22
    mov     x2, x23
    mov     x3, #2
    bl      SYM(mako_trie_verify_eth_proof)
    cbnz    x0, .Lepf_fail

    /* Confirm verified slot 0 value == (x21+1)*0x101 and slot 1 excluded. */
    ldr     x9, [x23, #EP_STOR_EXISTS]
    cmp     x9, #1
    b.ne    .Lepf_fail
    add     x10, x21, #1
    lsl     x11, x10, #8
    add     x11, x11, x10
    ldr     x9, [x23, #EP_STOR_VAL]
    cmp     x9, x11
    b.ne    .Lepf_fail
    ldr     x9, [x24, #EP_STOR_EXISTS]
    cbnz    x9, .Lepf_fail

    add     x21, x21, #1
    b       .Lepf_chk

.Lepf_ok:
    mov     x0, #0
    b       .Lepf_ret
.Lepf_fail:
    mov     x0, #1
.Lepf_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_test_trie_eth_proof_fuzz
