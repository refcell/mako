/* Unit, vector, differential, and fuzz tests for deduplicated MPT MultiProof (multiproof.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"
#include "../db/db.inc"

.text

/* Helper: load 64-bit address of a BSS symbol */
.macro LOAD_SYM reg, sym
    adrp    \reg, \sym@PAGE
    add     \reg, \reg, \sym@PAGEOFF
.endm

/* Helper: deterministic 20B address from index w0 into [x1] */
L_mp_make_addr:
    stp     xzr, xzr, [x1, #0]
    str     wzr, [x1, #16]
    mov     w2, #0xA0
    strb    w2, [x1, #0]
    strb    w0, [x1, #19]
    add     w2, w0, #0x31
    strb    w2, [x1, #1]
    ret

/* Helper: deterministic 32B slot key from index w0 into [x1] */
L_mp_make_slot:
    stp     xzr, xzr, [x1, #0]
    stp     xzr, xzr, [x1, #16]
    strb    w0, [x1, #31]
    mov     w2, #0x55
    strb    w2, [x1, #0]
    ret

/* Helper: zero 32B U256 and write u64 x0 to low word [x1] */
L_mp_u256_u64:
    stp     x0, xzr, [x1, #0]
    stp     xzr, xzr, [x1, #16]
    ret

/* Helper: setup fresh StateDB + scratch in BSS */
L_mp_setup_db:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    LOAD_SYM x0, g_mp_db
    bl      SYM(mako_db_init)
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_accs
    mov     x2, #32
    LOAD_SYM x3, g_mp_slots
    mov     x4, #128
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_db_bind_tables)
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_codes
    mov     x2, #16
    LOAD_SYM x3, g_mp_codebuf
    mov     x4, #4096
    LOAD_SYM x5, g_mp_jrn
    mov     x6, #256
    bl      SYM(mako_db_bind_code_journal)
    /* Populate MakoStateRootScratch */
    LOAD_SYM x9, g_mp_scr
    LOAD_SYM x10, g_mp_ampt
    LOAD_SYM x11, g_mp_anodes
    mov     x12, #256
    str     x10, [x9, #DB_SR_ACCT_MPT]
    str     x11, [x9, #DB_SR_ACCT_NODES]
    str     x12, [x9, #DB_SR_ACCT_MAX]
    LOAD_SYM x10, g_mp_smpt
    LOAD_SYM x11, g_mp_snodes
    mov     x12, #256
    str     x10, [x9, #DB_SR_STOR_MPT]
    str     x11, [x9, #DB_SR_STOR_NODES]
    str     x12, [x9, #DB_SR_STOR_MAX]
    ldp     x29, x30, [sp], #16
    ret

/* ==============================================================================================
 * Test 1: End-to-end MultiProof unit, vector, deduplication, minimality, negative & state tests
 * ============================================================================================== */
FN_BEGIN mako_test_trie_multiproof_e2e
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]: scratch 32B root/key */

    /* ---- 1. Empty trie MultiProof ---- */
    LOAD_SYM x0, g_mp_ampt
    LOAD_SYM x1, g_mp_anodes
    mov     x2, #256
    bl      SYM(mako_mpt_init)

    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_nodes1
    mov     x2, #256
    LOAD_SYM x3, g_mp_arena1
    mov     x4, #32768
    bl      SYM(mako_trie_mp_init)

    /* Reject zero-len insert & oversized key */
    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_valbuf
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_trie_mp_insert)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lmpte_fail

    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_ampt
    LOAD_SYM x2, g_mp_valbuf
    mov     x3, #33
    bl      SYM(mako_trie_mp_gen_key)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lmpte_fail

    /* Empty trie root + verify exclusion + extract single == 0 */
    LOAD_SYM x0, g_mp_ampt
    add     x1, sp, #80
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lmpte_fail

    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_ampt
    LOAD_SYM x2, g_mp_keys
    mov     x3, #32
    mov     x4, #32
    mov     x5, #2
    bl      SYM(mako_trie_mp_gen_batch)
    cbnz    x0, .Lmpte_fail                   /* 0 nodes emitted for empty trie */

    LOAD_SYM x0, g_mp_mp1
    add     x1, sp, #80
    LOAD_SYM x2, g_mp_keys
    mov     x3, #32
    LOAD_SYM x4, g_mp_valbuf
    mov     x5, #256
    bl      SYM(mako_trie_mp_verify_key)
    cbnz    x0, .Lmpte_fail                   /* 0 = exclusion proven */

    LOAD_SYM x0, g_mp_mp1
    add     x1, sp, #80
    LOAD_SYM x2, g_mp_keys
    mov     x3, #32
    LOAD_SYM x4, g_mp_slices
    mov     x5, #64
    bl      SYM(mako_trie_mp_extract_single)
    cbnz    x0, .Lmpte_fail

    /* ---- 2. Raw MPT deduplicated MultiProof (shared prefixes + absent keys) ---- */
    /* Insert 8 keys with shared prefix byte 0xAB so they share upper branch/ext nodes. */
    mov     x19, #0
    LOAD_SYM x20, g_mp_keys
.Lmpte_ins_raw:
    cmp     x19, #8
    b.hs    .Lmpte_raw_gen
    add     x21, x20, x19, lsl #5             /* key_i = g_mp_keys + i*32 */
    stp     xzr, xzr, [x21, #0]
    stp     xzr, xzr, [x21, #16]
    mov     w9, #0xAB
    strb    w9, [x21, #0]
    lsr     x10, x19, #2                      /* 2 subtrees under nibble 0/1 */
    strb    w10, [x21, #1]
    strb    w19, [x21, #2]
    mov     w9, #0xCD
    strb    w9, [x21, #31]
    /* Value = 40B deterministic bytes (forces hashed leaves >= 32B too). */
    LOAD_SYM x22, g_mp_valbuf
    mov     x11, #0
.Lmpte_vfill:
    cmp     x11, #40
    b.hs    .Lmpte_vdone
    add     x12, x19, x11
    strb    w12, [x22, x11]
    add     x11, x11, #1
    b       .Lmpte_vfill
.Lmpte_vdone:
    LOAD_SYM x0, g_mp_ampt
    mov     x1, x21
    mov     x2, #32
    mov     x3, x22
    mov     x4, #40
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lmpte_fail
    add     x19, x19, #1
    b       .Lmpte_ins_raw

.Lmpte_raw_gen:
    /* Also prepare 2 absent keys at index 8 and 9 */
    add     x21, x20, #(8 * 32)
    stp     xzr, xzr, [x21, #0]
    stp     xzr, xzr, [x21, #16]
    mov     w9, #0xAB
    strb    w9, [x21, #0]
    mov     w9, #0x09
    strb    w9, [x21, #2]
    add     x21, x20, #(9 * 32)
    stp     xzr, xzr, [x21, #0]
    stp     xzr, xzr, [x21, #16]
    mov     w9, #0xEE
    strb    w9, [x21, #0]

    LOAD_SYM x0, g_mp_ampt
    add     x1, sp, #80
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lmpte_fail

    /* Generate batch multiproof for all 10 keys (8 present + 2 absent) */
    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_ampt
    LOAD_SYM x2, g_mp_keys
    mov     x3, #32
    mov     x4, #32
    mov     x5, #10
    bl      SYM(mako_trie_mp_gen_batch)
    tbnz    x0, #63, .Lmpte_fail
    mov     x23, x0                           /* unique_len */
    cbz     x23, .Lmpte_fail

    /* Must have deduplicated shared ancestors (dup_hits >= 9 since root hit 9+ times) */
    LOAD_SYM x9, g_mp_mp1
    ldr     x10, [x9, #MP_DUP_HITS]
    cmp     x10, #9
    b.lo    .Lmpte_fail

    /* Export to Slice[] and re-import into zero-copy mp2 (arena = NULL) */
    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_slices
    mov     x2, #256
    bl      SYM(mako_trie_mp_to_slices)
    cmp     x0, x23
    b.ne    .Lmpte_fail

    /* Bounds check on too-small slice buffer */
    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_slices
    mov     x2, #1
    bl      SYM(mako_trie_mp_to_slices)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lmpte_fail

    LOAD_SYM x0, g_mp_mp2
    LOAD_SYM x1, g_mp_nodes2
    mov     x2, #256
    mov     x3, #0                            /* zero-copy: arena = NULL */
    mov     x4, #0
    bl      SYM(mako_trie_mp_init)

    LOAD_SYM x0, g_mp_mp2
    LOAD_SYM x1, g_mp_slices
    mov     x2, x23
    bl      SYM(mako_trie_mp_from_slices)
    cmp     x0, x23
    b.ne    .Lmpte_fail

    /* Clear used bits, verify all 10 keys against mp2, and extract single EIP-1186 proofs! */
    LOAD_SYM x0, g_mp_mp2
    bl      SYM(mako_trie_mp_clear_used)

    mov     x19, #0
.Lmpte_ver_raw:
    cmp     x19, #10
    b.hs    .Lmpte_raw_min
    add     x21, x20, x19, lsl #5
    LOAD_SYM x0, g_mp_mp2
    add     x1, sp, #80
    mov     x2, x21
    mov     x3, #32
    LOAD_SYM x4, g_mp_valbuf
    mov     x5, #256
    bl      SYM(mako_trie_mp_verify_key)
    cmp     x19, #8
    b.hs    .Lmpte_chk_excl
    /* Present key: must return 40 bytes with byte[0] == i, byte[39] == i + 39 */
    cmp     x0, #40
    b.ne    .Lmpte_fail
    LOAD_SYM x22, g_mp_valbuf
    ldrb    w9, [x22, #0]
    cmp     x9, x19
    b.ne    .Lmpte_fail
    ldrb    w9, [x22, #39]
    add     x10, x19, #39
    cmp     x9, x10
    b.ne    .Lmpte_fail
    b       .Lmpte_chk_extract
.Lmpte_chk_excl:
    cbnz    x0, .Lmpte_fail
.Lmpte_chk_extract:
    /* Extract single-key proof from mp2 and verify with mako_trie_verify_proof! */
    LOAD_SYM x0, g_mp_mp2
    add     x1, sp, #80
    mov     x2, x21
    mov     x3, #32
    LOAD_SYM x4, g_mp_single
    mov     x5, #64
    bl      SYM(mako_trie_mp_extract_single)
    tbnz    x0, #63, .Lmpte_fail
    mov     x24, x0
    add     x0, sp, #80
    mov     x1, x21
    mov     x2, #32
    LOAD_SYM x3, g_mp_single
    mov     x4, x24
    LOAD_SYM x5, g_mp_valbuf
    mov     x6, #256
    bl      SYM(mako_trie_verify_proof)
    cmp     x19, #8
    b.hs    .Lmpte_chk_ex_single
    cmp     x0, #40
    b.ne    .Lmpte_fail
    b       .Lmpte_ver_next
.Lmpte_chk_ex_single:
    cbnz    x0, .Lmpte_fail
.Lmpte_ver_next:
    add     x19, x19, #1
    b       .Lmpte_ver_raw

.Lmpte_raw_min:
    /* Witness minimality: every node in mp2 MUST have been touched (used == len). */
    LOAD_SYM x0, g_mp_mp2
    bl      SYM(mako_trie_mp_count_used)
    cmp     x0, x23
    b.ne    .Lmpte_fail

    /* Negative: tamper 1 bit of root -> MAKO_ERR_NOT_FOUND */
    ldrb    w9, [sp, #80]
    eor     w9, w9, #1
    strb    w9, [sp, #80]
    LOAD_SYM x0, g_mp_mp2
    add     x1, sp, #80
    LOAD_SYM x2, g_mp_keys
    mov     x3, #32
    LOAD_SYM x4, g_mp_valbuf
    mov     x5, #256
    bl      SYM(mako_trie_mp_verify_key)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lmpte_fail
    /* Restore root */
    ldrb    w9, [sp, #80]
    eor     w9, w9, #1
    strb    w9, [sp, #80]

    /* Negative: truncated witness (drop last node) -> MAKO_ERR_NOT_FOUND on key 7 */
    LOAD_SYM x9, g_mp_mp2
    sub     x10, x23, #1
    str     x10, [x9, #MP_LEN]
    LOAD_SYM x0, g_mp_mp2
    add     x1, sp, #80
    LOAD_SYM x2, g_mp_keys
    add     x2, x2, #(7 * 32)
    mov     x3, #32
    LOAD_SYM x4, g_mp_valbuf
    mov     x5, #256
    bl      SYM(mako_trie_mp_verify_key)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lmpte_fail

    /* Negative: tiny cap -> MAKO_ERR_FULL; tiny arena -> MAKO_ERR_BOUNDS */
    LOAD_SYM x0, g_mp_mp2
    LOAD_SYM x1, g_mp_nodes2
    mov     x2, #1
    LOAD_SYM x3, g_mp_arena2
    mov     x4, #8
    bl      SYM(mako_trie_mp_init)
    LOAD_SYM x0, g_mp_mp2
    LOAD_SYM x1, g_mp_valbuf
    mov     x2, #16
    mov     x3, #0
    bl      SYM(mako_trie_mp_insert)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lmpte_fail

    LOAD_SYM x0, g_mp_mp2
    LOAD_SYM x1, g_mp_nodes2
    mov     x2, #0
    LOAD_SYM x3, g_mp_arena2
    mov     x4, #1024
    bl      SYM(mako_trie_mp_init)
    LOAD_SYM x0, g_mp_mp2
    LOAD_SYM x1, g_mp_valbuf
    mov     x2, #16
    mov     x3, #0
    bl      SYM(mako_trie_mp_insert)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lmpte_fail

    /* ---- 3. Multi-account + Multi-slot Ethereum State MultiProof (unified & split) ---- */
    bl      L_mp_setup_db

    /* Account 0: EOA nonce=7, balance=1000 */
    mov     w0, #1
    LOAD_SYM x1, g_mp_taddr
    bl      L_mp_make_addr
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    mov     x2, #7
    bl      SYM(mako_db_set_nonce)
    cbnz    x0, .Lmpte_fail
    mov     x0, #1000
    LOAD_SYM x1, g_mp_tu256
    bl      L_mp_u256_u64
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    LOAD_SYM x2, g_mp_tu256
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Lmpte_fail

    /* Account 1: contract nonce=1, balance=500, 4 storage slots (0..3) */
    mov     w0, #2
    LOAD_SYM x1, g_mp_taddr
    bl      L_mp_make_addr
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    mov     x2, #1
    bl      SYM(mako_db_set_nonce)
    cbnz    x0, .Lmpte_fail
    mov     x0, #500
    LOAD_SYM x1, g_mp_tu256
    bl      L_mp_u256_u64
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    LOAD_SYM x2, g_mp_tu256
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Lmpte_fail

    mov     x19, #0
.Lmpte_s1_loop:
    cmp     x19, #4
    b.hs    .Lmpte_acc2
    mov     w0, w19
    LOAD_SYM x1, g_mp_tslot
    bl      L_mp_make_slot
    add     x0, x19, #101                     /* val = 101, 102, 103, 104 */
    LOAD_SYM x1, g_mp_tu256
    bl      L_mp_u256_u64
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    LOAD_SYM x2, g_mp_tslot
    LOAD_SYM x3, g_mp_tu256
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lmpte_fail
    add     x19, x19, #1
    b       .Lmpte_s1_loop

.Lmpte_acc2:
    /* Account 2: contract nonce=3, 2 storage slots (10, 11) */
    mov     w0, #3
    LOAD_SYM x1, g_mp_taddr
    bl      L_mp_make_addr
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    mov     x2, #3
    bl      SYM(mako_db_set_nonce)
    cbnz    x0, .Lmpte_fail
    mov     w0, #10
    LOAD_SYM x1, g_mp_tslot
    bl      L_mp_make_slot
    mov     x0, #777
    LOAD_SYM x1, g_mp_tu256
    bl      L_mp_u256_u64
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    LOAD_SYM x2, g_mp_tslot
    LOAD_SYM x3, g_mp_tu256
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lmpte_fail

    mov     w0, #11
    LOAD_SYM x1, g_mp_tslot
    bl      L_mp_make_slot
    mov     x0, #888
    LOAD_SYM x1, g_mp_tu256
    bl      L_mp_u256_u64
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    LOAD_SYM x2, g_mp_tslot
    LOAD_SYM x3, g_mp_tu256
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lmpte_fail

    /* Build 4 targets:
     *   tgt[0]: addr 1 (EOA), 1 absent slot (99)
     *   tgt[1]: addr 2 (contract), 3 slots: 0 (101), 2 (103), 55 (absent)
     *   tgt[2]: addr 3 (contract), 2 slots: 10 (777), 11 (888)
     *   tgt[3]: addr 9 (non-existent), 1 absent slot (0)
     * Total slots = 7. */
    LOAD_SYM x20, g_mp_tgts
    LOAD_SYM x21, g_mp_tslotbuf
    /* Slot buffer layout: [0]=99, [1]=0, [2]=2, [3]=55, [4]=10, [5]=11, [6]=0 */
    mov     w0, #99
    add     x1, x21, #(0 * 32)
    bl      L_mp_make_slot
    mov     w0, #0
    add     x1, x21, #(1 * 32)
    bl      L_mp_make_slot
    mov     w0, #2
    add     x1, x21, #(2 * 32)
    bl      L_mp_make_slot
    mov     w0, #55
    add     x1, x21, #(3 * 32)
    bl      L_mp_make_slot
    mov     w0, #10
    add     x1, x21, #(4 * 32)
    bl      L_mp_make_slot
    mov     w0, #11
    add     x1, x21, #(5 * 32)
    bl      L_mp_make_slot
    mov     w0, #0
    add     x1, x21, #(6 * 32)
    bl      L_mp_make_slot

    /* tgt[0] */
    mov     w0, #1
    add     x1, x20, #(0 * MP_TGT_SIZE)
    bl      L_mp_make_addr
    mov     w9, #1
    str     w9, [x20, #(0 * MP_TGT_SIZE + MP_TGT_SLOTS_LEN)]
    add     x9, x21, #(0 * 32)
    str     x9, [x20, #(0 * MP_TGT_SIZE + MP_TGT_SLOTS_PTR)]
    /* tgt[1] */
    mov     w0, #2
    add     x1, x20, #(1 * MP_TGT_SIZE)
    bl      L_mp_make_addr
    mov     w9, #3
    str     w9, [x20, #(1 * MP_TGT_SIZE + MP_TGT_SLOTS_LEN)]
    add     x9, x21, #(1 * 32)
    str     x9, [x20, #(1 * MP_TGT_SIZE + MP_TGT_SLOTS_PTR)]
    /* tgt[2] */
    mov     w0, #3
    add     x1, x20, #(2 * MP_TGT_SIZE)
    bl      L_mp_make_addr
    mov     w9, #2
    str     w9, [x20, #(2 * MP_TGT_SIZE + MP_TGT_SLOTS_LEN)]
    add     x9, x21, #(4 * 32)
    str     x9, [x20, #(2 * MP_TGT_SIZE + MP_TGT_SLOTS_PTR)]
    /* tgt[3] */
    mov     w0, #9
    add     x1, x20, #(3 * MP_TGT_SIZE)
    bl      L_mp_make_addr
    mov     w9, #1
    str     w9, [x20, #(3 * MP_TGT_SIZE + MP_TGT_SLOTS_LEN)]
    add     x9, x21, #(6 * 32)
    str     x9, [x20, #(3 * MP_TGT_SIZE + MP_TGT_SLOTS_PTR)]

    /* 3a. Unified MultiProof (acct_mp == stor_mp == g_mp_mp1) */
    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_nodes1
    mov     x2, #256
    LOAD_SYM x3, g_mp_arena1
    mov     x4, #32768
    bl      SYM(mako_trie_mp_init)

    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_mp1
    LOAD_SYM x2, g_mp_db
    LOAD_SYM x3, g_mp_tgts
    mov     x4, #4
    LOAD_SYM x5, g_mp_scr
    add     x6, sp, #80                       /* state_root */
    bl      SYM(mako_trie_mp_gen_state)
    cbnz    x0, .Lmpte_fail

    LOAD_SYM x0, g_mp_mp1
    bl      SYM(mako_trie_mp_clear_used)

    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_mp1
    add     x2, sp, #80
    LOAD_SYM x3, g_mp_tgts
    mov     x4, #4
    LOAD_SYM x5, g_mp_ares
    LOAD_SYM x6, g_mp_ovals
    LOAD_SYM x7, g_mp_oex
    bl      SYM(mako_trie_mp_verify_state)
    cmp     x0, #7
    b.ne    .Lmpte_fail

    /* Check witness minimality on unified proof! */
    LOAD_SYM x0, g_mp_mp1
    bl      SYM(mako_trie_mp_count_used)
    LOAD_SYM x9, g_mp_mp1
    ldr     x10, [x9, #MP_LEN]
    cmp     x0, x10
    b.ne    .Lmpte_fail

    /* Verify decoded accounts & slots */
    LOAD_SYM x22, g_mp_ares
    LOAD_SYM x23, g_mp_ovals
    LOAD_SYM x24, g_mp_oex
    /* acc[0]: exists=1, nonce=7, balance=1000, slot_off=0, slot_cnt=1 */
    ldr     x9, [x22, #(0 * MP_ARES_SIZE + MP_ARES_EXISTS)]
    cmp     x9, #1
    b.ne    .Lmpte_fail
    ldr     x9, [x22, #(0 * MP_ARES_SIZE + MP_ARES_NONCE)]
    cmp     x9, #7
    b.ne    .Lmpte_fail
    ldr     x9, [x22, #(0 * MP_ARES_SIZE + MP_ARES_BALANCE)]
    cmp     x9, #1000
    b.ne    .Lmpte_fail
    ldr     x9, [x24, #(0 * 8)]
    cbnz    x9, .Lmpte_fail                   /* slot 99 on EOA -> absent */

    /* acc[1]: exists=1, nonce=1, balance=500, slot_off=1, slot_cnt=3 */
    ldr     x9, [x22, #(1 * MP_ARES_SIZE + MP_ARES_NONCE)]
    cmp     x9, #1
    b.ne    .Lmpte_fail
    ldr     x9, [x22, #(1 * MP_ARES_SIZE + MP_ARES_SLOT_OFF)]
    cmp     x9, #1
    b.ne    .Lmpte_fail
    ldr     x9, [x24, #(1 * 8)]
    cmp     x9, #1
    b.ne    .Lmpte_fail
    ldr     x9, [x23, #(1 * 32)]
    cmp     x9, #101
    b.ne    .Lmpte_fail
    ldr     x9, [x24, #(2 * 8)]
    cmp     x9, #1
    b.ne    .Lmpte_fail
    ldr     x9, [x23, #(2 * 32)]
    cmp     x9, #103
    b.ne    .Lmpte_fail
    ldr     x9, [x24, #(3 * 8)]
    cbnz    x9, .Lmpte_fail                   /* slot 55 absent */
    ldr     x9, [x23, #(3 * 32)]
    cbnz    x9, .Lmpte_fail

    /* acc[2]: exists=1, nonce=3, slots 777 & 888 */
    ldr     x9, [x22, #(2 * MP_ARES_SIZE + MP_ARES_NONCE)]
    cmp     x9, #3
    b.ne    .Lmpte_fail
    ldr     x9, [x23, #(4 * 32)]
    cmp     x9, #777
    b.ne    .Lmpte_fail
    ldr     x9, [x23, #(5 * 32)]
    cmp     x9, #888
    b.ne    .Lmpte_fail

    /* acc[3]: exists=0, nonce=0, slot 0 absent */
    ldr     x9, [x22, #(3 * MP_ARES_SIZE + MP_ARES_EXISTS)]
    cbnz    x9, .Lmpte_fail
    ldr     x9, [x24, #(6 * 8)]
    cbnz    x9, .Lmpte_fail

    /* 3b. Split MultiProof (acct_mp = mp1, stor_mp = mp2) */
    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_nodes1
    mov     x2, #256
    LOAD_SYM x3, g_mp_arena1
    mov     x4, #32768
    bl      SYM(mako_trie_mp_init)
    LOAD_SYM x0, g_mp_mp2
    LOAD_SYM x1, g_mp_nodes2
    mov     x2, #256
    LOAD_SYM x3, g_mp_arena2
    mov     x4, #32768
    bl      SYM(mako_trie_mp_init)

    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_mp2
    LOAD_SYM x2, g_mp_db
    LOAD_SYM x3, g_mp_tgts
    mov     x4, #4
    LOAD_SYM x5, g_mp_scr
    add     x6, sp, #80
    bl      SYM(mako_trie_mp_gen_state)
    cbnz    x0, .Lmpte_fail

    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_mp2
    add     x2, sp, #80
    LOAD_SYM x3, g_mp_tgts
    mov     x4, #4
    LOAD_SYM x5, g_mp_ares
    LOAD_SYM x6, g_mp_ovals
    LOAD_SYM x7, g_mp_oex
    bl      SYM(mako_trie_mp_verify_state)
    cmp     x0, #7
    b.ne    .Lmpte_fail

    /* Both split sub-proofs must be minimal (count_used == len) */
    LOAD_SYM x0, g_mp_mp1
    bl      SYM(mako_trie_mp_count_used)
    LOAD_SYM x9, g_mp_mp1
    ldr     x10, [x9, #MP_LEN]
    cmp     x0, x10
    b.ne    .Lmpte_fail
    LOAD_SYM x0, g_mp_mp2
    bl      SYM(mako_trie_mp_count_used)
    LOAD_SYM x9, g_mp_mp2
    ldr     x10, [x9, #MP_LEN]
    cmp     x0, x10
    b.ne    .Lmpte_fail

    mov     x0, #0
    b       .Lmpte_ret
.Lmpte_fail:
    mov     x0, #1
.Lmpte_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_trie_multiproof_e2e

/* ==============================================================================================
 * Test 2: Deterministic PRNG-seeded MultiProof differential & Slice round-trip fuzz (10 worlds)
 * ============================================================================================== */
FN_BEGIN mako_test_trie_multiproof_fuzz
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96]: prng_state; [sp,#112..#143]: state_root[32] */
    movz    x9, #0x4D50, lsl #16
    movk    x9, #0xF022
    str     x9, [sp, #96]

    mov     x19, #0                           /* round = 0..9 */
.Lmpf_round:
    cmp     x19, #10
    b.hs    .Lmpf_pass
    bl      L_mp_setup_db

    /* Populate 6 random accounts (addr ids 0..5) with random nonces/balances & 4 slots each */
    mov     x20, #0
.Lmpf_pop_acc:
    cmp     x20, #6
    b.hs    .Lmpf_build_tgts
    mov     w0, w20
    LOAD_SYM x1, g_mp_taddr
    bl      L_mp_make_addr
    /* Skip 1 account randomly to test absent accounts too */
    add     x0, sp, #96
    bl      SYM(mako_prng_next)
    and     x9, x0, #3
    cbz     x9, .Lmpf_pop_next                /* ~25% absent */
    add     x0, sp, #96
    bl      SYM(mako_prng_next)
    and     x2, x0, #0xFF
    add     x2, x2, #1                        /* nonce >= 1 so never EIP-161 empty */
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    bl      SYM(mako_db_set_nonce)
    cbnz    x0, .Lmpf_fail

    add     x0, sp, #96
    bl      SYM(mako_prng_next)
    and     x0, x0, #0xFFFF
    LOAD_SYM x1, g_mp_tu256
    bl      L_mp_u256_u64
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    LOAD_SYM x2, g_mp_tu256
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Lmpf_fail

    /* 4 random storage slots (ids 0..3; ~30% zeroed/omitted) */
    mov     x21, #0
.Lmpf_pop_slot:
    cmp     x21, #4
    b.hs    .Lmpf_pop_next
    add     x0, sp, #96
    bl      SYM(mako_prng_next)
    and     x9, x0, #3
    cbz     x9, .Lmpf_pop_snext               /* skip -> absent slot */
    mov     w0, w21
    LOAD_SYM x1, g_mp_tslot
    bl      L_mp_make_slot
    add     x0, sp, #96
    bl      SYM(mako_prng_next)
    and     x0, x0, #0xFFFF
    add     x0, x0, #1                        /* non-zero value */
    LOAD_SYM x1, g_mp_tu256
    bl      L_mp_u256_u64
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    LOAD_SYM x2, g_mp_tslot
    LOAD_SYM x3, g_mp_tu256
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lmpf_fail
.Lmpf_pop_snext:
    add     x21, x21, #1
    b       .Lmpf_pop_slot
.Lmpf_pop_next:
    add     x20, x20, #1
    b       .Lmpf_pop_acc

.Lmpf_build_tgts:
    /* Build 6 targets (ids 0..5), each querying slots 0..3 (total 24 slots). */
    LOAD_SYM x22, g_mp_tgts
    LOAD_SYM x23, g_mp_tslotbuf
    mov     x20, #0
.Lmpf_tloop:
    cmp     x20, #6
    b.hs    .Lmpf_gen
    mov     w0, w20
    add     x1, x22, x20, lsl #MP_TGT_SHIFT
    bl      L_mp_make_addr
    mov     w9, #4
    add     x10, x22, x20, lsl #MP_TGT_SHIFT
    str     w9, [x10, #MP_TGT_SLOTS_LEN]
    lsl     x11, x20, #7                      /* 4 * 32 = 128B per target */
    add     x12, x23, x11
    str     x12, [x10, #MP_TGT_SLOTS_PTR]
    mov     x21, #0
.Lmpf_tsl:
    cmp     x21, #4
    b.hs    .Lmpf_tnext
    mov     w0, w21
    add     x1, x12, x21, lsl #5
    bl      L_mp_make_slot
    add     x21, x21, #1
    b       .Lmpf_tsl
.Lmpf_tnext:
    add     x20, x20, #1
    b       .Lmpf_tloop

.Lmpf_gen:
    /* Generate unified MultiProof */
    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_nodes1
    mov     x2, #256
    LOAD_SYM x3, g_mp_arena1
    mov     x4, #32768
    bl      SYM(mako_trie_mp_init)

    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_mp1
    LOAD_SYM x2, g_mp_db
    LOAD_SYM x3, g_mp_tgts
    mov     x4, #6
    LOAD_SYM x5, g_mp_scr
    add     x6, sp, #112
    bl      SYM(mako_trie_mp_gen_state)
    cbnz    x0, .Lmpf_fail

    /* Round-trip through Slice[] into zero-copy mp2 */
    LOAD_SYM x0, g_mp_mp1
    LOAD_SYM x1, g_mp_slices
    mov     x2, #256
    bl      SYM(mako_trie_mp_to_slices)
    tbnz    x0, #63, .Lmpf_fail
    mov     x24, x0                           /* unique_nodes */

    LOAD_SYM x0, g_mp_mp2
    LOAD_SYM x1, g_mp_nodes2
    mov     x2, #256
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_trie_mp_init)
    LOAD_SYM x0, g_mp_mp2
    LOAD_SYM x1, g_mp_slices
    mov     x2, x24
    bl      SYM(mako_trie_mp_from_slices)
    cmp     x0, x24
    b.ne    .Lmpf_fail

    /* Verify entire multi-account + multi-slot state against state_root */
    LOAD_SYM x0, g_mp_mp2
    LOAD_SYM x1, g_mp_mp2
    add     x2, sp, #112
    LOAD_SYM x3, g_mp_tgts
    mov     x4, #6
    LOAD_SYM x5, g_mp_ares
    LOAD_SYM x6, g_mp_ovals
    LOAD_SYM x7, g_mp_oex
    bl      SYM(mako_trie_mp_verify_state)
    cmp     x0, #24
    b.ne    .Lmpf_fail

    /* Witness minimality: count_used == unique_nodes */
    LOAD_SYM x0, g_mp_mp2
    bl      SYM(mako_trie_mp_count_used)
    cmp     x0, x24
    b.ne    .Lmpf_fail

    /* Oracle differential check: compare every account & slot against StateDB + single-proof! */
    mov     x20, #0
    LOAD_SYM x25, g_mp_ares
    LOAD_SYM x26, g_mp_ovals
    LOAD_SYM x27, g_mp_oex
.Lmpf_chk_acc:
    cmp     x20, #6
    b.hs    .Lmpf_rnext
    mov     w0, w20
    LOAD_SYM x1, g_mp_taddr
    bl      L_mp_make_addr
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    bl      SYM(mako_db_find_account)
    add     x28, x25, x20, lsl #MP_ARES_SHIFT
    tbnz    x0, #63, .Lmpf_acc_absent
    LOAD_SYM x12, g_mp_accs
    add     x0, x12, x0, lsl #DB_ACC_SHIFT
    ldr     x10, [x0, #DB_ACC_NONCE]
    ldr     x9, [x28, #MP_ARES_NONCE]
    cmp     x10, x9
    b.ne    .Lmpf_fail
    ldr     x10, [x0, #DB_ACC_BALANCE]
    ldr     x11, [x28, #MP_ARES_BALANCE]
    cmp     x10, x11
    b.ne    .Lmpf_fail
    b       .Lmpf_acc_ext
.Lmpf_acc_absent:
    ldr     x9, [x28, #MP_ARES_EXISTS]
    cbnz    x9, .Lmpf_fail
.Lmpf_acc_ext:

    /* Extract single-key EIP-1186 account proof & cross-check with mako_trie_verify_proof */
    LOAD_SYM x0, g_mp_tslot                   /* reuse 32B scratch for addr_hash */
    LOAD_SYM x1, g_mp_taddr
    mov     x2, #20
    bl      SYM(mako_keccak256)
    LOAD_SYM x0, g_mp_mp2
    add     x1, sp, #112
    LOAD_SYM x2, g_mp_tslot
    mov     x3, #32
    LOAD_SYM x4, g_mp_single
    mov     x5, #64
    bl      SYM(mako_trie_mp_extract_single)
    tbnz    x0, #63, .Lmpf_fail
    mov     x21, x0
    add     x0, sp, #112
    LOAD_SYM x1, g_mp_tslot
    mov     x2, #32
    LOAD_SYM x3, g_mp_single
    mov     x4, x21
    LOAD_SYM x5, g_mp_valbuf
    mov     x6, #256
    bl      SYM(mako_trie_verify_proof)
    tbnz    x0, #63, .Lmpf_fail
    ldr     x9, [x28, #MP_ARES_EXISTS]
    cbz     x9, .Lmpf_chk_ex0
    cbz     x0, .Lmpf_fail
    b       .Lmpf_chk_slots
.Lmpf_chk_ex0:
    cbnz    x0, .Lmpf_fail

.Lmpf_chk_slots:
    mov     x21, #0
.Lmpf_sl_oracle:
    cmp     x21, #4
    b.hs    .Lmpf_chk_anext
    mov     w0, w21
    LOAD_SYM x1, g_mp_tslot
    bl      L_mp_make_slot
    LOAD_SYM x0, g_mp_db
    LOAD_SYM x1, g_mp_taddr
    LOAD_SYM x2, g_mp_tslot
    LOAD_SYM x3, g_mp_tu256
    bl      SYM(mako_db_sload)
    /* Global slot index = x20 * 4 + x21 */
    lsl     x9, x20, #2
    add     x9, x9, x21
    LOAD_SYM x10, g_mp_tu256
    ldr     x11, [x10]                        /* oracle val */
    add     x12, x26, x9, lsl #5
    ldr     x13, [x12]                        /* verified val */
    cmp     x11, x13
    b.ne    .Lmpf_fail
    ldr     x14, [x27, x9, lsl #3]            /* verified exists */
    cmp     x11, #0
    cset    x15, ne
    cmp     x14, x15
    b.ne    .Lmpf_fail
    add     x21, x21, #1
    b       .Lmpf_sl_oracle
.Lmpf_chk_anext:
    add     x20, x20, #1
    b       .Lmpf_chk_acc

.Lmpf_rnext:
    add     x19, x19, #1
    b       .Lmpf_round

.Lmpf_pass:
    mov     x0, #0
    b       .Lmpf_ret
.Lmpf_fail:
    mov     x0, #1
.Lmpf_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_trie_multiproof_fuzz

.bss
.balign 16
g_mp_db:       .space DB_STATE_SIZE
g_mp_accs:     .space (32 * DB_ACC_SIZE)
g_mp_slots:    .space (128 * DB_SLOT_SIZE)
g_mp_codes:    .space (16 * DB_CODE_SIZE)
g_mp_codebuf:  .space 4096
g_mp_jrn:      .space (256 * DB_JRN_SIZE)
g_mp_scr:      .space DB_SR_SIZE
g_mp_ampt:     .space MPT_SIZE
g_mp_anodes:   .space (256 * MPT_NODE_SIZE)
g_mp_smpt:     .space MPT_SIZE
g_mp_snodes:   .space (256 * MPT_NODE_SIZE)
g_mp_mp1:      .space MP_SIZE
g_mp_mp2:      .space MP_SIZE
g_mp_nodes1:   .space (256 * MP_NODE_SIZE)
g_mp_nodes2:   .space (256 * MP_NODE_SIZE)
g_mp_arena1:   .space 32768
g_mp_arena2:   .space 32768
g_mp_slices:   .space (256 * 16)
g_mp_single:   .space (64 * 16)
g_mp_keys:     .space (16 * 32)
g_mp_valbuf:   .space 256
g_mp_tgts:     .space (8 * MP_TGT_SIZE)
g_mp_tslotbuf: .space (32 * 32)
g_mp_ares:     .space (8 * MP_ARES_SIZE)
g_mp_ovals:    .space (32 * 32)
g_mp_oex:      .space (32 * 8)
g_mp_taddr:    .space 32
g_mp_tslot:    .space 32
g_mp_tu256:    .space 32
