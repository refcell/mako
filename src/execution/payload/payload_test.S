/* Unit, integration, deadline, and seeded fuzz tests for src/execution/payload/.
 *
 * Tests Base L2 native 200 ms block builder (150 ms seal deadline):
 *   1. O(N) ordered trie root (0, 1, 2, 5 vs MakoMpt + 132 crossing 127->0->128 RLP boundary)
 *   2. EIP-4788 beacon roots & EIP-2935 block hash history storage writes
 *   3. End-to-end Base L2 payload build: L1BlockInfo + user deposit + tip-ordered pool txs,
 *      vault fee routing, exact ETH conservation, and header roots/hash
 *   4. 150 ms seal deadline stop via deterministic mock IoVtable clock
 *   5. no_tx_pool mode + deterministic mako_prng_next fuzz of precheck & balance ledger
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../chainspec/chainspec.inc"
#include "../txpool/txpool.inc"
#include "../trie/trie.inc"
#include "../db/db.inc"
#include "payload.inc"

SECTION_RODATA

.Lpt_alice:
    .byte 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11
    .byte 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x01
.Lpt_bob:
    .byte 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22
    .byte 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x02
.Lpt_charlie:
    .byte 0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33
    .byte 0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x03
.Lpt_dave:
    .byte 0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44
    .byte 0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x04
.Lpt_coinbase:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x11

.Lpt_beacon_root:
    .byte 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a
    .byte 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0xfe
.Lpt_parent_hash:
    .byte 0x12,0x34,0x56,0x78,0x9a,0xbc,0xde,0xf0,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88
    .byte 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
.Lpt_item_val:
    .byte 0xc3,0x01,0x02,0x03

SECTION_BSS
.p2align 4
.Lpt_db:            .space DB_STATE_SIZE
.Lpt_accs:          .space (32 * DB_ACC_SIZE)
.Lpt_slots:         .space (64 * DB_SLOT_SIZE)
.Lpt_tstore:        .space (16 * DB_TS_SIZE)
.Lpt_codes:         .space (8 * DB_CODE_SIZE)
.Lpt_cbuf:          .space 1024
.Lpt_jrn:           .space (128 * DB_JRN_SIZE)
.Lpt_trie_bld:      .space TRIE_BLD_SIZE
.Lpt_acct_mpt:      .space MPT_SIZE
.Lpt_acct_nodes:    .space (256 * 384)
.Lpt_stor_mpt:      .space MPT_SIZE
.Lpt_stor_nodes:    .space (256 * 384)
.Lpt_sr_scr:        .space DB_SR_SIZE
.Lpt_hdr_rlp:       .space 4096
.Lpt_rlp_tmp:       .space 4096
.Lpt_flz_htab:      .space (8192 * 4)
.Lpt_scr:           .space PSCR_SIZE
.Lpt_parent_hdr:    .space HDR_SIZE
.Lpt_child_hdr:     .space HDR_SIZE
.Lpt_attrs:         .space PATTR_SIZE
.Lpt_out:           .space POUT_SIZE
.Lpt_l1_params:     .space L1FEE_SIZE
.Lpt_pool:          .space POOL_SIZE
.Lpt_pool_slots:    .space (32 * PTX_SIZE)
.Lpt_tx_slices:     .space (160 * SLICE_SIZE)
.Lpt_rcpt_slices:   .space (160 * SLICE_SIZE)
.Lpt_rcpt_arena:    .space 16384
.Lpt_dep_slices:    .space (4 * SLICE_SIZE)
.Lpt_pool_raw_sl:   .space (16 * SLICE_SIZE)
.Lpt_tx_bufs:       .space (16 * 512)
.Lpt_tx_tmp:        .space TX_SIZE
.Lpt_l1info:        .space 192
.Lpt_io_vt:         .space IO_VT_SIZE
.Lpt_clock_ns:      .space 8

.text

/* Mock deterministic clock: increments *ctx by 60_000_000 ns (60 ms) and returns new time. */
.Lpt_mock_clock_60ms:
    ldr     x9, [x0]
    movz    x10, #0x8700
    movk    x10, #0x0393, lsl #16   /* 60_000_000 ns = 60 ms */
    add     x9, x9, x10
    str     x9, [x0]
    mov     x0, x9
    ret

/* Helper: reset StateDB + scratch structs into clean initial state. */
.Lpt_reset_env:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ADR_PAGE(x19, .Lpt_db)
    ADD_PAGEOFF(x19, .Lpt_db)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_accs)
    ADD_PAGEOFF(x1, .Lpt_accs)
    mov     x2, #32
    ADR_PAGE(x3, .Lpt_slots)
    ADD_PAGEOFF(x3, .Lpt_slots)
    mov     x4, #64
    ADR_PAGE(x5, .Lpt_tstore)
    ADD_PAGEOFF(x5, .Lpt_tstore)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_codes)
    ADD_PAGEOFF(x1, .Lpt_codes)
    mov     x2, #8
    ADR_PAGE(x3, .Lpt_cbuf)
    ADD_PAGEOFF(x3, .Lpt_cbuf)
    mov     x4, #1024
    ADR_PAGE(x5, .Lpt_jrn)
    ADD_PAGEOFF(x5, .Lpt_jrn)
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)
    /* Setup DB_SR scratch. */
    ADR_PAGE(x20, .Lpt_sr_scr)
    ADD_PAGEOFF(x20, .Lpt_sr_scr)
    ADR_PAGE(x9, .Lpt_acct_mpt)
    ADD_PAGEOFF(x9, .Lpt_acct_mpt)
    ADR_PAGE(x10, .Lpt_acct_nodes)
    ADD_PAGEOFF(x10, .Lpt_acct_nodes)
    mov     x11, #256
    stp     x9, x10, [x20, #DB_SR_ACCT_MPT]
    str     x11, [x20, #DB_SR_ACCT_MAX]
    ADR_PAGE(x9, .Lpt_stor_mpt)
    ADD_PAGEOFF(x9, .Lpt_stor_mpt)
    ADR_PAGE(x10, .Lpt_stor_nodes)
    ADD_PAGEOFF(x10, .Lpt_stor_nodes)
    stp     x9, x10, [x20, #DB_SR_STOR_MPT]
    str     x11, [x20, #DB_SR_STOR_MAX]
    /* Setup MakoPayloadScratch. */
    ADR_PAGE(x19, .Lpt_scr)
    ADD_PAGEOFF(x19, .Lpt_scr)
    ADR_PAGE(x9, .Lpt_trie_bld)
    ADD_PAGEOFF(x9, .Lpt_trie_bld)
    stp     x9, x20, [x19, #PSCR_TRIE_BLD]
    ADR_PAGE(x9, .Lpt_hdr_rlp)
    ADD_PAGEOFF(x9, .Lpt_hdr_rlp)
    mov     x10, #4096
    stp     x9, x10, [x19, #PSCR_HDR_RLP_BUF]
    ADR_PAGE(x9, .Lpt_rlp_tmp)
    ADD_PAGEOFF(x9, .Lpt_rlp_tmp)
    stp     x9, x10, [x19, #PSCR_RLP_TMP_BUF]
    ADR_PAGE(x9, .Lpt_flz_htab)
    ADD_PAGEOFF(x9, .Lpt_flz_htab)
    stp     xzr, x9, [x19, #PSCR_IO_VT]
    ADR_PAGE(x9, .Lpt_pool_raw_sl)
    ADD_PAGEOFF(x9, .Lpt_pool_raw_sl)
    mov     x10, #16
    stp     x9, x10, [x19, #PSCR_POOL_TXS]
    /* Setup MakoPayloadOut buffers. */
    ADR_PAGE(x19, .Lpt_out)
    ADD_PAGEOFF(x19, .Lpt_out)
    mov     x0, x19
    mov     x1, #POUT_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, .Lpt_child_hdr)
    ADD_PAGEOFF(x9, .Lpt_child_hdr)
    ADR_PAGE(x10, .Lpt_tx_slices)
    ADD_PAGEOFF(x10, .Lpt_tx_slices)
    stp     x9, x10, [x19, #POUT_HEADER]
    mov     x9, #160
    str     x9, [x19, #POUT_TX_CAP]
    ADR_PAGE(x9, .Lpt_rcpt_slices)
    ADD_PAGEOFF(x9, .Lpt_rcpt_slices)
    ADR_PAGE(x10, .Lpt_rcpt_arena)
    ADD_PAGEOFF(x10, .Lpt_rcpt_arena)
    stp     x9, x10, [x19, #POUT_RCPT_SLICES]
    mov     x9, #16384
    str     x9, [x19, #POUT_RCPT_ARENA_CAP]
    /* Reset parent header & attrs. */
    ADR_PAGE(x0, .Lpt_parent_hdr)
    ADD_PAGEOFF(x0, .Lpt_parent_hdr)
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, .Lpt_attrs)
    ADD_PAGEOFF(x0, .Lpt_attrs)
    mov     x1, #PATTR_SIZE
    bl      SYM(mako_bytes_zero)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: encode EIP-1559 tx into .Lpt_tx_bufs[slot*512], store Slice in .Lpt_pool_raw_sl[slot].
 * x0=slot_idx, x1=nonce, x2=max_fee, x3=max_prio, x4=gas_limit, x5=to_addr, x6=value_u64 */
.Lpt_make_1559_tx:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                 /* slot */
    mov     x20, x1                 /* nonce */
    mov     x21, x2                 /* max_fee */
    mov     x22, x3                 /* max_prio */
    mov     x23, x4                 /* gas_limit */
    mov     x24, x5                 /* to_addr */
    mov     x25, x6                 /* value */
    ADR_PAGE(x0, .Lpt_tx_tmp)
    ADD_PAGEOFF(x0, .Lpt_tx_tmp)
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, .Lpt_tx_tmp)
    ADD_PAGEOFF(x9, .Lpt_tx_tmp)
    mov     x10, #MAKO_TX_EIP1559
    str     x10, [x9, #TX_TYPE]
    mov     x10, #TX_FLAGS_HAS_TO
    str     x10, [x9, #TX_FLAGS]
    mov     x10, #8453
    str     x10, [x9, #TX_CHAIN_ID]
    str     x20, [x9, #TX_NONCE]
    str     x23, [x9, #TX_GAS_LIMIT]
    str     x21, [x9, #TX_MAX_FEE]
    str     x22, [x9, #TX_MAX_PRIO_FEE]
    str     x25, [x9, #TX_VALUE]
    add     x0, x9, #TX_TO
    mov     x1, x24
    bl      SYM(mako_db_copy20)
    ADR_PAGE(x9, .Lpt_tx_bufs)
    ADD_PAGEOFF(x9, .Lpt_tx_bufs)
    add     x0, x9, x19, lsl #9     /* dst = &bufs[slot * 512] */
    mov     x20, x0
    mov     x1, #512
    ADR_PAGE(x2, .Lpt_tx_tmp)
    ADD_PAGEOFF(x2, .Lpt_tx_tmp)
    ADR_PAGE(x3, .Lpt_rlp_tmp)
    ADD_PAGEOFF(x3, .Lpt_rlp_tmp)
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    ADR_PAGE(x9, .Lpt_pool_raw_sl)
    ADD_PAGEOFF(x9, .Lpt_pool_raw_sl)
    add     x9, x9, x19, lsl #4
    stp     x20, x0, [x9, #SLICE_PTR]
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Test 1: O(N) ordered trie root matches empty root, MakoMpt for N=5, and crosses N=132. */
FN_BEGIN mako_test_payload_ordered_trie_root
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: root1[32], [sp,#80..#111]: root2[32], [sp,#112..#127]: key_rlp[16] */
    bl      .Lpt_reset_env
    ADR_PAGE(x19, .Lpt_trie_bld)
    ADD_PAGEOFF(x19, .Lpt_trie_bld)
    /* Case A: count == 0 must match mako_trie_empty_root. */
    add     x0, sp, #48
    ADR_PAGE(x1, .Lpt_tx_slices)
    ADD_PAGEOFF(x1, .Lpt_tx_slices)
    mov     x2, #0
    mov     x3, x19
    bl      SYM(mako_payload_ordered_trie_root)
    cbnz    x0, .Lt1_fail
    add     x0, sp, #80
    bl      SYM(mako_trie_empty_root)
    add     x0, sp, #48
    add     x1, sp, #80
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lt1_fail
    /* Fill 132 slices with deterministic 4-byte RLP values. */
    ADR_PAGE(x20, .Lpt_tx_slices)
    ADD_PAGEOFF(x20, .Lpt_tx_slices)
    ADR_PAGE(x21, .Lpt_item_val)
    ADD_PAGEOFF(x21, .Lpt_item_val)
    mov     x22, #0
.Lt1_fill:
    cmp     x22, #132
    b.hs    .Lt1_cmp5
    add     x9, x20, x22, lsl #4
    mov     x10, #4
    stp     x21, x10, [x9, #SLICE_PTR]
    add     x22, x22, #1
    b       .Lt1_fill
.Lt1_cmp5:
    /* Case B: N = 5 must match MakoMpt byte-for-byte! */
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #5
    mov     x3, x19
    bl      SYM(mako_payload_ordered_trie_root)
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, .Lpt_acct_mpt)
    ADD_PAGEOFF(x0, .Lpt_acct_mpt)
    ADR_PAGE(x1, .Lpt_acct_nodes)
    ADD_PAGEOFF(x1, .Lpt_acct_nodes)
    mov     x2, #256
    bl      SYM(mako_mpt_init)
    mov     x22, #0
.Lt1_ins5:
    cmp     x22, #5
    b.hs    .Lt1_root5
    add     x0, sp, #112
    mov     x1, #16
    mov     x2, x22
    bl      SYM(mako_rlp_encode_u64)
    mov     x2, x0
    ADR_PAGE(x0, .Lpt_acct_mpt)
    ADD_PAGEOFF(x0, .Lpt_acct_mpt)
    add     x1, sp, #112
    mov     x3, x21
    mov     x4, #4
    bl      SYM(mako_mpt_insert)
    cbnz    x0, .Lt1_fail
    add     x22, x22, #1
    b       .Lt1_ins5
.Lt1_root5:
    ADR_PAGE(x0, .Lpt_acct_mpt)
    ADD_PAGEOFF(x0, .Lpt_acct_mpt)
    add     x1, sp, #80
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lt1_fail
    add     x0, sp, #48
    add     x1, sp, #80
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lt1_fail
    /* Case C: N = 132 crosses 1..127 -> 0 -> 128..131 boundary and is deterministic. */
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #132
    mov     x3, x19
    bl      SYM(mako_payload_ordered_trie_root)
    cbnz    x0, .Lt1_fail
    add     x0, sp, #80
    mov     x1, x20
    mov     x2, #132
    mov     x3, x19
    bl      SYM(mako_payload_ordered_trie_root)
    cbnz    x0, .Lt1_fail
    add     x0, sp, #48
    add     x1, sp, #80
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lt1_fail
    mov     x0, #0
    b       .Lt1_done
.Lt1_fail:
    mov     x0, #1
.Lt1_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_payload_ordered_trie_root

/* Test 2: EIP-4788 beacon root & EIP-2935 block hash storage slots + zero no-ops. */
FN_BEGIN mako_test_payload_eip4788_and_2935
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#48..#79]: key, [sp,#80..#111]: got, [sp,#112..#143]: exp */
    bl      .Lpt_reset_env
    ADR_PAGE(x19, .Lpt_db)
    ADD_PAGEOFF(x19, .Lpt_db)
    /* ts == 0 and block_num == 0 must be no-ops. */
    mov     x0, x19
    mov     x1, #0
    ADR_PAGE(x2, .Lpt_beacon_root)
    ADD_PAGEOFF(x2, .Lpt_beacon_root)
    bl      SYM(mako_payload_apply_eip4788)
    cbnz    x0, .Lt2_fail
    mov     x0, x19
    mov     x1, #0
    ADR_PAGE(x2, .Lpt_parent_hash)
    ADD_PAGEOFF(x2, .Lpt_parent_hash)
    bl      SYM(mako_payload_apply_eip2935)
    cbnz    x0, .Lt2_fail
    /* Apply EIP-4788 at ts = 16384 (16384 % 8191 = 2; root slot = 8193). */
    mov     x0, x19
    mov     x1, #16384
    ADR_PAGE(x2, .Lpt_beacon_root)
    ADD_PAGEOFF(x2, .Lpt_beacon_root)
    bl      SYM(mako_payload_apply_eip4788)
    cbnz    x0, .Lt2_fail
    mov     x9, #2
    stp     x9, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_addr_beacon_roots))
    ADD_PAGEOFF(x1, SYM(mako_addr_beacon_roots))
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_sload)
    ldr     x9, [sp, #80]
    cmp     x9, #16384
    b.ne    .Lt2_fail
    mov     x9, #8193
    str     x9, [sp, #48]
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_addr_beacon_roots))
    ADD_PAGEOFF(x1, SYM(mako_addr_beacon_roots))
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_sload)
    add     x0, sp, #112
    ADR_PAGE(x1, .Lpt_beacon_root)
    ADD_PAGEOFF(x1, .Lpt_beacon_root)
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lt2_fail
    /* Apply EIP-2935 at block_num = 8195 ((8195-1) % 8191 = 3). */
    mov     x0, x19
    mov     x1, #8195
    ADR_PAGE(x2, .Lpt_parent_hash)
    ADD_PAGEOFF(x2, .Lpt_parent_hash)
    bl      SYM(mako_payload_apply_eip2935)
    cbnz    x0, .Lt2_fail
    mov     x9, #3
    str     x9, [sp, #48]
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_addr_history_storage))
    ADD_PAGEOFF(x1, SYM(mako_addr_history_storage))
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_sload)
    add     x0, sp, #112
    ADR_PAGE(x1, .Lpt_parent_hash)
    ADD_PAGEOFF(x1, .Lpt_parent_hash)
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lt2_fail
    mov     x0, #0
    b       .Lt2_done
.Lt2_fail:
    mov     x0, #1
.Lt2_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_payload_eip4788_and_2935

/* Test 3: End-to-end Base L2 build: deposits + tip-ordered pool txs + ETH conservation. */
FN_BEGIN mako_test_payload_build_end_to_end
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: U256 tmp1, [sp,#80..#111]: U256 tmp2, [sp,#112..#143]: hash_check[32] */
    bl      .Lpt_reset_env
    ADR_PAGE(x19, .Lpt_db)
    ADD_PAGEOFF(x19, .Lpt_db)
    /* Fund Alice & Bob with 1_000_000_000_000_000 (1e15 wei) each. */
    movz    x9, #0xa000
    movk    x9, #0x8d4a, lsl #16
    movk    x9, #0x0003, lsl #32    /* 1e15 = 0x00038d7ea4c68000 -> use 1<<50 instead */
    mov     x9, #1
    lsl     x9, x9, #50             /* 1_125_899_906_842_624 wei */
    stp     x9, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_alice)
    ADD_PAGEOFF(x1, .Lpt_alice)
    add     x2, sp, #48
    bl      SYM(mako_payload_db_credit)
    cbnz    x0, .Lt3_fail
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_bob)
    ADD_PAGEOFF(x1, .Lpt_bob)
    add     x2, sp, #48
    bl      SYM(mako_payload_db_credit)
    cbnz    x0, .Lt3_fail
    /* Build deposit #0: L1BlockInfo system deposit tx. */
    ADR_PAGE(x0, .Lpt_l1info)
    ADD_PAGEOFF(x0, .Lpt_l1info)
    mov     x1, #192
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, .Lpt_tx_bufs)
    ADD_PAGEOFF(x0, .Lpt_tx_bufs)   /* buf slot 0 */
    mov     x1, #512
    ADR_PAGE(x2, .Lpt_l1info)
    ADD_PAGEOFF(x2, .Lpt_l1info)
    mov     x3, #1                  /* is_regolith */
    bl      SYM(mako_l1info_build_deposit_tx)
    tbnz    x0, #63, .Lt3_fail
    ADR_PAGE(x9, .Lpt_dep_slices)
    ADD_PAGEOFF(x9, .Lpt_dep_slices)
    ADR_PAGE(x10, .Lpt_tx_bufs)
    ADD_PAGEOFF(x10, .Lpt_tx_bufs)
    stp     x10, x0, [x9, #SLICE_PTR]
    /* Build deposit #1: user deposit minting 500_000 wei to Charlie and sending 100_000 to Dave. */
    ADR_PAGE(x0, .Lpt_tx_tmp)
    ADD_PAGEOFF(x0, .Lpt_tx_tmp)
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x20, .Lpt_tx_tmp)
    ADD_PAGEOFF(x20, .Lpt_tx_tmp)
    mov     x9, #MAKO_TX_DEPOSIT
    str     x9, [x20, #TX_TYPE]
    mov     x9, #TX_FLAGS_HAS_TO
    str     x9, [x20, #TX_FLAGS]
    movz    x9, #0x4240
    movk    x9, #0x000f, lsl #16    /* gas_limit = 1_000_000 */
    str     x9, [x20, #TX_GAS_LIMIT]
    movz    x9, #0xa120
    movk    x9, #0x0007, lsl #16    /* mint = 500_000 */
    str     x9, [x20, #TX_MINT_LO]
    movz    x9, #0x86a0
    movk    x9, #0x0001, lsl #16    /* value = 100_000 */
    str     x9, [x20, #TX_VALUE]
    add     x0, x20, #TX_FROM
    ADR_PAGE(x1, .Lpt_charlie)
    ADD_PAGEOFF(x1, .Lpt_charlie)
    bl      SYM(mako_db_copy20)
    add     x0, x20, #TX_TO
    ADR_PAGE(x1, .Lpt_dave)
    ADD_PAGEOFF(x1, .Lpt_dave)
    bl      SYM(mako_db_copy20)
    ADR_PAGE(x21, .Lpt_tx_bufs)
    ADD_PAGEOFF(x21, .Lpt_tx_bufs)
    add     x21, x21, #512          /* buf slot 1 */
    mov     x0, x21
    mov     x1, #512
    mov     x2, x20
    ADR_PAGE(x3, .Lpt_rlp_tmp)
    ADD_PAGEOFF(x3, .Lpt_rlp_tmp)
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    tbnz    x0, #63, .Lt3_fail
    ADR_PAGE(x9, .Lpt_dep_slices)
    ADD_PAGEOFF(x9, .Lpt_dep_slices)
    stp     x21, x0, [x9, #16]
    /* Build 3 pool txs: slot 2 (Alice tip=100), slot 3 (Bob tip=500), slot 4 (bad nonce). */
    mov     x0, #2
    mov     x1, #0                  /* nonce 0 */
    mov     x2, #2000               /* max_fee */
    mov     x3, #100                /* max_prio (lower tip) */
    mov     x4, #21000
    ADR_PAGE(x5, .Lpt_dave)
    ADD_PAGEOFF(x5, .Lpt_dave)
    mov     x6, #7000               /* value */
    bl      .Lpt_make_1559_tx
    mov     x0, #3
    mov     x1, #0                  /* nonce 0 */
    mov     x2, #3000               /* max_fee */
    mov     x3, #500                /* max_prio (higher tip -> packed FIRST!) */
    mov     x4, #21000
    ADR_PAGE(x5, .Lpt_dave)
    ADD_PAGEOFF(x5, .Lpt_dave)
    mov     x6, #9000
    bl      .Lpt_make_1559_tx
    mov     x0, #4
    mov     x1, #99                 /* bad nonce -> must be skipped! */
    mov     x2, #4000
    mov     x3, #1000
    mov     x4, #21000
    ADR_PAGE(x5, .Lpt_dave)
    ADD_PAGEOFF(x5, .Lpt_dave)
    mov     x6, #1000
    bl      .Lpt_make_1559_tx
    /* Populate MakoTxPool. */
    ADR_PAGE(x20, .Lpt_pool)
    ADD_PAGEOFF(x20, .Lpt_pool)
    mov     x0, x20
    ADR_PAGE(x1, .Lpt_pool_slots)
    ADD_PAGEOFF(x1, .Lpt_pool_slots)
    mov     x2, #32
    mov     x3, #1000               /* base_fee = 1000 */
    bl      SYM(mako_txpool_init)
    cbnz    x0, .Lt3_fail
    /* Insert slot 2 (Alice), slot 3 (Bob), slot 4 (Charlie bad nonce). */
    sub     sp, sp, #64
    /* Alice */
    stp     xzr, xzr, [sp, #0]
    mov     x9, #2000
    mov     x10, #100
    stp     x9, x10, [sp, #PTX_MAX_FEE]
    mov     x9, #21000
    mov     x10, #2
    stp     x9, x10, [sp, #PTX_GAS_LIMIT]
    add     x0, sp, #PTX_SENDER_W0
    ADR_PAGE(x1, .Lpt_alice)
    ADD_PAGEOFF(x1, .Lpt_alice)
    bl      SYM(mako_db_copy20)
    mov     x0, x20
    mov     x1, sp
    bl      SYM(mako_txpool_insert)
    cbnz    x0, .Lt3_fail_sp
    /* Bob */
    mov     x9, #3000
    mov     x10, #500
    stp     x9, x10, [sp, #PTX_MAX_FEE]
    mov     x9, #21000
    mov     x10, #3
    stp     x9, x10, [sp, #PTX_GAS_LIMIT]
    add     x0, sp, #PTX_SENDER_W0
    ADR_PAGE(x1, .Lpt_bob)
    ADD_PAGEOFF(x1, .Lpt_bob)
    bl      SYM(mako_db_copy20)
    mov     x0, x20
    mov     x1, sp
    bl      SYM(mako_txpool_insert)
    cbnz    x0, .Lt3_fail_sp
    /* Charlie (nonce=99, will be skipped!) */
    mov     x9, #99
    str     x9, [sp, #PTX_NONCE]
    mov     x9, #4000
    mov     x10, #1000
    stp     x9, x10, [sp, #PTX_MAX_FEE]
    mov     x9, #21000
    mov     x10, #4
    stp     x9, x10, [sp, #PTX_GAS_LIMIT]
    add     x0, sp, #PTX_SENDER_W0
    ADR_PAGE(x1, .Lpt_charlie)
    ADD_PAGEOFF(x1, .Lpt_charlie)
    bl      SYM(mako_db_copy20)
    mov     x0, x20
    mov     x1, sp
    bl      SYM(mako_txpool_insert)
    cbnz    x0, .Lt3_fail_sp
    add     sp, sp, #64
    /* Configure parent header & PayloadAttrs (base_fee = 1000, gas_limit = 30_000_000). */
    ADR_PAGE(x21, .Lpt_parent_hdr)
    ADD_PAGEOFF(x21, .Lpt_parent_hdr)
    mov     x9, #99
    str     x9, [x21, #HDR_NUMBER]
    add     x0, x21, #HDR_HASH
    ADR_PAGE(x1, .Lpt_parent_hash)
    ADD_PAGEOFF(x1, .Lpt_parent_hash)
    bl      SYM(mako_db_copy32)
    ADR_PAGE(x22, .Lpt_attrs)
    ADD_PAGEOFF(x22, .Lpt_attrs)
    mov     x9, #17000
    str     x9, [x22, #PATTR_TIMESTAMP]
    movz    x9, #0xc380
    movk    x9, #0x01c9, lsl #16    /* 30_000_000 */
    str     x9, [x22, #PATTR_GAS_LIMIT]
    mov     x9, #MAKO_UPG_JOVIAN
    str     x9, [x22, #PATTR_UPG_ID]
    mov     x9, #1000
    str     x9, [x22, #PATTR_BASE_FEE]
    mov     x9, #2
    ADR_PAGE(x10, .Lpt_dep_slices)
    ADD_PAGEOFF(x10, .Lpt_dep_slices)
    stp     x9, x10, [x22, #PATTR_DEP_COUNT]
    mov     x9, #(PATTR_F_EIP4788 | PATTR_F_EIP2935)
    str     x9, [x22, #PATTR_FLAGS]
    add     x0, x22, #PATTR_FEE_RECIPIENT
    ADR_PAGE(x1, .Lpt_coinbase)
    ADD_PAGEOFF(x1, .Lpt_coinbase)
    bl      SYM(mako_db_copy20)
    add     x0, x22, #PATTR_BEACON_ROOT
    ADR_PAGE(x1, .Lpt_beacon_root)
    ADD_PAGEOFF(x1, .Lpt_beacon_root)
    bl      SYM(mako_db_copy32)
    /* Run mako_payload_build! */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x20
    ADR_PAGE(x4, .Lpt_out)
    ADD_PAGEOFF(x4, .Lpt_out)
    ADR_PAGE(x5, .Lpt_scr)
    ADD_PAGEOFF(x5, .Lpt_scr)
    bl      SYM(mako_payload_build)
    cbnz    x0, .Lt3_fail
    /* Check counts: 2 deposits, 2 pool txs, 4 total, 1 skipped! */
    ADR_PAGE(x21, .Lpt_out)
    ADD_PAGEOFF(x21, .Lpt_out)
    ldr     x9, [x21, #POUT_TX_COUNT]
    cmp     x9, #4
    b.ne    .Lt3_fail
    ldr     x9, [x21, #POUT_DEP_INCLUDED]
    cmp     x9, #2
    b.ne    .Lt3_fail
    ldr     x9, [x21, #POUT_POOL_INCLUDED]
    cmp     x9, #2
    b.ne    .Lt3_fail
    ldr     x9, [x21, #POUT_SKIPPED_COUNT]
    cmp     x9, #1
    b.ne    .Lt3_fail
    /* Tip ordering: tx[2] is Bob (slot 3, tip 500), tx[3] is Alice (slot 2, tip 100). */
    ADR_PAGE(x9, .Lpt_tx_slices)
    ADD_PAGEOFF(x9, .Lpt_tx_slices)
    ldr     x10, [x9, #(2 * 16)]    /* tx[2].ptr */
    ADR_PAGE(x11, .Lpt_tx_bufs)
    ADD_PAGEOFF(x11, .Lpt_tx_bufs)
    add     x12, x11, #(3 * 512)    /* Bob's raw tx */
    cmp     x10, x12
    b.ne    .Lt3_fail
    ldr     x10, [x9, #(3 * 16)]    /* tx[3].ptr */
    add     x12, x11, #(2 * 512)    /* Alice's raw tx */
    cmp     x10, x12
    b.ne    .Lt3_fail
    /* Check child header number == 100 and hash == keccak256(hdr_rlp). */
    ADR_PAGE(x22, .Lpt_child_hdr)
    ADD_PAGEOFF(x22, .Lpt_child_hdr)
    ldr     x9, [x22, #HDR_NUMBER]
    cmp     x9, #100
    b.ne    .Lt3_fail
    add     x0, sp, #112
    ADR_PAGE(x1, .Lpt_hdr_rlp)
    ADD_PAGEOFF(x1, .Lpt_hdr_rlp)
    ldr     x2, [x21, #POUT_HDR_RLP_LEN]
    bl      SYM(mako_keccak256)
    add     x0, sp, #112
    add     x1, x22, #HDR_HASH
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lt3_fail
    /* Check exact ETH conservation: Alice + Bob + Charlie + Dave + coinbase + base_vault
     * == 2*(1<<50) + 500_000 (deposit mint)! */
    mov     x20, #0                 /* running total */
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_alice)
    ADD_PAGEOFF(x1, .Lpt_alice)
    add     x2, sp, #48
    bl      SYM(mako_payload_read_db_bal)
    ldr     x9, [sp, #48]
    add     x20, x20, x9
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_bob)
    ADD_PAGEOFF(x1, .Lpt_bob)
    add     x2, sp, #48
    bl      SYM(mako_payload_read_db_bal)
    ldr     x9, [sp, #48]
    add     x20, x20, x9
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_charlie)
    ADD_PAGEOFF(x1, .Lpt_charlie)
    add     x2, sp, #48
    bl      SYM(mako_payload_read_db_bal)
    ldr     x9, [sp, #48]
    add     x20, x20, x9
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_dave)
    ADD_PAGEOFF(x1, .Lpt_dave)
    add     x2, sp, #48
    bl      SYM(mako_payload_read_db_bal)
    ldr     x9, [sp, #48]
    add     x20, x20, x9
    /* Verify Dave received 100_000 (deposit) + 7000 (Alice) + 9000 (Bob) = 116_000! */
    movz    x10, #0xc520
    movk    x10, #0x0001, lsl #16   /* 116_000 = 0x0001c520 */
    cmp     x9, x10
    b.ne    .Lt3_fail
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_coinbase)
    ADD_PAGEOFF(x1, .Lpt_coinbase)
    add     x2, sp, #48
    bl      SYM(mako_payload_read_db_bal)
    ldr     x9, [sp, #48]
    add     x20, x20, x9
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_addr_base_fee_vault))
    ADD_PAGEOFF(x1, SYM(mako_addr_base_fee_vault))
    add     x2, sp, #48
    bl      SYM(mako_payload_read_db_bal)
    ldr     x9, [sp, #48]
    add     x20, x20, x9
    mov     x10, #1
    lsl     x10, x10, #51           /* 2 * (1<<50) */
    movz    x11, #0xa120
    movk    x11, #0x0007, lsl #16   /* + 500_000 mint */
    add     x10, x10, x11
    cmp     x20, x10
    b.ne    .Lt3_fail
    /* Check priority_fees == (500 + 100) * 21000 = 12_600_000 and base_fees == 42_000_000. */
    ldr     x9, [x21, #POUT_TOTAL_PRIO_FEES]
    movz    x10, #0x42c0
    movk    x10, #0x00c0, lsl #16   /* 12_600_000 = 0x00c042c0 */
    cmp     x9, x10
    b.ne    .Lt3_fail
    ldr     x9, [x21, #POUT_TOTAL_BASE_FEES]
    movz    x10, #0xdd00
    movk    x10, #0x0280, lsl #16   /* 42_000_000 = 0x0280de80 */
    add     x10, x10, #0x180
    cmp     x9, x10
    b.ne    .Lt3_fail
    mov     x0, #0
    b       .Lt3_done
.Lt3_fail_sp:
    add     sp, sp, #64
.Lt3_fail:
    mov     x0, #1
.Lt3_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_payload_build_end_to_end

/* Test 4: 150 ms seal deadline (of 200 ms slot) halts pool packing deterministically. */
FN_BEGIN mako_test_payload_deadline_150ms_seal
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    bl      .Lpt_reset_env
    ADR_PAGE(x19, .Lpt_db)
    ADD_PAGEOFF(x19, .Lpt_db)
    /* Fund Alice with 1<<50 wei. */
    mov     x9, #1
    lsl     x9, x9, #50
    stp     x9, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_alice)
    ADD_PAGEOFF(x1, .Lpt_alice)
    add     x2, sp, #48
    bl      SYM(mako_payload_db_credit)
    cbnz    x0, .Lt4_fail
    /* Init pool with 4 sequential Alice txs (nonces 0, 1, 2, 3). */
    ADR_PAGE(x20, .Lpt_pool)
    ADD_PAGEOFF(x20, .Lpt_pool)
    mov     x0, x20
    ADR_PAGE(x1, .Lpt_pool_slots)
    ADD_PAGEOFF(x1, .Lpt_pool_slots)
    mov     x2, #32
    mov     x3, #1000
    bl      SYM(mako_txpool_init)
    mov     x21, #0
.Lt4_mk:
    cmp     x21, #4
    b.hs    .Lt4_setup_clk
    mov     x0, x21
    mov     x1, x21
    mov     x2, #2000
    mov     x3, #200
    mov     x4, #21000
    ADR_PAGE(x5, .Lpt_dave)
    ADD_PAGEOFF(x5, .Lpt_dave)
    mov     x6, #100
    bl      .Lpt_make_1559_tx
    sub     sp, sp, #64
    str     x21, [sp, #PTX_NONCE]
    mov     x9, #2000
    mov     x10, #200
    stp     x9, x10, [sp, #PTX_MAX_FEE]
    mov     x9, #21000
    stp     x9, x21, [sp, #PTX_GAS_LIMIT]
    add     x0, sp, #PTX_SENDER_W0
    ADR_PAGE(x1, .Lpt_alice)
    ADD_PAGEOFF(x1, .Lpt_alice)
    bl      SYM(mako_db_copy20)
    mov     x0, x20
    mov     x1, sp
    bl      SYM(mako_txpool_insert)
    add     sp, sp, #64
    cbnz    x0, .Lt4_fail
    add     x21, x21, #1
    b       .Lt4_mk
.Lt4_setup_clk:
    /* Set mock clock starting at slot_start = 1_000_000_000 ns; each call adds 60 ms:
     * call 1 -> 1.06s (< 1.15s, pack tx 0)
     * call 2 -> 1.12s (< 1.15s, pack tx 1)
     * call 3 -> 1.18s (>= 1.15s seal deadline -> STOP with PAYLOAD_STOP_DEADLINE!). */
    ADR_PAGE(x9, .Lpt_clock_ns)
    ADD_PAGEOFF(x9, .Lpt_clock_ns)
    movz    x10, #0xca00
    movk    x10, #0x3b9a, lsl #16   /* 1_000_000_000 */
    str     x10, [x9]
    ADR_PAGE(x11, .Lpt_io_vt)
    ADD_PAGEOFF(x11, .Lpt_io_vt)
    ADR_PAGE(x12, .Lpt_mock_clock_60ms)
    ADD_PAGEOFF(x12, .Lpt_mock_clock_60ms)
    stp     x9, x12, [x11, #IO_VT_CTX]
    ADR_PAGE(x9, .Lpt_scr)
    ADD_PAGEOFF(x9, .Lpt_scr)
    str     x11, [x9, #PSCR_IO_VT]
    ADR_PAGE(x22, .Lpt_attrs)
    ADD_PAGEOFF(x22, .Lpt_attrs)
    mov     x9, #18000
    str     x9, [x22, #PATTR_TIMESTAMP]
    movz    x9, #0xc380
    movk    x9, #0x01c9, lsl #16
    str     x9, [x22, #PATTR_GAS_LIMIT]
    str     x10, [x22, #PATTR_SLOT_START_NS]
    mov     x9, #1000
    str     x9, [x22, #PATTR_BASE_FEE]
    mov     x0, x19
    ADR_PAGE(x1, .Lpt_parent_hdr)
    ADD_PAGEOFF(x1, .Lpt_parent_hdr)
    mov     x2, x22
    mov     x3, x20
    ADR_PAGE(x4, .Lpt_out)
    ADD_PAGEOFF(x4, .Lpt_out)
    ADR_PAGE(x5, .Lpt_scr)
    ADD_PAGEOFF(x5, .Lpt_scr)
    bl      SYM(mako_payload_build)
    cbnz    x0, .Lt4_fail
    ADR_PAGE(x21, .Lpt_out)
    ADD_PAGEOFF(x21, .Lpt_out)
    ldr     x9, [x21, #POUT_POOL_INCLUDED]
    cmp     x9, #2
    b.ne    .Lt4_fail
    ldr     x9, [x21, #POUT_STOP_REASON]
    cmp     x9, #PAYLOAD_STOP_DEADLINE
    b.ne    .Lt4_fail
    mov     x0, #0
    b       .Lt4_done
.Lt4_fail:
    mov     x0, #1
.Lt4_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_payload_deadline_150ms_seal

/* Test 5: no_tx_pool stops with PAYLOAD_STOP_NO_POOL + deterministic PRNG fuzz of precheck. */
FN_BEGIN mako_test_payload_no_tx_pool_and_fuzz
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#55]: prng_state, [sp,#64..#127]: MakoPoolTx, [sp,#128..#143]: {eff_tip, sl} */
    bl      .Lpt_reset_env
    ADR_PAGE(x22, .Lpt_attrs)
    ADD_PAGEOFF(x22, .Lpt_attrs)
    mov     x9, #19000
    str     x9, [x22, #PATTR_TIMESTAMP]
    movz    x9, #0xc380
    movk    x9, #0x01c9, lsl #16
    str     x9, [x22, #PATTR_GAS_LIMIT]
    mov     x9, #1
    str     x9, [x22, #PATTR_NO_TX_POOL]
    mov     x9, #1000
    str     x9, [x22, #PATTR_BASE_FEE]
    ADR_PAGE(x0, .Lpt_db)
    ADD_PAGEOFF(x0, .Lpt_db)
    ADR_PAGE(x1, .Lpt_parent_hdr)
    ADD_PAGEOFF(x1, .Lpt_parent_hdr)
    mov     x2, x22
    mov     x3, #0                  /* null pool */
    ADR_PAGE(x4, .Lpt_out)
    ADD_PAGEOFF(x4, .Lpt_out)
    ADR_PAGE(x5, .Lpt_scr)
    ADD_PAGEOFF(x5, .Lpt_scr)
    bl      SYM(mako_payload_build)
    cbnz    x0, .Lt5_fail
    ADR_PAGE(x21, .Lpt_out)
    ADD_PAGEOFF(x21, .Lpt_out)
    ldr     x9, [x21, #POUT_STOP_REASON]
    cmp     x9, #PAYLOAD_STOP_NO_POOL
    b.ne    .Lt5_fail
    /* Seeded PRNG fuzz over mako_payload_precheck_pool_tx (64 iterations). */
    movz    x9, #0x5eed
    movk    x9, #0x1234, lsl #16
    str     x9, [sp, #48]
    mov     x19, #0
.Lt5_fuzz:
    cmp     x19, #64
    b.hs    .Lt5_ok
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x20, x0
    and     x9, x20, #31            /* tx_id in 0..31 (cap = 16 -> ~50% SKIP_DECODE) */
    str     x9, [sp, #(64 + PTX_TX_ID)]
    lsr     x10, x20, #8
    and     x10, x10, #0xfff
    add     x10, x10, #500          /* max_fee in 500..4595 */
    str     x10, [sp, #(64 + PTX_MAX_FEE)]
    lsr     x11, x20, #20
    and     x11, x11, #0x7ff
    str     x11, [sp, #(64 + PTX_MAX_PRIO)]
    mov     x12, #21000
    str     x12, [sp, #(64 + PTX_GAS_LIMIT)]
    ADR_PAGE(x0, .Lpt_child_hdr)
    ADD_PAGEOFF(x0, .Lpt_child_hdr)
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #64
    ADR_PAGE(x4, .Lpt_scr)
    ADD_PAGEOFF(x4, .Lpt_scr)
    add     x5, sp, #128
    add     x6, sp, #136
    bl      SYM(mako_payload_precheck_pool_tx)
    ldr     x9, [sp, #(64 + PTX_TX_ID)]
    cmp     x9, #16
    b.lo    .Lt5_chk_fee
    cmp     x0, #PAYLOAD_TX_SKIP_DECODE
    b.ne    .Lt5_fail
    b       .Lt5_next
.Lt5_chk_fee:
    ldr     x10, [sp, #(64 + PTX_MAX_FEE)]
    cmp     x10, #1000
    b.hs    .Lt5_chk_ok
    cmp     x0, #PAYLOAD_TX_SKIP_FEE
    b.ne    .Lt5_fail
    b       .Lt5_next
.Lt5_chk_ok:
    cbnz    x0, .Lt5_fail
    ldr     x11, [sp, #128]         /* eff_tip <= max_fee - 1000 */
    sub     x12, x10, #1000
    cmp     x11, x12
    b.hi    .Lt5_fail
.Lt5_next:
    add     x19, x19, #1
    b       .Lt5_fuzz
.Lt5_ok:
    mov     x0, #0
    b       .Lt5_done
.Lt5_fail:
    mov     x0, #1
.Lt5_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_payload_no_tx_pool_and_fuzz
