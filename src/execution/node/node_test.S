/* Unit, ECDSA recovery, payload round-trip, tamper-rejection, and PRNG fuzz tests for
 * src/execution/node/ (Base L2 full block executor & validator). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../db/db.inc"
#include "../trie/trie.inc"
#include "../chainspec/chainspec.inc"
#include "../txpool/txpool.inc"
#include "../payload/payload.inc"
#include "node.inc"

SECTION_BSS
    .p2align 4
g_nd_db_a:        .space DB_STATE_SIZE
g_nd_acc_a:       .space (DB_ACC_SIZE * 64)
g_nd_slot_a:      .space (DB_SLOT_SIZE * 128)
g_nd_ts_a:        .space (DB_TS_SIZE * 16)
g_nd_code_a:      .space (DB_CODE_SIZE * 8)
g_nd_cbuf_a:      .space 1024
g_nd_jrn_a:       .space (DB_JRN_SIZE * 128)

g_nd_db_b:        .space DB_STATE_SIZE
g_nd_acc_b:       .space (DB_ACC_SIZE * 64)
g_nd_slot_b:      .space (DB_SLOT_SIZE * 128)
g_nd_ts_b:        .space (DB_TS_SIZE * 16)
g_nd_code_b:      .space (DB_CODE_SIZE * 8)
g_nd_cbuf_b:      .space 1024
g_nd_jrn_b:       .space (DB_JRN_SIZE * 128)

g_nd_sr_scr:      .space DB_SR_SIZE
g_nd_trie:        .space TRIE_BLD_SIZE
g_nd_acct_mpt:    .space MPT_SIZE
g_nd_acct_nodes:  .space (256 * 384)
g_nd_stor_mpt:    .space MPT_SIZE
g_nd_stor_nodes:  .space (256 * 384)
g_nd_hdr_rlp:     .space 2048
g_nd_rlp_tmp:     .space 4096

g_nd_parent:      .space HDR_SIZE
g_nd_hdr:         .space HDR_SIZE
g_nd_hdr_mut:     .space HDR_SIZE
g_nd_attrs:       .space PATTR_SIZE
g_nd_pout:        .space POUT_SIZE
g_nd_bout:        .space BOUT_SIZE
g_nd_bcfg:        .space BCFG_SIZE
g_nd_pscr:        .space PSCR_SIZE
g_nd_l1p:         .space 128

g_nd_pool:        .space POOL_SIZE
g_nd_slots:       .space (PTX_SIZE * 32)
g_nd_dep_txs:     .space (SLICE_SIZE * 8)
g_nd_pool_txs:    .space (SLICE_SIZE * 16)
g_nd_out_txs:     .space (SLICE_SIZE * 32)
g_nd_out_rcpts:   .space (SLICE_SIZE * 32)
g_nd_bout_rcpts:  .space (SLICE_SIZE * 32)
g_nd_rcpt_arena:  .space 8192
g_nd_bout_arena:  .space 8192
g_nd_tx_buf:      .space 4096
g_nd_dep_buf:     .space 2048
g_nd_io_vt:       .space IO_VT_SIZE
g_nd_senders:     .space (32 * 16)
g_nd_prng:        .space PRNG_SIZE
g_nd_tx_order:    .space (SLICE_SIZE * 8)
g_nd_flz_htab:    .space (8192 * 4)

SECTION_RODATA
    .balign 8
g_nd_priv_1:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07
g_nd_k_1:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x19
g_nd_k_2:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x2b
g_nd_addr_bob:
    .byte 0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb
    .byte 0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0x02
g_nd_addr_coinbase:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x11
g_nd_addr_dep_from:
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0x01
g_nd_parent_hash:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01
    .byte 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0x02
g_nd_beacon_root:
    .byte 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x00
    .byte 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10
g_nd_src_hash:
    .byte 0x7e,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f

.text

/* Helper: static mock clock returning 10_000_000 ns. */
nd_mock_clock:
    movz    x0, #0x9680
    movk    x0, #0x0098, lsl #16
    ret

/* Helper: initialize scratch workspace & both identical StateDBs (db_a, db_b) + parent header. */
nd_init_fixture:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Init StateDB A */
    ADR_PAGE(x19, g_nd_db_a)
    ADD_PAGEOFF(x19, g_nd_db_a)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, g_nd_acc_a)
    ADD_PAGEOFF(x1, g_nd_acc_a)
    mov     x2, #64
    ADR_PAGE(x3, g_nd_slot_a)
    ADD_PAGEOFF(x3, g_nd_slot_a)
    mov     x4, #128
    ADR_PAGE(x5, g_nd_ts_a)
    ADD_PAGEOFF(x5, g_nd_ts_a)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, g_nd_code_a)
    ADD_PAGEOFF(x1, g_nd_code_a)
    mov     x2, #8
    ADR_PAGE(x3, g_nd_cbuf_a)
    ADD_PAGEOFF(x3, g_nd_cbuf_a)
    mov     x4, #1024
    ADR_PAGE(x5, g_nd_jrn_a)
    ADD_PAGEOFF(x5, g_nd_jrn_a)
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)
    /* Init StateDB B */
    ADR_PAGE(x19, g_nd_db_b)
    ADD_PAGEOFF(x19, g_nd_db_b)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, g_nd_acc_b)
    ADD_PAGEOFF(x1, g_nd_acc_b)
    mov     x2, #64
    ADR_PAGE(x3, g_nd_slot_b)
    ADD_PAGEOFF(x3, g_nd_slot_b)
    mov     x4, #128
    ADR_PAGE(x5, g_nd_ts_b)
    ADD_PAGEOFF(x5, g_nd_ts_b)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, g_nd_code_b)
    ADD_PAGEOFF(x1, g_nd_code_b)
    mov     x2, #8
    ADR_PAGE(x3, g_nd_cbuf_b)
    ADD_PAGEOFF(x3, g_nd_cbuf_b)
    mov     x4, #1024
    ADR_PAGE(x5, g_nd_jrn_b)
    ADD_PAGEOFF(x5, g_nd_jrn_b)
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)
    /* Init StateRootScratch */
    ADR_PAGE(x19, g_nd_sr_scr)
    ADD_PAGEOFF(x19, g_nd_sr_scr)
    ADR_PAGE(x9, g_nd_acct_mpt)
    ADD_PAGEOFF(x9, g_nd_acct_mpt)
    ADR_PAGE(x10, g_nd_acct_nodes)
    ADD_PAGEOFF(x10, g_nd_acct_nodes)
    mov     x11, #256
    stp     x9, x10, [x19, #DB_SR_ACCT_MPT]
    str     x11, [x19, #DB_SR_ACCT_MAX]
    ADR_PAGE(x9, g_nd_stor_mpt)
    ADD_PAGEOFF(x9, g_nd_stor_mpt)
    ADR_PAGE(x10, g_nd_stor_nodes)
    ADD_PAGEOFF(x10, g_nd_stor_nodes)
    stp     x9, x10, [x19, #DB_SR_STOR_MPT]
    str     x11, [x19, #DB_SR_STOR_MAX]
    /* Init IO vtable */
    ADR_PAGE(x20, g_nd_io_vt)
    ADD_PAGEOFF(x20, g_nd_io_vt)
    mov     x0, x20
    mov     x1, #IO_VT_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, nd_mock_clock)
    ADD_PAGEOFF(x9, nd_mock_clock)
    str     x9, [x20, #IO_VT_CLOCK_NS]
    /* Init PayloadScratch */
    ADR_PAGE(x21, g_nd_pscr)
    ADD_PAGEOFF(x21, g_nd_pscr)
    ADR_PAGE(x9, g_nd_trie)
    ADD_PAGEOFF(x9, g_nd_trie)
    stp     x9, x19, [x21, #PSCR_TRIE_BLD]
    ADR_PAGE(x9, g_nd_hdr_rlp)
    ADD_PAGEOFF(x9, g_nd_hdr_rlp)
    mov     x10, #2048
    stp     x9, x10, [x21, #PSCR_HDR_RLP_BUF]
    ADR_PAGE(x9, g_nd_rlp_tmp)
    ADD_PAGEOFF(x9, g_nd_rlp_tmp)
    mov     x10, #4096
    stp     x9, x10, [x21, #PSCR_RLP_TMP_BUF]
    ADR_PAGE(x9, g_nd_flz_htab)
    ADD_PAGEOFF(x9, g_nd_flz_htab)
    stp     x20, x9, [x21, #PSCR_IO_VT]
    ADR_PAGE(x9, g_nd_pool_txs)
    ADD_PAGEOFF(x9, g_nd_pool_txs)
    mov     x10, #16
    stp     x9, x10, [x21, #PSCR_POOL_TXS]
    /* Init Parent Header */
    ADR_PAGE(x22, g_nd_parent)
    ADD_PAGEOFF(x22, g_nd_parent)
    mov     x0, x22
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #100
    str     x9, [x22, #HDR_NUMBER]
    movz    x9, #0x4240
    movk    x9, #0x000f, lsl #16     /* 1_000_000 */
    str     x9, [x22, #HDR_GAS_LIMIT]
    movz    x9, #0xa120
    movk    x9, #0x0007, lsl #16     /* 500_000 */
    str     x9, [x22, #HDR_GAS_USED]
    movz    x9, #0x5280
    movk    x9, #0x6700, lsl #16     /* timestamp */
    str     x9, [x22, #HDR_TIMESTAMP]
    movz    x9, #0x9a00
    movk    x9, #0x3b9a, lsl #16     /* 1_000_000_000 wei */
    str     x9, [x22, #HDR_BASE_FEE]
    mov     x9, #HDR_FLAG_BASE_FEE
    str     x9, [x22, #HDR_FLAGS]
    add     x0, x22, #HDR_HASH
    ADR_PAGE(x1, g_nd_parent_hash)
    ADD_PAGEOFF(x1, g_nd_parent_hash)
    bl      SYM(mako_db_copy32)
    /* Init BlockOut caller buffers */
    ADR_PAGE(x19, g_nd_bout)
    ADD_PAGEOFF(x19, g_nd_bout)
    ADR_PAGE(x9, g_nd_bout_rcpts)
    ADD_PAGEOFF(x9, g_nd_bout_rcpts)
    ADR_PAGE(x10, g_nd_bout_arena)
    ADD_PAGEOFF(x10, g_nd_bout_arena)
    stp     x9, x10, [x19, #BOUT_RCPT_SLICES]
    mov     x9, #8192
    mov     x10, #32
    stp     x9, x10, [x19, #BOUT_RCPT_ARENA_CAP]
    /* Init L1FeeParams (Ecotone/Jovian) */
    ADR_PAGE(x19, g_nd_l1p)
    ADD_PAGEOFF(x19, g_nd_l1p)
    mov     x0, x19
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    mov     x9, #100
    str     x9, [x19, #0]            /* l1_base_fee = 100 */
    mov     x9, #10
    str     x9, [x19, #8]            /* l1_blob_base_fee = 10 */
    mov     x9, #1000
    str     x9, [x19, #16]           /* base_fee_scalar = 1000 */
    mov     x9, #500
    str     x9, [x19, #24]           /* blob_base_fee_scalar = 500 */
    mov     x9, #50
    str     x9, [x19, #56]           /* op_fee_scalar = 50 */
    mov     x9, #25
    str     x9, [x19, #64]           /* op_fee_const = 25 */
    mov     x9, #160
    str     x9, [x19, #72]           /* da_footprint_scalar = 160 */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Helper: derive 20-byte Ethereum address from g_nd_priv_1 into x0. */
nd_derive_priv1_addr:
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* [sp,#32..#63]: priv U256, [sp,#64..#159]: jac(96B), [sp,#160..#223]: aff(64B) */
    add     x0, sp, #32
    ADR_PAGE(x1, g_nd_priv_1)
    ADD_PAGEOFF(x1, g_nd_priv_1)
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_secp_jac_to_affine)
    mov     x0, x19
    add     x1, sp, #160
    bl      SYM(mako_secp_pub_to_addr)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret

/* Helper: sign & RLP-encode a tx (type x0: 0=Legacy EIP-155, 2=EIP-1559; nonce x1;
 *         max_fee x2; max_prio x3; value_lo x4; k_ptr x5; dst x6; cap x7) -> encoded_len. */
nd_make_signed_tx:
    sub     sp, sp, #608
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: digest, [sp,#96..#175]: sig65+pad, [sp,#224..#607]: MakoTx (384B) */
    mov     x19, x0                 /* tx_type */
    mov     x20, x5                 /* k_ptr */
    mov     x21, x6                 /* dst */
    mov     x22, x7                 /* cap */
    mov     x23, x1                 /* nonce */
    mov     x24, x4                 /* val_lo */
    stp     x2, x3, [sp, #176]      /* save max_fee, max_prio */
    add     x0, sp, #224
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    str     x19, [sp, #(224 + TX_TYPE)]
    mov     x9, #(TX_FLAGS_HAS_TO | TX_FLAGS_HAS_CHAIN_ID)
    str     x9, [sp, #(224 + TX_FLAGS)]
    mov     x9, #8453
    str     x9, [sp, #(224 + TX_CHAIN_ID)]
    str     x23, [sp, #(224 + TX_NONCE)]
    mov     x9, #50000
    str     x9, [sp, #(224 + TX_GAS_LIMIT)]
    ldp     x9, x10, [sp, #176]
    str     x9, [sp, #(224 + TX_MAX_FEE)]
    str     x10, [sp, #(224 + TX_MAX_PRIO_FEE)]
    str     x24, [sp, #(224 + TX_VALUE)]
    add     x0, sp, #(224 + TX_TO)
    ADR_PAGE(x1, g_nd_addr_bob)
    ADD_PAGEOFF(x1, g_nd_addr_bob)
    bl      SYM(mako_db_copy20)
    /* Compute signing hash using g_nd_rlp_tmp split into two 2048B halves */
    add     x0, sp, #64
    add     x1, sp, #224
    ADR_PAGE(x2, g_nd_rlp_tmp)
    ADD_PAGEOFF(x2, g_nd_rlp_tmp)
    mov     x3, #2048
    add     x4, x2, #2048
    mov     x5, #2048
    bl      SYM(mako_tx_signing_hash)
    cbnz    x0, .Lnmst_fail
    /* Sign digest with g_nd_priv_1 and caller k_ptr */
    add     x0, sp, #96
    add     x1, sp, #64
    ADR_PAGE(x2, g_nd_priv_1)
    ADD_PAGEOFF(x2, g_nd_priv_1)
    mov     x3, x20
    bl      SYM(mako_secp_ecdsa_sign)
    cbz     x0, .Lnmst_fail
    /* Load r, s as U256 LE and compute v (Legacy EIP-155 vs Typed) */
    add     x0, sp, #(224 + TX_SIG_R)
    add     x1, sp, #96
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #(224 + TX_SIG_S)
    add     x1, sp, #128
    bl      SYM(mako_u256_from_be)
    ldrb    w9, [sp, #160]          /* v in {27, 28} */
    sub     x9, x9, #27             /* recid in {0, 1} */
    cbnz    x19, .Lnmst_set_v
    mov     x10, #8453
    lsl     x10, x10, #1
    add     x10, x10, #35
    add     x9, x9, x10             /* EIP-155 v = 2*8453 + 35 + recid */
.Lnmst_set_v:
    str     x9, [sp, #(224 + TX_V)]
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #224
    ADR_PAGE(x3, g_nd_rlp_tmp)
    ADD_PAGEOFF(x3, g_nd_rlp_tmp)
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    b       .Lnmst_ret
.Lnmst_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Lnmst_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #608
    ret

/* Helper: encode a deposit tx (is_sys x0, mint_lo x1, val_lo x2, dst x3, cap x4) -> len. */

nd_make_deposit_tx_impl:
    sub     sp, sp, #464
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#80..#463]: MakoTx (384B) */
    mov     x19, x0                 /* is_sys */
    mov     x20, x1                 /* mint_lo */
    mov     x21, x2                 /* val_lo */
    mov     x22, x3                 /* dst */
    mov     x23, x4                 /* cap */
    add     x0, sp, #80
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_TX_DEPOSIT
    str     x9, [sp, #(80 + TX_TYPE)]
    mov     x9, #TX_FLAGS_HAS_TO
    cbz     x19, .Lnmd_fl
    orr     x9, x9, #TX_FLAGS_IS_SYSTEM_TX
.Lnmd_fl:
    str     x9, [sp, #(80 + TX_FLAGS)]
    movz    x9, #0x86a0
    movk    x9, #0x0001, lsl #16     /* 100_000 */
    str     x9, [sp, #(80 + TX_GAS_LIMIT)]
    str     x20, [sp, #(80 + TX_MINT_LO)]
    str     x21, [sp, #(80 + TX_VALUE)]
    add     x0, sp, #(80 + TX_SOURCE_HASH)
    ADR_PAGE(x1, g_nd_src_hash)
    ADD_PAGEOFF(x1, g_nd_src_hash)
    bl      SYM(mako_db_copy32)
    add     x0, sp, #(80 + TX_FROM)
    ADR_PAGE(x1, g_nd_addr_dep_from)
    ADD_PAGEOFF(x1, g_nd_addr_dep_from)
    bl      SYM(mako_db_copy20)
    add     x0, sp, #(80 + TX_TO)
    ADR_PAGE(x1, g_nd_addr_bob)
    ADD_PAGEOFF(x1, g_nd_addr_bob)
    bl      SYM(mako_db_copy20)
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #80
    ADR_PAGE(x3, g_nd_rlp_tmp)
    ADD_PAGEOFF(x3, g_nd_rlp_tmp)
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #464
    ret

/* Test 1: Header validation accepts valid header and rejects all 10 invalid header conditions. */
FN_BEGIN mako_test_node_header_validation
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    bl      nd_init_fixture
    ADR_PAGE(x19, g_nd_parent)
    ADD_PAGEOFF(x19, g_nd_parent)
    ADR_PAGE(x20, g_nd_hdr)
    ADD_PAGEOFF(x20, g_nd_hdr)
    ADR_PAGE(x21, g_nd_bcfg)
    ADD_PAGEOFF(x21, g_nd_bcfg)
    /* Build valid child header using mako_payload_init_header */
    ADR_PAGE(x22, g_nd_attrs)
    ADD_PAGEOFF(x22, g_nd_attrs)
    mov     x0, x22
    mov     x1, #PATTR_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x9, [x19, #HDR_TIMESTAMP]
    add     x9, x9, #2
    str     x9, [x22, #PATTR_TIMESTAMP]
    ldr     x9, [x19, #HDR_GAS_LIMIT]
    str     x9, [x22, #PATTR_GAS_LIMIT]
    mov     x9, #8453
    str     x9, [x22, #PATTR_CHAIN_ID]
    mov     x0, x20
    mov     x1, x19
    mov     x2, x22
    bl      SYM(mako_payload_init_header)
    cbnz    x0, .Lthv_fail
    /* Configure BlockCfg */
    mov     x0, x21
    mov     x1, #BCFG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_UPG_CANYON
    str     x9, [x21, #BCFG_UPG_ID]
    mov     x9, #8453
    str     x9, [x21, #BCFG_CHAIN_ID]
    /* Valid header -> BLK_VALID (0) */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cbnz    x0, .Lthv_fail
    /* 1. Bad parent_hash */
    ldrb    w9, [x20, #HDR_PARENT_HASH]
    eor     w9, w9, #1
    strb    w9, [x20, #HDR_PARENT_HASH]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cmp     x0, #BLK_ERR_PARENT_HASH
    b.ne    .Lthv_fail
    ldrb    w9, [x20, #HDR_PARENT_HASH]
    eor     w9, w9, #1
    strb    w9, [x20, #HDR_PARENT_HASH]
    /* 2. Bad number */
    ldr     x22, [x20, #HDR_NUMBER]
    add     x10, x22, #5
    str     x10, [x20, #HDR_NUMBER]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cmp     x0, #BLK_ERR_NUMBER
    b.ne    .Lthv_fail
    str     x22, [x20, #HDR_NUMBER]
    /* 3. Bad timestamp (< parent) */
    ldr     x22, [x20, #HDR_TIMESTAMP]
    sub     x10, x22, #10
    str     x10, [x20, #HDR_TIMESTAMP]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cmp     x0, #BLK_ERR_TIMESTAMP
    b.ne    .Lthv_fail
    str     x22, [x20, #HDR_TIMESTAMP]
    /* 4. Bad ommers hash */
    ldrb    w9, [x20, #HDR_OMMERS_HASH]
    eor     w9, w9, #0xff
    strb    w9, [x20, #HDR_OMMERS_HASH]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cmp     x0, #BLK_ERR_OMMERS
    b.ne    .Lthv_fail
    ldrb    w9, [x20, #HDR_OMMERS_HASH]
    eor     w9, w9, #0xff
    strb    w9, [x20, #HDR_OMMERS_HASH]
    /* 5. Non-zero PoS difficulty */
    mov     x9, #1
    str     x9, [x20, #HDR_DIFFICULTY]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cmp     x0, #BLK_ERR_DIFFICULTY
    b.ne    .Lthv_fail
    str     xzr, [x20, #HDR_DIFFICULTY]
    /* 6. Non-zero PoS nonce */
    mov     x9, #42
    str     x9, [x20, #HDR_NONCE]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cmp     x0, #BLK_ERR_NONCE
    b.ne    .Lthv_fail
    str     xzr, [x20, #HDR_NONCE]
    /* 7. Zero gas_limit */
    ldr     x22, [x20, #HDR_GAS_LIMIT]
    str     xzr, [x20, #HDR_GAS_LIMIT]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cmp     x0, #BLK_ERR_GAS_LIMIT
    b.ne    .Lthv_fail
    str     x22, [x20, #HDR_GAS_LIMIT]
    /* 8. gas_used > gas_limit */
    add     x9, x22, #1
    str     x9, [x20, #HDR_GAS_USED]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cmp     x0, #BLK_ERR_GAS_USED
    b.ne    .Lthv_fail
    str     xzr, [x20, #HDR_GAS_USED]
    /* 9. extra_data_len > 32 */
    mov     x9, #33
    str     x9, [x20, #(HDR_EXTRA_DATA + SLICE_LEN)]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cmp     x0, #BLK_ERR_EXTRA_LEN
    b.ne    .Lthv_fail
    str     xzr, [x20, #(HDR_EXTRA_DATA + SLICE_LEN)]
    /* 10. Wrong base_fee */
    ldr     x22, [x20, #HDR_BASE_FEE]
    add     x9, x22, #1
    str     x9, [x20, #HDR_BASE_FEE]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header)
    cmp     x0, #BLK_ERR_BASE_FEE
    b.ne    .Lthv_fail
    str     x22, [x20, #HDR_BASE_FEE]
    mov     x0, #0
    b       .Lthv_ret
.Lthv_fail:
    mov     x0, #1
.Lthv_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_node_header_validation

/* Test 2: ECDSA recid extraction + real secp256k1 sender recovery for Legacy EIP-155 & EIP-1559. */
FN_BEGIN mako_test_node_recid_and_ecrecover
    sub     sp, sp, #480
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63]: exp_addr, [sp,#64..#95]: rec_addr, [sp,#96..#479]: MakoTx (384B) */
    bl      nd_init_fixture
    /* Check recid edge cases */
    mov     x0, #MAKO_TX_LEGACY
    mov     x1, #27
    mov     x2, #8453
    bl      SYM(mako_block_extract_recid)
    cbnz    x0, .Ltre_fail
    mov     x0, #MAKO_TX_LEGACY
    mov     x1, #28
    mov     x2, #8453
    bl      SYM(mako_block_extract_recid)
    cmp     x0, #1
    b.ne    .Ltre_fail
    /* EIP-155 Base mainnet: v = 2*8453 + 35 + 1 = 16942 -> recid=1 */
    mov     x0, #MAKO_TX_LEGACY
    movz    x1, #16942
    mov     x2, #8453
    bl      SYM(mako_block_extract_recid)
    cmp     x0, #1
    b.ne    .Ltre_fail
    /* Wrong chain_id -> MAKO_ERR_CRYPTO */
    mov     x0, #MAKO_TX_LEGACY
    movz    x1, #16942
    mov     x2, #1
    bl      SYM(mako_block_extract_recid)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltre_fail
    /* Invalid legacy v = 29 -> MAKO_ERR_CRYPTO */
    mov     x0, #MAKO_TX_LEGACY
    mov     x1, #29
    mov     x2, #8453
    bl      SYM(mako_block_extract_recid)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltre_fail
    /* Typed tx v = 2 -> MAKO_ERR_CRYPTO */
    mov     x0, #MAKO_TX_EIP1559
    mov     x1, #2
    mov     x2, #8453
    bl      SYM(mako_block_extract_recid)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltre_fail
    /* Derive expected sender address for g_nd_priv_1 */
    add     x0, sp, #32
    bl      nd_derive_priv1_addr
    /* Sign & recover Legacy EIP-155 tx */
    mov     x0, #MAKO_TX_LEGACY
    mov     x1, #0
    movz    x2, #0x9a00
    movk    x2, #0x3b9a, lsl #16
    mov     x3, #0
    mov     x4, #1000
    ADR_PAGE(x5, g_nd_k_1)
    ADD_PAGEOFF(x5, g_nd_k_1)
    ADR_PAGE(x6, g_nd_tx_buf)
    ADD_PAGEOFF(x6, g_nd_tx_buf)
    mov     x7, #512
    bl      nd_make_signed_tx
    tbnz    x0, #63, .Ltre_fail
    mov     x19, x0
    add     x0, sp, #96
    ADR_PAGE(x1, g_nd_tx_buf)
    ADD_PAGEOFF(x1, g_nd_tx_buf)
    mov     x2, x19
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Ltre_fail
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #8453
    ADR_PAGE(x3, g_nd_pscr)
    ADD_PAGEOFF(x3, g_nd_pscr)
    bl      SYM(mako_block_recover_sender)
    cbnz    x0, .Ltre_fail
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_addr_eq)
    cbz     x0, .Ltre_fail
    /* Sign & recover EIP-1559 tx */
    mov     x0, #MAKO_TX_EIP1559
    mov     x1, #1
    movz    x2, #0x9a00
    movk    x2, #0x7735, lsl #16
    mov     x3, #500
    mov     x4, #2500
    ADR_PAGE(x5, g_nd_k_2)
    ADD_PAGEOFF(x5, g_nd_k_2)
    ADR_PAGE(x6, g_nd_tx_buf)
    ADD_PAGEOFF(x6, g_nd_tx_buf)
    mov     x7, #512
    bl      nd_make_signed_tx
    tbnz    x0, #63, .Ltre_fail
    mov     x19, x0
    add     x0, sp, #96
    ADR_PAGE(x1, g_nd_tx_buf)
    ADD_PAGEOFF(x1, g_nd_tx_buf)
    mov     x2, x19
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Ltre_fail
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #8453
    ADR_PAGE(x3, g_nd_pscr)
    ADD_PAGEOFF(x3, g_nd_pscr)
    bl      SYM(mako_block_recover_sender)
    cbnz    x0, .Ltre_fail
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_addr_eq)
    cbz     x0, .Ltre_fail
    mov     x0, #0
    b       .Ltre_ret
.Ltre_fail:
    mov     x0, #1
.Ltre_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #480
    ret
FN_END mako_test_node_recid_and_ecrecover

/* Helper: fund priv1 sender in both db_a and db_b, build block via mako_payload_build into
 * g_nd_hdr / g_nd_pout with 1 system deposit + 1 user deposit + 2 signed EIP-1559 txs.
 * Returns 0 on success. */
nd_build_valid_block:
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: sender_addr(20B+pad), [sp,#96..#127]: bal U256(32B) */
    bl      nd_init_fixture
    add     x0, sp, #64
    bl      nd_derive_priv1_addr
    /* Fund sender with 10 ETH (0x8ac7230489e80000) in db_a and db_b */
    add     x0, sp, #96
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    movz    x9, #0x0000
    movk    x9, #0x89e8, lsl #16
    movk    x9, #0x2304, lsl #32
    movk    x9, #0x8ac7, lsl #48
    str     x9, [sp, #96]
    ADR_PAGE(x0, g_nd_db_a)
    ADD_PAGEOFF(x0, g_nd_db_a)
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_db_set_balance)
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_db_set_balance)
    /* Build 2 deposits: sys deposit (0 mint, 0 val) + user deposit (5000 mint, 1000 val) */
    mov     x0, #1
    mov     x1, #0
    mov     x2, #0
    ADR_PAGE(x3, g_nd_dep_buf)
    ADD_PAGEOFF(x3, g_nd_dep_buf)
    mov     x4, #512
    bl      nd_make_deposit_tx_impl
    tbnz    x0, #63, .Lnbvb_fail
    ADR_PAGE(x19, g_nd_dep_txs)
    ADD_PAGEOFF(x19, g_nd_dep_txs)
    ADR_PAGE(x9, g_nd_dep_buf)
    ADD_PAGEOFF(x9, g_nd_dep_buf)
    stp     x9, x0, [x19, #0]
    mov     x0, #0
    mov     x1, #5000
    mov     x2, #1000
    ADR_PAGE(x3, g_nd_dep_buf)
    ADD_PAGEOFF(x3, g_nd_dep_buf)
    add     x3, x3, #512
    mov     x4, #512
    bl      nd_make_deposit_tx_impl
    tbnz    x0, #63, .Lnbvb_fail
    ADR_PAGE(x9, g_nd_dep_buf)
    ADD_PAGEOFF(x9, g_nd_dep_buf)
    add     x9, x9, #512
    stp     x9, x0, [x19, #16]
    /* Build 2 signed EIP-1559 txs (nonce 0 and nonce 1) */
    mov     x0, #MAKO_TX_EIP1559
    mov     x1, #0
    movz    x2, #0x9a00
    movk    x2, #0x7735, lsl #16     /* 2 gwei */
    mov     x3, #10000
    mov     x4, #777
    ADR_PAGE(x5, g_nd_k_1)
    ADD_PAGEOFF(x5, g_nd_k_1)
    ADR_PAGE(x6, g_nd_tx_buf)
    ADD_PAGEOFF(x6, g_nd_tx_buf)
    mov     x7, #512
    bl      nd_make_signed_tx
    tbnz    x0, #63, .Lnbvb_fail
    ADR_PAGE(x20, g_nd_pool_txs)
    ADD_PAGEOFF(x20, g_nd_pool_txs)
    ADR_PAGE(x9, g_nd_tx_buf)
    ADD_PAGEOFF(x9, g_nd_tx_buf)
    stp     x9, x0, [x20, #0]
    mov     x0, #MAKO_TX_EIP1559
    mov     x1, #1
    movz    x2, #0x9a00
    movk    x2, #0x7735, lsl #16
    mov     x3, #8000
    mov     x4, #999
    ADR_PAGE(x5, g_nd_k_2)
    ADD_PAGEOFF(x5, g_nd_k_2)
    ADR_PAGE(x6, g_nd_tx_buf)
    ADD_PAGEOFF(x6, g_nd_tx_buf)
    add     x6, x6, #512
    mov     x7, #512
    bl      nd_make_signed_tx
    tbnz    x0, #63, .Lnbvb_fail
    ADR_PAGE(x9, g_nd_tx_buf)
    ADD_PAGEOFF(x9, g_nd_tx_buf)
    add     x9, x9, #512
    stp     x9, x0, [x20, #16]
    /* Populate txpool with tx_id=0 (nonce 0) and tx_id=1 (nonce 1) */
    ADR_PAGE(x21, g_nd_pool)
    ADD_PAGEOFF(x21, g_nd_pool)
    mov     x0, x21
    ADR_PAGE(x1, g_nd_slots)
    ADD_PAGEOFF(x1, g_nd_slots)
    mov     x2, #32
    movz    x3, #0xca00
    movk    x3, #0x3b9a, lsl #16     /* 1_000_000_000 base_fee */
    bl      SYM(mako_txpool_init)
    /* Insert tx 0 */
    sub     sp, sp, #64
    str     xzr, [sp, #PTX_NONCE]
    movz    x9, #0x9a00
    movk    x9, #0x7735, lsl #16
    str     x9, [sp, #PTX_MAX_FEE]
    mov     x9, #10000
    str     x9, [sp, #PTX_MAX_PRIO]
    mov     x9, #50000
    str     x9, [sp, #PTX_GAS_LIMIT]
    str     xzr, [sp, #PTX_TX_ID]
    add     x0, sp, #PTX_SENDER_W0
    add     x1, sp, #(64 + 64)
    bl      SYM(mako_db_copy20)
    mov     x0, x21
    mov     x1, sp
    bl      SYM(mako_txpool_insert)
    cbnz    x0, .Lnbvb_fail_sp
    /* Insert tx 1 */
    mov     x9, #1
    str     x9, [sp, #PTX_NONCE]
    mov     x9, #8000
    str     x9, [sp, #PTX_MAX_PRIO]
    mov     x9, #1
    str     x9, [sp, #PTX_TX_ID]
    mov     x0, x21
    mov     x1, sp
    bl      SYM(mako_txpool_insert)
    cbnz    x0, .Lnbvb_fail_sp
    add     sp, sp, #64
    /* Configure PayloadAttrs (Jovian + EIP-4788 + EIP-2935 + Jovian DA) */
    ADR_PAGE(x22, g_nd_attrs)
    ADD_PAGEOFF(x22, g_nd_attrs)
    mov     x0, x22
    mov     x1, #PATTR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x23, g_nd_parent)
    ADD_PAGEOFF(x23, g_nd_parent)
    ldr     x9, [x23, #HDR_TIMESTAMP]
    add     x9, x9, #2
    str     x9, [x22, #PATTR_TIMESTAMP]
    ldr     x9, [x23, #HDR_GAS_LIMIT]
    str     x9, [x22, #PATTR_GAS_LIMIT]
    mov     x9, #MAKO_UPG_JOVIAN
    str     x9, [x22, #PATTR_UPG_ID]
    mov     x9, #2
    str     x9, [x22, #PATTR_DEP_COUNT]
    str     x19, [x22, #PATTR_DEP_TXS]
    mov     x9, #(PATTR_F_EIP4788 | PATTR_F_EIP2935 | PATTR_F_JOVIAN_DA)
    str     x9, [x22, #PATTR_FLAGS]
    add     x0, x22, #PATTR_FEE_RECIPIENT
    ADR_PAGE(x1, g_nd_addr_coinbase)
    ADD_PAGEOFF(x1, g_nd_addr_coinbase)
    bl      SYM(mako_db_copy20)
    add     x0, x22, #PATTR_BEACON_ROOT
    ADR_PAGE(x1, g_nd_beacon_root)
    ADD_PAGEOFF(x1, g_nd_beacon_root)
    bl      SYM(mako_db_copy32)
    ADR_PAGE(x9, g_nd_l1p)
    ADD_PAGEOFF(x9, g_nd_l1p)
    str     x9, [x22, #PATTR_L1_FEE_PARAMS]
    mov     x9, #8453
    str     x9, [x22, #PATTR_CHAIN_ID]
    /* Configure PayloadOut */
    ADR_PAGE(x24, g_nd_pout)
    ADD_PAGEOFF(x24, g_nd_pout)
    ADR_PAGE(x9, g_nd_hdr)
    ADD_PAGEOFF(x9, g_nd_hdr)
    ADR_PAGE(x10, g_nd_out_txs)
    ADD_PAGEOFF(x10, g_nd_out_txs)
    stp     x9, x10, [x24, #POUT_HEADER]
    mov     x9, #32
    str     x9, [x24, #POUT_TX_CAP]
    ADR_PAGE(x9, g_nd_out_rcpts)
    ADD_PAGEOFF(x9, g_nd_out_rcpts)
    ADR_PAGE(x10, g_nd_rcpt_arena)
    ADD_PAGEOFF(x10, g_nd_rcpt_arena)
    stp     x9, x10, [x24, #POUT_RCPT_SLICES]
    mov     x9, #8192
    str     x9, [x24, #POUT_RCPT_ARENA_CAP]
    /* Build payload on db_a */
    ADR_PAGE(x0, g_nd_db_a)
    ADD_PAGEOFF(x0, g_nd_db_a)
    mov     x1, x23
    mov     x2, x22
    mov     x3, x21
    mov     x4, x24
    ADR_PAGE(x5, g_nd_pscr)
    ADD_PAGEOFF(x5, g_nd_pscr)
    bl      SYM(mako_payload_build)
    b       .Lnbvb_ret
.Lnbvb_fail_sp:
    add     sp, sp, #64
.Lnbvb_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lnbvb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret

/* Test 3: End-to-end payload_build -> block_execute roundtrip (ECDSA + deposits + Jovian DA). */
FN_BEGIN mako_test_node_payload_roundtrip
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    bl      nd_build_valid_block
    cbnz    x0, .Ltpr_fail
    /* Configure BlockCfg matching Jovian + EIP-4788 + EIP-2935 + Jovian DA + hash + ECDSA */
    ADR_PAGE(x19, g_nd_bcfg)
    ADD_PAGEOFF(x19, g_nd_bcfg)
    mov     x0, x19
    mov     x1, #BCFG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_UPG_JOVIAN
    str     x9, [x19, #BCFG_UPG_ID]
    mov     x9, #8453
    str     x9, [x19, #BCFG_CHAIN_ID]
    mov     x9, #(BLK_F_EIP4788 | BLK_F_EIP2935 | BLK_F_JOVIAN_DA)
    orr     x9, x9, #(BLK_F_CHECK_HASH | BLK_F_RECOVER_SENDER)
    str     x9, [x19, #BCFG_FLAGS]
    ADR_PAGE(x9, g_nd_l1p)
    ADD_PAGEOFF(x9, g_nd_l1p)
    str     x9, [x19, #BCFG_L1_FEE_PARAMS]
    /* Execute built block on independent identical StateDB B */
    ADR_PAGE(x20, g_nd_pout)
    ADD_PAGEOFF(x20, g_nd_pout)
    ADR_PAGE(x21, g_nd_bout)
    ADD_PAGEOFF(x21, g_nd_bout)
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    ADR_PAGE(x2, g_nd_hdr)
    ADD_PAGEOFF(x2, g_nd_hdr)
    ldr     x3, [x20, #POUT_TX_SLICES]
    ldr     x4, [x20, #POUT_TX_COUNT]
    mov     x5, x19
    mov     x6, x21
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cbnz    x0, .Ltpr_fail
    /* Check err_code == BLK_VALID, tx counts == (4, 2, 2), exact fee & gas parity */
    ldr     x9, [x21, #BOUT_ERR_CODE]
    cbnz    x9, .Ltpr_fail
    ldr     x9, [x21, #BOUT_TX_COUNT]
    cmp     x9, #4
    b.ne    .Ltpr_fail
    ldr     x9, [x21, #BOUT_DEP_COUNT]
    cmp     x9, #2
    b.ne    .Ltpr_fail
    ldr     x9, [x21, #BOUT_USER_TX_COUNT]
    cmp     x9, #2
    b.ne    .Ltpr_fail
    ldr     x9, [x21, #BOUT_CUM_GAS]
    ldr     x10, [x20, #POUT_CUM_GAS]
    cmp     x9, x10
    b.ne    .Ltpr_fail
    ldr     x9, [x21, #BOUT_CUM_DA_FOOTPRINT]
    ldr     x10, [x20, #POUT_CUM_DA_FOOTPRINT]
    cmp     x9, x10
    b.ne    .Ltpr_fail
    ldr     x9, [x21, #BOUT_TOTAL_PRIO_FEES]
    ldr     x10, [x20, #POUT_TOTAL_PRIO_FEES]
    cmp     x9, x10
    b.ne    .Ltpr_fail
    ldr     x9, [x21, #BOUT_TOTAL_BASE_FEES]
    ldr     x10, [x20, #POUT_TOTAL_BASE_FEES]
    cmp     x9, x10
    b.ne    .Ltpr_fail
    ldr     x9, [x21, #BOUT_TOTAL_L1_FEES]
    ldr     x10, [x20, #POUT_TOTAL_L1_FEES]
    cmp     x9, x10
    b.ne    .Ltpr_fail
    ldr     x9, [x21, #BOUT_TOTAL_OP_FEES]
    ldr     x10, [x20, #POUT_TOTAL_OP_FEES]
    cmp     x9, x10
    b.ne    .Ltpr_fail
    mov     x0, #0
    b       .Ltpr_ret
.Ltpr_fail:
    mov     x0, #1
.Ltpr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_node_payload_roundtrip

/* Test 4: Commitment & deposit-ordering rejections produce exact BLK_ERR_* codes. */
FN_BEGIN mako_test_node_commitment_rejections
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Helper macro pattern: rebuild clean fixture & test each tampered field */
    ADR_PAGE(x19, g_nd_bcfg)
    ADD_PAGEOFF(x19, g_nd_bcfg)
    ADR_PAGE(x20, g_nd_hdr)
    ADD_PAGEOFF(x20, g_nd_hdr)
    ADR_PAGE(x21, g_nd_bout)
    ADD_PAGEOFF(x21, g_nd_bout)
    ADR_PAGE(x22, g_nd_pout)
    ADD_PAGEOFF(x22, g_nd_pout)
    /* Case A: Deposit after normal tx -> BLK_ERR_DEPOSIT_ORDER at tx_idx=1 */
    bl      nd_build_valid_block
    cbnz    x0, .Ltcr_fail
    mov     x0, x19
    mov     x1, #BCFG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_UPG_JOVIAN
    str     x9, [x19, #BCFG_UPG_ID]
    mov     x9, #8453
    str     x9, [x19, #BCFG_CHAIN_ID]
    mov     x9, #(BLK_F_EIP4788 | BLK_F_EIP2935 | BLK_F_JOVIAN_DA)
    orr     x9, x9, #(BLK_F_CHECK_HASH | BLK_F_RECOVER_SENDER)
    str     x9, [x19, #BCFG_FLAGS]
    ADR_PAGE(x9, g_nd_l1p)
    ADD_PAGEOFF(x9, g_nd_l1p)
    str     x9, [x19, #BCFG_L1_FEE_PARAMS]
    /* Swap order: normal tx[2] first, then deposit tx[0] */
    ADR_PAGE(x9, g_nd_out_txs)
    ADD_PAGEOFF(x9, g_nd_out_txs)
    ADR_PAGE(x10, g_nd_tx_order)
    ADD_PAGEOFF(x10, g_nd_tx_order)
    ldp     x11, x12, [x9, #32]     /* normal tx (nonce 0) */
    stp     x11, x12, [x10, #0]
    ldp     x11, x12, [x9, #0]      /* deposit tx */
    stp     x11, x12, [x10, #16]
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    mov     x2, x20
    mov     x3, x10
    mov     x4, #2
    mov     x5, x19
    mov     x6, x21
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcr_fail
    ldr     x9, [x21, #BOUT_ERR_CODE]
    cmp     x9, #BLK_ERR_DEPOSIT_ORDER
    b.ne    .Ltcr_fail
    ldr     x9, [x21, #BOUT_FAILED_TX_IDX]
    cmp     x9, #1
    b.ne    .Ltcr_fail
    /* Case B: Tamper HDR_GAS_USED -> BLK_ERR_GAS_MISMATCH */
    bl      nd_build_valid_block
    cbnz    x0, .Ltcr_fail
    ldr     x9, [x20, #HDR_GAS_USED]
    add     x9, x9, #1
    str     x9, [x20, #HDR_GAS_USED]
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    mov     x2, x20
    ldr     x3, [x22, #POUT_TX_SLICES]
    ldr     x4, [x22, #POUT_TX_COUNT]
    mov     x5, x19
    mov     x6, x21
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcr_fail
    ldr     x9, [x21, #BOUT_ERR_CODE]
    cmp     x9, #BLK_ERR_GAS_MISMATCH
    b.ne    .Ltcr_fail
    /* Case C: Tamper HDR_BLOB_GAS_USED -> BLK_ERR_DA_FOOTPRINT */
    bl      nd_build_valid_block
    cbnz    x0, .Ltcr_fail
    ldr     x9, [x20, #HDR_BLOB_GAS_USED]
    add     x9, x9, #1
    str     x9, [x20, #HDR_BLOB_GAS_USED]
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    mov     x2, x20
    ldr     x3, [x22, #POUT_TX_SLICES]
    ldr     x4, [x22, #POUT_TX_COUNT]
    mov     x5, x19
    mov     x6, x21
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcr_fail
    ldr     x9, [x21, #BOUT_ERR_CODE]
    cmp     x9, #BLK_ERR_DA_FOOTPRINT
    b.ne    .Ltcr_fail
    /* Case D: Tamper HDR_BLOOM -> BLK_ERR_BLOOM_MISMATCH */
    bl      nd_build_valid_block
    cbnz    x0, .Ltcr_fail
    ldrb    w9, [x20, #HDR_BLOOM]
    eor     w9, w9, #1
    strb    w9, [x20, #HDR_BLOOM]
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    mov     x2, x20
    ldr     x3, [x22, #POUT_TX_SLICES]
    ldr     x4, [x22, #POUT_TX_COUNT]
    mov     x5, x19
    mov     x6, x21
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcr_fail
    ldr     x9, [x21, #BOUT_ERR_CODE]
    cmp     x9, #BLK_ERR_BLOOM_MISMATCH
    b.ne    .Ltcr_fail
    /* Case E: Tamper HDR_TXS_ROOT -> BLK_ERR_TXS_ROOT */
    bl      nd_build_valid_block
    cbnz    x0, .Ltcr_fail
    ldrb    w9, [x20, #HDR_TXS_ROOT]
    eor     w9, w9, #1
    strb    w9, [x20, #HDR_TXS_ROOT]
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    mov     x2, x20
    ldr     x3, [x22, #POUT_TX_SLICES]
    ldr     x4, [x22, #POUT_TX_COUNT]
    mov     x5, x19
    mov     x6, x21
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcr_fail
    ldr     x9, [x21, #BOUT_ERR_CODE]
    cmp     x9, #BLK_ERR_TXS_ROOT
    b.ne    .Ltcr_fail
    /* Case F: Tamper HDR_RECEIPTS_ROOT -> BLK_ERR_RCPTS_ROOT */
    bl      nd_build_valid_block
    cbnz    x0, .Ltcr_fail
    ldrb    w9, [x20, #HDR_RECEIPTS_ROOT]
    eor     w9, w9, #1
    strb    w9, [x20, #HDR_RECEIPTS_ROOT]
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    mov     x2, x20
    ldr     x3, [x22, #POUT_TX_SLICES]
    ldr     x4, [x22, #POUT_TX_COUNT]
    mov     x5, x19
    mov     x6, x21
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcr_fail
    ldr     x9, [x21, #BOUT_ERR_CODE]
    cmp     x9, #BLK_ERR_RCPTS_ROOT
    b.ne    .Ltcr_fail
    /* Case G: Tamper HDR_STATE_ROOT -> BLK_ERR_STATE_ROOT */
    bl      nd_build_valid_block
    cbnz    x0, .Ltcr_fail
    ldrb    w9, [x20, #HDR_STATE_ROOT]
    eor     w9, w9, #1
    strb    w9, [x20, #HDR_STATE_ROOT]
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    mov     x2, x20
    ldr     x3, [x22, #POUT_TX_SLICES]
    ldr     x4, [x22, #POUT_TX_COUNT]
    mov     x5, x19
    mov     x6, x21
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcr_fail
    ldr     x9, [x21, #BOUT_ERR_CODE]
    cmp     x9, #BLK_ERR_STATE_ROOT
    b.ne    .Ltcr_fail
    /* Case H: Tamper HDR_HASH -> BLK_ERR_BLOCK_HASH */
    bl      nd_build_valid_block
    cbnz    x0, .Ltcr_fail
    ldrb    w9, [x20, #HDR_HASH]
    eor     w9, w9, #1
    strb    w9, [x20, #HDR_HASH]
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    mov     x2, x20
    ldr     x3, [x22, #POUT_TX_SLICES]
    ldr     x4, [x22, #POUT_TX_COUNT]
    mov     x5, x19
    mov     x6, x21
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltcr_fail
    ldr     x9, [x21, #BOUT_ERR_CODE]
    cmp     x9, #BLK_ERR_BLOCK_HASH
    b.ne    .Ltcr_fail
    mov     x0, #0
    b       .Ltcr_ret
.Ltcr_fail:
    mov     x0, #1
.Ltcr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_node_commitment_rejections

/* Test 5: Seeded PRNG fuzz over 16 multi-block executions + pre-recovered senders + tampering. */
FN_BEGIN mako_test_node_fuzz_roundtrip
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    ADR_PAGE(x19, g_nd_prng)
    ADD_PAGEOFF(x19, g_nd_prng)
    mov     x0, x19
    movz    x1, #0xb10c
    movk    x1, #0x4e0d, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x20, #0                 /* iter = 0..15 */
.Ltf_loop:
    cmp     x20, #16
    b.hs    .Ltf_ok
    bl      nd_build_valid_block
    cbnz    x0, .Ltf_fail
    /* Pick sender resolution mode randomly (pre-recovered table vs ECDSA) */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x21, x0
    ADR_PAGE(x22, g_nd_bcfg)
    ADD_PAGEOFF(x22, g_nd_bcfg)
    mov     x0, x22
    mov     x1, #BCFG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_UPG_JOVIAN
    str     x9, [x22, #BCFG_UPG_ID]
    mov     x9, #8453
    str     x9, [x22, #BCFG_CHAIN_ID]
    ADR_PAGE(x9, g_nd_l1p)
    ADD_PAGEOFF(x9, g_nd_l1p)
    str     x9, [x22, #BCFG_L1_FEE_PARAMS]
    mov     x9, #(BLK_F_EIP4788 | BLK_F_EIP2935 | BLK_F_JOVIAN_DA | BLK_F_CHECK_HASH)
    tst     x21, #1
    b.ne    .Ltf_use_ecdsa
    /* Populate pre-recovered sender table at slots 2 & 3 */
    ADR_PAGE(x23, g_nd_senders)
    ADD_PAGEOFF(x23, g_nd_senders)
    add     x0, x23, #64            /* slot 2 */
    bl      nd_derive_priv1_addr
    add     x0, x23, #96            /* slot 3 */
    bl      nd_derive_priv1_addr
    str     x23, [x22, #BCFG_SENDERS]
    b       .Ltf_set_flags
.Ltf_use_ecdsa:
    orr     x9, x9, #BLK_F_RECOVER_SENDER
.Ltf_set_flags:
    str     x9, [x22, #BCFG_FLAGS]
    /* Execute valid block on db_b -> must succeed */
    ADR_PAGE(x24, g_nd_pout)
    ADD_PAGEOFF(x24, g_nd_pout)
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    ADR_PAGE(x2, g_nd_hdr)
    ADD_PAGEOFF(x2, g_nd_hdr)
    ldr     x3, [x24, #POUT_TX_SLICES]
    ldr     x4, [x24, #POUT_TX_COUNT]
    mov     x5, x22
    ADR_PAGE(x6, g_nd_bout)
    ADD_PAGEOFF(x6, g_nd_bout)
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cbnz    x0, .Ltf_fail
    /* Now flip one random bit in HDR_STATE_ROOT and verify rejection on fresh db */
    bl      nd_build_valid_block
    cbnz    x0, .Ltf_fail
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x9, x0, #31
    ADR_PAGE(x10, g_nd_hdr)
    ADD_PAGEOFF(x10, g_nd_hdr)
    add     x10, x10, #HDR_STATE_ROOT
    ldrb    w11, [x10, x9]
    eor     w11, w11, #0x40
    strb    w11, [x10, x9]
    ADR_PAGE(x0, g_nd_db_b)
    ADD_PAGEOFF(x0, g_nd_db_b)
    ADR_PAGE(x1, g_nd_parent)
    ADD_PAGEOFF(x1, g_nd_parent)
    ADR_PAGE(x2, g_nd_hdr)
    ADD_PAGEOFF(x2, g_nd_hdr)
    ldr     x3, [x24, #POUT_TX_SLICES]
    ldr     x4, [x24, #POUT_TX_COUNT]
    mov     x5, x22
    ADR_PAGE(x6, g_nd_bout)
    ADD_PAGEOFF(x6, g_nd_bout)
    ADR_PAGE(x7, g_nd_pscr)
    ADD_PAGEOFF(x7, g_nd_pscr)
    bl      SYM(mako_block_execute)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltf_fail
    add     x20, x20, #1
    b       .Ltf_loop
.Ltf_ok:
    mov     x0, #0
    b       .Ltf_ret
.Ltf_fail:
    mov     x0, #1
.Ltf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_node_fuzz_roundtrip
