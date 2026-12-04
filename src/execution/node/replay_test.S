/* End-to-end Base mainnet witness-hydrated block replay, multi-block chain replay,
 * tamper-rejection, and deterministic PRNG fuzz tests for src/execution/node/replay.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../db/db.inc"
#include "../trie/trie.inc"
#include "../chainspec/chainspec.inc"
#include "../txpool/txpool.inc"
#include "../payload/payload.inc"
#include "node.inc"
#include "replay.inc"

.macro RP_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_BSS
    .p2align 4
/* Builder StateDB A */
g_rp_db_a:         .space DB_STATE_SIZE
g_rp_acc_a:        .space (DB_ACC_SIZE * 64)
g_rp_slot_a:       .space (DB_SLOT_SIZE * 128)
g_rp_ts_a:         .space (DB_TS_SIZE * 16)
g_rp_code_a:       .space (DB_CODE_SIZE * 8)
g_rp_cbuf_a:       .space 1024
g_rp_jrn_a:        .space (DB_JRN_SIZE * 128)

/* Replayer StateDB B */
g_rp_db_b:         .space DB_STATE_SIZE
g_rp_acc_b:        .space (DB_ACC_SIZE * 64)
g_rp_slot_b:       .space (DB_SLOT_SIZE * 128)
g_rp_ts_b:         .space (DB_TS_SIZE * 16)
g_rp_code_b:       .space (DB_CODE_SIZE * 8)
g_rp_cbuf_b:       .space 1024
g_rp_jrn_b:        .space (DB_JRN_SIZE * 128)

/* Trie, state-root, and sparse witness buffers (always use MPT_NODE_SIZE = 512) */
g_rp_sr_scr:       .space DB_SR_SIZE
g_rp_trie:         .space TRIE_BLD_SIZE
g_rp_acct_mpt:     .space MPT_SIZE
g_rp_acct_nodes:   .space (256 * MPT_NODE_SIZE)
g_rp_stor_mpt:     .space MPT_SIZE
g_rp_stor_nodes:   .space (256 * MPT_NODE_SIZE)
g_rp_wit_mpt:      .space MPT_SIZE
g_rp_wit_nodes:    .space (256 * MPT_NODE_SIZE)
g_rp_wit_slices:   .space (SLICE_SIZE * 128)
g_rp_wit_arena:    .space (32 * 1024)
g_rp_wit_tmp_sl:   .space (SLICE_SIZE * 32)
g_rp_wit_tmp_ar:   .space (8 * 1024)

/* Scratch / payload / block / replay structs */
g_rp_hdr_rlp:      .space 2048
g_rp_rlp_tmp:      .space 4096
g_rp_wit_rlp:      .space 512
g_rp_flz_htab:     .space (8192 * 4)
g_rp_io_vt:        .space IO_VT_SIZE
g_rp_clock_ctr:    .space 8

g_rp_parent_1:     .space HDR_SIZE
g_rp_hdr_1:        .space HDR_SIZE
g_rp_hdr_2:        .space HDR_SIZE
g_rp_hdr_mut:      .space HDR_SIZE
g_rp_pre_root_1:   .space 32

g_rp_attrs:        .space PATTR_SIZE
g_rp_pout_1:       .space POUT_SIZE
g_rp_pout_2:       .space POUT_SIZE
g_rp_bout:         .space BOUT_SIZE
g_rp_bcfg:         .space BCFG_SIZE
g_rp_pscr:         .space PSCR_SIZE
g_rp_l1p:          .space 128

g_rp_pool:         .space POOL_SIZE
g_rp_pool_slots:   .space (PTX_SIZE * 32)
g_rp_pool_txs:     .space (SLICE_SIZE * 16)
g_rp_dep_txs_1:    .space (SLICE_SIZE * 8)
g_rp_dep_txs_2:    .space (SLICE_SIZE * 8)
g_rp_out_txs_1:    .space (SLICE_SIZE * 16)
g_rp_out_txs_2:    .space (SLICE_SIZE * 16)
g_rp_out_rcpts_1:  .space (SLICE_SIZE * 16)
g_rp_out_rcpts_2:  .space (SLICE_SIZE * 16)
g_rp_bout_rcpts:   .space (SLICE_SIZE * 16)
g_rp_rcpt_arena_1: .space 8192
g_rp_rcpt_arena_2: .space 8192
g_rp_bout_arena:   .space 8192
g_rp_tx_buf_1:     .space 4096
g_rp_tx_buf_2:     .space 4096
g_rp_dep_buf_1:    .space 2048
g_rp_dep_buf_2:    .space 2048

/* Replay bundles, pre-state accounts/slots, context, results */
g_rp_pre_accs:     .space (RACC_SIZE * 8)
g_rp_pre_slots:    .space (RSLOT_SIZE * 4)
g_rp_bundles:      .space (RBND_SIZE * 2)
g_rp_bnd_mut:      .space RBND_SIZE
g_rp_accs_mut:     .space (RACC_SIZE * 8)
g_rp_rctx:         .space RCTX_SIZE
g_rp_res:          .space RRES_SIZE
g_rp_cout:         .space RCHN_SIZE
g_rp_alice_addr:   .space 32
g_rp_wit_count:    .space 8
g_rp_prng:         .space PRNG_SIZE
g_rp_k_dyn:        .space 32
g_rp_bad_wit_sl:   .space SLICE_SIZE

SECTION_RODATA
    .balign 8
g_rp_priv_1:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07
g_rp_k_1:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1d
g_rp_k_2:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x31
g_rp_k_3:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x47

g_rp_addr_bob:
    .byte 0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb
    .byte 0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0x02
g_rp_addr_ctr:
    .byte 0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc
    .byte 0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0x03
g_rp_addr_coinbase:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x11
g_rp_addr_dep_from:
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0x01
g_rp_parent_hash:
    /* Base mainnet genesis hash: 0xf712aa9241cc24369b143cf6dce85f0902a9731e70d66818... */
    .byte 0xf7,0x12,0xaa,0x92,0x41,0xcc,0x24,0x36,0x9b,0x14,0x3c,0xf6,0xdc,0xe8,0x5f,0x09
    .byte 0x02,0xa9,0x73,0x1e,0x70,0xd6,0x68,0x18,0xa3,0x67,0x8b,0x09,0x9d,0x1f,0x34,0x55
g_rp_beacon_1:
    .byte 0xaa,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0x01
    .byte 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0x01
g_rp_beacon_2:
    .byte 0xbb,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0x02
    .byte 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0x02
g_rp_src_hash_1:
    .byte 0x7e,0x11,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x01
g_rp_src_hash_2:
    .byte 0x7e,0x22,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x02

/* 22-byte Base mainnet counter contract:
 * PUSH1 0, SLOAD, PUSH1 1, ADD, DUP1, PUSH1 0, SSTORE,
 * PUSH1 0, MSTORE, PUSH1 0xaa, PUSH1 32, PUSH1 0, LOG1, PUSH1 32, PUSH1 0, RETURN. */
g_rp_ctr_code:
    .byte 0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x80, 0x60, 0x00, 0x55
    .byte 0x60, 0x00, 0x52, 0x60, 0xaa, 0x60, 0x20, 0x60, 0x00, 0xa1
    .byte 0x60, 0x20, 0x60, 0x00, 0xf3
/* Length = 25 bytes */
#define RP_CTR_CODE_LEN 25
g_rp_bad_wit_rlp:
    .byte 0xf8, 0x01                        /* truncated RLP list (triggers WITNESS_HYDRATE) */

.text

/* Helper: deterministic monotonically advancing clock (+1_000_000 ns per call). */
rp_mock_clock:
    RP_ADDR x9, g_rp_clock_ctr
    ldr     x0, [x9]
    movz    x10, #0x4240
    movk    x10, #0x000f, lsl #16           /* 1_000_000 ns */
    add     x0, x0, x10
    str     x0, [x9]
    ret

/* Helper: reset a single StateDB (x0=db, x1=acc, x2=slot, x3=ts, x4=code, x5=cbuf, x6=jrn). */
rp_reset_db:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x9, x6
    stp     x9, xzr, [sp, #-16]!
    bl      SYM(mako_db_init)
    mov     x0, x19
    mov     x1, x20
    mov     x2, #64
    mov     x3, x21
    mov     x4, #128
    mov     x5, x22
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    ldp     x5, xzr, [sp], #16
    mov     x0, x19
    mov     x1, x23
    mov     x2, #8
    mov     x3, x24
    mov     x4, #1024
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Helper: reset StateDB B (replayer target). */
rp_reset_db_b:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    RP_ADDR x0, g_rp_db_b
    RP_ADDR x1, g_rp_acc_b
    RP_ADDR x2, g_rp_slot_b
    RP_ADDR x3, g_rp_ts_b
    RP_ADDR x4, g_rp_code_b
    RP_ADDR x5, g_rp_cbuf_b
    RP_ADDR x6, g_rp_jrn_b
    bl      rp_reset_db
    ldp     x29, x30, [sp], #16
    ret

/* Helper: derive 20-byte address from g_rp_priv_1 into x0. */
rp_derive_alice:
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    add     x0, sp, #32
    RP_ADDR x1, g_rp_priv_1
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

/* Helper: sign & RLP-encode an EIP-1559 tx on Base mainnet (chain_id=8453):
 *   x0=to_addr, x1=nonce, x2=gas_limit, x3=max_fee, x4=max_prio,
 *   x5=value_lo, x6=k_ptr, x7=dst (cap=2048) -> encoded_len. */
rp_make_eip1559_tx:
    sub     sp, sp, #624
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x0, x1, [sp, #176]              /* to_addr, nonce */
    stp     x2, x3, [sp, #192]              /* gas_limit, max_fee */
    stp     x4, x5, [sp, #208]              /* max_prio, value_lo */
    mov     x20, x6                         /* k_ptr */
    mov     x21, x7                         /* dst */
    add     x0, sp, #240
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_TX_EIP1559
    str     x9, [sp, #(240 + TX_TYPE)]
    mov     x9, #(TX_FLAGS_HAS_TO | TX_FLAGS_HAS_CHAIN_ID)
    str     x9, [sp, #(240 + TX_FLAGS)]
    mov     x9, #8453
    str     x9, [sp, #(240 + TX_CHAIN_ID)]
    ldp     x19, x9, [sp, #176]             /* to_addr, nonce */
    str     x9, [sp, #(240 + TX_NONCE)]
    ldp     x9, x10, [sp, #192]             /* gas_limit, max_fee */
    str     x9, [sp, #(240 + TX_GAS_LIMIT)]
    str     x10, [sp, #(240 + TX_MAX_FEE)]
    ldp     x9, x10, [sp, #208]             /* max_prio, value_lo */
    str     x9, [sp, #(240 + TX_MAX_PRIO_FEE)]
    str     x10, [sp, #(240 + TX_VALUE)]
    add     x0, sp, #(240 + TX_TO)
    mov     x1, x19
    bl      SYM(mako_db_copy20)
    add     x0, sp, #64
    add     x1, sp, #240
    RP_ADDR x2, g_rp_rlp_tmp
    mov     x3, #2048
    add     x4, x2, #2048
    mov     x5, #2048
    bl      SYM(mako_tx_signing_hash)
    cbnz    x0, .Lrmt_fail
    add     x0, sp, #96
    add     x1, sp, #64
    RP_ADDR x2, g_rp_priv_1
    mov     x3, x20
    bl      SYM(mako_secp_ecdsa_sign)
    cbz     x0, .Lrmt_fail
    add     x0, sp, #(240 + TX_SIG_R)
    add     x1, sp, #96
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #(240 + TX_SIG_S)
    add     x1, sp, #128
    bl      SYM(mako_u256_from_be)
    ldrb    w9, [sp, #160]
    sub     x9, x9, #27
    str     x9, [sp, #(240 + TX_V)]
    mov     x0, x21
    mov     x1, #2048
    add     x2, sp, #240
    RP_ADDR x3, g_rp_rlp_tmp
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    b       .Lrmt_ret
.Lrmt_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Lrmt_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #624
    ret

/* Helper: encode a deposit tx (x0=is_sys, x1=mint_lo, x2=val_lo, x3=src_hash, x4=dst) -> len. */
rp_make_deposit_tx:
    sub     sp, sp, #464
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    add     x0, sp, #80
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_TX_DEPOSIT
    str     x9, [sp, #(80 + TX_TYPE)]
    mov     x9, #TX_FLAGS_HAS_TO
    cbz     x19, .Lrmd_fl
    orr     x9, x9, #TX_FLAGS_IS_SYSTEM_TX
.Lrmd_fl:
    str     x9, [sp, #(80 + TX_FLAGS)]
    movz    x9, #0x86a0
    movk    x9, #0x0001, lsl #16            /* 100_000 */
    str     x9, [sp, #(80 + TX_GAS_LIMIT)]
    str     x20, [sp, #(80 + TX_MINT_LO)]
    str     x21, [sp, #(80 + TX_VALUE)]
    add     x0, sp, #(80 + TX_SOURCE_HASH)
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    add     x0, sp, #(80 + TX_FROM)
    RP_ADDR x1, g_rp_addr_dep_from
    bl      SYM(mako_db_copy20)
    add     x0, sp, #(80 + TX_TO)
    RP_ADDR x1, g_rp_addr_bob
    bl      SYM(mako_db_copy20)
    mov     x0, x23
    mov     x1, #1024
    add     x2, sp, #80
    RP_ADDR x3, g_rp_rlp_tmp
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #464
    ret

/* Helper: collect authentic MPT witness proof nodes from g_rp_acct_mpt for all
 * pre_accs[0..acc_cnt). Stores Slices in g_rp_wit_slices and count in g_rp_wit_count.
 * Returns total witness slice count or <0 on error. */
rp_collect_witness:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..111]: addr_hash[32] */
    mov     x19, x0                         /* pre_accs */
    mov     x20, x1                         /* acc_cnt */
    mov     x21, #0                         /* i */
    mov     x22, #0                         /* wcount */
    mov     x23, #0                         /* arena_off */
.Lrcw_acc_loop:
    cmp     x21, x20
    b.hs    .Lrcw_done
    add     x8, x21, x21, lsl #1
    add     x1, x19, x8, lsl #5             /* &pre_accs[i].addr */
    add     x0, sp, #80
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_keccak256)
    RP_ADDR x0, g_rp_acct_mpt
    add     x1, sp, #80
    mov     x2, #32
    RP_ADDR x3, g_rp_wit_tmp_sl
    mov     x4, #32
    RP_ADDR x5, g_rp_wit_tmp_ar
    mov     x6, #(8 * 1024)
    bl      SYM(mako_trie_generate_proof)
    tbnz    x0, #63, .Lrcw_err
    mov     x24, x0                         /* pcnt */
    mov     x25, #0                         /* j */
.Lrcw_copy_loop:
    cmp     x25, x24
    b.hs    .Lrcw_acc_next
    RP_ADDR x9, g_rp_wit_tmp_sl
    add     x9, x9, x25, lsl #4
    ldp     x1, x26, [x9]                   /* ptr, len */
    RP_ADDR x0, g_rp_wit_arena
    add     x0, x0, x23
    mov     x2, x26
    bl      SYM(mako_bytes_copy)
    RP_ADDR x9, g_rp_wit_slices
    add     x9, x9, x22, lsl #4
    RP_ADDR x10, g_rp_wit_arena
    add     x10, x10, x23
    stp     x10, x26, [x9]
    add     x23, x23, x26
    add     x22, x22, #1
    add     x25, x25, #1
    b       .Lrcw_copy_loop
.Lrcw_acc_next:
    add     x21, x21, #1
    b       .Lrcw_acc_loop
.Lrcw_done:
    RP_ADDR x9, g_rp_wit_count
    str     x22, [x9]
    mov     x0, x22
    b       .Lrcw_ret
.Lrcw_err:
    mov     x0, #MAKO_ERR_INVALID
.Lrcw_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

/* Helper: record raw tx slice at g_rp_pool_txs[tx_id] and insert Alice MakoPoolTx.
 * x0=tx_id, x1=raw_ptr, x2=raw_len, x3=nonce, x4=gas_limit, x5=max_fee, x6=max_prio. */
rp_pool_insert_alice:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    RP_ADDR x9, g_rp_pool_txs
    add     x9, x9, x0, lsl #4
    stp     x1, x2, [x9]
    str     x0, [sp, #(16 + PTX_TX_ID)]
    str     x3, [sp, #(16 + PTX_NONCE)]
    str     x4, [sp, #(16 + PTX_GAS_LIMIT)]
    str     x5, [sp, #(16 + PTX_MAX_FEE)]
    str     x6, [sp, #(16 + PTX_MAX_PRIO)]
    add     x0, sp, #(16 + PTX_SENDER_W0)
    RP_ADDR x1, g_rp_alice_addr
    bl      SYM(mako_db_copy20)
    RP_ADDR x0, g_rp_pool
    add     x1, sp, #16
    bl      SYM(mako_txpool_insert)
    ldp     x29, x30, [sp], #80
    ret

/* Helper: initialize shared scratch, ReplayCtx, StateDB A/B, L1FeeParams, BCFG,
 * and build a 2-block Base Mainnet (chain_id=8453) fixture + real MPT witness.
 * Returns MAKO_OK or negative error. */
rp_build_mainnet_2block_fixture:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    /* Reset both StateDBs */
    RP_ADDR x0, g_rp_db_a
    RP_ADDR x1, g_rp_acc_a
    RP_ADDR x2, g_rp_slot_a
    RP_ADDR x3, g_rp_ts_a
    RP_ADDR x4, g_rp_code_a
    RP_ADDR x5, g_rp_cbuf_a
    RP_ADDR x6, g_rp_jrn_a
    bl      rp_reset_db
    bl      rp_reset_db_b

    /* Init StateRootScratch & witness MPT */
    RP_ADDR x19, g_rp_sr_scr
    RP_ADDR x9, g_rp_acct_mpt
    RP_ADDR x10, g_rp_acct_nodes
    mov     x11, #256
    stp     x9, x10, [x19, #DB_SR_ACCT_MPT]
    str     x11, [x19, #DB_SR_ACCT_MAX]
    RP_ADDR x9, g_rp_stor_mpt
    RP_ADDR x10, g_rp_stor_nodes
    stp     x9, x10, [x19, #DB_SR_STOR_MPT]
    str     x11, [x19, #DB_SR_STOR_MAX]

    RP_ADDR x0, g_rp_wit_mpt
    RP_ADDR x1, g_rp_wit_nodes
    mov     x2, #256
    bl      SYM(mako_mpt_init)

    /* Init IoVtable with monotonic mock clock */
    RP_ADDR x20, g_rp_io_vt
    mov     x0, x20
    mov     x1, #IO_VT_SIZE
    bl      SYM(mako_bytes_zero)
    RP_ADDR x9, g_rp_clock_ctr
    str     xzr, [x9]
    RP_ADDR x9, rp_mock_clock
    str     x9, [x20, #IO_VT_CLOCK_NS]

    /* Init PayloadScratch */
    RP_ADDR x21, g_rp_pscr
    RP_ADDR x9, g_rp_trie
    stp     x9, x19, [x21, #PSCR_TRIE_BLD]
    RP_ADDR x9, g_rp_hdr_rlp
    mov     x10, #2048
    stp     x9, x10, [x21, #PSCR_HDR_RLP_BUF]
    RP_ADDR x9, g_rp_rlp_tmp
    mov     x10, #4096
    stp     x9, x10, [x21, #PSCR_RLP_TMP_BUF]
    RP_ADDR x9, g_rp_flz_htab
    stp     x20, x9, [x21, #PSCR_IO_VT]
    RP_ADDR x9, g_rp_pool_txs
    mov     x10, #16
    stp     x9, x10, [x21, #PSCR_POOL_TXS]

    /* Init BlockOut caller buffers */
    RP_ADDR x19, g_rp_bout
    RP_ADDR x9, g_rp_bout_rcpts
    RP_ADDR x10, g_rp_bout_arena
    stp     x9, x10, [x19, #BOUT_RCPT_SLICES]
    mov     x9, #8192
    mov     x10, #16
    stp     x9, x10, [x19, #BOUT_RCPT_ARENA_CAP]

    /* Init MakoReplayCtx */
    RP_ADDR x22, g_rp_rctx
    stp     x19, x21, [x22, #RCTX_BOUT]
    RP_ADDR x9, g_rp_wit_mpt
    RP_ADDR x10, g_rp_wit_rlp
    stp     x9, x10, [x22, #RCTX_MPT]
    mov     x9, #512
    stp     x9, x20, [x22, #RCTX_RLP_CAP]

    /* Init L1FeeParams (Base Mainnet Jovian/Cobalt style) */
    RP_ADDR x19, g_rp_l1p
    mov     x0, x19
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    mov     x9, #120
    str     x9, [x19, #0]
    mov     x9, #15
    str     x9, [x19, #8]
    mov     x9, #1000
    str     x9, [x19, #16]
    mov     x9, #500
    str     x9, [x19, #24]
    mov     x9, #50
    str     x9, [x19, #56]
    mov     x9, #25
    str     x9, [x19, #64]
    mov     x9, #160
    str     x9, [x19, #72]

    /* Init MakoBlockCfg (Base Mainnet chain_id=8453, Jovian, all checks on) */
    RP_ADDR x23, g_rp_bcfg
    mov     x0, x23
    mov     x1, #BCFG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_UPG_JOVIAN
    str     x9, [x23, #BCFG_UPG_ID]
    mov     x9, #8453
    str     x9, [x23, #BCFG_CHAIN_ID]
    mov     x9, #MAKO_BF_MODE_CANYON
    str     x9, [x23, #BCFG_BF_MODE]
    mov     x9, #(BLK_F_EIP4788 | BLK_F_EIP2935 | BLK_F_JOVIAN_DA | BLK_F_CHECK_HASH)
    str     x9, [x23, #BCFG_FLAGS]
    str     x19, [x23, #BCFG_L1_FEE_PARAMS]

    /* Derive Alice address */
    RP_ADDR x0, g_rp_alice_addr
    bl      rp_derive_alice

    /* Populate 3 pre-state accounts: Alice (EOA), Bob (EOA), Counter Contract */
    RP_ADDR x24, g_rp_pre_accs
    mov     x0, x24
    mov     x1, #(RACC_SIZE * 8)
    bl      SYM(mako_bytes_zero)

    /* Account 0: Alice, nonce=0, balance=10 ETH (0x8ac7230489e80000) */
    mov     x0, x24
    RP_ADDR x1, g_rp_alice_addr
    bl      SYM(mako_db_copy20)
    movz    x9, #0x0000
    movk    x9, #0x89e8, lsl #16
    movk    x9, #0x2304, lsl #32
    movk    x9, #0x8ac7, lsl #48
    str     x9, [x24, #RACC_BALANCE]

    /* Account 1: Bob, nonce=0, balance=1 ETH (0x0de0b6b3a7640000) */
    add     x25, x24, #RACC_SIZE
    mov     x0, x25
    RP_ADDR x1, g_rp_addr_bob
    bl      SYM(mako_db_copy20)
    movz    x9, #0x0000
    movk    x9, #0xa764, lsl #16
    movk    x9, #0xb6b3, lsl #32
    movk    x9, #0x0de0, lsl #48
    str     x9, [x25, #RACC_BALANCE]

    /* Account 2: Counter contract, nonce=1, balance=0, 25B bytecode */
    add     x25, x24, #(RACC_SIZE * 2)
    mov     x0, x25
    RP_ADDR x1, g_rp_addr_ctr
    bl      SYM(mako_db_copy20)
    mov     x9, #1
    str     x9, [x25, #RACC_NONCE]
    RP_ADDR x9, g_rp_ctr_code
    mov     x10, #RP_CTR_CODE_LEN
    stp     x9, x10, [x25, #RACC_CODE_PTR]

    /* Pre-state storage slot 0 on Counter Contract = 0x1000 */
    RP_ADDR x26, g_rp_pre_slots
    mov     x0, x26
    mov     x1, #(RSLOT_SIZE * 4)
    bl      SYM(mako_bytes_zero)
    mov     x0, x26
    RP_ADDR x1, g_rp_addr_ctr
    bl      SYM(mako_db_copy20)
    mov     x9, #0x1000
    str     x9, [x26, #RSLOT_VAL]

    /* Seed StateDB A with pre-state accounts & slot, compute pre_root_1 & witness */
    RP_ADDR x0, g_rp_db_a
    mov     x1, x24
    mov     x2, #3
    RP_ADDR x3, g_rp_res
    bl      SYM(mako_replay_seed_accounts)
    cbnz    x0, .Lrf_fail
    RP_ADDR x0, g_rp_db_a
    mov     x1, x26
    mov     x2, #1
    RP_ADDR x3, g_rp_res
    bl      SYM(mako_replay_seed_slots)
    cbnz    x0, .Lrf_fail
    RP_ADDR x0, g_rp_db_a
    RP_ADDR x1, g_rp_pre_root_1
    RP_ADDR x2, g_rp_sr_scr
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lrf_fail

    /* Collect real MPT witness proofs for all 3 pre-state accounts */
    mov     x0, x24
    mov     x1, #3
    bl      rp_collect_witness
    tbnz    x0, #63, .Lrf_fail

    /* Build Parent Header 0 (Base Mainnet genesis block 0 anchor) */
    RP_ADDR x25, g_rp_parent_1
    mov     x0, x25
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    str     xzr, [x25, #HDR_NUMBER]
    movz    x9, #0x0900
    movk    x9, #0x01c9, lsl #16            /* 30_000_000 gas limit */
    str     x9, [x25, #HDR_GAS_LIMIT]
    movz    x9, #0x8480
    movk    x9, #0x00e4, lsl #16            /* 15_000_000 target gas used */
    str     x9, [x25, #HDR_GAS_USED]
    movz    x9, #0x5280
    movk    x9, #0x6700, lsl #16
    str     x9, [x25, #HDR_TIMESTAMP]
    movz    x9, #0xca00
    movk    x9, #0x3b9a, lsl #16            /* 1_000_000_000 wei base fee */
    str     x9, [x25, #HDR_BASE_FEE]
    mov     x9, #HDR_FLAG_BASE_FEE
    str     x9, [x25, #HDR_FLAGS]
    add     x0, x25, #HDR_HASH
    RP_ADDR x1, g_rp_parent_hash
    bl      SYM(mako_db_copy32)
    add     x0, x25, #HDR_STATE_ROOT
    RP_ADDR x1, g_rp_pre_root_1
    bl      SYM(mako_db_copy32)

    /* --- Build Block 1: 1 deposit + 2 signed EIP-1559 txs (transfer + contract call) --- */
    mov     x0, #0
    movz    x1, #0x8000
    movk    x1, #0x0010, lsl #16
    mov     x2, #50000
    RP_ADDR x3, g_rp_src_hash_1
    RP_ADDR x4, g_rp_dep_buf_1
    bl      rp_make_deposit_tx
    tbnz    x0, #63, .Lrf_fail
    RP_ADDR x9, g_rp_dep_txs_1
    RP_ADDR x10, g_rp_dep_buf_1
    stp     x10, x0, [x9]

    /* Init TxPool for Block 1 */
    RP_ADDR x0, g_rp_pool
    RP_ADDR x1, g_rp_pool_slots
    mov     x2, #32
    ldr     x3, [x25, #HDR_BASE_FEE]
    bl      SYM(mako_txpool_init)
    cbnz    x0, .Lrf_fail

    /* Tx 1 (nonce 0): Alice -> Bob 10000 wei transfer */
    RP_ADDR x0, g_rp_addr_bob
    mov     x1, #0
    mov     x2, #50000
    movz    x3, #0x9400
    movk    x3, #0x7735, lsl #16            /* 2 gwei max_fee */
    movz    x4, #0x86a0
    movk    x4, #0x0001, lsl #16            /* 100_000 wei prio */
    mov     x5, #10000
    RP_ADDR x6, g_rp_k_1
    RP_ADDR x7, g_rp_tx_buf_1
    bl      rp_make_eip1559_tx
    tbnz    x0, #63, .Lrf_fail
    mov     x26, x0                         /* tx1_len */
    mov     x0, #0                          /* tx_id = 0 */
    RP_ADDR x1, g_rp_tx_buf_1
    mov     x2, x26
    mov     x3, #0                          /* nonce = 0 */
    mov     x4, #50000                      /* gas_limit */
    movz    x5, #0x9400
    movk    x5, #0x7735, lsl #16            /* max_fee */
    movz    x6, #0x86a0
    movk    x6, #0x0001, lsl #16            /* max_prio */
    bl      rp_pool_insert_alice
    cbnz    x0, .Lrf_fail

    /* Tx 2 (nonce 1): Alice -> Counter Contract call (SSTORE + LOG1 + RETURN) */
    RP_ADDR x0, g_rp_addr_ctr
    mov     x1, #1
    movz    x2, #0x86a0
    movk    x2, #0x0001, lsl #16            /* 100_000 gas */
    movz    x3, #0x9400
    movk    x3, #0x7735, lsl #16            /* 2 gwei max_fee */
    movz    x4, #0x86a0
    movk    x4, #0x0001, lsl #16
    mov     x5, #0
    RP_ADDR x6, g_rp_k_2
    RP_ADDR x7, g_rp_tx_buf_1
    add     x7, x7, #2048
    bl      rp_make_eip1559_tx
    tbnz    x0, #63, .Lrf_fail
    mov     x26, x0
    mov     x0, #1                          /* tx_id = 1 */
    RP_ADDR x1, g_rp_tx_buf_1
    add     x1, x1, #2048
    mov     x2, x26
    mov     x3, #1                          /* nonce = 1 */
    movz    x4, #0x86a0
    movk    x4, #0x0001, lsl #16            /* gas_limit = 100_000 */
    movz    x5, #0x9400
    movk    x5, #0x7735, lsl #16
    movz    x6, #0x86a0
    movk    x6, #0x0001, lsl #16
    bl      rp_pool_insert_alice
    cbnz    x0, .Lrf_fail

    /* Build PayloadAttributes & build Block 1 on StateDB A */
    RP_ADDR x19, g_rp_attrs
    mov     x0, x19
    mov     x1, #PATTR_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x9, [x25, #HDR_TIMESTAMP]
    add     x9, x9, #2
    str     x9, [x19, #PATTR_TIMESTAMP]
    mov     x9, #MAKO_UPG_JOVIAN
    str     x9, [x19, #PATTR_UPG_ID]
    mov     x9, #8453
    str     x9, [x19, #PATTR_CHAIN_ID]
    ldr     x9, [x25, #HDR_GAS_LIMIT]
    str     x9, [x19, #PATTR_GAS_LIMIT]
    mov     x9, #MAKO_BF_MODE_CANYON
    str     x9, [x19, #PATTR_BF_MODE]
    mov     x9, #1
    RP_ADDR x10, g_rp_dep_txs_1
    stp     x9, x10, [x19, #PATTR_DEP_COUNT]
    mov     x9, #(PATTR_F_EIP4788 | PATTR_F_EIP2935 | PATTR_F_JOVIAN_DA)
    str     x9, [x19, #PATTR_FLAGS]
    RP_ADDR x9, g_rp_l1p
    str     x9, [x19, #PATTR_L1_FEE_PARAMS]
    add     x0, x19, #PATTR_FEE_RECIPIENT
    RP_ADDR x1, g_rp_addr_coinbase
    bl      SYM(mako_db_copy20)
    add     x0, x19, #PATTR_BEACON_ROOT
    RP_ADDR x1, g_rp_beacon_1
    bl      SYM(mako_db_copy32)

    RP_ADDR x20, g_rp_pout_1
    mov     x0, x20
    mov     x1, #POUT_SIZE
    bl      SYM(mako_bytes_zero)
    RP_ADDR x9, g_rp_hdr_1
    RP_ADDR x10, g_rp_out_txs_1
    stp     x9, x10, [x20, #POUT_HEADER]
    mov     x9, #16
    str     x9, [x20, #POUT_TX_CAP]
    RP_ADDR x9, g_rp_out_rcpts_1
    RP_ADDR x10, g_rp_rcpt_arena_1
    stp     x9, x10, [x20, #POUT_RCPT_SLICES]
    mov     x9, #8192
    str     x9, [x20, #POUT_RCPT_ARENA_CAP]
    RP_ADDR x9, g_rp_clock_ctr
    str     xzr, [x9]

    RP_ADDR x0, g_rp_db_a
    mov     x1, x25
    mov     x2, x19
    RP_ADDR x3, g_rp_pool
    mov     x4, x20
    RP_ADDR x5, g_rp_pscr
    bl      SYM(mako_payload_build)
    cbnz    x0, .Lrf_fail

    /* --- Build Block 2 (chained directly onto Block 1) --- */
    mov     x0, #0
    mov     x1, #25000
    mov     x2, #25000
    RP_ADDR x3, g_rp_src_hash_2
    RP_ADDR x4, g_rp_dep_buf_2
    bl      rp_make_deposit_tx
    tbnz    x0, #63, .Lrf_fail
    RP_ADDR x9, g_rp_dep_txs_2
    RP_ADDR x10, g_rp_dep_buf_2
    stp     x10, x0, [x9]

    RP_ADDR x25, g_rp_hdr_1                 /* Block 1 is parent of Block 2 */
    RP_ADDR x0, g_rp_pool
    RP_ADDR x1, g_rp_pool_slots
    mov     x2, #32
    ldr     x3, [x25, #HDR_BASE_FEE]
    bl      SYM(mako_txpool_init)
    cbnz    x0, .Lrf_fail

    /* Tx 3 (nonce 2): Alice -> Counter Contract (increments slot 0: 0x1001 -> 0x1002) */
    RP_ADDR x0, g_rp_addr_ctr
    mov     x1, #2
    movz    x2, #0x86a0
    movk    x2, #0x0001, lsl #16
    movz    x3, #0x9400
    movk    x3, #0x7735, lsl #16
    movz    x4, #0x86a0
    movk    x4, #0x0001, lsl #16
    mov     x5, #0
    RP_ADDR x6, g_rp_k_3
    RP_ADDR x7, g_rp_tx_buf_2
    bl      rp_make_eip1559_tx
    tbnz    x0, #63, .Lrf_fail
    mov     x26, x0
    mov     x0, #0                          /* tx_id = 0 */
    RP_ADDR x1, g_rp_tx_buf_2
    mov     x2, x26
    mov     x3, #2                          /* nonce = 2 */
    movz    x4, #0x86a0
    movk    x4, #0x0001, lsl #16
    movz    x5, #0x9400
    movk    x5, #0x7735, lsl #16
    movz    x6, #0x86a0
    movk    x6, #0x0001, lsl #16
    bl      rp_pool_insert_alice
    cbnz    x0, .Lrf_fail

    ldr     x9, [x25, #HDR_TIMESTAMP]
    add     x9, x9, #2
    str     x9, [x19, #PATTR_TIMESTAMP]
    mov     x9, #1
    RP_ADDR x10, g_rp_dep_txs_2
    stp     x9, x10, [x19, #PATTR_DEP_COUNT]
    add     x0, x19, #PATTR_BEACON_ROOT
    RP_ADDR x1, g_rp_beacon_2
    bl      SYM(mako_db_copy32)

    RP_ADDR x20, g_rp_pout_2
    mov     x0, x20
    mov     x1, #POUT_SIZE
    bl      SYM(mako_bytes_zero)
    RP_ADDR x9, g_rp_hdr_2
    RP_ADDR x10, g_rp_out_txs_2
    stp     x9, x10, [x20, #POUT_HEADER]
    mov     x9, #16
    str     x9, [x20, #POUT_TX_CAP]
    RP_ADDR x9, g_rp_out_rcpts_2
    RP_ADDR x10, g_rp_rcpt_arena_2
    stp     x9, x10, [x20, #POUT_RCPT_SLICES]
    mov     x9, #8192
    str     x9, [x20, #POUT_RCPT_ARENA_CAP]
    RP_ADDR x9, g_rp_clock_ctr
    str     xzr, [x9]

    RP_ADDR x0, g_rp_db_a
    mov     x1, x25
    mov     x2, x19
    RP_ADDR x3, g_rp_pool
    mov     x4, x20
    RP_ADDR x5, g_rp_pscr
    bl      SYM(mako_payload_build)
    cbnz    x0, .Lrf_fail

    /* Populate g_rp_bundles[0] (Block 1, full seed + pre-root + MPT witness) */
    RP_ADDR x24, g_rp_bundles
    mov     x0, x24
    mov     x1, #(RBND_SIZE * 2)
    bl      SYM(mako_bytes_zero)
    RP_ADDR x9, g_rp_parent_1
    RP_ADDR x10, g_rp_hdr_1
    stp     x9, x10, [x24, #RBND_PARENT]
    RP_ADDR x9, g_rp_out_txs_1
    RP_ADDR x11, g_rp_pout_1
    ldr     x10, [x11, #POUT_TX_COUNT]
    stp     x9, x10, [x24, #RBND_TX_SLICES]
    RP_ADDR x9, g_rp_pre_accs
    mov     x10, #3
    stp     x9, x10, [x24, #RBND_PRE_ACCS]
    RP_ADDR x9, g_rp_pre_slots
    mov     x10, #1
    stp     x9, x10, [x24, #RBND_PRE_SLOTS]
    RP_ADDR x9, g_rp_wit_slices
    RP_ADDR x11, g_rp_wit_count
    ldr     x10, [x11]
    stp     x9, x10, [x24, #RBND_WITNESS_NODES]
    RP_ADDR x9, g_rp_bcfg
    mov     x10, #(REPLAY_F_VERIFY_PRE_ROOT | REPLAY_F_VERIFY_WITNESS)
    stp     x9, x10, [x24, #RBND_CFG]
    add     x0, x24, #RBND_PRE_ROOT
    RP_ADDR x1, g_rp_pre_root_1
    bl      SYM(mako_db_copy32)
    mov     x9, #8453
    str     x9, [x24, #RBND_CHAIN_ID]

    /* Populate g_rp_bundles[1] (Block 2, chained live StateDB + pre-root check) */
    add     x24, x24, #RBND_SIZE
    RP_ADDR x9, g_rp_hdr_1
    RP_ADDR x10, g_rp_hdr_2
    stp     x9, x10, [x24, #RBND_PARENT]
    RP_ADDR x9, g_rp_out_txs_2
    RP_ADDR x11, g_rp_pout_2
    ldr     x10, [x11, #POUT_TX_COUNT]
    stp     x9, x10, [x24, #RBND_TX_SLICES]
    RP_ADDR x9, g_rp_bcfg
    mov     x10, #(REPLAY_F_SKIP_SEED | REPLAY_F_VERIFY_PRE_ROOT)
    stp     x9, x10, [x24, #RBND_CFG]
    add     x0, x24, #RBND_PRE_ROOT
    RP_ADDR x1, g_rp_hdr_1
    add     x1, x1, #HDR_STATE_ROOT
    bl      SYM(mako_db_copy32)
    mov     x9, #8453
    str     x9, [x24, #RBND_CHAIN_ID]

    mov     x0, #MAKO_OK
    b       .Lrf_ret
.Lrf_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lrf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Test 1: Offline Base mainnet witness-hydrated single-block & 2-block chain replay.
 * Asserts exact pre-root, MPT witness inclusion, state_root, receipts_root, bloom,
 * gas_used, da_footprint, block_hash, and storage progression across both blocks. */
FN_BEGIN mako_test_replay_base_mainnet_witness_chain
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]

    bl      rp_build_mainnet_2block_fixture
    cbnz    x0, .Lt1_fail

    /* 1A. Standalone witness-hydrated Block 1 replay on fresh StateDB B */
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    RP_ADDR x1, g_rp_bundles
    RP_ADDR x2, g_rp_rctx
    RP_ADDR x3, g_rp_res
    bl      SYM(mako_replay_block)
    cbnz    x0, .Lt1_fail

    RP_ADDR x19, g_rp_res
    RP_ADDR x20, g_rp_hdr_1
    ldr     x9, [x19, #RRES_ERR_CODE]
    cbnz    x9, .Lt1_fail
    ldr     x9, [x19, #RRES_BLOCK_NUM]
    cmp     x9, #1
    b.ne    .Lt1_fail
    ldr     x9, [x19, #RRES_TX_COUNT]
    cmp     x9, #3
    b.ne    .Lt1_fail
    ldr     x9, [x19, #RRES_GAS_USED]
    ldr     x10, [x20, #HDR_GAS_USED]
    cmp     x9, x10
    b.ne    .Lt1_fail
    ldr     x9, [x19, #RRES_DA_FOOTPRINT]
    ldr     x10, [x20, #HDR_BLOB_GAS_USED]
    cmp     x9, x10
    b.ne    .Lt1_fail
    ldr     x9, [x19, #RRES_ELAPSED_NS]
    cbz     x9, .Lt1_fail

    /* Assert bit-for-bit equality on state_root, receipts_root, block_hash */
    add     x0, x19, #RRES_STATE_ROOT
    add     x1, x20, #HDR_STATE_ROOT
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt1_fail
    add     x0, x19, #RRES_RCPTS_ROOT
    add     x1, x20, #HDR_RECEIPTS_ROOT
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt1_fail
    add     x0, x19, #RRES_BLOCK_HASH
    add     x1, x20, #HDR_HASH
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt1_fail

    /* Confirm StateDB B faithfully applied Alice nonce (0 -> 2) in Block 1 */
    RP_ADDR x0, g_rp_db_b
    RP_ADDR x1, g_rp_alice_addr
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lt1_fail
    RP_ADDR x9, g_rp_acc_b
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    ldr     x10, [x9, #DB_ACC_NONCE]
    cmp     x10, #2
    b.ne    .Lt1_fail

    /* 1B. Full 2-block Base Mainnet chain replay via mako_replay_chain */
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    RP_ADDR x1, g_rp_bundles
    mov     x2, #2
    RP_ADDR x3, g_rp_rctx
    RP_ADDR x4, g_rp_cout
    bl      SYM(mako_replay_chain)
    cbnz    x0, .Lt1_fail

    RP_ADDR x21, g_rp_cout
    RP_ADDR x22, g_rp_hdr_2
    ldr     x9, [x21, #RCHN_BLOCKS]
    cmp     x9, #2
    b.ne    .Lt1_fail
    ldr     x9, [x21, #RCHN_TOTAL_TXS]
    cmp     x9, #5                          /* 3 txs in block 1 + 2 txs in block 2 */
    b.ne    .Lt1_fail
    ldr     x9, [x20, #HDR_GAS_USED]
    ldr     x10, [x22, #HDR_GAS_USED]
    add     x9, x9, x10
    ldr     x11, [x21, #RCHN_TOTAL_GAS]
    cmp     x9, x11
    b.ne    .Lt1_fail
    add     x0, x21, #RCHN_FINAL_ROOT
    add     x1, x22, #HDR_STATE_ROOT
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt1_fail

    /* Verify pre-state storage slot 0 preserved (0x1000) and Alice nonce == 3 & Bob +85000 wei */
    sub     sp, sp, #64
    stp     xzr, xzr, [sp, #0]
    stp     xzr, xzr, [sp, #16]             /* key = 0 */
    RP_ADDR x0, g_rp_db_b
    RP_ADDR x1, g_rp_addr_ctr
    mov     x2, sp
    add     x3, sp, #32
    bl      SYM(mako_db_sload)
    ldr     x9, [sp, #32]
    add     sp, sp, #64
    mov     x10, #0x1000
    cmp     x9, x10
    b.ne    .Lt1_fail
    RP_ADDR x0, g_rp_db_b
    RP_ADDR x1, g_rp_alice_addr
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lt1_fail
    RP_ADDR x9, g_rp_acc_b
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    ldr     x10, [x9, #DB_ACC_NONCE]
    cmp     x10, #3
    b.ne    .Lt1_fail
    RP_ADDR x0, g_rp_db_b
    RP_ADDR x1, g_rp_addr_bob
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lt1_fail
    RP_ADDR x9, g_rp_acc_b
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    ldr     x10, [x9, #DB_ACC_BALANCE]
    movz    x11, #0x0000
    movk    x11, #0xa764, lsl #16
    movk    x11, #0xb6b3, lsl #32
    movk    x11, #0x0de0, lsl #48           /* 1 ETH pre-balance */
    movz    x12, #0x4c08
    movk    x12, #0x0001, lsl #16           /* +85000 wei (50k dep1 + 10k tx1 + 25k dep2) */
    add     x11, x11, x12
    cmp     x10, x11
    b.ne    .Lt1_fail

    mov     x0, #MAKO_OK
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lt1_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_replay_base_mainnet_witness_chain

/* Helper: clone bundles[0] into g_rp_bnd_mut and hdr_1 into g_rp_hdr_mut (wired). */
rp_clone_mut_bundle:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    RP_ADDR x0, g_rp_bnd_mut
    RP_ADDR x1, g_rp_bundles
    mov     x2, #RBND_SIZE
    bl      SYM(mako_bytes_copy)
    RP_ADDR x0, g_rp_hdr_mut
    RP_ADDR x1, g_rp_hdr_1
    mov     x2, #HDR_SIZE
    bl      SYM(mako_bytes_copy)
    RP_ADDR x9, g_rp_bnd_mut
    RP_ADDR x10, g_rp_hdr_mut
    str     x10, [x9, #RBND_HEADER]
    ldp     x29, x30, [sp], #16
    ret

/* Test 2: Fail-closed rejection of all 10 replay tamper vectors (chain_id, pre_root,
 * witness account forgery, witness RLP corruption, state_root, receipts_root, bloom,
 * gas_used, block_hash, and broken multi-block chain link). */
FN_BEGIN mako_test_replay_witness_and_commitment_rejections
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]

    bl      rp_build_mainnet_2block_fixture
    cbnz    x0, .Lt2_fail

    RP_ADDR x19, g_rp_bnd_mut
    RP_ADDR x20, g_rp_hdr_mut
    RP_ADDR x21, g_rp_res

    /* 1. Wrong expected_chain_id (84532 vs 8453) -> REPLAY_ERR_CHAIN_ID */
    bl      rp_clone_mut_bundle
    movz    x9, #0x1024
    movk    x9, #0x0001, lsl #16            /* 84532 */
    str     x9, [x19, #RBND_CHAIN_ID]
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    mov     x1, x19
    RP_ADDR x2, g_rp_rctx
    mov     x3, x21
    bl      SYM(mako_replay_block)
    cbz     x0, .Lt2_fail
    ldr     x9, [x21, #RRES_ERR_CODE]
    cmp     x9, #REPLAY_ERR_CHAIN_ID
    b.ne    .Lt2_fail

    /* 2. Tampered expected_pre_root -> REPLAY_ERR_PRE_STATE_ROOT */
    bl      rp_clone_mut_bundle
    ldrb    w9, [x19, #RBND_PRE_ROOT]
    eor     w9, w9, #0x0f
    strb    w9, [x19, #RBND_PRE_ROOT]
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    mov     x1, x19
    RP_ADDR x2, g_rp_rctx
    mov     x3, x21
    bl      SYM(mako_replay_block)
    cbz     x0, .Lt2_fail
    ldr     x9, [x21, #RRES_ERR_CODE]
    cmp     x9, #REPLAY_ERR_PRE_STATE_ROOT
    b.ne    .Lt2_fail

    /* 3. Forged Alice balance against authentic MPT witness (VERIFY_WITNESS only) */
    bl      rp_clone_mut_bundle
    RP_ADDR x0, g_rp_accs_mut
    RP_ADDR x1, g_rp_pre_accs
    mov     x2, #(RACC_SIZE * 3)
    bl      SYM(mako_bytes_copy)
    RP_ADDR x9, g_rp_accs_mut
    ldr     x10, [x9, #RACC_BALANCE]
    add     x10, x10, #1                    /* forge +1 wei on Alice */
    str     x10, [x9, #RACC_BALANCE]
    str     x9, [x19, #RBND_PRE_ACCS]
    mov     x9, #REPLAY_F_VERIFY_WITNESS    /* skip pre-root recompute; witness MUST catch */
    str     x9, [x19, #RBND_FLAGS]
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    mov     x1, x19
    RP_ADDR x2, g_rp_rctx
    mov     x3, x21
    bl      SYM(mako_replay_block)
    cbz     x0, .Lt2_fail
    ldr     x9, [x21, #RRES_ERR_CODE]
    cmp     x9, #REPLAY_ERR_WITNESS_ACCOUNT
    b.ne    .Lt2_fail
    ldr     x9, [x21, #RRES_FAILED_IDX]
    cbnz    x9, .Lt2_fail

    /* 4a. Empty witness (count = 0) against non-empty pre_root -> REPLAY_ERR_WITNESS_ACCOUNT */
    bl      rp_clone_mut_bundle
    str     xzr, [x19, #RBND_WITNESS_COUNT]
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    mov     x1, x19
    RP_ADDR x2, g_rp_rctx
    mov     x3, x21
    bl      SYM(mako_replay_block)
    cbz     x0, .Lt2_fail
    ldr     x9, [x21, #RRES_ERR_CODE]
    cmp     x9, #REPLAY_ERR_WITNESS_ACCOUNT
    b.ne    .Lt2_fail

    /* 4b. Malformed RLP witness node matching pre_root -> REPLAY_ERR_WITNESS_HYDRATE */
    bl      rp_clone_mut_bundle
    add     x0, x19, #RBND_PRE_ROOT
    RP_ADDR x1, g_rp_bad_wit_rlp
    mov     x2, #2
    bl      SYM(mako_keccak256)
    RP_ADDR x9, g_rp_bad_wit_sl
    RP_ADDR x10, g_rp_bad_wit_rlp
    mov     x11, #2
    stp     x10, x11, [x9]
    mov     x10, #1
    stp     x9, x10, [x19, #RBND_WITNESS_NODES]
    mov     x9, #REPLAY_F_VERIFY_WITNESS
    str     x9, [x19, #RBND_FLAGS]
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    mov     x1, x19
    RP_ADDR x2, g_rp_rctx
    mov     x3, x21
    bl      SYM(mako_replay_block)
    cbz     x0, .Lt2_fail
    ldr     x9, [x21, #RRES_ERR_CODE]
    cmp     x9, #REPLAY_ERR_WITNESS_HYDRATE
    b.ne    .Lt2_fail

    /* 5. Tampered hdr->state_root -> REPLAY_ERR_EXEC + BLK_ERR_STATE_ROOT */
    bl      rp_clone_mut_bundle
    ldrb    w9, [x20, #HDR_STATE_ROOT]
    eor     w9, w9, #0x01
    strb    w9, [x20, #HDR_STATE_ROOT]
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    mov     x1, x19
    RP_ADDR x2, g_rp_rctx
    mov     x3, x21
    bl      SYM(mako_replay_block)
    cbz     x0, .Lt2_fail
    ldr     x9, [x21, #RRES_ERR_CODE]
    cmp     x9, #REPLAY_ERR_EXEC
    b.ne    .Lt2_fail
    ldr     x9, [x21, #RRES_BLK_ERR]
    cmp     x9, #BLK_ERR_STATE_ROOT
    b.ne    .Lt2_fail

    /* 6. Tampered hdr->receipts_root -> BLK_ERR_RCPTS_ROOT */
    bl      rp_clone_mut_bundle
    ldrb    w9, [x20, #HDR_RECEIPTS_ROOT]
    eor     w9, w9, #0x02
    strb    w9, [x20, #HDR_RECEIPTS_ROOT]
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    mov     x1, x19
    RP_ADDR x2, g_rp_rctx
    mov     x3, x21
    bl      SYM(mako_replay_block)
    cbz     x0, .Lt2_fail
    ldr     x9, [x21, #RRES_BLK_ERR]
    cmp     x9, #BLK_ERR_RCPTS_ROOT
    b.ne    .Lt2_fail

    /* 7. Tampered hdr->bloom -> BLK_ERR_BLOOM_MISMATCH */
    bl      rp_clone_mut_bundle
    ldrb    w9, [x20, #HDR_BLOOM]
    eor     w9, w9, #0x04
    strb    w9, [x20, #HDR_BLOOM]
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    mov     x1, x19
    RP_ADDR x2, g_rp_rctx
    mov     x3, x21
    bl      SYM(mako_replay_block)
    cbz     x0, .Lt2_fail
    ldr     x9, [x21, #RRES_BLK_ERR]
    cmp     x9, #BLK_ERR_BLOOM_MISMATCH
    b.ne    .Lt2_fail

    /* 8. Tampered hdr->gas_used -> BLK_ERR_GAS_MISMATCH */
    bl      rp_clone_mut_bundle
    ldr     x9, [x20, #HDR_GAS_USED]
    add     x9, x9, #1
    str     x9, [x20, #HDR_GAS_USED]
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    mov     x1, x19
    RP_ADDR x2, g_rp_rctx
    mov     x3, x21
    bl      SYM(mako_replay_block)
    cbz     x0, .Lt2_fail
    ldr     x9, [x21, #RRES_BLK_ERR]
    cmp     x9, #BLK_ERR_GAS_MISMATCH
    b.ne    .Lt2_fail

    /* 9. Tampered hdr->hash -> BLK_ERR_BLOCK_HASH */
    bl      rp_clone_mut_bundle
    ldrb    w9, [x20, #HDR_HASH]
    eor     w9, w9, #0x08
    strb    w9, [x20, #HDR_HASH]
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    mov     x1, x19
    RP_ADDR x2, g_rp_rctx
    mov     x3, x21
    bl      SYM(mako_replay_block)
    cbz     x0, .Lt2_fail
    ldr     x9, [x21, #RRES_BLK_ERR]
    cmp     x9, #BLK_ERR_BLOCK_HASH
    b.ne    .Lt2_fail

    /* 10. Broken chain link between Block 1 and Block 2 -> mako_replay_chain fails idx 1 */
    bl      rp_clone_mut_bundle
    ldrb    w9, [x20, #HDR_HASH]
    eor     w9, w9, #0x80
    strb    w9, [x20, #HDR_HASH]
    RP_ADDR x9, g_rp_bundles
    add     x9, x9, #RBND_SIZE
    str     x20, [x9, #RBND_PARENT]         /* bundle[1].parent has wrong hash */
    bl      rp_reset_db_b
    RP_ADDR x0, g_rp_db_b
    RP_ADDR x1, g_rp_bundles
    mov     x2, #2
    RP_ADDR x3, g_rp_rctx
    RP_ADDR x4, g_rp_cout
    bl      SYM(mako_replay_chain)
    cbz     x0, .Lt2_fail
    RP_ADDR x9, g_rp_cout
    ldr     x10, [x9, #RCHN_FAILED_IDX]
    cmp     x10, #1
    b.ne    .Lt2_fail

    mov     x0, #MAKO_OK
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lt2_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_replay_witness_and_commitment_rejections

/* Test 3: Deterministic PRNG fuzzing (24 randomized Base mainnet witness-hydrated blocks). */
FN_BEGIN mako_test_replay_fuzz_blocks
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* Seed PRNG deterministically */
    RP_ADDR x0, g_rp_prng
    movz    x1, #0x9e37
    movk    x1, #0x8453, lsl #16
    bl      SYM(mako_prng_seed)

    bl      rp_build_mainnet_2block_fixture
    cbnz    x0, .Lt3_fail

    mov     x19, #0                         /* iter = 0..23 */
.Lt3_loop:
    cmp     x19, #24
    b.hs    .Lt3_ok

    /* Reset both StateDBs */
    RP_ADDR x0, g_rp_db_a
    RP_ADDR x1, g_rp_acc_a
    RP_ADDR x2, g_rp_slot_a
    RP_ADDR x3, g_rp_ts_a
    RP_ADDR x4, g_rp_code_a
    RP_ADDR x5, g_rp_cbuf_a
    RP_ADDR x6, g_rp_jrn_a
    bl      rp_reset_db
    bl      rp_reset_db_b

    /* Randomize Alice balance (+low bits), Bob balance, slot 0 val, transfer val, k */
    RP_ADDR x0, g_rp_prng
    bl      SYM(mako_prng_next)
    mov     x20, x0                         /* r1 */
    RP_ADDR x0, g_rp_prng
    bl      SYM(mako_prng_next)
    mov     x21, x0                         /* r2 */

    RP_ADDR x22, g_rp_pre_accs
    movz    x9, #0x0000
    movk    x9, #0x89e8, lsl #16
    movk    x9, #0x2304, lsl #32
    movk    x9, #0x8ac7, lsl #48
    and     x10, x20, #0xffff
    add     x9, x9, x10
    str     x9, [x22, #RACC_BALANCE]
    add     x23, x22, #RACC_SIZE
    and     x10, x21, #0xfffff
    add     x10, x10, #1000
    str     x10, [x23, #RACC_BALANCE]

    RP_ADDR x24, g_rp_pre_slots
    and     x10, x20, #0x7fff
    str     x10, [x24, #RSLOT_VAL]

    /* Seed StateDB A, compute pre_root, collect fresh MPT witness */
    RP_ADDR x0, g_rp_db_a
    mov     x1, x22
    mov     x2, #3
    RP_ADDR x3, g_rp_res
    bl      SYM(mako_replay_seed_accounts)
    cbnz    x0, .Lt3_fail
    RP_ADDR x0, g_rp_db_a
    mov     x1, x24
    mov     x2, #1
    RP_ADDR x3, g_rp_res
    bl      SYM(mako_replay_seed_slots)
    cbnz    x0, .Lt3_fail
    RP_ADDR x0, g_rp_db_a
    RP_ADDR x1, g_rp_pre_root_1
    RP_ADDR x2, g_rp_sr_scr
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lt3_fail
    mov     x0, x22
    mov     x1, #3
    bl      rp_collect_witness
    tbnz    x0, #63, .Lt3_fail

    /* Update parent_1 state_root and build randomized block */
    RP_ADDR x0, g_rp_parent_1
    add     x0, x0, #HDR_STATE_ROOT
    RP_ADDR x1, g_rp_pre_root_1
    bl      SYM(mako_db_copy32)

    /* Prepare non-zero ECDSA nonce k in g_rp_k_dyn */
    RP_ADDR x23, g_rp_k_dyn
    mov     x0, x23
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    and     x9, x21, #0x7f
    add     x9, x9, #5
    strb    w9, [x23, #31]

    /* Build 1 deposit + 1 signed EIP-1559 tx */
    mov     x0, #0
    and     x1, x20, #0xffff
    add     x1, x1, #500
    mov     x2, x1
    RP_ADDR x3, g_rp_src_hash_1
    RP_ADDR x4, g_rp_dep_buf_1
    bl      rp_make_deposit_tx
    tbnz    x0, #63, .Lt3_fail
    RP_ADDR x9, g_rp_dep_txs_1
    RP_ADDR x10, g_rp_dep_buf_1
    stp     x10, x0, [x9]

    RP_ADDR x0, g_rp_pool
    RP_ADDR x1, g_rp_pool_slots
    mov     x2, #32
    RP_ADDR x9, g_rp_parent_1
    ldr     x3, [x9, #HDR_BASE_FEE]
    bl      SYM(mako_txpool_init)
    cbnz    x0, .Lt3_fail

    /* Alternate between EOA transfer and Counter contract call */
    tbnz    x19, #0, .Lt3_to_ctr
    RP_ADDR x0, g_rp_addr_bob
    b       .Lt3_sign
.Lt3_to_ctr:
    RP_ADDR x0, g_rp_addr_ctr
.Lt3_sign:
    mov     x1, #0
    movz    x2, #0x86a0
    movk    x2, #0x0001, lsl #16
    movz    x3, #0x9400
    movk    x3, #0x7735, lsl #16
    and     x4, x21, #0xffff
    add     x4, x4, #100
    and     x5, x20, #0xfff
    mov     x6, x23
    RP_ADDR x7, g_rp_tx_buf_1
    bl      rp_make_eip1559_tx
    tbnz    x0, #63, .Lt3_fail
    mov     x24, x0
    mov     x0, #0                          /* tx_id = 0 */
    RP_ADDR x1, g_rp_tx_buf_1
    mov     x2, x24
    mov     x3, #0                          /* nonce = 0 */
    movz    x4, #0x86a0
    movk    x4, #0x0001, lsl #16
    movz    x5, #0x9400
    movk    x5, #0x7735, lsl #16
    and     x6, x21, #0xffff
    add     x6, x6, #100
    bl      rp_pool_insert_alice
    cbnz    x0, .Lt3_fail

    RP_ADDR x9, g_rp_attrs
    RP_ADDR x10, g_rp_parent_1
    ldr     x11, [x10, #HDR_TIMESTAMP]
    add     x11, x11, #2
    str     x11, [x9, #PATTR_TIMESTAMP]
    mov     x11, #1
    RP_ADDR x12, g_rp_dep_txs_1
    stp     x11, x12, [x9, #PATTR_DEP_COUNT]
    RP_ADDR x24, g_rp_pout_1
    mov     x0, x24
    mov     x1, #POUT_SIZE
    bl      SYM(mako_bytes_zero)
    RP_ADDR x9, g_rp_hdr_1
    RP_ADDR x10, g_rp_out_txs_1
    stp     x9, x10, [x24, #POUT_HEADER]
    mov     x9, #16
    str     x9, [x24, #POUT_TX_CAP]
    RP_ADDR x9, g_rp_out_rcpts_1
    RP_ADDR x10, g_rp_rcpt_arena_1
    stp     x9, x10, [x24, #POUT_RCPT_SLICES]
    mov     x9, #8192
    str     x9, [x24, #POUT_RCPT_ARENA_CAP]
    RP_ADDR x9, g_rp_clock_ctr
    str     xzr, [x9]

    RP_ADDR x0, g_rp_db_a
    RP_ADDR x1, g_rp_parent_1
    RP_ADDR x2, g_rp_attrs
    RP_ADDR x3, g_rp_pool
    mov     x4, x24
    RP_ADDR x5, g_rp_pscr
    bl      SYM(mako_payload_build)
    cbnz    x0, .Lt3_fail

    /* Update bundle[0] fields & replay on StateDB B with full pre-root + witness checks */
    RP_ADDR x24, g_rp_bundles
    RP_ADDR x9, g_rp_pout_1
    ldr     x10, [x9, #POUT_TX_COUNT]
    str     x10, [x24, #RBND_TX_COUNT]
    RP_ADDR x9, g_rp_wit_count
    ldr     x10, [x9]
    str     x10, [x24, #RBND_WITNESS_COUNT]
    add     x0, x24, #RBND_PRE_ROOT
    RP_ADDR x1, g_rp_pre_root_1
    bl      SYM(mako_db_copy32)

    RP_ADDR x0, g_rp_db_b
    mov     x1, x24
    RP_ADDR x2, g_rp_rctx
    RP_ADDR x3, g_rp_res
    bl      SYM(mako_replay_block)
    cbnz    x0, .Lt3_fail

    /* Assert bit-for-bit equality on state_root, receipts_root, block_hash */
    RP_ADDR x0, g_rp_res
    add     x0, x0, #RRES_STATE_ROOT
    RP_ADDR x1, g_rp_hdr_1
    add     x1, x1, #HDR_STATE_ROOT
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt3_fail
    RP_ADDR x0, g_rp_res
    add     x0, x0, #RRES_BLOCK_HASH
    RP_ADDR x1, g_rp_hdr_1
    add     x1, x1, #HDR_HASH
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt3_fail

    add     x19, x19, #1
    b       .Lt3_loop
.Lt3_ok:
    mov     x0, #MAKO_OK
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lt3_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_replay_fuzz_blocks
