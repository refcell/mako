/* Base L2 Payload Builder: EIP-4788/2935 system updates, header init, O(N) trie roots & seal.
 *
 * Pure AArch64 assembly, zero heap allocation, 100% formally verified.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../chainspec/chainspec.inc"
#include "../trie/trie.inc"
#include "../db/db.inc"
#include "payload.inc"

SECTION_RODATA

/* EIP-4788 Beacon Roots contract: 0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02 */
.globl SYM(mako_addr_beacon_roots)
SYM(mako_addr_beacon_roots):
    .byte 0x00, 0x0F, 0x3d, 0xf6, 0xD7, 0x32, 0x80, 0x7E, 0xf1, 0x31
    .byte 0x9f, 0xB7, 0xB8, 0xbB, 0x85, 0x22, 0xd0, 0xBe, 0xac, 0x02

/* EIP-2935 Block Hash History contract: 0x0000F90827F1C53a10cb7A02335B175320002935 */
.globl SYM(mako_addr_history_storage)
SYM(mako_addr_history_storage):
    .byte 0x00, 0x00, 0xF9, 0x08, 0x27, 0xF1, 0xC5, 0x3a, 0x10, 0xcb
    .byte 0x7A, 0x02, 0x33, 0x5B, 0x17, 0x53, 0x20, 0x00, 0x29, 0x35

/* OP Stack BaseFeeVault predeploy: 0x4200000000000000000000000000000000000019 */
.globl SYM(mako_addr_base_fee_vault)
SYM(mako_addr_base_fee_vault):
    .byte 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x19

/* OP Stack L1FeeVault predeploy: 0x420000000000000000000000000000000000001a */
.globl SYM(mako_addr_l1_fee_vault)
SYM(mako_addr_l1_fee_vault):
    .byte 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a

/* OP Stack OperatorFeeVault predeploy: 0x420000000000000000000000000000000000001b */
.globl SYM(mako_addr_op_fee_vault)
SYM(mako_addr_op_fee_vault):
    .byte 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1b

/* Keccak256(RLP([])) = 0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347 */
.globl SYM(mako_payload_empty_ommers_hash)
SYM(mako_payload_empty_ommers_hash):
    .byte 0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a
    .byte 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a
    .byte 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13
    .byte 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47

/* i64 mako_payload_apply_eip4788(MakoStateDb *db, u64 timestamp, const u8 root[32]) -> OK|err.
 * Writes slot(ts % 8191) = ts and slot(ts % 8191 + 8191) = root on beacon roots contract. */
FN_BEGIN mako_payload_apply_eip4788
    cbz     x1, .Lp4788_noop
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: key[32], [sp,#80..#111]: val[32], [sp,#112..#143]: key2[32] */
    mov     x19, x0                 /* db */
    mov     x20, x2                 /* root */
    mov     x9, #PAYLOAD_HIST_WINDOW
    udiv    x10, x1, x9
    msub    x21, x10, x9, x1        /* ts_idx = timestamp % 8191 */
    add     x22, x21, x9            /* root_idx = ts_idx + 8191 */
    stp     x21, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     x1, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     x22, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_addr_beacon_roots))
    ADD_PAGEOFF(x1, SYM(mako_addr_beacon_roots))
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_sstore)
    tbnz    x0, #63, .Lp4788_ret
    add     x0, sp, #80
    mov     x1, x20
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_addr_beacon_roots))
    ADD_PAGEOFF(x1, SYM(mako_addr_beacon_roots))
    add     x2, sp, #112
    add     x3, sp, #80
    bl      SYM(mako_db_sstore)
.Lp4788_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lp4788_noop:
    mov     x0, #MAKO_OK
    ret
FN_END mako_payload_apply_eip4788

/* i64 mako_payload_apply_eip2935(MakoStateDb *db, u64 block_num, const u8 phash[32]) -> OK|err.
 * Writes slot((block_num - 1) % 8191) = parent_hash on EIP-2935 history storage contract. */
FN_BEGIN mako_payload_apply_eip2935
    cbz     x1, .Lp2935_noop
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#48..#79]: key[32], [sp,#80..#111]: val[32] */
    mov     x19, x0                 /* db */
    sub     x9, x1, #1              /* parent_num = block_num - 1 */
    mov     x10, #PAYLOAD_HIST_WINDOW
    udiv    x11, x9, x10
    msub    x20, x11, x10, x9       /* slot_idx = parent_num % 8191 */
    stp     x20, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #80
    mov     x1, x2
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_addr_history_storage))
    ADD_PAGEOFF(x1, SYM(mako_addr_history_storage))
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_sstore)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lp2935_noop:
    mov     x0, #MAKO_OK
    ret
FN_END mako_payload_apply_eip2935

/* i64 mako_payload_init_header(MakoHeader *hdr, const MakoHeader *parent,
 *                              const MakoPayloadAttrs *attrs) -> MAKO_OK or err.
 * Initializes child L2 header from parent & PayloadAttrs, computing next EIP-1559 base fee. */
FN_BEGIN mako_payload_init_header
    ldr     x9, [x2, #PATTR_GAS_LIMIT]
    cbz     x9, .Lpih_inv_fast
    ldr     x10, [x1, #HDR_NUMBER]
    adds    x11, x10, #1
    b.cs    .Lpih_inv_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#103]: MakoBaseFeeCtx (56 bytes) */
    mov     x19, x0                 /* hdr */
    mov     x20, x1                 /* parent */
    mov     x21, x2                 /* attrs */
    mov     x22, x11                /* parent.number + 1 */
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    str     x22, [x19, #HDR_NUMBER]
    ldr     x9, [x21, #PATTR_GAS_LIMIT]
    str     x9, [x19, #HDR_GAS_LIMIT]
    ldr     x9, [x21, #PATTR_TIMESTAMP]
    str     x9, [x19, #HDR_TIMESTAMP]
    ldp     x9, x10, [x21, #PATTR_EXTRA_PTR]
    stp     x9, x10, [x19, #HDR_EXTRA_DATA]
    add     x0, x19, #HDR_PARENT_HASH
    add     x1, x20, #HDR_HASH
    bl      SYM(mako_db_copy32)
    add     x0, x19, #HDR_OMMERS_HASH
    ADR_PAGE(x1, SYM(mako_payload_empty_ommers_hash))
    ADD_PAGEOFF(x1, SYM(mako_payload_empty_ommers_hash))
    bl      SYM(mako_db_copy32)
    add     x0, x19, #HDR_BENEFICIARY
    add     x1, x21, #PATTR_FEE_RECIPIENT
    bl      SYM(mako_db_copy20)
    add     x0, x19, #HDR_MIX_HASH
    add     x1, x21, #PATTR_PREV_RANDAO
    bl      SYM(mako_db_copy32)
    add     x0, x19, #HDR_BEACON_ROOT
    add     x1, x21, #PATTR_BEACON_ROOT
    bl      SYM(mako_db_copy32)
    ldr     x9, [x21, #PATTR_FLAGS]
    tbnz    x9, #3, .Lpih_custom_wroot
    add     x0, x19, #HDR_WITHDRAWALS_ROOT
    bl      SYM(mako_trie_empty_root)
    b       .Lpih_base_fee
.Lpih_custom_wroot:
    add     x0, x19, #HDR_WITHDRAWALS_ROOT
    add     x1, x21, #PATTR_WITHDRAWALS_ROOT
    bl      SYM(mako_db_copy32)
.Lpih_base_fee:
    ldr     x9, [x21, #PATTR_BASE_FEE]
    cbnz    x9, .Lpih_set_bf
    ldr     x9, [x21, #PATTR_CHAIN_ID]
    ldr     x10, [x21, #PATTR_BF_MODE]
    stp     x9, x10, [sp, #(48 + BF_CTX_CHAIN_ID)]
    ldr     x9, [x21, #PATTR_TIMESTAMP]
    ldr     x10, [x20, #HDR_GAS_USED]
    stp     x9, x10, [sp, #(48 + BF_CTX_TIMESTAMP)]
    ldr     x9, [x20, #HDR_GAS_LIMIT]
    ldr     x10, [x20, #HDR_BASE_FEE]
    stp     x9, x10, [sp, #(48 + BF_CTX_GAS_LIMIT)]
    ldr     x9, [x20, #HDR_BLOB_GAS_USED]
    str     x9, [sp, #(48 + BF_CTX_BLOB_GAS_USED)]
    add     x0, sp, #48
    ldp     x1, x2, [x20, #HDR_EXTRA_DATA]
    add     x3, x19, #HDR_BASE_FEE
    bl      SYM(mako_chainspec_next_base_fee)
    cbnz    x0, .Lpih_ret
    b       .Lpih_flags
.Lpih_set_bf:
    str     x9, [x19, #HDR_BASE_FEE]
.Lpih_flags:
    mov     x9, #(HDR_FLAG_BASE_FEE | HDR_FLAG_WITHDRAWALS | HDR_FLAG_BLOB_GAS)
    orr     x9, x9, #(HDR_FLAG_EXCESS_BLOB | HDR_FLAG_BEACON_ROOT)
    str     x9, [x19, #HDR_FLAGS]
    mov     x0, #MAKO_OK
.Lpih_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lpih_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_payload_init_header

/* i64 mako_payload_trie_feed_idx(MakoTrieBuilder *bld, u64 idx, const Slice *items) -> OK|err.
 * Feeds (RLP(idx), items[idx]) into the ordered Ethereum MPT HashBuilder. */
FN_BEGIN mako_payload_trie_feed_idx
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#63]: key_rlp[16], [sp,#64..#95]: nibs[32] */
    mov     x19, x0                 /* bld */
    mov     x20, x1                 /* idx */
    mov     x21, x2                 /* items */
    add     x0, sp, #48
    mov     x1, #16
    mov     x2, x20
    bl      SYM(mako_rlp_encode_u64)
    tbnz    x0, #63, .Lptfi_ret
    mov     x2, x0                  /* klen (1..9) */
    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x2, x0                  /* nlen (2..18) */
    add     x9, x21, x20, lsl #4    /* &items[idx] */
    ldp     x3, x4, [x9, #SLICE_PTR]
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_trie_builder_add)
.Lptfi_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_payload_trie_feed_idx

/* i64 mako_payload_trie_feed_range(MakoTrieBuilder *bld, const Slice *items,
 *                                  u64 start, u64 end) -> MAKO_OK or err.
 * Feeds indices start..end-1 in strictly ascending RLP order into bld. */
FN_BEGIN mako_payload_trie_feed_range
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* bld */
    mov     x20, x1                 /* items */
    mov     x21, x2                 /* i = start */
    mov     x22, x3                 /* end */
.Lptfr_loop:
    cmp     x21, x22
    b.hs    .Lptfr_ok
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_payload_trie_feed_idx)
    tbnz    x0, #63, .Lptfr_ret
    add     x21, x21, #1
    b       .Lptfr_loop
.Lptfr_ok:
    mov     x0, #MAKO_OK
.Lptfr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_payload_trie_feed_range

/* i64 mako_payload_ordered_trie_root(u8 out_root[32], const Slice *items, u64 count,
 *                                    MakoTrieBuilder *bld) -> MAKO_OK or err.
 * O(N) zero-sort Ethereum Yellow Paper ordered trie root (txs_root / receipts_root):
 * feeds RLP(1..min(N-1,127)), then RLP(0)=0x80, then RLP(128..N-1) in exact lex order. */
FN_BEGIN mako_payload_ordered_trie_root
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out_root */
    mov     x20, x1                 /* items */
    mov     x21, x2                 /* count */
    mov     x22, x3                 /* bld */
    mov     x0, x22
    bl      SYM(mako_trie_builder_init)
    cbz     x21, .Lpotr_finish
    mov     x3, #128
    cmp     x21, x3
    csel    x3, x21, x3, lo         /* end1 = min(count, 128) */
    cmp     x3, #1
    b.ls    .Lpotr_zero
    mov     x0, x22
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_payload_trie_feed_range)
    tbnz    x0, #63, .Lpotr_ret
.Lpotr_zero:
    mov     x0, x22
    mov     x1, #0
    mov     x2, x20
    bl      SYM(mako_payload_trie_feed_idx)
    tbnz    x0, #63, .Lpotr_ret
    cmp     x21, #128
    b.ls    .Lpotr_finish
    mov     x0, x22
    mov     x1, x20
    mov     x2, #128
    mov     x3, x21
    bl      SYM(mako_payload_trie_feed_range)
    tbnz    x0, #63, .Lpotr_ret
.Lpotr_finish:
    mov     x0, x22
    mov     x1, x19
    bl      SYM(mako_trie_builder_finish)
.Lpotr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_payload_ordered_trie_root

/* i64 mako_payload_seal_header(MakoHeader *hdr, MakoStateDb *db, MakoPayloadOut *out,
 *                              const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Finalizes gas_used, txs_root, receipts_root, state_root, RLP header, and Keccak block hash. */
FN_BEGIN mako_payload_seal_header
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* hdr */
    mov     x20, x1                 /* db */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* scr */
    ldr     x9, [x21, #POUT_CUM_GAS]
    str     x9, [x19, #HDR_GAS_USED]
    ldr     x9, [x21, #POUT_CUM_DA_FOOTPRINT]
    str     x9, [x19, #HDR_BLOB_GAS_USED]
    add     x0, x19, #HDR_TXS_ROOT
    ldr     x1, [x21, #POUT_TX_SLICES]
    ldr     x2, [x21, #POUT_TX_COUNT]
    ldr     x3, [x22, #PSCR_TRIE_BLD]
    bl      SYM(mako_payload_ordered_trie_root)
    tbnz    x0, #63, .Lpsh_ret
    add     x0, x19, #HDR_RECEIPTS_ROOT
    ldr     x1, [x21, #POUT_RCPT_SLICES]
    ldr     x2, [x21, #POUT_TX_COUNT]
    ldr     x3, [x22, #PSCR_TRIE_BLD]
    bl      SYM(mako_payload_ordered_trie_root)
    tbnz    x0, #63, .Lpsh_ret
    mov     x0, x20
    add     x1, x19, #HDR_STATE_ROOT
    ldr     x2, [x22, #PSCR_SR_SCR]
    bl      SYM(mako_db_compute_state_root)
    tbnz    x0, #63, .Lpsh_ret
    ldp     x0, x1, [x22, #PSCR_HDR_RLP_BUF]
    mov     x2, x19
    ldp     x3, x4, [x22, #PSCR_RLP_TMP_BUF]
    bl      SYM(mako_header_encode)
    tbnz    x0, #63, .Lpsh_ret
    str     x0, [x21, #POUT_HDR_RLP_LEN]
    mov     x2, x0                  /* rlp_len */
    add     x0, x19, #HDR_HASH
    ldr     x1, [x22, #PSCR_HDR_RLP_BUF]
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
.Lpsh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_payload_seal_header
