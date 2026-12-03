/* Native E2E cryptographic, V1..V4 SSZ+Snappy wire codec, BlockValidity,
 * topic retirement, and seeded PRNG fuzz tests for src/consensus/p2p/envelope.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

SECTION_RODATA
/* Public Ethereum dev mnemonic ("test ... junk") account 0 keypair:
 * address = 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266 */
L_env_dev0_priv:
    .byte 0xac, 0x09, 0x74, 0xbe, 0xc3, 0x9a, 0x17, 0xe3
    .byte 0x6b, 0xa4, 0xa6, 0xb4, 0xd2, 0x38, 0xff, 0x94
    .byte 0x4b, 0xac, 0xb4, 0x78, 0xcb, 0xed, 0x5e, 0xfc
    .byte 0xae, 0x78, 0x4d, 0x7b, 0xf4, 0xf2, 0xff, 0x80
L_env_dev0_addr:
    .byte 0xf3, 0x9f, 0xd6, 0xe5, 0x1a, 0xad, 0x88, 0xf6, 0xf4, 0xce
    .byte 0x6a, 0xb8, 0x82, 0x72, 0x79, 0xcf, 0xff, 0xb9, 0x22, 0x66
L_env_wrong_addr:
    .fill 20, 1, 0x55
L_env_nonce_k:
    .byte 0x21, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    .byte 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x02
    .byte 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09
    .byte 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x21
L_env_extra:
    .byte 0x00, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x06
L_env_tx0:
    .byte 0x7e, 0xc0, 0x01, 0x02, 0x03
L_env_tx1:
    .byte 0x02, 0xf8, 0x04, 0xaa, 0xbb, 0xcc, 0xdd

SECTION_BSS
.p2align 4
L_env_cfg:
    .space RCFG_SIZE
L_env_seen:
    .space SEEN_SIZE
L_env_in:
    .space P2PPL_SIZE
L_env_out:
    .space P2PPL_SIZE
L_env_txs_in:
    .space 256
L_env_txs_out:
    .space 256
L_env_raw:
    .space 4096
L_env_wire:
    .space 4096
L_env_decomp:
    .space 4096
L_env_scratch:
    .space 2048
L_env_tx_blob:
    .space 512
L_env_extra_buf:
    .space 64
L_env_prng:
    .space 32

.text

/* u64 mako_test_p2p_envelope_and_validity(void) -> 0 on pass, nonzero error code on fail. */
FN_BEGIN mako_test_p2p_envelope_and_validity
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* === 1. Fixed lengths V1..V4 and invalid === */
    mov     x0, #MAKO_P2P_V1
    bl      SYM(mako_p2p_ssz_fixed_len)
    cmp     x0, #508
    b.ne    .Lfail1
    mov     x0, #MAKO_P2P_V2
    bl      SYM(mako_p2p_ssz_fixed_len)
    cmp     x0, #512
    b.ne    .Lfail1
    mov     x0, #MAKO_P2P_V3
    bl      SYM(mako_p2p_ssz_fixed_len)
    cmp     x0, #528
    b.ne    .Lfail1
    mov     x0, #MAKO_P2P_V4
    bl      SYM(mako_p2p_ssz_fixed_len)
    cmp     x0, #560
    b.ne    .Lfail1
    mov     x0, #5
    bl      SYM(mako_p2p_ssz_fixed_len)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail1

    /* === 2. RollupConfig fork schedule & topic retirement (60s window) === */
    ADR_PAGE(x19, L_env_cfg)
    ADD_PAGEOFF(x19, L_env_cfg)
    mov     x1, #8453
    str     x1, [x19, #RCFG_L2_CHAIN_ID]
    mov     x1, #0
    str     x1, [x19, #RCFG_REGOLITH_TIME]
    mov     x1, #1000
    str     x1, [x19, #RCFG_CANYON_TIME]
    mov     x1, #1500
    str     x1, [x19, #RCFG_DELTA_TIME]
    mov     x1, #2000
    str     x1, [x19, #RCFG_ECOTONE_TIME]
    mov     x1, #2200
    str     x1, [x19, #RCFG_FJORD_TIME]
    mov     x1, #2400
    str     x1, [x19, #RCFG_GRANITE_TIME]
    mov     x1, #2600
    str     x1, [x19, #RCFG_HOLOCENE_TIME]
    mov     x1, #3000
    str     x1, [x19, #RCFG_ISTHMUS_TIME]
    mov     x1, #4000
    str     x1, [x19, #RCFG_JOVIAN_TIME]
    mov     x1, #-1
    str     x1, [x19, #RCFG_DENIM_TIME]

    /* Topic version at t=500 -> V1, 1000 -> V2, 2000 -> V3, 3000 -> V4. */
    mov     x0, x19
    mov     x1, #500
    bl      SYM(mako_p2p_topic_version)
    cmp     x0, #MAKO_P2P_V1
    b.ne    .Lfail2
    mov     x0, x19
    mov     x1, #1000
    bl      SYM(mako_p2p_topic_version)
    cmp     x0, #MAKO_P2P_V2
    b.ne    .Lfail2
    mov     x0, x19
    mov     x1, #2000
    bl      SYM(mako_p2p_topic_version)
    cmp     x0, #MAKO_P2P_V3
    b.ne    .Lfail2
    mov     x0, x19
    mov     x1, #3000
    bl      SYM(mako_p2p_topic_version)
    cmp     x0, #MAKO_P2P_V4
    b.ne    .Lfail2

    /* Retirement: at now=3059 (3059-60=2999 < 3000), V3 is still active; at 3060, V3 retired! */
    mov     x0, x19
    mov     x1, #MAKO_P2P_V3
    mov     x2, #3059
    bl      SYM(mako_p2p_topic_is_active)
    cmp     x0, #1
    b.ne    .Lfail3
    mov     x0, x19
    mov     x1, #MAKO_P2P_V3
    mov     x2, #3060
    bl      SYM(mako_p2p_topic_is_active)
    cbnz    x0, .Lfail3
    mov     x0, x19
    mov     x1, #MAKO_P2P_V4
    mov     x2, #3060
    bl      SYM(mako_p2p_topic_is_active)
    cmp     x0, #1
    b.ne    .Lfail3

    /* === 3. Populate V1..V4 payload + 2 txs + 9B extra_data, test full SSZ+Snappy RT === */
    ADR_PAGE(x20, L_env_in)
    ADD_PAGEOFF(x20, L_env_in)
    ADR_PAGE(x21, L_env_out)
    ADD_PAGEOFF(x21, L_env_out)

    /* Prepare 2 tx slices. */
    ADR_PAGE(x1, L_env_txs_in)
    ADD_PAGEOFF(x1, L_env_txs_in)
    ADR_PAGE(x2, L_env_tx0)
    ADD_PAGEOFF(x2, L_env_tx0)
    mov     x3, #5
    stp     x2, x3, [x1, #0]
    ADR_PAGE(x2, L_env_tx1)
    ADD_PAGEOFF(x2, L_env_tx1)
    mov     x3, #7
    stp     x2, x3, [x1, #16]

    /* Populate embedded EngineExecPayload at x20 + P2PPL_PAYLOAD. */
    add     x4, x20, #P2PPL_PAYLOAD
    mov     x5, #0x11
    strb    w5, [x4, #ENGP_PARENT_HASH]
    mov     x5, #0x22
    strb    w5, [x4, #ENGP_FEE_RECIPIENT]
    mov     x5, #0x33
    strb    w5, [x4, #ENGP_STATE_ROOT]
    mov     x5, #0x44
    strb    w5, [x4, #ENGP_RECEIPTS_ROOT]
    mov     x5, #0x55
    strb    w5, [x4, #ENGP_PREV_RANDAO]
    mov     x5, #1000
    str     x5, [x4, #ENGP_BASE_FEE]        /* base_fee = 1000 wei */
    mov     x5, #42
    str     x5, [x4, #ENGP_BLOCK_NUMBER]
    movz    x5, #0x4b40
    movk    x5, #0x004c, lsl #16            /* gas_limit = 5_000_000 */
    str     x5, [x4, #ENGP_GAS_LIMIT]
    movz    x5, #0x5208                     /* gas_used = 21_000 */
    str     x5, [x4, #ENGP_GAS_USED]
    mov     x5, #3500                       /* timestamp = 3500 (Isthmus active!) */
    str     x5, [x4, #ENGP_TIMESTAMP]
    str     xzr, [x4, #ENGP_BLOB_GAS_USED]
    str     xzr, [x4, #ENGP_EXCESS_BLOB_GAS]
    mov     x5, #0x77
    strb    w5, [x4, #ENGP_WITHDRAWALS_ROOT]
    mov     x5, #0x88
    strb    w5, [x4, #ENGP_BEACON_ROOT]
    ADR_PAGE(x5, L_env_extra)
    ADD_PAGEOFF(x5, L_env_extra)
    str     x5, [x4, #ENGP_EXTRA_PTR]
    mov     x5, #9
    str     x5, [x4, #ENGP_EXTRA_LEN]
    str     x1, [x4, #ENGP_TXS_PTR]
    mov     x5, #2
    str     x5, [x4, #ENGP_TX_COUNT]

    /* Loop ver = 1..4 testing SSZ+Snappy encode & decode round-trip! */
    mov     x22, #MAKO_P2P_V1
.Lver_rt_loop:
    cmp     x22, #MAKO_P2P_V4
    b.hi    .Lver_rt_done
    str     x22, [x20, #P2PPL_VERSION]
    cmp     x22, #MAKO_P2P_V3
    cset    x5, hs
    str     x5, [x20, #P2PPL_HAS_BEACON]
    ADR_PAGE(x0, L_env_wire)
    ADD_PAGEOFF(x0, L_env_wire)
    mov     x1, #4096
    mov     x2, x20
    ADR_PAGE(x3, L_env_raw)
    ADD_PAGEOFF(x3, L_env_raw)
    mov     x4, #4096
    bl      SYM(mako_p2p_env_encode_snappy)
    tbnz    x0, #63, .Lfail4
    mov     x3, x0                          /* wire_len */
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, L_env_wire)
    ADD_PAGEOFF(x2, L_env_wire)
    ADR_PAGE(x4, L_env_decomp)
    ADD_PAGEOFF(x4, L_env_decomp)
    mov     x5, #4096
    ADR_PAGE(x6, L_env_txs_out)
    ADD_PAGEOFF(x6, L_env_txs_out)
    mov     x7, #16
    bl      SYM(mako_p2p_env_decode_snappy)
    tbnz    x0, #63, .Lfail5
    /* Verify decoded version, block_number, extra_len, tx_count, tx0/tx1 lens! */
    ldr     x5, [x21, #P2PPL_VERSION]
    cmp     x5, x22
    b.ne    .Lfail6
    ldr     x5, [x21, #(P2PPL_PAYLOAD + ENGP_BLOCK_NUMBER)]
    cmp     x5, #42
    b.ne    .Lfail6
    ldr     x5, [x21, #(P2PPL_PAYLOAD + ENGP_EXTRA_LEN)]
    cmp     x5, #9
    b.ne    .Lfail6
    ldr     x5, [x21, #(P2PPL_PAYLOAD + ENGP_TX_COUNT)]
    cmp     x5, #2
    b.ne    .Lfail6
    ADR_PAGE(x6, L_env_txs_out)
    ADD_PAGEOFF(x6, L_env_txs_out)
    ldr     x7, [x6, #8]
    cmp     x7, #5
    b.ne    .Lfail7
    ldr     x7, [x6, #24]
    cmp     x7, #7
    b.ne    .Lfail7
    add     x22, x22, #1
    b       .Lver_rt_loop
.Lver_rt_done:

    /* Reject non-empty withdrawals on V2+ (corrupt off_withdrawals < len). */
    mov     x0, #MAKO_P2P_V2
    str     x0, [x20, #P2PPL_VERSION]
    str     xzr, [x20, #P2PPL_HAS_BEACON]
    ADR_PAGE(x0, L_env_raw)
    ADD_PAGEOFF(x0, L_env_raw)
    mov     x1, #4096
    mov     x2, x20
    bl      SYM(mako_p2p_env_encode_raw)
    tbnz    x0, #63, .Lfail8
    mov     x23, x0                         /* raw_len */
    /* Append 1 garbage byte so off_withdrawals != ssz_len -> must fail! */
    mov     x0, x21
    mov     x1, #MAKO_P2P_V2
    ADR_PAGE(x2, L_env_raw)
    ADD_PAGEOFF(x2, L_env_raw)
    add     x3, x23, #1
    ADR_PAGE(x4, L_env_txs_out)
    ADD_PAGEOFF(x4, L_env_txs_out)
    mov     x5, #16
    bl      SYM(mako_p2p_env_decode_raw)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail8

    /* === 4. Full cryptographic E2E BlockValidity (V4 Isthmus + Jovian DaFootprint) === */
    /* Set tx_count = 0 so txs_root32 = NULL uses canonical EMPTY_ROOT_HASH. */
    add     x4, x20, #P2PPL_PAYLOAD
    str     xzr, [x4, #ENGP_TX_COUNT]
    mov     x5, #MAKO_P2P_V4
    str     x5, [x20, #P2PPL_VERSION]
    mov     x5, #1
    str     x5, [x20, #P2PPL_HAS_BEACON]

    /* Compute real canonical RLP block header hash and store in ENGP_BLOCK_HASH. */
    add     x0, x4, #ENGP_BLOCK_HASH
    mov     x1, #MAKO_P2P_V4
    mov     x2, x20
    mov     x3, x19                         /* cfg */
    mov     x4, #0                          /* txs_root32 = NULL (empty txs) */
    ADR_PAGE(x5, L_env_scratch)
    ADD_PAGEOFF(x5, L_env_scratch)
    mov     x6, #2048
    bl      SYM(mako_p2p_payload_block_hash)
    cbnz    x0, .Lfail9

    /* Encode raw envelope, sign raw[65..raw_len] with dev0 privkey, re-encode Snappy! */
    ADR_PAGE(x0, L_env_raw)
    ADD_PAGEOFF(x0, L_env_raw)
    mov     x1, #4096
    mov     x2, x20
    bl      SYM(mako_p2p_env_encode_raw)
    tbnz    x0, #63, .Lfail10
    mov     x23, x0                         /* raw_len */

    add     x0, x20, #P2PPL_SIG
    mov     x1, #8453                       /* Base mainnet chain_id */
    ADR_PAGE(x2, L_env_raw)
    ADD_PAGEOFF(x2, L_env_raw)
    add     x2, x2, #65                     /* signed_bytes */
    sub     x3, x23, #65                    /* signed_len */
    ADR_PAGE(x4, L_env_dev0_priv)
    ADD_PAGEOFF(x4, L_env_dev0_priv)
    ADR_PAGE(x5, L_env_nonce_k)
    ADD_PAGEOFF(x5, L_env_nonce_k)
    bl      SYM(mako_p2p_sign_envelope)
    cbnz    x0, .Lfail11

    /* Encode signed V4 envelope into Snappy wire, then decode_snappy into L_env_out. */
    ADR_PAGE(x0, L_env_wire)
    ADD_PAGEOFF(x0, L_env_wire)
    mov     x1, #4096
    mov     x2, x20
    ADR_PAGE(x3, L_env_raw)
    ADD_PAGEOFF(x3, L_env_raw)
    mov     x4, #4096
    bl      SYM(mako_p2p_env_encode_snappy)
    tbnz    x0, #63, .Lfail12
    mov     x3, x0
    mov     x0, x21
    mov     x1, #MAKO_P2P_V4
    ADR_PAGE(x2, L_env_wire)
    ADD_PAGEOFF(x2, L_env_wire)
    ADR_PAGE(x4, L_env_decomp)
    ADD_PAGEOFF(x4, L_env_decomp)
    mov     x5, #4096
    ADR_PAGE(x6, L_env_txs_out)
    ADD_PAGEOFF(x6, L_env_txs_out)
    mov     x7, #16
    bl      SYM(mako_p2p_env_decode_snappy)
    tbnz    x0, #63, .Lfail13
    mov     x24, x0                         /* dlen */

    /* Init SeenCache. */
    ADR_PAGE(x22, L_env_seen)
    ADD_PAGEOFF(x22, L_env_seen)
    mov     x0, x22
    bl      SYM(mako_p2p_seen_init)

    /* 4a. Valid block at now_ts = 3500 -> MAKO_BLKVAL_OK -> MAKO_P2P_ACCEPT. */
    mov     x0, x21
    mov     x1, x19
    mov     x2, x22
    ADR_PAGE(x3, L_env_dev0_addr)
    ADD_PAGEOFF(x3, L_env_dev0_addr)
    mov     x4, #3500
    ADR_PAGE(x5, L_env_decomp)
    ADD_PAGEOFF(x5, L_env_decomp)
    add     x5, x5, #65
    sub     x6, x24, #65
    mov     x7, #0
    bl      SYM(mako_p2p_block_valid)
    cmp     x0, #MAKO_BLKVAL_OK
    b.ne    .Lfail14
    bl      SYM(mako_p2p_verdict_to_acceptance)
    cmp     x0, #MAKO_P2P_ACCEPT
    b.ne    .Lfail14

    /* 4b. Duplicate block -> MAKO_BLKVAL_ERR_SEEN -> MAKO_P2P_IGNORE. */
    mov     x0, x21
    mov     x1, x19
    mov     x2, x22
    ADR_PAGE(x3, L_env_dev0_addr)
    ADD_PAGEOFF(x3, L_env_dev0_addr)
    mov     x4, #3500
    ADR_PAGE(x5, L_env_decomp)
    ADD_PAGEOFF(x5, L_env_decomp)
    add     x5, x5, #65
    sub     x6, x24, #65
    mov     x7, #0
    bl      SYM(mako_p2p_block_valid)
    cmp     x0, #MAKO_BLKVAL_ERR_SEEN
    b.ne    .Lfail15
    bl      SYM(mako_p2p_verdict_to_acceptance)
    cmp     x0, #MAKO_P2P_IGNORE
    b.ne    .Lfail15

    /* 4c. Wrong signer -> MAKO_BLKVAL_ERR_SIG -> MAKO_P2P_REJECT. */
    mov     x0, x21
    mov     x1, x19
    mov     x2, x22
    ADR_PAGE(x3, L_env_wrong_addr)
    ADD_PAGEOFF(x3, L_env_wrong_addr)
    mov     x4, #3500
    ADR_PAGE(x5, L_env_decomp)
    ADD_PAGEOFF(x5, L_env_decomp)
    add     x5, x5, #65
    sub     x6, x24, #65
    mov     x7, #0
    bl      SYM(mako_p2p_block_valid)
    cmp     x0, #MAKO_BLKVAL_ERR_SIG
    b.ne    .Lfail16
    bl      SYM(mako_p2p_verdict_to_acceptance)
    cmp     x0, #MAKO_P2P_REJECT
    b.ne    .Lfail16

    /* 4d. Timestamp too old (now=3561 -> delta=61 > 60) -> MAKO_BLKVAL_ERR_TIMESTAMP. */
    mov     x0, x21
    mov     x1, x19
    mov     x2, x22
    ADR_PAGE(x3, L_env_dev0_addr)
    ADD_PAGEOFF(x3, L_env_dev0_addr)
    mov     x4, #3561
    ADR_PAGE(x5, L_env_decomp)
    ADD_PAGEOFF(x5, L_env_decomp)
    add     x5, x5, #65
    sub     x6, x24, #65
    mov     x7, #0
    bl      SYM(mako_p2p_block_valid)
    cmp     x0, #MAKO_BLKVAL_ERR_TIMESTAMP
    b.ne    .Lfail17

    /* 4e. Corrupted block hash -> MAKO_BLKVAL_ERR_BLOCK_HASH. */
    ldrb    w5, [x21, #(P2PPL_PAYLOAD + ENGP_BLOCK_HASH)]
    eor     w5, w5, #0xff
    strb    w5, [x21, #(P2PPL_PAYLOAD + ENGP_BLOCK_HASH)]
    mov     x0, x21
    mov     x1, x19
    mov     x2, x22
    ADR_PAGE(x3, L_env_dev0_addr)
    ADD_PAGEOFF(x3, L_env_dev0_addr)
    mov     x4, #3500
    ADR_PAGE(x5, L_env_decomp)
    ADD_PAGEOFF(x5, L_env_decomp)
    add     x5, x5, #65
    sub     x6, x24, #65
    mov     x7, #0
    bl      SYM(mako_p2p_block_valid)
    cmp     x0, #MAKO_BLKVAL_ERR_BLOCK_HASH
    b.ne    .Lfail18
    /* Restore block hash. */
    ldrb    w5, [x21, #(P2PPL_PAYLOAD + ENGP_BLOCK_HASH)]
    eor     w5, w5, #0xff
    strb    w5, [x21, #(P2PPL_PAYLOAD + ENGP_BLOCK_HASH)]

    /* 4f. Pre-Jovian non-zero blob_gas_used -> ERR_BLOB_GAS; Jovian (ts=4000) -> OK! */
    mov     x5, #131072
    str     x5, [x21, #(P2PPL_PAYLOAD + ENGP_BLOB_GAS_USED)]
    mov     x0, x21
    mov     x1, x19
    bl      SYM(mako_p2p_validate_version_fields)
    cmp     x0, #MAKO_BLKVAL_ERR_BLOB_GAS
    b.ne    .Lfail19
    mov     x5, #4000                       /* Jovian active -> DaFootprint allows >0 */
    str     x5, [x21, #(P2PPL_PAYLOAD + ENGP_TIMESTAMP)]
    mov     x0, x21
    mov     x1, x19
    bl      SYM(mako_p2p_validate_version_fields)
    cmp     x0, #MAKO_BLKVAL_OK
    b.ne    .Lfail20

    /* 4g. Non-zero excess_blob_gas -> ERR_EXCESS_BLOB; base_fee overflow -> ERR_BASE_FEE. */
    mov     x5, #1
    str     x5, [x21, #(P2PPL_PAYLOAD + ENGP_EXCESS_BLOB_GAS)]
    mov     x0, x21
    mov     x1, x19
    bl      SYM(mako_p2p_validate_version_fields)
    cmp     x0, #MAKO_BLKVAL_ERR_EXCESS_BLOB
    b.ne    .Lfail21
    str     xzr, [x21, #(P2PPL_PAYLOAD + ENGP_EXCESS_BLOB_GAS)]
    mov     x5, #1
    str     x5, [x21, #(P2PPL_PAYLOAD + ENGP_BASE_FEE + 8)]
    mov     x0, x21
    mov     x1, x19
    bl      SYM(mako_p2p_validate_version_fields)
    cmp     x0, #MAKO_BLKVAL_ERR_BASE_FEE
    b.ne    .Lfail22
    str     xzr, [x21, #(P2PPL_PAYLOAD + ENGP_BASE_FEE + 8)]

    /* === 5. Seeded PRNG 128-iter V1..V4 SSZ+Snappy fuzz round-trip === */
    ADR_PAGE(x22, L_env_prng)
    ADD_PAGEOFF(x22, L_env_prng)
    mov     x0, x22
    movz    x1, #0x5032
    movk    x1, #0x535a, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x23, #0
.Lfuzz_env:
    cmp     x23, #128
    b.hs    .Lpass
    mov     x0, x22
    bl      SYM(mako_prng_next)
    and     x1, x0, #3
    add     x24, x1, #MAKO_P2P_V1           /* ver in 1..4 */
    str     x24, [x20, #P2PPL_VERSION]
    cmp     x24, #MAKO_P2P_V3
    cset    x2, hs
    str     x2, [x20, #P2PPL_HAS_BEACON]
    lsr     x3, x0, #4
    and     x3, x3, #31                     /* extra_len in 0..31 */
    add     x4, x20, #P2PPL_PAYLOAD
    ADR_PAGE(x5, L_env_extra_buf)
    ADD_PAGEOFF(x5, L_env_extra_buf)
    str     x5, [x4, #ENGP_EXTRA_PTR]
    str     x3, [x4, #ENGP_EXTRA_LEN]
    lsr     x6, x0, #16
    str     x6, [x4, #ENGP_BLOCK_NUMBER]
    mov     x0, x22
    bl      SYM(mako_prng_next)
    and     x6, x0, #7                      /* tx_cnt in 0..7 */
    ADR_PAGE(x7, L_env_txs_in)
    ADD_PAGEOFF(x7, L_env_txs_in)
    ADR_PAGE(x8, L_env_tx_blob)
    ADD_PAGEOFF(x8, L_env_tx_blob)
    mov     x9, #0
.Lfuzz_tx_fill:
    cmp     x9, x6
    b.hs    .Lfuzz_tx_done
    add     x10, x8, x9, lsl #5
    add     x11, x9, #3
    add     x12, x7, x9, lsl #4
    stp     x10, x11, [x12, #0]
    add     x9, x9, #1
    b       .Lfuzz_tx_fill
.Lfuzz_tx_done:
    add     x4, x20, #P2PPL_PAYLOAD
    str     x7, [x4, #ENGP_TXS_PTR]
    str     x6, [x4, #ENGP_TX_COUNT]

    ADR_PAGE(x0, L_env_wire)
    ADD_PAGEOFF(x0, L_env_wire)
    mov     x1, #4096
    mov     x2, x20
    ADR_PAGE(x3, L_env_raw)
    ADD_PAGEOFF(x3, L_env_raw)
    mov     x4, #4096
    bl      SYM(mako_p2p_env_encode_snappy)
    tbnz    x0, #63, .Lfail23
    mov     x3, x0
    mov     x0, x21
    mov     x1, x24
    ADR_PAGE(x2, L_env_wire)
    ADD_PAGEOFF(x2, L_env_wire)
    ADR_PAGE(x4, L_env_decomp)
    ADD_PAGEOFF(x4, L_env_decomp)
    mov     x5, #4096
    ADR_PAGE(x6, L_env_txs_out)
    ADD_PAGEOFF(x6, L_env_txs_out)
    mov     x7, #16
    bl      SYM(mako_p2p_env_decode_snappy)
    tbnz    x0, #63, .Lfail24
    ldr     x5, [x21, #(P2PPL_PAYLOAD + ENGP_BLOCK_NUMBER)]
    ldr     x6, [x20, #(P2PPL_PAYLOAD + ENGP_BLOCK_NUMBER)]
    cmp     x5, x6
    b.ne    .Lfail25
    ldr     x5, [x21, #(P2PPL_PAYLOAD + ENGP_TX_COUNT)]
    ldr     x6, [x20, #(P2PPL_PAYLOAD + ENGP_TX_COUNT)]
    cmp     x5, x6
    b.ne    .Lfail25
    add     x23, x23, #1
    b       .Lfuzz_env

.Lpass:
    mov     x0, #0
    b       .Lexit
.Lfail1:  mov x0, #1
          b .Lexit
.Lfail2:  mov x0, #2
          b .Lexit
.Lfail3:  mov x0, #3
          b .Lexit
.Lfail4:  mov x0, #4
          b .Lexit
.Lfail5:  mov x0, #5
          b .Lexit
.Lfail6:  mov x0, #6
          b .Lexit
.Lfail7:  mov x0, #7
          b .Lexit
.Lfail8:  mov x0, #8
          b .Lexit
.Lfail9:  mov x0, #9
          b .Lexit
.Lfail10: mov x0, #10
          b .Lexit
.Lfail11: mov x0, #11
          b .Lexit
.Lfail12: mov x0, #12
          b .Lexit
.Lfail13: mov x0, #13
          b .Lexit
.Lfail14: mov x0, #14
          b .Lexit
.Lfail15: mov x0, #15
          b .Lexit
.Lfail16: mov x0, #16
          b .Lexit
.Lfail17: mov x0, #17
          b .Lexit
.Lfail18: mov x0, #18
          b .Lexit
.Lfail19: mov x0, #19
          b .Lexit
.Lfail20: mov x0, #20
          b .Lexit
.Lfail21: mov x0, #21
          b .Lexit
.Lfail22: mov x0, #22
          b .Lexit
.Lfail23: mov x0, #23
          b .Lexit
.Lfail24: mov x0, #24
          b .Lexit
.Lfail25: mov x0, #25
.Lexit:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_p2p_envelope_and_validity
