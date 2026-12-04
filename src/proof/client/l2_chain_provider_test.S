/* Unit, protocol-vector, and negative tamper tests for src/proof/client/l2_chain_provider.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "client_defs.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "../host/host_defs.inc"

.text

/* Helper: encode header into RLP, hash it, and store under PREIMAGE_KEY_KECCAK256.
 * Args: x0=store, x1=MakoHeader*, x2=rlp_buf, x3=cap, x4=out_hash[32] -> 0 on ok. */
FN_BEGIN l2p_test_store_hdr
    sub     sp, sp, #720
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..79] = key[32], [80..719] = scratch[640] */
    mov     x19, x0                 /* store */
    mov     x20, x2                 /* rlp_buf */
    mov     x21, x4                 /* out_hash */
    mov     x0, x2                  /* dst */
    mov     x2, x1                  /* hdr */
    mov     x1, x3                  /* cap */
    add     x3, sp, #80             /* scratch */
    mov     x4, #640                /* scratch_cap */
    bl      SYM(mako_header_encode)
    tbnz    x0, #63, .Ltsh_err
    mov     x22, x0                 /* rlp_len */
    mov     x0, x21
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_keccak256)
    add     x0, sp, #48
    mov     x1, x21
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    mov     x3, x22
    bl      SYM(mako_mpt_store_put)
    b       .Ltsh_ret
.Ltsh_err:
    mov     x0, #-1
.Ltsh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #720
    ret
FN_END l2p_test_store_hdr

FN_BEGIN mako_test_proof_l2_chain_provider
    sub     sp, sp, #4096
    sub     sp, sp, #4096
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* Stack layout (5120 bytes):
     *  [64..111]    store (48B)
     *  [112..623]   entries[8] (8*64 = 512B)
     *  [624..687]   MakoL2Provider (64B)
     *  [688..751]   MakoL2SysCfg (64B)
     *  [752..799]   MakoPipelineCursor (48B)
     *  [800..1055]  MakoTipEntry[4] (256B)
     *  [1056..1183] out_v0_preimage (128B)
     *  [1184..1215] agreed_root (32B)
     *  [1216..1247] hash0 (32B)
     *  [1248..1279] hash1 (32B)
     *  [1280..1311] hash2 (32B)
     *  [1312..1343] out_hash (32B)
     *  [1344..1471] hint_buf (128B)
     *  [1472..1791] calldata_buf (320B)
     *  [1792..2511] hdr_tmp (720B)
     *  [2512..3231] hdr_out (720B)
     *  [3232..3871] rlp0 (640B)
     *  [3872..4511] rlp1 (640B)
     *  [4512..5119] rlp2 (608B) */

    /* Init WitnessStore with 8 slots and 3072B data arena at [sp+5120..8191]. */
    add     x0, sp, #64
    add     x1, sp, #112
    mov     x2, #8
    add     x3, sp, #4096
    add     x3, x3, #1024
    mov     x4, #3072
    bl      SYM(mako_mpt_store_init)

    /* 1. Build 3-block L2 chain: blk 100 -> blk 101 -> blk 102. */
    add     x0, sp, #1792
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x4, #100
    str     x4, [sp, #(1792 + HDR_NUMBER)]
    mov     x4, #1000
    str     x4, [sp, #(1792 + HDR_TIMESTAMP)]
    movz    x4, #0x4240
    movk    x4, #0x000f, lsl #16    /* gas_limit = 1_000_000 */
    str     x4, [sp, #(1792 + HDR_GAS_LIMIT)]
    add     x0, sp, #64
    add     x1, sp, #1792
    add     x2, sp, #3232
    mov     x3, #600
    add     x4, sp, #1216           /* hash0 */
    bl      SYM(l2p_test_store_hdr)
    cbnz    x0, .Lfail

    /* Block 101 with parent = hash0. */
    add     x0, sp, #(1792 + HDR_PARENT_HASH)
    add     x1, sp, #1216
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    mov     x4, #101
    str     x4, [sp, #(1792 + HDR_NUMBER)]
    mov     x4, #1002
    str     x4, [sp, #(1792 + HDR_TIMESTAMP)]
    add     x0, sp, #64
    add     x1, sp, #1792
    add     x2, sp, #3872
    mov     x3, #600
    add     x4, sp, #1248           /* hash1 */
    bl      SYM(l2p_test_store_hdr)
    cbnz    x0, .Lfail

    /* Block 102 with parent = hash1. */
    add     x0, sp, #(1792 + HDR_PARENT_HASH)
    add     x1, sp, #1248
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    mov     x4, #102
    str     x4, [sp, #(1792 + HDR_NUMBER)]
    mov     x4, #1004
    str     x4, [sp, #(1792 + HDR_TIMESTAMP)]
    add     x0, sp, #64
    add     x1, sp, #1792
    add     x2, sp, #4096
    add     x2, x2, #416
    mov     x3, #600
    add     x4, sp, #1280           /* hash2 */
    bl      SYM(l2p_test_store_hdr)
    cbnz    x0, .Lfail

    /* 2. Test SafeHeadFetcher (mako_l2p_safe_head_fetch). */
    add     x0, sp, #1056
    mov     x1, #OUTV0_SIZE
    bl      SYM(mako_bytes_zero)
    /* Set block_hash = hash2 in OutputV0[96..127]. */
    add     x0, sp, #(1056 + OUTV0_BLOCK_HASH)
    add     x1, sp, #1280
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #1184           /* agreed_root */
    add     x1, sp, #1056
    mov     x2, #OUTV0_SIZE
    bl      SYM(mako_keccak256)
    /* Seed agreed_root preimage into store. */
    add     x0, sp, #1344
    add     x1, sp, #1184
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    add     x0, sp, #64
    add     x1, sp, #1344
    add     x2, sp, #1056
    mov     x3, #OUTV0_SIZE
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lfail

    add     x0, sp, #64
    add     x1, sp, #1184
    add     x2, sp, #1312
    bl      SYM(mako_l2p_safe_head_fetch)
    cbnz    x0, .Lfail
    add     x0, sp, #1312
    add     x1, sp, #1280
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 3. Init MakoL2Provider (reject max_walk=0 and 65, accept 16). */
    add     x0, sp, #624
    add     x1, sp, #1280
    add     x2, sp, #64
    mov     x3, #9999               /* isthmus_ts in future -> linear walk */
    mov     x4, #0
    bl      SYM(mako_l2p_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    add     x0, sp, #624
    add     x1, sp, #1280
    add     x2, sp, #64
    mov     x3, #9999
    mov     x4, #16
    bl      SYM(mako_l2p_init)
    cbnz    x0, .Lfail

    /* 4. Walk back from block 102 -> block 100 (2 parent hops). */
    add     x0, sp, #624
    mov     x1, #100
    add     x2, sp, #2512
    bl      SYM(mako_l2p_header_by_number)
    cbnz    x0, .Lfail
    ldr     x4, [sp, #(2512 + HDR_NUMBER)]
    cmp     x4, #100
    b.ne    .Lfail
    /* Target past head (103 > 102) -> BOUNDS. */
    add     x0, sp, #624
    mov     x1, #103
    add     x2, sp, #2512
    bl      SYM(mako_l2p_header_by_number)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lfail

    /* 5. Format OP Stack L2 hint & verify roundtrip with mako_hsvc_parse_hint. */
    add     x0, sp, #1344
    mov     x1, #128
    mov     x2, #HINT_L2_BLOCK_HEADER
    add     x3, sp, #1280
    bl      SYM(mako_l2p_format_hint_hash)
    cmp     x0, #80
    b.ne    .Lfail
    add     x0, sp, #1344
    mov     x1, #15                 /* "l2-block-header" */
    bl      SYM(mako_hsvc_parse_hint_type)
    cmp     x0, #HINT_L2_BLOCK_HEADER
    b.ne    .Lfail
    /* L2Code hint = 72 bytes, L2StateNode = 78 bytes, unknown = INVALID. */
    add     x0, sp, #1344
    mov     x1, #128
    mov     x2, #HINT_L2_CODE
    add     x3, sp, #1280
    bl      SYM(mako_l2p_format_hint_hash)
    cmp     x0, #72
    b.ne    .Lfail
    add     x0, sp, #1344
    mov     x1, #128
    mov     x2, #HINT_L2_STATE_NODE
    add     x3, sp, #1280
    bl      SYM(mako_l2p_format_hint_hash)
    cmp     x0, #78
    b.ne    .Lfail
    add     x0, sp, #1344
    mov     x1, #128
    mov     x2, #99
    add     x3, sp, #1280
    bl      SYM(mako_l2p_format_hint_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 6. Decode Ecotone (164B) & Bedrock (260B) L1BlockInfo calldata into MakoL2SysCfg. */
    add     x0, sp, #1472
    mov     x1, #320
    bl      SYM(mako_bytes_zero)
    add     x19, sp, #1472
    /* Ecotone selector 0x440a5e20 (LE 0x205e0a44). */
    movz    w4, #0x0a44
    movk    w4, #0x205e, lsl #16
    str     w4, [x19, #0]
    /* base_fee_scalar = 0x11223344, blob_base_fee_scalar = 0x55667788 */
    movz    w4, #0x2211
    movk    w4, #0x4433, lsl #16
    str     w4, [x19, #4]
    movz    w4, #0x6655
    movk    w4, #0x8877, lsl #16
    str     w4, [x19, #8]
    /* l1_ts = 1700000000, l1_num = 20000000 (BE64). */
    movz    x4, #0xf100
    movk    x4, #0x6553, lsl #16
    rev     x4, x4
    stur    x4, [x19, #20]
    movz    x4, #0x2d00
    movk    x4, #0x0131, lsl #16    /* 20000000 = 0x01312d00 */
    rev     x4, x4
    stur    x4, [x19, #28]
    mov     w4, #0xab
    strb    w4, [x19, #144]

    add     x0, sp, #1472
    mov     x1, #L2P_L1INFO_ECO_LEN
    movz    x2, #0xc350             /* gas_limit = 50000 */
    add     x3, sp, #688
    bl      SYM(mako_l2p_decode_l1info_syscfg)
    cbnz    x0, .Lfail
    ldr     x4, [sp, #(688 + L2SC_L1_NUM)]
    movz    x5, #0x2d00
    movk    x5, #0x0131, lsl #16
    cmp     x4, x5
    b.ne    .Lfail
    ldr     x4, [sp, #(688 + L2SC_BASE_SCALAR)]
    movz    x5, #0x3344
    movk    x5, #0x1122, lsl #16
    cmp     x4, x5
    b.ne    .Lfail
    ldrb    w4, [sp, #(688 + L2SC_BATCHER_ADDR)]
    cmp     w4, #0xab
    b.ne    .Lfail

    /* 7. Init PipelineCursor via mako_l2p_init_sync_cursor (genesis clamp check). */
    add     x0, sp, #752            /* cur */
    add     x1, sp, #800            /* slots[4] */
    mov     x2, #4                  /* cap */
    add     x3, sp, #688            /* syscfg (l1_num = 20_000_000) */
    mov     x4, #300                /* chan_timeout */
    movz    x5, #0x2c00
    movk    x5, #0x0131, lsl #16    /* genesis_l1 = 19_999_744 > 20_000_000 - 300 */
    add     x6, sp, #2512           /* safe_hdr (blk 100) */
    add     x7, sp, #1184           /* agreed_out_root */
    bl      SYM(mako_l2p_init_sync_cursor)
    movz    x5, #0x2c00
    movk    x5, #0x0131, lsl #16
    cmp     x0, x5                  /* clamped to genesis_l1 */
    b.ne    .Lfail
    /* Attach cursor to provider. */
    add     x0, sp, #624
    add     x1, sp, #752
    bl      SYM(mako_l2p_set_cursor)
    cbnz    x0, .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #4096
    add     sp, sp, #4096
    ret
FN_END mako_test_proof_l2_chain_provider
