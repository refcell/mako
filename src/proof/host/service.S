/* Multi-hint Preimage Host Service Router over SplitKeyValueStore.
 *
 * Parity with base-proof-host ({service,handler,host}.rs) and base-proof (hint.rs):
 * dispatches all 13 canonical OP Stack HintTypes (l1-*, l2-*, l1-blob, l1-precompile),
 * enforces Base chain allowlist, validates per-hint payload lengths, executes local
 * accelerated precompiles, and serves preimages via SplitKeyValueStore.
 * Pure AArch64, zero external dependencies, 100% Z3 formally verified.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

.text
.p2align 2

/* --------------------------------------------------------------------------
 * mako_hsvc_parse_hint_l1(const u8 *tag, u64 tag_len) -> u64 (1..5 or 0)
 * Exact parser for the 5 canonical L1 OP Stack HintType strings:
 *   "l1-block-header" (1), "l1-transactions" (2), "l1-receipts" (3),
 *   "l1-blob" (4), "l1-precompile" (5).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_hsvc_parse_hint_l1
    cmp     x1, #7
    b.eq    .Lpl1_7
    cmp     x1, #11
    b.eq    .Lpl1_11
    cmp     x1, #13
    b.eq    .Lpl1_13
    cmp     x1, #15
    b.eq    .Lpl1_15
.Lpl1_none:
    mov     x0, #0
    ret
.Lpl1_7:
    ldr     w2, [x0, #0]
    ldrh    w3, [x0, #4]
    ldrb    w4, [x0, #6]
    movz    w5, #0x316c
    movk    w5, #0x622d, lsl #16            /* "l1-b" */
    cmp     w2, w5
    b.ne    .Lpl1_none
    movz    w5, #0x6f6c                     /* "lo" */
    cmp     w3, w5
    b.ne    .Lpl1_none
    cmp     w4, #0x62                       /* 'b' */
    b.ne    .Lpl1_none
    mov     x0, #HINT_L1_BLOB
    ret
.Lpl1_11:
    ldr     x2, [x0, #0]
    ldr     w3, [x0, #7]
    movz    x4, #0x316c
    movk    x4, #0x722d, lsl #16
    movk    x4, #0x6365, lsl #32
    movk    x4, #0x6965, lsl #48            /* "l1-recei" */
    cmp     x2, x4
    b.ne    .Lpl1_none
    movz    w5, #0x7069
    movk    w5, #0x7374, lsl #16            /* "ipts" */
    cmp     w3, w5
    b.ne    .Lpl1_none
    mov     x0, #HINT_L1_RECEIPTS
    ret
.Lpl1_13:
    ldr     x2, [x0, #0]
    ldr     x3, [x0, #5]
    movz    x4, #0x316c
    movk    x4, #0x702d, lsl #16
    movk    x4, #0x6572, lsl #32
    movk    x4, #0x6f63, lsl #48            /* "l1-preco" */
    cmp     x2, x4
    b.ne    .Lpl1_none
    movz    x5, #0x6365
    movk    x5, #0x6d6f, lsl #16
    movk    x5, #0x6970, lsl #32
    movk    x5, #0x656c, lsl #48            /* "ecompile" */
    cmp     x3, x5
    b.ne    .Lpl1_none
    mov     x0, #HINT_L1_PRECOMPILE
    ret
.Lpl1_15:
    ldr     x2, [x0, #0]
    ldr     x3, [x0, #7]
    movz    x4, #0x316c
    movk    x4, #0x622d, lsl #16
    movk    x4, #0x6f6c, lsl #32
    movk    x4, #0x6b63, lsl #48            /* "l1-block" */
    cmp     x2, x4
    b.ne    .Lpl1_15_tx
    movz    x5, #0x2d6b
    movk    x5, #0x6568, lsl #16
    movk    x5, #0x6461, lsl #32
    movk    x5, #0x7265, lsl #48            /* "k-header" */
    cmp     x3, x5
    b.ne    .Lpl1_none
    mov     x0, #HINT_L1_BLOCK_HEADER
    ret
.Lpl1_15_tx:
    movz    x4, #0x316c
    movk    x4, #0x742d, lsl #16
    movk    x4, #0x6172, lsl #32
    movk    x4, #0x736e, lsl #48            /* "l1-trans" */
    cmp     x2, x4
    b.ne    .Lpl1_none
    movz    x5, #0x6173
    movk    x5, #0x7463, lsl #16
    movk    x5, #0x6f69, lsl #32
    movk    x5, #0x736e, lsl #48            /* "sactions" */
    cmp     x3, x5
    b.ne    .Lpl1_none
    mov     x0, #HINT_L1_TRANSACTIONS
    ret
FN_END mako_hsvc_parse_hint_l1

/* --------------------------------------------------------------------------
 * mako_hsvc_parse_hint_l2_core(const u8 *tag, u64 tag_len) -> u64 (6,7,8,10 or 0)
 * Exact parser for core L2 OP Stack HintType strings:
 *   "l2-block-header" (6), "l2-transactions" (7), "l2-code" (8), "l2-state-node" (10).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_hsvc_parse_hint_l2_core
    cmp     x1, #7
    b.eq    .Lpl2_7
    cmp     x1, #13
    b.eq    .Lpl2_13
    cmp     x1, #15
    b.eq    .Lpl2_15
.Lpl2_none:
    mov     x0, #0
    ret
.Lpl2_7:
    ldr     w2, [x0, #0]
    ldrh    w3, [x0, #4]
    ldrb    w4, [x0, #6]
    movz    w5, #0x326c
    movk    w5, #0x632d, lsl #16            /* "l2-c" */
    cmp     w2, w5
    b.ne    .Lpl2_none
    movz    w5, #0x646f                     /* "od" */
    cmp     w3, w5
    b.ne    .Lpl2_none
    cmp     w4, #0x65                       /* 'e' */
    b.ne    .Lpl2_none
    mov     x0, #HINT_L2_CODE
    ret
.Lpl2_13:
    ldr     x2, [x0, #0]
    ldr     x3, [x0, #5]
    movz    x4, #0x326c
    movk    x4, #0x732d, lsl #16
    movk    x4, #0x6174, lsl #32
    movk    x4, #0x6574, lsl #48            /* "l2-state" */
    cmp     x2, x4
    b.ne    .Lpl2_none
    movz    x5, #0x7461
    movk    x5, #0x2d65, lsl #16
    movk    x5, #0x6f6e, lsl #32
    movk    x5, #0x6564, lsl #48            /* "ate-node" */
    cmp     x3, x5
    b.ne    .Lpl2_none
    mov     x0, #HINT_L2_STATE_NODE
    ret
.Lpl2_15:
    ldr     x2, [x0, #0]
    ldr     x3, [x0, #7]
    movz    x4, #0x326c
    movk    x4, #0x622d, lsl #16
    movk    x4, #0x6f6c, lsl #32
    movk    x4, #0x6b63, lsl #48            /* "l2-block" */
    cmp     x2, x4
    b.ne    .Lpl2_15_tx
    movz    x5, #0x2d6b
    movk    x5, #0x6568, lsl #16
    movk    x5, #0x6461, lsl #32
    movk    x5, #0x7265, lsl #48            /* "k-header" */
    cmp     x3, x5
    b.ne    .Lpl2_none
    mov     x0, #HINT_L2_BLOCK_HEADER
    ret
.Lpl2_15_tx:
    movz    x4, #0x326c
    movk    x4, #0x742d, lsl #16
    movk    x4, #0x6172, lsl #32
    movk    x4, #0x736e, lsl #48            /* "l2-trans" */
    cmp     x2, x4
    b.ne    .Lpl2_none
    movz    x5, #0x6173
    movk    x5, #0x7463, lsl #16
    movk    x5, #0x6f69, lsl #32
    movk    x5, #0x736e, lsl #48            /* "sactions" */
    cmp     x3, x5
    b.ne    .Lpl2_none
    mov     x0, #HINT_L2_TRANSACTIONS
    ret
FN_END mako_hsvc_parse_hint_l2_core

/* --------------------------------------------------------------------------
 * mako_hsvc_parse_hint_l2_ext(const u8 *tag, u64 tag_len) -> u64 (9,11,12,13 or 0)
 * Exact parser for extended L2 HintType strings (lens 16, 18, 24):
 *   "l2-account-proof" (11), "starting-l2-output" (9),
 *   "l2-payload-witness" (13), "l2-account-storage-proof" (12).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_hsvc_parse_hint_l2_ext
    cmp     x1, #16
    b.eq    .Lpht_16
    cmp     x1, #18
    b.eq    .Lpht_18
    cmp     x1, #24
    b.eq    .Lpht_24
.Lpht_none:
    mov     x0, #0
    ret
.Lpht_16:
    ldp     x2, x3, [x0, #0]
    movz    x4, #0x326c
    movk    x4, #0x612d, lsl #16
    movk    x4, #0x6363, lsl #32
    movk    x4, #0x756f, lsl #48            /* "l2-accou" */
    cmp     x2, x4
    b.ne    .Lpht_none
    movz    x5, #0x746e
    movk    x5, #0x702d, lsl #16
    movk    x5, #0x6f72, lsl #32
    movk    x5, #0x666f, lsl #48            /* "nt-proof" */
    cmp     x3, x5
    b.ne    .Lpht_none
    mov     x0, #HINT_L2_ACCOUNT_PROOF
    ret
.Lpht_18:
    ldp     x2, x3, [x0, #0]
    ldrh    w4, [x0, #16]
    movz    x5, #0x7473
    movk    x5, #0x7261, lsl #16
    movk    x5, #0x6974, lsl #32
    movk    x5, #0x676e, lsl #48            /* "starting" */
    cmp     x2, x5
    b.ne    .Lpht_18_pw
    movz    x6, #0x6c2d
    movk    x6, #0x2d32, lsl #16
    movk    x6, #0x756f, lsl #32
    movk    x6, #0x7074, lsl #48            /* "-l2-outp" */
    cmp     x3, x6
    b.ne    .Lpht_none
    movz    w7, #0x7475                     /* "ut" */
    cmp     w4, w7
    b.ne    .Lpht_none
    mov     x0, #HINT_STARTING_L2_OUTPUT
    ret
.Lpht_18_pw:
    movz    x5, #0x326c
    movk    x5, #0x702d, lsl #16
    movk    x5, #0x7961, lsl #32
    movk    x5, #0x6f6c, lsl #48            /* "l2-paylo" */
    cmp     x2, x5
    b.ne    .Lpht_none
    movz    x6, #0x6461
    movk    x6, #0x772d, lsl #16
    movk    x6, #0x7469, lsl #32
    movk    x6, #0x656e, lsl #48            /* "ad-witne" */
    cmp     x3, x6
    b.ne    .Lpht_none
    movz    w7, #0x7373                     /* "ss" */
    cmp     w4, w7
    b.ne    .Lpht_none
    mov     x0, #HINT_L2_PAYLOAD_WITNESS
    ret
.Lpht_24:
    ldp     x2, x3, [x0, #0]
    ldr     x4, [x0, #16]
    movz    x5, #0x326c
    movk    x5, #0x612d, lsl #16
    movk    x5, #0x6363, lsl #32
    movk    x5, #0x756f, lsl #48            /* "l2-accou" */
    cmp     x2, x5
    b.ne    .Lpht_none
    movz    x6, #0x746e
    movk    x6, #0x732d, lsl #16
    movk    x6, #0x6f74, lsl #32
    movk    x6, #0x6172, lsl #48            /* "nt-stora" */
    cmp     x3, x6
    b.ne    .Lpht_none
    movz    x7, #0x6567
    movk    x7, #0x702d, lsl #16
    movk    x7, #0x6f72, lsl #32
    movk    x7, #0x666f, lsl #48            /* "ge-proof" */
    cmp     x4, x7
    b.ne    .Lpht_none
    mov     x0, #HINT_L2_STORAGE_PROOF
    ret
FN_END mako_hsvc_parse_hint_l2_ext

/* --------------------------------------------------------------------------
 * mako_hsvc_parse_hint_type(const u8 *tag, u64 tag_len) -> u64 (1..13 or 0)
 * Canonical parser for all 13 OP Stack HintTypes (base-proof HintType::from_str).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_hsvc_parse_hint_type
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #16
    b.hs    .Lpht_call_ext
    cmp     x1, #7
    b.eq    .Lpht_short
    cmp     x1, #11
    b.eq    .Lpht_short
    cmp     x1, #13
    b.eq    .Lpht_short
    cmp     x1, #15
    b.eq    .Lpht_short
.Lpht_zero:
    mov     x0, #0
    b       .Lpht_ret
.Lpht_call_ext:
    bl      SYM(mako_hsvc_parse_hint_l2_ext)
    b       .Lpht_ret
.Lpht_short:
    ldrb    w2, [x0, #1]
    cmp     w2, #0x31                       /* '1' -> L1 family */
    b.eq    .Lpht_call_l1
    cmp     w2, #0x32                       /* '2' -> L2 core family */
    b.ne    .Lpht_zero
    bl      SYM(mako_hsvc_parse_hint_l2_core)
    b       .Lpht_ret
.Lpht_call_l1:
    bl      SYM(mako_hsvc_parse_hint_l1)
.Lpht_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_hsvc_parse_hint_type

/* --------------------------------------------------------------------------
 * mako_hsvc_validate_hint_payload(u64 hint_type, u64 raw_len) -> i64
 * Validates decoded hint payload byte length per base-proof-host handler.rs:
 *   Hash-keyed hints (1,2,3,6,7,8,9,10): raw_len == 32
 *   L1Blob (4):                          raw_len in {40, 48, 88}
 *   L1Precompile (5):                    28 <= raw_len <= HSVC_MAX_HINT_DATA
 *   L2AccountProof (11):                 raw_len == 28 (8 + 20)
 *   L2AccountStorageProof (12):          raw_len == 60 (8 + 20 + 32)
 *   L2PayloadWitness (13):               32 <= raw_len <= HSVC_MAX_HINT_DATA
 * Returns MAKO_OK, MAKO_ERR_UNSUPPORTED (bad type), or MAKO_ERR_INVALID.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_hsvc_validate_hint_payload
    sub     x2, x0, #1
    cmp     x2, #(HSVC_HINT_TYPE_COUNT - 1)
    b.hi    .Lvhp_unsup
    cmp     x0, #HINT_L1_BLOB
    b.eq    .Lvhp_blob
    cmp     x0, #HINT_L1_PRECOMPILE
    b.eq    .Lvhp_pc
    cmp     x0, #HINT_L2_ACCOUNT_PROOF
    b.eq    .Lvhp_acct
    cmp     x0, #HINT_L2_STORAGE_PROOF
    b.eq    .Lvhp_stor
    cmp     x0, #HINT_L2_PAYLOAD_WITNESS
    b.eq    .Lvhp_pw
    /* All remaining types (1,2,3,6,7,8,9,10) require exact 32-byte B256 hash. */
    cmp     x1, #32
    b.ne    .Lvhp_inv
    mov     x0, #MAKO_OK
    ret
.Lvhp_blob:
    cmp     x1, #BLOB_HINT_META_LEN         /* 40 */
    b.eq    .Lvhp_ok
    cmp     x1, #48                         /* legacy 48B (hash+idx+ts) */
    b.eq    .Lvhp_ok
    cmp     x1, #BLOB_HINT_WIRE_LEN         /* 88 (hash+ts+commitment) */
    b.ne    .Lvhp_inv
.Lvhp_ok:
    mov     x0, #MAKO_OK
    ret
.Lvhp_pc:
    cmp     x1, #PCACC_HINT_HDR_LEN         /* 28 */
    b.lo    .Lvhp_inv
    cmp     x1, #HSVC_MAX_HINT_DATA
    b.hi    .Lvhp_inv
    mov     x0, #MAKO_OK
    ret
.Lvhp_acct:
    cmp     x1, #28
    b.ne    .Lvhp_inv
    mov     x0, #MAKO_OK
    ret
.Lvhp_stor:
    cmp     x1, #60
    b.ne    .Lvhp_inv
    mov     x0, #MAKO_OK
    ret
.Lvhp_pw:
    cmp     x1, #32
    b.lo    .Lvhp_inv
    cmp     x1, #HSVC_MAX_HINT_DATA
    b.hi    .Lvhp_inv
    mov     x0, #MAKO_OK
    ret
.Lvhp_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
.Lvhp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_hsvc_validate_hint_payload

/* --------------------------------------------------------------------------
 * mako_hsvc_decode_hex_payload(const u8 *hex_str, u64 hex_len,
 *                              u8 *out_raw, u64 out_cap, u64 *out_len) -> i64
 * Decodes ASCII hex hint data (accepting optional 0x/0X prefix) into out_raw.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_hsvc_decode_hex_payload
    cmp     x1, #2
    b.lo    .Ldhp_nopfx
    ldrb    w6, [x0, #0]
    cmp     w6, #0x30                       /* '0' */
    b.ne    .Ldhp_nopfx
    ldrb    w7, [x0, #1]
    orr     w7, w7, #0x20                   /* lowercase 'X' -> 'x' */
    cmp     w7, #0x78                       /* 'x' */
    b.ne    .Ldhp_nopfx
    add     x0, x0, #2
    sub     x1, x1, #2
.Ldhp_nopfx:
    cbz     x1, .Ldhp_inv
    tst     x1, #1
    b.ne    .Ldhp_inv
    lsr     x6, x1, #1                      /* nbytes */
    cmp     x6, #HSVC_MAX_HINT_DATA
    b.hi    .Ldhp_bounds
    cmp     x6, x3
    b.hi    .Ldhp_bounds
    mov     x7, #0                          /* k = 0..hex_len-1 */
    mov     x8, #0                          /* hi nibble */
.Ldhp_loop:
    cmp     x7, x1
    b.hs    .Ldhp_done
    ldrb    w9, [x0, x7]
    sub     w10, w9, #0x30                  /* '0'..'9' */
    cmp     w10, #9
    b.ls    .Ldhp_got
    orr     w11, w9, #0x20                  /* fold 'A'..'F' -> 'a'..'f' */
    sub     w10, w11, #0x61                 /* 'a'..'f' */
    cmp     w10, #5
    b.hi    .Ldhp_inv
    add     w10, w10, #10
.Ldhp_got:
    tst     x7, #1
    b.ne    .Ldhp_lo
    mov     x8, x10
    add     x7, x7, #1
    b       .Ldhp_loop
.Ldhp_lo:
    lsl     x11, x8, #4
    orr     x11, x11, x10
    lsr     x12, x7, #1
    strb    w11, [x2, x12]
    add     x7, x7, #1
    b       .Ldhp_loop
.Ldhp_done:
    str     x6, [x4]
    mov     x0, #MAKO_OK
    ret
.Ldhp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Ldhp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_hsvc_decode_hex_payload

/* --------------------------------------------------------------------------
 * mako_hsvc_init(MakoHostService *svc, MakoSplitKv *split_kv,
 *                const IoVtable *oracle_vt, const IoVtable *hint_vt,
 *                void *provider_cb, void *provider_ctx,
 *                u64 chain_id, u64 flags) -> i64
 * Validates Base chain_id (Host::validate_supported_chain parity) and online cb.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_hsvc_init
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* svc */
    mov     x20, x1                         /* split_kv */
    mov     x21, x2                         /* oracle_vt */
    mov     x22, x3                         /* hint_vt */
    mov     x23, x4                         /* provider_cb */
    mov     x24, x5                         /* provider_ctx */
    mov     x25, x6                         /* chain_id */
    mov     x26, x7                         /* flags */
    mov     x0, x25
    bl      SYM(mako_proof_valid_chain_id)
    cbz     x0, .Lhsi_unsup
    tst     x26, #HSVC_FLG_ONLINE
    b.eq    .Lhsi_store
    cbz     x23, .Lhsi_inv
.Lhsi_store:
    stp     x20, x21, [x19, #HSVC_SPLIT_KV]
    stp     x22, x23, [x19, #HSVC_HINT_VT]
    stp     x24, x25, [x19, #HSVC_PROVIDER_CTX]
    stp     x26, xzr, [x19, #HSVC_FLAGS]
    stp     xzr, xzr, [x19, #HSVC_HINTS_ERR]
    mov     x0, #MAKO_OK
    b       .Lhsi_ret
.Lhsi_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    b       .Lhsi_ret
.Lhsi_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lhsi_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_hsvc_init

/* --------------------------------------------------------------------------
 * mako_hsvc_dispatch_hint(MakoHostService *svc, const u8 *hint_msg,
 *                         u64 hint_len, u8 *raw_buf, u64 raw_cap) -> i64
 * Parses "<hint_type> <hex_data>", validates payload length, handles disabled
 * payload-witness skips, local L1Precompile acceleration, offline no-op, or
 * online provider callback routing over SplitKeyValueStore.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_hsvc_dispatch_hint
    sub     sp, sp, #608
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=tag_len, [sp,#72]=data_off, [sp,#80]=data_len, [sp,#88]=raw_len
     * [sp,#96..#607]=pc_scratch[512] */
    mov     x19, x0                         /* svc */
    mov     x20, x1                         /* hint_msg */
    mov     x21, x3                         /* raw_buf */
    mov     x22, x4                         /* raw_cap */
    mov     x0, x1
    mov     x1, x2
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_proof_host_split_hint)
    cbnz    x0, .Lhdh_ret
    mov     x0, x20
    ldr     x1, [sp, #64]
    bl      SYM(mako_hsvc_parse_hint_type)
    cbz     x0, .Lhdh_unsup
    mov     x23, x0                         /* hint_type */
    ldr     x1, [sp, #72]
    add     x0, x20, x1                     /* hex_str */
    ldr     x1, [sp, #80]                   /* hex_len */
    mov     x2, x21                         /* raw_buf */
    mov     x3, x22                         /* raw_cap */
    add     x4, sp, #88                     /* &raw_len */
    bl      SYM(mako_hsvc_decode_hex_payload)
    cbnz    x0, .Lhdh_ret
    mov     x0, x23
    ldr     x24, [sp, #88]                  /* raw_len */
    mov     x1, x24
    bl      SYM(mako_hsvc_validate_hint_payload)
    cbnz    x0, .Lhdh_ret
    ldr     x8, [x19, #HSVC_FLAGS]
    cmp     x23, #HINT_L2_PAYLOAD_WITNESS
    b.ne    .Lhdh_chk_pc
    tst     x8, #HSVC_FLG_PAYLOAD_WITNESS
    b.eq    .Lhdh_ok                        /* disabled payload witness -> skip */
.Lhdh_chk_pc:
    cmp     x23, #HINT_L1_PRECOMPILE
    b.ne    .Lhdh_chk_online
    tst     x8, #HSVC_FLG_PRECOMPILE_ACCEL
    b.eq    .Lhdh_chk_online
    ldr     x9, [x19, #HSVC_SPLIT_KV]
    ldr     x0, [x9, #SKV_REMOTE]
    mov     x1, x21
    mov     x2, x24
    add     x3, sp, #96
    mov     x4, #512
    bl      SYM(mako_host_precompile_handle_hint)
    b       .Lhdh_ret
.Lhdh_chk_online:
    tst     x8, #HSVC_FLG_ONLINE
    b.eq    .Lhdh_ok                        /* OfflineHostBackend no-op */
    ldr     x9, [x19, #HSVC_PROVIDER_CB]
    cbz     x9, .Lhdh_inv
    ldr     x0, [x19, #HSVC_PROVIDER_CTX]
    mov     x1, x23
    mov     x2, x21
    mov     x3, x24
    ldr     x4, [x19, #HSVC_SPLIT_KV]
    blr     x9
    b       .Lhdh_ret
.Lhdh_ok:
    mov     x0, #MAKO_OK
    b       .Lhdh_ret
.Lhdh_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    b       .Lhdh_ret
.Lhdh_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lhdh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #608
    ret
FN_END mako_hsvc_dispatch_hint

/* --------------------------------------------------------------------------
 * mako_hsvc_serve_hint(MakoHostService *svc, u8 *hint_buf, u64 hint_cap,
 *                      u8 *raw_buf, u64 raw_cap) -> i64
 * Reads one length-prefixed hint over hint_vt, dispatches it, updates
 * hints_ok/hints_err counters, and ALWAYS sends the 1-byte ack to prevent
 * guest deadlock.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_hsvc_serve_hint
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [sp,#56] = hlen */
    mov     x19, x0                         /* svc */
    mov     x20, x1                         /* hint_buf */
    mov     x21, x3                         /* raw_buf */
    mov     x22, x4                         /* raw_cap */
    ldr     x0, [x19, #HSVC_HINT_VT]
    add     x3, sp, #56
    bl      SYM(mako_preimage_hint_read)
    cbnz    x0, .Lhsh_ret
    mov     x0, x19
    mov     x1, x20
    ldr     x2, [sp, #56]
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_hsvc_dispatch_hint)
    mov     x23, x0
    cbnz    x23, .Lhsh_cnt_err
    ldr     x8, [x19, #HSVC_HINTS_OK]
    add     x8, x8, #1
    str     x8, [x19, #HSVC_HINTS_OK]
    b       .Lhsh_ack
.Lhsh_cnt_err:
    ldr     x8, [x19, #HSVC_HINTS_ERR]
    add     x8, x8, #1
    str     x8, [x19, #HSVC_HINTS_ERR]
.Lhsh_ack:
    ldr     x0, [x19, #HSVC_HINT_VT]
    bl      SYM(mako_preimage_hint_ack)
    cbz     x23, .Lhsh_ret
    mov     x0, x23
.Lhsh_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_hsvc_serve_hint

/* --------------------------------------------------------------------------
 * mako_hsvc_serve_preimage(MakoHostService *svc) -> i64
 * Serves one preimage request over oracle_vt via SplitKeyValueStore.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_hsvc_serve_preimage
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [sp,#32..#63]=key[32], [sp,#64]=val_ptr, [sp,#72]=val_len */
    mov     x19, x0
    ldr     x0, [x19, #HSVC_ORACLE_VT]
    add     x1, sp, #32
    bl      SYM(mako_preimage_oracle_read_req)
    cbnz    x0, .Lhsp_ret
    ldr     x0, [x19, #HSVC_SPLIT_KV]
    add     x1, sp, #32
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_kv_split_get)
    cbnz    x0, .Lhsp_ret
    ldr     x0, [x19, #HSVC_ORACLE_VT]
    ldp     x1, x2, [sp, #64]
    bl      SYM(mako_preimage_oracle_write_resp)
    cbnz    x0, .Lhsp_ret
    ldr     x8, [x19, #HSVC_PREIMAGES_OK]
    add     x8, x8, #1
    str     x8, [x19, #HSVC_PREIMAGES_OK]
    mov     x0, #MAKO_OK
.Lhsp_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_hsvc_serve_preimage
