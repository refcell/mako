/* Stateless oracle-backed L2 chain provider, SystemConfig decoder, and safe-head sync cursor
 * in pure AArch64 assembly (base-proof l2/chain_provider.rs + sync.rs parity). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "client_defs.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "../host/host_defs.inc"

.text

/* --------------------------------------------------------------------------
 * 1. mako_l2p_init(MakoL2Provider *p, const u8 l2_head[32],
 *                  const MakoWitnessStore *store, u64 isthmus_ts,
 *                  u64 max_walk) -> i64
 * Initializes an OracleL2ChainProvider with bounded walk limit 1..64.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_init
    cbz     x4, .Ll2pi_inv
    cmp     x4, #L2P_MAX_WALK
    b.hi    .Ll2pi_inv
    ldp     x5, x6, [x1, #0]
    ldp     x7, x8, [x1, #16]
    stp     x5, x6, [x0, #L2P_L2_HEAD]
    stp     x7, x8, [x0, #(L2P_L2_HEAD + 16)]
    str     x2, [x0, #L2P_STORE]
    str     xzr, [x0, #L2P_CURSOR]
    str     x3, [x0, #L2P_ISTHMUS_TS]
    str     x4, [x0, #L2P_MAX_WALK_OFF]
    mov     x0, #MAKO_OK
    ret
.Ll2pi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l2p_init

/* --------------------------------------------------------------------------
 * 2. mako_l2p_set_cursor(MakoL2Provider *p, const MakoPipelineCursor *cur) -> i64
 * Attaches or detaches the derivation PipelineCursor on the provider.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_set_cursor
    str     x1, [x0, #L2P_CURSOR]
    mov     x0, #MAKO_OK
    ret
FN_END mako_l2p_set_cursor

/* --------------------------------------------------------------------------
 * 3. mako_l2p_hex32_lower(u8 out[64], const u8 src[32]) -> i64
 * Encodes 32 raw bytes as 64 lowercase ASCII hex bytes with zero .rodata.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_hex32_lower
    mov     x2, #0
.Lhx_loop:
    cmp     x2, #32
    b.hs    .Lhx_done
    ldrb    w3, [x1, x2]
    lsr     w4, w3, #4
    and     w5, w3, #15
    cmp     w4, #10
    add     w6, w4, #48
    add     w4, w4, #87
    csel    w4, w6, w4, lo
    cmp     w5, #10
    add     w6, w5, #48
    add     w5, w5, #87
    csel    w5, w6, w5, lo
    lsl     x6, x2, #1
    strb    w4, [x0, x6]
    add     x6, x6, #1
    strb    w5, [x0, x6]
    add     x2, x2, #1
    b       .Lhx_loop
.Lhx_done:
    mov     x0, #64
    ret
FN_END mako_l2p_hex32_lower

/* --------------------------------------------------------------------------
 * 4. mako_l2p_format_hint_hash(u8 *out, u64 cap, u64 hint_type,
 *                              const u8 hash[32]) -> i64
 * Formats OP Stack L2 oracle hint "<name> <64-hex>" for L2BlockHeader(6),
 * L2Transactions(7), L2Code(8), or L2StateNode(10). Returns total byte len.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_format_hint_hash
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x3                 /* hash */
    cmp     x2, #HINT_L2_BLOCK_HEADER
    b.eq    .Lfhh_hdr
    cmp     x2, #HINT_L2_TRANSACTIONS
    b.eq    .Lfhh_txs
    cmp     x2, #HINT_L2_CODE
    b.eq    .Lfhh_code
    cmp     x2, #HINT_L2_STATE_NODE
    b.eq    .Lfhh_stn
    mov     x0, #MAKO_ERR_INVALID
    b       .Lfhh_ret
.Lfhh_hdr:
    mov     x21, #16
    mov     x22, #80
    cmp     x1, x22
    b.lo    .Lfhh_bnd
    /* "l2-block" = 0x6b636f6c622d326c, "-header " = 0x207265646165682d */
    movz    x4, #0x326c
    movk    x4, #0x622d, lsl #16
    movk    x4, #0x6f6c, lsl #32
    movk    x4, #0x6b63, lsl #48
    movz    x5, #0x682d
    movk    x5, #0x6165, lsl #16
    movk    x5, #0x6564, lsl #32
    movk    x5, #0x2072, lsl #48
    stp     x4, x5, [x19, #0]
    b       .Lfhh_hex
.Lfhh_txs:
    mov     x21, #16
    mov     x22, #80
    cmp     x1, x22
    b.lo    .Lfhh_bnd
    /* "l2-trans" = 0x736e6172742d326c, "actions " = 0x20736e6f69746361 */
    movz    x4, #0x326c
    movk    x4, #0x742d, lsl #16
    movk    x4, #0x6172, lsl #32
    movk    x4, #0x736e, lsl #48
    movz    x5, #0x6361
    movk    x5, #0x6974, lsl #16
    movk    x5, #0x6e6f, lsl #32
    movk    x5, #0x2073, lsl #48
    stp     x4, x5, [x19, #0]
    b       .Lfhh_hex
.Lfhh_code:
    mov     x21, #8
    mov     x22, #72
    cmp     x1, x22
    b.lo    .Lfhh_bnd
    /* "l2-code " = 0x2065646f632d326c */
    movz    x4, #0x326c
    movk    x4, #0x632d, lsl #16
    movk    x4, #0x646f, lsl #32
    movk    x4, #0x2065, lsl #48
    str     x4, [x19, #0]
    b       .Lfhh_hex
.Lfhh_stn:
    mov     x21, #14
    mov     x22, #78
    cmp     x1, x22
    b.lo    .Lfhh_bnd
    /* "l2-state" = 0x65746174732d326c, "-nod" = 0x646f6e2d, "e " = 0x2065 */
    movz    x4, #0x326c
    movk    x4, #0x732d, lsl #16
    movk    x4, #0x6174, lsl #32
    movk    x4, #0x6574, lsl #48
    movz    w5, #0x6e2d
    movk    w5, #0x646f, lsl #16
    movz    w6, #0x2065
    str     x4, [x19, #0]
    str     w5, [x19, #8]
    strh    w6, [x19, #12]
.Lfhh_hex:
    add     x0, x19, x21
    mov     x1, x20
    bl      SYM(mako_l2p_hex32_lower)
    mov     x0, x22
    b       .Lfhh_ret
.Lfhh_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lfhh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l2p_format_hint_hash

/* --------------------------------------------------------------------------
 * 5. mako_l2p_safe_head_fetch(const MakoWitnessStore *store,
 *                             const u8 agreed_output_root[32],
 *                             u8 out_l2_hash[32]) -> i64
 * SafeHeadFetcher::fetch parity: fetches Keccak256 preimage of agreed output
 * root, verifies digest + OutputV0 version, and returns embedded block hash.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_safe_head_fetch
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..79]=key[32], [80..87]=val_ptr, [88..95]=val_len,
     * [96..127]=state[32], [128..159]=wd[32] */
    mov     x19, x0                 /* store */
    mov     x20, x1                 /* agreed_output_root */
    mov     x21, x2                 /* out_l2_hash */
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lshf_ret
    ldr     x22, [sp, #80]          /* val_ptr */
    ldr     x3, [sp, #88]           /* val_len */
    cmp     x3, #OUTV0_SIZE
    b.ne    .Lshf_bnd
    mov     x0, x22
    mov     x1, x20
    add     x2, sp, #96
    add     x3, sp, #128
    mov     x4, x21
    bl      SYM(mako_proof_decode_output_v0)
    b       .Lshf_ret
.Lshf_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lshf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_l2p_safe_head_fetch

/* --------------------------------------------------------------------------
 * 6. mako_l2p_header_by_hash(const MakoWitnessStore *store,
 *                            const u8 hash[32], MakoHeader *out_hdr) -> i64
 * Fetches Keccak256-keyed RLP header from store, decodes via mako_header_decode,
 * and verifies constant-time out_hdr->hash == hash.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_header_by_hash
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [48..79]=key[32], [80..87]=val_ptr, [88..95]=val_len */
    mov     x19, x0                 /* store */
    mov     x20, x1                 /* hash */
    mov     x21, x2                 /* out_hdr */
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lhbh_ret
    ldr     x1, [sp, #80]
    ldr     x2, [sp, #88]
    cmp     x2, #EXEC_HDR_MIN_RLP
    b.lo    .Lhbh_bnd
    cmp     x2, #EXEC_HDR_MAX_RLP
    b.hi    .Lhbh_bnd
    mov     x0, x21
    bl      SYM(mako_header_decode)
    cbnz    x0, .Lhbh_ret
    add     x0, x21, #HDR_HASH
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lhbh_crypto
    mov     x0, #MAKO_OK
    b       .Lhbh_ret
.Lhbh_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lhbh_ret
.Lhbh_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lhbh_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_l2p_header_by_hash

/* --------------------------------------------------------------------------
 * 7. mako_l2p_header_step_back(const MakoL2Provider *p, MakoHeader *cur_hdr,
 *                              u64 target_num, u64 *in_out_linear_fb) -> i64
 * Single ancestor step matching OracleL2ChainProvider::header_by_number:
 * tries EIP-2935 leap when Isthmus active and !*linear_fb, falling back to
 * linear parent_hash walkback; enforces strict block-number decrease.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_header_step_back
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64..95]=next_hash[32] */
    mov     x19, x0                 /* p */
    mov     x20, x1                 /* cur_hdr */
    mov     x21, x2                 /* target_num */
    mov     x22, x3                 /* in_out_linear_fb */
    ldr     x23, [x20, #HDR_NUMBER]
    cmp     x23, x21
    b.ls    .Lsb_bnd
    ldr     x24, [x19, #L2P_STORE]
    ldr     x4, [x22, #0]
    cbnz    x4, .Lsb_linear
    ldr     x5, [x20, #HDR_TIMESTAMP]
    ldr     x6, [x19, #L2P_ISTHMUS_TS]
    cmp     x5, x6
    b.lo    .Lsb_linear
    add     x0, x20, #HDR_STATE_ROOT
    mov     x1, x23
    mov     x2, x21
    mov     x3, x24
    add     x4, sp, #64
    bl      SYM(mako_eip2935_lookup)
    cbz     x0, .Lsb_fetch
    mov     x4, #1
    str     x4, [x22, #0]
.Lsb_linear:
    add     x4, x20, #HDR_PARENT_HASH
    ldp     x5, x6, [x4, #0]
    ldp     x7, x8, [x4, #16]
    stp     x5, x6, [sp, #64]
    stp     x7, x8, [sp, #80]
.Lsb_fetch:
    mov     x0, x24
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_l2p_header_by_hash)
    cbnz    x0, .Lsb_ret
    ldr     x4, [x20, #HDR_NUMBER]
    cmp     x4, x23
    b.hs    .Lsb_crypto
    mov     x0, #MAKO_OK
    b       .Lsb_ret
.Lsb_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lsb_ret
.Lsb_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lsb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_l2p_header_step_back

/* --------------------------------------------------------------------------
 * 8. mako_l2p_header_by_number(const MakoL2Provider *p, u64 target_num,
 *                              MakoHeader *out_hdr) -> i64
 * Walks back from p->l2_head until out_hdr->number == target_num (bounded by
 * p->max_walk). Rejects target > head (BOUNDS) and overshoot (CRYPTO).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_header_by_number
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48..55] = linear_fb (u64) */
    mov     x19, x0                 /* p */
    mov     x20, x1                 /* target_num */
    mov     x21, x2                 /* out_hdr */
    str     xzr, [sp, #48]
    ldr     x0, [x19, #L2P_STORE]
    add     x1, x19, #L2P_L2_HEAD
    mov     x2, x21
    bl      SYM(mako_l2p_header_by_hash)
    cbnz    x0, .Lhbn_ret
    ldr     x4, [x21, #HDR_NUMBER]
    cmp     x20, x4
    b.hi    .Lhbn_bnd
    ldr     x22, [x19, #L2P_MAX_WALK_OFF]
.Lhbn_loop:
    ldr     x4, [x21, #HDR_NUMBER]
    cmp     x4, x20
    b.eq    .Lhbn_ok
    b.lo    .Lhbn_crypto
    cbz     x22, .Lhbn_bnd
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    add     x3, sp, #48
    bl      SYM(mako_l2p_header_step_back)
    cbnz    x0, .Lhbn_ret
    sub     x22, x22, #1
    b       .Lhbn_loop
.Lhbn_ok:
    mov     x0, #MAKO_OK
    b       .Lhbn_ret
.Lhbn_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lhbn_ret
.Lhbn_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lhbn_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_l2p_header_by_number

/* --------------------------------------------------------------------------
 * 9. mako_l2p_fetch_tx_at(const MakoWitnessStore *store, const u8 txs_root[32],
 *                         u64 tx_idx, const u8 **out_rlp, u64 *out_len) -> i64
 * Fetches RLP-indexed transaction tx_idx from header.transactions_root via
 * verified mako_mpt_list_get and mako_keccak256.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_fetch_tx_at
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x5, x4                  /* out_len */
    mov     x4, x3                  /* out_rlp */
    mov     x6, x0                  /* store */
    mov     x0, x1                  /* txs_root */
    mov     x1, x2                  /* tx_idx */
    mov     x2, x6                  /* store */
    ADR_PAGE(x3, SYM(mako_keccak256))
    ADD_PAGEOFF(x3, SYM(mako_keccak256))
    bl      SYM(mako_mpt_list_get)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_l2p_fetch_tx_at

/* --------------------------------------------------------------------------
 * 10. mako_l2p_decode_l1info_syscfg(const u8 *calldata, u64 len,
 *                                   u64 gas_limit, MakoL2SysCfg *out) -> i64
 * Decodes L1BlockInfo system deposit tx calldata (Bedrock 260B, Ecotone 164B,
 * Isthmus 176B, Jovian 178B) into MakoL2SysCfg (batcher, l1_num/ts, scalars).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_decode_l1info_syscfg
    cmp     x1, #4
    b.lo    .Ldls_bnd
    ldr     w4, [x0, #0]
    /* Bedrock 0x015d8eb9 -> LE 0xb98e5d01 */
    movz    w5, #0x5d01
    movk    w5, #0xb98e, lsl #16
    cmp     w4, w5
    b.eq    .Ldls_bed
    /* Ecotone 0x440a5e20 -> LE 0x205e0a44 */
    movz    w5, #0x0a44
    movk    w5, #0x205e, lsl #16
    cmp     w4, w5
    b.eq    .Ldls_eco
    /* Isthmus 0x098999be -> LE 0xbe998909 */
    movz    w5, #0x8909
    movk    w5, #0xbe99, lsl #16
    cmp     w4, w5
    b.eq    .Ldls_ist
    /* Jovian 0x3db6be2b -> LE 0x2bbeb63d */
    movz    w5, #0xb63d
    movk    w5, #0x2bbe, lsl #16
    cmp     w4, w5
    b.ne    .Ldls_inv
    cmp     x1, #L2P_L1INFO_JOV_LEN
    b.ne    .Ldls_bnd
    b       .Ldls_packed
.Ldls_ist:
    cmp     x1, #L2P_L1INFO_IST_LEN
    b.ne    .Ldls_bnd
    b       .Ldls_packed
.Ldls_eco:
    cmp     x1, #L2P_L1INFO_ECO_LEN
    b.ne    .Ldls_bnd
.Ldls_packed:
    ldr     w6, [x0, #4]            /* base_fee_scalar BE32 */
    ldr     w7, [x0, #8]            /* blob_base_fee_scalar BE32 */
    ldr     x8, [x0, #20]           /* l1_ts BE64 */
    ldr     x9, [x0, #28]           /* l1_num BE64 */
    add     x10, x0, #144           /* batcher[20] */
    ldp     x11, x12, [x10, #0]
    ldr     w13, [x10, #16]
    rev     x6, x6
    lsr     x6, x6, #32
    rev     x7, x7
    lsr     x7, x7, #32
    rev     x8, x8
    rev     x9, x9
    stp     x11, x12, [x3, #L2SC_BATCHER_ADDR]
    str     w13, [x3, #(L2SC_BATCHER_ADDR + 16)]
    str     wzr, [x3, #20]
    str     x9, [x3, #L2SC_L1_NUM]
    str     x8, [x3, #L2SC_L1_TS]
    str     x2, [x3, #L2SC_GAS_LIMIT]
    str     x6, [x3, #L2SC_BASE_SCALAR]
    str     x7, [x3, #L2SC_BLOB_SCALAR]
    mov     x0, #MAKO_OK
    ret
.Ldls_bed:
    cmp     x1, #L2P_L1INFO_BED_LEN
    b.ne    .Ldls_bnd
    ldr     x9, [x0, #28]           /* l1_num BE64 */
    ldr     x8, [x0, #60]           /* l1_ts BE64 */
    add     x10, x0, #176           /* batcher[20] */
    ldp     x11, x12, [x10, #0]
    ldr     w13, [x10, #16]
    rev     x8, x8
    rev     x9, x9
    stp     x11, x12, [x3, #L2SC_BATCHER_ADDR]
    str     w13, [x3, #(L2SC_BATCHER_ADDR + 16)]
    str     wzr, [x3, #20]
    str     x9, [x3, #L2SC_L1_NUM]
    str     x8, [x3, #L2SC_L1_TS]
    str     x2, [x3, #L2SC_GAS_LIMIT]
    str     xzr, [x3, #L2SC_BASE_SCALAR]
    str     xzr, [x3, #L2SC_BLOB_SCALAR]
    mov     x0, #MAKO_OK
    ret
.Ldls_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Ldls_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_l2p_decode_l1info_syscfg

/* --------------------------------------------------------------------------
 * 11. mako_l2p_init_sync_cursor(MakoPipelineCursor *cur, MakoTipEntry *slots,
 *                               u64 cap, const MakoL2SysCfg *syscfg,
 *                               u64 chan_timeout, u64 genesis_l1_num,
 *                               const MakoHeader *safe_hdr,
 *                               const u8 agreed_out_root[32]) -> i64
 * new_oracle_pipeline_cursor parity: computes genesis-clamped L1 start origin,
 * initializes PipelineCursor, seeds initial safe tip, and returns start_l1.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_l2p_init_sync_cursor
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64..127] = MakoTipEntry (64B) */
    mov     x19, x0                 /* cur */
    mov     x20, x1                 /* slots */
    mov     x21, x2                 /* cap */
    mov     x22, x6                 /* safe_hdr */
    mov     x23, x7                 /* agreed_out_root */
    ldr     x0, [x3, #L2SC_L1_NUM]
    mov     x1, x4                  /* chan_timeout */
    mov     x2, x5                  /* genesis_l1_num */
    bl      SYM(mako_l1_origin_sync_start)
    mov     x24, x0                 /* start_l1 */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_pcur_init)
    cbnz    x0, .Lisc_ret
    ldr     x4, [x22, #HDR_NUMBER]
    ldr     x5, [x22, #HDR_TIMESTAMP]
    stp     x24, x4, [sp, #(64 + TIP_L1_ORIGIN)]
    stp     x5, xzr, [sp, #(64 + TIP_L2_TIMESTAMP)]
    ldp     x6, x7, [x23, #0]
    ldp     x8, x9, [x23, #16]
    stp     x6, x7, [sp, #(64 + TIP_OUTPUT_ROOT)]
    stp     x8, x9, [sp, #(64 + TIP_OUTPUT_ROOT + 16)]
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_pcur_advance)
    cbnz    x0, .Lisc_ret
    mov     x0, x24
.Lisc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_l2p_init_sync_cursor
