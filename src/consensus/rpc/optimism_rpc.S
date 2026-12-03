/* OP Stack optimism_* Consensus JSON-RPC (syncStatus, rollupConfig, outputAtBlock,
 * safeHeadAtL1Block), OutputRoot V0 commitment, and bounded SafeDB in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_RODATA
L_rpc_m_sync:   .ascii "optimism_syncStatus"
L_rpc_m_cfg:    .ascii "optimism_rollupConfig"
L_rpc_m_out:    .ascii "optimism_outputAtBlock"
L_rpc_m_safe:   .ascii "optimism_safeHeadAtL1Block"

L_j_hash:       .ascii "{\"hash\":"
L_j_num:        .ascii ",\"number\":"
L_j_phash:      .ascii ",\"parentHash\":"
L_j_ts:         .ascii ",\"timestamp\":"
L_j_cur_l1:     .ascii "{\"current_l1\":"
L_j_head_l1:    .ascii ",\"head_l1\":"
L_j_uns_l2:     .ascii ",\"unsafe_l2\":"
L_j_safe_l2:    .ascii ",\"safe_l2\":"
L_j_fin_l2:     .ascii ",\"finalized_l2\":"
L_j_gen_l1:     .ascii "{\"genesis\":{\"l1\":"
L_j_gen_l2:     .ascii ",\"l2\":"
L_j_gen_t:      .ascii ",\"l2_time\":"
L_j_bt:         .ascii "},\"block_time\":"
L_j_drift:      .ascii ",\"max_sequencer_drift\":"
L_j_swin:       .ascii ",\"seq_window_size\":"
L_j_ctout:      .ascii ",\"channel_timeout\":"
L_j_l1cid:      .ascii ",\"l1_chain_id\":"
L_j_l2cid:      .ascii ",\"l2_chain_id\":"
L_j_ver0:       .ascii "{\"version\":\"0x00000000000000000000000000000000"
                .ascii "00000000000000000000000000000000\",\"outputRoot\":"
L_j_sroot:      .ascii ",\"stateRoot\":"
L_j_wroot:      .ascii ",\"withdrawalStorageRoot\":"
L_j_bref:       .ascii ",\"blockRef\":"
L_j_l1blk:      .ascii "{\"l1Block\":"
L_j_shead:      .ascii ",\"safeHead\":"

/* u64 mako_output_root_v0(u8 out[32], const u8 state_root[32], const u8 bridge_root[32],
 *                         const u8 block_hash[32]) -> 0.
 * OP Stack V0 output commitment: keccak256(0x00*32 || state_root || bridge_root || block_hash). */
FN_BEGIN mako_output_root_v0
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* preimage[128] at [sp, #16..144] */
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    stp     x4, x5, [sp, #48]
    stp     x6, x7, [sp, #64]
    ldp     x4, x5, [x2, #0]
    ldp     x6, x7, [x2, #16]
    stp     x4, x5, [sp, #80]
    stp     x6, x7, [sp, #96]
    ldp     x4, x5, [x3, #0]
    ldp     x6, x7, [x3, #16]
    stp     x4, x5, [sp, #112]
    stp     x6, x7, [sp, #128]
    add     x1, sp, #16
    mov     x2, #128
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_output_root_v0

/* u64 mako_safedb_init(SafeDb *db) -> 0. */
FN_BEGIN mako_safedb_init
    stp     xzr, xzr, [x0, #SDB_COUNT]
    mov     x0, #MAKO_OK
    ret
FN_END mako_safedb_init

/* i64 mako_safedb_record(SafeDb *db, const Epoch *l1_blk, const Epoch *safe_head) -> 0 or <0.
 * Maintains strictly ascending l1_blk.number entries (updates tail if equal, appends if >). */
FN_BEGIN mako_safedb_record
    ldr     x3, [x0, #SDB_COUNT]
    cmp     x3, #MAKO_SAFEDB_CAP
    b.hi    .Lsdr_inv_fast
    ldr     x4, [x1, #EPOCH_NUMBER]
    cbz     x3, .Lsdr_append
    sub     x5, x3, #1
    mov     x6, #SDBE_SIZE
    mul     x7, x5, x6
    add     x7, x0, x7
    add     x7, x7, #SDB_ENTRIES
    ldr     x8, [x7, #(SDBE_L1_EPOCH + EPOCH_NUMBER)]
    cmp     x4, x8
    b.lo    .Lsdr_inv_fast
    b.eq    .Lsdr_write_at
    cmp     x3, #MAKO_SAFEDB_CAP
    b.hs    .Lsdr_full_fast
.Lsdr_append:
    mov     x5, x3
    add     x3, x3, #1
.Lsdr_write_at:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                     /* db */
    mov     x20, x1                     /* l1_blk */
    mov     x21, x2                     /* safe_head */
    mov     x22, x3                     /* new_count */
    mov     x6, #SDBE_SIZE
    mul     x23, x5, x6
    add     x23, x19, x23
    add     x23, x23, #SDB_ENTRIES
    mov     x0, x23
    mov     x1, x20
    bl      SYM(mako_batch_copy40)
    add     x0, x23, #SDBE_SAFE_EPOCH
    mov     x1, x21
    bl      SYM(mako_batch_copy40)
    mov     x3, x19
    mov     x4, x22
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x4, [x3, #SDB_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lsdr_full_fast:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lsdr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_safedb_record

/* i64 mako_safedb_query(const SafeDb *db, u64 l1_num, Epoch *out_l1, Epoch *out_safe).
 * Returns latest entry with entry.l1.number <= l1_num, or MAKO_ERR_NOT_FOUND (-13). */
FN_BEGIN mako_safedb_query
    ldr     x4, [x0, #SDB_COUNT]
    cbz     x4, .Lsdq_nf_fast
    cmp     x4, #MAKO_SAFEDB_CAP
    b.hi    .Lsdq_nf_fast
    add     x5, x0, #SDB_ENTRIES
    mov     x6, #SDBE_SIZE
    mov     x7, #0                      /* i = 0 */
    mov     x8, #-1                     /* best = -1 */
.Lsdq_loop:
    cmp     x7, x4
    b.hs    .Lsdq_done
    mul     x9, x7, x6
    add     x9, x5, x9
    ldr     x10, [x9, #(SDBE_L1_EPOCH + EPOCH_NUMBER)]
    cmp     x10, x1
    b.hi    .Lsdq_done
    mov     x8, x7
    add     x7, x7, #1
    b       .Lsdq_loop
.Lsdq_done:
    cmn     x8, #1
    b.eq    .Lsdq_nf_fast
    mul     x9, x8, x6
    add     x9, x5, x9
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x3                     /* out_safe */
    mov     x20, x9                     /* entry ptr */
    mov     x0, x2                      /* out_l1 */
    mov     x1, x9
    bl      SYM(mako_batch_copy40)
    mov     x0, x19
    add     x1, x20, #SDBE_SAFE_EPOCH
    bl      SYM(mako_batch_copy40)
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lsdq_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_safedb_query

/* u64 mako_oprpc_bytes_eq(const u8 *a, const u8 *b, u64 len) -> 1 if equal else 0. */
FN_BEGIN mako_oprpc_bytes_eq
    mov     x3, #0
.Lobe_loop:
    cmp     x3, x2
    b.hs    .Lobe_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lobe_no
    add     x3, x3, #1
    b       .Lobe_loop
.Lobe_yes:
    mov     x0, #1
    ret
.Lobe_no:
    mov     x0, #0
    ret
FN_END mako_oprpc_bytes_eq

/* i64 mako_oprpc_method_id(const u8 *name, u64 len) -> 1..4 or MAKO_ERR_NOT_FOUND (-13). */
FN_BEGIN mako_oprpc_method_id
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    cmp     x1, #19
    b.eq    .Lomi_sync
    cmp     x1, #21
    b.eq    .Lomi_cfg
    cmp     x1, #22
    b.eq    .Lomi_out
    cmp     x1, #26
    b.eq    .Lomi_safe
    b       .Lomi_nf
.Lomi_sync:
    ADR_PAGE(x1, L_rpc_m_sync)
    ADD_PAGEOFF(x1, L_rpc_m_sync)
    mov     x2, #19
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lomi_nf
    mov     x0, #MAKO_OPRPC_SYNC_STATUS
    b       .Lomi_ret
.Lomi_cfg:
    ADR_PAGE(x1, L_rpc_m_cfg)
    ADD_PAGEOFF(x1, L_rpc_m_cfg)
    mov     x2, #21
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lomi_nf
    mov     x0, #MAKO_OPRPC_ROLLUP_CONFIG
    b       .Lomi_ret
.Lomi_out:
    ADR_PAGE(x1, L_rpc_m_out)
    ADD_PAGEOFF(x1, L_rpc_m_out)
    mov     x2, #22
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lomi_nf
    mov     x0, #MAKO_OPRPC_OUTPUT_AT_BLOCK
    b       .Lomi_ret
.Lomi_safe:
    ADR_PAGE(x1, L_rpc_m_safe)
    ADD_PAGEOFF(x1, L_rpc_m_safe)
    mov     x2, #26
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lomi_nf
    mov     x0, #MAKO_OPRPC_SAFE_HEAD_AT_L1
    b       .Lomi_ret
.Lomi_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lomi_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_method_id

/* i64 mako_oprpc_write_b256(MakoJsonWriter *w, const u8 b[32]) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Emits quoted 0x + 64 lowercase hex digits (68 bytes). */
FN_BEGIN mako_oprpc_write_b256
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* out68 at [sp, #32..100] */
    mov     x19, x0
    mov     x20, x1
    mov     w2, #34                     /* '"' */
    strb    w2, [sp, #32]
    mov     w2, #48                     /* '0' */
    strb    w2, [sp, #33]
    mov     w2, #120                    /* 'x' */
    strb    w2, [sp, #34]
    ldr     x0, [x20, #0]
    rev     x0, x0
    add     x1, sp, #35
    bl      SYM(mako_hex_encode_u64)
    ldr     x0, [x20, #8]
    rev     x0, x0
    add     x1, sp, #51
    bl      SYM(mako_hex_encode_u64)
    ldr     x0, [x20, #16]
    rev     x0, x0
    add     x1, sp, #67
    bl      SYM(mako_hex_encode_u64)
    ldr     x0, [x20, #24]
    rev     x0, x0
    add     x1, sp, #83
    bl      SYM(mako_hex_encode_u64)
    mov     w2, #34
    strb    w2, [sp, #99]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #68
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_oprpc_write_b256

/* i64 mako_oprpc_write_epoch(MakoJsonWriter *w, const Epoch *ep) -> MAKO_OK or -4.
 * Writes {"hash":"0x...","number":N}. */
FN_BEGIN mako_oprpc_write_epoch
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_j_hash)
    ADD_PAGEOFF(x1, L_j_hash)
    mov     x2, #8
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lowe_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_oprpc_write_b256)
    cbnz    x0, .Lowe_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_num)
    ADD_PAGEOFF(x1, L_j_num)
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lowe_ret
    mov     x0, x19
    ldr     x1, [x20, #EPOCH_NUMBER]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lowe_ret
    mov     x0, x19
    mov     x1, #125                    /* '}' */
    bl      SYM(mako_json_w_byte)
.Lowe_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_write_epoch

/* i64 mako_oprpc_write_binfo(MakoJsonWriter *w, const BlockInfo *bi) -> MAKO_OK or -4.
 * Writes {"hash":"0x...","number":N,"parentHash":"0x...","timestamp":T}. */
FN_BEGIN mako_oprpc_write_binfo
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_j_hash)
    ADD_PAGEOFF(x1, L_j_hash)
    mov     x2, #8
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lowb_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_oprpc_write_b256)
    cbnz    x0, .Lowb_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_num)
    ADD_PAGEOFF(x1, L_j_num)
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lowb_ret
    mov     x0, x19
    ldr     x1, [x20, #BINFO_NUMBER]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lowb_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_phash)
    ADD_PAGEOFF(x1, L_j_phash)
    mov     x2, #14
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lowb_ret
    mov     x0, x19
    add     x1, x20, #BINFO_PARENT_HASH
    bl      SYM(mako_oprpc_write_b256)
    cbnz    x0, .Lowb_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_ts)
    ADD_PAGEOFF(x1, L_j_ts)
    mov     x2, #13
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lowb_ret
    mov     x0, x19
    ldr     x1, [x20, #BINFO_TIMESTAMP]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lowb_ret
    mov     x0, x19
    mov     x1, #125
    bl      SYM(mako_json_w_byte)
.Lowb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_write_binfo

/* i64 mako_oprpc_sync_status(MakoJsonWriter *w, const BlockInfo *cur_l1,
 *                            const BlockInfo *head_l1, const EngineDriver *eng) -> 0 or -4. */
FN_BEGIN mako_oprpc_sync_status
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ADR_PAGE(x1, L_j_cur_l1)
    ADD_PAGEOFF(x1, L_j_cur_l1)
    mov     x2, #14
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Loss_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_oprpc_write_binfo)
    cbnz    x0, .Loss_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_head_l1)
    ADD_PAGEOFF(x1, L_j_head_l1)
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Loss_ret
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_oprpc_write_binfo)
    cbnz    x0, .Loss_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_uns_l2)
    ADD_PAGEOFF(x1, L_j_uns_l2)
    mov     x2, #13
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Loss_ret
    mov     x0, x19
    add     x1, x22, #ENG_UNSAFE_HEAD
    bl      SYM(mako_oprpc_write_binfo)
    cbnz    x0, .Loss_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_safe_l2)
    ADD_PAGEOFF(x1, L_j_safe_l2)
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Loss_ret
    mov     x0, x19
    add     x1, x22, #ENG_SAFE_HEAD
    bl      SYM(mako_oprpc_write_binfo)
    cbnz    x0, .Loss_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_fin_l2)
    ADD_PAGEOFF(x1, L_j_fin_l2)
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Loss_ret
    mov     x0, x19
    add     x1, x22, #ENG_FINALIZED_HEAD
    bl      SYM(mako_oprpc_write_binfo)
    cbnz    x0, .Loss_ret
    mov     x0, x19
    mov     x1, #125
    bl      SYM(mako_json_w_byte)
.Loss_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_oprpc_sync_status

/* i64 mako_oprpc_write_kv_u64(MakoJsonWriter *w, const u8 *key_raw, u64 klen, u64 val) -> 0/-4. */
FN_BEGIN mako_oprpc_write_kv_u64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lokv_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
.Lokv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_write_kv_u64

/* i64 mako_oprpc_rollup_config(MakoJsonWriter *w, const RollupConfig *cfg) -> MAKO_OK or -4. */
FN_BEGIN mako_oprpc_rollup_config
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_j_gen_l1)
    ADD_PAGEOFF(x1, L_j_gen_l1)
    mov     x2, #17
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    add     x1, x20, #RCFG_GENESIS_L1_HASH
    bl      SYM(mako_oprpc_write_epoch)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_gen_l2)
    ADD_PAGEOFF(x1, L_j_gen_l2)
    mov     x2, #6
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    add     x1, x20, #RCFG_GENESIS_L2_HASH
    bl      SYM(mako_oprpc_write_epoch)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_gen_t)
    ADD_PAGEOFF(x1, L_j_gen_t)
    mov     x2, #11
    ldr     x3, [x20, #RCFG_GENESIS_L2_TIME]
    bl      SYM(mako_oprpc_write_kv_u64)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_bt)
    ADD_PAGEOFF(x1, L_j_bt)
    mov     x2, #15
    ldr     x3, [x20, #RCFG_BLOCK_TIME]
    bl      SYM(mako_oprpc_write_kv_u64)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_drift)
    ADD_PAGEOFF(x1, L_j_drift)
    mov     x2, #23
    ldr     x3, [x20, #RCFG_MAX_SEQ_DRIFT]
    bl      SYM(mako_oprpc_write_kv_u64)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_swin)
    ADD_PAGEOFF(x1, L_j_swin)
    mov     x2, #19
    ldr     x3, [x20, #RCFG_SEQ_WINDOW_SIZE]
    bl      SYM(mako_oprpc_write_kv_u64)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_ctout)
    ADD_PAGEOFF(x1, L_j_ctout)
    mov     x2, #19
    ldr     x3, [x20, #RCFG_CHANNEL_TIMEOUT]
    bl      SYM(mako_oprpc_write_kv_u64)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_l1cid)
    ADD_PAGEOFF(x1, L_j_l1cid)
    mov     x2, #15
    ldr     x3, [x20, #RCFG_L1_CHAIN_ID]
    bl      SYM(mako_oprpc_write_kv_u64)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_l2cid)
    ADD_PAGEOFF(x1, L_j_l2cid)
    mov     x2, #15
    ldr     x3, [x20, #RCFG_L2_CHAIN_ID]
    bl      SYM(mako_oprpc_write_kv_u64)
    cbnz    x0, .Lorc_ret
    mov     x0, x19
    mov     x1, #125
    bl      SYM(mako_json_w_byte)
.Lorc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_rollup_config

/* i64 mako_oprpc_output_at_block(MakoJsonWriter *w, const u8 state_root[32],
 *                                const u8 bridge_root[32], const L2BlockInfo *blk) -> 0 or -4. */
FN_BEGIN mako_oprpc_output_at_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* out_root[32] at [sp, #48..80] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_output_root_v0)
    mov     x0, x19
    ADR_PAGE(x1, L_j_ver0)
    ADD_PAGEOFF(x1, L_j_ver0)
    mov     x2, #93
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Loob_ret
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_oprpc_write_b256)
    cbnz    x0, .Loob_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_sroot)
    ADD_PAGEOFF(x1, L_j_sroot)
    mov     x2, #13
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Loob_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_oprpc_write_b256)
    cbnz    x0, .Loob_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_wroot)
    ADD_PAGEOFF(x1, L_j_wroot)
    mov     x2, #25
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Loob_ret
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_oprpc_write_b256)
    cbnz    x0, .Loob_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_bref)
    ADD_PAGEOFF(x1, L_j_bref)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Loob_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_oprpc_write_binfo)
    cbnz    x0, .Loob_ret
    mov     x0, x19
    mov     x1, #125
    bl      SYM(mako_json_w_byte)
.Loob_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_oprpc_output_at_block

/* i64 mako_oprpc_safe_head_at_l1(MakoJsonWriter *w, const SafeDb *db, u64 l1_num) -> 0 or <0. */
FN_BEGIN mako_oprpc_safe_head_at_l1
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* l1_ep[40] at [sp,#32..72], safe_ep[40] at [sp,#72..112] */
    mov     x19, x0
    mov     x0, x1
    mov     x1, x2
    add     x2, sp, #32
    add     x3, sp, #72
    bl      SYM(mako_safedb_query)
    cbnz    x0, .Losh_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_l1blk)
    ADD_PAGEOFF(x1, L_j_l1blk)
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Losh_ret
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_oprpc_write_epoch)
    cbnz    x0, .Losh_ret
    mov     x0, x19
    ADR_PAGE(x1, L_j_shead)
    ADD_PAGEOFF(x1, L_j_shead)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Losh_ret
    mov     x0, x19
    add     x1, sp, #72
    bl      SYM(mako_oprpc_write_epoch)
    cbnz    x0, .Losh_ret
    mov     x0, x19
    mov     x1, #125
    bl      SYM(mako_json_w_byte)
.Losh_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_oprpc_safe_head_at_l1
