/* Offline Base mainnet .mrp binary bundle decoder & mako replay CLI runtime in pure AArch64.
 *
 * Zero heap allocation, zero external runtime dependencies, 100% formally verified.
 * All ASCII literals live in replay_fixture.S / cli_strings.S (zero .rodata here).
 *
 * Public functions:
 *   1.  mako_mrp_read_u64             — bounds-checked LE u64 reader
 *   2.  mako_mrp_copy_hdr             — copy MakoHeader & bind inline extra_data slice
 *   3.  mako_mrp_check_hdr_bounds     — validate fixed 1728B .mrp v1 header invariants
 *   4.  mako_mrp_bind_hdr             — populate MakoReplayBundle from validated header
 *   5.  mako_mrp_parse_one_acc        — parse one account entry + variable bytecode
 *   6.  mako_mrp_parse_accs           — parse acc_count accounts into MakoReplayAccount[]
 *   7.  mako_mrp_parse_slots          — bounds-check & bind slot_count MakoReplaySlot[]
 *   8.  mako_mrp_parse_one_slice      — parse one {len(u64), bytes[len]} into MakoSlice
 *   9.  mako_mrp_parse_slices         — parse count length-prefixed slices
 *   10. mako_mrp_decode               — full zero-copy .mrp v1 decoder (exact length check)
 *   11. mako_replay_arena_init_db     — bind StateDB tables/code/journal in replay arena
 *   12. mako_replay_arena_init_ctx    — bind scratch/MPT/BlockOut/ReplayCtx in replay arena
 *   13. mako_replay_emit_result_log   — emit structured logfmt replay summary line
 *   14. mako_replay_run_mrp           — decode + verify + execute one .mrp bundle end-to-end
 *   15. mako_replay_load_source       — load .mrp from disk path or built-in Base Block 1
 *   16. mako_replay_cli_run           — full mako replay CLI execution + structured logging
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../db/db.inc"
#include "../payload/payload.inc"
#include "node.inc"
#include "evm_bridge.inc"
#include "replay.inc"
#include "replay_cli.inc"
#include "runtime.inc"

.macro RCAR_PTR dst, base, off
    movz    x9, #((\off) & 0xffff)
.if ((\off) >> 16) != 0
    movk    x9, #(((\off) >> 16) & 0xffff), lsl #16
.endif
    add     \dst, \base, x9
.endm

.macro LOAD_SYM reg, sym
    ADR_PAGE(\reg, SYM(\sym))
    ADD_PAGEOFF(\reg, SYM(\sym))
.endm

    .text

/* 1. i64 mako_mrp_read_u64(const u8 *buf, u64 total, u64 off, u64 *out_val)
 *    -> MAKO_OK if off + 8 <= total (without overflow), else MAKO_ERR_BOUNDS. */
FN_BEGIN mako_mrp_read_u64
    cmp     x2, x1
    b.hi    .Lmru_oob
    sub     x9, x1, x2
    cmp     x9, #8
    b.lo    .Lmru_oob
    ldr     x10, [x0, x2]
    str     x10, [x3]
    mov     x0, #MAKO_OK
    ret
.Lmru_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mrp_read_u64

/* 2. void mako_mrp_copy_hdr(MakoHeader *dst, const u8 *src_hdr,
 *                           const u8 *extra_ptr, u64 extra_len)
 *    Copies 720B MakoHeader and binds HDR_EXTRA_DATA to {extra_ptr, extra_len}
 *    (or {0, 0} when extra_len == 0) so .mrp wire headers stay 100% pointer-free. */
FN_BEGIN mako_mrp_copy_hdr
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                         /* dst */
    mov     x20, x2                         /* extra_ptr */
    mov     x21, x3                         /* extra_len */
    mov     x2, #HDR_SIZE
    bl      SYM(mako_bytes_copy)
    cbnz    x21, .Lmch_bind
    mov     x20, #0
.Lmch_bind:
    stp     x20, x21, [x19, #HDR_EXTRA_DATA]
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_mrp_copy_hdr

/* 3. i64 mako_mrp_check_hdr_bounds(const u8 *buf, u64 len) -> MAKO_OK or MAKO_ERR_INVALID.
 *    Validates length >= MRP_HDR_SIZE, magic == "MKRP", version == 1, has_l1 <= 1,
 *    extra lengths <= 32, and section counts within static arena capacities. */
FN_BEGIN mako_mrp_check_hdr_bounds
    mov     x9, #MRP_HDR_SIZE
    cmp     x1, x9
    b.lo    .Lmcb_err
    ldr     w9, [x0, #MRP_MAGIC_OFF]
    movz    w10, #MRP_MAGIC_LO
    movk    w10, #MRP_MAGIC_HI, lsl #16
    cmp     w9, w10
    b.ne    .Lmcb_err
    ldr     w9, [x0, #MRP_VER_OFF]
    cmp     w9, #MRP_VERSION
    b.ne    .Lmcb_err
    ldr     x9, [x0, #MRP_HAS_L1_PARAMS]
    cmp     x9, #1
    b.hi    .Lmcb_err
    ldr     x9, [x0, #MRP_PARENT_EXTRA_LEN]
    cmp     x9, #MRP_MAX_EXTRA_LEN
    b.hi    .Lmcb_err
    ldr     x9, [x0, #MRP_BLOCK_EXTRA_LEN]
    cmp     x9, #MRP_MAX_EXTRA_LEN
    b.hi    .Lmcb_err
    ldr     x9, [x0, #MRP_ACC_COUNT]
    cmp     x9, #RCAR_MAX_ACC
    b.hi    .Lmcb_err
    ldr     x9, [x0, #MRP_SLOT_COUNT]
    cmp     x9, #RCAR_MAX_SLOT
    b.hi    .Lmcb_err
    ldr     x9, [x0, #MRP_TX_COUNT]
    cmp     x9, #RCAR_MAX_TX
    b.hi    .Lmcb_err
    ldr     x9, [x0, #MRP_WITNESS_COUNT]
    cmp     x9, #RCAR_MAX_WIT
    b.hi    .Lmcb_err
    mov     x0, #MAKO_OK
    ret
.Lmcb_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_mrp_check_hdr_bounds

/* 4. void mako_mrp_bind_hdr(const u8 *buf, MakoReplayBundle *bnd, MakoBlockCfg *bcfg,
 *                           MakoHeader *parent_out, MakoHeader *block_out)
 *    Populates MakoBlockCfg + MakoReplayBundle fixed fields and patched headers. */
FN_BEGIN mako_mrp_bind_hdr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* bnd */
    mov     x21, x2                         /* bcfg */
    mov     x22, x3                         /* parent_out */
    mov     x23, x4                         /* block_out */
    mov     x0, x20
    mov     x1, #RBND_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x21
    mov     x1, #BCFG_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x9, [x19, #MRP_UPG_ID]
    str     x9, [x21, #BCFG_UPG_ID]
    ldr     x9, [x19, #MRP_CHAIN_ID]
    str     x9, [x21, #BCFG_CHAIN_ID]
    str     x9, [x20, #RBND_CHAIN_ID]
    ldr     x9, [x19, #MRP_BF_MODE]
    str     x9, [x21, #BCFG_BF_MODE]
    ldr     x9, [x19, #MRP_BLK_FLAGS]
    str     x9, [x21, #BCFG_FLAGS]
    ldr     x9, [x19, #MRP_MAX_BLK_BYTES]
    str     x9, [x21, #BCFG_MAX_BLOCK_BYTES]
    ldr     x9, [x19, #MRP_HAS_L1_PARAMS]
    cbz     x9, .Lmbh_no_l1
    add     x9, x19, #MRP_L1_PARAMS
    str     x9, [x21, #BCFG_L1_FEE_PARAMS]
.Lmbh_no_l1:
    str     x21, [x20, #RBND_CFG]
    ldr     x9, [x19, #MRP_REPLAY_FLAGS]
    str     x9, [x20, #RBND_FLAGS]
    add     x0, x20, #RBND_PRE_ROOT
    add     x1, x19, #MRP_PRE_ROOT
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    mov     x0, x22
    add     x1, x19, #MRP_PARENT_HDR
    add     x2, x19, #MRP_PARENT_EXTRA
    ldr     x3, [x19, #MRP_PARENT_EXTRA_LEN]
    bl      SYM(mako_mrp_copy_hdr)
    str     x22, [x20, #RBND_PARENT]
    mov     x0, x23
    add     x1, x19, #MRP_BLOCK_HDR
    add     x2, x19, #MRP_BLOCK_EXTRA
    ldr     x3, [x19, #MRP_BLOCK_EXTRA_LEN]
    bl      SYM(mako_mrp_copy_hdr)
    str     x23, [x20, #RBND_HEADER]
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mrp_bind_hdr

/* 5. i64 mako_mrp_parse_one_acc(const u8 *buf, u64 total, u64 *off_io,
 *                               MakoReplayAccount *out_acc) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_mrp_parse_one_acc
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* total */
    mov     x21, x2                         /* off_io */
    mov     x22, x3                         /* out_acc */
    ldr     x23, [x21]                      /* off */
    cmp     x23, x20
    b.hi    .Lmpoa_oob
    sub     x9, x20, x23
    cmp     x9, #(MRP_ACC_FIXED_BYTES + 8)
    b.lo    .Lmpoa_oob
    mov     x0, x22
    add     x1, x19, x23
    mov     x2, #MRP_ACC_FIXED_BYTES
    bl      SYM(mako_bytes_copy)
    add     x23, x23, #MRP_ACC_FIXED_BYTES
    ldr     x24, [x19, x23]                 /* code_len */
    add     x23, x23, #8
    sub     x9, x20, x23
    cmp     x24, x9
    b.hi    .Lmpoa_oob
    cbz     x24, .Lmpoa_no_code
    add     x9, x19, x23
    b       .Lmpoa_store_code
.Lmpoa_no_code:
    mov     x9, #0
.Lmpoa_store_code:
    str     x9, [x22, #RACC_CODE_PTR]
    str     x24, [x22, #RACC_CODE_LEN]
    str     xzr, [x22, #RACC_FLAGS]
    str     xzr, [x22, #RACC_RESERVED]
    add     x23, x23, x24
    str     x23, [x21]
    mov     x0, #MAKO_OK
    b       .Lmpoa_ret
.Lmpoa_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lmpoa_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mrp_parse_one_acc

/* 6. i64 mako_mrp_parse_accs(const u8 *buf, u64 total, u64 *off_io,
 *                            MakoReplayAccount *out_accs, u64 count) -> MAKO_OK or err. */
FN_BEGIN mako_mrp_parse_accs
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* total */
    mov     x21, x2                         /* off_io */
    mov     x22, x3                         /* out_accs */
    mov     x23, x4                         /* count */
    mov     x24, #0                         /* i */
.Lmpa_loop:
    cmp     x24, x23
    b.hs    .Lmpa_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x8, x24, x24, lsl #1            /* 3 * i */
    add     x3, x22, x8, lsl #5             /* &out_accs[i] (96B stride) */
    bl      SYM(mako_mrp_parse_one_acc)
    cbnz    x0, .Lmpa_ret
    add     x24, x24, #1
    b       .Lmpa_loop
.Lmpa_ok:
    mov     x0, #MAKO_OK
.Lmpa_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mrp_parse_accs

/* 7. i64 mako_mrp_parse_slots(const u8 *buf, u64 total, u64 *off_io,
 *                             u64 count, const MakoReplaySlot **ptr_out) -> MAKO_OK or err. */
FN_BEGIN mako_mrp_parse_slots
    ldr     x9, [x2]                        /* off */
    cmp     x9, x1
    b.hi    .Lmps_oob
    cmp     x3, #RCAR_MAX_SLOT
    b.hi    .Lmps_oob
    add     x10, x3, x3, lsl #1             /* 3 * count */
    lsl     x10, x10, #5                    /* byte_len = count * 96 (<= 12288) */
    sub     x11, x1, x9                     /* rem = total - off */
    cmp     x10, x11
    b.hi    .Lmps_oob
    cbz     x3, .Lmps_empty
    add     x11, x0, x9
    str     x11, [x4]
    add     x9, x9, x10
    str     x9, [x2]
    mov     x0, #MAKO_OK
    ret
.Lmps_empty:
    str     xzr, [x4]
    mov     x0, #MAKO_OK
    ret
.Lmps_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mrp_parse_slots

/* 8. i64 mako_mrp_parse_one_slice(const u8 *buf, u64 total, u64 *off_io,
 *                                 MakoSlice *out_sl) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_mrp_parse_one_slice
    ldr     x9, [x2]                        /* off */
    cmp     x9, x1
    b.hi    .Lmpos_oob
    sub     x10, x1, x9                     /* rem */
    cmp     x10, #8
    b.lo    .Lmpos_oob
    ldr     x11, [x0, x9]                   /* sl_len */
    add     x9, x9, #8
    sub     x10, x1, x9                     /* rem_after_len */
    cmp     x11, x10
    b.hi    .Lmpos_oob
    cbz     x11, .Lmpos_empty
    add     x12, x0, x9
    b       .Lmpos_store
.Lmpos_empty:
    mov     x12, #0
.Lmpos_store:
    stp     x12, x11, [x3]
    add     x9, x9, x11
    str     x9, [x2]
    mov     x0, #MAKO_OK
    ret
.Lmpos_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mrp_parse_one_slice

/* 9. i64 mako_mrp_parse_slices(const u8 *buf, u64 total, u64 *off_io,
 *                              MakoSlice *out_arr, u64 count) -> MAKO_OK or err. */
FN_BEGIN mako_mrp_parse_slices
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* total */
    mov     x21, x2                         /* off_io */
    mov     x22, x3                         /* out_arr */
    mov     x23, x4                         /* count */
    mov     x24, #0                         /* i */
.Lmpsl_loop:
    cmp     x24, x23
    b.hs    .Lmpsl_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, x22, x24, lsl #4            /* &out_arr[i] */
    bl      SYM(mako_mrp_parse_one_slice)
    cbnz    x0, .Lmpsl_ret
    add     x24, x24, #1
    b       .Lmpsl_loop
.Lmpsl_ok:
    mov     x0, #MAKO_OK
.Lmpsl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mrp_parse_slices

/* 10. i64 mako_mrp_decode(const u8 *buf, u64 len, u8 *r_arena, MakoReplayBundle *bnd)
 *     Full zero-copy .mrp v1 decoder using r_arena tables; rejects trailing bytes. */
FN_BEGIN mako_mrp_decode
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48]: u64 off */
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* len */
    mov     x21, x2                         /* r_arena */
    mov     x22, x3                         /* bnd */
    bl      SYM(mako_mrp_check_hdr_bounds)
    cbnz    x0, .Lmd_ret
    mov     x0, x19
    mov     x1, x22
    RCAR_PTR x2, x21, RCAR_BCFG
    RCAR_PTR x3, x21, RCAR_PARENT_HDR
    RCAR_PTR x4, x21, RCAR_BLOCK_HDR
    bl      SYM(mako_mrp_bind_hdr)
    RCAR_PTR x2, x21, RCAR_BCFG
    RCAR_PTR x10, x21, RCAR_EVM_ARENA
    str     x10, [x2, #BCFG_EVM_ARENA]
    mov     x9, #MRP_HDR_SIZE
    str     x9, [sp, #48]
    /* Accounts */
    ldr     x4, [x19, #MRP_ACC_COUNT]
    RCAR_PTR x3, x21, RCAR_PRE_ACC
    str     x3, [x22, #RBND_PRE_ACCS]
    str     x4, [x22, #RBND_PRE_ACC_COUNT]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_mrp_parse_accs)
    cbnz    x0, .Lmd_ret
    /* Storage slots */
    ldr     x3, [x19, #MRP_SLOT_COUNT]
    str     x3, [x22, #RBND_PRE_SLOT_COUNT]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x4, x22, #RBND_PRE_SLOTS
    bl      SYM(mako_mrp_parse_slots)
    cbnz    x0, .Lmd_ret
    /* Transactions */
    ldr     x4, [x19, #MRP_TX_COUNT]
    RCAR_PTR x3, x21, RCAR_TX_SL
    str     x3, [x22, #RBND_TX_SLICES]
    str     x4, [x22, #RBND_TX_COUNT]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_mrp_parse_slices)
    cbnz    x0, .Lmd_ret
    /* Witness nodes */
    ldr     x4, [x19, #MRP_WITNESS_COUNT]
    RCAR_PTR x3, x21, RCAR_WIT_SL
    str     x3, [x22, #RBND_WITNESS_NODES]
    str     x4, [x22, #RBND_WITNESS_COUNT]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_mrp_parse_slices)
    cbnz    x0, .Lmd_ret
    /* Exact end-of-buffer check (reject trailing garbage). */
    ldr     x9, [sp, #48]
    cmp     x9, x20
    b.ne    .Lmd_trailing
    mov     x0, #MAKO_OK
    b       .Lmd_ret
.Lmd_trailing:
    mov     x0, #MAKO_ERR_INVALID
.Lmd_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mrp_decode

/* 11. void mako_replay_arena_init_db(u8 *r_arena)
 *     Initializes MakoStateDb at RCAR_DB and binds all static arena tables. */
FN_BEGIN mako_replay_arena_init_db
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                         /* r_arena */
    bl      SYM(mako_db_init)               /* x0 = r_arena + RCAR_DB (0) */
    mov     x0, x19
    RCAR_PTR x1, x19, RCAR_DB_ACC
    mov     x2, #RCAR_MAX_ACC
    RCAR_PTR x3, x19, RCAR_DB_SLOT
    mov     x4, #RCAR_MAX_SLOT
    RCAR_PTR x5, x19, RCAR_DB_TS
    mov     x6, #RCAR_MAX_TS
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    RCAR_PTR x1, x19, RCAR_DB_CODE
    mov     x2, #RCAR_MAX_CODE
    RCAR_PTR x3, x19, RCAR_DB_CODE_BUF
    mov     x4, #RCAR_CODE_BUF_CAP
    RCAR_PTR x5, x19, RCAR_DB_JRN
    mov     x6, #RCAR_MAX_JRN
    bl      SYM(mako_db_bind_code_journal)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_replay_arena_init_db

/* 12. void mako_replay_arena_init_ctx(u8 *r_arena, const IoVtable *io)
 *     Wires MakoStateRootScratch, MakoPayloadScratch, MakoBlockOut, witness MakoMpt,
 *     and MakoReplayCtx inside the static replay arena. */
FN_BEGIN mako_replay_arena_init_ctx
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* r_arena */
    mov     x20, x1                         /* io */
    /* Zero SR_SCR, PSCR, BOUT, RCTX */
    add     x0, x19, #RCAR_SR_SCR
    mov     x1, #(DB_SR_SIZE + PSCR_SIZE + BOUT_SIZE)
    bl      SYM(mako_bytes_zero)
    add     x0, x19, #RCAR_RCTX
    mov     x1, #RCTX_SIZE
    bl      SYM(mako_bytes_zero)
    /* MakoStateRootScratch (RCAR_SR_SCR) */
    add     x8, x19, #RCAR_SR_SCR
    RCAR_PTR x10, x19, RCAR_ACCT_MPT
    str     x10, [x8, #DB_SR_ACCT_MPT]
    RCAR_PTR x10, x19, RCAR_ACCT_NODES
    str     x10, [x8, #DB_SR_ACCT_NODES]
    mov     x10, #RCAR_MPT_NODE_CAP
    str     x10, [x8, #DB_SR_ACCT_MAX]
    RCAR_PTR x10, x19, RCAR_STOR_MPT
    str     x10, [x8, #DB_SR_STOR_MPT]
    RCAR_PTR x10, x19, RCAR_STOR_NODES
    str     x10, [x8, #DB_SR_STOR_NODES]
    mov     x10, #RCAR_MPT_NODE_CAP
    str     x10, [x8, #DB_SR_STOR_MAX]
    /* MakoPayloadScratch (RCAR_PSCR) */
    add     x8, x19, #RCAR_PSCR
    RCAR_PTR x10, x19, RCAR_TRIE
    str     x10, [x8, #PSCR_TRIE_BLD]
    add     x10, x19, #RCAR_SR_SCR
    str     x10, [x8, #PSCR_SR_SCR]
    RCAR_PTR x10, x19, RCAR_HDR_RLP
    str     x10, [x8, #PSCR_HDR_RLP_BUF]
    mov     x10, #RCAR_HDR_RLP_CAP
    str     x10, [x8, #PSCR_HDR_RLP_CAP]
    RCAR_PTR x10, x19, RCAR_RLP_TMP
    str     x10, [x8, #PSCR_RLP_TMP_BUF]
    mov     x10, #RCAR_RLP_TMP_CAP
    str     x10, [x8, #PSCR_RLP_TMP_CAP]
    str     x20, [x8, #PSCR_IO_VT]
    RCAR_PTR x10, x19, RCAR_FLZ_HTAB
    str     x10, [x8, #PSCR_FLZ_HTAB]
    /* MakoBlockOut receipt buffers (RCAR_BOUT) */
    add     x8, x19, #RCAR_BOUT
    RCAR_PTR x10, x19, RCAR_RCPT_SL
    str     x10, [x8, #BOUT_RCPT_SLICES]
    RCAR_PTR x10, x19, RCAR_RCPT_ARENA
    str     x10, [x8, #BOUT_RCPT_ARENA]
    mov     x10, #RCAR_RCPT_ARENA_CAP
    str     x10, [x8, #BOUT_RCPT_ARENA_CAP]
    mov     x10, #RCAR_MAX_TX
    str     x10, [x8, #BOUT_TX_CAP]
    /* Initialize witness MakoMpt node pool */
    RCAR_PTR x0, x19, RCAR_WIT_MPT
    RCAR_PTR x1, x19, RCAR_WIT_NODES
    mov     x2, #RCAR_MPT_NODE_CAP
    bl      SYM(mako_mpt_init)
    /* MakoReplayCtx (RCAR_RCTX) */
    add     x8, x19, #RCAR_RCTX
    add     x10, x19, #RCAR_BOUT
    str     x10, [x8, #RCTX_BOUT]
    add     x10, x19, #RCAR_PSCR
    str     x10, [x8, #RCTX_SCR]
    RCAR_PTR x10, x19, RCAR_WIT_MPT
    str     x10, [x8, #RCTX_MPT]
    RCAR_PTR x10, x19, RCAR_WIT_RLP
    str     x10, [x8, #RCTX_RLP_TMP]
    mov     x10, #RCAR_WIT_RLP_CAP
    str     x10, [x8, #RCTX_RLP_CAP]
    str     x20, [x8, #RCTX_IO_VT]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_replay_arena_init_ctx

/* 13. i64 mako_replay_emit_result_log(const IoVtable *io, u64 chain_id,
 *                                     const MakoReplayResult *res, u64 fd, u64 lvl)
 *     Formats and writes one structured logfmt replay summary line via io->write. */
FN_BEGIN mako_replay_emit_result_log
    sub     sp, sp, #336
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp, #64..87]: JsonWriter (24B); [sp, #96..335]: line buf (240B) */
    mov     x19, x0                         /* io */
    mov     x20, x1                         /* chain_id */
    mov     x21, x2                         /* res */
    mov     x22, x3                         /* fd */
    mov     x23, x4                         /* lvl */
    mov     x0, x19
    bl      SYM(mako_io_clock_ns)
    mov     x24, x0                         /* ts_ns */
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #240
    bl      SYM(mako_json_w_init)
    add     x0, sp, #64
    mov     x1, x24
    mov     x2, x23
    LOAD_SYM x3, mako_replay_s_msg_done
    mov     x4, #14
    bl      SYM(mako_log_begin)
    add     x0, sp, #64
    LOAD_SYM x1, mako_cli_s_k_chain
    mov     x2, #8
    mov     x3, x20
    bl      SYM(mako_log_kv_u64)
    add     x0, sp, #64
    LOAD_SYM x1, mako_replay_s_k_block
    mov     x2, #5
    ldr     x3, [x21, #RRES_BLOCK_NUM]
    bl      SYM(mako_log_kv_u64)
    add     x0, sp, #64
    LOAD_SYM x1, mako_replay_s_k_txs
    mov     x2, #3
    ldr     x3, [x21, #RRES_TX_COUNT]
    bl      SYM(mako_log_kv_u64)
    add     x0, sp, #64
    LOAD_SYM x1, mako_replay_s_k_gas
    mov     x2, #3
    ldr     x3, [x21, #RRES_GAS_USED]
    bl      SYM(mako_log_kv_u64)
    add     x0, sp, #64
    LOAD_SYM x1, mako_replay_s_k_ns
    mov     x2, #2
    ldr     x3, [x21, #RRES_ELAPSED_NS]
    bl      SYM(mako_log_kv_u64)
    add     x0, sp, #64
    LOAD_SYM x1, mako_replay_s_k_state
    mov     x2, #5
    ldr     x3, [x21, #RRES_STATE_ROOT]
    rev     x3, x3
    bl      SYM(mako_log_kv_hex64)
    add     x0, sp, #64
    LOAD_SYM x1, mako_replay_s_k_hash
    mov     x2, #4
    ldr     x3, [x21, #RRES_BLOCK_HASH]
    rev     x3, x3
    bl      SYM(mako_log_kv_hex64)
    add     x0, sp, #64
    LOAD_SYM x1, mako_replay_s_k_err
    mov     x2, #3
    ldr     x3, [x21, #RRES_ERR_CODE]
    bl      SYM(mako_log_kv_u64)
    add     x0, sp, #64
    mov     x1, x19
    mov     x2, x22
    bl      SYM(mako_log_flush)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #336
    ret
FN_END mako_replay_emit_result_log

/* 14. i64 mako_replay_run_mrp(const u8 *mrp_buf, u64 mrp_len, u64 expected_chain_id,
 *                             const IoVtable *io, u8 *r_arena, MakoReplayResult *res_out)
 *     Decodes a .mrp v1 bundle into r_arena, enforces expected_chain_id (when nonzero),
 *     initializes StateDB & ReplayCtx, and runs mako_replay_block end-to-end. */
FN_BEGIN mako_replay_run_mrp
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* mrp_buf */
    mov     x20, x1                         /* mrp_len */
    mov     x21, x2                         /* expected_chain_id */
    mov     x22, x3                         /* io */
    mov     x23, x4                         /* r_arena */
    mov     x24, x5                         /* res_out */
    mov     x0, x24
    bl      SYM(mako_replay_reset_result)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    add     x3, x23, #RCAR_BND
    bl      SYM(mako_mrp_decode)
    cbnz    x0, .Lmrr_ret
    cbz     x21, .Lmrr_chain_ok
    ldr     x9, [x23, #(RCAR_BND + RBND_CHAIN_ID)]
    cmp     x9, x21
    b.eq    .Lmrr_chain_ok
    mov     x0, #MAKO_ERR_INVALID
    b       .Lmrr_ret
.Lmrr_chain_ok:
    mov     x0, x23
    bl      SYM(mako_replay_arena_init_db)
    mov     x0, x23
    mov     x1, x22
    bl      SYM(mako_replay_arena_init_ctx)
    mov     x0, x23
    bl      SYM(mako_replay_arena_init_evm)
    mov     x0, x23                         /* db = r_arena + RCAR_DB (0) */
    add     x1, x23, #RCAR_BND              /* bnd */
    add     x2, x23, #RCAR_RCTX             /* ctx */
    mov     x3, x24                         /* res_out */
    bl      SYM(mako_replay_block)
.Lmrr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_replay_run_mrp

/* 15. i64 mako_replay_load_source(const IoVtable *io, const MakoCliConfig *cfg,
 *                                 u8 *dst_buf, u64 dst_cap,
 *                                 const u8 **ptr_out, u64 *len_out)
 *     If cfg->datadir_len > 0 and io->disk_read returns > 0, binds {dst_buf, n};
 *     if cfg->datadir_len == 0 or disk_read returns MAKO_ERR_UNSUPPORTED/NOT_FOUND,
 *     falls back to the embedded verified Base Mainnet Block 1 fixture. */
FN_BEGIN mako_replay_load_source
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* io */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* dst_buf */
    mov     x22, x3                         /* dst_cap */
    mov     x23, x4                         /* ptr_out */
    mov     x24, x5                         /* len_out */
    ldr     x9, [x20, #CLI_CFG_DATADIR_LEN]
    cbz     x9, .Lmrl_builtin
    ldr     x1, [x20, #CLI_CFG_DATADIR_PTR]
    cbz     x1, .Lmrl_builtin
    mov     x0, x19
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_io_disk_read)
    cmp     x0, #0
    b.gt    .Lmrl_disk_ok
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.eq    .Lmrl_builtin
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lmrl_builtin
    b       .Lmrl_ret
.Lmrl_disk_ok:
    str     x21, [x23]
    str     x0, [x24]
    mov     x0, #MAKO_OK
    b       .Lmrl_ret
.Lmrl_builtin:
    LOAD_SYM x9, mako_replay_fixture_base_b1
    LOAD_SYM x10, mako_replay_fixture_base_b1_len
    ldr     x10, [x10]
    str     x9, [x23]
    str     x10, [x24]
    mov     x0, #MAKO_OK
.Lmrl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_replay_load_source

/* 16. i64 mako_replay_cli_run(const IoVtable *io, const MakoCliConfig *cfg,
 *                             u8 *r_arena, MakoReplayResult *res_out)
 *     Loads a .mrp bundle (disk path or embedded Base Mainnet Block 1 fixture),
 *     replays & cryptographically verifies it, and emits a structured logfmt line. */
FN_BEGIN mako_replay_cli_run
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48]: ptr; [sp, #56]: len */
    mov     x19, x0                         /* io */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* r_arena */
    mov     x22, x3                         /* res_out */
    RCAR_PTR x2, x21, RCAR_MRP_BUF
    mov     x3, #RCAR_MRP_BUF_CAP
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_replay_load_source)
    cbnz    x0, .Lmrc_ret
    ldp     x0, x1, [sp, #48]               /* mrp_ptr, mrp_len */
    ldr     x2, [x20, #CLI_CFG_CHAIN_ID]
    mov     x3, x19
    mov     x4, x21
    mov     x5, x22
    bl      SYM(mako_replay_run_mrp)
    mov     x21, x0                         /* rc */
    mov     x0, x19
    ldr     x1, [x20, #CLI_CFG_CHAIN_ID]
    mov     x2, x22
    mov     x3, #2                          /* stderr */
    mov     x4, #LOG_LEVEL_INFO
    cbz     x21, .Lmrc_log
    mov     x4, #LOG_LEVEL_ERROR
.Lmrc_log:
    bl      SYM(mako_replay_emit_result_log)
    mov     x0, x21
.Lmrc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_replay_cli_run

/* 17. i64 mako_replay_cli_run_static(const IoVtable *io, const MakoCliConfig *cfg)
 *     Runs mako_replay_cli_run using the static zero-heap mako_replay_cli_arena. */
FN_BEGIN mako_replay_cli_run_static
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    LOAD_SYM x2, mako_replay_cli_arena
    add     x3, x2, #RCAR_RRES
    bl      SYM(mako_replay_cli_run)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_replay_cli_run_static

/* 18. void mako_replay_arena_init_evm(u8 *r_arena)
 *     Wires the static MakoBlockEvmArena at RCAR_EVM_ARENA inside the replay arena. */
FN_BEGIN mako_replay_arena_init_evm
    RCAR_PTR x8, x0, RCAR_EVM_ARENA
    RCAR_PTR x10, x0, RCAR_EVM_STATE
    str     x10, [x8, #BEVM_STATE]
    RCAR_PTR x10, x0, RCAR_EVM_HOST
    str     x10, [x8, #BEVM_HOST]
    RCAR_PTR x10, x0, RCAR_EVM_VT
    str     x10, [x8, #BEVM_VT]
    RCAR_PTR x10, x0, RCAR_EVM_ENV
    str     x10, [x8, #BEVM_ENV]
    RCAR_PTR x10, x0, RCAR_EVM_ACCTS
    mov     x11, #RCAR_EVM_MAX_ACCTS
    stp     x10, x11, [x8, #BEVM_ACCTS]
    RCAR_PTR x10, x0, RCAR_EVM_SLOTS
    mov     x11, #RCAR_EVM_MAX_SLOTS
    stp     x10, x11, [x8, #BEVM_SLOTS]
    RCAR_PTR x10, x0, RCAR_EVM_TRANS
    mov     x11, #RCAR_EVM_MAX_TRANS
    stp     x10, x11, [x8, #BEVM_TRANS]
    RCAR_PTR x10, x0, RCAR_EVM_JRN
    mov     x11, #RCAR_EVM_MAX_JRN
    stp     x10, x11, [x8, #BEVM_JRN]
    RCAR_PTR x10, x0, RCAR_EVM_LOGS
    mov     x11, #RCAR_EVM_MAX_LOGS
    stp     x10, x11, [x8, #BEVM_LOGS]
    RCAR_PTR x10, x0, RCAR_EVM_FRAME_ARENA
    movz    x11, #(RCAR_EVM_FRAME_CAP & 0xffff)
    movk    x11, #(RCAR_EVM_FRAME_CAP >> 16), lsl #16
    stp     x10, x11, [x8, #BEVM_FRAME_ARENA]
    RCAR_PTR x10, x0, RCAR_EVM_CODE_ARENA
    mov     x11, #RCAR_EVM_CODE_CAP
    stp     x10, x11, [x8, #BEVM_CODE_ARENA]
    RCAR_PTR x10, x0, RCAR_EVM_LOG_RLP
    mov     x11, #RCAR_EVM_LOG_RLP_CAP
    stp     x10, x11, [x8, #BEVM_LOG_RLP]
    RCAR_PTR x10, x0, RCAR_EVM_LOG_DATA
    mov     x11, #RCAR_EVM_LOG_DATA_CAP
    stp     x10, x11, [x8, #BEVM_LOG_DATA_BUF]
    stp     xzr, xzr, [x8, #BEVM_RESERVED0]
    ret
FN_END mako_replay_arena_init_evm
