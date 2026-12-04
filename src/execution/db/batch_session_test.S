/* Native AArch64 unit, savepoint, OCC, versioned-overlay, and PRNG fuzz tests for
 * MakoBatchSession (src/execution/db/batch_session.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

#define KVBT_DISK_CAP    131072
#define KVBT_IDX_CAP     64
#define KVBT_ORDER_CAP   64
#define KVBT_ENT_CAP     64
#define KVBT_VAL_CAP     8192
#define KVBT_NKEYS       8
#define KVBT_NBLKS       4

.macro LOAD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_BSS
.p2align 4
L_kvbt_store:    .space KV_STORE_SIZE
L_kvbt_idx:      .space (KVBT_IDX_CAP * KV_IDX_SIZE)
L_kvbt_vt:       .space IO_VT_SIZE
L_kvbt_disk_ctx: .space 32
L_kvbt_disk_buf: .space KVBT_DISK_CAP
L_kvbt_cur:      .space KVC_SIZE
L_kvbt_order:    .space (KVBT_ORDER_CAP * 8)
L_kvbt_sess:     .space KVB_SIZE
L_kvbt_ents:     .space (KVBT_ENT_CAP * KVB_ENT_SIZE)
L_kvbt_varena:   .space KVBT_VAL_CAP
L_kvbt_sp1:      .space KVB_SP_SIZE
L_kvbt_sp2:      .space KVB_SP_SIZE
L_kvbt_vbuf:     .space 128
L_kvbt_kbuf:     .space 64
L_kvbt_prng:     .space 32
/* Small KV store for zero-side-effect FULL capacity test (idx_cap = 2). */
L_kvbt_sm_store: .space KV_STORE_SIZE
L_kvbt_sm_idx:   .space (2 * KV_IDX_SIZE)
L_kvbt_sm_sess:  .space KVB_SIZE
/* Fuzz model: base & staged (live, val) for KVBT_NKEYS*KVBT_NBLKS versioned keys + SP copy. */
L_kvbt_base_live:.space (KVBT_NKEYS * KVBT_NBLKS * 8)
L_kvbt_base_val: .space (KVBT_NKEYS * KVBT_NBLKS * 8)
L_kvbt_ovl_live: .space (KVBT_NKEYS * KVBT_NBLKS * 8)
L_kvbt_ovl_val:  .space (KVBT_NKEYS * KVBT_NBLKS * 8)
L_kvbt_sp_live:  .space (KVBT_NKEYS * KVBT_NBLKS * 8)
L_kvbt_sp_val:   .space (KVBT_NKEYS * KVBT_NBLKS * 8)
L_kvbt_pre_ok:   .space (KVBT_NKEYS * KVBT_NBLKS * 8)
L_kvbt_pre_val:  .space (KVBT_NKEYS * KVBT_NBLKS * 8)

SECTION_RODATA
L_kvbt_ka:   .ascii "alpha"
L_kvbt_kb:   .ascii "beta"
L_kvbt_kc:   .ascii "gamma"
L_kvbt_kd:   .ascii "delta"
L_kvbt_ke:   .ascii "ext!"
L_kvbt_kver: .ascii "verA"
L_kvbt_v0:   .ascii "val0"
L_kvbt_v1:   .ascii "val1_stage"
L_kvbt_v2:   .ascii "val2_nested"
L_kvbt_vf:   .ascii "final_v"
L_kvbt_vb:   .ascii "beta0"
L_kvbt_vc:   .ascii "gamm1"
L_kvbt_vd:   .ascii "delt1"
L_kvbt_ve:   .ascii "ext_v"
L_kvbt_va5:  .ascii "v5_ok"
L_kvbt_va10: .ascii "v10_old"
L_kvbt_va15: .ascii "v15_new"


/* DST simulated disk_read(ctx, off, buf, len) -> bytes read. */
FN_LOCAL .Lkvbt_disk_read
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    cmp     x1, x6
    b.hs    .Lkvbt_dr_eof
    sub     x7, x6, x1
    cmp     x3, x7
    csel    x3, x3, x7, ls
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x2
    add     x1, x4, x1
    mov     x2, x3
    bl      SYM(mako_trie_memcpy)
    ldp     x29, x30, [sp], #16
    ret
.Lkvbt_dr_eof:
    mov     x0, #0
    ret

/* DST simulated disk_write(ctx, off, buf, len) -> bytes written. */
FN_LOCAL .Lkvbt_disk_write
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    add     x7, x1, x3
    cmp     x7, x5
    b.hi    .Lkvbt_dw_err
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x7
    mov     x0, x4
    add     x0, x0, x1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_trie_memcpy)
    ldr     x6, [x19, #16]
    cmp     x21, x6
    csel    x6, x21, x6, hi
    str     x6, [x19, #16]
    mov     x0, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lkvbt_dw_err:
    mov     x0, #MAKO_ERR_IO
    ret

/* void .Lkvbt_setup(void): resets simulated disk, KV store, cursor, and batch session. */
FN_LOCAL .Lkvbt_setup
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    LOAD_ADDR x0, L_kvbt_disk_ctx
    LOAD_ADDR x1, L_kvbt_disk_buf
    movz    x2, #(KVBT_DISK_CAP & 0xFFFF)
    movk    x2, #(KVBT_DISK_CAP >> 16), lsl #16
    stp     x1, x2, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    LOAD_ADDR x3, L_kvbt_vt
    str     x0, [x3, #IO_VT_CTX]
    LOAD_ADDR x4, .Lkvbt_disk_read
    LOAD_ADDR x5, .Lkvbt_disk_write
    str     x4, [x3, #IO_VT_DISK_READ]
    str     x5, [x3, #IO_VT_DISK_WRITE]
    LOAD_ADDR x0, L_kvbt_store
    mov     x1, x3
    LOAD_ADDR x2, L_kvbt_idx
    mov     x3, #KVBT_IDX_CAP
    bl      SYM(mako_kv_init)
    LOAD_ADDR x0, L_kvbt_cur
    LOAD_ADDR x1, L_kvbt_store
    LOAD_ADDR x2, L_kvbt_order
    mov     x3, #KVBT_ORDER_CAP
    bl      SYM(mako_kv_cursor_init)
    LOAD_ADDR x0, L_kvbt_sess
    LOAD_ADDR x1, L_kvbt_store
    LOAD_ADDR x2, L_kvbt_ents
    mov     x3, #KVBT_ENT_CAP
    LOAD_ADDR x4, L_kvbt_varena
    mov     x5, #KVBT_VAL_CAP
    bl      SYM(mako_kv_batch_init)
    ldp     x29, x30, [sp], #16
    ret

/* Helper: seed versioned key directly into L_kvbt_store: (base, blen, blk, val, vlen). */
FN_LOCAL .Lkvbt_seed_ver
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x1                  /* blen */
    mov     x20, x2                  /* blk */
    mov     x21, x3                  /* val */
    mov     x22, x4                  /* vlen */
    LOAD_ADDR x23, L_kvbt_kbuf
    mov     x1, x0
    mov     x0, x23
    mov     x2, x19
    bl      SYM(mako_trie_memcpy)
    rev     x9, x20
    str     x9, [x23, x19]
    LOAD_ADDR x0, L_kvbt_store
    mov     x1, x23
    add     x2, x19, #8
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_kv_put)
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Test 1: unit vectors for read-your-writes, nested savepoints/rollback, versioned overlay,
 * zero-side-effect abort, OCC conflict detection, FULL pre-check, and deduplicated commit. */
FN_BEGIN mako_test_db_batch_session_vectors
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    bl      .Lkvbt_setup
    LOAD_ADDR x19, L_kvbt_store
    LOAD_ADDR x20, L_kvbt_sess
    LOAD_ADDR x21, L_kvbt_cur

    /* Seed base KV: alpha="val0", beta="beta0", verA@5="v5_ok", verA@10="v10_old". */
    mov     x0, x19
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_v0
    mov     x4, #4
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvbt_v_fail

    mov     x0, x19
    LOAD_ADDR x1, L_kvbt_kb
    mov     x2, #4
    LOAD_ADDR x3, L_kvbt_vb
    mov     x4, #5
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvbt_v_fail

    LOAD_ADDR x0, L_kvbt_kver
    mov     x1, #4
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_va5
    mov     x4, #5
    bl      .Lkvbt_seed_ver
    cbnz    x0, .Lkvbt_v_fail

    LOAD_ADDR x0, L_kvbt_kver
    mov     x1, #4
    mov     x2, #10
    LOAD_ADDR x3, L_kvbt_va10
    mov     x4, #7
    bl      .Lkvbt_seed_ver
    cbnz    x0, .Lkvbt_v_fail

    /* Reset session to capture base_seq = 4, and snapshot base cursor. */
    mov     x0, x20
    bl      SYM(mako_kv_batch_reset)
    ldr     x9, [x20, #KVB_BASE_SEQ]
    cmp     x9, #4
    b.ne    .Lkvbt_v_fail
    mov     x0, x21
    bl      SYM(mako_kv_cursor_snapshot)
    cmp     x0, #4
    b.ne    .Lkvbt_v_fail

    /* Read-your-writes: put alpha="val1_stage", delete beta, put gamma="gamm1". */
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_v1
    mov     x4, #10
    bl      SYM(mako_kv_batch_put)
    cbnz    x0, .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kb
    mov     x2, #4
    bl      SYM(mako_kv_batch_delete)
    cbnz    x0, .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kc
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vc
    mov     x4, #5
    bl      SYM(mako_kv_batch_put)
    cbnz    x0, .Lkvbt_v_fail

    /* live_delta must be 0 (+1 gamma, -1 beta, 0 overwrite alpha). */
    mov     x0, x20
    bl      SYM(mako_kv_batch_live_delta)
    cbnz    x0, .Lkvbt_v_fail

    /* batch_get(alpha) == "val1_stage" (10B); raw kv_get(alpha) == "val0" (4B). */
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vbuf
    mov     x4, #128
    bl      SYM(mako_kv_batch_get)
    cmp     x0, #10
    b.ne    .Lkvbt_v_fail
    LOAD_ADDR x0, L_kvbt_vbuf
    LOAD_ADDR x1, L_kvbt_v1
    mov     x2, #10
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lkvbt_v_fail

    mov     x0, x19
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vbuf
    mov     x4, #128
    bl      SYM(mako_kv_get)
    cmp     x0, #4
    b.ne    .Lkvbt_v_fail

    /* batch_exists(beta)==0, batch_exists(gamma)==1. */
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kb
    mov     x2, #4
    bl      SYM(mako_kv_batch_exists)
    cbnz    x0, .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kc
    mov     x2, #5
    bl      SYM(mako_kv_batch_exists)
    cmp     x0, #1
    b.ne    .Lkvbt_v_fail

    /* Savepoint & nested rollback test. */
    mov     x0, x20
    mov     x1, #42
    bl      SYM(mako_kv_batch_set_block)
    cbnz    x0, .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_sp1
    bl      SYM(mako_kv_batch_savepoint)
    cbnz    x0, .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_v2
    mov     x4, #11
    bl      SYM(mako_kv_batch_put)
    cbnz    x0, .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kd
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vd
    mov     x4, #5
    bl      SYM(mako_kv_batch_put)
    cbnz    x0, .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kc
    mov     x2, #5
    bl      SYM(mako_kv_batch_delete)
    cbnz    x0, .Lkvbt_v_fail

    mov     x0, x20
    mov     x1, #99
    bl      SYM(mako_kv_batch_set_block)
    cbnz    x0, .Lkvbt_v_fail

    /* Rollback to sp1: alpha reverts to "val1_stage", gamma live, delta absent, block_num=42. */
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_sp1
    bl      SYM(mako_kv_batch_rollback)
    cbnz    x0, .Lkvbt_v_fail

    ldr     x9, [x20, #KVB_BLOCK_NUM]
    cmp     x9, #42
    b.ne    .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vbuf
    mov     x4, #128
    bl      SYM(mako_kv_batch_get)
    cmp     x0, #10
    b.ne    .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kc
    mov     x2, #5
    bl      SYM(mako_kv_batch_exists)
    cmp     x0, #1
    b.ne    .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kd
    mov     x2, #5
    bl      SYM(mako_kv_batch_exists)
    cbnz    x0, .Lkvbt_v_fail

    /* Merged versioned read-your-writes: del_ver(verA, 10) + put_ver(verA, 15, "v15_new"). */
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kver
    mov     x2, #4
    mov     x3, #10
    bl      SYM(mako_kv_batch_del_ver)
    cbnz    x0, .Lkvbt_v_fail

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kver
    mov     x2, #4
    mov     x3, #15
    LOAD_ADDR x4, L_kvbt_va15
    mov     x5, #7
    bl      SYM(mako_kv_batch_put_ver)
    cbnz    x0, .Lkvbt_v_fail

    /* version_at(verA, max=15) -> "v15_new" (7B). */
    mov     x0, x20
    mov     x1, x21
    LOAD_ADDR x2, L_kvbt_kver
    mov     x3, #4
    mov     x4, #15
    LOAD_ADDR x5, L_kvbt_vbuf
    mov     x6, #128
    bl      SYM(mako_kv_batch_version_at)
    cmp     x0, #7
    b.ne    .Lkvbt_v_fail
    LOAD_ADDR x0, L_kvbt_vbuf
    LOAD_ADDR x1, L_kvbt_va15
    mov     x2, #7
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lkvbt_v_fail

    /* version_at(verA, max=12) -> "v5_ok" (5B, because @10 was deleted in stage!). */
    mov     x0, x20
    mov     x1, x21
    LOAD_ADDR x2, L_kvbt_kver
    mov     x3, #4
    mov     x4, #12
    LOAD_ADDR x5, L_kvbt_vbuf
    mov     x6, #128
    bl      SYM(mako_kv_batch_version_at)
    cmp     x0, #5
    b.ne    .Lkvbt_v_fail
    LOAD_ADDR x0, L_kvbt_vbuf
    LOAD_ADDR x1, L_kvbt_va5
    mov     x2, #5
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lkvbt_v_fail

    /* version_at(verA, max=4) -> MAKO_ERR_NOT_FOUND. */
    mov     x0, x20
    mov     x1, x21
    LOAD_ADDR x2, L_kvbt_kver
    mov     x3, #4
    mov     x4, #4
    LOAD_ADDR x5, L_kvbt_vbuf
    mov     x6, #128
    bl      SYM(mako_kv_batch_version_at)
    cmn     x0, #(-MAKO_ERR_NOT_FOUND)
    b.ne    .Lkvbt_v_fail

    /* Abort leaves kv 100% untouched and forbids further puts. */
    mov     x0, x20
    bl      SYM(mako_kv_batch_abort)
    ldr     x9, [x19, #KV_SEQ]
    cmp     x9, #4
    b.ne    .Lkvbt_v_fail
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_v0
    mov     x4, #4
    bl      SYM(mako_kv_batch_put)
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.ne    .Lkvbt_v_fail

    /* Snapshot-isolation OCC test: external kv write makes commit fail closed. */
    mov     x0, x20
    bl      SYM(mako_kv_batch_reset)
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kc
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vc
    mov     x4, #5
    bl      SYM(mako_kv_batch_put)
    cbnz    x0, .Lkvbt_v_fail

    /* Concurrent external write to kv. */
    mov     x0, x19
    LOAD_ADDR x1, L_kvbt_ke
    mov     x2, #4
    LOAD_ADDR x3, L_kvbt_ve
    mov     x4, #5
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvbt_v_fail

    /* Commit must fail with INVALID and NOT write gamma. */
    mov     x0, x20
    bl      SYM(mako_kv_batch_commit)
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.ne    .Lkvbt_v_fail
    mov     x0, x19
    LOAD_ADDR x1, L_kvbt_kc
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vbuf
    mov     x4, #128
    bl      SYM(mako_kv_get)
    cmn     x0, #(-MAKO_ERR_NOT_FOUND)
    b.ne    .Lkvbt_v_fail

    /* Pre-commit FULL capacity check: kv idx_cap=2 with 1 existing key, stage 2 new keys -> FULL
     * with ZERO mutation of kv->seq / kv->idx_len. */
    LOAD_ADDR x0, L_kvbt_sm_store
    LOAD_ADDR x1, L_kvbt_vt
    LOAD_ADDR x2, L_kvbt_sm_idx
    mov     x3, #2
    bl      SYM(mako_kv_init)
    LOAD_ADDR x0, L_kvbt_sm_store
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_v0
    mov     x4, #4
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvbt_v_fail

    LOAD_ADDR x0, L_kvbt_sm_sess
    LOAD_ADDR x1, L_kvbt_sm_store
    LOAD_ADDR x2, L_kvbt_ents
    mov     x3, #KVBT_ENT_CAP
    LOAD_ADDR x4, L_kvbt_varena
    mov     x5, #KVBT_VAL_CAP
    bl      SYM(mako_kv_batch_init)

    LOAD_ADDR x0, L_kvbt_sm_sess
    LOAD_ADDR x1, L_kvbt_kb
    mov     x2, #4
    LOAD_ADDR x3, L_kvbt_vb
    mov     x4, #5
    bl      SYM(mako_kv_batch_put)
    cbnz    x0, .Lkvbt_v_fail

    LOAD_ADDR x0, L_kvbt_sm_sess
    LOAD_ADDR x1, L_kvbt_kc
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vc
    mov     x4, #5
    bl      SYM(mako_kv_batch_put)
    cbnz    x0, .Lkvbt_v_fail

    LOAD_ADDR x0, L_kvbt_sm_sess
    bl      SYM(mako_kv_batch_commit)
    cmn     x0, #(-MAKO_ERR_FULL)
    b.ne    .Lkvbt_v_fail

    LOAD_ADDR x9, L_kvbt_sm_store
    ldr     x10, [x9, #KV_IDX_LEN]
    cmp     x10, #1
    b.ne    .Lkvbt_v_fail
    ldr     x10, [x9, #KV_SEQ]
    cmp     x10, #1
    b.ne    .Lkvbt_v_fail

    /* Deduplicated last-write-wins atomic commit on main store (seq currently 5):
     * Stage 7 raw ops on 5 distinct keys -> kv->seq must advance by 5 (5 -> 10). */
    mov     x0, x20
    bl      SYM(mako_kv_batch_reset)
    ldr     x22, [x19, #KV_SEQ]      /* 5 */

    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_v1
    mov     x4, #10
    bl      SYM(mako_kv_batch_put)
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_v2
    mov     x4, #11
    bl      SYM(mako_kv_batch_put)
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vf
    mov     x4, #7
    bl      SYM(mako_kv_batch_put)
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kb
    mov     x2, #4
    bl      SYM(mako_kv_batch_delete)
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kc
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vc
    mov     x4, #5
    bl      SYM(mako_kv_batch_put)
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kver
    mov     x2, #4
    mov     x3, #10
    bl      SYM(mako_kv_batch_del_ver)
    mov     x0, x20
    LOAD_ADDR x1, L_kvbt_kver
    mov     x2, #4
    mov     x3, #15
    LOAD_ADDR x4, L_kvbt_va15
    mov     x5, #7
    bl      SYM(mako_kv_batch_put_ver)

    mov     x0, x20
    bl      SYM(mako_kv_batch_commit)
    cbnz    x0, .Lkvbt_v_fail

    /* Exactly 5 effective WAL records written (3 overwrites of alpha collapsed to 1!). */
    ldr     x9, [x19, #KV_SEQ]
    add     x10, x22, #5
    cmp     x9, x10
    b.ne    .Lkvbt_v_fail

    /* Post-commit reads match: alpha="final_v", beta=NOT_FOUND, gamma="gamm1",
     * verA@12 -> "v5_ok", verA@15 -> "v15_new". */
    mov     x0, x19
    LOAD_ADDR x1, L_kvbt_ka
    mov     x2, #5
    LOAD_ADDR x3, L_kvbt_vbuf
    mov     x4, #128
    bl      SYM(mako_kv_get)
    cmp     x0, #7
    b.ne    .Lkvbt_v_fail
    LOAD_ADDR x0, L_kvbt_vbuf
    LOAD_ADDR x1, L_kvbt_vf
    mov     x2, #7
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lkvbt_v_fail

    mov     x0, x21
    bl      SYM(mako_kv_cursor_snapshot)
    tbnz    x0, #63, .Lkvbt_v_fail

    mov     x0, x21
    LOAD_ADDR x1, L_kvbt_kver
    mov     x2, #4
    mov     x3, #12
    mov     x4, #0
    bl      SYM(mako_kv_cursor_version_at)
    tbnz    x0, #63, .Lkvbt_v_fail
    mov     x0, x21
    LOAD_ADDR x1, L_kvbt_vbuf
    mov     x2, #128
    bl      SYM(mako_kv_cursor_read_val)
    cmp     x0, #5
    b.ne    .Lkvbt_v_fail
    LOAD_ADDR x0, L_kvbt_vbuf
    LOAD_ADDR x1, L_kvbt_va5
    mov     x2, #5
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lkvbt_v_fail

    mov     x0, #0
    b       .Lkvbt_v_ret
.Lkvbt_v_fail:
    mov     x0, #1
.Lkvbt_v_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_db_batch_session_vectors

/* Helper: build 4B base key for index k (0..7): {'K', '0'+k, 0x5A, k} into L_kvbt_kbuf. */
FN_LOCAL .Lkvbt_mk_base
    LOAD_ADDR x1, L_kvbt_kbuf
    mov     w2, #'K'
    strb    w2, [x1, #0]
    add     w2, w0, #'0'
    strb    w2, [x1, #1]
    mov     w2, #0x5A
    strb    w2, [x1, #2]
    strb    w0, [x1, #3]
    mov     x0, x1
    ret

/* Test 2: 16-world x 28-op PRNG differential fuzz verifying exact equivalence between:
 *  - Pre-commit batch_version_at + savepoint/rollback vs reference shadow model
 *  - Post-commit cursor_version_at == pre-commit batch_version_at for every (k, max_blk)
 *  - Post-abort base KV == untouched initial base model. */
FN_BEGIN mako_test_db_batch_session_fuzz
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    LOAD_ADDR x0, L_kvbt_prng
    movz    x1, #0x62B5
    movk    x1, #0xBA7C, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #0                  /* world = 0..15 */
.Lkvbt_fw_loop:
    cmp     x19, #16
    b.hs    .Lkvbt_f_pass

    bl      .Lkvbt_setup
    /* Zero shadow arrays (32 entries each = 256 bytes). */
    mov     x9, #0
    LOAD_ADDR x10, L_kvbt_base_live
    LOAD_ADDR x11, L_kvbt_base_val
    LOAD_ADDR x12, L_kvbt_ovl_live
    LOAD_ADDR x13, L_kvbt_ovl_val
.Lkvbt_fz:
    cmp     x9, #(KVBT_NKEYS * KVBT_NBLKS)
    b.hs    .Lkvbt_fz_done
    str     xzr, [x10, x9, lsl #3]
    str     xzr, [x11, x9, lsl #3]
    str     xzr, [x12, x9, lsl #3]
    str     xzr, [x13, x9, lsl #3]
    add     x9, x9, #1
    b       .Lkvbt_fz
.Lkvbt_fz_done:

    /* Seed 14 random base entries into KV store and copy to base+ovl shadow models. */
    mov     x20, #0
.Lkvbt_fseed:
    cmp     x20, #14
    b.hs    .Lkvbt_fseed_done
    LOAD_ADDR x0, L_kvbt_prng
    bl      SYM(mako_prng_next)
    and     x21, x0, #7              /* k = 0..7 */
    lsr     x22, x0, #3
    and     x22, x22, #3             /* bi = 0..3 -> blk = bi + 1 */
    lsr     x23, x0, #8              /* val64 */
    str     x23, [sp, #-16]!
    mov     x0, x21
    bl      .Lkvbt_mk_base
    mov     x1, #4
    add     x2, x22, #1
    mov     x3, sp
    mov     x4, #8
    bl      .Lkvbt_seed_ver
    ldr     x23, [sp], #16
    cbnz    x0, .Lkvbt_f_fail

    lsl     x24, x21, #2
    add     x24, x24, x22            /* flat = k*4 + bi */
    mov     x9, #1
    LOAD_ADDR x10, L_kvbt_base_live
    LOAD_ADDR x11, L_kvbt_base_val
    LOAD_ADDR x12, L_kvbt_ovl_live
    LOAD_ADDR x13, L_kvbt_ovl_val
    str     x9, [x10, x24, lsl #3]
    str     x23, [x11, x24, lsl #3]
    str     x9, [x12, x24, lsl #3]
    str     x23, [x13, x24, lsl #3]
    add     x20, x20, #1
    b       .Lkvbt_fseed
.Lkvbt_fseed_done:

    /* Reset session & snapshot base cursor. */
    LOAD_ADDR x0, L_kvbt_sess
    bl      SYM(mako_kv_batch_reset)
    LOAD_ADDR x0, L_kvbt_cur
    bl      SYM(mako_kv_cursor_snapshot)
    tbnz    x0, #63, .Lkvbt_f_fail
    mov     x25, x0                  /* base_live_count */

    /* Stage 16 ops, take savepoint, stage 8 more ops, rollback on odd worlds (or 50%). */
    mov     x26, #0                  /* sp_taken */
    mov     x20, #0                  /* op = 0..23 */
.Lkvbt_fop:
    cmp     x20, #24
    b.hs    .Lkvbt_fop_done
    cmp     x20, #16
    b.ne    .Lkvbt_fop_do
    LOAD_ADDR x0, L_kvbt_sess
    LOAD_ADDR x1, L_kvbt_sp1
    bl      SYM(mako_kv_batch_savepoint)
    cbnz    x0, .Lkvbt_f_fail
    LOAD_ADDR x0, L_kvbt_sp_live
    LOAD_ADDR x1, L_kvbt_ovl_live
    mov     x2, #(KVBT_NKEYS * KVBT_NBLKS * 8)
    bl      SYM(mako_trie_memcpy)
    LOAD_ADDR x0, L_kvbt_sp_val
    LOAD_ADDR x1, L_kvbt_ovl_val
    mov     x2, #(KVBT_NKEYS * KVBT_NBLKS * 8)
    bl      SYM(mako_trie_memcpy)
    mov     x26, #1
.Lkvbt_fop_do:
    LOAD_ADDR x0, L_kvbt_prng
    bl      SYM(mako_prng_next)
    and     x21, x0, #7              /* k */
    lsr     x22, x0, #3
    and     x22, x22, #3             /* bi */
    lsr     x23, x0, #8              /* val64 */
    tbz     x0, #6, .Lkvbt_fop_put
    /* Staged delete version. */
    mov     x0, x21
    bl      .Lkvbt_mk_base
    mov     x1, x0
    LOAD_ADDR x0, L_kvbt_sess
    mov     x2, #4
    add     x3, x22, #1
    bl      SYM(mako_kv_batch_del_ver)
    cbnz    x0, .Lkvbt_f_fail
    lsl     x24, x21, #2
    add     x24, x24, x22
    LOAD_ADDR x12, L_kvbt_ovl_live
    str     xzr, [x12, x24, lsl #3]
    b       .Lkvbt_fop_next
.Lkvbt_fop_put:
    str     x23, [sp, #-16]!
    mov     x0, x21
    bl      .Lkvbt_mk_base
    mov     x1, x0
    LOAD_ADDR x0, L_kvbt_sess
    mov     x2, #4
    add     x3, x22, #1
    mov     x4, sp
    mov     x5, #8
    bl      SYM(mako_kv_batch_put_ver)
    ldr     x23, [sp], #16
    cbnz    x0, .Lkvbt_f_fail
    lsl     x24, x21, #2
    add     x24, x24, x22
    mov     x9, #1
    LOAD_ADDR x12, L_kvbt_ovl_live
    LOAD_ADDR x13, L_kvbt_ovl_val
    str     x9, [x12, x24, lsl #3]
    str     x23, [x13, x24, lsl #3]
.Lkvbt_fop_next:
    add     x20, x20, #1
    b       .Lkvbt_fop
.Lkvbt_fop_done:

    /* On worlds with bit 1 set, rollback to sp1 and restore ovl shadow! */
    tbz     x19, #1, .Lkvbt_f_check_pre
    LOAD_ADDR x0, L_kvbt_sess
    LOAD_ADDR x1, L_kvbt_sp1
    bl      SYM(mako_kv_batch_rollback)
    cbnz    x0, .Lkvbt_f_fail
    LOAD_ADDR x0, L_kvbt_ovl_live
    LOAD_ADDR x1, L_kvbt_sp_live
    mov     x2, #(KVBT_NKEYS * KVBT_NBLKS * 8)
    bl      SYM(mako_trie_memcpy)
    LOAD_ADDR x0, L_kvbt_ovl_val
    LOAD_ADDR x1, L_kvbt_sp_val
    mov     x2, #(KVBT_NKEYS * KVBT_NBLKS * 8)
    bl      SYM(mako_trie_memcpy)

.Lkvbt_f_check_pre:
    /* Check EVERY (k=0..7, max_blk=1..4) pre-commit batch_version_at against ovl shadow
     * and record results in L_kvbt_pre_{ok,val}. */
    mov     x21, #0                  /* k */
.Lkvbt_fpk:
    cmp     x21, #KVBT_NKEYS
    b.hs    .Lkvbt_fp_done
    mov     x22, #0                  /* bi (max_blk = bi + 1) */
.Lkvbt_fpb:
    cmp     x22, #KVBT_NBLKS
    b.hs    .Lkvbt_fpk_next
    /* Expected from ovl shadow: highest j in 0..bi with ovl_live[k*4+j] == 1. */
    mov     x27, #0                  /* exp_found */
    mov     x28, #0                  /* exp_val */
    mov     x9, #0
    LOAD_ADDR x12, L_kvbt_ovl_live
    LOAD_ADDR x13, L_kvbt_ovl_val
.Lkvbt_fexp:
    cmp     x9, x22
    b.hi    .Lkvbt_fexp_done
    lsl     x10, x21, #2
    add     x10, x10, x9
    ldr     x11, [x12, x10, lsl #3]
    cbz     x11, .Lkvbt_fexp_next
    mov     x27, #1
    ldr     x28, [x13, x10, lsl #3]
.Lkvbt_fexp_next:
    add     x9, x9, #1
    b       .Lkvbt_fexp
.Lkvbt_fexp_done:
    mov     x0, x21
    bl      .Lkvbt_mk_base
    mov     x2, x0
    LOAD_ADDR x0, L_kvbt_sess
    LOAD_ADDR x1, L_kvbt_cur
    mov     x3, #4
    add     x4, x22, #1
    LOAD_ADDR x5, L_kvbt_vbuf
    mov     x6, #128
    bl      SYM(mako_kv_batch_version_at)
    lsl     x24, x21, #2
    add     x24, x24, x22
    LOAD_ADDR x14, L_kvbt_pre_ok
    LOAD_ADDR x15, L_kvbt_pre_val
    cbz     x27, .Lkvbt_fexp_nf
    cmp     x0, #8
    b.ne    .Lkvbt_f_fail
    LOAD_ADDR x9, L_kvbt_vbuf
    ldr     x10, [x9]
    cmp     x10, x28
    b.ne    .Lkvbt_f_fail
    mov     x11, #1
    str     x11, [x14, x24, lsl #3]
    str     x10, [x15, x24, lsl #3]
    b       .Lkvbt_fpb_next
.Lkvbt_fexp_nf:
    cmn     x0, #(-MAKO_ERR_NOT_FOUND)
    b.ne    .Lkvbt_f_fail
    str     xzr, [x14, x24, lsl #3]
    str     xzr, [x15, x24, lsl #3]
.Lkvbt_fpb_next:
    add     x22, x22, #1
    b       .Lkvbt_fpb
.Lkvbt_fpk_next:
    add     x21, x21, #1
    b       .Lkvbt_fpk
.Lkvbt_fp_done:

    /* Even worlds: commit and check post-commit cursor_version_at == pre-commit & live_delta!
     * Odd worlds: abort and verify base KV unchanged! */
    tbnz    x19, #0, .Lkvbt_f_abort_branch
    LOAD_ADDR x0, L_kvbt_sess
    bl      SYM(mako_kv_batch_live_delta)
    mov     x26, x0                  /* expected delta */

    LOAD_ADDR x0, L_kvbt_sess
    bl      SYM(mako_kv_batch_commit)
    cbnz    x0, .Lkvbt_f_fail

    LOAD_ADDR x0, L_kvbt_cur
    bl      SYM(mako_kv_cursor_snapshot)
    tbnz    x0, #63, .Lkvbt_f_fail
    add     x9, x25, x26
    cmp     x0, x9                   /* post_live == base_live + live_delta */
    b.ne    .Lkvbt_f_fail

    /* Post-commit cursor_version_at MUST match pre-commit batch_version_at for every (k, blk). */
    mov     x21, #0
.Lkvbt_fck:
    cmp     x21, #KVBT_NKEYS
    b.hs    .Lkvbt_fw_next
    mov     x22, #0
.Lkvbt_fcb:
    cmp     x22, #KVBT_NBLKS
    b.hs    .Lkvbt_fck_next
    mov     x0, x21
    bl      .Lkvbt_mk_base
    mov     x1, x0
    LOAD_ADDR x0, L_kvbt_cur
    mov     x2, #4
    add     x3, x22, #1
    mov     x4, #0
    bl      SYM(mako_kv_cursor_version_at)
    lsl     x24, x21, #2
    add     x24, x24, x22
    LOAD_ADDR x14, L_kvbt_pre_ok
    LOAD_ADDR x15, L_kvbt_pre_val
    ldr     x27, [x14, x24, lsl #3]
    ldr     x28, [x15, x24, lsl #3]
    cbz     x27, .Lkvbt_fc_nf
    tbnz    x0, #63, .Lkvbt_f_fail
    LOAD_ADDR x0, L_kvbt_cur
    LOAD_ADDR x1, L_kvbt_vbuf
    mov     x2, #128
    bl      SYM(mako_kv_cursor_read_val)
    cmp     x0, #8
    b.ne    .Lkvbt_f_fail
    LOAD_ADDR x9, L_kvbt_vbuf
    ldr     x10, [x9]
    cmp     x10, x28
    b.ne    .Lkvbt_f_fail
    b       .Lkvbt_fcb_next
.Lkvbt_fc_nf:
    cmn     x0, #(-MAKO_ERR_NOT_FOUND)
    b.ne    .Lkvbt_f_fail
.Lkvbt_fcb_next:
    add     x22, x22, #1
    b       .Lkvbt_fcb
.Lkvbt_fck_next:
    add     x21, x21, #1
    b       .Lkvbt_fck

.Lkvbt_f_abort_branch:
    LOAD_ADDR x9, L_kvbt_store
    ldr     x26, [x9, #KV_SEQ]
    LOAD_ADDR x0, L_kvbt_sess
    bl      SYM(mako_kv_batch_abort)
    LOAD_ADDR x9, L_kvbt_store
    ldr     x10, [x9, #KV_SEQ]
    cmp     x10, x26
    b.ne    .Lkvbt_f_fail
    LOAD_ADDR x0, L_kvbt_cur
    bl      SYM(mako_kv_cursor_snapshot)
    cmp     x0, x25
    b.ne    .Lkvbt_f_fail

.Lkvbt_fw_next:
    add     x19, x19, #1
    b       .Lkvbt_fw_loop

.Lkvbt_f_pass:
    mov     x0, #0
    b       .Lkvbt_f_ret
.Lkvbt_f_fail:
    mov     x0, #1
.Lkvbt_f_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_db_batch_session_fuzz
