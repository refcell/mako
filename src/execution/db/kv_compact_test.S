/* Native AArch64 DST tests for crash-safe WAL compaction, dead-space accounting & equivalence. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

#define KVC_DISK_CAP 32768
#define KVC_IDX_CAP  64

SECTION_BSS
.p2align 4
L_kvc_src:      .space KV_STORE_SIZE
L_kvc_src_idx:  .space (KVC_IDX_CAP * KV_IDX_SIZE)
L_kvc_src_vt:   .space IO_VT_SIZE
L_kvc_src_dctx: .space 32
L_kvc_src_disk: .space KVC_DISK_CAP

L_kvc_dst:      .space KV_STORE_SIZE
L_kvc_dst_idx:  .space (KVC_IDX_CAP * KV_IDX_SIZE)
L_kvc_dst_vt:   .space IO_VT_SIZE
L_kvc_dst_dctx: .space 32
L_kvc_dst_disk: .space KVC_DISK_CAP

L_kvc_rec:      .space KV_STORE_SIZE
L_kvc_rec_idx:  .space (KVC_IDX_CAP * KV_IDX_SIZE)

L_kvc_buf_a:    .space KV_MAX_VAL
L_kvc_buf_b:    .space KV_MAX_VAL

SECTION_RODATA
L_kvc_k1: .ascii "acct:01"
L_kvc_k2: .ascii "acct:02"
L_kvc_k3: .ascii "acct:03"
L_kvc_v1: .ascii "old_value_0001"
L_kvc_v2: .ascii "updated_value_0002_longer"
L_kvc_v3: .ascii "deleted_me_value"
L_kvc_v4: .ascii "survivor_value_03"

/* Simulated DST disk_read(ctx, off, buf, len) -> bytes read */
FN_LOCAL .Lkvc_disk_read
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    cmp     x1, x6
    b.hs    .Lkc_dr_eof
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
.Lkc_dr_eof:
    mov     x0, #0
    ret

/* Simulated DST disk_write(ctx, off, buf, len) -> bytes written */
FN_LOCAL .Lkvc_disk_write
    ldp     x4, x5, [x0, #0]
    cmp     x1, x5
    b.hi    .Lkc_dw_err
    sub     x6, x5, x1
    cmp     x3, x6
    b.hi    .Lkc_dw_err
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    add     x20, x1, x3
    mov     x21, x3
    add     x0, x4, x1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_trie_memcpy)
    ldr     x9, [x19, #16]
    cmp     x20, x9
    csel    x9, x20, x9, hi
    str     x9, [x19, #16]
    mov     x0, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lkc_dw_err:
    mov     x0, #MAKO_ERR_IO
    ret

/* Helper: init (store=x0, idx=x1, vt=x2, dctx=x3, disk=x4) */
FN_LOCAL .Lkvc_init_store
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x9, #KVC_DISK_CAP
    stp     x4, x9, [x22, #0]
    str     xzr, [x22, #16]
    stp     x22, xzr, [x21, #IO_VT_CTX]
    stp     xzr, xzr, [x21, #IO_VT_WRITE]
    stp     xzr, xzr, [x21, #IO_VT_NET_SEND]
    ADR_PAGE(x9, .Lkvc_disk_read)
    ADD_PAGEOFF(x9, .Lkvc_disk_read)
    ADR_PAGE(x10, .Lkvc_disk_write)
    ADD_PAGEOFF(x10, .Lkvc_disk_write)
    stp     x9, x10, [x21, #IO_VT_DISK_READ]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    mov     x3, #KVC_IDX_CAP
    bl      SYM(mako_kv_init)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Test 1: Overwrites + deletes -> dead_bytes > 0 -> compact -> dead_bytes == 0 -> recover eq! */
FN_BEGIN mako_test_db_kv_compact_vectors
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]

    ADR_PAGE(x19, L_kvc_src)
    ADD_PAGEOFF(x19, L_kvc_src)
    ADR_PAGE(x1, L_kvc_src_idx)
    ADD_PAGEOFF(x1, L_kvc_src_idx)
    ADR_PAGE(x2, L_kvc_src_vt)
    ADD_PAGEOFF(x2, L_kvc_src_vt)
    ADR_PAGE(x3, L_kvc_src_dctx)
    ADD_PAGEOFF(x3, L_kvc_src_dctx)
    ADR_PAGE(x4, L_kvc_src_disk)
    ADD_PAGEOFF(x4, L_kvc_src_disk)
    mov     x0, x19
    bl      .Lkvc_init_store

    ADR_PAGE(x20, L_kvc_dst)
    ADD_PAGEOFF(x20, L_kvc_dst)
    ADR_PAGE(x1, L_kvc_dst_idx)
    ADD_PAGEOFF(x1, L_kvc_dst_idx)
    ADR_PAGE(x2, L_kvc_dst_vt)
    ADD_PAGEOFF(x2, L_kvc_dst_vt)
    ADR_PAGE(x3, L_kvc_dst_dctx)
    ADD_PAGEOFF(x3, L_kvc_dst_dctx)
    ADR_PAGE(x4, L_kvc_dst_disk)
    ADD_PAGEOFF(x4, L_kvc_dst_disk)
    mov     x0, x20
    bl      .Lkvc_init_store

    /* Populate src: put k1=v1, put k2=v3, put k1=v2 (overwrite), delete k2, put k3=v4. */
    mov     x0, x19
    ADR_PAGE(x1, L_kvc_k1)
    ADD_PAGEOFF(x1, L_kvc_k1)
    mov     x2, #7
    ADR_PAGE(x3, L_kvc_v1)
    ADD_PAGEOFF(x3, L_kvc_v1)
    mov     x4, #14
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkcv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvc_k2)
    ADD_PAGEOFF(x1, L_kvc_k2)
    mov     x2, #7
    ADR_PAGE(x3, L_kvc_v3)
    ADD_PAGEOFF(x3, L_kvc_v3)
    mov     x4, #16
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkcv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvc_k1)
    ADD_PAGEOFF(x1, L_kvc_k1)
    mov     x2, #7
    ADR_PAGE(x3, L_kvc_v2)
    ADD_PAGEOFF(x3, L_kvc_v2)
    mov     x4, #25
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkcv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvc_k2)
    ADD_PAGEOFF(x1, L_kvc_k2)
    mov     x2, #7
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Lkcv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvc_k3)
    ADD_PAGEOFF(x1, L_kvc_k3)
    mov     x2, #7
    ADR_PAGE(x3, L_kvc_v4)
    ADD_PAGEOFF(x3, L_kvc_v4)
    mov     x4, #17
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkcv_fail

    /* live_count == 2 (k1, k3), dead_bytes > 0. */
    mov     x0, x19
    bl      SYM(mako_kv_live_count)
    cmp     x0, #2
    b.ne    .Lkcv_fail

    mov     x0, x19
    bl      SYM(mako_kv_dead_bytes)
    cbz     x0, .Lkcv_fail
    mov     x23, x0                  /* dead_bytes_before */

    /* Compact src -> dst! */
    ADR_PAGE(x21, L_kvc_buf_a)
    ADD_PAGEOFF(x21, L_kvc_buf_a)
    ADR_PAGE(x22, L_kvc_buf_b)
    ADD_PAGEOFF(x22, L_kvc_buf_b)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #KV_MAX_VAL
    bl      SYM(mako_kv_compact)
    cmp     x0, #2
    b.ne    .Lkcv_fail

    /* Verify dst->wal_off == src->wal_off - dead_bytes_before AND dead_bytes(dst) == 0! */
    ldr     x9, [x19, #KV_WAL_OFF]
    ldr     x10, [x20, #KV_WAL_OFF]
    sub     x11, x9, x23
    cmp     x10, x11
    b.ne    .Lkcv_fail

    mov     x0, x20
    bl      SYM(mako_kv_dead_bytes)
    cbnz    x0, .Lkcv_fail

    /* Verify src == dst! */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, #KV_MAX_VAL
    bl      SYM(mako_kv_verify_eq)
    cmp     x0, #1
    b.ne    .Lkcv_fail

    /* Append torn garbage to dst disk, cold-recover into L_kvc_rec, verify src == rec! */
    ADR_PAGE(x9, L_kvc_dst_disk)
    ADD_PAGEOFF(x9, L_kvc_dst_disk)
    ldr     x10, [x20, #KV_WAL_OFF]
    mov     w11, #0xba
    strb    w11, [x9, x10]
    ADR_PAGE(x12, L_kvc_dst_dctx)
    ADD_PAGEOFF(x12, L_kvc_dst_dctx)
    add     x13, x10, #37
    str     x13, [x12, #16]

    ADR_PAGE(x0, L_kvc_rec)
    ADD_PAGEOFF(x0, L_kvc_rec)
    ADR_PAGE(x1, L_kvc_dst_vt)
    ADD_PAGEOFF(x1, L_kvc_dst_vt)
    ADR_PAGE(x2, L_kvc_rec_idx)
    ADD_PAGEOFF(x2, L_kvc_rec_idx)
    mov     x3, #KVC_IDX_CAP
    bl      SYM(mako_kv_init)

    ADR_PAGE(x0, L_kvc_rec)
    ADD_PAGEOFF(x0, L_kvc_rec)
    mov     x1, #KVC_DISK_CAP
    bl      SYM(mako_kv_recover)
    cmp     x0, #2
    b.ne    .Lkcv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvc_rec)
    ADD_PAGEOFF(x1, L_kvc_rec)
    mov     x2, x21
    mov     x3, x22
    mov     x4, #KV_MAX_VAL
    bl      SYM(mako_kv_verify_eq)
    cmp     x0, #1
    b.ne    .Lkcv_fail

    /* Mutate rec (delete k3) and verify verify_eq detects divergence (returns 0)! */
    ADR_PAGE(x0, L_kvc_rec)
    ADD_PAGEOFF(x0, L_kvc_rec)
    ADR_PAGE(x1, L_kvc_k3)
    ADD_PAGEOFF(x1, L_kvc_k3)
    mov     x2, #7
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Lkcv_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvc_rec)
    ADD_PAGEOFF(x1, L_kvc_rec)
    mov     x2, x21
    mov     x3, x22
    mov     x4, #KV_MAX_VAL
    bl      SYM(mako_kv_verify_eq)
    cbnz    x0, .Lkcv_fail

    mov     x0, #0
    b       .Lkcv_ret
.Lkcv_fail:
    mov     x0, #1
.Lkcv_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_db_kv_compact_vectors

/* Test 2: 120-op seeded DST fuzz with repeated overwrites/deletes, compaction, and cold replay. */
FN_BEGIN mako_test_db_kv_compact_dst_fuzz
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#71]: prng, [sp,#72..#79]: key[8], [sp,#80..#111]: val[32] */

    ADR_PAGE(x19, L_kvc_src)
    ADD_PAGEOFF(x19, L_kvc_src)
    ADR_PAGE(x1, L_kvc_src_idx)
    ADD_PAGEOFF(x1, L_kvc_src_idx)
    ADR_PAGE(x2, L_kvc_src_vt)
    ADD_PAGEOFF(x2, L_kvc_src_vt)
    ADR_PAGE(x3, L_kvc_src_dctx)
    ADD_PAGEOFF(x3, L_kvc_src_dctx)
    ADR_PAGE(x4, L_kvc_src_disk)
    ADD_PAGEOFF(x4, L_kvc_src_disk)
    mov     x0, x19
    bl      .Lkvc_init_store

    ADR_PAGE(x20, L_kvc_dst)
    ADD_PAGEOFF(x20, L_kvc_dst)
    ADR_PAGE(x1, L_kvc_dst_idx)
    ADD_PAGEOFF(x1, L_kvc_dst_idx)
    ADR_PAGE(x2, L_kvc_dst_vt)
    ADD_PAGEOFF(x2, L_kvc_dst_vt)
    ADR_PAGE(x3, L_kvc_dst_dctx)
    ADD_PAGEOFF(x3, L_kvc_dst_dctx)
    ADR_PAGE(x4, L_kvc_dst_disk)
    ADD_PAGEOFF(x4, L_kvc_dst_disk)
    mov     x0, x20
    bl      .Lkvc_init_store

    movz    x9, #0xc0de
    movk    x9, #0xfeed, lsl #16
    str     x9, [sp, #64]
    mov     x21, #0                  /* iter */
.Lkcf_loop:
    cmp     x21, #120
    b.hs    .Lkcf_compact
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    mov     x22, x0                  /* r */
    and     x23, x22, #15            /* key_id 0..15 */
    add     x9, x23, #0x41
    str     x9, [sp, #72]            /* 8-byte key */
    lsr     x10, x22, #4
    and     x10, x10, #3
    cbz     x10, .Lkcf_del
    /* Put random 1..32 byte value. */
    str     x22, [sp, #80]
    eor     x11, x22, x21
    str     x11, [sp, #88]
    str     x23, [sp, #96]
    str     x10, [sp, #104]
    lsr     x24, x22, #8
    and     x24, x24, #31
    add     x24, x24, #1             /* vlen 1..32 */
    mov     x0, x19
    add     x1, sp, #72
    mov     x2, #8
    add     x3, sp, #80
    mov     x4, x24
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkcf_fail
    b       .Lkcf_next
.Lkcf_del:
    mov     x0, x19
    add     x1, sp, #72
    mov     x2, #8
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Lkcf_fail
.Lkcf_next:
    add     x21, x21, #1
    b       .Lkcf_loop

.Lkcf_compact:
    ADR_PAGE(x22, L_kvc_buf_a)
    ADD_PAGEOFF(x22, L_kvc_buf_a)
    ADR_PAGE(x23, L_kvc_buf_b)
    ADD_PAGEOFF(x23, L_kvc_buf_b)

    /* Compact src -> dst and verify wal_off shrank strictly and dead_bytes(dst) == 0. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, #KV_MAX_VAL
    bl      SYM(mako_kv_compact)
    tbnz    x0, #63, .Lkcf_fail
    mov     x24, x0                  /* expected live_count */

    ldr     x9, [x19, #KV_WAL_OFF]
    ldr     x10, [x20, #KV_WAL_OFF]
    cmp     x10, x9
    b.hs    .Lkcf_fail               /* must strictly reclaim space after 120 ops on 16 keys! */

    mov     x0, x20
    bl      SYM(mako_kv_dead_bytes)
    cbnz    x0, .Lkcf_fail

    /* Cold-recover compacted dst into L_kvc_rec and verify exact equivalence with src! */
    ADR_PAGE(x0, L_kvc_rec)
    ADD_PAGEOFF(x0, L_kvc_rec)
    ADR_PAGE(x1, L_kvc_dst_vt)
    ADD_PAGEOFF(x1, L_kvc_dst_vt)
    ADR_PAGE(x2, L_kvc_rec_idx)
    ADD_PAGEOFF(x2, L_kvc_rec_idx)
    mov     x3, #KVC_IDX_CAP
    bl      SYM(mako_kv_init)

    ADR_PAGE(x0, L_kvc_rec)
    ADD_PAGEOFF(x0, L_kvc_rec)
    mov     x1, #KVC_DISK_CAP
    bl      SYM(mako_kv_recover)
    cmp     x0, x24
    b.ne    .Lkcf_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvc_rec)
    ADD_PAGEOFF(x1, L_kvc_rec)
    mov     x2, x22
    mov     x3, x23
    mov     x4, #KV_MAX_VAL
    bl      SYM(mako_kv_verify_eq)
    cmp     x0, #1
    b.ne    .Lkcf_fail

    mov     x0, #0
    b       .Lkcf_ret
.Lkcf_fail:
    mov     x0, #1
.Lkcf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_db_kv_compact_dst_fuzz
