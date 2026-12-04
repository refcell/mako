/* Native AArch64 unit, versioned-lookup, and differential PRNG fuzz tests for MakoKvCursor. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

#define KVCT_DISK_CAP    65536
#define KVCT_IDX_CAP     64
#define KVCT_ORDER_CAP   64
#define KVCT_NUM_KEYS    24

SECTION_BSS
.p2align 4
L_kvct_store:    .space KV_STORE_SIZE
L_kvct_idx:      .space (KVCT_IDX_CAP * KV_IDX_SIZE)
L_kvct_vt:       .space IO_VT_SIZE
L_kvct_disk_ctx: .space 32
L_kvct_disk_buf: .space KVCT_DISK_CAP
L_kvct_cur:      .space KVC_SIZE
L_kvct_order:    .space (KVCT_ORDER_CAP * 8)
L_kvct_kbuf:     .space 80
L_kvct_vbuf:     .space 128
/* Fuzz reference model: 24 distinct 4B keys (key[i] = {i>>3, i&7, 0xA5, i}), live + u64 val */
L_kvct_ref_live: .space (KVCT_NUM_KEYS * 8)
L_kvct_ref_val:  .space (KVCT_NUM_KEYS * 8)

SECTION_RODATA
L_kvct_ka:  .ascii "a:01"
L_kvct_kb:  .ascii "a:02"
L_kvct_kc:  .ascii "a:02x"
L_kvct_kd:  .ascii "b:00"
L_kvct_ke:  .ascii "b:10"
L_kvct_kh1: .byte 0x7f
L_kvct_kh2: .byte 0x80
L_kvct_pa:  .ascii "a:"
L_kvct_pb:  .ascii "b:"
L_kvct_va:  .ascii "val_a1"
L_kvct_vb:  .ascii "val_a2_new"
L_kvct_vc:  .ascii "val_a2x"
L_kvct_vd:  .ascii "val_b0"
L_kvct_ve:  .ascii "val_b10"

/* DST simulated disk_read(ctx, off, buf, len) -> bytes read */
FN_LOCAL .Lkvct_disk_read
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    cmp     x1, x6
    b.hs    .Lkvct_dr_eof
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
.Lkvct_dr_eof:
    mov     x0, #0
    ret

/* DST simulated disk_write(ctx, off, buf, len) -> bytes written */
FN_LOCAL .Lkvct_disk_write
    ldp     x4, x5, [x0, #0]
    cmp     x1, x5
    b.hi    .Lkvct_dw_err
    sub     x6, x5, x1
    cmp     x3, x6
    b.hi    .Lkvct_dw_err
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
.Lkvct_dw_err:
    mov     x0, #MAKO_ERR_IO
    ret

/* Helper: reset DST disk + KV store + cursor, returns x0=store, x1=cursor. */
FN_LOCAL .Lkvct_setup
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ADR_PAGE(x19, L_kvct_disk_ctx)
    ADD_PAGEOFF(x19, L_kvct_disk_ctx)
    ADR_PAGE(x0, L_kvct_disk_buf)
    ADD_PAGEOFF(x0, L_kvct_disk_buf)
    mov     x1, #KVCT_DISK_CAP
    stp     x0, x1, [x19, #0]
    str     xzr, [x19, #16]
    ADR_PAGE(x20, L_kvct_vt)
    ADD_PAGEOFF(x20, L_kvct_vt)
    stp     x19, xzr, [x20, #IO_VT_CTX]
    stp     xzr, xzr, [x20, #IO_VT_WRITE]
    stp     xzr, xzr, [x20, #IO_VT_NET_SEND]
    ADR_PAGE(x0, .Lkvct_disk_read)
    ADD_PAGEOFF(x0, .Lkvct_disk_read)
    ADR_PAGE(x1, .Lkvct_disk_write)
    ADD_PAGEOFF(x1, .Lkvct_disk_write)
    stp     x0, x1, [x20, #IO_VT_DISK_READ]
    ADR_PAGE(x0, L_kvct_store)
    ADD_PAGEOFF(x0, L_kvct_store)
    mov     x1, x20
    ADR_PAGE(x2, L_kvct_idx)
    ADD_PAGEOFF(x2, L_kvct_idx)
    mov     x3, #KVCT_IDX_CAP
    bl      SYM(mako_kv_init)
    ADR_PAGE(x0, L_kvct_cur)
    ADD_PAGEOFF(x0, L_kvct_cur)
    ADR_PAGE(x1, L_kvct_store)
    ADD_PAGEOFF(x1, L_kvct_store)
    ADR_PAGE(x2, L_kvct_order)
    ADD_PAGEOFF(x2, L_kvct_order)
    mov     x3, #KVCT_ORDER_CAP
    bl      SYM(mako_kv_cursor_init)
    ADR_PAGE(x0, L_kvct_store)
    ADD_PAGEOFF(x0, L_kvct_store)
    ADR_PAGE(x1, L_kvct_cur)
    ADD_PAGEOFF(x1, L_kvct_cur)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: put versioned key base[0..1] || be64(blk) -> u64 val. */
FN_LOCAL .Lkvct_put_ver
    /* x0=kv, x1=base2, x2=blk, x3=val_u64 */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#41]=key10, [sp,#48..#55]=val8 */
    ldrh    w9, [x1]
    strh    w9, [sp, #32]
    rev     x10, x2
    str     x10, [sp, #34]
    str     x3, [sp, #48]
    add     x1, sp, #32
    mov     x2, #10
    add     x3, sp, #48
    mov     x4, #8
    bl      SYM(mako_kv_put)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Test 1: Lexicographic order, tombstone skipping, prefix scoping, seeks, and version_at. */
FN_BEGIN mako_test_db_kv_cursor_vectors
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80]=out_blk, [sp,#88]=val8 */

    /* 1. Unsigned byte comparison & length tie-break */
    ADR_PAGE(x0, L_kvct_kh1)
    ADD_PAGEOFF(x0, L_kvct_kh1)
    mov     x1, #1
    ADR_PAGE(x2, L_kvct_kh2)
    ADD_PAGEOFF(x2, L_kvct_kh2)
    mov     x3, #1
    bl      SYM(mako_kv_key_cmp)
    cmn     x0, #1
    b.ne    .Lkvct_v_fail

    ADR_PAGE(x0, L_kvct_kb)
    ADD_PAGEOFF(x0, L_kvct_kb)
    mov     x1, #4
    ADR_PAGE(x2, L_kvct_kc)
    ADD_PAGEOFF(x2, L_kvct_kc)
    mov     x3, #5
    bl      SYM(mako_kv_key_cmp)
    cmn     x0, #1
    b.ne    .Lkvct_v_fail

    /* 2. Insert keys out of order, overwrite one, delete one (tombstone) */
    bl      .Lkvct_setup
    mov     x19, x0                  /* kv */
    mov     x20, x1                  /* cur */

    mov     x0, x19
    ADR_PAGE(x1, L_kvct_ke)
    ADD_PAGEOFF(x1, L_kvct_ke)
    mov     x2, #4
    ADR_PAGE(x3, L_kvct_ve)
    ADD_PAGEOFF(x3, L_kvct_ve)
    mov     x4, #7
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvct_v_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvct_kc)
    ADD_PAGEOFF(x1, L_kvct_kc)
    mov     x2, #5
    ADR_PAGE(x3, L_kvct_vc)
    ADD_PAGEOFF(x3, L_kvct_vc)
    mov     x4, #7
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvct_v_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvct_kd)
    ADD_PAGEOFF(x1, L_kvct_kd)
    mov     x2, #4
    ADR_PAGE(x3, L_kvct_vd)
    ADD_PAGEOFF(x3, L_kvct_vd)
    mov     x4, #6
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvct_v_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvct_kb)
    ADD_PAGEOFF(x1, L_kvct_kb)
    mov     x2, #4
    ADR_PAGE(x3, L_kvct_va)
    ADD_PAGEOFF(x3, L_kvct_va)
    mov     x4, #6
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvct_v_fail

    /* Overwrite a:02 with val_a2_new */
    mov     x0, x19
    ADR_PAGE(x1, L_kvct_kb)
    ADD_PAGEOFF(x1, L_kvct_kb)
    mov     x2, #4
    ADR_PAGE(x3, L_kvct_vb)
    ADD_PAGEOFF(x3, L_kvct_vb)
    mov     x4, #10
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvct_v_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kvct_ka)
    ADD_PAGEOFF(x1, L_kvct_ka)
    mov     x2, #4
    ADR_PAGE(x3, L_kvct_va)
    ADD_PAGEOFF(x3, L_kvct_va)
    mov     x4, #6
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvct_v_fail

    /* Delete b:00 -> tombstone! */
    mov     x0, x19
    ADR_PAGE(x1, L_kvct_kd)
    ADD_PAGEOFF(x1, L_kvct_kd)
    mov     x2, #4
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Lkvct_v_fail

    /* 3. Snapshot: expect 4 live entries, 1 tombstone skipped */
    mov     x0, x20
    bl      SYM(mako_kv_cursor_snapshot)
    cmp     x0, #4
    b.ne    .Lkvct_v_fail
    ldr     x9, [x20, #KVC_TOMB_SKIPPED]
    cmp     x9, #1
    b.ne    .Lkvct_v_fail

    /* 4. Unpositioned next() lands on first ("a:01"), then "a:02", "a:02x", "b:10", EOF */
    mov     x0, x20
    bl      SYM(mako_kv_cursor_next)
    tbnz    x0, #63, .Lkvct_v_fail
    mov     x0, x20
    ADR_PAGE(x1, L_kvct_kbuf)
    ADD_PAGEOFF(x1, L_kvct_kbuf)
    mov     x2, #80
    bl      SYM(mako_kv_cursor_read_key)
    cmp     x0, #4
    b.ne    .Lkvct_v_fail
    ADR_PAGE(x0, L_kvct_kbuf)
    ADD_PAGEOFF(x0, L_kvct_kbuf)
    mov     x1, #4
    ADR_PAGE(x2, L_kvct_ka)
    ADD_PAGEOFF(x2, L_kvct_ka)
    mov     x3, #4
    bl      SYM(mako_kv_key_cmp)
    cbnz    x0, .Lkvct_v_fail

    /* next -> a:02, verify overwritten val_a2_new via read_val */
    mov     x0, x20
    bl      SYM(mako_kv_cursor_next)
    tbnz    x0, #63, .Lkvct_v_fail
    mov     x0, x20
    ADR_PAGE(x1, L_kvct_vbuf)
    ADD_PAGEOFF(x1, L_kvct_vbuf)
    mov     x2, #128
    bl      SYM(mako_kv_cursor_read_val)
    cmp     x0, #10
    b.ne    .Lkvct_v_fail
    ADR_PAGE(x0, L_kvct_vbuf)
    ADD_PAGEOFF(x0, L_kvct_vbuf)
    mov     x1, #10
    ADR_PAGE(x2, L_kvct_vb)
    ADD_PAGEOFF(x2, L_kvct_vb)
    mov     x3, #10
    bl      SYM(mako_kv_key_cmp)
    cbnz    x0, .Lkvct_v_fail

    /* next -> a:02x, next -> b:10, next -> NOT_FOUND */
    mov     x0, x20
    bl      SYM(mako_kv_cursor_next)
    tbnz    x0, #63, .Lkvct_v_fail
    mov     x0, x20
    bl      SYM(mako_kv_cursor_next)
    tbnz    x0, #63, .Lkvct_v_fail
    mov     x0, x20
    bl      SYM(mako_kv_cursor_next)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lkvct_v_fail

    /* 5. seek_exact on tombstoned b:00 -> NOT_FOUND; seek(b:00) -> b:10 */
    mov     x0, x20
    ADR_PAGE(x1, L_kvct_kd)
    ADD_PAGEOFF(x1, L_kvct_kd)
    mov     x2, #4
    bl      SYM(mako_kv_cursor_seek_exact)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lkvct_v_fail

    mov     x0, x20
    ADR_PAGE(x1, L_kvct_kd)
    ADD_PAGEOFF(x1, L_kvct_kd)
    mov     x2, #4
    bl      SYM(mako_kv_cursor_seek)
    tbnz    x0, #63, .Lkvct_v_fail
    mov     x0, x20
    ADR_PAGE(x1, L_kvct_kbuf)
    ADD_PAGEOFF(x1, L_kvct_kbuf)
    mov     x2, #80
    bl      SYM(mako_kv_cursor_read_key)
    cmp     x0, #4
    b.ne    .Lkvct_v_fail
    ADR_PAGE(x0, L_kvct_kbuf)
    ADD_PAGEOFF(x0, L_kvct_kbuf)
    mov     x1, #4
    ADR_PAGE(x2, L_kvct_ke)
    ADD_PAGEOFF(x2, L_kvct_ke)
    mov     x3, #4
    bl      SYM(mako_kv_key_cmp)
    cbnz    x0, .Lkvct_v_fail

    /* prev() from b:10 -> a:02x */
    mov     x0, x20
    bl      SYM(mako_kv_cursor_prev)
    tbnz    x0, #63, .Lkvct_v_fail
    mov     x0, x20
    ADR_PAGE(x1, L_kvct_kbuf)
    ADD_PAGEOFF(x1, L_kvct_kbuf)
    mov     x2, #80
    bl      SYM(mako_kv_cursor_read_key)
    cmp     x0, #5
    b.ne    .Lkvct_v_fail

    /* count_range ["a:02", "b:10") -> 2 (a:02, a:02x) */
    mov     x0, x20
    ADR_PAGE(x1, L_kvct_kb)
    ADD_PAGEOFF(x1, L_kvct_kb)
    mov     x2, #4
    ADR_PAGE(x3, L_kvct_ke)
    ADD_PAGEOFF(x3, L_kvct_ke)
    mov     x4, #4
    bl      SYM(mako_kv_cursor_count_range)
    cmp     x0, #2
    b.ne    .Lkvct_v_fail

    /* 6. Prefix-scoped cursor: prefix "a:" yields 3 live entries; plen=65 -> BOUNDS */
    mov     x0, x20
    ADR_PAGE(x1, L_kvct_pa)
    ADD_PAGEOFF(x1, L_kvct_pa)
    mov     x2, #65
    bl      SYM(mako_kv_cursor_set_prefix)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lkvct_v_fail

    mov     x0, x20
    ADR_PAGE(x1, L_kvct_pa)
    ADD_PAGEOFF(x1, L_kvct_pa)
    mov     x2, #2
    bl      SYM(mako_kv_cursor_set_prefix)
    cbnz    x0, .Lkvct_v_fail
    mov     x0, x20
    bl      SYM(mako_kv_cursor_snapshot)
    cmp     x0, #3
    b.ne    .Lkvct_v_fail
    mov     x0, x20
    bl      SYM(mako_kv_cursor_clear_prefix)

    /* 7. Versioned BlockNumberVersionedCursor lookup (base || be64(blk)) */
    bl      .Lkvct_setup
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x21, L_kvct_pa)
    ADD_PAGEOFF(x21, L_kvct_pa)
    ADR_PAGE(x22, L_kvct_pb)
    ADD_PAGEOFF(x22, L_kvct_pb)

    /* Put a:@20=200, a:@5=50, a:@12=120(then deleted), a:@10=100, b:@7=70, b:@15=150 */
    mov     x0, x19
    mov     x1, x21
    mov     x2, #20
    mov     x3, #200
    bl      .Lkvct_put_ver
    cbnz    x0, .Lkvct_v_fail

    mov     x0, x19
    mov     x1, x21
    mov     x2, #5
    mov     x3, #50
    bl      .Lkvct_put_ver
    cbnz    x0, .Lkvct_v_fail

    mov     x0, x19
    mov     x1, x21
    mov     x2, #12
    mov     x3, #120
    bl      .Lkvct_put_ver
    cbnz    x0, .Lkvct_v_fail

    mov     x0, x19
    mov     x1, x21
    mov     x2, #10
    mov     x3, #100
    bl      .Lkvct_put_ver
    cbnz    x0, .Lkvct_v_fail

    mov     x0, x19
    mov     x1, x22
    mov     x2, #7
    mov     x3, #70
    bl      .Lkvct_put_ver
    cbnz    x0, .Lkvct_v_fail

    mov     x0, x19
    mov     x1, x22
    mov     x2, #15
    mov     x3, #150
    bl      .Lkvct_put_ver
    cbnz    x0, .Lkvct_v_fail

    /* Delete a:@12 */
    ldrh    w9, [x21]
    strh    w9, [sp, #96]
    mov     x10, #12
    rev     x10, x10
    str     x10, [sp, #98]
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #10
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Lkvct_v_fail

    mov     x0, x20
    bl      SYM(mako_kv_cursor_snapshot)
    cmp     x0, #5
    b.ne    .Lkvct_v_fail

    /* Query a:@4 -> NOT_FOUND */
    mov     x0, x20
    mov     x1, x21
    mov     x2, #2
    mov     x3, #4
    add     x4, sp, #80
    bl      SYM(mako_kv_cursor_version_at)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lkvct_v_fail

    /* Query a:@15 -> resolves to a:@10 (val=100, skipping tombstoned @12) */
    mov     x0, x20
    mov     x1, x21
    mov     x2, #2
    mov     x3, #15
    add     x4, sp, #80
    bl      SYM(mako_kv_cursor_version_at)
    tbnz    x0, #63, .Lkvct_v_fail
    ldr     x9, [sp, #80]
    cmp     x9, #10
    b.ne    .Lkvct_v_fail
    mov     x0, x20
    add     x1, sp, #88
    mov     x2, #8
    bl      SYM(mako_kv_cursor_read_val)
    cmp     x0, #8
    b.ne    .Lkvct_v_fail
    ldr     x9, [sp, #88]
    cmp     x9, #100
    b.ne    .Lkvct_v_fail

    /* Query a:@20 -> exact hit blk=20, val=200 */
    mov     x0, x20
    mov     x1, x21
    mov     x2, #2
    mov     x3, #20
    add     x4, sp, #80
    bl      SYM(mako_kv_cursor_version_at)
    tbnz    x0, #63, .Lkvct_v_fail
    ldr     x9, [sp, #80]
    cmp     x9, #20
    b.ne    .Lkvct_v_fail

    /* Query b:@6 -> NOT_FOUND (must never bleed into a:@20!) */
    mov     x0, x20
    mov     x1, x22
    mov     x2, #2
    mov     x3, #6
    add     x4, sp, #80
    bl      SYM(mako_kv_cursor_version_at)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lkvct_v_fail

    /* Query b:@99 -> resolves to b:@15, val=150 */
    mov     x0, x20
    mov     x1, x22
    mov     x2, #2
    mov     x3, #99
    add     x4, sp, #80
    bl      SYM(mako_kv_cursor_version_at)
    tbnz    x0, #63, .Lkvct_v_fail
    ldr     x9, [sp, #80]
    cmp     x9, #15
    b.ne    .Lkvct_v_fail
    mov     x0, x20
    add     x1, sp, #88
    mov     x2, #8
    bl      SYM(mako_kv_cursor_read_val)
    cmp     x0, #8
    b.ne    .Lkvct_v_fail
    ldr     x9, [sp, #88]
    cmp     x9, #150
    b.ne    .Lkvct_v_fail

    mov     x0, #0
    b       .Lkvct_v_ret
.Lkvct_v_fail:
    mov     x0, #1
.Lkvct_v_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_db_kv_cursor_vectors

/* Helper: encode fuzz key id (0..23) into buf[0..3]: {id>>3, id&7, 0xA5, id}.
 * Lexicographic order equals ascending id! */
FN_LOCAL .Lkvct_make_key
    /* x0=buf, x1=id */
    lsr     x9, x1, #3
    and     x10, x1, #7
    mov     w11, #0xa5
    strb    w9, [x0, #0]
    strb    w10, [x0, #1]
    strb    w11, [x0, #2]
    strb    w1, [x0, #3]
    ret

/* Test 2: Seeded PRNG differential fuzz over 16 worlds x 40 put/delete ops + prefix scans. */
FN_BEGIN mako_test_db_kv_cursor_fuzz
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..#127]=prng(32), [sp,#128]=key4, [sp,#136]=val8, [sp,#144]=read8, [sp,#152]=world */
    add     x0, sp, #96
    movz    x1, #0x1337
    movk    x1, #0x6101, lsl #16
    bl      SYM(mako_prng_seed)
    str     xzr, [sp, #152]

    ADR_PAGE(x27, L_kvct_ref_live)
    ADD_PAGEOFF(x27, L_kvct_ref_live)
    ADR_PAGE(x28, L_kvct_ref_val)
    ADD_PAGEOFF(x28, L_kvct_ref_val)

.Lkvct_fw_loop:
    ldr     x9, [sp, #152]
    cmp     x9, #16
    b.hs    .Lkvct_f_ok

    bl      .Lkvct_setup
    mov     x19, x0                  /* kv */
    mov     x20, x1                  /* cur */

    /* Clear reference model */
    mov     x21, #0
.Lkvct_fc_loop:
    cmp     x21, #KVCT_NUM_KEYS
    b.hs    .Lkvct_fc_done
    str     xzr, [x27, x21, lsl #3]
    str     xzr, [x28, x21, lsl #3]
    add     x21, x21, #1
    b       .Lkvct_fc_loop
.Lkvct_fc_done:

    /* 40 random put / overwrite / delete operations */
    mov     x21, #0
.Lkvct_fop_loop:
    cmp     x21, #40
    b.hs    .Lkvct_fop_done
    add     x0, sp, #96
    bl      SYM(mako_prng_next)
    mov     x22, x0                  /* r */
    mov     x9, #KVCT_NUM_KEYS
    udiv    x10, x22, x9
    msub    x23, x10, x9, x22        /* kid = r % 24 */
    add     x0, sp, #128
    mov     x1, x23
    bl      .Lkvct_make_key
    lsr     x9, x22, #16
    and     x9, x9, #3
    cbz     x9, .Lkvct_fop_del       /* 25% deletes -> heavy tombstones */
    add     x0, sp, #96
    bl      SYM(mako_prng_next)
    mov     x24, x0                  /* val */
    str     x24, [sp, #136]
    mov     x0, x19
    add     x1, sp, #128
    mov     x2, #4
    add     x3, sp, #136
    mov     x4, #8
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvct_f_fail
    mov     x9, #1
    str     x9, [x27, x23, lsl #3]
    str     x24, [x28, x23, lsl #3]
    b       .Lkvct_fop_next
.Lkvct_fop_del:
    mov     x0, x19
    add     x1, sp, #128
    mov     x2, #4
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Lkvct_f_fail
    str     xzr, [x27, x23, lsl #3]
.Lkvct_fop_next:
    add     x21, x21, #1
    b       .Lkvct_fop_loop
.Lkvct_fop_done:

    /* Snapshot and verify exact live count */
    mov     x0, x20
    bl      SYM(mako_kv_cursor_snapshot)
    tbnz    x0, #63, .Lkvct_f_fail
    mov     x25, x0                  /* snap_len */

    /* Forward scan must visit exact live kids in ascending order with exact values */
    mov     x21, #0                  /* kid */
    mov     x22, #0                  /* seen */
.Lkvct_ffwd_loop:
    cmp     x21, #KVCT_NUM_KEYS
    b.hs    .Lkvct_ffwd_eof
    ldr     x9, [x27, x21, lsl #3]
    cbz     x9, .Lkvct_ffwd_skip
    mov     x0, x20
    bl      SYM(mako_kv_cursor_next)
    tbnz    x0, #63, .Lkvct_f_fail
    mov     x0, x20
    add     x1, sp, #128
    mov     x2, #4
    bl      SYM(mako_kv_cursor_read_key)
    cmp     x0, #4
    b.ne    .Lkvct_f_fail
    ldrb    w9, [sp, #131]           /* key[3] == kid */
    cmp     x9, x21
    b.ne    .Lkvct_f_fail
    mov     x0, x20
    add     x1, sp, #144
    mov     x2, #8
    bl      SYM(mako_kv_cursor_read_val)
    cmp     x0, #8
    b.ne    .Lkvct_f_fail
    ldr     x9, [sp, #144]
    ldr     x10, [x28, x21, lsl #3]
    cmp     x9, x10
    b.ne    .Lkvct_f_fail
    add     x22, x22, #1
.Lkvct_ffwd_skip:
    add     x21, x21, #1
    b       .Lkvct_ffwd_loop
.Lkvct_ffwd_eof:
    cmp     x22, x25
    b.ne    .Lkvct_f_fail
    mov     x0, x20
    bl      SYM(mako_kv_cursor_next)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lkvct_f_fail

    /* Reverse scan (last -> prev) must visit exact reverse order */
    mov     x21, #KVCT_NUM_KEYS
.Lkvct_frev_loop:
    cbz     x21, .Lkvct_frev_eof
    sub     x21, x21, #1
    ldr     x9, [x27, x21, lsl #3]
    cbz     x9, .Lkvct_frev_loop
    mov     x0, x20
    bl      SYM(mako_kv_cursor_prev)
    tbnz    x0, #63, .Lkvct_f_fail
    mov     x0, x20
    add     x1, sp, #128
    mov     x2, #4
    bl      SYM(mako_kv_cursor_read_key)
    cmp     x0, #4
    b.ne    .Lkvct_f_fail
    ldrb    w9, [sp, #131]
    cmp     x9, x21
    b.ne    .Lkvct_f_fail
    b       .Lkvct_frev_loop
.Lkvct_frev_eof:
    mov     x0, x20
    bl      SYM(mako_kv_cursor_prev)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lkvct_f_fail

    /* Check seek_exact on all 24 keys (live & tombstoned/absent) */
    mov     x21, #0
.Lkvct_fsk_loop:
    cmp     x21, #KVCT_NUM_KEYS
    b.hs    .Lkvct_fsk_done
    add     x0, sp, #128
    mov     x1, x21
    bl      .Lkvct_make_key
    mov     x0, x20
    add     x1, sp, #128
    mov     x2, #4
    bl      SYM(mako_kv_cursor_seek_exact)
    ldr     x9, [x27, x21, lsl #3]
    cbz     x9, .Lkvct_fsk_expect_nf
    tbnz    x0, #63, .Lkvct_f_fail
    mov     x0, x20
    add     x1, sp, #144
    mov     x2, #8
    bl      SYM(mako_kv_cursor_read_val)
    cmp     x0, #8
    b.ne    .Lkvct_f_fail
    ldr     x9, [sp, #144]
    ldr     x10, [x28, x21, lsl #3]
    cmp     x9, x10
    b.ne    .Lkvct_f_fail
    b       .Lkvct_fsk_next
.Lkvct_fsk_expect_nf:
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lkvct_f_fail
.Lkvct_fsk_next:
    add     x21, x21, #1
    b       .Lkvct_fsk_loop
.Lkvct_fsk_done:

    /* Prefix-scoped snapshot on byte 0x01 (kids 8..15) must match reference subset count */
    mov     w9, #1
    strb    w9, [sp, #128]
    mov     x0, x20
    add     x1, sp, #128
    mov     x2, #1
    bl      SYM(mako_kv_cursor_set_prefix)
    cbnz    x0, .Lkvct_f_fail
    mov     x0, x20
    bl      SYM(mako_kv_cursor_snapshot)
    tbnz    x0, #63, .Lkvct_f_fail
    mov     x22, #0
    mov     x21, #8
.Lkvct_fpfx_cnt:
    cmp     x21, #16
    b.hs    .Lkvct_fpfx_chk
    ldr     x9, [x27, x21, lsl #3]
    add     x22, x22, x9
    add     x21, x21, #1
    b       .Lkvct_fpfx_cnt
.Lkvct_fpfx_chk:
    cmp     x0, x22
    b.ne    .Lkvct_f_fail

    ldr     x9, [sp, #152]
    add     x9, x9, #1
    str     x9, [sp, #152]
    b       .Lkvct_fw_loop

.Lkvct_f_ok:
    mov     x0, #0
    b       .Lkvct_f_ret
.Lkvct_f_fail:
    mov     x0, #1
.Lkvct_f_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_test_db_kv_cursor_fuzz
