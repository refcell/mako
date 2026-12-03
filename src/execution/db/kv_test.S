/* Native AArch64 DST crash-recovery, torn-tail, bitflip, and fuzz tests for WAL KV store. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

#define KV_TEST_DISK_CAP 32768
#define KV_TEST_IDX_CAP  64

SECTION_BSS
.p2align 4
L_kvt_store:    .space KV_STORE_SIZE
L_kvt_idx:      .space (KV_TEST_IDX_CAP * KV_IDX_SIZE)
L_kvt_vt:       .space IO_VT_SIZE
/* Simulated DST disk: { u8 *buf, u64 cap, u64 size } */
L_kvt_disk_ctx: .space 32
L_kvt_disk_buf: .space KV_TEST_DISK_CAP
L_kvt_ref_vals: .space (16 * 32)
L_kvt_ref_live: .space (16 * 8)

SECTION_RODATA
L_kv_k1: .ascii "acct:alice"
L_kv_v1: .ascii "balance=1000"
L_kv_v1b: .ascii "balance=2500_updated"
L_kv_k2: .ascii "acct:bob"
L_kv_v2: .ascii "code=0x602a"

/* DST simulated disk_read(ctx, off, buf, len) -> bytes read */
FN_LOCAL .Ldst_disk_read
    ldp     x4, x5, [x0, #0]         /* x4=disk_buf, x5=disk_cap */
    ldr     x6, [x0, #16]            /* x6=disk_len */
    cmp     x1, x6
    b.hs    .Lddr_eof
    sub     x7, x6, x1               /* avail */
    cmp     x3, x7
    csel    x3, x3, x7, ls           /* n = min(len, avail) */
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x2                   /* dst = buf */
    add     x1, x4, x1               /* src = disk_buf + off */
    mov     x2, x3                   /* n */
    bl      SYM(mako_trie_memcpy)
    ldp     x29, x30, [sp], #16
    ret
.Lddr_eof:
    mov     x0, #0
    ret

/* DST simulated disk_write(ctx, off, buf, len) -> bytes written */
FN_LOCAL .Ldst_disk_write
    ldp     x4, x5, [x0, #0]         /* x4=disk_buf, x5=disk_cap */
    cmp     x1, x5
    b.hi    .Lddw_err
    sub     x6, x5, x1
    cmp     x3, x6
    b.hi    .Lddw_err
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                  /* ctx */
    add     x20, x1, x3              /* end_off */
    mov     x21, x3                  /* len */
    add     x0, x4, x1               /* dst = disk_buf + off */
    mov     x1, x2                   /* src = buf */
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
.Lddw_err:
    mov     x0, #MAKO_ERR_IO
    ret

FN_LOCAL .Lkvt_setup_dst
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ADR_PAGE(x19, L_kvt_disk_ctx)
    ADD_PAGEOFF(x19, L_kvt_disk_ctx)
    ADR_PAGE(x0, L_kvt_disk_buf)
    ADD_PAGEOFF(x0, L_kvt_disk_buf)
    mov     x1, #KV_TEST_DISK_CAP
    stp     x0, x1, [x19, #0]
    str     xzr, [x19, #16]          /* disk_len = 0 */

    ADR_PAGE(x20, L_kvt_vt)
    ADD_PAGEOFF(x20, L_kvt_vt)
    stp     x19, xzr, [x20, #IO_VT_CTX]
    stp     xzr, xzr, [x20, #IO_VT_WRITE]
    stp     xzr, xzr, [x20, #IO_VT_NET_SEND]
    ADR_PAGE(x0, .Ldst_disk_read)
    ADD_PAGEOFF(x0, .Ldst_disk_read)
    ADR_PAGE(x1, .Ldst_disk_write)
    ADD_PAGEOFF(x1, .Ldst_disk_write)
    stp     x0, x1, [x20, #IO_VT_DISK_READ]

    ADR_PAGE(x0, L_kvt_store)
    ADD_PAGEOFF(x0, L_kvt_store)
    mov     x1, x20
    ADR_PAGE(x2, L_kvt_idx)
    ADD_PAGEOFF(x2, L_kvt_idx)
    mov     x3, #KV_TEST_IDX_CAP
    bl      SYM(mako_kv_init)
    ADR_PAGE(x0, L_kvt_store)
    ADD_PAGEOFF(x0, L_kvt_store)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Test 1: Put/get/update/delete + full crash recovery + torn-tail & bitflip survival! */
FN_BEGIN mako_test_db_kv_wal_crash_recovery
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#127]: val_out[80] */
    bl      .Lkvt_setup_dst
    mov     x19, x0                  /* kv */

    /* Put k1->v1, k2->v2, update k1->v1b, delete k2 */
    mov     x0, x19
    ADR_PAGE(x1, L_kv_k1)
    ADD_PAGEOFF(x1, L_kv_k1)
    mov     x2, #10
    ADR_PAGE(x3, L_kv_v1)
    ADD_PAGEOFF(x3, L_kv_v1)
    mov     x4, #12
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvr_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kv_k2)
    ADD_PAGEOFF(x1, L_kv_k2)
    mov     x2, #8
    ADR_PAGE(x3, L_kv_v2)
    ADD_PAGEOFF(x3, L_kv_v2)
    mov     x4, #11
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvr_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kv_k1)
    ADD_PAGEOFF(x1, L_kv_k1)
    mov     x2, #10
    ADR_PAGE(x3, L_kv_v1b)
    ADD_PAGEOFF(x3, L_kv_v1b)
    mov     x4, #20
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvr_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kv_k2)
    ADD_PAGEOFF(x1, L_kv_k2)
    mov     x2, #8
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Lkvr_fail

    /* Record valid WAL end offset, then simulate a TORN CRASH TAIL (append garbage bytes)! */
    ldr     x20, [x19, #KV_WAL_OFF]
    ADR_PAGE(x21, L_kvt_disk_buf)
    ADD_PAGEOFF(x21, L_kvt_disk_buf)
    mov     w9, #0xde
    strb    w9, [x21, x20]
    add     x10, x20, #1
    strb    w9, [x21, x10]
    ADR_PAGE(x22, L_kvt_disk_ctx)
    ADD_PAGEOFF(x22, L_kvt_disk_ctx)
    add     x10, x20, #50
    str     x10, [x22, #16]          /* disk_len includes 50B torn tail */

    /* Simulate cold restart: fresh mako_kv_init + mako_kv_recover! */
    mov     x0, x19
    ADR_PAGE(x1, L_kvt_vt)
    ADD_PAGEOFF(x1, L_kvt_vt)
    ADR_PAGE(x2, L_kvt_idx)
    ADD_PAGEOFF(x2, L_kvt_idx)
    mov     x3, #KV_TEST_IDX_CAP
    bl      SYM(mako_kv_init)

    mov     x0, x19
    mov     x1, #KV_TEST_DISK_CAP
    bl      SYM(mako_kv_recover)
    cmp     x0, #4                   /* exactly 4 valid records recovered, torn tail ignored! */
    b.ne    .Lkvr_fail
    ldr     x1, [x19, #KV_WAL_OFF]
    cmp     x1, x20                  /* wal_off rewound cleanly to pre-torn boundary! */
    b.ne    .Lkvr_fail

    /* Verify k1 == v1b (20B) and k2 == NOT_FOUND (-13)! */
    mov     x0, x19
    ADR_PAGE(x1, L_kv_k1)
    ADD_PAGEOFF(x1, L_kv_k1)
    mov     x2, #10
    add     x3, sp, #48
    mov     x4, #80
    bl      SYM(mako_kv_get)
    cmp     x0, #20
    b.ne    .Lkvr_fail
    add     x0, sp, #48
    ADR_PAGE(x1, L_kv_v1b)
    ADD_PAGEOFF(x1, L_kv_v1b)
    mov     x2, #20
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lkvr_fail

    mov     x0, x19
    ADR_PAGE(x1, L_kv_k2)
    ADD_PAGEOFF(x1, L_kv_k2)
    mov     x2, #8
    add     x3, sp, #48
    mov     x4, #80
    bl      SYM(mako_kv_get)
    cmn     x0, #13
    b.ne    .Lkvr_fail

    /* Simulate BITFLIP in record #4 (the delete tombstone) -> recover must stop at 3 records! */
    sub     x9, x20, #1
    ldrb    w10, [x21, x9]
    eor     w10, w10, #1
    strb    w10, [x21, x9]
    mov     x0, x19
    mov     x1, #KV_TEST_DISK_CAP
    bl      SYM(mako_kv_recover)
    cmp     x0, #3                   /* checksum caught bitflip in record #4! */
    b.ne    .Lkvr_fail

    mov     x0, #0
    b       .Lkvr_ret
.Lkvr_fail:
    mov     x0, #1
.Lkvr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_db_kv_wal_crash_recovery

/* Test 2: 64-op seeded DST fuzz with periodic simulated crash & full WAL replay verification. */
FN_BEGIN mako_test_db_kv_dst_fuzz
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: prng, [sp,#96..#103]: key[8], [sp,#112..#143]: out[32] */
    add     x0, sp, #64
    movz    x1, #0x4b56
    movk    x1, #0x5741, lsl #16
    bl      SYM(mako_prng_seed)

    bl      .Lkvt_setup_dst
    mov     x19, x0
    ADR_PAGE(x20, L_kvt_ref_vals)
    ADD_PAGEOFF(x20, L_kvt_ref_vals)
    ADR_PAGE(x21, L_kvt_ref_live)
    ADD_PAGEOFF(x21, L_kvt_ref_live)

    mov     x0, #0
.Lkvf_z:
    str     xzr, [x21, x0, lsl #3]
    add     x0, x0, #1
    cmp     x0, #16
    b.lo    .Lkvf_z

    mov     x22, #64
.Lkvf_step:
    cbz     x22, .Lkvf_crash_check
    sub     x22, x22, #1
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x23, x0, #15             /* key slot 0..15 */
    str     x23, [sp, #96]
    lsr     x24, x0, #4
    and     x24, x24, #3
    cmp     x24, #3
    b.eq    .Lkvf_del
    add     x9, x20, x23, lsl #5
    stp     x0, x22, [x9, #0]
    stp     x23, xzr, [x9, #16]
    mov     x10, #1
    str     x10, [x21, x23, lsl #3]
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #8
    mov     x3, x9
    mov     x4, #32
    bl      SYM(mako_kv_put)
    cbnz    x0, .Lkvf_fail
    b       .Lkvf_step
.Lkvf_del:
    str     xzr, [x21, x23, lsl #3]
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #8
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Lkvf_fail
    b       .Lkvf_step

.Lkvf_crash_check:
    /* Full simulated cold restart + WAL replay -> verify ALL 16 keys match reference! */
    mov     x0, x19
    ADR_PAGE(x1, L_kvt_vt)
    ADD_PAGEOFF(x1, L_kvt_vt)
    ADR_PAGE(x2, L_kvt_idx)
    ADD_PAGEOFF(x2, L_kvt_idx)
    mov     x3, #KV_TEST_IDX_CAP
    bl      SYM(mako_kv_init)

    mov     x0, x19
    mov     x1, #KV_TEST_DISK_CAP
    bl      SYM(mako_kv_recover)
    cmp     x0, #64
    b.ne    .Lkvf_fail

    mov     x23, #0
.Lkvf_verify:
    cmp     x23, #16
    b.hs    .Lkvf_ok
    str     x23, [sp, #96]
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #8
    add     x3, sp, #112
    mov     x4, #32
    bl      SYM(mako_kv_get)
    ldr     x9, [x21, x23, lsl #3]
    cbz     x9, .Lkvf_expect_nf
    cmp     x0, #32
    b.ne    .Lkvf_fail
    add     x0, sp, #112
    add     x1, x20, x23, lsl #5
    mov     x2, #32
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lkvf_fail
    b       .Lkvf_vnext
.Lkvf_expect_nf:
    cmn     x0, #13
    b.ne    .Lkvf_fail
.Lkvf_vnext:
    add     x23, x23, #1
    b       .Lkvf_verify

.Lkvf_ok:
    mov     x0, #0
    b       .Lkvf_ret
.Lkvf_fail:
    mov     x0, #1
.Lkvf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_test_db_kv_dst_fuzz
