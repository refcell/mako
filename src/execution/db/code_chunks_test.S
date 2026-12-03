/* Native AArch64 EIP-170 24 KiB chunked bytecode WAL persistence, crash & tamper tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

#define CC_DISK_CAP     262144
#define CC_IDX_CAP      256
#define CC_CBUF_CAP     65536

.macro CC_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_RODATA
.p2align 3
/* Exact EIP-170 boundary sizes to test roundtrip: 0, 1, 4095, 4096, 4097, 8192, 24576 */
L_cc_sizes:
    .quad 0, 1, 4095, 4096, 4097, 8192, 24576

SECTION_BSS
.p2align 4
L_cc_kv1:       .space KV_STORE_SIZE
L_cc_idx1:      .space (CC_IDX_CAP * KV_IDX_SIZE)
L_cc_vt1:       .space IO_VT_SIZE
L_cc_dctx1:     .space 32
L_cc_disk1:     .space CC_DISK_CAP

.p2align 4
L_cc_kv2:       .space KV_STORE_SIZE
L_cc_idx2:      .space (CC_IDX_CAP * KV_IDX_SIZE)

.p2align 4
L_cc_db1:       .space DB_STATE_SIZE
L_cc_acc1:      .space (8 * DB_ACC_SIZE)
L_cc_slot1:     .space (8 * DB_SLOT_SIZE)
L_cc_ts1:       .space (4 * DB_TS_SIZE)
L_cc_code1:     .space (16 * DB_CODE_SIZE)
L_cc_cbuf1:     .space CC_CBUF_CAP
L_cc_jrn1:      .space (8 * DB_JRN_SIZE)

.p2align 4
L_cc_db2:       .space DB_STATE_SIZE
L_cc_acc2:      .space (8 * DB_ACC_SIZE)
L_cc_slot2:     .space (8 * DB_SLOT_SIZE)
L_cc_ts2:       .space (4 * DB_TS_SIZE)
L_cc_code2:     .space (16 * DB_CODE_SIZE)
L_cc_cbuf2:     .space CC_CBUF_CAP
L_cc_jrn2:      .space (8 * DB_JRN_SIZE)

.p2align 4
L_cc_src:       .space (DB_MAX_CODE_SIZE + 64)
L_cc_dst:       .space (DB_MAX_CODE_SIZE + 64)
L_cc_prng:      .space 32

.text

FN_LOCAL .Lcc_disk_read
    ldp     x4, x5, [x0, #0]
    ldr     x6, [x0, #16]
    cmp     x1, x6
    b.hs    .Lcc_dr_eof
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
.Lcc_dr_eof:
    mov     x0, #0
    ret
FN_END .Lcc_disk_read

FN_LOCAL .Lcc_disk_write
    ldp     x4, x5, [x0, #0]
    cmp     x1, x5
    b.hs    .Lcc_dw_err
    sub     x7, x5, x1
    cmp     x3, x7
    b.hi    .Lcc_dw_err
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
.Lcc_dw_err:
    mov     x0, #MAKO_ERR_IO
    ret
FN_END .Lcc_disk_write

FN_LOCAL .Lcc_init_kv
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    CC_ADDR x9, L_cc_dctx1
    CC_ADDR x10, L_cc_disk1
    mov     x11, #CC_DISK_CAP
    stp     x10, x11, [x9, #0]
    stp     xzr, xzr, [x9, #16]
    CC_ADDR x19, L_cc_vt1
    str     x9, [x19, #IO_VT_CTX]
    adr     x10, .Lcc_disk_read
    adr     x11, .Lcc_disk_write
    str     x10, [x19, #IO_VT_DISK_READ]
    str     x11, [x19, #IO_VT_DISK_WRITE]
    CC_ADDR x0, L_cc_kv1
    mov     x1, x19
    CC_ADDR x2, L_cc_idx1
    mov     x3, #CC_IDX_CAP
    bl      SYM(mako_kv_init)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END .Lcc_init_kv

/* Fill buf[0..len) deterministically from seed byte */
FN_LOCAL .Lcc_fill_pattern
    mov     x3, #0
.Lcc_fp_loop:
    cmp     x3, x1
    b.hs    .Lcc_fp_done
    eor     x4, x3, x2
    lsr     x5, x3, #7
    add     x4, x4, x5
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lcc_fp_loop
.Lcc_fp_done:
    ret
FN_END .Lcc_fill_pattern

/* Test 1: EIP-170 boundary roundtrips (0..24576B), >24576B rejection, crash-before-header
 * torn-write safety, 1-bit tamper CRYPTO rejection, delete_chunked, and StateDB reload! */
FN_BEGIN mako_test_db_code_chunks_eip170
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: hash1[32]; [sp,#96..#127]: hash2[32] */

    bl      .Lcc_init_kv
    CC_ADDR x19, L_cc_kv1
    CC_ADDR x20, L_cc_src
    CC_ADDR x21, L_cc_dst

    /* 1. Reject EIP-170 oversized bytecode (24577B) -> MAKO_ERR_BOUNDS */
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x20
    mov     x3, #DB_MAX_CODE_SIZE
    add     x3, x3, #1
    bl      SYM(mako_db_code_save_chunked)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lcce_fail

    /* 2. Roundtrip all 7 EIP-170 boundary sizes: 0, 1, 4095, 4096, 4097, 8192, 24576 */
    CC_ADDR x22, L_cc_sizes
    mov     x23, #0                  /* idx */
.Lcce_sz_loop:
    cmp     x23, #7
    b.hs    .Lcce_crash_test
    ldr     x24, [x22, x23, lsl #3]  /* code_len */
    mov     x0, x20
    mov     x1, x24
    add     x2, x23, #0x33
    bl      .Lcc_fill_pattern
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x24
    bl      SYM(mako_keccak256)

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x20
    mov     x3, x24
    bl      SYM(mako_db_code_save_chunked)
    cbnz    x0, .Lcce_fail

    /* Recover fresh KV store #2 from the same WAL disk and load full bytecode! */
    CC_ADDR x0, L_cc_kv2
    CC_ADDR x1, L_cc_vt1
    CC_ADDR x2, L_cc_idx2
    mov     x3, #CC_IDX_CAP
    bl      SYM(mako_kv_init)
    CC_ADDR x0, L_cc_kv2
    bl      SYM(mako_kv_recover)
    tbnz    x0, #63, .Lcce_fail

    CC_ADDR x0, L_cc_kv2
    add     x1, sp, #64
    mov     x2, x21
    mov     x3, #DB_MAX_CODE_SIZE
    bl      SYM(mako_db_code_load_chunked)
    cmp     x0, x24
    b.ne    .Lcce_fail

    /* Verify every byte matches original source */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lcce_fail

    add     x23, x23, #1
    b       .Lcce_sz_loop

.Lcce_crash_test:
    /* 3. Crash-before-header-commit safety: write ONLY chunks 0 & 1 of a 10000B contract
     * without writing commit header 'H' -> load MUST return MAKO_ERR_NOT_FOUND! */
    mov     x0, x20
    mov     x1, #10000
    mov     x2, #0x99
    bl      .Lcc_fill_pattern
    add     x0, sp, #96
    mov     x1, x20
    mov     x2, #10000
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #0
    mov     x3, x20
    mov     x4, #4096
    bl      SYM(mako_db_code_put_chunk)
    cbnz    x0, .Lcce_fail
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #1
    add     x3, x20, #4096
    mov     x4, #4096
    bl      SYM(mako_db_code_put_chunk)
    cbnz    x0, .Lcce_fail
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, x21
    mov     x3, #DB_MAX_CODE_SIZE
    bl      SYM(mako_db_code_load_chunked)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lcce_fail

    /* 4. 1-bit chunk tamper MUST fail closed with MAKO_ERR_CRYPTO!
     * Overwrite chunk 3 of the 24576B contract (still in sp+64) with 1 flipped byte! */
    mov     x0, x20
    mov     x1, #DB_MAX_CODE_SIZE
    mov     x2, #0x39                /* 6 + 0x33 */
    bl      .Lcc_fill_pattern
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, #DB_MAX_CODE_SIZE
    bl      SYM(mako_keccak256)
    /* Flip 1 bit in chunk 3 (offset 3*4096 + 7 = 12295) and overwrite chunk 3 in WAL */
    mov     x9, #12295
    ldrb    w10, [x20, x9]
    eor     w10, w10, #1
    strb    w10, [x20, x9]
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #3
    add     x3, x20, #12288
    mov     x4, #4096
    bl      SYM(mako_db_code_put_chunk)
    cbnz    x0, .Lcce_fail
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x21
    mov     x3, #DB_MAX_CODE_SIZE
    bl      SYM(mako_db_code_load_chunked)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lcce_fail

    /* 5. delete_chunked removes header + all chunks cleanly -> subsequent load NOT_FOUND */
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_db_code_delete_chunked)
    cbnz    x0, .Lcce_fail
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x21
    mov     x3, #DB_MAX_CODE_SIZE
    bl      SYM(mako_db_code_load_chunked)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lcce_fail

    /* 6. End-to-end StateDB save_all_chunked -> fresh StateDB load_to_db for a 24576B contract! */
    bl      .Lcc_init_kv
    CC_ADDR x22, L_cc_db1
    mov     x0, x22
    bl      SYM(mako_db_init)
    mov     x0, x22
    CC_ADDR x1, L_cc_acc1
    mov     x2, #8
    CC_ADDR x3, L_cc_slot1
    mov     x4, #8
    CC_ADDR x5, L_cc_ts1
    mov     x6, #4
    bl      SYM(mako_db_bind_tables)
    mov     x0, x22
    CC_ADDR x1, L_cc_code1
    mov     x2, #16
    CC_ADDR x3, L_cc_cbuf1
    mov     x4, #CC_CBUF_CAP
    CC_ADDR x5, L_cc_jrn1
    mov     x6, #8
    bl      SYM(mako_db_bind_code_journal)

    mov     x0, x20
    mov     x1, #DB_MAX_CODE_SIZE
    mov     x2, #0x5a
    bl      .Lcc_fill_pattern
    mov     x0, x22
    mov     x1, x20
    mov     x2, #DB_MAX_CODE_SIZE
    add     x3, sp, #64
    bl      SYM(mako_db_put_code)
    cbnz    x0, .Lcce_fail

    mov     x0, x22
    mov     x1, x19
    bl      SYM(mako_db_code_save_all_chunked)
    cbnz    x0, .Lcce_fail

    /* Reload into fresh StateDB #2 via WAL recovery + load_to_db */
    CC_ADDR x23, L_cc_db2
    mov     x0, x23
    bl      SYM(mako_db_init)
    mov     x0, x23
    CC_ADDR x1, L_cc_acc2
    mov     x2, #8
    CC_ADDR x3, L_cc_slot2
    mov     x4, #8
    CC_ADDR x5, L_cc_ts2
    mov     x6, #4
    bl      SYM(mako_db_bind_tables)
    mov     x0, x23
    CC_ADDR x1, L_cc_code2
    mov     x2, #16
    CC_ADDR x3, L_cc_cbuf2
    mov     x4, #CC_CBUF_CAP
    CC_ADDR x5, L_cc_jrn2
    mov     x6, #8
    bl      SYM(mako_db_bind_code_journal)

    CC_ADDR x0, L_cc_kv2
    CC_ADDR x1, L_cc_vt1
    CC_ADDR x2, L_cc_idx2
    mov     x3, #CC_IDX_CAP
    bl      SYM(mako_kv_init)
    CC_ADDR x0, L_cc_kv2
    bl      SYM(mako_kv_recover)
    tbnz    x0, #63, .Lcce_fail

    mov     x0, x23
    CC_ADDR x1, L_cc_kv2
    add     x2, sp, #64
    mov     x3, x21
    mov     x4, #DB_MAX_CODE_SIZE
    bl      SYM(mako_db_code_load_to_db)
    cmp     x0, #DB_MAX_CODE_SIZE
    b.ne    .Lcce_fail

    /* Verify StateDB #2 has exact 24576B code stored */
    mov     x0, x23
    add     x1, sp, #64
    sub     sp, sp, #16
    mov     x2, sp
    bl      SYM(mako_db_get_code)
    ldr     x9, [sp, #0]             /* code_ptr in db2 */
    add     sp, sp, #16
    cmp     x0, #DB_MAX_CODE_SIZE
    b.ne    .Lcce_fail
    mov     x0, x9
    mov     x1, x20
    mov     x2, #DB_MAX_CODE_SIZE
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lcce_fail

    mov     x0, #0
    b       .Lcce_ret
.Lcce_fail:
    mov     x0, #1
.Lcce_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_db_code_chunks_eip170

/* Test 2: 12-contract seeded random-length (1..24576B) DST WAL roundtrip fuzz. */
FN_BEGIN mako_test_db_code_chunks_fuzz
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: hash[32] */

    CC_ADDR x22, L_cc_prng
    mov     x0, x22
    movz    x1, #0xc0de
    movk    x1, #0x1700, lsl #16
    bl      SYM(mako_prng_seed)

    CC_ADDR x19, L_cc_kv1
    CC_ADDR x20, L_cc_src
    CC_ADDR x21, L_cc_dst
    mov     x23, #0                  /* trial 0..11 */
.Lccf_loop:
    cmp     x23, #12
    b.hs    .Lccf_pass
    bl      .Lcc_init_kv
    mov     x0, x22
    bl      SYM(mako_prng_next)
    mov     x9, #DB_MAX_CODE_SIZE
    add     x9, x9, #1
    udiv    x10, x0, x9
    msub    x24, x10, x9, x0         /* len in [0..24576] */
    mov     x0, x20
    mov     x1, x24
    add     x2, x23, #0x11
    bl      .Lcc_fill_pattern
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x24
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x20
    mov     x3, x24
    bl      SYM(mako_db_code_save_chunked)
    cbnz    x0, .Lccf_fail

    /* Reload from WAL via fresh KV instance */
    CC_ADDR x0, L_cc_kv2
    CC_ADDR x1, L_cc_vt1
    CC_ADDR x2, L_cc_idx2
    mov     x3, #CC_IDX_CAP
    bl      SYM(mako_kv_init)
    CC_ADDR x0, L_cc_kv2
    bl      SYM(mako_kv_recover)
    tbnz    x0, #63, .Lccf_fail
    CC_ADDR x0, L_cc_kv2
    add     x1, sp, #64
    mov     x2, x21
    mov     x3, #DB_MAX_CODE_SIZE
    bl      SYM(mako_db_code_load_chunked)
    cmp     x0, x24
    b.ne    .Lccf_fail
    mov     x0, x20
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_kv_bytes_eq)
    cmp     x0, #1
    b.ne    .Lccf_fail
    add     x23, x23, #1
    b       .Lccf_loop
.Lccf_pass:
    mov     x0, #0
    b       .Lccf_ret
.Lccf_fail:
    mov     x0, #1
.Lccf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_db_code_chunks_fuzz
