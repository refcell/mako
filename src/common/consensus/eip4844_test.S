/* Unit, EIP-4844/7691/7892/7918 spec-vector, and fuzz tests for eip4844.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.Lkzg_commit:
    .byte 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    .byte 0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f

.text

FN_BEGIN mako_test_eip4844_blob_schedule
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Locals: [sp,#48..#79]=u256_a(32B), [sp,#80..#111]=u256_b(32B),
     *         [sp,#112..#143]=hash_a(32B), [sp,#144..#175]=hash_b(32B),
     *         [sp,#176..#183]=out_u64 */

    /* 1. Schedule lookup: Cancun(0), Prague(1), Osaka(2), BPO1(3), BPO2(4), OOB(5)->NULL. */
    mov     x0, #MAKO_BLOB_SCHED_CANCUN
    bl      SYM(mako_eip4844_blob_params)
    cbz     x0, .Lfail
    mov     x19, x0                 /* cancun */
    bl      SYM(mako_eip4844_target_blob_gas)
    movz    x1, #0x0000
    movk    x1, #0x0006, lsl #16    /* 393216 = 0x60000 */
    cmp     x0, x1
    b.ne    .Lfail
    mov     x0, x19
    bl      SYM(mako_eip4844_max_blob_gas)
    movz    x1, #0x0000
    movk    x1, #0x000c, lsl #16    /* 786432 = 0xc0000 */
    cmp     x0, x1
    b.ne    .Lfail

    mov     x0, #MAKO_BLOB_SCHED_OSAKA
    bl      SYM(mako_eip4844_blob_params)
    cbz     x0, .Lfail
    mov     x20, x0                 /* osaka */
    ldr     x1, [x20, #BPARAMS_BLOB_BASE_COST]
    movz    x2, #MAKO_EIP7918_BLOB_BASE_COST
    cmp     x1, x2
    b.ne    .Lfail

    mov     x0, #MAKO_BLOB_SCHED_BPO2
    bl      SYM(mako_eip4844_blob_params)
    cbz     x0, .Lfail
    ldr     x1, [x0, #BPARAMS_MAX_BLOBS]
    cmp     x1, #21
    b.ne    .Lfail

    mov     x0, #MAKO_BLOB_SCHED_COUNT
    bl      SYM(mako_eip4844_blob_params)
    cbnz    x0, .Lfail

    /* 2. validate_blob_gas: 0 ok, 786432 ok (Cancun), 786433 invalid, 917504 invalid. */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_eip4844_validate_blob_gas)
    cbnz    x0, .Lfail
    mov     x0, x19
    movz    x1, #0x0000
    movk    x1, #0x000c, lsl #16
    bl      SYM(mako_eip4844_validate_blob_gas)
    cbnz    x0, .Lfail
    mov     x0, x19
    movz    x1, #0x0001
    movk    x1, #0x000c, lsl #16
    bl      SYM(mako_eip4844_validate_blob_gas)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail
    mov     x0, x19
    movz    x1, #0x0000
    movk    x1, #0x000e, lsl #16    /* 7 * 131072 > Cancun max 6 */
    bl      SYM(mako_eip4844_validate_blob_gas)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 3. kzg_to_versioned_hash: byte[0]==0x01 and bytes[1..31]==sha256(commit)[1..31]. */
    add     x0, sp, #112
    ADR_PAGE(x1, .Lkzg_commit)
    ADD_PAGEOFF(x1, .Lkzg_commit)
    bl      SYM(mako_eip4844_kzg_to_versioned_hash)
    add     x0, sp, #144
    ADR_PAGE(x1, .Lkzg_commit)
    ADD_PAGEOFF(x1, .Lkzg_commit)
    mov     x2, #48
    bl      SYM(mako_sha256)
    ldrb    w0, [sp, #112]
    cmp     w0, #MAKO_BLOB_KZG_VERSION
    b.ne    .Lfail
    add     x0, sp, #113
    add     x1, sp, #145
    mov     x2, #31
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 4. fake_exponential / calc_blob_fee vectors (Cancun). */
    /* excess=0 -> blob_fee=1 */
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, #0
    bl      SYM(mako_eip4844_calc_blob_fee)
    cbnz    x0, .Lfail
    ldp     x1, x2, [sp, #48]
    ldp     x3, x4, [sp, #64]
    cmp     x1, #1
    b.ne    .Lfail
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lfail

    /* excess=3338477 -> floor(e^1)=2 */
    add     x0, sp, #48
    mov     x1, x19
    movz    x2, #0xf0ed
    movk    x2, #0x0032, lsl #16    /* 3338477 = 0x32f0ed */
    bl      SYM(mako_eip4844_calc_blob_fee)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #48]
    cmp     x1, #2
    b.ne    .Lfail

    /* excess=10000000 -> 19 */
    add     x0, sp, #48
    mov     x1, x19
    movz    x2, #0x9680
    movk    x2, #0x0098, lsl #16    /* 10000000 = 0x989680 */
    bl      SYM(mako_eip4844_calc_blob_fee)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #48]
    cmp     x1, #19
    b.ne    .Lfail

    /* denom==0 rejected with MAKO_ERR_INVALID. */
    add     x0, sp, #48
    mov     x1, #1
    mov     x2, #100
    mov     x3, #0
    mov     x4, #64
    bl      SYM(mako_eip4844_fake_exponential)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 5. Pre-Osaka next_excess_blob_gas (Cancun target=393216). */
    mov     x0, x19
    mov     x1, #0
    movz    x2, #0x0000
    movk    x2, #0x0006, lsl #16
    bl      SYM(mako_eip4844_next_excess_blob_gas)
    cbnz    x0, .Lfail

    mov     x0, x19
    mov     x1, #0
    movz    x2, #0x0000
    movk    x2, #0x000c, lsl #16    /* 786432 -> 393216 */
    bl      SYM(mako_eip4844_next_excess_blob_gas)
    movz    x1, #0x0000
    movk    x1, #0x0006, lsl #16
    cmp     x0, x1
    b.ne    .Lfail

    /* 6. Osaka / EIP-7918 reserve-price distinguishing test:
     * Osaka (target=6, max=9, base_cost=8192), parent_excess=0, parent_used=6*131072=786432.
     * (a) Low base_fee=1 wei: 8192*1 <= 131072*1 -> reserve INACTIVE -> next_excess = 0. */
    add     x0, sp, #176
    mov     x1, x20
    mov     x2, #0
    movz    x3, #0x0000
    movk    x3, #0x000c, lsl #16    /* 786432 */
    mov     x4, #1
    bl      SYM(mako_eip4844_next_excess_blob_gas_osaka)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #176]
    cbnz    x1, .Lfail

    /* (b) High base_fee=100 gwei (10^11): 8192*10^11 > 131072*1 -> reserve ACTIVE!
     * scaled = 786432 * (9 - 6) / 9 = 262144 = 0x40000. */
    add     x0, sp, #176
    mov     x1, x20
    mov     x2, #0
    movz    x3, #0x0000
    movk    x3, #0x000c, lsl #16    /* 786432 */
    movz    x4, #0xe800
    movk    x4, #0x4876, lsl #16
    movk    x4, #0x0017, lsl #32
    bl      SYM(mako_eip4844_next_excess_blob_gas_osaka)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #176]
    movz    x2, #0x0000
    movk    x2, #0x0004, lsl #16    /* 262144 = 0x40000 */
    cmp     x1, x2
    b.ne    .Lfail

    /* 7. Monotonicity check: calc_blob_fee(e + step) >= calc_blob_fee(e) for 32 steps. */
    mov     x21, #0                 /* e = 0 */
    stp     xzr, xzr, [sp, #80]     /* prev = 0 */
    stp     xzr, xzr, [sp, #96]
    mov     x22, #32
.Lmono_loop:
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, x21
    bl      SYM(mako_eip4844_calc_blob_fee)
    cbnz    x0, .Lfail
    add     x0, sp, #48
    add     x1, sp, #80
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    b.lt    .Lfail
    ldp     x0, x1, [sp, #48]
    ldp     x2, x3, [sp, #64]
    stp     x0, x1, [sp, #80]
    stp     x2, x3, [sp, #96]
    movz    x0, #0x0000
    movk    x0, #0x0010, lsl #16    /* +1,048,576 per step */
    add     x21, x21, x0
    subs    x22, x22, #1
    b.ne    .Lmono_loop

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_eip4844_blob_schedule
