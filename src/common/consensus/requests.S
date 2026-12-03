/* EIP-7685 (Prague / Isthmus) execution layer requests validator, EIP-6110/7002/7251
 * payload & system-contract helpers, and zero-alloc streaming SHA-256 requests_hash.
 * Matches EIP-7685: requests_hash = sha256(sha256(req_0) || sha256(req_1) || ...). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* Prague system addresses: 3 x 20 bytes (60B compact table, stride 20). */
.globl SYM(mako_req_sysaddr_table)
SYM(mako_req_sysaddr_table):
    /* 0: EIP-4788 / EIP-7002 / EIP-7251 SYSTEM_ADDRESS = 0xffff...fffe */
    .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
    .byte 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe
    /* 1: EIP-7002 WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS */
    .byte 0x00,0x00,0x09,0x61,0xef,0x48,0x0e,0xb5,0x5e,0x80
    .byte 0xd1,0x9a,0xd8,0x35,0x79,0xa6,0x4c,0x00,0x70,0x02
    /* 2: EIP-7251 CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS */
    .byte 0x00,0x00,0xbb,0xdd,0xc7,0xce,0x48,0x86,0x42,0xfb
    .byte 0x57,0x9f,0x8b,0x00,0xf3,0xa5,0x90,0x00,0x72,0x51

.text

/* u64 mako_req_item_size(u64 req_type) -> 192 (0x00) | 76 (0x01) | 116 (0x02) | 0. */
FN_BEGIN mako_req_item_size
    cbz     x0, .Lris_dep
    cmp     x0, #MAKO_REQ_TYPE_WITHDRAWAL
    b.eq    .Lris_wd
    cmp     x0, #MAKO_REQ_TYPE_CONSOLIDATION
    b.eq    .Lris_con
    mov     x0, #0
    ret
.Lris_dep:
    mov     x0, #MAKO_REQ_DEPOSIT_ITEM_SIZE
    ret
.Lris_wd:
    mov     x0, #MAKO_REQ_WITHDRAWAL_ITEM_SIZE
    ret
.Lris_con:
    mov     x0, #MAKO_REQ_CONSOL_ITEM_SIZE
    ret
FN_END mako_req_item_size

/* u64 mako_req_max_per_block(u64 req_type) -> 8192 (0x00) | 16 (0x01) | 2 (0x02) | 0. */
FN_BEGIN mako_req_max_per_block
    cbz     x0, .Lrmx_dep
    cmp     x0, #MAKO_REQ_TYPE_WITHDRAWAL
    b.eq    .Lrmx_wd
    cmp     x0, #MAKO_REQ_TYPE_CONSOLIDATION
    b.eq    .Lrmx_con
    mov     x0, #0
    ret
.Lrmx_dep:
    mov     x0, #MAKO_REQ_MAX_DEPOSITS
    ret
.Lrmx_wd:
    mov     x0, #MAKO_REQ_MAX_WITHDRAWALS
    ret
.Lrmx_con:
    mov     x0, #MAKO_REQ_MAX_CONSOLIDATIONS
    ret
FN_END mako_req_max_per_block

/* i64 mako_req_validate_payload(u64 req_type, u64 data_len) -> OK | INVALID | BOUNDS.
 * Validates known Prague request type (0..2), non-empty data, exact item-size alignment,
 * and per-block maximum item count (data_len / item_size <= max_per_block). */
FN_BEGIN mako_req_validate_payload
    cbz     x1, .Lrvp_inv
    cbz     x0, .Lrvp_dep
    cmp     x0, #MAKO_REQ_TYPE_WITHDRAWAL
    b.eq    .Lrvp_wd
    cmp     x0, #MAKO_REQ_TYPE_CONSOLIDATION
    b.eq    .Lrvp_con
    b       .Lrvp_inv
.Lrvp_dep:
    mov     x2, #MAKO_REQ_DEPOSIT_ITEM_SIZE
    mov     x3, #MAKO_REQ_MAX_DEPOSITS
    b       .Lrvp_chk
.Lrvp_wd:
    mov     x2, #MAKO_REQ_WITHDRAWAL_ITEM_SIZE
    mov     x3, #MAKO_REQ_MAX_WITHDRAWALS
    b       .Lrvp_chk
.Lrvp_con:
    mov     x2, #MAKO_REQ_CONSOL_ITEM_SIZE
    mov     x3, #MAKO_REQ_MAX_CONSOLIDATIONS
.Lrvp_chk:
    udiv    x4, x1, x2              /* count = data_len / item_size */
    msub    x5, x4, x2, x1          /* rem = data_len - count * item_size */
    cbnz    x5, .Lrvp_inv
    cmp     x4, x3
    b.hi    .Lrvp_oob
    mov     x0, #MAKO_OK
    ret
.Lrvp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lrvp_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_req_validate_payload

/* i64 mako_req_system_addr(u8 out20[20], u64 kind) -> MAKO_OK | MAKO_ERR_INVALID.
 * Copies Prague system address (0=SYSTEM_ADDRESS, 1=EIP-7002, 2=EIP-7251) into out20. */
FN_BEGIN mako_req_system_addr
    cmp     x1, #2
    b.hi    .Lrsa_inv
    mov     x2, #20
    mul     x1, x1, x2
    ADR_PAGE(x3, SYM(mako_req_sysaddr_table))
    ADD_PAGEOFF(x3, SYM(mako_req_sysaddr_table))
    add     x3, x3, x1
    ldr     w4, [x3, #0]
    ldr     w5, [x3, #4]
    ldr     w6, [x3, #8]
    ldr     w7, [x3, #12]
    ldr     w8, [x3, #16]
    str     w4, [x0, #0]
    str     w5, [x0, #4]
    str     w6, [x0, #8]
    str     w7, [x0, #12]
    str     w8, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Lrsa_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_req_system_addr

/* i64 mako_req_entry_type(const Slice *req) -> type in [0, 255] or MAKO_ERR_INVALID.
 * Rejects empty or type-only entries (req->len <= 1) per EIP-7685. */
FN_BEGIN mako_req_entry_type
    ldp     x1, x2, [x0, #SLICE_PTR]
    cmp     x2, #1
    b.ls    .Lret_inv
    ldrb    w0, [x1, #0]
    ret
.Lret_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_req_entry_type

/* i64 mako_requests_validate_list(const Slice *reqs, u64 count) -> MAKO_OK | MAKO_ERR_INVALID.
 * Enforces EIP-7685: every request has len > 1 and strictly ascending unique type bytes. */
FN_BEGIN mako_requests_validate_list
    cbz     x1, .Lrvl_ok_leaf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* reqs */
    mov     x20, x1                 /* count */
    mov     x21, #0                 /* i = 0 */
    mov     x22, #0                 /* prev_type (valid when i > 0) */
.Lrvl_loop:
    cmp     x21, x20
    b.hs    .Lrvl_ok
    add     x0, x19, x21, lsl #4    /* &reqs[i] (sizeof(Slice)=16) */
    bl      SYM(mako_req_entry_type)
    tbnz    x0, #63, .Lrvl_inv
    cbz     x21, .Lrvl_next
    cmp     x0, x22
    b.ls    .Lrvl_inv               /* must be strictly increasing */
.Lrvl_next:
    mov     x22, x0
    add     x21, x21, #1
    b       .Lrvl_loop
.Lrvl_ok:
    mov     x0, #MAKO_OK
    b       .Lrvl_ret
.Lrvl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lrvl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lrvl_ok_leaf:
    mov     x0, #MAKO_OK
    ret
FN_END mako_requests_validate_list

/* void mako_req_hasher_init(Sha256Ctx *ctx). Initializes EIP-7685 requests_hash stream. */
FN_BEGIN mako_req_hasher_init
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_sha256_init)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_req_hasher_init

/* void mako_req_hasher_push(Sha256Ctx *ctx, const u8 *req, u64 req_len).
 * Omits empty/type-only requests (req_len <= 1); else hashes sha256(req) into ctx. */
FN_BEGIN mako_req_hasher_push
    cmp     x2, #1
    b.ls    .Lrhp_skip
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                 /* ctx */
    /* digest[32] at [sp,#32..#63] */
    add     x0, sp, #32
    /* x1 = req, x2 = req_len */
    bl      SYM(mako_sha256)

    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #32
    bl      SYM(mako_sha256_update)

    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
.Lrhp_skip:
    ret
FN_END mako_req_hasher_push

/* void mako_req_hasher_push_typed(Sha256Ctx *ctx, u64 req_type, const u8 *data, u64 data_len).
 * Omits empty requests (data_len == 0); else streams sha256(u8(req_type) || data) into ctx. */
FN_BEGIN mako_req_hasher_push_typed
    cbz     x3, .Lrhpt_skip
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* outer ctx */
    mov     x20, x2                 /* data */
    mov     x21, x3                 /* data_len */
    /* [sp,#48] = req_type byte, [sp,#64..#95] = digest[32], [sp,#96..#207] = inner Sha256Ctx */
    strb    w1, [sp, #48]

    add     x0, sp, #96
    bl      SYM(mako_sha256_init)

    add     x0, sp, #96
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_sha256_update)

    add     x0, sp, #96
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_update)

    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_sha256_final)

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_sha256_update)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
.Lrhpt_skip:
    ret
FN_END mako_req_hasher_push_typed

/* void mako_req_hasher_final(Sha256Ctx *ctx, u8 out32[32]). Finalizes EIP-7685 hash. */
FN_BEGIN mako_req_hasher_final
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_sha256_final)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_req_hasher_final

/* i64 mako_requests_hash(u8 out32[32], const Slice *reqs, u64 count) -> OK | INVALID.
 * Validates strict EIP-7685 list ordering/uniqueness/non-emptiness, then computes
 * out32 = sha256(sha256(reqs[0]) || ... || sha256(reqs[count-1])). */
FN_BEGIN mako_requests_hash
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out32 */
    mov     x20, x1                 /* reqs */
    mov     x21, x2                 /* count */
    /* Sha256Ctx(112B) at [sp,#64..#175] */

    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_requests_validate_list)
    cbnz    x0, .Lrh_ret

    add     x0, sp, #64
    bl      SYM(mako_req_hasher_init)

    mov     x22, #0                 /* i = 0 */
.Lrh_loop:
    cmp     x22, x21
    b.hs    .Lrh_fin
    add     x3, x20, x22, lsl #4
    ldp     x1, x2, [x3, #SLICE_PTR]
    add     x0, sp, #64
    bl      SYM(mako_req_hasher_push)
    add     x22, x22, #1
    b       .Lrh_loop
.Lrh_fin:
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_req_hasher_final)
    mov     x0, #MAKO_OK
.Lrh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_requests_hash
