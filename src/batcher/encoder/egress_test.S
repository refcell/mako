/* Native AArch64 tests for multi-blob EIP-4844 DA Egress & fee-economic selector. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_eg_cd_vec: .byte 0x00, 0x00, 0x01, 0xff, 0x00 /* 3 zeros (12) + 2 nonzeros (32) = 44 */

SECTION_BSS
.p2align 4
L_eg_in:      .space 300000     /* > 2 blobs (300,000B -> 3 EIP-4844 blobs!) */
L_eg_blobs:   .space 393216     /* 3 x 131,072B */
L_eg_out:     .space 300000
L_eg_scratch: .space 131072

/* Test calldata gas, 128-bit DA fee selector, and 3-blob 300KB round-trip via consensus! */
FN_BEGIN mako_test_batcher_egress_multiblob
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* 1. Calldata gas: 21000 + 3*4 + 2*16 = 21044 */
    ADR_PAGE(x0, L_eg_cd_vec)
    ADD_PAGEOFF(x0, L_eg_cd_vec)
    mov     x1, #5
    bl      SYM(mako_egress_calldata_gas)
    movz    x1, #21044
    cmp     x0, x1
    b.ne    .Legt_fail

    /* 2. Economic selector: 100KB payload, gas_price=20 gwei, blob_fee=1 gwei -> BLOB (1) */
    movz    x0, #0x86a0
    movk    x0, #0x0001, lsl #16        /* 100,000 bytes (1 blob) */
    movz    x1, #0x6a00
    movk    x1, #0x0018, lsl #16        /* ~1.6M cd gas */
    mov     x2, #20                     /* gas_price = 20 */
    mov     x3, #1                      /* blob_fee = 1 -> blob cost 551k << cd cost 32M */
    mov     x4, #6
    bl      SYM(mako_egress_choose_da_type)
    cmp     x0, #1
    b.ne    .Legt_fail

    /* 3. Small 100B payload, gas_price=1, blob_fee=100 -> CALLDATA (0) */
    mov     x0, #100
    movz    x1, #22600
    mov     x2, #1
    mov     x3, #100
    mov     x4, #6
    bl      SYM(mako_egress_choose_da_type)
    cbnz    x0, .Legt_fail

    /* 4. Fill 270,000 bytes (> 2 * 130,043 = 260,086 -> needs EXACTLY 3 blobs!) */
    ADR_PAGE(x19, L_eg_in)
    ADD_PAGEOFF(x19, L_eg_in)
    movz    x20, #0x1eb0
    movk    x20, #0x0004, lsl #16       /* 270,000 bytes */
    mov     x4, #0
.Legt_fill:
    cmp     x4, x20
    b.hs    .Legt_pack
    eor     x5, x4, x4, lsr #8
    add     x5, x5, #0x33
    strb    w5, [x19, x4]
    add     x4, x4, #1
    b       .Legt_fill

.Legt_pack:
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_eg_blobs)
    ADD_PAGEOFF(x2, L_eg_blobs)
    mov     x3, #3
    ADR_PAGE(x4, L_eg_scratch)
    ADD_PAGEOFF(x4, L_eg_scratch)
    bl      SYM(mako_egress_pack_multi_blob)
    cmp     x0, #3
    b.ne    .Legt_fail

    /* 5. Unpack all 3 blobs via consensus mako_blob_decode & check byte-for-byte identity! */
    ADR_PAGE(x0, L_eg_blobs)
    ADD_PAGEOFF(x0, L_eg_blobs)
    mov     x1, #3
    ADR_PAGE(x2, L_eg_out)
    ADD_PAGEOFF(x2, L_eg_out)
    mov     x3, x20
    ADR_PAGE(x4, L_eg_scratch)
    ADD_PAGEOFF(x4, L_eg_scratch)
    bl      SYM(mako_egress_unpack_multi_blob)
    cmp     x0, x20
    b.ne    .Legt_fail

    ADR_PAGE(x21, L_eg_out)
    ADD_PAGEOFF(x21, L_eg_out)
    mov     x4, #0
.Legt_cmp:
    cmp     x4, x20
    b.hs    .Legt_ok
    ldrb    w5, [x19, x4]
    ldrb    w6, [x21, x4]
    cmp     w5, w6
    b.ne    .Legt_fail
    add     x4, x4, #1
    b       .Legt_cmp

.Legt_ok:
    mov     x0, #0
    b       .Legt_end
.Legt_fail:
    mov     x0, #1
.Legt_end:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_batcher_egress_multiblob

/* Seeded PRNG fuzz over mako_egress_blobs_needed exact ceiling property. */
FN_BEGIN mako_test_batcher_egress_fuzz
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #32

    mov     x0, sp
    movz    x1, #0x4844
    bl      SYM(mako_prng_seed)

    movz    x21, #0xfbfb
    movk    x21, #0x0001, lsl #16       /* 130043 */
    mov     x19, #0
.Legf_loop:
    cmp     x19, #256
    b.hs    .Legf_ok
    mov     x0, sp
    bl      SYM(mako_prng_next)
    movz    x22, #0xffff
    movk    x22, #0x000f, lsl #16       /* mask 0xfffff (~1M) */
    and     x20, x0, x22                /* payload_bytes */
    mov     x0, x20
    mov     x1, #6
    bl      SYM(mako_egress_blobs_needed)
    /* 6 * 130043 = 780258 */
    movz    x2, #0xe7e2
    movk    x2, #0x000b, lsl #16
    cmp     x20, x2
    b.hi    .Legf_expect_full
    cbz     x20, .Legf_expect_0
    cmp     x0, #1
    b.lt    .Legf_fail
    cmp     x0, #6
    b.gt    .Legf_fail
    mul     x3, x0, x21
    cmp     x20, x3
    b.hi    .Legf_fail
    sub     x4, x3, x21
    cmp     x20, x4
    b.ls    .Legf_fail
    b       .Legf_next
.Legf_expect_0:
    cbnz    x0, .Legf_fail
    b       .Legf_next
.Legf_expect_full:
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Legf_fail
.Legf_next:
    add     x19, x19, #1
    b       .Legf_loop
.Legf_ok:
    mov     x0, #0
    b       .Legf_end
.Legf_fail:
    mov     x0, #1
.Legf_end:
    add     sp, sp, #32
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_batcher_egress_fuzz
