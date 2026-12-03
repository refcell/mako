/* Cross-lane SpanBatch (0x01) round-trip tests against src/consensus/protocol/batch.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../consensus/consensus.inc"

SECTION_RODATA
L_sp_pchk:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa
    .byte 0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05
L_sp_ochk:
    .byte 0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa
    .byte 0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba
L_sp_txs:
    .byte 0xc0, 0xc0, 0xc0      /* 3 minimal RLP empty tx placeholders */

/* Encode a 10-block Delta+ SpanBatch, then decode with consensus mako_span_parse_meta,
 * mako_span_derive_origins, and mako_span_decode_tx_counts, verifying exact equality! */
FN_BEGIN mako_test_batcher_span_batch_interop
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Scratch (1024B):
     *   sp+0    : SpanPrefix (56B)
     *   sp+64   : SpanBuildInput (64B)
     *   sp+128  : l1_origins[10] (80B)
     *   sp+208  : tx_counts[10] (80B)
     *   sp+288  : wire_buf (256B)
     *   sp+544  : SpanBatchView (112B)
     *   sp+656  : decoded_origins[10] (80B)
     *   sp+736  : decoded_counts[10] (80B)
     *   sp+816  : decoded_total (8B) */
    sub     sp, sp, #1024

    /* 1. Build SpanPrefix: rel_ts=400, last_l1_origin=103 */
    mov     x0, #400
    str     x0, [sp, #SPFX_REL_TIMESTAMP]
    mov     x0, #103
    str     x0, [sp, #SPFX_L1_ORIGIN_NUM]
    add     x0, sp, #SPFX_PARENT_CHECK
    ADR_PAGE(x1, L_sp_pchk)
    ADD_PAGEOFF(x1, L_sp_pchk)
    mov     x2, #20
    bl      SYM(mako_batcher_memcpy)
    add     x0, sp, #SPFX_L1_ORIGIN_CHECK
    ADR_PAGE(x1, L_sp_ochk)
    ADD_PAGEOFF(x1, L_sp_ochk)
    mov     x2, #20
    bl      SYM(mako_batcher_memcpy)

    /* 2. Build 10 blocks: parent_org=100, l1_origins=[100,101,101,101,102,102,102,103,103,103],
     *    tx_counts=[0,1,0,0,1,0,0,1,0,0] (total=3) */
    add     x19, sp, #128
    mov     x0, #100
    str     x0, [x19, #0]
    mov     x0, #101
    str     x0, [x19, #8]
    str     x0, [x19, #16]
    str     x0, [x19, #24]
    mov     x0, #102
    str     x0, [x19, #32]
    str     x0, [x19, #40]
    str     x0, [x19, #48]
    mov     x0, #103
    str     x0, [x19, #56]
    str     x0, [x19, #64]
    str     x0, [x19, #72]

    add     x20, sp, #208
    mov     x0, #0
    mov     x1, #1
    str     x0, [x20, #0]
    str     x1, [x20, #8]
    str     x0, [x20, #16]
    str     x0, [x20, #24]
    str     x1, [x20, #32]
    str     x0, [x20, #40]
    str     x0, [x20, #48]
    str     x1, [x20, #56]
    str     x0, [x20, #64]
    str     x0, [x20, #72]

    /* 3. Populate SpanBuildInput at sp+64 */
    add     x4, sp, #64
    mov     x0, sp
    str     x0, [x4, #0]                /* pfx */
    str     x19, [x4, #8]               /* l1_origins */
    mov     x0, #100
    str     x0, [x4, #16]               /* parent_l1_org */
    str     x20, [x4, #24]              /* tx_counts */
    mov     x0, #10
    str     x0, [x4, #32]               /* block_count = 10 */
    ADR_PAGE(x0, L_sp_txs)
    ADD_PAGEOFF(x0, L_sp_txs)
    str     x0, [x4, #40]               /* txs_data */
    mov     x0, #3
    str     x0, [x4, #48]               /* txs_len */
    str     xzr, [x4, #56]

    /* 4. Encode SpanBatch into sp+288 */
    mov     x0, x4
    add     x1, sp, #288
    mov     x2, #256
    bl      SYM(mako_span_builder_encode)
    cmp     x0, #0
    b.le    .Lsbt_fail
    mov     x21, x0                     /* wire_len */

    /* 5. Decode meta via consensus lane mako_span_parse_meta! */
    add     x0, sp, #544                /* SpanBatchView */
    add     x1, sp, #288
    mov     x2, x21
    mov     x3, #16                     /* max_blocks */
    bl      SYM(mako_span_parse_meta)
    cmp     x0, #0
    b.le    .Lsbt_fail
    mov     x22, x0                     /* meta_len */

    /* Verify decoded prefix fields & block_count == 10 */
    add     x4, sp, #544
    ldr     x0, [x4, #SPFX_REL_TIMESTAMP]
    cmp     x0, #400
    b.ne    .Lsbt_fail
    ldr     x0, [x4, #SPFX_L1_ORIGIN_NUM]
    cmp     x0, #103
    b.ne    .Lsbt_fail
    ldr     x0, [x4, #SPAN_BLOCK_COUNT]
    cmp     x0, #10
    b.ne    .Lsbt_fail

    /* 6. Derive L1 origins via consensus mako_span_derive_origins & verify all 10 match! */
    add     x0, sp, #656                /* decoded_origins */
    mov     x1, #10
    mov     x2, #103                    /* last_l1_origin */
    ldr     x3, [x4, #SPAN_ORIGIN_BITS_PTR]
    ldr     x4, [x4, #SPAN_ORIGIN_BITS_LEN]
    bl      SYM(mako_span_derive_origins)
    cbnz    x0, .Lsbt_fail

    add     x5, sp, #656
    mov     x6, #0
.Lsbt_chk_org:
    cmp     x6, #10
    b.hs    .Lsbt_chk_txc
    ldr     x7, [x19, x6, lsl #3]
    ldr     x8, [x5, x6, lsl #3]
    cmp     x7, x8
    b.ne    .Lsbt_fail
    add     x6, x6, #1
    b       .Lsbt_chk_org

    /* 7. Decode tx_counts via consensus mako_span_decode_tx_counts & verify total==3 + all 10! */
.Lsbt_chk_txc:
    add     x0, sp, #736
    add     x1, sp, #816
    mov     x2, #10
    add     x3, sp, #288
    add     x3, x3, x22
    sub     x4, x21, x22
    bl      SYM(mako_span_decode_tx_counts)
    cmp     x0, #0
    b.le    .Lsbt_fail
    add     x4, x22, x0
    add     x4, x4, #3                  /* + 3B txs_data == wire_len */
    cmp     x4, x21
    b.ne    .Lsbt_fail
    ldr     x0, [sp, #816]
    cmp     x0, #3
    b.ne    .Lsbt_fail
    add     x5, sp, #736
    mov     x6, #0
.Lsbt_cmp_txc:
    cmp     x6, #10
    b.hs    .Lsbt_ok
    ldr     x7, [x20, x6, lsl #3]
    ldr     x8, [x5, x6, lsl #3]
    cmp     x7, x8
    b.ne    .Lsbt_fail
    add     x6, x6, #1
    b       .Lsbt_cmp_txc

.Lsbt_ok:
    mov     x0, #0
    b       .Lsbt_end
.Lsbt_fail:
    mov     x0, #1
.Lsbt_end:
    add     sp, sp, #1024
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_batcher_span_batch_interop
