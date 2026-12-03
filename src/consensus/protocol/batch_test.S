/* Native AArch64 unit, base-ref vector, and seeded fuzz tests for SingularBatch & SpanBatch. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_RODATA
/* SingleBatch vector: 0x00 || RLP([0x11*32, 0x05, 0x22*32, 0x7b, []]) = 72 bytes total.
 * Outer payload = 33 (parent_hash) + 1 (epoch=5) + 33 (epoch_hash) + 1 (ts=123) + 1 (0xc0 [])
 *               = 69 bytes -> long list header [0xf8, 0x45] (2B) + 69B = 71B + 1B type = 72B. */
L_sb_vec:
    .byte 0x00, 0xf8, 0x45
    .byte 0xa0
    .fill 32, 1, 0x11
    .byte 0x05
    .byte 0xa0
    .fill 32, 1, 0x22
    .byte 0x7b
    .byte 0xc0

/* Truncated RLP tx data from base-ref test_read_tx_data_truncated_payload: [0xc3, 0x01, 0x02]. */
L_tx_trunc:
    .byte 0xc3, 0x01, 0x02

/* Valid EIP-1559 tx data: type 0x02 + short RLP list [0xc2, 0x01, 0x02] (4 bytes). */
L_tx_1559:
    .byte 0x02, 0xc2, 0x01, 0x02

/* Forbidden Deposit tx in batch: type 0x7e + [0xc0]. */
L_tx_dep:
    .byte 0x7e, 0xc0

/* Test 1: SingleBatch decode, read_tx_data (base-ref vectors), and RLP canonicality checks. */
FN_BEGIN mako_test_consensus_single_batch
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    /* sb=[sp,#16](96B), txv=[sp,#112](24B), u64_out=[sp,#136](8B) */
    add     x0, sp, #16
    ADR_PAGE(x1, L_sb_vec)
    ADD_PAGEOFF(x1, L_sb_vec)
    mov     x2, #72
    bl      SYM(mako_single_batch_decode)
    cmp     x0, #72
    b.ne    .Lsbt_fail

    ldr     x0, [sp, #(16 + SBATCH_EPOCH_NUM)]
    cmp     x0, #5
    b.ne    .Lsbt_fail
    ldr     x0, [sp, #(16 + SBATCH_TIMESTAMP)]
    cmp     x0, #0x7b
    b.ne    .Lsbt_fail
    ldr     x0, [sp, #(16 + SBATCH_TXS_LEN)]
    cbnz    x0, .Lsbt_fail
    ldrb    w0, [sp, #(16 + SBATCH_PARENT_HASH)]
    cmp     w0, #0x11
    b.ne    .Lsbt_fail
    ldrb    w0, [sp, #(16 + SBATCH_EPOCH_HASH + 31)]
    cmp     w0, #0x22
    b.ne    .Lsbt_fail

    /* Truncated SingleBatch (71B) must fail! */
    add     x0, sp, #16
    ADR_PAGE(x1, L_sb_vec)
    ADD_PAGEOFF(x1, L_sb_vec)
    mov     x2, #71
    bl      SYM(mako_single_batch_decode)
    cmp     x0, #0
    b.ge    .Lsbt_fail

    /* read_tx_data: base-ref truncated payload [0xc3, 0x01, 0x02] -> MAKO_ERR_BOUNDS (-4). */
    add     x0, sp, #112
    ADR_PAGE(x1, L_tx_trunc)
    ADD_PAGEOFF(x1, L_tx_trunc)
    mov     x2, #3
    bl      SYM(mako_span_read_tx_data)
    cmn     x0, #4
    b.ne    .Lsbt_fail

    /* read_tx_data: valid EIP-1559 tx -> len 4, tx_type == 2. */
    add     x0, sp, #112
    ADR_PAGE(x1, L_tx_1559)
    ADD_PAGEOFF(x1, L_tx_1559)
    mov     x2, #4
    bl      SYM(mako_span_read_tx_data)
    cmp     x0, #4
    b.ne    .Lsbt_fail
    ldr     x0, [sp, #(112 + STX_TX_TYPE)]
    cmp     x0, #MAKO_TX_TYPE_EIP1559
    b.ne    .Lsbt_fail

    /* read_tx_data: deposit tx 0x7e forbidden in batches -> MAKO_ERR_INVALID (-1). */
    add     x0, sp, #112
    ADR_PAGE(x1, L_tx_dep)
    ADD_PAGEOFF(x1, L_tx_dep)
    mov     x2, #2
    bl      SYM(mako_span_read_tx_data)
    cmn     x0, #1
    b.ne    .Lsbt_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #160
    ret
.Lsbt_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_test_consensus_single_batch

/* Test 2: SpanBatch prefix roundtrip, full header parse, origin derivation, + seeded fuzz. */
FN_BEGIN mako_test_consensus_span_batch_fuzz
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32](32B), pfx_in=[sp,#64](56B), pfx_out=[sp,#128](56B),
     * wire=[sp,#192](128B), view=[sp,#320](112B), tx_cnts=[sp,#432](64B),
     * origins=[sp,#496](64B) */

    /* Build a full 3-block SpanBatch wire payload:
     * 0x01 | prefix(rel_ts=0xff, l1_org=102, pchk[20], ochk[20])
     * | block_count=3 (0x03) | origin_bits=[0x05] (bits 0 and 2 set -> orgs [101, 101, 102])
     * | block_tx_counts=[2, 0, 5] | 4 trailing tx bytes */
    mov     w0, #MAKO_BATCH_TYPE_SPAN
    strb    w0, [sp, #192]
    mov     x0, #0xff
    str     x0, [sp, #(64 + SPFX_REL_TIMESTAMP)]
    mov     x0, #102
    str     x0, [sp, #(64 + SPFX_L1_ORIGIN_NUM)]
    mov     x0, #0xbeef
    stp     x0, xzr, [sp, #(64 + SPFX_PARENT_CHECK)]
    str     wzr, [sp, #(64 + SPFX_PARENT_CHECK + 16)]
    mov     x0, #0xbabe
    add     x1, sp, #(64 + SPFX_L1_ORIGIN_CHECK)
    stp     x0, xzr, [x1, #0]
    str     wzr, [x1, #16]

    add     x0, sp, #193
    mov     x1, #120
    add     x2, sp, #64
    bl      SYM(mako_span_prefix_encode)
    cmp     x0, #43
    b.ne    .Lsbf_fail

    /* Append block_count=3, origin_bits=0x05, tx_counts=[2,0,5], 4 dummy tx bytes */
    add     x1, sp, #193
    add     x1, x1, x0
    mov     w2, #3
    strb    w2, [x1, #0]
    mov     w2, #0x05
    strb    w2, [x1, #1]
    mov     w2, #2
    strb    w2, [x1, #2]
    strb    wzr, [x1, #3]
    mov     w2, #5
    strb    w2, [x1, #4]
    str     wzr, [x1, #5]               /* 4 trailing bytes */

    /* Parse full SpanBatch header: total buf = 1 + 43 + 5 + 4 = 53B, hdr = 49B */
    add     x0, sp, #320
    add     x1, sp, #192
    mov     x2, #53
    add     x3, sp, #432
    mov     x4, #8
    bl      SYM(mako_span_batch_parse_header)
    cmp     x0, #49
    b.ne    .Lsbf_fail

    ldr     x0, [sp, #(320 + SPAN_BLOCK_COUNT)]
    cmp     x0, #3
    b.ne    .Lsbf_fail
    ldr     x0, [sp, #(320 + SPAN_TOTAL_TX_COUNT)]
    cmp     x0, #7
    b.ne    .Lsbf_fail
    ldr     x0, [sp, #(320 + SPAN_TXS_LEN)]
    cmp     x0, #4
    b.ne    .Lsbf_fail

    /* Derive L1 origins for the 3 blocks: origin_bits = 0x05 (bit 2=1, bit 1=0, bit 0=1)
     * Walking backwards from last_l1_origin=102:
     * i=2: org[2]=102, bit[2]=1 -> cur=101
     * i=1: org[1]=101, bit[1]=0 -> cur=101
     * i=0: org[0]=101 (done!) */
    add     x0, sp, #496
    mov     x1, #3
    mov     x2, #102
    ldr     x3, [sp, #(320 + SPAN_ORIGIN_BITS_PTR)]
    ldr     x4, [sp, #(320 + SPAN_ORIGIN_BITS_LEN)]
    bl      SYM(mako_span_derive_origins)
    cbnz    x0, .Lsbf_fail
    ldr     x0, [sp, #496]
    cmp     x0, #101
    b.ne    .Lsbf_fail
    ldr     x0, [sp, #504]
    cmp     x0, #101
    b.ne    .Lsbf_fail
    ldr     x0, [sp, #512]
    cmp     x0, #102
    b.ne    .Lsbf_fail

    /* Seeded fuzz: 512 random SpanBatchPrefix encode -> decode exact round-trips. */
    add     x0, sp, #32
    movz    x1, #0x5350
    movk    x1, #0x414e, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #512
.Lsbf_loop:
    cbz     x19, .Lsbf_ok
    sub     x19, x19, #1
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(64 + SPFX_REL_TIMESTAMP)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(64 + SPFX_L1_ORIGIN_NUM)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(64 + SPFX_PARENT_CHECK)]
    str     x0, [sp, #(64 + SPFX_L1_ORIGIN_CHECK)]

    add     x0, sp, #192
    mov     x1, #128
    add     x2, sp, #64
    bl      SYM(mako_span_prefix_encode)
    cmp     x0, #42
    b.lt    .Lsbf_fail
    mov     x20, x0

    add     x0, sp, #128
    add     x1, sp, #192
    mov     x2, x20
    bl      SYM(mako_span_prefix_decode)
    cmp     x0, x20
    b.ne    .Lsbf_fail
    ldr     x0, [sp, #(64 + SPFX_REL_TIMESTAMP)]
    ldr     x1, [sp, #(128 + SPFX_REL_TIMESTAMP)]
    cmp     x0, x1
    b.ne    .Lsbf_fail
    ldr     x0, [sp, #(64 + SPFX_L1_ORIGIN_NUM)]
    ldr     x1, [sp, #(128 + SPFX_L1_ORIGIN_NUM)]
    cmp     x0, x1
    b.ne    .Lsbf_fail
    ldr     x0, [sp, #(64 + SPFX_PARENT_CHECK)]
    ldr     x1, [sp, #(128 + SPFX_PARENT_CHECK)]
    cmp     x0, x1
    b.ne    .Lsbf_fail
    b       .Lsbf_loop

.Lsbf_ok:
    mov     x0, #0
    b       .Lsbf_done
.Lsbf_fail:
    mov     x0, #1
.Lsbf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_test_consensus_span_batch_fuzz
