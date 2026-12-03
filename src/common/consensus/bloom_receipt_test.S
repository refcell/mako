/* Native AArch64 tests for Logs Bloom (M_3:2048), Log, Withdrawal, and Receipt codecs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_bloom_str: .ascii "hello"
L_log_pay:   .byte 0xde, 0xad, 0xc0, 0xde

/* Test 1: Logs Bloom bit placement, OR merge, and Log accrual/containment. */
FN_BEGIN mako_test_bloom_vectors
    sub     sp, sp, #800
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* b1[256]=[sp,#16], b2[256]=[sp,#272], b3[256]=[sp,#528], log[176] -> reuse [sp,#528] */

    add     x0, sp, #16
    bl      SYM(mako_bloom_zero)
    add     x0, sp, #16
    mov     x1, #BLOOM_SIZE
    bl      SYM(mako_bytes_is_zero)
    cmp     x0, #1
    b.ne    .Lbv_fail

    /* Empty bloom must NOT contain "hello" */
    add     x0, sp, #16
    ADR_PAGE(x1, L_bloom_str)
    ADD_PAGEOFF(x1, L_bloom_str)
    mov     x2, #5
    bl      SYM(mako_bloom_contains)
    cbnz    x0, .Lbv_fail

    /* Accrue "hello" -> must now contain "hello" */
    add     x0, sp, #16
    ADR_PAGE(x1, L_bloom_str)
    ADD_PAGEOFF(x1, L_bloom_str)
    mov     x2, #5
    bl      SYM(mako_bloom_accrue)
    add     x0, sp, #16
    ADR_PAGE(x1, L_bloom_str)
    ADD_PAGEOFF(x1, L_bloom_str)
    mov     x2, #5
    bl      SYM(mako_bloom_contains)
    cmp     x0, #1
    b.ne    .Lbv_fail

    /* Exact bit verification: accrue hash = [0x00, 0x00, 0x07, 0xff, 0x00, 0x08, ...]
     * idx0 = 0 -> byte 255 bit 0 (0x01); idx1 = 2047 -> byte 0 bit 7 (0x80);
     * idx2 = 8 -> byte 254 bit 0 (0x01). */
    add     x0, sp, #272
    bl      SYM(mako_bloom_zero)
    add     x0, sp, #528
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     w2, #0x07
    strb    w2, [sp, #530]
    mov     w2, #0xff
    strb    w2, [sp, #531]
    mov     w2, #0x08
    strb    w2, [sp, #533]
    add     x0, sp, #272
    add     x1, sp, #528
    bl      SYM(mako_bloom_accrue_hash)
    ldrb    w2, [sp, #(272 + 255)]
    cmp     w2, #0x01
    b.ne    .Lbv_fail
    ldrb    w2, [sp, #(272 + 0)]
    cmp     w2, #0x80
    b.ne    .Lbv_fail
    ldrb    w2, [sp, #(272 + 254)]
    cmp     w2, #0x01
    b.ne    .Lbv_fail

    /* OR merge b1 | b2 -> b3 must contain both "hello" and hash */
    add     x0, sp, #528
    add     x1, sp, #16
    add     x2, sp, #272
    bl      SYM(mako_bloom_or)
    add     x0, sp, #528
    ADR_PAGE(x1, L_bloom_str)
    ADD_PAGEOFF(x1, L_bloom_str)
    mov     x2, #5
    bl      SYM(mako_bloom_contains)
    cmp     x0, #1
    b.ne    .Lbv_fail

    mov     x0, #0
    b       .Lbv_done
.Lbv_fail:
    mov     x0, #1
.Lbv_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #800
    ret
FN_END mako_test_bloom_vectors

/* Test 2: Log, Withdrawal (EIP-4895), Legacy/EIP-1559/DepositReceipt round-trip. */
FN_BEGIN mako_test_receipt_log_withdrawal_roundtrip
    sub     sp, sp, #2048
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* log1[176]=[sp,#32], log2[176]=[sp,#208], wd1[48]=[sp,#384], wd2[48]=[sp,#432],
     * rc1[320]=[sp,#480], rc2[320]=[sp,#800], enc1[512]=[sp,#1120], scr[384]=[sp,#1632],
     * cur[16]=[sp,#2016] */

    /* 1. Withdrawal round-trip */
    add     x0, sp, #384
    mov     x1, #WITHDRAWAL_SIZE
    bl      SYM(mako_bytes_zero)
    add     x19, sp, #384
    mov     x2, #7
    str     x2, [x19, #WITHDRAWAL_INDEX]
    mov     x2, #1234
    str     x2, [x19, #WITHDRAWAL_VAL_IDX]
    mov     w2, #0xab
    strb    w2, [x19, #WITHDRAWAL_ADDR]
    mov     x2, #500
    str     x2, [x19, #WITHDRAWAL_AMOUNT]

    add     x2, sp, #1120
    mov     x3, #512
    add     x4, sp, #2016
    stp     x2, x3, [x4, #0]
    add     x0, sp, #2016
    mov     x1, x19
    bl      SYM(mako_withdrawal_encode)
    cbnz    x0, .Lrw_fail
    ldr     x3, [sp, #2024]
    mov     x2, #512
    sub     x20, x2, x3             /* wd_len */

    add     x2, sp, #1120
    add     x4, sp, #2016
    stp     x2, x20, [x4, #0]
    add     x0, sp, #432
    mov     x1, #WITHDRAWAL_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #432
    add     x1, sp, #2016
    bl      SYM(mako_withdrawal_decode)
    cbnz    x0, .Lrw_fail
    add     x0, sp, #2016
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrw_fail
    add     x0, sp, #384
    add     x1, sp, #432
    mov     x2, #WITHDRAWAL_SIZE
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrw_fail

    /* 2. Log with 2 topics round-trip + bloom accrual */
    add     x0, sp, #32
    mov     x1, #LOG_SIZE
    bl      SYM(mako_bytes_zero)
    add     x19, sp, #32
    mov     w2, #0x42
    strb    w2, [x19, #LOG_ADDR]
    mov     x2, #2
    str     x2, [x19, #LOG_NUM_TOPICS]
    mov     w2, #0xaa
    strb    w2, [x19, #LOG_TOPICS]
    mov     w2, #0xbb
    strb    w2, [x19, #(LOG_TOPICS + 32)]
    ADR_PAGE(x2, L_log_pay)
    ADD_PAGEOFF(x2, L_log_pay)
    mov     x3, #4
    stp     x2, x3, [x19, #LOG_DATA]

    add     x2, sp, #1120
    mov     x3, #512
    add     x4, sp, #2016
    stp     x2, x3, [x4, #0]
    add     x0, sp, #2016
    mov     x1, x19
    add     x2, sp, #1632
    mov     x3, #384
    bl      SYM(mako_log_encode)
    cbnz    x0, .Lrw_fail
    ldr     x3, [sp, #2024]
    mov     x2, #512
    sub     x20, x2, x3             /* log_rlp_len */

    add     x2, sp, #1120
    add     x4, sp, #2016
    stp     x2, x20, [x4, #0]
    add     x0, sp, #208
    add     x1, sp, #2016
    bl      SYM(mako_log_decode)
    cbnz    x0, .Lrw_fail
    add     x0, sp, #2016
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lrw_fail
    ldr     x2, [sp, #(208 + LOG_NUM_TOPICS)]
    cmp     x2, #2
    b.ne    .Lrw_fail

    /* 3. Canyon+ OP DepositReceipt (0x7e with deposit_nonce + deposit_receipt_version=1) */
    add     x0, sp, #480
    mov     x1, #RECEIPT_SIZE
    bl      SYM(mako_bytes_zero)
    add     x19, sp, #480
    mov     x2, #MAKO_TX_DEPOSIT
    str     x2, [x19, #RECEIPT_TX_TYPE]
    mov     x2, #(RECEIPT_FLAG_STATUS | RECEIPT_FLAG_DEP_NONCE | RECEIPT_FLAG_DEP_VER)
    str     x2, [x19, #RECEIPT_FLAGS]
    mov     x2, #1
    str     x2, [x19, #RECEIPT_STATUS]
    mov     x2, #21000
    str     x2, [x19, #RECEIPT_CUM_GAS]
    mov     x2, #99
    str     x2, [x19, #RECEIPT_DEP_NONCE]
    mov     x2, #1
    str     x2, [x19, #RECEIPT_DEP_VERSION]
    /* Attach encoded log bytes at [sp,#1120] (len x20) as logs payload */
    add     x2, sp, #1120
    stp     x2, x20, [x19, #RECEIPT_LOGS]
    /* Accrue log into receipt bloom */
    add     x0, x19, #RECEIPT_BLOOM
    add     x1, sp, #32
    bl      SYM(mako_bloom_accrue_log)

    /* Encode DepositReceipt into [sp,#1632] using scratch -> reuse [sp,#1120] after!
     * Wait: logs payload lives in [sp,#1120], so encode with empty logs or copy log first.
     * Copy encoded log into [sp,#32] (free now!) so [sp,#1120] and [sp,#1632] are disjoint. */
    add     x0, sp, #32
    add     x1, sp, #1120
    mov     x2, x20
    bl      SYM(mako_bytes_copy)
    add     x2, sp, #32
    stp     x2, x20, [x19, #RECEIPT_LOGS]

    add     x0, sp, #1120
    mov     x1, #512
    mov     x2, x19
    add     x3, sp, #1632
    mov     x4, #384
    bl      SYM(mako_receipt_encode)
    tbnz    x0, #63, .Lrw_fail
    mov     x20, x0                 /* rcpt_enc_len */

    /* Leading byte must be 0x7e */
    ldrb    w2, [sp, #1120]
    cmp     w2, #MAKO_TX_DEPOSIT
    b.ne    .Lrw_fail

    /* Decode into rc2 [sp,#800] and verify fields + bloom match! */
    add     x0, sp, #800
    add     x1, sp, #1120
    mov     x2, x20
    bl      SYM(mako_receipt_decode)
    cbnz    x0, .Lrw_fail

    add     x19, sp, #800
    ldr     x2, [x19, #RECEIPT_TX_TYPE]
    cmp     x2, #MAKO_TX_DEPOSIT
    b.ne    .Lrw_fail
    ldr     x2, [x19, #RECEIPT_DEP_NONCE]
    cmp     x2, #99
    b.ne    .Lrw_fail
    ldr     x2, [x19, #RECEIPT_DEP_VERSION]
    cmp     x2, #1
    b.ne    .Lrw_fail
    add     x0, sp, #(480 + RECEIPT_BLOOM)
    add     x1, sp, #(800 + RECEIPT_BLOOM)
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrw_fail

    mov     x0, #0
    b       .Lrw_done
.Lrw_fail:
    mov     x0, #1
.Lrw_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2048
    ret
FN_END mako_test_receipt_log_withdrawal_roundtrip
