/* Native AArch64 tests for BatchComposer (0x7e deposit filter + SingleBatch RLP encoder)
 * cross-verified directly against src/consensus/protocol/batch.S mako_single_batch_decode! */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../consensus/consensus.inc"

SECTION_RODATA
L_cmp_dep0: .byte 0x7e, 0xf8, 0x04, 0x01, 0x02, 0x03
L_cmp_dep1: .byte 0x7e, 0xc0
L_cmp_utx0: .byte 0x02, 0xc4, 0x01, 0x02, 0x03, 0x04  /* EIP-1559 user tx */
L_cmp_utx1: .byte 0xf8, 0x03, 0xaa, 0xbb, 0xcc        /* Legacy user tx */

/* Test deposit filtering, empty/non-deposit rejection, and SingleBatch round-trip against
 * consensus lane's mako_single_batch_decode! */
FN_BEGIN mako_test_batcher_composer_single_batch
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Scratch (1024B):
     *   sp+0    : Slice[4] (64B)
     *   sp+64   : txs_rlp (128B)
     *   sp+192  : SingleBatchView in (96B)
     *   sp+288  : wire_buf (256B)
     *   sp+544  : SingleBatchView decoded (96B) */
    sub     sp, sp, #1024

    /* 1. Empty block rejected */
    mov     x0, sp
    mov     x1, #0
    add     x2, sp, #64
    mov     x3, #128
    bl      SYM(mako_composer_filter_txs_rlp)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lcmpt_fail

    /* 2. First tx not 0x7e deposit rejected */
    ADR_PAGE(x0, L_cmp_utx0)
    ADD_PAGEOFF(x0, L_cmp_utx0)
    str     x0, [sp, #0]
    mov     x0, #6
    str     x0, [sp, #8]
    mov     x0, sp
    mov     x1, #1
    add     x2, sp, #64
    mov     x3, #128
    bl      SYM(mako_composer_filter_txs_rlp)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lcmpt_fail

    /* 3. Block with [dep0, utx0, dep1, utx1] -> filters dep0+dep1, keeps RLP(utx0)+RLP(utx1) */
    ADR_PAGE(x0, L_cmp_dep0)
    ADD_PAGEOFF(x0, L_cmp_dep0)
    str     x0, [sp, #0]
    mov     x0, #6
    str     x0, [sp, #8]
    ADR_PAGE(x0, L_cmp_utx0)
    ADD_PAGEOFF(x0, L_cmp_utx0)
    str     x0, [sp, #16]
    mov     x0, #6
    str     x0, [sp, #24]
    ADR_PAGE(x0, L_cmp_dep1)
    ADD_PAGEOFF(x0, L_cmp_dep1)
    str     x0, [sp, #32]
    mov     x0, #2
    str     x0, [sp, #40]
    ADR_PAGE(x0, L_cmp_utx1)
    ADD_PAGEOFF(x0, L_cmp_utx1)
    str     x0, [sp, #48]
    mov     x0, #5
    str     x0, [sp, #56]

    mov     x0, sp
    mov     x1, #4
    add     x2, sp, #64
    mov     x3, #128
    bl      SYM(mako_composer_filter_txs_rlp)
    /* RLP(6B) = 7B, RLP(5B) = 6B -> total = 13 bytes! */
    cmp     x0, #13
    b.ne    .Lcmpt_fail
    mov     x19, x0

    /* 4. Populate SingleBatchView at sp+192 */
    add     x20, sp, #192
    mov     x0, x20
    mov     x1, #SBATCH_SIZE
    bl      SYM(mako_batcher_memzero)
    mov     w0, #0xab
    strb    w0, [x20, #SBATCH_PARENT_HASH]
    mov     w0, #0xcd
    strb    w0, [x20, #SBATCH_EPOCH_HASH]
    mov     x0, #777
    str     x0, [x20, #SBATCH_EPOCH_NUM]
    movz    x0, #0x5678
    movk    x0, #0x1234, lsl #16
    str     x0, [x20, #SBATCH_TIMESTAMP]
    add     x0, sp, #64
    str     x0, [x20, #SBATCH_TXS_PTR]
    str     x19, [x20, #SBATCH_TXS_LEN]

    /* 5. Encode SingleBatch into sp+288 */
    mov     x0, x20
    add     x1, sp, #288
    mov     x2, #256
    bl      SYM(mako_composer_encode_single_batch)
    cmp     x0, #0
    b.le    .Lcmpt_fail
    mov     x21, x0

    /* 6. Decode with consensus lane mako_single_batch_decode & verify exact match! */
    add     x0, sp, #544
    add     x1, sp, #288
    mov     x2, x21
    bl      SYM(mako_single_batch_decode)
    cmp     x0, x21
    b.ne    .Lcmpt_fail

    add     x22, sp, #544
    ldrb    w0, [x22, #SBATCH_PARENT_HASH]
    cmp     w0, #0xab
    b.ne    .Lcmpt_fail
    ldrb    w0, [x22, #SBATCH_EPOCH_HASH]
    cmp     w0, #0xcd
    b.ne    .Lcmpt_fail
    ldr     x0, [x22, #SBATCH_EPOCH_NUM]
    cmp     x0, #777
    b.ne    .Lcmpt_fail
    ldr     x0, [x22, #SBATCH_TIMESTAMP]
    movz    x1, #0x5678
    movk    x1, #0x1234, lsl #16
    cmp     x0, x1
    b.ne    .Lcmpt_fail
    ldr     x0, [x22, #SBATCH_TXS_LEN]
    cmp     x0, #13
    b.ne    .Lcmpt_fail

    mov     x0, #0
    b       .Lcmpt_end
.Lcmpt_fail:
    mov     x0, #1
.Lcmpt_end:
    add     sp, sp, #1024
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_batcher_composer_single_batch
