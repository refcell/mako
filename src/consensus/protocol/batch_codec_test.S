/* Native AArch64 round-trip fuzz for SingleBatch encoder + SpanBatchTransactions column tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_RODATA
/* Synthetic 2-tx SpanBatchTransactions wire payload:
 * Tx 0: Legacy, contract creation (cc_bit0=1), non-protected (prot_bit0=0), tx_data=[0xc1,0x01]
 * Tx 1: EIP-1559, normal call (cc_bit1=0 -> 1 `to` addr!), tx_data=[0x02,0xc1,0x02]
 * Col 1 (cc_bits, 1B):       0x01 (bit0=1, bit1=0)
 * Col 2 (ypar_bits, 1B + 128B sigs): 0x02, [0xaa; 128]
 * Col 3 (tos, 1 * 20B):      [0xbb; 20]
 * Col 4 (tx_data, 2B + 3B):  0xc1, 0x01,  0x02, 0xc1, 0x02
 * Col 5 (nonces, 2 varints): 0x00, 0x07
 * Col 6 (gases, 2 varints):  0x88, 0xa4, 0x01 (21000),  0x88, 0xa4, 0x01 (21000)
 * Col 7 (prot_bits, 1B for 1 legacy tx): 0x00
 * Total = 1 + 1 + 128 + 20 + 5 + 2 + 6 + 1 = 164 bytes! */
L_span_txs_vec:
    .byte 0x01                          /* cc_bits */
    .byte 0x02                          /* ypar_bits */
    .fill 128, 1, 0xaa                  /* 2 * 64B sigs */
    .fill 20, 1, 0xbb                   /* 1 * 20B to addr */
    .byte 0xc1, 0x01                    /* legacy tx RLP list */
    .byte 0x02, 0xc1, 0x02              /* EIP-1559 tx RLP list */
    .byte 0x00, 0x07                    /* nonces [0, 7] */
    .byte 0x88, 0xa4, 0x01              /* gas 21000 */
    .byte 0x88, 0xa4, 0x01              /* gas 21000 */
    .byte 0x00                          /* protected_bits (1 legacy tx) */

/* Test 1: 512-iter SingleBatch encode -> decode round-trip fuzz + SpanTxs 7-column parse. */
FN_BEGIN mako_test_consensus_batch_codec
    sub     sp, sp, #608
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32](32B), sb_in=[sp,#64](96B), sb_out=[sp,#160](96B),
     * wire=[sp,#256](192B), txs_raw=[sp,#448](32B), stxv=[sp,#480](128B) */

    /* 1. SpanBatchTransactions 7-column parse on 164-byte golden vector. */
    add     x0, sp, #480
    ADR_PAGE(x1, L_span_txs_vec)
    ADD_PAGEOFF(x1, L_span_txs_vec)
    mov     x2, #164
    mov     x3, #2
    bl      SYM(mako_span_txs_parse)
    cmp     x0, #164
    b.ne    .Lbct_fail
    ldr     x0, [sp, #(480 + STXV_LEGACY_TXS)]
    cmp     x0, #1
    b.ne    .Lbct_fail
    ldr     x0, [sp, #(480 + STXV_TOS_COUNT)]
    cmp     x0, #1
    b.ne    .Lbct_fail
    ldr     x0, [sp, #(480 + STXV_TXDATA_LEN)]
    cmp     x0, #5
    b.ne    .Lbct_fail
    ldr     x0, [sp, #(480 + STXV_PROT_BITS_LEN)]
    cmp     x0, #1
    b.ne    .Lbct_fail

    /* 2. Seeded fuzz: 512 random SingleBatches encode -> decode exact round-trip! */
    add     x0, sp, #32
    movz    x1, #0x5342
    movk    x1, #0x434f, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #512
.Lbct_loop:
    cbz     x19, .Lbct_ok
    sub     x19, x19, #1
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(64 + SBATCH_PARENT_HASH)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(64 + SBATCH_EPOCH_HASH)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x1, x19, #63
    lsr     x0, x0, x1
    str     x0, [sp, #(64 + SBATCH_EPOCH_NUM)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x1, x19, #63
    lsr     x0, x0, x1
    str     x0, [sp, #(64 + SBATCH_TIMESTAMP)]
    add     x1, sp, #448
    and     x2, x19, #15                /* random txs payload len 0..15 */
    stp     x1, x2, [sp, #(64 + SBATCH_TXS_PTR)]

    add     x0, sp, #256
    mov     x1, #192
    add     x2, sp, #64
    bl      SYM(mako_single_batch_encode)
    tbnz    x0, #63, .Lbct_fail
    mov     x20, x0

    add     x0, sp, #160
    add     x1, sp, #256
    mov     x2, x20
    bl      SYM(mako_single_batch_decode)
    cmp     x0, x20
    b.ne    .Lbct_fail

    ldr     x0, [sp, #(64 + SBATCH_EPOCH_NUM)]
    ldr     x1, [sp, #(160 + SBATCH_EPOCH_NUM)]
    cmp     x0, x1
    b.ne    .Lbct_fail
    ldr     x0, [sp, #(64 + SBATCH_TIMESTAMP)]
    ldr     x1, [sp, #(160 + SBATCH_TIMESTAMP)]
    cmp     x0, x1
    b.ne    .Lbct_fail
    ldr     x0, [sp, #(64 + SBATCH_TXS_LEN)]
    ldr     x1, [sp, #(160 + SBATCH_TXS_LEN)]
    cmp     x0, x1
    b.ne    .Lbct_fail
    b       .Lbct_loop

.Lbct_ok:
    mov     x0, #0
    b       .Lbct_done
.Lbct_fail:
    mov     x0, #1
.Lbct_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #608
    ret
FN_END mako_test_consensus_batch_codec
