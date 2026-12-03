/* Unit, Prometheus exposition, config cross-field, and PRNG fuzz tests for
 * src/batcher/metrics/{metrics,config}.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "metrics.inc"

SECTION_RODATA
L_mt_chk_open:  .ascii "batcher_channel_opened_total 1\n"
.equ L_mt_chk_open_len, . - L_mt_chk_open
L_mt_chk_cls:   .ascii "batcher_channel_closed_total{reason=\"soft_target\"} 1\n"
.equ L_mt_chk_cls_len, . - L_mt_chk_cls
L_mt_chk_rst:   .ascii "batcher_pipeline_reset_total{reason=\"admin_stop\"} 1\n"
.equ L_mt_chk_rst_len, . - L_mt_chk_rst
L_mt_chk_sub:   .ascii "batcher_submission_total{outcome=\"submitted\"} 2\n"
.equ L_mt_chk_sub_len, . - L_mt_chk_sub
L_mt_chk_da:    .ascii "batcher_da_bytes_submitted_total{da_type=\"blob\"} 100000\n"
.equ L_mt_chk_da_len, . - L_mt_chk_da
L_mt_chk_bkt:   .ascii "batcher_blobs_per_tx_bucket{le=\"1\"} 1\n"
.equ L_mt_chk_bkt_len, . - L_mt_chk_bkt
L_mt_chk_bal:   .ascii "batcher_balance 12345\n"
.equ L_mt_chk_bal_len, . - L_mt_chk_bal
L_mt_chk_baln:  .ascii "batcher_balance"
.equ L_mt_chk_baln_len, . - L_mt_chk_baln
L_mt_inbox_a:   .byte 0x5a,0x5a,0x5a,0x5a,0x5a,0x5a,0x5a,0x5a
                .byte 0x5a,0x5a,0x5a,0x5a,0x5a,0x5a,0x5a,0x5a
                .byte 0x5a,0x5a,0x5a,0x5a
L_mt_inbox_b:   .byte 0x5a,0x5a,0x5a,0x5a,0x5a,0x5a,0x5a,0x5a
                .byte 0x5a,0x5a,0x5a,0x5a,0x5a,0x5a,0x5a,0x5a
                .byte 0x5a,0x5a,0x5a,0x5b

/* Helper: u64 mt_contains(const u8 *hay, u64 hlen, const u8 *ndl, u64 nlen) -> 1 or 0. */
.text
.balign 4
mt_contains:
    cmp     x3, x1
    b.hi    .Lmtc_no
    sub     x4, x1, x3                  /* max_i = hlen - nlen */
    mov     x5, #0                      /* i = 0 */
.Lmtc_outer:
    cmp     x5, x4
    b.hi    .Lmtc_no
    mov     x6, #0                      /* j = 0 */
.Lmtc_inner:
    cmp     x6, x3
    b.hs    .Lmtc_yes
    add     x7, x5, x6
    ldrb    w8, [x0, x7]
    ldrb    w9, [x2, x6]
    cmp     w8, w9
    b.ne    .Lmtc_next
    add     x6, x6, #1
    b       .Lmtc_inner
.Lmtc_next:
    add     x5, x5, #1
    b       .Lmtc_outer
.Lmtc_yes:
    mov     x0, #1
    ret
.Lmtc_no:
    mov     x0, #0
    ret

/* i64 mako_test_batcher_metrics_and_config(void) -> 0 on pass, nonzero error code on fail. */
FN_BEGIN mako_test_batcher_metrics_and_config
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Stack arena: 9600 bytes (16-byte aligned):
     *   [0..1023]    BatcherMetrics (1024B)
     *   [1024..1279] BatcherConfig  (256B)
     *   [1280..1295] out_len (8B) + prng (8B)
     *   [1296..9487] prom_buf (8192B) */
    sub     sp, sp, #4096
    sub     sp, sp, #4096
    sub     sp, sp, #1408
    mov     x19, sp                     /* m */
    add     x20, sp, #1024              /* cfg */
    add     x21, sp, #1280              /* out_len / prng */
    add     x22, sp, #1296              /* prom_buf */

    /* --- Part 1: BatcherMetrics init, recording & Prometheus exposition --- */
    mov     x0, x19
    bl      SYM(mako_bmet_init)
    cbnz    x0, .Lfail_1

    mov     x0, x19
    bl      SYM(mako_bmet_record_channel_opened)
    cmp     x0, #1
    b.ne    .Lfail_2

    /* Channel closed: valid soft_target + invalid reason 5. */
    mov     x0, x19
    mov     x1, #BMET_REASON_SOFT_TARGET
    movz    x2, #4200                   /* 0.42 compression ratio */
    mov     x3, #12                     /* 12 L1 blocks */
    mov     x4, #250                    /* 250 L2 blocks */
    bl      SYM(mako_bmet_record_channel_closed)
    cbnz    x0, .Lfail_3
    mov     x0, x19
    mov     x1, #BMET_REASON_COUNT
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_bmet_record_channel_closed)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_4

    /* Pipeline reset: admin_stop + invalid 6. */
    mov     x0, x19
    mov     x1, #BMET_RESET_ADMIN_STOP
    bl      SYM(mako_bmet_record_reset)
    cbnz    x0, .Lfail_5
    mov     x0, x19
    mov     x1, #BMET_RESET_COUNT
    bl      SYM(mako_bmet_record_reset)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_6

    /* Submissions: 1 blob submitted (100000B, 1 blob, 7700bps) + 1 calldata (5000B)
     * + 1 confirmed + invalid outcome/da_type. */
    mov     x0, x19
    mov     x1, #BMET_OUTCOME_SUBMITTED
    mov     x2, #BMET_DA_BLOB
    movz    x3, #(100000 & 0xFFFF)
    movk    x3, #(100000 >> 16), lsl #16
    mov     x4, #1
    movz    x5, #7700
    bl      SYM(mako_bmet_record_submission)
    cbnz    x0, .Lfail_7
    mov     x0, x19
    mov     x1, #BMET_OUTCOME_SUBMITTED
    mov     x2, #BMET_DA_CALLDATA
    movz    x3, #5000
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_bmet_record_submission)
    cbnz    x0, .Lfail_8
    mov     x0, x19
    mov     x1, #BMET_OUTCOME_CONFIRMED
    mov     x2, #BMET_DA_BLOB
    movz    x3, #9999                   /* must NOT add to da_bytes on CONFIRMED */
    mov     x4, #3
    movz    x5, #5000
    bl      SYM(mako_bmet_record_submission)
    cbnz    x0, .Lfail_9
    /* Verify blob_used_bytes == 100000 (not 109999). */
    ldr     x0, [x19, #BMET_BLOB_USED_B]
    movz    x1, #(100000 & 0xFFFF)
    movk    x1, #(100000 >> 16), lsl #16
    cmp     x0, x1
    b.ne    .Lfail_10
    /* Invalid outcome & da_type rejected. */
    mov     x0, x19
    mov     x1, #3
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_bmet_record_submission)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_11
    mov     x0, x19
    mov     x1, #0
    mov     x2, #2
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_bmet_record_submission)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_12

    /* Channel IO & gauges (balance NOT yet set -> must be omitted from Prometheus output!). */
    mov     x0, x19
    movz    x1, #20000
    movz    x2, #8400
    mov     x3, #1
    mov     x4, #0
    bl      SYM(mako_bmet_record_channel_io)
    mov     x0, x19
    mov     x1, #7
    mov     x2, #42
    mov     x3, #2
    mov     x4, #99                     /* normalized to 1 */
    bl      SYM(mako_bmet_set_gauges)
    ldr     x0, [x19, #BMET_L1_WS_ACTIVE]
    cmp     x0, #1
    b.ne    .Lfail_13

    /* Export into too-small buffer -> MAKO_ERR_BOUNDS. */
    mov     x0, x19
    mov     x1, x22
    mov     x2, #32
    mov     x3, x21
    bl      SYM(mako_bmet_export_prom)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lfail_14

    /* Export into 8192B buffer BEFORE balance set -> batcher_balance MUST be absent. */
    mov     x0, x19
    mov     x1, x22
    movz    x2, #8192
    mov     x3, x21
    bl      SYM(mako_bmet_export_prom)
    cbnz    x0, .Lfail_15
    ldr     x23, [x21]
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_mt_chk_baln)
    ADD_PAGEOFF(x2, L_mt_chk_baln)
    mov     x3, #L_mt_chk_baln_len
    bl      mt_contains
    cbnz    x0, .Lfail_16

    /* Set balance & re-export -> verify all key Prometheus lines! */
    mov     x0, x19
    movz    x1, #12345
    bl      SYM(mako_bmet_set_balance)
    mov     x0, x19
    mov     x1, x22
    movz    x2, #8192
    mov     x3, x21
    bl      SYM(mako_bmet_export_prom)
    cbnz    x0, .Lfail_17
    ldr     x23, [x21]
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_mt_chk_open)
    ADD_PAGEOFF(x2, L_mt_chk_open)
    mov     x3, #L_mt_chk_open_len
    bl      mt_contains
    cbz     x0, .Lfail_18
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_mt_chk_cls)
    ADD_PAGEOFF(x2, L_mt_chk_cls)
    mov     x3, #L_mt_chk_cls_len
    bl      mt_contains
    cbz     x0, .Lfail_19
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_mt_chk_rst)
    ADD_PAGEOFF(x2, L_mt_chk_rst)
    mov     x3, #L_mt_chk_rst_len
    bl      mt_contains
    cbz     x0, .Lfail_20
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_mt_chk_sub)
    ADD_PAGEOFF(x2, L_mt_chk_sub)
    mov     x3, #L_mt_chk_sub_len
    bl      mt_contains
    cbz     x0, .Lfail_21
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_mt_chk_da)
    ADD_PAGEOFF(x2, L_mt_chk_da)
    mov     x3, #L_mt_chk_da_len
    bl      mt_contains
    cbz     x0, .Lfail_22
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_mt_chk_bkt)
    ADD_PAGEOFF(x2, L_mt_chk_bkt)
    mov     x3, #L_mt_chk_bkt_len
    bl      mt_contains
    cbz     x0, .Lfail_23
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_mt_chk_bal)
    ADD_PAGEOFF(x2, L_mt_chk_bal)
    mov     x3, #L_mt_chk_bal_len
    bl      mt_contains
    cbz     x0, .Lfail_24

    /* --- Part 2: BatcherConfig defaults & cross-field validation --- */
    mov     x0, x20
    bl      SYM(mako_bcfg_default)
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cbnz    x0, .Lfail_25

    /* Rollup validation: fjord=1, pre=50, post=50 -> eff_dur=21 < 50 -> OK. */
    mov     x0, x20
    mov     x1, #1
    mov     x2, #50
    mov     x3, #50
    bl      SYM(mako_bcfg_validate_rollup)
    cbnz    x0, .Lfail_26
    /* fjord=0 rejected. */
    mov     x0, x20
    mov     x1, #0
    mov     x2, #50
    mov     x3, #50
    bl      SYM(mako_bcfg_validate_rollup)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_27
    /* pre=0, post=21 -> eff_dur=21 >= 21 rejected; pre=50, post=22 -> 21 < 22 OK. */
    mov     x0, x20
    mov     x1, #1
    mov     x2, #0
    mov     x3, #21
    bl      SYM(mako_bcfg_validate_rollup)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_28
    mov     x0, x20
    mov     x1, #1
    mov     x2, #50
    mov     x3, #22
    bl      SYM(mako_bcfg_validate_rollup)
    cbnz    x0, .Lfail_29

    /* Safety margin >= max_channel_dur rejected. */
    mov     x0, #25
    str     x0, [x20, #BCFG_SUB_SAFETY_MARGIN]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_30
    mov     x0, #4
    str     x0, [x20, #BCFG_SUB_SAFETY_MARGIN]

    /* Frame size bounds [24, 130043]. */
    mov     x0, #23
    str     x0, [x20, #BCFG_MAX_FRAME_SIZE]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_31
    movz    x0, #(130044 & 0xFFFF)
    movk    x0, #(130044 >> 16), lsl #16
    str     x0, [x20, #BCFG_MAX_FRAME_SIZE]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_32
    movz    x0, #(BCFG_MAX_BLOB_FRAME & 0xFFFF)
    movk    x0, #(BCFG_MAX_BLOB_FRAME >> 16), lsl #16
    str     x0, [x20, #BCFG_MAX_FRAME_SIZE]

    /* Shadow partial flags rejected; shadow+throttle rejected; shadow-no-throttle accepted! */
    mov     x0, #(BCFG_FLAG_HAS_SIGNER | BCFG_FLAG_SHADOW)
    str     x0, [x20, #BCFG_FLAGS]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_33
    mov     x0, #(BCFG_FLAG_HAS_SIGNER | BCFG_SHADOW_ALL_MASK | BCFG_FLAG_THROTTLE)
    str     x0, [x20, #BCFG_FLAGS]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_34
    mov     x0, #(BCFG_FLAG_HAS_SIGNER | BCFG_SHADOW_ALL_MASK)
    str     x0, [x20, #BCFG_FLAGS]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cbnz    x0, .Lfail_35

    /* Shadow inbox validation: exact 20B match vs 1-bit flip at byte 19. */
    ADR_PAGE(x1, L_mt_inbox_a)
    ADD_PAGEOFF(x1, L_mt_inbox_a)
    ldr     x2, [x1, #0]
    ldr     x3, [x1, #8]
    ldr     w4, [x1, #16]
    str     x2, [x20, #(BCFG_SHADOW_INBOX + 0)]
    str     x3, [x20, #(BCFG_SHADOW_INBOX + 8)]
    str     w4, [x20, #(BCFG_SHADOW_INBOX + 16)]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate_shadow_inbox)
    cbnz    x0, .Lfail_36
    mov     x0, x20
    ADR_PAGE(x1, L_mt_inbox_b)
    ADD_PAGEOFF(x1, L_mt_inbox_b)
    bl      SYM(mako_bcfg_validate_shadow_inbox)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_37

    /* --stopped requires --admin-port; check_recent_txs_depth > 0 requires wait_node_sync. */
    mov     x0, x20
    bl      SYM(mako_bcfg_default)
    mov     x0, #(BCFG_FLAG_HAS_SIGNER | BCFG_FLAG_STOPPED)
    str     x0, [x20, #BCFG_FLAGS]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_38
    mov     x0, #(BCFG_FLAG_HAS_SIGNER | BCFG_FLAG_STOPPED | BCFG_FLAG_ADMIN_ADDR)
    str     x0, [x20, #BCFG_FLAGS]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cbnz    x0, .Lfail_39
    mov     x0, #16
    str     x0, [x20, #BCFG_CHECK_RECENT_DEPTH]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_40
    mov     x0, #(BCFG_FLAG_HAS_SIGNER | BCFG_FLAG_WAIT_SYNC)
    str     x0, [x20, #BCFG_FLAGS]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cbnz    x0, .Lfail_41
    mov     x0, #129
    str     x0, [x20, #BCFG_CHECK_RECENT_DEPTH]
    mov     x0, x20
    bl      SYM(mako_bcfg_validate)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail_42

    /* --- Part 3: 128-round PRNG monotonicity fuzz --- */
    movz    x0, #0xBEEF
    movk    x0, #0xCAFE, lsl #16
    str     x0, [x21, #8]               /* prng state */
    mov     x23, #0                     /* round = 0 */
    mov     x24, #0                     /* prev ch_opened */
    mov     x0, x19
    bl      SYM(mako_bmet_init)
.Lmt_fuzz:
    cmp     x23, #128
    b.hs    .Lmt_pass
    add     x0, x21, #8
    bl      SYM(mako_prng_next)
    mov     x2, x0                      /* r */
    mov     x0, x19
    bl      SYM(mako_bmet_record_channel_opened)
    cmp     x0, x24
    b.lo    .Lfail_43                   /* counter must be monotonic */
    mov     x24, x0
    /* Record random closed/reset/submission using masked valid indices. */
    add     x0, x21, #8
    bl      SYM(mako_prng_next)
    mov     x1, x0
    and     x1, x1, #3                  /* reason in 0..3 (< 5) */
    lsr     x2, x0, #4
    and     x2, x2, #0x3FFF             /* comp_bps */
    lsr     x3, x0, #20
    and     x3, x3, #0x3F               /* dur_blocks */
    lsr     x4, x0, #28
    and     x4, x4, #0x7FF              /* l2_blocks */
    mov     x0, x19
    bl      SYM(mako_bmet_record_channel_closed)
    cbnz    x0, .Lfail_44
    add     x23, x23, #1
    b       .Lmt_fuzz

.Lmt_pass:
    /* Export fuzzed registry -> verify valid & non-empty! */
    mov     x0, x19
    mov     x1, x22
    movz    x2, #8192
    mov     x3, x21
    bl      SYM(mako_bmet_export_prom)
    cbnz    x0, .Lfail_45
    ldr     x0, [x21]
    cmp     x0, #1500
    b.lo    .Lfail_46
    mov     x0, #0
    b       .Lmt_done

.Lfail_1:  mov x0, #1
           b   .Lmt_done
.Lfail_2:  mov x0, #2
           b   .Lmt_done
.Lfail_3:  mov x0, #3
           b   .Lmt_done
.Lfail_4:  mov x0, #4
           b   .Lmt_done
.Lfail_5:  mov x0, #5
           b   .Lmt_done
.Lfail_6:  mov x0, #6
           b   .Lmt_done
.Lfail_7:  mov x0, #7
           b   .Lmt_done
.Lfail_8:  mov x0, #8
           b   .Lmt_done
.Lfail_9:  mov x0, #9
           b   .Lmt_done
.Lfail_10: mov x0, #10
           b   .Lmt_done
.Lfail_11: mov x0, #11
           b   .Lmt_done
.Lfail_12: mov x0, #12
           b   .Lmt_done
.Lfail_13: mov x0, #13
           b   .Lmt_done
.Lfail_14: mov x0, #14
           b   .Lmt_done
.Lfail_15: mov x0, #15
           b   .Lmt_done
.Lfail_16: mov x0, #16
           b   .Lmt_done
.Lfail_17: mov x0, #17
           b   .Lmt_done
.Lfail_18: mov x0, #18
           b   .Lmt_done
.Lfail_19: mov x0, #19
           b   .Lmt_done
.Lfail_20: mov x0, #20
           b   .Lmt_done
.Lfail_21: mov x0, #21
           b   .Lmt_done
.Lfail_22: mov x0, #22
           b   .Lmt_done
.Lfail_23: mov x0, #23
           b   .Lmt_done
.Lfail_24: mov x0, #24
           b   .Lmt_done
.Lfail_25: mov x0, #25
           b   .Lmt_done
.Lfail_26: mov x0, #26
           b   .Lmt_done
.Lfail_27: mov x0, #27
           b   .Lmt_done
.Lfail_28: mov x0, #28
           b   .Lmt_done
.Lfail_29: mov x0, #29
           b   .Lmt_done
.Lfail_30: mov x0, #30
           b   .Lmt_done
.Lfail_31: mov x0, #31
           b   .Lmt_done
.Lfail_32: mov x0, #32
           b   .Lmt_done
.Lfail_33: mov x0, #33
           b   .Lmt_done
.Lfail_34: mov x0, #34
           b   .Lmt_done
.Lfail_35: mov x0, #35
           b   .Lmt_done
.Lfail_36: mov x0, #36
           b   .Lmt_done
.Lfail_37: mov x0, #37
           b   .Lmt_done
.Lfail_38: mov x0, #38
           b   .Lmt_done
.Lfail_39: mov x0, #39
           b   .Lmt_done
.Lfail_40: mov x0, #40
           b   .Lmt_done
.Lfail_41: mov x0, #41
           b   .Lmt_done
.Lfail_42: mov x0, #42
           b   .Lmt_done
.Lfail_43: mov x0, #43
           b   .Lmt_done
.Lfail_44: mov x0, #44
           b   .Lmt_done
.Lfail_45: mov x0, #45
           b   .Lmt_done
.Lfail_46: mov x0, #46

.Lmt_done:
    add     sp, sp, #1408
    add     sp, sp, #4096
    add     sp, sp, #4096
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_batcher_metrics_and_config
