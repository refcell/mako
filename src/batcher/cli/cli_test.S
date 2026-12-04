/* Unit, negative-validation, and seeded PRNG fuzz tests for src/batcher/cli/cli.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "cli.inc"

SECTION_RODATA
/* Positive canonical argv fixtures (matching base/base cli.rs tests). */
L_t_l1:        .ascii "--l1-rpc-url=http://127.0.0.1:18545"
L_t_l1_alias:  .ascii "--l1=http://localhost:8545"
L_t_ws:        .ascii "--l1-ws-url=ws://127.0.0.1:18546"
L_t_seq1:      .ascii "--sequencer-urls=http://127.0.0.1:19545"
L_t_seq3:      .ascii "--sequencer-urls=http://a:1,http://b:2,http://c:3"
L_t_poll:      .ascii "--poll-interval=2"
L_t_net:       .ascii "--network-timeout=15"
L_t_dur:       .ascii "--max-channel-duration=20"
L_t_margin:    .ascii "--sub-safety-margin=3"
L_t_comp:      .ascii "--compressed-size-target=95000"
L_t_blobs:     .ascii "--max-blobs-per-tx=4"
L_t_brotli:    .ascii "--brotli-quality=6"
L_t_da_cd:     .ascii "--data-availability-type=calldata"
L_t_da_blb:    .ascii "--data-availability-type=blobs"
L_t_max_cd:    .ascii "--max-calldata-size-bytes=60001"
L_t_pend:      .ascii "--max-pending-transactions=3"
L_t_conf:      .ascii "--num-confirmations=2"
L_t_resub:     .ascii "--resubmission-timeout=60"
L_t_ret:       .ascii "--publish-max-retries=7"
L_t_tip:       .ascii "--min-tip-cap=0.05"
L_t_bf:        .ascii "--min-basefee=0.25"
L_t_blo:       .ascii "--max-priority-fee-per-gas-per-blob-lower-bound=0.01"
L_t_bhi:       .ascii "--max-priority-fee-per-gas-per-blob-upper-bound=12.5"
L_t_dec:       .ascii "--max-priority-fee-per-gas-per-blob-decay-percent=85"
L_t_ts:        .ascii "--throttle-start-threshold=500000"
L_t_tf:        .ascii "--throttle-full-threshold=1500000"
L_t_tbh:       .ascii "--throttle-block-size-upper-limit=120000"
L_t_tbl:       .ascii "--throttle-block-size-lower-limit=10000"
L_t_tth:       .ascii "--throttle-tx-size-upper-limit=100000"
L_t_ttl:       .ascii "--throttle-tx-size-lower-limit=5000"
L_t_tstrat:    .ascii "--throttle-strategy=linear"
L_t_nothr:     .ascii "--no-throttle"
L_t_noforce:   .ascii "--no-force-blobs-when-throttling"
L_t_recent:    .ascii "--check-recent-txs-depth=32"
L_t_wns:       .ascii "--wait-node-sync"
L_t_wnsto:     .ascii "--wait-node-sync-timeout=300"
L_t_adm_addr:  .ascii "--admin-addr=0.0.0.0"
L_t_adm_port:  .ascii "--admin-port=19560"
L_t_met_port:  .ascii "--metrics-port=9091"
L_t_stopped:   .ascii "--stopped"

/* Shadow batcher fixtures. */
L_t_sh_en:     .ascii "--shadow.enabled"
L_t_sh_inb:    .ascii "--shadow.inbox=0x11223344556677889900aabbccddeeff10203040"
L_t_sh_rol:    .ascii "--shadow.validator-rollup-rpc=http://val:9545"
L_t_sh_l2:     .ascii "--shadow.validator-l2-rpc=http://val:8545"

/* Negative test fixtures. */
L_t_bad_unk:   .ascii "--unknown-flag=1"
L_t_bad_bool:  .ascii "--stopped=true"
L_t_bad_csv:   .ascii "--sequencer-urls=http://a:1,,http://b:2"
L_t_bad_gwei1: .ascii "."
L_t_bad_gwei2: .ascii "1.1234567890"
L_t_bad_gwei3: .ascii "999999999999"
L_t_gwei_ok1:  .ascii "0.01"
L_t_gwei_ok2:  .ascii "0.123456789"
L_t_gwei_ok3:  .ascii "10"
L_t_bad_port:  .ascii "--admin-port=0"
L_t_bad_cd0:   .ascii "--max-calldata-size-bytes=10"

SECTION_BSS
    .p2align 4
L_bcli_buf:    .skip BCLI_SIZE
L_bcli_ptrs:   .skip (64 * 8)
L_bcli_lens:   .skip (64 * 8)
L_bcli_farg:   .skip 64
L_bcli_prng:   .skip 32

.macro PUSH_ARG idx, label, len
    ADR_PAGE(x0, \label)
    ADD_PAGEOFF(x0, \label)
    mov     x1, #\len
    str     x0, [x20, #(\idx * 8)]
    str     x1, [x21, #(\idx * 8)]
.endm

/* Helper: run mako_bcli_parse_argv(L_bcli_ptrs, L_bcli_lens, argc, L_bcli_buf). */
    .text
    .p2align 2
L_bcli_run_argv:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x0
    mov     x0, x20
    mov     x1, x21
    mov     x3, x19
    bl      SYM(mako_bcli_parse_argv)
    ldp     x29, x30, [sp], #16
    ret

/* i64 mako_test_batcher_cli_parser(void) -> 0 on PASS. */
FN_BEGIN mako_test_batcher_cli_parser
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64] = gwei scratch */
    ADR_PAGE(x19, L_bcli_buf)
    ADD_PAGEOFF(x19, L_bcli_buf)
    ADR_PAGE(x20, L_bcli_ptrs)
    ADD_PAGEOFF(x20, L_bcli_ptrs)
    ADR_PAGE(x21, L_bcli_lens)
    ADD_PAGEOFF(x21, L_bcli_lens)

    /* 1. Direct gwei parser checks (valid + invalid). */
    ADR_PAGE(x0, L_t_gwei_ok1)
    ADD_PAGEOFF(x0, L_t_gwei_ok1)
    mov     x1, #4
    add     x2, sp, #64
    bl      SYM(mako_bcli_parse_gwei)
    cbnz    x0, .Ltb_fail
    ldr     x0, [sp, #64]
    movz    x1, #0x9680
    movk    x1, #0x0098, lsl #16        /* 10_000_000 */
    cmp     x0, x1
    b.ne    .Ltb_fail

    ADR_PAGE(x0, L_t_gwei_ok2)
    ADD_PAGEOFF(x0, L_t_gwei_ok2)
    mov     x1, #11
    add     x2, sp, #64
    bl      SYM(mako_bcli_parse_gwei)
    cbnz    x0, .Ltb_fail
    ldr     x0, [sp, #64]
    movz    x1, #0xCD15                 /* 123_456_789 = 0x075BCD15 */
    movk    x1, #0x075B, lsl #16
    cmp     x0, x1
    b.ne    .Ltb_fail

    ADR_PAGE(x0, L_t_gwei_ok3)
    ADD_PAGEOFF(x0, L_t_gwei_ok3)
    mov     x1, #2
    add     x2, sp, #64
    bl      SYM(mako_bcli_parse_gwei)
    cbnz    x0, .Ltb_fail
    ldr     x0, [sp, #64]
    movz    x1, #0xE400
    movk    x1, #0x540B, lsl #16
    movk    x1, #0x0002, lsl #32        /* 10_000_000_000 */
    cmp     x0, x1
    b.ne    .Ltb_fail

    /* Reject ".", >9 frac digits, >max_int. */
    ADR_PAGE(x0, L_t_bad_gwei1)
    ADD_PAGEOFF(x0, L_t_bad_gwei1)
    mov     x1, #1
    add     x2, sp, #64
    bl      SYM(mako_bcli_parse_gwei)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    ADR_PAGE(x0, L_t_bad_gwei2)
    ADD_PAGEOFF(x0, L_t_bad_gwei2)
    mov     x1, #12
    add     x2, sp, #64
    bl      SYM(mako_bcli_parse_gwei)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    ADR_PAGE(x0, L_t_bad_gwei3)
    ADD_PAGEOFF(x0, L_t_bad_gwei3)
    mov     x1, #12
    add     x2, sp, #64
    bl      SYM(mako_bcli_parse_gwei)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    /* 2. Missing required flags rejected. */
    PUSH_ARG 0, L_t_l1, 35
    mov     x0, #1
    bl      L_bcli_run_argv
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    /* 3. Full canonical batcher CLI argv (32 flags including multi-sequencer & calldata). */
    PUSH_ARG 0,  L_t_l1, 35
    PUSH_ARG 1,  L_t_ws, 32
    PUSH_ARG 2,  L_t_seq3, 49
    PUSH_ARG 3,  L_t_poll, 17
    PUSH_ARG 4,  L_t_net, 20
    PUSH_ARG 5,  L_t_dur, 25
    PUSH_ARG 6,  L_t_margin, 21
    PUSH_ARG 7,  L_t_comp, 30
    PUSH_ARG 8,  L_t_blobs, 20
    PUSH_ARG 9,  L_t_brotli, 18
    PUSH_ARG 10, L_t_da_cd, 33
    PUSH_ARG 11, L_t_max_cd, 31
    PUSH_ARG 12, L_t_pend, 28
    PUSH_ARG 13, L_t_conf, 21
    PUSH_ARG 14, L_t_resub, 25
    PUSH_ARG 15, L_t_ret, 23
    PUSH_ARG 16, L_t_tip, 18
    PUSH_ARG 17, L_t_bf, 18
    PUSH_ARG 18, L_t_blo, 52
    PUSH_ARG 19, L_t_bhi, 52
    PUSH_ARG 20, L_t_dec, 52
    PUSH_ARG 21, L_t_ts, 33
    PUSH_ARG 22, L_t_tf, 33
    PUSH_ARG 23, L_t_tbh, 40
    PUSH_ARG 24, L_t_tbl, 39
    PUSH_ARG 25, L_t_tth, 37
    PUSH_ARG 26, L_t_ttl, 35
    PUSH_ARG 27, L_t_tstrat, 26
    PUSH_ARG 28, L_t_recent, 27
    PUSH_ARG 29, L_t_wns, 16
    PUSH_ARG 30, L_t_wnsto, 28
    PUSH_ARG 31, L_t_adm_addr, 20
    PUSH_ARG 32, L_t_adm_port, 18
    PUSH_ARG 33, L_t_met_port, 19
    PUSH_ARG 34, L_t_stopped, 9
    PUSH_ARG 35, L_t_noforce, 32
    mov     x0, #36
    bl      L_bcli_run_argv
    cbnz    x0, .Ltb_fail

    /* Verify parsed fields. */
    ldr     x0, [x19, #BCFG_SEQUENCER_COUNT]
    cmp     x0, #3
    b.ne    .Ltb_fail
    ldr     x0, [x19, #BCFG_MAX_FRAME_SIZE]
    movz    x1, #60000                  /* 60001 - 1 for calldata derivation byte */
    cmp     x0, x1
    b.ne    .Ltb_fail
    ldr     x0, [x19, #BCFG_POLL_INTERVAL_MS]
    movz    x1, #2000
    cmp     x0, x1
    b.ne    .Ltb_fail
    ldr     x0, [x19, #BCFG_BROTLI_LEVEL]
    cmp     x0, #6
    b.ne    .Ltb_fail
    ldr     x0, [x19, #BCFG_DA_TYPE]
    cmp     x0, #1
    b.ne    .Ltb_fail
    ldr     x0, [x19, #(BCFG_THROTTLE_CFG + THR_STRATEGY)]
    cmp     x0, #THR_STRAT_LINEAR
    b.ne    .Ltb_fail
    ldr     x0, [x19, #BCLI_ADMIN_PORT]
    movz    x1, #19560
    cmp     x0, x1
    b.ne    .Ltb_fail
    ldr     x0, [x19, #BCFG_FLAGS]
    /* Expect HAS_SIGNER|METRICS|THROTTLE|ADMIN_ADDR|STOPPED|WAIT_SYNC (no FORCE_BLOBS). */
    tst     x0, #BCFG_FLAG_STOPPED
    b.eq    .Ltb_fail
    tst     x0, #BCFG_FLAG_FORCE_BLOBS
    b.ne    .Ltb_fail
    tst     x0, #BCFG_FLAG_ADMIN_ADDR
    b.eq    .Ltb_fail

    /* 4. Shadow batcher requires all 4 shadow flags + --no-throttle. */
    PUSH_ARG 0, L_t_l1_alias, 26
    PUSH_ARG 1, L_t_seq1, 39
    PUSH_ARG 2, L_t_sh_en, 16
    PUSH_ARG 3, L_t_sh_inb, 57
    PUSH_ARG 4, L_t_sh_rol, 45
    PUSH_ARG 5, L_t_sh_l2, 41
    /* Missing --no-throttle must fail mako_bcfg_validate. */
    mov     x0, #6
    bl      L_bcli_run_argv
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    /* Adding --no-throttle succeeds and decodes shadow inbox byte 0 = 0x11, byte 19 = 0x40. */
    PUSH_ARG 6, L_t_nothr, 13
    mov     x0, #7
    bl      L_bcli_run_argv
    cbnz    x0, .Ltb_fail
    ldrb    w0, [x19, #BCFG_SHADOW_INBOX]
    cmp     w0, #0x11
    b.ne    .Ltb_fail
    ldrb    w0, [x19, #(BCFG_SHADOW_INBOX + 19)]
    cmp     w0, #0x40
    b.ne    .Ltb_fail

    /* Partial shadow flags (only --shadow.enabled) must fail. */
    PUSH_ARG 0, L_t_l1_alias, 26
    PUSH_ARG 1, L_t_seq1, 39
    PUSH_ARG 2, L_t_sh_en, 16
    PUSH_ARG 3, L_t_nothr, 13
    mov     x0, #4
    bl      L_bcli_run_argv
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    /* 5. Negative flag cases: unknown flag, bool=val, empty CSV item, admin-port=0, tiny cd. */
    PUSH_ARG 0, L_t_l1, 35
    PUSH_ARG 1, L_t_seq1, 39
    PUSH_ARG 2, L_t_bad_unk, 16
    mov     x0, #3
    bl      L_bcli_run_argv
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    PUSH_ARG 2, L_t_bad_bool, 14
    mov     x0, #3
    bl      L_bcli_run_argv
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    PUSH_ARG 1, L_t_bad_csv, 39
    mov     x0, #2
    bl      L_bcli_run_argv
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    PUSH_ARG 1, L_t_seq1, 39
    PUSH_ARG 2, L_t_bad_port, 14
    mov     x0, #3
    bl      L_bcli_run_argv
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    /* --max-calldata-size-bytes=10 with calldata -> max_frame=9 < 24 -> INVALID,
     * but ignored (no-op) when --data-availability-type=blobs! */
    PUSH_ARG 2, L_t_da_cd, 33
    PUSH_ARG 3, L_t_bad_cd0, 28
    mov     x0, #4
    bl      L_bcli_run_argv
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail

    PUSH_ARG 2, L_t_da_blb, 30
    mov     x0, #4
    bl      L_bcli_run_argv
    cbnz    x0, .Ltb_fail

    /* 6. Seeded PRNG fuzz (128 rounds) over gwei parser & random argv strings (never crashes). */
    ADR_PAGE(x1, L_bcli_prng)
    ADD_PAGEOFF(x1, L_bcli_prng)
    movz    x0, #0xBEEF
    movk    x0, #0xBC11, lsl #16
    stp     x0, x0, [x1, #0]
    stp     x0, x0, [x1, #16]
    ADR_PAGE(x23, L_bcli_farg)
    ADD_PAGEOFF(x23, L_bcli_farg)
    mov     x24, #0
.Ltb_fuzz:
    cmp     x24, #128
    b.hs    .Ltb_pass
    /* Generate 1..16 pseudo-random ASCII chars from [0-9.,-=a-z]. */
    ADR_PAGE(x0, L_bcli_prng)
    ADD_PAGEOFF(x0, L_bcli_prng)
    bl      SYM(mako_prng_next)
    mov     x22, x0
    and     x1, x0, #15
    add     x1, x1, #1                  /* flen in 1..16 */
    mov     x2, #0
.Ltb_fgen:
    cmp     x2, x1
    b.hs    .Ltb_fcall
    lsr     x3, x22, #4
    eor     x3, x3, x2
    and     x3, x3, #15
    add     x3, x3, #44                 /* ASCII ','..'?' (',', '-', '.', '0'-'9', '=') */
    strb    w3, [x23, x2]
    add     x2, x2, #1
    b       .Ltb_fgen
.Ltb_fcall:
    mov     x0, x23
    add     x2, sp, #64
    bl      SYM(mako_bcli_parse_gwei)
    /* Must return MAKO_OK or MAKO_ERR_INVALID. */
    cbz     x0, .Ltb_fcsv
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail
.Ltb_fcsv:
    mov     x0, x23
    and     x1, x22, #15
    add     x1, x1, #1
    bl      SYM(mako_bcli_count_csv)
    cmp     x0, #MAKO_ERR_INVALID
    b.eq    .Ltb_farg_test
    cmp     x0, #1
    b.lt    .Ltb_fail
    cmp     x0, #BCFG_MAX_SEQUENCERS
    b.gt    .Ltb_fail
.Ltb_farg_test:
    mov     x0, x23
    and     x1, x22, #15
    add     x1, x1, #1
    mov     x2, x19
    bl      SYM(mako_bcli_parse_arg)
    cbz     x0, .Ltb_fnext
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltb_fail
.Ltb_fnext:
    add     x24, x24, #1
    b       .Ltb_fuzz

.Ltb_pass:
    mov     x0, #0
    b       .Ltb_ret
.Ltb_fail:
    mov     x0, #1
.Ltb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_batcher_cli_parser
