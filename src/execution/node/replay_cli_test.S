/* Tests & PRNG fuzzing for offline .mrp v1 bundle codec and mako replay CLI runtime.
 *
 * Tests (auto-discovered mako_test_*):
 *   1. mako_test_replay_cli_base_b1_fixture — verifies embedded Base Mainnet Block 1 .mrp
 *      golden commitments, mako_cli_run ["mako","replay"] logfmt output, and disk-read path.
 *   2. mako_test_replay_cli_tamper          — 10 malformed/tampered .mrp rejection vectors.
 *   3. mako_test_replay_cli_fuzz            — 64-iteration deterministic PRNG fuzzing.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "replay.inc"
#include "replay_cli.inc"
#include "runtime.inc"

.macro RCT_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

.macro RCT_SYM reg, sym
    ADR_PAGE(\reg, SYM(\sym))
    ADD_PAGEOFF(\reg, SYM(\sym))
.endm

SECTION_RODATA

L_rct_prog:      .asciz "mako"
L_rct_replay:    .asciz "replay"
L_rct_ddir:      .asciz "--datadir=b1.mrp"

L_rct_s_done:    .ascii "replay_checked"
L_rct_s_chain:   .ascii "chain_id=8453"
L_rct_s_block:   .ascii "block=1"
L_rct_s_txs:     .ascii "txs=3"
L_rct_s_gas:     .ascii "gas=63000"
L_rct_s_err0:    .ascii "err=0"

.p2align 3
L_rct_gold_pre_root:
    .byte 0x6e, 0xcc, 0x8c, 0x61, 0x0a, 0x66, 0x06, 0xf8
    .byte 0xbc, 0x9c, 0x81, 0xf5, 0x11, 0x0b, 0x56, 0x3f
    .byte 0x07, 0x1d, 0x25, 0x9f, 0x68, 0xa8, 0xc1, 0x0a
    .byte 0xec, 0xd3, 0x4d, 0xe0, 0x2a, 0x6f, 0x3e, 0x05

L_rct_gold_state_root:
    .byte 0x1f, 0xc0, 0x61, 0x02, 0x62, 0x86, 0xf4, 0x1e
    .byte 0xf5, 0x8d, 0x14, 0x4b, 0x47, 0x25, 0x03, 0x7d
    .byte 0x83, 0x09, 0xb3, 0x6a, 0xe6, 0x6d, 0x82, 0x93
    .byte 0xf7, 0x53, 0x40, 0x53, 0x18, 0xaf, 0x86, 0xaf

L_rct_gold_txs_root:
    .byte 0x81, 0x70, 0x5b, 0x69, 0xc6, 0x4c, 0x3e, 0xfa
    .byte 0xd0, 0x64, 0x2d, 0x7e, 0xf8, 0xec, 0xe6, 0x82
    .byte 0xb8, 0x96, 0x47, 0x0a, 0x99, 0x91, 0x09, 0x87
    .byte 0x95, 0x85, 0x52, 0x4e, 0xb2, 0x07, 0xda, 0x2f

L_rct_gold_rcpts_root:
    .byte 0x0c, 0xb3, 0x82, 0x34, 0xa5, 0xe0, 0x81, 0x76
    .byte 0xc1, 0xce, 0x7e, 0xab, 0xb5, 0xbf, 0xa1, 0x68
    .byte 0x06, 0x16, 0x7b, 0xc6, 0x30, 0x78, 0x28, 0x08
    .byte 0x08, 0x58, 0x7e, 0x24, 0x63, 0xbd, 0x67, 0x80

L_rct_gold_block_hash:
    .byte 0xa2, 0x92, 0x6c, 0xc8, 0x51, 0x2c, 0x73, 0x58
    .byte 0x58, 0xc8, 0x12, 0xaf, 0xf0, 0x7b, 0x19, 0xaf
    .byte 0x9d, 0x40, 0x9c, 0x33, 0x45, 0x9c, 0x8d, 0x46
    .byte 0xa8, 0x32, 0xc2, 0xe3, 0xbb, 0x23, 0x06, 0xf2

SECTION_BSS
.p2align 4
g_rct_io:        .skip IO_VT_SIZE
g_rct_log_buf:   .skip 4096
g_rct_log_len:   .skip 8
g_rct_clock:     .skip 8
g_rct_disk_hits: .skip 8
g_rct_argv:      .skip 32
g_rct_res:       .skip RRES_SIZE
g_rct_bnd:       .skip RBND_SIZE
g_rct_prng:      .skip PRNG_SIZE
g_rct_mut_mrp:   .skip 4096

    .text

/* Mock IoVtable callbacks for deterministic offline CLI testing. */
L_rct_mock_clock:
    RCT_ADDR x9, g_rct_clock
    ldr     x0, [x9]
    add     x10, x0, #1000
    str     x10, [x9]
    ret

L_rct_mock_write:
    /* x0=ctx, x1=buf, x2=len -> len */
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1
    mov     x20, x2
    RCT_ADDR x9, g_rct_log_len
    ldr     x10, [x9]
    mov     x11, #4096
    sub     x11, x11, x10
    cmp     x20, x11
    b.hi    .Lrmw_skip
    RCT_ADDR x0, g_rct_log_buf
    add     x0, x0, x10
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_bytes_copy)
    RCT_ADDR x9, g_rct_log_len
    ldr     x10, [x9]
    add     x10, x10, x20
    str     x10, [x9]
.Lrmw_skip:
    mov     x0, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

L_rct_mock_disk_read:
    /* x0=ctx, x1=path, x2=dst, x3=cap -> bytes_read */
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                         /* dst */
    RCT_SYM x9, mako_replay_fixture_base_b1_len
    ldr     x20, [x9]                       /* flen */
    cmp     x20, x3
    b.hi    .Lrmdr_oob
    RCT_ADDR x9, g_rct_disk_hits
    ldr     x10, [x9]
    add     x10, x10, #1
    str     x10, [x9]
    mov     x0, x19
    RCT_SYM x1, mako_replay_fixture_base_b1
    mov     x2, x20
    bl      SYM(mako_bytes_copy)
    mov     x0, x20
    b       .Lrmdr_ret
.Lrmdr_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lrmdr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: reset mock IO (x0 = enable_disk_read 0|1). */
L_rct_reset_io:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    RCT_ADDR x0, g_rct_io
    mov     x1, #IO_VT_SIZE
    bl      SYM(mako_bytes_zero)
    RCT_ADDR x9, g_rct_io
    RCT_ADDR x10, L_rct_mock_clock
    str     x10, [x9, #IO_VT_CLOCK_NS]
    RCT_ADDR x10, L_rct_mock_write
    str     x10, [x9, #IO_VT_WRITE]
    cbz     x19, .Lrri_no_disk
    RCT_ADDR x10, L_rct_mock_disk_read
    str     x10, [x9, #IO_VT_DISK_READ]
.Lrri_no_disk:
    RCT_ADDR x9, g_rct_log_len
    str     xzr, [x9]
    RCT_ADDR x9, g_rct_clock
    mov     x10, #5000
    str     x10, [x9]
    RCT_ADDR x9, g_rct_disk_hits
    str     xzr, [x9]
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: substring search in g_rct_log_buf[0..g_rct_log_len). x0=needle, x1=nlen -> 1|0. */
L_rct_log_contains:
    RCT_ADDR x9, g_rct_log_buf
    RCT_ADDR x10, g_rct_log_len
    ldr     x10, [x10]
    cmp     x1, x10
    b.hi    .Lrlc_no
    sub     x11, x10, x1                    /* max start */
    mov     x12, #0
.Lrlc_outer:
    cmp     x12, x11
    b.hi    .Lrlc_no
    mov     x13, #0
.Lrlc_inner:
    cmp     x13, x1
    b.hs    .Lrlc_yes
    add     x14, x12, x13
    ldrb    w15, [x9, x14]
    ldrb    w16, [x0, x13]
    cmp     w15, w16
    b.ne    .Lrlc_next
    add     x13, x13, #1
    b       .Lrlc_inner
.Lrlc_next:
    add     x12, x12, #1
    b       .Lrlc_outer
.Lrlc_yes:
    mov     x0, #1
    ret
.Lrlc_no:
    mov     x0, #0
    ret

/* Helper: copy embedded fixture into g_rct_mut_mrp -> returns fixture len. */
L_rct_copy_fixture:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    RCT_SYM x9, mako_replay_fixture_base_b1_len
    ldr     x19, [x9]
    RCT_ADDR x0, g_rct_mut_mrp
    RCT_SYM x1, mako_replay_fixture_base_b1
    mov     x2, x19
    bl      SYM(mako_bytes_copy)
    mov     x0, x19
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* ============================================================================
 * Test 1: Embedded Base Mainnet Block 1 .mrp golden commitments, CLI & disk-read.
 * ============================================================================ */
FN_BEGIN mako_test_replay_cli_base_b1_fixture
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Part A: direct mako_replay_run_mrp golden commitment verification */
    mov     x0, #0
    bl      L_rct_reset_io
    RCT_SYM x0, mako_replay_fixture_base_b1
    RCT_SYM x9, mako_replay_fixture_base_b1_len
    ldr     x1, [x9]
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    RCT_SYM x4, mako_replay_cli_arena
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbnz    x0, .Lt1_fail
    RCT_ADDR x19, g_rct_res
    ldr     x9, [x19, #RRES_ERR_CODE]
    cbnz    x9, .Lt1_fail
    ldr     x9, [x19, #RRES_BLOCK_NUM]
    cmp     x9, #1
    b.ne    .Lt1_fail
    ldr     x9, [x19, #RRES_TX_COUNT]
    cmp     x9, #3
    b.ne    .Lt1_fail
    ldr     x9, [x19, #RRES_GAS_USED]
    movz    x10, #63000
    cmp     x9, x10
    b.ne    .Lt1_fail
    ldr     x9, [x19, #RRES_DA_FOOTPRINT]
    movz    x10, #16000
    cmp     x9, x10
    b.ne    .Lt1_fail
    add     x0, x19, #RRES_PRE_ROOT
    RCT_ADDR x1, L_rct_gold_pre_root
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt1_fail
    add     x0, x19, #RRES_STATE_ROOT
    RCT_ADDR x1, L_rct_gold_state_root
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt1_fail
    RCT_SYM x0, mako_replay_cli_arena
    add     x0, x0, #(RCAR_BOUT + 112)
    RCT_ADDR x1, L_rct_gold_txs_root
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt1_fail
    add     x0, x19, #RRES_RCPTS_ROOT
    RCT_ADDR x1, L_rct_gold_rcpts_root
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt1_fail
    add     x0, x19, #RRES_BLOCK_HASH
    RCT_ADDR x1, L_rct_gold_block_hash
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt1_fail
    /* Part B: end-to-end mako_cli_run ["mako", "replay"] (builtin fixture) */
    mov     x0, #0
    bl      L_rct_reset_io
    RCT_ADDR x20, g_rct_argv
    RCT_ADDR x9, L_rct_prog
    str     x9, [x20, #0]
    RCT_ADDR x9, L_rct_replay
    str     x9, [x20, #8]
    mov     x0, #2
    mov     x1, x20
    RCT_ADDR x2, g_rct_io
    bl      SYM(mako_cli_run)
    cbnz    x0, .Lt1_fail
    RCT_ADDR x0, L_rct_s_done
    mov     x1, #14
    bl      L_rct_log_contains
    cbz     x0, .Lt1_fail
    RCT_ADDR x0, L_rct_s_chain
    mov     x1, #13
    bl      L_rct_log_contains
    cbz     x0, .Lt1_fail
    RCT_ADDR x0, L_rct_s_block
    mov     x1, #7
    bl      L_rct_log_contains
    cbz     x0, .Lt1_fail
    RCT_ADDR x0, L_rct_s_txs
    mov     x1, #5
    bl      L_rct_log_contains
    cbz     x0, .Lt1_fail
    RCT_ADDR x0, L_rct_s_gas
    mov     x1, #9
    bl      L_rct_log_contains
    cbz     x0, .Lt1_fail
    RCT_ADDR x0, L_rct_s_err0
    mov     x1, #5
    bl      L_rct_log_contains
    cbz     x0, .Lt1_fail
    /* Part C: end-to-end mako_cli_run ["mako", "replay", "--datadir=b1.mrp"] via disk_read */
    mov     x0, #1
    bl      L_rct_reset_io
    RCT_ADDR x9, L_rct_ddir
    str     x9, [x20, #16]
    mov     x0, #3
    mov     x1, x20
    RCT_ADDR x2, g_rct_io
    bl      SYM(mako_cli_run)
    cbnz    x0, .Lt1_fail
    RCT_ADDR x9, g_rct_disk_hits
    ldr     x9, [x9]
    cmp     x9, #1
    b.ne    .Lt1_fail
    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_replay_cli_base_b1_fixture

/* ============================================================================
 * Test 2: 10 malformed & tampered .mrp rejection vectors.
 * ============================================================================ */
FN_BEGIN mako_test_replay_cli_tamper
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x0, #0
    bl      L_rct_reset_io
    RCT_ADDR x20, g_rct_mut_mrp
    RCT_SYM x21, mako_replay_cli_arena

    /* V1: truncated header (MRP_HDR_SIZE - 1) */
    bl      L_rct_copy_fixture
    mov     x19, x0
    mov     x0, x20
    mov     x1, #(MRP_HDR_SIZE - 1)
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbz     x0, .Lt2_fail

    /* V2: bad magic */
    bl      L_rct_copy_fixture
    ldrb    w9, [x20, #0]
    eor     w9, w9, #0x0f
    strb    w9, [x20, #0]
    mov     x0, x20
    mov     x1, x19
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbz     x0, .Lt2_fail

    /* V3: bad version (2) */
    bl      L_rct_copy_fixture
    mov     w9, #2
    str     w9, [x20, #MRP_VER_OFF]
    mov     x0, x20
    mov     x1, x19
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbz     x0, .Lt2_fail

    /* V4: invalid has_l1_params (2) */
    bl      L_rct_copy_fixture
    mov     x9, #2
    str     x9, [x20, #MRP_HAS_L1_PARAMS]
    mov     x0, x20
    mov     x1, x19
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbz     x0, .Lt2_fail

    /* V5: parent_extra_len > 32 */
    bl      L_rct_copy_fixture
    mov     x9, #33
    str     x9, [x20, #MRP_PARENT_EXTRA_LEN]
    mov     x0, x20
    mov     x1, x19
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbz     x0, .Lt2_fail

    /* V6: acc_count > RCAR_MAX_ACC */
    bl      L_rct_copy_fixture
    mov     x9, #(RCAR_MAX_ACC + 1)
    str     x9, [x20, #MRP_ACC_COUNT]
    mov     x0, x20
    mov     x1, x19
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbz     x0, .Lt2_fail

    /* V7: trailing garbage byte */
    bl      L_rct_copy_fixture
    strb    wzr, [x20, x19]
    mov     x0, x20
    add     x1, x19, #1
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbz     x0, .Lt2_fail

    /* V8: truncated variable tail */
    bl      L_rct_copy_fixture
    mov     x0, x20
    sub     x1, x19, #1
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbz     x0, .Lt2_fail

    /* V9: wrong expected_chain_id (84532 vs 8453) */
    bl      L_rct_copy_fixture
    mov     x0, x20
    mov     x1, x19
    movz    x2, #(84532 & 0xffff)
    movk    x2, #((84532 >> 16) & 0xffff), lsl #16
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbz     x0, .Lt2_fail

    /* V10: 1-bit flip inside block header state_root (must fail execution/root verification) */
    bl      L_rct_copy_fixture
    ldrb    w9, [x20, #(MRP_BLOCK_HDR + HDR_STATE_ROOT)]
    eor     w9, w9, #0x0f
    strb    w9, [x20, #(MRP_BLOCK_HDR + HDR_STATE_ROOT)]
    mov     x0, x20
    mov     x1, x19
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    cbz     x0, .Lt2_fail

    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_replay_cli_tamper

/* ============================================================================
 * Test 3: Deterministic PRNG fuzzing (64 random mutations & length corruptions).
 * ============================================================================ */
FN_BEGIN mako_test_replay_cli_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    RCT_ADDR x0, g_rct_prng
    movz    x1, #0x4d52
    movk    x1, #0x5046, lsl #16
    bl      SYM(mako_prng_seed)
    RCT_ADDR x20, g_rct_mut_mrp
    RCT_SYM x21, mako_replay_cli_arena
    mov     x22, #0                         /* iter */
.Lt3_loop:
    cmp     x22, #64
    b.hs    .Lt3_ok
    bl      L_rct_copy_fixture
    mov     x19, x0                         /* flen */
    RCT_ADDR x0, g_rct_prng
    bl      SYM(mako_prng_next)
    mov     x23, x0
    /* Half iterations: flip a byte in active range; half: random truncated/oversized length */
    tbnz    x22, #0, .Lt3_trunc
    udiv    x9, x23, x19
    msub    x9, x9, x19, x23                /* off = r % flen */
    ldrb    w10, [x20, x9]
    eor     w10, w10, #0x0f
    strb    w10, [x20, x9]
    mov     x0, x20
    mov     x1, x19
    mov     x2, x21
    RCT_ADDR x3, g_rct_bnd
    bl      SYM(mako_mrp_decode)
    /* Any byte flip may fail decode or replay; run full replay if decode passed. */
    cbnz    x0, .Lt3_next
    mov     x0, x20
    mov     x1, x19
    mov     x2, #8453
    RCT_ADDR x3, g_rct_io
    mov     x4, x21
    RCT_ADDR x5, g_rct_res
    bl      SYM(mako_replay_run_mrp)
    b       .Lt3_next
.Lt3_trunc:
    sub     x10, x19, #1
    udiv    x9, x23, x10
    msub    x9, x9, x10, x23                /* trunc_len in [0, flen-1] */
    mov     x0, x20
    mov     x1, x9
    mov     x2, x21
    RCT_ADDR x3, g_rct_bnd
    bl      SYM(mako_mrp_decode)
    cbz     x0, .Lt3_fail                   /* truncated .mrp MUST fail decode */
.Lt3_next:
    add     x22, x22, #1
    b       .Lt3_loop
.Lt3_ok:
    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_replay_cli_fuzz
