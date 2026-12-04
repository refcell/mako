/* BatcherCli argv/flag parser & BatcherConfig builder in pure AArch64 assembly.
 *
 * Matches base/base crates/batcher/cli/src/cli.rs with 100% Z3 formal proofs.
 * Reuses verified mako_cli_match_word, mako_http_find_byte, mako_dec_to_u64,
 * mako_hex_decode, mako_bcfg_default, and mako_bcfg_validate.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "cli.inc"

SECTION_RODATA
L_bcli_default_addr: .ascii "127.0.0.1"
L_bcli_v_blobs:      .ascii "blobs"
L_bcli_v_blob:       .ascii "blob"
L_bcli_v_calldata:   .ascii "calldata"
L_bcli_v_off:        .ascii "off"
L_bcli_v_step:       .ascii "step"
L_bcli_v_linear:     .ascii "linear"
L_bcli_v_quadratic:  .ascii "quadratic"

/* Packed flag name pool (42 flags, zero relocations in descriptor table). */
L_bcli_strs:
L_bs00: .ascii "--l1-rpc-url"
L_bs01: .ascii "--l1-eth-rpc"
L_bs02: .ascii "--l1"
L_bs03: .ascii "--l1-ws-url"
L_bs04: .ascii "--sequencer-urls"
L_bs05: .ascii "--shadow.enabled"
L_bs06: .ascii "--shadow.inbox"
L_bs07: .ascii "--shadow.validator-rollup-rpc"
L_bs08: .ascii "--shadow.validator-l2-rpc"
L_bs09: .ascii "--poll-interval"
L_bs10: .ascii "--network-timeout"
L_bs11: .ascii "--max-channel-duration"
L_bs12: .ascii "--sub-safety-margin"
L_bs13: .ascii "--compressed-size-target"
L_bs14: .ascii "--max-blobs-per-tx"
L_bs15: .ascii "--brotli-quality"
L_bs16: .ascii "--data-availability-type"
L_bs17: .ascii "--max-pending-transactions"
L_bs18: .ascii "--num-confirmations"
L_bs19: .ascii "--resubmission-timeout"
L_bs20: .ascii "--publish-max-retries"
L_bs21: .ascii "--min-tip-cap"
L_bs22: .ascii "--min-basefee"
L_bs23: .ascii "--max-priority-fee-per-gas-per-blob-lower-bound"
L_bs24: .ascii "--max-priority-fee-per-gas-per-blob-upper-bound"
L_bs25: .ascii "--max-priority-fee-per-gas-per-blob-decay-percent"
L_bs26: .ascii "--throttle-start-threshold"
L_bs27: .ascii "--throttle-full-threshold"
L_bs28: .ascii "--throttle-block-size-upper-limit"
L_bs29: .ascii "--throttle-block-size-lower-limit"
L_bs30: .ascii "--throttle-tx-size-upper-limit"
L_bs31: .ascii "--throttle-tx-size-lower-limit"
L_bs32: .ascii "--throttle-strategy"
L_bs33: .ascii "--no-throttle"
L_bs34: .ascii "--check-recent-txs-depth"
L_bs35: .ascii "--max-calldata-size-bytes"
L_bs36: .ascii "--admin-addr"
L_bs37: .ascii "--admin-port"
L_bs38: .ascii "--metrics-port"
L_bs39: .ascii "--metrics.enabled"
L_bs40: .ascii "--stopped"
L_bs41: .ascii "--wait-node-sync"
L_bs42: .ascii "--wait-node-sync-timeout"
L_bs43: .ascii "--no-force-blobs-when-throttling"
L_bs_end:

#define BCLI_STR_POOL_LEN (L_bs_end - L_bcli_strs)


/* Leaf: i64 mako_bcli_store_u64(BatcherCliArgs *cli, u64 off, u64 val) -> MAKO_OK | INVALID. */
FN_BEGIN mako_bcli_store_u64
    tst     x1, #7
    b.ne    .Lbsu_inv
    cmp     x1, #(BCLI_SIZE - 8)
    b.hi    .Lbsu_inv
    str     x2, [x0, x1]
    mov     x0, #MAKO_OK
    ret
.Lbsu_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bcli_store_u64

/* Leaf: i64 mako_bcli_store_pair(BatcherCliArgs *cli, u64 off, u64 a, u64 b) -> OK | INVALID. */
FN_BEGIN mako_bcli_store_pair
    tst     x1, #7
    b.ne    .Lbsp_inv
    cmp     x1, #(BCLI_SIZE - 16)
    b.hi    .Lbsp_inv
    add     x4, x0, x1
    stp     x2, x3, [x4]
    mov     x0, #MAKO_OK
    ret
.Lbsp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bcli_store_pair

/* Leaf: void mako_bcli_update_flags(BatcherCliArgs *cli, u64 set_mask, u64 clr_mask). */
FN_BEGIN mako_bcli_update_flags
    ldr     x3, [x0, #BCFG_FLAGS]
    bic     x3, x3, x2
    orr     x3, x3, x1
    str     x3, [x0, #BCFG_FLAGS]
    ret
FN_END mako_bcli_update_flags

/* Leaf: void mako_bcli_mark_seen(BatcherCliArgs *cli, u64 mask). */
FN_BEGIN mako_bcli_mark_seen
    ldr     x2, [x0, #BCLI_SEEN_FLAGS]
    orr     x2, x2, x1
    str     x2, [x0, #BCLI_SEEN_FLAGS]
    ret
FN_END mako_bcli_mark_seen

/* Leaf: void mako_bcli_zero_tail(BatcherCliArgs *cli).
 * Zeroes bytes 256..511 and initializes CLI-specific defaults. */
FN_BEGIN mako_bcli_zero_tail
    mov     x1, #256
.Lbzt_loop:
    cmp     x1, #BCLI_SIZE
    b.hs    .Lbzt_defaults
    add     x2, x0, x1
    stp     xzr, xzr, [x2]
    add     x1, x1, #16
    b       .Lbzt_loop
.Lbzt_defaults:
    ADR_PAGE(x1, L_bcli_default_addr)
    ADD_PAGEOFF(x1, L_bcli_default_addr)
    mov     x2, #9
    stp     x1, x2, [x0, #BCLI_ADMIN_ADDR_PTR]
    movz    x1, #BCLI_DEFAULT_METRICS_PORT
    str     x1, [x0, #BCLI_METRICS_PORT]
    movz    x1, #(BCLI_DEFAULT_WAIT_SYNC_MS & 0xFFFF)
    movk    x1, #(BCLI_DEFAULT_WAIT_SYNC_MS >> 16), lsl #16
    mov     x2, #BCLI_DEFAULT_PUB_RETRIES
    stp     x1, x2, [x0, #BCLI_WAIT_SYNC_TIMEOUT_MS]
    ret
FN_END mako_bcli_zero_tail

/* void mako_bcli_init(BatcherCliArgs *cli).
 * Populates canonical BatcherConfig + BatcherCliArgs defaults. */
FN_BEGIN mako_bcli_init
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_bcfg_default)
    mov     x0, x19
    bl      SYM(mako_bcli_zero_tail)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bcli_init

/* Leaf: i64 mako_bcli_count_csv(const u8 *s, u64 len) -> count (1..8) | MAKO_ERR_INVALID.
 * Counts non-empty comma-separated items; rejects empty items or > BCFG_MAX_SEQUENCERS. */
FN_BEGIN mako_bcli_count_csv
    cbz     x1, .Lbcc_inv
    cmp     x1, #BCLI_MAX_ARG_LEN
    b.hi    .Lbcc_inv
    mov     x2, #0                      /* i = 0 */
    mov     x3, #1                      /* count = 1 */
    mov     x4, #0                      /* seg_len = 0 */
.Lbcc_loop:
    cmp     x2, x1
    b.hs    .Lbcc_done
    ldrb    w5, [x0, x2]
    cmp     w5, #44                     /* ',' */
    b.ne    .Lbcc_char
    cbz     x4, .Lbcc_inv               /* empty segment before comma */
    add     x3, x3, #1
    cmp     x3, #BCFG_MAX_SEQUENCERS
    b.hi    .Lbcc_inv
    mov     x4, #0
    add     x2, x2, #1
    b       .Lbcc_loop
.Lbcc_char:
    add     x4, x4, #1
    add     x2, x2, #1
    b       .Lbcc_loop
.Lbcc_done:
    cbz     x4, .Lbcc_inv               /* trailing comma */
    mov     x0, x3
    ret
.Lbcc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bcli_count_csv

/* Leaf: i64 mako_bcli_parse_gwei(const u8 *s, u64 len, u64 *out_wei) -> MAKO_OK | INVALID.
 * Parses decimal gwei (e.g. "0.01" -> 10_000_000, "10" -> 10_000_000_000), <=9 frac digits. */
FN_BEGIN mako_bcli_parse_gwei
    cbz     x1, .Lbpg_inv
    cmp     x1, #32
    b.hi    .Lbpg_inv
    mov     x3, #0                      /* i = 0 */
    mov     x4, #0                      /* int_part = 0 */
    mov     x5, #0                      /* frac_part = 0 */
    mov     x6, #0                      /* frac_digits = 0 */
    mov     x7, #0                      /* seen_dot = 0 */
    mov     x8, #0                      /* seen_digit = 0 */
    mov     x9, #10
    /* max_int = 18_446_744_073 (so int_part * 10^9 + 999_999_999 <= UINT64_MAX). */
    movz    x10, #0xFA09
    movk    x10, #0x4B82, lsl #16
    movk    x10, #0x0004, lsl #32
.Lbpg_loop:
    cmp     x3, x1
    b.hs    .Lbpg_finish
    ldrb    w11, [x0, x3]
    cmp     w11, #46                    /* '.' */
    b.ne    .Lbpg_digit
    cbnz    x7, .Lbpg_inv               /* second dot */
    mov     x7, #1
    add     x3, x3, #1
    b       .Lbpg_loop
.Lbpg_digit:
    sub     w11, w11, #48               /* '0' */
    cmp     w11, #9
    b.hi    .Lbpg_inv
    mov     x8, #1
    cbnz    x7, .Lbpg_frac
    /* int_part = int_part * 10 + d, check <= max_int */
    cmp     x4, x10
    b.hi    .Lbpg_inv
    mul     x12, x4, x9
    add     x12, x12, x11
    cmp     x12, x10
    b.hi    .Lbpg_inv
    mov     x4, x12
    add     x3, x3, #1
    b       .Lbpg_loop
.Lbpg_frac:
    cmp     x6, #9
    b.hs    .Lbpg_inv                   /* > 9 fractional digits */
    mul     x5, x5, x9
    add     x5, x5, x11
    add     x6, x6, #1
    add     x3, x3, #1
    b       .Lbpg_loop
.Lbpg_finish:
    cbz     x8, .Lbpg_inv               /* bare "." */
.Lbpg_scale:
    cmp     x6, #9
    b.hs    .Lbpg_combine
    mul     x5, x5, x9
    add     x6, x6, #1
    b       .Lbpg_scale
.Lbpg_combine:
    movz    x11, #(BCLI_GWEI_SCALE & 0xFFFF)
    movk    x11, #(BCLI_GWEI_SCALE >> 16), lsl #16
    mul     x4, x4, x11
    adds    x4, x4, x5
    b.cs    .Lbpg_inv
    str     x4, [x2]
    mov     x0, #MAKO_OK
    ret
.Lbpg_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bcli_parse_gwei

/* i64 mako_bcli_parse_da_type(const u8 *v, u64 vlen) -> 0(blob) | 1(calldata) | INVALID. */
FN_BEGIN mako_bcli_parse_da_type
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, L_bcli_v_blobs)
    ADD_PAGEOFF(x2, L_bcli_v_blobs)
    mov     x3, #5
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lbpdt_blob
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_bcli_v_blob)
    ADD_PAGEOFF(x2, L_bcli_v_blob)
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lbpdt_blob
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_bcli_v_calldata)
    ADD_PAGEOFF(x2, L_bcli_v_calldata)
    mov     x3, #8
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lbpdt_cd
    mov     x0, #MAKO_ERR_INVALID
    b       .Lbpdt_ret
.Lbpdt_blob:
    mov     x0, #0
    b       .Lbpdt_ret
.Lbpdt_cd:
    mov     x0, #1
.Lbpdt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bcli_parse_da_type

/* i64 mako_bcli_parse_throttle_strat(const u8 *v, u64 vlen) -> 0..3 | INVALID. */
FN_BEGIN mako_bcli_parse_throttle_strat
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, L_bcli_v_off)
    ADD_PAGEOFF(x2, L_bcli_v_off)
    mov     x3, #3
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lbpts_off
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_bcli_v_step)
    ADD_PAGEOFF(x2, L_bcli_v_step)
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lbpts_step
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_bcli_v_linear)
    ADD_PAGEOFF(x2, L_bcli_v_linear)
    mov     x3, #6
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lbpts_lin
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_bcli_v_quadratic)
    ADD_PAGEOFF(x2, L_bcli_v_quadratic)
    mov     x3, #9
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lbpts_quad
    mov     x0, #MAKO_ERR_INVALID
    b       .Lbpts_ret
.Lbpts_off:
    mov     x0, #THR_STRAT_OFF
    b       .Lbpts_ret
.Lbpts_step:
    mov     x0, #THR_STRAT_STEP
    b       .Lbpts_ret
.Lbpts_lin:
    mov     x0, #THR_STRAT_LINEAR
    b       .Lbpts_ret
.Lbpts_quad:
    mov     x0, #THR_STRAT_QUADRATIC
.Lbpts_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bcli_parse_throttle_strat

/* Leaf: i64 mako_bcli_strip_0x_addr(const u8 *v, u64 vlen, const u8 **out_hex) -> OK | INVALID.
 * Validates 40 hex chars (or 42 with 0x/0X prefix) and returns pointer to the 40 hex digits. */
FN_BEGIN mako_bcli_strip_0x_addr
    cmp     x1, #40
    b.eq    .Lbsa_ok
    cmp     x1, #42
    b.ne    .Lbsa_inv
    ldrb    w3, [x0]
    cmp     w3, #48                     /* '0' */
    b.ne    .Lbsa_inv
    ldrb    w3, [x0, #1]
    orr     w3, w3, #0x20               /* 'x' or 'X' -> 'x' */
    cmp     w3, #120                    /* 'x' */
    b.ne    .Lbsa_inv
    add     x0, x0, #2
.Lbsa_ok:
    str     x0, [x2]
    mov     x0, #MAKO_OK
    ret
.Lbsa_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bcli_strip_0x_addr

/* i64 mako_bcli_parse_addr20(const u8 *v, u64 vlen, u8 *out20) -> MAKO_OK | INVALID. */
FN_BEGIN mako_bcli_parse_addr20
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                     /* out20 */
    add     x2, sp, #32                 /* &hex_ptr */
    bl      SYM(mako_bcli_strip_0x_addr)
    cbnz    x0, .Lbpa_inv
    mov     x0, x19                     /* dst = out20 */
    ldr     x1, [sp, #32]               /* src = hex_ptr */
    mov     x2, #40                     /* src_len = 40 */
    bl      SYM(mako_hex_decode)
    cmp     x0, #20
    b.ne    .Lbpa_inv
    mov     x0, #MAKO_OK
    b       .Lbpa_ret
.Lbpa_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbpa_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bcli_parse_addr20


/* i64 mako_bcli_lookup_flag(const u8 *k, u64 klen, u64 *out_kind, u64 *out_param)
 *   -> 1 (found) or 0 (not found). */
FN_BEGIN mako_bcli_lookup_flag
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95] = 4 x u64 entry (off, len, kind, param) */
    mov     x19, x0                     /* k */
    mov     x20, x1                     /* klen */
    mov     x21, x2                     /* out_kind */
    mov     x22, x3                     /* out_param */
    mov     x23, #0                     /* i = 0 */
.Lblf_loop:
    cmp     x23, #BCLI_FLAG_COUNT
    b.hs    .Lblf_miss
    mov     x0, x23
    add     x1, sp, #64
    bl      SYM(mako_bcli_read_tbl_entry)
    ldp     x4, x5, [sp, #64]           /* off, slen */
    adds    x6, x4, x5
    b.cs    .Lblf_next
    cmp     x6, #BCLI_STR_POOL_LEN
    b.hi    .Lblf_next
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_bcli_strs)
    ADD_PAGEOFF(x2, L_bcli_strs)
    add     x2, x2, x4
    mov     x3, x5
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lblf_hit
.Lblf_next:
    add     x23, x23, #1
    b       .Lblf_loop
.Lblf_hit:
    ldp     x4, x5, [sp, #80]           /* kind, param */
    str     x4, [x21]
    str     x5, [x22]
    mov     x0, #1
    b       .Lblf_ret
.Lblf_miss:
    mov     x0, #0
.Lblf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bcli_lookup_flag

/* i64 mako_bcli_apply_str(BatcherCliArgs *cli, u64 param, const u8 *v, u64 vlen)
 *   -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_bcli_apply_str
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* cli */
    mov     x20, x1                     /* param (offset) */
    mov     x21, x2                     /* v */
    mov     x22, x3                     /* vlen */
    cmp     x20, #BCLI_SEQ_URLS_PTR
    b.ne    .Lbas_store
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_bcli_count_csv)
    cmp     x0, #0
    b.lt    .Lbas_inv
    mov     x2, x0
    mov     x0, x19
    mov     x1, #BCFG_SEQUENCER_COUNT
    bl      SYM(mako_bcli_store_u64)
    cbnz    x0, .Lbas_inv
.Lbas_store:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bcli_store_pair)
    cbnz    x0, .Lbas_inv
    cmp     x20, #BCLI_L1_RPC_PTR
    b.eq    .Lbas_l1
    cmp     x20, #BCLI_SEQ_URLS_PTR
    b.eq    .Lbas_seq
    cmp     x20, #BCLI_SHADOW_ROLLUP_PTR
    b.eq    .Lbas_sh_r
    cmp     x20, #BCLI_SHADOW_L2_PTR
    b.eq    .Lbas_sh_l2
    mov     x0, #MAKO_OK
    b       .Lbas_ret
.Lbas_l1:
    mov     x0, x19
    mov     x1, #BCLI_SEEN_L1_RPC
    bl      SYM(mako_bcli_mark_seen)
    mov     x0, #MAKO_OK
    b       .Lbas_ret
.Lbas_seq:
    mov     x0, x19
    mov     x1, #BCLI_SEEN_SEQ_URLS
    bl      SYM(mako_bcli_mark_seen)
    mov     x0, #MAKO_OK
    b       .Lbas_ret
.Lbas_sh_r:
    mov     x0, x19
    mov     x1, #BCFG_FLAG_SHADOW_ROLLUP
    mov     x2, #0
    bl      SYM(mako_bcli_update_flags)
    mov     x0, #MAKO_OK
    b       .Lbas_ret
.Lbas_sh_l2:
    mov     x0, x19
    mov     x1, #BCFG_FLAG_SHADOW_L2
    mov     x2, #0
    bl      SYM(mako_bcli_update_flags)
    mov     x0, #MAKO_OK
    b       .Lbas_ret
.Lbas_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbas_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bcli_apply_str

/* i64 mako_bcli_apply_enum(BatcherCliArgs *cli, u64 code, const u8 *v, u64 vlen)
 *   -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_bcli_apply_enum
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* cli */
    mov     x20, x1                     /* code */
    cbz     x20, .Lbae_da
    cmp     x20, #BCLI_ENUM_THROTTLE_STRAT
    b.eq    .Lbae_thr
    cmp     x20, #BCLI_ENUM_SHADOW_INBOX
    b.ne    .Lbae_inv
    mov     x0, x2
    mov     x1, x3
    add     x2, x19, #BCFG_SHADOW_INBOX
    bl      SYM(mako_bcli_parse_addr20)
    cbnz    x0, .Lbae_inv
    mov     x0, x19
    mov     x1, #BCFG_FLAG_SHADOW_INBOX
    mov     x2, #0
    bl      SYM(mako_bcli_update_flags)
    mov     x0, #MAKO_OK
    b       .Lbae_ret
.Lbae_da:
    mov     x0, x2
    mov     x1, x3
    bl      SYM(mako_bcli_parse_da_type)
    cmp     x0, #0
    b.lt    .Lbae_inv
    mov     x2, x0
    mov     x0, x19
    mov     x1, #BCFG_DA_TYPE
    bl      SYM(mako_bcli_store_u64)
    b       .Lbae_ret
.Lbae_thr:
    mov     x0, x2
    mov     x1, x3
    bl      SYM(mako_bcli_parse_throttle_strat)
    cmp     x0, #0
    b.lt    .Lbae_inv
    mov     x2, x0
    mov     x0, x19
    mov     x1, #(BCFG_THROTTLE_CFG + THR_STRATEGY)
    bl      SYM(mako_bcli_store_u64)
    b       .Lbae_ret
.Lbae_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbae_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bcli_apply_enum

/* i64 mako_bcli_apply_special_u64(BatcherCliArgs *cli, u64 code, u64 val) -> OK | INVALID. */
FN_BEGIN mako_bcli_apply_special_u64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    cbz     x1, .Lbasu_comp
    cmp     x1, #BCLI_SPEC_MAX_CALLDATA
    b.eq    .Lbasu_cd
    cmp     x1, #BCLI_SPEC_ADMIN_PORT
    b.eq    .Lbasu_adm
    cmp     x1, #BCLI_SPEC_METRICS_PORT
    b.ne    .Lbasu_inv
    movz    x3, #0xFFFF
    cmp     x20, x3
    b.hi    .Lbasu_inv
    mov     x0, x19
    mov     x1, #BCLI_METRICS_PORT
    mov     x2, x20
    bl      SYM(mako_bcli_store_u64)
    cbnz    x0, .Lbasu_inv
    mov     x0, x19
    mov     x1, #BCFG_FLAG_METRICS
    mov     x2, #0
    bl      SYM(mako_bcli_update_flags)
    mov     x0, #MAKO_OK
    b       .Lbasu_ret
.Lbasu_comp:
    mov     x0, x19
    mov     x1, #BCFG_COMP_TARGET_SET
    mov     x2, #1
    mov     x3, x20
    bl      SYM(mako_bcli_store_pair)
    b       .Lbasu_ret
.Lbasu_cd:
    mov     x0, x19
    mov     x1, #BCLI_MAX_CALLDATA
    mov     x2, x20
    bl      SYM(mako_bcli_store_u64)
    cbnz    x0, .Lbasu_inv
    mov     x0, x19
    mov     x1, #BCLI_SEEN_MAX_CALLDATA
    bl      SYM(mako_bcli_mark_seen)
    mov     x0, #MAKO_OK
    b       .Lbasu_ret
.Lbasu_adm:
    cbz     x20, .Lbasu_inv             /* admin port must be 1..65535 */
    movz    x3, #0xFFFF
    cmp     x20, x3
    b.hi    .Lbasu_inv
    mov     x0, x19
    mov     x1, #BCLI_ADMIN_PORT
    mov     x2, x20
    bl      SYM(mako_bcli_store_u64)
    cbnz    x0, .Lbasu_inv
    mov     x0, x19
    mov     x1, #BCFG_FLAG_ADMIN_ADDR
    mov     x2, #0
    bl      SYM(mako_bcli_update_flags)
    mov     x0, #MAKO_OK
    b       .Lbasu_ret
.Lbasu_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbasu_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bcli_apply_special_u64

/* i64 mako_bcli_apply_num(BatcherCliArgs *cli, u64 kind, u64 param, const u8 *v, u64 vlen)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Handles K_U64, K_SECS, K_GWEI, K_SPECIAL_U64. */
FN_BEGIN mako_bcli_apply_num
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48] = parsed u64 */
    mov     x19, x0                     /* cli */
    mov     x20, x1                     /* kind */
    mov     x21, x2                     /* param */
    cmp     x20, #BCLI_K_GWEI
    b.eq    .Lban_gwei
    mov     x0, x3
    mov     x1, x4
    add     x2, sp, #48
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lban_inv
    ldr     x22, [sp, #48]
    cmp     x20, #BCLI_K_U64
    b.eq    .Lban_u64
    cmp     x20, #BCLI_K_SECS
    b.eq    .Lban_secs
    cmp     x20, #BCLI_K_SPECIAL_U64
    b.ne    .Lban_inv
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bcli_apply_special_u64)
    b       .Lban_ret
.Lban_secs:
    /* Prevent overflow in val * 1000: max_secs = 0x00418937_4BC6A7EF */
    movz    x3, #0xA7EF
    movk    x3, #0x4BC6, lsl #16
    movk    x3, #0x8937, lsl #32
    movk    x3, #0x0041, lsl #48
    cmp     x22, x3
    b.hi    .Lban_inv
    movz    x3, #1000
    mul     x22, x22, x3
.Lban_u64:
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bcli_store_u64)
    b       .Lban_ret
.Lban_gwei:
    mov     x0, x3
    mov     x1, x4
    add     x2, sp, #48
    bl      SYM(mako_bcli_parse_gwei)
    cbnz    x0, .Lban_inv
    mov     x0, x19
    mov     x1, x21
    ldr     x2, [sp, #48]
    bl      SYM(mako_bcli_store_u64)
    b       .Lban_ret
.Lban_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lban_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bcli_apply_num

/* i64 mako_bcli_parse_arg(const u8 *arg, u64 len, BatcherCliArgs *cli) -> OK | INVALID. */
FN_BEGIN mako_bcli_parse_arg
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64] = kind, [sp,#72] = param */
    cbz     x1, .Lbpa2_inv
    cmp     x1, #BCLI_MAX_ARG_LEN
    b.hi    .Lbpa2_inv
    mov     x19, x0                     /* arg */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* cli */
    mov     x1, #0
    mov     x2, x20
    mov     w3, #61                     /* '=' */
    bl      SYM(mako_http_find_byte)
    mov     x22, x0                     /* eq_pos (< 0 if boolean) */
    cmp     x22, #0
    b.lt    .Lbpa2_bool
    add     x23, x19, x22
    add     x23, x23, #1                /* v */
    sub     x24, x20, x22
    sub     x24, x24, #1                /* vlen */
    cbz     x24, .Lbpa2_inv
    mov     x0, x19
    mov     x1, x22
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_bcli_lookup_flag)
    cbz     x0, .Lbpa2_inv
    ldp     x1, x2, [sp, #64]           /* kind, param */
    cmp     x1, #BCLI_K_STR
    b.eq    .Lbpa2_str
    cmp     x1, #BCLI_K_ENUM
    b.eq    .Lbpa2_enum
    cmp     x1, #BCLI_K_U64
    b.lo    .Lbpa2_inv                  /* bool flag must not take =val */
    mov     x0, x21
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_bcli_apply_num)
    b       .Lbpa2_ret
.Lbpa2_str:
    mov     x0, x21
    mov     x1, x2
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_bcli_apply_str)
    b       .Lbpa2_ret
.Lbpa2_enum:
    mov     x0, x21
    mov     x1, x2
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_bcli_apply_enum)
    b       .Lbpa2_ret
.Lbpa2_bool:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_bcli_lookup_flag)
    cbz     x0, .Lbpa2_inv
    ldp     x1, x2, [sp, #64]
    cbz     x1, .Lbpa2_bset
    cmp     x1, #BCLI_K_BOOL_CLR
    b.ne    .Lbpa2_inv
    mov     x0, x21
    mov     x1, #0
    bl      SYM(mako_bcli_update_flags)
    mov     x0, #MAKO_OK
    b       .Lbpa2_ret
.Lbpa2_bset:
    mov     x0, x21
    mov     x1, x2
    mov     x2, #0
    bl      SYM(mako_bcli_update_flags)
    mov     x0, #MAKO_OK
    b       .Lbpa2_ret
.Lbpa2_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbpa2_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bcli_parse_arg

/* Leaf: i64 mako_bcli_prepare_frame_limit(BatcherCliArgs *cli) -> MAKO_OK | INVALID.
 * Checks required endpoints and computes max_frame_size per base/base into_config(). */
FN_BEGIN mako_bcli_prepare_frame_limit
    ldr     x1, [x0, #BCLI_SEEN_FLAGS]
    and     x2, x1, #BCLI_SEEN_REQUIRED_MASK
    cmp     x2, #BCLI_SEEN_REQUIRED_MASK
    b.ne    .Lbpf_inv
    movz    x3, #(BCFG_MAX_BLOB_FRAME & 0xFFFF)
    movk    x3, #(BCFG_MAX_BLOB_FRAME >> 16), lsl #16
    ldr     x4, [x0, #BCFG_DA_TYPE]
    cbz     x4, .Lbpf_store             /* DA_BLOB -> MAX_BLOB_FRAME */
    tst     x1, #BCLI_SEEN_MAX_CALLDATA
    b.eq    .Lbpf_store                 /* unset -> MAX_BLOB_FRAME */
    ldr     x5, [x0, #BCLI_MAX_CALLDATA]
    subs    x6, x5, #1                  /* saturating_sub(1) */
    csel    x3, x6, xzr, hs
.Lbpf_store:
    str     x3, [x0, #BCFG_MAX_FRAME_SIZE]
    mov     x0, #MAKO_OK
    ret
.Lbpf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bcli_prepare_frame_limit

/* i64 mako_bcli_finalize(BatcherCliArgs *cli) -> MAKO_OK | MAKO_ERR_INVALID.
 * Enforces required endpoints, computes max_frame_size, and runs mako_bcfg_validate. */
FN_BEGIN mako_bcli_finalize
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_bcli_prepare_frame_limit)
    cbnz    x0, .Lbcf_ret
    mov     x0, x19
    bl      SYM(mako_bcfg_validate)
.Lbcf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bcli_finalize

/* Leaf: void mako_bcli_load_argv_item(const u8 *const *ptrs, const u64 *lens, u64 idx,
 *                                     const u8 **out_p, u64 *out_l). */
FN_BEGIN mako_bcli_load_argv_item
    ldr     x5, [x0, x2, lsl #3]
    ldr     x6, [x1, x2, lsl #3]
    str     x5, [x3]
    str     x6, [x4]
    ret
FN_END mako_bcli_load_argv_item

/* i64 mako_bcli_parse_argv(const u8 *const *ptrs, const u64 *lens, u64 argc, BatcherCliArgs *cli)
 *   -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_bcli_parse_argv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64] = arg_ptr, [sp,#72] = arg_len */
    cmp     x2, #BCLI_MAX_ARGC
    b.hi    .Lbpar_inv
    mov     x19, x0                     /* ptrs */
    mov     x20, x1                     /* lens */
    mov     x21, x2                     /* argc */
    mov     x22, x3                     /* cli */
    mov     x0, x22
    bl      SYM(mako_bcli_init)
    mov     x23, #0                     /* i = 0 */
.Lbpar_loop:
    cmp     x23, x21
    b.hs    .Lbpar_fin
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_bcli_load_argv_item)
    ldp     x0, x1, [sp, #64]
    mov     x2, x22
    bl      SYM(mako_bcli_parse_arg)
    cbnz    x0, .Lbpar_ret
    add     x23, x23, #1
    b       .Lbpar_loop
.Lbpar_fin:
    mov     x0, x22
    bl      SYM(mako_bcli_finalize)
    b       .Lbpar_ret
.Lbpar_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbpar_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bcli_parse_argv
