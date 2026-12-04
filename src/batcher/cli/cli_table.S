/* Compact 352-byte descriptor table for BatcherCli flags (44 x 8B entries). */
#include "mako/abi.inc"
#include "cli.inc"

SECTION_RODATA
    .p2align 3
L_bcli_tbl:
    .hword    0, 12, BCLI_K_STR, BCLI_L1_RPC_PTR
    .hword   12, 12, BCLI_K_STR, BCLI_L1_RPC_PTR
    .hword   24,  4, BCLI_K_STR, BCLI_L1_RPC_PTR
    .hword   28, 11, BCLI_K_STR, BCLI_L1_WS_PTR
    .hword   39, 16, BCLI_K_STR, BCLI_SEQ_URLS_PTR
    .hword   55, 16, BCLI_K_BOOL_SET, BCFG_FLAG_SHADOW
    .hword   71, 14, BCLI_K_ENUM, BCLI_ENUM_SHADOW_INBOX
    .hword   85, 29, BCLI_K_STR, BCLI_SHADOW_ROLLUP_PTR
    .hword  114, 25, BCLI_K_STR, BCLI_SHADOW_L2_PTR
    .hword  139, 15, BCLI_K_SECS, BCFG_POLL_INTERVAL_MS
    .hword  154, 17, BCLI_K_SECS, BCFG_NET_TIMEOUT_MS
    .hword  171, 22, BCLI_K_U64, BCFG_MAX_CHANNEL_DUR
    .hword  193, 19, BCLI_K_U64, BCFG_SUB_SAFETY_MARGIN
    .hword  212, 24, BCLI_K_SPECIAL_U64, BCLI_SPEC_COMP_TARGET
    .hword  236, 18, BCLI_K_U64, BCFG_MAX_BLOBS_PER_TX
    .hword  254, 16, BCLI_K_U64, BCFG_BROTLI_LEVEL
    .hword  270, 24, BCLI_K_ENUM, BCLI_ENUM_DA_TYPE
    .hword  294, 26, BCLI_K_U64, BCFG_MAX_PENDING_TXS
    .hword  320, 19, BCLI_K_U64, BCFG_NUM_CONFIRMS
    .hword  339, 22, BCLI_K_SECS, BCFG_RESUB_TIMEOUT_MS
    .hword  361, 21, BCLI_K_U64, BCLI_PUBLISH_RETRIES
    .hword  382, 13, BCLI_K_GWEI, BCLI_MIN_TIP_CAP
    .hword  395, 13, BCLI_K_GWEI, BCLI_MIN_BASEFEE
    .hword  408, 47, BCLI_K_GWEI, BCFG_BLOB_FEE_LO
    .hword  455, 47, BCLI_K_GWEI, BCFG_BLOB_FEE_HI
    .hword  502, 49, BCLI_K_U64, BCFG_BLOB_FEE_DECAY
    .hword  551, 26, BCLI_K_U64, BCLI_T_START
    .hword  577, 25, BCLI_K_U64, BCLI_T_FULL
    .hword  602, 33, BCLI_K_U64, BCLI_T_BLK_HI
    .hword  635, 33, BCLI_K_U64, BCLI_T_BLK_LO
    .hword  668, 30, BCLI_K_U64, BCLI_T_TX_HI
    .hword  698, 30, BCLI_K_U64, BCLI_T_TX_LO
    .hword  728, 19, BCLI_K_ENUM, BCLI_ENUM_THROTTLE_STRAT
    .hword  747, 13, BCLI_K_BOOL_CLR, BCFG_FLAG_THROTTLE
    .hword  760, 24, BCLI_K_U64, BCFG_CHECK_RECENT_DEPTH
    .hword  784, 25, BCLI_K_SPECIAL_U64, BCLI_SPEC_MAX_CALLDATA
    .hword  809, 12, BCLI_K_STR, BCLI_ADMIN_ADDR_PTR
    .hword  821, 12, BCLI_K_SPECIAL_U64, BCLI_SPEC_ADMIN_PORT
    .hword  833, 14, BCLI_K_SPECIAL_U64, BCLI_SPEC_METRICS_PORT
    .hword  847, 17, BCLI_K_BOOL_SET, BCFG_FLAG_METRICS
    .hword  864,  9, BCLI_K_BOOL_SET, BCFG_FLAG_STOPPED
    .hword  873, 16, BCLI_K_BOOL_SET, BCFG_FLAG_WAIT_SYNC
    .hword  889, 24, BCLI_K_SECS, BCLI_WAIT_SYNC_TIMEOUT_MS
    .hword  913, 32, BCLI_K_BOOL_CLR, BCFG_FLAG_FORCE_BLOBS

/* Leaf: void mako_bcli_read_tbl_entry(u64 idx, u64 *out_4) -> loads (off, len, kind, param). */
FN_BEGIN mako_bcli_read_tbl_entry
    ADR_PAGE(x2, L_bcli_tbl)
    ADD_PAGEOFF(x2, L_bcli_tbl)
    add     x2, x2, x0, lsl #3
    ldrh    w3, [x2, #0]
    ldrh    w4, [x2, #2]
    ldrh    w5, [x2, #4]
    ldrh    w6, [x2, #6]
    stp     x3, x4, [x1, #0]
    stp     x5, x6, [x1, #16]
    ret
FN_END mako_bcli_read_tbl_entry
