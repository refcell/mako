/* Pure-AArch64 Batcher Admin JSON-RPC 2.0 handler (zero heap, 100% Z3 verified).
 *
 * Matches base/base crates/batcher/admin/src/api.rs:
 *   admin_startBatcher, admin_stopBatcher, admin_flushBatcher,
 *   admin_getBatcherStatus (alias admin_getStatus), admin_getThrottleController,
 *   admin_setThrottleController (alias admin_setThrottle), admin_setDaType,
 *   admin_setLogLevel (returns -32601 NotSupported).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../throttle/throttle.inc"
#include "../driver/driver.inc"
#include "admin.inc"

SECTION_RODATA
L_ba_m_start:   .ascii "admin_startBatcher"
L_ba_m_stop:    .ascii "admin_stopBatcher"
L_ba_m_flush:   .ascii "admin_flushBatcher"
L_ba_m_gstat:   .ascii "admin_getBatcherStatus"
L_ba_m_gstat2:  .ascii "admin_getStatus"
L_ba_m_gthr:    .ascii "admin_getThrottleController"
L_ba_m_sthr:    .ascii "admin_setThrottleController"
L_ba_m_sthr2:   .ascii "admin_setThrottle"
L_ba_m_sda:     .ascii "admin_setDaType"
L_ba_m_slog:    .ascii "admin_setLogLevel"

L_ba_true:      .ascii "true"
L_ba_false:     .ascii "false"
L_ba_null:      .ascii "null"

L_ba_da_auto:   .ascii "\"auto\""
L_ba_da_cd:     .ascii "\"calldata\""
L_ba_da_blob:   .ascii "\"blob\""

L_ba_s_k0:      .ascii "{\"stopped\":"
L_ba_s_k1:      .ascii ",\"inFlight\":"
L_ba_s_k2:      .ascii ",\"daBacklog\":"
L_ba_s_k3:      .ascii ",\"safeL2\":"
L_ba_s_k4:      .ascii ",\"unsafeL2\":"
L_ba_s_k5:      .ascii ",\"currentL1\":"

L_ba_t_k0:      .ascii "{\"active\":"
L_ba_t_k1:      .ascii ",\"intensityQ15\":"
L_ba_t_k2:      .ascii ",\"blockLimit\":"
L_ba_t_k3:      .ascii ",\"txLimit\":"
L_ba_t_k4:      .ascii ",\"daBacklog\":"
L_ba_t_k5:      .ascii ",\"blobOverride\":"

.text

/* u64 mako_badmin_match_eq(const u8 *a, u64 alen, const u8 *b, u64 blen) -> 1 | 0. */
FN_BEGIN mako_badmin_match_eq
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, x3
    b.ne    .Lbme_no
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_bytes_eq)
    b       .Lbme_ret
.Lbme_no:
    mov     x0, #0
.Lbme_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_badmin_match_eq

/* u64 mako_badmin_match_method(const u8 *meth, u64 mlen) -> BADMIN_METH_* in [0..8]. */
FN_BEGIN mako_badmin_match_method
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, L_ba_m_start)
    ADD_PAGEOFF(x2, L_ba_m_start)
    mov     x3, #18
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbmm_start
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ba_m_stop)
    ADD_PAGEOFF(x2, L_ba_m_stop)
    mov     x3, #17
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbmm_stop
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ba_m_flush)
    ADD_PAGEOFF(x2, L_ba_m_flush)
    mov     x3, #18
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbmm_flush
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ba_m_gstat)
    ADD_PAGEOFF(x2, L_ba_m_gstat)
    mov     x3, #22
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbmm_gstat
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ba_m_gstat2)
    ADD_PAGEOFF(x2, L_ba_m_gstat2)
    mov     x3, #15
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbmm_gstat
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_badmin_match_method_ext)
    b       .Lbmm_ret
.Lbmm_start:
    mov     x0, #BADMIN_METH_START
    b       .Lbmm_ret
.Lbmm_stop:
    mov     x0, #BADMIN_METH_STOP
    b       .Lbmm_ret
.Lbmm_flush:
    mov     x0, #BADMIN_METH_FLUSH
    b       .Lbmm_ret
.Lbmm_gstat:
    mov     x0, #BADMIN_METH_GET_STATUS
.Lbmm_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_badmin_match_method

/* u64 mako_badmin_match_method_ext(const u8 *meth, u64 mlen) -> 0 | 5..8. */
FN_BEGIN mako_badmin_match_method_ext
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, L_ba_m_gthr)
    ADD_PAGEOFF(x2, L_ba_m_gthr)
    mov     x3, #27
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbme_gthr
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ba_m_sthr)
    ADD_PAGEOFF(x2, L_ba_m_sthr)
    mov     x3, #27
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbme_sthr
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ba_m_sthr2)
    ADD_PAGEOFF(x2, L_ba_m_sthr2)
    mov     x3, #17
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbme_sthr
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ba_m_sda)
    ADD_PAGEOFF(x2, L_ba_m_sda)
    mov     x3, #15
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbme_sda
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ba_m_slog)
    ADD_PAGEOFF(x2, L_ba_m_slog)
    mov     x3, #17
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbme_slog
    mov     x0, #BADMIN_METH_UNKNOWN
    b       .Lbme_end
.Lbme_gthr:
    mov     x0, #BADMIN_METH_GET_THROTTLE
    b       .Lbme_end
.Lbme_sthr:
    mov     x0, #BADMIN_METH_SET_THROTTLE
    b       .Lbme_end
.Lbme_sda:
    mov     x0, #BADMIN_METH_SET_DA_TYPE
    b       .Lbme_end
.Lbme_slog:
    mov     x0, #BADMIN_METH_SET_LOG_LEVEL
.Lbme_end:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_badmin_match_method_ext

/* i64 mako_badmin_w_bool(MakoJsonWriter *w, u64 val) -> MAKO_OK | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_badmin_w_bool
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x1, .Lbwb_f
    ADR_PAGE(x1, L_ba_true)
    ADD_PAGEOFF(x1, L_ba_true)
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lbwb_ret
.Lbwb_f:
    ADR_PAGE(x1, L_ba_false)
    ADD_PAGEOFF(x1, L_ba_false)
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
.Lbwb_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_badmin_w_bool

/* i64 mako_badmin_w_kv_u64(MakoJsonWriter *w, const u8 *pfx, u64 plen, u64 val)
 *   -> MAKO_OK | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_badmin_w_kv_u64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbku_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
.Lbku_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_badmin_w_kv_u64

/* i64 mako_badmin_fmt_status(void *drv, u8 *out, u64 cap) -> len | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_badmin_fmt_status
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* w=[sp+32..55] (24B), st=[sp+64..111] (48B) */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_drv_get_status)
    add     x19, sp, #32                /* w */
    add     x20, sp, #64                /* st */
    mov     x0, x19
    ADR_PAGE(x1, L_ba_s_k0)
    ADD_PAGEOFF(x1, L_ba_s_k0)
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbfs_ret
    mov     x0, x19
    ldr     x1, [x20, #BST_STOPPED]
    bl      SYM(mako_badmin_w_bool)
    cbnz    x0, .Lbfs_ret
    mov     x0, x19
    ADR_PAGE(x1, L_ba_s_k1)
    ADD_PAGEOFF(x1, L_ba_s_k1)
    mov     x2, #12
    ldr     x3, [x20, #BST_IN_FLIGHT]
    bl      SYM(mako_badmin_w_kv_u64)
    cbnz    x0, .Lbfs_ret
    mov     x0, x19
    ADR_PAGE(x1, L_ba_s_k2)
    ADD_PAGEOFF(x1, L_ba_s_k2)
    mov     x2, #13
    ldr     x3, [x20, #BST_DA_BACKLOG]
    bl      SYM(mako_badmin_w_kv_u64)
    cbnz    x0, .Lbfs_ret
    mov     x0, x19
    ADR_PAGE(x1, L_ba_s_k3)
    ADD_PAGEOFF(x1, L_ba_s_k3)
    mov     x2, #10
    ldr     x3, [x20, #BST_SAFE_L2]
    bl      SYM(mako_badmin_w_kv_u64)
    cbnz    x0, .Lbfs_ret
    mov     x0, x19
    ADR_PAGE(x1, L_ba_s_k4)
    ADD_PAGEOFF(x1, L_ba_s_k4)
    mov     x2, #12
    ldr     x3, [x20, #BST_UNSAFE_L2]
    bl      SYM(mako_badmin_w_kv_u64)
    cbnz    x0, .Lbfs_ret
    mov     x0, x19
    ADR_PAGE(x1, L_ba_s_k5)
    ADD_PAGEOFF(x1, L_ba_s_k5)
    mov     x2, #13
    ldr     x3, [x20, #BST_CURRENT_L1]
    bl      SYM(mako_badmin_w_kv_u64)
    cbnz    x0, .Lbfs_ret
    mov     x0, x19
    mov     x1, #125                    /* '}' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lbfs_ret
    ldr     x0, [x19, #JSON_W_LEN]
.Lbfs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_badmin_fmt_status

/* i64 mako_badmin_fmt_throttle(void *drv, u8 *out, u64 cap) -> len | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_badmin_fmt_throttle
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* w=[sp+32..55] (24B) */
    mov     x20, x0                     /* drv */
    add     x19, sp, #32                /* w */
    mov     x0, x19
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    ADR_PAGE(x1, L_ba_t_k0)
    ADD_PAGEOFF(x1, L_ba_t_k0)
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbft_ret
    mov     x0, x20
    mov     x1, #DRV_THROTTLING
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_badmin_w_bool)
    cbnz    x0, .Lbft_ret
    mov     x0, x20
    mov     x1, #DRV_THR_INTENSITY
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x19
    ADR_PAGE(x1, L_ba_t_k1)
    ADD_PAGEOFF(x1, L_ba_t_k1)
    mov     x2, #16
    bl      SYM(mako_badmin_w_kv_u64)
    cbnz    x0, .Lbft_ret
    mov     x0, x20
    mov     x1, #DRV_THR_BLK_LIMIT
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x19
    ADR_PAGE(x1, L_ba_t_k2)
    ADD_PAGEOFF(x1, L_ba_t_k2)
    mov     x2, #14
    bl      SYM(mako_badmin_w_kv_u64)
    cbnz    x0, .Lbft_ret
    mov     x0, x20
    mov     x1, #DRV_THR_TX_LIMIT
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x19
    ADR_PAGE(x1, L_ba_t_k3)
    ADD_PAGEOFF(x1, L_ba_t_k3)
    mov     x2, #11
    bl      SYM(mako_badmin_w_kv_u64)
    cbnz    x0, .Lbft_ret
    mov     x0, x20
    mov     x1, #DRV_DA_BACKLOG
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x19
    ADR_PAGE(x1, L_ba_t_k4)
    ADD_PAGEOFF(x1, L_ba_t_k4)
    mov     x2, #13
    bl      SYM(mako_badmin_w_kv_u64)
    cbnz    x0, .Lbft_ret
    mov     x0, x19
    ADR_PAGE(x1, L_ba_t_k5)
    ADD_PAGEOFF(x1, L_ba_t_k5)
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbft_ret
    mov     x0, x20
    mov     x1, #DRV_BLOB_OVERRIDE
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_badmin_w_bool)
    cbnz    x0, .Lbft_ret
    mov     x0, x19
    mov     x1, #125
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lbft_ret
    ldr     x0, [x19, #JSON_W_LEN]
.Lbft_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_badmin_fmt_throttle

/* i64 mako_badmin_parse_u64_arr(const u8 *buf, u64 arr_pos, u64 len, u64 *out, u64 count)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses exact count (<=8) decimal u64 array elements. */
FN_BEGIN mako_badmin_parse_u64_arr
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* cur=[sp+64], eoff=[sp+72], elen=[sp+80], val=[sp+88] */
    cmp     x4, #8
    b.hi    .Lbpa_inv
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* out */
    mov     x22, x4                     /* count */
    add     x3, sp, #64
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lbpa_inv
    mov     x23, #0                     /* i */
.Lbpa_loop:
    cmp     x23, x22
    b.hs    .Lbpa_end
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_json_arr_next)
    cmp     x0, #1
    b.ne    .Lbpa_inv
    ldr     x0, [sp, #72]               /* eoff */
    ldr     x1, [sp, #80]               /* elen */
    add     x0, x19, x0
    add     x2, sp, #88
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lbpa_inv
    ldr     x2, [sp, #88]
    mov     x0, x21
    lsl     x1, x23, #3
    bl      SYM(mako_channel_store_u64)
    add     x23, x23, #1
    b       .Lbpa_loop
.Lbpa_end:
    /* Confirm closing ']' with no extra trailing elements */
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_json_arr_next)
    cbnz    x0, .Lbpa_inv
    mov     x0, #MAKO_OK
    b       .Lbpa_ret
.Lbpa_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbpa_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_badmin_parse_u64_arr

/* i64 mako_badmin_parse_da_mode(const u8 *buf, u64 arr_pos, u64 len, u64 *mode_out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Accepts ["auto"|"calldata"|"blob"] or [0|1|2]. */
FN_BEGIN mako_badmin_parse_da_mode
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* cur=[sp+64], eoff=[sp+72], elen=[sp+80] */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* mode_out */
    add     x3, sp, #64
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lbpd_inv
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_json_arr_next)
    cmp     x0, #1
    b.ne    .Lbpd_inv
    ldr     x22, [sp, #72]              /* eoff */
    ldr     x23, [sp, #80]              /* elen */
    /* Confirm no 2nd element */
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_json_arr_next)
    cbnz    x0, .Lbpd_inv
    add     x22, x19, x22               /* elem ptr */
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_ba_da_auto)
    ADD_PAGEOFF(x2, L_ba_da_auto)
    mov     x3, #6
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbpd_auto
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_ba_da_cd)
    ADD_PAGEOFF(x2, L_ba_da_cd)
    mov     x3, #10
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbpd_cd
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_ba_da_blob)
    ADD_PAGEOFF(x2, L_ba_da_blob)
    mov     x3, #6
    bl      SYM(mako_badmin_match_eq)
    cbnz    x0, .Lbpd_blob
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #64
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lbpd_inv
    ldr     x2, [sp, #64]
    cmp     x2, #DRV_DA_FORCE_BLOB
    b.hi    .Lbpd_inv
    b       .Lbpd_store
.Lbpd_blob:
    mov     x2, #DRV_DA_FORCE_BLOB
    b       .Lbpd_store
.Lbpd_cd:
    mov     x2, #DRV_DA_FORCE_CALLDATA
    b       .Lbpd_store
.Lbpd_auto:
    mov     x2, #DRV_DA_AUTO
.Lbpd_store:
    mov     x0, x21
    mov     x1, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
    b       .Lbpd_ret
.Lbpd_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbpd_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_badmin_parse_da_mode

/* i64 mako_badmin_exec_write(drv, method_id, req_buf, req_len, req) -> 0 (ok) | rpc_err (<0).
 * Handles mutating methods: setThrottleController (6) and setDaType (7). */
FN_BEGIN mako_badmin_exec_write
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* cfg=[sp+64..127] (64B), mode=[sp+128..135] (8B) */
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* method_id */
    mov     x21, x2                     /* req_buf */
    mov     x22, x3                     /* req_len */
    mov     x23, x4                     /* req */
    mov     x0, x23
    mov     x1, #RPC_REQ_FLAGS
    bl      SYM(mako_channel_load_u64)
    tbz     x0, #1, .Lbew_invp          /* RPC_FLAG_HAS_PARAMS required */
    mov     x0, x23
    mov     x1, #RPC_REQ_PARAMS_OFF
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* params_off */
    cmp     x20, #BADMIN_METH_SET_THROTTLE
    b.eq    .Lbew_sthr
    /* setDaType */
    mov     x0, x21
    mov     x1, x24
    mov     x2, x22
    add     x3, sp, #128
    bl      SYM(mako_badmin_parse_da_mode)
    cbnz    x0, .Lbew_invp
    ldr     x2, [sp, #128]
    mov     x0, x19
    mov     x1, #DRV_DA_MODE
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
    b       .Lbew_ret
.Lbew_sthr:
    mov     x0, x21
    mov     x1, x24
    mov     x2, x22
    add     x3, sp, #64
    mov     x4, #8
    bl      SYM(mako_badmin_parse_u64_arr)
    cbnz    x0, .Lbew_invp
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_drv_admin_set_throttle)
    cbnz    x0, .Lbew_invp
    mov     x0, #MAKO_OK
    b       .Lbew_ret
.Lbew_invp:
    movn    x0, #0x7f59                 /* -32602 RPC_ERR_INVALID_PARAMS */
.Lbew_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_badmin_exec_write

/* i64 mako_badmin_exec(drv, method_id, req_buf, req_len, req, res_buf, res_cap)
 *   -> res_len (>=0) on success, or negative JSON-RPC error code. */
FN_BEGIN mako_badmin_exec
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* method_id */
    mov     x21, x2                     /* req_buf */
    mov     x22, x3                     /* req_len */
    mov     x23, x4                     /* req */
    mov     x24, x5                     /* res_buf */
    mov     x25, x6                     /* res_cap */
    cmp     x20, #BADMIN_METH_START
    b.eq    .Lbe_start
    cmp     x20, #BADMIN_METH_STOP
    b.eq    .Lbe_stop
    cmp     x20, #BADMIN_METH_FLUSH
    b.eq    .Lbe_flush
    cmp     x20, #BADMIN_METH_GET_STATUS
    b.eq    .Lbe_gstat
    cmp     x20, #BADMIN_METH_GET_THROTTLE
    b.eq    .Lbe_gthr
    cmp     x20, #BADMIN_METH_SET_THROTTLE
    b.eq    .Lbe_write
    cmp     x20, #BADMIN_METH_SET_DA_TYPE
    b.eq    .Lbe_write
    /* Unknown or setLogLevel -> -32601 Method not found / NotSupported */
    movn    x0, #0x7f58                 /* -32601 */
    b       .Lbe_ret
.Lbe_start:
    mov     x0, x19
    bl      SYM(mako_drv_admin_start)
    b       .Lbe_null
.Lbe_stop:
    mov     x0, x19
    bl      SYM(mako_drv_admin_stop)
    b       .Lbe_null
.Lbe_flush:
    mov     x0, x19
    bl      SYM(mako_drv_admin_flush)
    cmp     x0, #0
    b.ge    .Lbe_null
    movn    x0, #0x7d01                 /* -32002 BADMIN_ERR_STOPPED */
    b       .Lbe_ret
.Lbe_gstat:
    mov     x0, x19
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_badmin_fmt_status)
    b       .Lbe_ret
.Lbe_gthr:
    mov     x0, x19
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_badmin_fmt_throttle)
    b       .Lbe_ret
.Lbe_write:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_badmin_exec_write)
    cmp     x0, #0
    b.lt    .Lbe_ret
.Lbe_null:
    cmp     x25, #4
    b.lo    .Lbe_bnd
    mov     x0, x24
    ADR_PAGE(x1, L_ba_null)
    ADD_PAGEOFF(x1, L_ba_null)
    mov     x2, #4
    bl      SYM(mako_batcher_memcpy)
    mov     x0, #4
    b       .Lbe_ret
.Lbe_bnd:
    movn    x0, #0x7f5a                 /* -32603 RPC_ERR_INTERNAL */
.Lbe_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_badmin_exec

/* i64 mako_badmin_handle_rpc(void *drv, const u8 *req_buf, u64 req_len,
 *                            u8 *resp_buf, u64 resp_cap) -> resp_len | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_badmin_handle_rpc
    stp     x29, x30, [sp, #-432]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* w=[sp+80..103] (24B), req=[sp+112..175] (64B), res=[sp+176..431] (256B) */
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* req_buf */
    mov     x21, x2                     /* req_len */
    mov     x22, x3                     /* resp_buf */
    mov     x23, x4                     /* resp_cap */
    add     x0, sp, #80
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_json_w_init)
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    add     x3, sp, #112
    bl      SYM(mako_rpc_parse_req)
    cmp     x0, #0
    b.lt    .Lbhr_parse_err
    ldr     x1, [sp, #112 + RPC_REQ_METHOD_OFF]
    ldr     x2, [sp, #112 + RPC_REQ_METHOD_LEN]
    add     x0, x20, x1
    mov     x1, x2
    bl      SYM(mako_badmin_match_method)
    mov     x1, x0                      /* method_id */
    mov     x0, x19
    mov     x2, x20
    mov     x3, x21
    add     x4, sp, #112
    add     x5, sp, #176
    mov     x6, #BADMIN_RES_SCRATCH
    bl      SYM(mako_badmin_exec)
    mov     x24, x0                     /* res_len or err_code */
    ldr     x25, [sp, #112 + RPC_REQ_ID_OFF]
    ldr     x26, [sp, #112 + RPC_REQ_ID_LEN]
    ldr     x1, [sp, #112 + RPC_REQ_FLAGS]
    tst     x1, #RPC_FLAG_HAS_ID
    csel    x26, x26, xzr, ne
    add     x25, x20, x25
    cmp     x24, #0
    b.lt    .Lbhr_err
    add     x0, sp, #80
    mov     x1, x25
    mov     x2, x26
    add     x3, sp, #176
    mov     x4, x24
    bl      SYM(mako_rpc_write_result)
    b       .Lbhr_fin
.Lbhr_parse_err:
    mov     x24, x0
    mov     x25, x20
    mov     x26, #0
.Lbhr_err:
    add     x0, sp, #80
    mov     x1, x25
    mov     x2, x26
    mov     x3, x24
    bl      SYM(mako_rpc_write_error)
.Lbhr_fin:
    cbnz    x0, .Lbhr_ret
    ldr     x0, [sp, #80 + JSON_W_LEN]
.Lbhr_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #432
    ret
FN_END mako_badmin_handle_rpc
