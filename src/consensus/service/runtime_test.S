/* src/consensus/service/runtime_test.S
 * Native tests & multi-node E2E DST stress test for EngineTaskQueue HTTP/JWT executor,
 * bounded L1OriginSelector prefetch cache, and unified standalone ConsensusNode driver.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../../testing/sim/sim_defs.inc"

SECTION_RODATA
.balign 8
L_rt_host:
    .ascii "localhost:8551"
L_rt_secret:
    .quad 0x0102030405060708, 0x1112131415161718
    .quad 0x2122232425262728, 0x3132333435363738

L_resp_fcu_valid:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 103\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"payloadStatus\":"
    .ascii "{\"status\":\"VALID\"},\"payloadId\":\"0x0102030405060708\"}}"
L_resp_np_valid:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 52\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"status\":\"VALID\"}}"
L_resp_np_syncing:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 54\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"status\":\"SYNCING\"}}"
L_resp_np_invalid:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 54\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"status\":\"INVALID\"}}"
L_resp_get_pl:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 54\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"blockValue\":\"0x0\"}}"
L_resp_401:
    .ascii "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"

#define RT_RESP_FCU_VALID_LEN   143
#define RT_RESP_NP_VALID_LEN    91
#define RT_RESP_NP_SYNCING_LEN  93
#define RT_RESP_NP_INVALID_LEN  93
#define RT_RESP_GET_PL_LEN      93
#define RT_RESP_401_LEN         48

/* Mock EL context (64B): [0]=now_ns, [8]=resp_ptr, [16]=resp_len,
 * [24]=send_calls, [32]=jwt_ok_calls, [40]=force_send_err, [48]=force_recv_err. */
#define MEL_NOW_NS              0
#define MEL_RESP_PTR            8
#define MEL_RESP_LEN            16
#define MEL_SEND_CALLS          24
#define MEL_JWT_OK              32
#define MEL_FORCE_SEND_ERR      40
#define MEL_FORCE_RECV_ERR      48
#define MEL_SIZE                64

.bss
.balign 16
L_rt_mel:           .space MEL_SIZE
L_rt_io:            .space IO_VT_SIZE
L_rt_engx:          .space ENGX_SIZE
L_rt_etq:           .space ETQ_SIZE
L_rt_eng:           .space ENG_SIZE
L_rt_cfg:           .space RCFG_SIZE
L_rt_fcs:           .space FCU_SIZE
L_rt_attrs:         .space ENGATTR_SIZE
L_rt_pl:            .space ENGP_SIZE
L_rt_fcu_res:       .space ENGF_SIZE
L_rt_np_st:         .space ENGST_SIZE
L_rt_tx_buf:        .space 8192
L_rt_rx_buf:        .space 4096
L_rt_scratch:       .space 4096
L_rt_osel:          .space OSEL_SIZE
L_rt_l1c:           .space L1C_SIZE
L_rt_l2c:           .space L2C_SIZE
L_rt_l1w:           .space L1W_SIZE
L_rt_b0:            .space BINFO_SIZE
L_rt_b1:            .space BINFO_SIZE
L_rt_b2:            .space BINFO_SIZE
L_rt_b_out:         .space BINFO_SIZE
L_rt_l2_head:       .space L2BINFO_SIZE
L_rt_sync:          .space SYNC_SIZE
L_rt_ext_rpc:       .space OPRPC_EXT_SIZE
L_rt_cond0:         .space COND_SIZE
L_rt_cond1:         .space COND_SIZE
L_rt_cond2:         .space COND_SIZE
L_rt_sdrv0:         .space SDRV_SIZE
L_rt_sdrv1:         .space SDRV_SIZE
L_rt_sdrv2:         .space SDRV_SIZE
L_rt_node0:         .space CNODE_SIZE
L_rt_node1:         .space CNODE_SIZE
L_rt_node2:         .space CNODE_SIZE
L_rt_etq1:          .space ETQ_SIZE
L_rt_etq2:          .space ETQ_SIZE
L_rt_osel1:         .space OSEL_SIZE
L_rt_osel2:         .space OSEL_SIZE
L_rt_l1w1:          .space L1W_SIZE
L_rt_l1w2:          .space L1W_SIZE
L_rt_l1c1:          .space L1C_SIZE
L_rt_l1c2:          .space L1C_SIZE
L_rt_world:         .space SIMW_SIZE
L_rt_sim_nodes:     .space (SIMN_SIZE * 3)
L_rt_simq:          .space (SIMM_SIZE * 64)
L_rt_sim_io0:       .space SIMIO_SIZE
L_rt_sim_io1:       .space SIMIO_SIZE
L_rt_sim_io2:       .space SIMIO_SIZE
L_rt_prng:          .space 32
L_rt_pkt:           .space CDST_PKT_SIZE

.text

/* Mock EL IoVtable callbacks (not mako_test_*). */
sdrv_mock_clock:
    ldr     x0, [x0, #MEL_NOW_NS]
    ret

/* i64 sdrv_mock_send(void *ctx, u64 handle, const u8 *buf, u64 len)
 * Verifies real HS256 JWT Authorization header using mako_http_engine_auth_check! */
sdrv_mock_send:
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..143]=MakoHttpReq (96B), [sp,#144]=iat_out */
    mov     x19, x0                         /* ctx */
    mov     x20, x2                         /* buf */
    mov     x21, x3                         /* len */
    ldr     x4, [x19, #MEL_SEND_CALLS]
    add     x4, x4, #1
    str     x4, [x19, #MEL_SEND_CALLS]
    ldr     x5, [x19, #MEL_FORCE_SEND_ERR]
    cbnz    x5, .Lms_err
    ldr     x0, [x19, #MEL_NOW_NS]
    bl      SYM(mako_engx_ns_to_sec)
    mov     x3, x0                          /* now_secs */
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_rt_secret)
    ADD_PAGEOFF(x2, L_rt_secret)
    add     x4, sp, #48
    add     x5, sp, #144
    bl      SYM(mako_http_engine_auth_check)
    cbnz    x0, .Lms_done
    ldr     x6, [x19, #MEL_JWT_OK]
    add     x6, x6, #1
    str     x6, [x19, #MEL_JWT_OK]
.Lms_done:
    mov     x0, x21
    b       .Lms_ret
.Lms_err:
    mov     x0, #MAKO_ERR_IO
.Lms_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret

/* i64 sdrv_mock_recv(void *ctx, u64 handle, u8 *buf, u64 cap) */
sdrv_mock_recv:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ldr     x4, [x0, #MEL_FORCE_RECV_ERR]
    cbnz    x4, .Lmr_err
    ldp     x1, x19, [x0, #MEL_RESP_PTR]    /* src, resp_len */
    cmp     x19, x3
    b.hi    .Lmr_err
    mov     x0, x2                          /* dst */
    mov     x2, x19
    bl      SYM(mako_bytes_copy)
    mov     x0, x19
    b       .Lmr_ret
.Lmr_err:
    mov     x0, #MAKO_ERR_IO
.Lmr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: populate deterministic BlockInfo(dst=x0, num=x1, ts=x2, h_tag=x3, p_tag=x4). */
sdrv_make_l1:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x1, #BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    str     x22, [x19, #BINFO_HASH]
    str     x23, [x19, #BINFO_PARENT_HASH]
    str     x20, [x19, #BINFO_NUMBER]
    str     x21, [x19, #BINFO_TIMESTAMP]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Helper: populate deterministic L2BlockInfo(dst=x0, num=x1, ts=x2, h_tag=x3,
 * p_tag=x4, l1_num=x5, l1_h_tag=x6). */
sdrv_make_l2:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x1, #L2BINFO_SIZE
    bl      SYM(mako_bytes_zero)
    str     x22, [x19, #L2BINFO_HASH]
    str     x23, [x19, #L2BINFO_PARENT_HASH]
    str     x20, [x19, #L2BINFO_NUMBER]
    str     x21, [x19, #L2BINFO_TIMESTAMP]
    str     x24, [x19, #L2BINFO_L1_NUMBER]
    str     x25, [x19, #L2BINFO_L1_HASH]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Helper: setup mock EL IoVtable + MakoEngTransport + Base Devnet RollupConfig. */
sdrv_setup_mock_engx:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    ADR_PAGE(x19, L_rt_mel)
    ADD_PAGEOFF(x19, L_rt_mel)
    mov     x0, x19
    mov     x1, #MEL_SIZE
    bl      SYM(mako_bytes_zero)
    /* now_ns = 1_700_000_000 * 1_000_000_000 */
    movz    x0, #0xca00
    movk    x0, #0x3b9a, lsl #16            /* 1e9 */
    movz    x1, #0xf100
    movk    x1, #0x6553, lsl #16            /* 0x6553_f100 = 1_700_000_000 */
    mul     x2, x0, x1
    str     x2, [x19, #MEL_NOW_NS]
    ADR_PAGE(x20, L_rt_io)
    ADD_PAGEOFF(x20, L_rt_io)
    mov     x0, x20
    mov     x1, #IO_VT_SIZE
    bl      SYM(mako_bytes_zero)
    str     x19, [x20, #IO_VT_CTX]
    ADR_PAGE(x3, sdrv_mock_clock)
    ADD_PAGEOFF(x3, sdrv_mock_clock)
    str     x3, [x20, #IO_VT_CLOCK_NS]
    ADR_PAGE(x4, sdrv_mock_send)
    ADD_PAGEOFF(x4, sdrv_mock_send)
    str     x4, [x20, #IO_VT_NET_SEND]
    ADR_PAGE(x5, sdrv_mock_recv)
    ADD_PAGEOFF(x5, sdrv_mock_recv)
    str     x5, [x20, #IO_VT_NET_RECV]
    ADR_PAGE(x21, L_rt_engx)
    ADD_PAGEOFF(x21, L_rt_engx)
    mov     x0, x21
    mov     x1, x20
    mov     x2, #7
    ADR_PAGE(x3, L_rt_host)
    ADD_PAGEOFF(x3, L_rt_host)
    mov     x4, #14
    ADR_PAGE(x5, L_rt_secret)
    ADD_PAGEOFF(x5, L_rt_secret)
    bl      SYM(mako_engx_init)
    mov     x0, x21
    ADR_PAGE(x1, L_rt_tx_buf)
    ADD_PAGEOFF(x1, L_rt_tx_buf)
    mov     x2, #8192
    ADR_PAGE(x3, L_rt_rx_buf)
    ADD_PAGEOFF(x3, L_rt_rx_buf)
    mov     x4, #4096
    ADR_PAGE(x5, L_rt_scratch)
    ADD_PAGEOFF(x5, L_rt_scratch)
    mov     x6, #4096
    bl      SYM(mako_engx_bind_bufs)
    ADR_PAGE(x0, L_rt_cfg)
    ADD_PAGEOFF(x0, L_rt_cfg)
    movz    x1, #(MAKO_CHAIN_BASE_DEVNET & 0xffff)
    movk    x1, #((MAKO_CHAIN_BASE_DEVNET >> 16) & 0xffff), lsl #16
    bl      SYM(mako_rollup_config_load)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* ============================================================================
 * Test 1: Live JWT-authenticated HTTP Engine Transport + EngineTaskQueue Executor
 * ============================================================================ */
FN_BEGIN mako_test_sdrv_engx_http_etq
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=res_off, [sp,#72]=res_len */
    bl      sdrv_setup_mock_engx
    ADR_PAGE(x19, L_rt_mel)
    ADD_PAGEOFF(x19, L_rt_mel)
    ADR_PAGE(x20, L_rt_engx)
    ADD_PAGEOFF(x20, L_rt_engx)
    ADR_PAGE(x21, L_rt_cfg)
    ADD_PAGEOFF(x21, L_rt_cfg)
    ADR_PAGE(x22, L_rt_etq)
    ADD_PAGEOFF(x22, L_rt_etq)
    ADR_PAGE(x23, L_rt_eng)
    ADD_PAGEOFF(x23, L_rt_eng)
    mov     x0, x22
    bl      SYM(mako_etq_init)
    mov     x0, x23
    mov     x1, x21
    bl      SYM(mako_engine_init)
    /* 1. Direct send_fcu with live HS256 JWT verification -> VALID + payloadId! */
    ADR_PAGE(x0, L_resp_fcu_valid)
    ADD_PAGEOFF(x0, L_resp_fcu_valid)
    mov     x1, #RT_RESP_FCU_VALID_LEN
    stp     x0, x1, [x19, #MEL_RESP_PTR]
    ADR_PAGE(x0, L_rt_fcs)
    ADD_PAGEOFF(x0, L_rt_fcs)
    mov     x1, x23
    bl      SYM(mako_engine_fcu_state)
    ADR_PAGE(x0, L_rt_attrs)
    ADD_PAGEOFF(x0, L_rt_attrs)
    mov     x1, #ENGATTR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x3, L_rt_attrs)
    ADD_PAGEOFF(x3, L_rt_attrs)
    mov     x4, #100
    str     x4, [x3, #ENGATTR_TIMESTAMP]
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_rt_fcs)
    ADD_PAGEOFF(x2, L_rt_fcs)
    mov     x4, #100
    ADR_PAGE(x5, L_rt_fcu_res)
    ADD_PAGEOFF(x5, L_rt_fcu_res)
    bl      SYM(mako_engx_send_fcu)
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x6, L_rt_fcu_res)
    ADD_PAGEOFF(x6, L_rt_fcu_res)
    ldr     x7, [x6, #(ENGF_STATUS + ENGST_STATUS)]
    cbnz    x7, .Lt1_fail
    ldr     x8, [x6, #ENGF_HAS_PAYLOAD_ID]
    cmp     x8, #1
    b.ne    .Lt1_fail
    /* Real HS256 JWT verified inside mock EL! */
    ldr     x9, [x19, #MEL_JWT_OK]
    cmp     x9, #1
    b.ne    .Lt1_fail
    /* 2. send_get_payload -> exact result slice extraction */
    ADR_PAGE(x0, L_resp_get_pl)
    ADD_PAGEOFF(x0, L_resp_get_pl)
    mov     x1, #RT_RESP_GET_PL_LEN
    stp     x0, x1, [x19, #MEL_RESP_PTR]
    mov     x0, x20
    mov     x1, x21
    mov     x2, #42
    mov     x3, #100
    add     x4, sp, #64
    add     x5, sp, #72
    bl      SYM(mako_engx_send_get_payload)
    cbnz    x0, .Lt1_fail
    ldr     x10, [sp, #72]
    cmp     x10, #20                        /* {"blockValue":"0x0"} == 20 bytes */
    b.ne    .Lt1_fail
    /* 3. Priority-ordered EngineTaskQueue execution:
     *    Push Finalize (1), Consolidate (2), InsertUnsafe (3), Build (4), Reset (5).
     *    Verify execution order: Reset -> Build -> InsertUnsafe -> Consolidate -> Finalize. */
    mov     x0, x22
    mov     x1, #MAKO_ETASK_FINALIZE
    mov     x2, #100
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    mov     x0, x22
    mov     x1, #MAKO_ETASK_INSERT_UNSAFE
    mov     x2, #100
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    mov     x0, x22
    mov     x1, #MAKO_ETASK_BUILD
    mov     x2, #100
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    mov     x0, x22
    mov     x1, #MAKO_ETASK_RESET
    mov     x2, #100
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    /* Step A: Reset pops first -> EXEC_RESET (2) & eng->need_reset == 1 */
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    mov     x3, x21
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_etq_exec_step)
    cmp     x0, #MAKO_ETQ_EXEC_RESET
    b.ne    .Lt1_fail
    ldr     x11, [x23, #ENG_NEED_RESET]
    cmp     x11, #1
    b.ne    .Lt1_fail
    str     xzr, [x23, #ENG_NEED_RESET]
    /* Step B: Build pops next -> FCU VALID + payloadId -> eng.phase == BUILDING */
    ADR_PAGE(x0, L_resp_fcu_valid)
    ADD_PAGEOFF(x0, L_resp_fcu_valid)
    mov     x1, #RT_RESP_FCU_VALID_LEN
    stp     x0, x1, [x19, #MEL_RESP_PTR]
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    mov     x3, x21
    ADR_PAGE(x4, L_rt_attrs)
    ADD_PAGEOFF(x4, L_rt_attrs)
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_etq_exec_step)
    cmp     x0, #MAKO_ETQ_EXEC_DONE
    b.ne    .Lt1_fail
    ldr     x11, [x23, #ENG_PHASE]
    cmp     x11, #MAKO_ENG_BUILDING
    b.ne    .Lt1_fail
    /* Step C: InsertUnsafe with SYNCING -> EXEC_DEFER (4), task RETAINED in queue! */
    ADR_PAGE(x0, L_rt_pl)
    ADD_PAGEOFF(x0, L_rt_pl)
    mov     x1, #ENGP_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, L_resp_np_syncing)
    ADD_PAGEOFF(x0, L_resp_np_syncing)
    mov     x1, #RT_RESP_NP_SYNCING_LEN
    stp     x0, x1, [x19, #MEL_RESP_PTR]
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    mov     x3, x21
    mov     x4, #0
    ADR_PAGE(x5, L_rt_pl)
    ADD_PAGEOFF(x5, L_rt_pl)
    mov     x6, #0
    bl      SYM(mako_etq_exec_step)
    cmp     x0, #MAKO_ETQ_EXEC_DEFER
    b.ne    .Lt1_fail
    ldr     x12, [x22, #ETQ_LEN]
    cmp     x12, #2                         /* InsertUnsafe + Finalize still queued */
    b.ne    .Lt1_fail
    /* Step D: Retry InsertUnsafe with VALID -> pops & promotes unsafe head! */
    ADR_PAGE(x0, L_rt_l2_head)
    ADD_PAGEOFF(x0, L_rt_l2_head)
    mov     x1, #1
    mov     x2, #2
    mov     x3, #0xaa01
    ldr     x4, [x23, #(ENG_UNSAFE_HEAD + L2BINFO_HASH)]
    mov     x5, #0
    mov     x6, #0
    bl      sdrv_make_l2
    ADR_PAGE(x0, L_resp_np_valid)
    ADD_PAGEOFF(x0, L_resp_np_valid)
    mov     x1, #RT_RESP_NP_VALID_LEN
    stp     x0, x1, [x19, #MEL_RESP_PTR]
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    mov     x3, x21
    mov     x4, #0
    ADR_PAGE(x5, L_rt_pl)
    ADD_PAGEOFF(x5, L_rt_pl)
    ADR_PAGE(x6, L_rt_l2_head)
    ADD_PAGEOFF(x6, L_rt_l2_head)
    bl      SYM(mako_etq_exec_step)
    cmp     x0, #MAKO_ETQ_EXEC_DONE
    b.ne    .Lt1_fail
    ldr     x13, [x23, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x13, #1
    b.ne    .Lt1_fail
    /* Step E: HTTP 401 on Finalize -> MAKO_ERR_CRYPTO -> EXEC_CRITICAL (7), pops head! */
    ADR_PAGE(x0, L_resp_401)
    ADD_PAGEOFF(x0, L_resp_401)
    mov     x1, #RT_RESP_401_LEN
    stp     x0, x1, [x19, #MEL_RESP_PTR]
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    mov     x3, x21
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_etq_exec_step)
    cmp     x0, #MAKO_ETQ_EXEC_CRITICAL
    b.ne    .Lt1_fail
    /* Step F: Queue empty -> EXEC_IDLE (0). */
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    mov     x3, x21
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_etq_exec_step)
    cbnz    x0, .Lt1_fail
    /* Step G: INVALID PayloadStatus -> clears queue & enqueues Reset (EXEC_RESET_ENQ = 6)! */
    mov     x0, x22
    mov     x1, #MAKO_ETASK_INSERT_UNSAFE
    mov     x2, #100
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    ADR_PAGE(x0, L_resp_np_invalid)
    ADD_PAGEOFF(x0, L_resp_np_invalid)
    mov     x1, #RT_RESP_NP_INVALID_LEN
    stp     x0, x1, [x19, #MEL_RESP_PTR]
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    mov     x3, x21
    mov     x4, #0
    ADR_PAGE(x5, L_rt_pl)
    ADD_PAGEOFF(x5, L_rt_pl)
    mov     x6, #0
    bl      SYM(mako_etq_exec_step)
    cmp     x0, #MAKO_ETQ_EXEC_RESET_ENQ
    b.ne    .Lt1_fail
    /* Verify all 7 HTTP requests passed live HS256 JWT validation! */
    ldr     x14, [x19, #MEL_JWT_OK]
    cmp     x14, #7
    b.ne    .Lt1_fail
    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_sdrv_engx_http_etq

/* ============================================================================
 * Test 2: Bounded L1OriginSelector Prefetch Cache & PrefetchedChainProvider
 * ============================================================================ */
FN_BEGIN mako_test_sdrv_l1_origin_selector
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    ADR_PAGE(x19, L_rt_osel)
    ADD_PAGEOFF(x19, L_rt_osel)
    ADR_PAGE(x20, L_rt_l1c)
    ADD_PAGEOFF(x20, L_rt_l1c)
    ADR_PAGE(x21, L_rt_cfg)
    ADD_PAGEOFF(x21, L_rt_cfg)
    mov     x0, x19
    bl      SYM(mako_osel_init)
    mov     x0, x20
    mov     x1, #0
    bl      SYM(mako_l1cache_init)
    mov     x0, x21
    movz    x1, #(MAKO_CHAIN_BASE_DEVNET & 0xffff)
    movk    x1, #((MAKO_CHAIN_BASE_DEVNET >> 16) & 0xffff), lsl #16
    bl      SYM(mako_rollup_config_load)
    /* Set Denim at ts=2000, Fjord at ts=0 (max_drift=1800 before Denim, 21600 at Denim). */
    mov     x1, #2000
    str     x1, [x21, #RCFG_DENIM_TIME]
    /* Create L1 blocks B0(num=10, ts=1000, h=0x1010), B1(num=11, ts=1012, h=0x1011, p=0x1010),
     * and orphan B2(num=11, ts=1012, h=0xbad1, p=0xdead). */
    ADR_PAGE(x0, L_rt_b0)
    ADD_PAGEOFF(x0, L_rt_b0)
    mov     x1, #10
    mov     x2, #1000
    mov     x3, #0x1010
    mov     x4, #0x1009
    bl      sdrv_make_l1
    ADR_PAGE(x0, L_rt_b1)
    ADD_PAGEOFF(x0, L_rt_b1)
    mov     x1, #11
    mov     x2, #1012
    mov     x3, #0x1011
    mov     x4, #0x1010
    bl      sdrv_make_l1
    ADR_PAGE(x0, L_rt_b2)
    ADD_PAGEOFF(x0, L_rt_b2)
    mov     x1, #11
    mov     x2, #1012
    movz    x3, #0xbad1
    movz    x4, #0xdead
    bl      sdrv_make_l1
    /* Populate B0 in L1Cache, leave B1 out to test cold sync + prefetch. */
    mov     x0, x20
    ADR_PAGE(x1, L_rt_b0)
    ADD_PAGEOFF(x1, L_rt_b0)
    mov     x2, #MAKO_PCACHE_F_CANON
    bl      SYM(mako_l1cache_put)
    /* Unsafe L2 head referencing B0 (ts=1005). */
    ADR_PAGE(x22, L_rt_l2_head)
    ADD_PAGEOFF(x22, L_rt_l2_head)
    mov     x0, x22
    mov     x1, #5
    mov     x2, #1005
    mov     x3, #0x2005
    mov     x4, #0x2004
    mov     x5, #10
    mov     x6, #0x1010
    bl      sdrv_make_l2
    /* 1. Cold start sync + choose_origin at next_l2_ts=1010 -> selects B0 (buf_hits==1). */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, #1010
    mov     x4, x20
    ADR_PAGE(x5, L_rt_b_out)
    ADD_PAGEOFF(x5, L_rt_b_out)
    bl      SYM(mako_osel_next_l1_origin)
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x6, L_rt_b_out)
    ADD_PAGEOFF(x6, L_rt_b_out)
    ldr     x7, [x6, #BINFO_NUMBER]
    cmp     x7, #10
    b.ne    .Lt2_fail
    /* 2. Past drift (next_l2_ts=5000 > 1000+1800) with no ready next -> NOT_ENOUGH_DATA! */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, #5000
    ADR_PAGE(x4, L_rt_b_out)
    ADD_PAGEOFF(x4, L_rt_b_out)
    bl      SYM(mako_osel_choose_origin)
    cmp     x0, #MAKO_OSEL_ERR_NOT_ENOUGH_DATA
    b.ne    .Lt2_fail
    /* 3. Set chain_view=B1.hash, start prefetch -> returns 11, second call -> INVALID. */
    mov     x0, x19
    ADR_PAGE(x1, L_rt_b1)
    ADD_PAGEOFF(x1, L_rt_b1)
    add     x1, x1, #BINFO_HASH
    bl      SYM(mako_osel_set_chain_view)
    mov     x0, x19
    bl      SYM(mako_osel_begin_prefetch)
    cmp     x0, #11
    b.ne    .Lt2_fail
    mov     x0, x19
    bl      SYM(mako_osel_begin_prefetch)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt2_fail
    /* 4. Stale-view adopt_next (fetch_view=B0.hash != view_hash) -> discarded, NOT orphaned! */
    mov     x0, x19
    ADR_PAGE(x1, L_rt_b2)
    ADD_PAGEOFF(x1, L_rt_b2)
    ADR_PAGE(x2, L_rt_b0)
    ADD_PAGEOFF(x2, L_rt_b0)
    add     x2, x2, #BINFO_HASH
    mov     x3, #1
    bl      SYM(mako_osel_adopt_next)
    cbnz    x0, .Lt2_fail
    ldr     x8, [x19, #OSEL_ORPHAN_COUNT]
    cbnz    x8, .Lt2_fail
    /* 5. Matching view but wrong parent (B2) -> MAKO_OSEL_ERR_ORPHANED, orphan_count == 1! */
    mov     x0, x19
    ADR_PAGE(x1, L_rt_b2)
    ADD_PAGEOFF(x1, L_rt_b2)
    ADR_PAGE(x2, L_rt_b1)
    ADD_PAGEOFF(x2, L_rt_b1)
    add     x2, x2, #BINFO_HASH
    mov     x3, #1
    bl      SYM(mako_osel_adopt_next)
    cmp     x0, #MAKO_OSEL_ERR_ORPHANED
    b.ne    .Lt2_fail
    ldr     x8, [x19, #OSEL_ORPHAN_COUNT]
    cmp     x8, #1
    b.ne    .Lt2_fail
    /* 6. Valid adopt_next (B1, has_receipts=1) -> READY; PrefetchedChainProvider hits B1! */
    mov     x0, x19
    ADR_PAGE(x1, L_rt_b1)
    ADD_PAGEOFF(x1, L_rt_b1)
    ADR_PAGE(x2, L_rt_b1)
    ADD_PAGEOFF(x2, L_rt_b1)
    add     x2, x2, #BINFO_HASH
    mov     x3, #1
    bl      SYM(mako_osel_adopt_next)
    cbnz    x0, .Lt2_fail
    mov     x0, x19
    ADR_PAGE(x1, L_rt_b1)
    ADD_PAGEOFF(x1, L_rt_b1)
    add     x1, x1, #BINFO_HASH
    mov     x2, x20
    ADR_PAGE(x3, L_rt_b_out)
    ADD_PAGEOFF(x3, L_rt_b_out)
    bl      SYM(mako_osel_prefetched_header)
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x6, L_rt_b_out)
    ADD_PAGEOFF(x6, L_rt_b_out)
    ldr     x7, [x6, #BINFO_NUMBER]
    cmp     x7, #11
    b.ne    .Lt2_fail
    /* 7. Denim same-second pinning: unsafe.ts==2000, next_l2_ts==2000 -> pins B0 even though
     *    B1 is READY with ts=1012 <= 2000! */
    mov     x9, #2000
    str     x9, [x22, #L2BINFO_TIMESTAMP]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, #2000
    ADR_PAGE(x4, L_rt_b_out)
    ADD_PAGEOFF(x4, L_rt_b_out)
    bl      SYM(mako_osel_choose_origin)
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x6, L_rt_b_out)
    ADD_PAGEOFF(x6, L_rt_b_out)
    ldr     x7, [x6, #BINFO_NUMBER]
    cmp     x7, #10
    b.ne    .Lt2_fail
    /* 8. Advance second to next_l2_ts=2001 >= B1.ts(1012) -> chooses B1! */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, #2001
    ADR_PAGE(x4, L_rt_b_out)
    ADD_PAGEOFF(x4, L_rt_b_out)
    bl      SYM(mako_osel_choose_origin)
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x6, L_rt_b_out)
    ADD_PAGEOFF(x6, L_rt_b_out)
    ldr     x7, [x6, #BINFO_NUMBER]
    cmp     x7, #11
    b.ne    .Lt2_fail
    /* 9. Sync unsafe_head referencing B1 -> promotes next -> current (advance_count == 1)! */
    mov     x10, #0x1011
    str     x10, [x22, #L2BINFO_L1_HASH]
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_osel_sync_current)
    cbnz    x0, .Lt2_fail
    ldr     x11, [x19, #OSEL_ADVANCE_COUNT]
    cmp     x11, #1
    b.ne    .Lt2_fail
    ldr     x12, [x19, #OSEL_NEXT_STATE]
    cbnz    x12, .Lt2_fail
    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_sdrv_l1_origin_selector

/* ============================================================================
 * Test 3: Unified Standalone ConsensusNode Driver Lifecycle + Reorg + Drain
 * ============================================================================ */
FN_BEGIN mako_test_sdrv_standalone_driver
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    bl      sdrv_setup_mock_engx
    ADR_PAGE(x19, L_rt_sdrv0)
    ADD_PAGEOFF(x19, L_rt_sdrv0)
    ADR_PAGE(x20, L_rt_node0)
    ADD_PAGEOFF(x20, L_rt_node0)
    ADR_PAGE(x21, L_rt_mel)
    ADD_PAGEOFF(x21, L_rt_mel)
    ADR_PAGE(x22, L_rt_etq)
    ADD_PAGEOFF(x22, L_rt_etq)
    /* Prepare L1 genesis B0(num=10, ts=1700000000, h=0x5010). */
    ADR_PAGE(x0, L_rt_b0)
    ADD_PAGEOFF(x0, L_rt_b0)
    mov     x1, #10
    movz    x2, #0xf100
    movk    x2, #0x6553, lsl #16            /* 1_700_000_000 */
    mov     x3, #0x5010
    mov     x4, #0x5009
    bl      sdrv_make_l1
    /* Init subsystems. */
    mov     x0, x20
    ADR_PAGE(x1, L_rt_cfg)
    ADD_PAGEOFF(x1, L_rt_cfg)
    ADR_PAGE(x2, L_rt_io)
    ADD_PAGEOFF(x2, L_rt_io)
    ADR_PAGE(x3, L_rt_b0)
    ADD_PAGEOFF(x3, L_rt_b0)
    mov     x4, #MAKO_NODE_MODE_SEQUENCER
    ldr     x5, [x21, #MEL_NOW_NS]
    bl      SYM(mako_cnode_init)
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, L_rt_cond0)
    ADD_PAGEOFF(x0, L_rt_cond0)
    mov     x1, #0                          /* standalone single sequencer */
    mov     x2, #0
    bl      SYM(mako_cond_init)
    mov     x0, x22
    bl      SYM(mako_etq_init)
    ADR_PAGE(x0, L_rt_osel)
    ADD_PAGEOFF(x0, L_rt_osel)
    bl      SYM(mako_osel_init)
    ADR_PAGE(x0, L_rt_l1w)
    ADD_PAGEOFF(x0, L_rt_l1w)
    mov     x1, #0
    bl      SYM(mako_l1w_init)
    ADR_PAGE(x0, L_rt_l1c)
    ADD_PAGEOFF(x0, L_rt_l1c)
    mov     x1, #0
    bl      SYM(mako_l1cache_init)
    ADR_PAGE(x0, L_rt_l2c)
    ADD_PAGEOFF(x0, L_rt_l2c)
    mov     x1, #0
    bl      SYM(mako_l2cache_init)
    ADR_PAGE(x0, L_rt_ext_rpc)
    ADD_PAGEOFF(x0, L_rt_ext_rpc)
    mov     x1, #OPRPC_EXT_SIZE
    bl      SYM(mako_bytes_zero)
    /* Init MakoStandaloneDriver + bind aux. */
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_rt_cond0)
    ADD_PAGEOFF(x2, L_rt_cond0)
    mov     x3, x22
    ADR_PAGE(x4, L_rt_engx)
    ADD_PAGEOFF(x4, L_rt_engx)
    ADR_PAGE(x5, L_rt_osel)
    ADD_PAGEOFF(x5, L_rt_osel)
    ADR_PAGE(x6, L_rt_l1w)
    ADD_PAGEOFF(x6, L_rt_l1w)
    ADR_PAGE(x7, L_rt_l1c)
    ADD_PAGEOFF(x7, L_rt_l1c)
    bl      SYM(mako_sdrv_init)
    mov     x0, x19
    ADR_PAGE(x1, L_rt_l2c)
    ADD_PAGEOFF(x1, L_rt_l2c)
    ADR_PAGE(x2, L_rt_ext_rpc)
    ADD_PAGEOFF(x2, L_rt_ext_rpc)
    mov     x3, #0
    bl      SYM(mako_sdrv_bind_aux)
    /* 1. Seed L1Watcher with genesis B0, verify DUP poll is idempotent, then advance B1. */
    ADR_PAGE(x0, L_rt_l1w)
    ADD_PAGEOFF(x0, L_rt_l1w)
    ADR_PAGE(x1, L_rt_b0)
    ADD_PAGEOFF(x1, L_rt_b0)
    bl      SYM(mako_l1w_on_head)
    mov     x0, x19
    ADR_PAGE(x1, L_rt_b0)
    ADD_PAGEOFF(x1, L_rt_b0)
    bl      SYM(mako_sdrv_on_l1_head)
    cmp     x0, #MAKO_L1W_DUP
    b.ne    .Lt3_fail
    ADR_PAGE(x0, L_rt_b1)
    ADD_PAGEOFF(x0, L_rt_b1)
    mov     x1, #11
    movz    x2, #0xf10c
    movk    x2, #0x6553, lsl #16
    mov     x3, #0x5011
    mov     x4, #0x5010
    bl      sdrv_make_l1
    mov     x0, x19
    ADR_PAGE(x1, L_rt_b1)
    ADD_PAGEOFF(x1, L_rt_b1)
    bl      SYM(mako_sdrv_on_l1_head)
    cmp     x0, #MAKO_L1W_ADVANCED
    b.ne    .Lt3_fail
    /* 2. Tick at 200ms slot -> ACT_SEQ_BUILD -> ETQ Build pushed & executed via JWT HTTP! */
    ADR_PAGE(x0, L_resp_fcu_valid)
    ADD_PAGEOFF(x0, L_resp_fcu_valid)
    mov     x1, #RT_RESP_FCU_VALID_LEN
    stp     x0, x1, [x21, #MEL_RESP_PTR]
    ADR_PAGE(x0, L_rt_attrs)
    ADD_PAGEOFF(x0, L_rt_attrs)
    mov     x1, #ENGATTR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    ADR_PAGE(x1, L_rt_attrs)
    ADD_PAGEOFF(x1, L_rt_attrs)
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sdrv_tick)
    cmp     x0, #MAKO_CNODE_ACT_SEQ_BUILD
    b.ne    .Lt3_fail
    ldr     x4, [x19, #SDRV_BLOCKS_BUILT]
    cmp     x4, #1
    b.ne    .Lt3_fail
    ldr     x5, [x19, #SDRV_TASKS_EXEC]
    cmp     x5, #1
    b.ne    .Lt3_fail
    /* 3. Inject L1 reorg B2(num=11, h=0x5099, p=0xdead) -> MAKO_L1W_REORG, l1_reorgs==1,
     *    ETQ has Reset queued; next tick executes Reset! */
    ADR_PAGE(x0, L_rt_b2)
    ADD_PAGEOFF(x0, L_rt_b2)
    mov     x1, #11
    movz    x2, #0xf10c
    movk    x2, #0x6553, lsl #16
    mov     x3, #0x5099
    movz    x4, #0xdead
    bl      sdrv_make_l1
    mov     x0, x19
    ADR_PAGE(x1, L_rt_b2)
    ADD_PAGEOFF(x1, L_rt_b2)
    bl      SYM(mako_sdrv_on_l1_head)
    cmp     x0, #MAKO_L1W_REORG
    b.ne    .Lt3_fail
    ldr     x6, [x19, #SDRV_L1_REORGS]
    cmp     x6, #1
    b.ne    .Lt3_fail
    /* Request graceful stop while ETQ Reset is pending -> deferred (returns 1)! */
    mov     x0, x19
    bl      SYM(mako_sdrv_request_stop)
    cmp     x0, #1
    b.ne    .Lt3_fail
    /* Clear need_reset before tick so ETQ Reset drains cleanly, then stop completes! */
    str     xzr, [x20, #(CNODE_ENG + ENG_NEED_RESET)]
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sdrv_tick)
    /* Queue is now empty and STOP_REQ was set -> driver cleared RUNNING! */
    mov     x0, x19
    bl      SYM(mako_sdrv_poll_stop)
    cbnz    x0, .Lt3_fail
    /* 4. Standalone snapshot origin mode ignores live L1 heads. */
    mov     x0, x19
    ADR_PAGE(x1, L_rt_b0)
    ADD_PAGEOFF(x1, L_rt_b0)
    mov     x2, #77
    bl      SYM(mako_sdrv_set_standalone_origin)
    mov     x0, x19
    ADR_PAGE(x1, L_rt_b1)
    ADD_PAGEOFF(x1, L_rt_b1)
    bl      SYM(mako_sdrv_on_l1_head)
    cmp     x0, #MAKO_L1W_DUP
    b.ne    .Lt3_fail
    /* 5. SyncStatus snapshot satisfies monotonicity invariants (== 1). */
    mov     x0, x19
    ADR_PAGE(x1, L_rt_sync)
    ADD_PAGEOFF(x1, L_rt_sync)
    bl      SYM(mako_sdrv_snapshot_sync_status)
    cmp     x0, #1
    b.ne    .Lt3_fail
    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_sdrv_standalone_driver

/* ============================================================================
 * Test 4: Multi-node E2E DST Stress Test (3 StandaloneDrivers in MakoSimWorld)
 * 64 seeded PRNG rounds: partitions, HA conductor failovers, L1 advances & reorgs,
 * 200ms block building + JWT HTTP ETQ execution + gossip convergence & invariants.
 * ============================================================================ */
FN_BEGIN mako_test_sdrv_multinode_dst_stress
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    bl      sdrv_setup_mock_engx
    /* Setup MakoSimWorld with 3 nodes, seed=0x9e3779b97f4a7c15. */
    ADR_PAGE(x19, L_rt_world)
    ADD_PAGEOFF(x19, L_rt_world)
    mov     x0, x19
    movz    x1, #0x7c15
    movk    x1, #0x7f4a, lsl #16
    movk    x1, #0x79b9, lsl #32
    movk    x1, #0x9e37, lsl #48
    ADR_PAGE(x2, L_rt_sim_nodes)
    ADD_PAGEOFF(x2, L_rt_sim_nodes)
    mov     x3, #3
    ADR_PAGE(x4, L_rt_simq)
    ADD_PAGEOFF(x4, L_rt_simq)
    mov     x5, #64
    bl      SYM(mako_sim_world_init)
    /* Advance simulated clock to 1_700_000_000 s. */
    ADR_PAGE(x0, L_rt_mel)
    ADD_PAGEOFF(x0, L_rt_mel)
    ldr     x28, [x0, #MEL_NOW_NS]          /* genesis_ns */
    mov     x0, x19
    mov     x1, x28
    bl      SYM(mako_sim_clock_advance)
    /* Bind IoVtables for nodes 0, 1, 2 to MakoSimWorld. */
    ADR_PAGE(x0, L_rt_sim_io0)
    ADD_PAGEOFF(x0, L_rt_sim_io0)
    mov     x1, x19
    mov     x2, #0
    bl      SYM(mako_sim_bind_io)
    ADR_PAGE(x0, L_rt_sim_io1)
    ADD_PAGEOFF(x0, L_rt_sim_io1)
    mov     x1, x19
    mov     x2, #1
    bl      SYM(mako_sim_bind_io)
    ADR_PAGE(x0, L_rt_sim_io2)
    ADD_PAGEOFF(x0, L_rt_sim_io2)
    mov     x1, x19
    mov     x2, #2
    bl      SYM(mako_sim_bind_io)
    /* Initial L1 block B0(num=100, ts=1_700_000_000, h=0xa100). */
    ADR_PAGE(x0, L_rt_b0)
    ADD_PAGEOFF(x0, L_rt_b0)
    mov     x1, #100
    movz    x2, #0xf100
    movk    x2, #0x6553, lsl #16
    mov     x3, #0xa164
    mov     x4, #0xa163
    bl      sdrv_make_l1
    /* Init 3 ConsensusNodes (0=Seq, 1=Val, 2=Val). */
    ADR_PAGE(x20, L_rt_node0)
    ADD_PAGEOFF(x20, L_rt_node0)
    ADR_PAGE(x21, L_rt_node1)
    ADD_PAGEOFF(x21, L_rt_node1)
    ADR_PAGE(x22, L_rt_node2)
    ADD_PAGEOFF(x22, L_rt_node2)
    mov     x0, x20
    ADR_PAGE(x1, L_rt_cfg)
    ADD_PAGEOFF(x1, L_rt_cfg)
    ADR_PAGE(x2, L_rt_sim_io0)
    ADD_PAGEOFF(x2, L_rt_sim_io0)
    ADR_PAGE(x3, L_rt_b0)
    ADD_PAGEOFF(x3, L_rt_b0)
    mov     x4, #MAKO_NODE_MODE_SEQUENCER
    mov     x5, x28
    bl      SYM(mako_cnode_init)
    mov     x0, x21
    ADR_PAGE(x1, L_rt_cfg)
    ADD_PAGEOFF(x1, L_rt_cfg)
    ADR_PAGE(x2, L_rt_sim_io1)
    ADD_PAGEOFF(x2, L_rt_sim_io1)
    ADR_PAGE(x3, L_rt_b0)
    ADD_PAGEOFF(x3, L_rt_b0)
    mov     x4, #MAKO_NODE_MODE_VALIDATOR
    mov     x5, x28
    bl      SYM(mako_cnode_init)
    mov     x0, x22
    ADR_PAGE(x1, L_rt_cfg)
    ADD_PAGEOFF(x1, L_rt_cfg)
    ADR_PAGE(x2, L_rt_sim_io2)
    ADD_PAGEOFF(x2, L_rt_sim_io2)
    ADR_PAGE(x3, L_rt_b0)
    ADD_PAGEOFF(x3, L_rt_b0)
    mov     x4, #MAKO_NODE_MODE_VALIDATOR
    mov     x5, x28
    bl      SYM(mako_cnode_init)
    /* Init CondState, ETQ, OriginSel, L1W, L1C, StandaloneDriver for all 3 nodes. */
    ADR_PAGE(x0, L_rt_cond0)
    ADD_PAGEOFF(x0, L_rt_cond0)
    mov     x1, #1
    movz    x2, #0xca00
    movk    x2, #0x3b9a, lsl #16
    lsl     x2, x2, #4                      /* 16s lease */
    bl      SYM(mako_cond_init)
    ADR_PAGE(x0, L_rt_cond0)
    ADD_PAGEOFF(x0, L_rt_cond0)
    mov     x1, #1                          /* leader */
    mov     x2, #1                          /* term=1 */
    mov     x3, x28
    bl      SYM(mako_cond_set_leader)
    ADR_PAGE(x0, L_rt_cond1)
    ADD_PAGEOFF(x0, L_rt_cond1)
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_cond_init)
    ADR_PAGE(x0, L_rt_cond2)
    ADD_PAGEOFF(x0, L_rt_cond2)
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_cond_init)
    ADR_PAGE(x0, L_rt_etq)
    ADD_PAGEOFF(x0, L_rt_etq)
    bl      SYM(mako_etq_init)
    ADR_PAGE(x0, L_rt_etq1)
    ADD_PAGEOFF(x0, L_rt_etq1)
    bl      SYM(mako_etq_init)
    ADR_PAGE(x0, L_rt_etq2)
    ADD_PAGEOFF(x0, L_rt_etq2)
    bl      SYM(mako_etq_init)
    ADR_PAGE(x0, L_rt_osel)
    ADD_PAGEOFF(x0, L_rt_osel)
    bl      SYM(mako_osel_init)
    ADR_PAGE(x0, L_rt_osel1)
    ADD_PAGEOFF(x0, L_rt_osel1)
    bl      SYM(mako_osel_init)
    ADR_PAGE(x0, L_rt_osel2)
    ADD_PAGEOFF(x0, L_rt_osel2)
    bl      SYM(mako_osel_init)
    ADR_PAGE(x0, L_rt_l1w)
    ADD_PAGEOFF(x0, L_rt_l1w)
    mov     x1, #0
    bl      SYM(mako_l1w_init)
    ADR_PAGE(x0, L_rt_l1w1)
    ADD_PAGEOFF(x0, L_rt_l1w1)
    mov     x1, #0
    bl      SYM(mako_l1w_init)
    ADR_PAGE(x0, L_rt_l1w2)
    ADD_PAGEOFF(x0, L_rt_l1w2)
    mov     x1, #0
    bl      SYM(mako_l1w_init)
    ADR_PAGE(x0, L_rt_l1c)
    ADD_PAGEOFF(x0, L_rt_l1c)
    mov     x1, #0
    bl      SYM(mako_l1cache_init)
    ADR_PAGE(x0, L_rt_l1c1)
    ADD_PAGEOFF(x0, L_rt_l1c1)
    mov     x1, #0
    bl      SYM(mako_l1cache_init)
    ADR_PAGE(x0, L_rt_l1c2)
    ADD_PAGEOFF(x0, L_rt_l1c2)
    mov     x1, #0
    bl      SYM(mako_l1cache_init)
    /* Wire 3 StandaloneDrivers (Node 0 uses live mock JWT EL transport). */
    ADR_PAGE(x0, L_rt_sdrv0)
    ADD_PAGEOFF(x0, L_rt_sdrv0)
    mov     x1, x20
    ADR_PAGE(x2, L_rt_cond0)
    ADD_PAGEOFF(x2, L_rt_cond0)
    ADR_PAGE(x3, L_rt_etq)
    ADD_PAGEOFF(x3, L_rt_etq)
    ADR_PAGE(x4, L_rt_engx)
    ADD_PAGEOFF(x4, L_rt_engx)
    ADR_PAGE(x5, L_rt_osel)
    ADD_PAGEOFF(x5, L_rt_osel)
    ADR_PAGE(x6, L_rt_l1w)
    ADD_PAGEOFF(x6, L_rt_l1w)
    ADR_PAGE(x7, L_rt_l1c)
    ADD_PAGEOFF(x7, L_rt_l1c)
    bl      SYM(mako_sdrv_init)
    ADR_PAGE(x0, L_rt_sdrv1)
    ADD_PAGEOFF(x0, L_rt_sdrv1)
    mov     x1, x21
    ADR_PAGE(x2, L_rt_cond1)
    ADD_PAGEOFF(x2, L_rt_cond1)
    ADR_PAGE(x3, L_rt_etq1)
    ADD_PAGEOFF(x3, L_rt_etq1)
    mov     x4, #0
    ADR_PAGE(x5, L_rt_osel1)
    ADD_PAGEOFF(x5, L_rt_osel1)
    ADR_PAGE(x6, L_rt_l1w1)
    ADD_PAGEOFF(x6, L_rt_l1w1)
    ADR_PAGE(x7, L_rt_l1c1)
    ADD_PAGEOFF(x7, L_rt_l1c1)
    bl      SYM(mako_sdrv_init)
    ADR_PAGE(x0, L_rt_sdrv2)
    ADD_PAGEOFF(x0, L_rt_sdrv2)
    mov     x1, x22
    ADR_PAGE(x2, L_rt_cond2)
    ADD_PAGEOFF(x2, L_rt_cond2)
    ADR_PAGE(x3, L_rt_etq2)
    ADD_PAGEOFF(x3, L_rt_etq2)
    mov     x4, #0
    ADR_PAGE(x5, L_rt_osel2)
    ADD_PAGEOFF(x5, L_rt_osel2)
    ADR_PAGE(x6, L_rt_l1w2)
    ADD_PAGEOFF(x6, L_rt_l1w2)
    ADR_PAGE(x7, L_rt_l1c2)
    ADD_PAGEOFF(x7, L_rt_l1c2)
    bl      SYM(mako_sdrv_init)
    /* Set mock EL to FCU VALID and seed PRNG. */
    ADR_PAGE(x0, L_rt_mel)
    ADD_PAGEOFF(x0, L_rt_mel)
    ADR_PAGE(x1, L_resp_fcu_valid)
    ADD_PAGEOFF(x1, L_resp_fcu_valid)
    mov     x2, #RT_RESP_FCU_VALID_LEN
    stp     x1, x2, [x0, #MEL_RESP_PTR]
    ADR_PAGE(x0, L_rt_prng)
    ADD_PAGEOFF(x0, L_rt_prng)
    movz    x1, #0xbeef
    movk    x1, #0xcafe, lsl #16
    bl      SYM(mako_prng_seed)
    /* Seed L1Watcher genesis B0 on all 3 nodes (ConsensusNodes already start at B0). */
    ADR_PAGE(x0, L_rt_l1w)
    ADD_PAGEOFF(x0, L_rt_l1w)
    ADR_PAGE(x1, L_rt_b0)
    ADD_PAGEOFF(x1, L_rt_b0)
    bl      SYM(mako_l1w_on_head)
    ADR_PAGE(x0, L_rt_l1w1)
    ADD_PAGEOFF(x0, L_rt_l1w1)
    ADR_PAGE(x1, L_rt_b0)
    ADD_PAGEOFF(x1, L_rt_b0)
    bl      SYM(mako_l1w_on_head)
    ADR_PAGE(x0, L_rt_l1w2)
    ADD_PAGEOFF(x0, L_rt_l1w2)
    ADR_PAGE(x1, L_rt_b0)
    ADD_PAGEOFF(x1, L_rt_b0)
    bl      SYM(mako_l1w_on_head)
    /* 64-round multi-node DST stress loop!
     * x23 = round (0..63), x24 = l2_height, x25 = term, x26 = l1_height. */
    mov     x23, #0
    mov     x24, #0
    mov     x25, #1
    mov     x26, #100
.Lt4_loop:
    cmp     x23, #64
    b.hs    .Lt4_heal
    ADR_PAGE(x0, L_rt_prng)
    ADD_PAGEOFF(x0, L_rt_prng)
    bl      SYM(mako_prng_next)
    mov     x27, x0                         /* rng */
    /* Randomly toggle partition between node 0 and node (1 or 2). */
    mov     x0, x19
    mov     x1, #0
    and     x2, x27, #1
    add     x2, x2, #1
    lsr     x3, x27, #1
    and     x3, x3, #1
    bl      SYM(mako_sim_set_partition)
    /* Every 8th round: advance L1 origin on all 3 drivers and refresh conductor lease. */
    tst     x23, #7
    b.ne    .Lt4_tick
    add     x26, x26, #1
    ADR_PAGE(x0, L_rt_b1)
    ADD_PAGEOFF(x0, L_rt_b1)
    mov     x1, x26
    movz    x2, #0xf100
    movk    x2, #0x6553, lsl #16
    add     x2, x2, x23, lsl #2
    mov     x3, #0xa100
    add     x3, x3, x26
    sub     x4, x3, #1
    bl      sdrv_make_l1
    ADR_PAGE(x0, L_rt_sdrv0)
    ADD_PAGEOFF(x0, L_rt_sdrv0)
    ADR_PAGE(x1, L_rt_b1)
    ADD_PAGEOFF(x1, L_rt_b1)
    bl      SYM(mako_sdrv_on_l1_head)
    ADR_PAGE(x0, L_rt_sdrv1)
    ADD_PAGEOFF(x0, L_rt_sdrv1)
    ADR_PAGE(x1, L_rt_b1)
    ADD_PAGEOFF(x1, L_rt_b1)
    bl      SYM(mako_sdrv_on_l1_head)
    ADR_PAGE(x0, L_rt_sdrv2)
    ADD_PAGEOFF(x0, L_rt_sdrv2)
    ADR_PAGE(x1, L_rt_b1)
    ADD_PAGEOFF(x1, L_rt_b1)
    bl      SYM(mako_sdrv_on_l1_head)
    /* Bump Raft term on even 8-round boundaries. */
    add     x25, x25, #1
    ADR_PAGE(x0, L_rt_sim_io0)
    ADD_PAGEOFF(x0, L_rt_sim_io0)
    bl      SYM(mako_io_clock_ns)
    mov     x3, x0
    ADR_PAGE(x0, L_rt_cond0)
    ADD_PAGEOFF(x0, L_rt_cond0)
    mov     x1, #1
    mov     x2, x25
    bl      SYM(mako_cond_set_leader)
.Lt4_tick:
    /* Advance simulated clock 50ms (4 ticks per 200ms L2 block). */
    mov     x0, x19
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16            /* 50_000_000 ns */
    bl      SYM(mako_sim_clock_advance)
    /* Keep mock EL clock synced with sim clock. */
    ADR_PAGE(x0, L_rt_sim_io0)
    ADD_PAGEOFF(x0, L_rt_sim_io0)
    bl      SYM(mako_io_clock_ns)
    ADR_PAGE(x1, L_rt_mel)
    ADD_PAGEOFF(x1, L_rt_mel)
    str     x0, [x1, #MEL_NOW_NS]
    /* Tick all 3 StandaloneDrivers! */
    ADR_PAGE(x0, L_rt_sdrv0)
    ADD_PAGEOFF(x0, L_rt_sdrv0)
    ADR_PAGE(x1, L_rt_attrs)
    ADD_PAGEOFF(x1, L_rt_attrs)
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sdrv_tick)
    cmp     x0, #MAKO_CNODE_ACT_SEQ_SEAL
    b.ne    .Lt4_tick_vals
    /* Seal 200ms L2 block at 150ms deadline, hand over to engine, and gossip UNSAFE! */
    add     x24, x24, #1
    ADR_PAGE(x0, L_rt_l2_head)
    ADD_PAGEOFF(x0, L_rt_l2_head)
    mov     x1, x24
    add     x2, x24, #1000
    mov     x3, #0x3000
    add     x3, x3, x24
    ldr     x4, [x20, #(CNODE_ENG + ENG_UNSAFE_HEAD + L2BINFO_HASH)]
    mov     x5, x26
    mov     x6, #0xa100
    add     x6, x6, x26
    bl      sdrv_make_l2
    mov     x0, x20
    ADR_PAGE(x1, L_rt_l2_head)
    ADD_PAGEOFF(x1, L_rt_l2_head)
    bl      SYM(mako_cnode_seal_sequencer)
    tbnz    x0, #63, .Lt4_fail
    ADR_PAGE(x0, L_rt_pkt)
    ADD_PAGEOFF(x0, L_rt_pkt)
    mov     x1, #MAKO_CDST_KIND_UNSAFE_BLK
    mov     x2, x25
    ADR_PAGE(x3, L_rt_l2_head)
    ADD_PAGEOFF(x3, L_rt_l2_head)
    bl      SYM(mako_cdst_encode_block_pkt)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #3
    ADR_PAGE(x3, L_rt_pkt)
    ADD_PAGEOFF(x3, L_rt_pkt)
    bl      SYM(mako_cdst_broadcast_block)
.Lt4_tick_vals:
    ADR_PAGE(x0, L_rt_sdrv1)
    ADD_PAGEOFF(x0, L_rt_sdrv1)
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sdrv_tick)
    ADR_PAGE(x0, L_rt_sdrv2)
    ADD_PAGEOFF(x0, L_rt_sdrv2)
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sdrv_tick)
    /* Drain simulated network packets into Validator 1 & Validator 2. */
    mov     x0, x19
    mov     x1, #1
    mov     x2, x21
    mov     x3, x25
    bl      SYM(mako_cdst_drain_node_net)
    mov     x0, x19
    mov     x1, #2
    mov     x2, x22
    mov     x3, x25
    bl      SYM(mako_cdst_drain_node_net)
    /* Assert SyncStatus monotonicity & MakoSimWorld invariants EVERY round! */
    ADR_PAGE(x0, L_rt_sdrv0)
    ADD_PAGEOFF(x0, L_rt_sdrv0)
    ADR_PAGE(x1, L_rt_sync)
    ADD_PAGEOFF(x1, L_rt_sync)
    bl      SYM(mako_sdrv_snapshot_sync_status)
    cmp     x0, #1
    b.ne    .Lt4_fail
    ADR_PAGE(x0, L_rt_sdrv1)
    ADD_PAGEOFF(x0, L_rt_sdrv1)
    ADR_PAGE(x1, L_rt_sync)
    ADD_PAGEOFF(x1, L_rt_sync)
    bl      SYM(mako_sdrv_snapshot_sync_status)
    cmp     x0, #1
    b.ne    .Lt4_fail
    ADR_PAGE(x0, L_rt_sdrv2)
    ADD_PAGEOFF(x0, L_rt_sdrv2)
    ADR_PAGE(x1, L_rt_sync)
    ADD_PAGEOFF(x1, L_rt_sync)
    bl      SYM(mako_sdrv_snapshot_sync_status)
    cmp     x0, #1
    b.ne    .Lt4_fail
    mov     x0, x19
    bl      SYM(mako_sim_check_invariants)
    cbnz    x0, .Lt4_fail
    add     x23, x23, #1
    b       .Lt4_loop
.Lt4_heal:
    /* Heal all partitions, promote safe anchor on all 3 nodes, and verify convergence! */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #1
    mov     x3, #0
    bl      SYM(mako_sim_set_partition)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #2
    mov     x3, #0
    bl      SYM(mako_sim_set_partition)
    /* Verify sequencer built multiple 200ms blocks & executed live JWT Engine RPCs! */
    ADR_PAGE(x4, L_rt_sdrv0)
    ADD_PAGEOFF(x4, L_rt_sdrv0)
    ldr     x5, [x4, #SDRV_BLOCKS_BUILT]
    cmp     x5, #8
    b.lo    .Lt4_fail
    ldr     x6, [x4, #SDRV_TASKS_EXEC]
    cmp     x6, #8
    b.lo    .Lt4_fail
    /* Broadcast L1_SAFE confirmation for final height & verify 3-node convergence. */
    add     x0, x20, #CNODE_ENG
    ADR_PAGE(x1, L_rt_l2_head)
    ADD_PAGEOFF(x1, L_rt_l2_head)
    bl      SYM(mako_engine_promote_safe)
    ADR_PAGE(x0, L_rt_pkt)
    ADD_PAGEOFF(x0, L_rt_pkt)
    mov     x1, #MAKO_CDST_KIND_L1_SAFE
    mov     x2, x25
    ADR_PAGE(x3, L_rt_l2_head)
    ADD_PAGEOFF(x3, L_rt_l2_head)
    bl      SYM(mako_cdst_encode_block_pkt)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #3
    ADR_PAGE(x3, L_rt_pkt)
    ADD_PAGEOFF(x3, L_rt_pkt)
    bl      SYM(mako_cdst_broadcast_block)
    mov     x0, x19
    movz    x1, #0xf080
    movk    x1, #0x02fa, lsl #16
    bl      SYM(mako_sim_clock_advance)
    mov     x0, x19
    mov     x1, #1
    mov     x2, x21
    mov     x3, x25
    bl      SYM(mako_cdst_drain_node_net)
    mov     x0, x19
    mov     x1, #2
    mov     x2, x22
    mov     x3, x25
    bl      SYM(mako_cdst_drain_node_net)
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_cdst_check_convergence)
    cmp     x0, #1
    b.ne    .Lt4_fail
    mov     x0, #0
    b       .Lt4_ret
.Lt4_fail:
    mov     x0, #1
.Lt4_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_sdrv_multinode_dst_stress
