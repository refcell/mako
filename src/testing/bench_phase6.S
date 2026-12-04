/* Phase 6 verified AArch64 microbenchmarks (Phases 7-9 modules):
 * MPT ListWalker, Host Service HintType parser, Challenger Driver attempt step,
 * TrieDB Holocene extra_data codec, SP1 PLONK seal encoder, Witness JSON-RPC builder,
 * Nitro TEE COSE_Sign1 + CRL host check, Prover Service session ID, LRU RPC Cache,
 * multi-worker ZK Prover Pool DST, and Nitro TEE Registrar DST. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
L_bp6_lw:    .ascii "list_walker_idx"
L_bp6_hs:    .ascii "hsvc_hint_parse"
L_bp6_cd:    .ascii "cdrv_attempt_step"
L_bp6_th:    .ascii "triedb_holocene"
L_bp6_zk:    .ascii "zk_plonk_seal"
L_bp6_wr:    .ascii "wrpc_req_build"
L_bp6_cs:    .ascii "tee_cose_parse"
L_bp6_ps:    .ascii "psrv_session_id"
L_bp6_rc:    .ascii "rcache_lru_get"
L_bp6_dz:    .ascii "dst_zkworker_16s"
L_bp6_dr:    .ascii "dst_registrar_16s"
L_bp6_hstr:  .ascii "l2-account-proof"
L_bp6_ns:    .ascii "base"
L_bp6_crl:   .ascii "nitro-enclave.s3.us-east-1.amazonaws.com"

.text
.p2align 2

/* 1. u64 mako_bench_list_walker(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_list_walker
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..47]=rlp9, [48..175]=items[4] (128B) */
    mov     x20, x0
    add     x0, sp, #48
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb6_lw_loop:
    cbz     x20, .Lb6_lw_done
    sub     x20, x20, #1
    mov     x0, #0x1234
    add     x1, sp, #32
    bl      SYM(mako_mpt_rlp_index_encode)
    add     x0, sp, #48
    mov     x1, #4
    bl      SYM(mako_mpt_list_reorder_zero)
    b       .Lb6_lw_loop
.Lb6_lw_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bench_list_walker

/* 2. u64 mako_bench_hsvc_hints(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_hsvc_hints
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb6_hs_loop:
    cbz     x20, .Lb6_hs_done
    sub     x20, x20, #1
    ADR_PAGE(x0, L_bp6_hstr)
    ADD_PAGEOFF(x0, L_bp6_hstr)
    mov     x1, #16
    bl      SYM(mako_hsvc_parse_hint_type)
    b       .Lb6_hs_loop
.Lb6_hs_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_hsvc_hints

/* 3. u64 mako_bench_cdrv_attempt(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_cdrv_attempt
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..95]=MakoDisputeAttempt (64B) */
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb6_cd_loop:
    cbz     x20, .Lb6_cd_done
    sub     x20, x20, #1
    add     x0, sp, #32
    mov     x1, #7
    mov     x2, #0
    mov     x3, #1
    mov     x4, #100
    mov     x5, #1
    bl      SYM(mako_cdrv_attempt_init)
    add     x0, sp, #32
    mov     x1, #150
    mov     x2, #300
    bl      SYM(mako_cdrv_attempt_need)
    b       .Lb6_cd_loop
.Lb6_cd_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bench_cdrv_attempt

/* 4. u64 mako_bench_triedb_holocene(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_triedb_holocene
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..47]=out9(16B), [48..55]=params8, [64]=denom, [72]=elast */
    mov     x20, x0
    str     xzr, [sp, #48]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb6_th_loop:
    cbz     x20, .Lb6_th_done
    sub     x20, x20, #1
    add     x0, sp, #32
    add     x1, sp, #48
    mov     x2, #50
    mov     x3, #6
    bl      SYM(mako_exec_encode_holocene_extra)
    add     x0, sp, #32
    mov     x1, #9
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_exec_decode_holocene_extra)
    b       .Lb6_th_loop
.Lb6_th_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bench_triedb_holocene

/* 5. u64 mako_bench_zk_plonk_seal(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_zk_plonk_seal
    sub     sp, sp, #272
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63]=vkey32, [64..127]=proof64, [128..255]=out128, [256]=written */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    mov     w1, #0x5a
    strb    w1, [sp, #32]
    strb    w1, [sp, #64]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb6_zk_loop:
    cbz     x20, .Lb6_zk_done
    sub     x20, x20, #1
    add     x0, sp, #128
    mov     x1, #128
    mov     x2, #2
    add     x3, sp, #32
    add     x4, sp, #64
    mov     x5, #64
    mov     x6, #0
    add     x7, sp, #256
    bl      SYM(mako_zk_encode_plonk_seal)
    b       .Lb6_zk_loop
.Lb6_zk_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #272
    ret
FN_END mako_bench_zk_plonk_seal

/* 6. u64 mako_bench_wrpc_req(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_wrpc_req
    sub     sp, sp, #224
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..191]=out(160B), [192]=out_len */
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb6_wr_loop:
    cbz     x20, .Lb6_wr_done
    sub     x20, x20, #1
    mov     x0, #7
    mov     x1, #0x2a
    add     x2, sp, #32
    mov     x3, #160
    add     x4, sp, #192
    bl      SYM(mako_wrpc_req_exec_witness)
    b       .Lb6_wr_loop
.Lb6_wr_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #224
    ret
FN_END mako_bench_wrpc_req

/* 7. u64 mako_bench_tee_cose(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_tee_cose
    sub     sp, sp, #240
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..159]=cose115(128B), [160..223]=MakoCoseSign1(64B) */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    /* Build compact Nitro COSE_Sign1 (115B) on stack. */
    movz    x1, #0x84d2
    movk    x1, #0xa144, lsl #16
    movk    x1, #0x3801, lsl #32
    movk    x1, #0xa022, lsl #48
    str     x1, [sp, #32]
    mov     w2, #0x48               /* 8-byte payload bstr */
    strb    w2, [sp, #40]
    movz    w3, #0x6058             /* 0x58 0x60 = 96-byte sig bstr */
    strh    w3, [sp, #49]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb6_cs_loop:
    cbz     x20, .Lb6_cs_done
    sub     x20, x20, #1
    add     x0, sp, #32
    mov     x1, #115
    add     x2, sp, #160
    bl      SYM(mako_cose_parse_sign1)
    ADR_PAGE(x0, L_bp6_crl)
    ADD_PAGEOFF(x0, L_bp6_crl)
    mov     x1, #40
    bl      SYM(mako_reg_crl_host_allowed)
    b       .Lb6_cs_loop
.Lb6_cs_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #240
    ret
FN_END mako_bench_tee_cose

/* 8. u64 mako_bench_psrv_sid(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_psrv_sid
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63]=root32, [64..95]=out32 */
    mov     x20, x0
    mov     x1, #0x42
    stp     x1, x1, [sp, #32]
    stp     x1, x1, [sp, #48]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb6_ps_loop:
    cbz     x20, .Lb6_ps_done
    sub     x20, x20, #1
    add     x0, sp, #64
    ADR_PAGE(x1, L_bp6_ns)
    ADD_PAGEOFF(x1, L_bp6_ns)
    mov     x2, #4
    mov     x3, #42
    add     x4, sp, #32
    bl      SYM(mako_psrv_derive_session_id)
    b       .Lb6_ps_loop
.Lb6_ps_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bench_psrv_sid

/* 9. u64 mako_bench_rcache_lru(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_rcache_lru
    sub     sp, sp, #864
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32]=reorged, [48..111]=cache(64B), [112..623]=entries[4](512B),
     * [624..751]=blk(128B), [752..863] -> pad to 896! */
    mov     x20, x0
    add     x0, sp, #48
    add     x1, sp, #112
    mov     x2, #4
    bl      SYM(mako_rcache_init)
    add     x0, sp, #624
    mov     x1, #100
    mov     x2, #0x111
    mov     x3, #0x100
    bl      SYM(mako_sim_reg_fill_blk)
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb6_rc_loop:
    cbz     x20, .Lb6_rc_done
    sub     x20, x20, #1
    add     x0, sp, #48
    add     x1, sp, #624
    add     x2, sp, #32
    bl      SYM(mako_rcache_check_reorg_and_put)
    add     x0, sp, #48
    mov     x1, #100
    add     x2, sp, #624
    bl      SYM(mako_rcache_get)
    b       .Lb6_rc_loop
.Lb6_rc_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #864
    ret
FN_END mako_bench_rcache_lru

/* 10. u64 mako_bench_dst_zkworker(u64 seeds) -> elapsed_ns. */
FN_BEGIN mako_bench_dst_zkworker
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x0, #1
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_sim_zkworker_swarm)
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_dst_zkworker

/* 11. u64 mako_bench_dst_registrar(u64 seeds) -> elapsed_ns. */
FN_BEGIN mako_bench_dst_registrar
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x0, #1
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_sim_registrar_swarm)
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_dst_registrar

/* 12. void mako_bench_run_phase6a(void). Runs first 6 Phase 6 benchmarks. */
FN_BEGIN mako_bench_run_phase6a
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #262144
    bl      SYM(mako_bench_list_walker)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_lw)
    ADD_PAGEOFF(x0, L_bp6_lw)
    mov     x1, #15
    mov     x2, #262144
    bl      SYM(mako_bench_report)
    mov     x0, #262144
    bl      SYM(mako_bench_hsvc_hints)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_hs)
    ADD_PAGEOFF(x0, L_bp6_hs)
    mov     x1, #15
    mov     x2, #262144
    bl      SYM(mako_bench_report)
    mov     x0, #262144
    bl      SYM(mako_bench_cdrv_attempt)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_cd)
    ADD_PAGEOFF(x0, L_bp6_cd)
    mov     x1, #17
    mov     x2, #262144
    bl      SYM(mako_bench_report)
    mov     x0, #262144
    bl      SYM(mako_bench_triedb_holocene)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_th)
    ADD_PAGEOFF(x0, L_bp6_th)
    mov     x1, #15
    mov     x2, #262144
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_zk_plonk_seal)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_zk)
    ADD_PAGEOFF(x0, L_bp6_zk)
    mov     x1, #13
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_wrpc_req)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_wr)
    ADD_PAGEOFF(x0, L_bp6_wr)
    mov     x1, #14
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_phase6a

/* 13. void mako_bench_run_phase6(void). Runs all 11 Phase 6 verified benchmarks. */
FN_BEGIN mako_bench_run_phase6
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_bench_run_phase6a)
    mov     x0, #65536
    bl      SYM(mako_bench_tee_cose)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_cs)
    ADD_PAGEOFF(x0, L_bp6_cs)
    mov     x1, #14
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_psrv_sid)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_ps)
    ADD_PAGEOFF(x0, L_bp6_ps)
    mov     x1, #15
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_rcache_lru)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_rc)
    ADD_PAGEOFF(x0, L_bp6_rc)
    mov     x1, #14
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #16
    bl      SYM(mako_bench_dst_zkworker)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_dz)
    ADD_PAGEOFF(x0, L_bp6_dz)
    mov     x1, #16
    mov     x2, #16
    bl      SYM(mako_bench_report)
    mov     x0, #16
    bl      SYM(mako_bench_dst_registrar)
    mov     x3, x0
    ADR_PAGE(x0, L_bp6_dr)
    ADD_PAGEOFF(x0, L_bp6_dr)
    mov     x1, #17
    mov     x2, #16
    bl      SYM(mako_bench_report)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_phase6
