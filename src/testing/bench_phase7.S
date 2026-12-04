/* Phase 7 verified AArch64 microbenchmarks (Phases 10-11 modules):
 * DGF createWithInitData ABI calldata, L2 chain provider hint format,
 * Challenger proof session ID + bond-claim batch planner, Nitro Enclave vsock
 * frame R/W + pool circuit-breaker scheduler, SP1 ZK aggregation vkey/continuity
 * + packed commit digest, official PerChainConfig rollupConfigHash, Admin RPC
 * parse/dispatch/encode, Proposer Pipeline 16-seed DST, and Nitro+ZK Agg DST. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
L_bp7_dgf:   .ascii "dgf_create_cd"
L_bp7_l2p:   .ascii "l2p_hint_hash"
L_bp7_sid:   .ascii "cadp_sess_id"
L_bp7_bnd:   .ascii "cadp_bond_plan"
L_bp7_vs:    .ascii "nitro_vsock_rw"
L_bp7_np:    .ascii "nitro_pool_sched"
L_bp7_zkc:   .ascii "zkagg_vkey_cont"
L_bp7_zkm:   .ascii "zkagg_commit"
L_bp7_pcc:   .ascii "pcc_rollup_hash"
L_bp7_adm:   .ascii "adm_rpc_disp"
L_bp7_dp:    .ascii "dst_pipeline_16s"
L_bp7_da:    .ascii "dst_agg_16s"
L_bp7_run:   .ascii "admin_proposerRunning"

.text
.p2align 2

/* 1. u64 mako_bench_dgf_create_cd(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_dgf_create_cd
    sub     sp, sp, #768
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63]=root, [64..95]=parent, [96..159]=inter(64), [160..287]=extra(128),
     * [288..319]=init(32), [320..735]=cd(416), [736]=extra_len */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #288
    bl      SYM(mako_bytes_zero)
    mov     w1, #0x5a
    strb    w1, [sp, #32]
    strb    w1, [sp, #64]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb7_dgf_loop:
    cbz     x20, .Lb7_dgf_done
    sub     x20, x20, #1
    add     x0, sp, #160
    mov     x1, #128
    mov     x2, #1000
    add     x3, sp, #64
    add     x4, sp, #96
    mov     x5, #2
    add     x6, sp, #736
    bl      SYM(mako_dgf_encode_extra_data)
    add     x0, sp, #320
    mov     x1, #416
    mov     x2, #621
    add     x3, sp, #32
    add     x4, sp, #160
    mov     x5, #116
    add     x6, sp, #288
    mov     x7, #32
    bl      SYM(mako_dgf_encode_create_calldata)
    b       .Lb7_dgf_loop
.Lb7_dgf_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #768
    ret
FN_END mako_bench_dgf_create_cd

/* 2. u64 mako_bench_l2p_hint_hash(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_l2p_hint_hash
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63]=hash32, [64..175]=out112 */
    mov     x20, x0
    movz    x1, #0xbabe
    movk    x1, #0xcafe, lsl #16
    stp     x1, x1, [sp, #32]
    stp     x1, x1, [sp, #48]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb7_l2p_loop:
    cbz     x20, .Lb7_l2p_done
    sub     x20, x20, #1
    add     x0, sp, #64
    mov     x1, #112
    mov     x2, #6
    add     x3, sp, #32
    bl      SYM(mako_l2p_format_hint_hash)
    b       .Lb7_l2p_loop
.Lb7_l2p_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bench_l2p_hint_hash

/* 3. u64 mako_bench_cadp_sess_id(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_cadp_sess_id
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63]=out32, [64..95]=game_addr20+pad */
    mov     x20, x0
    mov     x1, #0x42
    stp     x1, x1, [sp, #64]
    stp     x1, x1, [sp, #80]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb7_sid_loop:
    cbz     x20, .Lb7_sid_done
    sub     x20, x20, #1
    add     x0, sp, #32
    mov     x1, #0
    add     x2, sp, #64
    mov     x3, #7
    bl      SYM(mako_cadp_session_id)
    b       .Lb7_sid_loop
.Lb7_sid_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bench_cadp_sess_id

/* 4. u64 mako_bench_cadp_bond_plan(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_cadp_bond_plan
    sub     sp, sp, #864
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..543]=games[4](512), [544..575]=addrs(32), [576..831]=out[4](256) */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #544
    bl      SYM(mako_bytes_zero)
    mov     w1, #0x42
    strb    w1, [sp, #544]
    strb    w1, [sp, #64]
    strb    w1, [sp, #192]
    mov     x1, #1
    str     x1, [sp, #120]
    str     x1, [sp, #248]
    mov     x1, #100
    str     x1, [sp, #216]
    mov     x1, #1000
    str     x1, [sp, #152]
    str     x1, [sp, #280]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb7_bnd_loop:
    cbz     x20, .Lb7_bnd_done
    sub     x20, x20, #1
    add     x0, sp, #32
    mov     x1, #4
    add     x2, sp, #544
    mov     x3, #1
    mov     x4, #5000
    mov     x5, #600
    add     x6, sp, #576
    mov     x7, #4
    bl      SYM(mako_cadp_plan_bond_batch)
    b       .Lb7_bnd_loop
.Lb7_bnd_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #864
    ret
FN_END mako_bench_cadp_bond_plan

/* 5. u64 mako_bench_nitro_vsock_rw(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_nitro_vsock_rw
    sub     sp, sp, #256
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..95]=payload64, [96..207]=frame112, [208]=kind, [216]=off, [224]=len */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     w1, #0xaa
    strb    w1, [sp, #32]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb7_vs_loop:
    cbz     x20, .Lb7_vs_done
    sub     x20, x20, #1
    add     x0, sp, #96
    mov     x1, #112
    mov     x2, #1
    add     x3, sp, #32
    mov     x4, #64
    bl      SYM(mako_nitro_frame_encode_req)
    add     x0, sp, #96
    mov     x1, #76
    add     x2, sp, #208
    add     x3, sp, #216
    add     x4, sp, #224
    bl      SYM(mako_nitro_frame_decode_resp)
    b       .Lb7_vs_loop
.Lb7_vs_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #256
    ret
FN_END mako_bench_nitro_vsock_rw

/* 6. u64 mako_bench_nitro_pool_sched(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_nitro_pool_sched
    sub     sp, sp, #384
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..95]=pool(64), [96..351]=enclaves[2](256), [352]=out_idx */
    mov     x20, x0
    add     x0, sp, #96
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
    mov     x1, #1
    str     x1, [sp, #160]
    str     x1, [sp, #288]
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, #2
    bl      SYM(mako_nitro_pool_init)
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb7_np_loop:
    cbz     x20, .Lb7_np_done
    sub     x20, x20, #1
    add     x0, sp, #32
    mov     x1, #1000
    mov     x2, #500
    add     x3, sp, #352
    bl      SYM(mako_nitro_pool_acquire)
    add     x0, sp, #32
    ldr     x1, [sp, #352]
    mov     x2, #1
    mov     x3, #500
    mov     x4, #3
    mov     x5, #60
    bl      SYM(mako_nitro_pool_release)
    b       .Lb7_np_loop
.Lb7_np_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #384
    ret
FN_END mako_bench_nitro_pool_sched

/* 7. u64 mako_bench_zkagg_vkey_cont(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_zkagg_vkey_cont
    sub     sp, sp, #608
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63]=vkey32, [64..95]=b256, [96..607]=ranges[2](512) */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #576
    bl      SYM(mako_bytes_zero)
    mov     x1, #100
    mov     x2, #200
    mov     x3, #300
    mov     x4, #1
    str     x1, [sp, #256]
    str     x2, [sp, #264]
    str     x1, [sp, #272]
    str     x4, [sp, #288]
    str     x2, [sp, #512]
    str     x3, [sp, #520]
    str     x1, [sp, #528]
    str     x4, [sp, #544]
    mov     w1, #0x77
    strb    w1, [sp, #160]
    strb    w1, [sp, #384]
    mov     w1, #0x88
    strb    w1, [sp, #416]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb7_zkc_loop:
    cbz     x20, .Lb7_zkc_done
    sub     x20, x20, #1
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_zkagg_vkey_to_b256)
    add     x0, sp, #96
    mov     x1, #2
    bl      SYM(mako_zkagg_verify_continuity)
    b       .Lb7_zkc_loop
.Lb7_zkc_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #608
    ret
FN_END mako_bench_zkagg_vkey_cont

/* 8. u64 mako_bench_zkagg_commit(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_zkagg_commit
    sub     sp, sp, #768
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..287]=agg(256), [288..351]=roots[2](64), [352..383]=dig(32), [384..735]=scr(352) */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #320
    bl      SYM(mako_bytes_zero)
    mov     x1, #100
    str     x1, [sp, #56]
    mov     x1, #300
    str     x1, [sp, #256]
    add     x1, sp, #288
    str     x1, [sp, #264]
    mov     x1, #2
    str     x1, [sp, #272]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb7_zkm_loop:
    cbz     x20, .Lb7_zkm_done
    sub     x20, x20, #1
    add     x0, sp, #352
    add     x1, sp, #384
    mov     x2, #352
    add     x3, sp, #32
    bl      SYM(mako_zkagg_commit_digest)
    b       .Lb7_zkm_loop
.Lb7_zkm_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #768
    ret
FN_END mako_bench_zkagg_commit

/* 9. u64 mako_bench_pcc_rollup_hash(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_pcc_rollup_hash
    sub     sp, sp, #320
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..287]=cfg(256), [288..319]=out_hash(32) */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
    movz    x1, #8453
    str     x1, [sp, #32]
    movz    x1, #0xc380
    movk    x1, #0x1c9, lsl #16
    str     x1, [sp, #64]
    mov     x1, #2
    str     x1, [sp, #72]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb7_pcc_loop:
    cbz     x20, .Lb7_pcc_done
    sub     x20, x20, #1
    add     x0, sp, #288
    add     x1, sp, #32
    bl      SYM(mako_pcc_hash)
    b       .Lb7_pcc_loop
.Lb7_pcc_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #320
    ret
FN_END mako_bench_pcc_rollup_hash

/* 10. u64 mako_bench_adm_rpc_disp(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_adm_rpc_disp
    sub     sp, sp, #256
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..95]=adm(64), [96]=running, [104]=out_len, [112..239]=json(128) */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb7_adm_loop:
    cbz     x20, .Lb7_adm_done
    sub     x20, x20, #1
    ADR_PAGE(x0, L_bp7_run)
    ADD_PAGEOFF(x0, L_bp7_run)
    mov     x1, #21
    bl      SYM(mako_adm_parse_method)
    mov     x1, x0
    add     x0, sp, #32
    mov     x2, #1000
    add     x3, sp, #96
    bl      SYM(mako_adm_dispatch)
    add     x0, sp, #112
    mov     x1, #128
    mov     x2, #1
    mov     x3, #1
    ldr     x4, [sp, #96]
    add     x5, sp, #104
    bl      SYM(mako_adm_encode_rpc_response)
    b       .Lb7_adm_loop
.Lb7_adm_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #256
    ret
FN_END mako_bench_adm_rpc_disp

/* 11. u64 mako_bench_dst_pipeline(u64 seeds) -> elapsed_ns. */
FN_BEGIN mako_bench_dst_pipeline
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x0, #1
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_sim_pipeline_swarm)
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_dst_pipeline

/* 12. u64 mako_bench_dst_agg(u64 seeds) -> elapsed_ns. */
FN_BEGIN mako_bench_dst_agg
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x0, #1
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_sim_agg_swarm)
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_dst_agg

/* 13. void mako_bench_run_phase7a(void). Runs first 6 Phase 7 benchmarks. */
FN_BEGIN mako_bench_run_phase7a
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #65536
    bl      SYM(mako_bench_dgf_create_cd)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_dgf)
    ADD_PAGEOFF(x0, L_bp7_dgf)
    mov     x1, #13
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_l2p_hint_hash)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_l2p)
    ADD_PAGEOFF(x0, L_bp7_l2p)
    mov     x1, #13
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_cadp_sess_id)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_sid)
    ADD_PAGEOFF(x0, L_bp7_sid)
    mov     x1, #12
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_cadp_bond_plan)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_bnd)
    ADD_PAGEOFF(x0, L_bp7_bnd)
    mov     x1, #14
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_nitro_vsock_rw)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_vs)
    ADD_PAGEOFF(x0, L_bp7_vs)
    mov     x1, #14
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_nitro_pool_sched)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_np)
    ADD_PAGEOFF(x0, L_bp7_np)
    mov     x1, #16
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_phase7a

/* 14. void mako_bench_run_phase7(void). Runs all 12 Phase 7 verified benchmarks. */
FN_BEGIN mako_bench_run_phase7
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_bench_run_phase7a)
    mov     x0, #65536
    bl      SYM(mako_bench_zkagg_vkey_cont)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_zkc)
    ADD_PAGEOFF(x0, L_bp7_zkc)
    mov     x1, #15
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_zkagg_commit)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_zkm)
    ADD_PAGEOFF(x0, L_bp7_zkm)
    mov     x1, #12
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_pcc_rollup_hash)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_pcc)
    ADD_PAGEOFF(x0, L_bp7_pcc)
    mov     x1, #15
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_adm_rpc_disp)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_adm)
    ADD_PAGEOFF(x0, L_bp7_adm)
    mov     x1, #12
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #16
    bl      SYM(mako_bench_dst_pipeline)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_dp)
    ADD_PAGEOFF(x0, L_bp7_dp)
    mov     x1, #16
    mov     x2, #16
    bl      SYM(mako_bench_report)
    mov     x0, #16
    bl      SYM(mako_bench_dst_agg)
    mov     x3, x0
    ADR_PAGE(x0, L_bp7_da)
    ADD_PAGEOFF(x0, L_bp7_da)
    mov     x1, #11
    mov     x2, #16
    bl      SYM(mako_bench_report)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_phase7
