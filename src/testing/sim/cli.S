/* Verified CLI runners for bin/mako-sim: single seed, swarm, and binary-search minimizer. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "sim_defs.inc"

SECTION_RODATA
L_sc_seed:  .ascii "mako-sim: seed="
L_sc_swarm: .ascii "mako-sim: swarm first="
L_sc_min:   .ascii "mako-sim: minimize seed="
L_sc_cnt:   .ascii " count="
L_sc_ms:    .ascii " min_steps="
L_sc_dig:   .ascii " digest=0x"
L_sc_ok:    .ascii " ok\n"
L_sc_fail:  .ascii " FAIL\n"
L_sc_disp:  .ascii "mako-sim: dispute first="
L_sc_reorg: .ascii "mako-sim: reorg seed="
L_sc_part:  .ascii "mako-sim: partition first="
L_sc_chal:  .ascii "mako-sim: challenge first="
L_sc_equiv: .ascii "mako-sim: equivocation first="
L_sc_e2e:   .ascii "mako-sim: e2e first="
L_sc_zkw:   .ascii "mako-sim: zkworker first="
L_sc_reg:   .ascii "mako-sim: registrar first="
L_sc_pipe:  .ascii "mako-sim: pipeline first="
L_sc_agg:   .ascii "mako-sim: agg first="

/* u64 mako_sim_parse_u64_cstr(const char *s, u64 default_val) -> parsed u64 or default_val. */
FN_BEGIN mako_sim_parse_u64_cstr
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32] = out_val */
    mov     x19, x0
    mov     x20, x1
    mov     x1, #20
    bl      SYM(mako_cstr_len_bounded)
    mov     x1, x0
    mov     x0, x19
    add     x2, sp, #32
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lspu_def
    ldr     x0, [sp, #32]
    b       .Lspu_ret
.Lspu_def:
    mov     x0, x20
.Lspu_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sim_parse_u64_cstr

/* i64 mako_sim_run_seed(u64 seed, u64 steps, u64 *out_digest) -> 0 / ERR.
 * Runs a 4-node Base L2 DST simulation with latency, jitter, drop, and crash faults. */
FN_BEGIN mako_sim_run_seed
    sub     sp, sp, #2816
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..191]=world(160B), [192..703]=nodes[4](512B), [704..2751]=queue[16](2048B) */
    mov     x19, x1             /* steps */
    mov     x20, x2             /* out_digest */
    mov     x1, x0              /* seed */
    add     x0, sp, #32
    add     x2, sp, #192
    mov     x3, #4
    add     x4, sp, #704
    mov     x5, #16
    bl      SYM(mako_sim_world_init)
    cbnz    x0, .Lsrs_ret
    /* Configure realistic fault profile: 20ms lat, 40ms jitter, 5% drop, 2% crash. */
    add     x0, sp, #32
    movz    x1, #0x2d00
    movk    x1, #0x0131, lsl #16 /* 20_000_000 ns */
    str     x1, [x0, #SIMW_FAULTS + SIMF_MIN_LATENCY]
    movz    x1, #0x5a00
    movk    x1, #0x0262, lsl #16 /* 40_000_000 ns */
    str     x1, [x0, #SIMW_FAULTS + SIMF_MAX_JITTER]
    mov     x1, #50000           /* 5% drop */
    str     x1, [x0, #SIMW_FAULTS + SIMF_DROP_PPM]
    mov     x1, #20000           /* 2% crash */
    str     x1, [x0, #SIMW_FAULTS + SIMF_CRASH_PPM]
    mov     x1, x19
    bl      SYM(mako_sim_run_scenario)
    ldr     x1, [sp, #32 + SIMW_DIGEST]
    str     x1, [x20]
.Lsrs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2816
    ret
FN_END mako_sim_run_seed

/* i64 mako_sim_run_swarm(u64 first_seed, u64 count, u64 *out_xor_digest) -> 0 / ERR. */
FN_BEGIN mako_sim_run_swarm
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=cur_digest */
    mov     x19, x0             /* cur_seed */
    movz    x3, #0x86a0
    movk    x3, #0x0001, lsl #16 /* cap 100_000 seeds */
    cmp     x1, x3
    csel    x20, x1, x3, ls     /* remaining count */
    mov     x21, x2             /* out_xor_digest */
    mov     x22, #0             /* xor_acc */
.Lsrsw_loop:
    cbz     x20, .Lsrsw_ok
    sub     x20, x20, #1
    mov     x0, x19
    mov     x1, #32             /* 32 slots = 6.4s simulated L2 per seed */
    add     x2, sp, #48
    bl      SYM(mako_sim_run_seed)
    cbnz    x0, .Lsrsw_ret
    ldr     x1, [sp, #48]
    eor     x22, x22, x1
    add     x19, x19, #1
    b       .Lsrsw_loop
.Lsrsw_ok:
    mov     x0, #MAKO_OK
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1]
    ret
.Lsrsw_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sim_run_swarm

/* i64 mako_sim_minimize_seed(u64 seed, u64 max_steps, u64 *out_min_steps) -> 0 / ERR.
 * Binary-searches [1..max_steps] for minimal failing step count (0 if seed passes). */
FN_BEGIN mako_sim_minimize_seed
    cbz     x1, .Lsms_ok0
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=tmp_digest */
    mov     x19, x0             /* seed */
    mov     x20, #1             /* lo */
    mov     x21, x1             /* hi */
    mov     x22, x2             /* out_min_steps */
    add     x2, sp, #48
    bl      SYM(mako_sim_run_seed)
    cbz     x0, .Lsms_pass
.Lsms_bsearch:
    cmp     x20, x21
    b.hs    .Lsms_found
    sub     x1, x21, x20
    add     x1, x20, x1, lsr #1 /* mid = lo + (hi - lo) / 2 */
    mov     x0, x19
    add     x2, sp, #48
    bl      SYM(mako_sim_run_seed)
    sub     x1, x21, x20
    add     x1, x20, x1, lsr #1
    cbz     x0, .Lsms_go_hi
    mov     x21, x1             /* failed at mid -> hi = mid */
    b       .Lsms_bsearch
.Lsms_go_hi:
    add     x20, x1, #1         /* passed at mid -> lo = mid + 1 */
    b       .Lsms_bsearch
.Lsms_found:
    mov     x1, x22
    mov     x2, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1]
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsms_pass:
    mov     x1, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     xzr, [x1]
    mov     x0, #MAKO_OK
    ret
.Lsms_ok0:
    str     xzr, [x2]
    mov     x0, #MAKO_OK
    ret
FN_END mako_sim_minimize_seed

/* void mako_sim_write_u64_dec(u64 val). Helper writing decimal u64 to stdout. */
FN_BEGIN mako_sim_write_u64_dec
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    add     x1, sp, #16
    bl      SYM(mako_u64_to_dec)
    mov     x2, x0
    mov     x0, #MAKO_FD_STDOUT
    add     x1, sp, #16
    bl      SYM(mako_os_write)
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sim_write_u64_dec

/* u64 mako_sim_parse_mode(u64 ch0, u64 *out_v2_def, u64 ch1, u64 ch2) -> 0..12. */
FN_BEGIN mako_sim_parse_mode
    mov     x4, x2                             /* ch1 */
    mov     x6, x3                             /* ch2 */
    mov     x2, #16
    mov     x3, #0
    cmp     x0, #115                           /* 's' -> swarm */
    b.ne    .Lspm_m
    mov     x3, #1
    b       .Lspm_done
.Lspm_m:
    cmp     x0, #109                           /* 'm' -> minimize */
    b.ne    .Lspm_d
    mov     x2, #256
    mov     x3, #2
    b       .Lspm_done
.Lspm_d:
    cmp     x0, #100                           /* 'd' -> dispute */
    b.ne    .Lspm_r
    mov     x2, #8
    mov     x3, #3
    b       .Lspm_done
.Lspm_r:
    cmp     x0, #114                           /* 'r' -> reorg or registrar */
    b.ne    .Lspm_p
    cmp     x6, #103                           /* 'g' -> registrar (mode 10) */
    mov     x2, #1
    mov     x5, #8
    csel    x2, x5, x2, eq
    mov     x3, #4
    mov     x5, #10
    csel    x3, x5, x3, eq
    b       .Lspm_done
.Lspm_p:
    cmp     x0, #112                           /* 'p' -> partition or pipeline */
    b.ne    .Lspm_c
    mov     x2, #8
    cmp     x4, #105                           /* 'i' -> pipeline (mode 11) */
    mov     x3, #5
    mov     x5, #11
    csel    x3, x5, x3, eq
    b       .Lspm_done
.Lspm_c:
    cmp     x0, #99                            /* 'c' -> challenge */
    b.ne    .Lspm_e
    mov     x2, #8
    mov     x3, #6
    b       .Lspm_done
.Lspm_e:
    cmp     x0, #101                           /* 'e' -> equivocation or e2e */
    b.ne    .Lspm_z
    mov     x2, #8
    cmp     x4, #50                            /* '2' -> e2e (mode 8) */
    mov     x3, #7
    mov     x5, #8
    csel    x3, x5, x3, eq
    b       .Lspm_done
.Lspm_z:
    cmp     x0, #122                           /* 'z' -> zkworker (mode 9) */
    b.ne    .Lspm_a
    mov     x2, #8
    mov     x3, #9
    b       .Lspm_done
.Lspm_a:
    cmp     x0, #97                            /* 'a' -> agg (mode 12) */
    b.ne    .Lspm_done
    mov     x2, #8
    mov     x3, #12
.Lspm_done:
    str     x2, [x1]
    mov     x0, x3
    ret
FN_END mako_sim_parse_mode

/* void mako_sim_print_banner_hi(u64 mode). Writes banner prefix for modes 7..12. */
FN_BEGIN mako_sim_print_banner_hi
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x0
    mov     x0, #MAKO_FD_STDOUT
    cmp     x3, #7
    b.eq    .Lspbh_eq
    cmp     x3, #8
    b.eq    .Lspbh_e2e
    cmp     x3, #9
    b.eq    .Lspbh_zkw
    cmp     x3, #10
    b.eq    .Lspbh_reg
    cmp     x3, #11
    b.eq    .Lspbh_pipe
    ADR_PAGE(x1, L_sc_agg)
    ADD_PAGEOFF(x1, L_sc_agg)
    mov     x2, #20
    b       .Lspbh_wr
.Lspbh_eq:
    ADR_PAGE(x1, L_sc_equiv)
    ADD_PAGEOFF(x1, L_sc_equiv)
    mov     x2, #29
    b       .Lspbh_wr
.Lspbh_e2e:
    ADR_PAGE(x1, L_sc_e2e)
    ADD_PAGEOFF(x1, L_sc_e2e)
    mov     x2, #20
    b       .Lspbh_wr
.Lspbh_zkw:
    ADR_PAGE(x1, L_sc_zkw)
    ADD_PAGEOFF(x1, L_sc_zkw)
    mov     x2, #25
    b       .Lspbh_wr
.Lspbh_reg:
    ADR_PAGE(x1, L_sc_reg)
    ADD_PAGEOFF(x1, L_sc_reg)
    mov     x2, #26
    b       .Lspbh_wr
.Lspbh_pipe:
    ADR_PAGE(x1, L_sc_pipe)
    ADD_PAGEOFF(x1, L_sc_pipe)
    mov     x2, #25
.Lspbh_wr:
    bl      SYM(mako_os_write)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_sim_print_banner_hi

/* void mako_sim_print_banner(u64 mode). Writes mode banner prefix to stdout. */
FN_BEGIN mako_sim_print_banner
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x0, #7
    b.hs    .Lspb_hi
    mov     x3, x0
    mov     x0, #MAKO_FD_STDOUT
    cmp     x3, #1
    b.eq    .Lspb_sw
    cmp     x3, #2
    b.eq    .Lspb_mn
    cmp     x3, #3
    b.eq    .Lspb_dp
    cmp     x3, #4
    b.eq    .Lspb_rg
    cmp     x3, #5
    b.eq    .Lspb_pt
    cmp     x3, #6
    b.eq    .Lspb_ch
    ADR_PAGE(x1, L_sc_seed)
    ADD_PAGEOFF(x1, L_sc_seed)
    mov     x2, #15
    b       .Lspb_wr
.Lspb_sw:
    ADR_PAGE(x1, L_sc_swarm)
    ADD_PAGEOFF(x1, L_sc_swarm)
    mov     x2, #22
    b       .Lspb_wr
.Lspb_mn:
    ADR_PAGE(x1, L_sc_min)
    ADD_PAGEOFF(x1, L_sc_min)
    mov     x2, #24
    b       .Lspb_wr
.Lspb_dp:
    ADR_PAGE(x1, L_sc_disp)
    ADD_PAGEOFF(x1, L_sc_disp)
    mov     x2, #24
    b       .Lspb_wr
.Lspb_rg:
    ADR_PAGE(x1, L_sc_reorg)
    ADD_PAGEOFF(x1, L_sc_reorg)
    mov     x2, #21
    b       .Lspb_wr
.Lspb_pt:
    ADR_PAGE(x1, L_sc_part)
    ADD_PAGEOFF(x1, L_sc_part)
    mov     x2, #26
    b       .Lspb_wr
.Lspb_ch:
    ADR_PAGE(x1, L_sc_chal)
    ADD_PAGEOFF(x1, L_sc_chal)
    mov     x2, #26
.Lspb_wr:
    bl      SYM(mako_os_write)
    ldp     x29, x30, [sp], #16
    ret
.Lspb_hi:
    bl      SYM(mako_sim_print_banner_hi)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_sim_print_banner

/* i64 mako_sim_dispatch_pair(u64 mode, u64 v1, u64 v2, u64 *out) -> 0 / ERR. */
FN_BEGIN mako_sim_dispatch_pair
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2
    mov     x20, x3
    mov     x4, x0
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    cmp     x4, #3
    b.eq    .Lsdp_disp
    cmp     x4, #2
    b.eq    .Lsdp_min
    cmp     x4, #4
    b.eq    .Lsdp_reorg
    cmp     x4, #5
    b.eq    .Lsdp_part
    cmp     x4, #6
    b.eq    .Lsdp_chal
    cmp     x4, #7
    b.eq    .Lsdp_eq
    cmp     x4, #8
    b.eq    .Lsdp_e2e
    cmp     x4, #9
    b.eq    .Lsdp_zkw
    cmp     x4, #10
    b.eq    .Lsdp_reg
    cmp     x4, #11
    b.eq    .Lsdp_pipe
    cmp     x4, #12
    b.eq    .Lsdp_agg
    bl      SYM(mako_sim_run_swarm)
    b       .Lsdp_ret
.Lsdp_min:
    bl      SYM(mako_sim_minimize_seed)
    b       .Lsdp_ret
.Lsdp_disp:
    bl      SYM(mako_sim_dispute_swarm)
    cbnz    x0, .Lsdp_ret
    lsl     x1, x19, #1
    str     x1, [x20]
    b       .Lsdp_ret
.Lsdp_reorg:
    bl      SYM(mako_sim_reorg_swarm)
    b       .Lsdp_ret
.Lsdp_part:
    bl      SYM(mako_sim_partition_swarm)
    b       .Lsdp_ret
.Lsdp_chal:
    bl      SYM(mako_sim_challenge_swarm)
    b       .Lsdp_ret
.Lsdp_eq:
    bl      SYM(mako_sim_equivocation_swarm)
    b       .Lsdp_ret
.Lsdp_e2e:
    bl      SYM(mako_sim_e2e_swarm)
    b       .Lsdp_ret
.Lsdp_zkw:
    bl      SYM(mako_sim_zkworker_swarm)
    b       .Lsdp_ret
.Lsdp_reg:
    bl      SYM(mako_sim_registrar_swarm)
    b       .Lsdp_ret
.Lsdp_pipe:
    bl      SYM(mako_sim_pipeline_swarm)
    b       .Lsdp_ret
.Lsdp_agg:
    bl      SYM(mako_sim_agg_swarm)
.Lsdp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_sim_dispatch_pair

/* void mako_sim_print_summary(u64 mode, u64 v1, u64 v2, u64 digest, u64 failed).
 * mode: 0=seed, 1=swarm, 2=min, 3=dispute, 4=reorg. */
FN_BEGIN mako_sim_print_summary
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [sp,#64..79] = hex16 buf */
    mov     x19, x0             /* mode */
    mov     x20, x1             /* v1 */
    mov     x21, x2             /* v2 */
    mov     x22, x3             /* digest */
    mov     x23, x4             /* failed */
    mov     x0, x19
    bl      SYM(mako_sim_print_banner)
    mov     x0, x20
    bl      SYM(mako_sim_write_u64_dec)
    cbz     x19, .Lsps_dig
    mov     x0, #MAKO_FD_STDOUT
    cmp     x19, #2
    b.eq    .Lsps_ms
    ADR_PAGE(x1, L_sc_cnt)
    ADD_PAGEOFF(x1, L_sc_cnt)
    mov     x2, #7
    b       .Lsps_p2
.Lsps_ms:
    ADR_PAGE(x1, L_sc_ms)
    ADD_PAGEOFF(x1, L_sc_ms)
    mov     x2, #11
.Lsps_p2:
    bl      SYM(mako_os_write)
    mov     x0, x21
    bl      SYM(mako_sim_write_u64_dec)
    cmp     x19, #2
    b.eq    .Lsps_tail
.Lsps_dig:
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_sc_dig)
    ADD_PAGEOFF(x1, L_sc_dig)
    mov     x2, #10
    bl      SYM(mako_os_write)
    mov     x0, x22
    add     x1, sp, #64
    bl      SYM(mako_hex_encode_u64)
    mov     x0, #MAKO_FD_STDOUT
    add     x1, sp, #64
    mov     x2, #16
    bl      SYM(mako_os_write)
.Lsps_tail:
    mov     x0, #MAKO_FD_STDOUT
    cbnz    x23, .Lsps_fl
    ADR_PAGE(x1, L_sc_ok)
    ADD_PAGEOFF(x1, L_sc_ok)
    mov     x2, #4
    b       .Lsps_end
.Lsps_fl:
    ADR_PAGE(x1, L_sc_fail)
    ADD_PAGEOFF(x1, L_sc_fail)
    mov     x2, #6
.Lsps_end:
    bl      SYM(mako_os_write)
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sim_print_summary
