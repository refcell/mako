/* Phase 3 verified system/protocol microbenchmarks & Phase 3 runner:
 * OP Stack FastLZ, 32KiB-window DEFLATE HT, EIP-2935 ring slot, L1 reorg & partition DST. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
L_bp3_bn254: .ascii "bn254_ecpairing_2p"
L_bp3_blsg1: .ascii "bls12_381_g1_add"
L_bp3_p256:  .ascii "p256_verify_0x100"
L_bp3_flz:   .ascii "flz_compress_256B"
L_bp3_def:   .ascii "deflate_ht_256B"
L_bp3_e2935: .ascii "eip2935_ring_slot"
L_bp3_reorg: .ascii "dst_l1_reorg_4n"
L_bp3_part:  .ascii "dst_partition_wal"

/* 256-byte compressible Base L2 batch payload for FastLZ & DEFLATE HT benchmarks. */
L_bp3_pay256:
    .ascii "mako-base-l2-pure-aarch64-verified-batch-frame-payload-01234567\n"
    .ascii "mako-base-l2-pure-aarch64-verified-batch-frame-payload-01234567\n"
    .ascii "mako-base-l2-pure-aarch64-verified-batch-frame-payload-89abcdef\n"
    .ascii "mako-base-l2-pure-aarch64-verified-batch-frame-payload-89abcdef\n"

SECTION_BSS
.p2align 4
L_bp3_flz_htab: .skip 32768
L_bp3_def_ht:   .skip 65536

.text
.p2align 2

/* u64 mako_bench_flz_compress(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_flz_compress
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb3_fl_loop:
    cbz     x20, .Lb3_fl_done
    sub     x20, x20, #1
    ADR_PAGE(x0, L_bp3_pay256)
    ADD_PAGEOFF(x0, L_bp3_pay256)
    mov     x1, #256
    ADR_PAGE(x2, L_bp3_flz_htab)
    ADD_PAGEOFF(x2, L_bp3_flz_htab)
    bl      SYM(mako_flz_compress_len)
    b       .Lb3_fl_loop
.Lb3_fl_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bench_flz_compress

/* u64 mako_bench_deflate_ht(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_deflate_ht
    sub     sp, sp, #544
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..543] = dst[512] */
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb3_df_loop:
    cbz     x20, .Lb3_df_done
    sub     x20, x20, #1
    ADR_PAGE(x0, L_bp3_pay256)
    ADD_PAGEOFF(x0, L_bp3_pay256)
    mov     x1, #256
    add     x2, sp, #32
    mov     x3, #512
    ADR_PAGE(x4, L_bp3_def_ht)
    ADD_PAGEOFF(x4, L_bp3_def_ht)
    bl      SYM(mako_deflate_fixed_encode_fast)
    b       .Lb3_df_loop
.Lb3_df_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #544
    ret
FN_END mako_bench_deflate_ht

/* u64 mako_bench_eip2935_slot(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_eip2935_slot
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb3_e2_loop:
    cbz     x20, .Lb3_e2_done
    sub     x20, x20, #1
    add     x0, x20, #4000
    add     x1, x20, #3900
    bl      SYM(mako_eip2935_ring_slot)
    b       .Lb3_e2_loop
.Lb3_e2_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bench_eip2935_slot

/* u64 mako_bench_reorg_dst(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_reorg_dst
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..39] = out_xor */
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x0, #1
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_sim_reorg_swarm)
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_reorg_dst

/* u64 mako_bench_partition_dst(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_partition_dst
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..39] = out_xor */
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x0, #1
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_sim_partition_swarm)
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_partition_dst

/* void mako_bench_run_phase3(void). Executes & reports all 8 Phase 3 benchmarks. */
FN_BEGIN mako_bench_run_phase3
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #4
    bl      SYM(mako_bench_bn254_pairing)
    mov     x3, x0
    ADR_PAGE(x0, L_bp3_bn254)
    ADD_PAGEOFF(x0, L_bp3_bn254)
    mov     x1, #18
    mov     x2, #4
    bl      SYM(mako_bench_report)
    mov     x0, #256
    bl      SYM(mako_bench_bls_g1_add)
    mov     x3, x0
    ADR_PAGE(x0, L_bp3_blsg1)
    ADD_PAGEOFF(x0, L_bp3_blsg1)
    mov     x1, #16
    mov     x2, #256
    bl      SYM(mako_bench_report)
    mov     x0, #16
    bl      SYM(mako_bench_p256_verify)
    mov     x3, x0
    ADR_PAGE(x0, L_bp3_p256)
    ADD_PAGEOFF(x0, L_bp3_p256)
    mov     x1, #17
    mov     x2, #16
    bl      SYM(mako_bench_report)
    mov     x0, #4096
    bl      SYM(mako_bench_flz_compress)
    mov     x3, x0
    ADR_PAGE(x0, L_bp3_flz)
    ADD_PAGEOFF(x0, L_bp3_flz)
    mov     x1, #17
    mov     x2, #4096
    bl      SYM(mako_bench_report)
    mov     x0, #2048
    bl      SYM(mako_bench_deflate_ht)
    mov     x3, x0
    ADR_PAGE(x0, L_bp3_def)
    ADD_PAGEOFF(x0, L_bp3_def)
    mov     x1, #15
    mov     x2, #2048
    bl      SYM(mako_bench_report)
    mov     x0, #1048576
    bl      SYM(mako_bench_eip2935_slot)
    mov     x3, x0
    ADR_PAGE(x0, L_bp3_e2935)
    ADD_PAGEOFF(x0, L_bp3_e2935)
    mov     x1, #17
    mov     x2, #1048576
    bl      SYM(mako_bench_report)
    mov     x0, #16
    bl      SYM(mako_bench_reorg_dst)
    mov     x3, x0
    ADR_PAGE(x0, L_bp3_reorg)
    ADD_PAGEOFF(x0, L_bp3_reorg)
    mov     x1, #15
    mov     x2, #16
    bl      SYM(mako_bench_report)
    mov     x0, #16
    bl      SYM(mako_bench_partition_dst)
    mov     x3, x0
    ADR_PAGE(x0, L_bp3_part)
    ADD_PAGEOFF(x0, L_bp3_part)
    mov     x1, #17
    mov     x2, #16
    bl      SYM(mako_bench_report)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_phase3
