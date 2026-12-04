/* Comprehensive verified AArch64 microbenchmark suite measuring real monotonic ns. */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_bn_pfx:    .ascii "mako-bench: "
L_bn_it:     .ascii " iters="
L_bn_ns:     .ascii " elapsed_ns="
L_bn_op:     .ascii " ns_per_op="
L_bn_nl:     .ascii "\n"

L_n_uadd:    .ascii "u256_add"
L_n_umul:    .ascii "u256_mul"
L_n_udiv:    .ascii "u256_udivmod"
L_n_k256:    .ascii "keccak256_128B"
L_n_s256:    .ascii "sha256_128B"
L_n_fpmul:   .ascii "secp256k1_fp_mul"
L_n_fpinv:   .ascii "secp256k1_fp_inv"
L_n_rlp:     .ascii "rlp_decode_hdr"
L_n_mpt:     .ascii "mpt_hp_decode"
L_n_evm:     .ascii "evm_stack_push_pop"
L_n_dst:     .ascii "dst_l2_slot_200ms"

/* void mako_bench_report(const char *name, u64 name_len, u64 iters, u64 elapsed_ns). */
FN_BEGIN mako_bench_report
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0             /* name */
    mov     x20, x1             /* name_len */
    mov     x21, x2             /* iters */
    mov     x22, x3             /* elapsed_ns */
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_bn_pfx)
    ADD_PAGEOFF(x1, L_bn_pfx)
    mov     x2, #12
    bl      SYM(mako_os_write)
    mov     x0, #MAKO_FD_STDOUT
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_os_write)
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_bn_it)
    ADD_PAGEOFF(x1, L_bn_it)
    mov     x2, #7
    bl      SYM(mako_os_write)
    mov     x0, x21
    bl      SYM(mako_sim_write_u64_dec)
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_bn_ns)
    ADD_PAGEOFF(x1, L_bn_ns)
    mov     x2, #12
    bl      SYM(mako_os_write)
    mov     x0, x22
    bl      SYM(mako_sim_write_u64_dec)
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_bn_op)
    ADD_PAGEOFF(x1, L_bn_op)
    mov     x2, #11
    bl      SYM(mako_os_write)
    udiv    x0, x22, x21
    bl      SYM(mako_sim_write_u64_dec)
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_bn_nl)
    ADD_PAGEOFF(x1, L_bn_nl)
    mov     x2, #1
    bl      SYM(mako_os_write)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bench_report

/* u64 mako_bench_u256_add(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_u256_add
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    mov     x1, #0x1234
    stp     x1, x1, [sp, #32]
    stp     x1, x1, [sp, #48]
    mov     x2, #0x5678
    stp     x2, x2, [sp, #64]
    stp     x2, x2, [sp, #80]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbua_loop:
    cbz     x20, .Lbua_done
    sub     x20, x20, #1
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_u256_add)
    b       .Lbua_loop
.Lbua_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bench_u256_add

/* u64 mako_bench_u256_mul(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_u256_mul
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    mov     x1, #0x1234
    stp     x1, x1, [sp, #32]
    stp     x1, x1, [sp, #48]
    mov     x2, #0x5678
    stp     x2, x2, [sp, #64]
    stp     x2, x2, [sp, #80]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbum_loop:
    cbz     x20, .Lbum_done
    sub     x20, x20, #1
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_u256_mul)
    b       .Lbum_loop
.Lbum_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bench_u256_mul

/* u64 mako_bench_u256_udivmod(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_u256_udivmod
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    mov     x1, #0x9abc
    stp     x1, x1, [sp, #32]
    stp     x1, x1, [sp, #48]
    mov     x2, #0x1235
    stp     x2, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbud_loop:
    cbz     x20, .Lbud_done
    sub     x20, x20, #1
    add     x0, sp, #96
    add     x1, sp, #128
    add     x2, sp, #32
    add     x3, sp, #64
    bl      SYM(mako_u256_udivmod)
    b       .Lbud_loop
.Lbud_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_bench_u256_udivmod

/* u64 mako_bench_keccak128(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_keccak128
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    /* [sp,#32..159] = 128B input, [sp,#160..191] = 32B digest */
    stp     x0, x0, [sp, #32]
    stp     x0, x0, [sp, #48]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbk2_loop:
    cbz     x20, .Lbk2_done
    sub     x20, x20, #1
    add     x0, sp, #160
    add     x1, sp, #32
    mov     x2, #128
    bl      SYM(mako_keccak256)
    b       .Lbk2_loop
.Lbk2_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bench_keccak128

/* u64 mako_bench_sha256_128(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_sha256_128
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    stp     x0, x0, [sp, #32]
    stp     x0, x0, [sp, #48]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbs2_loop:
    cbz     x20, .Lbs2_done
    sub     x20, x20, #1
    add     x0, sp, #160
    add     x1, sp, #32
    mov     x2, #128
    bl      SYM(mako_sha256)
    b       .Lbs2_loop
.Lbs2_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bench_sha256_128

/* u64 mako_bench_secp_fp_mul(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_secp_fp_mul
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    mov     x1, #0x1337
    stp     x1, x1, [sp, #32]
    stp     x1, xzr, [sp, #48]
    mov     x2, #0x4242
    stp     x2, x2, [sp, #64]
    stp     x2, xzr, [sp, #80]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbfm_loop:
    cbz     x20, .Lbfm_done
    sub     x20, x20, #1
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_secp_fp_mul)
    b       .Lbfm_loop
.Lbfm_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bench_secp_fp_mul

/* u64 mako_bench_secp_fp_inv(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_secp_fp_inv
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    mov     x1, #0x1337
    stp     x1, x1, [sp, #32]
    stp     x1, xzr, [sp, #48]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbfi_loop:
    cbz     x20, .Lbfi_done
    sub     x20, x20, #1
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_secp_fp_inv)
    b       .Lbfi_loop
.Lbfi_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bench_secp_fp_inv

/* u64 mako_bench_rlp_hdr(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_rlp_hdr
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    /* [sp,#32..95]=64B RLP short list [0xf7, 0x01...], [sp,#96..127]=RlpHeader(32B) */
    mov     w1, #0xf7
    strb    w1, [sp, #32]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbrh_loop:
    cbz     x20, .Lbrh_done
    sub     x20, x20, #1
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_rlp_decode_header)
    b       .Lbrh_loop
.Lbrh_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bench_rlp_hdr

/* u64 mako_bench_mpt_hp(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_mpt_hp
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    /* [sp,#32..64]=33B HP leaf path, [sp,#80..143]=nibs[64], [sp,#144]=is_leaf */
    mov     w1, #0x20
    strb    w1, [sp, #32]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbmh_loop:
    cbz     x20, .Lbmh_done
    sub     x20, x20, #1
    add     x0, sp, #32
    mov     x1, #33
    add     x2, sp, #80
    mov     x3, #64
    add     x4, sp, #144
    bl      SYM(mako_mpt_hp_decode)
    b       .Lbmh_loop
.Lbmh_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_bench_mpt_hp

/* u64 mako_bench_evm_stack(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_evm_stack
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    /* [32..335]=EvmFrame(304B), [352..479]=stack(128B), [480..511]=mem(32B), [512..543]=val */
    add     x0, sp, #32
    add     x1, sp, #352
    add     x2, sp, #480
    mov     x3, #32
    mov     x4, #10000
    mov     x5, #0
    bl      SYM(mako_evm_frame_init)
    mov     x1, #0xabcd
    add     x2, sp, #512
    stp     x1, x1, [x2, #0]
    stp     x1, x1, [x2, #16]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lbes_loop:
    cbz     x20, .Lbes_done
    sub     x20, x20, #1
    add     x0, sp, #32
    add     x1, sp, #512
    bl      SYM(mako_evm_stack_push)
    add     x0, sp, #32
    add     x1, sp, #512
    bl      SYM(mako_evm_stack_pop)
    b       .Lbes_loop
.Lbes_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_bench_evm_stack

/* u64 mako_bench_dst_blocks(u64 blocks) -> elapsed_ns. */
FN_BEGIN mako_bench_dst_blocks
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x0, #1
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_sim_run_seed)
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_dst_blocks

/* void mako_bench_run_core(void). Benchmarks U256, Keccak, SHA256, secp256k1. */
FN_BEGIN mako_bench_run_core
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #1048576
    bl      SYM(mako_bench_u256_add)
    mov     x3, x0
    ADR_PAGE(x0, L_n_uadd)
    ADD_PAGEOFF(x0, L_n_uadd)
    mov     x1, #8
    mov     x2, #1048576
    bl      SYM(mako_bench_report)
    mov     x0, #1048576
    bl      SYM(mako_bench_u256_mul)
    mov     x3, x0
    ADR_PAGE(x0, L_n_umul)
    ADD_PAGEOFF(x0, L_n_umul)
    mov     x1, #8
    mov     x2, #1048576
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_u256_udivmod)
    mov     x3, x0
    ADR_PAGE(x0, L_n_udiv)
    ADD_PAGEOFF(x0, L_n_udiv)
    mov     x1, #12
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_keccak128)
    mov     x3, x0
    ADR_PAGE(x0, L_n_k256)
    ADD_PAGEOFF(x0, L_n_k256)
    mov     x1, #14
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_sha256_128)
    mov     x3, x0
    ADR_PAGE(x0, L_n_s256)
    ADD_PAGEOFF(x0, L_n_s256)
    mov     x1, #11
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #262144
    bl      SYM(mako_bench_secp_fp_mul)
    mov     x3, x0
    ADR_PAGE(x0, L_n_fpmul)
    ADD_PAGEOFF(x0, L_n_fpmul)
    mov     x1, #16
    mov     x2, #262144
    bl      SYM(mako_bench_report)
    mov     x0, #4096
    bl      SYM(mako_bench_secp_fp_inv)
    mov     x3, x0
    ADR_PAGE(x0, L_n_fpinv)
    ADD_PAGEOFF(x0, L_n_fpinv)
    mov     x1, #16
    mov     x2, #4096
    bl      SYM(mako_bench_report)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_core

/* void mako_bench_run_stack(void). Benchmarks RLP, MPT, EVM, and DST 200ms L2 slots. */
FN_BEGIN mako_bench_run_stack
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #1048576
    bl      SYM(mako_bench_rlp_hdr)
    mov     x3, x0
    ADR_PAGE(x0, L_n_rlp)
    ADD_PAGEOFF(x0, L_n_rlp)
    mov     x1, #14
    mov     x2, #1048576
    bl      SYM(mako_bench_report)
    mov     x0, #1048576
    bl      SYM(mako_bench_mpt_hp)
    mov     x3, x0
    ADR_PAGE(x0, L_n_mpt)
    ADD_PAGEOFF(x0, L_n_mpt)
    mov     x1, #13
    mov     x2, #1048576
    bl      SYM(mako_bench_report)
    mov     x0, #1048576
    bl      SYM(mako_bench_evm_stack)
    mov     x3, x0
    ADR_PAGE(x0, L_n_evm)
    ADD_PAGEOFF(x0, L_n_evm)
    mov     x1, #18
    mov     x2, #1048576
    bl      SYM(mako_bench_report)
    mov     x0, #64
    bl      SYM(mako_bench_dst_blocks)
    mov     x3, x0
    ADR_PAGE(x0, L_n_dst)
    ADD_PAGEOFF(x0, L_n_dst)
    mov     x1, #17
    mov     x2, #64
    bl      SYM(mako_bench_report)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_stack

/* void mako_bench_run_all(void). Executes all 63 verified microbenchmarks. */
FN_BEGIN mako_bench_run_all
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_bench_run_core)
    bl      SYM(mako_bench_run_stack)
    bl      SYM(mako_bench_run_full)
    bl      SYM(mako_bench_run_phase3)
    bl      SYM(mako_bench_run_phase4)
    bl      SYM(mako_bench_run_phase5)
    bl      SYM(mako_bench_run_phase6)
    bl      SYM(mako_bench_run_phase7)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_all
