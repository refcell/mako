/* Phase 5 verified AArch64 microbenchmarks:
 * Nitro TEE PCR0, KV journal codec, L1 head walk, ScheduleId pin,
 * EIP-4788 beacon roots R/W, EIP-7702 codec, equivocation DST, and L2 E2E DST. */
#include "mako/abi.inc"
#include "mako/layout.inc"
#include "../proof/client/client_defs.inc"

SECTION_RODATA
.p2align 3
L_bp5_pcr0:  .ascii "tee_pcr0_hash"
L_bp5_kvj:   .ascii "kv_journal_rec"
L_bp5_l1w:   .ascii "l1_head_walk_8"
L_bp5_sch:   .ascii "schedule_id_pin"
L_bp5_4788:  .ascii "eip4788_root_rw"
L_bp5_7702:  .ascii "eip7702_codec"
L_bp5_eq:    .ascii "dst_equivoc_16r"
L_bp5_e2e:   .ascii "dst_l2_e2e_16e"

.text
.p2align 2

/* u64 mako_bench_tee_pcr0(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_tee_pcr0
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..79]=pcr0(48B), [80..111]=out_hash(32B) */
    mov     x20, x0
    mov     x1, #0x42
    stp     x1, x1, [sp, #32]
    stp     x1, x1, [sp, #48]
    stp     x1, x1, [sp, #64]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb5_tp_loop:
    cbz     x20, .Lb5_tp_done
    sub     x20, x20, #1
    add     x0, sp, #80
    add     x1, sp, #32
    bl      SYM(mako_tee_pcr0_image_hash)
    b       .Lb5_tp_loop
.Lb5_tp_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bench_tee_pcr0

/* u64 mako_bench_kv_journal(u64 iters) -> elapsed_ns.
 * Round-trips 128B value through Keccak-256 checksummed KV journal record encode + decode. */
FN_BEGIN mako_bench_kv_journal
    sub     sp, sp, #480
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63]=key(32B), [64..191]=val(128B), [192..415]=rec(224B),
     * [416..447]=out_key(32B), [448]=written, [456]=vp, [464]=vl, [472]=consumed */
    mov     x20, x0
    add     x0, sp, #32
    mov     x1, #160
    bl      SYM(mako_bytes_zero)
    mov     w2, #2                      /* PREIMAGE_KEY_KECCAK256 = 2 */
    strb    w2, [sp, #32]
    mov     w3, #0x5a
    strb    w3, [sp, #64]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb5_kv_loop:
    cbz     x20, .Lb5_kv_done
    sub     x20, x20, #1
    add     x0, sp, #192
    mov     x1, #224
    add     x2, sp, #32
    add     x3, sp, #64
    mov     x4, #128
    add     x5, sp, #448
    bl      SYM(mako_kv_record_encode)
    add     x0, sp, #192
    mov     x1, #184
    add     x2, sp, #416
    add     x3, sp, #456
    add     x4, sp, #464
    add     x5, sp, #472
    bl      SYM(mako_kv_record_decode)
    b       .Lb5_kv_loop
.Lb5_kv_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #480
    ret
FN_END mako_bench_kv_journal

/* void mako_bench_init_l1_chain(MakoL1BlockRef *chain, u8 head_hash[32]).
 * Builds a valid 8-block descending L1 chain [1007..1000] with linked parent hashes. */
FN_BEGIN mako_bench_init_l1_chain
    mov     x2, #0                      /* i = 0..7 */
    mov     x3, #1007                   /* block number */
    movz    x4, #0xca00
    movk    x4, #0x6553, lsl #16        /* ts = 1700000000 + 84 */
    add     x4, x4, #84
.Lb5_ic_loop:
    cmp     x2, #8
    b.hs    .Lb5_ic_done
    lsl     x5, x2, #7                  /* L1REF_SIZE = 128 */
    add     x5, x0, x5
    add     x6, x3, #0x100              /* hash word0 = num + 0x100 */
    sub     x7, x6, #1                  /* parent_hash word0 = (num - 1) + 0x100 */
    stp     x6, xzr, [x5, #L1REF_HASH]
    stp     xzr, xzr, [x5, #L1REF_HASH + 16]
    stp     x7, xzr, [x5, #L1REF_PARENT_HASH]
    stp     xzr, xzr, [x5, #L1REF_PARENT_HASH + 16]
    stp     x3, x4, [x5, #L1REF_NUMBER]
    stp     xzr, xzr, [x5, #L1REF_BLOB_COUNT]
    stp     x6, x4, [x5, #L1REF_BEACON_ROOT]
    stp     xzr, xzr, [x5, #L1REF_BEACON_ROOT + 16]
    sub     x3, x3, #1
    sub     x4, x4, #12
    add     x2, x2, #1
    b       .Lb5_ic_loop
.Lb5_ic_done:
    ldp     x6, x7, [x0, #L1REF_HASH]
    stp     x6, x7, [x1, #0]
    ldp     x6, x7, [x0, #L1REF_HASH + 16]
    stp     x6, x7, [x1, #16]
    ret
FN_END mako_bench_init_l1_chain

/* u64 mako_bench_l1_head_walk(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_l1_head_walk
    sub     sp, sp, #1120
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32]=out_idx, [48..79]=head_hash(32B), [96..1119]=chain[8](1024B) */
    mov     x20, x0
    add     x0, sp, #96
    add     x1, sp, #48
    bl      SYM(mako_bench_init_l1_chain)
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb5_lw_loop:
    cbz     x20, .Lb5_lw_done
    sub     x20, x20, #1
    add     x0, sp, #96
    mov     x1, #8
    add     x2, sp, #48
    mov     x3, #1000
    add     x4, sp, #32
    bl      SYM(mako_l1_walk_back_to_number)
    b       .Lb5_lw_loop
.Lb5_lw_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1120
    ret
FN_END mako_bench_l1_head_walk

/* u64 mako_bench_schedule_id(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_schedule_id
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63]=out_id(32B), [64..159]=timestamps[12](96B) */
    mov     x20, x0
    movz    x1, #0xca00
    movk    x1, #0x6553, lsl #16        /* 1700000000 */
    stp     x1, x1, [sp, #64]
    stp     x1, x1, [sp, #80]
    stp     x1, x1, [sp, #96]
    stp     x1, x1, [sp, #112]
    stp     x1, x1, [sp, #128]
    stp     x1, x1, [sp, #144]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb5_sc_loop:
    cbz     x20, .Lb5_sc_done
    sub     x20, x20, #1
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #12
    movz    x3, #0xca00
    movk    x3, #0x6553, lsl #16
    add     x4, x3, #1000
    bl      SYM(mako_schedule_normalize_and_pin)
    b       .Lb5_sc_loop
.Lb5_sc_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_bench_schedule_id

/* u64 mako_bench_eip4788(u64 iters) -> elapsed_ns.
 * Benchmarks journaled EIP-4788 Beacon Roots ring write + lookup on a stack-backed StateDB. */
FN_BEGIN mako_bench_eip4788
    sub     sp, sp, #1760
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..191]=db(160B), [192..447]=accs[2](256B), [448..959]=slots[4](512B),
     * [960..1087]=ts[1](128B), [1088..1151]=codes[1](64B), [1152..1183]=cbuf(32B),
     * [1184..1695]=jrn[4](512B), [1696..1727]=root_in(32B), [1728..1759]=root_out(32B) */
    mov     x20, x0
    add     x0, sp, #32
    bl      SYM(mako_db_init)
    add     x0, sp, #32
    add     x1, sp, #192
    mov     x2, #2
    add     x3, sp, #448
    mov     x4, #4
    add     x5, sp, #960
    mov     x6, #1
    bl      SYM(mako_db_bind_tables)
    add     x0, sp, #32
    add     x1, sp, #1088
    mov     x2, #1
    add     x3, sp, #1152
    mov     x4, #32
    add     x5, sp, #1184
    mov     x6, #4
    bl      SYM(mako_db_bind_code_journal)
    mov     x1, #0xbeef
    add     x2, sp, #1696
    stp     x1, x1, [x2, #0]
    stp     x1, x1, [x2, #16]
    add     x0, sp, #32
    bl      SYM(mako_db_snapshot)
    add     x0, sp, #32
    movz    x1, #0xca0c
    movk    x1, #0x6553, lsl #16        /* ts = 1700000012 */
    add     x2, sp, #1696
    bl      SYM(mako_db_sys_apply_eip4788)
    add     x0, sp, #32
    bl      SYM(mako_db_commit)
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb5_47_loop:
    cbz     x20, .Lb5_47_done
    sub     x20, x20, #1
    add     x0, sp, #32
    bl      SYM(mako_db_snapshot)
    add     x0, sp, #32
    movz    x1, #0xca0c
    movk    x1, #0x6553, lsl #16
    add     x2, sp, #1696
    bl      SYM(mako_db_sys_apply_eip4788)
    add     x0, sp, #32
    movz    x1, #0xca0c
    movk    x1, #0x6553, lsl #16
    add     x2, sp, #1728
    bl      SYM(mako_db_sys_get_eip4788_root)
    add     x0, sp, #32
    bl      SYM(mako_db_commit)
    b       .Lb5_47_loop
.Lb5_47_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1760
    ret
FN_END mako_bench_eip4788

/* u64 mako_bench_eip7702(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_eip7702
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [32..63]=addr_in(20B), [64..95]=code23(23B), [96..127]=addr_out(20B) */
    mov     x20, x0
    mov     x1, #0x1337
    stp     x1, x1, [sp, #32]
    stp     x1, xzr, [sp, #48]
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
.Lb5_77_loop:
    cbz     x20, .Lb5_77_done
    sub     x20, x20, #1
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_evm_eip7702_encode)
    add     x0, sp, #64
    mov     x1, #23
    add     x2, sp, #96
    bl      SYM(mako_evm_eip7702_parse)
    b       .Lb5_77_loop
.Lb5_77_done:
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_bench_eip7702

/* u64 mako_bench_equivocation_dst(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_equivocation_dst
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x0, #1
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_sim_equivocation_swarm)
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_equivocation_dst

/* u64 mako_bench_l2_e2e_dst(u64 iters) -> elapsed_ns. */
FN_BEGIN mako_bench_l2_e2e_dst
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x0, #1
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_sim_e2e_swarm)
    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bench_l2_e2e_dst

/* void mako_bench_run_phase5(void). Reports all 8 Phase 5 verified benchmarks. */
FN_BEGIN mako_bench_run_phase5
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #65536
    bl      SYM(mako_bench_tee_pcr0)
    mov     x3, x0
    ADR_PAGE(x0, L_bp5_pcr0)
    ADD_PAGEOFF(x0, L_bp5_pcr0)
    mov     x1, #13
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_kv_journal)
    mov     x3, x0
    ADR_PAGE(x0, L_bp5_kvj)
    ADD_PAGEOFF(x0, L_bp5_kvj)
    mov     x1, #14
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_l1_head_walk)
    mov     x3, x0
    ADR_PAGE(x0, L_bp5_l1w)
    ADD_PAGEOFF(x0, L_bp5_l1w)
    mov     x1, #14
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_schedule_id)
    mov     x3, x0
    ADR_PAGE(x0, L_bp5_sch)
    ADD_PAGEOFF(x0, L_bp5_sch)
    mov     x1, #15
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #65536
    bl      SYM(mako_bench_eip4788)
    mov     x3, x0
    ADR_PAGE(x0, L_bp5_4788)
    ADD_PAGEOFF(x0, L_bp5_4788)
    mov     x1, #15
    mov     x2, #65536
    bl      SYM(mako_bench_report)
    mov     x0, #1048576
    bl      SYM(mako_bench_eip7702)
    mov     x3, x0
    ADR_PAGE(x0, L_bp5_7702)
    ADD_PAGEOFF(x0, L_bp5_7702)
    mov     x1, #13
    mov     x2, #1048576
    bl      SYM(mako_bench_report)
    mov     x0, #16
    bl      SYM(mako_bench_equivocation_dst)
    mov     x3, x0
    ADR_PAGE(x0, L_bp5_eq)
    ADD_PAGEOFF(x0, L_bp5_eq)
    mov     x1, #15
    mov     x2, #16
    bl      SYM(mako_bench_report)
    mov     x0, #16
    bl      SYM(mako_bench_l2_e2e_dst)
    mov     x3, x0
    ADR_PAGE(x0, L_bp5_e2e)
    ADD_PAGEOFF(x0, L_bp5_e2e)
    mov     x1, #14
    mov     x2, #16
    bl      SYM(mako_bench_report)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bench_run_phase5
