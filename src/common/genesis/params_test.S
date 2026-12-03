/* Unit, protocol vector, and PRNG fuzz tests for src/common/genesis/params.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.Lsys_addr:
    /* Base Mainnet SystemConfig: 0x73a79Fab69143498Ed3712e519A88a918e1f4072 */
    .byte 0x73,0xa7,0x9f,0xab,0x69,0x14,0x34,0x98,0xed,0x37
    .byte 0x12,0xe5,0x19,0xa8,0x8a,0x91,0x8e,0x1f,0x40,0x72
.Lother_addr:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa
    .byte 0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05
.Lnew_batcher:
    .byte 0xde,0xad,0xbe,0xef,0x00,0x11,0x22,0x33,0x44,0x55
    .byte 0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
.Lmainnet_batcher:
    .byte 0x50,0x50,0xf6,0x9a,0x97,0x86,0xf0,0x81,0x50,0x92
    .byte 0x34,0xf1,0xa7,0xf4,0x68,0x4b,0x5e,0x5b,0x76,0xc9
.Lgas_limit_log_data:
    /* ABI offset=32, len=32, gas_limit=60000000 (0x03938700) */
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x20
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x20
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0x03,0x93,0x87,0x00

.text

/* Unit & vector tests for FeeConfig, Genesis SystemConfig init, Ecotone scalars,
 * Holocene B64/extraData boundary, all 8 MakoSysCfgUpdate transitions, and process_log. */
FN_BEGIN mako_test_gen_syscfg_params
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Layout:
     * [sp,#32..#55]    MakoFeeConfig (24B)
     * [sp,#64..#223]   MakoGenSysConfig (160B)
     * [sp,#224..#319]  MakoSysCfgUpdate (96B)
     * [sp,#320..#511]  MakoLog (176B -> 192B)
     * [sp,#512..#527]  out8 / out9 (16B)
     * [sp,#528..#559]  out_len, base_s, blob_s (32B)
     */

    /* 1. FeeConfig Base defaults: elasticity=6, pre-Canyon=50, post-Canyon=250. */
    add     x0, sp, #32
    bl      SYM(mako_fee_cfg_base_default)
    ldr     x0, [sp, #(32 + FEECFG_ELASTICITY)]
    cmp     x0, #6
    b.ne    .Lfail
    add     x0, sp, #32
    mov     x1, #0
    bl      SYM(mako_fee_cfg_denom_at)
    cmp     x0, #50
    b.ne    .Lfail
    add     x0, sp, #32
    mov     x1, #1
    bl      SYM(mako_fee_cfg_denom_at)
    cmp     x0, #250
    b.ne    .Lfail

    /* 2. Init Base Mainnet (8453) SystemConfig and reject unknown chain_id (999). */
    add     x0, sp, #64
    mov     x1, #999
    bl      SYM(mako_gen_syscfg_init_chain)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    add     x0, sp, #64
    movz    x1, #8453
    bl      SYM(mako_gen_syscfg_init_chain)
    cbnz    x0, .Lfail

    /* Verify gas_limit=30_000_000, overhead=0xbc, scalar=0xa6fe0, batcher_addr. */
    ldr     x0, [sp, #(64 + GSYSCFG_GAS_LIMIT)]
    movz    x1, #0xc380
    movk    x1, #0x01c9, lsl #16    /* 30_000_000 = 0x01c9c380 */
    cmp     x0, x1
    b.ne    .Lfail
    ldr     x0, [sp, #(64 + GSYSCFG_OVERHEAD + 24)]
    rev     x0, x0
    cmp     x0, #0xbc
    b.ne    .Lfail
    ldr     x0, [sp, #(64 + GSYSCFG_SCALAR + 24)]
    rev     x0, x0
    movz    x1, #0x6fe0
    movk    x1, #0x000a, lsl #16    /* 0xa6fe0 */
    cmp     x0, x1
    b.ne    .Lfail
    add     x0, sp, #(64 + GSYSCFG_BATCHER_ADDR)
    ADR_PAGE(x1, .Lmainnet_batcher)
    ADD_PAGEOFF(x1, .Lmainnet_batcher)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* Default Jovian accessors when unset: min_base_fee=0, da_footprint=400. */
    add     x0, sp, #64
    bl      SYM(mako_gen_syscfg_min_base_fee)
    cbnz    x0, .Lfail
    add     x0, sp, #64
    bl      SYM(mako_gen_syscfg_da_footprint)
    cmp     x0, #MAKO_DA_FOOTPRINT_DEFAULT
    b.ne    .Lfail

    /* 3. Unpack Ecotone v0 scalar (0x00...0a6fe0) -> base=0xa6fe0, blob=0. */
    add     x0, sp, #64
    add     x1, sp, #536
    add     x2, sp, #544
    bl      SYM(mako_gen_syscfg_unpack_ecotone_scalars)
    ldr     x0, [sp, #536]
    movz    x1, #0x6fe0
    movk    x1, #0x000a, lsl #16
    cmp     x0, x1
    b.ne    .Lfail
    ldr     x0, [sp, #544]
    cbnz    x0, .Lfail

    /* 4. Apply all update kinds (0..7) and verify state transitions. */
    /* Kind 0: Batcher */
    add     x0, sp, #224
    mov     x1, #SYSUPD_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #MAKO_SYSUPD_BATCHER
    str     x0, [sp, #(224 + SYSUPD_KIND)]
    add     x0, sp, #(224 + SYSUPD_ADDR)
    ADR_PAGE(x1, .Lnew_batcher)
    ADD_PAGEOFF(x1, .Lnew_batcher)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_gen_syscfg_apply_update)
    cbnz    x0, .Lfail
    add     x0, sp, #(64 + GSYSCFG_BATCHER_ADDR)
    ADR_PAGE(x1, .Lnew_batcher)
    ADD_PAGEOFF(x1, .Lnew_batcher)
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* Kind 1 (GasConfig v1 scalar): version=1, blob=0x000c65d4, base=0x0000146c. */
    add     x0, sp, #224
    mov     x1, #SYSUPD_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #MAKO_SYSUPD_GAS_CONFIG
    str     x0, [sp, #(224 + SYSUPD_KIND)]
    mov     w0, #1
    strb    w0, [sp, #(224 + SYSUPD_SCALAR)]
    movz    x0, #0x65d4
    movk    x0, #0x000c, lsl #16
    rev     x0, x0
    lsr     x0, x0, #32
    str     w0, [sp, #(224 + SYSUPD_SCALAR + 24)]
    movz    x0, #0x146c
    rev     x0, x0
    lsr     x0, x0, #32
    str     w0, [sp, #(224 + SYSUPD_SCALAR + 28)]
    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_gen_syscfg_apply_update)
    cbnz    x0, .Lfail

    /* Unpack Ecotone v1 scalars -> base=0x146c, blob=0xc65d4. */
    add     x0, sp, #64
    add     x1, sp, #536
    add     x2, sp, #544
    bl      SYM(mako_gen_syscfg_unpack_ecotone_scalars)
    ldr     x0, [sp, #536]
    movz    x1, #0x146c
    cmp     x0, x1
    b.ne    .Lfail
    ldr     x0, [sp, #544]
    movz    x1, #0x65d4
    movk    x1, #0x000c, lsl #16
    cmp     x0, x1
    b.ne    .Lfail

    /* Kind 1 with FLAG_IGNORED must retain prior scalar! */
    mov     x0, #MAKO_SYSUPD_FLAG_IGNORED
    str     x0, [sp, #(224 + SYSUPD_FLAGS)]
    strb    wzr, [sp, #(224 + SYSUPD_SCALAR)]
    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_gen_syscfg_apply_update)
    cbnz    x0, .Lfail
    ldrb    w0, [sp, #(64 + GSYSCFG_SCALAR)]
    cmp     w0, #1
    b.ne    .Lfail

    /* Kind 4 (EIP-1559): denom=250, elastic=6. */
    add     x0, sp, #224
    mov     x1, #SYSUPD_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #MAKO_SYSUPD_EIP1559
    str     x0, [sp, #(224 + SYSUPD_KIND)]
    mov     x0, #250
    str     x0, [sp, #(224 + SYSUPD_VAL0)]
    mov     x0, #6
    str     x0, [sp, #(224 + SYSUPD_VAL1)]
    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_gen_syscfg_apply_update)
    cbnz    x0, .Lfail

    /* 5. Holocene extraData at Base Mainnet (Holocene ts = 1736445601). */
    movz    x0, #8453
    bl      SYM(mako_chain_by_id)
    mov     x19, x0
    ldr     x20, [x19, #(CSPEC_UPGRADES + MAKO_UPG_HOLOCENE * 8)]

    /* Pre-Holocene: parent=ts-4, next=ts-2 -> out_len = 0. */
    add     x0, sp, #64
    mov     x1, x19
    sub     x2, x20, #4
    sub     x3, x20, #2
    add     x4, sp, #512
    add     x5, sp, #528
    bl      SYM(mako_gen_syscfg_encode_holocene_extra)
    ldr     x0, [sp, #528]
    cbnz    x0, .Lfail

    /* First Holocene block: parent=ts-2, next=ts -> out_len = 9, all zero bytes! */
    add     x0, sp, #64
    mov     x1, x19
    sub     x2, x20, #2
    mov     x3, x20
    add     x4, sp, #512
    add     x5, sp, #528
    bl      SYM(mako_gen_syscfg_encode_holocene_extra)
    ldr     x0, [sp, #528]
    cmp     x0, #9
    b.ne    .Lfail
    ldrb    w0, [sp, #512]
    add     x2, sp, #513
    ldur    x1, [x2, #0]
    orr     x0, x0, x1
    cbnz    x0, .Lfail

    /* Post-Holocene block: parent=ts, next=ts+2 -> 0x00 || be32(250) || be32(6). */
    add     x0, sp, #64
    mov     x1, x19
    mov     x2, x20
    add     x3, x20, #2
    add     x4, sp, #512
    add     x5, sp, #528
    bl      SYM(mako_gen_syscfg_encode_holocene_extra)
    ldr     x0, [sp, #528]
    cmp     x0, #9
    b.ne    .Lfail
    ldrb    w0, [sp, #512]
    cbnz    w0, .Lfail
    ldrb    w0, [sp, #516]          /* low byte of be32(250) = 0xfa */
    cmp     w0, #250
    b.ne    .Lfail
    ldrb    w0, [sp, #520]          /* low byte of be32(6) = 0x06 */
    cmp     w0, #6
    b.ne    .Lfail

    /* 6. Kind 5 (OpFee), Kind 6 (MinBaseFee), Kind 7 (DA footprint 0 -> 400, then 600). */
    mov     x0, #MAKO_SYSUPD_OP_FEE
    str     x0, [sp, #(224 + SYSUPD_KIND)]
    mov     x0, #1234
    str     x0, [sp, #(224 + SYSUPD_VAL0)]
    mov     x0, #5678
    str     x0, [sp, #(224 + SYSUPD_VAL1)]
    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_gen_syscfg_apply_update)
    cbnz    x0, .Lfail
    ldr     w0, [sp, #(64 + GSYSCFG_OP_FEE_SCALAR)]
    cmp     w0, #1234
    b.ne    .Lfail
    ldr     x0, [sp, #(64 + GSYSCFG_OP_FEE_CONST)]
    movz    x1, #5678
    cmp     x0, x1
    b.ne    .Lfail

    mov     x0, #MAKO_SYSUPD_MIN_BASE_FEE
    str     x0, [sp, #(224 + SYSUPD_KIND)]
    mov     x0, #999
    str     x0, [sp, #(224 + SYSUPD_VAL0)]
    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_gen_syscfg_apply_update)
    cbnz    x0, .Lfail
    add     x0, sp, #64
    bl      SYM(mako_gen_syscfg_min_base_fee)
    cmp     x0, #999
    b.ne    .Lfail

    mov     x0, #MAKO_SYSUPD_DA_FOOTPRINT
    str     x0, [sp, #(224 + SYSUPD_KIND)]
    str     xzr, [sp, #(224 + SYSUPD_VAL0)]
    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_gen_syscfg_apply_update)
    cbnz    x0, .Lfail
    add     x0, sp, #64
    bl      SYM(mako_gen_syscfg_da_footprint)
    cmp     x0, #400
    b.ne    .Lfail

    mov     x0, #600
    str     x0, [sp, #(224 + SYSUPD_VAL0)]
    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_gen_syscfg_apply_update)
    cbnz    x0, .Lfail
    add     x0, sp, #64
    bl      SYM(mako_gen_syscfg_da_footprint)
    cmp     x0, #600
    b.ne    .Lfail

    /* Kind 8 (out of range) -> MAKO_ERR_INVALID. */
    mov     x0, #8
    str     x0, [sp, #(224 + SYSUPD_KIND)]
    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_gen_syscfg_apply_update)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 7. mako_gen_syscfg_process_log: wrong addr rejected, right addr updates gas_limit. */
    add     x0, sp, #320
    mov     x1, #LOG_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #(320 + LOG_ADDR)
    ADR_PAGE(x1, .Lsys_addr)
    ADD_PAGEOFF(x1, .Lsys_addr)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    mov     x0, #3
    str     x0, [sp, #(320 + LOG_NUM_TOPICS)]
    add     x0, sp, #(320 + LOG_TOPICS)
    ADR_PAGE(x1, SYM(mako_sysupd_topic0))
    ADD_PAGEOFF(x1, SYM(mako_sysupd_topic0))
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    mov     w0, #MAKO_SYSUPD_GAS_LIMIT
    strb    w0, [sp, #(320 + LOG_TOPICS + 95)]
    ADR_PAGE(x0, .Lgas_limit_log_data)
    ADD_PAGEOFF(x0, .Lgas_limit_log_data)
    str     x0, [sp, #(320 + LOG_DATA + SLICE_PTR)]
    mov     x0, #96
    str     x0, [sp, #(320 + LOG_DATA + SLICE_LEN)]

    /* Wrong system config address -> MAKO_ERR_INVALID, gas_limit unchanged. */
    add     x0, sp, #64
    add     x1, sp, #320
    ADR_PAGE(x2, .Lother_addr)
    ADD_PAGEOFF(x2, .Lother_addr)
    mov     x3, #1
    bl      SYM(mako_gen_syscfg_process_log)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* Matching system config address -> returns kind=2 and sets gas_limit=60_000_000. */
    add     x0, sp, #64
    add     x1, sp, #320
    ADR_PAGE(x2, .Lsys_addr)
    ADD_PAGEOFF(x2, .Lsys_addr)
    mov     x3, #1
    bl      SYM(mako_gen_syscfg_process_log)
    cmp     x0, #MAKO_SYSUPD_GAS_LIMIT
    b.ne    .Lfail
    ldr     x0, [sp, #(64 + GSYSCFG_GAS_LIMIT)]
    movz    x1, #0x8700
    movk    x1, #0x0393, lsl #16    /* 60_000_000 */
    cmp     x0, x1
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_gen_syscfg_params

/* Deterministic 64-iter PRNG fuzz over MakoSysCfgUpdate state-transition invariants. */
FN_BEGIN mako_test_gen_syscfg_fuzz
    sub     sp, sp, #336
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63] MakoPrng, [sp,#64..#223] cfg, [sp,#224..#319] upd */
    add     x0, sp, #32
    movz    x1, #0xcafe
    movk    x1, #0x5150, lsl #16
    bl      SYM(mako_prng_seed)

    add     x0, sp, #64
    movz    x1, #8453
    bl      SYM(mako_gen_syscfg_init_chain)
    cbnz    x0, .Lf_fail

    mov     x19, #0
.Lf_loop:
    cmp     x19, #64
    b.hs    .Lf_pass

    add     x0, sp, #224
    mov     x1, #SYSUPD_SIZE
    bl      SYM(mako_bytes_zero)

    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x20, x0, #7             /* kind in 0..7 */
    str     x20, [sp, #(224 + SYSUPD_KIND)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(224 + SYSUPD_VAL0)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #(224 + SYSUPD_VAL1)]

    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_gen_syscfg_apply_update)
    cbnz    x0, .Lf_fail

    /* Invariant: effective DA footprint is always non-zero (in 1..65535). */
    add     x0, sp, #64
    bl      SYM(mako_gen_syscfg_da_footprint)
    cbz     x0, .Lf_fail
    movz    x1, #0xffff
    cmp     x0, x1
    b.hi    .Lf_fail

    add     x19, x19, #1
    b       .Lf_loop
.Lf_pass:
    mov     x0, #0
    b       .Lf_ret
.Lf_fail:
    mov     x0, #1
.Lf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #336
    ret
FN_END mako_test_gen_syscfg_fuzz
