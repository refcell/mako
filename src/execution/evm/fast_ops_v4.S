/* Pure-leaf & minimal-overhead EVM fast dispatch v4 handlers:
 *   - DIV / MOD (0x04 / 0x06): 64-bit fast path (incl. div-by-zero -> 0), wide fallback
 *   - CLZ (0x1E, EIP-7939 Azul+): pure-leaf 256-bit leading-zero count
 *   - Env/block getters: ADDRESS (0x30), ORIGIN (0x32), CALLER (0x33), CALLVALUE (0x34),
 *     GASPRICE (0x3A), COINBASE (0x41), TIMESTAMP (0x42), NUMBER (0x43), PREVRANDAO (0x44),
 *     GASLIMIT (0x45), CHAINID (0x46), BASEFEE (0x48), BLOBBASEFEE (0x4A, Ecotone+)
 *   - In-bounds copy ops: CALLDATACOPY (0x37), CODECOPY (0x39), RETURNDATACOPY (0x3E, EIP-211),
 *     MCOPY (0x5E, EIP-5656 Ecotone+): pure-leaf for sz==0 and sz==32, direct copy otherwise.
 * Each handler returns 1 if handled or 0 (zero memory mutation) to fall back to mako_evm_step. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* u64 mako_evm_fast_divmod_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf 64-bit fast path for DIV (0x04) and MOD (0x06); falls back on wide operands. */
FN_BEGIN mako_evm_fast_divmod_op
    cmp     x1, #0x04
    b.eq    .Lfdm_op_ok
    cmp     x1, #0x06
    b.ne    .Lfdm_miss
.Lfdm_op_ok:
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_LOW
    b.lo    .Lfdm_miss
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #2
    b.lo    .Lfdm_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfdm_miss
    sub     x3, x3, #1
    ldr     x7, [x0, #EVM_F_PC]
    add     x5, x4, x3, lsl #5               // &a (top = dividend)
    sub     x6, x5, #32                      // &b (second = divisor, dest)
    ldp     x8, x9, [x5]
    ldp     x10, x11, [x5, #16]
    ldp     x12, x13, [x6]
    ldp     x14, x15, [x6, #16]
    orr     x9, x9, x10
    orr     x9, x9, x11
    orr     x9, x9, x13
    orr     x9, x9, x14
    orr     x9, x9, x15
    cbnz    x9, .Lfdm_miss
    cbz     x12, .Lfdm_zero
    udiv    x9, x8, x12                      // q = a0 / b0
    cmp     x1, #0x04
    b.eq    .Lfdm_store
    msub    x9, x9, x12, x8                  // r = a0 - q * b0
    b       .Lfdm_store
.Lfdm_zero:
    mov     x9, #0
.Lfdm_store:
    stp     x9, xzr, [x6]
    stp     xzr, xzr, [x6, #16]
    sub     x2, x2, #EVM_GAS_LOW
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    add     x7, x7, #1
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfdm_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_divmod_op

/* u64 mako_evm_fast_clz_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf EIP-7939 CLZ (0x1E, Azul+); falls back pre-Azul so mako_evm_step halts INVALID_OP. */
FN_BEGIN mako_evm_fast_clz_op
    cmp     x1, #0x1E
    b.ne    .Lfclz_miss
    ldr     x2, [x0, #EVM_F_SPEC_ID]
    cmp     x2, #EVM_SPEC_AZUL
    b.lo    .Lfclz_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_LOW
    b.lo    .Lfclz_miss
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]
    cbz     x3, .Lfclz_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfclz_miss
    ldr     x7, [x0, #EVM_F_PC]
    sub     x6, x3, #1
    add     x5, x4, x6, lsl #5               // &top
    ldp     x8, x9, [x5]
    ldp     x10, x11, [x5, #16]
    cbnz    x11, .Lfclz_w3
    cbnz    x10, .Lfclz_w2
    cbnz    x9, .Lfclz_w1
    cbnz    x8, .Lfclz_w0
    mov     x12, #256
    b       .Lfclz_commit
.Lfclz_w3:
    clz     x12, x11
    b       .Lfclz_commit
.Lfclz_w2:
    clz     x12, x10
    add     x12, x12, #64
    b       .Lfclz_commit
.Lfclz_w1:
    clz     x12, x9
    add     x12, x12, #128
    b       .Lfclz_commit
.Lfclz_w0:
    clz     x12, x8
    add     x12, x12, #192
.Lfclz_commit:
    stp     x12, xzr, [x5]
    stp     xzr, xzr, [x5, #16]
    sub     x2, x2, #EVM_GAS_LOW
    str     x2, [x0, #EVM_F_GAS_REM]
    add     x7, x7, #1
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfclz_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_clz_op

/* u64 mako_evm_fast_env_addr_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf 20B address pushers: ADDRESS (0x30), ORIGIN (0x32), CALLER (0x33), COINBASE (0x41). */
FN_BEGIN mako_evm_fast_env_addr_op
    cmp     x1, #0x30
    b.eq    .Lfea_addr
    cmp     x1, #0x33
    b.eq    .Lfea_caller
    cmp     x1, #0x32
    b.eq    .Lfea_origin
    cmp     x1, #0x41
    b.ne    .Lfea_miss
    ldr     x5, [x0, #EVM_F_ENV_PTR]
    cbz     x5, .Lfea_miss
    add     x6, x5, #EVM_ENV_COINBASE
    b       .Lfea_push
.Lfea_addr:
    add     x6, x0, #EVM_F_ADDRESS
    b       .Lfea_push
.Lfea_caller:
    add     x6, x0, #EVM_F_CALLER
    b       .Lfea_push
.Lfea_origin:
    ldr     x5, [x0, #EVM_F_ENV_PTR]
    cbz     x5, .Lfea_miss
    add     x6, x5, #EVM_ENV_ORIGIN
.Lfea_push:
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_BASE
    b.lo    .Lfea_miss
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lfea_miss
    ldr     x7, [x0, #EVM_F_PC]
    ldr     w10, [x6]                        // addr[0..3] LE
    ldur    x9, [x6, #4]                     // addr[4..11] LE
    ldur    x8, [x6, #12]                    // addr[12..19] LE
    rev     w10, w10                         // U256.w2 = be32(addr[0..3])
    rev     x9, x9                           // U256.w1 = be64(addr[4..11])
    rev     x8, x8                           // U256.w0 = be64(addr[12..19])
    add     x11, x4, x3, lsl #5
    stp     x8, x9, [x11]
    stp     x10, xzr, [x11, #16]
    sub     x2, x2, #EVM_GAS_BASE
    add     x3, x3, #1
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfea_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_env_addr_op

/* u64 mako_evm_fast_env_u256_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf U256 context pushers: CALLVALUE (0x34), GASPRICE (0x3A), PREVRANDAO (0x44),
 * BASEFEE (0x48), and Ecotone+ BLOBBASEFEE (0x4A). */
FN_BEGIN mako_evm_fast_env_u256_op
    cmp     x1, #0x34
    b.eq    .Lfeu_val
    cmp     x1, #0x3A
    b.eq    .Lfeu_gp
    cmp     x1, #0x44
    b.eq    .Lfeu_prev
    cmp     x1, #0x48
    b.eq    .Lfeu_bf
    cmp     x1, #0x4A
    b.ne    .Lfeu_miss
    ldr     x5, [x0, #EVM_F_SPEC_ID]
    cmp     x5, #EVM_SPEC_ECOTONE
    b.lo    .Lfeu_miss
    ldr     x5, [x0, #EVM_F_ENV_PTR]
    cbz     x5, .Lfeu_miss
    add     x6, x5, #EVM_ENV_BLOBBASEFEE
    b       .Lfeu_push
.Lfeu_val:
    add     x6, x0, #EVM_F_CALLVALUE
    b       .Lfeu_push
.Lfeu_gp:
    ldr     x5, [x0, #EVM_F_ENV_PTR]
    cbz     x5, .Lfeu_miss
    add     x6, x5, #EVM_ENV_GASPRICE
    b       .Lfeu_push
.Lfeu_prev:
    ldr     x5, [x0, #EVM_F_ENV_PTR]
    cbz     x5, .Lfeu_miss
    add     x6, x5, #EVM_ENV_PREVRANDAO
    b       .Lfeu_push
.Lfeu_bf:
    ldr     x5, [x0, #EVM_F_ENV_PTR]
    cbz     x5, .Lfeu_miss
    add     x6, x5, #EVM_ENV_BASEFEE
.Lfeu_push:
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_BASE
    b.lo    .Lfeu_miss
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lfeu_miss
    ldr     x7, [x0, #EVM_F_PC]
    ldp     x8, x9, [x6]
    ldp     x10, x11, [x6, #16]
    add     x12, x4, x3, lsl #5
    stp     x8, x9, [x12]
    stp     x10, x11, [x12, #16]
    sub     x2, x2, #EVM_GAS_BASE
    add     x3, x3, #1
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfeu_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_env_u256_op

/* u64 mako_evm_fast_env_u64_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf scalar pushers: TIMESTAMP (0x42), NUMBER (0x43), GASLIMIT (0x45), CHAINID (0x46). */
FN_BEGIN mako_evm_fast_env_u64_op
    ldr     x5, [x0, #EVM_F_ENV_PTR]
    cbz     x5, .Lfe6_miss
    cmp     x1, #0x42
    b.eq    .Lfe6_ts
    cmp     x1, #0x43
    b.eq    .Lfe6_num
    cmp     x1, #0x45
    b.eq    .Lfe6_gl
    cmp     x1, #0x46
    b.ne    .Lfe6_miss
    ldr     x6, [x5, #EVM_ENV_CHAINID]
    b       .Lfe6_push
.Lfe6_ts:
    ldr     x6, [x5, #EVM_ENV_TIMESTAMP]
    b       .Lfe6_push
.Lfe6_num:
    ldr     x6, [x5, #EVM_ENV_NUMBER]
    b       .Lfe6_push
.Lfe6_gl:
    ldr     x6, [x5, #EVM_ENV_GASLIMIT]
.Lfe6_push:
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_BASE
    b.lo    .Lfe6_miss
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lfe6_miss
    ldr     x7, [x0, #EVM_F_PC]
    add     x8, x4, x3, lsl #5
    stp     x6, xzr, [x8]
    stp     xzr, xzr, [x8, #16]
    sub     x2, x2, #EVM_GAS_BASE
    add     x3, x3, #1
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfe6_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_env_u64_op

/* u64 mako_evm_fast_datacopy_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast in-bounds CALLDATACOPY (0x37) and CODECOPY (0x39): pure-leaf for sz==0 and sz==32,
 * direct mako_bytes_copy for arbitrary in-bounds sz < 16 MiB (no expansion, no zero-padding). */
FN_BEGIN mako_evm_fast_datacopy_op
    cmp     x1, #0x37
    b.eq    .Lfdc_cd
    cmp     x1, #0x39
    b.ne    .Lfdc_miss
    ldp     x9, x16, [x0, #EVM_F_CODE_PTR]
    b       .Lfdc_op_ok
.Lfdc_cd:
    ldp     x9, x16, [x0, #EVM_F_CD_PTR]
.Lfdc_op_ok:
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfdc_miss
    ldp     x6, x3, [x0, #EVM_F_STACK_PTR]
    sub     x3, x3, #3                       // new_slen; checks 3 <= slen <= 1024
    cmp     x3, #(EVM_STACK_MAX - 3)
    b.hi    .Lfdc_miss
    ldr     x7, [x0, #EVM_F_PC]
    add     x8, x6, x3, lsl #5               // &sz (third from top)
    ldp     x12, x13, [x8]
    ldp     x14, x15, [x8, #16]
    orr     x13, x13, x14
    orr     x13, x13, x15
    cbnz    x13, .Lfdc_miss
    cbz     x12, .Lfdc_zero                  // sz==0: 3 gas, pop 3, no mem/src check
    lsr     x13, x12, #24
    cbnz    x13, .Lfdc_miss
    add     x13, x12, #31
    lsr     x13, x13, #5
    add     x13, x13, x13, lsl #1
    add     x13, x13, #EVM_GAS_VERYLOW
    cmp     x2, x13
    b.lo    .Lfdc_miss
    ldp     x4, x5, [x0, #EVM_F_MEM_PTR]
    cbz     x4, .Lfdc_miss
    cbz     x9, .Lfdc_miss
    ldp     x11, x14, [x8, #32]              // src_off
    ldp     x15, x6, [x8, #48]
    orr     x14, x14, x15
    orr     x14, x14, x6
    ldp     x10, x15, [x8, #64]              // dst_off
    ldp     x6, x1, [x8, #80]
    orr     x14, x14, x15
    orr     x14, x14, x6
    orr     x14, x14, x1
    orr     x14, x14, x5, lsr #24
    orr     x14, x14, x16, lsr #24
    orr     x14, x14, x10, lsr #24
    orr     x14, x14, x11, lsr #24
    cbnz    x14, .Lfdc_miss
    add     x14, x10, x12
    cmp     x14, x5
    b.hi    .Lfdc_miss
    add     x15, x11, x12
    cmp     x15, x16
    b.hi    .Lfdc_miss
    add     x10, x4, x10                     // dst = mem_ptr + dst_off
    add     x11, x9, x11                     // src = src_ptr + src_off
    b       .Lfdc_commit
.Lfdc_zero:
    mov     x13, #EVM_GAS_VERYLOW
.Lfdc_commit:
    sub     x2, x2, x13
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    cbz     x12, .Lfdc_ret1
    cmp     x12, #32
    b.ne    .Lfdc_call
    ldp     x8, x9, [x11]
    ldp     x14, x15, [x11, #16]
    stp     x8, x9, [x10]
    stp     x14, x15, [x10, #16]
    b       .Lfdc_ret1
.Lfdc_call:
    mov     x0, x10
    mov     x1, x11
    mov     x2, x12
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_bytes_copy)
    ldp     x29, x30, [sp], #16
.Lfdc_ret1:
    mov     x0, #1
    ret
.Lfdc_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_datacopy_op

/* u64 mako_evm_fast_rdcopy_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast EIP-211 in-bounds RETURNDATACOPY (0x3E): strictly enforces src_off + sz <= rd_len
 * even when sz == 0; pure-leaf for sz==0 and sz==32, direct mako_bytes_copy otherwise. */
FN_BEGIN mako_evm_fast_rdcopy_op
    cmp     x1, #0x3E
    b.ne    .Lfrc_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfrc_miss
    ldp     x6, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #3
    b.lo    .Lfrc_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfrc_miss
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #3                       // new_slen
    add     x8, x6, x3, lsl #5               // &sz
    ldp     x12, x14, [x8]                   // sz
    ldp     x15, x9, [x8, #16]
    orr     x14, x14, x15
    orr     x14, x14, x9
    ldp     x11, x15, [x8, #32]              // src_off
    ldp     x9, x6, [x8, #48]
    orr     x14, x14, x15
    orr     x14, x14, x9
    orr     x14, x14, x6
    cbnz    x14, .Lfrc_miss
    lsr     x14, x12, #24
    lsr     x15, x11, #24
    orr     x14, x14, x15
    cbnz    x14, .Lfrc_miss
    ldp     x9, x16, [x0, #EVM_F_RD_PTR]
    lsr     x14, x16, #24
    cbnz    x14, .Lfrc_miss
    add     x15, x11, x12                    // EIP-211: src_off + sz <= rd_len (incl. sz==0)
    cmp     x15, x16
    b.hi    .Lfrc_miss
    cbz     x12, .Lfrc_zero
    add     x13, x12, #31
    lsr     x13, x13, #5
    add     x13, x13, x13, lsl #1
    add     x13, x13, #EVM_GAS_VERYLOW
    cmp     x2, x13
    b.lo    .Lfrc_miss
    cbz     x9, .Lfrc_miss
    ldp     x4, x5, [x0, #EVM_F_MEM_PTR]
    cbz     x4, .Lfrc_miss
    lsr     x14, x5, #24
    cbnz    x14, .Lfrc_miss
    ldp     x10, x14, [x8, #64]              // dst_off
    ldp     x15, x6, [x8, #80]
    orr     x14, x14, x15
    orr     x14, x14, x6
    cbnz    x14, .Lfrc_miss
    lsr     x14, x10, #24
    cbnz    x14, .Lfrc_miss
    add     x14, x10, x12
    cmp     x14, x5
    b.hi    .Lfrc_miss
    add     x10, x4, x10
    add     x11, x9, x11
    b       .Lfrc_commit
.Lfrc_zero:
    mov     x13, #EVM_GAS_VERYLOW
.Lfrc_commit:
    sub     x2, x2, x13
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    cbz     x12, .Lfrc_ret1
    cmp     x12, #32
    b.ne    .Lfrc_call
    ldp     x8, x9, [x11]
    ldp     x14, x15, [x11, #16]
    stp     x8, x9, [x10]
    stp     x14, x15, [x10, #16]
    b       .Lfrc_ret1
.Lfrc_call:
    mov     x0, x10
    mov     x1, x11
    mov     x2, x12
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_bytes_copy)
    ldp     x29, x30, [sp], #16
.Lfrc_ret1:
    mov     x0, #1
    ret
.Lfrc_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_rdcopy_op

/* u64 mako_evm_fast_mcopy_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast in-bounds EIP-5656 MCOPY (0x5E, Ecotone+): pure-leaf for sz==0 and overlap-safe 32B,
 * direct overlap-safe mako_evm_mem_copy_bytes for arbitrary in-bounds sz < 16 MiB. */
FN_BEGIN mako_evm_fast_mcopy_op
    cmp     x1, #0x5E
    b.ne    .Lfmc_miss
    ldr     x2, [x0, #EVM_F_SPEC_ID]
    cmp     x2, #EVM_SPEC_ECOTONE
    b.lo    .Lfmc_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfmc_miss
    ldp     x6, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #3
    b.lo    .Lfmc_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfmc_miss
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #3                       // new_slen
    add     x8, x6, x3, lsl #5               // &sz
    ldp     x12, x13, [x8]
    ldp     x14, x15, [x8, #16]
    orr     x13, x13, x14
    orr     x13, x13, x15
    cbnz    x13, .Lfmc_miss
    cbz     x12, .Lfmc_zero                  // sz==0: 3 gas, pop 3, no mem check
    lsr     x13, x12, #24
    cbnz    x13, .Lfmc_miss
    add     x13, x12, #31
    lsr     x13, x13, #5
    add     x13, x13, x13, lsl #1
    add     x13, x13, #EVM_GAS_VERYLOW
    cmp     x2, x13
    b.lo    .Lfmc_miss
    ldp     x4, x5, [x0, #EVM_F_MEM_PTR]
    cbz     x4, .Lfmc_miss
    lsr     x14, x5, #24
    cbnz    x14, .Lfmc_miss
    ldp     x11, x14, [x8, #32]              // src_off
    ldp     x15, x9, [x8, #48]
    orr     x14, x14, x15
    orr     x14, x14, x9
    ldp     x10, x15, [x8, #64]              // dst_off
    ldp     x9, x6, [x8, #80]
    orr     x14, x14, x15
    orr     x14, x14, x9
    orr     x14, x14, x6
    cbnz    x14, .Lfmc_miss
    lsr     x14, x10, #24
    lsr     x15, x11, #24
    orr     x14, x14, x15
    cbnz    x14, .Lfmc_miss
    add     x14, x10, x12
    cmp     x14, x5
    b.hi    .Lfmc_miss
    add     x15, x11, x12
    cmp     x15, x5
    b.hi    .Lfmc_miss
    add     x10, x4, x10                     // dst = mem_ptr + dst_off
    add     x11, x4, x11                     // src = mem_ptr + src_off
    sub     x2, x2, x13
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    cmp     x12, #32
    b.ne    .Lfmc_call
    ldp     x8, x9, [x11]                    // overlap-safe 32B load-all-then-store
    ldp     x14, x15, [x11, #16]
    stp     x8, x9, [x10]
    stp     x14, x15, [x10, #16]
    mov     x0, #1
    ret
.Lfmc_zero:
    sub     x2, x2, #EVM_GAS_VERYLOW
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfmc_call:
    mov     x0, x10
    mov     x1, x11
    mov     x2, x12
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_evm_mem_copy_bytes)
    mov     x0, #1
    ldp     x29, x30, [sp], #16
    ret
.Lfmc_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_mcopy_op

/* u64 mako_evm_fast_env(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast-path dispatcher for environment, copy, and block context opcodes (0x30..0x4A). */
FN_BEGIN mako_evm_fast_env
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #0x35
    b.eq    .Lfe_cdl
    cmp     x1, #0x36
    b.eq    .Lfe_info
    cmp     x1, #0x38
    b.eq    .Lfe_info
    cmp     x1, #0x3D
    b.eq    .Lfe_info
    cmp     x1, #0x37
    b.eq    .Lfe_dcpy
    cmp     x1, #0x39
    b.eq    .Lfe_dcpy
    cmp     x1, #0x3E
    b.eq    .Lfe_rcpy
    cmp     x1, #0x30
    b.eq    .Lfe_addr
    cmp     x1, #0x32
    b.eq    .Lfe_addr
    cmp     x1, #0x33
    b.eq    .Lfe_addr
    cmp     x1, #0x41
    b.eq    .Lfe_addr
    cmp     x1, #0x34
    b.eq    .Lfe_u256
    cmp     x1, #0x3A
    b.eq    .Lfe_u256
    cmp     x1, #0x44
    b.eq    .Lfe_u256
    cmp     x1, #0x48
    b.eq    .Lfe_u256
    cmp     x1, #0x4A
    b.eq    .Lfe_u256
    cmp     x1, #0x42
    b.eq    .Lfe_u64
    cmp     x1, #0x43
    b.eq    .Lfe_u64
    cmp     x1, #0x45
    b.eq    .Lfe_u64
    cmp     x1, #0x46
    b.eq    .Lfe_u64
    cmp     x1, #0x49
    b.eq    .Lfe_blobhash
    mov     x0, #0
    b       .Lfe_ret
.Lfe_cdl:
    bl      SYM(mako_evm_fast_calldataload_op)
    b       .Lfe_ret
.Lfe_info:
    bl      SYM(mako_evm_fast_info_lo_op)
    b       .Lfe_ret
.Lfe_dcpy:
    bl      SYM(mako_evm_fast_datacopy_op)
    b       .Lfe_ret
.Lfe_rcpy:
    bl      SYM(mako_evm_fast_rdcopy_op)
    b       .Lfe_ret
.Lfe_addr:
    bl      SYM(mako_evm_fast_env_addr_op)
    b       .Lfe_ret
.Lfe_u256:
    bl      SYM(mako_evm_fast_env_u256_op)
    b       .Lfe_ret
.Lfe_u64:
    bl      SYM(mako_evm_fast_env_u64_op)
    b       .Lfe_ret
.Lfe_blobhash:
    bl      SYM(mako_evm_fast_blobhash_op)
.Lfe_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_fast_env
