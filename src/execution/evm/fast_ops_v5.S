/* Pure-leaf EVM fast dispatch v5 handlers (completing 100% of pure-frame non-halting opcodes):
 *   - SDIV / SMOD (0x05 / 0x07): 64-bit signed fast path (excl. INT64_MIN), wide fallback
 *   - ADDMOD / MULMOD (0x08 / 0x09): 64-bit no-carry ADDMOD & 32x32->64 MULMOD fast path
 *   - EXP (0x0A, EIP-160): pure-leaf exp==0, exp==1, exp==2 (u64 base -> u128), base<=1 (u64 exp),
 *     and base==2 (exp < 256 -> 256-bit 1<<exp); wide fallback
 *   - SIGNEXTEND (0x0B): full 256-bit pure-leaf sign extension across all 32 byte positions
 *   - BLOBHASH (0x49, EIP-4844 Ecotone+): pure-leaf in-bounds BE->LE blob hash or out-of-range 0.
 * Each handler returns 1 if handled or 0 (zero memory mutation) to fall back to mako_evm_step. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* u64 mako_evm_fast_sdivmod_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf 64-bit signed fast path for SDIV (0x05) and SMOD (0x07). */
FN_BEGIN mako_evm_fast_sdivmod_op
    cmp     x1, #0x05
    b.eq    .Lfsdm_op_ok
    cmp     x1, #0x07
    b.ne    .Lfsdm_miss
.Lfsdm_op_ok:
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_LOW
    b.lo    .Lfsdm_miss
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #2
    b.lo    .Lfsdm_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfsdm_miss
    sub     x3, x3, #1
    ldr     x7, [x0, #EVM_F_PC]
    add     x5, x4, x3, lsl #5               // &a (top = dividend)
    sub     x6, x5, #32                      // &b (second = divisor, dest)
    ldp     x8, x9, [x5]
    ldp     x10, x11, [x5, #16]
    asr     x4, x8, #63                      // sign_ext(a0)
    eor     x9, x9, x4
    eor     x10, x10, x4
    eor     x11, x11, x4
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfsdm_miss                  // a does not fit in i64
    ldp     x12, x13, [x6]
    ldp     x14, x15, [x6, #16]
    asr     x4, x12, #63                     // sign_ext(b0)
    eor     x13, x13, x4
    eor     x14, x14, x4
    eor     x15, x15, x4
    orr     x13, x13, x14
    orr     x13, x13, x15
    cbnz    x13, .Lfsdm_miss                 // b does not fit in i64
    mov     x14, #0x8000000000000000
    cmp     x8, x14
    b.eq    .Lfsdm_miss                      // avoid i64 INT64_MIN / -1 overflow
    cbz     x12, .Lfsdm_zero
    sdiv    x9, x8, x12
    cmp     x1, #0x05
    b.eq    .Lfsdm_store
    msub    x9, x9, x12, x8                  // a0 - trunc(a0/b0)*b0 (sign of a0)
    b       .Lfsdm_store
.Lfsdm_zero:
    mov     x9, #0
.Lfsdm_store:
    asr     x10, x9, #63
    stp     x9, x10, [x6]
    stp     x10, x10, [x6, #16]
    sub     x2, x2, #EVM_GAS_LOW
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    add     x7, x7, #1
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfsdm_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_sdivmod_op

/* u64 mako_evm_fast_mod3_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf fast path for ADDMOD (0x08, u64 no-carry) and MULMOD (0x09, u32x u32->u64). */
FN_BEGIN mako_evm_fast_mod3_op
    cmp     x1, #0x08
    b.eq    .Lfm3_op_ok
    cmp     x1, #0x09
    b.ne    .Lfm3_miss
.Lfm3_op_ok:
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_MID
    b.lo    .Lfm3_miss
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #3
    b.lo    .Lfm3_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfm3_miss
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #2                       // new_slen = slen - 2
    add     x6, x4, x3, lsl #5               // &b (slen-2)
    sub     x5, x6, #32                      // &N (slen-3, destination)
    ldp     x8, x9, [x6, #32]                // a = stack[slen-1]
    ldp     x10, x11, [x6, #48]
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfm3_miss
    ldp     x12, x13, [x6]                   // b = stack[slen-2]
    ldp     x10, x11, [x6, #16]
    orr     x13, x13, x10
    orr     x13, x13, x11
    cbnz    x13, .Lfm3_miss
    ldp     x14, x15, [x5]                   // N = stack[slen-3]
    ldp     x10, x11, [x5, #16]
    orr     x15, x15, x10
    orr     x15, x15, x11
    cbnz    x15, .Lfm3_miss
    cbz     x14, .Lfm3_zero                  // N == 0 -> 0
    cmp     x1, #0x09
    b.eq    .Lfm3_mul
    adds    x8, x8, x12                      // a0 + b0
    b.cs    .Lfm3_miss                       // 64-bit carry -> fallback to 256-bit addmod
    b       .Lfm3_rem
.Lfm3_mul:
    orr     x9, x8, x12
    lsr     x9, x9, #32
    cbnz    x9, .Lfm3_miss                   // require a0, b0 < 2^32 for exact 64-bit product
    mul     x8, x8, x12
.Lfm3_rem:
    udiv    x9, x8, x14
    msub    x9, x9, x14, x8
    b       .Lfm3_store
.Lfm3_zero:
    mov     x9, #0
.Lfm3_store:
    stp     x9, xzr, [x5]
    stp     xzr, xzr, [x5, #16]
    sub     x2, x2, #EVM_GAS_MID
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    add     x7, x7, #1
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfm3_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_mod3_op

/* u64 mako_evm_fast_signextend_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf full 256-bit SIGNEXTEND (0x0B) across all 32 byte positions (zero fallback). */
FN_BEGIN mako_evm_fast_signextend_op
    cmp     x1, #0x0B
    b.ne    .Lfse_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_LOW
    b.lo    .Lfse_miss
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #2
    b.lo    .Lfse_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfse_miss
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #1                       // new_slen
    add     x5, x4, x3, lsl #5               // &b (top)
    sub     x6, x5, #32                      // &x (second, dest)
    ldp     x8, x9, [x5]
    ldp     x10, x11, [x5, #16]
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfse_commit                 // b >= 2^64 -> x unchanged
    cmp     x8, #31
    b.hs    .Lfse_commit                     // b >= 31 -> x unchanged
    ldp     x12, x13, [x6]
    ldp     x14, x15, [x6, #16]
    and     x9, x8, #7
    lsl     x9, x9, #3
    mov     x10, #56
    sub     x9, x10, x9                      // sh = 56 - ((b & 7) << 3)
    lsr     x10, x8, #3                      // limb index in 0..3
    cbz     x10, .Lfse_l0
    cmp     x10, #1
    b.eq    .Lfse_l1
    cmp     x10, #2
    b.eq    .Lfse_l2
    lsl     x15, x15, x9
    asr     x15, x15, x9
    b       .Lfse_store
.Lfse_l2:
    lsl     x14, x14, x9
    asr     x14, x14, x9
    asr     x15, x14, #63
    b       .Lfse_store
.Lfse_l1:
    lsl     x13, x13, x9
    asr     x13, x13, x9
    asr     x14, x13, #63
    mov     x15, x14
    b       .Lfse_store
.Lfse_l0:
    lsl     x12, x12, x9
    asr     x12, x12, x9
    asr     x13, x12, #63
    mov     x14, x13
    mov     x15, x13
.Lfse_store:
    stp     x12, x13, [x6]
    stp     x14, x15, [x6, #16]
.Lfse_commit:
    sub     x2, x2, #EVM_GAS_LOW
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    add     x7, x7, #1
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfse_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_signextend_op

/* u64 mako_evm_fast_exp_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf EIP-160 EXP (0x0A): exp==0, exp==1, exp==2 (u64->u128), base<=1 (u64 exp),
 * and base==2 (exp < 256 -> exact 256-bit 1<<exp); falls back otherwise. */
FN_BEGIN mako_evm_fast_exp_op
    cmp     x1, #0x0A
    b.ne    .Lfex_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_EXP_BASE
    b.lo    .Lfex_miss
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #2
    b.lo    .Lfex_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfex_miss
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #1                       // new_slen
    add     x5, x4, x3, lsl #5               // &base (top)
    sub     x6, x5, #32                      // &exp (second, dest)
    ldp     x12, x13, [x6]                   // exp
    ldp     x14, x15, [x6, #16]
    orr     x13, x13, x14
    orr     x13, x13, x15
    cbnz    x13, .Lfex_miss                  // wide exp -> fallback
    cbz     x12, .Lfex_e0                    // base ** 0 = 1 (gas = 10)
    mov     x13, #(EVM_GAS_EXP_BASE + EVM_GAS_EXP_BYTE)
    cmp     x2, x13
    b.lo    .Lfex_miss                       // all exp >= 1 need at least 60 gas
    ldp     x8, x9, [x5]                     // base
    ldp     x10, x11, [x5, #16]
    cmp     x12, #1
    b.eq    .Lfex_commit                     // base ** 1 = base (gas = 60)
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfex_miss                   // wide base with exp >= 2 -> fallback
    cmp     x8, #1
    b.ls    .Lfex_base01                     // 0**exp = 0, 1**exp = 1 (EIP-160 byte gas)
    cmp     x12, #2
    b.eq    .Lfex_e2                         // u64 base ** 2 -> exact u128 (gas = 60)
    cmp     x8, #2
    b.ne    .Lfex_miss
    cmp     x12, #256
    b.hs    .Lfex_miss                       // 2 ** exp for 2 <= exp <= 255 (1 byte -> 60 gas)
    and     x14, x12, #63
    mov     x15, #1
    lsl     x15, x15, x14
    lsr     x14, x12, #6
    cmp     x14, #0
    csel    x8, x15, xzr, eq
    cmp     x14, #1
    csel    x9, x15, xzr, eq
    cmp     x14, #2
    csel    x10, x15, xzr, eq
    cmp     x14, #3
    csel    x11, x15, xzr, eq
    b       .Lfex_commit
.Lfex_e0:
    mov     x13, #EVM_GAS_EXP_BASE
    mov     x8, #1
    b       .Lfex_zero_hi3
.Lfex_e2:
    umulh   x9, x8, x8
    mul     x8, x8, x8
    mov     x10, #0
    mov     x11, #0
    b       .Lfex_commit
.Lfex_base01:
    clz     x14, x12
    mov     x15, #64
    sub     x14, x15, x14
    add     x14, x14, #7
    lsr     x14, x14, #3                     // byte_len(exp0) in 1..8
    mov     x15, #EVM_GAS_EXP_BYTE
    mov     x13, #EVM_GAS_EXP_BASE
    madd    x13, x14, x15, x13               // 10 + 50 * byte_len
    cmp     x2, x13
    b.lo    .Lfex_miss
.Lfex_zero_hi3:
    mov     x9, #0
    mov     x10, #0
    mov     x11, #0
.Lfex_commit:
    stp     x8, x9, [x6]
    stp     x10, x11, [x6, #16]
    sub     x2, x2, x13
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    add     x7, x7, #1
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfex_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_exp_op

/* u64 mako_evm_fast_blobhash_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf EIP-4844 BLOBHASH (0x49, Ecotone+): in-bounds BE->LE blob hash or out-of-range 0. */
FN_BEGIN mako_evm_fast_blobhash_op
    cmp     x1, #0x49
    b.ne    .Lfbh_miss
    ldr     x2, [x0, #EVM_F_SPEC_ID]
    cmp     x2, #EVM_SPEC_ECOTONE
    b.lo    .Lfbh_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfbh_miss
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]
    cbz     x3, .Lfbh_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfbh_miss
    ldr     x5, [x0, #EVM_F_ENV_PTR]
    cbz     x5, .Lfbh_miss
    ldr     x7, [x0, #EVM_F_PC]
    sub     x6, x3, #1
    add     x6, x4, x6, lsl #5               // &idx (top, dest)
    ldp     x8, x9, [x6]
    ldp     x10, x11, [x6, #16]
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfbh_zero
    ldp     x10, x11, [x5, #EVM_ENV_BLOBS_PTR] // x10=blobs_ptr, x11=blobs_len
    cmp     x8, x11
    b.hs    .Lfbh_zero
    cbz     x10, .Lfbh_miss
    lsr     x12, x11, #24                    // fast path handles blobs_len < 16 MiB
    cbnz    x12, .Lfbh_miss
    add     x10, x10, x8, lsl #5
    ldp     x12, x13, [x10]
    ldp     x14, x15, [x10, #16]
    rev     x12, x12
    rev     x13, x13
    rev     x14, x14
    rev     x15, x15
    stp     x15, x14, [x6]
    stp     x13, x12, [x6, #16]
    b       .Lfbh_commit
.Lfbh_zero:
    stp     xzr, xzr, [x6]
    stp     xzr, xzr, [x6, #16]
.Lfbh_commit:
    sub     x2, x2, #EVM_GAS_VERYLOW
    str     x2, [x0, #EVM_F_GAS_REM]
    add     x7, x7, #1
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfbh_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_blobhash_op

/* u64 mako_evm_fast_arith_hi(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast-path sub-dispatcher for SDIV/SMOD/ADDMOD/MULMOD/EXP/SIGNEXTEND (0x05, 0x07..0x0B). */
FN_BEGIN mako_evm_fast_arith_hi
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #0x05
    b.eq    .Lfah_sdivmod
    cmp     x1, #0x07
    b.eq    .Lfah_sdivmod
    cmp     x1, #0x08
    b.eq    .Lfah_mod3
    cmp     x1, #0x09
    b.eq    .Lfah_mod3
    cmp     x1, #0x0A
    b.eq    .Lfah_exp
    cmp     x1, #0x0B
    b.eq    .Lfah_sext
    mov     x0, #0
    b       .Lfah_ret
.Lfah_sdivmod:
    bl      SYM(mako_evm_fast_sdivmod_op)
    b       .Lfah_ret
.Lfah_mod3:
    bl      SYM(mako_evm_fast_mod3_op)
    b       .Lfah_ret
.Lfah_exp:
    bl      SYM(mako_evm_fast_exp_op)
    b       .Lfah_ret
.Lfah_sext:
    bl      SYM(mako_evm_fast_signextend_op)
.Lfah_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_fast_arith_hi
