/* EVM frame initialization, bounded 256-bit stack ops, and gas meter in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* i64 mako_evm_frame_init(
 *     EvmFrame *frame, void *stack_buf, void *mem_buf,
 *     u64 mem_cap, u64 gas_limit, u64 spec_id)
 * Validates 32-byte aligned mem_cap and spec_id, then initializes all 304 bytes. */
FN_BEGIN mako_evm_frame_init
    tst     x3, #31
    b.ne    .Linit_invalid
    cmp     x5, #EVM_SPEC_EVEREST
    b.hi    .Linit_invalid
    stp     x1, xzr, [x0, #0]
    stp     x2, xzr, [x0, #16]
    stp     x3, xzr, [x0, #32]
    stp     x4, xzr, [x0, #48]
    stp     x4, xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    stp     xzr, xzr, [x0, #128]
    stp     xzr, xzr, [x0, #144]
    stp     xzr, xzr, [x0, #160]
    stp     xzr, x5,  [x0, #176]
    stp     xzr, xzr, [x0, #192]
    stp     xzr, xzr, [x0, #208]
    stp     xzr, xzr, [x0, #224]
    stp     xzr, xzr, [x0, #240]
    stp     xzr, xzr, [x0, #256]
    stp     xzr, xzr, [x0, #272]
    stp     xzr, xzr, [x0, #288]
    mov     x0, #MAKO_OK
    ret
.Linit_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_frame_init

/* i64 mako_evm_stack_push(EvmFrame *frame, const U256 *val) -> MAKO_OK / STACK_OVF. */
FN_BEGIN mako_evm_stack_push
    ldp     x2, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lpush_ovf
    add     x4, x2, x3, lsl #5
    ldp     x5, x6, [x1, #U256_W0]
    ldp     x7, x8, [x1, #U256_W2]
    stp     x5, x6, [x4, #U256_W0]
    stp     x7, x8, [x4, #U256_W2]
    add     x3, x3, #1
    str     x3, [x0, #EVM_F_STACK_LEN]
    mov     x0, #MAKO_OK
    ret
.Lpush_ovf:
    mov     x4, #EVM_STATUS_STACK_OVF
    str     x4, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_STACK_OVF
    ret
FN_END mako_evm_stack_push

/* i64 mako_evm_stack_push_u64(EvmFrame *frame, u64 val) -> MAKO_OK / STACK_OVF. */
FN_BEGIN mako_evm_stack_push_u64
    ldp     x2, x3, [x0, #EVM_F_STACK_PTR]
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lpush64_ovf
    add     x4, x2, x3, lsl #5
    stp     x1, xzr, [x4, #U256_W0]
    stp     xzr, xzr, [x4, #U256_W2]
    add     x3, x3, #1
    str     x3, [x0, #EVM_F_STACK_LEN]
    mov     x0, #MAKO_OK
    ret
.Lpush64_ovf:
    mov     x4, #EVM_STATUS_STACK_OVF
    str     x4, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_STACK_OVF
    ret
FN_END mako_evm_stack_push_u64

/* i64 mako_evm_stack_pop(EvmFrame *frame, U256 *out) -> MAKO_OK / STACK_UDF. */
FN_BEGIN mako_evm_stack_pop
    ldp     x2, x3, [x0, #EVM_F_STACK_PTR]
    cbz     x3, .Lpop_udf
    sub     x3, x3, #1
    add     x4, x2, x3, lsl #5
    ldp     x5, x6, [x4, #U256_W0]
    ldp     x7, x8, [x4, #U256_W2]
    stp     x5, x6, [x1, #U256_W0]
    stp     x7, x8, [x1, #U256_W2]
    str     x3, [x0, #EVM_F_STACK_LEN]
    mov     x0, #MAKO_OK
    ret
.Lpop_udf:
    mov     x4, #EVM_STATUS_STACK_UDF
    str     x4, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_STACK_UDF
    ret
FN_END mako_evm_stack_pop

/* i64 mako_evm_stack_discard(EvmFrame *frame) -> MAKO_OK / STACK_UDF (EVM POP). */
FN_BEGIN mako_evm_stack_discard
    ldr     x2, [x0, #EVM_F_STACK_LEN]
    cbz     x2, .Ldisc_udf
    sub     x2, x2, #1
    str     x2, [x0, #EVM_F_STACK_LEN]
    mov     x0, #MAKO_OK
    ret
.Ldisc_udf:
    mov     x3, #EVM_STATUS_STACK_UDF
    str     x3, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_STACK_UDF
    ret
FN_END mako_evm_stack_discard

/* i64 mako_evm_stack_dup(EvmFrame *frame, u64 n) -> MAKO_OK / INVALID / UDF / OVF.
 * Duplicates the n-th item from top (1 <= n <= 16) onto top of stack. */
FN_BEGIN mako_evm_stack_dup
    sub     x2, x1, #1
    cmp     x2, #16
    b.hs    .Ldup_invalid
    ldp     x3, x4, [x0, #EVM_F_STACK_PTR]
    cmp     x4, x1
    b.lo    .Ldup_udf
    cmp     x4, #EVM_STACK_MAX
    b.hs    .Ldup_ovf
    sub     x5, x4, x1
    add     x6, x3, x5, lsl #5
    add     x7, x3, x4, lsl #5
    ldp     x8, x9, [x6, #U256_W0]
    ldp     x10, x11, [x6, #U256_W2]
    stp     x8, x9, [x7, #U256_W0]
    stp     x10, x11, [x7, #U256_W2]
    add     x4, x4, #1
    str     x4, [x0, #EVM_F_STACK_LEN]
    mov     x0, #MAKO_OK
    ret
.Ldup_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ldup_udf:
    mov     x5, #EVM_STATUS_STACK_UDF
    str     x5, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_STACK_UDF
    ret
.Ldup_ovf:
    mov     x5, #EVM_STATUS_STACK_OVF
    str     x5, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_STACK_OVF
    ret
FN_END mako_evm_stack_dup

/* i64 mako_evm_stack_swap(EvmFrame *frame, u64 n) -> MAKO_OK / INVALID / UDF.
 * Swaps top of stack (idx len-1) with n-th below top (idx len-1-n, 1 <= n <= 16). */
FN_BEGIN mako_evm_stack_swap
    sub     x2, x1, #1
    cmp     x2, #16
    b.hs    .Lswap_invalid
    ldp     x3, x4, [x0, #EVM_F_STACK_PTR]
    cmp     x4, x1
    b.ls    .Lswap_udf
    sub     x5, x4, #1
    sub     x6, x5, x1
    add     x7, x3, x5, lsl #5
    add     x8, x3, x6, lsl #5
    ldp     x9, x10, [x7, #U256_W0]
    ldp     x11, x12, [x8, #U256_W0]
    stp     x11, x12, [x7, #U256_W0]
    stp     x9, x10, [x8, #U256_W0]
    ldp     x9, x10, [x7, #U256_W2]
    ldp     x11, x12, [x8, #U256_W2]
    stp     x11, x12, [x7, #U256_W2]
    stp     x9, x10, [x8, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lswap_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lswap_udf:
    mov     x5, #EVM_STATUS_STACK_UDF
    str     x5, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_STACK_UDF
    ret
FN_END mako_evm_stack_swap

/* i64 mako_evm_gas_charge(EvmFrame *frame, u64 cost) -> MAKO_OK / OUT_OF_GAS.
 * On OOG, zeroes gas_rem and sets status = EVM_STATUS_OUT_OF_GAS per Yellow Paper. */
FN_BEGIN mako_evm_gas_charge
    ldr     x2, [x0, #EVM_F_GAS_REM]
    subs    x3, x2, x1
    b.lo    .Lgas_oog
    str     x3, [x0, #EVM_F_GAS_REM]
    mov     x0, #MAKO_OK
    ret
.Lgas_oog:
    str     xzr, [x0, #EVM_F_GAS_REM]
    mov     x4, #EVM_STATUS_OUT_OF_GAS
    str     x4, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
FN_END mako_evm_gas_charge

/* i64 mako_evm_gas_refund(EvmFrame *frame, i64 delta) -> MAKO_OK / OVERFLOW.
 * Signed 64-bit addition to gas_refund with overflow protection. */
FN_BEGIN mako_evm_gas_refund
    ldr     x2, [x0, #EVM_F_GAS_REFUND]
    adds    x3, x2, x1
    b.vs    .Lrefund_ovf
    str     x3, [x0, #EVM_F_GAS_REFUND]
    mov     x0, #MAKO_OK
    ret
.Lrefund_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_evm_gas_refund

/* u64 mako_evm_gas_effective_refund(u64 gas_used, i64 refund_counter).
 * EIP-3529: returns 0 if refund_counter <= 0, else min(refund_counter, gas_used / 5). */
FN_BEGIN mako_evm_gas_effective_refund
    cmp     x1, #0
    b.le    .Leff_zero
    mov     x2, #EVM_REFUND_QUOTIENT
    udiv    x3, x0, x2
    cmp     x1, x3
    csel    x0, x1, x3, lo
    ret
.Leff_zero:
    mov     x0, #0
    ret
FN_END mako_evm_gas_effective_refund

/* u64 mako_evm_gas_call_cap(u64 gas_rem) -> gas_rem - floor(gas_rem / 64) (EIP-150). */
FN_BEGIN mako_evm_gas_call_cap
    sub     x0, x0, x0, lsr #6
    ret
FN_END mako_evm_gas_call_cap
