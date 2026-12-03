/* EIP-2935 historical block-hash ring-buffer lookup (specs.base.org / eip2935.rs parity).
 * History storage contract: 0x0000F90827F1C53a10cb7A02335B175320002935, window = 8191. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../mpt/mpt_defs.inc"

#define EIP2935_HISTORY_WINDOW 8191

SECTION_RODATA
/* EIP-2935 HISTORY_STORAGE_ADDRESS (20 bytes): 0x0000F90827F1C53a10cb7A02335B175320002935. */
L_eip2935_addr:
    .byte 0x00,0x00,0xf9,0x08,0x27,0xf1,0xc5,0x3a,0x10,0xcb
    .byte 0x7a,0x02,0x33,0x5b,0x17,0x53,0x20,0x00,0x29,0x35

/* u64 mako_eip2935_ring_slot(u64 header_num, u64 target_block) -> slot in [0..8190].
 * Exact parity with base-proof eip_2935_history_lookup:
 *   diff = header_num.saturating_sub(target_block);
 *   eff  = (diff <= 8191) ? target_block : header_num;
 *   slot = eff % 8191. */
FN_BEGIN mako_eip2935_ring_slot
    mov     x3, #EIP2935_HISTORY_WINDOW
    cmp     x0, x1
    b.lo    .Lers_use_tgt
    sub     x2, x0, x1
    cmp     x2, x3
    b.ls    .Lers_use_tgt
    mov     x4, x0
    b       .Lers_mod
.Lers_use_tgt:
    mov     x4, x1
.Lers_mod:
    udiv    x5, x4, x3
    msub    x0, x5, x3, x4
    ret
FN_END mako_eip2935_ring_slot

/* i64 mako_eip2935_lookup(state_root[32], header_num, target_block, store, out_hash[32]).
 * Verifies EIP-2935 account + storage slot MPT proofs and outputs 32-byte BE block hash. */
FN_BEGIN mako_eip2935_lookup
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..159]  = MakoMptAccount (112B)
     * [sp,#160..191] = slot_be32 (32B)
     * [sp,#192..223] = val_u256 (32B) */
    mov     x19, x0             /* state_root */
    mov     x20, x3             /* store */
    mov     x21, x4             /* out_hash */
    mov     x0, x1              /* header_num */
    mov     x1, x2              /* target_block */
    bl      SYM(mako_eip2935_ring_slot)
    mov     x22, x0             /* slot in [0..8190] */
    /* Verify EIP-2935 history storage account against state_root. */
    mov     x0, x19
    ADR_PAGE(x1, L_eip2935_addr)
    ADD_PAGEOFF(x1, L_eip2935_addr)
    mov     x2, x20
    add     x3, sp, #48
    bl      SYM(mako_mpt_verify_account)
    cbnz    x0, .Le29_ret
    ldr     x1, [sp, #48 + MPT_ACCT_EXISTS]
    cbz     x1, .Le29_miss
    /* Build 32-byte big-endian storage slot word: 0x00*24 || be64(slot). */
    stp     xzr, xzr, [sp, #160]
    rev     x1, x22
    stp     xzr, x1, [sp, #176]
    /* Verify storage slot against history contract's storage_root. */
    add     x0, sp, #48 + MPT_ACCT_STORAGE_ROOT
    add     x1, sp, #160
    mov     x2, x20
    add     x3, sp, #192
    bl      SYM(mako_mpt_verify_storage)
    cbnz    x0, .Le29_ret
    /* Convert U256 storage value to canonical 32-byte BE block hash. */
    mov     x0, x21
    add     x1, sp, #192
    bl      SYM(mako_u256_to_be)
    mov     x0, #MAKO_OK
    b       .Le29_ret
.Le29_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Le29_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_eip2935_lookup
