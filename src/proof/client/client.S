/* OP Stack / Base fault-proof stateless L2 client program in pure AArch64 assembly.
 * Flow: BootInfo load -> OutputV0 safe-head verify -> L1 derive + L2 exec -> Epilogue verify. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "client_defs.inc"

/* u64 mako_proof_valid_chain_id(u64 chain_id) -> 1 if Base mainnet/sepolia/devnet else 0. */
FN_BEGIN mako_proof_valid_chain_id
    movz    x1, #BASE_MAINNET_CHAIN_ID
    cmp     x0, x1
    cset    x2, eq
    movz    x1, #(BASE_SEPOLIA_CHAIN_ID & 0xffff)
    movk    x1, #(BASE_SEPOLIA_CHAIN_ID >> 16), lsl #16
    cmp     x0, x1
    cset    x3, eq
    orr     x2, x2, x3
    movz    x1, #BASE_DEVNET_CHAIN_ID
    cmp     x0, x1
    cset    x3, eq
    orr     x0, x2, x3
    ret
FN_END mako_proof_valid_chain_id

/* void mako_proof_output_root_v0(out_root[32], state[32], withdraw[32], block_hash[32]).
 * Computes keccak256(0x00*32 || state_root || withdrawals_root || block_hash). */
FN_BEGIN mako_proof_output_root_v0
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* [sp,#16..143] = 128-byte OutputV0 preimage */
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    ldp     x4, x5, [x1, #0]
    ldp     x6, x7, [x1, #16]
    stp     x4, x5, [sp, #48]
    stp     x6, x7, [sp, #64]
    ldp     x4, x5, [x2, #0]
    ldp     x6, x7, [x2, #16]
    stp     x4, x5, [sp, #80]
    stp     x6, x7, [sp, #96]
    ldp     x4, x5, [x3, #0]
    ldp     x6, x7, [x3, #16]
    stp     x4, x5, [sp, #112]
    stp     x6, x7, [sp, #128]
    add     x1, sp, #16
    mov     x2, #OUTV0_SIZE
    bl      SYM(mako_keccak256)
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_proof_output_root_v0

/* i64 mako_proof_decode_output_v0(preimage[128], expected_root[32],
 *                                 out_state[32], out_withdraw[32], out_block_hash[32]). */
FN_BEGIN mako_proof_decode_output_v0
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [sp,#64..95] = computed digest[32] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    add     x0, sp, #64
    mov     x1, x19
    mov     x2, #OUTV0_SIZE
    bl      SYM(mako_keccak256)
    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_preimage_key_eq)
    cbz     x0, .Lpdo_crypto
    ldp     x4, x5, [x19, #0]
    ldp     x6, x7, [x19, #16]
    orr     x4, x4, x5
    orr     x6, x6, x7
    orr     x4, x4, x6
    cbnz    x4, .Lpdo_unsup
    ldp     x4, x5, [x19, #32]
    ldp     x6, x7, [x19, #48]
    stp     x4, x5, [x21, #0]
    stp     x6, x7, [x21, #16]
    ldp     x4, x5, [x19, #64]
    ldp     x6, x7, [x19, #80]
    stp     x4, x5, [x22, #0]
    stp     x6, x7, [x22, #16]
    ldp     x4, x5, [x19, #96]
    ldp     x6, x7, [x19, #112]
    stp     x4, x5, [x23, #0]
    stp     x6, x7, [x23, #16]
    mov     x0, #MAKO_OK
    b       .Lpdo_ret
.Lpdo_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lpdo_ret
.Lpdo_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lpdo_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_proof_decode_output_v0

/* i64 mako_proof_boot_read_b256(const IoVtable *vt, u64 local_ident, u8 out[32]) -> 0 / ERR. */
FN_BEGIN mako_proof_boot_read_b256
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..63] = local PreimageKey */
    mov     x19, x0
    mov     x20, x2
    add     x0, sp, #32
    bl      SYM(mako_preimage_key_local)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    mov     x3, #32
    bl      SYM(mako_preimage_oracle_get_exact)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_proof_boot_read_b256

/* i64 mako_proof_boot_read_u64(const IoVtable *vt, u64 local_ident, u64 *out_val) -> 0 / ERR. */
FN_BEGIN mako_proof_boot_read_u64
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..63] = local PreimageKey, [sp,#64..71] = raw BE u64 */
    mov     x19, x0
    mov     x20, x2
    add     x0, sp, #32
    bl      SYM(mako_preimage_key_local)
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #64
    mov     x3, #8
    bl      SYM(mako_preimage_oracle_get_exact)
    cbnz    x0, .Lpbu_ret
    ldr     x1, [sp, #64]
    rev     x1, x1
    str     x1, [x20]
    mov     x0, #MAKO_OK
.Lpbu_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_proof_boot_read_u64

/* i64 mako_proof_boot_load(const IoVtable *vt, MakoBootInfo *out_boot) -> 0 / ERR. */
FN_BEGIN mako_proof_boot_load
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #LOCAL_IDENT_L1_HEAD
    add     x2, x20, #BOOT_L1_HEAD
    bl      SYM(mako_proof_boot_read_b256)
    cbnz    x0, .Lpbl_ret
    mov     x0, x19
    mov     x1, #LOCAL_IDENT_L2_OUTPUT_ROOT
    add     x2, x20, #BOOT_AGREED_OUT_ROOT
    bl      SYM(mako_proof_boot_read_b256)
    cbnz    x0, .Lpbl_ret
    mov     x0, x19
    mov     x1, #LOCAL_IDENT_L2_CLAIM
    add     x2, x20, #BOOT_CLAIMED_OUT_ROOT
    bl      SYM(mako_proof_boot_read_b256)
    cbnz    x0, .Lpbl_ret
    mov     x0, x19
    mov     x1, #LOCAL_IDENT_L2_CLAIM_BLOCK
    add     x2, x20, #BOOT_CLAIMED_BLOCK
    bl      SYM(mako_proof_boot_read_u64)
    cbnz    x0, .Lpbl_ret
    mov     x0, x19
    mov     x1, #LOCAL_IDENT_L2_CHAIN_ID
    add     x2, x20, #BOOT_CHAIN_ID
    bl      SYM(mako_proof_boot_read_u64)
    cbnz    x0, .Lpbl_ret
    ldr     x0, [x20, #BOOT_CHAIN_ID]
    bl      SYM(mako_proof_valid_chain_id)
    cbz     x0, .Lpbl_unsup
    str     xzr, [x20, #BOOT_L1_HEAD_NUM]
    mov     x1, #1
    str     x1, [x20, #BOOT_INTERM_INTERVAL]
    mov     x0, #MAKO_OK
    b       .Lpbl_ret
.Lpbl_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lpbl_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_proof_boot_load

/* i64 mako_proof_epilogue_validate(derived_block, computed_root[32], boot) -> 0 / ERR_INVALID. */
FN_BEGIN mako_proof_epilogue_validate
    ldr     x3, [x2, #BOOT_CLAIMED_BLOCK]
    cmp     x0, x3
    b.ne    .Lpev_bad
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x1
    add     x1, x2, #BOOT_CLAIMED_OUT_ROOT
    bl      SYM(mako_preimage_key_eq)
    cmp     x0, #1
    mov     x1, #MAKO_OK
    mov     x2, #MAKO_ERR_INVALID
    csel    x0, x1, x2, eq
    ldp     x29, x30, [sp], #16
    ret
.Lpev_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_proof_epilogue_validate

/* i64 mako_proof_client_step(const MakoClientCallbacks *cb, const MakoBootInfo *boot,
 *                            MakoL2Transition *cur_tr) -> 0 / ERR.
 * Derives and executes one L2 block, enforcing strict monotonic block_num += 1. */
FN_BEGIN mako_proof_client_step
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..175] = next_tr (128B) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     x22, [x21, #L2TR_BLOCK_NUM]
    ldr     x0, [x19, #CLICB_CTX]
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #48
    ldr     x4, [x19, #CLICB_DERIVE]
    blr     x4
    cbnz    x0, .Lpcs_ret
    ldr     x1, [sp, #48 + L2TR_BLOCK_NUM]
    add     x2, x22, #1
    cmp     x1, x2
    b.ne    .Lpcs_invalid
    ldr     x0, [x19, #CLICB_CTX]
    mov     x1, x20
    add     x2, sp, #48
    ldr     x4, [x19, #CLICB_EXEC]
    blr     x4
    cbnz    x0, .Lpcs_ret
    mov     x0, x21
    add     x1, sp, #48
    mov     x2, #L2TR_SIZE
    mov     x3, #MAKO_OK
    bl      SYM(mako_preimage_copy_ret)
    b       .Lpcs_ret
.Lpcs_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lpcs_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_proof_client_step

/* i64 mako_proof_fetch_safe_output(vt, agreed_root[32], MakoL2Transition *tr) -> 0 / ERR. */
FN_BEGIN mako_proof_fetch_safe_output
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp,#48..79]=pkey[32], [sp,#80..207]=preimage[128] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #80
    mov     x3, #OUTV0_SIZE
    bl      SYM(mako_preimage_oracle_get_exact)
    cbnz    x0, .Lfso_ret
    add     x0, sp, #80
    mov     x1, x20
    add     x2, x21, #L2TR_STATE_ROOT
    add     x3, x21, #L2TR_WITHDRAW_ROOT
    add     x4, x21, #L2TR_BLOCK_HASH
    bl      SYM(mako_proof_decode_output_v0)
.Lfso_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_proof_fetch_safe_output

/* i64 mako_proof_client_run(vt, cb, safe_block, max_blocks, out_boot, out_root[32]) -> 0 / ERR. */
FN_BEGIN mako_proof_client_run
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..191] = cur_tr (MakoL2Transition, 128B) */
    mov     x19, x0             /* vt */
    mov     x20, x1             /* cb */
    mov     x21, x2             /* safe_block */
    mov     x22, x3             /* max_blocks */
    mov     x23, x4             /* out_boot */
    mov     x24, x5             /* out_root */
    mov     x1, x23
    bl      SYM(mako_proof_boot_load)
    cbnz    x0, .Lpcr_ret
    ldr     x0, [x23, #BOOT_CLAIMED_BLOCK]
    cmp     x0, x21
    b.lo    .Lpcr_invalid
    b.ne    .Lpcr_derive
    /* Zero-step trace extension: computed root is agreed output root. */
    mov     x0, x24
    add     x1, x23, #BOOT_AGREED_OUT_ROOT
    mov     x2, #32
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)
    mov     x0, x21
    mov     x1, x24
    mov     x2, x23
    bl      SYM(mako_proof_epilogue_validate)
    b       .Lpcr_ret
.Lpcr_derive:
    sub     x0, x0, x21         /* blocks_to_derive */
    cmp     x0, x22
    b.hi    .Lpcr_bounds
    mov     x22, x0             /* remaining blocks */
    mov     x0, x19
    add     x1, x23, #BOOT_AGREED_OUT_ROOT
    add     x2, sp, #64
    bl      SYM(mako_proof_fetch_safe_output)
    cbnz    x0, .Lpcr_ret
    str     x21, [sp, #64 + L2TR_BLOCK_NUM]
.Lpcr_loop:
    cbz     x22, .Lpcr_epilogue
    sub     x22, x22, #1
    mov     x0, x20
    mov     x1, x23
    add     x2, sp, #64
    bl      SYM(mako_proof_client_step)
    cbnz    x0, .Lpcr_ret
    b       .Lpcr_loop
.Lpcr_epilogue:
    mov     x0, x24
    add     x1, sp, #64 + L2TR_STATE_ROOT
    add     x2, sp, #64 + L2TR_WITHDRAW_ROOT
    add     x3, sp, #64 + L2TR_BLOCK_HASH
    bl      SYM(mako_proof_output_root_v0)
    ldr     x0, [sp, #64 + L2TR_BLOCK_NUM]
    mov     x1, x24
    mov     x2, x23
    bl      SYM(mako_proof_epilogue_validate)
    b       .Lpcr_ret
.Lpcr_invalid:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lpcr_ret
.Lpcr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpcr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_proof_client_run
