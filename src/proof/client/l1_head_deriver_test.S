/* Tests for L1 head / beacon slot / blob-sidecar L1 origin & boot-info cross-checker. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "client_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_proof_client_l1_head
    sub     sp, sp, #896
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* Layout:
     * [16..143]  boot (128B)
     * [144..527] chain[3] (3 * 128 = 384B): chain[0]=#102, chain[1]=#101, chain[2]=#100
     * [528..575] commitment (48B)
     * [576..607] vhash (32B)
     * [608..615] out_slot
     * [616..623] out_idx */

    /* 1. sync_start: normal, underflow saturation, genesis clamp. */
    mov     x0, #500
    mov     x1, #120
    mov     x2, #100
    bl      SYM(mako_l1_origin_sync_start)
    cmp     x0, #380
    b.ne    .Ll1t_fail
    mov     x0, #50
    mov     x1, #120
    mov     x2, #100
    bl      SYM(mako_l1_origin_sync_start)
    cmp     x0, #100
    b.ne    .Ll1t_fail

    /* 2. beacon_slot: (1700000120 - 1700000000) / 12 = 10; rejects slot_time=0 / pre-genesis. */
    movz    x0, #0x4240
    movk    x0, #0x6553, lsl #16    /* 0x65534240 */
    add     x0, x0, #120
    movz    x1, #0x4240
    movk    x1, #0x6553, lsl #16
    mov     x2, #12
    add     x3, sp, #608
    bl      SYM(mako_l1_beacon_slot)
    cbnz    x0, .Ll1t_fail
    ldr     x4, [sp, #608]
    cmp     x4, #10
    b.ne    .Ll1t_fail
    mov     x0, #100
    mov     x1, #200
    mov     x2, #12
    add     x3, sp, #608
    bl      SYM(mako_l1_beacon_slot)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ll1t_fail

    /* 3. Build 3-block valid L1 chain (#102 -> #101 -> #100) and walk back to #100. */
    add     x0, sp, #144
    mov     x1, #384
    bl      SYM(mako_bytes_zero)
    /* chain[0]: num=102, ts=1024, blobs=2/6, hash[0]=0xa2, parent_hash[0]=0xa1 */
    mov     w2, #0xa2
    strb    w2, [sp, #144 + L1REF_HASH]
    mov     w2, #0xa1
    strb    w2, [sp, #144 + L1REF_PARENT_HASH]
    mov     x2, #102
    mov     x3, #1024
    stp     x2, x3, [sp, #144 + L1REF_NUMBER]
    mov     x2, #2
    mov     x3, #6
    stp     x2, x3, [sp, #144 + L1REF_BLOB_COUNT]
    /* chain[1]: num=101, ts=1012, blobs=1/6, hash[0]=0xa1, parent_hash[0]=0xa0 */
    mov     w2, #0xa1
    strb    w2, [sp, #272 + L1REF_HASH]
    mov     w2, #0xa0
    strb    w2, [sp, #272 + L1REF_PARENT_HASH]
    mov     x2, #101
    mov     x3, #1012
    stp     x2, x3, [sp, #272 + L1REF_NUMBER]
    mov     x2, #1
    mov     x3, #6
    stp     x2, x3, [sp, #272 + L1REF_BLOB_COUNT]
    /* chain[2]: num=100, ts=1000, blobs=0/6, hash[0]=0xa0 */
    mov     w2, #0xa0
    strb    w2, [sp, #400 + L1REF_HASH]
    mov     x2, #100
    mov     x3, #1000
    stp     x2, x3, [sp, #400 + L1REF_NUMBER]
    mov     x2, #0
    mov     x3, #6
    stp     x2, x3, [sp, #400 + L1REF_BLOB_COUNT]

    add     x0, sp, #144
    mov     x1, #3
    add     x2, sp, #144 + L1REF_HASH
    mov     x3, #100
    add     x4, sp, #616
    bl      SYM(mako_l1_walk_back_to_number)
    cbnz    x0, .Ll1t_fail
    ldr     x5, [sp, #616]
    cmp     x5, #2
    b.ne    .Ll1t_fail
    /* Target past head (103 > 102) -> MAKO_ERR_BOUNDS. */
    add     x0, sp, #144
    mov     x1, #3
    add     x2, sp, #144 + L1REF_HASH
    mov     x3, #103
    add     x4, sp, #616
    bl      SYM(mako_l1_walk_back_to_number)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ll1t_fail

    /* 4. Blob sidecar origin check: valid commitment + idx=1 OK; idx=2 -> BOUNDS. */
    add     x0, sp, #528
    mov     x1, #48
    bl      SYM(mako_bytes_zero)
    mov     w2, #0x5a
    strb    w2, [sp, #528]
    add     x0, sp, #576
    add     x1, sp, #528
    bl      SYM(mako_blob_versioned_hash)
    add     x0, sp, #144
    add     x1, sp, #528
    add     x2, sp, #576
    mov     x3, #1
    bl      SYM(mako_l1_validate_blob_sidecar_origin)
    cbnz    x0, .Ll1t_fail
    add     x0, sp, #144
    add     x1, sp, #528
    add     x2, sp, #576
    mov     x3, #2
    bl      SYM(mako_l1_validate_blob_sidecar_origin)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ll1t_fail

    /* 5. Boot consistency: PROL_PROCEED, PROL_TRACE_EXT, and InvalidClaim / unsupported chain. */
    add     x0, sp, #16
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    mov     w2, #0xa2
    strb    w2, [sp, #16 + BOOT_L1_HEAD]
    mov     w2, #0x33
    strb    w2, [sp, #16 + BOOT_AGREED_OUT_ROOT]
    strb    w2, [sp, #16 + BOOT_CLAIMED_OUT_ROOT]
    mov     x2, #500
    str     x2, [sp, #16 + BOOT_CLAIMED_BLOCK]
    movz    x2, #BASE_MAINNET_CHAIN_ID
    str     x2, [sp, #16 + BOOT_CHAIN_ID]
    mov     x2, #102
    str     x2, [sp, #16 + BOOT_L1_HEAD_NUM]

    /* claimed(500) > safe(490) -> PROL_PROCEED (0). */
    add     x0, sp, #16
    add     x1, sp, #144
    mov     x2, #490
    mov     x3, #100
    bl      SYM(mako_l1_validate_boot_consistency)
    cmp     x0, #PROL_PROCEED
    b.ne    .Ll1t_fail
    /* claimed(500) == safe(500) && agreed == claimed -> PROL_TRACE_EXT (1). */
    add     x0, sp, #16
    add     x1, sp, #144
    mov     x2, #500
    mov     x3, #100
    bl      SYM(mako_l1_validate_boot_consistency)
    cmp     x0, #PROL_TRACE_EXT
    b.ne    .Ll1t_fail
    /* claimed(500) == safe(500) && roots differ -> MAKO_ERR_CRYPTO. */
    mov     w2, #0x44
    strb    w2, [sp, #16 + BOOT_CLAIMED_OUT_ROOT]
    add     x0, sp, #16
    add     x1, sp, #144
    mov     x2, #500
    mov     x3, #100
    bl      SYM(mako_l1_validate_boot_consistency)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ll1t_fail

    mov     x0, #0
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #896
    ret
.Ll1t_fail:
    mov     x0, #1
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #896
    ret
FN_END mako_test_proof_client_l1_head
