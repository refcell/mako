/* End-to-end pure-AArch64 devnet pipeline test: 200ms slot clock -> Keccak-256 ->
 * Batcher Brotli+Frame+EIP-4844 Blob -> BLS12-381 FE < r -> Consensus Verifier decode ->
 * identical safe L2 block hash & state root verification! */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_dn_chan_id:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x09,0x01
    .byte 0xde,0xad,0xbe,0xef,0x00,0x00,0x00,0x01
L_dn_batch:
    .ascii "mako-l2-block-901:deposit+tx:00000000000000000000000000000000"
L_dn_batch_end:

SECTION_BSS
.p2align 4
L_dn_blob:    .space 131072
L_dn_scratch: .space 262144
L_dn_out:     .space 1024

FN_BEGIN mako_test_devnet_e2e_blob_derivation
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Stack slots:
     *   sp+48..79   : seq_root (32B)
     *   sp+80..111  : ver_root (32B)
     *   sp+112..143 : seq_hash (32B)
     *   sp+144..175 : ver_hash (32B) */

    /* 1. Verify native 200ms slot clock (slot 5 at +1000ms) */
    mov     x0, #0
    movz    x1, #0xca00
    movk    x1, #0x3b9a, lsl #16        /* 1_000_000_000 ns = 1000 ms */
    add     x2, sp, #48
    bl      SYM(mako_slot_index)
    cbnz    x0, .Ldnt_fail
    ldr     x0, [sp, #48]
    cmp     x0, #5
    b.ne    .Ldnt_fail

    /* 2. Sequencer computes state root & block hash via mako_keccak256 */
    add     x0, sp, #48                 /* seq_root */
    ADR_PAGE(x1, L_dn_batch)
    ADD_PAGEOFF(x1, L_dn_batch)
    mov     x2, #(L_dn_batch_end - L_dn_batch)
    bl      SYM(mako_keccak256)
    add     x0, sp, #112                /* seq_hash = keccak256(seq_root) */
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_keccak256)

    /* 3. Batcher packs into 131,072B EIP-4844 blob (Brotli 0x01 + OP Stack frame + v0) */
    ADR_PAGE(x0, L_dn_chan_id)
    ADD_PAGEOFF(x0, L_dn_chan_id)
    ADR_PAGE(x1, L_dn_batch)
    ADD_PAGEOFF(x1, L_dn_batch)
    mov     x2, #(L_dn_batch_end - L_dn_batch)
    ADR_PAGE(x3, L_dn_blob)
    ADD_PAGEOFF(x3, L_dn_blob)
    ADR_PAGE(x4, L_dn_scratch)
    ADD_PAGEOFF(x4, L_dn_scratch)
    movz    x5, #0x0004, lsl #16        /* 262144 */
    bl      SYM(mako_devnet_pack_blob_batch)
    movz    x6, #0x0002, lsl #16        /* 131072 */
    cmp     x0, x6
    b.ne    .Ldnt_fail

    /* 4. L1 validates ALL 4096 field elements < BLS12-381 scalar modulus r */
    ADR_PAGE(x19, L_dn_blob)
    ADD_PAGEOFF(x19, L_dn_blob)
    mov     x20, #0
.Ldnt_fe:
    cmp     x20, #4096
    b.hs    .Ldnt_ver
    add     x0, x19, x20, lsl #5
    bl      SYM(mako_batcher_blob_fe_lt_modulus)
    cmp     x0, #1
    b.ne    .Ldnt_fail
    add     x20, x20, #1
    b       .Ldnt_fe

    /* 5. Verifier derives ONLY from L1 blob using consensus mako_blob_decode + frame_parse_v0 */
.Ldnt_ver:
    mov     x0, x19
    ADR_PAGE(x1, L_dn_out)
    ADD_PAGEOFF(x1, L_dn_out)
    mov     x2, #1024
    ADR_PAGE(x3, L_dn_scratch)
    ADD_PAGEOFF(x3, L_dn_scratch)
    movz    x4, #0x0002, lsl #16        /* 131072 */
    bl      SYM(mako_devnet_unpack_blob_batch)
    cmp     x0, #(L_dn_batch_end - L_dn_batch)
    b.ne    .Ldnt_fail

    /* 6. Verifier recomputes state root & block hash and checks bit-for-bit equality! */
    add     x0, sp, #80                 /* ver_root */
    ADR_PAGE(x1, L_dn_out)
    ADD_PAGEOFF(x1, L_dn_out)
    mov     x2, #(L_dn_batch_end - L_dn_batch)
    bl      SYM(mako_keccak256)
    add     x0, sp, #144                /* ver_hash */
    add     x1, sp, #80
    mov     x2, #32
    bl      SYM(mako_keccak256)

    add     x0, sp, #48
    add     x1, sp, #80
    add     x2, sp, #112
    add     x3, sp, #144
    bl      SYM(mako_devnet_verify_roots)
    cmp     x0, #1
    b.ne    .Ldnt_fail

    /* Negative check: flipping 1 bit in ver_root must return 0 */
    ldrb    w4, [sp, #80]
    eor     w4, w4, #1
    strb    w4, [sp, #80]
    add     x0, sp, #48
    add     x1, sp, #80
    add     x2, sp, #112
    add     x3, sp, #144
    bl      SYM(mako_devnet_verify_roots)
    cbnz    x0, .Ldnt_fail

    mov     x0, #0
    b       .Ldnt_end
.Ldnt_fail:
    mov     x0, #1
.Ldnt_end:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_test_devnet_e2e_blob_derivation
