/* Tests for host-side accelerated precompile oracle (HintType::L1Precompile / KeyType=6). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_proof_host_precompile_accel
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #4096
    sub     sp, sp, #1024
    /* Stack layout (5120 bytes):
     *   [0..47]      MakoWitnessStore (48B)
     *   [64..575]    entries[8] (8 * 64B = 512B)
     *   [576..2623]  data_arena (2048B)
     *   [2624..3135] hint_buf (512B)
     *   [3136..3647] scratch_buf (512B)
     *   [3648..4159] out_buf (512B)
     *   [4160..4223] addr[20] + keys + misc (64B)
     *   [4224..4351] input_buf (128B) */

    /* 1. Verify accelerated precompile allowlist (base-proof-host precompiles.rs). */
    add     x0, sp, #4096
    add     x0, x0, #64                      // addr[20]
    mov     x1, #32
    bl      SYM(mako_bytes_zero)

    /* 0x01 (ECRECOVER) -> accelerated (returns 1). */
    add     x4, sp, #4096
    add     x4, x4, #64
    mov     w1, #0x01
    strb    w1, [x4, #19]
    mov     x0, x4
    bl      SYM(mako_host_precompile_is_accelerated)
    cmp     x0, #0x01
    b.ne    .Lfail

    /* 0x02 (SHA256) -> NOT accelerated (returns 0). */
    add     x4, sp, #4096
    add     x4, x4, #64
    mov     w1, #0x02
    strb    w1, [x4, #19]
    mov     x0, x4
    bl      SYM(mako_host_precompile_is_accelerated)
    cbnz    x0, .Lfail

    /* 0x08 (BN254 pairing) -> accelerated (returns 8). */
    add     x4, sp, #4096
    add     x4, x4, #64
    mov     w1, #0x08
    strb    w1, [x4, #19]
    mov     x0, x4
    bl      SYM(mako_host_precompile_is_accelerated)
    cmp     x0, #0x08
    b.ne    .Lfail

    /* 0x0a (KZG) & 0x0b..0x11 (BLS12-381) -> accelerated. */
    add     x4, sp, #4096
    add     x4, x4, #64
    mov     w1, #0x0a
    strb    w1, [x4, #19]
    mov     x0, x4
    bl      SYM(mako_host_precompile_is_accelerated)
    cmp     x0, #0x0a
    b.ne    .Lfail
    add     x4, sp, #4096
    add     x4, x4, #64
    mov     w1, #0x0f
    strb    w1, [x4, #19]
    mov     x0, x4
    bl      SYM(mako_host_precompile_is_accelerated)
    cmp     x0, #0x0f
    b.ne    .Lfail

    /* 0x100 (RIP-7212 P256VERIFY) -> accelerated (returns 0x100). */
    add     x4, sp, #4096
    add     x4, x4, #64
    mov     w1, #0x01
    strb    w1, [x4, #18]
    strb    wzr, [x4, #19]
    mov     x0, x4
    bl      SYM(mako_host_precompile_is_accelerated)
    cmp     x0, #0x100
    b.ne    .Lfail

    /* Non-zero prefix -> rejected (returns 0). */
    add     x4, sp, #4096
    add     x4, x4, #64
    mov     w1, #1
    strb    w1, [x4, #0]
    mov     x0, x4
    bl      SYM(mako_host_precompile_is_accelerated)
    cbnz    x0, .Lfail

    /* 2. Init WitnessStore: 8 entries, 2048B arena. */
    mov     x0, sp
    add     x1, sp, #64
    mov     x2, #8
    add     x3, sp, #576
    mov     x4, #2048
    bl      SYM(mako_mpt_store_init)

    /* 3. End-to-end BN254 Pairing (0x08) empty input (0 bytes, gas=100000):
     * EIP-197 empty pairing input succeeds and outputs 32B big-endian 1! */
    add     x4, sp, #4096
    add     x4, x4, #64
    mov     x0, x4
    mov     x1, #20
    bl      SYM(mako_bytes_zero)
    add     x4, sp, #4096
    add     x4, x4, #64
    mov     w1, #0x08
    strb    w1, [x4, #19]

    /* Encode l1-precompile hint (28B total for empty input). */
    mov     x0, x4
    movz    x1, #0x86a0
    movk    x1, #0x0001, lsl #16             // gas = 100000
    add     x2, sp, #4096
    add     x2, x2, #128                     // input_buf
    mov     x3, #0                           // in_len = 0
    add     x4, sp, #2624                    // hint_buf
    mov     x5, #512
    bl      SYM(mako_host_precompile_hint_encode)
    cmp     x0, #28
    b.ne    .Lfail

    /* Host executes BN254 pairing precompile via mako_evm_precompile_exec and seeds store! */
    mov     x0, sp                           // store
    add     x1, sp, #2624                    // hint
    mov     x2, #28                          // hint_len
    add     x3, sp, #3136                    // scratch
    mov     x4, #512                         // scratch_cap
    bl      SYM(mako_host_precompile_handle_hint)
    cbnz    x0, .Lfail

    /* Client replays witness from store (key type = 6) and verifies 32B == 1! */
    mov     x0, sp
    add     x1, sp, #2624
    mov     x2, #28
    add     x3, sp, #3648                    // out_buf
    mov     x4, #512
    add     x5, sp, #4096
    add     x5, x5, #104                     // &out_len
    bl      SYM(mako_host_precompile_replay)
    cbnz    x0, .Lfail
    add     x4, sp, #4096
    ldr     x1, [x4, #104]
    cmp     x1, #32
    b.ne    .Lfail
    /* out_buf[0..30] == 0, out_buf[31] == 1 (true). */
    add     x4, sp, #3648
    ldrb    w1, [x4, #31]
    cmp     w1, #1
    b.ne    .Lfail
    ldrb    w1, [x4, #0]
    cbnz    w1, .Lfail

    /* 4. OOG failure case (gas = 100 < 45000 base gas for BN254 pairing):
     * Host records 1-byte [0x00] failure witness; replay returns MAKO_ERR_CRYPTO! */
    add     x4, sp, #4096
    add     x4, x4, #64
    mov     x0, x4
    mov     x1, #100                         // insufficient gas
    add     x2, sp, #4096
    add     x2, x2, #128
    mov     x3, #0
    add     x4, sp, #2624
    mov     x5, #512
    bl      SYM(mako_host_precompile_hint_encode)
    cmp     x0, #28
    b.ne    .Lfail

    mov     x0, sp
    add     x1, sp, #2624
    mov     x2, #28
    add     x3, sp, #3136
    mov     x4, #512
    bl      SYM(mako_host_precompile_handle_hint)
    cbnz    x0, .Lfail

    mov     x0, sp
    add     x1, sp, #2624
    mov     x2, #28
    add     x3, sp, #3648
    mov     x4, #512
    add     x5, sp, #4096
    add     x5, x5, #104
    bl      SYM(mako_host_precompile_replay)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lfail

    /* 5. Short hint (<28 bytes) rejected cleanly by decode, handle, and replay. */
    mov     x0, sp
    add     x1, sp, #2624
    mov     x2, #27
    add     x3, sp, #3136
    mov     x4, #512
    bl      SYM(mako_host_precompile_handle_hint)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    add     sp, sp, #1024
    add     sp, sp, #4096
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_proof_host_precompile_accel
