/* OP Stack Host-side accelerated precompile oracle (HintType::L1Precompile / KeyType=6).
 * Parity with base-proof-host/src/{precompiles.rs,handler.rs,recording.rs}. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

.text
.p2align 2

/* u64 mako_host_precompile_is_accelerated(const u8 addr[20]) -> precompile id or 0.
 * Accelerated set: 0x01 (ecrecover), 0x08 (bn254 pairing), 0x0a (kzg), 0x0b..0x11 (bls12-381),
 * and 0x100 (RIP-7212 p256verify). */
FN_BEGIN mako_host_precompile_is_accelerated
    ldp     x1, x2, [x0, #0]
    ldrh    w3, [x0, #16]
    orr     x1, x1, x2
    orr     x1, x1, x3
    cbnz    x1, .Lpcia_no
    ldrb    w1, [x0, #18]
    ldrb    w2, [x0, #19]
    orr     x1, x2, x1, lsl #8
    cmp     x1, #0x01
    b.eq    .Lpcia_yes
    cmp     x1, #0x08
    b.eq    .Lpcia_yes
    cmp     x1, #0x0a
    b.lo    .Lpcia_no
    cmp     x1, #0x11
    b.ls    .Lpcia_yes
    cmp     x1, #0x100
    b.eq    .Lpcia_yes
.Lpcia_no:
    mov     x0, #0
    ret
.Lpcia_yes:
    mov     x0, x1
    ret
FN_END mako_host_precompile_is_accelerated

/* i64 mako_host_precompile_hint_encode(addr[20], gas, in, in_len, out, out_cap) -> len / ERR.
 * Wire layout: addr[20] || be64(gas) || input[in_len]. */
FN_BEGIN mako_host_precompile_hint_encode
    adds    x9, x3, #PCACC_HINT_HDR_LEN
    b.cs    .Lhe_oob
    cmp     x9, x5
    b.hi    .Lhe_oob
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x9
    mov     x20, x4
    ldp     x10, x11, [x0, #0]
    ldr     w12, [x0, #16]
    stp     x10, x11, [x20, #0]
    str     w12, [x20, #16]
    rev     x10, x1
    str     x10, [x20, #20]
    add     x0, x20, #PCACC_HINT_HDR_LEN
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_bytes_copy)
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lhe_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_host_precompile_hint_encode

/* i64 mako_host_precompile_hint_decode(hint, hint_len, out_addr[20], *out_gas,
 *                                      **out_in, *out_in_len) -> 0 / MAKO_ERR_INVALID. */
FN_BEGIN mako_host_precompile_hint_decode
    cmp     x1, #PCACC_HINT_HDR_LEN
    b.lo    .Lhd_err
    ldp     x9, x10, [x0, #0]
    ldr     w11, [x0, #16]
    stp     x9, x10, [x2, #0]
    str     w11, [x2, #16]
    ldr     x9, [x0, #20]
    rev     x9, x9
    str     x9, [x3]
    add     x10, x0, #PCACC_HINT_HDR_LEN
    str     x10, [x4]
    sub     x11, x1, #PCACC_HINT_HDR_LEN
    str     x11, [x5]
    mov     x0, #MAKO_OK
    ret
.Lhd_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_host_precompile_hint_decode

/* void mako_host_precompile_keys(hint, hint_len, out_keccak_key[32], out_pc_key[32]).
 * Derives PreimageKey(keccak256(hint), Keccak256=2) & Precompile=6 keys. */
FN_BEGIN mako_host_precompile_keys
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#48..79] = digest[32] */
    mov     x19, x2
    mov     x20, x3
    mov     x2, x1
    mov     x1, x0
    add     x0, sp, #48
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x20
    add     x1, sp, #48
    mov     x2, #PREIMAGE_KEY_PRECOMPILE
    bl      SYM(mako_preimage_key_encode)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_host_precompile_keys

/* i64 mako_host_precompile_exec_and_frame(hint, hint_len, framed_out, framed_cap,
 *                                         *out_framed_len) -> 0 / ERR.
 * Decodes hint, dispatches accelerated precompile via verified mako_evm_precompile_exec,
 * and frames result as [0x01 || output] on success or [0x00] on non-accelerated/failure. */
FN_BEGIN mako_host_precompile_exec_and_frame
    cbz     x3, .Lef_oob
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..87]=addr, [sp,#88]=gas, [sp,#96]=in_ptr, [sp,#104]=in_len,
     * [sp,#112..175]=EvmPrecompileReq, [sp,#176..191]=EvmPrecompileRes. */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    add     x2, sp, #64
    add     x3, sp, #88
    add     x4, sp, #96
    add     x5, sp, #104
    bl      SYM(mako_host_precompile_hint_decode)
    cbnz    x0, .Lef_ret
    add     x0, sp, #64
    bl      SYM(mako_host_precompile_is_accelerated)
    cbz     x0, .Lef_err_frame
    mov     x9, #PCACC_SPEC_ISTHMUS
    stp     x0, x9, [sp, #(112 + PCACC_REQ_ID)]
    ldp     x10, x11, [sp, #96]              // in_ptr, in_len
    stp     x10, x11, [sp, #(112 + PCACC_REQ_IN_PTR)]
    ldr     x12, [sp, #88]                   // gas
    add     x13, x21, #1                     // out_ptr = framed_out + 1
    stp     x12, x13, [sp, #(112 + PCACC_REQ_GAS_LIMIT)]
    sub     x14, x22, #1                     // out_cap = framed_cap - 1
    stp     x14, xzr, [sp, #(112 + PCACC_REQ_OUT_CAP)]
    add     x0, sp, #112
    add     x1, sp, #176
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lef_err_frame
    mov     w9, #PCACC_STATUS_OK
    strb    w9, [x21]
    ldr     x10, [sp, #(176 + PCACC_RES_OUT_LEN)]
    add     x10, x10, #1
    str     x10, [x23]
    mov     x0, #MAKO_OK
    b       .Lef_ret
.Lef_err_frame:
    strb    wzr, [x21]
    mov     x10, #1
    str     x10, [x23]
    mov     x0, #MAKO_OK
.Lef_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
.Lef_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_host_precompile_exec_and_frame

/* i64 mako_host_precompile_handle_hint(store, hint, hint_len, scratch, scratch_cap) -> 0 / ERR.
 * Executes accelerated precompile and records both PreimageKey(Keccak256) input and
 * PreimageKey(Precompile=6) framed result into WitnessStore. */
FN_BEGIN mako_host_precompile_handle_hint
    cmp     x2, #PCACC_HINT_HDR_LEN
    b.lo    .Lhh_inv
    cbz     x4, .Lhh_oob
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64..95]=k_kec, [sp,#96..127]=k_pc, [sp,#128]=framed_len */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_host_precompile_keys)
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    add     x4, sp, #128
    bl      SYM(mako_host_precompile_exec_and_frame)
    cbnz    x0, .Lhh_ret
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lhh_ret
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, x22
    ldr     x3, [sp, #128]
    bl      SYM(mako_mpt_store_put)
.Lhh_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lhh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lhh_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_host_precompile_handle_hint

/* i64 mako_host_precompile_replay(store, hint, hint_len, out_buf, out_cap, *out_len) -> 0 / ERR.
 * Offline guest witness replay: fetches PreimageKey(Precompile=6) from WitnessStore,
 * verifies status byte (0x01=ok, 0x00=MAKO_ERR_CRYPTO), and copies raw output bytes. */
FN_BEGIN mako_host_precompile_replay
    cmp     x2, #PCACC_HINT_HDR_LEN
    b.lo    .Lrp_inv
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..95]=k_kec, [sp,#96..127]=k_pc, [sp,#128]=val_ptr, [sp,#136]=val_len */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_host_precompile_keys)
    mov     x0, x19
    add     x1, sp, #96
    add     x2, sp, #128
    add     x3, sp, #136
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lrp_ret
    ldp     x9, x10, [sp, #128]              // val_ptr, val_len
    cbz     x10, .Lrp_bad
    ldrb    w11, [x9]
    cbz     w11, .Lrp_crypto
    cmp     w11, #PCACC_STATUS_OK
    b.ne    .Lrp_bad
    sub     x21, x10, #1
    cmp     x21, x23
    b.hi    .Lrp_oob
    mov     x0, x22
    add     x1, x9, #1
    mov     x2, x21
    bl      SYM(mako_bytes_copy)
    str     x21, [x24]
    mov     x0, #MAKO_OK
    b       .Lrp_ret
.Lrp_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lrp_ret
.Lrp_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lrp_ret
.Lrp_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lrp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lrp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_host_precompile_replay
