/* Unit & roundtrip tests for src/proof/host/blob_hint.S (EIP-4844 l1-blob oracle). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

SECTION_BSS
.p2align 4
L_bht_entries: .skip 16 * 64            /* 16 MakoWitnessEntry (1024B) */
L_bht_data:    .skip 2048               /* preimage value arena */
L_bht_zpts:    .skip 8 * 32             /* 8 eval points (256B) */
L_bht_src:     .skip 8 * 32             /* 8 source field elements (256B) */
L_bht_dst:     .skip 8 * 32             /* 8 reconstructed field elements (256B) */

.text
.p2align 2

/* i64 mako_test_proof_host_blob_hint(void) -> 0 on pass. */
FN_BEGIN mako_test_proof_host_blob_hint
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..79]   = commitment[48]
     * [sp,#80..111]  = vhash[32]
     * [sp,#112..143] = dec_vhash[32]
     * [sp,#144..231] = hint_wire[88]
     * [sp,#232..239] = dec_ts
     * [sp,#240..287] = MakoWitnessStore (48B) */

    /* 1. Build deterministic 48B KZG commitment & compute EIP-4844 versioned hash. */
    add     x0, sp, #32
    mov     x1, #48
    bl      SYM(mako_bytes_zero)
    mov     w0, #0xc0
    strb    w0, [sp, #32]
    mov     w0, #0x42
    strb    w0, [sp, #79]

    add     x0, sp, #80
    add     x1, sp, #32
    bl      SYM(mako_blob_versioned_hash)
    ldrb    w0, [sp, #80]
    cmp     w0, #BLOB_VHASH_VERSION
    b.ne    .Lbht_fail

    /* 2. Verify matching versioned hash passes and 1-bit tamper fails. */
    add     x0, sp, #32
    add     x1, sp, #80
    bl      SYM(mako_blob_verify_versioned_hash)
    cbnz    x0, .Lbht_fail
    ldrb    w0, [sp, #81]
    eor     w0, w0, #1
    strb    w0, [sp, #81]
    add     x0, sp, #32
    add     x1, sp, #80
    bl      SYM(mako_blob_verify_versioned_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbht_fail
    ldrb    w0, [sp, #81]
    eor     w0, w0, #1
    strb    w0, [sp, #81]

    /* 3. Encode & decode "l1-blob <80 hex>" hint wire frame roundtrip. */
    movz    x19, #0x5678
    movk    x19, #0x6701, lsl #16       /* timestamp = 0x67015678 */
    add     x0, sp, #144
    add     x1, sp, #80
    mov     x2, x19
    bl      SYM(mako_blob_hint_encode)
    cmp     x0, #BLOB_HINT_WIRE_LEN
    b.ne    .Lbht_fail
    add     x0, sp, #144
    mov     x1, #BLOB_HINT_WIRE_LEN
    add     x2, sp, #112
    add     x3, sp, #232
    bl      SYM(mako_blob_hint_decode)
    cbnz    x0, .Lbht_fail
    ldr     x0, [sp, #232]
    cmp     x0, x19
    b.ne    .Lbht_fail
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lbht_fail
    /* Reject wrong prefix / wrong length. */
    mov     w0, #'x'
    strb    w0, [sp, #144]
    add     x0, sp, #144
    mov     x1, #BLOB_HINT_WIRE_LEN
    add     x2, sp, #112
    add     x3, sp, #232
    bl      SYM(mako_blob_hint_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbht_fail

    /* 4. Seed commitment + 8 field elements into WitnessStore & reconstruct bit-for-bit. */
    add     x0, sp, #240
    ADR_PAGE(x1, L_bht_entries)
    ADD_PAGEOFF(x1, L_bht_entries)
    mov     x2, #16
    ADR_PAGE(x3, L_bht_data)
    ADD_PAGEOFF(x3, L_bht_data)
    mov     x4, #2048
    bl      SYM(mako_mpt_store_init)

    add     x0, sp, #240
    add     x1, sp, #32
    add     x2, sp, #112
    bl      SYM(mako_blob_host_seed_commitment)
    cbnz    x0, .Lbht_fail

    /* Populate 8 distinct z_points and 8 source field elements. */
    ADR_PAGE(x19, L_bht_zpts)
    ADD_PAGEOFF(x19, L_bht_zpts)
    ADR_PAGE(x20, L_bht_src)
    ADD_PAGEOFF(x20, L_bht_src)
    mov     x0, x19
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
    mov     x0, x20
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
    mov     x9, #0
.Lbht_fill:
    cmp     x9, #8
    b.hs    .Lbht_seed
    lsl     x10, x9, #5
    strb    w9, [x19, x10]
    add     w11, w9, #0xa0
    strb    w11, [x20, x10]
    add     x9, x9, #1
    b       .Lbht_fill
.Lbht_seed:
    add     x0, sp, #240
    add     x1, sp, #32
    mov     x2, x19
    mov     x3, x20
    mov     x4, #8
    bl      SYM(mako_blob_host_seed_elements)
    cbnz    x0, .Lbht_fail

    /* Reconstruct into L_bht_dst and compare all 256 bytes. */
    ADR_PAGE(x0, L_bht_dst)
    ADD_PAGEOFF(x0, L_bht_dst)
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #240
    add     x1, sp, #32
    mov     x2, x19
    ADR_PAGE(x3, L_bht_dst)
    ADD_PAGEOFF(x3, L_bht_dst)
    mov     x4, #8
    bl      SYM(mako_blob_client_reconstruct)
    cbnz    x0, .Lbht_fail
    mov     x0, x20
    ADR_PAGE(x1, L_bht_dst)
    ADD_PAGEOFF(x1, L_bht_dst)
    mov     x2, #256
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lbht_fail

    /* Reject count > 4096 cleanly. */
    add     x0, sp, #240
    add     x1, sp, #32
    mov     x2, x19
    ADR_PAGE(x3, L_bht_dst)
    ADD_PAGEOFF(x3, L_bht_dst)
    mov     x4, #4097
    bl      SYM(mako_blob_client_reconstruct)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbht_fail

    mov     x0, #0
    b       .Lbht_ret
.Lbht_fail:
    mov     x0, #1
.Lbht_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_proof_host_blob_hint
