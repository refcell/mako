/* Native AArch64 tests for stateless MPT witness store, fetcher, inclusion/exclusion, tamper. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "mpt_defs.inc"

SECTION_RODATA
/* Deterministic test hash: SplitMix64-based 32-byte sponge for offline MPT unit vectors
 * (until src/common/crypto keccak256 lands, verifies cryptographic binding end-to-end). */
L_w_empty_root:
    .byte 0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e
    .byte 0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21
L_w_keccak_empty:
    .byte 0xc5,0xd2,0x46,0x01,0x86,0xf7,0x23,0x3c,0x92,0x7e,0x7d,0xb2,0xdc,0xc7,0x03,0xc0
    .byte 0xe5,0x00,0xb6,0x53,0xca,0x82,0x27,0x3b,0x7b,0xfa,0xd8,0x04,0x5d,0x85,0xa4,0x70

/* Test key32 = 0xab, 0xcd, 0x00*30 -> nibbles [0xa, 0xb, 0xc, 0xd, 0, ...]. */
L_w_key_match:
    .byte 0xab,0xcd,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
/* Exclusion key32 = 0xab, 0xce, 0x00*30 (differs at nibble 3). */
L_w_key_miss:
    .byte 0xab,0xce,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00

/* Leaf RLP for remaining 62 nibbles [0xc, 0xd, 0x00*30], value = "base" (4 bytes):
 *  HP even leaf = 0x20 || 0xcd || 0x00*30 (32 bytes -> RLP string: 0xa0 || 32 bytes = 33B)
 *  value        = "base" (4 bytes -> RLP string: 0x84, 'b', 'a', 's', 'e' = 5B)
 *  Total payload = 38 bytes -> RLP list: 0xe6 (0xc0 + 38) || 38 bytes = 39 bytes. */
L_w_leaf_rlp:
    .byte 0xe6, 0xa0
    .byte 0x20,0xcd,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x84, 0x62, 0x61, 0x73, 0x65
L_w_leaf_rlp_end:

/* Deterministic 32-byte test hash: void L_test_hash(u8 out[32], const u8 *in, u64 len). */
FN_LOCAL L_test_hash
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    /* Accumulate seed = 0x6d616b6f ^ len, mixing every byte via splitmix64. */
    movz    x0, #0x6b6f
    movk    x0, #0x6d61, lsl #16
    eor     x0, x0, x21
    str     x0, [sp, #48]
    mov     x22, #0
.Lth_in:
    cmp     x22, x21
    b.hs    .Lth_out
    ldrb    w0, [x20, x22]
    ldr     x1, [sp, #48]
    eor     x1, x1, x0
    str     x1, [sp, #48]
    add     x0, sp, #48
    bl      SYM(mako_splitmix64)
    add     x22, x22, #1
    b       .Lth_in
.Lth_out:
    add     x0, sp, #48
    bl      SYM(mako_splitmix64)
    str     x0, [x19, #0]
    add     x0, sp, #48
    bl      SYM(mako_splitmix64)
    str     x0, [x19, #8]
    add     x0, sp, #48
    bl      SYM(mako_splitmix64)
    str     x0, [x19, #16]
    add     x0, sp, #48
    bl      SYM(mako_splitmix64)
    str     x0, [x19, #24]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Test multi-level Extension -> Branch -> Leaf MPT proof (inclusion, exclusion, tamper). */
FN_BEGIN mako_test_mpt_witness_verify
    sub     sp, sp, #1024
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack layout:
     *  [32..79]   MakoWitnessStore (48B)
     *  [80..271]  entries[4] (192B)
     *  [272..655] data_arena (384B)
     *  [656..687] leaf_hash (32B)
     *  [688..719] ext_hash (32B)
     *  [720..751] pkey (32B)
     *  [752..815] ext_rlp (64B)
     *  [816..823] out_ptr
     *  [824..831] out_len
     *  [832..895] branch_rlp (64B)
     *  [896..927] branch_hash (32B) */

    /* Init witness store (cap 4 entries, 384 bytes). */
    add     x0, sp, #32
    add     x1, sp, #80
    mov     x2, #4
    add     x3, sp, #336
    mov     x4, #320
    bl      SYM(mako_mpt_store_init)

    /* 1. Empty root immediately returns MAKO_ERR_NOT_FOUND without lookups. */
    ADR_PAGE(x0, L_w_empty_root)
    ADD_PAGEOFF(x0, L_w_empty_root)
    ADR_PAGE(x1, L_w_key_match)
    ADD_PAGEOFF(x1, L_w_key_match)
    add     x2, sp, #32
    adr     x3, L_test_hash
    add     x4, sp, #816
    add     x5, sp, #824
    bl      SYM(mako_mpt_verify_proof)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lmwv_fail

    /* 2. Build 2-level trie:
     *    Root = Branch node (slot 0xb -> leaf_hash, slot 0xa.. empty) -> wait:
     *    Even cleaner: Root = Extension(nibbles=[0xa]) -> Branch(slot 0xb -> leaf_hash) -> Leaf!
     *    Wait: key_match starts with nibbles [0xa, 0xb, 0xc, 0xd, 0...].
     *    Extension consumes 1 nibble [0xa] (HP odd ext = 0x1a).
     *    Branch consumes 1 nibble [0xb] -> points to leaf_hash.
     *    Leaf consumes remaining 62 nibbles [0xc, 0xd, 0...] -> value "base"! */

    /* Hash and insert Leaf node. */
    add     x0, sp, #656
    ADR_PAGE(x1, L_w_leaf_rlp)
    ADD_PAGEOFF(x1, L_w_leaf_rlp)
    mov     x2, #(L_w_leaf_rlp_end - L_w_leaf_rlp)
    bl      L_test_hash
    add     x0, sp, #720
    add     x1, sp, #656
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    add     x0, sp, #32
    add     x1, sp, #720
    ADR_PAGE(x2, L_w_leaf_rlp)
    ADD_PAGEOFF(x2, L_w_leaf_rlp)
    mov     x3, #(L_w_leaf_rlp_end - L_w_leaf_rlp)
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lmwv_fail

    /* Construct Branch RLP (17 items: 16x 0x80 + 1x (0xa0 || leaf_hash) at slot 11):
     *   payload = 16*1 + 33 = 49 bytes -> list header 0xc0 + 49 = 0xf1, total = 50 bytes. */
    mov     w0, #0xf1
    strb    w0, [sp, #832]
    mov     w1, #0x80
    mov     x19, #0
.Lmwv_br_pre:
    cmp     x19, #11
    b.hs    .Lmwv_br_slot11
    add     x0, sp, #833
    strb    w1, [x0, x19]
    add     x19, x19, #1
    b       .Lmwv_br_pre
.Lmwv_br_slot11:
    mov     w0, #0xa0
    strb    w0, [sp, #844]
    add     x0, sp, #845
    add     x1, sp, #656
    mov     x2, #32
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)
    mov     w1, #0x80
    strb    w1, [sp, #877]      /* slot 12 */
    strb    w1, [sp, #878]      /* slot 13 */
    strb    w1, [sp, #879]      /* slot 14 */
    strb    w1, [sp, #880]      /* slot 15 */
    strb    w1, [sp, #881]      /* slot 16 (branch value) */

    /* Hash and insert Branch node (50 bytes). */
    add     x0, sp, #896
    add     x1, sp, #832
    mov     x2, #50
    bl      L_test_hash
    add     x0, sp, #720
    add     x1, sp, #896
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    add     x0, sp, #32
    add     x1, sp, #720
    add     x2, sp, #832
    mov     x3, #50
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lmwv_fail

    /* Construct Root Extension RLP: [0x1a (1B single-byte RLP), 0xa0 || branch_hash (33B)].
     *   payload = 34 bytes -> list header 0xc0 + 34 = 0xe2, total = 35 bytes. */
    mov     w0, #0xe2
    strb    w0, [sp, #752]
    mov     w0, #0x1a           /* HP odd extension, single nibble 0xa */
    strb    w0, [sp, #753]
    mov     w0, #0xa0
    strb    w0, [sp, #754]
    add     x0, sp, #755
    add     x1, sp, #896
    mov     x2, #32
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)

    /* Hash and insert Extension root (35 bytes). */
    add     x0, sp, #688
    add     x1, sp, #752
    mov     x2, #35
    bl      L_test_hash
    add     x0, sp, #720
    add     x1, sp, #688
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    add     x0, sp, #32
    add     x1, sp, #720
    add     x2, sp, #752
    mov     x3, #35
    bl      SYM(mako_mpt_store_put)
    cbnz    x0, .Lmwv_fail

    /* 3. Verify INCLUSION proof for key_match -> must return MAKO_OK and value "base"! */
    add     x0, sp, #688
    ADR_PAGE(x1, L_w_key_match)
    ADD_PAGEOFF(x1, L_w_key_match)
    add     x2, sp, #32
    adr     x3, L_test_hash
    add     x4, sp, #816
    add     x5, sp, #824
    bl      SYM(mako_mpt_verify_proof)
    cbnz    x0, .Lmwv_fail
    ldr     x0, [sp, #824]
    cmp     x0, #4
    b.ne    .Lmwv_fail
    ldr     x0, [sp, #816]
    ldr     w1, [x0]
    movz    w2, #0x6162         /* "ba" */
    movk    w2, #0x6573, lsl #16 /* "se" */
    cmp     w1, w2
    b.ne    .Lmwv_fail

    /* 4. Verify EXCLUSION proof for key_miss -> must return MAKO_ERR_NOT_FOUND! */
    add     x0, sp, #688
    ADR_PAGE(x1, L_w_key_miss)
    ADD_PAGEOFF(x1, L_w_key_miss)
    add     x2, sp, #32
    adr     x3, L_test_hash
    add     x4, sp, #816
    add     x5, sp, #824
    bl      SYM(mako_mpt_verify_proof)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lmwv_fail

    /* 5. Verify TAMPER DETECTION: flip 1 byte in stored leaf -> must return MAKO_ERR_CRYPTO! */
    ldrb    w0, [sp, #336 + 38]
    eor     w0, w0, #1
    strb    w0, [sp, #336 + 38]
    add     x0, sp, #688
    ADR_PAGE(x1, L_w_key_match)
    ADD_PAGEOFF(x1, L_w_key_match)
    add     x2, sp, #32
    adr     x3, L_test_hash
    add     x4, sp, #816
    add     x5, sp, #824
    bl      SYM(mako_mpt_verify_proof)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lmwv_fail

    /* 6. Verify mako_mpt_fetch_code short-circuits KECCAK_EMPTY with zero oracle I/O. */
    mov     x0, #0              /* NULL vt: never dereferenced on KECCAK_EMPTY! */
    ADR_PAGE(x1, L_w_keccak_empty)
    ADD_PAGEOFF(x1, L_w_keccak_empty)
    add     x2, sp, #752
    mov     x3, #64
    add     x4, sp, #824
    mov     x5, #0
    bl      SYM(mako_mpt_fetch_code)
    cbnz    x0, .Lmwv_fail
    ldr     x0, [sp, #824]
    cbnz    x0, .Lmwv_fail

    mov     x0, #0
    b       .Lmwv_done
.Lmwv_fail:
    mov     x0, #1
.Lmwv_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1024
    ret
FN_END mako_test_mpt_witness_verify
