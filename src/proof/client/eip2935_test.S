/* Native AArch64 tests for EIP-2935 ring-buffer slot math & full witness lookup. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../mpt/mpt_defs.inc"

SECTION_RODATA
/* Expected keccak256(HISTORY_STORAGE_ADDRESS) from base-proof eip2935.rs line 17:
 * 0x6c9d57be05dd69371c4dd2e871bce6e9f4124236825bb612ee18a45e5675be51 */
L_e29_hashed_addr:
    .byte 0x6c,0x9d,0x57,0xbe,0x05,0xdd,0x69,0x37,0x1c,0x4d,0xd2,0xe8,0x71,0xbc,0xe6,0xe9
    .byte 0xf4,0x12,0x42,0x36,0x82,0x5b,0xb6,0x12,0xee,0x18,0xa4,0x5e,0x56,0x75,0xbe,0x51

L_e29_contract_addr:
    .byte 0x00,0x00,0xf9,0x08,0x27,0xf1,0xc5,0x3a,0x10,0xcb
    .byte 0x7a,0x02,0x33,0x5b,0x17,0x53,0x20,0x00,0x29,0x35

FN_BEGIN mako_test_proof_eip2935
    sub     sp, sp, #1408
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [32..63]    computed_addr_hash
     * [64..111]   MakoWitnessStore (48B)
     * [112..367]  entries[4] (256B)
     * [368..879]  data_arena (512B)
     * [880..911]  storage_root (32B)
     * [912..943]  state_root (32B)
     * [944..1007] nibs (64B)
     * [1008..1135] rlp_buf (128B)
     * [1136..1167] slot_be32 (32B)
     * [1168..1199] expected_block_hash (32B)
     * [1200..1231] got_block_hash (32B) */

    /* 1. Verify keccak256(HISTORY_STORAGE_ADDRESS) matches base-proof eip2935.rs golden hash! */
    add     x0, sp, #32
    ADR_PAGE(x1, L_e29_contract_addr)
    ADD_PAGEOFF(x1, L_e29_contract_addr)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_keccak256)
    add     x0, sp, #32
    ADR_PAGE(x1, L_e29_hashed_addr)
    ADD_PAGEOFF(x1, L_e29_hashed_addr)
    bl      SYM(mako_preimage_key_eq)
    cmp     x0, #1
    b.ne    .Lte29_fail

    /* 2. Ring slot math:
     *    a) header=10000, target=9000 (diff=1000 <= 8191) -> 9000 % 8191 = 809.
     *    b) header=20000, target=100  (diff=19900 > 8191) -> 20000 % 8191 = 3618. */
    mov     x0, #10000
    mov     x1, #9000
    bl      SYM(mako_eip2935_ring_slot)
    cmp     x0, #809
    b.ne    .Lte29_fail

    mov     x0, #20000
    mov     x1, #100
    bl      SYM(mako_eip2935_ring_slot)
    cmp     x0, #3618
    b.ne    .Lte29_fail

    /* 3. End-to-end EIP-2935 MPT lookup for block 9000 (slot 809) -> expected_block_hash! */
    add     x0, sp, #64
    add     x1, sp, #112
    mov     x2, #4
    add     x3, sp, #368
    mov     x4, #512
    bl      SYM(mako_mpt_store_init)

    /* Expected block hash = 0xdeadbeef... (top byte != 0 so RLP string is 0xa0 || 32B). */
    add     x1, sp, #1168
    movz    x0, #0xbeef
    movk    x0, #0xdead, lsl #16
    movk    x0, #0xcafe, lsl #32
    movk    x0, #0xbabe, lsl #48
    stp     x0, x0, [x1, #0]
    stp     x0, x0, [x1, #16]

    /* Build storage leaf for slot 809: value = RLP(0xa0 || expected_block_hash) (33 bytes). */
    add     x1, sp, #1136
    stp     xzr, xzr, [x1, #0]
    mov     x0, #809
    rev     x0, x0
    stp     xzr, x0, [x1, #16]
    add     x0, sp, #1200       /* temp keccak(slot_be32) */
    add     x1, sp, #1136
    mov     x2, #32
    bl      SYM(mako_keccak256)
    add     x0, sp, #944
    add     x1, sp, #1200
    bl      SYM(mako_mpt_unpack_key32)

    /* RLP-encoded storage value [0xa0 || expected_block_hash] into [sp,#1008..1040]. */
    mov     w0, #0xa0
    strb    w0, [sp, #1008]
    add     x0, sp, #1009
    add     x1, sp, #1168
    mov     x2, #32
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)

    /* Encode storage leaf into [sp,#1048..1135] (actually put into [sp,#1048]). */
    add     x0, sp, #1048
    mov     x1, #88
    add     x2, sp, #944
    mov     x3, #64
    add     x4, sp, #1008
    mov     x5, #33
    bl      SYM(mako_trie_encode_leaf)
    cmp     x0, #0
    b.le    .Lte29_fail
    mov     x2, x0
    add     x0, sp, #64
    add     x1, sp, #1048
    add     x3, sp, #880        /* storage_root */
    bl      SYM(mako_proof_host_put_keccak)
    cbnz    x0, .Lte29_fail

    /* Build RLP Account [nonce=0(0x80), bal=0(0x80), storageRoot, codeHash=0x00*32] (70B). */
    add     x1, sp, #1008
    mov     w0, #0xf8
    strb    w0, [x1, #0]
    mov     w0, #68             /* 1+1+33+33 = 68 */
    strb    w0, [x1, #1]
    mov     w0, #0x80
    strb    w0, [x1, #2]
    strb    w0, [x1, #3]
    mov     w0, #0xa0
    strb    w0, [x1, #4]
    add     x0, x1, #5
    add     x1, sp, #880
    mov     x2, #32
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)
    add     x1, sp, #1008
    mov     w0, #0xa0
    strb    w0, [x1, #37]
    add     x0, x1, #38
    add     x1, sp, #880
    mov     x2, #32
    mov     x3, #0
    bl      SYM(mako_preimage_copy_ret)

    /* Encode state leaf for HASHED_HISTORY_STORAGE_ADDRESS -> state_root! */
    add     x0, sp, #944
    add     x1, sp, #32
    bl      SYM(mako_mpt_unpack_key32)
    add     x0, sp, #1232
    mov     x1, #144
    add     x2, sp, #944
    mov     x3, #64
    add     x4, sp, #1008
    mov     x5, #70
    bl      SYM(mako_trie_encode_leaf)
    cmp     x0, #0
    b.le    .Lte29_fail
    mov     x2, x0
    add     x0, sp, #64
    add     x1, sp, #1232
    add     x3, sp, #912        /* state_root */
    bl      SYM(mako_proof_host_put_keccak)
    cbnz    x0, .Lte29_fail

    /* 4. Call mako_eip2935_lookup(state_root, 10000, 9000, store, got_block_hash)! */
    add     x0, sp, #912
    mov     x1, #10000
    mov     x2, #9000
    add     x3, sp, #64
    add     x4, sp, #1200
    bl      SYM(mako_eip2935_lookup)
    cbnz    x0, .Lte29_fail

    add     x0, sp, #1200
    add     x1, sp, #1168
    bl      SYM(mako_preimage_key_eq)
    cmp     x0, #1
    b.ne    .Lte29_fail

    mov     x0, #0
    b       .Lte29_done
.Lte29_fail:
    mov     x0, #1
.Lte29_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1408
    ret
FN_END mako_test_proof_eip2935
