/* Ethereum Consensus Spec SSZ Merkleization vector & streaming equivalence tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* Consensus-specs ZERO_HASH[1] = sha256(0^64) */
.Lzh1:
    .byte 0xf5,0xa5,0xfd,0x42,0xd1,0x6a,0x20,0x30,0x27,0x98,0xef,0x6e,0xd3,0x09,0x97,0x9b
    .byte 0x43,0x00,0x3d,0x23,0x20,0xd9,0xf0,0xe8,0xea,0x98,0x31,0xa9,0x27,0x59,0xfb,0x4b
/* Consensus-specs ZERO_HASH[2] = sha256(ZERO_HASH[1] || ZERO_HASH[1]) */
.Lzh2:
    .byte 0xdb,0x56,0x11,0x4e,0x00,0xfd,0xd4,0xc1,0xf8,0x5c,0x89,0x2b,0xf3,0x5a,0xc9,0xa8
    .byte 0x92,0x89,0xaa,0xec,0xb1,0xeb,0xd0,0xa9,0x6c,0xde,0x60,0x6a,0x74,0x8b,0x5d,0x71

.text

FN_BEGIN mako_test_ssz_merkleize_vectors
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack layout:
     * [sp,#32..#63]   = out_a[32]
     * [sp,#64..#95]   = out_b[32]
     * [sp,#96..#127]  = tmp0[32]
     * [sp,#128..#159] = tmp1[32]
     * [sp,#160..#191] = tmp2[32]
     * [sp,#192..#223] = tmp3[32]
     * [sp,#224..#383] = chunks[5 * 32 = 160B]
     * [sp,#384..#431] = MakoWithdrawal (48B)
     * [sp,#432..#559] = 4 packed withdrawal chunks (128B) */

    /* 1. ZERO_HASH[1] and ZERO_HASH[2] match Ethereum Consensus Spec vectors. */
    add     x0, sp, #32
    mov     x1, #1
    bl      SYM(mako_ssz_zero_hash)
    cbnz    x0, .Lfail
    add     x0, sp, #32
    ADR_PAGE(x1, .Lzh1)
    ADD_PAGEOFF(x1, .Lzh1)
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    add     x0, sp, #32
    mov     x1, #2
    bl      SYM(mako_ssz_zero_hash)
    cbnz    x0, .Lfail
    add     x0, sp, #32
    ADR_PAGE(x1, .Lzh2)
    ADD_PAGEOFF(x1, .Lzh2)
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* depth > 64 -> MAKO_ERR_BOUNDS. */
    add     x0, sp, #32
    mov     x1, #65
    bl      SYM(mako_ssz_zero_hash)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lfail

    /* 2. tree_depth: 0->0, 1->0, 2->1, 3->2, 4->2, 5->3, 8->3, 9->4. */
    mov     x0, #0
    bl      SYM(mako_ssz_tree_depth)
    cbnz    x0, .Lfail
    mov     x0, #1
    bl      SYM(mako_ssz_tree_depth)
    cbnz    x0, .Lfail
    mov     x0, #2
    bl      SYM(mako_ssz_tree_depth)
    cmp     x0, #1
    b.ne    .Lfail
    mov     x0, #3
    bl      SYM(mako_ssz_tree_depth)
    cmp     x0, #2
    b.ne    .Lfail
    mov     x0, #5
    bl      SYM(mako_ssz_tree_depth)
    cmp     x0, #3
    b.ne    .Lfail
    mov     x0, #9
    bl      SYM(mako_ssz_tree_depth)
    cmp     x0, #4
    b.ne    .Lfail

    /* 3. Pack 5 distinct chunks c0..c4 = pack_u64(10..14). */
    mov     x19, #0
.Linit_c:
    cmp     x19, #5
    b.hs    .Linit_done
    add     x0, sp, #224
    add     x0, x0, x19, lsl #5
    add     x1, x19, #10
    bl      SYM(mako_ssz_pack_u64)
    add     x19, x19, #1
    b       .Linit_c
.Linit_done:

    /* count=0, limit=4 (depth=2) -> ZERO_HASH[2]. */
    add     x0, sp, #32
    add     x1, sp, #224
    mov     x2, #0
    mov     x3, #4
    bl      SYM(mako_ssz_merkleize)
    cbnz    x0, .Lfail
    add     x0, sp, #32
    ADR_PAGE(x1, .Lzh2)
    ADD_PAGEOFF(x1, .Lzh2)
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* count=1, limit=0 -> c0 verbatim. */
    add     x0, sp, #32
    add     x1, sp, #224
    mov     x2, #1
    mov     x3, #0
    bl      SYM(mako_ssz_merkleize)
    cbnz    x0, .Lfail
    add     x0, sp, #32
    add     x1, sp, #224
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* count=3, limit=0 -> H(H(c0, c1), H(c2, 0^32)). */
    add     x0, sp, #32
    add     x1, sp, #224
    mov     x2, #3
    mov     x3, #0
    bl      SYM(mako_ssz_merkleize)
    cbnz    x0, .Lfail

    add     x0, sp, #96             /* tmp0 = H(c0, c1) */
    add     x1, sp, #224
    add     x2, sp, #256
    bl      SYM(mako_ssz_hash_pair)
    add     x0, sp, #128            /* tmp1 = 0^32 */
    mov     x1, #0
    bl      SYM(mako_ssz_pack_u64)
    add     x0, sp, #160            /* tmp2 = H(c2, 0^32) */
    add     x1, sp, #288
    add     x2, sp, #128
    bl      SYM(mako_ssz_hash_pair)
    add     x0, sp, #64             /* out_b = H(tmp0, tmp2) */
    add     x1, sp, #96
    add     x2, sp, #160
    bl      SYM(mako_ssz_hash_pair)
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* count=5, limit=0 -> H(H(H(c0,c1),H(c2,c3)), H(H(c4,Z0),Z1)). */
    add     x0, sp, #32
    add     x1, sp, #224
    mov     x2, #5
    mov     x3, #0
    bl      SYM(mako_ssz_merkleize)
    cbnz    x0, .Lfail

    /* tmp0 already H(c0,c1); compute tmp3 = H(c2,c3); tmp0 = H(tmp0,tmp3). */
    add     x0, sp, #192
    add     x1, sp, #288
    add     x2, sp, #320
    bl      SYM(mako_ssz_hash_pair)
    add     x0, sp, #96
    add     x1, sp, #96
    add     x2, sp, #192
    bl      SYM(mako_ssz_hash_pair)
    /* tmp2 = H(H(c4, Z0), Z1) (tmp1 is Z0). */
    add     x0, sp, #160
    add     x1, sp, #352
    add     x2, sp, #128
    bl      SYM(mako_ssz_hash_pair)
    add     x0, sp, #160
    add     x1, sp, #160
    ADR_PAGE(x2, .Lzh1)
    ADD_PAGEOFF(x2, .Lzh1)
    bl      SYM(mako_ssz_hash_pair)
    /* out_b = H(tmp0, tmp2). */
    add     x0, sp, #64
    add     x1, sp, #96
    add     x2, sp, #160
    bl      SYM(mako_ssz_hash_pair)
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* count=5, limit=4 -> MAKO_ERR_BOUNDS. */
    add     x0, sp, #32
    add     x1, sp, #224
    mov     x2, #5
    mov     x3, #4
    bl      SYM(mako_ssz_merkleize)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lfail

    /* 4. EIP-4895 Withdrawal.hash_tree_root == merkleize(4 packed chunks). */
    add     x0, sp, #384
    mov     x1, #48
    bl      SYM(mako_bytes_zero)
    mov     x0, #42
    str     x0, [sp, #(384 + WITHDRAWAL_INDEX)]
    mov     x0, #777
    str     x0, [sp, #(384 + WITHDRAWAL_VAL_IDX)]
    mov     w0, #0xab
    strb    w0, [sp, #(384 + WITHDRAWAL_ADDR)]
    mov     w0, #0xcd
    strb    w0, [sp, #(384 + WITHDRAWAL_ADDR + 19)]
    movz    x0, #0xca00
    movk    x0, #0x3b9a, lsl #16        /* 1_000_000_000 gwei = 1 ETH */
    str     x0, [sp, #(384 + WITHDRAWAL_AMOUNT)]

    add     x0, sp, #32
    add     x1, sp, #384
    bl      SYM(mako_ssz_withdrawal_root)

    add     x0, sp, #432
    mov     x1, #42
    bl      SYM(mako_ssz_pack_u64)
    add     x0, sp, #464
    mov     x1, #777
    bl      SYM(mako_ssz_pack_u64)
    add     x0, sp, #496
    add     x1, sp, #(384 + WITHDRAWAL_ADDR)
    bl      SYM(mako_ssz_pack_addr)
    add     x0, sp, #528
    movz    x1, #0xca00
    movk    x1, #0x3b9a, lsl #16
    bl      SYM(mako_ssz_pack_u64)

    add     x0, sp, #64
    add     x1, sp, #432
    mov     x2, #4
    mov     x3, #4
    bl      SYM(mako_ssz_merkleize)
    cbnz    x0, .Lfail
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 5. mix_in_selector rejects 256 and matches mix_in_length for selector=7. */
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #256
    bl      SYM(mako_ssz_mix_in_selector)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #7
    bl      SYM(mako_ssz_mix_in_selector)
    cbnz    x0, .Lfail
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #7
    bl      SYM(mako_ssz_mix_in_length)
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_test_ssz_merkleize_vectors

/* Deterministic 64-iter PRNG fuzz: streaming push+finalize == one-shot merkleize,
 * limit zero-padding equivalence, and Withdrawal hash_tree_root == manual 2-level tree. */
FN_BEGIN mako_test_ssz_fuzz
    sub     sp, sp, #1792
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout:
     * [sp,#48..#79]     MakoPrng (32B)
     * [sp,#80..#591]    chunks[16*32] (512B)
     * [sp,#592..#1647]  stack[33*32] (1056B)
     * [sp,#1648..#1679] root_a[32]
     * [sp,#1680..#1711] root_b[32]
     * [sp,#1712..#1743] root_c[32]
     * [sp,#1744..#1791] Withdrawal (48B)
     */
    add     x0, sp, #48
    movz    x1, #0x557a
    movk    x1, #0xbeef, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #0                 /* iter = 0..63 */
.Lfz_iter:
    cmp     x19, #64
    b.hs    .Lfz_pass

    /* Zero chunks[16*32] first so padded tail is zero. */
    add     x0, sp, #80
    mov     x1, #512
    bl      SYM(mako_bytes_zero)

    /* Pick n in [0..16] via prng. */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x1, #17
    udiv    x2, x0, x1
    msub    x20, x2, x1, x0         /* x20 = n in [0..16] */

    /* Fill chunks[0..n) with PRNG bytes. */
    mov     x21, #0
.Lfz_fill:
    cmp     x21, x20
    b.hs    .Lfz_fill_done
    mov     x22, #0
.Lfz_fill_w:
    cmp     x22, #4
    b.hs    .Lfz_fill_next
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #80
    add     x1, x1, x21, lsl #5
    str     x0, [x1, x22, lsl #3]
    add     x22, x22, #1
    b       .Lfz_fill_w
.Lfz_fill_next:
    add     x21, x21, #1
    b       .Lfz_fill
.Lfz_fill_done:

    /* A: one-shot merkleize(chunks, n, limit=16). */
    add     x0, sp, #1648
    add     x1, sp, #80
    mov     x2, x20
    mov     x3, #16
    bl      SYM(mako_ssz_merkleize)
    cbnz    x0, .Lfz_fail

    /* B: one-shot merkleize(padded_chunks, 16, limit=0) must equal A. */
    add     x0, sp, #1680
    add     x1, sp, #80
    mov     x2, #16
    mov     x3, #0
    bl      SYM(mako_ssz_merkleize)
    cbnz    x0, .Lfz_fail

    add     x0, sp, #1648
    add     x1, sp, #1680
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfz_fail

    /* C: streaming merkle_push(0..n-1) + merkle_finalize(n, depth=4) must equal A. */
    mov     x21, #0
.Lfz_push:
    cmp     x21, x20
    b.hs    .Lfz_push_done
    add     x0, sp, #592
    mov     x1, x21
    add     x2, sp, #80
    add     x2, x2, x21, lsl #5
    bl      SYM(mako_ssz_merkle_push)
    add     x21, x21, #1
    b       .Lfz_push
.Lfz_push_done:
    add     x0, sp, #1712
    add     x1, sp, #592
    mov     x2, x20
    mov     x3, #4
    bl      SYM(mako_ssz_merkle_finalize)
    cbnz    x0, .Lfz_fail

    add     x0, sp, #1648
    add     x1, sp, #1712
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfz_fail

    /* D: random Withdrawal -> withdrawal_root == manual 2-level hash_pair tree. */
    mov     x21, #0
.Lfz_wfill:
    cmp     x21, #6
    b.hs    .Lfz_wfill_done
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #1744
    str     x0, [x1, x21, lsl #3]
    add     x21, x21, #1
    b       .Lfz_wfill
.Lfz_wfill_done:
    add     x0, sp, #1648
    add     x1, sp, #1744
    bl      SYM(mako_ssz_withdrawal_root)

    add     x0, sp, #80
    ldr     x1, [sp, #(1744 + WITHDRAWAL_INDEX)]
    bl      SYM(mako_ssz_pack_u64)
    add     x0, sp, #112
    ldr     x1, [sp, #(1744 + WITHDRAWAL_VAL_IDX)]
    bl      SYM(mako_ssz_pack_u64)
    add     x0, sp, #144
    add     x1, sp, #(1744 + WITHDRAWAL_ADDR)
    bl      SYM(mako_ssz_pack_addr)
    add     x0, sp, #176
    ldr     x1, [sp, #(1744 + WITHDRAWAL_AMOUNT)]
    bl      SYM(mako_ssz_pack_u64)

    add     x0, sp, #1680
    add     x1, sp, #80
    add     x2, sp, #112
    bl      SYM(mako_ssz_hash_pair)
    add     x0, sp, #1712
    add     x1, sp, #144
    add     x2, sp, #176
    bl      SYM(mako_ssz_hash_pair)
    add     x0, sp, #1680
    add     x1, sp, #1680
    add     x2, sp, #1712
    bl      SYM(mako_ssz_hash_pair)

    add     x0, sp, #1648
    add     x1, sp, #1680
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfz_fail

    add     x19, x19, #1
    b       .Lfz_iter

.Lfz_pass:
    mov     x0, #0
    b       .Lfz_ret
.Lfz_fail:
    mov     x0, #1
.Lfz_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1792
    ret
FN_END mako_test_ssz_fuzz
