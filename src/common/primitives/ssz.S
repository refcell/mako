/* Ethereum Consensus/Execution SSZ Merkleization primitives (SHA-256).
 * Matches consensus-specs/ssz/simple-serialize.md: zero_hash, basic chunk packing,
 * mix_in_length, mix_in_selector, streaming O(depth) carry-chain merkleize (up to 2^32
 * chunks with zero heap allocation), and EIP-4895 Withdrawal hash_tree_root. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* void mako_ssz_hash_pair(u8 out32[32], const u8 left32[32], const u8 right32[32]).
 * Computes sha256(left32 || right32). Alias-safe for out32 == left32 or right32. */
FN_BEGIN mako_ssz_hash_pair
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                 /* out32 */
    /* buf64 at [sp,#32..#95] */
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    stp     x3, x4, [sp, #32]
    stp     x5, x6, [sp, #48]
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [sp, #64]
    stp     x5, x6, [sp, #80]

    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_sha256)

    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_ssz_hash_pair

/* i64 mako_ssz_zero_hash(u8 out32[32], u64 depth) -> MAKO_OK | MAKO_ERR_BOUNDS.
 * Computes ZERO_HASH[depth]: Z[0] = 0^32, Z[d+1] = sha256(Z[d] || Z[d]) for depth <= 64. */
FN_BEGIN mako_ssz_zero_hash
    cmp     x1, #64
    b.hi    .Lszh_oob
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                 /* out32 */
    mov     x20, x1                 /* depth */
    stp     xzr, xzr, [x19, #0]
    stp     xzr, xzr, [x19, #16]
    mov     x21, #0                 /* d = 0 */
.Lszh_loop:
    cmp     x21, x20
    b.hs    .Lszh_ok
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_ssz_hash_pair)
    add     x21, x21, #1
    b       .Lszh_loop
.Lszh_ok:
    mov     x0, #MAKO_OK
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lszh_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ssz_zero_hash

/* void mako_ssz_pack_u64(u8 out32[32], u64 val). SSZ uint64 chunk: LE u64 + 24 zero bytes. */
FN_BEGIN mako_ssz_pack_u64
    stp     x1, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    ret
FN_END mako_ssz_pack_u64

/* void mako_ssz_pack_u256(u8 out32[32], const U256 *val). SSZ uint256 chunk (LE 32B). */
FN_BEGIN mako_ssz_pack_u256
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_ssz_pack_u256

/* void mako_ssz_pack_addr(u8 out32[32], const u8 addr20[20]). Bytes20 + 12 zero bytes. */
FN_BEGIN mako_ssz_pack_addr
    ldr     w2, [x1, #0]
    ldr     w3, [x1, #4]
    ldr     w4, [x1, #8]
    ldr     w5, [x1, #12]
    ldr     w6, [x1, #16]
    str     w2, [x0, #0]
    str     w3, [x0, #4]
    str     w4, [x0, #8]
    str     w5, [x0, #12]
    str     w6, [x0, #16]
    str     wzr, [x0, #20]
    str     xzr, [x0, #24]
    ret
FN_END mako_ssz_pack_addr

/* void mako_ssz_mix_in_length(u8 out32[32], const u8 root32[32], u64 length).
 * Computes sha256(root32 || pack_u64(length)). Alias-safe for out32 == root32. */
FN_BEGIN mako_ssz_mix_in_length
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* out32 */
    mov     x20, x1                 /* root32 */
    /* len_chunk[32] at [sp,#32..#63] */
    stp     x2, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_ssz_hash_pair)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ssz_mix_in_length

/* i64 mako_ssz_mix_in_selector(u8 out32[32], const u8 root32[32], u64 sel) -> OK|INVALID.
 * SSZ Union selector mix: rejects sel > 255, else sha256(root32 || pack_u64(sel)). */
FN_BEGIN mako_ssz_mix_in_selector
    cmp     x2, #255
    b.hi    .Lsms_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_ssz_mix_in_length)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
.Lsms_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ssz_mix_in_selector

/* u64 mako_ssz_tree_depth(u64 chunk_count) -> ceil(log2(max(chunk_count, 1))) in [0, 64]. */
FN_BEGIN mako_ssz_tree_depth
    cmp     x0, #1
    b.ls    .Lstd_zero
    sub     x0, x0, #1
    clz     x1, x0
    mov     x2, #64
    sub     x0, x2, x1
    ret
.Lstd_zero:
    mov     x0, #0
    ret
FN_END mako_ssz_tree_depth

/* void mako_ssz_merkle_push(u8 stack[33*32], u64 idx, const u8 leaf32[32]).
 * Streaming binary carry-chain insert of 0-based leaf idx into 33-slot Merkle stack. */
FN_BEGIN mako_ssz_merkle_push
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                 /* stack */
    mov     x20, x1                 /* idx */
    mov     x21, #0                 /* level = 0 */
    /* cur[32] at [sp,#48..#79] */
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [sp, #48]
    stp     x5, x6, [sp, #64]
.Lsmp_loop:
    tbz     x20, #0, .Lsmp_store
    cmp     x21, #32
    b.hs    .Lsmp_store
    add     x0, sp, #48
    add     x1, x19, x21, lsl #5    /* &stack[level * 32] */
    add     x2, sp, #48
    bl      SYM(mako_ssz_hash_pair)
    lsr     x20, x20, #1
    add     x21, x21, #1
    b       .Lsmp_loop
.Lsmp_store:
    add     x3, x19, x21, lsl #5
    ldp     x4, x5, [sp, #48]
    ldp     x6, x7, [sp, #64]
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x4, x5, [x3, #0]
    stp     x6, x7, [x3, #16]
    ret
FN_END mako_ssz_merkle_push

/* i64 mako_ssz_merkle_finalize(u8 out32[32], const u8 stack[33*32], u64 count, u64 depth).
 * Finalizes streaming Merkle stack with zero-padding to 2^depth leaves (depth <= 32). */
FN_BEGIN mako_ssz_merkle_finalize
    cmp     x3, #32
    b.hi    .Lsmf_oob_leaf
    mov     x4, #1
    lsl     x4, x4, x3
    cmp     x2, x4
    b.hi    .Lsmf_oob_leaf
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* out32 */
    mov     x20, x1                 /* stack */
    mov     x21, x3                 /* depth */
    mov     x22, #0                 /* level */
    mov     x23, x2                 /* rem = count */
    mov     x24, #0                 /* have = 0 */
    cbnz    x23, .Lsmf_nonempty
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_ssz_zero_hash)
    b       .Lsmf_ret
.Lsmf_nonempty:
    /* acc[32] at [sp,#64..#95], zero[32] at [sp,#96..#127] */
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
.Lsmf_loop:
    cmp     x22, x21
    b.hs    .Lsmf_copy
    tbnz    x23, #0, .Lsmf_odd
    cbz     x24, .Lsmf_step
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_ssz_hash_pair)
    b       .Lsmf_step
.Lsmf_odd:
    add     x1, x20, x22, lsl #5
    cbnz    x24, .Lsmf_odd_have
    add     x0, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_ssz_hash_pair)
    mov     x24, #1
    b       .Lsmf_step
.Lsmf_odd_have:
    add     x0, sp, #64
    add     x2, sp, #64
    bl      SYM(mako_ssz_hash_pair)
.Lsmf_step:
    lsr     x23, x23, #1
    add     x0, sp, #96
    add     x1, sp, #96
    add     x2, sp, #96
    bl      SYM(mako_ssz_hash_pair)
    add     x22, x22, #1
    b       .Lsmf_loop
.Lsmf_copy:
    cbnz    x24, .Lsmf_from_acc
    add     x3, x20, x21, lsl #5    /* exact power-of-2: stack[depth * 32] */
    b       .Lsmf_store
.Lsmf_from_acc:
    add     x3, sp, #64
.Lsmf_store:
    mov     x8, x19
    ldp     x4, x5, [x3, #0]
    ldp     x6, x7, [x3, #16]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    stp     x4, x5, [x8, #0]
    stp     x6, x7, [x8, #16]
    mov     x0, #MAKO_OK
    ret
.Lsmf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Lsmf_oob_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ssz_merkle_finalize

/* i64 mako_ssz_merkleize(u8 out32[32], const u8 *chunks, u64 count, u64 limit) -> OK|BOUNDS.
 * Exact SSZ merkleize(chunks[0..count], limit): limit==0 uses count; supports up to 2^32. */
FN_BEGIN mako_ssz_merkleize
    cbz     x3, .Lsmz_nolim
    cmp     x2, x3
    b.hi    .Lsmz_oob_leaf
    mov     x4, x3                  /* width = limit */
    b       .Lsmz_enter
.Lsmz_nolim:
    mov     x4, x2                  /* width = count */
.Lsmz_enter:
    sub     sp, sp, #1120
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* out32 */
    mov     x20, x1                 /* chunks */
    mov     x21, x2                 /* count */
    mov     x0, x4                  /* width */
    bl      SYM(mako_ssz_tree_depth)
    cmp     x0, #32
    b.hi    .Lsmz_oob
    mov     x22, x0                 /* depth <= 32 */
    mov     x23, #0                 /* i = 0 */
    /* stack[33*32 = 1056B] at [sp,#64..#1119] */
.Lsmz_loop:
    cmp     x23, x21
    b.hs    .Lsmz_fin
    add     x0, sp, #64
    mov     x1, x23
    add     x2, x20, x23, lsl #5
    bl      SYM(mako_ssz_merkle_push)
    add     x23, x23, #1
    b       .Lsmz_loop
.Lsmz_fin:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_ssz_merkle_finalize)
    b       .Lsmz_ret
.Lsmz_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lsmz_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1120
    ret
.Lsmz_oob_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ssz_merkleize

/* void mako_ssz_withdrawal_root(u8 out32[32], const MakoWithdrawal *w).
 * Exact EIP-4895 Withdrawal.hash_tree_root():
 * H(H(pack_u64(index), pack_u64(validator_index)), H(pack_addr(address), pack_u64(amount))). */
FN_BEGIN mako_ssz_withdrawal_root
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* out32 */
    mov     x20, x1                 /* w */
    /* [sp,#32..#63]=c0, [sp,#64..#95]=c1, [sp,#96..#127]=c2, [sp,#128..#159]=c3,
     * [sp,#160..#191]=left_hash */
    add     x0, sp, #32
    ldr     x1, [x20, #WITHDRAWAL_INDEX]
    bl      SYM(mako_ssz_pack_u64)

    add     x0, sp, #64
    ldr     x1, [x20, #WITHDRAWAL_VAL_IDX]
    bl      SYM(mako_ssz_pack_u64)

    add     x0, sp, #96
    add     x1, x20, #WITHDRAWAL_ADDR
    bl      SYM(mako_ssz_pack_addr)

    add     x0, sp, #128
    ldr     x1, [x20, #WITHDRAWAL_AMOUNT]
    bl      SYM(mako_ssz_pack_u64)

    add     x0, sp, #160
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_ssz_hash_pair)

    add     x0, sp, #32             /* reuse c0 slot for right_hash */
    add     x1, sp, #96
    add     x2, sp, #128
    bl      SYM(mako_ssz_hash_pair)

    mov     x0, x19
    add     x1, sp, #160
    add     x2, sp, #32
    bl      SYM(mako_ssz_hash_pair)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_ssz_withdrawal_root
