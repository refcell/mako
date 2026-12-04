/* EVM / Solidity / ERC-7201 storage-slot derivation and packed-word codecs (AArch64).
 * Matches base/base crates/common/precompile-storage (packing, bytes_like, mapping, vec)
 * and EIP/ERC-7201 namespaced storage layout. Pure assembly, zero heap allocation. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* void mako_sslot_elem_mask(U256 *dst, u64 byte_count)
 * Branchless bitmask for a packed field of `byte_count` bytes:
 *   byte_count >= 32 -> U256::MAX
 *   0 <= byte_count < 32 -> (1 << (byte_count * 8)) - 1. */
FN_BEGIN mako_sslot_elem_mask
    mov     x2, #32
    cmp     x1, #32
    csel    x2, x2, x1, hs          /* x2 = min(byte_count, 32) */
    mov     x8, #-1                 /* all ones */
    mov     x9, #1
    /* Limb 0: bytes [0..8) */
    lsl     x10, x2, #3
    lsl     x11, x9, x10
    sub     x11, x11, #1
    cmp     x2, #8
    csel    x3, x8, x11, hs
    cmp     x2, #0
    csel    x3, xzr, x3, eq
    /* Limb 1: bytes [8..16) */
    sub     x10, x2, #8
    lsl     x11, x10, #3
    lsl     x12, x9, x11
    sub     x12, x12, #1
    cmp     x2, #16
    csel    x4, x8, x12, hs
    cmp     x2, #8
    csel    x4, xzr, x4, ls
    /* Limb 2: bytes [16..24) */
    sub     x10, x2, #16
    lsl     x11, x10, #3
    lsl     x12, x9, x11
    sub     x12, x12, #1
    cmp     x2, #24
    csel    x5, x8, x12, hs
    cmp     x2, #16
    csel    x5, xzr, x5, ls
    /* Limb 3: bytes [24..32) */
    sub     x10, x2, #24
    lsl     x11, x10, #3
    lsl     x12, x9, x11
    sub     x12, x12, #1
    cmp     x2, #32
    csel    x6, x8, x12, hs
    cmp     x2, #24
    csel    x6, xzr, x6, ls
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_sslot_elem_mask

/* i64 mako_sslot_extract_word(U256 *out, const U256 *slot_val, u64 offset, u64 nbytes)
 * Extracts `nbytes` starting at LSB byte `offset` from a 32-byte storage word:
 *   (slot_val >> (offset * 8)) & elem_mask(nbytes).
 * Rejects offset + nbytes > 32 with MAKO_ERR_BOUNDS. Alias-safe (out == slot_val). */
FN_BEGIN mako_sslot_extract_word
    cmp     x2, #32
    b.hi    .Lsse_bounds
    mov     x4, #32
    sub     x4, x4, x2
    cmp     x3, x4
    b.hi    .Lsse_bounds
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x3                 /* nbytes */
    lsl     x21, x2, #3             /* shift_bits = offset * 8 */
    add     x0, sp, #48
    mov     x2, x21
    bl      SYM(mako_u256_shr)      /* [sp+48] = slot_val >> shift_bits */
    add     x0, sp, #80
    mov     x1, x20
    bl      SYM(mako_sslot_elem_mask) /* [sp+80] = elem_mask(nbytes) */
    ldp     x2, x3, [sp, #48]
    ldp     x4, x5, [sp, #64]
    ldp     x6, x7, [sp, #80]
    ldp     x9, x10, [sp, #96]
    and     x2, x2, x6
    and     x3, x3, x7
    and     x4, x4, x9
    and     x5, x5, x10
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x21, x22, [sp, #32]
    ldp     x29, x30, [sp], #112
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lsse_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sslot_extract_word

/* i64 mako_sslot_delete_word(U256 *out, const U256 *current, u64 offset, u64 nbytes)
 * Zeroes `nbytes` starting at LSB byte `offset` in a storage word:
 *   current & ~(elem_mask(nbytes) << (offset * 8)).
 * Rejects offset + nbytes > 32 with MAKO_ERR_BOUNDS. Alias-safe. */
FN_BEGIN mako_sslot_delete_word
    cmp     x2, #32
    b.hi    .Lssd_bounds
    mov     x4, #32
    sub     x4, x4, x2
    cmp     x3, x4
    b.hi    .Lssd_bounds
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* current */
    lsl     x21, x2, #3             /* shift_bits = offset * 8 */
    add     x0, sp, #48
    mov     x1, x3
    bl      SYM(mako_sslot_elem_mask) /* [sp+48] = mask */
    add     x0, sp, #80
    add     x1, sp, #48
    mov     x2, x21
    bl      SYM(mako_u256_shl)      /* [sp+80] = shifted_mask */
    ldp     x2, x3, [x20, #U256_W0]
    ldp     x4, x5, [x20, #U256_W2]
    ldp     x6, x7, [sp, #80]
    ldp     x9, x10, [sp, #96]
    bic     x2, x2, x6
    bic     x3, x3, x7
    bic     x4, x4, x9
    bic     x5, x5, x10
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x21, x22, [sp, #32]
    ldp     x29, x30, [sp], #112
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lssd_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sslot_delete_word

/* i64 mako_sslot_insert_word(U256 *out, const U256 *current, const U256 *val,
 *                            u64 offset, u64 nbytes)
 * Inserts the low `nbytes` of `val` at LSB byte `offset` of `current`:
 *   (current & ~(mask << (offset * 8))) | ((val & mask) << (offset * 8)).
 * Rejects offset + nbytes > 32 with MAKO_ERR_BOUNDS. Alias-safe. */
FN_BEGIN mako_sslot_insert_word
    cmp     x3, #32
    b.hi    .Lssi_bounds
    mov     x5, #32
    sub     x5, x5, x3
    cmp     x4, x5
    b.hi    .Lssi_bounds
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* current */
    mov     x21, x2                 /* val */
    lsl     x22, x3, #3             /* shift_bits = offset * 8 */
    add     x0, sp, #48
    mov     x1, x4
    bl      SYM(mako_sslot_elem_mask) /* [sp+48] = mask */
    ldp     x2, x3, [x21, #U256_W0]
    ldp     x4, x5, [x21, #U256_W2]
    ldp     x6, x7, [sp, #48]
    ldp     x9, x10, [sp, #64]
    and     x2, x2, x6
    and     x3, x3, x7
    and     x4, x4, x9
    and     x5, x5, x10
    stp     x2, x3, [sp, #80]
    stp     x4, x5, [sp, #96]       /* [sp+80] = val & mask */
    add     x0, sp, #80
    add     x1, sp, #80
    mov     x2, x22
    bl      SYM(mako_u256_shl)      /* [sp+80] = positioned */
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x22
    bl      SYM(mako_u256_shl)      /* [sp+48] = shifted_mask */
    ldp     x2, x3, [x20, #U256_W0]
    ldp     x4, x5, [x20, #U256_W2]
    ldp     x6, x7, [sp, #48]
    ldp     x9, x10, [sp, #64]
    bic     x2, x2, x6
    bic     x3, x3, x7
    bic     x4, x4, x9
    bic     x5, x5, x10
    ldp     x6, x7, [sp, #80]
    ldp     x9, x10, [sp, #96]
    orr     x2, x2, x6
    orr     x3, x3, x7
    orr     x4, x4, x9
    orr     x5, x5, x10
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x21, x22, [sp, #32]
    ldp     x29, x30, [sp], #112
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lssi_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sslot_insert_word

/* i64 mako_sslot_calc_elem_loc(u64 *out_slot_off, u64 *out_byte_off, u64 idx, u64 elem_bytes)
 * Solidity packed-array location for index `idx` with element width `elem_bytes` in [1..32]:
 *   elems_per_slot = 32 / elem_bytes
 *   *out_slot_off = idx / elems_per_slot
 *   *out_byte_off = (idx % elems_per_slot) * elem_bytes  (always <= 32 - elem_bytes). */
FN_BEGIN mako_sslot_calc_elem_loc
    cbz     x3, .Lssloc_inv
    cmp     x3, #32
    b.hi    .Lssloc_inv
    mov     x4, #32
    udiv    x5, x4, x3              /* elems_per_slot in [1..32] */
    udiv    x6, x2, x5              /* slot_off = idx / elems_per_slot */
    msub    x7, x6, x5, x2          /* rem = idx - slot_off * elems_per_slot */
    mul     x7, x7, x3              /* byte_off = rem * elem_bytes */
    str     x6, [x0]
    str     x7, [x1]
    mov     x0, #MAKO_OK
    ret
.Lssloc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sslot_calc_elem_loc

/* i64 mako_sslot_calc_packed_count(u64 *out_slots, u64 count, u64 elem_bytes)
 * Total 32-byte slots required to pack `count` elements of `elem_bytes` in [1..32]:
 *   div_ceil(count, 32 / elem_bytes), overflow-free for all u64 `count`. */
FN_BEGIN mako_sslot_calc_packed_count
    cbz     x2, .Lsscnt_inv
    cmp     x2, #32
    b.hi    .Lsscnt_inv
    cbz     x1, .Lsscnt_zero
    mov     x3, #32
    udiv    x4, x3, x2              /* elems_per_slot in [1..32] */
    sub     x5, x1, #1
    udiv    x5, x5, x4
    add     x5, x5, #1
    str     x5, [x0]
    mov     x0, #MAKO_OK
    ret
.Lsscnt_zero:
    str     xzr, [x0]
    mov     x0, #MAKO_OK
    ret
.Lsscnt_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sslot_calc_packed_count

/* u64 mako_sslot_is_long_bytes(const U256 *slot_val) -> 1 if bit 0 set (long), else 0 (short). */
FN_BEGIN mako_sslot_is_long_bytes
    ldr     x0, [x0, #U256_W0]
    and     x0, x0, #1
    ret
FN_END mako_sslot_is_long_bytes

/* i64 mako_sslot_bytes_len(u64 *out_len, const U256 *slot_val)
 * Decodes byte length of a Solidity bytes/string base storage slot:
 *   short (bit 0 == 0): (low_byte >> 1), must be <= 31 else MAKO_ERR_INVALID.
 *   long  (bit 0 == 1): (slot_val - 1) >> 1, must fit in u32 else MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_sslot_bytes_len
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    tbnz    x2, #0, .Lssbl_long
    and     x6, x2, #0xff
    lsr     x6, x6, #1
    cmp     x6, #31
    b.hi    .Lssbl_inv
    str     x6, [x0]
    mov     x0, #MAKO_OK
    ret
.Lssbl_long:
    orr     x6, x3, x4
    orr     x6, x6, x5
    cbnz    x6, .Lssbl_ovf
    lsr     x7, x2, #1
    lsr     x6, x7, #32
    cbnz    x6, .Lssbl_ovf
    str     x7, [x0]
    mov     x0, #MAKO_OK
    ret
.Lssbl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lssbl_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_sslot_bytes_len

/* u64 mako_sslot_bytes_chunks(u64 byte_len) -> ceil(byte_len / 32), overflow-free for all u64. */
FN_BEGIN mako_sslot_bytes_chunks
    cbz     x0, .Lssbc_zero
    sub     x0, x0, #1
    lsr     x0, x0, #5
    add     x0, x0, #1
.Lssbc_zero:
    ret
FN_END mako_sslot_bytes_chunks

/* i64 mako_sslot_encode_short_bytes(U256 *out, const u8 *data, u64 len)
 * Encodes a short Solidity bytes/string (len <= 31) into a single U256 storage slot:
 *   big-endian bytes [0..len) = data[0..len), [len..31) = 0, [31] = len * 2.
 * Rejects len > 31 with MAKO_ERR_BOUNDS. */
FN_BEGIN mako_sslot_encode_short_bytes
    cmp     x2, #31
    b.hi    .Lsses_bounds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* out */
    mov     x20, x2                 /* len */
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    add     x0, sp, #32
    bl      SYM(mako_bytes_copy)    /* buf[0..len) = data[0..len) */
    lsl     x3, x20, #1
    strb    w3, [sp, #63]           /* buf[31] = len * 2 */
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x5, x4, [x0, #U256_W0]
    stp     x3, x2, [x0, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lsses_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sslot_encode_short_bytes

/* i64 mako_sslot_encode_long_len(U256 *out, u64 byte_len)
 * Encodes a long Solidity bytes/string base slot: U256::from(byte_len * 2 + 1).
 * Rejects byte_len > u32::MAX with MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_sslot_encode_long_len
    lsr     x2, x1, #32
    cbnz    x2, .Lssel_ovf
    lsl     x2, x1, #1
    orr     x2, x2, #1
    stp     x2, xzr, [x0, #U256_W0]
    stp     xzr, xzr, [x0, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lssel_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_sslot_encode_long_len

/* i64 mako_sslot_checked_add_u64(U256 *out, const U256 *base_slot, u64 offset)
 * Checked 256-bit slot addition `base_slot + offset`. Returns MAKO_ERR_OVERFLOW on carry.
 * Alias-safe (out == base_slot). */
FN_BEGIN mako_sslot_checked_add_u64
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    adds    x3, x3, x2
    adcs    x4, x4, xzr
    adcs    x5, x5, xzr
    adcs    x6, x6, xzr
    b.cs    .Lssca_ovf
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    mov     x0, #MAKO_OK
    ret
.Lssca_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_sslot_checked_add_u64

/* void mako_sslot_data_base(U256 *out, const U256 *base_slot)
 * Solidity dynamic-array / long-bytes data start slot: keccak256(be32(base_slot)).
 * Alias-safe (out == base_slot). */
FN_BEGIN mako_sslot_data_base
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    stp     x5, x4, [sp, #32]
    stp     x3, x2, [sp, #48]
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #32
    bl      SYM(mako_keccak256)
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x5, x4, [x0, #U256_W0]
    stp     x3, x2, [x0, #U256_W2]
    ret
FN_END mako_sslot_data_base

/* void mako_sslot_mapping_word(U256 *out, const U256 *key, const U256 *base_slot)
 * Solidity mapping(uint256|bytes32 => V) slot: keccak256(be32(key) || be32(base_slot)).
 * Alias-safe. */
FN_BEGIN mako_sslot_mapping_word
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    stp     x6, x5, [sp, #32]
    stp     x4, x3, [sp, #48]
    ldp     x3, x4, [x2, #U256_W0]
    ldp     x5, x6, [x2, #U256_W2]
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    stp     x6, x5, [sp, #64]
    stp     x4, x3, [sp, #80]
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x2, x3, [sp, #96]
    ldp     x4, x5, [sp, #112]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #128
    stp     x5, x4, [x0, #U256_W0]
    stp     x3, x2, [x0, #U256_W2]
    ret
FN_END mako_sslot_mapping_word

/* void mako_sslot_mapping_addr(U256 *out, const u8 addr[20], const U256 *base_slot)
 * Solidity mapping(address => V) slot: keccak256(0x00*12 || addr[20] || be32(base_slot)).
 * Alias-safe. */
FN_BEGIN mako_sslot_mapping_addr
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    str     xzr, [sp, #32]
    str     wzr, [sp, #40]
    ldr     w3, [x1, #0]
    ldr     w4, [x1, #4]
    ldr     w5, [x1, #8]
    ldr     w6, [x1, #12]
    ldr     w7, [x1, #16]
    str     w3, [sp, #44]
    str     w4, [sp, #48]
    str     w5, [sp, #52]
    str     w6, [sp, #56]
    str     w7, [sp, #60]
    ldp     x3, x4, [x2, #U256_W0]
    ldp     x5, x6, [x2, #U256_W2]
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    stp     x6, x5, [sp, #64]
    stp     x4, x3, [sp, #80]
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x2, x3, [sp, #96]
    ldp     x4, x5, [sp, #112]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #128
    stp     x5, x4, [x0, #U256_W0]
    stp     x3, x2, [x0, #U256_W2]
    ret
FN_END mako_sslot_mapping_addr

/* void mako_sslot_mapping_bytes(U256 *out, const u8 *key, u64 key_len, const U256 *base_slot)
 * Solidity mapping(bytes|string => V) packed slot: keccak256(key[0..key_len] || be32(base_slot)).
 * Streaming Keccak-256 (zero heap allocation, supports arbitrary key lengths). Alias-safe. */
FN_BEGIN mako_sslot_mapping_bytes
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* key */
    mov     x21, x2                 /* key_len */
    ldp     x4, x5, [x3, #U256_W0]
    ldp     x6, x7, [x3, #U256_W2]
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    rev     x7, x7
    stp     x7, x6, [sp, #256]      /* be_slot[0..16) */
    stp     x5, x4, [sp, #272]      /* be_slot[16..32) */
    add     x0, sp, #48             /* KeccakCtx (208B at [sp+48..256)) */
    bl      SYM(mako_keccak_init)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak_update)
    add     x0, sp, #48
    add     x1, sp, #256
    mov     x2, #32
    bl      SYM(mako_keccak_update)
    add     x0, sp, #48             /* ctx */
    add     x1, sp, #288            /* digest[32] at [sp+288..320) */
    bl      SYM(mako_keccak_final)
    ldp     x2, x3, [sp, #288]
    ldp     x4, x5, [sp, #304]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x21, xzr, [sp, #32]
    ldp     x29, x30, [sp], #320
    stp     x5, x4, [x0, #U256_W0]
    stp     x3, x2, [x0, #U256_W2]
    ret
FN_END mako_sslot_mapping_bytes

/* void mako_sslot_erc7201(U256 *out, const u8 *ns_id, u64 ns_len)
 * ERC-7201 Namespaced Storage Layout root slot:
 *   keccak256(abi.encode(uint256(keccak256(ns_id)) - 1)) & ~bytes32(uint256(0xff)). */
FN_BEGIN mako_sslot_erc7201
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0                 /* out */
    add     x0, sp, #32             /* buf1 = keccak256(ns_id) */
    bl      SYM(mako_keccak256)
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5                  /* LE U256: (x5=w0, x4=w1, x3=w2, x2=w3) */
    subs    x5, x5, #1
    sbcs    x4, x4, xzr
    sbcs    x3, x3, xzr
    sbc     x2, x2, xzr             /* (uint256(h1) - 1) mod 2^256 */
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    stp     x2, x3, [sp, #32]       /* be32(u256(h1) - 1) */
    stp     x4, x5, [sp, #48]
    add     x0, sp, #64             /* buf2 = keccak256(buf1) */
    add     x1, sp, #32
    mov     x2, #32
    bl      SYM(mako_keccak256)
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    and     x5, x5, #0xffffffffffffff00 /* clear low byte (& ~0xff) */
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x5, x4, [x0, #U256_W0]
    stp     x3, x2, [x0, #U256_W2]
    ret
FN_END mako_sslot_erc7201
