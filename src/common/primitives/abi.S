/* EIP-191 / EIP-712 signing digests & strict Solidity ABI 32-byte word / dynamic bytes codecs.
 * All ABI word codecs reject non-zero dirty padding bits (Solidity >=0.8 strict ABI spec). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* EIP-191 personal_sign prefix: "\x19Ethereum Signed Message:\n" (26 bytes). */
.globl SYM(mako_eip191_prefix)
SYM(mako_eip191_prefix):
    .byte 0x19
    .ascii "Ethereum Signed Message:\n"

.p2align 3
/* keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")*/
.globl SYM(mako_eip712_domain_typehash)
SYM(mako_eip712_domain_typehash):
    .byte 0x8b, 0x73, 0xc3, 0xc6, 0x9b, 0xb8, 0xfe, 0x3d
    .byte 0x51, 0x2e, 0xcc, 0x4c, 0xf7, 0x59, 0xcc, 0x79
    .byte 0x23, 0x9f, 0x7b, 0x17, 0x9b, 0x0f, 0xfa, 0xca
    .byte 0xa9, 0xa7, 0x5d, 0x52, 0x2b, 0x39, 0x40, 0x0f

.text

/* void mako_abi_selector(u8 out4[4], const u8 *sig, u64 sig_len).
 * Computes 4-byte Solidity function selector keccak256(sig)[0..4]. */
FN_BEGIN mako_abi_selector
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                 /* out4 */
    /* hash[32] at [sp,#32..#63] */
    add     x0, sp, #32
    bl      SYM(mako_keccak256)
    ldr     w0, [sp, #32]
    str     w0, [x19, #0]
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_abi_selector

/* void mako_abi_encode_u64(u8 word[32], u64 val).
 * Writes 24 zero bytes followed by big-endian u64 at word[24..31]. */
FN_BEGIN mako_abi_encode_u64
    rev     x1, x1
    stp     xzr, xzr, [x0, #0]
    stp     xzr, x1, [x0, #16]
    ret
FN_END mako_abi_encode_u64

/* i64 mako_abi_decode_u64(u64 *out, const u8 word[32]) -> MAKO_OK | MAKO_ERR_OVERFLOW.
 * Rejects non-zero top 24 bytes (strict Solidity ABI uint64/offset/length decoding). */
FN_BEGIN mako_abi_decode_u64
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Ladu64_ovf
    rev     x5, x5
    str     x5, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Ladu64_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_abi_decode_u64

/* void mako_abi_encode_bool(u8 word[32], u64 val).
 * Writes 31 zero bytes and (val != 0 ? 1 : 0) at word[31]. */
FN_BEGIN mako_abi_encode_bool
    cmp     x1, #0
    cset    w2, ne
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    strb    w2, [x0, #31]
    ret
FN_END mako_abi_encode_bool

/* i64 mako_abi_decode_bool(u64 *out, const u8 word[32]) -> MAKO_OK | MAKO_ERR_INVALID.
 * Requires word[0..30] == 0 and word[31] <= 1 (strict Solidity ABI bool). */
FN_BEGIN mako_abi_decode_bool
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    rev     x5, x5                  /* big-endian low 64 bits */
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Ladbool_inv
    cmp     x5, #1
    b.hi    .Ladbool_inv
    str     x5, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Ladbool_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_abi_decode_bool

/* void mako_abi_encode_addr(u8 word[32], const u8 addr[20]).
 * Alias-safe: 12 zero bytes + 20-byte address right-aligned in word[12..31]. */
FN_BEGIN mako_abi_encode_addr
    ldr     w2, [x1, #0]
    ldr     w3, [x1, #4]
    ldr     w4, [x1, #8]
    ldr     w5, [x1, #12]
    ldr     w6, [x1, #16]
    str     xzr, [x0, #0]
    str     wzr, [x0, #8]
    str     w2, [x0, #12]
    str     w3, [x0, #16]
    str     w4, [x0, #20]
    str     w5, [x0, #24]
    str     w6, [x0, #28]
    ret
FN_END mako_abi_encode_addr

/* i64 mako_abi_decode_addr(u8 addr_out[20], const u8 word[32]) -> MAKO_OK | MAKO_ERR_INVALID.
 * Alias-safe strict Solidity ABI address decoder: rejects dirty top 12 bytes. */
FN_BEGIN mako_abi_decode_addr
    ldr     x2, [x1, #0]
    ldr     w3, [x1, #8]
    orr     x2, x2, x3
    cbnz    x2, .Ladaddr_inv
    ldr     w2, [x1, #12]
    ldr     w3, [x1, #16]
    ldr     w4, [x1, #20]
    ldr     w5, [x1, #24]
    ldr     w6, [x1, #28]
    str     w2, [x0, #0]
    str     w3, [x0, #4]
    str     w4, [x0, #8]
    str     w5, [x0, #12]
    str     w6, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Ladaddr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_abi_decode_addr

/* void mako_abi_encode_u256(u8 word[32], const U256 *val).
 * Alias-safe: big-endian 256-bit ABI word from LE U256 limbs. */
FN_BEGIN mako_abi_encode_u256
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    stp     x5, x4, [x0, #0]
    stp     x3, x2, [x0, #16]
    ret
FN_END mako_abi_encode_u256

/* void mako_abi_decode_u256(U256 *out, const u8 word[32]).
 * Alias-safe: LE U256 limbs from big-endian 256-bit ABI word. */
FN_BEGIN mako_abi_decode_u256
    ldp     x5, x4, [x1, #0]
    ldp     x3, x2, [x1, #16]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_abi_decode_u256

/* i64 mako_abi_decode_bytes_dyn(Slice *out, const u8 *base, u64 base_len, u64 head_off)
 * Decodes a Solidity ABI dynamic `bytes`/`string` at head offset `head_off` within
 * `base[0..base_len]`, enforcing 32-byte padded payload bounds without overflow. */
FN_BEGIN mako_abi_decode_bytes_dyn
    cmp     x3, x2
    b.hi    .Ldyn_oob_leaf
    sub     x4, x2, x3
    cmp     x4, #32
    b.lo    .Ldyn_oob_leaf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* base */
    mov     x21, x2                 /* base_len */
    /* tmp u64 at [sp,#48] */
    add     x0, sp, #48
    add     x1, x20, x3
    bl      SYM(mako_abi_decode_u64)
    cbnz    x0, .Ldyn_ret

    ldr     x22, [sp, #48]          /* data_off */
    cmp     x22, x21
    b.hi    .Ldyn_oob
    sub     x4, x21, x22
    cmp     x4, #32
    b.lo    .Ldyn_oob

    add     x0, sp, #48
    add     x1, x20, x22
    bl      SYM(mako_abi_decode_u64)
    cbnz    x0, .Ldyn_ret

    ldr     x2, [sp, #48]           /* byte_len */
    sub     x3, x21, x22
    sub     x3, x3, #32             /* rem = base_len - data_off - 32 */
    and     x4, x3, #-32            /* floor(rem / 32) * 32 */
    cmp     x2, x4
    b.hi    .Ldyn_oob

    add     x1, x20, x22
    add     x1, x1, #32
    stp     x1, x2, [x19, #SLICE_PTR]
    mov     x0, #MAKO_OK
    b       .Ldyn_ret
.Ldyn_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Ldyn_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Ldyn_oob_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_abi_decode_bytes_dyn

/* void mako_eip191_hash_message(u8 out32[32], const u8 *msg, u64 msg_len).
 * EIP-191 personal_sign: keccak256("\x19Ethereum Signed Message:\n" || dec(msg_len) || msg).
 * Zero-allocation streaming Keccak-256 (works for arbitrary message lengths). */
FN_BEGIN mako_eip191_hash_message
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out32 */
    mov     x20, x1                 /* msg */
    mov     x21, x2                 /* msg_len */
    /* dec_buf[32] at [sp,#48..#79], Keccak256Ctx(208B) at [sp,#80..#287] */

    mov     x0, x21
    add     x1, sp, #48
    bl      SYM(mako_u64_to_dec)
    mov     x22, x0                 /* dec_len in [1, 20] */

    add     x0, sp, #80
    bl      SYM(mako_keccak_init)

    add     x0, sp, #80
    ADR_PAGE(x1, SYM(mako_eip191_prefix))
    ADD_PAGEOFF(x1, SYM(mako_eip191_prefix))
    mov     x2, #26
    bl      SYM(mako_keccak_update)

    add     x0, sp, #80
    add     x1, sp, #48
    mov     x2, x22
    bl      SYM(mako_keccak_update)

    add     x0, sp, #80
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak_update)

    add     x0, sp, #80
    mov     x1, x19
    bl      SYM(mako_keccak_final)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_eip191_hash_message

/* void mako_eip712_signing_hash(u8 out32[32], const u8 domain_sep[32],
 *                               const u8 struct_hash[32]).
 * Computes EIP-712 digest: keccak256(0x19 || 0x01 || domain_sep || struct_hash). */
FN_BEGIN mako_eip712_signing_hash
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* out32 */
    mov     x20, x2                 /* struct_hash */
    /* buf[66] at [sp,#32..#97] */
    mov     w3, #0x19
    strb    w3, [sp, #32]
    mov     w3, #0x01
    strb    w3, [sp, #33]

    add     x0, sp, #34
    /* x1 = domain_sep */
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #66
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #66
    bl      SYM(mako_keccak256)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_eip712_signing_hash

/* void mako_eip712_domain_sep(u8 out32[32], const u8 name_hash[32], const u8 ver_hash[32],
 *                             u64 chain_id, const u8 verifying_contract[20]).
 * Standard 5-field EIP-712 domain separator (name, version, chainId, verifyingContract). */
FN_BEGIN mako_eip712_domain_sep
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* out32 */
    mov     x20, x1                 /* name_hash */
    mov     x21, x2                 /* ver_hash */
    mov     x22, x3                 /* chain_id */
    mov     x23, x4                 /* verifying_contract */
    /* buf[160] at [sp,#64..#223]:
     * [64..95]   typehash (32B)
     * [96..127]  name_hash (32B)
     * [128..159] ver_hash (32B)
     * [160..191] abi_u64(chain_id) (32B)
     * [192..223] abi_addr(verifying_contract) (32B) */
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_eip712_domain_typehash))
    ADD_PAGEOFF(x1, SYM(mako_eip712_domain_typehash))
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #96
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #128
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #160
    mov     x1, x22
    bl      SYM(mako_abi_encode_u64)

    add     x0, sp, #192
    mov     x1, x23
    bl      SYM(mako_abi_encode_addr)

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #160
    bl      SYM(mako_keccak256)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_eip712_domain_sep
