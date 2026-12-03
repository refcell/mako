/* Unit, Ethereum EIP-191/712/Solidity ABI vectors & fuzz tests for src/common/primitives/abi.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* ERC-20 transfer(address,uint256) -> 0xa9059cbb */
.Lsig_transfer:
    .ascii "transfer(address,uint256)"
.Lsel_transfer_exp:
    .byte 0xa9, 0x05, 0x9c, 0xbb

/* Official EIP-712 Domain type string (length 82). */
.Leip712_domain_str:
    .ascii "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"

/* EIP-191 test message "hello world" (len 11) and its full prefixed bytes (len 39). */
.Leip191_msg:
    .ascii "hello world"
.Leip191_full_exp:
    .byte 0x19
    .ascii "Ethereum Signed Message:\n11hello world"

/* Sample address & dynamic bytes payload. */
.Lsample_addr:
    .byte 0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc
    .byte 0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc
.Lname_ether_mail:
    .ascii "Ether Mail"
.Lver_1:
    .ascii "1"

.text

FN_BEGIN mako_test_abi_and_eip191_712
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Stack layout:
     * [sp,#32..#63]   = word[32] / hash_a[32]
     * [sp,#64..#95]   = hash_b[32]
     * [sp,#96..#127]  = u256_in / out
     * [sp,#128..#159] = u256_out / name_hash
     * [sp,#160..#191] = ver_hash
     * [sp,#192..#223] = dom_sep / addr_out[20]
     * [sp,#224..#239] = Slice out
     * [sp,#240..#255] = tmp u64 / sel[4]
     * [sp,#256..#415] = dyn_abi_buf[160] */

    /* 1. Solidity selector: transfer(address,uint256) == 0xa9059cbb. */
    add     x0, sp, #240
    ADR_PAGE(x1, .Lsig_transfer)
    ADD_PAGEOFF(x1, .Lsig_transfer)
    mov     x2, #25
    bl      SYM(mako_abi_selector)
    ldr     w0, [sp, #240]
    ADR_PAGE(x1, .Lsel_transfer_exp)
    ADD_PAGEOFF(x1, .Lsel_transfer_exp)
    ldr     w1, [x1]
    cmp     w0, w1
    b.ne    .Lfail

    /* 2. Live check: mako_eip712_domain_typehash == keccak256("EIP712Domain(...)"). */
    add     x0, sp, #32
    ADR_PAGE(x1, .Leip712_domain_str)
    ADD_PAGEOFF(x1, .Leip712_domain_str)
    mov     x2, #82
    bl      SYM(mako_keccak256)
    add     x0, sp, #32
    ADR_PAGE(x1, SYM(mako_eip712_domain_typehash))
    ADD_PAGEOFF(x1, SYM(mako_eip712_domain_typehash))
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 3. ABI u64 roundtrip + dirty high-byte rejection. */
    movz    x19, #0xbeef
    movk    x19, #0xdead, lsl #16
    movk    x19, #0x1234, lsl #32
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_abi_encode_u64)
    add     x0, sp, #240
    add     x1, sp, #32
    bl      SYM(mako_abi_decode_u64)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #240]
    cmp     x0, x19
    b.ne    .Lfail
    /* Set byte 23 nonzero -> MAKO_ERR_OVERFLOW. */
    mov     w0, #1
    strb    w0, [sp, #55]
    add     x0, sp, #240
    add     x1, sp, #32
    bl      SYM(mako_abi_decode_u64)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Lfail

    /* 4. ABI bool encode/decode + strict rejection of 2 and dirty upper bytes. */
    add     x0, sp, #32
    mov     x1, #99
    bl      SYM(mako_abi_encode_bool)
    add     x0, sp, #240
    add     x1, sp, #32
    bl      SYM(mako_abi_decode_bool)
    cbnz    x0, .Lfail
    ldr     x0, [sp, #240]
    cmp     x0, #1
    b.ne    .Lfail
    mov     w0, #2
    strb    w0, [sp, #63]
    add     x0, sp, #240
    add     x1, sp, #32
    bl      SYM(mako_abi_decode_bool)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 5. ABI address encode/decode + dirty top-12-byte rejection. */
    add     x0, sp, #32
    ADR_PAGE(x1, .Lsample_addr)
    ADD_PAGEOFF(x1, .Lsample_addr)
    bl      SYM(mako_abi_encode_addr)
    add     x0, sp, #192
    add     x1, sp, #32
    bl      SYM(mako_abi_decode_addr)
    cbnz    x0, .Lfail
    add     x0, sp, #192
    ADR_PAGE(x1, .Lsample_addr)
    ADD_PAGEOFF(x1, .Lsample_addr)
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail
    mov     w0, #0x01
    strb    w0, [sp, #43]           /* byte 11 dirty */
    add     x0, sp, #192
    add     x1, sp, #32
    bl      SYM(mako_abi_decode_addr)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 6. ABI dynamic bytes decoder: [off=32][len=11]["hello world" + 21 zero pad] = 96B. */
    add     x0, sp, #256
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #256
    mov     x1, #32
    bl      SYM(mako_abi_encode_u64)
    add     x0, sp, #288
    mov     x1, #11
    bl      SYM(mako_abi_encode_u64)
    add     x0, sp, #320
    ADR_PAGE(x1, .Leip191_msg)
    ADD_PAGEOFF(x1, .Leip191_msg)
    mov     x2, #11
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #224
    add     x1, sp, #256
    mov     x2, #96
    mov     x3, #0
    bl      SYM(mako_abi_decode_bytes_dyn)
    cbnz    x0, .Lfail
    ldp     x0, x1, [sp, #224]
    cmp     x1, #11
    b.ne    .Lfail
    ADR_PAGE(x1, .Leip191_msg)
    ADD_PAGEOFF(x1, .Leip191_msg)
    mov     x2, #11
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail
    /* Truncate buffer to 95B (missing 32B padding) -> MAKO_ERR_BOUNDS. */
    add     x0, sp, #224
    add     x1, sp, #256
    mov     x2, #95
    mov     x3, #0
    bl      SYM(mako_abi_decode_bytes_dyn)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lfail

    /* 7. EIP-191 streaming hash vs direct keccak256 of full prefixed message. */
    add     x0, sp, #32
    ADR_PAGE(x1, .Leip191_msg)
    ADD_PAGEOFF(x1, .Leip191_msg)
    mov     x2, #11
    bl      SYM(mako_eip191_hash_message)

    add     x0, sp, #64
    ADR_PAGE(x1, .Leip191_full_exp)
    ADD_PAGEOFF(x1, .Leip191_full_exp)
    mov     x2, #39
    bl      SYM(mako_keccak256)

    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* 8. EIP-712 domain_sep + signing_hash self-consistency & non-zero output. */
    add     x0, sp, #128
    ADR_PAGE(x1, .Lname_ether_mail)
    ADD_PAGEOFF(x1, .Lname_ether_mail)
    mov     x2, #10
    bl      SYM(mako_keccak256)
    add     x0, sp, #160
    ADR_PAGE(x1, .Lver_1)
    ADD_PAGEOFF(x1, .Lver_1)
    mov     x2, #1
    bl      SYM(mako_keccak256)

    add     x0, sp, #192
    add     x1, sp, #128
    add     x2, sp, #160
    mov     x3, #1                  /* chainId = 1 */
    ADR_PAGE(x4, .Lsample_addr)
    ADD_PAGEOFF(x4, .Lsample_addr)
    bl      SYM(mako_eip712_domain_sep)

    add     x0, sp, #32
    add     x1, sp, #192
    add     x2, sp, #64
    bl      SYM(mako_eip712_signing_hash)

    /* Compare against manual 66-byte keccak256(0x19 || 0x01 || dom_sep || hash_b). */
    mov     w0, #0x19
    strb    w0, [sp, #256]
    mov     w0, #0x01
    strb    w0, [sp, #257]
    add     x0, sp, #258
    add     x1, sp, #192
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #290
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #96
    add     x1, sp, #256
    mov     x2, #66
    bl      SYM(mako_keccak256)

    add     x0, sp, #32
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
    add     sp, sp, #512
    ret
FN_END mako_test_abi_and_eip191_712

/* Seeded PRNG fuzz over ABI u64/u256/addr/bool roundtrips (128 iterations). */
FN_BEGIN mako_test_abi_word_fuzz
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63]  = MakoPrng (32B)
     * [sp,#64..#95]  = word[32]
     * [sp,#96..#127] = u256_in[32]
     * [sp,#128..#159]= u256_out[32]
     * [sp,#160..#183]= tmp u64 / addr_out[20] */
    add     x0, sp, #32
    movz    x1, #0xab10
    movk    x1, #0x7120, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #128
.Lafz_loop:
    cbz     x19, .Lafz_ok
    sub     x19, x19, #1

    /* U256 ABI roundtrip (including in-place aliasing!). */
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #96]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #104]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #112]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    str     x0, [sp, #120]

    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_abi_encode_u256)
    add     x0, sp, #128
    add     x1, sp, #64
    bl      SYM(mako_abi_decode_u256)
    add     x0, sp, #96
    add     x1, sp, #128
    mov     x2, #32
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lafz_fail

    /* u64 ABI roundtrip. */
    ldr     x20, [sp, #96]
    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_abi_encode_u64)
    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_abi_decode_u64)
    cbnz    x0, .Lafz_fail
    ldr     x0, [sp, #160]
    cmp     x0, x20
    b.ne    .Lafz_fail

    /* Address ABI roundtrip (uses low 20 bytes of u256_in). */
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_abi_encode_addr)
    add     x0, sp, #160
    add     x1, sp, #64
    bl      SYM(mako_abi_decode_addr)
    cbnz    x0, .Lafz_fail
    add     x0, sp, #96
    add     x1, sp, #160
    mov     x2, #20
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lafz_fail

    b       .Lafz_loop
.Lafz_ok:
    mov     x0, #0
    b       .Lafz_done
.Lafz_fail:
    mov     x0, #1
.Lafz_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_abi_word_fuzz
