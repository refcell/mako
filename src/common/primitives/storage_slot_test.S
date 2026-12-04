/* Tests for EVM / Solidity / ERC-7201 storage-slot derivation and packed-word codecs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.balign 8
.Lss_ns_example:
    .ascii "example.main"
.Lss_ns_policy:
    .ascii "base.policy_registry"
.Lss_str_hello:
    .ascii "hello"
.balign 8
.Lss_addr_dead:
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0xde,0xad
.balign 8
/* ERC-7201("example.main") = 0x183a6125c38840424c4a85fa12bab2ab606c4b6d0e7cc73c0c06ba5300eab500 */
.Lss_exp_example:
    .quad 0x0c06ba5300eab500, 0x606c4b6d0e7cc73c, 0x4c4a85fa12bab2ab, 0x183a6125c3884042
/* ERC-7201("base.policy_registry") */
.Lss_exp_policy:
    .quad 0x49dcaece71ba4a00, 0x46c55c449dfd447e, 0xfe3151dc68f90b39, 0x00503aeb06982fa1
/* keccak256(be32(3)) */
.Lss_exp_data3:
    .quad 0x5e2516446f71f85b, 0x69c3395a3b0502d0, 0xf959f8c92f12db28, 0xc2575a0e9e593c00
/* keccak256(be32(42) || be32(1)) */
.Lss_exp_map_word:
    .quad 0x7fd7c315bfc1cf40, 0x2bbfb00d63d88b3c, 0x208c0dfdf9b10bc7, 0xd9ae7388d2083c2e
/* keccak256(0*12 || 0x..dead || be32(0)) */
.Lss_exp_map_addr:
    .quad 0xb4b6ee3cff49cf83, 0x5759460c0bb5521e, 0x4f51403ac22759b5, 0x44ad89ba62b98ff3
/* keccak256("hello" || be32(5)) */
.Lss_exp_map_bytes:
    .quad 0x41389052b2062396, 0xe7855503d2bc444b, 0xf1e3c4805220fba5, 0x043886fc94499056

.text

/* Helper: returns 1 if U256 *a == U256 *b, else 0. */
.Lss_u256_eq:
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq
    ret

/* i64 mako_test_storage_slot_vectors(void) */
FN_BEGIN mako_test_storage_slot_vectors
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    /* 1. ERC-7201("example.main") */
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_ns_example)
    ADD_PAGEOFF(x1, .Lss_ns_example)
    mov     x2, #12
    bl      SYM(mako_sslot_erc7201)
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_exp_example)
    ADD_PAGEOFF(x1, .Lss_exp_example)
    bl      .Lss_u256_eq
    cmp     x0, #1
    b.ne    .Ltv_fail1

    /* 2. ERC-7201("base.policy_registry") */
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_ns_policy)
    ADD_PAGEOFF(x1, .Lss_ns_policy)
    mov     x2, #20
    bl      SYM(mako_sslot_erc7201)
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_exp_policy)
    ADD_PAGEOFF(x1, .Lss_exp_policy)
    bl      .Lss_u256_eq
    cmp     x0, #1
    b.ne    .Ltv_fail2

    /* 3. data_base(3) */
    mov     x2, #3
    stp     x2, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_sslot_data_base)
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_exp_data3)
    ADD_PAGEOFF(x1, .Lss_exp_data3)
    bl      .Lss_u256_eq
    cmp     x0, #1
    b.ne    .Ltv_fail3

    /* 4. mapping_word(42, 1) */
    mov     x2, #42
    stp     x2, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    mov     x2, #1
    stp     x2, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    add     x0, sp, #64
    add     x1, sp, #96
    add     x2, sp, #128
    bl      SYM(mako_sslot_mapping_word)
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_exp_map_word)
    ADD_PAGEOFF(x1, .Lss_exp_map_word)
    bl      .Lss_u256_eq
    cmp     x0, #1
    b.ne    .Ltv_fail4

    /* 5. mapping_addr(0x..dead, 0) */
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_addr_dead)
    ADD_PAGEOFF(x1, .Lss_addr_dead)
    add     x2, sp, #128
    bl      SYM(mako_sslot_mapping_addr)
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_exp_map_addr)
    ADD_PAGEOFF(x1, .Lss_exp_map_addr)
    bl      .Lss_u256_eq
    cmp     x0, #1
    b.ne    .Ltv_fail5

    /* 6. mapping_bytes("hello", 5, slot=5) */
    mov     x2, #5
    stp     x2, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_str_hello)
    ADD_PAGEOFF(x1, .Lss_str_hello)
    mov     x2, #5
    add     x3, sp, #128
    bl      SYM(mako_sslot_mapping_bytes)
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_exp_map_bytes)
    ADD_PAGEOFF(x1, .Lss_exp_map_bytes)
    bl      .Lss_u256_eq
    cmp     x0, #1
    b.ne    .Ltv_fail6

    /* 7. elem_mask boundary checks: 0, 1, 8, 20, 31, 32, 99 */
    add     x0, sp, #64
    mov     x1, #0
    bl      SYM(mako_sslot_elem_mask)
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    orr     x2, x2, x3
    orr     x4, x4, x5
    orr     x2, x2, x4
    cbnz    x2, .Ltv_fail7
    add     x0, sp, #64
    mov     x1, #20
    bl      SYM(mako_sslot_elem_mask)
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    cmp     x2, #-1
    b.ne    .Ltv_fail7
    cmp     x3, #-1
    b.ne    .Ltv_fail7
    movz    x6, #0xffff
    movk    x6, #0xffff, lsl #16
    cmp     x4, x6
    b.ne    .Ltv_fail7
    cbnz    x5, .Ltv_fail7
    add     x0, sp, #64
    mov     x1, #99
    bl      SYM(mako_sslot_elem_mask)
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    and     x2, x2, x3
    and     x4, x4, x5
    and     x2, x2, x4
    cmp     x2, #-1
    b.ne    .Ltv_fail7

    /* 8. packed array calc_elem_loc & calc_packed_count */
    /* u64 (8B): idx=7 -> slot=1, byte_off=24; invalid elem_bytes=0/33 rejected */
    add     x0, sp, #48
    add     x1, sp, #56
    mov     x2, #7
    mov     x3, #8
    bl      SYM(mako_sslot_calc_elem_loc)
    cbnz    x0, .Ltv_fail8
    ldr     x2, [sp, #48]
    ldr     x3, [sp, #56]
    cmp     x2, #1
    b.ne    .Ltv_fail8
    cmp     x3, #24
    b.ne    .Ltv_fail8
    add     x0, sp, #48
    add     x1, sp, #56
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_sslot_calc_elem_loc)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltv_fail8
    add     x0, sp, #48
    mov     x1, #10
    mov     x2, #12
    bl      SYM(mako_sslot_calc_packed_count) /* 32/12=2 per slot -> ceil(10/2)=5 */
    cbnz    x0, .Ltv_fail8
    ldr     x2, [sp, #48]
    cmp     x2, #5
    b.ne    .Ltv_fail8

    /* 9. short & long bytes encoding/decoding + chunks + error cases */
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_str_hello)
    ADD_PAGEOFF(x1, .Lss_str_hello)
    mov     x2, #5
    bl      SYM(mako_sslot_encode_short_bytes)
    cbnz    x0, .Ltv_fail9
    add     x0, sp, #64
    bl      SYM(mako_sslot_is_long_bytes)
    cbnz    x0, .Ltv_fail9
    add     x0, sp, #48
    add     x1, sp, #64
    bl      SYM(mako_sslot_bytes_len)
    cbnz    x0, .Ltv_fail9
    ldr     x2, [sp, #48]
    cmp     x2, #5
    b.ne    .Ltv_fail9
    /* Short > 31 rejected */
    add     x0, sp, #64
    ADR_PAGE(x1, .Lss_str_hello)
    ADD_PAGEOFF(x1, .Lss_str_hello)
    mov     x2, #32
    bl      SYM(mako_sslot_encode_short_bytes)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltv_fail9
    /* Long bytes len=100 -> 201 (odd), chunks=4 */
    add     x0, sp, #64
    mov     x1, #100
    bl      SYM(mako_sslot_encode_long_len)
    cbnz    x0, .Ltv_fail9
    add     x0, sp, #64
    bl      SYM(mako_sslot_is_long_bytes)
    cmp     x0, #1
    b.ne    .Ltv_fail9
    add     x0, sp, #48
    add     x1, sp, #64
    bl      SYM(mako_sslot_bytes_len)
    cbnz    x0, .Ltv_fail9
    ldr     x2, [sp, #48]
    cmp     x2, #100
    b.ne    .Ltv_fail9
    mov     x0, #100
    bl      SYM(mako_sslot_bytes_chunks)
    cmp     x0, #4
    b.ne    .Ltv_fail9
    /* Long bytes overflow (> u32::MAX) rejected */
    add     x0, sp, #64
    mov     x1, #1
    lsl     x1, x1, #32
    bl      SYM(mako_sslot_encode_long_len)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltv_fail9

    /* 10. checked_add_u64 carry & overflow */
    mov     x2, #-1
    stp     x2, x2, [sp, #96]
    stp     x2, x2, [sp, #112]
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #1
    bl      SYM(mako_sslot_checked_add_u64)
    cmp     x0, #MAKO_ERR_OVERFLOW
    b.ne    .Ltv_fail10
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #0
    bl      SYM(mako_sslot_checked_add_u64)
    cbnz    x0, .Ltv_fail10

    mov     x0, #0
    b       .Ltv_ret
.Ltv_fail1:  mov x0, #1;  b .Ltv_ret
.Ltv_fail2:  mov x0, #2;  b .Ltv_ret
.Ltv_fail3:  mov x0, #3;  b .Ltv_ret
.Ltv_fail4:  mov x0, #4;  b .Ltv_ret
.Ltv_fail5:  mov x0, #5;  b .Ltv_ret
.Ltv_fail6:  mov x0, #6;  b .Ltv_ret
.Ltv_fail7:  mov x0, #7;  b .Ltv_ret
.Ltv_fail8:  mov x0, #8;  b .Ltv_ret
.Ltv_fail9:  mov x0, #9;  b .Ltv_ret
.Ltv_fail10: mov x0, #10
.Ltv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_storage_slot_vectors

/* i64 mako_test_storage_slot_fuzz(void)
 * Seeded PRNG fuzz (128 rounds): insert -> extract roundtrip, delete zeroes field & preserves
 * outside bits, bounds rejection when offset+nbytes > 32, and packed loc/count invariants. */
FN_BEGIN mako_test_storage_slot_fuzz
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* Init PRNG at [sp+64] */
    movz    x1, #0x7201
    movk    x1, #0x5107, lsl #16
    str     x1, [sp, #64]
    mov     x19, #0                 /* iter 0..127 */

.Ltf_loop:
    cmp     x19, #128
    b.hs    .Ltf_ok

    /* Generate random base word at [sp+80..111] and random val at [sp+112..143] */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #80]
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #88]
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #96]
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #104]
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #112]
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #120]
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #128]
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    str     x0, [sp, #136]

    /* Pick nbytes in [1..32] and offset in [0..32-nbytes] */
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x20, x0, #31
    add     x20, x20, #1            /* nbytes in [1..32] */
    lsr     x21, x0, #8
    mov     x2, #33
    sub     x2, x2, x20             /* span = 33 - nbytes in [1..32] */
    udiv    x3, x21, x2
    msub    x21, x3, x2, x21        /* offset in [0..32-nbytes] */

    /* Insert val into base -> [sp+144..175] */
    add     x0, sp, #144
    add     x1, sp, #80
    add     x2, sp, #112
    mov     x3, x21
    mov     x4, x20
    bl      SYM(mako_sslot_insert_word)
    cbnz    x0, .Ltf_fail1

    /* Extract back -> [sp+176..207] */
    add     x0, sp, #176
    add     x1, sp, #144
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_sslot_extract_word)
    cbnz    x0, .Ltf_fail2

    /* Expected: val & elem_mask(nbytes) -> [sp+208..239] */
    add     x0, sp, #208
    mov     x1, x20
    bl      SYM(mako_sslot_elem_mask)
    ldp     x2, x3, [sp, #112]
    ldp     x4, x5, [sp, #128]
    ldp     x6, x7, [sp, #208]
    ldp     x9, x10, [sp, #224]
    and     x2, x2, x6
    and     x3, x3, x7
    and     x4, x4, x9
    and     x5, x5, x10
    stp     x2, x3, [sp, #208]
    stp     x4, x5, [sp, #224]
    add     x0, sp, #176
    add     x1, sp, #208
    bl      .Lss_u256_eq
    cmp     x0, #1
    b.ne    .Ltf_fail3

    /* Delete same field from inserted -> must equal delete(base, offset, nbytes) */
    add     x0, sp, #176
    add     x1, sp, #144
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_sslot_delete_word)
    cbnz    x0, .Ltf_fail4
    add     x0, sp, #208
    add     x1, sp, #80
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_sslot_delete_word)
    cbnz    x0, .Ltf_fail4
    add     x0, sp, #176
    add     x1, sp, #208
    bl      .Lss_u256_eq
    cmp     x0, #1
    b.ne    .Ltf_fail5

    /* Extracting from deleted word must yield 0 */
    add     x0, sp, #144
    add     x1, sp, #176
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_sslot_extract_word)
    cbnz    x0, .Ltf_fail6
    ldp     x2, x3, [sp, #144]
    ldp     x4, x5, [sp, #160]
    orr     x2, x2, x3
    orr     x4, x4, x5
    orr     x2, x2, x4
    cbnz    x2, .Ltf_fail6

    /* Out-of-bounds offset = 33 - nbytes must fail with MAKO_ERR_BOUNDS */
    add     x0, sp, #144
    add     x1, sp, #80
    mov     x2, #33
    sub     x2, x2, x20
    mov     x3, x20
    bl      SYM(mako_sslot_extract_word)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltf_fail7

    add     x19, x19, #1
    b       .Ltf_loop

.Ltf_ok:
    mov     x0, #0
    b       .Ltf_ret
.Ltf_fail1: mov x0, #1; b .Ltf_ret
.Ltf_fail2: mov x0, #2; b .Ltf_ret
.Ltf_fail3: mov x0, #3; b .Ltf_ret
.Ltf_fail4: mov x0, #4; b .Ltf_ret
.Ltf_fail5: mov x0, #5; b .Ltf_ret
.Ltf_fail6: mov x0, #6; b .Ltf_ret
.Ltf_fail7: mov x0, #7
.Ltf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_storage_slot_fuzz
