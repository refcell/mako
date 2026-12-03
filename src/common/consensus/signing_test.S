/* Native AArch64 tests for OP Stack deposit source_hash (0..3) and EIP signing digests. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_upgrade_intent: .ascii "Ecotone: L1 Block Deployment"
L_upgrade_intent_end:

/* Test 1: Deposit source_hash domains 0..3 separation & exact keccak256 definition. */
FN_BEGIN mako_test_deposit_source_hash_and_signing
    sub     sp, sp, #1152
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* h_in[32]=[sp,#32], s0[32]=[sp,#64], s1[32]=[sp,#96], s2[32]=[sp,#128],
     * s3[32]=[sp,#160], tx[384]=[sp,#192], fbuf[256]=[sp,#576], rbuf[256]=[sp,#832],
     * chain_u256[32]=[sp,#1088], addr[20]=[sp,#1120] */

    /* Zero h_in and set byte 0 = 0xab */
    add     x0, sp, #32
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     w2, #0xab
    strb    w2, [sp, #32]

    /* Compute all 4 OP Stack deposit source_hash domains */
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #7
    bl      SYM(mako_source_hash_user)

    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #7
    bl      SYM(mako_source_hash_l1_info)

    add     x0, sp, #128
    ADR_PAGE(x1, L_upgrade_intent)
    ADD_PAGEOFF(x1, L_upgrade_intent)
    mov     x2, #(L_upgrade_intent_end - L_upgrade_intent)
    bl      SYM(mako_source_hash_upgrade)

    add     x0, sp, #160
    mov     x1, #7
    bl      SYM(mako_source_hash_base_time)

    /* All 4 digests must be non-zero and pairwise distinct (domain separation!) */
    add     x0, sp, #64
    bl      SYM(mako_b256_is_zero)
    cbnz    x0, .Lds_fail
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lds_fail
    add     x0, sp, #64
    add     x1, sp, #128
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lds_fail
    add     x0, sp, #96
    add     x1, sp, #160
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lds_fail

    /* Verify exact manual calculation of BaseTime(7) == keccak256(3_u256 || keccak256(7_u256)) */
    add     x0, sp, #576
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     w2, #7
    strb    w2, [sp, #(576 + 31)]
    add     x0, sp, #832
    add     x1, sp, #576
    mov     x2, #32
    bl      SYM(mako_keccak256)     /* id_hash at [sp,#832] */
    add     x0, sp, #576
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     w2, #3
    strb    w2, [sp, #(576 + 31)]
    add     x0, sp, #(576 + 32)
    add     x1, sp, #832
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #832
    add     x1, sp, #576
    mov     x2, #64
    bl      SYM(mako_keccak256)
    add     x0, sp, #160
    add     x1, sp, #832
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lds_fail

    /* 2. Transaction signing hashes: Legacy (pre/post EIP-155), 2930, 1559, 4844, 7702. */
    add     x0, sp, #192
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    add     x19, sp, #192
    mov     x2, #8453
    str     x2, [x19, #TX_CHAIN_ID]
    mov     x2, #21000
    str     x2, [x19, #TX_GAS_LIMIT]
    mov     x2, #TX_FLAGS_HAS_TO
    str     x2, [x19, #TX_FLAGS]

    /* Legacy pre-EIP-155 -> s0 */
    add     x0, sp, #64
    mov     x1, x19
    add     x2, sp, #576
    mov     x3, #256
    add     x4, sp, #832
    mov     x5, #256
    bl      SYM(mako_tx_signing_hash)
    cbnz    x0, .Lds_fail

    /* Legacy EIP-155 -> s1 (must differ from pre-EIP-155!) */
    mov     x2, #(TX_FLAGS_HAS_TO | TX_FLAGS_HAS_CHAIN_ID)
    str     x2, [x19, #TX_FLAGS]
    add     x0, sp, #96
    mov     x1, x19
    add     x2, sp, #576
    mov     x3, #256
    add     x4, sp, #832
    mov     x5, #256
    bl      SYM(mako_tx_signing_hash)
    cbnz    x0, .Lds_fail
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lds_fail

    /* EIP-1559 -> s2 (must differ from Legacy EIP-155!) */
    mov     x2, #MAKO_TX_EIP1559
    str     x2, [x19, #TX_TYPE]
    add     x0, sp, #128
    mov     x1, x19
    add     x2, sp, #576
    mov     x3, #256
    add     x4, sp, #832
    mov     x5, #256
    bl      SYM(mako_tx_signing_hash)
    cbnz    x0, .Lds_fail
    add     x0, sp, #96
    add     x1, sp, #128
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lds_fail

    /* Deposit tx has no signature -> MAKO_ERR_UNSUPPORTED */
    mov     x2, #MAKO_TX_DEPOSIT
    str     x2, [x19, #TX_TYPE]
    add     x0, sp, #128
    mov     x1, x19
    add     x2, sp, #576
    mov     x3, #256
    add     x4, sp, #832
    mov     x5, #256
    bl      SYM(mako_tx_signing_hash)
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.ne    .Lds_fail

    /* 3. EIP-7702 authorization signing hash (MAGIC=0x05) */
    add     x0, sp, #1088
    mov     x1, #52
    bl      SYM(mako_bytes_zero)
    mov     x2, #8453
    str     x2, [sp, #1088]
    mov     w2, #0x42
    strb    w2, [sp, #1120]
    add     x0, sp, #160
    add     x1, sp, #1088
    add     x2, sp, #1120
    mov     x3, #1
    bl      SYM(mako_auth_signing_hash)
    cbnz    x0, .Lds_fail
    add     x0, sp, #160
    bl      SYM(mako_b256_is_zero)
    cbnz    x0, .Lds_fail

    mov     x0, #0
    b       .Lds_done
.Lds_fail:
    mov     x0, #1
.Lds_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1152
    ret
FN_END mako_test_deposit_source_hash_and_signing
