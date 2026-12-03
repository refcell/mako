/* EIP-2930 AccessList, EIP-4844 BlobVersionedHashes, and EIP-7702 AuthorizationTuple
 * strict canonical RLP codecs, validators, and intrinsic gas calculators.
 *
 * All functions enforce strict canonical RLP, zero trailing bytes, explicit bounds,
 * and protocol constraints (KZG version byte 0x01; EIP-7702 y_parity in {0, 1}). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

    .text

/* ============================================================================
 * 1. i64 mako_access_list_keys_count(const u8 *pay, u64 len, u64 *out_keys)
 *    Validates a raw RLP storage-keys list payload ([B256, ...]) and writes
 *    the exact count of 32-byte keys to *out_keys.
 *    Frame (96B): [0..47]=x29,x30,x19..x22, [48..63]=Slice cur, [64..95]=B256 tmp.
 * ============================================================================ */
FN_BEGIN mako_access_list_keys_count
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    str     x0, [sp, #48]               /* cur.ptr = pay */
    str     x1, [sp, #56]               /* cur.len = len */
    mov     x19, x2                     /* x19 = out_keys */
    mov     x20, #0                     /* x20 = key_count */

.Lalk_loop:
    ldr     x21, [sp, #56]              /* cur.len */
    cbz     x21, .Lalk_ok

    add     x0, sp, #64                 /* &tmp_b256 */
    add     x1, sp, #48                 /* &cur */
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lalk_err

    add     x20, x20, #1
    b       .Lalk_loop

.Lalk_ok:
    mov     x2, x19
    mov     x3, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x3, [x2, #0]
    mov     x0, #MAKO_OK
    ret

.Lalk_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_access_list_keys_count

/* ============================================================================
 * 2. i64 mako_access_list_next(Slice *cur, MakoAccessListEntry *out)
 *    Decodes and validates one EIP-2930 entry [address (20B), [key32, ...]]
 *    from *cur into *out, advancing *cur.
 *    Frame (80B): [0..47]=x29,x30,x19..x22, [48..63]=Slice item, [64..79]=Slice keys.
 * ============================================================================ */
FN_BEGIN mako_access_list_next
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    mov     x19, x0                     /* x19 = out */
    mov     x20, x1                     /* x20 = cur */

    /* Decode outer 2-element list [address, [storage_keys]]. */
    add     x0, sp, #48                 /* &item */
    mov     x1, x20                     /* cur */
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Laln_err

    /* Element 0: 20-byte address directly into out->addr. */
    add     x0, x19, #AL_ENTRY_ADDR
    add     x1, sp, #48                 /* &item */
    bl      SYM(mako_rlp_decode_addr)
    cbnz    x0, .Laln_err

    /* Element 1: list of 32-byte storage keys -> keys Slice. */
    add     x0, sp, #64                 /* &keys */
    add     x1, sp, #48                 /* &item */
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Laln_err

    /* No trailing bytes inside entry list. */
    add     x0, sp, #48
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Laln_err

    /* Validate all keys inside keys Slice and count them. */
    ldr     x21, [sp, #64]              /* keys.ptr */
    ldr     x22, [sp, #72]              /* keys.len */
    mov     x0, x21
    mov     x1, x22
    add     x2, x19, #AL_ENTRY_NUM_KEYS
    bl      SYM(mako_access_list_keys_count)
    cbnz    x0, .Laln_err

    mov     x1, x19
    mov     x2, x21
    mov     x3, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1, #AL_ENTRY_KEYS_PTR]
    str     x3, [x1, #AL_ENTRY_KEYS_LEN]
    mov     x0, #MAKO_OK
    ret

.Laln_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_access_list_next

/* ============================================================================
 * 3. i64 mako_access_list_validate_and_gas(const u8 *pay, u64 len,
 *                                          u64 *out_addrs, u64 *out_keys)
 *    Validates an entire EIP-2930 access-list payload, writes total address
 *    and storage-key counts, and returns intrinsic gas (2400*addrs + 1900*keys)
 *    or < 0 on any canonicality/structure error.
 *    Frame (128B): [0..63]=x29..x24, [64..79]=Slice cur, [80..127]=MakoAccessListEntry.
 * ============================================================================ */
FN_BEGIN mako_access_list_validate_and_gas
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    str     x0, [sp, #64]               /* cur.ptr = pay */
    str     x1, [sp, #72]               /* cur.len = len */
    mov     x19, x2                     /* out_addrs */
    mov     x20, x3                     /* out_keys */
    mov     x21, #0                     /* total_addrs */
    mov     x22, #0                     /* total_keys */

.Lalv_loop:
    ldr     x23, [sp, #72]              /* cur.len */
    cbz     x23, .Lalv_done

    add     x0, sp, #80                 /* &entry */
    add     x1, sp, #64                 /* &cur */
    bl      SYM(mako_access_list_next)
    cbnz    x0, .Lalv_err

    ldr     x24, [sp, #80 + AL_ENTRY_NUM_KEYS]
    add     x21, x21, #1
    add     x22, x22, x24
    b       .Lalv_loop

.Lalv_done:
    mov     x2, x19
    mov     x3, x20
    mov     x4, x21
    mov     x5, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    str     x4, [x2, #0]
    str     x5, [x3, #0]
    mov     x6, #MAKO_AL_ADDR_GAS
    mov     x7, #MAKO_AL_KEY_GAS
    mul     x0, x4, x6
    madd    x0, x5, x7, x0
    ret

.Lalv_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_access_list_validate_and_gas

/* ============================================================================
 * 4. i64 mako_blob_hashes_validate(const u8 *pay, u64 len, u64 *out_count)
 *    Validates an EIP-4844 blob_versioned_hashes RLP list payload:
 *    every element must be a canonical 32-byte B256 starting with version 0x01.
 *    Frame (96B): [0..47]=x29..x22, [48..63]=Slice cur, [64..95]=B256 tmp.
 * ============================================================================ */
FN_BEGIN mako_blob_hashes_validate
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    str     x0, [sp, #48]               /* cur.ptr */
    str     x1, [sp, #56]               /* cur.len */
    mov     x19, x2                     /* out_count */
    mov     x20, #0                     /* blob_count */

.Lbhv_loop:
    ldr     x21, [sp, #56]
    cbz     x21, .Lbhv_ok

    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lbhv_err

    /* EIP-4844: versioned_hash[0] MUST equal VERSIONED_HASH_VERSION_KZG (0x01). */
    ldrb    w22, [sp, #64]
    cmp     w22, #MAKO_BLOB_KZG_VERSION
    b.ne    .Lbhv_bad_ver

    add     x20, x20, #1
    b       .Lbhv_loop

.Lbhv_ok:
    mov     x2, x19
    mov     x3, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x3, [x2, #0]
    mov     x0, #MAKO_OK
    ret

.Lbhv_bad_ver:
    mov     x0, #MAKO_ERR_INVALID
.Lbhv_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_blob_hashes_validate

/* ============================================================================
 * 5. u64 mako_blob_gas_from_count(u64 blob_count)
 *    EIP-4844 total blob gas = blob_count * DATA_GAS_PER_BLOB (131072 = 1<<17).
 * ============================================================================ */
FN_BEGIN mako_blob_gas_from_count
    lsl     x0, x0, #17
    ret
FN_END mako_blob_gas_from_count

/* ============================================================================
 * 6. i64 mako_auth_tuple_decode(Slice *cur, MakoAuthTuple *out)
 *    Decodes one EIP-7702 authorization tuple:
 *      [chain_id (U256), address (20B), nonce (u64), y_parity (0|1), r (U256), s (U256)]
 *    Frame (64B): [0..31]=x29,x30,x19,x20, [32..47]=Slice item, [48..63]=pad.
 * ============================================================================ */
FN_BEGIN mako_auth_tuple_decode
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    mov     x19, x0                     /* x19 = out */

    add     x0, sp, #32                 /* &item */
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Latd_err

    /* 0: chain_id (U256) */
    add     x0, x19, #AUTH_CHAIN_ID
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Latd_err

    /* 1: address (20B) */
    add     x0, x19, #AUTH_ADDR
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_addr)
    cbnz    x0, .Latd_err

    /* 2: nonce (u64) */
    add     x0, x19, #AUTH_NONCE
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Latd_err

    /* 3: y_parity (u64, must be 0 or 1 per EIP-7702) */
    add     x0, x19, #AUTH_Y_PARITY
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Latd_err
    ldr     x20, [x19, #AUTH_Y_PARITY]
    cmp     x20, #1
    b.hi    .Latd_invalid

    /* 4: r (U256) */
    add     x0, x19, #AUTH_SIG_R
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Latd_err

    /* 5: s (U256) */
    add     x0, x19, #AUTH_SIG_S
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Latd_err

    /* No trailing bytes in tuple list. */
    add     x0, sp, #32
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Latd_err

    mov     x0, #MAKO_OK
    b       .Latd_ret

.Latd_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Latd_err:
.Latd_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_auth_tuple_decode

/* ============================================================================
 * 7. i64 mako_auth_tuple_encode(u8 *out, u64 cap, const MakoAuthTuple *auth)
 *    Encodes one EIP-7702 authorization tuple into canonical RLP list.
 *    Max inner payload = 33 + 21 + 9 + 1 + 33 + 33 = 130B (fits in 160B stack buf).
 *    Frame (224B): [0..47]=x29..x22, [48..63]=Slice wr, [64..223]=160B payload.
 * ============================================================================ */
FN_BEGIN mako_auth_tuple_encode
    ldr     x3, [x2, #AUTH_Y_PARITY]
    cmp     x3, #1
    b.hi    .Late_invalid_early

    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    mov     x19, x0                     /* out */
    mov     x20, x1                     /* cap */
    mov     x21, x2                     /* auth */
    mov     x22, x3                     /* y_parity (<= 1) */

    add     x0, sp, #64
    str     x0, [sp, #48]               /* wr.ptr = &payload */
    mov     x0, #160
    str     x0, [sp, #56]               /* wr.rem = 160 */

    /* 0: chain_id */
    add     x0, sp, #48
    add     x1, x21, #AUTH_CHAIN_ID
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Late_err

    /* 1: address */
    add     x0, sp, #48
    add     x1, x21, #AUTH_ADDR
    bl      SYM(mako_rlp_w_addr)
    cbnz    x0, .Late_err

    /* 2: nonce */
    add     x0, sp, #48
    ldr     x1, [x21, #AUTH_NONCE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Late_err

    /* 3: y_parity */
    add     x0, sp, #48
    mov     x1, x22
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Late_err

    /* 4: r */
    add     x0, sp, #48
    add     x1, x21, #AUTH_SIG_R
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Late_err

    /* 5: s */
    add     x0, sp, #48
    add     x1, x21, #AUTH_SIG_S
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Late_err

    /* Wrap payload as canonical RLP list into out[0..cap). */
    ldr     x3, [sp, #56]               /* wr.rem */
    mov     x4, #160
    sub     x3, x4, x3                  /* payload_len = 160 - wr.rem */
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    bl      SYM(mako_rlp_encode_list)

.Late_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret

.Late_invalid_early:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_auth_tuple_encode

/* ============================================================================
 * 8. i64 mako_auth_list_validate_and_gas(const u8 *pay, u64 len, u64 *out_count)
 *    Validates an entire EIP-7702 authorization_list RLP payload, writes tuple
 *    count to *out_count, and returns base intrinsic gas = count * 25000
 *    (PER_EMPTY_ACCOUNT_COST), or < 0 on any error.
 *    Frame (224B): [0..47]=x29..x22, [48..63]=Slice cur, [64..207]=MakoAuthTuple.
 * ============================================================================ */
FN_BEGIN mako_auth_list_validate_and_gas
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    str     x0, [sp, #48]               /* cur.ptr */
    str     x1, [sp, #56]               /* cur.len */
    mov     x19, x2                     /* out_count */
    mov     x20, #0                     /* auth_count */

.Lal7_loop:
    ldr     x21, [sp, #56]
    cbz     x21, .Lal7_ok

    add     x0, sp, #64                 /* &tmp_auth */
    add     x1, sp, #48                 /* &cur */
    bl      SYM(mako_auth_tuple_decode)
    cbnz    x0, .Lal7_err

    add     x20, x20, #1
    b       .Lal7_loop

.Lal7_ok:
    mov     x2, x19
    mov     x3, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    str     x3, [x2, #0]
    mov     x4, #MAKO_AUTH_EMPTY_ACC_GAS
    mul     x0, x3, x4
    ret

.Lal7_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_auth_list_validate_and_gas
