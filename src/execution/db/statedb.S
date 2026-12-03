/* Static-arena StateDB: accounts, bytecode store, storage, EIP-2929 warm lists, EIP-1153 tstore.
 *
 * Pure AArch64, zero dynamic allocation, power-of-two table strides (64B / 128B),
 * constant-time 20B address & 32B hash/word comparisons, using verified Keccak-256.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

/* void mako_db_empty_code_hash(u8 out[32]).
 * Writes KECCAK_EMPTY = keccak256(""):
 * c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470. */
FN_BEGIN mako_db_empty_code_hash
    movz    x1, #0xd2c5
    movk    x1, #0x0146, lsl #16
    movk    x1, #0xf786, lsl #32
    movk    x1, #0x3c23, lsl #48
    movz    x2, #0x7e92
    movk    x2, #0xb27d, lsl #16
    movk    x2, #0xc7dc, lsl #32
    movk    x2, #0xc003, lsl #48
    stp     x1, x2, [x0, #0]
    movz    x1, #0x00e5
    movk    x1, #0x53b6, lsl #16
    movk    x1, #0x82ca, lsl #32
    movk    x1, #0x3b27, lsl #48
    movz    x2, #0xfa7b
    movk    x2, #0x04d8, lsl #16
    movk    x2, #0x855d, lsl #32
    movk    x2, #0x70a4, lsl #48
    stp     x1, x2, [x0, #16]
    ret
FN_END mako_db_empty_code_hash

/* void mako_db_init(MakoStateDb *db). Zeroes the 160-byte StateDB header. */
FN_BEGIN mako_db_init
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    stp     xzr, xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    stp     xzr, xzr, [x0, #128]
    stp     xzr, xzr, [x0, #144]
    ret
FN_END mako_db_init

/* void mako_db_bind_tables(MakoStateDb *db, void *accs, u64 acc_cap,
 *                          void *slots, u64 slot_cap, void *tstore, u64 ts_cap). */
FN_BEGIN mako_db_bind_tables
    stp     x1, x2, [x0, #DB_ACC_PTR]
    str     xzr, [x0, #DB_ACC_LEN]
    stp     x3, x4, [x0, #DB_SLOT_PTR]
    str     xzr, [x0, #DB_SLOT_LEN]
    stp     x5, x6, [x0, #DB_TS_PTR]
    str     xzr, [x0, #DB_TS_LEN]
    ret
FN_END mako_db_bind_tables

/* void mako_db_bind_code_journal(MakoStateDb *db, void *codes, u64 code_cap,
 *                                void *cbuf, u64 cbuf_cap, void *jrn, u64 jrn_cap). */
FN_BEGIN mako_db_bind_code_journal
    stp     x1, x2, [x0, #DB_CODE_PTR]
    str     xzr, [x0, #DB_CODE_LEN_F]
    stp     x3, x4, [x0, #DB_CODE_BUF]
    str     xzr, [x0, #DB_CODE_BUF_LEN]
    stp     x5, x6, [x0, #DB_JRN_PTR]
    stp     xzr, xzr, [x0, #DB_JRN_LEN]
    ret
FN_END mako_db_bind_code_journal

/* u64 mako_db_addr_eq(const u8 a[20], const u8 b[20]) -> 1 if equal, else 0 (constant-time). */
FN_BEGIN mako_db_addr_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldr     w2, [x0, #16]
    ldr     w4, [x1, #16]
    eor     w2, w2, w4
    orr     x6, x6, x2
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_db_addr_eq

/* void mako_db_copy20(u8 dst[20], const u8 src[20]). Copies a 20-byte Ethereum address. */
FN_BEGIN mako_db_copy20
    ldp     x2, x3, [x1, #0]
    ldr     w4, [x1, #16]
    stp     x2, x3, [x0, #0]
    str     w4, [x0, #16]
    ret
FN_END mako_db_copy20

/* void mako_db_copy32(u8 dst[32], const u8 src[32]). Copies a 32-byte U256/B256 word. */
FN_BEGIN mako_db_copy32
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_db_copy32

/* i64 mako_db_find_account(const MakoStateDb *db, const u8 addr[20]) -> idx or NOT_FOUND. */
FN_BEGIN mako_db_find_account
    ldr     x9, [x0, #DB_ACC_PTR]
    ldr     x10, [x0, #DB_ACC_LEN]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x9                  /* acc_ptr */
    mov     x20, x10                 /* acc_len */
    mov     x21, x1                  /* addr */
    mov     x22, #0                  /* i */
.Ldfa_loop:
    cmp     x22, x20
    b.hs    .Ldfa_nf
    add     x0, x19, x22, lsl #DB_ACC_SHIFT
    ldrb    w9, [x0, #DB_ACC_FLAGS]
    tbz     w9, #0, .Ldfa_next
    mov     x1, x21
    bl      SYM(mako_db_addr_eq)
    cbnz    x0, .Ldfa_found
.Ldfa_next:
    add     x22, x22, #1
    b       .Ldfa_loop
.Ldfa_found:
    mov     x0, x22
    b       .Ldfa_ret
.Ldfa_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ldfa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_find_account

/* i64 mako_db_get_or_create_account(MakoStateDb *db, const u8 addr[20]) -> idx or FULL.
 * Finds existing account or appends a fresh empty account (EMPTY_TRIE_ROOT, KECCAK_EMPTY). */
FN_BEGIN mako_db_get_or_create_account
    ldp     x9, x10, [x0, #DB_ACC_PTR]        /* x9=acc_ptr, x10=acc_cap */
    ldr     x11, [x0, #DB_ACC_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* addr */
    mov     x21, x9                  /* acc_ptr */
    mov     x22, x10                 /* acc_cap */
    mov     x23, x11                 /* acc_len */
    bl      SYM(mako_db_find_account)
    tbz     x0, #63, .Ldgca_ret
    cmp     x23, x22
    b.hs    .Ldgca_full
    add     x24, x21, x23, lsl #DB_ACC_SHIFT  /* new acc ptr */
    mov     x0, x24
    mov     x1, x20
    bl      SYM(mako_db_copy20)
    add     x0, x24, #DB_ACC_SROOT
    bl      SYM(mako_trie_empty_root)
    add     x0, x24, #DB_ACC_CHASH
    bl      SYM(mako_db_empty_code_hash)
    mov     x0, x23
    mov     x1, x19
    mov     x2, x24
    add     x3, x23, #1
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     w4, #DB_ACC_F_LIVE
    strb    w4, [x2, #DB_ACC_FLAGS]
    str     xzr, [x2, #DB_ACC_NONCE]
    stp     xzr, xzr, [x2, #(DB_ACC_BALANCE + 0)]
    stp     xzr, xzr, [x2, #(DB_ACC_BALANCE + 16)]
    str     x3, [x1, #DB_ACC_LEN]
    ret
.Ldgca_full:
    mov     x0, #MAKO_ERR_FULL
.Ldgca_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_get_or_create_account

/* i64 mako_db_set_nonce(MakoStateDb *db, const u8 addr[20], u64 nonce) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_set_nonce
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x9                  /* acc_ptr */
    mov     x20, x2                  /* nonce */
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Ldsn_ret
    add     x1, x19, x0, lsl #DB_ACC_SHIFT
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x2, [x1, #DB_ACC_NONCE]
    ldrb    w3, [x1, #DB_ACC_FLAGS]
    orr     w3, w3, #DB_ACC_F_TOUCHED
    strb    w3, [x1, #DB_ACC_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Ldsn_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_db_set_nonce

/* i64 mako_db_set_balance(MakoStateDb *db, const u8 addr[20], const U256 *bal) -> OK|FULL. */
FN_BEGIN mako_db_set_balance
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x9                  /* acc_ptr */
    mov     x20, x2                  /* bal */
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Ldsb_ret
    add     x21, x19, x0, lsl #DB_ACC_SHIFT
    add     x0, x21, #DB_ACC_BALANCE
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    mov     x1, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ldrb    w2, [x1, #DB_ACC_FLAGS]
    orr     w2, w2, #DB_ACC_F_TOUCHED
    strb    w2, [x1, #DB_ACC_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Ldsb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_set_balance

/* i64 mako_db_warm_account(MakoStateDb *db, const u8 addr[20]) -> 1 warm, 0 cold, <0 err.
 * EIP-2929 account access warming (creates empty warm entry if not yet loaded). */
FN_BEGIN mako_db_warm_account
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x9
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Ldwa_ret
    add     x1, x19, x0, lsl #DB_ACC_SHIFT
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ldrb    w2, [x1, #DB_ACC_FLAGS]
    ubfx    x0, x2, #2, #1           /* bit 2 = DB_ACC_F_WARM */
    orr     w2, w2, #DB_ACC_F_WARM
    strb    w2, [x1, #DB_ACC_FLAGS]
    ret
.Ldwa_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_db_warm_account

/* i64 mako_db_find_code(const MakoStateDb *db, const u8 hash[32]) -> idx or NOT_FOUND. */
FN_BEGIN mako_db_find_code
    ldr     x9, [x0, #DB_CODE_PTR]
    ldr     x10, [x0, #DB_CODE_LEN_F]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x9                  /* code_ptr */
    mov     x20, x10                 /* code_len */
    mov     x21, x1                  /* hash */
    mov     x22, #0                  /* i */
.Ldfc_loop:
    cmp     x22, x20
    b.hs    .Ldfc_nf
    add     x0, x19, x22, lsl #DB_CODE_SHIFT
    mov     x1, x21
    bl      SYM(mako_trie_eq32)
    cbnz    x0, .Ldfc_found
    add     x22, x22, #1
    b       .Ldfc_loop
.Ldfc_found:
    mov     x0, x22
    b       .Ldfc_ret
.Ldfc_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ldfc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_find_code

/* i64 mako_db_put_code(MakoStateDb *db, const u8 *code, u64 code_len, u8 out_hash[32]) -> OK|err.
 * Stores bytecode up to EIP-170 24576B, deduplicated by Keccak-256 hash. */
FN_BEGIN mako_db_put_code
    cmp     x2, #DB_MAX_CODE_SIZE
    b.hi    .Ldpc_bounds_fast
    ldp     x9, x10, [x0, #DB_CODE_PTR]       /* x9=code_ptr, x10=code_cap */
    ldr     x11, [x0, #DB_CODE_LEN_F]
    ldp     x12, x13, [x0, #DB_CODE_BUF]      /* x12=code_buf, x13=code_buf_cap */
    ldr     x14, [x0, #DB_CODE_BUF_LEN]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x9, x10, [sp, #80]
    stp     x11, x12, [sp, #96]
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* code */
    mov     x21, x2                  /* code_len */
    mov     x22, x3                  /* out_hash */
    mov     x23, x13                 /* buf_cap */
    mov     x24, x14                 /* buf_len */
    mov     x0, x22
    bl      SYM(mako_keccak256)
    cbz     x21, .Ldpc_ok
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_db_find_code)
    tbz     x0, #63, .Ldpc_ok        /* already deduplicated */
    ldp     x25, x10, [sp, #80]      /* x25=code_ptr, x10=code_cap */
    ldp     x26, x12, [sp, #96]      /* x26=code_len_f, x12=code_buf */
    cmp     x26, x10
    b.hs    .Ldpc_full
    sub     x9, x23, x24
    cmp     x21, x9
    b.hi    .Ldpc_full
    add     x0, x12, x24             /* dst in code_buf */
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
    add     x25, x25, x26, lsl #DB_CODE_SHIFT
    mov     x0, x25
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    mov     x0, x19
    mov     x1, x25
    mov     x2, x24                  /* old buf_len = code_off */
    mov     x3, x21                  /* code_len */
    add     x4, x26, #1              /* new code_len_f */
    add     x5, x24, x21             /* new code_buf_len */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x2, x3, [x1, #DB_CODE_OFF]
    str     x4, [x0, #DB_CODE_LEN_F]
    str     x5, [x0, #DB_CODE_BUF_LEN]
    mov     x0, #MAKO_OK
    ret
.Ldpc_ok:
    mov     x0, #MAKO_OK
    b       .Ldpc_ret
.Ldpc_full:
    mov     x0, #MAKO_ERR_FULL
.Ldpc_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Ldpc_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_put_code

/* i64 mako_db_get_code(const MakoStateDb *db, const u8 hash[32], const u8 **out_ptr) -> len|err. */
FN_BEGIN mako_db_get_code
    ldr     x9, [x0, #DB_CODE_PTR]
    ldr     x10, [x0, #DB_CODE_BUF]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp, #64..#95]: empty_hash[32] */
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* hash */
    mov     x21, x2                  /* out_ptr */
    mov     x22, x9                  /* code_ptr */
    mov     x23, x10                 /* code_buf */
    add     x0, sp, #64
    bl      SYM(mako_db_empty_code_hash)
    mov     x0, x20
    add     x1, sp, #64
    bl      SYM(mako_trie_eq32)
    cbnz    x0, .Ldgc_empty
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_find_code)
    tbnz    x0, #63, .Ldgc_ret
    add     x1, x22, x0, lsl #DB_CODE_SHIFT
    mov     x2, x21
    mov     x3, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ldp     x4, x0, [x1, #DB_CODE_OFF]
    add     x3, x3, x4
    str     x3, [x2]
    ret
.Ldgc_empty:
    mov     x1, x21
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     xzr, [x1]
    mov     x0, #0
    ret
.Ldgc_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_db_get_code

/* i64 mako_db_set_account_code(MakoStateDb *db, const u8 addr[20],
 *                              const u8 *code, u64 code_len) -> MAKO_OK or err. */
FN_BEGIN mako_db_set_account_code
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48..#79]: hash[32] */
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* addr */
    mov     x21, x9                  /* acc_ptr */
    mov     x1, x2                   /* code */
    mov     x2, x3                   /* code_len */
    add     x3, sp, #48
    bl      SYM(mako_db_put_code)
    tbnz    x0, #63, .Ldsac_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Ldsac_ret
    add     x22, x21, x0, lsl #DB_ACC_SHIFT
    add     x0, x22, #DB_ACC_CHASH
    add     x1, sp, #48
    bl      SYM(mako_db_copy32)
    mov     x1, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ldrb    w2, [x1, #DB_ACC_FLAGS]
    orr     w2, w2, #DB_ACC_F_TOUCHED
    strb    w2, [x1, #DB_ACC_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Ldsac_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_set_account_code

/* i64 mako_db_find_slot_entry(const void *base, u64 len, const u8 addr[20],
 *                             const U256 *key) -> idx or NOT_FOUND.
 * Shared 128B-entry linear scan for both persistent slots[] and transient tstore[]. */
FN_BEGIN mako_db_find_slot_entry
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  /* base */
    mov     x20, x1                  /* len */
    mov     x21, x2                  /* addr */
    mov     x22, x3                  /* key */
    mov     x23, #0                  /* i */
.Ldfse_loop:
    cmp     x23, x20
    b.hs    .Ldfse_nf
    add     x24, x19, x23, lsl #DB_SLOT_SHIFT
    ldrb    w9, [x24, #DB_SLOT_FLAGS]
    tbz     w9, #0, .Ldfse_next
    mov     x0, x24
    mov     x1, x21
    bl      SYM(mako_db_addr_eq)
    cbz     x0, .Ldfse_next
    add     x0, x24, #DB_SLOT_KEY
    mov     x1, x22
    bl      SYM(mako_trie_eq32)
    cbnz    x0, .Ldfse_found
.Ldfse_next:
    add     x23, x23, #1
    b       .Ldfse_loop
.Ldfse_found:
    mov     x0, x23
    b       .Ldfse_ret
.Ldfse_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ldfse_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_find_slot_entry

/* i64 mako_db_get_or_create_slot(MakoStateDb *db, const u8 addr[20], const U256 *key). */
FN_BEGIN mako_db_get_or_create_slot
    ldp     x9, x10, [x0, #DB_SLOT_PTR]       /* x9=slot_ptr, x10=slot_cap */
    ldr     x11, [x0, #DB_SLOT_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* addr */
    mov     x21, x2                  /* key */
    mov     x22, x9                  /* slot_ptr */
    mov     x23, x10                 /* slot_cap */
    mov     x24, x11                 /* slot_len */
    mov     x0, x22
    mov     x1, x24
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_db_find_slot_entry)
    tbz     x0, #63, .Ldgcs_ret
    cmp     x24, x23
    b.hs    .Ldgcs_full
    add     x25, x22, x24, lsl #DB_SLOT_SHIFT
    mov     x0, x25
    mov     x1, x20
    bl      SYM(mako_db_copy20)
    add     x0, x25, #DB_SLOT_KEY
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    mov     x0, x24
    mov     x1, x19
    mov     x2, x25
    add     x3, x24, #1
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     w4, #DB_SLOT_F_LIVE
    strb    w4, [x2, #DB_SLOT_FLAGS]
    stp     xzr, xzr, [x2, #(DB_SLOT_VAL + 0)]
    stp     xzr, xzr, [x2, #(DB_SLOT_VAL + 16)]
    stp     xzr, xzr, [x2, #(DB_SLOT_ORIG + 0)]
    stp     xzr, xzr, [x2, #(DB_SLOT_ORIG + 16)]
    str     x3, [x1, #DB_SLOT_LEN]
    ret
.Ldgcs_full:
    mov     x0, #MAKO_ERR_FULL
.Ldgcs_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_get_or_create_slot

/* i64 mako_db_sload(MakoStateDb *db, const u8 addr[20], const U256 *key, U256 *out_val).
 * Returns 1 if slot was already warm (EIP-2929), 0 if cold (now warmed), or MAKO_ERR_FULL. */
FN_BEGIN mako_db_sload
    ldr     x9, [x0, #DB_SLOT_PTR]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x9                  /* slot_ptr */
    mov     x20, x3                  /* out_val */
    bl      SYM(mako_db_get_or_create_slot)
    tbnz    x0, #63, .Ldsl_ret
    add     x21, x19, x0, lsl #DB_SLOT_SHIFT
    mov     x0, x20
    add     x1, x21, #DB_SLOT_VAL
    bl      SYM(mako_db_copy32)
    mov     x1, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ldrb    w2, [x1, #DB_SLOT_FLAGS]
    ubfx    x0, x2, #1, #1           /* bit 1 = DB_SLOT_F_WARM */
    orr     w2, w2, #DB_SLOT_F_WARM
    strb    w2, [x1, #DB_SLOT_FLAGS]
    ret
.Ldsl_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_sload

/* i64 mako_db_sstore(MakoStateDb *db, const u8 addr[20], const U256 *key, const U256 *val). */
FN_BEGIN mako_db_sstore
    ldr     x9, [x0, #DB_SLOT_PTR]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x9
    mov     x20, x3
    bl      SYM(mako_db_get_or_create_slot)
    tbnz    x0, #63, .Ldss_ret
    add     x21, x19, x0, lsl #DB_SLOT_SHIFT
    add     x0, x21, #DB_SLOT_VAL
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    mov     x1, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ldrb    w2, [x1, #DB_SLOT_FLAGS]
    orr     w2, w2, #(DB_SLOT_F_WARM | DB_SLOT_F_DIRTY)
    strb    w2, [x1, #DB_SLOT_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Ldss_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_sstore

/* void mako_db_tload(const MakoStateDb *db, const u8 addr[20], const U256 *key, U256 *out_val).
 * EIP-1153 transient storage read (returns 0 if slot absent). */
FN_BEGIN mako_db_tload
    ldr     x9, [x0, #DB_TS_PTR]
    ldr     x10, [x0, #DB_TS_LEN]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x9                  /* ts_ptr */
    mov     x20, x3                  /* out_val */
    mov     x0, x9
    mov     x3, x2
    mov     x2, x1
    mov     x1, x10
    bl      SYM(mako_db_find_slot_entry)
    tbnz    x0, #63, .Ldtl_zero
    add     x1, x19, x0, lsl #DB_TS_SHIFT
    add     x1, x1, #DB_TS_VAL
    mov     x0, x20
    bl      SYM(mako_db_copy32)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ldtl_zero:
    mov     x0, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    ret
FN_END mako_db_tload

/* i64 mako_db_tstore(MakoStateDb *db, const u8 addr[20], const U256 *key, const U256 *val).
 * EIP-1153 transient storage write. */
FN_BEGIN mako_db_tstore
    ldp     x9, x10, [x0, #DB_TS_PTR]         /* x9=ts_ptr, x10=ts_cap */
    ldr     x11, [x0, #DB_TS_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* addr */
    mov     x21, x2                  /* key */
    mov     x22, x3                  /* val */
    mov     x23, x9                  /* ts_ptr */
    mov     x24, x10                 /* ts_cap */
    mov     x25, x11                 /* ts_len */
    mov     x0, x23
    mov     x1, x25
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_db_find_slot_entry)
    tbz     x0, #63, .Ldts_update
    cmp     x25, x24
    b.hs    .Ldts_full
    add     x26, x23, x25, lsl #DB_TS_SHIFT
    mov     x0, x26
    mov     x1, x20
    bl      SYM(mako_db_copy20)
    add     x0, x26, #DB_TS_KEY
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    add     x0, x26, #DB_TS_VAL
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    mov     x1, x19
    mov     x2, x26
    add     x3, x25, #1
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     w4, #1
    strb    w4, [x2, #DB_TS_LIVE]
    str     x3, [x1, #DB_TS_LEN]
    mov     x0, #MAKO_OK
    ret
.Ldts_update:
    add     x26, x23, x0, lsl #DB_TS_SHIFT
    add     x0, x26, #DB_TS_VAL
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
    b       .Ldts_ret
.Ldts_full:
    mov     x0, #MAKO_ERR_FULL
.Ldts_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_tstore

/* void mako_db_end_tx_reset(MakoStateDb *db).
 * Clears EIP-1153 transient storage and resets EIP-2929 warm flags on accounts & slots. */
FN_BEGIN mako_db_end_tx_reset
    str     xzr, [x0, #DB_TS_LEN]
    ldr     x1, [x0, #DB_ACC_PTR]
    ldr     x2, [x0, #DB_ACC_LEN]
    mov     x3, #0
.Ldet_acc:
    cmp     x3, x2
    b.hs    .Ldet_slots_start
    add     x4, x1, x3, lsl #DB_ACC_SHIFT
    ldrb    w5, [x4, #DB_ACC_FLAGS]
    mov     w6, #(DB_ACC_F_WARM | DB_ACC_F_CREATED)
    bic     w5, w5, w6
    strb    w5, [x4, #DB_ACC_FLAGS]
    add     x3, x3, #1
    b       .Ldet_acc
.Ldet_slots_start:
    ldr     x1, [x0, #DB_SLOT_PTR]
    ldr     x2, [x0, #DB_SLOT_LEN]
    mov     x3, #0
.Ldet_slot:
    cmp     x3, x2
    b.hs    .Ldet_done
    add     x4, x1, x3, lsl #DB_SLOT_SHIFT
    ldrb    w5, [x4, #DB_SLOT_FLAGS]
    mov     w6, #DB_SLOT_F_WARM
    bic     w5, w5, w6
    strb    w5, [x4, #DB_SLOT_FLAGS]
    add     x3, x3, #1
    b       .Ldet_slot
.Ldet_done:
    ret
FN_END mako_db_end_tx_reset
