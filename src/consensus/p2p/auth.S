/* OP Stack P2P real constant-time secp256k1 envelope sign/ecrecover verify and
 * bounded anti-replay SeenCache (max 5 blocks/height) in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* i64 mako_p2p_sign_envelope(u8 sig65_out[65], u64 chain_id, const u8 *payload, u64 plen,
 *                            const u8 priv32[32], const u8 k32[32]) -> MAKO_OK or -15.
 * Signs OP Stack P2P block digest with secp256k1, normalizing v in {27,28} -> recid {0,1}. */
FN_BEGIN mako_p2p_sign_envelope
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* digest[32] at [sp, #48..80] */
    mov     x19, x0                     /* sig65_out */
    mov     x20, x4                     /* priv32 */
    mov     x21, x5                     /* k32 */
    add     x0, sp, #48
    bl      SYM(mako_p2p_payload_signing_hash)
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_secp_ecdsa_sign)
    cbz     x0, .Lpse_fail
    mov     x3, x19
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ldrb    w4, [x3, #64]
    sub     w4, w4, #27                 /* {27, 28} -> {0, 1} for OP Stack P2P wire format */
    strb    w4, [x3, #64]
    mov     x0, #MAKO_OK
    ret
.Lpse_fail:
    mov     x0, #MAKO_ERR_CRYPTO
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_p2p_sign_envelope

/* i64 mako_p2p_verify_envelope(const u8 sig65[65], u64 chain_id, const u8 *payload, u64 plen,
 *                              const u8 expected_signer[20]) -> MAKO_OK or MAKO_ERR_CRYPTO.
 * Recovers secp256k1 signer (enforcing EIP-2 low-S) and constant-time compares to expected. */
FN_BEGIN mako_p2p_verify_envelope
    ldrb    w5, [x0, #64]
    cmp     w5, #1
    b.hi    .Lpve_fail_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* digest[32] at [sp,#48..80], rec_addr[20] at [sp,#80..104] */
    mov     x19, x0                     /* sig65 */
    mov     x20, x4                     /* expected_signer */
    mov     x21, x5                     /* recid (0 or 1) */
    add     x0, sp, #48
    bl      SYM(mako_p2p_payload_signing_hash)
    add     x0, sp, #80                 /* rec_addr */
    add     x1, sp, #48                 /* digest */
    mov     x2, x19                     /* r_be */
    add     x3, x19, #32                /* s_be */
    mov     x4, x21                     /* recid */
    mov     x5, #1                      /* enforce_low_s = 1 */
    bl      SYM(mako_secp_ecrecover_raw)
    cbz     x0, .Lpve_fail
    /* Constant-time 20-byte signer comparison. */
    ldp     x2, x3, [sp, #80]
    ldr     w4, [sp, #96]
    ldp     x5, x6, [x20, #0]
    ldr     w7, [x20, #16]
    eor     x2, x2, x5
    eor     x3, x3, x6
    eor     x4, x4, x7
    orr     x2, x2, x3
    orr     x2, x2, x4
    mov     x3, #MAKO_ERR_CRYPTO
    cmp     x2, #0
    csel    x0, xzr, x3, eq
    b       .Lpve_ret
.Lpve_fail:
    mov     x0, #MAKO_ERR_CRYPTO
.Lpve_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lpve_fail_fast:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_p2p_verify_envelope

/* u64 mako_p2p_seen_init(SeenCache *sc) -> 0. */
FN_BEGIN mako_p2p_seen_init
    stp     xzr, xzr, [x0, #SEEN_COUNT]
    mov     x0, #MAKO_OK
    ret
FN_END mako_p2p_seen_init

/* i64 mako_p2p_seen_scan(const SeenCache *sc, u64 height, const u8 hash[32]) -> cnt or -1.
 * Zero-spill leaf: returns MAKO_ERR_INVALID (-1) if hash already seen, else count at height. */
FN_BEGIN mako_p2p_seen_scan
    ldr     x3, [x0, #SEEN_COUNT]
    cmp     x3, #MAKO_SEEN_CAP
    b.hi    .Lpss_seen
    ldp     x4, x5, [x2, #0]
    ldp     x6, x7, [x2, #16]
    add     x8, x0, #SEEN_ENTRIES
    mov     x9, #SEEN_E_SIZE
    mov     x10, #0                     /* i = 0 */
    mov     x11, #0                     /* same_height_cnt = 0 */
.Lpss_loop:
    cmp     x10, x3
    b.hs    .Lpss_done
    mul     x12, x10, x9
    add     x12, x8, x12
    ldp     x13, x14, [x12, #SEEN_E_HASH]
    ldp     x15, x16, [x12, #(SEEN_E_HASH + 16)]
    eor     x13, x13, x4
    eor     x14, x14, x5
    eor     x15, x15, x6
    eor     x16, x16, x7
    orr     x13, x13, x14
    orr     x15, x15, x16
    orr     x13, x13, x15
    cbz     x13, .Lpss_seen
    ldr     x14, [x12, #SEEN_E_HEIGHT]
    cmp     x14, x1
    cset    x15, eq
    add     x11, x11, x15
    add     x10, x10, #1
    b       .Lpss_loop
.Lpss_done:
    mov     x0, x11
    ret
.Lpss_seen:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_p2p_seen_scan

/* i64 mako_p2p_seen_check_and_insert(SeenCache *sc, u64 height, const u8 hash[32]).
 * Enforces OP Stack anti-replay (dup -> -1 Ignore) & max 5 blocks/height (-> -14 Reject). */
FN_BEGIN mako_p2p_seen_check_and_insert
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                     /* sc */
    mov     x20, x1                     /* height */
    mov     x21, x2                     /* hash */
    bl      SYM(mako_p2p_seen_scan)
    tbnz    x0, #63, .Lpsci_ret
    cmp     x0, #MAKO_SEEN_MAX_PER_HEIGHT
    b.hs    .Lpsci_full
    /* Select insertion slot (append if count < 64, else circular overwrite at next_evict). */
    ldp     x3, x4, [x19, #SEEN_COUNT]  /* x3 = count, x4 = next_evict */
    cmp     x3, #MAKO_SEEN_CAP
    b.lo    .Lpsci_append
    and     x5, x4, #(MAKO_SEEN_CAP - 1)
    add     x4, x5, #1
    and     x4, x4, #(MAKO_SEEN_CAP - 1)
    b       .Lpsci_store
.Lpsci_append:
    mov     x5, x3
    add     x3, x3, #1
.Lpsci_store:
    mov     x6, #SEEN_E_SIZE
    mul     x7, x5, x6
    add     x7, x19, x7
    add     x7, x7, #SEEN_ENTRIES
    /* Hoist hash & state before restoring stack, then commit cleanly. */
    ldp     x8, x9, [x21, #0]
    ldp     x10, x11, [x21, #16]
    mov     x12, x19
    mov     x13, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x8, x9, [x7, #SEEN_E_HASH]
    stp     x10, x11, [x7, #(SEEN_E_HASH + 16)]
    str     x13, [x7, #SEEN_E_HEIGHT]
    stp     x3, x4, [x12, #SEEN_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lpsci_full:
    mov     x0, #MAKO_ERR_FULL
.Lpsci_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_p2p_seen_check_and_insert
