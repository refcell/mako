/* ============================================================================
 * src/common/consensus/sidecar.S — Base ExecutionPayload Sidecar, Bounded SSZ
 * Payload Wire Validation, PayloadReady, Canonical EIP-2718 Prefix & EventId
 *
 * Pure AArch64 assembly matching base/base:
 *   - crates/common/rpc-types-engine/src/{sidecar,payload_ready,envelope}.rs
 *   - crates/common/rpc-types-engine/src/payload/{bounded,v4}.rs
 *   - crates/common/consensus/src/transaction/{canonical,pooled,tx_type}.rs
 *   - crates/common/observability-events/src/id.rs
 *
 * Exports (20 formally verified functions):
 *   1.  mako_sc_version_fixed_len
 *   2.  mako_sc_version_prefix_len
 *   3.  mako_sc_version_has_withdrawals
 *   4.  mako_sc_version_has_beacon_root
 *   5.  mako_sc_check_decompressed_len
 *   6.  mako_sc_validate_ssz_withdrawals
 *   7.  mako_sc_validate_ssz_txs_header
 *   8.  mako_sc_parse_ssz_container
 *   9.  mako_sc_decode_env_beacon_root
 *   10. mako_sc_sidecar_init_empty
 *   11. mako_sc_sidecar_init_v3
 *   12. mako_sc_sidecar_init_v4
 *   13. mako_sc_sidecar_from_flags
 *   14. mako_sc_sidecar_validate_base
 *   15. mako_sc_payload_ready_matches
 *   16. mako_sc_tx_type_is_base_valid
 *   17. mako_sc_tx_type_is_pooled
 *   18. mako_sc_tx_type_has_single_ecdsa
 *   19. mako_sc_check_2718_canonical_prefix
 *   20. mako_sc_event_id_part
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* --------------------------------------------------------------------------
 * 1. i64 mako_sc_version_fixed_len(u64 version)
 *    V1->508, V2->512, V3->528, V4->560, else MAKO_ERR_INVALID (-1).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_version_fixed_len
    cmp     x0, #1
    b.eq    .Lfv_v1
    cmp     x0, #2
    b.eq    .Lfv_v2
    cmp     x0, #3
    b.eq    .Lfv_v3
    cmp     x0, #4
    b.eq    .Lfv_v4
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lfv_v1:
    mov     x0, #MAKO_SC_V1_FIXED
    ret
.Lfv_v2:
    mov     x0, #MAKO_SC_V2_FIXED
    ret
.Lfv_v3:
    mov     x0, #MAKO_SC_V3_FIXED
    ret
.Lfv_v4:
    mov     x0, #MAKO_SC_V4_FIXED
    ret
FN_END mako_sc_version_fixed_len

/* --------------------------------------------------------------------------
 * 2. i64 mako_sc_version_prefix_len(u64 version)
 *    V1/V2->65 (65B sig), V3/V4->97 (65B sig + 32B beacon root), else -1.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_version_prefix_len
    sub     x1, x0, #1
    cmp     x1, #3
    b.hi    .Lpv_bad
    cmp     x0, #3
    mov     x2, #MAKO_SC_V1_PREFIX
    mov     x3, #MAKO_SC_V3_PREFIX
    csel    x0, x3, x2, hs
    ret
.Lpv_bad:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_sc_version_prefix_len

/* --------------------------------------------------------------------------
 * 3. u64 mako_sc_version_has_withdrawals(u64 version)
 *    Returns 1 iff version in {2, 3, 4}, else 0.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_version_has_withdrawals
    sub     x1, x0, #2
    cmp     x1, #2
    cset    x0, ls
    ret
FN_END mako_sc_version_has_withdrawals

/* --------------------------------------------------------------------------
 * 4. u64 mako_sc_version_has_beacon_root(u64 version)
 *    Returns 1 iff version in {3, 4}, else 0.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_version_has_beacon_root
    sub     x1, x0, #3
    cmp     x1, #1
    cset    x0, ls
    ret
FN_END mako_sc_version_has_beacon_root

/* --------------------------------------------------------------------------
 * 5. i64 mako_sc_check_decompressed_len(u64 version, u64 len)
 *    Enforces MAX_DECOMPRESSED_ENVELOPE_BYTES (10 MiB) and version minimum
 *    prefix + fixed_len before snappy allocation.
 *    Returns MAKO_OK (0), MAKO_ERR_INVALID (-1), or MAKO_ERR_BOUNDS (-4).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_check_decompressed_len
    cmp     x0, #1
    b.eq    .Lcd_v1
    cmp     x0, #2
    b.eq    .Lcd_v2
    cmp     x0, #3
    b.eq    .Lcd_v3
    cmp     x0, #4
    b.eq    .Lcd_v4
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lcd_v1:
    mov     x2, #(MAKO_SC_V1_PREFIX + MAKO_SC_V1_FIXED)
    b       .Lcd_chk
.Lcd_v2:
    mov     x2, #(MAKO_SC_V2_PREFIX + MAKO_SC_V2_FIXED)
    b       .Lcd_chk
.Lcd_v3:
    mov     x2, #(MAKO_SC_V3_PREFIX + MAKO_SC_V3_FIXED)
    b       .Lcd_chk
.Lcd_v4:
    mov     x2, #(MAKO_SC_V4_PREFIX + MAKO_SC_V4_FIXED)
.Lcd_chk:
    cmp     x1, x2
    b.lo    .Lcd_bounds
    movz    x3, #0x00a0, lsl #16     /* 10485760 = 10 MiB */
    cmp     x1, x3
    b.hi    .Lcd_bounds
    mov     x0, #MAKO_OK
    ret
.Lcd_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sc_check_decompressed_len

/* --------------------------------------------------------------------------
 * 6. i64 mako_sc_validate_ssz_withdrawals(u64 wd_byte_len)
 *    Base MAX_WITHDRAWALS_PER_PAYLOAD == 0: rejects any non-empty slice
 *    before allocation. Returns MAKO_OK (0) iff wd_byte_len == 0, else -1.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_validate_ssz_withdrawals
    cmp     x0, #0
    mov     x1, #MAKO_ERR_INVALID
    csel    x0, xzr, x1, eq
    ret
FN_END mako_sc_validate_ssz_withdrawals

/* --------------------------------------------------------------------------
 * 7. i64 mako_sc_validate_ssz_txs_header(const u8 *txs_buf, u64 txs_len)
 *    Exact BoundedTransactions::from_ssz_bytes pre-allocation count check:
 *    - txs_len == 0 -> returns 0
 *    - txs_len < 4  -> MAKO_ERR_BOUNDS (-4)
 *    - off0 = u32_le(txs_buf[0..4])
 *    - off0 == 0 || (off0 & 3) != 0 -> MAKO_ERR_INVALID (-1)
 *    - off0 > txs_len -> MAKO_ERR_BOUNDS (-4)
 *    - count = off0 >> 2; if count > MAX_TRANSACTIONS_PER_PAYLOAD -> BOUNDS
 *    - returns count
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_validate_ssz_txs_header
    cbz     x1, .Ltxh_zero
    cmp     x1, #4
    b.lo    .Ltxh_bounds
    ldr     w2, [x0]
    cbz     w2, .Ltxh_inv
    tst     x2, #3
    b.ne    .Ltxh_inv
    cmp     x2, x1
    b.hi    .Ltxh_bounds
    lsr     x0, x2, #2
    movz    x3, #0x0010, lsl #16     /* 1048576 = 1 << 20 */
    cmp     x0, x3
    b.hi    .Ltxh_bounds
    ret
.Ltxh_zero:
    mov     x0, #0
    ret
.Ltxh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ltxh_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sc_validate_ssz_txs_header

/* --------------------------------------------------------------------------
 * 8. i64 mako_sc_parse_ssz_container(MakoSszEnvView *out, const u8 *buf,
 *                                    u64 len, u64 version)
 *    Zero-allocation SSZ ExecutionPayload V1..V4 container bounds validator.
 *    Verifies fixed_len, extra_data offset/<=32B cap, transactions offset &
 *    bounded count, and Base empty withdrawals invariant (V2..V4).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_parse_ssz_container
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    mov     x19, x0                  /* out */
    mov     x20, x1                  /* buf */
    mov     x21, x2                  /* len */
    mov     x22, x3                  /* version */

    mov     x0, x22
    bl      SYM(mako_sc_version_fixed_len)
    tbnz    x0, #63, .Lpsc_ret
    mov     x23, x0                  /* fixed_len */

    cmp     x21, x23
    b.lo    .Lpsc_bounds
    movz    x8, #0x00a0, lsl #16     /* 10 MiB cap */
    cmp     x21, x8
    b.hi    .Lpsc_bounds

    ldr     w24, [x20, #MAKO_SC_EXTRA_DATA_OFF]
    ldr     w25, [x20, #MAKO_SC_TXS_OFF]
    cmp     x24, x23
    b.ne    .Lpsc_inv
    cmp     x25, x24
    b.lo    .Lpsc_bounds
    cmp     x25, x21
    b.hi    .Lpsc_bounds
    sub     x26, x25, x24            /* extra_len */
    cmp     x26, #MAKO_SC_MAX_EXTRA_DATA
    b.hi    .Lpsc_bounds

    cmp     x22, #1
    b.eq    .Lpsc_txs
    ldr     w8, [x20, #MAKO_SC_WITHDRAWALS_OFF]
    cmp     x8, x25
    b.lo    .Lpsc_bounds
    cmp     x8, x21
    b.hi    .Lpsc_bounds
    b.ne    .Lpsc_inv                /* Base requires empty withdrawals */

.Lpsc_txs:
    sub     x1, x21, x25             /* txs_len = len - txs_off */
    add     x0, x20, x25
    bl      SYM(mako_sc_validate_ssz_txs_header)
    tbnz    x0, #63, .Lpsc_ret

    sub     x8, x21, x25             /* txs_len */
    stp     x23, x24, [x19, #SSZENV_FIXED_LEN]
    stp     x26, x25, [x19, #SSZENV_EXTRA_LEN]
    stp     x8, x0, [x19, #SSZENV_TXS_LEN]
    mov     x0, #MAKO_OK
    b       .Lpsc_ret

.Lpsc_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lpsc_ret
.Lpsc_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpsc_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sc_parse_ssz_container

/* --------------------------------------------------------------------------
 * 9. i64 mako_sc_decode_env_beacon_root(u8 *out_root32, const u8 *ssz_buf,
 *                                       u64 len)
 *    Decodes leading 32-byte parent_beacon_block_root from an SSZ
 *    BaseExecutionPayloadEnvelope. Returns MAKO_ERR_BOUNDS (-4) if len < 32,
 *    0 if all-zero (None), or 1 if non-zero (Some).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_decode_env_beacon_root
    cmp     x2, #32
    b.lo    .Ldbr_bounds
    ldp     x3, x4, [x1]
    ldp     x5, x6, [x1, #16]
    stp     x3, x4, [x0]
    stp     x5, x6, [x0, #16]
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x3, x3, x5
    cmp     x3, #0
    cset    x0, ne
    ret
.Ldbr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_sc_decode_env_beacon_root

/* --------------------------------------------------------------------------
 * 10. void mako_sc_sidecar_init_empty(MakoPayloadSidecar *out)
 *     Pre-Ecotone default sidecar (kind = 0, roots zeroed).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_sidecar_init_empty
    str     xzr, [x0, #SC_KIND]
    stp     xzr, xzr, [x0, #SC_BEACON_ROOT]
    stp     xzr, xzr, [x0, #(SC_BEACON_ROOT + 16)]
    stp     xzr, xzr, [x0, #SC_REQUESTS_HASH]
    stp     xzr, xzr, [x0, #(SC_REQUESTS_HASH + 16)]
    ret
FN_END mako_sc_sidecar_init_empty

/* --------------------------------------------------------------------------
 * 11. void mako_sc_sidecar_init_v3(MakoPayloadSidecar *out,
 *                                  const u8 *beacon_root32)
 *     Ecotone / Cancun sidecar (kind = 1, beacon root set, req_hash zeroed).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_sidecar_init_v3
    mov     x2, #MAKO_SC_SIDECAR_V3
    str     x2, [x0, #SC_KIND]
    ldp     x3, x4, [x1]
    ldp     x5, x6, [x1, #16]
    stp     x3, x4, [x0, #SC_BEACON_ROOT]
    stp     x5, x6, [x0, #(SC_BEACON_ROOT + 16)]
    stp     xzr, xzr, [x0, #SC_REQUESTS_HASH]
    stp     xzr, xzr, [x0, #(SC_REQUESTS_HASH + 16)]
    ret
FN_END mako_sc_sidecar_init_v3

/* --------------------------------------------------------------------------
 * 12. void mako_sc_sidecar_init_v4(MakoPayloadSidecar *out,
 *                                  const u8 *beacon_root32,
 *                                  const u8 *req_hash32)
 *     Isthmus / Prague sidecar (kind = 2, both beacon root & requests hash).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_sidecar_init_v4
    mov     x3, #MAKO_SC_SIDECAR_V4
    str     x3, [x0, #SC_KIND]
    ldp     x4, x5, [x1]
    ldp     x6, x7, [x1, #16]
    stp     x4, x5, [x0, #SC_BEACON_ROOT]
    stp     x6, x7, [x0, #(SC_BEACON_ROOT + 16)]
    ldp     x4, x5, [x2]
    ldp     x6, x7, [x2, #16]
    stp     x4, x5, [x0, #SC_REQUESTS_HASH]
    stp     x6, x7, [x0, #(SC_REQUESTS_HASH + 16)]
    ret
FN_END mako_sc_sidecar_init_v4

/* --------------------------------------------------------------------------
 * 13. u64 mako_sc_sidecar_from_flags(MakoPayloadSidecar *out,
 *                                    u64 has_beacon, const u8 *beacon_root32,
 *                                    u64 has_reqs, const u8 *req_hash32)
 *     Exact BaseExecutionPayloadSidecar::from_block match:
 *       (Some, Some) -> V4 (2)
 *       (Some, None) -> V3 (1)
 *       (None, _)    -> Empty/Default (0)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_sidecar_from_flags
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x1, .Lsff_empty
    cbz     x3, .Lsff_v3
    mov     x1, x2
    mov     x2, x4
    bl      SYM(mako_sc_sidecar_init_v4)
    mov     x0, #MAKO_SC_SIDECAR_V4
    ldp     x29, x30, [sp], #16
    ret
.Lsff_v3:
    mov     x1, x2
    bl      SYM(mako_sc_sidecar_init_v3)
    mov     x0, #MAKO_SC_SIDECAR_V3
    ldp     x29, x30, [sp], #16
    ret
.Lsff_empty:
    bl      SYM(mako_sc_sidecar_init_empty)
    mov     x0, #MAKO_SC_SIDECAR_NONE
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_sc_sidecar_from_flags

/* --------------------------------------------------------------------------
 * 14. u64 mako_sc_sidecar_validate_base(const MakoPayloadSidecar *sc,
 *                                       u64 version, u64 blob_hash_count,
 *                                       u64 el_req_count)
 *     Validates Engine API V1..V4 sidecar invariants on Base:
 *       - version in 1..4 (else BAD_VERSION=1)
 *       - blob_hash_count == 0 (else NONEMPTY_BLOBS=2)
 *       - el_req_count == 0 (else NONEMPTY_REQS=3)
 *       - V1/V2 -> kind==0; V3 -> kind==1; V4 -> kind==2 (else KIND_MISMATCH=4)
 *       - V4 -> requests_hash == EMPTY_REQUESTS_HASH (else BAD_REQ_HASH=5)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_sidecar_validate_base
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     x4, x1, #1
    cmp     x4, #3
    b.hi    .Lsvb_ver
    cbnz    x2, .Lsvb_blobs
    cbnz    x3, .Lsvb_reqs

    ldr     x5, [x0, #SC_KIND]
    cmp     x1, #3
    b.lo    .Lsvb_v12
    b.eq    .Lsvb_v3

    cmp     x5, #MAKO_SC_SIDECAR_V4
    b.ne    .Lsvb_kind
    add     x0, x0, #SC_REQUESTS_HASH
    bl      SYM(mako_is_empty_requests_hash)
    cmp     x0, #0
    mov     x1, #MAKO_SC_VALID_BAD_REQ_HASH
    csel    x0, xzr, x1, ne
    ldp     x29, x30, [sp], #16
    ret

.Lsvb_v12:
    cmp     x5, #MAKO_SC_SIDECAR_NONE
    b.ne    .Lsvb_kind
    mov     x0, #MAKO_SC_VALID_OK
    ldp     x29, x30, [sp], #16
    ret

.Lsvb_v3:
    cmp     x5, #MAKO_SC_SIDECAR_V3
    b.ne    .Lsvb_kind
    mov     x0, #MAKO_SC_VALID_OK
    ldp     x29, x30, [sp], #16
    ret

.Lsvb_ver:
    mov     x0, #MAKO_SC_VALID_BAD_VERSION
    ldp     x29, x30, [sp], #16
    ret
.Lsvb_blobs:
    mov     x0, #MAKO_SC_VALID_NONEMPTY_BLOBS
    ldp     x29, x30, [sp], #16
    ret
.Lsvb_reqs:
    mov     x0, #MAKO_SC_VALID_NONEMPTY_REQS
    ldp     x29, x30, [sp], #16
    ret
.Lsvb_kind:
    mov     x0, #MAKO_SC_VALID_KIND_MISMATCH
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_sc_sidecar_validate_base

/* --------------------------------------------------------------------------
 * 15. u64 mako_sc_payload_ready_matches(const MakoPayloadReady *ready,
 *                                       u64 active_id,
 *                                       const u8 *active_parent32)
 *     Returns 1 iff ready->payload_id == active_id AND
 *     ready->parent_hash == active_parent32, else 0.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_payload_ready_matches
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x3, [x0, #PREADY_ID]
    cmp     x3, x1
    b.ne    .Lprm_no
    add     x0, x0, #PREADY_PARENT
    mov     x1, x2
    bl      SYM(mako_b256_eq)
    ldp     x29, x30, [sp], #16
    ret
.Lprm_no:
    mov     x0, #0
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_sc_payload_ready_matches

/* --------------------------------------------------------------------------
 * 16. u64 mako_sc_tx_type_is_base_valid(u64 tx_type)
 *     OpTxType::ALL: 1 iff tx_type in {0x00, 0x01, 0x02, 0x04, 0x79, 0x7e}.
 *     Rejects EIP-4844 blob tx (0x03) on Base.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_tx_type_is_base_valid
    cmp     x0, #2
    b.ls    .Ltv_yes
    mov     x1, #0x79
    mov     x2, #0x7e
    cmp     x0, #4
    ccmp    x0, x1, #4, ne
    ccmp    x0, x2, #4, ne
    cset    x0, eq
    ret
.Ltv_yes:
    mov     x0, #1
    ret
FN_END mako_sc_tx_type_is_base_valid

/* --------------------------------------------------------------------------
 * 17. u64 mako_sc_tx_type_is_pooled(u64 tx_type)
 *     BasePooledTransaction: 1 iff tx_type in {0x00, 0x01, 0x02, 0x04, 0x79}.
 *     Rejects blobs (0x03) and deposits (0x7e).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_tx_type_is_pooled
    cmp     x0, #2
    b.ls    .Ltp_yes
    mov     x1, #0x79
    cmp     x0, #4
    ccmp    x0, x1, #4, ne
    cset    x0, eq
    ret
.Ltp_yes:
    mov     x0, #1
    ret
FN_END mako_sc_tx_type_is_pooled

/* --------------------------------------------------------------------------
 * 18. u64 mako_sc_tx_type_has_single_ecdsa(u64 tx_type)
 *     1 iff tx_type in {0x00, 0x01, 0x02, 0x04} (excludes BaseTx 0x79 and
 *     Deposit 0x7e).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_tx_type_has_single_ecdsa
    cmp     x0, #2
    b.ls    .Lte_yes
    cmp     x0, #4
    cset    x0, eq
    ret
.Lte_yes:
    mov     x0, #1
    ret
FN_END mako_sc_tx_type_has_single_ecdsa

/* --------------------------------------------------------------------------
 * 19. i64 mako_sc_check_2718_canonical_prefix(const u8 *raw, u64 len,
 *                                             u64 is_everest_active,
 *                                             u64 allow_deposit)
 *     Canonical EIP-2718 envelope prefix + Everest/deposit gating:
 *       - len == 0                   -> MAKO_ERR_RLP_SYNTAX (-5)
 *       - raw[0] >= 0xc0             -> 0 (legacy untagged RLP list)
 *       - raw[0] == 0x00             -> MAKO_ERR_RLP_CANON (-6) (no 0x00 tag)
 *       - raw[0] in {1, 2, 4, 0x79, 0x7e}:
 *           - 0x79 && !everest       -> MAKO_ERR_INVALID (-1)
 *           - 0x7e && !allow_deposit -> MAKO_ERR_INVALID (-1)
 *           - len < 2                -> MAKO_ERR_RLP_SYNTAX (-5)
 *           - raw[1] < 0xc0          -> MAKO_ERR_RLP_CANON (-6)
 *           - else                   -> raw[0]
 *       - any other raw[0]           -> MAKO_ERR_RLP_CANON (-6)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_check_2718_canonical_prefix
    cbz     x1, .Lc27_syn
    ldrb    w4, [x0]
    cmp     w4, #0xc0
    b.hs    .Lc27_leg
    cmp     w4, #1
    ccmp    w4, #2, #4, ne
    ccmp    w4, #4, #4, ne
    b.eq    .Lc27_typed
    cmp     w4, #0x79
    b.eq    .Lc27_base
    cmp     w4, #0x7e
    b.eq    .Lc27_dep
    mov     x0, #MAKO_ERR_RLP_CANON
    ret

.Lc27_leg:
    mov     x0, #0
    ret
.Lc27_base:
    cbz     x2, .Lc27_inv
    b       .Lc27_typed
.Lc27_dep:
    cbz     x3, .Lc27_inv
.Lc27_typed:
    cmp     x1, #2
    b.lo    .Lc27_syn
    ldrb    w5, [x0, #1]
    cmp     w5, #0xc0
    b.lo    .Lc27_canon
    mov     x0, x4
    ret
.Lc27_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lc27_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Lc27_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    ret
FN_END mako_sc_check_2718_canonical_prefix

/* --------------------------------------------------------------------------
 * 20. void mako_sc_event_id_part(u8 *sha_ctx, const u8 *name, u64 name_len,
 *                                const u8 *val, u64 val_len)
 *     Exact EventIdBuilder::part streaming update:
 *       sha256_update(ctx, name, name_len)
 *       sha256_update(ctx, [0x00] || le64(val_len), 9)
 *       sha256_update(ctx, val, val_len)
 *       sha256_update(ctx, [0xff], 1)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sc_event_id_part
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    mov     x19, x0                  /* sha_ctx */
    mov     x20, x3                  /* val */
    mov     x21, x4                  /* val_len */

    /* Stack [48..57]: 0x00 || le64(val_len) || 0xff */
    strb    wzr, [sp, #48]
    stur    x21, [sp, #49]
    mov     w8, #0xff
    strb    w8, [sp, #57]

    /* x0=sha_ctx, x1=name, x2=name_len already in place */
    bl      SYM(mako_sha256_update)

    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #9
    bl      SYM(mako_sha256_update)

    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_update)

    mov     x0, x19
    add     x1, sp, #57
    mov     x2, #1
    bl      SYM(mako_sha256_update)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sc_event_id_part
