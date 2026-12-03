/*
 * src/common/consensus/base_time.S — Base native 200 ms BaseTime predeploy
 * metadata deposit codec/validator and Denim sub-second timestamp schedule.
 *
 * Matches base/base crates/common/consensus/src/base_time.rs and
 * crates/common/genesis/src/schedule.rs (DenimTimestampSchedule).
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* --------------------------------------------------------------------------
 * mako_sat_mul_u64(u64 a, u64 b) -> u64
 * Exact unsigned 64-bit saturating multiplication: min(a * b, UINT64_MAX).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_sat_mul_u64
        mul     x2, x0, x1
        umulh   x3, x0, x1
        cmp     x3, #0
        csinv   x0, x2, xzr, eq
        ret
FN_END mako_sat_mul_u64

/* --------------------------------------------------------------------------
 * mako_basetime_is_valid_millis(u64 ms_part) -> u64
 * Branchless O(1): returns 1 iff ms_part < 1000 && ms_part % 200 == 0
 * (i.e. ms_part in {0, 200, 400, 600, 800}), else 0.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_basetime_is_valid_millis
        cmp     x0, #0
        cset    x1, eq
        cmp     x0, #200
        cset    x2, eq
        orr     x1, x1, x2
        cmp     x0, #400
        cset    x2, eq
        orr     x1, x1, x2
        cmp     x0, #600
        cset    x2, eq
        orr     x1, x1, x2
        cmp     x0, #800
        cset    x2, eq
        orr     x0, x1, x2
        ret
FN_END mako_basetime_is_valid_millis

/* --------------------------------------------------------------------------
 * mako_basetime_decode_slot(const u8 *slot32) -> u64
 * Extracts big-endian u16 timestamp_millis_part at bytes 30..31 of slot 0.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_basetime_decode_slot
        ldrb    w1, [x0, #30]
        ldrb    w2, [x0, #31]
        orr     w0, w2, w1, lsl #8
        ret
FN_END mako_basetime_decode_slot

/* --------------------------------------------------------------------------
 * mako_basetime_encode_calldata(u8 *out36, u64 ms_part) -> i64
 * Encodes setTimestampMillisPart(uint16) ABI calldata:
 *   [0x86, 0xbd, 0xf3, 0x94] || [0u8; 30] || be16(ms_part).
 * Returns MAKO_OK or MAKO_ERR_INVALID (leaving out36 untouched).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_basetime_encode_calldata
        cmp     x1, #0
        cset    x2, eq
        cmp     x1, #200
        cset    x3, eq
        orr     x2, x2, x3
        cmp     x1, #400
        cset    x3, eq
        orr     x2, x2, x3
        cmp     x1, #600
        cset    x3, eq
        orr     x2, x2, x3
        cmp     x1, #800
        cset    x3, eq
        orr     x2, x2, x3
        cbz     x2, .Lbt_enc_bad
        /* Selector [0x86, 0xbd, 0xf3, 0x94] in LE u32 = 0x94f3bd86 */
        movz    w2, #0xbd86
        movk    w2, #0x94f3, lsl #16
        str     w2, [x0, #0]
        str     xzr, [x0, #4]
        str     xzr, [x0, #12]
        str     xzr, [x0, #20]
        str     wzr, [x0, #28]
        strh    wzr, [x0, #32]
        lsr     w2, w1, #8
        strb    w2, [x0, #34]
        strb    w1, [x0, #35]
        mov     x0, #MAKO_OK
        ret
.Lbt_enc_bad:
        mov     x0, #MAKO_ERR_INVALID
        ret
FN_END mako_basetime_encode_calldata

/* --------------------------------------------------------------------------
 * mako_basetime_decode_calldata(u64 *out_ms, const u8 *buf, u64 len) -> i64
 * Strictly validates 36-byte setTimestampMillisPart(uint16) calldata:
 * exact length 36, selector 0x86bdf394, 30 zero padding bytes, valid 200ms slot.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_basetime_decode_calldata
        cmp     x2, #MAKO_BASETIME_CALLDATA_LEN
        b.ne    .Lbt_dec_bad
        ldr     w3, [x1, #0]
        movz    w4, #0xbd86
        movk    w4, #0x94f3, lsl #16
        cmp     w3, w4
        b.ne    .Lbt_dec_bad
        ldr     x3, [x1, #4]
        ldr     x4, [x1, #12]
        orr     x3, x3, x4
        ldr     x4, [x1, #20]
        orr     x3, x3, x4
        ldr     w4, [x1, #28]
        orr     x3, x3, x4
        ldrh    w4, [x1, #32]
        orr     x3, x3, x4
        cbnz    x3, .Lbt_dec_bad
        ldrb    w3, [x1, #34]
        ldrb    w4, [x1, #35]
        orr     w3, w4, w3, lsl #8
        cmp     x3, #0
        cset    x4, eq
        cmp     x3, #200
        cset    x5, eq
        orr     x4, x4, x5
        cmp     x3, #400
        cset    x5, eq
        orr     x4, x4, x5
        cmp     x3, #600
        cset    x5, eq
        orr     x4, x4, x5
        cmp     x3, #800
        cset    x5, eq
        orr     x4, x4, x5
        cbz     x4, .Lbt_dec_bad
        str     x3, [x0]
        mov     x0, #MAKO_OK
        ret
.Lbt_dec_bad:
        mov     x0, #MAKO_ERR_INVALID
        ret
FN_END mako_basetime_decode_calldata

/* --------------------------------------------------------------------------
 * mako_basetime_timestamp_ms(u64 *out_ms, u64 sec, u64 ms_part) -> i64
 * Validates ms_part in {0, 200, 400, 600, 800} and computes overflow-checked
 * sec * 1000 + ms_part. Returns MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_OVERFLOW.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_basetime_timestamp_ms
        cmp     x2, #0
        cset    x3, eq
        cmp     x2, #200
        cset    x4, eq
        orr     x3, x3, x4
        cmp     x2, #400
        cset    x4, eq
        orr     x3, x3, x4
        cmp     x2, #600
        cset    x4, eq
        orr     x3, x3, x4
        cmp     x2, #800
        cset    x4, eq
        orr     x3, x3, x4
        cbz     x3, .Lbt_ts_inv
        mov     x5, #1000
        mul     x3, x1, x5
        umulh   x4, x1, x5
        cbnz    x4, .Lbt_ts_ovf
        adds    x3, x3, x2
        b.cs    .Lbt_ts_ovf
        str     x3, [x0]
        mov     x0, #MAKO_OK
        ret
.Lbt_ts_inv:
        mov     x0, #MAKO_ERR_INVALID
        ret
.Lbt_ts_ovf:
        mov     x0, #MAKO_ERR_OVERFLOW
        ret
FN_END mako_basetime_timestamp_ms

/* --------------------------------------------------------------------------
 * mako_basetime_validate_deposit(u64 *out_ms, const MakoTx *tx, u64 blk_num)
 * Full BaseTimeUpdateTx::validate_deposit check:
 *   type == 0x7e, HAS_TO && !IS_SYSTEM_TX, gas_limit == 1_000_000,
 *   mint == 0, value == 0, from == DEPOSITOR_ACCOUNT, to == BASE_TIME,
 *   source_hash == mako_source_hash_base_time(blk_num), valid 36B calldata.
 * Frame (96B): [sp+0..15]=fp/lr, [sp+16..47]=x19..x22, [sp+48..79]=hash32.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_basetime_validate_deposit
        stp     x29, x30, [sp, #-96]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        stp     x21, x22, [sp, #32]
        mov     x19, x0
        mov     x20, x1
        mov     x21, x2

        ldr     x3, [x20, #TX_TYPE]
        cmp     x3, #MAKO_TX_DEPOSIT
        b.ne    .Lbvd_bad
        ldr     x3, [x20, #TX_FLAGS]
        mov     x4, #(TX_FLAGS_HAS_TO | TX_FLAGS_IS_SYSTEM_TX)
        and     x3, x3, x4
        cmp     x3, #TX_FLAGS_HAS_TO
        b.ne    .Lbvd_bad
        ldr     x3, [x20, #TX_GAS_LIMIT]
        movz    x4, #0x4240
        movk    x4, #0x000f, lsl #16
        cmp     x3, x4
        b.ne    .Lbvd_bad
        ldp     x3, x4, [x20, #TX_MINT_LO]
        orr     x3, x3, x4
        ldp     x4, x5, [x20, #TX_VALUE]
        orr     x3, x3, x4
        orr     x3, x3, x5
        ldp     x4, x5, [x20, #(TX_VALUE + 16)]
        orr     x3, x3, x4
        orr     x3, x3, x5
        cbnz    x3, .Lbvd_bad

        add     x0, x20, #TX_FROM
        bl      SYM(mako_predeploy_is_depositor)
        cmp     x0, #1
        b.ne    .Lbvd_bad

        add     x0, x20, #TX_TO
        bl      SYM(mako_predeploy_classify)
        cmp     x0, #MAKO_PREDEPLOY_BASE_TIME
        b.ne    .Lbvd_bad

        add     x0, sp, #48
        mov     x1, x21
        bl      SYM(mako_source_hash_base_time)

        ldp     x3, x4, [sp, #48]
        ldp     x5, x6, [x20, #TX_SOURCE_HASH]
        eor     x3, x3, x5
        eor     x4, x4, x6
        orr     x3, x3, x4
        ldp     x4, x5, [sp, #64]
        ldp     x6, x7, [x20, #(TX_SOURCE_HASH + 16)]
        eor     x4, x4, x6
        eor     x5, x5, x7
        orr     x3, x3, x4
        orr     x3, x3, x5
        cbnz    x3, .Lbvd_bad

        mov     x0, x19
        ldr     x1, [x20, #TX_INPUT]
        ldr     x2, [x20, #(TX_INPUT + 8)]
        bl      SYM(mako_basetime_decode_calldata)
        b       .Lbvd_ret
.Lbvd_bad:
        mov     x0, #MAKO_ERR_INVALID
.Lbvd_ret:
        ldp     x21, x22, [sp, #32]
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #96
        ret
FN_END mako_basetime_validate_deposit

/* --------------------------------------------------------------------------
 * mako_denim_activation_block(const MakoDenimSchedule *sched) -> u64
 * Returns L2 block offset from genesis at which Denim activates:
 *   div_ceil(sat_sub(activation_ts, genesis_ts), legacy_interval).
 * Returns 0 defensively if legacy_interval == 0.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_denim_activation_block
        ldr     x1, [x0, #DENIM_SCHED_GENESIS_TS]
        ldr     x2, [x0, #DENIM_SCHED_LEGACY_INTERVAL]
        ldr     x3, [x0, #DENIM_SCHED_ACTIVATION_TS]
        cbz     x2, .Ldab_zero
        subs    x4, x3, x1
        csel    x4, x4, xzr, hs
        udiv    x5, x4, x2
        msub    x6, x5, x2, x4
        cmp     x6, #0
        cinc    x0, x5, ne
        ret
.Ldab_zero:
        mov     x0, #0
        ret
FN_END mako_denim_activation_block

/* --------------------------------------------------------------------------
 * mako_denim_is_subsecond_active(const MakoDenimSchedule *sched, u64 blk) -> u64
 * Returns 1 iff sat_sub(blk, genesis_block_number) >= denim_activation_block.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_denim_is_subsecond_active
        stp     x29, x30, [sp, #-32]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        ldr     x2, [x0, #DENIM_SCHED_GENESIS_NUM]
        subs    x19, x1, x2
        csel    x19, x19, xzr, hs
        bl      SYM(mako_denim_activation_block)
        cmp     x19, x0
        cset    x0, hs
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #32
        ret
FN_END mako_denim_is_subsecond_active

/* --------------------------------------------------------------------------
 * mako_denim_block_timestamp_ms(const MakoDenimSchedule *sched, u64 blk) -> u64
 * Exact DenimTimestampSchedule::block_timestamp_millis with saturating math.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_denim_block_timestamp_ms
        stp     x29, x30, [sp, #-48]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        stp     x21, x22, [sp, #32]
        ldr     x2, [x0, #DENIM_SCHED_GENESIS_NUM]
        ldr     x20, [x0, #DENIM_SCHED_GENESIS_TS]
        ldr     x21, [x0, #DENIM_SCHED_LEGACY_INTERVAL]
        subs    x19, x1, x2
        csel    x19, x19, xzr, hs
        bl      SYM(mako_denim_activation_block)
        mov     x22, x0
        cmp     x19, x22
        b.hs    .Ldt_post
        /* Pre-Denim: sat_mul(sat_add(gen_ts, sat_mul(since, interval)), 1000) */
        mov     x0, x19
        mov     x1, x21
        bl      SYM(mako_sat_mul_u64)
        adds    x0, x20, x0
        csinv   x0, x0, xzr, cc
        mov     x1, #1000
        bl      SYM(mako_sat_mul_u64)
        b       .Ldt_done
.Ldt_post:
        /* Post-Denim:
         * act_ms = sat_mul(sat_add(gen_ts, sat_mul(act_blk, interval)), 1000)
         * delta_ms = sat_mul(since - act_blk, 200)
         * result = sat_add(act_ms, delta_ms)
         */
        mov     x0, x22
        mov     x1, x21
        bl      SYM(mako_sat_mul_u64)
        adds    x0, x20, x0
        csinv   x0, x0, xzr, cc
        mov     x1, #1000
        bl      SYM(mako_sat_mul_u64)
        mov     x20, x0
        sub     x0, x19, x22
        mov     x1, #MAKO_L2_BLOCK_MS
        bl      SYM(mako_sat_mul_u64)
        adds    x0, x20, x0
        csinv   x0, x0, xzr, cc
.Ldt_done:
        ldp     x21, x22, [sp, #32]
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #48
        ret
FN_END mako_denim_block_timestamp_ms

/* --------------------------------------------------------------------------
 * mako_denim_block_timestamp_parts(u64 *out_sec, u64 *out_ms,
 *                                  const MakoDenimSchedule *sched, u64 blk)
 * Splits deterministic millisecond timestamp into (ms / 1000, ms % 1000).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_denim_block_timestamp_parts
        stp     x29, x30, [sp, #-32]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        mov     x19, x0
        mov     x20, x1
        mov     x0, x2
        mov     x1, x3
        bl      SYM(mako_denim_block_timestamp_ms)
        mov     x2, #1000
        udiv    x3, x0, x2
        msub    x4, x3, x2, x0
        str     x3, [x19]
        str     x4, [x20]
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #32
        ret
FN_END mako_denim_block_timestamp_parts
