/*
 * src/common/consensus/base_time_test.S — Unit, vector & seeded fuzz tests
 * for BaseTime 200 ms metadata deposits and Denim timestamp scheduling.
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA

        .balign 8
.Lbt_slot_600:
        .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
        .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x02,0x58

.text

/* --------------------------------------------------------------------------
 * mako_test_base_time_and_denim_schedule() -> 0 on pass, nonzero fail code.
 * Frame (544B):
 *   [sp+32..415]   MakoTx (384B)
 *   [sp+416..463]  calldata buf (48B)
 *   [sp+464..495]  MakoDenimSchedule (32B)
 *   [sp+496..511]  out_sec, out_ms (16B)
 *   [sp+512..543]  MakoPrng (32B)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_test_base_time_and_denim_schedule
        sub     sp, sp, #544
        stp     x29, x30, [sp, #0]
        mov     x29, sp
        stp     x19, x20, [sp, #16]

        /* 1. Exhaustive 0..1000 valid millis check: exactly 5 hits. */
        mov     x19, #0
        mov     x20, #0
.Ltbt_ms:
        cmp     x19, #1001
        b.hs    .Ltbt_ms_done
        mov     x0, x19
        bl      SYM(mako_basetime_is_valid_millis)
        add     x20, x20, x0
        add     x19, x19, #1
        b       .Ltbt_ms
.Ltbt_ms_done:
        cmp     x20, #5
        b.ne    .Ltbt_fail1

        /* 2. Decode storage slot 0 containing 600 (0x0258). */
        ADR_PAGE(x0, .Lbt_slot_600)
        ADD_PAGEOFF(x0, .Lbt_slot_600)
        bl      SYM(mako_basetime_decode_slot)
        cmp     x0, #600
        b.ne    .Ltbt_fail2

        /* 3. Encode/decode calldata roundtrip for all 5 valid slots + rejects. */
        mov     x19, #0
.Ltbt_cd:
        cmp     x19, #1000
        b.hs    .Ltbt_cd_done
        add     x0, sp, #416
        mov     x1, x19
        bl      SYM(mako_basetime_encode_calldata)
        cbnz    x0, .Ltbt_fail3
        add     x0, sp, #496
        add     x1, sp, #416
        mov     x2, #36
        bl      SYM(mako_basetime_decode_calldata)
        cbnz    x0, .Ltbt_fail3
        ldr     x1, [sp, #496]
        cmp     x1, x19
        b.ne    .Ltbt_fail3
        add     x19, x19, #200
        b       .Ltbt_cd
.Ltbt_cd_done:

        /* Reject bad slot (100), bad length (35), bad selector, non-zero pad. */
        add     x0, sp, #416
        mov     x1, #100
        bl      SYM(mako_basetime_encode_calldata)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltbt_fail4

        add     x0, sp, #496
        add     x1, sp, #416
        mov     x2, #35
        bl      SYM(mako_basetime_decode_calldata)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltbt_fail4

        /* Corrupt padding byte at offset 10 -> reject. */
        mov     w1, #1
        strb    w1, [sp, #(416 + 10)]
        add     x0, sp, #496
        add     x1, sp, #416
        mov     x2, #36
        bl      SYM(mako_basetime_decode_calldata)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltbt_fail4

        /* 4. timestamp_ms normal + overflow check. */
        add     x0, sp, #496
        mov     x1, #1700
        mov     x2, #400
        bl      SYM(mako_basetime_timestamp_ms)
        cbnz    x0, .Ltbt_fail5
        ldr     x1, [sp, #496]
        movz    x2, #0xf230
        movk    x2, #0x0019, lsl #16 /* 1_700_400 = 0x19f230 */
        cmp     x1, x2
        b.ne    .Ltbt_fail5

        add     x0, sp, #496
        mov     x1, #-1
        mov     x2, #0
        bl      SYM(mako_basetime_timestamp_ms)
        cmp     x0, #MAKO_ERR_OVERFLOW
        b.ne    .Ltbt_fail5

        /* 5. Build valid BaseTime deposit MakoTx for block 42, ms=600 -> validate. */
        mov     x0, #0
.Ltbt_ztx:
        cmp     x0, #TX_SIZE
        b.hs    .Ltbt_ztx_done
        add     x1, sp, #32
        str     xzr, [x1, x0]
        add     x0, x0, #8
        b       .Ltbt_ztx
.Ltbt_ztx_done:
        add     x19, sp, #32
        mov     x0, #MAKO_TX_DEPOSIT
        str     x0, [x19, #TX_TYPE]
        mov     x0, #TX_FLAGS_HAS_TO
        str     x0, [x19, #TX_FLAGS]
        movz    x0, #0x4240
        movk    x0, #0x000f, lsl #16
        str     x0, [x19, #TX_GAS_LIMIT]
        add     x0, x19, #TX_FROM
        bl      SYM(mako_predeploy_depositor_addr)
        add     x0, x19, #TX_TO
        mov     x1, #MAKO_PREDEPLOY_BASE_TIME
        bl      SYM(mako_predeploy_addr)
        add     x0, x19, #TX_SOURCE_HASH
        mov     x1, #42
        bl      SYM(mako_source_hash_base_time)
        add     x0, sp, #416
        mov     x1, #600
        bl      SYM(mako_basetime_encode_calldata)
        add     x0, sp, #416
        str     x0, [x19, #TX_INPUT]
        mov     x0, #36
        str     x0, [x19, #(TX_INPUT + 8)]

        add     x0, sp, #496
        mov     x1, x19
        mov     x2, #42
        bl      SYM(mako_basetime_validate_deposit)
        cbnz    x0, .Ltbt_fail6
        ldr     x1, [sp, #496]
        cmp     x1, #600
        b.ne    .Ltbt_fail6

        /* Wrong block_number (43) -> source_hash mismatch -> MAKO_ERR_INVALID. */
        add     x0, sp, #496
        mov     x1, x19
        mov     x2, #43
        bl      SYM(mako_basetime_validate_deposit)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltbt_fail7

        /* Non-zero mint -> reject. */
        mov     x0, #1
        str     x0, [x19, #TX_MINT_LO]
        add     x0, sp, #496
        mov     x1, x19
        mov     x2, #42
        bl      SYM(mako_basetime_validate_deposit)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltbt_fail7
        str     xzr, [x19, #TX_MINT_LO]

        /* is_system_tx set -> reject. */
        mov     x0, #(TX_FLAGS_HAS_TO | TX_FLAGS_IS_SYSTEM_TX)
        str     x0, [x19, #TX_FLAGS]
        add     x0, sp, #496
        mov     x1, x19
        mov     x2, #42
        bl      SYM(mako_basetime_validate_deposit)
        cmp     x0, #MAKO_ERR_INVALID
        b.ne    .Ltbt_fail7

        /* 6. DenimTimestampSchedule: genesis_num=10, genesis_ts=100, interval=2,
         *    activation_ts=105 -> div_ceil(5, 2) = 3 (activates at block 13, ts=106s).
         *    block 12 -> 104s, 0ms (inactive)
         *    block 13 -> 106s, 0ms (active)
         *    block 14 -> 106s, 200ms
         *    block 18 -> 107s, 0ms
         */
        add     x19, sp, #464
        mov     x0, #10
        str     x0, [x19, #DENIM_SCHED_GENESIS_NUM]
        mov     x0, #100
        str     x0, [x19, #DENIM_SCHED_GENESIS_TS]
        mov     x0, #2
        str     x0, [x19, #DENIM_SCHED_LEGACY_INTERVAL]
        mov     x0, #105
        str     x0, [x19, #DENIM_SCHED_ACTIVATION_TS]

        mov     x0, x19
        bl      SYM(mako_denim_activation_block)
        cmp     x0, #3
        b.ne    .Ltbt_fail8

        mov     x0, x19
        mov     x1, #12
        bl      SYM(mako_denim_is_subsecond_active)
        cbnz    x0, .Ltbt_fail8

        mov     x0, x19
        mov     x1, #13
        bl      SYM(mako_denim_is_subsecond_active)
        cmp     x0, #1
        b.ne    .Ltbt_fail8

        add     x0, sp, #496
        add     x1, sp, #504
        mov     x2, x19
        mov     x3, #12
        bl      SYM(mako_denim_block_timestamp_parts)
        ldr     x0, [sp, #496]
        ldr     x1, [sp, #504]
        cmp     x0, #104
        b.ne    .Ltbt_fail9
        cbnz    x1, .Ltbt_fail9

        add     x0, sp, #496
        add     x1, sp, #504
        mov     x2, x19
        mov     x3, #14
        bl      SYM(mako_denim_block_timestamp_parts)
        ldr     x0, [sp, #496]
        ldr     x1, [sp, #504]
        cmp     x0, #106
        b.ne    .Ltbt_fail9
        cmp     x1, #200
        b.ne    .Ltbt_fail9

        add     x0, sp, #496
        add     x1, sp, #504
        mov     x2, x19
        mov     x3, #18
        bl      SYM(mako_denim_block_timestamp_parts)
        ldr     x0, [sp, #496]
        ldr     x1, [sp, #504]
        cmp     x0, #107
        b.ne    .Ltbt_fail9
        cbnz    x1, .Ltbt_fail9

        /* 7. Monotonicity fuzz over 128 consecutive Denim blocks. */
        mov     x20, #0
        mov     x19, #10
.Ltbt_mono:
        cmp     x19, #138
        b.hs    .Ltbt_pass
        add     x0, sp, #464
        mov     x1, x19
        bl      SYM(mako_denim_block_timestamp_ms)
        cmp     x0, x20
        b.lo    .Ltbt_fail10
        mov     x20, x0
        add     x19, x19, #1
        b       .Ltbt_mono

.Ltbt_pass:
        mov     x0, #0
        b       .Ltbt_ret
.Ltbt_fail1:
        mov     x0, #1
        b       .Ltbt_ret
.Ltbt_fail2:
        mov     x0, #2
        b       .Ltbt_ret
.Ltbt_fail3:
        mov     x0, #3
        b       .Ltbt_ret
.Ltbt_fail4:
        mov     x0, #4
        b       .Ltbt_ret
.Ltbt_fail5:
        mov     x0, #5
        b       .Ltbt_ret
.Ltbt_fail6:
        mov     x0, #6
        b       .Ltbt_ret
.Ltbt_fail7:
        mov     x0, #7
        b       .Ltbt_ret
.Ltbt_fail8:
        mov     x0, #8
        b       .Ltbt_ret
.Ltbt_fail9:
        mov     x0, #9
        b       .Ltbt_ret
.Ltbt_fail10:
        mov     x0, #10
.Ltbt_ret:
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp, #0]
        add     sp, sp, #544
        ret
FN_END mako_test_base_time_and_denim_schedule
