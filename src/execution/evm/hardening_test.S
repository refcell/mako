/* Phase 4 EVM consensus hardening & differential E2E test suite:
 *   1. mako_test_evm_eip7610_and_create_semantics (EIP-7610 non-empty storage CREATE2 collision,
 *      pre-existing balance account CREATE2 revert rollback & re-deploy, outer revert wiping child
 *      deployed code via EVM_JK_ACCT_CODE, CREATE insufficient balance preserving nonce & gas,
 *      CREATE inheriting real spec_id under Jovian vs Azul).
 *   2. mako_test_evm_sstore_full_matrix_and_refunds (EIP-2200 <=2300 exact 1-gas sentry boundary,
 *      clean/dirty SSTORE refund matrix, EIP-3529 1/5 cap, signed negative child refund discard on
 *      revert and propagation on success).
 *   3. mako_test_evm_eip150_deep_call_stack_stress (17-frame recursive self-CALL verifying exact
 *      EIP-150 63/64 decay, depth-16 partial revert isolation, and direct depth==1024 guard).
 *   4. mako_test_evm_block_differential_gas_bloom_receipts (5-tx heterogeneous Azul block checking
 *      cumulative gas, EIP-3529/7623 receipts, reverted-log exclusion, byte-for-byte LogsBloom OR,
 *      and exact-wei ETH conservation across senders, contracts, coinbase, and Base fee vaults). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

.text

/* ============================================================================
 * Shared BSS test arena (sized for 20 nested child frames + 5-tx block).
 * ============================================================================ */
SECTION_BSS
.balign 64
ht_state:       .space EVM_STATE_SIZE
ht_vt:          .space EVM_HVT_SIZE
ht_host:        .space EVM_HOST_SIZE
ht_env:         .space EVM_ENV_SIZE
ht_l1f:         .space EVM_L1F_SIZE
ht_accts:       .space (64 * EVM_AE_SIZE)
ht_slots:       .space (128 * EVM_SE_SIZE)
ht_trans:       .space (128 * EVM_TE_SIZE)
ht_jrn:         .space (1024 * EVM_JE_SIZE)
ht_logs:        .space (64 * EVM_LE_SIZE)
ht_arena:       .space (20 * EVM_CHILD_ARENA_STRIDE)
ht_code_arena:  .space 32768
ht_out:         .space 2048
ht_cdata:       .space 256
ht_req:         .space EVM_TXR_SIZE
ht_res:         .space EVM_TXO_SIZE
ht_breq:        .space EVM_BREQ_SIZE
ht_bres:        .space EVM_BRES_SIZE
ht_breqs_arr:   .space (5 * EVM_TXR_SIZE)
ht_brcpts_arr:  .space (5 * EVM_TXO_SIZE)
ht_bloom_ref:   .space 256
ht_frame_d:     .space EVM_FRAME_SIZE
ht_stack_d:     .space (1024 * 32)
ht_mem_d:       .space 1024
ht_rd_d:        .space 256

/* ============================================================================
 * Read-only addresses and hand-verified EVM bytecodes.
 * ============================================================================ */
SECTION_RODATA
.balign 8
ht_addr_sender:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA
    .byte 0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x11,0x22,0x33,0x44
ht_addr_sender2:
    .byte 0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB
    .byte 0xCC,0xDD,0xEE,0xFF,0x00,0x11,0x22,0x33,0x44,0x55
ht_addr_coinbase:
    .byte 0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB
    .byte 0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB,0xCB
ht_addr_factory:
    .byte 0xFA,0xC7,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01
ht_addr_contract_a:
    .byte 0xCA,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x0A
ht_addr_contract_b:
    .byte 0xCB,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x0B
ht_addr_eoa_sink:
    .byte 0xEE,0x0A,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x99

.balign 8
/* 1a/1b/1e. Generic CREATE2 factory (30 bytes):
 * calldata = salt(32B) || initcode(NB).
 * Returns (created_addr(32B) || returndatasize(32B)). */
ht_code_factory_c2:
    .byte 0x60,0x20,0x36,0x03,0x80,0x60,0x20,0x60,0x00,0x37
    .byte 0x60,0x00,0x35,0x90,0x60,0x00,0x34,0xF5,0x60,0x00
    .byte 0x52,0x3D,0x60,0x20,0x52,0x60,0x40,0x60,0x00,0xF3

/* Valid 1-byte deployer initcode (10 bytes): deploys 0x01. */
ht_init_valid_1b:
    .byte 0x60,0x01,0x60,0x00,0x53,0x60,0x01,0x60,0x00,0xF3

/* Reverting initcode (5 bytes): REVERT(0, 0). */
ht_init_revert:
    .byte 0x60,0x00,0x60,0x00,0xFD

/* Azul-only CLZ initcode (11 bytes): PUSH1 1; CLZ; PUSH1 0; SSTORE; deploys 1B 0x00. */
ht_init_clz:
    .byte 0x60,0x01,0x1E,0x60,0x00,0x55,0x60,0x01,0x60,0x00,0xF3

/* 1c. Contract B (29 bytes): CREATE(0, ht_init_valid_1b), then REVERT returning created_addr. */
ht_code_b_create_revert:
    .byte 0x69,0x60,0x01,0x60,0x00,0x53,0x60,0x01,0x60,0x00,0xF3
    .byte 0x60,0x00,0x52
    .byte 0x60,0x0A,0x60,0x16,0x60,0x00,0xF0
    .byte 0x60,0x00,0x52
    .byte 0x60,0x20,0x60,0x00,0xFD

/* 1c. Contract A (30 bytes): CALL(B) reading 32B revert data = created_addr,
 * returns (created_addr(32B), EXTCODESIZE(created_addr)(32B), call_ok(32B)). */
ht_code_a_check_revert:
    .byte 0x60,0x20,0x60,0x00,0x60,0x00,0x60,0x00,0x60,0x00
    .byte 0x60,0x00,0x35,0x5A,0xF1
    .byte 0x60,0x40,0x52
    .byte 0x60,0x00,0x51,0x3B,0x60,0x20,0x52
    .byte 0x60,0x60,0x60,0x00,0xF3

/* 1d. Insufficient-balance CREATE probe (28 bytes):
 * Records GAS before/after CREATE(value=1000, off=0, len=0), created_addr, and RDSZ. */
ht_code_create_insuff:
    .byte 0x5A,0x60,0x00,0x52
    .byte 0x60,0x00,0x60,0x00,0x61,0x03,0xE8,0xF0
    .byte 0x5A,0x60,0x20,0x52
    .byte 0x60,0x40,0x52
    .byte 0x3D,0x60,0x60,0x52
    .byte 0x60,0x80,0x60,0x00,0xF3

/* 2a. SSTORE sentry parent (25 bytes): CALL(gas=cd[32], addr=cd[0]), returns call_ok(32B). */
ht_code_sentry_parent:
    .byte 0x60,0x00,0x60,0x00,0x60,0x00,0x60,0x00,0x60,0x00
    .byte 0x60,0x00,0x35,0x60,0x20,0x35,0xF1
    .byte 0x60,0x00,0x52,0x60,0x20,0x60,0x00,0xF3

/* 2a. SSTORE sentry child (6 bytes): PUSH1 0; PUSH1 0; SSTORE; STOP. */
ht_code_sentry_child:
    .byte 0x60,0x00,0x60,0x00,0x55,0x00

/* 2b-1. SSTORE clean clear -> dirty unclear -> dirty restore (16 bytes). */
ht_code_sstore_tx1:
    .byte 0x60,0x00,0x60,0x01,0x55
    .byte 0x60,0xBB,0x60,0x01,0x55
    .byte 0x60,0xAA,0x60,0x01,0x55
    .byte 0x00

/* 2b-2. SSTORE clean set 0->0x42 -> dirty restore 0x42->0 (11 bytes). */
ht_code_sstore_tx2:
    .byte 0x60,0x42,0x60,0x02,0x55
    .byte 0x60,0x00,0x60,0x02,0x55
    .byte 0x00

/* 5D-1. EIP-3651 COINBASE BALANCE test (4 bytes): COINBASE, BALANCE, POP, STOP. */
ht_code_coinbase_bal:
    .byte 0x41,0x31,0x50,0x00

/* 2b-3. Self-calling negative-refund propagator / rollbacker (82 bytes):
 *   cd[0]==0 (root): SSTORE(3,0) (+4800), self-CALL(cd=[1]) (reverts -> discard -4800),
 *     if cd[32]!=0: self-CALL(cd=[2]) (commits -> propagate -4800), STOP.
 *   cd[0]==1: SSTORE(3,0x77) (-4800), REVERT(0,0).
 *   cd[0]==2: SSTORE(3,0x77) (-4800), STOP.
 * Exact byte offsets:
 *   00: 60 00 35          PUSH1 0; CALLDATALOAD (mode)
 *   03: 80 60 01 14       DUP1; PUSH1 1; EQ
 *   07: 60 3E 57          PUSH1 0x3E; JUMPI -> .child_rev (62)
 *   10: 60 02 14          PUSH1 2; EQ
 *   13: 60 4A 57          PUSH1 0x4A; JUMPI -> .child_ok (74)
 *   16: 60 00 60 03 55    SSTORE(3, 0)
 *   21: 60 01 60 00 52    MSTORE(0, 1)
 *   26: 60 00 60 00 60 20 60 00 60 00 30 5A F1 50  self-CALL(in=0..32) + POP
 *   40: 60 20 35 15       PUSH1 32; CALLDATALOAD; ISZERO
 *   44: 60 3D 57          PUSH1 0x3D; JUMPI -> .root_stop (61)
 *   47: 60 02 60 00 52    MSTORE(0, 2)
 *   52: 60 00 60 00 60 20 60 00 60 00 30 5A F1 50  self-CALL(in=0..32) + POP -> ends at 66?
 * Wait: recount exact byte offsets!
 *   26..39 = 14 bytes (60 00, 60 00, 60 20, 60 00, 60 00, 30, 5A, F1, 50) -> 26+14 = 40.
 *   40..43 = 4 bytes -> 44.
 *   44..46 = 3 bytes -> 47.
 *   47..51 = 5 bytes -> 52.
 *   52..65 = 14 bytes -> 66.
 *   66: 5B 00             JUMPDEST (.root_stop = 0x42 = 66); STOP
 *   68: 5B 50 60 77 60 03 55 60 00 60 00 FD  JUMPDEST (.child_rev = 0x44 = 68) (12B -> 80)
 *   80: 5B 60 77 60 03 55 00                 JUMPDEST (.child_ok  = 0x50 = 80) (7B -> 87) */
ht_code_sstore_selfref:
    .byte 0x60,0x00,0x35                         // 00..02
    .byte 0x80,0x60,0x01,0x14                    // 03..06
    .byte 0x60,0x44,0x57                         // 07..09 -> 0x44 (68)
    .byte 0x60,0x02,0x14                         // 10..12
    .byte 0x60,0x50,0x57                         // 13..15 -> 0x50 (80)
    .byte 0x60,0x00,0x60,0x03,0x55               // 16..20
    .byte 0x60,0x01,0x60,0x00,0x52               // 21..25
    .byte 0x60,0x00,0x60,0x00,0x60,0x20,0x60,0x00,0x60,0x00,0x30,0x5A,0xF1,0x50 // 26..39
    .byte 0x60,0x20,0x35,0x15                    // 40..43
    .byte 0x60,0x42,0x57                         // 44..46 -> 0x42 (66)
    .byte 0x60,0x02,0x60,0x00,0x52               // 47..51
    .byte 0x60,0x00,0x60,0x00,0x60,0x20,0x60,0x00,0x60,0x00,0x30,0x5A,0xF1,0x50 // 52..65
    .byte 0x5B,0x00                              // 66..67 (0x42)
    .byte 0x5B,0x50,0x60,0x77,0x60,0x03,0x55,0x60,0x00,0x60,0x00,0xFD // 68..79 (0x44)
    .byte 0x5B,0x60,0x77,0x60,0x03,0x55,0x00     // 80..86 (0x50) -> total 87 bytes

/* 3. EIP-150 17-frame recursive self-caller:
 *   cd[0]=d, cd[32]=max_d, cd[64]=revert_leaf.
 *   Stores GAS in TSTORE(d), marker (d+1) in TSTORE(100+d).
 *   If d == max_d: revert if revert_leaf!=0 else STOP.
 *   Else: self-CALL(gas=0xFFFFFFFF, in=[d+1, max_d, revert_leaf]), TSTORE(200+d, ok).
 *   If d != 0: STOP.
 *   If d == 0: copy TLOAD(0..16) -> mem[0..543], TLOAD(116) -> mem[544], TLOAD(215) -> mem[576],
 *     RETURN(0, 608).
 * Exact byte offsets:
 *   00: 5A 60 00 35 5D              GAS; cd[0]=d; TSTORE(d, gas)           (5B -> 05)
 *   05: 60 00 35 60 01 01           d+1                                    (6B -> 11)
 *   11: 60 00 35 60 64 01 5D        TSTORE(100+d, d+1)                     (7B -> 18)
 *   18: 60 00 35 60 20 35 14        d == max_d?                            (7B -> 25)
 *   25: 60 52 57                    JUMPI -> .leaf (82 = 0x52)             (3B -> 28)
 *   28: 60 00 35 60 01 01 60 00 52  MSTORE(0, d+1)                         (9B -> 37)
 *   37: 60 20 35 60 20 52           MSTORE(32, max_d)                      (6B -> 43)
 *   43: 60 40 35 60 40 52           MSTORE(64, revert_leaf)                (6B -> 49)
 *   49: 60 00 60 00 60 60 60 00 60 00 30 63 FF FF FF FF F1  CALL(maxgas)   (17B -> 66)
 *   66: 60 00 35 60 C8 01 5D        TSTORE(200+d, ok)                      (7B -> 73)
 *   73: 60 00 35 15                 d == 0?                                (4B -> 77)
 *   77: 60 5E 57                    JUMPI -> .root_dump (94 = 0x5E)        (3B -> 80)
 *   80: 00 00                       STOP; STOP (pad)                       (2B -> 82)
 *   82: 5B 60 40 35 15 60 5D 57     .leaf(0x52): if revert_leaf==0 -> 0x5D (8B -> 90)
 *   90: 60 00 60 00 FD              REVERT(0, 0)                           (5B -> 95? Wait!)
 * Recount 82..95: 82+8=90; 90+5=95; 95: 5B 00 (.leaf_stop=0x5F=95) (2B -> 97)
 *   97: 5B (.root_dump = 0x61 = 97):
 *     Loop i=0..16: PUSH1 0 (.loop = 0x64 = 100):
 *     97: 5B 60 00                  JUMPDEST; i=0                          (3B -> 100)
 *    100: 5B 80 60 11 14            .loop(0x64): DUP1; PUSH1 17; EQ        (5B -> 105)
 *    105: 60 7B 57                  JUMPI -> .dump_tail (123 = 0x7B)       (3B -> 108)
 *    108: 80 5C                     DUP1; TLOAD(i)                         (2B -> 110)
 *    110: 81 60 20 02 52            DUP2; 32; MUL; MSTORE(i*32, TLOAD(i))  (5B -> 115)
 *    115: 60 01 01                  i = i + 1                              (3B -> 118)
 *    118: 60 64 56                  JUMP -> .loop (100 = 0x64)             (3B -> 121)
 *    121: 00 00                     pad                                    (2B -> 123)
 *    123: 5B 50                     .dump_tail(0x7B): JUMPDEST; POP        (2B -> 125)
 *    125: 60 74 5C 61 02 20 52      TLOAD(116) -> MSTORE(544)              (7B -> 132)
 *    132: 60 D7 5C 61 02 40 52      TLOAD(215) -> MSTORE(576)              (7B -> 139)
 *    139: 61 02 60 60 00 F3         RETURN(0, 608)                         (6B -> 145) */
ht_code_eip150_recurse:
    .byte 0x5A,0x60,0x00,0x35,0x5D               // 00..04
    .byte 0x60,0x00,0x35,0x60,0x01,0x01          // 05..10
    .byte 0x60,0x00,0x35,0x60,0x64,0x01,0x5D     // 11..17
    .byte 0x60,0x00,0x35,0x60,0x20,0x35,0x14     // 18..24
    .byte 0x60,0x52,0x57                         // 25..27 -> 0x52 (82)
    .byte 0x60,0x00,0x35,0x60,0x01,0x01,0x60,0x00,0x52 // 28..36
    .byte 0x60,0x20,0x35,0x60,0x20,0x52          // 37..42
    .byte 0x60,0x40,0x35,0x60,0x40,0x52          // 43..48
    .byte 0x60,0x00,0x60,0x00,0x60,0x60,0x60,0x00,0x60,0x00,0x30,0x63,0xFF,0xFF,0xFF,0xFF,0xF1
    .byte 0x60,0x00,0x35,0x60,0xC8,0x01,0x5D     // 66..72
    .byte 0x60,0x00,0x35,0x15                    // 73..76
    .byte 0x60,0x61,0x57                         // 77..79 -> 0x61 (97)
    .byte 0x00,0x00                              // 80..81
    .byte 0x5B,0x60,0x40,0x35,0x15,0x60,0x5F,0x57 // 82..89 (.leaf=0x52 -> 0x5F=95)
    .byte 0x60,0x00,0x60,0x00,0xFD               // 90..94
    .byte 0x5B,0x00                              // 95..96 (.leaf_stop=0x5F)
    .byte 0x5B,0x60,0x00                         // 97..99 (.root_dump=0x61)
    .byte 0x5B,0x80,0x60,0x11,0x14               // 100..104 (.loop=0x64)
    .byte 0x60,0x7B,0x57                         // 105..107 -> 0x7B (123)
    .byte 0x80,0x5C                              // 108..109
    .byte 0x81,0x60,0x20,0x02,0x52               // 110..114
    .byte 0x60,0x01,0x01                         // 115..117
    .byte 0x60,0x64,0x56                         // 118..120 -> 0x64 (100)
    .byte 0x00,0x00                              // 121..122
    .byte 0x5B,0x50                              // 123..124 (.dump_tail=0x7B)
    .byte 0x60,0x74,0x5C,0x61,0x02,0x20,0x52     // 125..131
    .byte 0x60,0xD7,0x5C,0x61,0x02,0x40,0x52     // 132..138
    .byte 0x61,0x02,0x60,0x60,0x00,0xF3          // 139..144 -> total 145 bytes

/* 4. Block differential test bytecodes:
 *   ht_code_deploy_log2 (16 bytes): emits LOG2(topic1=0xAA, topic2=0xBB), deploys 1B 0x00. */
ht_code_deploy_log2:
    .byte 0x60,0xBB,0x60,0xAA,0x60,0x00,0x60,0x00,0xA2
    .byte 0x60,0x01,0x60,0x00,0xF3

/* ht_code_log_emitter (64 bytes):
 *   cd[0]==1: LOG1(t1=0x11), STOP.
 *   cd[0]==3: LOG3(t1=0x31, t2=0x32, t3=0x33), SSTORE(0, 0), STOP.
 *   cd[0]==4: LOG4(t1=0x41, t2=0x42, t3=0x43, t4=0x44), REVERT(0, 0).
 * Exact byte offsets:
 *   00: 60 00 35 80 60 01 14 60 15 57            mode==1 -> 21 (0x15)      (10B -> 10)
 *   10: 80 60 03 14 60 1E 57                     mode==3 -> 30 (0x1E)      (7B -> 17)
 *   17: 50 60 30 56                              POP; JUMP -> 48 (0x30)    (4B -> 21)
 *   21: 5B 50 60 11 60 00 60 00 A1 00            .m1(0x15): LOG1; STOP     (10B -> 31? Wait!)
 * Recount: 21 + 10 = 31 (0x1F)! Let's set .m3 = 0x1F (31), .m4 = 0x33 (51):
 *   21..30: 5B 50 60 11 60 00 60 00 A1 00        (10B -> 31 = 0x1F)
 *   31..50: 5B 50 60 33 60 32 60 31 60 00 60 00 A3 60 00 60 00 55 00 00 (20B -> 51 = 0x33)
 *   51..69: 5B 60 44 60 43 60 42 60 41 60 00 60 00 A4 60 00 60 00 FD   (19B -> 70) */
ht_code_log_emitter:
    .byte 0x60,0x00,0x35,0x80,0x60,0x01,0x14,0x60,0x15,0x57 // 00..09
    .byte 0x80,0x60,0x03,0x14,0x60,0x1F,0x57                // 10..16
    .byte 0x50,0x60,0x33,0x56                               // 17..20
    .byte 0x5B,0x50,0x60,0x11,0x60,0x00,0x60,0x00,0xA1,0x00 // 21..30 (0x15)
    .byte 0x5B,0x50,0x60,0x33,0x60,0x32,0x60,0x31,0x60,0x00,0x60,0x00,0xA3
    .byte 0x60,0x00,0x60,0x00,0x55,0x00,0x00                // 31..50 (0x1F)
    .byte 0x5B,0x60,0x44,0x60,0x43,0x60,0x42,0x60,0x41,0x60,0x00,0x60,0x00,0xA4
    .byte 0x60,0x00,0x60,0x00,0xFD                          // 51..69 (0x33) -> total 70 bytes

/* Phase 5A bytecodes. */
/* 5a-1. Reverting initcode (17 bytes): MSTORE(0, 0xDEADBEEFCAFEBABE); REVERT(24, 8). */
ht_p5_init_rev8:
    .byte 0x67,0xDE,0xAD,0xBE,0xEF,0xCA,0xFE,0xBA,0xBE
    .byte 0x60,0x00,0x52,0x60,0x08,0x60,0x18,0xFD

/* 5a-1. Parent CREATE revert probe (30 bytes): returns created(32B)||rdsz(32B)||rd(8B). */
ht_p5_parent_cr_rev:
    .byte 0x36,0x60,0x00,0x60,0x00,0x37
    .byte 0x36,0x60,0x00,0x60,0x00,0xF0
    .byte 0x60,0x00,0x52,0x3D,0x60,0x20,0x52
    .byte 0x3D,0x60,0x00,0x60,0x40,0x3E,0x60,0x48,0x60,0x00,0xF3

/* 5a-2. SSTORE clear + REVERT (10 bytes): SSTORE(1, 0); REVERT(0, 0). */
ht_p5_sstore_rev:
    .byte 0x60,0x00,0x60,0x01,0x55,0x60,0x00,0x60,0x00,0xFD

/* 5a-3. CALLCODE target (14 bytes): SSTORE(0, 0x42); return CALLVALUE(32B). */
ht_p5_cc_target:
    .byte 0x60,0x42,0x60,0x00,0x55,0x34,0x60,0x00,0x52,0x60,0x20,0x60,0x00,0xF3

/* 5a-3. CALLCODE caller (26 bytes): CALLCODE(50000, cd[0], cd[32]), returns (ok, ret32). */
ht_p5_cc_caller:
    .byte 0x60,0x20,0x60,0x20,0x60,0x00,0x60,0x00
    .byte 0x60,0x20,0x35,0x60,0x00,0x35,0x61,0xC3,0x50,0xF2
    .byte 0x60,0x00,0x52,0x60,0x40,0x60,0x00,0xF3

/* 5a-4. EIP-7702 delegate gas probe (51 bytes): two STATICCALLs to cd[0], returns (g1, g2). */
ht_p5_del_probe:
    .byte 0x5A,0x60,0x00,0x60,0x00,0x60,0x00,0x60,0x00,0x60,0x00,0x35,0x61,0x4E,0x20,0xFA,0x50
    .byte 0x5A,0x90,0x03,0x60,0x00,0x52
    .byte 0x5A,0x60,0x00,0x60,0x00,0x60,0x00,0x60,0x00,0x60,0x00,0x35,0x61,0x4E,0x20,0xFA,0x50
    .byte 0x5A,0x90,0x03,0x60,0x20,0x52,0x60,0x40,0x60,0x00,0xF3

ht_p5_stop_1b:
    .byte 0x00

ht_p5_exp_rev8:
    .byte 0xDE,0xAD,0xBE,0xEF,0xCA,0xFE,0xBA,0xBE
ht_p5_init_ret8:
    .byte 0x60,0x08,0x60,0x00,0xF3

.text

/* ============================================================================
 * Local helpers (reset harness, seed account, read account/slot, run tx).
 * ============================================================================ */

/* void ht_reset_world(u64 base_fee). */
ht_reset_world:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0

    ADR_PAGE(x0, ht_state)
    ADD_PAGEOFF(x0, ht_state)
    ADR_PAGE(x1, ht_accts)
    ADD_PAGEOFF(x1, ht_accts)
    mov     x2, #64
    ADR_PAGE(x3, ht_slots)
    ADD_PAGEOFF(x3, ht_slots)
    mov     x4, #128
    ADR_PAGE(x5, ht_trans)
    ADD_PAGEOFF(x5, ht_trans)
    mov     x6, #128
    bl      SYM(mako_evm_state_init)

    ADR_PAGE(x0, ht_state)
    ADD_PAGEOFF(x0, ht_state)
    ADR_PAGE(x1, ht_jrn)
    ADD_PAGEOFF(x1, ht_jrn)
    mov     x2, #1024
    ADR_PAGE(x3, ht_logs)
    ADD_PAGEOFF(x3, ht_logs)
    mov     x4, #64
    bl      SYM(mako_evm_state_bind_journal)

    ADR_PAGE(x0, ht_env)
    ADD_PAGEOFF(x0, ht_env)
    mov     x1, #EVM_ENV_SIZE
    bl      SYM(mako_bytes_zero)

    ADR_PAGE(x0, ht_env)
    ADD_PAGEOFF(x0, ht_env)
    add     x0, x0, #EVM_ENV_COINBASE
    ADR_PAGE(x1, ht_addr_coinbase)
    ADD_PAGEOFF(x1, ht_addr_coinbase)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)

    ADR_PAGE(x0, ht_env)
    ADD_PAGEOFF(x0, ht_env)
    mov     x1, #8453
    str     x1, [x0, #EVM_ENV_CHAINID]
    mov     x1, #100
    str     x1, [x0, #EVM_ENV_NUMBER]
    movz    x1, #0xF100, lsl #0
    movk    x1, #0x6553, lsl #16               // 1700000000
    str     x1, [x0, #EVM_ENV_TIMESTAMP]
    movz    x1, #0xC9FF, lsl #0
    movk    x1, #0x01CA, lsl #16               // 30,000,000 gas limit
    str     x1, [x0, #EVM_ENV_GASLIMIT]
    str     x19, [x0, #EVM_ENV_BASEFEE]

    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    ADR_PAGE(x1, ht_vt)
    ADD_PAGEOFF(x1, ht_vt)
    ADR_PAGE(x2, ht_state)
    ADD_PAGEOFF(x2, ht_state)
    ADR_PAGE(x3, ht_env)
    ADD_PAGEOFF(x3, ht_env)
    ADR_PAGE(x4, ht_arena)
    ADD_PAGEOFF(x4, ht_arena)
    movz    x5, #(20 * EVM_CHILD_ARENA_STRIDE & 0xFFFF)
    movk    x5, #((20 * EVM_CHILD_ARENA_STRIDE >> 16) & 0xFFFF), lsl #16
    bl      SYM(mako_evm_host_init)

    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    ADR_PAGE(x1, ht_code_arena)
    ADD_PAGEOFF(x1, ht_code_arena)
    mov     x2, #32768
    bl      SYM(mako_evm_host_bind_code_arena)

    ADR_PAGE(x0, ht_l1f)
    ADD_PAGEOFF(x0, ht_l1f)
    mov     x1, #EVM_L1F_SIZE
    bl      SYM(mako_bytes_zero)

    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* void ht_seed_acct(const u8 addr[20], u64 bal_lo, u64 nonce, const u8 *code, u64 clen). */
ht_seed_acct:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x1                          // bal
    mov     x20, x2                          // nonce
    mov     x21, x3                          // code
    mov     x22, x4                          // clen
    mov     x1, x0
    ADR_PAGE(x0, ht_state)
    ADD_PAGEOFF(x0, ht_state)
    add     x2, sp, #56
    bl      SYM(mako_evm_state_get_acct)
    ldr     x23, [sp, #56]
    ADR_PAGE(x3, ht_state)
    ADD_PAGEOFF(x3, ht_state)
    ldr     x4, [x3, #EVM_ST_ACCTS_PTR]
    add     x4, x4, x23, lsl #7
    stp     x19, xzr, [x4, #EVM_AE_BALANCE]
    stp     xzr, xzr, [x4, #(EVM_AE_BALANCE + 16)]
    str     x20, [x4, #EVM_AE_NONCE]
    stp     x21, x22, [x4, #EVM_AE_CODE_PTR]
    mov     x5, #EVM_AF_EXISTS
    str     x5, [x4, #EVM_AE_FLAGS]
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* void ht_seed_slot(const u8 addr[20], u64 key_lo, u64 val_lo). */
ht_seed_slot:
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    str     x1, [sp, #16]                    // key_u256
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    str     x2, [sp, #48]                    // val_u256
    mov     x1, x0                           // addr
    ADR_PAGE(x0, ht_state)
    ADD_PAGEOFF(x0, ht_state)
    add     x2, sp, #16                      // key
    add     x3, sp, #48                      // val
    add     x4, sp, #80                      // info (72B -> 80..151)
    bl      SYM(mako_evm_state_sstore)
    ADR_PAGE(x0, ht_state)
    ADD_PAGEOFF(x0, ht_state)
    bl      SYM(mako_evm_state_tx_reset)     // promote current -> original, clear journal/warm
    ldp     x29, x30, [sp], #192
    ret

/* u64 ht_get_slot_lo(const u8 addr[20], u64 key_lo). */
ht_get_slot_lo:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    str     x1, [sp, #16]
    mov     x1, x0
    ADR_PAGE(x0, ht_state)
    ADD_PAGEOFF(x0, ht_state)
    add     x2, sp, #16
    add     x3, sp, #48
    add     x4, sp, #80
    bl      SYM(mako_evm_state_sload)
    ldr     x0, [sp, #48]
    ldp     x29, x30, [sp], #96
    ret

/* EvmAcctEntry *ht_find_acct_ptr(const u8 addr[20]) -> ptr or 0. */
ht_find_acct_ptr:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x0
    ADR_PAGE(x0, ht_state)
    ADD_PAGEOFF(x0, ht_state)
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Lhfap_none
    ADR_PAGE(x1, ht_state)
    ADD_PAGEOFF(x1, ht_state)
    ldr     x2, [x1, #EVM_ST_ACCTS_PTR]
    add     x0, x2, x0, lsl #7
    ldp     x29, x30, [sp], #16
    ret
.Lhfap_none:
    mov     x0, #0
    ldp     x29, x30, [sp], #16
    ret

/* i64 ht_run_call_tx(u64 spec_id, const u8 *caller, const u8 *to, u64 nonce,
 *                    u64 value_lo, u64 gas_limit, const u8 *data, u64 dlen). */
ht_run_call_tx:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          // spec_id
    mov     x20, x1                          // caller
    mov     x21, x2                          // to
    mov     x22, x3                          // nonce
    mov     x23, x4                          // value_lo
    mov     x24, x5                          // gas_limit
    mov     x25, x6                          // data
    mov     x26, x7                          // dlen

    ADR_PAGE(x0, ht_req)
    ADD_PAGEOFF(x0, ht_req)
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)

    ADR_PAGE(x0, ht_res)
    ADD_PAGEOFF(x0, ht_res)
    mov     x1, #EVM_TXO_SIZE
    bl      SYM(mako_bytes_zero)

    ADR_PAGE(x0, ht_out)
    ADD_PAGEOFF(x0, ht_out)
    mov     x1, #2048
    bl      SYM(mako_bytes_zero)

    ADR_PAGE(x0, ht_req)
    ADD_PAGEOFF(x0, ht_req)
    add     x0, x0, #EVM_TXR_CALLER
    mov     x1, x20
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)

    ADR_PAGE(x0, ht_req)
    ADD_PAGEOFF(x0, ht_req)
    add     x0, x0, #EVM_TXR_TO
    mov     x1, x21
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)

    ADR_PAGE(x0, ht_req)
    ADD_PAGEOFF(x0, ht_req)
    mov     x1, #2                           // EIP-1559
    str     x1, [x0, #EVM_TXR_TX_TYPE]
    str     x19, [x0, #EVM_TXR_SPEC_ID]
    str     x23, [x0, #EVM_TXR_VALUE]
    str     x22, [x0, #EVM_TXR_NONCE]
    str     x24, [x0, #EVM_TXR_GAS_LIMIT]
    mov     x1, #20
    str     x1, [x0, #EVM_TXR_MAX_FEE]
    mov     x1, #5
    str     x1, [x0, #EVM_TXR_MAX_PRIO]
    stp     x25, x26, [x0, #EVM_TXR_DATA_PTR]
    ADR_PAGE(x1, ht_out)
    ADD_PAGEOFF(x1, ht_out)
    mov     x2, #2048
    stp     x1, x2, [x0, #EVM_TXR_OUT_PTR]

    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    ADR_PAGE(x1, ht_req)
    ADD_PAGEOFF(x1, ht_req)
    ADR_PAGE(x2, ht_res)
    ADD_PAGEOFF(x2, ht_res)
    bl      SYM(mako_evm_exec_tx)

    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* ============================================================================
 * TEST 1: EIP-7610 non-empty storage CREATE2 collision + all 6 CREATE fixes
 * ============================================================================ */
FN_BEGIN mako_test_evm_eip7610_and_create_semantics
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79]=salt(32B), [sp,#80..111]=init_hash(32B), [sp,#112..131]=c2_addr(20B). */

    /* --- 1a. EIP-7610 non-empty storage CREATE2 collision & cleared-storage retry --- */
    mov     x0, #10
    bl      ht_reset_world

    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #0x0000
    movk    x1, #0x000F, lsl #16
    lsl     x1, x1, #16                      // large ETH balance
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct

    ADR_PAGE(x0, ht_addr_factory)
    ADD_PAGEOFF(x0, ht_addr_factory)
    mov     x1, #500
    mov     x2, #1                           // factory nonce = 1
    ADR_PAGE(x3, ht_code_factory_c2)
    ADD_PAGEOFF(x3, ht_code_factory_c2)
    mov     x4, #30
    bl      ht_seed_acct

    /* Build salt = 0x00..00_07 and compute deterministic CREATE2 address. */
    add     x0, sp, #48
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     w1, #0x07
    strb    w1, [sp, #79]

    add     x0, sp, #80
    ADR_PAGE(x1, ht_init_valid_1b)
    ADD_PAGEOFF(x1, ht_init_valid_1b)
    mov     x2, #10
    bl      SYM(mako_keccak256)

    ADR_PAGE(x0, ht_addr_factory)
    ADD_PAGEOFF(x0, ht_addr_factory)
    add     x1, sp, #48
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_evm_create2_addr)

    /* Seed non-zero storage slot[1] = 0xCAFE on c2_addr (nonce=0, code_len=0, bal=0). */
    add     x0, sp, #112
    mov     x1, #1
    movz    x2, #0xCAFE
    bl      ht_seed_slot

    /* Build calldata = salt(32B) || ht_init_valid_1b(10B). */
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    add     x0, x0, #32
    ADR_PAGE(x1, ht_init_valid_1b)
    ADD_PAGEOFF(x1, ht_init_valid_1b)
    mov     x2, #10
    bl      SYM(mako_bytes_copy)

    /* Execute tx 0: CREATE2 MUST collide per EIP-7610! */
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_factory)
    ADD_PAGEOFF(x2, ht_addr_factory)
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0xA120, lsl #0
    movk    x5, #0x0007, lsl #16             // 500,000 gas
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #42
    bl      ht_run_call_tx
    cbnz    x0, .Lht1_fail

    /* Factory tx succeeded, returned created_addr == 0 (collision!), factory nonce == 2! */
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x1, [x9, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Lht1_fail
    ADR_PAGE(x10, ht_out)
    ADD_PAGEOFF(x10, ht_out)
    ldp     x2, x3, [x10, #0]
    ldp     x4, x5, [x10, #16]
    orr     x2, x2, x3
    orr     x2, x2, x4
    orr     x2, x2, x5
    cbnz    x2, .Lht1_fail                   // MUST be 0 on EIP-7610 collision!

    /* Factory nonce MUST have incremented 1 -> 2 on collision! */
    ADR_PAGE(x0, ht_addr_factory)
    ADD_PAGEOFF(x0, ht_addr_factory)
    bl      ht_find_acct_ptr
    cbz     x0, .Lht1_fail
    ldr     x1, [x0, #EVM_AE_NONCE]
    cmp     x1, #2
    b.ne    .Lht1_fail

    /* Slot[1] on c2_addr must still equal 0xCAFE. */
    add     x0, sp, #112
    mov     x1, #1
    bl      ht_get_slot_lo
    movz    x1, #0xCAFE
    cmp     x0, x1
    b.ne    .Lht1_fail

    /* Now clear slot[1] = 0 -> storage is empty -> CREATE2 MUST SUCCEED! */
    add     x0, sp, #112
    mov     x1, #1
    mov     x2, #0
    bl      ht_seed_slot

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_factory)
    ADD_PAGEOFF(x2, ht_addr_factory)
    mov     x3, #1
    mov     x4, #0
    movz    x5, #0xA120, lsl #0
    movk    x5, #0x0007, lsl #16
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #42
    bl      ht_run_call_tx
    cbnz    x0, .Lht1_fail

    ADR_PAGE(x0, ht_out)
    ADD_PAGEOFF(x0, ht_out)
    add     x0, x0, #12                      // right-aligned 20B created_addr in 32B word
    add     x1, sp, #112
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lht1_fail

    /* --- 1b. Pre-existing balance account + CREATE2 REVERT rollback + re-deploy --- */
    /* Use salt = 0x08 with ht_init_revert first, then ht_init_valid_1b. */
    mov     w1, #0x08
    strb    w1, [sp, #79]

    /* Note: for CREATE2 with same salt & different initcode, address depends on initcode!
     * Use ht_init_clz (Jovian fails -> reverts!) vs Azul (succeeds!) for SAME c2_addr!
     * That tests BOTH pre-existing account revert rollback AND real spec_id inheritance! */
    add     x0, sp, #80
    ADR_PAGE(x1, ht_init_clz)
    ADD_PAGEOFF(x1, ht_init_clz)
    mov     x2, #11
    bl      SYM(mako_keccak256)

    ADR_PAGE(x0, ht_addr_factory)
    ADD_PAGEOFF(x0, ht_addr_factory)
    add     x1, sp, #48
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_evm_create2_addr)

    /* Pre-fund c2_addr with balance=12345, nonce=0, code_len=0. */
    add     x0, sp, #112
    movz    x1, #12345
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct

    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    add     x0, x0, #32
    ADR_PAGE(x1, ht_init_clz)
    ADD_PAGEOFF(x1, ht_init_clz)
    mov     x2, #11
    bl      SYM(mako_bytes_copy)

    /* Run under JOVIAN: CLZ(0x1E) MUST fail with INVALID_OP -> CREATE2 returns 0!
     * Factory nonce increments 3 -> 4, while c2_addr MUST keep bal=12345, nonce=0, !CREATED! */
    mov     x0, #EVM_SPEC_JOVIAN
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_factory)
    ADD_PAGEOFF(x2, ht_addr_factory)
    mov     x3, #2
    mov     x4, #55                          // value forwarded to CREATE2 (must rollback!)
    movz    x5, #0xA120, lsl #0
    movk    x5, #0x0007, lsl #16
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #43
    bl      ht_run_call_tx
    cbnz    x0, .Lht1_fail

    ADR_PAGE(x10, ht_out)
    ADD_PAGEOFF(x10, ht_out)
    ldp     x2, x3, [x10, #0]
    ldp     x4, x5, [x10, #16]
    orr     x2, x2, x3
    orr     x2, x2, x4
    orr     x2, x2, x5
    cbnz    x2, .Lht1_fail                   // CLZ MUST fail under Jovian!

    /* Verify c2_addr rolled back cleanly: balance==12345, nonce==0, CREATED flag clear! */
    add     x0, sp, #112
    bl      ht_find_acct_ptr
    cbz     x0, .Lht1_fail
    ldr     x1, [x0, #EVM_AE_BALANCE]
    movz    x2, #12345
    cmp     x1, x2
    b.ne    .Lht1_fail
    ldr     x1, [x0, #EVM_AE_NONCE]
    cbnz    x1, .Lht1_fail
    ldr     x1, [x0, #EVM_AE_FLAGS]
    tst     x1, #EVM_AF_CREATED
    b.ne    .Lht1_fail

    /* Now run EXACT SAME CREATE2 under AZUL with value=55 -> MUST SUCCEED! */
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_factory)
    ADD_PAGEOFF(x2, ht_addr_factory)
    mov     x3, #3
    mov     x4, #55
    movz    x5, #0xA120, lsl #0
    movk    x5, #0x0007, lsl #16
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #43
    bl      ht_run_call_tx
    cbnz    x0, .Lht1_fail

    ADR_PAGE(x0, ht_out)
    ADD_PAGEOFF(x0, ht_out)
    add     x0, x0, #12
    add     x1, sp, #112
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lht1_fail

    /* c2_addr balance == 12345 + 55 == 12400, slot[0] == CLZ(1) == 255! */
    add     x0, sp, #112
    bl      ht_find_acct_ptr
    cbz     x0, .Lht1_fail
    ldr     x1, [x0, #EVM_AE_BALANCE]
    movz    x2, #12400
    cmp     x1, x2
    b.ne    .Lht1_fail
    add     x0, sp, #112
    mov     x1, #0
    bl      ht_get_slot_lo
    cmp     x0, #255
    b.ne    .Lht1_fail

    /* --- 1c. Parent frame REVERT after successful child CREATE wipes deployed code --- */
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_a_check_revert)
    ADD_PAGEOFF(x3, ht_code_a_check_revert)
    mov     x4, #30
    bl      ht_seed_acct

    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_b_create_revert)
    ADD_PAGEOFF(x3, ht_code_b_create_revert)
    mov     x4, #29
    bl      ht_seed_acct

    /* Calldata for A = 32B padded address of B. */
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    add     x0, x0, #12
    ADR_PAGE(x1, ht_addr_contract_b)
    ADD_PAGEOFF(x1, ht_addr_contract_b)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #4
    mov     x4, #0
    movz    x5, #0xA120, lsl #0
    movk    x5, #0x0007, lsl #16
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #32
    bl      ht_run_call_tx
    cbnz    x0, .Lht1_fail

    /* A returned (created_addr != 0, EXTCODESIZE(created_addr) == 0, call_ok == 0)! */
    ADR_PAGE(x10, ht_out)
    ADD_PAGEOFF(x10, ht_out)
    ldp     x2, x3, [x10, #0]
    ldp     x4, x5, [x10, #16]
    orr     x2, x2, x3
    orr     x2, x2, x4
    orr     x2, x2, x5
    cbz     x2, .Lht1_fail                   // B must have created a real non-zero addr first
    ldr     x2, [x10, #56]                   // low 8B of big-endian word 1 = EXTCODESIZE
    cbnz    x2, .Lht1_fail                   // MUST be 0 after B reverted (EVM_JK_ACCT_CODE)!
    ldr     x2, [x10, #88]                   // low 8B of word 2 = call_ok
    cbnz    x2, .Lht1_fail                   // B reverted -> call_ok == 0

    /* B's own nonce MUST have reverted back to 1! */
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    bl      ht_find_acct_ptr
    cbz     x0, .Lht1_fail
    ldr     x1, [x0, #EVM_AE_NONCE]
    cmp     x1, #1
    b.ne    .Lht1_fail

    /* --- 1d. CREATE insufficient balance preserves creator nonce & returns forwarded gas --- */
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #100                         // balance = 100 < 1000
    mov     x2, #5                           // nonce = 5 (must NOT bump!)
    ADR_PAGE(x3, ht_code_create_insuff)
    ADD_PAGEOFF(x3, ht_code_create_insuff)
    mov     x4, #28
    bl      ht_seed_acct

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #5
    mov     x4, #0
    movz    x5, #0xA120, lsl #0
    movk    x5, #0x0007, lsl #16             // 500,000 gas
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cbnz    x0, .Lht1_fail

    /* Check returned (gas_before, gas_after, created==0, rdsz==0) & exact gas delta! */
    ADR_PAGE(x10, ht_out)
    ADD_PAGEOFF(x10, ht_out)
    ldr     x1, [x10, #24]
    rev     x1, x1                           // gas_before (BE -> host)
    ldr     x2, [x10, #56]
    rev     x2, x2                           // gas_after
    sub     x3, x1, x2
    /* MSTORE(3+3+3=9) + PUSH0(3) + PUSH0(3) + PUSH2(3) + CREATE(32000) + GAS(2) = 32020! */
    movz    x4, #32020
    cmp     x3, x4
    b.ne    .Lht1_fail                       // forwarded 63/64 gas MUST be returned!

    ldr     x1, [x10, #88]                   // created_addr low64 == 0
    cbnz    x1, .Lht1_fail
    ldr     x1, [x10, #120]                  // rdsz low64 == 0
    cbnz    x1, .Lht1_fail

    /* Creator nonce MUST remain 5 (unchanged)! */
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    bl      ht_find_acct_ptr
    cbz     x0, .Lht1_fail
    ldr     x1, [x0, #EVM_AE_NONCE]
    cmp     x1, #5
    b.ne    .Lht1_fail

    mov     x0, #MAKO_OK
    b       .Lht1_done
.Lht1_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lht1_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_evm_eip7610_and_create_semantics

/* ============================================================================
 * TEST 2: EIP-2200/2929/3529 SSTORE sentry (2300/2301) & full refund matrix
 * ============================================================================ */
FN_BEGIN mako_test_evm_sstore_full_matrix_and_refunds
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp

    mov     x0, #10
    bl      ht_reset_world

    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #0x0000
    movk    x1, #0x000F, lsl #16
    lsl     x1, x1, #16
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct

    /* --- 2a. EIP-2200 exact 1-gas sentry boundary: gas_rem==2300 fails, 2301 succeeds --- */
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_sentry_parent)
    ADD_PAGEOFF(x3, ht_code_sentry_parent)
    mov     x4, #25
    bl      ht_seed_acct

    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_sentry_child)
    ADD_PAGEOFF(x3, ht_code_sentry_child)
    mov     x4, #6
    bl      ht_seed_acct

    /* Calldata: [0..31]=B, [32..63]=2306 (child pays 6 gas for two PUSH1 -> 2300 at SSTORE). */
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    add     x0, x0, #12
    ADR_PAGE(x1, ht_addr_contract_b)
    ADD_PAGEOFF(x1, ht_addr_contract_b)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)

    ADR_PAGE(x9, ht_cdata)
    ADD_PAGEOFF(x9, ht_cdata)
    movz    x1, #2306
    rev     x1, x1
    str     x1, [x9, #56]

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x86A0, lsl #0
    movk    x5, #0x0001, lsl #16             // 100,000 gas
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #64
    bl      ht_run_call_tx
    cbnz    x0, .Lht2_fail
    ADR_PAGE(x10, ht_out)
    ADD_PAGEOFF(x10, ht_out)
    ldr     x1, [x10, #24]
    cbnz    x1, .Lht2_fail                   // gas_rem==2300 MUST fail sentry (call_ok==0)!

    /* Now forward 2307 gas -> gas_rem==2301 at SSTORE -> cold(2100)+warm(100)=2200 -> SUCCEEDS! */
    ADR_PAGE(x9, ht_cdata)
    ADD_PAGEOFF(x9, ht_cdata)
    movz    x1, #2307
    rev     x1, x1
    str     x1, [x9, #56]

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #1
    mov     x4, #0
    movz    x5, #0x86A0, lsl #0
    movk    x5, #0x0001, lsl #16
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #64
    bl      ht_run_call_tx
    cbnz    x0, .Lht2_fail
    ADR_PAGE(x10, ht_out)
    ADD_PAGEOFF(x10, ht_out)
    ldr     x1, [x10, #24]
    rev     x1, x1
    cmp     x1, #1
    b.ne    .Lht2_fail                       // gas_rem==2301 MUST succeed (call_ok==1)!

    /* --- 2b-1. Clean clear (+4800) -> dirty unclear (-4800) -> dirty restore (+2800) --- */
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_sstore_tx1)
    ADD_PAGEOFF(x3, ht_code_sstore_tx1)
    mov     x4, #16
    bl      ht_seed_acct

    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #1
    mov     x2, #0xAA
    bl      ht_seed_slot

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_b)
    ADD_PAGEOFF(x2, ht_addr_contract_b)
    mov     x3, #2
    mov     x4, #0
    movz    x5, #0x86A0, lsl #0
    movk    x5, #0x0001, lsl #16
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cbnz    x0, .Lht2_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x1, [x9, #EVM_TXO_GAS_REFUNDED]
    movz    x2, #2800
    cmp     x1, x2
    b.ne    .Lht2_fail
    ldr     x1, [x9, #EVM_TXO_GAS_USED]
    movz    x2, #23418                       // 26218 - 2800
    cmp     x1, x2
    b.ne    .Lht2_fail

    /* --- 2b-2. Clean set (0->0x42) -> dirty restore (0x42->0, +19900 capped at 1/5 = 8642) --- */
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_sstore_tx2)
    ADD_PAGEOFF(x3, ht_code_sstore_tx2)
    mov     x4, #11
    bl      ht_seed_acct

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_b)
    ADD_PAGEOFF(x2, ht_addr_contract_b)
    mov     x3, #3
    mov     x4, #0
    movz    x5, #0x86A0, lsl #0
    movk    x5, #0x0001, lsl #16
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cbnz    x0, .Lht2_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x1, [x9, #EVM_TXO_GAS_REFUNDED]
    movz    x2, #8642                        // floor(43212 / 5)
    cmp     x1, x2
    b.ne    .Lht2_fail
    ldr     x1, [x9, #EVM_TXO_GAS_USED]
    movz    x2, #34570                       // 43212 - 8642
    cmp     x1, x2
    b.ne    .Lht2_fail

    /* --- 2b-3. Negative child refund: discarded on child REVERT, propagated on child STOP --- */
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_sstore_selfref)
    ADD_PAGEOFF(x3, ht_code_sstore_selfref)
    mov     x4, #87
    bl      ht_seed_acct

    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #3
    mov     x2, #0x99
    bl      ht_seed_slot

    /* First run: cd = [0, 0] -> only reverting child runs -> refund == 4800, slot[3] == 0! */
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    mov     x1, #64
    bl      SYM(mako_bytes_zero)

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_b)
    ADD_PAGEOFF(x2, ht_addr_contract_b)
    mov     x3, #4
    mov     x4, #0
    movz    x5, #0x86A0, lsl #0
    movk    x5, #0x0001, lsl #16
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #64
    bl      ht_run_call_tx
    cbnz    x0, .Lht2_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x1, [x9, #EVM_TXO_GAS_REFUNDED]
    movz    x2, #4800
    cmp     x1, x2
    b.ne    .Lht2_fail
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #3
    bl      ht_get_slot_lo
    cbnz    x0, .Lht2_fail

    /* Re-seed slot[3] = 0x99, run with cd = [0, 1] -> committing child runs -> refund == 0! */
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #3
    mov     x2, #0x99
    bl      ht_seed_slot

    ADR_PAGE(x9, ht_cdata)
    ADD_PAGEOFF(x9, ht_cdata)
    mov     w1, #1
    strb    w1, [x9, #63]

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_b)
    ADD_PAGEOFF(x2, ht_addr_contract_b)
    mov     x3, #5
    mov     x4, #0
    movz    x5, #0x86A0, lsl #0
    movk    x5, #0x0001, lsl #16
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #64
    bl      ht_run_call_tx
    cbnz    x0, .Lht2_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x1, [x9, #EVM_TXO_GAS_REFUNDED]
    cbnz    x1, .Lht2_fail                   // +4800 + (-4800) == 0!
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #3
    bl      ht_get_slot_lo
    cmp     x0, #0x77
    b.ne    .Lht2_fail

    mov     x0, #MAKO_OK
    b       .Lht2_done
.Lht2_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lht2_done:
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_evm_sstore_full_matrix_and_refunds

/* ============================================================================
 * TEST 3: EIP-150 63/64 17-frame recursive call-stack stress & depth==1024
 * ============================================================================ */
FN_BEGIN mako_test_evm_eip150_deep_call_stack_stress
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]

    mov     x0, #10
    bl      ht_reset_world

    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #0x0000
    movk    x1, #0x000F, lsl #16
    lsl     x1, x1, #16
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct

    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_eip150_recurse)
    ADD_PAGEOFF(x3, ht_code_eip150_recurse)
    mov     x4, #145
    bl      ht_seed_acct

    /* Run 1: d=0, max_d=16, revert_leaf=0 -> all 17 frames succeed! */
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, ht_cdata)
    ADD_PAGEOFF(x9, ht_cdata)
    mov     w1, #16
    strb    w1, [x9, #63]                    // max_d = 16

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0x4240, lsl #0
    movk    x5, #0x000F, lsl #16             // 1,000,000 gas
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #96
    bl      ht_run_call_tx
    cbnz    x0, .Lht3_fail

    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x1, [x9, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Lht3_fail
    ldr     x1, [x9, #EVM_TXO_OUT_LEN]
    cmp     x1, #608
    b.ne    .Lht3_fail

    /* Verify exact EIP-150 63/64 decay across all 16 transitions d=0..15! */
    ADR_PAGE(x19, ht_out)
    ADD_PAGEOFF(x19, ht_out)
    mov     x20, #0
.Lht3_decay_loop:
    cmp     x20, #16
    b.hs    .Lht3_decay_ok
    lsl     x1, x20, #5
    add     x2, x19, x1
    ldr     x3, [x2, #24]
    rev     x3, x3                           // gas[d]
    ldr     x4, [x2, #56]
    rev     x4, x4                           // gas[d+1]
    cbz     x4, .Lht3_fail                   // child must still have positive gas
    sub     x5, x3, x3, lsr #6               // 63/64 cap of gas[d]
    cmp     x4, x5
    b.hi    .Lht3_fail                       // gas[d+1] <= gas[d] - gas[d]/64
    add     x20, x20, #1
    b       .Lht3_decay_loop
.Lht3_decay_ok:
    /* Leaf marker TLOAD(116) == 17, depth-15 child_ok TLOAD(215) == 1! */
    ldr     x1, [x19, #568]
    rev     x1, x1
    cmp     x1, #17
    b.ne    .Lht3_fail
    ldr     x1, [x19, #600]
    rev     x1, x1
    cmp     x1, #1
    b.ne    .Lht3_fail

    /* Run 2: revert_leaf=1 -> depth 16 reverts, TLOAD(116)==0, TLOAD(215)==0, root succeeds! */
    ADR_PAGE(x9, ht_cdata)
    ADD_PAGEOFF(x9, ht_cdata)
    mov     w1, #1
    strb    w1, [x9, #95]

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #1
    mov     x4, #0
    movz    x5, #0x4240, lsl #0
    movk    x5, #0x000F, lsl #16
    ADR_PAGE(x6, ht_cdata)
    ADD_PAGEOFF(x6, ht_cdata)
    mov     x7, #96
    bl      ht_run_call_tx
    cbnz    x0, .Lht3_fail

    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x1, [x9, #EVM_TXO_SUCCESS]
    cmp     x1, #1
    b.ne    .Lht3_fail
    ldr     x1, [x19, #568]                  // TLOAD(116) rolled back to 0!
    cbnz    x1, .Lht3_fail
    ldr     x1, [x19, #600]                  // TLOAD(215) == 0 (child 16 reverted)!
    cbnz    x1, .Lht3_fail

    /* Run 3: Direct depth == 1024 guard on CREATE opcode (returns 0, keeps gas, rd_len==0). */
    ADR_PAGE(x0, ht_frame_d)
    ADD_PAGEOFF(x0, ht_frame_d)
    ADR_PAGE(x1, ht_stack_d)
    ADD_PAGEOFF(x1, ht_stack_d)
    ADR_PAGE(x2, ht_mem_d)
    ADD_PAGEOFF(x2, ht_mem_d)
    mov     x3, #1024
    movz    x4, #0x86A0, lsl #0
    movk    x4, #0x0001, lsl #16             // 100,000 gas
    mov     x5, #EVM_SPEC_AZUL
    bl      SYM(mako_evm_frame_init)

    ADR_PAGE(x19, ht_frame_d)
    ADD_PAGEOFF(x19, ht_frame_d)
    ADR_PAGE(x1, ht_rd_d)
    ADD_PAGEOFF(x1, ht_rd_d)
    str     x1, [x19, #EVM_F_RD_PTR]
    mov     x1, #256
    str     x1, [x19, #EVM_F_RD_CAP]
    mov     x1, #32
    str     x1, [x19, #EVM_F_RD_LEN]         // stale rd_len must be cleared to 0!
    mov     x1, #1024
    str     x1, [x19, #EVM_F_DEPTH]

    /* Push CREATE args: size=0, offset=0, value=0 (value on top). */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)

    mov     x0, x19
    mov     x1, #0                           // CREATE
    bl      SYM(mako_evm_op_create)
    cbnz    x0, .Lht3_fail
    /* Must have charged ONLY 32000 base gas (gas_rem == 68000), rd_len==0, top==0! */
    ldr     x1, [x19, #EVM_F_GAS_REM]
    movz    x2, #0x09A0, lsl #0
    movk    x2, #0x0001, lsl #16             // 68,000
    cmp     x1, x2
    b.ne    .Lht3_fail
    ldr     x1, [x19, #EVM_F_RD_LEN]
    cbnz    x1, .Lht3_fail
    ldr     x1, [x19, #EVM_F_STACK_LEN]
    cmp     x1, #1
    b.ne    .Lht3_fail

    mov     x0, #MAKO_OK
    b       .Lht3_done
.Lht3_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lht3_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_evm_eip150_deep_call_stack_stress

/* ============================================================================
 * TEST 4: 5-tx heterogeneous Azul block differential gas/bloom/ETH conservation
 * ============================================================================ */
FN_BEGIN mako_test_evm_block_differential_gas_bloom_receipts
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]

    mov     x0, #10                          // base_fee = 10 wei
    bl      ht_reset_world

    /* Configure non-zero L1 & operator fees to exercise ALL 3 Base vaults + coinbase! */
    ADR_PAGE(x9, ht_l1f)
    ADD_PAGEOFF(x9, ht_l1f)
    mov     x1, #100
    str     x1, [x9, #EVM_L1F_BASE_FEE]
    mov     x1, #1000
    str     x1, [x9, #EVM_L1F_BASE_SCALAR]
    mov     x1, #2
    str     x1, [x9, #EVM_L1F_OP_SCALAR]
    mov     x1, #1000
    str     x1, [x9, #EVM_L1F_OP_CONST]

    /* Seed sender (10,000,000 wei), sender2 (10,000,000 wei), and log_emitter contract. */
    movz    x23, #0xCA00, lsl #0
    movk    x23, #0x3B9A, lsl #16            // 1,000,000,000 wei

    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    mov     x1, x23
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct

    ADR_PAGE(x0, ht_addr_sender2)
    ADD_PAGEOFF(x0, ht_addr_sender2)
    mov     x1, x23
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct

    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_log_emitter)
    ADD_PAGEOFF(x3, ht_code_log_emitter)
    mov     x4, #70
    bl      ht_seed_acct

    /* Pre-seed slot[0] = 0x55 on log_emitter so Tx 2 earns +4800 EIP-3529 refund. */
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #0x55
    bl      ht_seed_slot

    /* Prepare 4 calldata buffers inside ht_cdata:
     *   [0..31]=mode 1, [32..63]=mode 3, [64..95]=mode 4, [96..223]=128 non-zero bytes (0xAB). */
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x19, ht_cdata)
    ADD_PAGEOFF(x19, ht_cdata)
    mov     w1, #1
    strb    w1, [x19, #31]
    mov     w1, #3
    strb    w1, [x19, #63]
    mov     w1, #4
    strb    w1, [x19, #95]
    mov     x2, #96
    mov     w3, #0xAB
.Lht4_fill_cd:
    cmp     x2, #224
    b.hs    .Lht4_fill_done
    strb    w3, [x19, x2]
    add     x2, x2, #1
    b       .Lht4_fill_cd
.Lht4_fill_done:

    /* Zero 5 tx reqs, 5 receipts, breq, bres. */
    ADR_PAGE(x0, ht_breqs_arr)
    ADD_PAGEOFF(x0, ht_breqs_arr)
    mov     x1, #(5 * EVM_TXR_SIZE)
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_brcpts_arr)
    ADD_PAGEOFF(x0, ht_brcpts_arr)
    mov     x1, #(5 * EVM_TXO_SIZE)
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_breq)
    ADD_PAGEOFF(x0, ht_breq)
    mov     x1, #EVM_BREQ_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_bres)
    ADD_PAGEOFF(x0, ht_bres)
    mov     x1, #EVM_BRES_SIZE
    bl      SYM(mako_bytes_zero)

    ADR_PAGE(x20, ht_breqs_arr)
    ADD_PAGEOFF(x20, ht_breqs_arr)

    /* Tx 0: Deposit (0x7E) mint=50000 to sender2, calls log_emitter(mode=1 -> LOG1). */
    mov     x1, #EVM_TX_TYPE_DEPOSIT
    str     x1, [x20, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_AZUL
    str     x1, [x20, #EVM_TXR_SPEC_ID]
    add     x0, x20, #EVM_TXR_CALLER
    ADR_PAGE(x1, ht_addr_sender2)
    ADD_PAGEOFF(x1, ht_addr_sender2)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x20, #EVM_TXR_TO
    ADR_PAGE(x1, ht_addr_contract_a)
    ADD_PAGEOFF(x1, ht_addr_contract_a)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    movz    x1, #50000
    str     x1, [x20, #EVM_TXR_MINT]
    movz    x1, #0x86A0, lsl #0
    movk    x1, #0x0001, lsl #16
    str     x1, [x20, #EVM_TXR_GAS_LIMIT]
    str     x19, [x20, #EVM_TXR_DATA_PTR]
    mov     x1, #32
    str     x1, [x20, #EVM_TXR_DATA_LEN]

    /* Tx 1: EIP-1559 CREATE by sender (nonce=0) deploying ht_code_deploy_log2 (emits LOG2). */
    add     x21, x20, #EVM_TXR_SIZE
    mov     x1, #2
    str     x1, [x21, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_AZUL
    str     x1, [x21, #EVM_TXR_SPEC_ID]
    mov     x1, #1
    str     x1, [x21, #EVM_TXR_IS_CREATE]
    add     x0, x21, #EVM_TXR_CALLER
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    movz    x1, #0x86A0, lsl #0
    movk    x1, #0x0001, lsl #16
    str     x1, [x21, #EVM_TXR_GAS_LIMIT]
    mov     x1, #25
    str     x1, [x21, #EVM_TXR_MAX_FEE]
    mov     x1, #7
    str     x1, [x21, #EVM_TXR_MAX_PRIO]
    ADR_PAGE(x1, ht_code_deploy_log2)
    ADD_PAGEOFF(x1, ht_code_deploy_log2)
    str     x1, [x21, #EVM_TXR_DATA_PTR]
    mov     x1, #14
    str     x1, [x21, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x1, ht_l1f)
    ADD_PAGEOFF(x1, ht_l1f)
    str     x1, [x21, #EVM_TXR_L1_PARAMS]
    mov     x1, #120
    str     x1, [x21, #EVM_TXR_L1_DATA_OR_FLZ]

    /* Tx 2: EIP-1559 call by sender (nonce=1) to log_emitter(mode=3 -> LOG3 + SSTORE clear). */
    add     x21, x21, #EVM_TXR_SIZE
    mov     x1, #2
    str     x1, [x21, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_AZUL
    str     x1, [x21, #EVM_TXR_SPEC_ID]
    add     x0, x21, #EVM_TXR_CALLER
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x21, #EVM_TXR_TO
    ADR_PAGE(x1, ht_addr_contract_a)
    ADD_PAGEOFF(x1, ht_addr_contract_a)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x1, #1
    str     x1, [x21, #EVM_TXR_NONCE]
    movz    x1, #0x86A0, lsl #0
    movk    x1, #0x0001, lsl #16
    str     x1, [x21, #EVM_TXR_GAS_LIMIT]
    mov     x1, #25
    str     x1, [x21, #EVM_TXR_MAX_FEE]
    mov     x1, #5
    str     x1, [x21, #EVM_TXR_MAX_PRIO]
    add     x1, x19, #32
    str     x1, [x21, #EVM_TXR_DATA_PTR]
    mov     x1, #32
    str     x1, [x21, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x1, ht_l1f)
    ADD_PAGEOFF(x1, ht_l1f)
    str     x1, [x21, #EVM_TXR_L1_PARAMS]
    mov     x1, #140
    str     x1, [x21, #EVM_TXR_L1_DATA_OR_FLZ]

    /* Tx 3: Reverting EIP-1559 call by sender (nonce=2) to log_emitter(mode=4 -> LOG4+REVERT). */
    add     x21, x21, #EVM_TXR_SIZE
    mov     x1, #2
    str     x1, [x21, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_AZUL
    str     x1, [x21, #EVM_TXR_SPEC_ID]
    add     x0, x21, #EVM_TXR_CALLER
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x21, #EVM_TXR_TO
    ADR_PAGE(x1, ht_addr_contract_a)
    ADD_PAGEOFF(x1, ht_addr_contract_a)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x1, #2
    str     x1, [x21, #EVM_TXR_NONCE]
    movz    x1, #0x86A0, lsl #0
    movk    x1, #0x0001, lsl #16
    str     x1, [x21, #EVM_TXR_GAS_LIMIT]
    mov     x1, #25
    str     x1, [x21, #EVM_TXR_MAX_FEE]
    mov     x1, #5
    str     x1, [x21, #EVM_TXR_MAX_PRIO]
    add     x1, x19, #64
    str     x1, [x21, #EVM_TXR_DATA_PTR]
    mov     x1, #32
    str     x1, [x21, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x1, ht_l1f)
    ADD_PAGEOFF(x1, ht_l1f)
    str     x1, [x21, #EVM_TXR_L1_PARAMS]
    mov     x1, #140
    str     x1, [x21, #EVM_TXR_L1_DATA_OR_FLZ]

    /* Tx 4: EIP-7623 high-calldata-floor tx by sender2 (nonce=1, after deposit!) to EOA sink. */
    add     x21, x21, #EVM_TXR_SIZE
    mov     x1, #2
    str     x1, [x21, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_AZUL
    str     x1, [x21, #EVM_TXR_SPEC_ID]
    add     x0, x21, #EVM_TXR_CALLER
    ADR_PAGE(x1, ht_addr_sender2)
    ADD_PAGEOFF(x1, ht_addr_sender2)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x21, #EVM_TXR_TO
    ADR_PAGE(x1, ht_addr_eoa_sink)
    ADD_PAGEOFF(x1, ht_addr_eoa_sink)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x1, #777
    str     x1, [x21, #EVM_TXR_VALUE]
    mov     x1, #1
    str     x1, [x21, #EVM_TXR_NONCE]
    movz    x1, #0x86A0, lsl #0
    movk    x1, #0x0001, lsl #16
    str     x1, [x21, #EVM_TXR_GAS_LIMIT]
    mov     x1, #20
    str     x1, [x21, #EVM_TXR_MAX_FEE]
    mov     x1, #4
    str     x1, [x21, #EVM_TXR_MAX_PRIO]
    add     x1, x19, #96
    str     x1, [x21, #EVM_TXR_DATA_PTR]
    mov     x1, #128                         // 128 non-zero bytes -> floor=21000+512*10=26120
    str     x1, [x21, #EVM_TXR_DATA_LEN]
    ADR_PAGE(x1, ht_l1f)
    ADD_PAGEOFF(x1, ht_l1f)
    str     x1, [x21, #EVM_TXR_L1_PARAMS]
    mov     x1, #200
    str     x1, [x21, #EVM_TXR_L1_DATA_OR_FLZ]

    /* Populate EvmBlockReq & execute block! */
    ADR_PAGE(x22, ht_breq)
    ADD_PAGEOFF(x22, ht_breq)
    mov     x1, #EVM_SPEC_AZUL
    str     x1, [x22, #EVM_BREQ_SPEC_ID]
    str     x20, [x22, #EVM_BREQ_TXS_PTR]
    mov     x1, #5
    str     x1, [x22, #EVM_BREQ_TX_COUNT]
    ADR_PAGE(x1, ht_brcpts_arr)
    ADD_PAGEOFF(x1, ht_brcpts_arr)
    str     x1, [x22, #EVM_BREQ_RECEIPTS_PTR]

    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    mov     x1, x22
    ADR_PAGE(x2, ht_bres)
    ADD_PAGEOFF(x2, ht_bres)
    bl      SYM(mako_evm_exec_block)
    cbnz    x0, .Lht4_fail

    /* --- Differential checks on block & all 5 receipts --- */
    ADR_PAGE(x22, ht_bres)
    ADD_PAGEOFF(x22, ht_bres)
    ldr     x1, [x22, #EVM_BRES_TXS_EXECUTED]
    cmp     x1, #5
    b.ne    .Lht4_fail
    ldr     x1, [x22, #EVM_BRES_TOTAL_LOGS]
    cmp     x1, #3                           // LOG1 + LOG2 + LOG3 (reverted Tx3 LOG4 excluded!)
    b.ne    .Lht4_fail

    /* Recompute cumulative gas, total logs, and bitwise-OR bloom from receipts[0..4]. */
    ADR_PAGE(x0, ht_bloom_ref)
    ADD_PAGEOFF(x0, ht_bloom_ref)
    mov     x1, #256
    bl      SYM(mako_bytes_zero)

    ADR_PAGE(x20, ht_brcpts_arr)
    ADD_PAGEOFF(x20, ht_brcpts_arr)
    ADR_PAGE(x24, ht_bloom_ref)
    ADD_PAGEOFF(x24, ht_bloom_ref)
    mov     x21, #0                          // sum_gas
    mov     x25, #0                          // sum_logs
    mov     x19, #0                          // i
.Lht4_rcpt_loop:
    cmp     x19, #5
    b.hs    .Lht4_rcpt_done
    mov     x1, #EVM_TXO_SIZE
    mul     x2, x19, x1
    add     x3, x20, x2                      // &receipts[i]
    ldr     x4, [x3, #EVM_TXO_GAS_USED]
    add     x21, x21, x4
    ldr     x4, [x3, #EVM_TXO_LOG_COUNT]
    add     x25, x25, x4
    /* Bitwise-OR receipts[i].bloom into ht_bloom_ref (32 x u64). */
    add     x5, x3, #EVM_TXO_BLOOM
    mov     x6, #0
.Lht4_or_loop:
    cmp     x6, #256
    b.hs    .Lht4_rcpt_next
    ldr     x7, [x24, x6]
    ldr     x8, [x5, x6]
    orr     x7, x7, x8
    str     x7, [x24, x6]
    add     x6, x6, #8
    b       .Lht4_or_loop
.Lht4_rcpt_next:
    add     x19, x19, #1
    b       .Lht4_rcpt_loop
.Lht4_rcpt_done:
    ldr     x1, [x22, #EVM_BRES_GAS_USED]
    cmp     x1, x21
    b.ne    .Lht4_fail
    cmp     x25, #3
    b.ne    .Lht4_fail

    /* Verify Tx 3 (reverted): success==0, log_count==0, bloom all-zero! */
    mov     x1, #(3 * EVM_TXO_SIZE)
    add     x3, x20, x1
    ldr     x4, [x3, #EVM_TXO_SUCCESS]
    cbnz    x4, .Lht4_fail
    ldr     x4, [x3, #EVM_TXO_LOG_COUNT]
    cbnz    x4, .Lht4_fail
    add     x5, x3, #EVM_TXO_BLOOM
    mov     x6, #0
.Lht4_zbloom:
    cmp     x6, #256
    b.hs    .Lht4_zbloom_ok
    ldr     x7, [x5, x6]
    cbnz    x7, .Lht4_fail
    add     x6, x6, #8
    b       .Lht4_zbloom
.Lht4_zbloom_ok:

    /* Verify Tx 2 earned +4800 EIP-3529 refund, and Tx 4 hit exact EIP-7623 floor 26120! */
    mov     x1, #(2 * EVM_TXO_SIZE)
    add     x3, x20, x1
    ldr     x4, [x3, #EVM_TXO_GAS_REFUNDED]
    movz    x5, #4800
    cmp     x4, x5
    b.ne    .Lht4_fail

    mov     x1, #(4 * EVM_TXO_SIZE)
    add     x3, x20, x1
    ldr     x4, [x3, #EVM_TXO_GAS_USED]
    movz    x5, #26120
    cmp     x4, x5
    b.ne    .Lht4_fail

    /* Byte-for-byte differential match: bres.bloom == ht_bloom_ref! */
    add     x5, x22, #EVM_BRES_BLOOM
    mov     x6, #0
.Lht4_cmp_bloom:
    cmp     x6, #256
    b.hs    .Lht4_bloom_ok
    ldr     x7, [x5, x6]
    ldr     x8, [x24, x6]
    cmp     x7, x8
    b.ne    .Lht4_fail
    add     x6, x6, #8
    b       .Lht4_cmp_bloom
.Lht4_bloom_ok:

    /* Exact-wei ETH supply conservation across ALL accounts (senders+contracts+coinbase+vaults)!
     * Expected total = 10,000,000 + 10,000,000 + 50,000 (deposit mint) = 20,050,000 wei! */
    ADR_PAGE(x9, ht_state)
    ADD_PAGEOFF(x9, ht_state)
    ldr     x10, [x9, #EVM_ST_ACCTS_PTR]
    ldr     x11, [x9, #EVM_ST_ACCTS_LEN]
    mov     x12, #0                          // sum_wei
    mov     x13, #0                          // idx
.Lht4_sum_eth:
    cmp     x13, x11
    b.hs    .Lht4_eth_done
    add     x14, x10, x13, lsl #7
    ldr     x15, [x14, #EVM_AE_BALANCE]
    add     x12, x12, x15
    add     x13, x13, #1
    b       .Lht4_sum_eth
.Lht4_eth_done:
    add     x14, x23, x23                    // 20,000,000
    movz    x15, #50000
    add     x14, x14, x15                    // 20,050,000 exact wei!
    cmp     x12, x14
    b.ne    .Lht4_fail

    mov     x0, #MAKO_OK
    b       .Lht4_done
.Lht4_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lht4_done:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_evm_block_differential_gas_bloom_receipts

/* ============================================================================
 * TEST 5A-A: CREATE/CREATE2 REVERT EIP-211 returndata & reverted SSTORE 0 refund
 * ============================================================================ */
FN_BEGIN mako_test_evm_phase5a_create_revert_and_refund
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* --- 5A-1a: Nested CREATE REVERT EIP-211 returndata bytes --- */
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #1, lsl #32                    // 4,294,967,296 wei
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_p5_parent_cr_rev)
    ADD_PAGEOFF(x3, ht_p5_parent_cr_rev)
    mov     x4, #30
    bl      ht_seed_acct

    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0xA120, lsl #0
    movk    x5, #0x0007, lsl #16               // 500,000 gas
    ADR_PAGE(x6, ht_p5_init_rev8)
    ADD_PAGEOFF(x6, ht_p5_init_rev8)
    mov     x7, #17
    bl      ht_run_call_tx
    cbnz    x0, .Lht5_fail
    ADR_PAGE(x19, ht_res)
    ADD_PAGEOFF(x19, ht_res)
    ldr     x0, [x19, #EVM_TXO_SUCCESS]
    cmp     x0, #1
    b.ne    .Lht5_fail
    ldr     x0, [x19, #EVM_TXO_OUT_LEN]
    cmp     x0, #72
    b.ne    .Lht5_fail
    ADR_PAGE(x20, ht_out)
    ADD_PAGEOFF(x20, ht_out)
    /* created == 0, rdsz == 8, rd[0..7] == 0xDEADBEEFCAFEBABE. */
    ldr     x0, [x20, #24]
    cbnz    x0, .Lht5_fail
    ldrb    w0, [x20, #63]
    cmp     w0, #8
    b.ne    .Lht5_fail
    add     x0, x20, #64
    ADR_PAGE(x1, ht_p5_exp_rev8)
    ADD_PAGEOFF(x1, ht_p5_exp_rev8)
    mov     x2, #8
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lht5_fail

    /* --- 5A-1b: Top-level creation tx REVERT EIP-211 returndata bytes --- */
    ADR_PAGE(x0, ht_req)
    ADD_PAGEOFF(x0, ht_req)
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_res)
    ADD_PAGEOFF(x0, ht_res)
    mov     x1, #EVM_TXO_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_out)
    ADD_PAGEOFF(x0, ht_out)
    mov     x1, #2048
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x21, ht_req)
    ADD_PAGEOFF(x21, ht_req)
    add     x0, x21, #EVM_TXR_CALLER
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x1, #2
    str     x1, [x21, #EVM_TXR_TX_TYPE]
    mov     x1, #EVM_SPEC_AZUL
    str     x1, [x21, #EVM_TXR_SPEC_ID]
    mov     x1, #1
    str     x1, [x21, #EVM_TXR_IS_CREATE]
    str     x1, [x21, #EVM_TXR_NONCE]          // sender nonce is now 1
    movz    x1, #0xA120, lsl #0
    movk    x1, #0x0007, lsl #16
    str     x1, [x21, #EVM_TXR_GAS_LIMIT]
    mov     x1, #20
    str     x1, [x21, #EVM_TXR_MAX_FEE]
    mov     x1, #5
    str     x1, [x21, #EVM_TXR_MAX_PRIO]
    ADR_PAGE(x1, ht_p5_init_rev8)
    ADD_PAGEOFF(x1, ht_p5_init_rev8)
    mov     x2, #17
    stp     x1, x2, [x21, #EVM_TXR_DATA_PTR]
    mov     x2, #2048
    stp     x20, x2, [x21, #EVM_TXR_OUT_PTR]
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    mov     x1, x21
    mov     x2, x19
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lht5_fail
    ldr     x0, [x19, #EVM_TXO_SUCCESS]
    cbnz    x0, .Lht5_fail
    ldr     x0, [x19, #EVM_TXO_OUT_LEN]
    cmp     x0, #8
    b.ne    .Lht5_fail
    mov     x0, x20
    ADR_PAGE(x1, ht_p5_exp_rev8)
    ADD_PAGEOFF(x1, ht_p5_exp_rev8)
    mov     x2, #8
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lht5_fail

    /* --- 5A-1c: Deployed bytecode > code_cap MUST fail with OOG and leave code_off==0 --- */
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    ADR_PAGE(x1, ht_code_arena)
    ADD_PAGEOFF(x1, ht_code_arena)
    mov     x2, #4                             // cap = 4 < 8 deployed bytes
    bl      SYM(mako_evm_host_bind_code_arena)
    mov     x1, #2
    str     x1, [x21, #EVM_TXR_NONCE]          // sender nonce is now 2
    ADR_PAGE(x1, ht_p5_init_ret8)
    ADD_PAGEOFF(x1, ht_p5_init_ret8)
    mov     x2, #5
    stp     x1, x2, [x21, #EVM_TXR_DATA_PTR]
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    mov     x1, x21
    mov     x2, x19
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lht5_fail
    ldr     x0, [x19, #EVM_TXO_SUCCESS]
    cbnz    x0, .Lht5_fail                     // MUST fail when deployed_len > code_cap!
    ldr     x0, [x19, #EVM_TXO_STATUS]
    cmp     x0, #EVM_STATUS_OUT_OF_GAS
    b.ne    .Lht5_fail
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    ldr     x0, [x0, #EVM_H_CODE_OFF]
    cbnz    x0, .Lht5_fail                     // code_off MUST remain 0!

    /* --- 5A-2: Reverted top-level tx SSTORE gas refund MUST BE 0 --- */
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #1, lsl #32
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_p5_sstore_rev)
    ADD_PAGEOFF(x3, ht_p5_sstore_rev)
    mov     x4, #10
    bl      ht_seed_acct
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #1
    mov     x2, #0xAA
    bl      ht_seed_slot
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0xC350, lsl #0                // 50,000 gas
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cbnz    x0, .Lht5_fail
    ldr     x0, [x19, #EVM_TXO_SUCCESS]
    cbnz    x0, .Lht5_fail
    ldr     x0, [x19, #EVM_TXO_GAS_REFUNDED]
    cbnz    x0, .Lht5_fail                     // reverted tx MUST NOT get SSTORE refund!
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #1
    bl      ht_get_slot_lo
    cmp     x0, #0xAA
    b.ne    .Lht5_fail
    mov     x0, #MAKO_OK
    b       .Lht5a_done
.Lht5_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lht5a_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_evm_phase5a_create_revert_and_refund

/* ============================================================================
 * TEST 5A-B: CALLCODE balance/noop, EIP-7702 delegate gas, depth==1024 stipend
 * ============================================================================ */
FN_BEGIN mako_test_evm_phase5a_callcode_and_7702_gas
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    ADR_PAGE(x19, ht_res)
    ADD_PAGEOFF(x19, ht_res)
    ADR_PAGE(x20, ht_out)
    ADD_PAGEOFF(x20, ht_out)

    /* --- 5A-3: CALLCODE insufficient balance reject & sufficient non-transfer --- */
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #1, lsl #32
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #100                           // balance = 100 wei
    mov     x2, #1
    ADR_PAGE(x3, ht_p5_cc_caller)
    ADD_PAGEOFF(x3, ht_p5_cc_caller)
    mov     x4, #26
    bl      ht_seed_acct
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_p5_cc_target)
    ADD_PAGEOFF(x3, ht_p5_cc_target)
    mov     x4, #14
    bl      ht_seed_acct

    /* 3A: calldata = [contract_b (32B), value = 500 (32B)] -> MUST fail (ok == 0). */
    ADR_PAGE(x22, ht_cdata)
    ADD_PAGEOFF(x22, ht_cdata)
    mov     x0, x22
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    add     x0, x22, #12
    ADR_PAGE(x1, ht_addr_contract_b)
    ADD_PAGEOFF(x1, ht_addr_contract_b)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    mov     w0, #0x01
    strb    w0, [x22, #62]
    mov     w0, #0xF4
    strb    w0, [x22, #63]                     // 0x01F4 = 500 wei > 100 wei
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0xA120, lsl #0
    movk    x5, #0x0007, lsl #16
    mov     x6, x22
    mov     x7, #64
    bl      ht_run_call_tx
    cbnz    x0, .Lht5b_fail
    ldr     x0, [x19, #EVM_TXO_SUCCESS]
    cmp     x0, #1
    b.ne    .Lht5b_fail
    ldrb    w0, [x20, #31]                     // ok == 0
    cbnz    w0, .Lht5b_fail
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    bl      ht_get_slot_lo
    cbnz    x0, .Lht5b_fail                    // target MUST NOT have run!

    /* 3B: calldata value = 50 <= 100 -> ok==1, ret==50, slot0==0x42, balances unchanged! */
    strb    wzr, [x22, #62]
    mov     w0, #50
    strb    w0, [x22, #63]
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #1
    mov     x4, #0
    movz    x5, #0xA120, lsl #0
    movk    x5, #0x0007, lsl #16
    mov     x6, x22
    mov     x7, #64
    bl      ht_run_call_tx
    cbnz    x0, .Lht5b_fail
    ldrb    w0, [x20, #31]                     // ok == 1
    cmp     w0, #1
    b.ne    .Lht5b_fail
    ldrb    w0, [x20, #63]                     // returned CALLVALUE == 50
    cmp     w0, #50
    b.ne    .Lht5b_fail
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    bl      ht_get_slot_lo
    cmp     x0, #0x42
    b.ne    .Lht5b_fail
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    bl      ht_find_acct_ptr
    ldr     x0, [x0, #EVM_AE_BALANCE]
    cmp     x0, #100                           // contract_a balance still 100!
    b.ne    .Lht5b_fail
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    bl      ht_find_acct_ptr
    ldr     x0, [x0, #EVM_AE_BALANCE]
    cbnz    x0, .Lht5b_fail                    // contract_b balance still 0!

    /* --- 5A-4: EIP-7702 delegated target cold/warm gas (+2500 auth + 2500 del = +5000) --- */
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #1, lsl #32
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_p5_del_probe)
    ADD_PAGEOFF(x3, ht_p5_del_probe)
    mov     x4, #51
    bl      ht_seed_acct
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_p5_stop_1b)
    ADD_PAGEOFF(x3, ht_p5_stop_1b)
    mov     x4, #1
    bl      ht_seed_acct
    /* Encode 23B EIP-7702 designator -> ht_addr_contract_b on ht_addr_eoa_sink. */
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    add     x1, sp, #64
    bl      SYM(mako_evm_eip7702_encode)
    ADR_PAGE(x0, ht_addr_eoa_sink)
    ADD_PAGEOFF(x0, ht_addr_eoa_sink)
    mov     x1, #0
    mov     x2, #1
    add     x3, sp, #64
    mov     x4, #23
    bl      ht_seed_acct
    mov     x0, x22
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    add     x0, x22, #12
    ADR_PAGE(x1, ht_addr_eoa_sink)
    ADD_PAGEOFF(x1, ht_addr_eoa_sink)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #0
    mov     x4, #0
    movz    x5, #0xA120, lsl #0
    movk    x5, #0x0007, lsl #16
    mov     x6, x22
    mov     x7, #32
    bl      ht_run_call_tx
    cbnz    x0, .Lht5b_fail
    ldr     x0, [x19, #EVM_TXO_SUCCESS]
    cmp     x0, #1
    b.ne    .Lht5b_fail
    /* Read BE u64 gas_diff1 ([24..31]) and gas_diff2 ([56..63]). */
    ldr     x1, [x20, #24]
    rev     x1, x1
    ldr     x2, [x20, #56]
    rev     x2, x2
    sub     x3, x1, x2
    movz    x4, #5000                          // exact 2500 (auth) + 2500 (delegate)!
    cmp     x3, x4
    b.ne    .Lht5b_fail

    /* --- 5A-5: CALL at depth==1024 with value>0 stipend refund (net cost 6800) --- */
    /* Warm contract_b so access=100, val=9000, stipend_refund=2300 => net=6800. */
    ADR_PAGE(x0, ht_state)
    ADD_PAGEOFF(x0, ht_state)
    ADR_PAGE(x1, ht_addr_contract_b)
    ADD_PAGEOFF(x1, ht_addr_contract_b)
    add     x2, sp, #272
    bl      SYM(mako_evm_state_warm_acct)
    ADR_PAGE(x23, ht_frame_d)
    ADD_PAGEOFF(x23, ht_frame_d)
    mov     x0, x23
    ADR_PAGE(x1, ht_stack_d)
    ADD_PAGEOFF(x1, ht_stack_d)
    ADR_PAGE(x2, ht_mem_d)
    ADD_PAGEOFF(x2, ht_mem_d)
    mov     x3, #1024
    movz    x4, #0x86A0, lsl #0
    movk    x4, #0x0001, lsl #16               // 100,000 gas
    mov     x5, #EVM_SPEC_AZUL
    bl      SYM(mako_evm_frame_init)
    ADR_PAGE(x1, ht_vt)
    ADD_PAGEOFF(x1, ht_vt)
    str     x1, [x23, #EVM_F_HOST_VT]
    ADR_PAGE(x1, ht_host)
    ADD_PAGEOFF(x1, ht_host)
    str     x1, [x23, #EVM_F_HOST_CTX]
    ADR_PAGE(x1, ht_rd_d)
    ADD_PAGEOFF(x1, ht_rd_d)
    mov     x2, #256
    str     x1, [x23, #EVM_F_RD_PTR]
    str     x2, [x23, #EVM_F_RD_CAP]
    mov     x1, #1024
    str     x1, [x23, #EVM_F_DEPTH]
    /* Push CALL args: retLen=0, retOff=0, argsLen=0, argsOff=0, value=1, addr=B, gas=50000. */
    mov     x0, x23
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x23
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x23
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x23
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x23
    mov     x1, #1                             // value = 1 wei
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x23
    ADR_PAGE(x1, ht_addr_contract_b)
    ADD_PAGEOFF(x1, ht_addr_contract_b)
    bl      SYM(mako_evm_push_addr20)
    mov     x0, x23
    movz    x1, #50000
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x23
    mov     x1, #EVM_CALL_KIND_CALL
    bl      SYM(mako_evm_op_call)
    cbnz    x0, .Lht5b_fail
    /* Expect gas_rem == 100000 - (100 + 9000 - 2300) == 93200! */
    ldr     x0, [x23, #EVM_F_GAS_REM]
    movz    x1, #0x6C10, lsl #0
    movk    x1, #0x0001, lsl #16               // 93,200
    cmp     x0, x1
    b.ne    .Lht5b_fail
    mov     x0, x23
    add     x1, sp, #240
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lht5b_fail
    ldr     x0, [sp, #240]
    cbnz    x0, .Lht5b_fail                    // pushed 0 (call failed at depth 1024)
    mov     x0, #MAKO_OK
    b       .Lht5b_done
.Lht5b_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lht5b_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_evm_phase5a_callcode_and_7702_gas

/* ============================================================================
 * TEST 5A-C: EIP-7702 auth non-empty refund & EIP-2681 tx.nonce==UINT64_MAX
 * ============================================================================ */
FN_BEGIN mako_test_evm_phase5a_auth_and_nonce
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* --- 5A-6: EIP-7702 auth non-empty refund for ETH-funded acct without EVM_AF_EXISTS --- */
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #5000
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    /* Transfer 1000 wei to fresh ht_addr_eoa_sink (flags==0, EVM_AF_EXISTS NOT set!). */
    add     x0, sp, #240
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     x0, #1000
    str     x0, [sp, #240]
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_eoa_sink)
    ADD_PAGEOFF(x2, ht_addr_eoa_sink)
    add     x3, sp, #240
    bl      SYM(mako_evm_host_transfer)
    cbnz    x0, .Lht5c_fail
    /* Prepare auth tuple: nonce=0, addr=ht_addr_contract_b. */
    add     x0, sp, #96
    mov     x1, #AUTH_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #(96 + AUTH_ADDR)
    ADR_PAGE(x1, ht_addr_contract_b)
    ADD_PAGEOFF(x1, ht_addr_contract_b)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    str     xzr, [sp, #272]                    // refund_acc = 0
    ADR_PAGE(x0, ht_addr_eoa_sink)
    ADD_PAGEOFF(x0, ht_addr_eoa_sink)
    bl      ht_find_acct_ptr
    mov     x1, x0                             // ae (bal=1000, nonce=0, code=0, flags=0)
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    add     x2, sp, #96
    add     x3, sp, #272
    bl      SYM(mako_evm_auth_check_and_install)
    cbnz    x0, .Lht5c_fail
    ldr     x0, [sp, #272]
    movz    x1, #12500                         // exact EIP-7702 non-empty refund!
    cmp     x0, x1
    b.ne    .Lht5c_fail
    /* Empty account (bal=0, nonce=0, code=0, even with EVM_AF_EXISTS) MUST get 0 refund! */
    ADR_PAGE(x0, ht_addr_sender2)
    ADD_PAGEOFF(x0, ht_addr_sender2)
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    str     xzr, [sp, #272]
    ADR_PAGE(x0, ht_addr_sender2)
    ADD_PAGEOFF(x0, ht_addr_sender2)
    bl      ht_find_acct_ptr
    mov     x1, x0
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    add     x2, sp, #96
    add     x3, sp, #272
    bl      SYM(mako_evm_auth_check_and_install)
    cbnz    x0, .Lht5c_fail
    ldr     x0, [sp, #272]
    cbnz    x0, .Lht5c_fail                    // empty account MUST receive 0 refund!

    /* --- 5A-7: EIP-2681 tx.nonce == UINT64_MAX rejection --- */
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #1, lsl #32
    mov     x2, #-1                            // nonce == UINT64_MAX
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_eoa_sink)
    ADD_PAGEOFF(x2, ht_addr_eoa_sink)
    mov     x3, #-1                            // req.nonce == UINT64_MAX
    mov     x4, #0
    movz    x5, #50000
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lht5c_fail                        // EIP-2681 MUST reject nonce == UINT64_MAX!
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    bl      ht_find_acct_ptr
    ldr     x0, [x0, #EVM_AE_NONCE]
    cmp     x0, #-1                            // nonce unchanged (did NOT wrap to 0!)
    b.ne    .Lht5c_fail

    mov     x0, #MAKO_OK
    b       .Lht5c_done
.Lht5c_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lht5c_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_evm_phase5a_auth_and_nonce

/* ============================================================================
 * TEST 5C-A: Base Everest GasLimitBilling, 128-bit fee settlement, Regolith+ deposits
 * ============================================================================ */
FN_BEGIN mako_test_evm_phase5c_settlement_and_deposits
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* --- 5C-1: Everest GasLimitBilling vs Azul metered EIP-1559 transfer --- */
    /* base_fee=10, max_fee=20, max_prio=5 -> eff_price=15, tip=5, gas_limit=50000. */
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #1, lsl #32
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    mov     x0, #EVM_SPEC_AZUL
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_eoa_sink)
    ADD_PAGEOFF(x2, ht_addr_eoa_sink)
    mov     x3, #0
    mov     x4, #1000
    movz    x5, #50000
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cbnz    x0, .L5ca_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x0, [x9, #EVM_TXO_GAS_USED]
    movz    x1, #21000
    cmp     x0, x1
    b.ne    .L5ca_fail                       // Azul bills exact 21000 gas
    ADR_PAGE(x0, ht_addr_coinbase)
    ADD_PAGEOFF(x0, ht_addr_coinbase)
    bl      ht_find_acct_ptr
    cbz     x0, .L5ca_fail
    ldr     x0, [x0, #EVM_AE_BALANCE]
    movz    x1, #0x9A28, lsl #0              // 21000 * 5 = 105000 = 0x19A28
    movk    x1, #0x0001, lsl #16
    cmp     x0, x1
    b.ne    .L5ca_fail

    /* Same tx on EVM_SPEC_EVEREST -> billed full gas_limit=50000, zero reimbursement! */
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #1, lsl #32
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    mov     x0, #EVM_SPEC_EVEREST
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_eoa_sink)
    ADD_PAGEOFF(x2, ht_addr_eoa_sink)
    mov     x3, #0
    mov     x4, #1000
    movz    x5, #50000
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cbnz    x0, .L5ca_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x0, [x9, #EVM_TXO_GAS_USED]
    movz    x1, #50000
    cmp     x0, x1
    b.ne    .L5ca_fail                       // Everest GasLimitBilling bills 50000!
    ldr     x0, [x9, #EVM_TXO_GAS_REFUNDED]
    cbnz    x0, .L5ca_fail
    /* Sender balance = (1<<32) - 1000 - 50000*15 (zero refund). */
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    bl      ht_find_acct_ptr
    ldr     x0, [x0, #EVM_AE_BALANCE]
    movz    x1, #1, lsl #32
    movz    x2, #0x7598, lsl #0              // 50000*15 + 1000 = 751000 = 0xB7598
    movk    x2, #0x000B, lsl #16
    sub     x1, x1, x2
    cmp     x0, x1
    b.ne    .L5ca_fail
    /* Coinbase balance = 50000 * 5 = 250000 = 0x3D090. */
    ADR_PAGE(x0, ht_addr_coinbase)
    ADD_PAGEOFF(x0, ht_addr_coinbase)
    bl      ht_find_acct_ptr
    ldr     x0, [x0, #EVM_AE_BALANCE]
    movz    x1, #0xD090, lsl #0
    movk    x1, #0x0003, lsl #16
    cmp     x0, x1
    b.ne    .L5ca_fail

    /* --- 5C-2: Exact 128-bit caller reimbursement overflow test --- */
    /* gas_limit=1_000_000, gas_rem=500_000, eff_price=1e14 -> refund = 5e19 (> 2^64!). */
    add     x0, sp, #64                      // EvmL1FeeParams (zeroed)
    mov     x1, #EVM_L1F_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x20, #0x4240, lsl #0             // gas_limit = 1,000,000 = 0xF4240
    movk    x20, #0x000F, lsl #16
    movz    x21, #0xA120, lsl #0             // gas_rem = 500,000 = 0x7A120
    movk    x21, #0x0007, lsl #16
    movz    x22, #0x4000, lsl #0             // eff_price = 100_000_000_000_000 = 0x5AF3107A4000
    movk    x22, #0x107A, lsl #16
    movk    x22, #0x5AF3, lsl #32
    add     x0, sp, #64                      // params
    mov     x1, #EVM_SPEC_AZUL
    mov     x2, x20                          // gas_limit
    mov     x3, x21                          // gas_rem
    mov     x4, #0                           // refund_cnt
    mov     x5, #21000                       // floor_gas
    mov     x6, x22                          // eff_price
    add     x7, sp, #160                     // EvmTxSettleOut (48B)
    bl      SYM(mako_evm_tx_settle)
    mul     x1, x21, x22                     // expected lo(500_000 * 1e14)
    umulh   x2, x21, x22                     // expected hi(500_000 * 1e14) == 2 (> 0!)
    cbz     x2, .L5ca_fail
    ldp     x3, x4, [sp, #(160 + EVM_TSO_CALLER_REFUND_WEI)]
    cmp     x3, x1
    b.ne    .L5ca_fail
    cmp     x4, x2
    b.ne    .L5ca_fail
    /* Credit 128-bit refund into ht_addr_eoa_sink and verify full 128-bit balance delta. */
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_state)
    ADD_PAGEOFF(x0, ht_state)
    ADR_PAGE(x1, ht_addr_eoa_sink)
    ADD_PAGEOFF(x1, ht_addr_eoa_sink)
    ldp     x2, x3, [sp, #(160 + EVM_TSO_CALLER_REFUND_WEI)]
    bl      SYM(mako_evm_tx_credit_u128)
    cbnz    x0, .L5ca_fail
    ADR_PAGE(x0, ht_addr_eoa_sink)
    ADD_PAGEOFF(x0, ht_addr_eoa_sink)
    bl      ht_find_acct_ptr
    ldp     x5, x6, [x0, #EVM_AE_BALANCE]
    mul     x1, x21, x22
    umulh   x2, x21, x22
    cmp     x5, x1
    b.ne    .L5ca_fail
    cmp     x6, x2
    b.ne    .L5ca_fail

    /* --- 5C-3: Deposit EIP-3529 refund: Bedrock (0) vs Regolith/Everest (4800) --- */
    /* Prepare mode=3 calldata in ht_cdata (clears slot[0] on ht_code_log_emitter). */
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_cdata)
    ADD_PAGEOFF(x0, ht_cdata)
    mov     w1, #3
    strb    w1, [x0, #31]
    /* Run deposit on Bedrock first -> refund MUST be 0. */
    mov     x23, #EVM_SPEC_BEDROCK
.L5ca_dep_loop:
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_log_emitter)
    ADD_PAGEOFF(x3, ht_code_log_emitter)
    mov     x4, #70
    bl      ht_seed_acct
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #0x55
    bl      ht_seed_slot
    ADR_PAGE(x0, ht_req)
    ADD_PAGEOFF(x0, ht_req)
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_res)
    ADD_PAGEOFF(x0, ht_res)
    mov     x1, #EVM_TXO_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x19, ht_req)
    ADD_PAGEOFF(x19, ht_req)
    mov     x1, #EVM_TX_TYPE_DEPOSIT
    str     x1, [x19, #EVM_TXR_TX_TYPE]
    str     x23, [x19, #EVM_TXR_SPEC_ID]
    add     x0, x19, #EVM_TXR_CALLER
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #EVM_TXR_TO
    ADR_PAGE(x1, ht_addr_contract_a)
    ADD_PAGEOFF(x1, ht_addr_contract_a)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    movz    x1, #0x86A0, lsl #0              // 100,000 gas
    movk    x1, #0x0001, lsl #16
    str     x1, [x19, #EVM_TXR_GAS_LIMIT]
    ADR_PAGE(x1, ht_cdata)
    ADD_PAGEOFF(x1, ht_cdata)
    mov     x2, #32
    stp     x1, x2, [x19, #EVM_TXR_DATA_PTR]
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    mov     x1, x19
    ADR_PAGE(x2, ht_res)
    ADD_PAGEOFF(x2, ht_res)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .L5ca_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x0, [x9, #EVM_TXO_SUCCESS]
    cmp     x0, #1
    b.ne    .L5ca_fail
    ldr     x1, [x9, #EVM_TXO_GAS_REFUNDED]
    ldr     x2, [x9, #EVM_TXO_GAS_USED]
    cmp     x23, #EVM_SPEC_BEDROCK
    b.ne    .L5ca_dep_reg
    cbnz    x1, .L5ca_fail                   // Bedrock deposit MUST have 0 refund!
    mov     x24, x2                          // save raw gas_used on Bedrock
    mov     x23, #EVM_SPEC_EVEREST           // next run on Everest (Regolith+ & GasLimitBilling!)
    b       .L5ca_dep_loop
.L5ca_dep_reg:
    movz    x3, #4800
    cmp     x1, x3
    b.ne    .L5ca_fail                       // Regolith+/Everest deposit MUST earn 4800 refund!
    sub     x4, x24, x3
    cmp     x2, x4
    b.ne    .L5ca_fail                       // final_gas == raw - 4800 (NOT gas_limit=100000!)

    mov     x0, #MAKO_OK
    b       .L5ca_done
.L5ca_fail:
    mov     x0, #MAKO_ERR_INVALID
.L5ca_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_test_evm_phase5c_settlement_and_deposits

/* ============================================================================
 * TEST 5C-B: EIP-7702 y_parity, legacy/deposit AL, EIP-3607 gate, EIP-2565/7823 ModExp
 * ============================================================================ */
FN_BEGIN mako_test_evm_phase5c_validation_and_modexp
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* --- 5C-4: EIP-7702 y_parity > 1 rejected by mako_evm_tx_auth_recover --- */
    add     x0, sp, #48                      // auth tuple (144B at [sp,#48..191])
    mov     x1, #AUTH_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x1, #1
    str     x1, [sp, #(48 + AUTH_SIG_R)]
    str     x1, [sp, #(48 + AUTH_SIG_S)]
    mov     x1, #2                           // invalid y_parity == 2 (must be 0 or 1!)
    str     x1, [sp, #(48 + AUTH_Y_PARITY)]
    add     x0, sp, #48
    add     x1, sp, #208                     // addr_out[20]
    bl      SYM(mako_evm_tx_auth_recover)
    cbnz    x0, .L5cb_fail
    mov     x1, #27                          // invalid legacy v == 27
    str     x1, [sp, #(48 + AUTH_Y_PARITY)]
    add     x0, sp, #48
    add     x1, sp, #208
    bl      SYM(mako_evm_tx_auth_recover)
    cbnz    x0, .L5cb_fail

    /* --- 5C-5: Legacy (type 0) & Deposit (0x7E) reject non-empty access_list --- */
    ADR_PAGE(x0, ht_req)
    ADD_PAGEOFF(x0, ht_req)
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x19, ht_req)
    ADD_PAGEOFF(x19, ht_req)
    /* Build valid 23-byte RLP access-list entry [0x00..00(20B), []]: 0xD6 0x94 20*0 0xC0. */
    add     x0, sp, #224
    mov     x1, #24
    bl      SYM(mako_bytes_zero)
    add     x1, sp, #224
    mov     w2, #0xD6
    strb    w2, [x1, #0]
    mov     w2, #0x94
    strb    w2, [x1, #1]
    mov     w2, #0xC0
    strb    w2, [x1, #22]
    mov     x2, #23
    stp     x1, x2, [x19, #EVM_TXR_AL_PTR]
    mov     x1, #0                           // legacy tx_type == 0
    str     x1, [x19, #EVM_TXR_TX_TYPE]
    mov     x0, x19
    add     x1, sp, #256                     // addrs_out
    add     x2, sp, #264                     // keys_out
    add     x3, sp, #272                     // auths_out
    bl      SYM(mako_evm_tx_validate_lists)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .L5cb_fail
    mov     x1, #EVM_TX_TYPE_DEPOSIT         // deposit tx_type == 0x7E
    str     x1, [x19, #EVM_TXR_TX_TYPE]
    mov     x0, x19
    add     x1, sp, #256
    add     x2, sp, #264
    add     x3, sp, #272
    bl      SYM(mako_evm_tx_validate_lists)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .L5cb_fail
    mov     x1, #2                           // EIP-1559 tx_type == 2 allows AL
    str     x1, [x19, #EVM_TXR_TX_TYPE]
    mov     x0, x19
    add     x1, sp, #256
    add     x2, sp, #264
    add     x3, sp, #272
    bl      SYM(mako_evm_tx_validate_lists)
    cbnz    x0, .L5cb_fail
    ldr     x0, [sp, #256]                   // parsed 1 access-list address
    cmp     x0, #1
    b.ne    .L5cb_fail

    /* --- 5C-6: EIP-3607 rejects delegated sender pre-Isthmus, allows Isthmus+ --- */
    /* Encode 23-byte 0xef0100 || ht_addr_contract_b at [sp,#208..230]. */
    ADR_PAGE(x0, ht_addr_contract_b)
    ADD_PAGEOFF(x0, ht_addr_contract_b)
    add     x1, sp, #208
    bl      SYM(mako_evm_eip7702_encode)
    cmp     x0, #23
    b.ne    .L5cb_fail
    mov     x0, #10
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #1, lsl #32
    mov     x2, #0
    add     x3, sp, #208                     // 23-byte EIP-7702 delegation designator
    mov     x4, #23
    bl      ht_seed_acct
    /* Holocene (pre-Isthmus) MUST reject delegated sender with MAKO_ERR_INVALID! */
    mov     x0, #EVM_SPEC_HOLOCENE
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_eoa_sink)
    ADD_PAGEOFF(x2, ht_addr_eoa_sink)
    mov     x3, #0
    mov     x4, #0
    movz    x5, #50000
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .L5cb_fail
    /* Isthmus+ MUST accept delegated sender! */
    mov     x0, #EVM_SPEC_ISTHMUS
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_eoa_sink)
    ADD_PAGEOFF(x2, ht_addr_eoa_sink)
    mov     x3, #0
    mov     x4, #0
    movz    x5, #50000
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cbnz    x0, .L5cb_fail

    /* --- 5C-7: EIP-2565 vs EIP-7823 ModExp base==0 && mod==0 with huge exp_len --- */
    /* Build 96-byte input at [sp,#48..143]: base_len=0, exp_len=1<<64, mod_len=0. */
    add     x0, sp, #48
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    mov     w1, #1
    strb    w1, [sp, #(48 + 55)]             // exp_len = 2^64 (byte 23 of exp_len BE32)
    /* Jovian (pre-Azul): EIP-2565 MUST return MAKO_OK and gas == 200! */
    mov     x0, #EVM_SPEC_JOVIAN
    add     x1, sp, #48
    mov     x2, #96
    add     x3, sp, #240                     // gas_out
    bl      SYM(mako_evm_precompile_modexp_gas)
    cbnz    x0, .L5cb_fail
    ldr     x0, [sp, #240]
    cmp     x0, #200
    b.ne    .L5cb_fail
    /* Azul+: EIP-7823 enforces exp_len <= 1024 even when base==mod==0 -> MUST fail! */
    mov     x0, #EVM_SPEC_AZUL
    add     x1, sp, #48
    mov     x2, #96
    add     x3, sp, #240
    bl      SYM(mako_evm_precompile_modexp_gas)
    cbz     x0, .L5cb_fail
    /* Also test exp_len == 1025 with base==mod==0: Jovian -> 200, Azul -> INVALID! */
    strb    wzr, [sp, #(48 + 55)]
    mov     w1, #0x04
    strb    w1, [sp, #(48 + 62)]             // 1025 = 0x0401
    mov     w1, #0x01
    strb    w1, [sp, #(48 + 63)]
    mov     x0, #EVM_SPEC_JOVIAN
    add     x1, sp, #48
    mov     x2, #96
    add     x3, sp, #240
    bl      SYM(mako_evm_precompile_modexp_gas)
    cbnz    x0, .L5cb_fail
    ldr     x0, [sp, #240]
    cmp     x0, #200
    b.ne    .L5cb_fail
    mov     x0, #EVM_SPEC_AZUL
    add     x1, sp, #48
    mov     x2, #96
    add     x3, sp, #240
    bl      SYM(mako_evm_precompile_modexp_gas)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .L5cb_fail

    mov     x0, #MAKO_OK
    b       .L5cb_done
.L5cb_fail:
    mov     x0, #MAKO_ERR_INVALID
.L5cb_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_evm_phase5c_validation_and_modexp

/* ============================================================================
 * Phase 5D Round 3 Consensus Audit E2E Regression Tests
 *   1. Ecotone l1_base_fee*16 top-4-bit precision + Bedrock data_gas+overhead 65-bit carry
 *   2. Jovian DA footprint saturating multiply
 *   3. Isthmus 128-bit operator fee division + saturation & Jovian saturating operator fee
 *   4. Upfront U256 tx gas+value cost overflow rejection (MAKO_ERR_UNDERFLOW)
 *   5. EIP-3651 COINBASE warming gated on spec >= CANYON (Regolith cold 2600 vs Canyon warm 100)
 *   6. OP-Stack FailedDeposit (bal+mint < value) for CALL and CREATE: full gas_limit + nonce bump
 * ============================================================================ */
FN_BEGIN mako_test_evm_phase5d_round3_audit
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* --- 1. Ecotone l1_base_fee * 16 exact 68-bit & Bedrock 65-bit data_gas + overhead --- */
    /* l1p=[sp,#48..135], u256_out=[sp,#144..175] */
    add     x0, sp, #48
    mov     x1, #EVM_L1F_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x2, #0x1000, lsl #48             // 1 << 60
    str     x2, [sp, #(48 + EVM_L1F_BASE_FEE)]
    mov     x2, #1
    str     x2, [sp, #(48 + EVM_L1F_BASE_SCALAR)]
    add     x0, sp, #48
    add     x1, sp, #144
    bl      SYM(mako_evm_l1_fee_scaled_ecotone)
    ldp     x0, x1, [sp, #144]
    cbnz    x0, .L5da_fail
    cmp     x1, #1                           // exact 1 << 64!
    b.ne    .L5da_fail

    /* Bedrock: data_gas=(1<<63)+100, overhead=(1<<63), base_fee=1_000_000, scalar=1 -> 2^64+100 */
    add     x0, sp, #48
    mov     x1, #EVM_L1F_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x2, #0x8000, lsl #48             // 1 << 63
    str     x2, [sp, #(48 + EVM_L1F_OVERHEAD)]
    movz    x3, #0x4240
    movk    x3, #0x000F, lsl #16             // 1_000_000
    str     x3, [sp, #(48 + EVM_L1F_BASE_FEE)]
    mov     x3, #1
    str     x3, [sp, #(48 + EVM_L1F_BASE_SCALAR)]
    add     x0, sp, #48
    mov     x1, #EVM_SPEC_BEDROCK
    add     x2, x2, #100                     // (1 << 63) + 100
    mov     x3, #0                           // not deposit
    add     x4, sp, #144
    bl      SYM(mako_evm_l1_data_fee)
    ldp     x0, x1, [sp, #144]
    cmp     x0, #100
    b.ne    .L5da_fail
    cmp     x1, #1                           // carry preserved!
    b.ne    .L5da_fail

    /* --- 2. Jovian DA footprint saturating multiply --- */
    movz    x0, #0x4240
    movk    x0, #0x000F, lsl #16             // flz = 1_000_000
    mov     x1, #-1                          // da_scalar = UINT64_MAX
    bl      SYM(mako_evm_jovian_da_footprint)
    cmp     x0, #-1
    b.ne    .L5da_fail

    /* --- 3. Operator fee: Isthmus 128-bit exact, Isthmus sat, Jovian sat --- */
    add     x0, sp, #48
    mov     x1, #EVM_L1F_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x2, #0x0010, lsl #32             // 1 << 36
    str     x2, [sp, #(48 + EVM_L1F_OP_SCALAR)]
    mov     x3, #7
    str     x3, [sp, #(48 + EVM_L1F_OP_CONST)]
    add     x0, sp, #48
    mov     x1, x2                           // gas = 1 << 36 -> prod = 2^72
    mov     x2, #EVM_SPEC_ISTHMUS
    bl      SYM(mako_evm_operator_fee)
    /* Expected: floor(2^72 / 1_000_000) + 7 = 0x0010C6F7A0B5ED94 */
    movz    x1, #0xED94, lsl #0
    movk    x1, #0xA0B5, lsl #16
    movk    x1, #0xC6F7, lsl #32
    movk    x1, #0x0010, lsl #48
    cmp     x0, x1
    b.ne    .L5da_fail

    /* Isthmus saturation: gas=1<<44, scalar=1<<44 -> hi=2^24 >= 1_000_000 -> UINT64_MAX */
    movz    x2, #0x1000, lsl #32             // 1 << 44
    str     x2, [sp, #(48 + EVM_L1F_OP_SCALAR)]
    add     x0, sp, #48
    mov     x1, x2
    mov     x2, #EVM_SPEC_ISTHMUS
    bl      SYM(mako_evm_operator_fee)
    cmp     x0, #-1
    b.ne    .L5da_fail

    /* Jovian saturation: gas=1<<60, scalar=100, const=5 -> UINT64_MAX */
    mov     x2, #100
    str     x2, [sp, #(48 + EVM_L1F_OP_SCALAR)]
    add     x0, sp, #48
    movz    x1, #0x1000, lsl #48             // 1 << 60
    mov     x2, #EVM_SPEC_JOVIAN
    bl      SYM(mako_evm_operator_fee)
    cmp     x0, #-1
    b.ne    .L5da_fail

    /* --- 4. Upfront U256 tx cost overflow must reject with MAKO_ERR_UNDERFLOW --- */
    mov     x0, #1
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #1, lsl #32
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    ADR_PAGE(x19, ht_req)
    ADD_PAGEOFF(x19, ht_req)
    mov     x0, x19
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #2
    str     x0, [x19, #EVM_TXR_TX_TYPE]
    mov     x0, #EVM_SPEC_AZUL
    str     x0, [x19, #EVM_TXR_SPEC_ID]
    add     x0, x19, #EVM_TXR_CALLER
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #EVM_TXR_TO
    ADR_PAGE(x1, ht_addr_eoa_sink)
    ADD_PAGEOFF(x1, ht_addr_eoa_sink)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    mov     x0, #-1
    stp     x0, x0, [x19, #EVM_TXR_VALUE]
    stp     x0, x0, [x19, #(EVM_TXR_VALUE + 16)] // value = 2^256 - 1!
    movz    x0, #21000
    str     x0, [x19, #EVM_TXR_GAS_LIMIT]
    mov     x0, #10
    str     x0, [x19, #EVM_TXR_MAX_FEE]
    mov     x0, #1
    str     x0, [x19, #EVM_TXR_MAX_PRIO]
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    mov     x1, x19
    ADR_PAGE(x2, ht_res)
    ADD_PAGEOFF(x2, ht_res)
    bl      SYM(mako_evm_exec_tx)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.ne    .L5da_fail

    /* --- 5. EIP-3651 COINBASE warming: Regolith cold (23604) vs Canyon warm (21104) --- */
    mov     x0, #1
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    movz    x1, #1, lsl #32
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    ADR_PAGE(x0, ht_addr_contract_a)
    ADD_PAGEOFF(x0, ht_addr_contract_a)
    mov     x1, #0
    mov     x2, #1
    ADR_PAGE(x3, ht_code_coinbase_bal)
    ADD_PAGEOFF(x3, ht_code_coinbase_bal)
    mov     x4, #4
    bl      ht_seed_acct

    mov     x0, #EVM_SPEC_REGOLITH
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #0
    mov     x4, #0
    movz    x5, #50000
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cbnz    x0, .L5da_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x0, [x9, #EVM_TXO_GAS_USED]
    movz    x1, #23604                       // 21000 + COINBASE(2) + COLD BALANCE(2600) + POP(2)
    cmp     x0, x1
    b.ne    .L5da_fail

    mov     x0, #EVM_SPEC_CANYON
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    ADR_PAGE(x2, ht_addr_contract_a)
    ADD_PAGEOFF(x2, ht_addr_contract_a)
    mov     x3, #1
    mov     x4, #0
    movz    x5, #50000
    mov     x6, #0
    mov     x7, #0
    bl      ht_run_call_tx
    cbnz    x0, .L5da_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x0, [x9, #EVM_TXO_GAS_USED]
    movz    x1, #21104                       // 21000 + COINBASE(2) + WARM BALANCE(100) + POP(2)
    cmp     x0, x1
    b.ne    .L5da_fail

    /* --- 6a. OP-Stack FailedDeposit CALL: bal=50 + mint=100 < value=200 -> full gas_limit! --- */
    mov     x0, #1
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    mov     x1, #50
    mov     x2, #7
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    ADR_PAGE(x19, ht_req)
    ADD_PAGEOFF(x19, ht_req)
    mov     x0, x19
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #EVM_TX_TYPE_DEPOSIT
    str     x0, [x19, #EVM_TXR_TX_TYPE]
    mov     x0, #EVM_SPEC_AZUL
    str     x0, [x19, #EVM_TXR_SPEC_ID]
    add     x0, x19, #EVM_TXR_CALLER
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #EVM_TXR_TO
    ADR_PAGE(x1, ht_addr_eoa_sink)
    ADD_PAGEOFF(x1, ht_addr_eoa_sink)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    mov     x0, #100
    str     x0, [x19, #EVM_TXR_MINT]
    mov     x0, #200
    str     x0, [x19, #EVM_TXR_VALUE]
    movz    x0, #60000
    str     x0, [x19, #EVM_TXR_GAS_LIMIT]
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    mov     x1, x19
    ADR_PAGE(x2, ht_res)
    ADD_PAGEOFF(x2, ht_res)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .L5da_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x0, [x9, #EVM_TXO_SUCCESS]
    cbnz    x0, .L5da_fail                   // must fail!
    ldr     x0, [x9, #EVM_TXO_GAS_USED]
    movz    x1, #60000
    cmp     x0, x1
    b.ne    .L5da_fail                       // consumes FULL gas_limit!
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    bl      ht_find_acct_ptr
    ldr     x1, [x0, #EVM_AE_BALANCE]
    cmp     x1, #150                         // mint retained!
    b.ne    .L5da_fail
    ldr     x1, [x0, #EVM_AE_NONCE]
    cmp     x1, #8                           // nonce bumped 7 -> 8!
    b.ne    .L5da_fail

    /* --- 6b. OP-Stack FailedDeposit CREATE: bal=50 + mint=20 < value=100 -> nonce bumped! --- */
    mov     x0, #1
    bl      ht_reset_world
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    mov     x1, #50
    mov     x2, #11
    mov     x3, #0
    mov     x4, #0
    bl      ht_seed_acct
    mov     x0, x19
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #EVM_TX_TYPE_DEPOSIT
    str     x0, [x19, #EVM_TXR_TX_TYPE]
    mov     x0, #EVM_SPEC_AZUL
    str     x0, [x19, #EVM_TXR_SPEC_ID]
    mov     x0, #1
    str     x0, [x19, #EVM_TXR_IS_CREATE]
    add     x0, x19, #EVM_TXR_CALLER
    ADR_PAGE(x1, ht_addr_sender)
    ADD_PAGEOFF(x1, ht_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    mov     x0, #20
    str     x0, [x19, #EVM_TXR_MINT]
    mov     x0, #100
    str     x0, [x19, #EVM_TXR_VALUE]
    movz    x0, #0x3880, lsl #0              // 80000 = 0x13880
    movk    x0, #0x0001, lsl #16
    str     x0, [x19, #EVM_TXR_GAS_LIMIT]
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    mov     x1, x19
    ADR_PAGE(x2, ht_res)
    ADD_PAGEOFF(x2, ht_res)
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .L5da_fail
    ADR_PAGE(x9, ht_res)
    ADD_PAGEOFF(x9, ht_res)
    ldr     x0, [x9, #EVM_TXO_SUCCESS]
    cbnz    x0, .L5da_fail
    ldr     x0, [x9, #EVM_TXO_GAS_USED]
    movz    x1, #0x3880, lsl #0
    movk    x1, #0x0001, lsl #16
    cmp     x0, x1
    b.ne    .L5da_fail                       // consumes FULL 80000 gas_limit!
    ADR_PAGE(x0, ht_addr_sender)
    ADD_PAGEOFF(x0, ht_addr_sender)
    bl      ht_find_acct_ptr
    ldr     x1, [x0, #EVM_AE_BALANCE]
    cmp     x1, #70                          // mint retained!
    b.ne    .L5da_fail
    ldr     x1, [x0, #EVM_AE_NONCE]
    cmp     x1, #12                          // CREATE FailedDeposit still bumps nonce 11 -> 12!
    b.ne    .L5da_fail

    mov     x0, #MAKO_OK
    b       .L5da_done
.L5da_fail:
    mov     x0, #MAKO_ERR_INVALID
.L5da_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_evm_phase5d_round3_audit

/* ============================================================================
 * Test 11: Phase 5E Round 4 deep consensus audit regression tests:
 *   11a. EIP-4788 genesis block 0 skip vs block 1 execution in mako_evm_exec_pre_block.
 *   11b. EVM_L1F_EMPTY_ECOTONE Bedrock fallback gated strictly on spec == EVM_SPEC_ECOTONE.
 *   11c. Jovian DA footprint OOG in mako_evm_block_acct_tx leaves bres->bloom untouched.
 *   11d. ModExp iter_count blen+96 & (elen-32)*mult 64-bit wraparound saturation.
 *   11e. Pre-Azul ModExp valid large iter_cnt >= 2^27 (136M -> 45,333,333 gas) vs Azul OOG.
 * ============================================================================ */
FN_BEGIN mako_test_evm_phase5e_round4_audit
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* --- 11a. EIP-4788 skipped on genesis block 0, applied on block 1 --- */
    mov     x0, #100
    bl      ht_reset_world
    ADR_PAGE(x19, ht_env)
    ADD_PAGEOFF(x19, ht_env)
    str     xzr, [x19, #EVM_ENV_NUMBER]              // genesis block 0
    movz    x0, #0xF100, lsl #0                      // 1700000000 = 0x6553F100
    movk    x0, #0x6553, lsl #16
    str     x0, [x19, #EVM_ENV_TIMESTAMP]
    ADR_PAGE(x20, ht_breq)
    ADD_PAGEOFF(x20, ht_breq)
    mov     x0, x20
    mov     x1, #EVM_BREQ_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #EVM_SPEC_ISTHMUS
    str     x0, [x20, #EVM_BREQ_SPEC_ID]
    mov     x0, #1
    str     x0, [x20, #EVM_BREQ_HAS_BEACON]
    str     x0, [x20, #EVM_BREQ_HAS_PARENT_HASH]
    mov     x0, #0x55
    strb    w0, [x20, #EVM_BREQ_BEACON_ROOT]
    mov     x0, #0x66
    strb    w0, [x20, #EVM_BREQ_PARENT_HASH]
    ADR_PAGE(x21, ht_bres)
    ADD_PAGEOFF(x21, ht_bres)
    mov     x0, x21
    mov     x1, #EVM_BRES_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm_exec_pre_block)
    cbnz    x0, .L5ea_fail
    ldr     x0, [x21, #EVM_BRES_BEACON_APPLIED]
    cbnz    x0, .L5ea_fail                           // block 0 MUST skip EIP-4788!
    ldr     x0, [x21, #EVM_BRES_EIP2935_APPLIED]
    cbnz    x0, .L5ea_fail                           // block 0 MUST skip EIP-2935!

    /* Block 1 -> BOTH EIP-4788 and EIP-2935 apply! */
    mov     x0, #1
    str     x0, [x19, #EVM_ENV_NUMBER]
    mov     x0, x21
    mov     x1, #EVM_BRES_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm_exec_pre_block)
    cbnz    x0, .L5ea_fail
    ldr     x0, [x21, #EVM_BRES_BEACON_APPLIED]
    cmp     x0, #1
    b.ne    .L5ea_fail
    ldr     x0, [x21, #EVM_BRES_EIP2935_APPLIED]
    cmp     x0, #1
    b.ne    .L5ea_fail

    /* --- 11b. EVM_L1F_EMPTY_ECOTONE Bedrock fallback ONLY on EVM_SPEC_ECOTONE --- */
    ADR_PAGE(x19, ht_l1f)
    ADD_PAGEOFF(x19, ht_l1f)
    mov     x0, x19
    mov     x1, #EVM_L1F_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x0, #0xCA00, lsl #0                      // l1_base_fee = 1_000_000_000 (0x3B9ACA00)
    movk    x0, #0x3B9A, lsl #16
    str     x0, [x19, #EVM_L1F_BASE_FEE]
    mov     x0, #2100
    str     x0, [x19, #EVM_L1F_OVERHEAD]
    movz    x0, #0x4240, lsl #0                      // scalar = 1_000_000 (0xF4240)
    movk    x0, #0x000F, lsl #16
    str     x0, [x19, #EVM_L1F_BASE_SCALAR]
    mov     x0, #1
    str     x0, [x19, #EVM_L1F_EMPTY_ECOTONE]        // empty ecotone flag set!
    /* Ecotone: falls back to Bedrock = (500 + 2100) * 1e9 = 2_600_000_000_000. */
    mov     x0, x19
    mov     x1, #EVM_SPEC_ECOTONE
    mov     x2, #500
    mov     x3, #0                                   // is_deposit = 0
    add     x4, sp, #48                              // &fee_out
    bl      SYM(mako_evm_l1_data_fee)
    ldr     x21, [sp, #48]                           // save Ecotone Bedrock-fallback result
    cbz     x21, .L5ea_fail
    /* Fjord with EMPTY_ECOTONE=1 MUST ignore EMPTY_ECOTONE and match EMPTY_ECOTONE=0! */
    mov     x0, x19
    mov     x1, #EVM_SPEC_FJORD
    mov     x2, #500
    mov     x3, #0
    add     x4, sp, #48
    bl      SYM(mako_evm_l1_data_fee)
    ldr     x22, [sp, #48]                           // Fjord (EMPTY_ECOTONE=1)
    cmp     x22, x21                                 // MUST differ from Bedrock fallback!
    b.eq    .L5ea_fail
    str     xzr, [x19, #EVM_L1F_EMPTY_ECOTONE]
    mov     x0, x19
    mov     x1, #EVM_SPEC_FJORD
    mov     x2, #500
    mov     x3, #0
    add     x4, sp, #48
    bl      SYM(mako_evm_l1_data_fee)
    ldr     x0, [sp, #48]
    cmp     x0, x22                                  // exact match with EMPTY_ECOTONE=0!
    b.ne    .L5ea_fail
    /* Isthmus & Jovian also ignore EMPTY_ECOTONE=1. */
    mov     x0, #1
    str     x0, [x19, #EVM_L1F_EMPTY_ECOTONE]
    mov     x0, x19
    mov     x1, #EVM_SPEC_ISTHMUS
    mov     x2, #500
    mov     x3, #0
    add     x4, sp, #48
    bl      SYM(mako_evm_l1_data_fee)
    ldr     x0, [sp, #48]
    cmp     x0, x22
    b.ne    .L5ea_fail
    mov     x0, x19
    mov     x1, #EVM_SPEC_JOVIAN
    mov     x2, #500
    mov     x3, #0
    add     x4, sp, #48
    bl      SYM(mako_evm_l1_data_fee)
    ldr     x0, [sp, #48]
    cmp     x0, x22
    b.ne    .L5ea_fail

    /* --- 11c. Jovian DA footprint OOG leaves bres->bloom 100% untouched --- */
    mov     x0, #100
    bl      ht_reset_world
    ADR_PAGE(x19, ht_env)
    ADD_PAGEOFF(x19, ht_env)
    mov     x0, #1000                                // block_gas_limit = 1000
    str     x0, [x19, #EVM_ENV_GASLIMIT]
    ADR_PAGE(x20, ht_req)
    ADD_PAGEOFF(x20, ht_req)
    mov     x0, x20
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #EVM_SPEC_JOVIAN
    str     x0, [x20, #EVM_TXR_SPEC_ID]
    mov     x0, #2                                   // non-deposit EIP-1559 tx
    str     x0, [x20, #EVM_TXR_TX_TYPE]
    mov     x0, #100                                 // flz = 100 -> da_fp = 100*16 = 1600 > 1000
    str     x0, [x20, #EVM_TXR_L1_DATA_OR_FLZ]
    ADR_PAGE(x19, ht_l1f)
    ADD_PAGEOFF(x19, ht_l1f)
    mov     x0, #16                                  // da_scalar = 16
    str     x0, [x19, #EVM_L1F_DA_SCALAR]
    ADR_PAGE(x21, ht_bres)
    ADD_PAGEOFF(x21, ht_bres)
    mov     x0, x21
    mov     x1, #EVM_BRES_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #900
    str     x0, [x21, #EVM_BRES_DA_FOOTPRINT]
    ADR_PAGE(x22, ht_res)
    ADD_PAGEOFF(x22, ht_res)
    mov     x0, x22
    mov     x1, #EVM_TXO_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #0xAA
    strb    w0, [x22, #EVM_TXO_BLOOM]                // receipt has non-zero bloom byte!
    mov     x0, #21000
    str     x0, [x22, #EVM_TXO_GAS_USED]
    mov     x0, #1
    str     x0, [x22, #EVM_TXO_LOG_COUNT]
    ADR_PAGE(x0, ht_host)
    ADD_PAGEOFF(x0, ht_host)
    mov     x1, x20
    mov     x2, x22
    mov     x3, x21
    mov     x4, x19                                  // l1_out = &ht_l1f -> da_fp = 1600 -> OOG!
    bl      SYM(mako_evm_block_acct_tx)
    cmn     x0, #(-MAKO_ERR_OUT_OF_GAS)
    b.ne    .L5ea_fail
    ldrb    w0, [x21, #EVM_BRES_BLOOM]               // bres->bloom MUST remain 0!
    cbnz    w0, .L5ea_fail
    ldr     x0, [x21, #EVM_BRES_TXS_EXECUTED]
    cbnz    x0, .L5ea_fail
    ldr     x0, [x21, #EVM_BRES_DA_FOOTPRINT]
    cmp     x0, #900
    b.ne    .L5ea_fail

    /* --- 11d. ModExp iter_count 64-bit wraparound hardening --- */
    /* Put 0xFF bytes in stack input buffer [sp+64..sp+192) so wraparound would read !=0. */
    add     x0, sp, #64
    mov     x1, #128
    mov     x2, #0xFF
.L5ea_fill:
    sub     x1, x1, #1
    strb    w2, [x0, x1]
    cbnz    x1, .L5ea_fill
    /* blen = -80 (wraps blen+96 -> 16 if unchecked), elen = 1, in_len = 128 -> iter = 1! */
    mov     x0, #EVM_SPEC_JOVIAN                     // spec_id
    add     x1, sp, #64                              // in
    mov     x2, #128                                 // in_len
    movn    x3, #79                                  // blen = 0xFFFFFFFFFFFFFFB0 (-80)
    mov     x4, #1                                   // elen = 1
    bl      SYM(mako_evm_modexp_iter_count)
    cmp     x0, #1                                   // exp_head == 0 -> iter_count == 1!
    b.ne    .L5ea_fail
    /* Huge elen = (1 << 58) + 64 -> saturates to UINT64_MAX instead of wrapping! */
    mov     x0, #EVM_SPEC_JOVIAN                     // spec_id
    add     x1, sp, #64                              // in
    mov     x2, #128                                 // in_len
    mov     x3, #0                                   // blen = 0
    mov     x4, #1
    lsl     x4, x4, #58
    add     x4, x4, #64                              // elen = (1 << 58) + 64
    bl      SYM(mako_evm_modexp_iter_count)
    cmn     x0, #1                                   // UINT64_MAX == -1
    b.ne    .L5ea_fail

    /* --- 11e. Pre-Azul ModExp valid iter_cnt >= 2^27 vs Azul OOG --- */
    /* iter_cnt = 136_000_000 (0x081B3200), max_len = 1 -> Jovian gas = 45_333_333 (0x02B3BB55) */
    mov     x0, #EVM_SPEC_JOVIAN
    mov     x1, #1
    movz    x2, #0x3200, lsl #0
    movk    x2, #0x081B, lsl #16
    add     x3, sp, #48
    bl      SYM(mako_evm_modexp_calc_gas)
    cbnz    x0, .L5ea_fail
    ldr     x0, [sp, #48]
    movz    x1, #0xBB55, lsl #0
    movk    x1, #0x02B3, lsl #16
    cmp     x0, x1
    b.ne    .L5ea_fail
    /* Same args under Azul -> OOG (Azul caps elen <= 1024 -> iter_cnt <= 16127). */
    mov     x0, #EVM_SPEC_AZUL
    mov     x1, #1
    movz    x2, #0x3200, lsl #0
    movk    x2, #0x081B, lsl #16
    add     x3, sp, #48
    bl      SYM(mako_evm_modexp_calc_gas)
    cmn     x0, #(-MAKO_ERR_OUT_OF_GAS)
    b.ne    .L5ea_fail
    /* Pre-Azul wide branch: max_len = 32768, iter_cnt = 1 << 29 -> OOG. */
    mov     x0, #EVM_SPEC_JOVIAN
    mov     x1, #32768
    mov     x2, #1
    lsl     x2, x2, #29
    add     x3, sp, #48
    bl      SYM(mako_evm_modexp_calc_gas)
    cmn     x0, #(-MAKO_ERR_OUT_OF_GAS)
    b.ne    .L5ea_fail

    mov     x0, #MAKO_OK
    b       .L5ea_done
.L5ea_fail:
    mov     x0, #MAKO_ERR_INVALID
.L5ea_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_test_evm_phase5e_round4_audit
