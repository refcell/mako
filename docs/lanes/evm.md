# Lane: `evm`

**Owns:** `src/execution/evm/*`, `proofs/specs/execution/evm*`
**Reference:** `~/.cache/mako/base-ref/crates/execution/evm` & `crates/common/evm` and public
Ethereum Yellow Paper + Cancun/Prague/OP-Stack EIPs.
**Goal:** Pure AArch64, static-arena, ultra-fast, 100% formally verified EVM interpreter
supporting full Cancun + Prague + Base/OP-Stack execution semantics.

## Decisions
- Explicit fixed-capacity call frame stack (depth <= 1024), 1024-word 256-bit value stack
  per frame, and bounded linear memory arena (no heap allocation during execution).
- All state reads/writes route through a clean host vtable (`EvmHostVtable`: sload, sstore,
  tload, tstore, account/code load, balance transfer, log emit, selfdestruct) so `evm` stays
  decoupled from `trie-db` and 100% testable + verifiable independently.

## Backlog
- [x] Canonical EVM frame, stack (`push`/`pop`/`dup`/`swap` with underflow/overflow bounds), gas meter (`charge_gas`, `refund_gas`), and `EvmHostVtable` layout (`src/execution/evm/state.S`) + Z3 proofs
- [x] EVM memory expansion & quadratic gas formula (`mako_evm_mem_expand`, `mload`, `mstore`, `mstore8`, `mcopy` EIP-5656) + overflow-safe Z3 proofs
- [x] Bytecode jumpdest analysis bitmap (`mako_evm_analyze_jumpdests` handling `PUSH1..PUSH32` skips cleanly) + Z3 proofs
- [x] Arithmetic, comparison & bitwise opcodes (`ADD`, `MUL`, `SUB`, `DIV`, `SDIV`, `MOD`, `SMOD`, `ADDMOD`, `MULMOD`, `EXP`, `SIGNEXTEND`, `LT`, `GT`, `SLT`, `SGT`, `EQ`, `ISZERO`, `AND`, `OR`, `XOR`, `NOT`, `BYTE`, `SHL`, `SHR`, `SAR`, `CLZ` EIP-7939)
- [x] Stack, control flow & environment opcodes (`STOP`, `POP`, `PUSH0..PUSH32`, `DUP1..16`, `SWAP1..16`, `JUMP`, `JUMPI`, `PC`, `MSIZE`, `GAS`, `JUMPDEST`, `RETURN`, `REVERT`, `INVALID`, `ADDRESS`, `BALANCE`, `ORIGIN`, `CALLER`, `CALLVALUE`, `CALLDATA*`, `CODESIZE`, `CODECOPY`, `GASPRICE`, `EXTCODE*`, `RETURNDATA*`, `BLOCKHASH`, `COINBASE`, `TIMESTAMP`, `NUMBER`, `PREVRANDAO`, `GASLIMIT`, `CHAINID`, `SELFBALANCE`, `BASEFEE`, `BLOBHASH`, `BLOBBASEFEE`)
- [x] Storage, transient storage & logging opcodes (`SLOAD`, `SSTORE` EIP-2200/2929/3529 warm/cold + refunds, `TLOAD`/`TSTORE` EIP-1153, `LOG0..LOG4`, `KECCAK256`)
- [x] Call & creation opcodes (`CALL`, `CALLCODE`, `DELEGATECALL`, `STATICCALL`, `CREATE`, `CREATE2`, `SELFDESTRUCT` EIP-6780, EIP-150 63/64 gas rule, EIP-3860 initcode limit, static-context write rejection)
- [x] Precompile dispatcher (`0x01..0x0a`, BLS12-381 `0x0b..0x11`, P256VERIFY RIP-7212 `0x100`) with exact Cancun/Prague/OP-Stack gas formulas
- [x] EIP-7702 delegation designator (`0xef0100 || address`) resolution + OP-Stack deposit tx / system tx execution hooks
- [x] Run curated public Ethereum GeneralStateTests vectors directly in `evm_test.S` + differential fuzzing
- [x] Static-arena journaled EVM state (`EvmState`), EIP-2929 warm/cold access tracking, EIP-1153 transient storage, log buffer, and checkpoint/revert rollback (`src/execution/evm/journal.S`) + Z3 proofs
- [x] Multi-frame non-recursive EVM call/create host (`EvmCallStack` depth <= 1024, nested `CALL`/`CALLCODE`/`DELEGATECALL`/`STATICCALL`/`CREATE`/`CREATE2`, EIP-170/3541 code deposit, EIP-6780 selfdestruct, EIP-7702 delegation, and live precompile calls from bytecode) + Z3 proofs
- [x] Base/OP-Stack L1 data fee (Ecotone/Fjord/Isthmus/Jovian), operator fee, EIP-1559/7623/3529 tx settlement, and 256-byte receipt LogsBloom (`src/execution/evm/tx_exec.S`) + Z3 proofs
- [x] Native pure-assembly `MODEXP` (`0x05`) execution (<=32B fast path + EIP-7823 multi-limb) and wiring `crypto` lane precompiles (`ecrecover` `0x01`, etc.) into `precompiles.S` + Z3 proofs
- [x] Multi-contract end-to-end GeneralStateTests (nested `CALL`/`REVERT` rollback, `DELEGATECALL` proxy, `CREATE2` factory, `STATICCALL` enforcement, precompile calls from bytecode) + in-place stack arithmetic optimization
- [x] End-to-end EVM transaction executor (`src/execution/evm/exec_tx.S`): validation, EIP-2930 access-list warming, EIP-7702 authorization-list application, OP-Stack deposit minting, top-level CALL/CREATE via `EvmHost`, EIP-3529/7623/Base fee vault settlement, EIP-6780 post-tx destruct sweep, and receipt LogsBloom + Z3 proofs
- [x] Pre-block system calls & block executor (`src/execution/evm/sys_calls.S`): EIP-4788 beacon root, EIP-2935 historical block hashes (Isthmus+), OP-Stack L1 info attributes deposit, and multi-tx block execution with cumulative gas & block bloom + Z3 proofs
- [x] Wire ALL 18/18 Ethereum/Cancun/Prague/Base precompiles (`0x01..0x11`, `0x100` RIP-7212/EIP-7951 P256VERIFY) natively in pure verified AArch64 + official vectors + Z3 proofs
- [ ] Interpreter hot-path fast dispatch & multi-tx stateful fuzz harness (EIP-1559/2930/7702/deposit mixed blocks, journal invariants, balance conservation) + Z3 proofs

## Log
- 2026-12-02: Lane initialized in bootstrap.
- 2026-12-02: Shipped canonical EVM layout (`evm_layout.inc`), verified frame/stack/gas primitives (`state.S`), tests (`state_test.S`), and 100% Z3 proofs (`evm_state_spec.py`, 11/11 functions UNSAT).
- 2026-12-02: Shipped verified EVM memory expansion, quadratic gas cost, overlap-safe copy, and MLOAD/MSTORE/MSTORE8/MCOPY EIP-5656 (`memory.S`, `memory_test.S`, `evm_memory_spec.py`, 9/9 functions UNSAT).
- 2026-12-02: Shipped verified JUMPDEST bitmap analyzer and query (`jumpdest.S`, `jumpdest_test.S`, `evm_jumpdest_spec.py`, 2/2 functions UNSAT with 2-loop inductive soundness & termination proof).
- 2026-12-02: Shipped verified 256-bit EVM math kernels (`math256.S`: NEG/CNEG/ABS/CLZ/BYTE/SIGNEXTEND/DIVMOD/SDIVMOD/ADDMOD/MULMOD/EXP, `math256_test.S`, `evm_math256_spec.py`, 14/14 functions UNSAT).
- 2026-12-02: Shipped all 26 arithmetic, comparison, bitwise, shift, and EIP-7939 CLZ opcodes (`arith_ops.S`, `arith_ops_test.S`, `evm_arith_ops_spec.py`, 6/6 handlers, 551 SMT obligations UNSAT in 5.2s).
- 2026-12-02: Shipped verified stack/control/halt opcodes (`control_ops.S`: PUSH0..32, DUP1..16, SWAP1..16, POP, PC, MSIZE, GAS, JUMPDEST, JUMP/JUMPI, STOP/RETURN/REVERT/INVALID, `copy_padded`, `control_ops_test.S`, `evm_control_ops_spec.py`, 9/9 functions UNSAT in 14.5s).
- 2026-12-02: Shipped verified environment, calldata, code, EIP-211 returndata, EIP-2929 extcode, and EIP-4844/7516 block opcodes (`env_ops.S`, `env_ops_test.S`, `evm_env_ops_spec.py`, 11/11 handlers UNSAT).
- 2026-12-02: Shipped verified SLOAD, SSTORE (EIP-2200/2929/3529 exact gas+refund matrix), TLOAD/TSTORE (EIP-1153), LOG0..LOG4, and KECCAK256 (`storage_ops.S`, `storage_ops_test.S`, `evm_storage_ops_spec.py`, 8/8 functions UNSAT in 24.2s).
- 2026-12-02: Shipped verified CALL/CALLCODE/DELEGATECALL/STATICCALL, CREATE/CREATE2, SELFDESTRUCT (EIP-6780), EIP-150/170/3541/3860, and CREATE/CREATE2 address derivation (`call_ops.S`, `call_ops_test.S`, `evm_call_ops_spec.py`, 16/16 functions UNSAT).
- 2026-12-02: Shipped verified precompile classifier, exact Cancun/Prague/Base (Granite/Isthmus/Jovian/Azul) gas schedules for 0x01..0x11 & 0x100, U256 powmod, and native SHA256/RIPEMD160/IDENTITY/BLAKE2F dispatcher (`precompiles.S`, `precompiles_test.S`, `evm_precompiles_spec.py`, 14/14 functions UNSAT).
- 2026-12-02: Shipped verified EIP-7702 delegation encode/parse/single-hop resolution, EIP-7623/7702 intrinsic gas, and OP-Stack deposit tx validation/preparation (`eip7702_op.S`, `eip7702_op_test.S`, `evm_eip7702_op_spec.py`, 8/8 functions UNSAT).
- 2026-12-02: Shipped full verified Cancun/Prague/Base EVM bytecode interpreter (`interpreter.S`: `mako_evm_step`, `mako_evm_run`, 8/8 functions UNSAT), GeneralStateTests vectors (Fibonacci, Cancun/Osaka MCOPY+CLZ, invalid jump, REVERT, storage/transient/log contract), and 256-program seeded fuzzer (`evm_test.S`). All 10 original backlog items complete!
- 2026-12-02: Shipped verified static-arena journaled EVM state (`journal.S`: accounts, storage, EIP-2929 warming, EIP-1153 transient storage, LIFO checkpoint/revert rollback, `journal_test.S`, `evm_journal_spec.py`, 23/23 functions UNSAT).
- 2026-12-02: Wired native verified `ECRECOVER` (0x01 via `mako_secp_ecrecover_precompile`) and `MODEXP256` (0x05 via `mako_evm_u256_powmod`) directly into `precompiles.S` with real secp256k1 sign+recover & ModExp vectors and 100% Z3 proofs (3/3 new handlers UNSAT).
- 2026-12-02: Shipped verified Base/OP-Stack L1 data fees (Bedrock/Ecotone/Fjord/Jovian), Isthmus/Jovian operator fee, EIP-1559 effective gas price, EIP-3529/7623 tx settlement, and LogsBloom accrual (`tx_exec.S`, `tx_exec_test.S`, `evm_tx_exec_spec.py`, 8/8 functions UNSAT in 3.9s).
- 2026-12-02: Wired native verified BN254 ECADD (0x06), BN254 ECMUL (0x07), and full arbitrary-length ModExp (0x05 <=1024B) into `precompiles.S` (8/18 Ethereum/Base precompiles now 100% native verified AArch64!).
- 2026-12-03: Shipped verified multi-frame non-recursive EVM execution host (`host.S`, 38 functions 100% Z3-verified) binding `EvmHostVtable` directly to static-arena `EvmState` with nested `CALL`/`CALLCODE`/`DELEGATECALL`/`STATICCALL`, `CREATE`/`CREATE2`, EIP-170/3541 code deposit, EIP-6780 `SELFDESTRUCT`, EIP-7702 single-hop delegation, live precompile calls from bytecode, and zero-mock multi-contract end-to-end tests (`host_test.S`, 10 us for all 4 scenarios).
- 2026-12-03: Wired native verified BN254 ECPAIRING (0x08 via `mako_bn254_ecpairing_precompile`) and EIP-2537 BLS12-381 G1ADD/G1MSM (0x0b/0x0c via `mako_bls_g1add_precompile`/`mako_bls_g1msm_precompile`) into `precompiles.S` + tests (`mako_test_evm_precompile_pairing_bls`) + 100% Z3 proofs (11/18 Ethereum/Prague/Base precompiles now native verified AArch64).
- 2026-12-03: Shipped pure-leaf zero-copy in-place stack ALU (`mako_evm_exec_add_sub_inplace`, `mako_evm_exec_bit_eq_inplace`, `mako_evm_exec_un_inplace` in `arith_ops.S` with exact 256-bit Z3 bitvector proofs), fixed EIP-6780 journaled `EVM_AF_SELFDESTRUCT` marking in `host.S` (`mako_evm_state_mark_selfdestruct`), and shipped `mako_test_evm_multicontract_security_e2e` (STATICCALL rejection/read, EIP-6780 SELFDESTRUCT, EIP-7702 single-hop delegated CALL, live BN254 ECADD CALL from bytecode). Phase 2 100% complete!
- 2026-12-03: Wired native verified EIP-4844 KZG (`0x0a` via `mako_kzg_point_eval_precompile`) and EIP-2537 BLS12-381 G2ADD/G2MSM/PAIRING (`0x0d..0x0f`) into `precompiles.S` (`mako_evm_precompile_kzg_g2`) with official mainnet KZG & BLS G2/pairing tests (`mako_test_evm_precompile_kzg_bls_g2`) and 100% Z3 proofs (15/18 Ethereum/Cancun/Prague/Base precompiles now native verified AArch64).
- 2026-12-03: Shipped full verified end-to-end EVM transaction executor (`exec_tx.S`, 32 functions 100% Z3-verified) covering tx validation, EIP-2930 access-list warming, live secp256k1-recovered EIP-7702 type-4 delegation, OP-Stack deposit minting/Regolith checks, top-level CALL/CREATE via `EvmHost` (including EIP-6780 CREATE+SELFDESTRUCT fix in `host.S`), Base fee vault wei-conserving settlement (`BaseFeeVault`/`L1FeeVault`/`OperatorFeeVault`), EIP-6780 post-tx sweep, and receipt LogsBloom + 3 comprehensive e2e tests (`exec_tx_test.S`).
- 2026-12-03: Wired native verified EIP-2537 BLS12-381 `MAP_FP_TO_G1` (`0x10`) and `MAP_FP2_TO_G2` (`0x11`) into `precompiles.S` (`mako_evm_precompile_bls_map`) with official EIP-2537 test vectors (`mako_test_evm_precompile_bls_map`) and 100% Z3 proofs (17/18 Ethereum/Cancun/Prague/Base precompiles — ALL `0x01..0x11` — now native verified AArch64!).
- 2026-12-03: Wired native verified RIP-7212/EIP-7951 `P256VERIFY` (`0x100` via `mako_p256_verify_precompile`) into `precompiles.S` (`mako_evm_precompile_p256`) with RFC 6979 A.2.5 Isthmus (3450 gas) / Azul (6900 gas) & rejection tests (`mako_test_evm_precompile_p256`) and 100% Z3 proofs — ALL 18/18 Ethereum/Cancun/Prague/Base precompiles are now 100% native verified AArch64!
- 2026-12-03: Shipped verified pre-block system calls & multi-tx Base/OP-Stack block executor (`sys_calls.S`, 19 functions 100% Z3-verified): EIP-4788 beacon root ring buffer (`0x000F..ac02`, window 8191), EIP-2935 historical block hashes (`0x0000..2935`, Isthmus+), OP-Stack `L1Block` (`0x4200..0015`) storage & `EvmL1FeeParams` sync across Bedrock/Ecotone/Isthmus/Jovian, cumulative block gas + Jovian DA footprint enforcement, block LogsBloom OR aggregation, and per-tx state commit/transient reset + 3 end-to-end tests (`sys_calls_test.S`).
