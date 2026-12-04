# Lane: `node-rpc`

**Owns:** `src/execution/{chainspec,txpool,payload,engine,rpc,node}/*`, `bin/mako/*`,
`proofs/specs/execution/{chainspec,txpool,payload,engine,rpc,node}*`,
`proofs/specs/bin/mako_main_spec.py`
**Reference:** `~/.cache/mako/base-ref/crates/execution/{chainspec,txpool,payload,engine,rpc,node,consensus}`
and `crates/builder/core` (non-flashblocks parts only!).
**Goal:** Pure AArch64, 100% formally verified Base L2 Execution Layer node: chainspec,
EIP-1559 + OP Stack fees, static txpool, native 200 ms block builder (NO flashblocks),
Engine API V3/V4, `eth_*` JSON-RPC server, full block execution pipeline, and offline Base
mainnet block replay.

## Decisions
- **NO flashblocks.** Regular full block builder at Base's native 200 ms slot / 150 ms seal
  cadence (`MAKO_L2_BLOCK_MS = 200`, `MAKO_L2_SEAL_MS = 150`).
- Block execution is a pure state transition `(StateDB, ParentHeader, PayloadAttrs) -> Block`
  with deposit transactions first (including L1BlockInfo system tx), EIP-4788 beacon root,
  EIP-2935 block hash history, and OP Stack fee vault routing (base fee, L1 fee, operator fee).

## Backlog
- [x] `bin/mako/main.S` verified CLI skeleton
- [x] `src/execution/chainspec/`: EIP-1559 Base fee calculator (Bedrock, Canyon, Holocene dynamic elasticity/denominator, Jovian min base fee) + exact Z3 arithmetic/bounds proofs
- [x] `src/execution/chainspec/`: OP Stack L1 data fee & operator fee deduction + fee-vault credit accounting (coinbase, base-fee vault, L1-fee vault, operator-fee vault) + Z3 conservation-of-ETH proof!
- [x] `src/execution/txpool/`: static-capacity nonce-ordered transaction pool (`insert`, `validate_intrinsic_gas`, `pop_best_by_effective_tip`, `evict_on_block`, `replace_by_fee` +10% bump) + Z3 capacity/ordering proofs
- [x] `src/execution/payload/`: regular 200 ms L2 block builder (`mako_payload_build`): applies L1 attributes deposit + user deposits first, packs txpool txs up to block gas limit & 150 ms seal deadline, computes state/txs/receipts roots & bloom
- [x] `src/execution/node/`: full block executor & validator (`mako_block_execute`): validates header, executes all txs, checks gas used, bloom, receipts root, state root, block hash
- [x] `src/execution/engine/`: Engine API V3/V4 handlers (`engine_forkchoiceUpdatedV3`, `engine_newPayloadV3/V4`, `engine_getPayloadV3/V4`, `engine_exchangeCapabilities`) over JWT-authenticated HTTP JSON-RPC
- [x] `src/execution/rpc/`: Ethereum JSON-RPC handlers (`eth_chainId`, `eth_blockNumber`, `eth_getBlockByNumber/Hash`, `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt`, `eth_call`, `eth_estimateGas`, `eth_sendRawTransaction`, `eth_getTransactionReceipt`, `eth_gasPrice`, `eth_maxPriorityFeePerGas`, `web3_clientVersion`, `net_version`)
- [x] `bin/mako/main.S`: wire subcommand dispatch (`mako node`, `mako consensus`, `mako batcher`, `mako proof`, `mako replay`, `mako --dev-l1`)
- [x] Offline Base mainnet block replay (`mako replay`): replay real public Base mainnet blocks with witness data and assert exact state root, receipts root, bloom, gas used, and block hash

## Log
- 2026-12-02: Bootstrap landed — `bin/mako/main.S` verified (`mako::main`).
- 2026-12-02: Implemented & verified `src/execution/chainspec/basefee.S` (11 functions: 128-bit division, EIP-1559 calculator, Holocene/Jovian extra_data decoders, fork resolver) with unit/Base-spec/fuzz tests and 100% Z3 proofs.
- 2026-12-02: Implemented & verified `src/execution/chainspec/{l1fees,vaults}.S` (16 functions: Bedrock/Regolith/Ecotone/Fjord/Jovian L1 & operator fees, atomic 5-account fee-vault accounting) with Z3 machine-checked Conservation-of-ETH proof and 4096-tx fuzz tests.
- 2026-12-02: Implemented & verified `src/execution/txpool/txpool.S` (13 functions: static-capacity pool init, EIP-2028/3860/7623 exact intrinsic gas + calldata token counter, +10% RBF bump, antisymmetric tip/nonce comparator, nonce-ordered pop-best, post-block eviction) with Z3 capacity/ordering proofs and fuzz tests.
- 2026-12-03: Implemented & verified `src/execution/payload/{payload.inc,sys_and_trie.S,builder.S,payload_test.S}` (34 functions, 1420 SMT obligations UNSAT): EIP-4788 beacon root, EIP-2935 block hash history, EIP-1559 header init, ordered MPT roots, deposit-first execution, native 200 ms slot / 150 ms seal deadline txpool packing, 5-account OP Stack fee-vault routing, and header sealing (NO flashblocks).
- 2026-12-03: Implemented & verified `src/execution/node/{node.inc,executor.S,node_test.S}` (23 functions, 939 SMT obligations UNSAT): pure state-transition Base L2 block executor & validator (`mako_block_execute`), EIP-1559/PoS header validation, EIP-4788/2935 system calls, EIP-155/2718/2 secp256k1 ECDSA sender recovery, deposit-first ordering enforcement, OP Stack fee vaults & Jovian DA footprint, ordered MPT roots, and full commitment verification with round-trip & PRNG fuzz tests.
- 2026-12-03: Implemented & verified `src/execution/engine/{engine.inc,engine_strings.S,codec.S,server.S,engine_test.S}` (53 functions, 100% Z3-verified): Engine API V3/V4 handlers (`engine_exchangeCapabilities`, `engine_forkchoiceUpdatedV3`, `engine_getPayloadV3/V4`, `engine_newPayloadV3/V4`) over HS256 JWT-authenticated HTTP JSON-RPC, staging DB rollback on INVALID payloads, Isthmus V4 `requestsHash`, round-trip interop with `consensus/engine/wire.S`, and PRNG fuzz tests.
- 2026-12-03: Implemented & verified `src/execution/rpc/{rpc.inc,rpc_strings.S,codec.S,server.S,rpc_codec_test.S,rpc_server_test.S}` (72 functions total: 29 codecs/formatters/router + 43 server/handlers/EVM/TxPool/HTTP, 100% Z3-verified): full Base L2 `eth_*`/`web3_clientVersion`/`net_version` JSON-RPC 2.0 over HTTP/1.1 with static arenas, atomic StateDB rollback on `eth_call`/`eth_estimateGas`, bounded 16-step binary-search gas estimation with exact intrinsic-gas fast path, secp256k1 EIP-2 sender recovery + TxPool admission on `eth_sendRawTransaction`, unit tests, and 500-iter PRNG fuzzing.
- 2026-12-03: Implemented & verified `bin/mako/main.S` and `src/execution/node/{runtime.inc,cli_strings.S,cli_dispatch.S,cli_dispatch_test.S}` (25 functions, 100% Z3-verified): unified CLI subcommand dispatch (`node`, `consensus`, `batcher`, `proof`, `replay`, `--dev-l1`, `version`, `help`), structured logfmt telemetry, genesis/rollup config construction, live non-blocking TCP/kqueue HTTP (`eth_*`) + AuthRPC (`engine_*`) reactor loop, unit/live-TCP loopback tests, and 256-iter PRNG fuzzing.
- 2026-12-03: Implemented & verified `src/execution/node/{replay.inc,replay.S,replay_test.S}` (19 functions, 569 SMT obligations UNSAT): offline Base mainnet witness-hydrated block & multi-block chain replay (`mako_replay_block`, `mako_replay_chain`), pre-state seeding, pre-state root verification, Keccak-authenticated sparse MPT witness hydration & per-account RLP/EIP-161 verification, timed execution & commitment verification, 11 tamper-rejection vectors, and 24-block PRNG fuzzing.
- 2026-12-03: Implemented & verified `src/execution/node/{replay_cli.inc,replay_cli.S,replay_fixture.S,replay_cli_test.S}` and wired `mako replay` in `cli_dispatch.S` (17 new functions + `mako_cmd_replay`, 541 SMT obligations UNSAT): position-independent `.mrp` v1 binary replay bundle decoder, static zero-heap replay arena, embedded Base Mainnet Block 1 fixture (chain_id=8453, Jovian, 4 MPT witness nodes, ECDSA-signed EIP-1559 + deposit txs, exact pre/post state, txs, receipts, block hash commitments verified in ~260 us), structured logfmt telemetry, external `.mrp` disk loading, 10 tamper vectors, and 64-iter PRNG fuzzing.
- 2026-12-03: Implemented & verified `src/execution/node/{evm_bridge.inc,evm_bridge.S,evm_bridge_test.S}` (42 functions, 932 SMT obligations UNSAT) and wired full EVM bytecode execution via opt-in `BCFG_EVM_ARENA`/`PATTR_EVM_ARENA` into `src/execution/node/executor.S` and `src/execution/payload/builder.S`: bidirectional `MakoStateDb` <-> `EvmState` account/code/storage sync, child-frame-safe log-copy host hook (`MakoEvmBridgeHost`), canonical RLP log & receipt encoding, OP Stack L1/operator/Jovian DA fee accrual, pre-Regolith system deposit fallback, contract deploy/call/SSTORE/LOG/precompile/nested-sibling-log tests, and PRNG fuzzing.
