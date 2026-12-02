# Roadmap

## Milestone 0 — Bootstrap (Complete)
- Pure AArch64 assembly build & auto-discovered test harness (`etc/scripts/build.sh`).
- 100%-coverage machine-code formal verifier (`proofs/verifier/`) over Z3 `QF_AUFBV` with
  AAPCS64 ABI, memory safety, compositional calls, inductive loop invariants + ranking
  variants, SMT-LIB2 export, and hardware CPU differential self-testing.
- Verified U256 primitives, SplitMix64 + xoshiro256** PRNG, branchless hex encoder,
  bounded C-string length, and 4 native binaries (`mako`, `mako-test`, `mako-sim`,
  `mako-bench`).

## Milestone 1 — Verified Core Primitives, Crypto, RLP, IO & Verifier Expansion
- `verifier`: full AArch64 integer + NEON/SIMD + ARMv8 SHA3/SHA2/AES instruction semantics,
  parallel Z3 runner, independent SMT-LIB2 proof checker, expanded CPU differential fuzzing.
- `primitives-rlp`: complete U256/U512 math, canonical RLP, OP Stack tx types (`0x00..0x04`,
  `0x7e` deposits), headers, receipts, logs, Base chainspecs/hardforks.
- `crypto`: verified Keccak-256, SHA-256, RIPEMD-160, BLAKE2b, secp256k1/ECDSA ecrecover,
  modexp, BN254, BLS12-381, KZG.
- `io-net`: verified kqueue/io_uring/sim IO vtable, TCP/UDP, HTTP/1.1, JSON, JSON-RPC 2.0,
  HS256 JWT, Prometheus metrics, CLI.

## Milestone 2 — Verified Execution Engine (EVM + MPT + StateDB + Node/RPC)
- `evm`: complete Cancun/Prague/OP-Stack EVM interpreter + gas + precompiles passing
  Ethereum StateTests vectors.
- `trie-db`: verified MPT state/storage/receipts/txs roots, inclusion proofs, journaled
  StateDB, mmap KV persistence.
- `node-rpc`: EIP-1559 + OP Stack L1 data fees, txpool, native 200 ms block builder (no
  flashblocks), Engine API V3/V4, `eth_*` RPC, offline Base mainnet block replay.

## Milestone 3 — Verified Consensus, Batcher, Fault Proofs, DST & 200 ms Devnet
- `consensus`: OP Stack derivation pipeline, Engine driver, 200 ms sequencer (150 ms seal),
  P2P unsafe block gossip, `optimism_*` RPC.
- `batcher-devnet`: channel/frame builder, pure-ASM zlib/brotli compression, L1 batcher,
  working native `just devnet up && just devnet smoke` running 200 ms L2 blocks end-to-end.
- `proof-dst-bench`: fault-proof client/host/preimage oracle/MPT witness/proposer/challenger,
  multi-node DST simulator with fault injection, full benchmark & proof-coverage report.
