# Lane: `primitives-rlp`

**Owns:** `src/common/{primitives,rlp,consensus,genesis,chains}/*`,
`proofs/specs/common/{primitives,rlp,consensus,genesis,chains}*`
**Reference:** `~/.cache/mako/base-ref/crates/common/{consensus,genesis,chains,base-tx,l1-fees,blobs}`
**Goal:** Minimal-LOC, maximally performant, 100% formally verified Ethereum & OP Stack /
Base primitives, canonical RLP codec, transactions (including `0x7e` deposits), headers,
receipts, logs, and Base chain configs (200 ms subsecond blocks, no flashblocks).

## Decisions
- `U256` is 32 bytes (`4 x u64` little-endian limbs); `B256` is 32 bytes big-endian wire
  order; `Address` is 20 bytes big-endian.
- RLP decoder rejects all non-canonical encodings (leading zeros, non-minimal length tags,
  trailing bytes) with `MAKO_ERR_RLP_CANON`.

## Backlog
- [x] `mako_u256_{add,sub,cmp,is_zero,eq}`, `mako_bswap64`, `mako_clz64` + 100% Z3 proofs + seeded fuzz
- [x] `U256` big-endian load/store (`mako_u256_from_be`, `mako_u256_to_be`), bitwise (`and`, `or`, `xor`, `not`), shifts (`shl`, `shr`, `sar`), signed `sgt`/`slt`
- [x] `U256` full multiplication (`mako_u256_mul`, `mako_u256_mul_wide` -> `U512`) using `MUL`/`UMULH` + 100% Z3 proofs
- [x] `U256` unsigned & signed division/modulo (`mako_u256_udivmod`, `mako_u256_sdivmod`), `addmod`, `mulmod`, `exp`, `signextend`, `byte`
- [x] `B256`, `Address`, `Bytes` slice helpers: constant-time compare, zero check, hex encode/decode (0x-prefixed + EIP-55 checksum)
- [x] Canonical RLP encoder (`src/common/rlp/encode.S`): single byte, short/long string, short/long list, `u64`, `U256`, `Address`, `B256` + bijection proofs
- [x] Canonical RLP decoder (`src/common/rlp/decode.S`): zero-copy header parser, strict canonicality enforcement, `u64`/`U256`/bytes/list cursor + round-trip proofs + seeded fuzz
- [x] OP Stack & Ethereum transaction codecs (`src/common/consensus/tx.S`): Legacy (`0x00`), EIP-2930 (`0x01`), EIP-1559 (`0x02`), EIP-4844 (`0x03`), EIP-7702 (`0x04`), OP Deposit (`0x7e`)
- [x] Block header, receipt, log, withdrawal, and 2048-bit logs bloom encoder/decoder (`src/common/consensus/header.S`, `receipt.S`, `bloom.S`)
- [x] Base Mainnet (8453), Base Sepolia (84532), and Devnet (901) chainspecs & hardfork activation tables (Bedrock, Regolith, Canyon, Delta, Ecotone, Fjord, Granite, Holocene, Isthmus, Jovian, Denim 200 ms blocks) (`src/common/chains/`, `src/common/genesis/`)
- [x] OP Stack L1 data fee calculators (Bedrock, Ecotone, Fjord FastLZ estimator, Isthmus/Jovian operator fee) (`src/common/consensus/l1_fee.S`)
- [x] OP Stack deposit `source_hash` (domains 0..3) and EIP-155/2930/1559/4844/7702 transaction signing digests (`src/common/consensus/signing.S`)
- [x] EIP-2930 AccessList, EIP-4844 BlobVersionedHashes, and EIP-7702 AuthorizationTuple strict RLP codecs & gas counters (`src/common/consensus/access_list.S`)
- [x] OP Stack L1 `SystemConfig` `ConfigUpdate` log decoder & validator (types 0..7: Batcher, GasConfig, GasLimit, Signer, EIP-1559, OperatorFee, MinBaseFee, DAFootprint) (`src/common/genesis/sysconfig.S`)
- [x] Depth-bounded recursive-free canonical RLP tree validator (`src/common/rlp/validate.S`) and `U512` core arithmetic (`src/common/primitives/u512.S`)
- [x] OP Stack / Base L2 predeploy address registry (`0x4200...`) and O(1) classifier (`src/common/consensus/predeploys.S`)
- [x] `BaseTime` 200 ms sub-second metadata deposit & Denim timestamp schedule (`src/common/consensus/base_time.S`)
- [x] Base transaction intrinsic gas (EIP-2028/3860/7623/7702) & 2D nonce helpers (`src/common/consensus/base_tx.S`)
- [x] Canonical Block Body RLP codec (`[txs, ommers, withdrawals]`) & empty-root verifiers (`src/common/consensus/block_body.S`)
- [x] Base Mainnet/Sepolia/Devnet L1 contract address book, rollup timing & `BaseFeature` upgrade matrix (`src/common/chains/contracts.S`)
- [x] EIP-4844 / Pectra / Osaka blob fee schedule (`fake_exponential`), excess-blob-gas & KZG versioned hash (`src/common/consensus/eip4844.S`)
- [x] EIP-7702 `0xef0100` delegation indicator codec & `BaseTx` (`0x79`) domain signing digests / time-window validator (`src/common/consensus/base_tx_sig.S`)
- [x] L1 Ethereum chain configs & fork/blob schedules (Mainnet, Sepolia, Holesky, Hoodi, Devnet) (`src/common/chains/ethereum.S`)
- [x] `BaseTx` (`0x79`) `Call` / `CoinbaseTip` / `TxBaseReceipt` canonical RLP codecs (`src/common/consensus/base_tx_codec.S`)
- [x] EIP-191 / EIP-712 signing digests, `u64` decimal formatter & strict Solidity ABI 32B word codecs (`src/common/primitives/abi.S`)
- [x] EIP-7685 Prague/Isthmus execution requests validator & `requests_hash` streaming SHA-256 (`src/common/consensus/requests.S`)
- [ ] EIP-2 / EIP-155 / EIP-2098 strict signature `(r, s, v/y_parity)` low-`s`, compact 64B/65B codecs & pubkey-to-Address (`src/common/primitives/sig.S`)
- [ ] Ethereum SSZ Merkleization (`zero_hash` LUT, `mix_in_length`, `merkleize_chunks`, `Withdrawal` `hash_tree_root`) (`src/common/primitives/ssz.S`)
- [ ] Base Genesis `SystemConfig` initial defaults & verified `MakoSysUpdate` state-transition applicator (`src/common/genesis/params.S`)
- [ ] `BaseTx` (`0x79`) `TxBase` / `BaseTxStructure` / `SignedBaseTx` canonical RLP envelope & structure validator (`src/common/consensus/base_tx_env.S`)
- [ ] Transaction Bundle eligibility, reverting/dropping hash matcher, metering & deterministic `BundleId` (`src/common/consensus/bundles.S`)

## Log
- 2026-12-02: Bootstrap landed — `u256.S` (7 functions, 100% verified, 1.25 ns/add, 4096-iter fuzz).
- 2026-12-02: Landed `u256_bits.S` (11 branchless functions: BE load/store, bitwise, shifts, slt/sgt; 100% Z3 verified, unit+vector+2048-iter fuzz).
- 2026-12-02: Landed `u256_mul.S` (`mako_u64_mul128`, `mako_u256_mul_u64`, `mako_u512_add_u320`, `mako_u256_mul_wide`, `mako_u256_mul`; 100% Z3 verified, vectors + 2048-iter ring fuzz).
- 2026-12-02: Landed `u256_arith.S` (10 functions: neg, byte, signextend, div_step, udivmod, sdivmod, addmod, u512_rem_u256, mulmod, exp; 100% Z3 verified, Yellow Paper vectors + 512-iter Euclidean fuzz).
- 2026-12-02: Landed `bytes.S` (18 functions: B256/Address/Bytes eq, is_zero, cmp, copy, zero, hex encode/decode, EIP-55 encode+verify using mako_keccak256; 100% Z3 verified, official EIP-55 vectors + 512-iter fuzz).
- 2026-12-02: Landed `src/common/rlp/encode.S` (14 functions: be_u64, header, list_header, u64, u256, addr, b256, bytes, list + length helpers; 100% Z3 bijection/canonicality verified, Yellow Paper vectors + 1024-iter fuzz).
- 2026-12-02: Landed `src/common/rlp/decode.S` (10 functions: read_be_u64, decode_long_header, decode_header, expect_empty, decode_{bytes,list,u64,u256,addr,b256}; 100% Z3 verified, strict canonicality tests + 1024-iter round-trip fuzz).
- 2026-12-02: Landed `src/common/consensus/{tx,tx_encode}.S` (29 functions: RLP writer cursors + full encode/decode/hash for Legacy 0x00, EIP-2930 0x01, EIP-1559 0x02, EIP-4844 0x03, EIP-7702 0x04, OP Deposit 0x7e; 100% Z3 verified, all-types round-trip + 256-iter fuzz).
- 2026-12-02: Landed `src/common/consensus/{bloom,receipt}.S` (15 functions: M_3:2048 Logs Bloom, EIP-4895 Withdrawal, Log, EIP-2718 + Canyon+ OP DepositReceipt codecs; 100% Z3 verified, vectors + round-trip tests).
- 2026-12-02: Landed `src/common/consensus/header.S` (12 functions: 15..21-field Bedrock..Jovian/Prague block header RLP codec + keccak256 block hash + Holocene/Jovian EIP-1559 extraData; 100% Z3 verified, 560 obligations in 15.9s).
- 2026-12-02: Landed `src/common/{chains/chains,genesis/genesis}.S` (11 functions: Base Mainnet 8453, Sepolia 84532, Devnet 901/84538453 specs, Bedrock..Denim 200ms activation tables, Eth SpecId mapping, L1/L2 genesis anchors; 100% Z3 verified in 3.8s).
- 2026-12-02: Landed `src/common/consensus/l1_fee.S` (12 functions: exact op-geth/base-ref Fjord FastLZ `flz_compress_len` + Bedrock/Ecotone/Fjord/Isthmus/Jovian L1 & operator fees; 100% Z3 verified, 243 obligations, all base-ref vectors passing). Completed Phase 1 backlog; extended Phase 2.
- 2026-12-02: Landed `src/common/consensus/signing.S` (10 functions: deposit source_hash domains 0..3, EIP-155/2930/1559/4844/7702 tx signing hashes, EIP-7702 MAGIC=0x05 auth signing hash; 100% Z3 verified, 368 obligations in 30s).
- 2026-12-03: Landed `src/common/consensus/access_list.S` (8 functions: EIP-2930 AccessList entry/keys/gas=2400a+1900k, EIP-4844 BlobVersionedHashes 0x01 validator + blob gas, EIP-7702 AuthTuple encode/decode/y_parity<=1 + gas=25000n; 100% Z3 verified, 285 obligations UNSAT).
- 2026-12-03: Landed `src/common/genesis/sysconfig.S` (8 functions: OP Stack L1 `SystemConfig` `ConfigUpdate` topic0/v0/kind + strict ABI wrapper + Ecotone v0/v1 scalar check + types 0..7 including MinBaseFee & Jovian DA footprint default 400; 100% Z3 verified, 223 obligations UNSAT in 3.6s).
- 2026-12-03: Landed `src/common/primitives/u512.S` (10 functions: alias-safe 512-bit add/sub/cmp/eq/is_zero/from_be/to_be/shl1/shr1/bitlen; 144 SMT obligations UNSAT + 256-iter fuzz) and `src/common/rlp/validate.S` (5 functions: zero-recursion depth-64 canonical RLP tree validator with ranking variant `2*(len-pos)+depth`, `skip_item`, `item_count`; 134 SMT obligations UNSAT + exact depth 64/65 tests).
- 2026-12-03: Landed `src/common/consensus/predeploys.S` (9 O(1) leaf functions: all 25 Base/OP Stack predeploys in Predeploys::ALL order, 67B LUT O(1) classifier, 2048-slot 0x4200..07ff namespace predicate, alias-safe EIP-1967 0xc0d3.. code-address derivation, 4 fee-vault bitmask predicate, DEPOSITOR_ACCOUNT, and 8 upgrade Deployers 0x4210..0000..0007; 102 SMT obligations UNSAT in 2.6s + exhaustive sweep & fuzz). Completed Phase 2 backlog; extended Phase 3.
- 2026-12-03: Landed `src/common/consensus/base_time.S` (11 functions: `mako_sat_mul_u64`, branchless 200 ms slot predicate, BaseTime storage slot & strict 36B `setTimestampMillisPart(uint16)` calldata codec, overflow-checked `timestamp_ms`, full `BaseTimeUpdateTx::validate_deposit` composing depositor/predeploy/domain-3 source_hash/calldata, overflow-free `div_ceil` Denim activation block, subsecond activation predicate, and exact saturating millisecond schedule + `(sec, ms)` split; 153 SMT obligations UNSAT + 128-block monotonicity fuzz).
- 2026-12-03: Landed `src/common/consensus/base_tx.S` (11 functions matching `base-ref/crates/common/base-tx`: `mako_btx_count_zero_bytes`, EIP-2028/7623 saturating `data_costs`, Base AA 2D `nonce_key_cost`, saturating `sender_intrinsic`/`sender_floor`, checked `exec_gas_available`, EIP-3860 `initcode_gas`, `NonceManagerSlots::ADDRESS`, Solidity `slot_mapping`, ERC-7201 `nonce_slot` & `expiring_nonce_slot`; 111 SMT obligations UNSAT in 7.27s + live ERC-7201 `"base.nonce_manager"` derivation check & 128-iter fuzz).
- 2026-12-03: Landed `src/common/consensus/block_body.S` (11 functions: `EMPTY_ROOT_HASH`/`EMPTY_OMMERS_HASH`/`EMPTY_REQUESTS_HASH` writers & constant-time predicates, EIP-2718 + Base/OP Stack `mako_envelope_classify`, OP Stack L2 `mako_block_body_validate_l2`, Slice list-payload writer `mako_rlp_w_list_payload`, and canonical RLP `mako_block_body_{decode,encode}`; 259 SMT obligations UNSAT + live keccak256/sha256 derivation checks, full 256-byte envelope sweep & 64-iter roundtrip fuzz).
- 2026-12-03: Landed `src/common/chains/contracts.S` (10 functions matching `base-ref/crates/common/{chains/config,genesis/{rollup,feature}}.rs`: Mainnet 8453 / Sepolia 84532 / Devnet 901+84538453 6-slot L1/L2 contract address books, Beryl/Cobalt activation admin lookup, Fjord/Granite/Denim dynamic sequencer drift / channel timeout / RLP channel / channel bank limits, and 61-entry `BaseFeature` upgrade matrix + timestamp evaluator; 96 SMT obligations UNSAT + exhaustive 61-feature monotonicity & activation tests).
- 2026-12-03: Landed `src/common/consensus/eip4844.S` (11 functions matching EIP-4844/7691/7840/7892/7918 & `alloy-eips`: Cancun/Prague/Osaka/BPO1/BPO2 `MakoBlobParams` schedule table, target/max blob gas, blob-gas alignment/cap validator, `0x01 || sha256(commit48)[1..32]` KZG versioned hash, exact 256-bit `fake_exp_step` + bounded `fake_exponential` + `calc_blob_fee`, pre-Osaka saturating `next_excess_blob_gas`, EIP-7918 exact 256-bit `reserve_active` predicate, and Osaka `next_excess_blob_gas_osaka`; 152 SMT obligations UNSAT + Cancun/Osaka/EIP-7918 vectors & 32-step monotonicity test).
- 2026-12-03: Landed `src/common/consensus/base_tx_sig.S` (12 functions matching EIP-7702 & `base-ref/crates/common/consensus/src/transaction/base_tx`: alias-safe `0xef0100 || target20` delegation encode/decode, branchless 7-insn EIP-8430 `10^11` timestamp normalizer, `U256::MAX` nonce-free check, `is_expired_at` & full 6-status `validate_timestamp` with 20s saturating nonce-free window, constant-time `is_named_k1`, sender/payer `validate_auth`, static admission `validate_static`, canonical `AccountChange::Delegation` `rlp([0x01, target20])` codec, and zero-alloc streaming Keccak-256 `mako_btx_domain_hash` for domains `0x7900`/`0x7901`/`0x7902`; 295 SMT obligations UNSAT on first run + full vector tests). Completed Phase 3 backlog; extended Phase 4.
- 2026-12-03: Landed `src/common/chains/ethereum.S` (9 functions matching `base-ref/crates/common/chains/src/ethereum` & `alloy-hardforks`: Mainnet 1, Sepolia 11155111, Holesky 17000, Hoodi 560048, Devnet 1337 96B configs with Shanghai..BPO2 timestamps & beacon deposit contracts, `is_known`, `fork_time`, `is_fork_active`, `active_blob_sched`, `blob_params_at`, `deposit_contract`, `is_osaka_active`, and fork-aware `next_blob_excess` dispatching EIP-4844/7691 vs EIP-7918 Osaka; 107 SMT obligations UNSAT in 3.78s + all 5 network vectors).
- 2026-12-03: Landed `src/common/consensus/base_tx_codec.S` (10 functions matching `base-ref/crates/common/consensus/src/{transaction/base_tx/{call,coinbase_tip},receipts/base_tx}.rs`: canonical `Call` RLP encode/decode, static `CoinbaseTip` extraction checking `phase0_call_count==1` / `SEQUENCER_FEE_VAULT` / empty calldata / non-zero value, `TxBaseReceipt` `validate_phases` / `phase_committed` / `phase_statuses` invariant expansion, and EIP-2718 `0x79 || rlp([status, cum_gas, bloom, logs, committed_phases])` receipt encode/decode; 214 SMT obligations UNSAT on first run + unit/spec/64-iter PRNG fuzz).
- 2026-12-03: Landed `src/common/primitives/abi.S` (13 functions: `mako_abi_selector`, strict zero-pad-checked `mako_abi_{encode,decode}_{u64,bool,addr,u256}` & overflow-free 32B-padded `mako_abi_decode_bytes_dyn`, zero-alloc streaming Keccak-256 `mako_eip191_hash_message` composing `mako_u64_to_dec`, and `mako_eip712_{signing_hash,domain_sep}`; 159 SMT obligations UNSAT in 6.3s + ERC-20 `0xa9059cbb` / EIP-191 / EIP-712 live vectors & 128-iter fuzz).
- 2026-12-03: Landed `src/common/consensus/requests.S` (11 functions matching EIP-7685 / EIP-6110 / EIP-7002 / EIP-7251: item sizes `192/76/116`, per-block caps `8192/16/2`, exact alignment+cap payload validator, Prague system contract table, strict ascending unique-type list validator, and zero-alloc streaming/one-shot SHA-256 `requests_hash`; 111 SMT obligations UNSAT in 5.92s + empty-hash/streaming/rejection vector tests). Completed Phase 4 backlog; extended Phase 5.
