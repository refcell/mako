# Local Native 200 ms Base L2 Devnet

`mako` ships a self-contained, public-only local Base L2 devnet that runs five native processes
backed directly by the compiled, 100% formally verified AArch64 assembly library (`build/libmako.a`):

- **L1 Dev Node** (`127.0.0.1:18545`, Chain ID `900`): produces L1 blocks, accepts deposits, and
  validates every submitted EIP-4844 blob's 4096 field elements against the BLS12-381 scalar
  modulus `r` using `mako_batcher_blob_fe_lt_modulus`.
- **L2 Sequencer EL** (`127.0.0.1:19545` RPC, `127.0.0.1:19551` JWT Engine API, Chain ID `901`):
  authenticates Engine API calls with HS256 JWT via `mako_hmac_sha256`, executes deposits and user
  transactions, computes real Ethereum Modified Merkle Patricia Trie state roots via
  `mako_trie_root_sorted`, and computes block hashes via `mako_keccak256`.
- **L2 Sequencer CL** (native **200 ms** slot clock / **150 ms** seal deadline via
  `mako_slot_index` and `mako_seal_deadline`): builds a real EIP-2718 `0x7e` Jovian L1BlockInfo
  system deposit transaction (`mako_l1info_build_deposit_tx`) and drives full regular L2 blocks
  every 200 ms with **zero flashblocks**.
- **mako Batcher** (`127.0.0.1:19560` unified HTTP/1.1 router via `mako_bsrv_handle_http`):
  parses its CLI flags into `BatcherConfig` via `mako_bcli_parse_argv` + `mako_bcfg_validate`,
  continuously verifies `SystemConfig.batcherHash()` (`0xe81b2c6d`) authorization via `mako_bsyc_*`
  (flipping `/readyz` to `503` on unauthorized signer rotation), rotates across all four pure-ASM
  codecs (RFC 7932 LZ77-HT Brotli Huffman `mako_devnet_pack_brotli_huff_blob`, RFC 1951 Dynamic
  Huffman `BTYPE=2` zlib `mako_devnet_pack_zlib_dyn_blob`, static Brotli `mako_devnet_pack_blob_batch`,
  and 32 KiB HT zlib `mako_devnet_pack_zlib_blob`), encodes 131,072-byte EIP-4844 blobs, and serves
  `/healthz`, `/readyz`, `/`, `GET /metrics` (Prometheus 0.0.4 via `mako_bmet_export_prom`), and
  `POST /` `admin_*` JSON-RPC (`mako_badmin_handle_rpc`) directly from pure AArch64 `BatcherService`.
- **L2 Verifier EL/CL** (`127.0.0.1:19645`, Chain ID `901`): watches **only** L1, decodes blobs
  via the consensus lane's `mako_blob_decode` + `mako_frame_parse_v0` + auto-detecting
  `mako_devnet_unpack_channel_auto` (handling full RFC 7932 Brotli Huffman + static Brotli `0x01`
  and RFC 1950 zlib including `BTYPE=2` Dynamic Huffman), replays genesis + deposits + user
  transactions, and derives independent safe L2 block hashes and state roots.

## Quickstart

```sh
just devnet up       # build libmako, generate ephemeral .devnet/jwt.hex, start all 5 services
just devnet smoke    # verify 200ms blocks, JWT auth, L1 deposit, L2 tx, blob batcher, & verifier parity
just devnet status   # inspect live JSON-RPC status of every service
just devnet down     # terminate all services and remove git-ignored .devnet/
```

## Configuration & Public Dev Accounts

Genesis and rollup parameters live in `etc/devnet/`:

- `etc/devnet/l1-genesis.json`: L1 devnet genesis (Chain ID `900`, Cancun EIP-4844 active at `0`).
- `etc/devnet/genesis.json`: L2 devnet genesis (Chain ID `901`, Bedrock through Jovian active at
  `0`, native `200 ms` block time, `150 ms` seal deadline).
- `etc/devnet/rollup.json`: OP Stack rollup configuration (`l1_chain_id: 900`, `l2_chain_id: 901`,
  `block_time_ms: 200`, `granite_channel_timeout: 50`).

All prefunded accounts are derived exclusively from the well-known public Ethereum test mnemonic
(`test test test test test test test test test test test junk`). No private keys or static JWT
secrets are ever committed; `just devnet up` creates a fresh 32-byte random JWT secret in the
git-ignored `.devnet/jwt.hex` file (`chmod 600`) on every startup.

| Role | Public Dev Address |
| --- | --- |
| Deployer / Admin | `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266` |
| Sequencer | `0x70997970C51812dc3A010C7d01b50e0d17dc79C8` |
| Batcher | `0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC` |
| Proposer | `0x90F79bf6EB2c4f870365E785982E1f101E93b906` |
| User A | `0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65` |
| User B | `0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc` |

## What `just devnet smoke` Verifies

1. All five services are live and report expected chain IDs (`900` L1, `901` L2).
2. Unauthenticated requests to the Sequencer EL Engine API (`:19551`) are rejected with HTTP `401`.
3. Sequencer produces full native L2 blocks at `~200 ms` cadence (at least 3 blocks per second,
   zero flashblocks).
4. An L1 deposit (`+5 ETH` to User B) and an L2 transfer (`1 ETH` from User A to User B) are
   included by the Sequencer.
5. The Batcher compresses, frames, EIP-4844 blob-encodes, and submits batches to L1 where every
   field element is validated `< BLS12-381 r`.
6. The independent L2 Verifier derives safe blocks exclusively from L1 blobs and matches the
   Sequencer's block hashes, Ethereum MPT state roots (verified via `mako_devnet_verify_roots`),
   Jovian `0x7e` deposit transactions, and final account balances on every block.
7. A live L1 reorg (`dev_reorg`) orphans submitted blobs; the Batcher detects the reorg and
   requeues/resubmits on the new canonical L1 chain, and the Verifier re-derives identical safe
   MPT roots and block hashes post-reorg.
8. External RFC 1950/1951 (`zlib.decompress`) and bidirectional RFC 7932 (`brotli -d` &
   `brotli -q 0..6` multi-block / context-map / RLE / IMTF streams) interoperability across Fixed,
   32 KiB HT, Dynamic Huffman `BTYPE=2`, static Brotli, and LZ77-HT Brotli Huffman encoders/decoders
   (verifying ASM LZ77-HT beats `brotli -q 0` on skewed payloads), plus all 4 blob packers through
   `mako_devnet_unpack_channel_auto`.
9. 180 KB multi-blob EIP-4844 packing across 2 blobs (8,192 field elements `< BLS12-381 r`) and
   consensus `mako_blob_decode` unpacking round-trip.
10. Live pure-ASM Batcher Admin JSON-RPC control plane (`mako_badmin_handle_rpc` on `:19560`):
    `admin_getBatcherStatus`, `admin_stopBatcher` (pauses L1 blob submission), `admin_flushBatcher`
    while stopped (`-32002`), `admin_setThrottleController`/`admin_getThrottleController`,
    `admin_setDaType`, `admin_setLogLevel` (`-32601`), `admin_startBatcher` + `admin_flushBatcher`
    resume with all 4 live codecs (Brotli Huffman, Dynamic Huffman zlib, static Brotli, HT zlib).
11. Live Prometheus 0.0.4 `GET http://127.0.0.1:19560/metrics` exposition generated directly by
    pure-ASM `mako_bmet_export_prom` with verified live counter, gauge, and histogram samples.
12. Live `SystemConfig.batcherHash()` (`0xe81b2c6d`) signer rotation on L1 (`dev_setBatcherAddr`
    to rogue signer -> `/readyz` flips to `503`, restore authorized signer -> `/readyz` recovers to
    `200` with `syscfgRotations >= 2`), pure-ASM `L2BlockParity` monitor (`mako_bpar_*`) full-chain
    check + mutated-hash divergence latch, and `SequencerSet` failover (`0->1`) + split-brain check.
13. Pure-ASM `BatcherCli` (`mako_bcli_parse_argv`) flag parsing for `base/base` CLI options, live
    startup port verification, and negative rejections (missing `--sequencer-urls`, unknown flags).
14. Live pure-ASM `BatcherService` HTTP/1.1 router (`mako_bsrv_handle_http` on `:19560`):
    `GET /healthz` (`200`), `GET /readyz` (`200`), `GET /` (`200`), `GET /does-not-exist` (`404`),
    `HEAD /` (`405`), and verified pure-ASM request/admin/metrics/health/error telemetry counters.

## Deterministic 200-Block Fault-Injection Suite

In addition to the live devnet, `just test mako_test_devnet_dst_200_faults` runs a standalone,
zero-network, deterministic 200-block native 200 ms DST fault-injection test in pure AArch64
(`src/batcher/devnet/dst_fault_test.S`) covering `BatcherCli` parsing, rogue-signer startup
rejection & recovery, L2 parent-hash reorg catchup, multi-sequencer leader failover & split-brain,
DA backlog throttle push/relaxation, L1 reorg confirmation-ring eviction & nonce lookup, live
signer rotation, multi-codec EIP-4844 blob round-trips, and full `BatcherService` HTTP/1.1 routing.
