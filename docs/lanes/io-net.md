# Lane: `io-net`

**Owns:** `src/utilities/*`, `src/arch/*`, `proofs/specs/{utilities,arch}/*`
**Reference:** `~/.cache/mako/base-ref/crates/utilities/*`
**Goal:** Pure AArch64, zero-dependency, 100% formally verified OS/IO abstraction (`kqueue`
on Darwin, `io_uring` on Linux, deterministic simulator backend), networking, zero-copy
HTTP/1.1, strict RFC 8259 JSON, JSON-RPC 2.0, HS256 JWT Engine API auth, Prometheus
metrics, and CLI/logging.

## Decisions
- Every I/O consumer calls through the 64-byte `IoVtable` (`include/mako/layout.inc`) so
  identical assembly runs on live sockets/disk and inside `mako-sim`.
- `src/arch/aarch64/os_darwin.S` remains strictly thin syscall tail-calls (<= 8 insns each,
  zero logic) verified by `os_shim_spec.py`.
- Metrics use ARMv8-A single-copy atomic 64-bit aligned loads/stores with overflow saturation for
  single-threaded event-loop & DST safety (upgradeable to LSE `LDADDAL` once modeled in verifier).

## Backlog
- [x] Minimal OS syscall shims (`os_darwin.S`, `os_linux.S`) + `mako_hex_encode_u64` + `mako_cstr_len_bounded` + 100% Z3 proofs
- [x] `src/utilities/fmt/`: decimal u64/i64 encode & strict parse (`mako_u64_to_dec`, `mako_dec_to_u64`), hex byte-slice encode/decode (`mako_hex_encode`, `mako_hex_decode`) + Z3 round-trip proofs
- [x] `src/utilities/io/`: `IoVtable` dispatcher, bounded ring buffer (`mako_ring_push`, `mako_ring_pop`), Darwin `kqueue`/`kevent` & POSIX socket shims (`socket`, `bind`, `listen`, `accept`, `connect`, `setsockopt`, `fcntl`, `close`, `kqueue`, `kevent`) + Z3 ring-buffer proofs
- [x] `src/utilities/time/`: 200 ms Base L2 slot clock (`mako_slot_next`, `mako_seal_deadline` at +150 ms) with overflow-safe Z3 proofs
- [x] `src/utilities/net/`: non-blocking TCP listener/connection state machine and UDP datagram framing over `IoVtable`
- [x] `src/utilities/http/`: zero-copy HTTP/1.1 request/response parser & serializer (`Content-Length`, headers, `Authorization: Bearer`, status codes, size bounds) + Z3 bounds proofs + seeded fuzz
- [x] `src/utilities/json/`: zero-alloc streaming RFC 8259 JSON lexer/parser (objects, arrays, strings, hex quantities, integers, booleans, null) & JSON writer + Z3 termination/bounds proofs + fuzz
- [x] `src/utilities/rpc/`: JSON-RPC 2.0 envelope parser, method router, error formatter (`-32700..-32603`), batch support
- [x] `src/utilities/jwt/`: HS256 JWT (RFC 7519) Engine API bearer token generator & verifier (Base64URL codec + HMAC-SHA256 + `iat` ±60 s window check) + Z3 constant-time compare proof
- [x] `src/utilities/metrics/`: atomic counters/gauges/histograms + Prometheus text exposition formatter
- [x] `src/utilities/cli/`: CLI flag/subcommand parser (`node`, `consensus`, `batcher`, `proof`, `replay`, `version`) + structured key=value logger
- [x] `src/utilities/retry/`: deterministic exponential backoff + capped jitter retry policy (`mako_retry_init`, `mako_retry_next_delay_ns`, `mako_retry_reset`) mirroring `base/base/crates/utilities/retry` + overflow-safe Z3 proofs
- [x] `src/utilities/http/client.S`: zero-alloc HTTP/1.1 client request serializer (`POST`/`GET`, `Host`, `Authorization: Bearer`, `Content-Length`) + Engine API HTTP+JWT+JSON-RPC auth pipeline + Z3 bounds proofs
- [x] `src/utilities/health/`: `/healthz`, `/readyz`, and `/metrics` HTTP endpoint router & readiness state machine mirroring `base/base/crates/utilities/health` + Z3 proofs
- [x] `src/utilities/io/kqueue.S`: Darwin `kqueue`/`kevent` non-blocking TCP reactor (`mako_kqueue_open`, `mako_kqueue_arm_read`, `mako_kqueue_poll`, `mako_net_tcp_listen_os`) + loopback socket test + Z3 proofs
- [x] `src/utilities/json/arr.S`: RFC 8259 JSON string unescaper (`\"`, `\\`, `\n`, `\r`, `\t`, `\uXXXX`) & streaming JSON array iterator (`mako_json_arr_next`) + Z3 bounds/termination proofs
- [x] `src/utilities/fmt/u256_fmt.S`: canonical Ethereum `0x` U256 quantity & B256/Address hex encode/decode (`mako_u256_to_hex_qty`, `mako_hex_qty_to_u256`, `mako_fmt_b256_0x`, `mako_fmt_parse_b256_0x`, `mako_fmt_addr_0x`, `mako_fmt_parse_addr_0x`) + Z3 proofs
- [x] `src/utilities/l1_head/`: L1 head block tracker, monotonicity/reorg/staleness detector mirroring `base/base/crates/utilities/l1-head` + Z3 proofs
- [x] `src/utilities/proxy/`: HTTP `X-Forwarded-For` trusted-proxy client IPv4 parser & CIDR matcher mirroring `base/base/crates/utilities/trusted-proxy` + Z3 proofs
- [x] `src/utilities/balance/`: account wei balance monitor, low-balance alert hysteresis & wei-to-gwei/eth formatter mirroring `base/base/crates/utilities/balance-monitor` + Z3 proofs
- [x] `src/utilities/runtime/`: cooperative cancellation tree & deterministic `IoVtable` deadline/timeout tracker mirroring `base/base/crates/utilities/runtime` + Z3 proofs
- [x] `src/utilities/upgrade/`: Base upgrade-readiness signal state machine, semver comparator & JSON summary mirroring `base/base/crates/utilities/upgrade-signal` + Z3 proofs
- [x] `src/utilities/txmgr/`: L1 tx-manager nonce tracker, EIP-1559/4844 fee-bump escalator & send-state machine mirroring `base/base/crates/utilities/tx-manager` + Z3 proofs
- [ ] `src/utilities/snapshot/`: snapshot manifest parser/formatter & chunk integrity metadata mirroring `base/base/crates/utilities/snapshot-manifest` + Z3 proofs

## Log
- 2026-12-02: Bootstrap landed — `os_darwin.S`, `os_linux.S`, `hex.S` (100% verified, inductive loop proof on `mako_cstr_len_bounded`).
- 2026-12-02: Landed `src/utilities/fmt/{hex_slice,dec,fmt_test}.S` (`mako_hex_decode_nibble`, `mako_hex_encode`, `mako_hex_decode`, `mako_u64_divmod10`, `mako_u64_mul10_add`, `mako_u64_to_dec`, `mako_dec_to_u64`, `mako_i64_to_dec`, `mako_dec_to_i64`) + 100% Z3 proofs & 4096-iter round-trip fuzz.
- 2026-12-02: Landed `src/arch/aarch64/os_{darwin,linux}.S` (+12 socket/kqueue shims) and `src/utilities/io/{vtable,ring,io_test}.S` (`IoVtable` dispatchers, power-of-two ring buffer `mako_ring_*`) + 100% Z3 proofs & 4096-step wraparound fuzz.
- 2026-12-02: Landed `src/utilities/time/{slot,slot_test}.S` (`mako_time_ms_to_ns`, `mako_time_ns_to_ms`, `mako_slot_div_200m`, `mako_slot_to_ns`, `mako_slot_index`, `mako_slot_next`, `mako_seal_deadline`, `mako_slot_remaining_ns`, `mako_slot_phase`, `mako_slot_now_ns`) + 100% overflow-safe Z3 proofs & 4096-step fuzz.
- 2026-12-02: Landed `src/utilities/net/{net_defs.inc,tcp,udp,net_test}.S` (5-state TCP machine, lossless partial-write flush, backpressured poll_rx, IPv4 sockaddr & 1280-byte UDP framing over `IoVtable`) + 100% Z3 proofs & 1024-iter fuzz.
- 2026-12-02: Landed `src/utilities/http/{http_defs.inc,parse,resp,http_test}.S` (19 verified zero-copy HTTP/1.1 parser/serializer routines: 8 KiB header / 16 MiB body bounds, duplicate Content-Length smuggling rejection, Bearer auth extraction, response round-trip) + 100% Z3 proofs & 1024-iter fuzz.
- 2026-12-02: Landed `src/utilities/json/{json_defs.inc,lex,parse,write,json_test}.S` (21 verified RFC 8259 streaming lexer, depth<=32 PDA value validator, zero-copy object lookup, Ethereum hex quantity codec, escaping JSON writer) + 100% Z3 proofs & 2048-iter fuzz.
- 2026-12-02: Landed `src/utilities/rpc/{rpc_defs.inc,rpc,rpc_test}.S` (10 verified JSON-RPC 2.0 routines: envelope parser, bounded route table lookup, result & `-32700..-32603` error formatters, streaming batch iterator) + 100% Z3 proofs (415 obs) & 512-iter fuzz.
- 2026-12-02: Landed `src/utilities/jwt/{b64url,jwt,jwt_test}.S` (14 verified routines: branchless RFC 4648 §5 Base64URL codec with canonical tail check, constant-time `mako_jwt_ct_eq32`, overflow-safe ±60 s `mako_jwt_check_iat`, `jwt.hex` parser, HS256 JWT sign & verify with `alg=="HS256"` enforcement & MAC zeroization) + 100% Z3 proofs (467 obs) & 256-iter fuzz.
- 2026-12-02: Landed `src/utilities/metrics/{metrics_defs.inc,metrics,prom,metrics_test}.S` (13 verified routines: saturating monotonic counters, signed-saturating gauges, 8-bucket cumulative histograms, Prometheus 0.0.4 text exposition formatter) + 100% Z3 proofs (364 obs) & 512-sample fuzz.
- 2026-12-02: Landed `src/utilities/cli/{cli_defs.inc,cli,log,cli_test}.S` (13 verified routines: CLI subcommand/flag parser for `node`/`consensus`/`batcher`/`proof`/`replay`/`version`/`help` + Base L2 defaults + structured `logfmt` key=value logger over `IoVtable`) + 100% Z3 proofs (656 obs). Completed all 10 Phase 1 backlog items; extended Phase 2 backlog.
- 2026-12-03: Landed `src/utilities/retry/{retry_defs.inc,retry,retry_test}.S` (8 verified routines mirroring `base/base/crates/utilities/retry`: normalized `RetryConfig` bounds, branchless 128-bit overflow-safe doubling, `clz` uniform bounded jitter, saturating attempt counter) + 100% Z3 proofs (95 obs, 6.16s) & 1024-iter fuzz.
- 2026-12-03: Landed `src/utilities/http/{client,client_test}.S` (7 verified routines: CRLF-injection guard `mako_http_no_ctl`, JWT stack zeroizer `mako_http_zero_bytes`, `mako_http_method_str`, `mako_http_write_req_validate`, `mako_http_write_request`, one-shot signed Engine API builder `mako_http_write_engine_req`, and server gatekeeper `mako_http_engine_auth_check`) + 100% Z3 proofs (248 obs) & end-to-end HTTP+JWT+JSON-RPC round-trip tests.
- 2026-12-03: Landed `src/utilities/health/{health_defs.inc,health,health_test}.S` (7 verified routines mirroring `base/base/crates/utilities/health`: `HealthServer` `/healthz` + `/readyz`, `/metrics`, `EthHealthCheckLayer` empty `GET /` & `GET /?`, saturating probe counters, and `HealthzRpc` JSON-RPC 2.0 formatter) + 100% Z3 proofs (164 obs, 6.55s).
- 2026-12-03: Landed `src/utilities/io/{kqueue,kqueue_test}.S` + `mako_os_getsockname` shim (8 verified routines: `mako_kqueue_open`, `mako_kqueue_set_nonblock`, `mako_kqueue_arm_fd`, `mako_kqueue_arm_read`, `mako_kqueue_decode_event`, `mako_kqueue_poll`, `mako_net_tcp_listen_os`) + 100% Z3 proofs (194 obs, 3.1s) & live Darwin `kqueue` + non-blocking TCP loopback test.
- 2026-12-03: Landed `src/utilities/json/{arr,arr_test}.S` (8 verified routines: RFC 8259 string unescaper with `\uXXXX` + UTF-16 surrogate pair -> 1..4B UTF-8 decoding, lone-surrogate/control rejection, streaming zero-alloc JSON array iterator with trailing-comma guard) + 100% Z3 proofs (348 obs) & 512-iter fuzz; tightened `mako_kqueue_poll` loop proof with `havoc_sp=True`.
- 2026-12-03: Landed `src/utilities/fmt/{u256_fmt,u256_fmt_test}.S` (8 verified routines: `mako_hex_nibble_ascii`, `mako_u256_hex_digits`, pure-leaf `mako_u256_to_hex_qty` & `mako_hex_qty_to_u256` with canonical leading-zero enforcement, `mako_fmt_b256_0x`/`mako_fmt_parse_b256_0x`, `mako_fmt_addr_0x`/`mako_fmt_parse_addr_0x`) + 100% Z3 proofs (120 obs, 4.4s) & 1024-iter fuzz. Completed Phase 2; extended Phase 3 backlog from `base/base/crates/utilities/*`.
- 2026-12-03: Landed `src/utilities/l1_head/{l1_head_defs.inc,l1_head,l1_head_test}.S` (7 verified routines mirroring `base/base/crates/utilities/l1-head`: overflow-checked `mako_l1_head_calc_target` with finalized cap, `mako_l1_head_init`, `mako_l1_head_is_init`, 32B `mako_l1_head_hash_eq`, leaf state-machine `mako_l1_head_observe` detecting init/advance/same/reorg, `mako_l1_head_is_stale`, and `eth_getBlockByNumber` JSON-RPC builder) + 100% Z3 proofs (103 obs, 4.56s).
- 2026-12-03: Landed `src/utilities/proxy/{proxy_defs.inc,proxy,proxy_test}.S` (12 verified routines mirroring `base/base/crates/utilities/trusted-proxy`: strict no-leading-zero IPv4 & `/0..32` CIDR parsers, 16-CIDR allowlist matcher, right-to-left `X-Forwarded-For` hop peeler resisting spoofed leftmost headers, strict `try_client_ip` & lenient `client_ip` fallback) + 100% Z3 proofs (305 obs, 15.68s).
- 2026-12-03: Landed `src/utilities/balance/{balance_defs.inc,balance,balance_test}.S` (9 verified routines mirroring `base/base/crates/utilities/balance-monitor`: `BAL_MIN_POLL_NS`-clamped monitor init, immediate-first-poll `mako_bal_is_due`, overflow-safe 256-bit wei low/critical hysteresis `mako_bal_classify_u256`, `mako_bal_record`/`record_err`, `wei_to_gwei`, 6-decimal ETH formatter, and `eth_getBalance` JSON-RPC builder) + 100% Z3 proofs (136 obs, 8.50s).
- 2026-12-03: Landed `src/utilities/runtime/{runtime_defs.inc,runtime,runtime_test}.S` (14 verified routines mirroring `base/base/crates/utilities/runtime`: 64-node acyclic bitmask `MakoCancelTree` with single-pass topological descendant propagation & O(1) `is_cancelled`, virtual/`IoVtable`-backed `MakoRuntimeClock`, `MakoDeadline`, and immediate-first-tick `MakoInterval`) + 100% Z3 proofs (94 obs, 4.44s).
- 2026-12-03: Landed `src/utilities/upgrade/{upgrade_defs.inc,upgrade,upgrade_test}.S` (12 verified routines mirroring `base/base/crates/utilities/upgrade-signal`: packed ProtocolVersions U256 semver pack/compare/format with RC < final & fail-closed unknown `version_type`, malformed/halt-window/readiness evaluator, and `base_upgradeReadiness` JSON formatter) + 100% Z3 proofs (332 obs, 22.68s).
- 2026-12-03: Landed `src/utilities/txmgr/{txmgr_defs.inc,fees,state,txmgr_test}.S` (17 verified routines mirroring `base/base/crates/utilities/tx-manager`: EIP-1559/4844 saturating fee calculator & Geth 10%/100% replacement bumper, generation-guarded `MakoNonceState` with recycled-nonce min-heap & high-water mark, and `MakoSendState` with reorg swap-remove & 5-rule critical error priority) + 100% Z3 proofs (209 obs, 4.92s).
