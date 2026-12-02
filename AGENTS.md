# AGENTS.md — mako

`mako` is a ground-up, pure-assembly rewrite of the public
[base/base](https://github.com/base/base) Base L2 node stack (execution, consensus,
batcher, fault proofs, utilities, DST, and tooling): **minimal LOC, maximal performance,
zero external runtime dependencies, and 100% machine-checked formal verification across
all behavior.**

Read this whole file before changing anything. Every rule below is non-negotiable.

## Hard rules

1. **Push straight to `main`, frequently (at least every 15 minutes of work).**
   No remote branches, no pull requests, never force-push `main`. Your local worktree sits
   on a local branch; publish verified green increments with:
   ```sh
   just commit -m "feat(scope): concise imperative summary"
   just push
   ```
   (`just push` runs `etc/scripts/push-loop.sh`: fetch, rebase onto `origin/main`,
   `just tidy && just verify && just test`, push `HEAD:main`, and postcheck.)

2. **100% Formal Verification — zero unproven assembly, zero `sorry`/`admit`.**
   - Every compiled assembly function in `src/` and `bin/` MUST have a passing
     machine-checked formal proof under `proofs/specs/` verified by `just verify` directly
     over the assembled 32-bit AArch64 machine words in `build/obj/`.
   - Every proof automatically verifies:
     1. Exact functional correctness against the mathematical / protocol specification,
     2. AAPCS64 ABI register & stack-pointer preservation (`X19..X30`, `SP`),
     3. Memory bounds & write-permission safety on every load and store,
     4. Loop termination via inductive invariants and strictly decreasing nonnegative ranking
        variants for unbounded/parameterized loops, and
     5. Stack 16-byte alignment at all call sites and unreachability of all `BRK` traps.
   - `just verify` fails closed if even ONE function lacks a proof or emits an unmodeled
     instruction encoding. `just tidy` rejects `sorry`, `admit`, `axiom`, `skip_proof`,
     `TODO_PROOF`, `UNPROVEN`, `assume_false`, or `sat_ok`.

3. **Strictly public content only — zero leaks, zero secrets, zero corporate trailers.**
   - Only implement from the public `base/base` reference clone (`~/.cache/mako/base-ref`,
     never committed), public Ethereum Yellow Paper / EIPs / OP Stack specifications, and
     public test vectors (cached in git-ignored `.cache/`).
   - Never commit secrets, API keys, tokens, `.env`, `.pem`, `.key`, `.pi/`, `.claude/`,
     private keys (except the well-known public Ethereum dev mnemonic
     `test test test test test test test test test test test junk`), home paths, usernames,
     personal/corporate emails, internal hostnames, or corporate commit trailers.
   - Always commit through `just commit -m "..."` (or `etc/scripts/commit.sh -m "..."`)
     so commits remain GPG-signed without appending external tool trailers.

4. **Pure assembly, zero external runtime dependencies.**
   - Native AArch64 (`.S` preprocessed with `clang -arch arm64 -c` and `#include` headers
     in `include/mako/`). Zero C/Rust/Go/Zig runtime code inside `src/` or `bin/`.
   - Minimal OS boundary only in `src/arch/aarch64/os_darwin.S` (Darwin) and
     `src/arch/aarch64/os_linux.S` (Linux `svc #0`). All library logic uses the injected
     IO vtable (`src/utilities/io`) so the deterministic simulator replaces all I/O.

5. **No flashblocks. Native 200 ms L2 blocks.**
   - Never implement flashblocks (no flashblock feeds, websockets, or pending-flashblock
     RPC). L2 blocks are full blocks built by a regular block builder at Base's native
     200 ms cadence (`MAKO_L2_BLOCK_MS = 200`, sealed at 150 ms). `just tidy` rejects any
     flashblocks code in `src/`, `bin/`, or `include/`.

6. **Never write `.github/workflows/`.**
   - CI manifests live in `etc/ci/ci.yml` because the push token intentionally omits
     `workflow` scope. `just tidy` enforces this.

7. **Main stays green.**
   - `just tidy && just verify && just test` must pass before every push.
   - If `origin/main` is broken after rebase, fixing it cleanly is top priority.

8. **Never stop, never block, never ask the user.**
   - Make every technical decision autonomously (closest to public `base/base` and
     assembly TigerStyle), record it in `docs/lanes/<lane>.md`, and keep shipping.
   - If a dependency from another lane has not landed yet, define the clean ABI boundary
     and minimal verified stub inside your lane and keep progressing.

9. **Own your lane (zero merge conflicts).**
   - Edit only the directories owned by your lane in `docs/lanes/README.md`.
   - `etc/scripts/build.sh` auto-discovers all `src/**/*.S` and `mako_test_*` test symbols,
     and `proofs/verifier/verify.py` auto-discovers all `proofs/specs/**/*_spec.py` files,
     so adding modules, tests, and proofs requires ZERO central registry edits.
   - Additive edits to `include/mako/{layout,errno}.inc` or `Justfile`: keep them tiny and
     resolve rebase conflicts by preserving both sides.

## Assembly TigerStyle (see `docs/TIGER_STYLE.md`)

- **Minimal LOC, maximal performance:** tight factoring, branchless hot paths, NEON/SIMD
  and ARMv8 crypto extensions where measurably faster, static/arena memory allocation,
  zero heap allocation on hot paths.
- **Explicit bounds & no unbounded recursion:** every loop has a proven upper bound or
  explicit ranking variant; use fixed stacks for EVM calls, MPT walks, and RLP nesting.
- **Size discipline:** lines <= 100 columns; non-test assembly functions <= 90 non-blank
  lines (split into verified compositional helpers using `BL`).
- **Testing:** every assembly module includes co-located `<module>_test.S` with unit tests,
  public spec/Ethereum vectors, and deterministic seeded fuzz tests via `mako_prng_next`.

## Layout

```
include/mako/              ABI portability macros, canonical struct layouts, error codes
src/arch/aarch64/          Minimal Darwin & Linux syscall boundary shims
src/common/                primitives, rlp, crypto, consensus, genesis, chains
src/utilities/             io (kqueue/io_uring/sim), time, net, http, json, rpc, jwt, metrics, cli, fmt
src/execution/             evm, trie, db, chainspec, txpool, payload, engine, rpc, node
src/consensus/             protocol, derive, engine, sequencer, p2p, rpc
src/batcher/               channel/frame encoder, compression, blob/calldata submitter
src/proof/                 fault-proof client/host, preimage oracle, mpt, proposer, challenger
src/testing/               deterministic PRNG, DST simulator, fuzz harness, bench helpers
bin/                       mako, mako-test, mako-sim, mako-bench
proofs/verifier/           AArch64 machine-code decoder, Z3 bit-vector semantics, Hoare/SMT verifier
proofs/specs/              100% coverage formal specifications mirroring src/ and bin/
etc/                       ci/, devnet/, scripts/ (build, tidy, commit, push-loop, metrics)
docs/                      ARCHITECTURE, VERIFICATION, TIGER_STYLE, ROADMAP, BENCHMARKS, lanes/
```
