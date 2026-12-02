# Lanes

Work is partitioned into 10 strictly disjoint autonomous lanes. Each lane is owned by one
autonomous Toshi session, edits only its owned directories (plus tiny additive edits to
shared headers when required), maintains its backlog and push log in `docs/lanes/<lane>.md`,
and pushes 100%-verified green increments straight to `origin/main` at least every 15 minutes.

| Lane | Backlog File | Session | Owned Directories |
| --- | --- | --- | --- |
| `verifier` | `verifier.md` | `mako-verifier` | `proofs/verifier/*`, `docs/VERIFICATION.md` |
| `primitives-rlp` | `primitives-rlp.md` | `mako-primitives-rlp` | `src/common/{primitives,rlp,consensus,genesis,chains}/*`, `proofs/specs/common/{primitives,rlp,consensus,genesis,chains}*` |
| `crypto` | `crypto.md` | `mako-crypto` | `src/common/crypto/*`, `proofs/specs/common/crypto*` |
| `evm` | `evm.md` | `mako-evm` | `src/execution/evm/*`, `proofs/specs/execution/evm*` |
| `trie-db` | `trie-db.md` | `mako-trie-db` | `src/execution/{trie,db}/*`, `proofs/specs/execution/{trie,db}*` |
| `io-net` | `io-net.md` | `mako-io-net` | `src/utilities/*`, `src/arch/*`, `proofs/specs/{utilities,arch}/*` |
| `node-rpc` | `node-rpc.md` | `mako-node-rpc` | `src/execution/{chainspec,txpool,payload,engine,rpc,node}/*`, `bin/mako/*`, `proofs/specs/execution/{chainspec,txpool,payload,engine,rpc,node}*`, `proofs/specs/bin/mako_main_spec.py` |
| `consensus` | `consensus.md` | `mako-consensus` | `src/consensus/*`, `proofs/specs/consensus/*` |
| `batcher-devnet` | `batcher-devnet.md` | `mako-batcher-devnet` | `src/batcher/*`, `etc/devnet/*`, `docs/DEVNET.md`, `proofs/specs/batcher/*` |
| `proof-dst-bench` | `proof-dst-bench.md` | `mako-proof-dst-bench` | `src/proof/*`, `src/testing/*`, `bin/mako-{sim,bench,test}/*`, `docs/BENCHMARKS.md`, `etc/ci/*`, `proofs/specs/{proof,testing}/*`, `proofs/specs/bin/tools_main_spec.py` |

## Lane Protocol

1. Read `AGENTS.md`, `docs/TIGER_STYLE.md`, `docs/VERIFICATION.md`, `docs/ARCHITECTURE.md`,
   and your lane file `docs/lanes/<lane>.md`.
2. Pick the first unchecked item. Inspect the corresponding public `base/base` crate in
   `~/.cache/mako/base-ref` and public Ethereum/OP Stack specs.
3. Implement in minimal-LOC, maximally performant AArch64 assembly (`.S`) with co-located
   unit + vector + seeded fuzz tests (`*_test.S`) AND complete machine-checked formal proof
   specs (`proofs/specs/.../*_spec.py`) with zero `sorry`/`admit`.
4. Run `just tidy && just verify && just test`.
5. Tick the item, append a dated one-line log entry in `docs/lanes/<lane>.md`, commit via
   `just commit -m "<type>(<scope>): <summary>"`, and push via `just push`.
6. Never stop: immediately pick the next item, and extend your backlog once empty.
