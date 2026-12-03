"""100% formal machine-code proofs for src/utilities/reth_cli/reth_cli.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_ERR_NOT_FOUND = (1 << 64) - 13
_MAX_LEN = 1 << 40


def _rcli_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_json_bytes_eq":
        clobber_caller_saved(st, f"eq_{st.steps}")
        rc = z3.BitVec(f"eq_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_rcli_preset_by_chain_id":
        clobber_caller_saved(st, f"pc_{st.steps}")
        rc = z3.BitVec(f"pc_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_NOT_FOUND)))
        st.regs[0] = rc
        return
    if target == "mako_rcli_path_safe":
        n = st.regs[1]
        clobber_caller_saved(st, f"ps_{st.steps}")
        rc = z3.BitVec(f"ps_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.UGE(n, bv64(1)), z3.ULE(n, bv64(4096))),
            rc == bv64(_ERR_INVALID),
        ))
        st.regs[0] = rc
        return
    if target == "mako_rcli_copy_bytes":
        clobber_caller_saved(st, f"cb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target in reth_cli_spec: {target}")


# --- 1. mako_rcli_preset_by_chain_id ---

def _setup_pbc(st: SymState) -> None:
    st.regions.append(MemRegion("preset", st.regs[1], bv64(48), writable=True))


def _post_pbc(e: SymState, r: SymState) -> z3.BoolRef:
    cid, out = e.regs[0], e.regs[1]
    known = z3.Or(cid == bv64(8453), cid == bv64(84532), cid == bv64(901))
    return z3.If(
        known,
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, out + bv64(8), 8) == cid,
            load_le(r.mem, out + bv64(24), 8) == bv64(8545),
            load_le(r.mem, out + bv64(32), 8) == bv64(8551),
        ),
        z3.And(r.regs[0] == bv64(_ERR_NOT_FOUND), r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_rcli_preset_by_chain_id",
    setup=_setup_pbc,
    postcond=_post_pbc,
))


# --- 2. mako_rcli_preset_by_name ---

def _setup_pbn(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("name", st.regs[0], st.regs[1], writable=False),
        MemRegion("preset", st.regs[2], bv64(48), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_rcli_preset_by_name",
    setup=_setup_pbn,
    call_handler=_rcli_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_NOT_FOUND)),
))


# --- 3. mako_rcli_engine_default ---

register_spec(ProofSpec(
    name="mako_rcli_engine_default",
    setup=lambda st: st.regions.append(MemRegion("eng", st.regs[0], bv64(64), writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(2),
        load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(24), 8) == bv64(4096),
        load_le(r.mem, e.regs[0] + bv64(32), 8) == bv64(1),
        load_le(r.mem, e.regs[0] + bv64(40), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(48), 8) == bv64(16),
    ),
))


# --- 4. mako_rcli_engine_validate ---

def _post_ev(e: SymState, r: SymState) -> z3.BoolRef:
    c, cores = e.regs[0], e.regs[1]
    flags = load_le(e.mem, c + bv64(0), 8)
    cache = load_le(e.mem, c + bv64(24), 8)
    res = load_le(e.mem, c + bv64(32), 8)
    met = load_le(e.mem, c + bv64(40), 8)
    conc = load_le(e.mem, c + bv64(48), 8)
    ok = z3.And(
        cores != bv64(0),
        (flags & bv64(~15 & ((1 << 64) - 1))) == bv64(0),
        z3.ULE(cache, bv64(262144)),
        z3.ULT(res, cores),
        z3.ULE(met, bv64(1)),
        conc != bv64(0),
        z3.ULE(conc, bv64(1024)),
    )
    return z3.And(
        r.regs[0] == z3.If(ok, bv64(0), bv64(_ERR_INVALID)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_rcli_engine_validate",
    setup=lambda st: st.regions.append(MemRegion("eng", st.regs[0], bv64(64), writable=False)),
    postcond=_post_ev,
))


# --- 5. mako_rcli_endpoints_validate ---

def _post_ep(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0]
    http = load_le(e.mem, p + bv64(0), 8)
    ws = load_le(e.mem, p + bv64(8), 8)
    auth = load_le(e.mem, p + bv64(16), 8)
    met = load_le(e.mem, p + bv64(24), 8)
    jwt = load_le(e.mem, p + bv64(32), 8)
    p2p = load_le(e.mem, p + bv64(40), 8)
    ok = z3.And(
        http != bv64(0), z3.ULE(http, bv64(65535)),
        auth != bv64(0), z3.ULE(auth, bv64(65535)),
        http != auth,
        z3.ULE(ws, bv64(65535)),
        z3.Implies(ws != bv64(0), z3.And(ws != http, ws != auth)),
        z3.ULE(met, bv64(65535)),
        z3.Implies(met != bv64(0), z3.And(
            met != http, met != auth, z3.Implies(ws != bv64(0), met != ws),
        )),
        z3.ULE(p2p, bv64(65535)),
        jwt != bv64(0),
    )
    return z3.And(
        r.regs[0] == z3.If(ok, bv64(0), bv64(_ERR_INVALID)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_rcli_endpoints_validate",
    setup=lambda st: st.regions.append(MemRegion("ep", st.regs[0], bv64(48), writable=False)),
    postcond=_post_ep,
))


# --- 6. mako_rcli_path_safe ---

def _setup_ps(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_MAX_LEN)))
    st.regions.append(MemRegion("s", st.regs[0], st.regs[1], writable=False))


register_spec(ProofSpec(
    name="mako_rcli_path_safe",
    setup=_setup_ps,
    loops=(
        LoopInvariant(
            label=".Lrc_ps_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.UGE(e.regs[1], bv64(1)),
                z3.ULE(e.regs[1], bv64(4096)),
                z3.ULE(st.regs[2], e.regs[1]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(
            z3.And(r.regs[0] == bv64(0), z3.UGE(e.regs[1], bv64(1)), z3.ULE(e.regs[1], bv64(4096))),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 7. mako_rcli_copy_bytes ---

def _setup_cb(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[2], writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_rcli_copy_bytes",
    setup=_setup_cb,
    loops=(
        LoopInvariant(
            label=".Lrc_cb_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 8. mako_rcli_build_datadir ---

def _setup_bd(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        z3.ULE(st.regs[4], bv64(_MAX_LEN)),
    ])
    st.regions.extend([
        MemRegion("base", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[3], st.regs[4], writable=True),
    ])


register_spec(ProofSpec(
    name="mako_rcli_build_datadir",
    setup=_setup_bd,
    call_handler=_rcli_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[4]),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 9. mako_rcli_format_version ---

def _setup_fv(st: SymState) -> None:
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_LEN)),
        z3.ULE(st.regs[3], bv64(_MAX_LEN)),
        z3.ULE(st.regs[5], bv64(_MAX_LEN)),
    ])
    st.regions.extend([
        MemRegion("name", st.regs[0], st.regs[1], writable=False),
        MemRegion("ver", st.regs[2], st.regs[3], writable=False),
        MemRegion("dst", st.regs[4], st.regs[5], writable=True),
    ])


register_spec(ProofSpec(
    name="mako_rcli_format_version",
    setup=_setup_fv,
    call_handler=_rcli_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[5]),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))
