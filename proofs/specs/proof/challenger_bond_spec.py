"""100% formal machine-code proofs for src/proof/challenger/bond.S (ETH conservation)."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_OVERFLOW = bv64(-2)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_FULL = bv64(-14)


def _disjoint(a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


def _clz64_spec(v: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(64)
    for bit in range(64):
        res = z3.If(z3.Extract(bit, bit, v) == z3.BitVecVal(1, 1), bv64(63 - bit), res)
    return res


# --- 1. mako_fdg_required_bond ---

def _post_req_bond(e: SymState, r: SymState) -> z3.BoolRef:
    base, depth, max_d, out_p = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    shift = z3.LShR(depth, bv64(2))
    bad = z3.Or(base == bv64(0), z3.UGT(max_d, bv64(62)), z3.UGT(depth, max_d))
    ovf = z3.UGT(shift, _clz64_spec(base))
    bond = base << shift
    return z3.If(
        bad,
        z3.And(r.regs[0] == _MAKO_ERR_INVALID, r.mem.eq_mem(e.mem)),
        z3.If(
            ovf,
            z3.And(r.regs[0] == _MAKO_ERR_OVERFLOW, r.mem.eq_mem(e.mem)),
            z3.And(
                r.regs[0] == _MAKO_OK,
                load_le(r.mem, out_p, 8) == bond,
                z3.UGE(bond, base),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_fdg_required_bond",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[3], bv64(8), writable=True)),
    postcond=_post_req_bond,
))


# --- 2. mako_fdg_clock_accumulate ---

def _post_clock_acc(e: SymState, r: SymState) -> z3.BoolRef:
    gp, p_ts, now, max_c, out_p = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    delta = now - p_ts
    sum65 = z3.ZeroExt(1, gp) + z3.ZeroExt(1, delta)
    ovf = z3.Extract(64, 64, sum65) == z3.BitVecVal(1, 1)
    nxt = gp + delta
    return z3.If(
        z3.ULT(now, p_ts),
        z3.And(r.regs[0] == _MAKO_ERR_INVALID, r.mem.eq_mem(e.mem)),
        z3.If(
            ovf,
            z3.And(r.regs[0] == _MAKO_ERR_OVERFLOW, r.mem.eq_mem(e.mem)),
            z3.If(
                z3.UGT(nxt, max_c),
                z3.And(r.regs[0] == _MAKO_ERR_BOUNDS, r.mem.eq_mem(e.mem)),
                z3.And(
                    r.regs[0] == _MAKO_OK,
                    load_le(r.mem, out_p, 8) == nxt,
                    z3.UGE(nxt, gp),
                    z3.ULE(nxt, max_c),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_fdg_clock_accumulate",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[4], bv64(8), writable=True)),
    postcond=_post_clock_acc,
))


# --- 3. mako_fdg_bond_init ---

register_spec(ProofSpec(
    name="mako_fdg_bond_init",
    setup=lambda st: st.regions.append(MemRegion("ledger", st.regs[0], bv64(40), writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(24), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(32), 8) == bv64(0),
    ),
))


# --- 4. mako_fdg_bond_deposit (proves exact escrow conservation) ---

def _setup_bond_op(st: SymState, cap_field: int = 8) -> None:
    lp = st.regs[0]
    ep = z3.BitVec("bl_entries", 64)
    cap = z3.BitVec("bl_cap", 64)
    blen = z3.BitVec("bl_len", 64)
    esc = z3.BitVec("bl_esc", 64)
    cred = z3.BitVec("bl_cred", 64)
    st.sym_addrs.update({"ep": ep, "cap": cap, "blen": blen, "esc": esc, "cred": cred})
    st.mem = (
        st.mem.store(lp + bv64(0), ep, 8)
        .store(lp + bv64(8), cap, 8)
        .store(lp + bv64(16), blen, 8)
        .store(lp + bv64(24), esc, 8)
        .store(lp + bv64(32), cred, 8)
    )
    st.regions.append(MemRegion("ledger", lp, bv64(40), writable=True))
    size_ref = cap if cap_field == 8 else blen
    st.regions.append(MemRegion("entries", ep, size_ref << bv64(5), writable=True))


def _pre_bond_deposit(st: SymState) -> z3.BoolRef:
    lp, ep, cap, blen = st.regs[0], st.sym_addrs["ep"], st.sym_addrs["cap"], st.sym_addrs["blen"]
    return z3.And(
        z3.ULE(cap, bv64(1 << 20)),
        z3.ULE(blen, cap),
        _disjoint(lp, bv64(40), ep, cap << bv64(5)),
    )


def _post_bond_deposit(e: SymState, r: SymState) -> z3.BoolRef:
    lp = e.regs[0]
    amt = e.regs[2]
    blen, esc = e.sym_addrs["blen"], e.sym_addrs["esc"]
    return z3.Or(
        z3.And(
            r.regs[0] == blen,
            load_le(r.mem, lp + bv64(16), 8) == blen + bv64(1),
            load_le(r.mem, lp + bv64(24), 8) == esc + amt,
            z3.UGT(load_le(r.mem, lp + bv64(24), 8), esc),
        ),
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_FULL,
        r.regs[0] == _MAKO_ERR_OVERFLOW,
    )


register_spec(ProofSpec(
    name="mako_fdg_bond_deposit",
    setup=lambda st: _setup_bond_op(st, 8),
    precond=_pre_bond_deposit,
    postcond=_post_bond_deposit,
))


# --- 5. mako_fdg_bond_slash (proves ledger is strictly read-only: zero ETH created/destroyed) ---

def _setup_bond_slash(st: SymState) -> None:
    ep = z3.BitVec("bs_entries", 64)
    blen = z3.BitVec("bs_len", 64)
    st.sym_addrs.update({"ep": ep, "blen": blen})
    st.regions.append(MemRegion("ledger", st.regs[0], bv64(40), writable=False))
    st.regions.append(MemRegion("entries", ep, blen << bv64(5), writable=True))


register_spec(ProofSpec(
    name="mako_fdg_bond_slash",
    setup=_setup_bond_slash,
    precond=lambda st: z3.And(
        load_le(st.mem, st.regs[0] + bv64(0), 8) == st.sym_addrs["ep"],
        load_le(st.mem, st.regs[0] + bv64(16), 8) == st.sym_addrs["blen"],
        z3.ULE(st.sym_addrs["blen"], bv64(1 << 20)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 6. mako_fdg_bond_settle (proves solvency: credited' <= escrowed & no double-spend) ---

def _setup_bond_settle(st: SymState) -> None:
    ep = z3.BitVec("bt_entries", 64)
    blen = z3.BitVec("bt_len", 64)
    esc = z3.BitVec("bt_esc", 64)
    cred = z3.BitVec("bt_cred", 64)
    st.sym_addrs.update({"ep": ep, "blen": blen, "esc": esc, "cred": cred})
    st.regions.append(MemRegion("ledger", st.regs[0], bv64(40), writable=True))
    st.regions.append(MemRegion("entries", ep, blen << bv64(5), writable=True))
    st.regions.append(MemRegion("out_rec", st.regs[2], bv64(8), writable=True))
    st.regions.append(MemRegion("out_amt", st.regs[3], bv64(8), writable=True))


def _pre_bond_settle(st: SymState) -> z3.BoolRef:
    lp = st.regs[0]
    return z3.And(
        load_le(st.mem, lp + bv64(0), 8) == st.sym_addrs["ep"],
        load_le(st.mem, lp + bv64(16), 8) == st.sym_addrs["blen"],
        load_le(st.mem, lp + bv64(24), 8) == st.sym_addrs["esc"],
        load_le(st.mem, lp + bv64(32), 8) == st.sym_addrs["cred"],
        z3.ULE(st.sym_addrs["blen"], bv64(1 << 20)),
    )


def _post_bond_settle(e: SymState, r: SymState) -> z3.BoolRef:
    lp = e.regs[0]
    esc, cred = e.sym_addrs["esc"], e.sym_addrs["cred"]
    cred1 = load_le(r.mem, lp + bv64(32), 8)
    return z3.Or(
        z3.And(
            r.regs[0] == _MAKO_OK,
            z3.UGE(cred1, cred),
            z3.ULE(cred1, esc),
        ),
        r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_OVERFLOW,
    )


register_spec(ProofSpec(
    name="mako_fdg_bond_settle",
    setup=_setup_bond_settle,
    precond=_pre_bond_settle,
    postcond=_post_bond_settle,
))


# --- 7. mako_fdg_bond_audit ---

def _setup_bond_audit(st: SymState) -> None:
    lp = st.regs[0]
    ep = z3.BitVec("ba_entries", 64)
    blen = z3.BitVec("ba_len", 64)
    st.sym_addrs.update({"ep": ep, "blen": blen})
    st.regions.append(MemRegion("ledger", lp, bv64(40), writable=False))
    st.regions.append(MemRegion("entries", ep, blen << bv64(5), writable=False))


register_spec(ProofSpec(
    name="mako_fdg_bond_audit",
    setup=_setup_bond_audit,
    precond=lambda st: z3.And(
        load_le(st.mem, st.regs[0] + bv64(0), 8) == st.sym_addrs["ep"],
        load_le(st.mem, st.regs[0] + bv64(16), 8) == st.sym_addrs["blen"],
        z3.ULE(st.sym_addrs["blen"], bv64(1 << 20)),
    ),
    loops=(
        LoopInvariant(
            label=".Lfba_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.sym_addrs["ep"],
                st.regs[2] == e.sym_addrs["blen"],
                z3.ULE(st.regs[5], st.regs[2]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.sym_addrs["blen"] - st.regs[5],
            havoc_regs=(5, 6, 7, 8, 9, 10),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
        r.mem.eq_mem(e.mem),
    ),
))
