"""100% formal machine-code proofs for src/utilities/l1_head/l1_head.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_ERR_OVERFLOW = (1 << 64) - 2
_ERR_BOUNDS = (1 << 64) - 4
_MAX_LEN = 1 << 40
_L1H_SIZE = 64
_JSON_W_LEN = 16


def _l1h_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_json_w_init":
        w, buf, cap = st.regs[0], st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"jwi_{st.steps}")
        st.mem = store_le(st.mem, w + bv64(0), buf, 8)
        st.mem = store_le(st.mem, w + bv64(8), cap, 8)
        st.mem = store_le(st.mem, w + bv64(16), bv64(0), 8)
        return
    if target in ("mako_json_w_raw", "mako_json_w_u64", "mako_json_w_hex_u64"):
        w = st.regs[0]
        cur = load_le(st.mem, w + bv64(_JSON_W_LEN), 8)
        cap = load_le(st.mem, w + bv64(8), 8)
        clobber_caller_saved(st, f"jw_{st.steps}")
        rc = z3.BitVec(f"jw_rc_{st.steps}", 64)
        nxt = z3.BitVec(f"jw_len_{st.steps}", 64)
        ok = z3.And(rc == bv64(0), z3.UGE(nxt, cur), z3.ULE(nxt, cap))
        st.path_conds.append(z3.Or(ok, z3.And(rc == bv64(_ERR_BOUNDS), nxt == cur)))
        st.mem = store_le(st.mem, w + bv64(_JSON_W_LEN), nxt, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in l1_head_spec: {target}")


# --- 1. mako_l1_head_calc_target ---

def _setup_calc(st: SymState) -> None:
    out_p, cap_p = st.regs[3], st.regs[4]
    st.path_conds.append(z3.Or(z3.ULE(out_p + bv64(8), cap_p), z3.ULE(cap_p + bv64(8), out_p)))
    st.regions.extend([
        MemRegion("out_num", out_p, bv64(8), writable=True),
        MemRegion("capped_out", cap_p, bv64(8), writable=True),
    ])


def _post_calc(e: SymState, r: SymState) -> z3.BoolRef:
    orig, win, fin = e.regs[0], e.regs[1], e.regs[2]
    sum65 = z3.ZeroExt(1, orig) + z3.ZeroExt(1, win)
    ovf = z3.Extract(64, 64, sum65) == z3.BitVecVal(1, 1)
    desired = orig + win
    head = z3.If(z3.ULT(fin, desired), fin, desired)
    capped = z3.If(z3.ULT(fin, desired), bv64(1), bv64(0))
    return z3.If(
        ovf,
        r.regs[0] == bv64(_ERR_OVERFLOW),
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[3], 8) == head,
            load_le(r.mem, e.regs[4], 8) == capped,
        ),
    )


register_spec(ProofSpec(
    name="mako_l1_head_calc_target",
    setup=_setup_calc,
    postcond=_post_calc,
))


# --- 2. mako_l1_head_init ---

def _setup_h_rw(st: SymState) -> None:
    st.regions.append(MemRegion("l1h", st.regs[0], bv64(_L1H_SIZE), writable=True))


def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    b = e.regs[0]
    return z3.And(*[load_le(r.mem, b + bv64(off), 8) == bv64(0) for off in range(0, 64, 8)])


register_spec(ProofSpec(
    name="mako_l1_head_init",
    setup=_setup_h_rw,
    postcond=_post_init,
))


# --- 3. mako_l1_head_is_init ---

def _setup_h_ro(st: SymState) -> None:
    st.regions.append(MemRegion("l1h", st.regs[0], bv64(_L1H_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_l1_head_is_init",
    setup=_setup_h_ro,
    postcond=lambda e, r: z3.And(
        r.regs[0] == (load_le(e.mem, e.regs[0] + bv64(56), 8) & bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 4. mako_l1_head_hash_eq ---

def _setup_heq(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(32), writable=False),
        MemRegion("b", st.regs[1], bv64(32), writable=False),
    ])


def _post_heq(e: SymState, r: SymState) -> z3.BoolRef:
    a, b = e.regs[0], e.regs[1]
    eq_all = z3.And(*[
        load_le(e.mem, a + bv64(off), 8) == load_le(e.mem, b + bv64(off), 8)
        for off in (0, 8, 16, 24)
    ])
    return z3.And(r.regs[0] == z3.If(eq_all, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_l1_head_hash_eq",
    setup=_setup_heq,
    postcond=_post_heq,
))


# --- 5. mako_l1_head_observe ---

def _setup_obs(st: SymState) -> None:
    h, hash_p = st.regs[0], st.regs[2]
    st.path_conds.append(z3.Or(z3.ULE(h + bv64(64), hash_p), z3.ULE(hash_p + bv64(32), h)))
    st.regions.extend([
        MemRegion("l1h", h, bv64(_L1H_SIZE), writable=True),
        MemRegion("hash", hash_p, bv64(32), writable=False),
    ])


def _post_obs(e: SymState, r: SymState) -> z3.BoolRef:
    h, num, hp, ts, now = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    old_flags = load_le(e.mem, h + bv64(56), 8)
    old_num = load_le(e.mem, h + bv64(0), 8)
    is_init = (old_flags & bv64(1)) != bv64(0)
    same_hash = z3.And(*[
        load_le(e.mem, h + bv64(8 + off), 8) == load_le(e.mem, hp + bv64(off), 8)
        for off in (0, 8, 16, 24)
    ])
    new_num = load_le(r.mem, h + bv64(0), 8)
    new_seen = load_le(r.mem, h + bv64(48), 8)
    new_flags = load_le(r.mem, h + bv64(56), 8)
    return z3.If(
        z3.Not(is_init),
        z3.And(r.regs[0] == bv64(0), new_num == num, new_seen == now, new_flags == bv64(1)),
        z3.If(
            z3.UGT(num, old_num),
            z3.And(r.regs[0] == bv64(1), new_num == num, new_seen == now, new_flags == bv64(1)),
            z3.If(
                z3.And(num == old_num, same_hash),
                z3.And(r.regs[0] == bv64(2), new_num == old_num, new_seen == now),
                z3.And(r.regs[0] == bv64(3), new_num == num, new_seen == now, new_flags == bv64(3)),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_l1_head_observe",
    setup=_setup_obs,
    postcond=_post_obs,
))


# --- 6. mako_l1_head_is_stale ---

def _post_stale(e: SymState, r: SymState) -> z3.BoolRef:
    h, now, max_age = e.regs[0], e.regs[1], e.regs[2]
    is_init = (load_le(e.mem, h + bv64(56), 8) & bv64(1)) != bv64(0)
    seen = load_le(e.mem, h + bv64(48), 8)
    stale = z3.Or(z3.Not(is_init), z3.And(z3.UGE(now, seen), z3.UGE(now - seen, max_age)))
    return z3.And(r.regs[0] == z3.If(stale, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_l1_head_is_stale",
    setup=_setup_h_ro,
    postcond=_post_stale,
))


# --- 7. mako_l1_head_format_rpc_block_req ---

def _setup_rpc(st: SymState) -> None:
    dst, cap = st.regs[2], st.regs[3]
    st.path_conds.append(z3.ULE(cap, bv64(_MAX_LEN)))
    st.regions.append(MemRegion("dst", dst, cap, writable=True))


register_spec(ProofSpec(
    name="mako_l1_head_format_rpc_block_req",
    setup=_setup_rpc,
    call_handler=_l1h_call_handler,
    postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], e.regs[3]), r.regs[0] == bv64(_ERR_BOUNDS)),
))
