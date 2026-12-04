"""100% formal machine-code proofs for src/utilities/io/spsc.S (LDAR/STLR SPSC ring)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = 0
_ERR_INVALID = -1
_ERR_UNDERFLOW = -3
_ERR_BOUNDS = -4
_ERR_FULL = -14

_SPSC_MAX_CAP = 1 << 30
_SPSC_SIZE = 192
_SPAN_SIZE = 32

_OFF_BUF = 0
_OFF_CAP = 8
_OFF_MASK = 16
_OFF_FLAGS = 24
_OFF_TAIL = 64
_OFF_CACHED_HEAD = 72
_OFF_PRODUCED = 80
_OFF_RESERVED_LEN = 88
_OFF_HEAD = 128
_OFF_CACHED_TAIL = 136
_OFF_CONSUMED = 144
_OFF_PEEKED_LEN = 152

_SPAN_PTR0 = 0
_SPAN_LEN0 = 8
_SPAN_PTR1 = 16
_SPAN_LEN1 = 24

# Disjoint constant bases for clean non-aliasing Z3 proofs.
_Q_BASE = bv64(0x100000)
_BUF_BASE = bv64(0x10000000)
_EXT_BASE = bv64(0x60000000)
_SPAN_BASE = bv64(0x200000)

_SYM_CAP = z3.BitVec("spsc_cap_0", 64)
_SYM_TAIL = z3.BitVec("spsc_tail_0", 64)
_SYM_HEAD = z3.BitVec("spsc_head_0", 64)
_SYM_CHEAD = z3.BitVec("spsc_chead_0", 64)
_SYM_CTAIL = z3.BitVec("spsc_ctail_0", 64)
_SYM_RES = z3.BitVec("spsc_res_0", 64)
_SYM_PEEK = z3.BitVec("spsc_peek_0", 64)


def _spsc_valid(st: SymState, q: z3.BitVecRef, buf: z3.BitVecRef) -> z3.BoolRef:
    """Inductive cache-line-isolated SPSC ring invariant."""
    cap = _SYM_CAP
    tail = _SYM_TAIL
    head = _SYM_HEAD
    chead = _SYM_CHEAD
    ctail = _SYM_CTAIL
    res = _SYM_RES
    pk = _SYM_PEEK
    return z3.And(
        load_le(st.mem, q + bv64(_OFF_BUF), 8) == buf,
        load_le(st.mem, q + bv64(_OFF_CAP), 8) == cap,
        load_le(st.mem, q + bv64(_OFF_MASK), 8) == cap - bv64(1),
        load_le(st.mem, q + bv64(_OFF_TAIL), 8) == tail,
        load_le(st.mem, q + bv64(_OFF_CACHED_HEAD), 8) == chead,
        load_le(st.mem, q + bv64(_OFF_RESERVED_LEN), 8) == res,
        load_le(st.mem, q + bv64(_OFF_HEAD), 8) == head,
        load_le(st.mem, q + bv64(_OFF_CACHED_TAIL), 8) == ctail,
        load_le(st.mem, q + bv64(_OFF_PEEKED_LEN), 8) == pk,
        cap != bv64(0),
        z3.ULE(cap, bv64(_SPSC_MAX_CAP)),
        (cap & (cap - bv64(1))) == bv64(0),
        z3.ULE(tail - head, cap),
        # Cached head lies in [tail - cap, head] mod 2^64
        z3.ULE(tail - chead, cap),
        z3.ULE(head - chead, tail - chead),
        # Cached tail lies in [head, tail] mod 2^64
        z3.ULE(ctail - head, tail - head),
        # Reservations fit within currently cached availability
        z3.ULE(res, cap - (tail - chead)),
        z3.ULE(pk, ctail - head),
    )


def _sat_inc(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(x == bv64((1 << 64) - 1), x, x + bv64(1))


# --- 1. mako_spsc_zero ---


def _setup_q_rw(st: SymState) -> None:
    st.regions.append(MemRegion("q", _Q_BASE, bv64(_SPSC_SIZE), writable=True))


def _pre_q(st: SymState) -> z3.BoolRef:
    return st.regs[0] == _Q_BASE


def _inv_zero(e: SymState, st: SymState) -> z3.BoolRef:
    idx = st.regs[1]
    return z3.And(
        st.regs[0] == _Q_BASE,
        z3.ULE(idx, bv64(_SPSC_SIZE)),
        (idx & bv64(15)) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_spsc_zero",
    setup=_setup_q_rw,
    precond=_pre_q,
    loops=(LoopInvariant(
        label=".Lspsc_zero_loop",
        invariant=_inv_zero,
        variant=lambda e, st: bv64(_SPSC_SIZE) - st.regs[1],
    ),),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 2. mako_spsc_init ---


def _ch_init(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_spsc_zero":
        obs.append((f"zero_q_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == _Q_BASE)))
        for off in range(0, _SPSC_SIZE, 8):
            st.mem = st.mem.store(_Q_BASE + bv64(off), bv64(0), 8)
        clobber_caller_saved(st, f"sz_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target}")


def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    buf = e.regs[1]
    cap = e.regs[2]
    valid = z3.And(
        buf != bv64(0),
        cap != bv64(0),
        z3.ULE(cap, bv64(_SPSC_MAX_CAP)),
        (cap & (cap - bv64(1))) == bv64(0),
    )
    ok_post = z3.And(
        r.regs[0] == bv64(_OK),
        load_le(r.mem, _Q_BASE + bv64(_OFF_BUF), 8) == buf,
        load_le(r.mem, _Q_BASE + bv64(_OFF_CAP), 8) == cap,
        load_le(r.mem, _Q_BASE + bv64(_OFF_MASK), 8) == cap - bv64(1),
        load_le(r.mem, _Q_BASE + bv64(_OFF_TAIL), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_CACHED_HEAD), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_RESERVED_LEN), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_HEAD), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_CACHED_TAIL), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_PEEKED_LEN), 8) == bv64(0),
    )
    err_post = z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem))
    return z3.If(valid, ok_post, err_post)


register_spec(ProofSpec(
    name="mako_spsc_init",
    setup=_setup_q_rw,
    precond=_pre_q,
    call_handler=_ch_init,
    postcond=_post_init,
))


# --- 3. mako_spsc_reset ---


def _post_reset(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(r.mem, _Q_BASE + bv64(_OFF_BUF), 8) == load_le(e.mem, _Q_BASE + bv64(_OFF_BUF), 8),
        load_le(r.mem, _Q_BASE + bv64(_OFF_CAP), 8) == load_le(e.mem, _Q_BASE + bv64(_OFF_CAP), 8),
        load_le(r.mem, _Q_BASE + bv64(_OFF_MASK), 8)
        == load_le(e.mem, _Q_BASE + bv64(_OFF_MASK), 8),
        load_le(r.mem, _Q_BASE + bv64(_OFF_TAIL), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_CACHED_HEAD), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_RESERVED_LEN), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_HEAD), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_CACHED_TAIL), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_PEEKED_LEN), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_spsc_reset",
    setup=_setup_q_rw,
    precond=_pre_q,
    postcond=_post_reset,
))


# --- 4..7. Queries: len, free, is_empty, is_full ---


def _setup_q_ro(st: SymState) -> None:
    st.regions.append(MemRegion("q", _Q_BASE, bv64(_SPSC_SIZE), writable=False))


def _pre_q_valid(st: SymState) -> z3.BoolRef:
    return z3.And(st.regs[0] == _Q_BASE, _spsc_valid(st, _Q_BASE, _BUF_BASE))


register_spec(ProofSpec(
    name="mako_spsc_len",
    setup=_setup_q_ro,
    precond=_pre_q_valid,
    postcond=lambda e, r: z3.And(
        r.regs[0] == _SYM_TAIL - _SYM_HEAD,
        z3.ULE(r.regs[0], _SYM_CAP),
    ),
))

register_spec(ProofSpec(
    name="mako_spsc_free",
    setup=_setup_q_ro,
    precond=_pre_q_valid,
    postcond=lambda e, r: z3.And(
        r.regs[0] == _SYM_CAP - (_SYM_TAIL - _SYM_HEAD),
        z3.ULE(r.regs[0], _SYM_CAP),
    ),
))

register_spec(ProofSpec(
    name="mako_spsc_is_empty",
    setup=_setup_q_ro,
    precond=_pre_q_valid,
    postcond=lambda e, r: r.regs[0] == z3.If(_SYM_HEAD == _SYM_TAIL, bv64(1), bv64(0)),
))

register_spec(ProofSpec(
    name="mako_spsc_is_full",
    setup=_setup_q_ro,
    precond=_pre_q_valid,
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.UGE(_SYM_TAIL - _SYM_HEAD, _SYM_CAP), bv64(1), bv64(0)
    ),
))


# --- 8..9. mako_spsc_prod_avail & mako_spsc_cons_avail ---


def _post_prod_avail(e: SymState, r: SymState) -> z3.BoolRef:
    cfree = _SYM_CAP - (_SYM_TAIL - _SYM_CHEAD)
    tfree = _SYM_CAP - (_SYM_TAIL - _SYM_HEAD)
    fast = z3.UGE(cfree, e.regs[1])
    return z3.If(
        fast,
        z3.And(
            r.regs[0] == cfree,
            z3.ULE(r.regs[0], tfree),
            load_le(r.mem, _Q_BASE + bv64(_OFF_CACHED_HEAD), 8) == _SYM_CHEAD,
        ),
        z3.And(
            r.regs[0] == tfree,
            z3.ULE(r.regs[0], _SYM_CAP),
            load_le(r.mem, _Q_BASE + bv64(_OFF_CACHED_HEAD), 8) == _SYM_HEAD,
        ),
    )


register_spec(ProofSpec(
    name="mako_spsc_prod_avail",
    setup=_setup_q_rw,
    precond=_pre_q_valid,
    postcond=_post_prod_avail,
))


def _post_cons_avail(e: SymState, r: SymState) -> z3.BoolRef:
    cavail = _SYM_CTAIL - _SYM_HEAD
    tavail = _SYM_TAIL - _SYM_HEAD
    fast = z3.UGE(cavail, e.regs[1])
    return z3.If(
        fast,
        z3.And(
            r.regs[0] == cavail,
            z3.ULE(r.regs[0], tavail),
            load_le(r.mem, _Q_BASE + bv64(_OFF_CACHED_TAIL), 8) == _SYM_CTAIL,
        ),
        z3.And(
            r.regs[0] == tavail,
            z3.ULE(r.regs[0], _SYM_CAP),
            load_le(r.mem, _Q_BASE + bv64(_OFF_CACHED_TAIL), 8) == _SYM_TAIL,
        ),
    )


register_spec(ProofSpec(
    name="mako_spsc_cons_avail",
    setup=_setup_q_rw,
    precond=_pre_q_valid,
    postcond=_post_cons_avail,
))


# --- 10..11. mako_spsc_push_byte & mako_spsc_pop_byte ---


def _setup_push_byte(st: SymState) -> None:
    st.regions.extend([
        MemRegion("q", _Q_BASE, bv64(_SPSC_SIZE), writable=True),
        MemRegion("buf", _BUF_BASE, _SYM_CAP, writable=True),
    ])


def _post_push_byte(e: SymState, r: SymState) -> z3.BoolRef:
    full = z3.UGE(_SYM_TAIL - _SYM_HEAD, _SYM_CAP)
    idx = _SYM_TAIL & (_SYM_CAP - bv64(1))
    old_ops = load_le(e.mem, _Q_BASE + bv64(_OFF_PRODUCED), 8)
    ok_post = z3.And(
        r.regs[0] == bv64(_OK),
        load_le(r.mem, _BUF_BASE + idx, 1) == z3.Extract(7, 0, e.regs[1]),
        load_le(r.mem, _Q_BASE + bv64(_OFF_TAIL), 8) == _SYM_TAIL + bv64(1),
        load_le(r.mem, _Q_BASE + bv64(_OFF_PRODUCED), 8) == _sat_inc(old_ops),
        load_le(r.mem, _Q_BASE + bv64(_OFF_RESERVED_LEN), 8) == bv64(0),
        z3.ULE((_SYM_TAIL + bv64(1)) - _SYM_HEAD, _SYM_CAP),
    )
    full_post = z3.And(
        r.regs[0] == bv64(_ERR_FULL),
        load_le(r.mem, _Q_BASE + bv64(_OFF_TAIL), 8) == _SYM_TAIL,
        load_le(r.mem, _Q_BASE + bv64(_OFF_RESERVED_LEN), 8) == bv64(0),
    )
    return z3.If(full, full_post, ok_post)


register_spec(ProofSpec(
    name="mako_spsc_push_byte",
    setup=_setup_push_byte,
    precond=_pre_q_valid,
    postcond=_post_push_byte,
))


def _setup_pop_byte(st: SymState) -> None:
    st.regions.extend([
        MemRegion("q", _Q_BASE, bv64(_SPSC_SIZE), writable=True),
        MemRegion("buf", _BUF_BASE, _SYM_CAP, writable=False),
        MemRegion("out", _EXT_BASE, bv64(1), writable=True),
    ])


def _pre_pop_byte(st: SymState) -> z3.BoolRef:
    return z3.And(_pre_q_valid(st), st.regs[1] == _EXT_BASE)


def _post_pop_byte(e: SymState, r: SymState) -> z3.BoolRef:
    empty = _SYM_HEAD == _SYM_TAIL
    idx = _SYM_HEAD & (_SYM_CAP - bv64(1))
    old_ops = load_le(e.mem, _Q_BASE + bv64(_OFF_CONSUMED), 8)
    ok_post = z3.And(
        r.regs[0] == bv64(_OK),
        load_le(r.mem, _EXT_BASE, 1) == load_le(e.mem, _BUF_BASE + idx, 1),
        load_le(r.mem, _Q_BASE + bv64(_OFF_HEAD), 8) == _SYM_HEAD + bv64(1),
        load_le(r.mem, _Q_BASE + bv64(_OFF_CONSUMED), 8) == _sat_inc(old_ops),
        load_le(r.mem, _Q_BASE + bv64(_OFF_PEEKED_LEN), 8) == bv64(0),
    )
    empty_post = z3.And(
        r.regs[0] == bv64(_ERR_UNDERFLOW),
        load_le(r.mem, _Q_BASE + bv64(_OFF_HEAD), 8) == _SYM_HEAD,
        load_le(r.mem, _Q_BASE + bv64(_OFF_PEEKED_LEN), 8) == bv64(0),
    )
    return z3.If(empty, empty_post, ok_post)


register_spec(ProofSpec(
    name="mako_spsc_pop_byte",
    setup=_setup_pop_byte,
    precond=_pre_pop_byte,
    postcond=_post_pop_byte,
))


# --- 12..15. Zero-copy write_reserve/write_commit & read_peek/read_consume ---


def _setup_span_op(st: SymState) -> None:
    st.regions.extend([
        MemRegion("q", _Q_BASE, bv64(_SPSC_SIZE), writable=True),
        MemRegion("span", _SPAN_BASE, bv64(_SPAN_SIZE), writable=True),
    ])


def _pre_span_op(st: SymState) -> z3.BoolRef:
    return z3.And(_pre_q_valid(st), st.regs[2] == _SPAN_BASE)


def _ch_write_reserve(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_spsc_prod_avail":
        obs.append((f"pa_q_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == _Q_BASE)))
        avail = z3.BitVec(f"pa_ret_{st.steps}", 64)
        st.path_conds.append(z3.ULE(avail, _SYM_CAP - (_SYM_TAIL - _SYM_HEAD)))
        clobber_caller_saved(st, f"pa_{st.steps}")
        st.regs[0] = avail
        return
    raise AssertionError(f"unexpected call {target}")


def _post_write_reserve(e: SymState, r: SymState) -> z3.BoolRef:
    n = r.regs[0]
    p0 = load_le(r.mem, _SPAN_BASE + bv64(_SPAN_PTR0), 8)
    l0 = load_le(r.mem, _SPAN_BASE + bv64(_SPAN_LEN0), 8)
    p1 = load_le(r.mem, _SPAN_BASE + bv64(_SPAN_PTR1), 8)
    l1 = load_le(r.mem, _SPAN_BASE + bv64(_SPAN_LEN1), 8)
    idx = _SYM_TAIL & (_SYM_CAP - bv64(1))
    return z3.And(
        z3.ULE(n, e.regs[1]),
        z3.ULE(n, _SYM_CAP - (_SYM_TAIL - _SYM_HEAD)),
        z3.ULE(l0, n),
        z3.ULE(l1, n),
        l0 + l1 == n,
        z3.Implies(l0 != bv64(0), z3.And(p0 == _BUF_BASE + idx, z3.ULE(idx + l0, _SYM_CAP))),
        z3.Implies(l0 == bv64(0), p0 == bv64(0)),
        z3.Implies(l1 != bv64(0), z3.And(p1 == _BUF_BASE, z3.ULE(l1, _SYM_CAP))),
        z3.Implies(l1 == bv64(0), p1 == bv64(0)),
        load_le(r.mem, _Q_BASE + bv64(_OFF_RESERVED_LEN), 8) == n,
    )


register_spec(ProofSpec(
    name="mako_spsc_write_reserve",
    setup=_setup_span_op,
    precond=_pre_span_op,
    call_handler=_ch_write_reserve,
    postcond=_post_write_reserve,
))


def _post_write_commit(e: SymState, r: SymState) -> z3.BoolRef:
    n = e.regs[1]
    oob = z3.UGT(n, _SYM_RES)
    old_ops = load_le(e.mem, _Q_BASE + bv64(_OFF_PRODUCED), 8)
    ok_post = z3.And(
        r.regs[0] == bv64(_OK),
        load_le(r.mem, _Q_BASE + bv64(_OFF_RESERVED_LEN), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_TAIL), 8) == _SYM_TAIL + n,
        load_le(r.mem, _Q_BASE + bv64(_OFF_PRODUCED), 8) == z3.If(
            n == bv64(0), old_ops, _sat_inc(old_ops)
        ),
        z3.ULE((_SYM_TAIL + n) - _SYM_HEAD, _SYM_CAP),
    )
    oob_post = z3.And(r.regs[0] == bv64(_ERR_BOUNDS), r.mem.eq_mem(e.mem))
    return z3.If(oob, oob_post, ok_post)


register_spec(ProofSpec(
    name="mako_spsc_write_commit",
    setup=_setup_q_rw,
    precond=_pre_q_valid,
    postcond=_post_write_commit,
))


def _ch_read_peek(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_spsc_cons_avail":
        obs.append((f"ca_q_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == _Q_BASE)))
        avail = z3.BitVec(f"ca_ret_{st.steps}", 64)
        st.path_conds.append(z3.ULE(avail, _SYM_TAIL - _SYM_HEAD))
        clobber_caller_saved(st, f"ca_{st.steps}")
        st.regs[0] = avail
        return
    raise AssertionError(f"unexpected call {target}")


def _post_read_peek(e: SymState, r: SymState) -> z3.BoolRef:
    n = r.regs[0]
    p0 = load_le(r.mem, _SPAN_BASE + bv64(_SPAN_PTR0), 8)
    l0 = load_le(r.mem, _SPAN_BASE + bv64(_SPAN_LEN0), 8)
    p1 = load_le(r.mem, _SPAN_BASE + bv64(_SPAN_PTR1), 8)
    l1 = load_le(r.mem, _SPAN_BASE + bv64(_SPAN_LEN1), 8)
    idx = _SYM_HEAD & (_SYM_CAP - bv64(1))
    return z3.And(
        z3.ULE(n, e.regs[1]),
        z3.ULE(n, _SYM_TAIL - _SYM_HEAD),
        z3.ULE(l0, n),
        z3.ULE(l1, n),
        l0 + l1 == n,
        z3.Implies(l0 != bv64(0), z3.And(p0 == _BUF_BASE + idx, z3.ULE(idx + l0, _SYM_CAP))),
        z3.Implies(l0 == bv64(0), p0 == bv64(0)),
        z3.Implies(l1 != bv64(0), z3.And(p1 == _BUF_BASE, z3.ULE(l1, _SYM_CAP))),
        z3.Implies(l1 == bv64(0), p1 == bv64(0)),
        load_le(r.mem, _Q_BASE + bv64(_OFF_PEEKED_LEN), 8) == n,
    )


register_spec(ProofSpec(
    name="mako_spsc_read_peek",
    setup=_setup_span_op,
    precond=_pre_span_op,
    call_handler=_ch_read_peek,
    postcond=_post_read_peek,
))


def _post_read_consume(e: SymState, r: SymState) -> z3.BoolRef:
    n = e.regs[1]
    oob = z3.UGT(n, _SYM_PEEK)
    old_ops = load_le(e.mem, _Q_BASE + bv64(_OFF_CONSUMED), 8)
    ok_post = z3.And(
        r.regs[0] == bv64(_OK),
        load_le(r.mem, _Q_BASE + bv64(_OFF_PEEKED_LEN), 8) == bv64(0),
        load_le(r.mem, _Q_BASE + bv64(_OFF_HEAD), 8) == _SYM_HEAD + n,
        load_le(r.mem, _Q_BASE + bv64(_OFF_CONSUMED), 8) == z3.If(
            n == bv64(0), old_ops, _sat_inc(old_ops)
        ),
        z3.ULE(_SYM_TAIL - (_SYM_HEAD + n), _SYM_CAP),
    )
    oob_post = z3.And(r.regs[0] == bv64(_ERR_BOUNDS), r.mem.eq_mem(e.mem))
    return z3.If(oob, oob_post, ok_post)


register_spec(ProofSpec(
    name="mako_spsc_read_consume",
    setup=_setup_q_rw,
    precond=_pre_q_valid,
    postcond=_post_read_consume,
))


# --- 16..19. Batch & Exact Push/Pop ---

_SYM_REQ = z3.BitVec("spsc_req_0", 64)


def _setup_batch_push(st: SymState) -> None:
    st.regions.extend([
        MemRegion("q", _Q_BASE, bv64(_SPSC_SIZE), writable=True),
        MemRegion("buf", _BUF_BASE, _SYM_CAP, writable=True),
        MemRegion("src", _EXT_BASE, _SYM_REQ, writable=False),
    ])


def _setup_batch_pop(st: SymState) -> None:
    st.regions.extend([
        MemRegion("q", _Q_BASE, bv64(_SPSC_SIZE), writable=True),
        MemRegion("buf", _BUF_BASE, _SYM_CAP, writable=False),
        MemRegion("dst", _EXT_BASE, _SYM_REQ, writable=True),
    ])


def _pre_batch(st: SymState) -> z3.BoolRef:
    return z3.And(
        _pre_q_valid(st),
        st.regs[1] == _EXT_BASE,
        st.regs[2] == _SYM_REQ,
        z3.ULE(_SYM_REQ, bv64(_SPSC_MAX_CAP)),
    )


def _make_batch_ch(is_push: bool):
    def _ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        reserve_fn = "mako_spsc_write_reserve" if is_push else "mako_spsc_read_peek"
        commit_fn = "mako_spsc_write_commit" if is_push else "mako_spsc_read_consume"
        if target == reserve_fn:
            obs.append((f"res_q_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == _Q_BASE)))
            want = st.regs[1]
            span = st.regs[2]
            n = z3.BitVec(f"res_n_{st.steps}", 64)
            l0 = z3.BitVec(f"res_l0_{st.steps}", 64)
            l1 = z3.BitVec(f"res_l1_{st.steps}", 64)
            idx = z3.BitVec(f"res_idx_{st.steps}", 64)
            st.path_conds.extend([
                z3.ULE(n, want),
                z3.ULE(n, _SYM_CAP),
                z3.ULE(l0, n),
                z3.ULE(l1, n),
                l0 + l1 == n,
                z3.ULT(idx, _SYM_CAP),
                z3.ULE(idx + l0, _SYM_CAP),
                z3.ULE(l1, _SYM_CAP),
            ])
            p0 = z3.If(l0 == bv64(0), bv64(0), _BUF_BASE + idx)
            p1 = z3.If(l1 == bv64(0), bv64(0), _BUF_BASE)
            st.mem = st.mem.store(span + bv64(_SPAN_PTR0), p0, 8)
            st.mem = st.mem.store(span + bv64(_SPAN_LEN0), l0, 8)
            st.mem = st.mem.store(span + bv64(_SPAN_PTR1), p1, 8)
            st.mem = st.mem.store(span + bv64(_SPAN_LEN1), l1, 8)
            clobber_caller_saved(st, f"res_{st.steps}")
            st.regs[0] = n
            return
        if target == "mako_bufio_copy":
            dst, src, ln = st.regs[0], st.regs[1], st.regs[2]
            if is_push:
                obs.append((f"cp_dst_0x{st.pc:x}", z3.Implies(
                    pcond,
                    z3.And(
                        z3.UGE(dst, _BUF_BASE),
                        z3.ULE(ln, _SYM_CAP),
                        z3.ULE(dst - _BUF_BASE + ln, _SYM_CAP),
                    ),
                )))
                obs.append((f"cp_src_0x{st.pc:x}", z3.Implies(
                    pcond,
                    z3.And(
                        z3.UGE(src, _EXT_BASE),
                        z3.ULE(ln, _SYM_REQ),
                        z3.ULE(src - _EXT_BASE + ln, _SYM_REQ),
                    ),
                )))
            else:
                obs.append((f"cp_dst_0x{st.pc:x}", z3.Implies(
                    pcond,
                    z3.And(
                        z3.UGE(dst, _EXT_BASE),
                        z3.ULE(ln, _SYM_REQ),
                        z3.ULE(dst - _EXT_BASE + ln, _SYM_REQ),
                    ),
                )))
                obs.append((f"cp_src_0x{st.pc:x}", z3.Implies(
                    pcond,
                    z3.And(
                        z3.UGE(src, _BUF_BASE),
                        z3.ULE(ln, _SYM_CAP),
                        z3.ULE(src - _BUF_BASE + ln, _SYM_CAP),
                    ),
                )))
            clobber_caller_saved(st, f"cp_{st.steps}")
            return
        if target == commit_fn:
            obs.append((f"cm_q_0x{st.pc:x}", z3.Implies(
                pcond, z3.And(st.regs[0] == _Q_BASE, z3.ULE(st.regs[1], _SYM_CAP))
            )))
            clobber_caller_saved(st, f"cm_{st.steps}")
            st.regs[0] = bv64(_OK)
            return
        raise AssertionError(f"unexpected call {target}")
    return _ch


register_spec(ProofSpec(
    name="mako_spsc_push_batch",
    setup=_setup_batch_push,
    precond=_pre_batch,
    call_handler=_make_batch_ch(True),
    postcond=lambda e, r: z3.And(z3.ULE(r.regs[0], _SYM_REQ), z3.ULE(r.regs[0], _SYM_CAP)),
))

register_spec(ProofSpec(
    name="mako_spsc_pop_batch",
    setup=_setup_batch_pop,
    precond=_pre_batch,
    call_handler=_make_batch_ch(False),
    postcond=lambda e, r: z3.And(z3.ULE(r.regs[0], _SYM_REQ), z3.ULE(r.regs[0], _SYM_CAP)),
))

register_spec(ProofSpec(
    name="mako_spsc_push_exact",
    setup=_setup_batch_push,
    precond=_pre_batch,
    call_handler=_make_batch_ch(True),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_FULL)),
))

register_spec(ProofSpec(
    name="mako_spsc_pop_exact",
    setup=_setup_batch_pop,
    precond=_pre_batch,
    call_handler=_make_batch_ch(False),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_UNDERFLOW)),
))
