"""100% formal machine-code proofs for src/utilities/io/{vtable,ring}.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_IO_VT_SIZE = 64
_RING_SIZE = 32
_ERR_INVALID = -1
_ERR_UNDERFLOW = -3
_ERR_FULL = -14
_ERR_UNSUPPORTED = -16

_RING_BUF = z3.BitVec("ring_buf_0", 64)
_RING_CAP = z3.BitVec("ring_cap_0", 64)
_RING_HEAD = z3.BitVec("ring_head_0", 64)
_RING_TAIL = z3.BitVec("ring_tail_0", 64)


def _disjoint(
    a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


# --- 1. IoVtable dispatchers (vtable.S) ---


def _setup_vt_ro(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(_IO_VT_SIZE), writable=False))


def _setup_vt_rw(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(_IO_VT_SIZE), writable=True))


def _make_vt_call_handler():
    def _handler(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != "__indirect_x9":
            raise AssertionError(f"unexpected call target {target}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"vt_nonnull_0x{st.pc:x}",
            z3.Implies(pcond, st.regs[9] != bv64(0)),
        ))
        clobber_caller_saved(st, f"vt_{st.steps}")
        st.regs[0] = z3.BitVec(f"vt_ret_{st.steps}", 64)
    return _handler


def _make_vt_post(slot_off: int, null_ret: int):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        fn_ptr = load_le(e.mem, e.regs[0] + bv64(slot_off), 8)
        return z3.Implies(
            fn_ptr == bv64(0), z3.And(r.regs[0] == bv64(null_ret), r.mem.eq_mem(e.mem))
        )
    return _post


for _name, _off, _null_rc in (
    ("mako_io_clock_ns", 8, 0),
    ("mako_io_write", 16, _ERR_UNSUPPORTED),
    ("mako_io_read", 24, _ERR_UNSUPPORTED),
    ("mako_io_net_send", 32, _ERR_UNSUPPORTED),
    ("mako_io_net_recv", 40, _ERR_UNSUPPORTED),
    ("mako_io_disk_read", 48, _ERR_UNSUPPORTED),
    ("mako_io_disk_write", 56, _ERR_UNSUPPORTED),
):
    register_spec(ProofSpec(
        name=_name,
        setup=_setup_vt_ro,
        call_handler=_make_vt_call_handler(),
        postcond=_make_vt_post(_off, _null_rc),
    ))


def _post_vt_init_os(e: SymState, r: SymState) -> z3.BoolRef:
    vt = e.regs[0]
    return z3.And(
        load_le(r.mem, vt + bv64(0), 8) == e.regs[1],
        load_le(r.mem, vt + bv64(8), 8) == r.sym_addrs["mako_os_clock_ns"],
        load_le(r.mem, vt + bv64(16), 8) == r.sym_addrs["mako_os_write"],
        load_le(r.mem, vt + bv64(24), 8) == r.sym_addrs["mako_os_read"],
        load_le(r.mem, vt + bv64(32), 8) == bv64(0),
        load_le(r.mem, vt + bv64(40), 8) == bv64(0),
        load_le(r.mem, vt + bv64(48), 8) == bv64(0),
        load_le(r.mem, vt + bv64(56), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_io_vtable_init_os",
    setup=_setup_vt_rw,
    postcond=_post_vt_init_os,
))


# --- 2. Bounded Power-of-Two Ring Buffer (ring.S) ---


def _ring_fields_valid(cap: z3.BitVecRef, head: z3.BitVecRef, tail: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        cap != bv64(0),
        z3.ULE(cap, bv64(1 << 30)),
        (cap & (cap - bv64(1))) == bv64(0),
        z3.ULE(tail - head, cap),
    )


def _ring_hdr_matches(
    mem, hdr: z3.BitVecRef, buf: z3.BitVecRef, cap: z3.BitVecRef,
    head: z3.BitVecRef, tail: z3.BitVecRef
) -> z3.BoolRef:
    return z3.And(
        load_le(mem, hdr + bv64(0), 8) == buf,
        load_le(mem, hdr + bv64(8), 8) == cap,
        load_le(mem, hdr + bv64(16), 8) == head,
        load_le(mem, hdr + bv64(24), 8) == tail,
    )


def _add_ring_bv_conds(st: SymState, hdr: z3.BitVecRef) -> None:
    """Attach pure bit-vector invariants directly to path_conds so SymMem uses them."""
    st.path_conds.extend([
        _RING_CAP != bv64(0),
        z3.ULE(_RING_CAP, bv64(1 << 30)),
        (_RING_CAP & (_RING_CAP - bv64(1))) == bv64(0),
        z3.ULE(_RING_TAIL - _RING_HEAD, _RING_CAP),
        _disjoint(hdr, bv64(_RING_SIZE), _RING_BUF, _RING_CAP),
    ])


def _setup_ring_hdr_rw(st: SymState) -> None:
    st.regions.append(MemRegion("ring", st.regs[0], bv64(_RING_SIZE), writable=True))


def _setup_ring_hdr_ro(st: SymState) -> None:
    st.regions.append(MemRegion("ring", st.regs[0], bv64(_RING_SIZE), writable=False))
    _add_ring_bv_conds(st, st.regs[0])


def _post_ring_init(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, buf, cap = e.regs[0], e.regs[1], e.regs[2]
    is_pow2 = z3.And(
        cap != bv64(0),
        z3.ULE(cap, bv64(1 << 30)),
        (cap & (cap - bv64(1))) == bv64(0),
    )
    ok_case = z3.And(
        is_pow2,
        r.regs[0] == bv64(0),
        _ring_hdr_matches(r.mem, hdr, buf, cap, bv64(0), bv64(0)),
        _ring_fields_valid(cap, bv64(0), bv64(0)),
    )
    err_case = z3.And(
        z3.Not(is_pow2),
        r.regs[0] == bv64(_ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )
    return z3.Or(ok_case, err_case)


register_spec(ProofSpec(
    name="mako_ring_init",
    setup=_setup_ring_hdr_rw,
    postcond=_post_ring_init,
))


register_spec(ProofSpec(
    name="mako_ring_len",
    setup=_setup_ring_hdr_ro,
    precond=lambda st: _ring_hdr_matches(
        st.mem, st.regs[0], _RING_BUF, _RING_CAP, _RING_HEAD, _RING_TAIL
    ),
    postcond=lambda e, r: z3.And(
        r.regs[0] == _RING_TAIL - _RING_HEAD,
        z3.ULE(r.regs[0], _RING_CAP),
        r.mem.eq_mem(e.mem),
    ),
))


register_spec(ProofSpec(
    name="mako_ring_free",
    setup=_setup_ring_hdr_ro,
    precond=lambda st: _ring_hdr_matches(
        st.mem, st.regs[0], _RING_BUF, _RING_CAP, _RING_HEAD, _RING_TAIL
    ),
    postcond=lambda e, r: z3.And(
        r.regs[0] == _RING_CAP - (_RING_TAIL - _RING_HEAD),
        z3.ULE(r.regs[0], _RING_CAP),
        r.mem.eq_mem(e.mem),
    ),
))


# --- mako_ring_push_byte ---


def _setup_ring_push_byte(st: SymState) -> None:
    hdr = st.regs[0]
    st.regions.extend([
        MemRegion("ring", hdr, bv64(_RING_SIZE), writable=True),
        MemRegion("buf", _RING_BUF, _RING_CAP, writable=True),
    ])
    _add_ring_bv_conds(st, hdr)


def _post_ring_push_byte(e: SymState, r: SymState) -> z3.BoolRef:
    hdr = e.regs[0]
    used = _RING_TAIL - _RING_HEAD
    idx = _RING_TAIL & (_RING_CAP - bv64(1))
    kh = z3.BitVec("k_ring_pb_hdr", 64)
    ok_case = z3.And(
        z3.ULT(used, _RING_CAP),
        r.regs[0] == bv64(0),
        load_le(r.mem, _RING_BUF + idx, 1) == z3.Extract(7, 0, e.regs[1]),
        load_le(r.mem, hdr + bv64(24), 8) == _RING_TAIL + bv64(1),
        z3.Implies(
            z3.ULT(kh, bv64(24)), load_le(r.mem, hdr + kh, 1) == load_le(e.mem, hdr + kh, 1)
        ),
        _ring_fields_valid(_RING_CAP, _RING_HEAD, _RING_TAIL + bv64(1)),
    )
    full_case = z3.And(
        used == _RING_CAP,
        r.regs[0] == bv64(_ERR_FULL),
        r.mem.eq_mem(e.mem),
    )
    return z3.Or(ok_case, full_case)


register_spec(ProofSpec(
    name="mako_ring_push_byte",
    setup=_setup_ring_push_byte,
    precond=lambda st: _ring_hdr_matches(
        st.mem, st.regs[0], _RING_BUF, _RING_CAP, _RING_HEAD, _RING_TAIL
    ),
    postcond=_post_ring_push_byte,
))


# --- mako_ring_pop_byte ---


def _setup_ring_pop_byte(st: SymState) -> None:
    hdr, out = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("ring", hdr, bv64(_RING_SIZE), writable=True),
        MemRegion("buf", _RING_BUF, _RING_CAP, writable=False),
        MemRegion("out", out, bv64(1), writable=True),
    ])
    _add_ring_bv_conds(st, hdr)
    st.path_conds.extend([
        _disjoint(hdr, bv64(_RING_SIZE), out, bv64(1)),
        _disjoint(_RING_BUF, _RING_CAP, out, bv64(1)),
    ])


def _post_ring_pop_byte(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, out = e.regs[0], e.regs[1]
    idx = _RING_HEAD & (_RING_CAP - bv64(1))
    ok_case = z3.And(
        _RING_HEAD != _RING_TAIL,
        r.regs[0] == bv64(0),
        load_le(r.mem, out, 1) == load_le(e.mem, _RING_BUF + idx, 1),
        _ring_hdr_matches(r.mem, hdr, _RING_BUF, _RING_CAP, _RING_HEAD + bv64(1), _RING_TAIL),
        _ring_fields_valid(_RING_CAP, _RING_HEAD + bv64(1), _RING_TAIL),
    )
    empty_case = z3.And(
        _RING_HEAD == _RING_TAIL,
        r.regs[0] == bv64(_ERR_UNDERFLOW),
        r.mem.eq_mem(e.mem),
    )
    return z3.Or(ok_case, empty_case)


register_spec(ProofSpec(
    name="mako_ring_pop_byte",
    setup=_setup_ring_pop_byte,
    precond=lambda st: _ring_hdr_matches(
        st.mem, st.regs[0], _RING_BUF, _RING_CAP, _RING_HEAD, _RING_TAIL
    ),
    postcond=_post_ring_pop_byte,
))


# --- mako_ring_push(r, src, len) -> pushed ---

_K_RPUSH = z3.BitVec("k_ring_push", 64)
_K_RHDR = z3.BitVec("k_ring_hdr", 64)


def _setup_ring_push(st: SymState) -> None:
    hdr, src, length = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("ring", hdr, bv64(_RING_SIZE), writable=True),
        MemRegion("buf", _RING_BUF, _RING_CAP, writable=True),
        MemRegion("src", src, length, writable=False),
    ])
    _add_ring_bv_conds(st, hdr)
    st.path_conds.extend([
        _disjoint(hdr, bv64(_RING_SIZE), src, length),
        _disjoint(_RING_BUF, _RING_CAP, src, length),
    ])


def _inv_ring_push(e: SymState, st: SymState) -> z3.BoolRef:
    hdr, src, length = e.regs[0], e.regs[1], e.regs[2]
    avail = _RING_CAP - (_RING_TAIL - _RING_HEAD)
    n_exp = z3.If(z3.ULT(length, avail), length, avail)
    idx = st.regs[10]
    k = _K_RPUSH
    mask = _RING_CAP - bv64(1)
    return z3.And(
        st.regs[0] == hdr,
        st.regs[1] == src,
        st.regs[2] == length,
        st.regs[3] == _RING_BUF,
        st.regs[4] == _RING_CAP,
        st.regs[5] == _RING_HEAD,
        st.regs[6] == _RING_TAIL,
        st.regs[8] == n_exp,
        st.regs[9] == mask,
        z3.ULE(idx, n_exp),
        z3.Implies(
            z3.ULT(_K_RHDR, bv64(24)),
            load_le(st.mem, hdr + _K_RHDR, 1) == load_le(e.mem, hdr + _K_RHDR, 1),
        ),
        z3.Implies(z3.ULT(k, n_exp), load_le(st.mem, src + k, 1) == load_le(e.mem, src + k, 1)),
        z3.Implies(
            z3.ULT(k, idx),
            load_le(st.mem, _RING_BUF + ((_RING_TAIL + k) & mask), 1)
            == load_le(e.mem, src + k, 1),
        ),
    )


def _post_ring_push(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, src, length = e.regs[0], e.regs[1], e.regs[2]
    avail = _RING_CAP - (_RING_TAIL - _RING_HEAD)
    n_exp = z3.If(z3.ULT(length, avail), length, avail)
    k = _K_RPUSH
    mask = _RING_CAP - bv64(1)
    return z3.And(
        r.regs[0] == n_exp,
        load_le(r.mem, hdr + bv64(24), 8) == _RING_TAIL + n_exp,
        z3.Implies(
            z3.ULT(_K_RHDR, bv64(24)),
            load_le(r.mem, hdr + _K_RHDR, 1) == load_le(e.mem, hdr + _K_RHDR, 1),
        ),
        _ring_fields_valid(_RING_CAP, _RING_HEAD, _RING_TAIL + n_exp),
        z3.Implies(
            z3.ULT(k, n_exp),
            load_le(r.mem, _RING_BUF + ((_RING_TAIL + k) & mask), 1) == load_le(e.mem, src + k, 1),
        ),
    )


register_spec(ProofSpec(
    name="mako_ring_push",
    setup=_setup_ring_push,
    precond=lambda st: _ring_hdr_matches(
        st.mem, st.regs[0], _RING_BUF, _RING_CAP, _RING_HEAD, _RING_TAIL
    ),
    loops=(
        LoopInvariant(
            label=".Lring_push_loop",
            invariant=_inv_ring_push,
            variant=lambda e, st: st.regs[8] - st.regs[10],
            havoc_regs=(3, 4, 5, 6, 7, 8, 9, 10, 11, 12),
            havoc_mem=True,
        ),
    ),
    postcond=_post_ring_push,
))


# --- mako_ring_pop(r, dst, len) -> popped ---

_K_RPOP = z3.BitVec("k_ring_pop", 64)


def _setup_ring_pop(st: SymState) -> None:
    hdr, dst, length = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("ring", hdr, bv64(_RING_SIZE), writable=True),
        MemRegion("buf", _RING_BUF, _RING_CAP, writable=False),
        MemRegion("dst", dst, length, writable=True),
    ])
    _add_ring_bv_conds(st, hdr)
    st.path_conds.extend([
        _disjoint(hdr, bv64(_RING_SIZE), dst, length),
        _disjoint(_RING_BUF, _RING_CAP, dst, length),
    ])


def _inv_ring_pop(e: SymState, st: SymState) -> z3.BoolRef:
    hdr, dst, length = e.regs[0], e.regs[1], e.regs[2]
    used = _RING_TAIL - _RING_HEAD
    n_exp = z3.If(z3.ULT(length, used), length, used)
    idx = st.regs[10]
    k = _K_RPOP
    mask = _RING_CAP - bv64(1)
    b_k = load_le(e.mem, _RING_BUF + ((_RING_HEAD + k) & mask), 1)
    return z3.And(
        st.regs[0] == hdr,
        st.regs[1] == dst,
        st.regs[2] == length,
        st.regs[3] == _RING_BUF,
        st.regs[4] == _RING_CAP,
        st.regs[5] == _RING_HEAD,
        st.regs[6] == _RING_TAIL,
        st.regs[8] == n_exp,
        st.regs[9] == mask,
        z3.ULE(idx, n_exp),
        z3.Implies(
            z3.Or(
                z3.ULT(_K_RHDR, bv64(16)),
                z3.And(z3.UGE(_K_RHDR, bv64(24)), z3.ULT(_K_RHDR, bv64(32))),
            ),
            load_le(st.mem, hdr + _K_RHDR, 1) == load_le(e.mem, hdr + _K_RHDR, 1),
        ),
        z3.Implies(
            z3.ULT(k, n_exp),
            load_le(st.mem, _RING_BUF + ((_RING_HEAD + k) & mask), 1) == b_k,
        ),
        z3.Implies(z3.ULT(k, idx), load_le(st.mem, dst + k, 1) == b_k),
    )


def _post_ring_pop(e: SymState, r: SymState) -> z3.BoolRef:
    hdr, dst, length = e.regs[0], e.regs[1], e.regs[2]
    used = _RING_TAIL - _RING_HEAD
    n_exp = z3.If(z3.ULT(length, used), length, used)
    k = _K_RPOP
    mask = _RING_CAP - bv64(1)
    return z3.And(
        r.regs[0] == n_exp,
        load_le(r.mem, hdr + bv64(16), 8) == _RING_HEAD + n_exp,
        z3.Implies(
            z3.Or(
                z3.ULT(_K_RHDR, bv64(16)),
                z3.And(z3.UGE(_K_RHDR, bv64(24)), z3.ULT(_K_RHDR, bv64(32))),
            ),
            load_le(r.mem, hdr + _K_RHDR, 1) == load_le(e.mem, hdr + _K_RHDR, 1),
        ),
        _ring_fields_valid(_RING_CAP, _RING_HEAD + n_exp, _RING_TAIL),
        z3.Implies(
            z3.ULT(k, n_exp),
            load_le(r.mem, dst + k, 1) == load_le(e.mem, _RING_BUF + ((_RING_HEAD + k) & mask), 1),
        ),
    )


register_spec(ProofSpec(
    name="mako_ring_pop",
    setup=_setup_ring_pop,
    precond=lambda st: _ring_hdr_matches(
        st.mem, st.regs[0], _RING_BUF, _RING_CAP, _RING_HEAD, _RING_TAIL
    ),
    loops=(
        LoopInvariant(
            label=".Lring_pop_loop",
            invariant=_inv_ring_pop,
            variant=lambda e, st: st.regs[8] - st.regs[10],
            havoc_regs=(3, 4, 5, 6, 7, 8, 9, 10, 11, 12),
            havoc_mem=True,
        ),
    ),
    postcond=_post_ring_pop,
))
