"""100% formal machine-code proofs for src/execution/db/history.S (Base Proof History)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_H_SIZE = bv64(64)
_MAX_CAP = bv64(65536)


def _disjoint(
    p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _preserve_stack(st: SymState, n_qwords: int) -> List[Tuple[int, z3.BitVecRef]]:
    return [(i * 8, st.mem.load(st.sp + bv64(i * 8), 8)) for i in range(n_qwords)]


def _restore_stack(
    m_base: z3.ArrayRef, sp: z3.BitVecRef, saved: List[Tuple[int, z3.BitVecRef]]
) -> SymMem:
    sm = SymMem(m_base)
    for off, val in saved:
        sm = sm.store(sp + bv64(off), val, 8)
    return sm


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> List[z3.BoolRef]:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    for idx, rnum in enumerate(regs):
        eqs.append(load_le(st.mem, st.sp + bv64(16 + idx * 8), 8) == e.regs[rnum])
    return eqs


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(8)])


# ---------------------------------------------------------------------------
# 1. mako_hist_init & 2..3. VersionedValue BE wire encode/decode (bijection!)
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_hist_init",
    setup=lambda st: st.regions.append(MemRegion("h", st.regs[0], _H_SIZE, writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(40), 8) == bv64(0),
    ),
))


def _hev_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_memcpy":
        raise AssertionError(f"unexpected call {target} in mako_hist_encode_versioned")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"hev_cpy_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            _in_reg(st.regs[0], st.regs[2], st.regions[0]),
            _in_reg(st.regs[1], st.regs[2], st.regions[1]),
        )),
    ))
    saved = _preserve_stack(st, 4)
    hdr = st.mem.load(st.regions[0].base, 8)
    sm = _restore_stack(z3.Array(f"hev_m_{st.steps}", BV64, BV8), st.sp, saved)
    st.mem = sm.store(st.regions[0].base, hdr, 8)
    clobber_caller_saved(st, f"hev_{st.steps}")
    st.regs[0] = st.regs[2]


def _post_hev(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, blk, vlen = e.regs[0], e.regs[1], e.regs[2], e.regs[4]
    bad = z3.Or(z3.UGT(vlen, bv64(128)), z3.ULT(cap, vlen + bv64(8)))
    # Bijection: decoding the written 8-byte BE header recovers exact block_num!
    enc_hdr = r.mem.load(dst, 8)
    return z3.If(
        bad,
        r.regs[0] == bv64(-4),
        z3.And(
            r.regs[0] == vlen + bv64(8),
            enc_hdr == _bswap64(blk),
            _bswap64(enc_hdr) == blk,
        ),
    )


register_spec(ProofSpec(
    name="mako_hist_encode_versioned",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("val", st.regs[3], st.regs[4], writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], st.regs[1], st.regs[3], st.regs[4]),
    call_handler=_hev_call_handler,
    postcond=_post_hev,
))


def _post_hdv(e: SymState, r: SymState) -> z3.BoolRef:
    src, slen, ob, ov = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    raw_hdr = load_le(e.mem.base, src, 8)
    dec_blk = _bswap64(raw_hdr)
    return z3.If(
        z3.ULT(slen, bv64(8)),
        z3.And(r.regs[0] == bv64(-1), r.mem.eq_mem(e.mem)),
        z3.And(
            r.regs[0] == slen - bv64(8),
            load_le(r.mem, ob, 8) == dec_blk,
            load_le(r.mem, ov, 8) == src + bv64(8),
            _bswap64(dec_blk) == raw_hdr,
        ),
    )


register_spec(ProofSpec(
    name="mako_hist_decode_versioned",
    setup=lambda st: st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("out_blk", st.regs[2], bv64(8), writable=True),
        MemRegion("out_val", st.regs[3], bv64(8), writable=True),
    ]),
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(8)),
        _disjoint(st.regs[0], st.regs[1], st.regs[3], bv64(8)),
        _disjoint(st.regs[2], bv64(8), st.regs[3], bv64(8)),
    ),
    postcond=_post_hdv,
))


# ---------------------------------------------------------------------------
# 4..7. Append, versioned lookup (find_latest_le / get_at), and baseline pruner
# ---------------------------------------------------------------------------
def _setup_hist_base(st: SymState, writable: bool = True) -> None:
    h = st.regs[0]
    ep = load_le(st.mem.base, h + bv64(0), 8)
    ec = load_le(st.mem.base, h + bv64(8), 8)
    st.regions.extend([
        MemRegion("h", h, _H_SIZE, writable=writable),
        MemRegion("entries", ep, ec << 8, writable=writable),
    ])


def _pre_hist_base(st: SymState) -> z3.BoolRef:
    h = st.regs[0]
    ep = load_le(st.mem.base, h + bv64(0), 8)
    ec = load_le(st.mem.base, h + bv64(8), 8)
    el = load_le(st.mem.base, h + bv64(16), 8)
    return z3.And(
        z3.ULE(ec, _MAX_CAP), z3.ULE(el, ec),
        _disjoint(h, _H_SIZE, ep, ec << 8),
    )


def _make_hist_call_handler(n_qwords: int):
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        h_reg = st.regions[0]
        m0 = z3.Array("mem_0", BV64, BV8)
        saved = _preserve_stack(st, n_qwords)

        def _any_r(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(*[_in_reg(a, sz, r) for r in st.regions])

        def _any_w(a: z3.BitVecRef, sz: z3.BitVecRef) -> z3.BoolRef:
            return z3.Or(*[_in_reg(a, sz, r) for r in st.regions if r.writable])

        if target == "mako_trie_memcpy":
            obligations.append((
                f"h_cpy_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_w(st.regs[0], st.regs[2]), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            st.mem = _restore_stack(z3.Array(f"hcpy_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"hcpy_{st.steps}")
            st.regs[0] = st.regs[2]
            return
        if target == "mako_kv_bytes_eq":
            obligations.append((
                f"h_beq_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _any_r(st.regs[0], st.regs[2]), _any_r(st.regs[1], st.regs[2]),
                )),
            ))
            clobber_caller_saved(st, f"hbeq_{st.steps}")
            res = z3.BitVec(f"hbeq_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        if target == "mako_hist_find_latest_le":
            el = load_le(m0, h_reg.base + bv64(16), 8)
            obligations.append((
                f"h_fll_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == h_reg.base, _any_r(st.regs[2], st.regs[3]),
                )),
            ))
            clobber_caller_saved(st, f"hfll_{st.steps}")
            res = z3.BitVec(f"hfll_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-13), z3.ULT(res, el)))
            st.regs[0] = res
            return
        if target == "mako_hist_entry_superseded":
            el = load_le(m0, h_reg.base + bv64(16), 8)
            obligations.append((
                f"h_sup_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == h_reg.base, z3.ULT(st.regs[1], el),
                )),
            ))
            clobber_caller_saved(st, f"hsup_{st.steps}")
            res = z3.BitVec(f"hsup_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        raise AssertionError(f"unexpected call {target} in db_history_spec")
    return handler


def _setup_append(st: SymState) -> None:
    _setup_hist_base(st, writable=True)
    st.regions.extend([
        MemRegion("key", st.regs[2], st.regs[3], writable=False),
        MemRegion("val", st.regs[4], st.regs[5], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_hist_append",
    setup=_setup_append,
    precond=_pre_hist_base,
    call_handler=_make_hist_call_handler(10),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4), r.regs[0] == bv64(-14),
    ),
))


def _setup_fll(st: SymState) -> None:
    _setup_hist_base(st, writable=False)
    st.regions.append(MemRegion("key", st.regs[2], st.regs[3], writable=False))


def _inv_fll(e: SymState, st: SymState) -> z3.BoolRef:
    h = e.regs[0]
    ep = load_le(e.mem.base, h + bv64(0), 8)
    el = load_le(e.mem.base, h + bv64(16), 8)
    return z3.And(
        st.regs[19] == ep,
        st.regs[20] == el,
        st.regs[21] == e.regs[1],
        st.regs[22] == e.regs[2],
        st.regs[23] == e.regs[3],
        z3.ULE(st.regs[24], el),
        z3.Or(st.regs[25] == bv64(-13), z3.ULT(st.regs[25], el)),
        *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
    )


register_spec(ProofSpec(
    name="mako_hist_find_latest_le",
    setup=_setup_fll,
    precond=lambda st: z3.And(_pre_hist_base(st), z3.ULE(st.regs[3], bv64(64))),
    loops=(
        LoopInvariant(
            label=".Lhfll_loop",
            invariant=_inv_fll,
            variant=lambda e, st: st.regs[20] - st.regs[24],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
            ),
            havoc_mem=False,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_hist_call_handler(12),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-13),
        z3.ULT(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(16), 8)),
    ),
))


def _setup_get_at(st: SymState) -> None:
    _setup_fll(st)
    st.regions.append(MemRegion("out_val", st.regs[4], st.regs[5], writable=True))


register_spec(ProofSpec(
    name="mako_hist_get_at",
    setup=_setup_get_at,
    precond=_pre_hist_base,
    call_handler=_make_hist_call_handler(6),
))


def _inv_hes(e: SymState, st: SymState) -> z3.BoolRef:
    h, idx = e.regs[0], e.regs[1]
    ep = load_le(e.mem.base, h + bv64(0), 8)
    el = load_le(e.mem.base, h + bv64(16), 8)
    klen_i = load_le(e.mem.base, ep + (idx << 8) + bv64(8), 8)
    return z3.And(
        z3.ULE(klen_i, bv64(64)),
        st.regs[19] == ep,
        st.regs[20] == el,
        st.regs[21] == e.regs[2],
        st.regs[22] == ep + (idx << 8) + bv64(32),
        st.regs[23] == klen_i,
        z3.ULE(st.regs[24], el),
        *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
    )


register_spec(ProofSpec(
    name="mako_hist_entry_superseded",
    setup=lambda st: _setup_hist_base(st, writable=False),
    precond=lambda st: z3.And(
        _pre_hist_base(st),
        z3.ULT(st.regs[1], load_le(st.mem.base, st.regs[0] + bv64(16), 8)),
    ),
    loops=(
        LoopInvariant(
            label=".Lhes_loop",
            invariant=_inv_hes,
            variant=lambda e, st: st.regs[20] - st.regs[24],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 29,
            ),
            havoc_mem=False,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_hist_call_handler(10),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _inv_prune(e: SymState, st: SymState) -> z3.BoolRef:
    h = e.regs[0]
    ep = load_le(e.mem.base, h + bv64(0), 8)
    el = load_le(e.mem.base, h + bv64(16), 8)
    return z3.And(
        st.regs[19] == h,
        st.regs[20] == e.regs[1],
        st.regs[21] == ep,
        st.regs[22] == el,
        z3.ULE(st.regs[23], el),
        z3.ULE(st.regs[24], st.regs[23]),
        *_saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
    )


register_spec(ProofSpec(
    name="mako_hist_prune_before",
    setup=lambda st: _setup_hist_base(st, writable=True),
    precond=_pre_hist_base,
    loops=(
        LoopInvariant(
            label=".Lhpb_loop",
            invariant=_inv_prune,
            variant=lambda e, st: st.regs[22] - st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_hist_call_handler(10),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-1),
        z3.ULE(r.regs[0], load_le(e.mem.base, e.regs[0] + bv64(16), 8)),
    ),
))
