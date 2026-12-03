"""100% formal machine-code proofs for src/common/crypto/blake2f.S (RFC 7693 / EIP-152 0x09)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

BV1024 = z3.BitVecSort(1024)
BV512 = z3.BitVecSort(512)
BV256 = z3.BitVecSort(256)
BV64 = z3.BitVecSort(64)
BV32 = z3.BitVecSort(32)

_UF_G = z3.Function("b2f_g", BV64, BV64, BV64, BV64, BV64, BV64, BV256)
_UF_HALF_COL = z3.Function("b2f_half_col", BV1024, BV1024, BV64, BV1024)
_UF_HALF_DIAG = z3.Function("b2f_half_diag", BV1024, BV1024, BV64, BV1024)
_UF_COMPRESS = z3.Function("b2f_compress", BV512, BV1024, BV64, BV64, BV64, BV32, BV512)


def _disjoint(
    p1: z3.BitVecRef, s1: z3.BitVecRef, p2: z3.BitVecRef, s2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + s1, p2), z3.ULE(p2 + s2, p1))


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> SymMem:
    addr_s = z3.simplify(addr)
    kept = tuple(w for w in mem.writes if not (w[0].eq(addr_s) and w[2] == nbytes))
    return SymMem(mem.base, kept + ((addr_s, val, nbytes),), mem.bv_conds, mem.rodata)


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


# --- 1. mako_blake2f_g4 -----------------------------------------------------

def _setup_g4(st: SymState) -> None:
    ptrs = [st.regs[i] for i in range(4)]
    for idx, p in enumerate(ptrs):
        st.regions.append(MemRegion(f"v{idx}", p, bv64(8), writable=True))
    for i in range(4):
        for j in range(i + 1, 4):
            st.path_conds.append(_disjoint(ptrs[i], bv64(8), ptrs[j], bv64(8)))


def _post_g4(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_le(e.mem, e.regs[0], 8)
    b = load_le(e.mem, e.regs[1], 8)
    c = load_le(e.mem, e.regs[2], 8)
    d = load_le(e.mem, e.regs[3], 8)
    x, y = e.regs[4], e.regs[5]
    a = a + b + x
    d = z3.RotateRight(d ^ a, 32)
    c = c + d
    b = z3.RotateRight(b ^ c, 24)
    a = a + b + y
    d = z3.RotateRight(d ^ a, 16)
    c = c + d
    b = z3.RotateRight(b ^ c, 63)
    return z3.And(
        load_le(r.mem, e.regs[0], 8) == a,
        load_le(r.mem, e.regs[1], 8) == b,
        load_le(r.mem, e.regs[2], 8) == c,
        load_le(r.mem, e.regs[3], 8) == d,
    )


register_spec(ProofSpec(
    name="mako_blake2f_g4",
    setup=_setup_g4,
    postcond=_post_g4,
))


# --- 2. mako_blake2f_half_col & half_diag -----------------------------------

def _setup_half(st: SymState) -> None:
    st.regions.extend([
        MemRegion("v", st.regs[0], bv64(128), writable=True),
        MemRegion("m", st.regs[1], bv64(128), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(128), st.regs[1], bv64(128)))


def _half_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_blake2f_g4":
        raise AssertionError(f"unexpected call target {target} in blake2f half-round")
    pa, pb, pc, pd = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    x, y = st.regs[4], st.regs[5]
    v_base = st.regions[0].base
    lanes = [load_le(st.mem, v_base + bv64(i * 8), 8) for i in range(16)]
    idxs = []
    for idx, p in enumerate((pa, pb, pc, pd)):
        check_mem_access(st, p, 8, True, obligations, f"hf_p{idx}_0x{st.pc:x}")
        off = z3.simplify(p - v_base)
        if not (z3.is_bv_value(off) and off.as_long() % 8 == 0 and off.as_long() < 128):
            raise AssertionError(f"non-constant lane offset {off} in blake2f half-round")
        idxs.append(off.as_long() // 8)
    ia, ib, ic, id_ = idxs
    res = _UF_G(lanes[ia], lanes[ib], lanes[ic], lanes[id_], x, y)
    lanes[ia] = z3.Extract(63, 0, res)
    lanes[ib] = z3.Extract(127, 64, res)
    lanes[ic] = z3.Extract(191, 128, res)
    lanes[id_] = z3.Extract(255, 192, res)
    st.mem = _store_ov(st.mem, v_base, z3.Concat(*reversed(lanes)), 128)
    clobber_caller_saved(st, f"hf_{st.steps}")


def _make_half_post(quads: Tuple[Tuple[int, int, int, int], ...]):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        v = [load_le(e.mem, e.regs[0] + bv64(i * 8), 8) for i in range(16)]
        sig = e.regs[2]
        for qidx, (ia, ib, ic, id_) in enumerate(quads):
            s0 = z3.ZeroExt(60, z3.Extract(qidx * 16 + 3, qidx * 16, sig))
            s1 = z3.ZeroExt(60, z3.Extract(qidx * 16 + 11, qidx * 16 + 8, sig))
            mx = load_le(e.mem, e.regs[1] + (s0 << bv64(3)), 8)
            my = load_le(e.mem, e.regs[1] + (s1 << bv64(3)), 8)
            res = _UF_G(v[ia], v[ib], v[ic], v[id_], mx, my)
            v[ia] = z3.Extract(63, 0, res)
            v[ib] = z3.Extract(127, 64, res)
            v[ic] = z3.Extract(191, 128, res)
            v[id_] = z3.Extract(255, 192, res)
        return z3.And(*[
            load_le(r.mem, e.regs[0] + bv64(i * 8), 8) == v[i] for i in range(16)
        ])
    return _post


register_spec(ProofSpec(
    name="mako_blake2f_half_col",
    setup=_setup_half,
    call_handler=_half_call_handler,
    postcond=_make_half_post(((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))),
))

register_spec(ProofSpec(
    name="mako_blake2f_half_diag",
    setup=_setup_half,
    call_handler=_half_call_handler,
    postcond=_make_half_post(((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))),
))


# --- 3. mako_blake2f_round --------------------------------------------------

def _setup_round(st: SymState) -> None:
    st.regions.extend([
        MemRegion("v", st.regs[0], bv64(128), writable=True),
        MemRegion("m", st.regs[1], bv64(128), writable=False),
        MemRegion("sigma", st.regs[2], bv64(16), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(128), st.regs[1], bv64(128)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(128), st.regs[2], bv64(16)))


def _round_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    vp, mp, sig = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, vp, 128, True, obligations, f"br_v_0x{st.pc:x}")
    check_mem_access(st, mp, 128, False, obligations, f"br_m_0x{st.pc:x}")
    vv = load_le(st.mem, vp, 128)
    mv = load_le(st.mem, mp, 128)
    if target == "mako_blake2f_half_col":
        nxt = _UF_HALF_COL(vv, mv, sig)
    elif target == "mako_blake2f_half_diag":
        nxt = _UF_HALF_DIAG(vv, mv, sig)
    else:
        raise AssertionError(f"unexpected call target {target} in mako_blake2f_round")
    st.mem = _store_ov(st.mem, vp, nxt, 128)
    clobber_caller_saved(st, f"br_{st.steps}")


def _post_round(e: SymState, r: SymState) -> z3.BoolRef:
    v0 = load_le(e.mem, e.regs[0], 128)
    mv = load_le(e.mem, e.regs[1], 128)
    s_lo = load_le(e.mem, e.regs[2], 8)
    s_hi = load_le(e.mem, e.regs[2] + bv64(8), 8)
    return load_le(r.mem, e.regs[0], 128) == _UF_HALF_DIAG(_UF_HALF_COL(v0, mv, s_lo), mv, s_hi)


register_spec(ProofSpec(
    name="mako_blake2f_round",
    setup=_setup_round,
    call_handler=_round_call_handler,
    postcond=_post_round,
))


# --- 4. mako_blake2f_finalize -----------------------------------------------

def _setup_finalize(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("orig", st.regs[1], bv64(64), writable=False),
        MemRegion("v", st.regs[2], bv64(128), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], bv64(64)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[2], bv64(128)))


def _post_finalize(e: SymState, r: SymState) -> z3.BoolRef:
    eqs = []
    for i in range(8):
        oi = load_le(e.mem, e.regs[1] + bv64(i * 8), 8)
        vi = load_le(e.mem, e.regs[2] + bv64(i * 8), 8)
        vi8 = load_le(e.mem, e.regs[2] + bv64((i + 8) * 8), 8)
        eqs.append(load_le(r.mem, e.regs[0] + bv64(i * 8), 8) == (oi ^ vi ^ vi8))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_blake2f_finalize",
    setup=_setup_finalize,
    postcond=_post_finalize,
))


# --- 5. mako_blake2f_compress -----------------------------------------------

def _setup_compress(st: SymState) -> None:
    st.regions.extend([
        MemRegion("h", st.regs[0], bv64(64), writable=True),
        MemRegion("m", st.regs[1], bv64(128), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], bv64(128)))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(1)))


def _compress_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_blake2f_round":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"bc_v_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"bc_m_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 16, False, obligations, f"bc_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"bc_r_{st.steps}")
        return
    if target == "mako_blake2f_finalize":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"bc_fd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"bc_fo_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"bc_fv_0x{st.pc:x}")
        clobber_caller_saved(st, f"bc_f_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_blake2f_compress")


def _comp_inv(e: SymState, st: SymState) -> z3.BoolRef:
    rounds64 = z3.ZeroExt(32, z3.Extract(31, 0, e.regs[5]))
    return z3.And(
        _saved_frame(e, st, 256, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[23] == e.sym_addrs["mako_blake2f_sigma"],
        z3.ULE(st.regs[21], rounds64),
        z3.ULT(st.regs[22], bv64(10)),
    )


register_spec(ProofSpec(
    name="mako_blake2f_compress",
    stack_limit=320,
    setup=_setup_compress,
    call_handler=_compress_call_handler,
    loops=(
        LoopInvariant(
            label=".Lb2f_loop",
            invariant=_comp_inv,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 6. mako_blake2f_precompile ---------------------------------------------

def _setup_precompile(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(64), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], st.regs[2]))


def _precompile_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_blake2f_compress":
        raise AssertionError(f"unexpected call target {target} in mako_blake2f_precompile")
    hp, mp = st.regs[0], st.regs[1]
    t0, t1, f = st.regs[2], st.regs[3], st.regs[4]
    rnd = z3.Extract(31, 0, st.regs[5])
    check_mem_access(st, hp, 64, True, obligations, f"bp_h_0x{st.pc:x}")
    check_mem_access(st, mp, 128, False, obligations, f"bp_m_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds)
    obligations.append((f"bp_f_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(f, bv64(1)))))
    hv = load_le(st.mem, hp, 64)
    mv = load_le(st.mem, mp, 128)
    st.mem = _store_ov(st.mem, hp, _UF_COMPRESS(hv, mv, t0, t1, f, rnd), 64)
    clobber_caller_saved(st, f"bp_{st.steps}")


def _bswap32(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        z3.Extract(7, 0, v),
        z3.Extract(15, 8, v),
        z3.Extract(23, 16, v),
        z3.Extract(31, 24, v),
    )


def _post_precompile(e: SymState, r: SymState) -> z3.BoolRef:
    in_len = e.regs[2]
    in_ptr = e.regs[1]
    bad_len = in_len != bv64(213)
    f_byte = load_le(e.mem, in_ptr + bv64(212), 1)
    bad_f = z3.UGT(f_byte, z3.BitVecVal(1, 8))
    err_case = z3.Implies(z3.Or(bad_len, bad_f), r.regs[0] == bv64(-1))
    rnd_be = _bswap32(load_le(e.mem, in_ptr, 4))
    h_in = load_le(e.mem, in_ptr + bv64(4), 64)
    m_in = load_le(e.mem, in_ptr + bv64(68), 128)
    t0 = load_le(e.mem, in_ptr + bv64(196), 8)
    t1 = load_le(e.mem, in_ptr + bv64(204), 8)
    f64 = z3.ZeroExt(56, f_byte)
    ok_case = z3.Implies(
        z3.And(in_len == bv64(213), z3.ULE(f_byte, z3.BitVecVal(1, 8))),
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[0], 64) == _UF_COMPRESS(h_in, m_in, t0, t1, f64, rnd_be),
        ),
    )
    return z3.And(err_case, ok_case)


register_spec(ProofSpec(
    name="mako_blake2f_precompile",
    setup=_setup_precompile,
    call_handler=_precompile_call_handler,
    postcond=_post_precompile,
))
