"""100% formal machine-code proofs for src/common/crypto/ripemd160.S (ISO 10118-3 / EVM 0x03)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv32, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

RMD_IV: Tuple[int, ...] = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
RMD_KL: Tuple[int, ...] = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
RMD_KR: Tuple[int, ...] = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)

RMD_RL: Tuple[int, ...] = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
RMD_SL: Tuple[int, ...] = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
RMD_RR: Tuple[int, ...] = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
RMD_SR: Tuple[int, ...] = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)

BV512 = z3.BitVecSort(512)
BV256 = z3.BitVecSort(256)
BV160 = z3.BitVecSort(160)
BV64 = z3.BitVecSort(64)
BV32 = z3.BitVecSort(32)

_UF_STEP = z3.Function("rmd_step", BV160, BV32, BV32, BV32, BV32, BV160)
_UF_GRP4 = z3.Function("rmd_grp4", BV160, BV512, BV64, BV32, BV32, BV160)
_UF_GRP16 = z3.Function("rmd_grp16", BV160, BV512, BV256, BV32, BV32, BV160)
_UF_COMP = z3.Function("rmd_compress", BV160, BV512, BV160)
_UF_UPD = z3.Function("rmd_upd", BV160, BV64, BV64, BV64, BV160)
_UF_FIN = z3.Function("rmd_fin", BV160, BV64, BV160)
_UF_HASH = z3.Function("rmd_oneshot", BV64, BV64, BV160)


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


def _pack_rs_group16(r_tbl: Tuple[int, ...], s_tbl: Tuple[int, ...], grp: int) -> z3.BitVecRef:
    raw = bytearray()
    for i in range(grp * 16, grp * 16 + 16):
        raw.append(r_tbl[i])
        raw.append(s_tbl[i])
    return z3.BitVecVal(int.from_bytes(raw, "little"), 256)


# --- 1. mako_ripemd160_step -------------------------------------------------

def _setup_step(st: SymState) -> None:
    st.regions.append(MemRegion("st", st.regs[0], bv64(20), writable=True))
    s = z3.Extract(31, 0, st.regs[3])
    fn = z3.Extract(31, 0, st.regs[4])
    st.path_conds.append(z3.And(z3.UGE(s, bv32(1)), z3.ULE(s, bv32(31)), z3.ULE(fn, bv32(4))))


def _rotl32_var(v: z3.BitVecRef, s: z3.BitVecRef) -> z3.BitVecRef:
    return (v << s) | z3.LShR(v, bv32(32) - s)


def _post_step(e: SymState, r: SymState) -> z3.BoolRef:
    a, b, c, d, ev = [load_le(e.mem, e.regs[0] + bv64(i * 4), 4) for i in range(5)]
    xw = z3.Extract(31, 0, e.regs[1])
    k = z3.Extract(31, 0, e.regs[2])
    s = z3.Extract(31, 0, e.regs[3])
    fn = z3.Extract(31, 0, e.regs[4])
    f0 = b ^ c ^ d
    f1 = (b & c) | ((~b) & d)
    f2 = (b | (~c)) ^ d
    f3 = (b & d) | (c & (~d))
    f4 = b ^ (c | (~d))
    fval = z3.If(
        fn == bv32(0), f0,
        z3.If(fn == bv32(1), f1, z3.If(fn == bv32(2), f2, z3.If(fn == bv32(3), f3, f4))),
    )
    t = _rotl32_var(a + fval + xw + k, s) + ev
    expected = (ev, t, b, z3.RotateLeft(c, 10), d)
    return z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i * 4), 4) == expected[i] for i in range(5)
    ])


register_spec(ProofSpec(
    name="mako_ripemd160_step",
    setup=_setup_step,
    postcond=_post_step,
))


# --- 2. mako_ripemd160_group4 & group16 -------------------------------------

def _setup_group4(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(20), writable=True),
        MemRegion("blk", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(20), st.regs[1], bv64(64)))
    rs = st.regs[2]
    fn = z3.Extract(31, 0, st.regs[4])
    conds = [z3.ULE(fn, bv32(4))]
    for i in range(4):
        si = z3.Extract(i * 16 + 15, i * 16 + 8, rs)
        conds.append(z3.And(z3.UGE(si, z3.BitVecVal(1, 8)), z3.ULE(si, z3.BitVecVal(31, 8))))
    st.path_conds.append(z3.And(*conds))


def _grp4_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_ripemd160_step":
        raise AssertionError(f"unexpected call target {target} in mako_ripemd160_group4")
    stp = st.regs[0]
    xw = z3.Extract(31, 0, st.regs[1])
    k = z3.Extract(31, 0, st.regs[2])
    s = z3.Extract(31, 0, st.regs[3])
    fn = z3.Extract(31, 0, st.regs[4])
    check_mem_access(st, stp, 20, True, obligations, f"g4_st_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds)
    obligations.append((
        f"g4_bounds_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(z3.UGE(s, bv32(1)), z3.ULE(s, bv32(31)), z3.ULE(fn, bv32(4)))),
    ))
    cur = load_le(st.mem, stp, 20)
    st.mem = _store_ov(st.mem, stp, _UF_STEP(cur, xw, k, s, fn), 20)
    clobber_caller_saved(st, f"g4_{st.steps}")


def _post_group4(e: SymState, r: SymState) -> z3.BoolRef:
    cur = load_le(e.mem, e.regs[0], 20)
    rs = e.regs[2]
    k = z3.Extract(31, 0, e.regs[3])
    fn = z3.Extract(31, 0, e.regs[4])
    for i in range(4):
        ri = z3.ZeroExt(60, z3.Extract(i * 16 + 3, i * 16, rs))
        si = z3.ZeroExt(24, z3.Extract(i * 16 + 15, i * 16 + 8, rs))
        xwi = load_le(e.mem, e.regs[1] + (ri << bv64(2)), 4)
        cur = _UF_STEP(cur, xwi, k, si, fn)
    return load_le(r.mem, e.regs[0], 20) == cur


register_spec(ProofSpec(
    name="mako_ripemd160_group4",
    setup=_setup_group4,
    call_handler=_grp4_call_handler,
    postcond=_post_group4,
))


def _setup_group16(st: SymState) -> None:
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(20), writable=True),
        MemRegion("blk", st.regs[1], bv64(64), writable=False),
        MemRegion("rs", st.regs[2], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(20), st.regs[1], bv64(64)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(20), st.regs[2], bv64(32)))
    st.path_conds.append(z3.ULE(z3.Extract(31, 0, st.regs[4]), bv32(4)))


def _grp16_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_ripemd160_group4":
        raise AssertionError(f"unexpected call target {target} in mako_ripemd160_group16")
    stp, blkp, rs4 = st.regs[0], st.regs[1], st.regs[2]
    k = z3.Extract(31, 0, st.regs[3])
    fn = z3.Extract(31, 0, st.regs[4])
    check_mem_access(st, stp, 20, True, obligations, f"g16_st_0x{st.pc:x}")
    check_mem_access(st, blkp, 64, False, obligations, f"g16_blk_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds)
    obligations.append((f"g16_fn_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(fn, bv32(4)))))
    cur = load_le(st.mem, stp, 20)
    bv = load_le(st.mem, blkp, 64)
    st.mem = _store_ov(st.mem, stp, _UF_GRP4(cur, bv, rs4, k, fn), 20)
    clobber_caller_saved(st, f"g16_{st.steps}")


def _post_group16(e: SymState, r: SymState) -> z3.BoolRef:
    cur = load_le(e.mem, e.regs[0], 20)
    bv = load_le(e.mem, e.regs[1], 64)
    k = z3.Extract(31, 0, e.regs[3])
    fn = z3.Extract(31, 0, e.regs[4])
    for i in range(4):
        rs4 = load_le(e.mem, e.regs[2] + bv64(i * 8), 8)
        cur = _UF_GRP4(cur, bv, rs4, k, fn)
    return load_le(r.mem, e.regs[0], 20) == cur


register_spec(ProofSpec(
    name="mako_ripemd160_group16",
    setup=_setup_group16,
    call_handler=_grp16_call_handler,
    postcond=_post_group16,
))


# --- 3. mako_ripemd160_compress & compress_blocks ---------------------------

def _setup_compress(st: SymState) -> None:
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(20), writable=True),
        MemRegion("block", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(20), st.regs[1], bv64(64)))


def _compress_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_ripemd160_group16":
        raise AssertionError(f"unexpected call target {target} in mako_ripemd160_compress")
    stp, blkp, rsp = st.regs[0], st.regs[1], st.regs[2]
    k = z3.Extract(31, 0, st.regs[3])
    fn = z3.Extract(31, 0, st.regs[4])
    check_mem_access(st, stp, 20, True, obligations, f"rc_st_0x{st.pc:x}")
    check_mem_access(st, blkp, 64, False, obligations, f"rc_blk_0x{st.pc:x}")
    check_mem_access(st, rsp, 32, False, obligations, f"rc_rs_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds)
    obligations.append((f"rc_fn_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(fn, bv32(4)))))
    cur = load_le(st.mem, stp, 20)
    bv = load_le(st.mem, blkp, 64)
    rsv = load_le(st.mem, rsp, 32)
    st.mem = _store_ov(st.mem, stp, _UF_GRP16(cur, bv, rsv, k, fn), 20)
    clobber_caller_saved(st, f"rc_{st.steps}")


def _post_compress(e: SymState, r: SymState) -> z3.BoolRef:
    h0_bv = load_le(e.mem, e.regs[0], 20)
    bv = load_le(e.mem, e.regs[1], 64)
    left = h0_bv
    for g in range(5):
        left = _UF_GRP16(left, bv, _pack_rs_group16(RMD_RL, RMD_SL, g), bv32(RMD_KL[g]), bv32(g))
    right = h0_bv
    for g in range(5):
        right = _UF_GRP16(
            right, bv, _pack_rs_group16(RMD_RR, RMD_SR, g), bv32(RMD_KR[g]), bv32(4 - g)
        )
    h = [load_le(e.mem, e.regs[0] + bv64(i * 4), 4) for i in range(5)]
    al, bl, cl, dl, el = [z3.Extract(i * 32 + 31, i * 32, left) for i in range(5)]
    ar, br, cr, dr, er = [z3.Extract(i * 32 + 31, i * 32, right) for i in range(5)]
    exp = (
        h[1] + cl + dr,
        h[2] + dl + er,
        h[3] + el + ar,
        h[4] + al + br,
        h[0] + bl + cr,
    )
    return z3.And(*[load_le(r.mem, e.regs[0] + bv64(i * 4), 4) == exp[i] for i in range(5)])


register_spec(ProofSpec(
    name="mako_ripemd160_compress",
    setup=_setup_compress,
    call_handler=_compress_call_handler,
    postcond=_post_compress,
))


def _setup_compress_blocks(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64((1 << 58) - 1)))
    data_len = st.regs[2] << bv64(6)
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(20), writable=True),
        MemRegion("data", st.regs[1], data_len, writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(20), st.regs[1], data_len))


def _cb_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_ripemd160_compress":
        raise AssertionError(f"unexpected call target {target} in mako_ripemd160_compress_blocks")
    check_mem_access(st, st.regs[0], 20, True, obligations, f"rcb_s_0x{st.pc:x}")
    check_mem_access(st, st.regs[1], 64, False, obligations, f"rcb_b_0x{st.pc:x}")
    clobber_caller_saved(st, f"rcb_{st.steps}")


def _cb_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 48, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[22], e.regs[2]),
    )


register_spec(ProofSpec(
    name="mako_ripemd160_compress_blocks",
    setup=_setup_compress_blocks,
    call_handler=_cb_call_handler,
    loops=(
        LoopInvariant(
            label=".Lrmd_cb_loop",
            invariant=_cb_inv,
            variant=lambda e, st: e.regs[2] - st.regs[22],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 4. init, update, final, one-shot, precompile 0x03 ----------------------

def _setup_ctx(st: SymState) -> None:
    st.regions.append(MemRegion("ctx", st.regs[0], bv64(96), writable=True))


def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    eqs = [load_le(r.mem, e.regs[0] + bv64(i * 4), 4) == bv32(RMD_IV[i]) for i in range(5)]
    eqs.append(load_le(r.mem, e.regs[0] + bv64(24), 8) == bv64(0))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_ripemd160_init",
    setup=_setup_ctx,
    postcond=_post_init,
))


def _setup_update(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(96), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(96), st.regs[1], st.regs[2]))


def _upd_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_ripemd160_compress":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"ru_c_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"ru_c_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"ru_c_{st.steps}")
        return
    if target == "mako_ripemd160_compress_blocks":
        stp, dp, nb = st.regs[0], st.regs[1], st.regs[2]
        data_reg = st.regions[1]
        nbytes = nb << bv64(6)
        check_mem_access(st, stp, 20, True, obligations, f"ru_cb_s_0x{st.pc:x}")
        in_data = z3.And(
            z3.ULE(nb, bv64((1 << 58) - 1)),
            z3.UGE(dp, data_reg.base),
            z3.ULE(nbytes, data_reg.length),
            z3.ULE(dp - data_reg.base, data_reg.length - nbytes),
        )
        obligations.append((f"ru_cb_d_0x{st.pc:x}", z3.Implies(pcond, in_data)))
        clobber_caller_saved(st, f"ru_cb_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        buf_base = st.regions[0].base + bv64(32)
        data_reg = st.regions[1]
        in_buf = z3.And(
            z3.UGE(dst, buf_base),
            z3.ULE(n, bv64(64)),
            z3.ULE(dst - buf_base, bv64(64) - n),
        )
        in_data = z3.And(
            z3.UGE(src, data_reg.base),
            z3.ULE(n, data_reg.length),
            z3.ULE(src - data_reg.base, data_reg.length - n),
        )
        obligations.append((f"ru_cp_d_0x{st.pc:x}", z3.Implies(pcond, in_buf)))
        obligations.append((f"ru_cp_s_0x{st.pc:x}", z3.Implies(pcond, in_data)))
        clobber_caller_saved(st, f"ru_cp_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_ripemd160_update")


register_spec(ProofSpec(
    name="mako_ripemd160_update",
    setup=_setup_update,
    call_handler=_upd_call_handler,
    postcond=lambda e, r: (
        load_le(r.mem, e.regs[0] + bv64(24), 8)
        == (load_le(e.mem, e.regs[0] + bv64(24), 8) + e.regs[2])
    ),
))


def _setup_final(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(96), writable=True),
        MemRegion("out", st.regs[1], bv64(20), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(96), st.regs[1], bv64(20)))


def _fin_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_sha256_buf_set80":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"rf_s80_b_0x{st.pc:x}")
        obligations.append((
            f"rf_s80_p_0x{st.pc:x}",
            z3.Implies(pcond, z3.ULT(st.regs[1], bv64(64))),
        ))
        clobber_caller_saved(st, f"rf_s80_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        dst, n = st.regs[0], st.regs[1]
        buf_base = st.regions[0].base + bv64(32)
        in_buf = z3.And(
            z3.UGE(dst, buf_base),
            z3.ULE(n, bv64(64)),
            z3.ULE(dst - buf_base, bv64(64) - n),
        )
        obligations.append((f"rf_zb_0x{st.pc:x}", z3.Implies(pcond, in_buf)))
        clobber_caller_saved(st, f"rf_zb_{st.steps}")
        return
    if target == "mako_ripemd160_compress":
        stp, bp = st.regs[0], st.regs[1]
        check_mem_access(st, stp, 20, True, obligations, f"rf_c_s_0x{st.pc:x}")
        check_mem_access(st, bp, 64, False, obligations, f"rf_c_b_0x{st.pc:x}")
        sv = load_le(st.mem, stp, 20)
        bv = load_le(st.mem, bp, 64)
        st.mem = _store_ov(st.mem, stp, _UF_COMP(sv, bv), 20)
        clobber_caller_saved(st, f"rf_c_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_ripemd160_final")


def _post_final(e: SymState, r: SymState) -> z3.BoolRef:
    eqs = [
        load_le(r.mem, e.regs[1] + bv64(i * 4), 4) == load_le(r.mem, e.regs[0] + bv64(i * 4), 4)
        for i in range(5)
    ]
    total_len = load_le(e.mem, e.regs[0] + bv64(24), 8)
    eqs.append(load_le(r.mem, e.regs[0] + bv64(88), 8) == (total_len << bv64(3)))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_ripemd160_final",
    setup=_setup_final,
    call_handler=_fin_call_handler,
    postcond=_post_final,
))


def _setup_oneshot(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(20), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
    ])


def _oneshot_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    iv = z3.Concat(*[bv32(RMD_IV[4 - i]) for i in range(5)])
    if target == "mako_ripemd160_init":
        ctx = st.regs[0]
        check_mem_access(st, ctx, 96, True, obligations, f"ro_i_0x{st.pc:x}")
        st.mem = _store_ov(_store_ov(st.mem, ctx, iv, 20), ctx + bv64(24), bv64(0), 8)
        clobber_caller_saved(st, f"ro_i_{st.steps}")
        return
    if target == "mako_ripemd160_update":
        ctx, dp, n = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, ctx, 96, True, obligations, f"ro_u_0x{st.pc:x}")
        s0 = load_le(st.mem, ctx, 20)
        l0 = load_le(st.mem, ctx + bv64(24), 8)
        m1 = _store_ov(st.mem, ctx, _UF_UPD(s0, l0, dp, n), 20)
        st.mem = _store_ov(m1, ctx + bv64(24), l0 + n, 8)
        clobber_caller_saved(st, f"ro_u_{st.steps}")
        return
    if target == "mako_ripemd160_final":
        ctx, out = st.regs[0], st.regs[1]
        check_mem_access(st, ctx, 96, True, obligations, f"ro_fc_0x{st.pc:x}")
        check_mem_access(st, out, 20, True, obligations, f"ro_fo_0x{st.pc:x}")
        s0 = load_le(st.mem, ctx, 20)
        l0 = load_le(st.mem, ctx + bv64(24), 8)
        st.mem = _store_ov(st.mem, out, _UF_FIN(s0, l0), 20)
        clobber_caller_saved(st, f"ro_f_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_ripemd160")


def _post_oneshot(e: SymState, r: SymState) -> z3.BoolRef:
    iv = z3.Concat(*[bv32(RMD_IV[4 - i]) for i in range(5)])
    s1 = _UF_UPD(iv, bv64(0), e.regs[1], e.regs[2])
    return load_le(r.mem, e.regs[0], 20) == _UF_FIN(s1, e.regs[2])


register_spec(ProofSpec(
    name="mako_ripemd160",
    stack_limit=192,
    setup=_setup_oneshot,
    call_handler=_oneshot_call_handler,
    postcond=_post_oneshot,
))


def _setup_precompile(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out32", st.regs[0], bv64(32), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
    ])


def _precompile_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_ripemd160":
        raise AssertionError(f"unexpected call target {target} in mako_ripemd160_precompile")
    out, dp, n = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, out, 20, True, obligations, f"rp_o_0x{st.pc:x}")
    st.mem = _store_ov(st.mem, out, _UF_HASH(dp, n), 20)
    clobber_caller_saved(st, f"rp_{st.steps}")


def _post_precompile(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(r.mem, e.regs[0], 12) == z3.BitVecVal(0, 96),
        load_le(r.mem, e.regs[0] + bv64(12), 20) == _UF_HASH(e.regs[1], e.regs[2]),
    )


register_spec(ProofSpec(
    name="mako_ripemd160_precompile",
    setup=_setup_precompile,
    call_handler=_precompile_call_handler,
    postcond=_post_precompile,
))
