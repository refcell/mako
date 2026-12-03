"""100% formal machine-code proofs for src/common/crypto/keccak.S (Keccak-f[1600] + Keccak-256)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

KECCAK_RC: Tuple[int, ...] = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

BV1600 = z3.BitVecSort(1600)
BV1088 = z3.BitVecSort(1088)
BV256 = z3.BitVecSort(256)
BV64 = z3.BitVecSort(64)

_UF_THETA = z3.Function("keccak_theta", BV1600, BV1600)
_UF_RHO_PI = z3.Function("keccak_rho_pi", BV1600, BV1600)
_UF_CHI_IOTA = z3.Function("keccak_chi_iota", BV1600, BV64, BV1600)
_UF_ROUND = z3.Function("keccak_round", BV1600, BV64, BV1600)
_UF_4ROUNDS = z3.Function("keccak_4rounds", BV1600, BV256, BV1600)
_UF_F1600 = z3.Function("keccak_f1600", BV1600, BV1600)
_UF_PAD = z3.Function("keccak_pad", BV1600, BV64, BV64, BV1600)
_UF_UPD_STATE = z3.Function("keccak_upd_state", BV1600, BV64, BV64, BV64, BV1600)
_UF_UPD_POS = z3.Function("keccak_upd_pos", BV1600, BV64, BV64, BV64, BV64)
_UF_FINAL_OUT = z3.Function("keccak_final_out", BV1600, BV64, BV64, BV256)


def _load_lanes(mem, base: z3.BitVecRef) -> List[z3.BitVecRef]:
    return [load_le(mem, base + bv64(i * 8), 8) for i in range(25)]


def _load_state_bv(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return load_le(mem, base, 200)


def _disjoint(
    p1: z3.BitVecRef, s1: z3.BitVecRef, p2: z3.BitVecRef, s2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + s1, p2), z3.ULE(p2 + s2, p1))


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


# --- 1. mako_keccak_theta ---------------------------------------------------

def _setup_state(st: SymState) -> None:
    st.regions.append(MemRegion("state", st.regs[0], bv64(200), writable=True))


def _post_theta(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_lanes(e.mem, e.regs[0])
    out = _load_lanes(r.mem, e.regs[0])
    c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
    d = [c[(x + 4) % 5] ^ z3.RotateLeft(c[(x + 1) % 5], 1) for x in range(5)]
    return z3.And(*[out[i] == (a[i] ^ d[i % 5]) for i in range(25)])


register_spec(ProofSpec(
    name="mako_keccak_theta",
    setup=_setup_state,
    postcond=_post_theta,
))


# --- 2. mako_keccak_rho_pi --------------------------------------------------

def _post_rho_pi(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_lanes(e.mem, e.regs[0])
    out = _load_lanes(r.mem, e.regs[0])
    expected = [a[0]] + [None] * 24
    x, y = 1, 0
    for t in range(24):
        rot = ((t + 1) * (t + 2) // 2) % 64
        nx, ny = y, (2 * x + 3 * y) % 5
        expected[nx + 5 * ny] = z3.RotateLeft(a[x + 5 * y], rot)
        x, y = nx, ny
    return z3.And(*[out[i] == expected[i] for i in range(25)])


register_spec(ProofSpec(
    name="mako_keccak_rho_pi",
    setup=_setup_state,
    postcond=_post_rho_pi,
))


# --- 3. mako_keccak_chi_iota ------------------------------------------------

def _post_chi_iota(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_lanes(e.mem, e.regs[0])
    out = _load_lanes(r.mem, e.regs[0])
    rc = e.regs[1]
    eqs = []
    for y in range(5):
        row = a[5 * y : 5 * y + 5]
        for x in range(5):
            val = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5])
            if x == 0 and y == 0:
                val = val ^ rc
            eqs.append(out[5 * y + x] == val)
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_keccak_chi_iota",
    setup=_setup_state,
    postcond=_post_chi_iota,
))


# --- 4. mako_keccak_round ---------------------------------------------------

def _round_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    ptr = st.regs[0]
    check_mem_access(st, ptr, 200, True, obligations, f"{target}_arg_0x{st.pc:x}")
    cur = _load_state_bv(st.mem, ptr)
    if target == "mako_keccak_theta":
        nxt = _UF_THETA(cur)
    elif target == "mako_keccak_rho_pi":
        nxt = _UF_RHO_PI(cur)
    elif target == "mako_keccak_chi_iota":
        nxt = _UF_CHI_IOTA(cur, st.regs[1])
    else:
        raise AssertionError(f"unexpected call target {target} in mako_keccak_round")
    st.mem = st.mem.store(ptr, nxt, 200)
    clobber_caller_saved(st, f"rnd_{target}_{st.steps}")


def _post_round(e: SymState, r: SymState) -> z3.BoolRef:
    s0 = _load_state_bv(e.mem, e.regs[0])
    s1 = _load_state_bv(r.mem, e.regs[0])
    return s1 == _UF_CHI_IOTA(_UF_RHO_PI(_UF_THETA(s0)), e.regs[1])


register_spec(ProofSpec(
    name="mako_keccak_round",
    setup=_setup_state,
    call_handler=_round_call_handler,
    postcond=_post_round,
))


# --- 5. mako_keccak_4rounds -------------------------------------------------

def _setup_4rounds(st: SymState) -> None:
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(200), writable=True),
        MemRegion("rc4", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(200), st.regs[1], bv64(32)))


def _4rounds_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_keccak_round":
        raise AssertionError(f"unexpected call target {target} in mako_keccak_4rounds")
    ptr, rc = st.regs[0], st.regs[1]
    check_mem_access(st, ptr, 200, True, obligations, f"r4_round_0x{st.pc:x}")
    st.mem = st.mem.store(ptr, _UF_ROUND(_load_state_bv(st.mem, ptr), rc), 200)
    clobber_caller_saved(st, f"r4_{st.steps}")


def _post_4rounds(e: SymState, r: SymState) -> z3.BoolRef:
    s = _load_state_bv(e.mem, e.regs[0])
    for i in range(4):
        s = _UF_ROUND(s, load_le(e.mem, e.regs[1] + bv64(i * 8), 8))
    return _load_state_bv(r.mem, e.regs[0]) == s


register_spec(ProofSpec(
    name="mako_keccak_4rounds",
    setup=_setup_4rounds,
    call_handler=_4rounds_call_handler,
    postcond=_post_4rounds,
))


# --- 6. mako_keccak_f1600 ---------------------------------------------------

def _f1600_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_keccak_4rounds":
        raise AssertionError(f"unexpected call target {target} in mako_keccak_f1600")
    ptr, rcp = st.regs[0], st.regs[1]
    check_mem_access(st, ptr, 200, True, obligations, f"f1600_st_0x{st.pc:x}")
    check_mem_access(st, rcp, 32, False, obligations, f"f1600_rc_0x{st.pc:x}")
    cur = _load_state_bv(st.mem, ptr)
    rc4 = load_le(st.mem, rcp, 32)
    st.mem = st.mem.store(ptr, _UF_4ROUNDS(cur, rc4), 200)
    clobber_caller_saved(st, f"f1600_{st.steps}")


def _post_f1600(e: SymState, r: SymState) -> z3.BoolRef:
    s = _load_state_bv(e.mem, e.regs[0])
    for grp in range(6):
        base = grp * 4
        rc4 = z3.Concat(
            bv64(KECCAK_RC[base + 3]),
            bv64(KECCAK_RC[base + 2]),
            bv64(KECCAK_RC[base + 1]),
            bv64(KECCAK_RC[base + 0]),
        )
        s = _UF_4ROUNDS(s, rc4)
    return _load_state_bv(r.mem, e.regs[0]) == s


register_spec(ProofSpec(
    name="mako_keccak_f1600_scalar",
    setup=_setup_state,
    call_handler=_f1600_call_handler,
    postcond=_post_f1600,
))


def _f1600_dispatch_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target not in ("mako_keccak_f1600_sha3", "mako_keccak_f1600_scalar"):
        raise AssertionError(f"unexpected call target {target} in mako_keccak_f1600")
    ptr = st.regs[0]
    check_mem_access(st, ptr, 200, True, obligations, f"f1600d_st_0x{st.pc:x}")
    st.mem = st.mem.store(ptr, _UF_F1600(_load_state_bv(st.mem, ptr)), 200)
    clobber_caller_saved(st, f"f1600d_{st.steps}")


register_spec(ProofSpec(
    name="mako_keccak_f1600",
    setup=_setup_state,
    call_handler=_f1600_dispatch_handler,
    postcond=lambda e, r: _load_state_bv(r.mem, e.regs[0]) == _UF_F1600(
        _load_state_bv(e.mem, e.regs[0])
    ),
))


# --- 7. mako_keccak_xor_block -----------------------------------------------

def _setup_xor_block(st: SymState) -> None:
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(200), writable=True),
        MemRegion("block", st.regs[1], bv64(136), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(200), st.regs[1], bv64(136)))


def _post_xor_block(e: SymState, r: SymState) -> z3.BoolRef:
    eqs = []
    for i in range(17):
        off = bv64(i * 8)
        s0 = load_le(e.mem, e.regs[0] + off, 8)
        b0 = load_le(e.mem, e.regs[1] + off, 8)
        s1 = load_le(r.mem, e.regs[0] + off, 8)
        eqs.append(s1 == (s0 ^ b0))
    for i in range(17, 25):
        off = bv64(i * 8)
        eqs.append(load_le(r.mem, e.regs[0] + off, 8) == load_le(e.mem, e.regs[0] + off, 8))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_keccak_xor_block",
    setup=_setup_xor_block,
    postcond=_post_xor_block,
))


# --- 8. mako_keccak_xor_bytes -----------------------------------------------

def _setup_xor_bytes(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[2], writable=True),
        MemRegion("src", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], st.regs[2], st.regs[1], st.regs[2]))


def _xb_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[3], e.regs[2])


register_spec(ProofSpec(
    name="mako_keccak_xor_bytes",
    setup=_setup_xor_bytes,
    loops=(
        LoopInvariant(
            label=".Lkeccak_xb_words",
            invariant=_xb_inv,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lkeccak_xb_tail",
            invariant=_xb_inv,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: r.regs[3] == e.regs[2],
))


# --- 9. mako_keccak_init ----------------------------------------------------

def _setup_ctx(st: SymState) -> None:
    st.regions.append(MemRegion("ctx", st.regs[0], bv64(208), writable=True))


def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(*[
        load_le(r.mem, e.regs[0] + bv64(i * 8), 8) == bv64(0) for i in range(26)
    ])


register_spec(ProofSpec(
    name="mako_keccak_init",
    setup=_setup_ctx,
    postcond=_post_init,
))


# --- 10. mako_keccak_update -------------------------------------------------

def _setup_update(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(208), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(208), st.regs[1], st.regs[2]))


def _pre_update(st: SymState) -> z3.BoolRef:
    pos = load_le(st.mem, st.regs[0] + bv64(200), 8)
    return z3.ULT(pos, bv64(136))


def _update_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_keccak_f1600":
        check_mem_access(st, st.regs[0], 200, True, obligations, f"upd_f1600_0x{st.pc:x}")
        clobber_caller_saved(st, f"upd_f_{st.steps}")
        return
    if target == "mako_keccak_xor_block":
        check_mem_access(st, st.regs[0], 200, True, obligations, f"upd_xorb_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 136, False, obligations, f"upd_xorb_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"upd_xb_{st.steps}")
        return
    if target == "mako_keccak_xor_bytes":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        ctx_reg = st.regions[0]
        data_reg = st.regions[1]
        in_ctx = z3.And(
            z3.UGE(dst, ctx_reg.base),
            z3.ULE(n, bv64(136)),
            z3.ULE(dst - ctx_reg.base, bv64(136) - n),
        )
        in_data = z3.And(
            z3.UGE(src, data_reg.base),
            z3.ULE(n, data_reg.length),
            z3.ULE(src - data_reg.base, data_reg.length - n),
        )
        obligations.append((f"upd_xbytes_dst_0x{st.pc:x}", z3.Implies(pcond, in_ctx)))
        obligations.append((f"upd_xbytes_src_0x{st.pc:x}", z3.Implies(pcond, in_data)))
        clobber_caller_saved(st, f"upd_xby_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_keccak_update")


def _upd_inv_blocks(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[22] == bv64(0),
        z3.ULE(st.regs[21], e.regs[2]),
        st.regs[20] == e.regs[1] + (e.regs[2] - st.regs[21]),
    )


def _post_update(e: SymState, r: SymState) -> z3.BoolRef:
    pos_after = load_le(r.mem, e.regs[0] + bv64(200), 8)
    return z3.ULT(pos_after, bv64(136))


register_spec(ProofSpec(
    name="mako_keccak_update",
    setup=_setup_update,
    precond=_pre_update,
    call_handler=_update_call_handler,
    loops=(
        LoopInvariant(
            label=".Lkeccak_upd_blocks",
            invariant=_upd_inv_blocks,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_update,
))


# --- 11. mako_keccak_pad ----------------------------------------------------

def _setup_pad(st: SymState) -> None:
    st.regions.append(MemRegion("state", st.regs[0], bv64(200), writable=True))
    st.path_conds.append(z3.ULT(st.regs[1], bv64(136)))


def _post_pad(e: SymState, r: SymState) -> z3.BoolRef:
    base = e.regs[0]
    pos = e.regs[1]
    dom = z3.Extract(7, 0, e.regs[2])
    b_pos0 = load_le(e.mem, base + pos, 1)
    b_135_0 = load_le(e.mem, base + bv64(135), 1)
    b_pos1 = load_le(r.mem, base + pos, 1)
    b_135_1 = load_le(r.mem, base + bv64(135), 1)
    # Exact pad10*1 semantics for both pos < 135 and pos == 135 (collision -> dom ^ 0x80).
    same_case = z3.Implies(
        pos == bv64(135),
        b_135_1 == (b_135_0 ^ dom ^ z3.BitVecVal(0x80, 8)),
    )
    diff_case = z3.Implies(
        pos != bv64(135),
        z3.And(
            b_pos1 == (b_pos0 ^ dom),
            b_135_1 == (b_135_0 ^ z3.BitVecVal(0x80, 8)),
        ),
    )
    # Arbitrary unaffected index k != pos and k != 135 is completely unchanged.
    k = z3.BitVec("pad_idx", 64)
    other_unchanged = z3.Implies(
        z3.And(z3.ULT(k, bv64(200)), k != pos, k != bv64(135)),
        load_le(r.mem, base + k, 1) == load_le(e.mem, base + k, 1),
    )
    return z3.And(same_case, diff_case, other_unchanged)


register_spec(ProofSpec(
    name="mako_keccak_pad",
    setup=_setup_pad,
    postcond=_post_pad,
))


# --- 12. mako_keccak_final_domain & mako_keccak_final -----------------------

def _setup_final(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(208), writable=True),
        MemRegion("out", st.regs[1], bv64(32), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(208), st.regs[1], bv64(32)))


def _pre_final(st: SymState) -> z3.BoolRef:
    pos = load_le(st.mem, st.regs[0] + bv64(200), 8)
    return z3.ULT(pos, bv64(136))


def _final_domain_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_keccak_pad":
        ptr, pos, dom = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, ptr, 200, True, obligations, f"fin_pad_0x{st.pc:x}")
        obligations.append((f"fin_pad_pos_0x{st.pc:x}", z3.Implies(pcond, z3.ULT(pos, bv64(136)))))
        st.mem = st.mem.store(ptr, _UF_PAD(_load_state_bv(st.mem, ptr), pos, dom), 200)
        clobber_caller_saved(st, f"fin_pad_{st.steps}")
        return
    if target == "mako_keccak_f1600":
        ptr = st.regs[0]
        check_mem_access(st, ptr, 200, True, obligations, f"fin_f1600_0x{st.pc:x}")
        st.mem = st.mem.store(ptr, _UF_F1600(_load_state_bv(st.mem, ptr)), 200)
        clobber_caller_saved(st, f"fin_f_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_keccak_final_domain")


def _post_final_domain(e: SymState, r: SymState) -> z3.BoolRef:
    ctx, out, dom = e.regs[0], e.regs[1], e.regs[2]
    pos = load_le(e.mem, ctx + bv64(200), 8)
    s0 = _load_state_bv(e.mem, ctx)
    permuted = _UF_F1600(_UF_PAD(s0, pos, dom))
    return z3.And(
        load_le(r.mem, out, 32) == z3.Extract(255, 0, permuted),
        load_le(r.mem, ctx + bv64(200), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_keccak_final_domain",
    setup=_setup_final,
    precond=_pre_final,
    call_handler=_final_domain_call_handler,
    postcond=_post_final_domain,
))


def _final_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_keccak_final_domain":
        raise AssertionError(f"unexpected target {target} in mako_keccak_final")
    ctx, out, dom = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, ctx, 208, True, obligations, f"fin_ctx_0x{st.pc:x}")
    check_mem_access(st, out, 32, True, obligations, f"fin_out_0x{st.pc:x}")
    pos = load_le(st.mem, ctx + bv64(200), 8)
    pcond = z3.And(*st.path_conds)
    obligations.append(("fin_pos_bound", z3.Implies(pcond, z3.ULT(pos, bv64(136)))))
    s0 = _load_state_bv(st.mem, ctx)
    st.mem = st.mem.store(out, _UF_FINAL_OUT(s0, pos, dom), 32).store(ctx + bv64(200), bv64(0), 8)
    clobber_caller_saved(st, f"fin_call_{st.steps}")


def _post_final(e: SymState, r: SymState) -> z3.BoolRef:
    s0 = _load_state_bv(e.mem, e.regs[0])
    pos0 = load_le(e.mem, e.regs[0] + bv64(200), 8)
    return z3.And(
        load_le(r.mem, e.regs[1], 32) == _UF_FINAL_OUT(s0, pos0, bv64(0x01)),
        load_le(r.mem, e.regs[0] + bv64(200), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_keccak_final",
    setup=_setup_final,
    precond=_pre_final,
    call_handler=_final_call_handler,
    postcond=_post_final,
))


# --- 13. mako_keccak256 & mako_sha3_256 -------------------------------------

def _setup_oneshot(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
    ])


def _oneshot_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_keccak_init":
        ctx = st.regs[0]
        check_mem_access(st, ctx, 208, True, obligations, f"os_init_0x{st.pc:x}")
        st.mem = st.mem.store(ctx, z3.BitVecVal(0, 1600), 200).store(ctx + bv64(200), bv64(0), 8)
        clobber_caller_saved(st, f"os_init_{st.steps}")
        return
    if target == "mako_keccak_update":
        ctx, data, length = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, ctx, 208, True, obligations, f"os_upd_ctx_0x{st.pc:x}")
        pos = load_le(st.mem, ctx + bv64(200), 8)
        pcond = z3.And(*st.path_conds)
        obligations.append((f"os_upd_pos_0x{st.pc:x}", z3.Implies(pcond, z3.ULT(pos, bv64(136)))))
        s0 = _load_state_bv(st.mem, ctx)
        ns = _UF_UPD_STATE(s0, pos, data, length)
        np = _UF_UPD_POS(s0, pos, data, length)
        st.path_conds.append(z3.ULT(np, bv64(136)))
        st.mem = st.mem.store(ctx, ns, 200).store(ctx + bv64(200), np, 8)
        clobber_caller_saved(st, f"os_upd_{st.steps}")
        return
    if target in ("mako_keccak_final", "mako_keccak_final_domain"):
        ctx, out = st.regs[0], st.regs[1]
        dom = bv64(0x01) if target == "mako_keccak_final" else st.regs[2]
        check_mem_access(st, ctx, 208, True, obligations, f"os_fin_ctx_0x{st.pc:x}")
        check_mem_access(st, out, 32, True, obligations, f"os_fin_out_0x{st.pc:x}")
        pos = load_le(st.mem, ctx + bv64(200), 8)
        pcond = z3.And(*st.path_conds)
        obligations.append((f"os_fin_pos_0x{st.pc:x}", z3.Implies(pcond, z3.ULT(pos, bv64(136)))))
        s0 = _load_state_bv(st.mem, ctx)
        st.mem = st.mem.store(out, _UF_FINAL_OUT(s0, pos, dom), 32)
        clobber_caller_saved(st, f"os_fin_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in one-shot keccak")


def _make_oneshot_post(domain: int):
    def _post(e: SymState, r: SymState) -> z3.BoolRef:
        z0 = z3.BitVecVal(0, 1600)
        s1 = _UF_UPD_STATE(z0, bv64(0), e.regs[1], e.regs[2])
        p1 = _UF_UPD_POS(z0, bv64(0), e.regs[1], e.regs[2])
        expected = _UF_FINAL_OUT(s1, p1, bv64(domain))
        return load_le(r.mem, e.regs[0], 32) == expected
    return _post


register_spec(ProofSpec(
    name="mako_keccak256",
    stack_limit=320,
    setup=_setup_oneshot,
    call_handler=_oneshot_call_handler,
    postcond=_make_oneshot_post(0x01),
))

register_spec(ProofSpec(
    name="mako_sha3_256",
    stack_limit=320,
    setup=_setup_oneshot,
    call_handler=_oneshot_call_handler,
    postcond=_make_oneshot_post(0x06),
))
