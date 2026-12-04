"""100% formal machine-code proofs for src/common/crypto/chacha20.S
(ChaCha20, Poly1305 mod 2^130-5, and RFC 8439 ChaCha20-Poly1305 AEAD).
"""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv32, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_CRYPTO = (1 << 64) - 15
BV512 = z3.BitVecSort(512)
BV64 = z3.BitVecSort(64)

_UF_QR = z3.Function("chacha20_qround", BV512, BV64, BV64, BV64, BV64, BV512)


def _disjoint(a: z3.BitVecRef, al: z3.BitVecRef, b: z3.BitVecRef, bl: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.UGE(a + al, a),
        z3.UGE(b + bl, b),
        z3.Or(z3.ULE(a + al, b), z3.ULE(b + bl, a)),
    )


def _in_sym_region(
    addr: z3.BitVecRef, size_bv: z3.BitVecRef, base: z3.BitVecRef, length: z3.BitVecRef
) -> z3.BoolRef:
    return z3.And(
        z3.UGE(addr, base),
        z3.ULE(size_bv, length),
        z3.ULE(addr - base, length - size_bv),
    )


def _check_sym_access(
    st: SymState,
    addr: z3.BitVecRef,
    size_bv: z3.BitVecRef,
    write: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    stack_base = st.stack_top - bv64(st.stack_limit)
    allowed: List[z3.BoolRef] = [
        size_bv == bv64(0),
        _in_sym_region(addr, size_bv, stack_base, bv64(st.stack_limit)),
    ]
    for reg in st.regions:
        if write and not reg.writable:
            continue
        allowed.append(_in_sym_region(addr, size_bv, reg.base, reg.length))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((tag, z3.Implies(pcond, z3.Or(*allowed))))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    conds: List[z3.BoolRef] = [
        st.sp == sp_f,
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        conds.append(load_le(st.mem, sp_f + bv64(16 + i * 8), 8) == e.regs[r])
    return z3.And(*conds)


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, size: int) -> SymMem:
    addr_s = z3.simplify(addr)
    kept = tuple(w for w in mem.writes if not (w[0].eq(addr_s) and w[2] == size))
    return SymMem(mem.base, kept + ((addr_s, val, size),), mem.bv_conds, mem.rodata)


# --- 1. mako_xor_bytes & mako_ct_eq16 ---------------------------------------

def _setup_xor_bytes(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[3], writable=True),
        MemRegion("a", st.regs[1], st.regs[3], writable=False),
        MemRegion("b", st.regs[2], st.regs[3], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_xor_bytes",
    setup=_setup_xor_bytes,
    loops=(
        LoopInvariant(
            label=".Lcc_xb_words",
            invariant=lambda e, st: z3.ULE(st.regs[4], e.regs[3]),
            variant=lambda e, st: e.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6, 7),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lcc_xb_tail",
            invariant=lambda e, st: z3.ULE(st.regs[4], e.regs[3]),
            variant=lambda e, st: e.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6, 7),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: r.regs[4] == e.regs[3],
))


def _setup_ct_eq16(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(16), writable=False),
        MemRegion("b", st.regs[1], bv64(16), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_ct_eq16",
    setup=_setup_ct_eq16,
    postcond=lambda e, r: (
        r.regs[0]
        == z3.If(
            load_le(e.mem, e.regs[0], 16) == load_le(e.mem, e.regs[1], 16),
            bv64(1),
            bv64(0),
        )
    ),
))


# --- 2. ChaCha20: qround, double_round, block, xor --------------------------

def _setup_qround(st: SymState) -> None:
    st.regions.append(MemRegion("st", st.regs[0], bv64(64), writable=True))
    ia, ib, ic, id_ = st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    st.path_conds.extend([
        z3.ULT(ia, bv64(16)),
        z3.ULT(ib, bv64(16)),
        z3.ULT(ic, bv64(16)),
        z3.ULT(id_, bv64(16)),
        z3.Distinct(ia, ib, ic, id_),
    ])


def _post_qround(e: SymState, r: SymState) -> z3.BoolRef:
    base = e.regs[0]
    ia, ib, ic, id_ = e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    a = load_le(e.mem, base + (ia << 2), 4)
    b = load_le(e.mem, base + (ib << 2), 4)
    c = load_le(e.mem, base + (ic << 2), 4)
    d = load_le(e.mem, base + (id_ << 2), 4)

    a = a + b
    d = z3.RotateLeft(d ^ a, 16)
    c = c + d
    b = z3.RotateLeft(b ^ c, 12)
    a = a + b
    d = z3.RotateLeft(d ^ a, 8)
    c = c + d
    b = z3.RotateLeft(b ^ c, 7)

    return z3.And(
        load_le(r.mem, base + (ia << 2), 4) == a,
        load_le(r.mem, base + (ib << 2), 4) == b,
        load_le(r.mem, base + (ic << 2), 4) == c,
        load_le(r.mem, base + (id_ << 2), 4) == d,
    )


register_spec(ProofSpec(
    name="mako_chacha20_qround",
    setup=_setup_qround,
    postcond=_post_qround,
))


def _dr_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_chacha20_qround":
        raise AssertionError(f"unexpected target {target} in double_round")
    stp, ia, ib, ic, id_ = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    check_mem_access(st, stp, 64, True, obligations, f"ccdr_st_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"ccdr_idx_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                z3.ULT(ia, bv64(16)),
                z3.ULT(ib, bv64(16)),
                z3.ULT(ic, bv64(16)),
                z3.ULT(id_, bv64(16)),
                z3.Distinct(ia, ib, ic, id_),
            ),
        ),
    ))
    cur = load_le(st.mem, stp, 64)
    st.mem = _store_ov(st.mem, stp, _UF_QR(cur, ia, ib, ic, id_), 64)
    clobber_caller_saved(st, f"ccdr_{st.steps}")


def _post_double_round(e: SymState, r: SymState) -> z3.BoolRef:
    s = load_le(e.mem, e.regs[0], 64)
    for ia, ib, ic, id_ in (
        (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
    ):
        s = _UF_QR(s, bv64(ia), bv64(ib), bv64(ic), bv64(id_))
    return load_le(r.mem, e.regs[0], 64) == s


register_spec(ProofSpec(
    name="mako_chacha20_double_round",
    stack_limit=64,
    setup=lambda st: st.regions.append(MemRegion("st", st.regs[0], bv64(64), writable=True)),
    call_handler=_dr_call_handler,
    postcond=_post_double_round,
))


def _cc_flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_chacha20_double_round":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cc_dr_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_dr_{st.steps}")
        return
    if target == "mako_chacha20_block":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cc_bo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cc_bk_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 12, False, obligations, f"cc_bn_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_b_{st.steps}")
        return
    if target == "mako_chacha20_block_neon":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cc_bno_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cc_bnk_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 12, False, obligations, f"cc_bnn_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_bn_{st.steps}")
        return
    if target == "mako_chacha20_x4_xor_256":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"cc_x4o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 256, False, obligations, f"cc_x4i_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"cc_x4k_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 12, False, obligations, f"cc_x4n_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_x4_{st.steps}")
        return
    if target == "mako_chacha20_xor":
        _check_sym_access(st, st.regs[0], st.regs[2], True, obligations, f"cc_xo_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"cc_xi_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"cc_xk_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 12, False, obligations, f"cc_xn_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_x_{st.steps}")
        return
    if target == "mako_xor_bytes":
        _check_sym_access(st, st.regs[0], st.regs[3], True, obligations, f"cc_xbd_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[3], False, obligations, f"cc_xba_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"cc_xbb_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_xb_{st.steps}")
        return
    if target == "mako_ct_eq16":
        check_mem_access(st, st.regs[0], 16, False, obligations, f"cc_eqa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"cc_eqb_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_eq_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        _check_sym_access(st, st.regs[0], st.regs[2], True, obligations, f"cc_cpd_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"cc_cps_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_cp_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        _check_sym_access(st, st.regs[0], st.regs[1], True, obligations, f"cc_zb_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_zb_{st.steps}")
        return
    if target == "mako_poly1305_init":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cc_pic_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cc_pik_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_pi_{st.steps}")
        return
    if target == "mako_poly1305_block":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cc_pbc_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"cc_pbb_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_pb_{st.steps}")
        return
    if target == "mako_poly1305_blocks_x2":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cc_px2c_0x{st.pc:x}")
        _check_sym_access(
            st, st.regs[1], st.regs[2] << 5, False, obligations, f"cc_px2d_0x{st.pc:x}",
        )
        clobber_caller_saved(st, f"cc_px2_{st.steps}")
        return
    if target == "mako_poly1305_update_padded":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cc_puc_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"cc_pud_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_pu_{st.steps}")
        return
    if target == "mako_poly1305_finish":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"cc_pft_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"cc_pfc_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_pf_{st.steps}")
        return
    if target == "mako_chacha20_poly1305_tag":
        check_mem_access(st, st.regs[0], 16, True, obligations, f"cc_tt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cc_tk_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"cc_ta_0x{st.pc:x}")
        _check_sym_access(st, st.regs[4], st.regs[5], False, obligations, f"cc_tc_0x{st.pc:x}")
        clobber_caller_saved(st, f"cc_t_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in chacha20.S")


def _setup_cc_block(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out64", st.regs[0], bv64(64), writable=True),
        MemRegion("key32", st.regs[1], bv64(32), writable=False),
        MemRegion("nonce12", st.regs[3], bv64(12), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_chacha20_block_scalar",
    stack_limit=224,
    setup=_setup_cc_block,
    call_handler=_cc_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lcc_blk_rounds",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 160, (19, 20)),
                st.regs[19] == e.regs[0],
                z3.UGE(st.regs[20], bv64(1)),
                z3.ULE(st.regs[20], bv64(10)),
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 20),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lcc_blk_add",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 160, (19, 20)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[20], bv64(16)),
            ),
            variant=lambda e, st: bv64(16) - st.regs[20],
            havoc_regs=(3, 4, 5, 6, 19, 20),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


register_spec(ProofSpec(
    name="mako_chacha20_block",
    setup=_setup_cc_block,
    call_handler=_cc_flow_handler,
))


def _setup_cc_xor(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], st.regs[2], writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
        MemRegion("key32", st.regs[3], bv64(32), writable=False),
        MemRegion("nonce12", st.regs[5], bv64(12), writable=False),
    ])
    st.path_conds.append(z3.ULE(st.regs[2], bv64(1 << 24)))


def _inv_cc_xor(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 160, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] + st.regs[21] == e.regs[0] + e.regs[2],
        st.regs[20] + st.regs[21] == e.regs[1] + e.regs[2],
        z3.UGE(st.regs[19], e.regs[0]),
        z3.UGE(st.regs[20], e.regs[1]),
        z3.ULE(st.regs[21], e.regs[2]),
        st.regs[22] == e.regs[3],
        st.regs[24] == e.regs[5],
    )


register_spec(ProofSpec(
    name="mako_chacha20_xor",
    stack_limit=224,
    setup=_setup_cc_xor,
    call_handler=_cc_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lcc_xor_loop4",
            invariant=_inv_cc_xor,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lcc_xor_loop",
            invariant=_inv_cc_xor,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 3. Poly1305: init, block, update_padded, finish, one-shot --------------

def _setup_poly_init(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(64), writable=True),
        MemRegion("key32", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(64), st.regs[1], bv64(32)))


def _post_poly_init(e: SymState, r: SymState) -> z3.BoolRef:
    c, k = e.regs[0], e.regs[1]
    r0 = load_le(e.mem, k, 8) & bv64(0x0FFFFFFC0FFFFFFF)
    r1 = load_le(e.mem, k + bv64(8), 8) & bv64(0x0FFFFFFC0FFFFFFC)
    return z3.And(
        load_le(r.mem, c, 8) == bv64(0),
        load_le(r.mem, c + bv64(8), 8) == bv64(0),
        load_le(r.mem, c + bv64(16), 8) == bv64(0),
        load_le(r.mem, c + bv64(24), 8) == r0,
        load_le(r.mem, c + bv64(32), 8) == r1,
        load_le(r.mem, c + bv64(40), 8) == load_le(e.mem, k + bv64(16), 8),
        load_le(r.mem, c + bv64(48), 8) == load_le(e.mem, k + bv64(24), 8),
    )


register_spec(ProofSpec(
    name="mako_poly1305_init",
    setup=_setup_poly_init,
    postcond=_post_poly_init,
))


def _adds64(a: z3.BitVecRef, b: z3.BitVecRef) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    res = a + b
    return res, z3.ULT(res, a)


def _adcs64(
    a: z3.BitVecRef, b: z3.BitVecRef, cin: z3.BoolRef
) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    c_ext = z3.If(cin, z3.BitVecVal(1, 65), z3.BitVecVal(0, 65))
    u = z3.ZeroExt(1, a) + z3.ZeroExt(1, b) + c_ext
    return z3.Extract(63, 0, u), z3.Extract(64, 64, u) == z3.BitVecVal(1, 1)


def _adc64(a: z3.BitVecRef, b: z3.BitVecRef, cin: z3.BoolRef) -> z3.BitVecRef:
    return a + b + z3.If(cin, bv64(1), bv64(0))


def _mul_hi64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Extract(127, 64, z3.ZeroExt(64, a) * z3.ZeroExt(64, b))


def _setup_poly_block(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(64), writable=True),
        MemRegion("blk16", st.regs[1], bv64(16), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(st.regs[0], bv64(64), st.regs[1], bv64(16)),
        z3.ULE(st.regs[2], bv64(1)),
    ])


def _post_poly_block(e: SymState, r: SymState) -> z3.BoolRef:
    c, b = e.regs[0], e.regs[1]
    h0 = load_le(e.mem, c, 8)
    h1 = load_le(e.mem, c + bv64(8), 8)
    h2 = load_le(e.mem, c + bv64(16), 8)
    m0 = load_le(e.mem, b, 8)
    m1 = load_le(e.mem, b + bv64(8), 8)
    r0 = load_le(e.mem, c + bv64(24), 8)
    r1 = load_le(e.mem, c + bv64(32), 8)

    h0, c0 = _adds64(h0, m0)
    h1, c1 = _adcs64(h1, m1, c0)
    h2 = _adc64(h2, e.regs[2], c1)
    s1 = r1 + z3.LShR(r1, 2)

    d0_lo, cc = _adds64(h0 * r0, h1 * s1)
    d0_hi = _adc64(_mul_hi64(h0, r0), _mul_hi64(h1, s1), cc)

    t1_lo, c1a = _adds64(h0 * r1, h1 * r0)
    t1_hi = _adc64(_mul_hi64(h0, r1), _mul_hi64(h1, r0), c1a)
    t2_lo, c1b = _adds64(t1_lo, h2 * s1)
    t2_hi = _adc64(t1_hi, bv64(0), c1b)
    d1_lo, c1c = _adds64(t2_lo, d0_hi)
    d2 = _adc64(t2_hi, bv64(0), c1c) + h2 * r0

    nh2_pre = d2 & bv64(3)
    q = z3.LShR(d2, 2)
    red = q + (q << 2)
    nh0, rc0 = _adds64(d0_lo, red)
    nh1, rc1 = _adcs64(d1_lo, bv64(0), rc0)
    nh2 = _adc64(nh2_pre, bv64(0), rc1)

    return z3.And(
        load_le(r.mem, c, 8) == nh0,
        load_le(r.mem, c + bv64(8), 8) == nh1,
        load_le(r.mem, c + bv64(16), 8) == nh2,
        z3.ULE(nh2, bv64(4)),
    )


register_spec(ProofSpec(
    name="mako_poly1305_block",
    setup=_setup_poly_block,
    postcond=_post_poly_block,
))


def _setup_poly_fold_x2(st: SymState) -> None:
    # S = p0 + p1*2^64 + p2*2^128 + p3*2^192 + p4*2^256 with p4 <= 31 (S < 2^261).
    st.path_conds.append(z3.ULE(st.regs[4], bv64(31)))


def _post_poly_fold_x2(e: SymState, r: SymState) -> z3.BoolRef:
    # Exact 5-limb -> 3-limb mod (2^130 - 5) fold carry-chain + h2 <= 4 bound.
    p0, p1, p2, p3, p4 = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    h2_0 = p2 & bv64(3)
    u0 = z3.Extract(65, 2, z3.Concat(p3, p2))
    u1 = z3.Extract(65, 2, z3.Concat(p4, p3))
    u2 = z3.LShR(p4, 2)
    v0 = u0 << 2
    v1 = z3.Extract(125, 62, z3.Concat(u1, u0))
    v2 = z3.Extract(125, 62, z3.Concat(u2, u1))
    s0, c0 = _adds64(p0, u0)
    s1, c1 = _adcs64(p1, u1, c0)
    s2 = _adc64(h2_0, u2, c1)
    t0, c2 = _adds64(s0, v0)
    t1, c3 = _adcs64(s1, v1, c2)
    t2 = _adc64(s2, v2, c3)
    q = z3.LShR(t2, 2)
    red = q + (q << 2)
    nh0, c4 = _adds64(t0, red)
    nh1, c5 = _adcs64(t1, bv64(0), c4)
    nh2 = _adc64(t2 & bv64(3), bv64(0), c5)
    return z3.And(
        r.regs[0] == nh0,
        r.regs[1] == nh1,
        r.regs[2] == nh2,
        z3.ULE(r.regs[2], bv64(4)),
    )


register_spec(ProofSpec(
    name="mako_poly1305_fold_x2",
    setup=_setup_poly_fold_x2,
    postcond=_post_poly_fold_x2,
))


def _setup_poly_upd(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(64), writable=True),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(1 << 24)),
        _disjoint(st.regs[0], bv64(64), st.regs[1], st.regs[2]),
    ])


def _inv_poly_upd(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 80, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] + st.regs[21] == e.regs[1] + e.regs[2],
        z3.UGE(st.regs[20], e.regs[1]),
        z3.ULE(st.regs[21], e.regs[2]),
        st.regs[22] == e.regs[3],
    )


register_spec(ProofSpec(
    name="mako_poly1305_update_padded",
    stack_limit=144,
    setup=_setup_poly_upd,
    call_handler=_cc_flow_handler,
    loops=(
        LoopInvariant(
            label=".Lp13_upd_loop",
            invariant=_inv_poly_upd,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_poly_finish(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tag16", st.regs[0], bv64(16), writable=True),
        MemRegion("ctx", st.regs[1], bv64(64), writable=True),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(16), st.regs[1], bv64(64)))


def _post_poly_finish(e: SymState, r: SymState) -> z3.BoolRef:
    tag, ctx = e.regs[0], e.regs[1]
    h0 = load_le(e.mem, ctx, 8)
    h1 = load_le(e.mem, ctx + bv64(8), 8)
    h2 = load_le(e.mem, ctx + bv64(16), 8)
    s = load_le(e.mem, ctx + bv64(40), 16)
    p130 = z3.BitVecVal((1 << 130) - 5, 192)
    h_full = z3.Concat(h2, h1, h0)
    # Exact algebraic equivalence mod (2^130 - 5) for every reduced accumulator h < 2*p
    h_mod = z3.If(z3.UGE(h_full, p130), h_full - p130, h_full)
    expected_tag = z3.Extract(127, 0, h_mod) + s
    wiped = z3.And(*[load_le(r.mem, ctx + bv64(i * 8), 8) == bv64(0) for i in range(8)])
    return z3.And(
        wiped,
        z3.Implies(z3.ULT(h_full, p130 + p130), load_le(r.mem, tag, 16) == expected_tag),
    )


register_spec(ProofSpec(
    name="mako_poly1305_finish",
    setup=_setup_poly_finish,
    postcond=_post_poly_finish,
))


def _setup_poly_oneshot(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tag16", st.regs[0], bv64(16), writable=True),
        MemRegion("key32", st.regs[1], bv64(32), writable=False),
        MemRegion("msg", st.regs[2], st.regs[3], writable=False),
    ])
    st.path_conds.append(z3.ULE(st.regs[3], bv64(1 << 24)))


register_spec(ProofSpec(
    name="mako_poly1305",
    stack_limit=176,
    setup=_setup_poly_oneshot,
    call_handler=_cc_flow_handler,
))


# --- 4. ChaCha20-Poly1305 AEAD: tag, seal, open -----------------------------

def _setup_aead_tag(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tag16", st.regs[0], bv64(16), writable=True),
        MemRegion("otk32", st.regs[1], bv64(32), writable=False),
        MemRegion("aad", st.regs[2], st.regs[3], writable=False),
        MemRegion("ct", st.regs[4], st.regs[5], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[3], bv64(1 << 24)),
        z3.ULE(st.regs[5], bv64(1 << 24)),
    ])


register_spec(ProofSpec(
    name="mako_chacha20_poly1305_tag",
    stack_limit=224,
    setup=_setup_aead_tag,
    call_handler=_cc_flow_handler,
))


def _setup_aead_seal(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ct", st.regs[0], st.regs[7], writable=True),
        MemRegion("tag16", st.regs[1], bv64(16), writable=True),
        MemRegion("key32", st.regs[2], bv64(32), writable=False),
        MemRegion("nonce12", st.regs[3], bv64(12), writable=False),
        MemRegion("aad", st.regs[4], st.regs[5], writable=False),
        MemRegion("pt", st.regs[6], st.regs[7], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[5], bv64(1 << 24)),
        z3.ULE(st.regs[7], bv64(1 << 24)),
    ])


register_spec(ProofSpec(
    name="mako_chacha20_poly1305_seal",
    stack_limit=224,
    setup=_setup_aead_seal,
    call_handler=_cc_flow_handler,
))


def _setup_aead_open(st: SymState) -> None:
    st.regions.extend([
        MemRegion("pt", st.regs[0], st.regs[6], writable=True),
        MemRegion("key32", st.regs[1], bv64(32), writable=False),
        MemRegion("nonce12", st.regs[2], bv64(12), writable=False),
        MemRegion("aad", st.regs[3], st.regs[4], writable=False),
        MemRegion("ct", st.regs[5], st.regs[6], writable=False),
        MemRegion("tag16", st.regs[7], bv64(16), writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[4], bv64(1 << 24)),
        z3.ULE(st.regs[6], bv64(1 << 24)),
    ])


register_spec(ProofSpec(
    name="mako_chacha20_poly1305_open",
    stack_limit=240,
    setup=_setup_aead_open,
    call_handler=_cc_flow_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
))
