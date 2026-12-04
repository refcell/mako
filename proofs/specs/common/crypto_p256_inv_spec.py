"""Formal proofs for constant-time addition-chain P-256 F_p / F_n inversions (p256_inv.S)."""

from __future__ import annotations

from typing import List, Tuple

import z3

from aarch64_sem import SymMem, SymState, check_mem_access, load_le, store_le
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    register_spec,
)

_BV256 = z3.BitVecSort(256)
_BV64 = z3.BitVecSort(64)

_UF_FP_MUL = z3.Function("p256_inv_fp_mul", _BV256, _BV256, _BV256)
_UF_FP_SQR = z3.Function("p256_inv_fp_sqr", _BV256, _BV256)
_UF_FP_SQRN = z3.Function("p256_inv_fp_sqrn", _BV256, _BV64, _BV256)
_UF_FP_X32 = z3.Function("p256_inv_fp_x32", _BV256, _BV256)
_UF_FP_X30 = z3.Function("p256_inv_fp_x30", _BV256, _BV256)

_UF_FN_MUL = z3.Function("p256_inv_fn_mul", _BV256, _BV256, _BV256)
_UF_FN_SQR = z3.Function("p256_inv_fn_sqr", _BV256, _BV256)
_UF_FN_SQRN = z3.Function("p256_inv_fn_sqrn", _BV256, _BV64, _BV256)


def _disjoint(
    a: z3.BitVecRef, alen: z3.BitVecRef, b: z3.BitVecRef, blen: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a))


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> SymMem:
    addr_s = z3.simplify(addr)
    kept = tuple(w for w in mem.writes if not (w[0].eq(addr_s) and w[2] == nbytes))
    return SymMem(mem.base, kept + ((addr_s, val, nbytes),), mem.bv_conds, mem.rodata)


def _load_u256(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return load_le(mem, addr, 32)


def _setup_sqrn(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))


def _pre_sqrn(st: SymState) -> z3.BoolRef:
    return z3.And(z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(256)))


def _make_sqrn_handler(sqr_sym: str):
    def _handler(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
        if target != sqr_sym:
            raise AssertionError(f"unexpected call target {target} in sqrn")
        check_mem_access(st, st.regs[0], 32, True, obligations, f"sqrn_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sqrn_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"sqrn_{st.steps}")

    return _handler


def _sqrn_loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(32)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == e.regs[0],
        z3.UGE(st.regs[20], bv64(1)),
        z3.ULE(st.regs[20], e.regs[1]),
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
    )


register_spec(ProofSpec(
    name="mako_p256_fp_sqrn",
    stack_limit=64,
    setup=_setup_sqrn,
    precond=_pre_sqrn,
    call_handler=_make_sqrn_handler("mako_p256_fp_sqr"),
    loops=(
        LoopInvariant(
            label=".Lp256_fp_sqrn_loop",
            invariant=_sqrn_loop_inv,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_p256_fn_sqrn",
    stack_limit=64,
    setup=_setup_sqrn,
    precond=_pre_sqrn,
    call_handler=_make_sqrn_handler("mako_p256_fn_sqr"),
    loops=(
        LoopInvariant(
            label=".Lp256_fn_sqrn_loop",
            invariant=_sqrn_loop_inv,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _fp_chain_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_p256_fp_sqr":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"pfi_sd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"pfi_sa_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, dp, _UF_FP_SQR(_load_u256(st.mem, ap)), 32)
        clobber_caller_saved(st, f"pfi_s_{st.steps}")
        return
    if target == "mako_p256_fp_mul":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"pfi_md_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"pfi_ma_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"pfi_mb_0x{st.pc:x}")
        st.mem = _store_ov(
            st.mem, dp, _UF_FP_MUL(_load_u256(st.mem, ap), _load_u256(st.mem, bp)), 32
        )
        clobber_caller_saved(st, f"pfi_m_{st.steps}")
        return
    if target == "mako_p256_fp_sqrn":
        dp, cnt = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"pfi_nd_0x{st.pc:x}")
        obligations.append((
            f"pfi_nc_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGE(cnt, bv64(1)), z3.ULE(cnt, bv64(256)))),
        ))
        st.mem = _store_ov(st.mem, dp, _UF_FP_SQRN(_load_u256(st.mem, dp), cnt), 32)
        clobber_caller_saved(st, f"pfi_n_{st.steps}")
        return
    if target == "mako_p256_fp_inv_x32":
        p32, p30, ap = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, p32, 32, True, obligations, f"pfi_x32_0x{st.pc:x}")
        check_mem_access(st, p30, 32, True, obligations, f"pfi_x30_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"pfi_xa_0x{st.pc:x}")
        av = _load_u256(st.mem, ap)
        st.mem = _store_ov(st.mem, p32, _UF_FP_X32(av), 32)
        st.mem = _store_ov(st.mem, p30, _UF_FP_X30(av), 32)
        clobber_caller_saved(st, f"pfi_x_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in P-256 fp_inv")


def _setup_fp_inv_x32(st: SymState) -> None:
    st.regions.extend([
        MemRegion("x32", st.regs[0], bv64(32), writable=True),
        MemRegion("x30", st.regs[1], bv64(32), writable=True),
        MemRegion("a", st.regs[2], bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(32)),
        _disjoint(st.regs[0], bv64(32), st.regs[2], bv64(32)),
        _disjoint(st.regs[1], bv64(32), st.regs[2], bv64(32)),
    ])


def _post_fp_inv_x32(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u256(e.mem, e.regs[2])
    x2 = _UF_FP_MUL(_UF_FP_SQR(a), a)
    x3 = _UF_FP_MUL(_UF_FP_SQR(x2), a)
    x6 = _UF_FP_MUL(_UF_FP_SQRN(x3, bv64(3)), x3)
    x12 = _UF_FP_MUL(_UF_FP_SQRN(x6, bv64(6)), x6)
    x15 = _UF_FP_MUL(_UF_FP_SQRN(x12, bv64(3)), x3)
    x30 = _UF_FP_MUL(_UF_FP_SQRN(x15, bv64(15)), x15)
    x32 = _UF_FP_MUL(_UF_FP_SQRN(x30, bv64(2)), x2)
    sp_f = e.stack_top - bv64(144)
    eqs = [
        _load_u256(r.mem, e.regs[0]) == x32,
        _load_u256(r.mem, e.regs[1]) == x30,
    ]
    for off in range(48, 144, 16):
        eqs.append(load_le(r.mem, sp_f + bv64(off), 16) == z3.BitVecVal(0, 128))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_p256_fp_inv_x32",
    stack_limit=192,
    setup=_setup_fp_inv_x32,
    call_handler=_fp_chain_handler,
    postcond=_post_fp_inv_x32,
))


def _setup_binary_rw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(z3.Or(
        st.regs[0] == st.regs[1],
        _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(32)),
    ))


def _post_fp_inv(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u256(e.mem, e.regs[1])
    x32 = _UF_FP_X32(a)
    x30 = _UF_FP_X30(a)
    t = _UF_FP_MUL(_UF_FP_SQRN(x32, bv64(32)), a)
    t = _UF_FP_MUL(_UF_FP_SQRN(t, bv64(128)), x32)
    t = _UF_FP_MUL(_UF_FP_SQRN(t, bv64(32)), x32)
    t = _UF_FP_MUL(_UF_FP_SQRN(t, bv64(30)), x30)
    t = _UF_FP_MUL(_UF_FP_SQRN(t, bv64(2)), a)
    sp_f = e.stack_top - bv64(160)
    eqs = [_load_u256(r.mem, e.regs[0]) == t]
    for off in range(32, 160, 16):
        eqs.append(load_le(r.mem, sp_f + bv64(off), 16) == z3.BitVecVal(0, 128))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_p256_fp_inv",
    stack_limit=192,
    setup=_setup_binary_rw,
    call_handler=_fp_chain_handler,
    postcond=_post_fp_inv,
))


def _fn_chain_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_p256_fn_sqr":
        dp, ap = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"pni_sd_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"pni_sa_0x{st.pc:x}")
        st.mem = _store_ov(st.mem, dp, _UF_FN_SQR(_load_u256(st.mem, ap)), 32)
        clobber_caller_saved(st, f"pni_s_{st.steps}")
        return
    if target == "mako_p256_fn_mul":
        dp, ap, bp = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"pni_md_0x{st.pc:x}")
        check_mem_access(st, ap, 32, False, obligations, f"pni_ma_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"pni_mb_0x{st.pc:x}")
        st.mem = _store_ov(
            st.mem, dp, _UF_FN_MUL(_load_u256(st.mem, ap), _load_u256(st.mem, bp)), 32
        )
        clobber_caller_saved(st, f"pni_m_{st.steps}")
        return
    if target == "mako_p256_fn_sqrn":
        dp, cnt = st.regs[0], st.regs[1]
        check_mem_access(st, dp, 32, True, obligations, f"pni_nd_0x{st.pc:x}")
        obligations.append((
            f"pni_nc_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGE(cnt, bv64(1)), z3.ULE(cnt, bv64(256)))),
        ))
        st.mem = _store_ov(st.mem, dp, _UF_FN_SQRN(_load_u256(st.mem, dp), cnt), 32)
        clobber_caller_saved(st, f"pni_n_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in P-256 fn_inv helper")


def _setup_fn_odd8(st: SymState) -> None:
    st.regions.extend([
        MemRegion("odd", st.regs[0], bv64(256), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(z3.Or(
        st.regs[0] == st.regs[1],
        _disjoint(st.regs[0], bv64(256), st.regs[1], bv64(32)),
    ))


def _post_fn_odd8(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u256(e.mem, e.regs[1])
    a2 = _UF_FN_SQR(a)
    p = [a]
    for _ in range(7):
        p.append(_UF_FN_MUL(p[-1], a2))
    sp_f = e.stack_top - bv64(64)
    eqs = [_load_u256(r.mem, e.regs[0] + bv64(32 * k)) == p[k] for k in range(8)]
    eqs.append(load_le(r.mem, sp_f + bv64(32), 16) == z3.BitVecVal(0, 128))
    eqs.append(load_le(r.mem, sp_f + bv64(48), 16) == z3.BitVecVal(0, 128))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_p256_fn_inv_odd8",
    stack_limit=96,
    setup=_setup_fn_odd8,
    call_handler=_fn_chain_handler,
    postcond=_post_fn_odd8,
))


def _setup_fn_hi128(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("x4", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(32), st.regs[1], bv64(32)))


def _post_fn_hi128(e: SymState, r: SymState) -> z3.BoolRef:
    x4 = _load_u256(e.mem, e.regs[1])
    x8 = _UF_FN_MUL(_UF_FN_SQRN(x4, bv64(4)), x4)
    x16 = _UF_FN_MUL(_UF_FN_SQRN(x8, bv64(8)), x8)
    x32 = _UF_FN_MUL(_UF_FN_SQRN(x16, bv64(16)), x16)
    hi96 = _UF_FN_MUL(_UF_FN_SQRN(x32, bv64(64)), x32)
    hi128 = _UF_FN_MUL(_UF_FN_SQRN(hi96, bv64(32)), x32)
    sp_f = e.stack_top - bv64(96)
    eqs = [_load_u256(r.mem, e.regs[0]) == hi128]
    for off in range(32, 96, 16):
        eqs.append(load_le(r.mem, sp_f + bv64(off), 16) == z3.BitVecVal(0, 128))
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_p256_fn_inv_hi128",
    stack_limit=128,
    setup=_setup_fn_hi128,
    call_handler=_fn_chain_handler,
    postcond=_post_fn_hi128,
))


def _fn_inv_flow_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_p256_fn_inv_odd8":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"fni_o8d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fni_o8a_0x{st.pc:x}")
        clobber_caller_saved(st, f"fni_o8_{st.steps}")
        return
    if target == "mako_p256_fn_inv_hi128":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fni_h1d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fni_h1a_0x{st.pc:x}")
        clobber_caller_saved(st, f"fni_h1_{st.steps}")
        return
    if target == "mako_p256_fn_sqrn":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fni_sd_0x{st.pc:x}")
        obligations.append((
            f"fni_sc_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(256)))),
        ))
        clobber_caller_saved(st, f"fni_s_{st.steps}")
        return
    if target == "mako_p256_fn_mul":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fni_md_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fni_ma_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"fni_mb_0x{st.pc:x}")
        clobber_caller_saved(st, f"fni_m_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_p256_fn_inv")


def _fn_inv_loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(336)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[21], bv64(27)),
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
    )


def _post_fn_inv(e: SymState, r: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(336)
    return z3.And(*[
        load_le(r.mem, sp_f + bv64(off), 16) == z3.BitVecVal(0, 128)
        for off in range(48, 336, 16)
    ])


register_spec(ProofSpec(
    name="mako_p256_fn_inv",
    stack_limit=384,
    setup=_setup_binary_rw,
    call_handler=_fn_inv_flow_handler,
    postcond=_post_fn_inv,
    loops=(
        LoopInvariant(
            label=".Lp256_fn_inv_loop",
            invariant=_fn_inv_loop_inv,
            variant=lambda e, st: bv64(27) - st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
