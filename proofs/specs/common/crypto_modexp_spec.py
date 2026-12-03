"""100% formal machine-code proofs for src/common/crypto/modexp.S (EIP-198/2565/7883 0x05)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAX_LIMBS = 128
MAX_BYTES = 1024

BV64 = z3.BitVecSort(64)
_UF_NR = z3.Function("mont_nr_step", BV64, BV64, BV64)


def _disjoint(
    p1: z3.BitVecRef, s1: z3.BitVecRef, p2: z3.BitVecRef, s2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + s1, p2), z3.ULE(p2 + s2, p1))


def _disjoint_or_eq(
    p1: z3.BitVecRef, p2: z3.BitVecRef, sz: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(p1 == p2, z3.ULE(p1 + sz, p2), z3.ULE(p2 + sz, p1))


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


def _in_region(
    addr: z3.BitVecRef, nbytes: z3.BitVecRef, reg: MemRegion
) -> z3.BoolRef:
    return z3.And(
        z3.UGE(addr, reg.base),
        z3.ULE(nbytes, reg.length),
        z3.ULE(addr - reg.base, reg.length - nbytes),
    )


def _in_stack(st: SymState, addr: z3.BitVecRef, nbytes: z3.BitVecRef) -> z3.BoolRef:
    s_lo = st.stack_top - bv64(st.stack_limit)
    return z3.And(
        z3.UGE(addr, s_lo),
        z3.ULE(nbytes, bv64(st.stack_limit)),
        z3.ULE(addr - s_lo, bv64(st.stack_limit) - nbytes),
    )


def _check_dyn(
    st: SymState,
    addr: z3.BitVecRef,
    nbytes: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    allowed = [_in_stack(st, addr, nbytes)]
    for reg in st.regions:
        if (not writable) or reg.writable:
            allowed.append(_in_region(addr, nbytes, reg))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    kind = "w" if writable else "r"
    obligations.append((f"dyn_{kind}_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


# --- 1. Leaf multi-limb bigint primitives -----------------------------------

def _setup_from_be(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(MAX_LIMBS)))
    nbytes = st.regs[1] << bv64(3)
    st.path_conds.append(z3.ULE(st.regs[3], nbytes))
    st.regions.extend([
        MemRegion("limbs", st.regs[0], nbytes, writable=True),
        MemRegion("be", st.regs[2], st.regs[3], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], nbytes, st.regs[2], st.regs[3]))


register_spec(ProofSpec(
    name="mako_bigint_from_be",
    setup=_setup_from_be,
    loops=(
        LoopInvariant(
            label=".Lbi_fbe_zero",
            invariant=lambda e, st: z3.ULE(st.regs[4], e.regs[1]),
            variant=lambda e, st: e.regs[1] - st.regs[4],
            havoc_regs=(4,),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lbi_fbe_loop",
            invariant=lambda e, st: z3.ULE(st.regs[4], e.regs[3]),
            variant=lambda e, st: e.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6),
            havoc_mem=True,
        ),
    ),
))


def _setup_to_be(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[3], bv64(MAX_LIMBS)))
    nbytes = st.regs[3] << bv64(3)
    st.path_conds.append(z3.ULE(st.regs[1], nbytes))
    st.regions.extend([
        MemRegion("be", st.regs[0], st.regs[1], writable=True),
        MemRegion("limbs", st.regs[2], nbytes, writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], st.regs[1], st.regs[2], nbytes))


register_spec(ProofSpec(
    name="mako_bigint_to_be",
    setup=_setup_to_be,
    loops=(
        LoopInvariant(
            label=".Lbi_tbe_loop",
            invariant=lambda e, st: z3.ULE(st.regs[4], e.regs[1]),
            variant=lambda e, st: e.regs[1] - st.regs[4],
            havoc_regs=(4, 5, 6),
            havoc_mem=True,
        ),
    ),
))


def _setup_bi_is_zero(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[1], bv64(MAX_LIMBS)))
    st.regions.append(MemRegion("a", st.regs[0], st.regs[1] << bv64(3), writable=False))


register_spec(ProofSpec(
    name="mako_bigint_is_zero",
    setup=_setup_bi_is_zero,
    loops=(
        LoopInvariant(
            label=".Lbi_iz_loop",
            invariant=lambda e, st: z3.And(z3.ULE(st.regs[2], e.regs[1]), st.mem.eq_mem(e.mem)),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3, 4),
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_bi_cmp(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(MAX_LIMBS)))
    sz = st.regs[2] << bv64(3)
    st.regions.extend([
        MemRegion("a", st.regs[0], sz, writable=False),
        MemRegion("b", st.regs[1], sz, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bigint_cmp",
    setup=_setup_bi_cmp,
    loops=(
        LoopInvariant(
            label=".Lbi_cmp_loop",
            invariant=lambda e, st: z3.And(z3.ULE(st.regs[3], e.regs[2]), st.mem.eq_mem(e.mem)),
            variant=lambda e, st: st.regs[3],
            havoc_regs=(3, 4, 5),
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(-1), r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_bi_sub(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[3], bv64(MAX_LIMBS)))
    sz = st.regs[3] << bv64(3)
    st.regions.extend([
        MemRegion("dst", st.regs[0], sz, writable=True),
        MemRegion("a", st.regs[1], sz, writable=False),
        MemRegion("b", st.regs[2], sz, writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], sz))
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2], sz))


register_spec(ProofSpec(
    name="mako_bigint_sub",
    setup=_setup_bi_sub,
    loops=(
        LoopInvariant(
            label=".Lbi_sub_loop",
            invariant=lambda e, st: z3.And(
                z3.ULE(st.regs[4], e.regs[3]), z3.ULE(st.regs[5], bv64(1))
            ),
            variant=lambda e, st: e.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_bi_shl1(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(MAX_LIMBS)))
    sz = st.regs[2] << bv64(3)
    st.regions.extend([
        MemRegion("dst", st.regs[0], sz, writable=True),
        MemRegion("a", st.regs[1], sz, writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], sz))


register_spec(ProofSpec(
    name="mako_bigint_shl1",
    setup=_setup_bi_shl1,
    loops=(
        LoopInvariant(
            label=".Lbi_shl_loop",
            invariant=lambda e, st: z3.And(
                z3.ULE(st.regs[3], e.regs[2]), z3.ULE(st.regs[4], bv64(1))
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5, 6),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# --- 2. Shared compositional call handler for modexp helpers ----------------

def _modexp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    ml = bv64(MAX_LIMBS)
    if target == "mako_sha256_zero_bytes":
        _check_dyn(st, st.regs[0], st.regs[1], True, obligations, f"me_zb_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_zb_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        _check_dyn(st, st.regs[0], st.regs[2], True, obligations, f"me_cpd_0x{st.pc:x}")
        _check_dyn(st, st.regs[1], st.regs[2], False, obligations, f"me_cps_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_cp_{st.steps}")
        return
    if target in ("mako_u64_mul128", "mako_mont_n0inv"):
        clobber_caller_saved(st, f"me_s_{st.steps}")
        return
    if target == "mako_mont_nr_step":
        x, m0 = st.regs[0], st.regs[1]
        clobber_caller_saved(st, f"me_nr_{st.steps}")
        st.regs[0] = _UF_NR(x, m0)
        return
    if target == "mako_bigint_is_zero":
        obligations.append((f"me_izn_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(st.regs[1], ml))))
        _check_dyn(st, st.regs[0], st.regs[1] << bv64(3), False, obligations, f"me_iz_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_iz_{st.steps}")
        return
    if target == "mako_bigint_cmp":
        sz = st.regs[2] << bv64(3)
        obligations.append((f"me_cn_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(st.regs[2], ml))))
        _check_dyn(st, st.regs[0], sz, False, obligations, f"me_ca_0x{st.pc:x}")
        _check_dyn(st, st.regs[1], sz, False, obligations, f"me_cb_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_c_{st.steps}")
        return
    if target == "mako_bigint_sub":
        sz = st.regs[3] << bv64(3)
        obligations.append((f"me_sn_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(st.regs[3], ml))))
        _check_dyn(st, st.regs[0], sz, True, obligations, f"me_sd_0x{st.pc:x}")
        _check_dyn(st, st.regs[1], sz, False, obligations, f"me_sa_0x{st.pc:x}")
        _check_dyn(st, st.regs[2], sz, False, obligations, f"me_sb_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_s_{st.steps}")
        return
    if target in ("mako_bigint_shl1", "mako_bigint_shl1_mod"):
        sz = st.regs[2] << bv64(3)
        obligations.append((f"me_shn_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(st.regs[2], ml))))
        _check_dyn(st, st.regs[0], sz, True, obligations, f"me_shd_0x{st.pc:x}")
        _check_dyn(st, st.regs[1], sz, False, obligations, f"me_sha_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_sh_{st.steps}")
        return
    if target == "mako_bigint_mul_add_u64":
        n = st.regs[3]
        obligations.append((f"me_man_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(n, ml))))
        _check_dyn(st, st.regs[0], (n + bv64(1)) << bv64(3), True, obligations, f"mad_0x{st.pc:x}")
        _check_dyn(st, st.regs[1], n << bv64(3), False, obligations, f"maa_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_ma_{st.steps}")
        return
    if target == "mako_bigint_mod_reduce":
        vn, mn = st.regs[2], st.regs[4]
        ok = z3.And(z3.ULE(vn, bv64(256)), z3.UGT(mn, bv64(0)), z3.ULE(mn, ml))
        obligations.append((f"me_mrn_0x{st.pc:x}", z3.Implies(pcond, ok)))
        _check_dyn(st, st.regs[0], mn << bv64(3), True, obligations, f"mrr_0x{st.pc:x}")
        _check_dyn(st, st.regs[1], vn << bv64(3), False, obligations, f"mrv_0x{st.pc:x}")
        _check_dyn(st, st.regs[3], mn << bv64(3), False, obligations, f"mrm_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_mr_{st.steps}")
        return
    if target in ("mako_bigint_mul_mod", "mako_mont_mul"):
        n = st.regs[4]
        sz = n << bv64(3)
        ok = z3.And(z3.UGT(n, bv64(0)), z3.ULE(n, ml))
        obligations.append((f"me_mn_0x{st.pc:x}", z3.Implies(pcond, ok)))
        _check_dyn(st, st.regs[0], sz, True, obligations, f"mmd_0x{st.pc:x}")
        _check_dyn(st, st.regs[1], sz, False, obligations, f"mma_0x{st.pc:x}")
        _check_dyn(st, st.regs[2], sz, False, obligations, f"mmb_0x{st.pc:x}")
        _check_dyn(st, st.regs[3], sz, False, obligations, f"mmm_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_mm_{st.steps}")
        return
    if target == "mako_mont_mul_step":
        n = st.regs[4]
        ok = z3.And(z3.UGT(n, bv64(0)), z3.ULE(n, ml))
        obligations.append((f"me_msn_0x{st.pc:x}", z3.Implies(pcond, ok)))
        _check_dyn(st, st.regs[0], (n + bv64(2)) << bv64(3), True, obligations, f"mst_0x{st.pc:x}")
        _check_dyn(st, st.regs[2], n << bv64(3), False, obligations, f"msb_0x{st.pc:x}")
        _check_dyn(st, st.regs[3], n << bv64(3), False, obligations, f"msm_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_ms_{st.steps}")
        return
    if target == "mako_mont_r_r2":
        mn = st.regs[3]
        sz = mn << bv64(3)
        ok = z3.And(z3.UGT(mn, bv64(0)), z3.ULE(mn, ml))
        obligations.append((f"me_rrn_0x{st.pc:x}", z3.Implies(pcond, ok)))
        _check_dyn(st, st.regs[0], sz, True, obligations, f"rr1_0x{st.pc:x}")
        _check_dyn(st, st.regs[1], sz, True, obligations, f"rr2_0x{st.pc:x}")
        _check_dyn(st, st.regs[2], sz, False, obligations, f"rrm_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_rr_{st.steps}")
        return
    if target in ("mako_modexp_odd", "mako_modexp_even", "mako_modexp_limbs"):
        bn, elen, mn = st.regs[2], st.regs[4], st.regs[6]
        ok = z3.And(
            z3.ULE(bn, ml), z3.ULE(elen, bv64(MAX_BYTES)),
            z3.UGT(mn, bv64(0)), z3.ULE(mn, ml),
        )
        obligations.append((f"me_mln_0x{st.pc:x}", z3.Implies(pcond, ok)))
        _check_dyn(st, st.regs[0], mn << bv64(3), True, obligations, f"mlo_0x{st.pc:x}")
        _check_dyn(st, st.regs[1], bn << bv64(3), False, obligations, f"mlb_0x{st.pc:x}")
        _check_dyn(st, st.regs[3], elen, False, obligations, f"mle_0x{st.pc:x}")
        _check_dyn(st, st.regs[5], mn << bv64(3), False, obligations, f"mlm_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_ml_{st.steps}")
        return
    if target == "mako_modexp_read_slice":
        _check_dyn(st, st.regs[0], st.regs[1], True, obligations, f"rsd_0x{st.pc:x}")
        _check_dyn(st, st.regs[2], st.regs[3], False, obligations, f"rsi_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_rs_{st.steps}")
        return
    if target == "mako_modexp_read_len":
        outp = st.regs[3]
        _check_dyn(st, st.regs[0], st.regs[1], False, obligations, f"rli_0x{st.pc:x}")
        check_mem_access(st, outp, 8, True, obligations, f"rlo_0x{st.pc:x}")
        lv = z3.BitVec(f"rl_val_{st.steps}", 64)
        rv = z3.BitVec(f"rl_ret_{st.steps}", 64)
        ok_or_err = z3.Or(
            z3.And(rv == bv64(0), z3.ULE(lv, bv64(MAX_BYTES))),
            rv == bv64(-4),
        )
        st.path_conds.append(ok_or_err)
        st.mem = st.mem.store(outp, lv, 8)
        clobber_caller_saved(st, f"me_rl_{st.steps}")
        st.regs[0] = rv
        return
    if target == "mako_modexp_load_operand":
        want = st.regs[4]
        nl = z3.LShR(want + bv64(7), bv64(3))
        obligations.append((f"lo_w_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(want, bv64(MAX_BYTES)))))
        _check_dyn(st, st.regs[0], nl << bv64(3), True, obligations, f"lod_0x{st.pc:x}")
        _check_dyn(st, st.regs[1], st.regs[2], False, obligations, f"loi_0x{st.pc:x}")
        clobber_caller_saved(st, f"me_lo_{st.steps}")
        st.regs[0] = nl
        return
    if target == "mako_bigint_from_be":
        sz = st.regs[1] << bv64(3)
        _check_dyn(st, st.regs[0], sz, True, obligations, f"fbd_0x{st.pc:x}")
        _check_dyn(st, st.regs[2], st.regs[3], False, obligations, f"fbs_0x{st.pc:x}")
        ok = z3.And(z3.ULE(st.regs[1], ml), z3.ULE(st.regs[3], sz))
        obligations.append((f"me_fbn_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, f"me_fb_{st.steps}")
        return
    if target == "mako_bigint_to_be":
        sz = st.regs[3] << bv64(3)
        _check_dyn(st, st.regs[0], st.regs[1], True, obligations, f"tbd_0x{st.pc:x}")
        _check_dyn(st, st.regs[2], sz, False, obligations, f"tbs_0x{st.pc:x}")
        ok = z3.And(z3.ULE(st.regs[3], ml), z3.ULE(st.regs[1], sz))
        obligations.append((f"me_tbn_0x{st.pc:x}", z3.Implies(pcond, ok)))
        clobber_caller_saved(st, f"me_tb_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in modexp")


# --- 3. shl1_mod, mod_reduce, mul_add_u64, mul_mod --------------------------

def _setup_shl1_mod(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(MAX_LIMBS)))
    sz = st.regs[2] << bv64(3)
    st.regions.extend([
        MemRegion("a", st.regs[0], sz, writable=True),
        MemRegion("m", st.regs[1], sz, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bigint_shl1_mod",
    setup=_setup_shl1_mod,
    call_handler=_modexp_call_handler,
))


def _setup_mod_reduce(st: SymState) -> None:
    st.path_conds.append(z3.And(
        z3.ULE(st.regs[2], bv64(256)),
        z3.UGT(st.regs[4], bv64(0)),
        z3.ULE(st.regs[4], bv64(MAX_LIMBS)),
    ))
    st.regions.extend([
        MemRegion("rem", st.regs[0], st.regs[4] << bv64(3), writable=True),
        MemRegion("val", st.regs[1], st.regs[2] << bv64(3), writable=False),
        MemRegion("mod", st.regs[3], st.regs[4] << bv64(3), writable=False),
    ])


def _mr_inv_trim(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[3],
        st.regs[22] == e.regs[4],
        z3.ULE(st.regs[23], e.regs[2]),
    )


def _mr_inv_bits(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[3],
        st.regs[22] == e.regs[4],
        z3.ULE(st.regs[23], e.regs[2] << bv64(6)),
    )


register_spec(ProofSpec(
    name="mako_bigint_mod_reduce",
    setup=_setup_mod_reduce,
    call_handler=_modexp_call_handler,
    loops=(
        LoopInvariant(
            label=".Lmr_trim",
            invariant=_mr_inv_trim,
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 5, 6, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lmr_loop",
            invariant=_mr_inv_bits,
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 5, 6, 7, 8, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_mul_add_u64(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[3], bv64(MAX_LIMBS)))
    st.regions.extend([
        MemRegion("dst", st.regs[0], (st.regs[3] + bv64(1)) << bv64(3), writable=True),
        MemRegion("a", st.regs[1], st.regs[3] << bv64(3), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bigint_mul_add_u64",
    setup=_setup_mul_add_u64,
    loops=(
        LoopInvariant(
            label=".Lma_loop",
            invariant=lambda e, st: z3.ULE(st.regs[4], e.regs[3]),
            variant=lambda e, st: e.regs[3] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8, 9),
            havoc_mem=True,
        ),
    ),
))


def _setup_mul_mod(st: SymState) -> None:
    st.path_conds.append(z3.And(z3.UGT(st.regs[4], bv64(0)), z3.ULE(st.regs[4], bv64(MAX_LIMBS))))
    sz = st.regs[4] << bv64(3)
    st.regions.extend([
        MemRegion("dst", st.regs[0], sz, writable=True),
        MemRegion("a", st.regs[1], sz, writable=False),
        MemRegion("b", st.regs[2], sz, writable=False),
        MemRegion("m", st.regs[3], sz, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bigint_mul_mod",
    stack_limit=2176,
    setup=_setup_mul_mod,
    call_handler=_modexp_call_handler,
    loops=(
        LoopInvariant(
            label=".Lbmm_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 2112, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[24], e.regs[4]),
            ),
            variant=lambda e, st: e.regs[4] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 4. Montgomery n0inv, mul_step, mul, r_r2 -------------------------------

register_spec(ProofSpec(
    name="mako_mont_nr_step",
    postcond=lambda e, r: r.regs[0] == e.regs[0] * (bv64(2) - e.regs[0] * e.regs[1]),
))


def _post_n0inv(e: SymState, r: SymState) -> z3.BoolRef:
    m0 = e.regs[0]
    x = m0
    for _ in range(5):
        x = _UF_NR(x, m0)
    return r.regs[0] == (bv64(0) - x)


register_spec(ProofSpec(
    name="mako_mont_n0inv",
    call_handler=_modexp_call_handler,
    postcond=_post_n0inv,
))


def _setup_mont_step(st: SymState) -> None:
    n = st.regs[4]
    st.path_conds.append(z3.And(z3.UGT(n, bv64(0)), z3.ULE(n, bv64(MAX_LIMBS))))
    st.regions.extend([
        MemRegion("t", st.regs[0], (n + bv64(2)) << bv64(3), writable=True),
        MemRegion("b", st.regs[2], n << bv64(3), writable=False),
        MemRegion("m", st.regs[3], n << bv64(3), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_mont_mul_step",
    setup=_setup_mont_step,
    loops=(
        LoopInvariant(
            label=".Lmms_p1",
            invariant=lambda e, st: z3.ULE(st.regs[6], e.regs[4]),
            variant=lambda e, st: e.regs[4] - st.regs[6],
            havoc_regs=(6, 7, 8, 9, 10, 11),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lmms_p2",
            invariant=lambda e, st: z3.And(
                z3.UGE(st.regs[6], bv64(1)), z3.ULE(st.regs[6], e.regs[4])
            ),
            variant=lambda e, st: e.regs[4] - st.regs[6],
            havoc_regs=(6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
            havoc_mem=True,
        ),
    ),
))


def _setup_mont_mul(st: SymState) -> None:
    n = st.regs[4]
    st.path_conds.append(z3.And(z3.UGT(n, bv64(0)), z3.ULE(n, bv64(MAX_LIMBS))))
    sz = n << bv64(3)
    st.regions.extend([
        MemRegion("dst", st.regs[0], sz, writable=True),
        MemRegion("a", st.regs[1], sz, writable=False),
        MemRegion("b", st.regs[2], sz, writable=False),
        MemRegion("m", st.regs[3], sz, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_mont_mul",
    stack_limit=1200,
    setup=_setup_mont_mul,
    call_handler=_modexp_call_handler,
    loops=(
        LoopInvariant(
            label=".Lmm_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 1120, (19, 20, 21, 22, 23, 24, 25, 26)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                st.regs[24] == e.regs[5],
                z3.ULE(st.regs[25], e.regs[4]),
            ),
            variant=lambda e, st: e.regs[4] - st.regs[25],
            havoc_regs=(0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23, 24, 25, 26, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_mont_r_r2(st: SymState) -> None:
    mn = st.regs[3]
    st.path_conds.append(z3.And(z3.UGT(mn, bv64(0)), z3.ULE(mn, bv64(MAX_LIMBS))))
    sz = mn << bv64(3)
    st.regions.extend([
        MemRegion("r_out", st.regs[0], sz, writable=True),
        MemRegion("r2_out", st.regs[1], sz, writable=True),
        MemRegion("mod", st.regs[2], sz, writable=False),
    ])


def _mrr_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[23], e.regs[3] << bv64(6)),
    )


register_spec(ProofSpec(
    name="mako_mont_r_r2",
    setup=_setup_mont_r_r2,
    call_handler=_modexp_call_handler,
    loops=(
        LoopInvariant(
            label=".Lmrr_r1",
            invariant=_mrr_inv,
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lmrr_r2",
            invariant=_mrr_inv,
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 5. modexp_odd, modexp_even, modexp_limbs, slice/len/load, precompile ---

def _setup_modexp_limbs(st: SymState) -> None:
    bn, elen, mn = st.regs[2], st.regs[4], st.regs[6]
    st.path_conds.append(z3.And(
        z3.ULE(bn, bv64(MAX_LIMBS)),
        z3.ULE(elen, bv64(MAX_BYTES)),
        z3.UGT(mn, bv64(0)),
        z3.ULE(mn, bv64(MAX_LIMBS)),
    ))
    st.regions.extend([
        MemRegion("out", st.regs[0], mn << bv64(3), writable=True),
        MemRegion("base", st.regs[1], bn << bv64(3), writable=False),
        MemRegion("exp", st.regs[3], elen, writable=False),
        MemRegion("mod", st.regs[5], mn << bv64(3), writable=False),
    ])


def _meo_common(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 3200, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[3],
        st.regs[21] == e.regs[4],
        st.regs[22] == e.regs[5],
        st.regs[23] == e.regs[6],
    )


_MEO_HAVOC = (0, 1, 2, 3, 4, 5, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29)

register_spec(ProofSpec(
    name="mako_modexp_odd",
    stack_limit=3328,
    setup=_setup_modexp_limbs,
    call_handler=_modexp_call_handler,
    loops=(
        LoopInvariant(
            label=".Lmeo_byte",
            invariant=lambda e, st: z3.And(_meo_common(e, st), z3.ULE(st.regs[25], e.regs[4])),
            variant=lambda e, st: e.regs[4] - st.regs[25],
            havoc_regs=_MEO_HAVOC,
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lmeo_bit",
            invariant=lambda e, st: z3.And(
                _meo_common(e, st), z3.ULT(st.regs[25], e.regs[4]), z3.ULE(st.regs[27], bv64(8))
            ),
            variant=lambda e, st: st.regs[27],
            havoc_regs=_MEO_HAVOC,
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _mee_common(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 2176, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[3],
        st.regs[21] == e.regs[4],
        st.regs[22] == e.regs[5],
        st.regs[23] == e.regs[6],
    )


_MEE_HAVOC = (0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 24, 25, 26, 29)

register_spec(ProofSpec(
    name="mako_modexp_even",
    stack_limit=2304,
    setup=_setup_modexp_limbs,
    call_handler=_modexp_call_handler,
    loops=(
        LoopInvariant(
            label=".Lmee_byte",
            invariant=lambda e, st: z3.And(_mee_common(e, st), z3.ULE(st.regs[24], e.regs[4])),
            variant=lambda e, st: e.regs[4] - st.regs[24],
            havoc_regs=_MEE_HAVOC,
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lmee_bit",
            invariant=lambda e, st: z3.And(
                _mee_common(e, st), z3.ULT(st.regs[24], e.regs[4]), z3.ULE(st.regs[26], bv64(8))
            ),
            variant=lambda e, st: st.regs[26],
            havoc_regs=_MEE_HAVOC,
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


register_spec(ProofSpec(
    name="mako_modexp_limbs",
    setup=_setup_modexp_limbs,
    call_handler=_modexp_call_handler,
))


def _setup_read_slice(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("in", st.regs[2], st.regs[3], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_modexp_read_slice",
    setup=_setup_read_slice,
    loops=(
        LoopInvariant(
            label=".Lmrs_loop",
            invariant=lambda e, st: z3.ULE(st.regs[5], e.regs[1]),
            variant=lambda e, st: e.regs[1] - st.regs[5],
            havoc_regs=(5, 6, 7, 8),
            havoc_mem=True,
        ),
    ),
))


def _setup_read_len(st: SymState) -> None:
    st.regions.extend([
        MemRegion("in", st.regs[0], st.regs[1], writable=False),
        MemRegion("out_len", st.regs[3], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_modexp_read_len",
    setup=_setup_read_len,
    call_handler=_modexp_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(MAX_BYTES))),
        r.regs[0] == bv64(-4),
    ),
))


def _setup_load_operand(st: SymState) -> None:
    want = st.regs[4]
    st.path_conds.append(z3.ULE(want, bv64(MAX_BYTES)))
    nl = z3.LShR(want + bv64(7), bv64(3))
    st.regions.extend([
        MemRegion("limbs", st.regs[0], nl << bv64(3), writable=True),
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_modexp_load_operand",
    stack_limit=1152,
    setup=_setup_load_operand,
    call_handler=_modexp_call_handler,
    postcond=lambda e, r: r.regs[0] == z3.LShR(e.regs[4] + bv64(7), bv64(3)),
))


def _setup_precompile(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(MAX_BYTES), writable=True),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
        MemRegion("in", st.regs[2], st.regs[3], writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(MAX_BYTES), st.regs[1], bv64(8)))


register_spec(ProofSpec(
    name="mako_modexp_precompile",
    stack_limit=4352,
    setup=_setup_precompile,
    call_handler=_modexp_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-4)),
))
