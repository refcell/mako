"""100% formal machine-code proofs for src/common/crypto/bn254_tower.S (F_p2, F_p6, F_p12)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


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


def _tower_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    sz_map_2 = {
        "mako_bn254_fp_neg": 32, "mako_bn254_fp_sqr": 32,
        "mako_bn254_fp_inv": 32, "mako_bn254_fp_mul8": 32,
        "mako_bn254_fp2_neg": 64, "mako_bn254_fp2_conj": 64,
        "mako_bn254_fp2_sqr": 64, "mako_bn254_fp2_mul_xi": 64, "mako_bn254_fp2_inv": 64,
        "mako_bn254_fp6_neg": 192, "mako_bn254_fp6_mul_v": 192, "mako_bn254_fp6_inv": 192,
        "mako_bn254_fp12_sqr": 384, "mako_bn254_fp12_sqr_complex": 384,
    }
    sz_map_3 = {
        "mako_bn254_fp_add": 32, "mako_bn254_fp_sub": 32, "mako_bn254_fp_mul": 32,
        "mako_bn254_fp2_add": 64, "mako_bn254_fp2_sub": 64, "mako_bn254_fp2_mul": 64,
        "mako_bn254_fp6_add": 192, "mako_bn254_fp6_sub": 192, "mako_bn254_fp6_mul": 192,
        "mako_bn254_fp6_mul_karatsuba": 192,
        "mako_bn254_fp12_mul": 384,
    }
    if target in sz_map_2:
        sz = sz_map_2[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"tw2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"tw2a_0x{st.pc:x}")
        clobber_caller_saved(st, f"tw2_{st.steps}")
        return
    if target in sz_map_3:
        sz = sz_map_3[target]
        check_mem_access(st, st.regs[0], sz, True, obligations, f"tw3d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"tw3a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], sz, False, obligations, f"tw3b_0x{st.pc:x}")
        clobber_caller_saved(st, f"tw3_{st.steps}")
        return
    if target == "mako_bn254_fp2_cross":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"twcr0_0x{st.pc:x}")
        for i in range(1, 5):
            check_mem_access(st, st.regs[i], 64, False, obligations, f"twcr{i}_0x{st.pc:x}")
        clobber_caller_saved(st, f"twcr_{st.steps}")
        return
    if target == "mako_u256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"twiz_0x{st.pc:x}")
        clobber_caller_saved(st, f"twiz_{st.steps}")
        r = z3.BitVec(f"twiz_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_u256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"tweqa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"tweqb_0x{st.pc:x}")
        clobber_caller_saved(st, f"tweq_{st.steps}")
        r = z3.BitVec(f"tweq_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(r, bv64(1)))
        st.regs[0] = r
        return
    if target == "mako_sha256_copy_bytes":
        n = st.regs[2]
        obligations.append((
            f"twcp_n_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(n == bv64(128), n == bv64(192), n == bv64(384))),
        ))
        n_val = z3.simplify(n)
        nb = n_val.as_long() if z3.is_bv_value(n_val) else 192
        check_mem_access(st, st.regs[0], nb, True, obligations, f"twcpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], nb, False, obligations, f"twcps_0x{st.pc:x}")
        clobber_caller_saved(st, f"twcp_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bn254_tower")


def _setup_ro1(sz: int):
    def _s(st: SymState) -> None:
        st.regions.append(MemRegion("a", st.regs[0], bv64(sz), writable=False))
    return _s


def _setup_ro2(sz: int):
    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("a", st.regs[0], bv64(sz), writable=False),
            MemRegion("b", st.regs[1], bv64(sz), writable=False),
        ])
    return _s


def _setup_rw2(sz: int):
    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(sz), writable=True),
            MemRegion("a", st.regs[1], bv64(sz), writable=False),
        ])
        st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], sz))
    return _s


def _setup_rw3(sz: int):
    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(sz), writable=True),
            MemRegion("a", st.regs[1], bv64(sz), writable=False),
            MemRegion("b", st.regs[2], bv64(sz), writable=False),
        ])
        st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], sz))
        st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2], sz))
    return _s


# F_p2 specs
for _fn in ("mako_bn254_fp2_add", "mako_bn254_fp2_sub", "mako_bn254_fp2_mul"):
    register_spec(ProofSpec(name=_fn, setup=_setup_rw3(64), call_handler=_tower_handler))

for _fn in ("mako_bn254_fp2_neg", "mako_bn254_fp2_conj", "mako_bn254_fp2_sqr",
            "mako_bn254_fp2_mul_xi", "mako_bn254_fp2_inv"):
    register_spec(ProofSpec(name=_fn, setup=_setup_rw2(64), call_handler=_tower_handler))

register_spec(ProofSpec(
    name="mako_bn254_fp2_is_zero",
    setup=_setup_ro1(64),
    call_handler=_tower_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bn254_fp2_eq",
    setup=_setup_ro2(64),
    call_handler=_tower_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bn254_fp2_cross",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("a0", st.regs[1], bv64(64), writable=False),
        MemRegion("a1", st.regs[2], bv64(64), writable=False),
        MemRegion("b0", st.regs[3], bv64(64), writable=False),
        MemRegion("b1", st.regs[4], bv64(64), writable=False),
    ]),
    call_handler=_tower_handler,
))


# F_p6 specs
for _fn, _stk in (("mako_bn254_fp6_add", 256), ("mako_bn254_fp6_sub", 256),
                  ("mako_bn254_fp6_mul", 640)):
    register_spec(ProofSpec(
        name=_fn, stack_limit=_stk, setup=_setup_rw3(192), call_handler=_tower_handler
    ))

for _fn, _stk in (("mako_bn254_fp6_neg", 256), ("mako_bn254_fp6_mul_v", 288),
                  ("mako_bn254_fp6_inv", 416)):
    register_spec(ProofSpec(
        name=_fn, stack_limit=_stk, setup=_setup_rw2(192), call_handler=_tower_handler
    ))

# F_p12 specs
register_spec(ProofSpec(
    name="mako_bn254_fp12_mul",
    stack_limit=896,
    setup=_setup_rw3(384),
    call_handler=_tower_handler,
))

for _fn, _stk in (("mako_bn254_fp12_sqr", 256), ("mako_bn254_fp12_conj", 256),
                  ("mako_bn254_fp12_inv", 480), ("mako_bn254_fp12_frob_p", 256)):
    register_spec(ProofSpec(
        name=_fn, stack_limit=_stk, setup=_setup_rw2(384), call_handler=_tower_handler
    ))

register_spec(ProofSpec(
    name="mako_bn254_fp12_pow_u",
    stack_limit=896,
    setup=_setup_rw2(384),
    call_handler=_tower_handler,
    loops=(
        LoopInvariant(
            label=".Lf12_pu_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 816, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[21], bv64(62)),
            ),
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

def _setup_fp12_is_one(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(384), writable=False))
    r1 = z3.BitVec("sym_mako_bn254_r1", 64)
    st.sym_addrs["mako_bn254_r1"] = r1
    st.regions.append(MemRegion("bn254_r1", r1, bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_bn254_fp12_is_one",
    setup=_setup_fp12_is_one,
    call_handler=_tower_handler,
    loops=(
        LoopInvariant(
            label=".Lf12_one_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[20], bv64(1)),
                z3.UGE(st.regs[21], bv64(1)),
                z3.ULE(st.regs[21], bv64(12)),
            ),
            variant=lambda e, st: bv64(12) - st.regs[21],
            havoc_regs=(0, 1, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))
