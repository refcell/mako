"""100% formal machine-code proofs for src/consensus/protocol/sysconfig.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_SYSCFG_SIZE = 160


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _be32(v32: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        z3.Extract(7, 0, v32),
        z3.Extract(15, 8, v32),
        z3.Extract(23, 16, v32),
        z3.Extract(31, 24, v32),
    )


def _be64(v64: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v64) for i in range(8)])


def _syscfg_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_syscfg_check_ecotone_scalar":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ces_0x{st.pc:x}")
        tag = f"ces_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_syscfg_check_log_hdr":
        dlen = st.regs[2]
        check_mem_access(st, st.regs[0], 96, False, obligations, f"clh_t_0x{st.pc:x}")
        tag = f"clh_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        ok_1 = z3.And(res == bv64(1), dlen == bv64(128))
        ok_o = z3.And(res != bv64(1), z3.ULE(res, bv64(7)), dlen == bv64(96))
        err = z3.Or(res == bv64(-1), res == bv64(-4))
        st.path_conds.append(z3.Or(ok_1, ok_o, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_syscfg_apply_gas_config":
        check_mem_access(st, st.regs[0], _SYSCFG_SIZE, True, obligations, f"agc_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"agc_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"agc_{st.steps}")
        st.regs[0] = bv64(1)
        return
    if target == "mako_syscfg_apply_post_holocene":
        check_mem_access(st, st.regs[0], _SYSCFG_SIZE, True, obligations, f"aph_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"aph_d_0x{st.pc:x}")
        tag = f"aph_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(res, bv64(4)), z3.ULE(res, bv64(7))),
            res == bv64(-1),
        ))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_hol_enc(e: SymState, r: SymState) -> z3.BoolRef:
    out, d, el, dd, de = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    use_def = z3.And(d == bv64(0), el == bv64(0))
    bad = z3.And(z3.Not(use_def), z3.Or(d == bv64(0), el == bv64(0)))
    ed = z3.Extract(31, 0, z3.If(use_def, dd, d))
    ee = z3.Extract(31, 0, z3.If(use_def, de, el))
    ok = z3.And(
        r.regs[0] == bv64(9),
        load_le(r.mem, out, 1) == z3.BitVecVal(0, 8),
        load_le(r.mem, out + bv64(1), 4) == _be32(ed),
        load_le(r.mem, out + bv64(5), 4) == _be32(ee),
    )
    return z3.If(bad, r.regs[0] == bv64(-1), ok)


def _post_hol_dec(e: SymState, r: SymState) -> z3.BoolRef:
    od, oe, buf, blen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    ok = z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, od, 4) == _be32(load_le(e.mem, buf + bv64(1), 4)),
        load_le(r.mem, oe, 4) == _be32(load_le(e.mem, buf + bv64(5), 4)),
    )
    return z3.If(
        blen != bv64(9),
        r.regs[0] == bv64(-4),
        z3.If(load_le(e.mem, buf, 1) != z3.BitVecVal(0, 8), r.regs[0] == bv64(-1), ok),
    )


def _post_jov_enc(e: SymState, r: SymState) -> z3.BoolRef:
    out, d, el, dd, de, mbf = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5]
    use_def = z3.And(d == bv64(0), el == bv64(0))
    bad = z3.And(z3.Not(use_def), z3.Or(d == bv64(0), el == bv64(0)))
    ed = z3.Extract(31, 0, z3.If(use_def, dd, d))
    ee = z3.Extract(31, 0, z3.If(use_def, de, el))
    ok = z3.And(
        r.regs[0] == bv64(17),
        load_le(r.mem, out, 1) == z3.BitVecVal(1, 8),
        load_le(r.mem, out + bv64(1), 4) == _be32(ed),
        load_le(r.mem, out + bv64(5), 4) == _be32(ee),
        load_le(r.mem, out + bv64(9), 8) == _be64(mbf),
    )
    return z3.If(bad, r.regs[0] == bv64(-1), ok)


def _post_jov_dec(e: SymState, r: SymState) -> z3.BoolRef:
    od, oe, om, buf, blen = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    ok = z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, od, 4) == _be32(load_le(e.mem, buf + bv64(1), 4)),
        load_le(r.mem, oe, 4) == _be32(load_le(e.mem, buf + bv64(5), 4)),
        load_le(r.mem, om, 8) == _be64(load_le(e.mem, buf + bv64(9), 8)),
    )
    return z3.If(
        blen != bv64(17),
        r.regs[0] == bv64(-4),
        z3.If(load_le(e.mem, buf, 1) != z3.BitVecVal(1, 8), r.regs[0] == bv64(-1), ok),
    )


def _setup_log_hdr(st: SymState) -> None:
    t0 = z3.BitVec("sym_L_syscfg_topic0", 64)
    st.sym_addrs["L_syscfg_topic0"] = t0
    st.regions.extend([
        MemRegion("topics", st.regs[0], bv64(96), writable=False),
        MemRegion("data", st.regs[1], st.regs[2], writable=False),
        MemRegion("t0_ro", t0, bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_holocene_extra_encode",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[0], bv64(9), writable=True)),
    postcond=_post_hol_enc,
))
register_spec(ProofSpec(
    name="mako_holocene_extra_decode",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("od", st.regs[0], bv64(4), writable=True),
            MemRegion("oe", st.regs[1], bv64(4), writable=True),
            MemRegion("buf", st.regs[2], st.regs[3], writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(4), st.regs[1], bv64(4))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(4), st.regs[2], st.regs[3])),
        st.path_conds.append(_disjoint_dyn(st.regs[1], bv64(4), st.regs[2], st.regs[3])),
    ),
    postcond=_post_hol_dec,
))
register_spec(ProofSpec(
    name="mako_jovian_extra_encode",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[0], bv64(17), writable=True)),
    postcond=_post_jov_enc,
))
register_spec(ProofSpec(
    name="mako_jovian_extra_decode",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("od", st.regs[0], bv64(4), writable=True),
            MemRegion("oe", st.regs[1], bv64(4), writable=True),
            MemRegion("om", st.regs[2], bv64(8), writable=True),
            MemRegion("buf", st.regs[3], st.regs[4], writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(4), st.regs[1], bv64(4))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(4), st.regs[2], bv64(8))),
        st.path_conds.append(_disjoint_dyn(st.regs[1], bv64(4), st.regs[2], bv64(8))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(4), st.regs[3], st.regs[4])),
        st.path_conds.append(_disjoint_dyn(st.regs[1], bv64(4), st.regs[3], st.regs[4])),
        st.path_conds.append(_disjoint_dyn(st.regs[2], bv64(8), st.regs[3], st.regs[4])),
    ),
    postcond=_post_jov_dec,
))
register_spec(ProofSpec(
    name="mako_syscfg_check_log_hdr",
    setup=_setup_log_hdr,
    postcond=lambda e, r: z3.And(
        z3.Or(
            z3.And(r.regs[0] == bv64(1), e.regs[2] == bv64(128)),
            z3.And(r.regs[0] != bv64(1), z3.ULE(r.regs[0], bv64(7)), e.regs[2] == bv64(96)),
            r.regs[0] == bv64(-4),
            r.regs[0] == bv64(-1),
        ),
        r.mem.eq_mem(e.mem),
    ),
))
register_spec(ProofSpec(
    name="mako_syscfg_apply_gas_config",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("sc", st.regs[0], bv64(_SYSCFG_SIZE), writable=True),
            MemRegion("data", st.regs[1], bv64(128), writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SYSCFG_SIZE), st.regs[1], bv64(128))),
    ),
    call_handler=_syscfg_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(1),
))
register_spec(ProofSpec(
    name="mako_syscfg_apply_post_holocene",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("sc", st.regs[0], bv64(_SYSCFG_SIZE), writable=True),
            MemRegion("data", st.regs[1], bv64(96), writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SYSCFG_SIZE), st.regs[1], bv64(96))),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(4)), z3.ULE(r.regs[0], bv64(7))),
        r.regs[0] == bv64(-1),
    ),
))

register_spec(ProofSpec(
    name="mako_syscfg_apply_log",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("sc", st.regs[0], bv64(_SYSCFG_SIZE), writable=True),
            MemRegion("topics", st.regs[1], bv64(96), writable=False),
            MemRegion("data", st.regs[2], st.regs[3], writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SYSCFG_SIZE), st.regs[1], bv64(96))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SYSCFG_SIZE), st.regs[2], st.regs[3])),
    ),
    call_handler=_syscfg_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], bv64(7)), r.regs[0] == bv64(-4), r.regs[0] == bv64(-1)
    ),
))
