"""100% formal machine-code proofs for src/proof/challenger/scanner.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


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


def _classify_expr(
    status: z3.BitVecRef,
    gtype: z3.BitVecRef,
    etype: z3.BitVecRef,
    tee: z3.BitVecRef,
    zk: z3.BitVecRef,
    cp1: z3.BitVecRef,
) -> z3.BitVecRef:
    active = z3.And(status == bv64(0), gtype == etype)
    return z3.If(
        z3.Not(active),
        bv64(0),
        z3.If(
            tee != bv64(0),
            z3.If(
                zk == bv64(0),
                bv64(1),
                z3.If(cp1 != bv64(0), bv64(2), bv64(4)),
            ),
            z3.If(zk != bv64(0), bv64(3), bv64(0)),
        ),
    )


register_spec(ProofSpec(
    name="mako_scan_classify_game",
    postcond=lambda e, st: st.regs[0] == _classify_expr(
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5]
    ),
))


def _setup_scb(st: SymState) -> None:
    st.regs[3] = bv64(0x1000_0000)
    st.regions.append(MemRegion("out", st.regs[3], bv64(8), True))


def _post_scb(e: SymState, st: SymState) -> z3.BoolRef:
    s, iv, idx, out = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    prod128 = z3.ZeroExt(64, iv) * z3.ZeroExt(64, idx)
    sum128 = z3.ZeroExt(64, s) + prod128
    mul_ovf = z3.Extract(127, 64, prod128) != bv64(0)
    add_ovf = z3.Extract(127, 64, sum128) != bv64(0)
    return z3.If(
        iv == bv64(0),
        st.regs[0] == bv64(-1),
        z3.If(
            z3.Or(mul_ovf, add_ovf),
            st.regs[0] == bv64(-2),
            z3.And(
                st.regs[0] == bv64(0),
                load_le(st.mem, out, 8) == z3.Extract(63, 0, sum128),
            ),
        ),
    )


register_spec(ProofSpec(name="mako_scan_checkpoint_block", setup=_setup_scb, postcond=_post_scb))


def _setup_svr(st: SymState) -> None:
    st.regs[3] = bv64(0x1000_0000)
    st.regions.append(MemRegion("out", st.regs[3], bv64(8), True))


def _post_svr(e: SymState, st: SymState) -> z3.BoolRef:
    s, end, iv, out = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    diff = end - s
    q = z3.If(iv == bv64(0), bv64(0), z3.UDiv(diff, iv))
    rem = diff - q * iv
    non_empty = z3.And(iv != bv64(0), z3.UGT(end, s))
    return z3.If(
        z3.Not(non_empty),
        st.regs[0] == bv64(-1),
        z3.If(
            rem == bv64(0),
            z3.And(st.regs[0] == bv64(0), load_le(st.mem, out, 8) == q),
            st.regs[0] == bv64(-1),
        ),
    )


register_spec(ProofSpec(name="mako_scan_validate_range", setup=_setup_svr, postcond=_post_svr))


def _scan_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_b256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"sc_eqa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sc_eqb_0x{st.pc:x}")
        clobber_caller_saved(st, f"eq_{st.steps}")
        return
    if target == "mako_scan_classify_game":
        res = _classify_expr(
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
        )
        clobber_caller_saved(st, f"cls_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_scan_decide_action":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"sc_dg_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"sc_dr_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"sc_dc_0x{st.pc:x}")
        out_p = st.regs[3]
        cat_sym = z3.BitVec(f"cat_{st.steps}", 64)
        st.mem.store(out_p, cat_sym, 8)
        clobber_caller_saved(st, f"da_{st.steps}")
        return
    if target == "mako_anchor_eval_preflight":
        fl, anc, gam = st.regs[0], st.regs[1], st.regs[2]
        perm = (fl & bv64(3)) != bv64(0)
        paused = (fl & bv64(8)) != bv64(0)
        req = (fl & bv64(4 | 16 | 32)) == bv64(4 | 16 | 32)
        res = z3.If(
            perm,
            bv64(1),
            z3.If(paused, bv64(2), z3.If(z3.And(req, z3.UGT(gam, anc)), bv64(0), bv64(3))),
        )
        clobber_caller_saved(st, f"pf_{st.steps}")
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected target {target}")


def _setup_sfm(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regs[3] = bv64(0x3000_0000)
    st.regions.append(MemRegion("claimed", st.regs[0], bv64(256 * 32), False))
    st.regions.append(MemRegion("expected", st.regs[1], bv64(256 * 32), False))
    st.regions.append(MemRegion("out_idx", st.regs[3], bv64(8), True))


register_spec(ProofSpec(
    name="mako_scan_find_first_mismatch",
    setup=_setup_sfm,
    precond=lambda e: z3.ULE(e.regs[2], bv64(256)),
    call_handler=_scan_call,
    loops=(
        LoopInvariant(
            label=".Lsfm_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
        z3.Implies(st.regs[0] == bv64(1), z3.ULT(load_le(st.mem, e.regs[3], 8), e.regs[2])),
    ),
))


def _setup_sda(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[2] = bv64(0x2000_0000)
    st.regs[3] = bv64(0x3000_0000)
    st.regions.append(MemRegion("game", st.regs[0], bv64(128), False))
    st.regions.append(MemRegion("exp_root", st.regs[2], bv64(32), False))
    st.regions.append(MemRegion("out_cat", st.regs[3], bv64(8), True))


register_spec(ProofSpec(
    name="mako_scan_decide_action",
    setup=_setup_sda,
    call_handler=_scan_call,
    postcond=lambda e, st: z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
        z3.Implies(
            st.regs[0] == bv64(1),
            z3.And(
                z3.UGE(load_le(st.mem, e.regs[3], 8), bv64(1)),
                z3.ULE(load_le(st.mem, e.regs[3], 8), bv64(4)),
            ),
        ),
        z3.Implies(st.regs[0] == bv64(0), load_le(st.mem, e.regs[3], 8) == bv64(0)),
    ),
))


def _setup_sw(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[1] = bv64(0x2000_0000)
    st.regs[4] = bv64(0x3000_0000)
    st.regs[6] = bv64(0x4000_0000)
    st.regions.append(MemRegion("games", st.regs[0], bv64(64 * 128), False))
    st.regions.append(MemRegion("roots", st.regs[1], bv64(64 * 32), False))
    st.regions.append(MemRegion("actions", st.regs[4], bv64(64 * 32), True))
    st.regions.append(MemRegion("out_n", st.regs[6], bv64(8), True))


register_spec(ProofSpec(
    name="mako_scan_window",
    setup=_setup_sw,
    precond=lambda e: z3.And(z3.ULE(e.regs[2], bv64(64)), z3.ULE(e.regs[5], bv64(64))),
    call_handler=_scan_call,
    loops=(
        LoopInvariant(
            label=".Lsw_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 112, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                st.regs[24] == e.regs[5],
                st.regs[25] == e.regs[6],
                z3.ULE(st.regs[26], e.regs[2]),
                z3.ULE(st.regs[27], e.regs[5]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[26],
            havoc_regs=(0, 1, 2, 3, 8, 9, 10, 11, 12, 13, 14, 26, 27, 28, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(-2)),
        z3.ULE(load_le(st.mem, e.regs[6], 8), e.regs[5]),
    ),
))


def _setup_sna(st: SymState) -> None:
    st.regs[0] = bv64(0x1000_0000)
    st.regs[4] = bv64(0x2000_0000)
    st.regions.append(MemRegion("games", st.regs[0], bv64(64 * 128), False))
    st.regions.append(MemRegion("out_idx", st.regs[4], bv64(8), True))


register_spec(ProofSpec(
    name="mako_scan_select_next_anchor",
    setup=_setup_sna,
    precond=lambda e: z3.ULE(e.regs[1], bv64(64)),
    call_handler=_scan_call,
    loops=(
        LoopInvariant(
            label=".Lsna_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                z3.ULE(st.regs[24], e.regs[1]),
                z3.Or(st.regs[25] == bv64(0), st.regs[25] == bv64(1)),
                z3.Implies(st.regs[25] == bv64(1), z3.ULT(st.regs[26], e.regs[1])),
                z3.UGE(st.regs[27], e.regs[3]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[24],
            havoc_regs=(0, 1, 2, 8, 9, 24, 25, 26, 27, 28, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
        z3.Implies(st.regs[0] == bv64(1), z3.ULT(load_le(st.mem, e.regs[4], 8), e.regs[1])),
    ),
))
