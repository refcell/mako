"""100% formal machine-code proofs for src/proof/client/journal.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_FULL = bv64(-14)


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


# --- 1. mako_proof_sampler_init ---

register_spec(ProofSpec(
    name="mako_proof_sampler_init",
    setup=lambda st: st.regions.append(MemRegion("samp", st.regs[0], bv64(40), writable=True)),
    postcond=lambda e, r: z3.If(
        e.regs[1] == bv64(0),
        z3.And(r.regs[0] == _MAKO_ERR_INVALID, r.mem.eq_mem(e.mem)),
        z3.And(
            r.regs[0] == _MAKO_OK,
            load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
            load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(32), 8) == bv64(0),
        ),
    ),
))


# --- 2. mako_proof_sampler_push ---

def _setup_sampler_push(st: SymState) -> None:
    sp_p = st.regs[0]
    roots_p = z3.BitVec("sp_roots", 64)
    cap = z3.BitVec("sp_cap", 64)
    rlen = z3.BitVec("sp_len", 64)
    st.sym_addrs.update({"roots_p": roots_p, "cap": cap, "rlen": rlen})
    st.regions.append(MemRegion("samp", sp_p, bv64(40), writable=True))
    st.regions.append(MemRegion("root", st.regs[1], bv64(32), writable=False))
    st.regions.append(MemRegion("roots", roots_p, cap << bv64(5), writable=True))


register_spec(ProofSpec(
    name="mako_proof_sampler_push",
    setup=_setup_sampler_push,
    precond=lambda st: z3.And(
        load_le(st.mem, st.regs[0] + bv64(16), 8) == st.sym_addrs["roots_p"],
        load_le(st.mem, st.regs[0] + bv64(24), 8) == st.sym_addrs["cap"],
        load_le(st.mem, st.regs[0] + bv64(32), 8) == st.sym_addrs["rlen"],
        z3.ULE(st.sym_addrs["cap"], bv64(1 << 20)),
        z3.ULE(st.sym_addrs["rlen"], st.sym_addrs["cap"]),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_FULL,
    ),
))


# --- 3. mako_proof_sampler_finish ---

register_spec(ProofSpec(
    name="mako_proof_sampler_finish",
    setup=lambda st: (
        st.regions.append(MemRegion("samp", st.regs[0], bv64(40), writable=False)),
        st.regions.append(MemRegion("out_cnt", st.regs[1], bv64(8), writable=True)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 4. mako_proof_schedule_next_link ---

def _be64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(8)])


def _sched_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"snl_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"snl_i_0x{st.pc:x}")
        obligations.append((f"snl_len_0x{st.pc:x}", z3.Implies(pcond, st.regs[2] == bv64(96))))
        clobber_caller_saved(st, f"k256_{st.steps}")
        return
    if target == "mako_proof_schedule_pinned_count":
        cnt = st.regs[1]
        clobber_caller_saved(st, f"spc_{st.steps}")
        res = z3.BitVec(f"spc_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, cnt))
        st.regs[0] = res
        return
    if target == "mako_proof_schedule_next_link":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"sp_nl_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sp_nl_i_0x{st.pc:x}")
        clobber_caller_saved(st, f"snl_{st.steps}")
        return
    if target == "mako_keccak_init":
        check_mem_access(st, st.regs[0], 208, True, obligations, f"jh_ki_0x{st.pc:x}")
        clobber_caller_saved(st, f"ki_{st.steps}")
        return
    if target == "mako_keccak_update":
        check_mem_access(st, st.regs[0], 208, True, obligations, f"jh_ku_0x{st.pc:x}")
        clobber_caller_saved(st, f"ku_{st.steps}")
        return
    if target == "mako_keccak_final":
        check_mem_access(st, st.regs[0], 208, True, obligations, f"jh_kf_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"jh_kf_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"kf_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


register_spec(ProofSpec(
    name="mako_proof_schedule_next_link",
    setup=lambda st: (
        st.regions.append(MemRegion("out", st.regs[0], bv64(32), writable=True)),
        st.regions.append(MemRegion("prev", st.regs[1], bv64(32), writable=False)),
    ),
    call_handler=_sched_call,
))


# --- 5. mako_proof_schedule_pinned_count & mako_proof_schedule_pin ---

register_spec(ProofSpec(
    name="mako_proof_schedule_pinned_count",
    setup=lambda st: st.regions.append(
        MemRegion("ts", st.regs[0], st.regs[1] << bv64(3), writable=False)
    ),
    precond=lambda st: z3.ULE(st.regs[1], bv64(64)),
    loops=(
        LoopInvariant(
            label=".Lpspc_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], e.regs[1]),
                z3.ULE(st.regs[4], st.regs[3]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[3],
            havoc_regs=(3, 4, 5),
        ),
    ),
    postcond=lambda e, r: z3.And(z3.ULE(r.regs[0], e.regs[1]), r.mem.eq_mem(e.mem)),
))

register_spec(ProofSpec(
    name="mako_proof_schedule_pin",
    setup=lambda st: (
        st.regions.append(MemRegion("out_id", st.regs[0], bv64(32), writable=True)),
        st.regions.append(MemRegion("ts", st.regs[1], st.regs[2] << bv64(3), writable=False)),
    ),
    precond=lambda st: z3.ULE(st.regs[2], bv64(64)),
    call_handler=_sched_call,
    loops=(
        LoopInvariant(
            label=".Lpsp_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], e.regs[2]),
                z3.ULE(st.regs[22], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 6. mako_proof_journal_hash ---

register_spec(ProofSpec(
    name="mako_proof_journal_hash",
    stack_limit=384,
    setup=lambda st: (
        st.regions.append(MemRegion("out", st.regs[0], bv64(32), writable=True)),
        st.regions.append(MemRegion("boot", st.regs[1], bv64(128), writable=False)),
        st.regions.append(MemRegion("sched", st.regs[2], bv64(32), writable=False)),
        st.regions.append(MemRegion("proposer", st.regs[3], bv64(20), writable=False)),
        st.regions.append(MemRegion("interms", st.regs[4], st.regs[5] << bv64(5), writable=False)),
    ),
    precond=lambda st: z3.ULE(st.regs[5], bv64(1 << 20)),
    call_handler=_sched_call,
))
