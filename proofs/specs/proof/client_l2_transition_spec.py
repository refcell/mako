"""100% formal machine-code proofs for src/proof/client/l2_transition.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_BOUNDS = bv64(-4)
_MAKO_ERR_IO = bv64(-12)
_MAKO_ERR_FULL = bv64(-14)
_MAKO_ERR_CRYPTO = bv64(-15)
_MAKO_ERR_UNSUPPORTED = bv64(-16)
_MAKO_ERR_NOT_FOUND = bv64(-5)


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


# --- 1. mako_proof_tr_validate_step ---

def _setup_validate_step(st: SymState) -> None:
    st.regions.append(MemRegion("prev", st.regs[0], bv64(128), writable=False))
    st.regions.append(MemRegion("next", st.regs[1], bv64(128), writable=False))


def _post_validate_step(e: SymState, r: SymState) -> z3.BoolRef:
    prev_num = load_le(e.mem, e.regs[0] + bv64(96), 8)
    prev_ts = load_le(e.mem, e.regs[0] + bv64(104), 8)
    prev_l1 = load_le(e.mem, e.regs[0] + bv64(112), 8)
    next_num = load_le(e.mem, e.regs[1] + bv64(96), 8)
    next_ts = load_le(e.mem, e.regs[1] + bv64(104), 8)
    next_l1 = load_le(e.mem, e.regs[1] + bv64(112), 8)
    next_gas = load_le(e.mem, e.regs[1] + bv64(120), 8)
    bt = e.regs[2]
    gl = e.regs[3]
    num_ok = z3.And(prev_num != bv64((1 << 64) - 1), next_num == prev_num + bv64(1))
    ts_sum = prev_ts + bt
    ts_ok = z3.And(bt != bv64(0), z3.UGE(ts_sum, prev_ts), next_ts == ts_sum)
    valid = z3.And(num_ok, ts_ok, z3.UGE(next_l1, prev_l1), z3.ULE(next_gas, gl))
    return z3.And(
        r.regs[0] == z3.If(valid, _MAKO_OK, _MAKO_ERR_INVALID),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_proof_tr_validate_step",
    setup=_setup_validate_step,
    postcond=_post_validate_step,
))


# --- Shared compositional call handler ---

def _tr_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mpt_verify_l2_withdrawals_root":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"l2w_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"l2w_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"l2w_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"l2w_{st.steps}")
        res = z3.BitVec(f"l2w_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_NOT_FOUND,
            res == _MAKO_ERR_CRYPTO,
        ))
        st.regs[0] = res
        return
    if target == "mako_preimage_key_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"keq_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"keq_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"keq_{st.steps}")
        res = z3.BitVec(f"keq_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_proof_output_root_v0":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"or_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"or_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"or_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"or_h_0x{st.pc:x}")
        clobber_caller_saved(st, f"or_{st.steps}")
        return
    if target == "mako_preimage_copy_ret":
        n = z3.simplify(st.regs[2])
        if z3.is_bv_value(n):
            nb = n.as_long()
            check_mem_access(st, st.regs[0], nb, True, obligations, f"cp_d_0x{st.pc:x}")
            check_mem_access(st, st.regs[1], nb, False, obligations, f"cp_s_0x{st.pc:x}")
        ret_v = st.regs[3]
        clobber_caller_saved(st, f"cp_{st.steps}")
        st.regs[0] = ret_v
        return
    if target == "mako_proof_client_step":
        check_mem_access(st, st.regs[0], 24, False, obligations, f"cs_cb_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"cs_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"cs_t_0x{st.pc:x}")
        clobber_caller_saved(st, f"cs_{st.steps}")
        res = z3.BitVec(f"cs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_IO))
        st.regs[0] = res
        return
    if target == "mako_proof_tr_validate_step":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"vs_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"vs_n_0x{st.pc:x}")
        clobber_caller_saved(st, f"vs_{st.steps}")
        res = z3.BitVec(f"vs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_proof_tr_apply_batch":
        check_mem_access(st, st.regs[0], 24, False, obligations, f"ab_cb_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"ab_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"ab_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 32, True, obligations, f"ab_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"ab_{st.steps}")
        res = z3.BitVec(f"ab_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_IO))
        st.regs[0] = res
        return
    if target == "mako_proof_sampler_push":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"sp_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sp_r_0x{st.pc:x}")
        clobber_caller_saved(st, f"sp_{st.steps}")
        res = z3.BitVec(f"sp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_epilogue_validate":
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ev_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, False, obligations, f"ev_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"ev_{st.steps}")
        res = z3.BitVec(f"ev_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_proof_boot_load":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"bl_vt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"bl_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bl_{st.steps}")
        res = z3.BitVec(f"bl_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_BOUNDS,
            res == _MAKO_ERR_IO, res == _MAKO_ERR_UNSUPPORTED,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_fetch_safe_output":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"fso_vt_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fso_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"fso_t_0x{st.pc:x}")
        clobber_caller_saved(st, f"fso_{st.steps}")
        res = z3.BitVec(f"fso_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_BOUNDS,
            res == _MAKO_ERR_IO, res == _MAKO_ERR_CRYPTO, res == _MAKO_ERR_UNSUPPORTED,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_sampler_init":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"si_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"si_{st.steps}")
        res = z3.BitVec(f"si_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_proof_tr_run_sampled":
        check_mem_access(st, st.regs[0], 24, False, obligations, f"rs_cb_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"rs_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"rs_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 40, True, obligations, f"rs_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[7], 32, True, obligations, f"rs_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"rs_{st.steps}")
        res = z3.BitVec(f"rs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_IO, res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    if target == "mako_proof_sampler_finish":
        check_mem_access(st, st.regs[0], 40, False, obligations, f"sf_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, True, obligations, f"sf_c_0x{st.pc:x}")
        clobber_caller_saved(st, f"sf_{st.steps}")
        res = z3.BitVec(f"sf_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_proof_journal_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"jh_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"jh_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"jh_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 20, False, obligations, f"jh_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"jh_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 2. mako_proof_tr_verify_output ---

register_spec(ProofSpec(
    name="mako_proof_tr_verify_output",
    setup=lambda st: (
        st.regions.append(MemRegion("tr", st.regs[0], bv64(128), writable=False)),
        st.regions.append(MemRegion("store", st.regs[1], bv64(48), writable=False)),
        st.regions.append(MemRegion("out", st.regs[2], bv64(32), writable=True)),
    ),
    call_handler=_tr_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_NOT_FOUND, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


# --- 3. mako_proof_tr_apply_batch ---

register_spec(ProofSpec(
    name="mako_proof_tr_apply_batch",
    stack_limit=256,
    setup=lambda st: (
        st.regions.append(MemRegion("cb", st.regs[0], bv64(24), writable=False)),
        st.regions.append(MemRegion("boot", st.regs[1], bv64(128), writable=False)),
        st.regions.append(MemRegion("tr", st.regs[2], bv64(128), writable=True)),
        st.regions.append(MemRegion("out", st.regs[5], bv64(32), writable=True)),
    ),
    call_handler=_tr_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_IO,
    ),
))


# --- 4. mako_proof_tr_run_sampled ---

register_spec(ProofSpec(
    name="mako_proof_tr_run_sampled",
    setup=lambda st: (
        st.regions.append(MemRegion("cb", st.regs[0], bv64(24), writable=False)),
        st.regions.append(MemRegion("boot", st.regs[1], bv64(128), writable=False)),
        st.regions.append(MemRegion("tr", st.regs[2], bv64(128), writable=True)),
        st.regions.append(MemRegion("samp", st.regs[3], bv64(40), writable=True)),
        st.regions.append(MemRegion("out", st.regs[7], bv64(32), writable=True)),
    ),
    call_handler=_tr_call,
    loops=(
        LoopInvariant(
            label=".Ltrs_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], e.regs[4]),
                st.regs[24] == e.regs[5],
                st.regs[25] == e.regs[6],
                st.regs[26] == e.regs[7],
            ),
            variant=lambda e, st: st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 5, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_IO, r.regs[0] == _MAKO_ERR_FULL,
    ),
))


# --- 5. mako_proof_tr_prove_journal ---

def _setup_prove_journal(st: SymState) -> None:
    run = st.regs[0]
    vt = z3.BitVec("pj_vt", 64)
    cb = z3.BitVec("pj_cb", 64)
    boot = z3.BitVec("pj_boot", 64)
    sched = z3.BitVec("pj_sched", 64)
    prop = z3.BitVec("pj_prop", 64)
    st.sym_addrs.update({"vt": vt, "cb": cb, "boot": boot, "sched": sched, "prop": prop})
    st.regions.append(MemRegion("run", run, bv64(128), writable=False))
    st.regions.append(MemRegion("out_root", st.regs[1], bv64(32), writable=True))
    st.regions.append(MemRegion("out_jrn", st.regs[2], bv64(32), writable=True))
    st.regions.append(MemRegion("out_cnt", st.regs[3], bv64(8), writable=True))
    st.regions.append(MemRegion("vt", vt, bv64(64), writable=False))
    st.regions.append(MemRegion("cb", cb, bv64(24), writable=False))
    st.regions.append(MemRegion("boot", boot, bv64(128), writable=True))
    st.regions.append(MemRegion("sched", sched, bv64(32), writable=False))
    st.regions.append(MemRegion("prop", prop, bv64(20), writable=False))


def _pre_prove_journal(st: SymState) -> z3.BoolRef:
    run = st.regs[0]
    return z3.And(
        load_le(st.mem, run + bv64(0), 8) == st.sym_addrs["vt"],
        load_le(st.mem, run + bv64(8), 8) == st.sym_addrs["cb"],
        load_le(st.mem, run + bv64(16), 8) == st.sym_addrs["boot"],
        load_le(st.mem, run + bv64(24), 8) == st.sym_addrs["sched"],
        load_le(st.mem, run + bv64(32), 8) == st.sym_addrs["prop"],
    )


register_spec(ProofSpec(
    name="mako_proof_tr_prove_journal",
    stack_limit=320,
    setup=_setup_prove_journal,
    precond=_pre_prove_journal,
    call_handler=_tr_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID,
        r.regs[0] == _MAKO_ERR_BOUNDS, r.regs[0] == _MAKO_ERR_IO,
        r.regs[0] == _MAKO_ERR_FULL, r.regs[0] == _MAKO_ERR_CRYPTO,
        r.regs[0] == _MAKO_ERR_UNSUPPORTED,
    ),
))
