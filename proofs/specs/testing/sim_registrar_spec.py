"""Formal machine-code Z3 specs for src/testing/sim/registrar_dst.S (12 functions).

Proves memory safety, AAPCS64 callee-saved preservation, termination, and the key
safety invariant: when `mako_sim_registrar_run` returns MAKO_OK, `st->revoked_final == 0`.
"""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INV = bv64(-1)
_ERR_NF = bv64(-13)
_ERR_CRY = bv64(-15)

_ST_BASE = bv64(0x4000_0000)
_BUF_BASE = bv64(0x4001_0000)
_OUT_BASE = bv64(0x4002_0000)

_REGD_REVOKED_FINAL = 72
_REGD_DIGEST = 80


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...],
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


def _regd_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_sim_reg_init":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"ri_0x{st.pc:x}")
        ptr = st.regs[0]
        clobber_caller_saved(st, tag)
        st.mem = store_le(st.mem, ptr + bv64(_REGD_REVOKED_FINAL), bv64(0), 8)
        return
    if target == "mako_sim_reg_mix":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"rm_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sim_reg_fill_certs":
        check_mem_access(st, st.regs[0], 192, True, obligations, f"fc_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sim_reg_fill_slots":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"fs_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sim_reg_seed_signer20":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"ss_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sim_reg_fill_blk":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"fb_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_sim_reg_purge_check":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"pc_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 512, True, obligations, f"pc_tb_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"pc_sd_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pc_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_CRY))
        st.regs[0] = rv
        return
    if target == "mako_bytes_zero":
        check_mem_access(st, st.regs[0], 512, True, obligations, f"bz_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"bcd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"bcs_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_reg_eval_crl_chain":
        check_mem_access(st, st.regs[0], 192, False, obligations, f"ce_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"ce_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"ce_e_0x{st.pc:x}")
        p_rev, p_err = st.regs[3], st.regs[4]
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ce_rv_{st.steps}", 64)
        st.mem = store_le(st.mem, p_rev, z3.BitVec(f"ce_rev_{st.steps}", 64), 8)
        st.mem = store_le(st.mem, p_err, z3.BitVec(f"ce_err_{st.steps}", 64), 8)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_CRY, rv == _ERR_INV))
        st.regs[0] = rv
        return
    if target == "mako_reg_reconcile_batch":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"rb_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"rb_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"rb_d_0x{st.pc:x}")
        p_r, p_d = st.regs[4], st.regs[5]
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rb_rv_{st.steps}", 64)
        st.mem = store_le(st.mem, p_r, z3.BitVec(f"rb_nr_{st.steps}", 64), 8)
        st.mem = store_le(st.mem, p_d, z3.BitVec(f"rb_nd_{st.steps}", 64), 8)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INV))
        st.regs[0] = rv
        return
    if target == "mako_psrv_derive_session_id":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ds_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 4, False, obligations, f"ds_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 32, False, obligations, f"ds_r_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ds_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INV))
        st.regs[0] = rv
        return
    if target == "mako_psrv_prove_block_range":
        check_mem_access(st, st.regs[0], 512, True, obligations, f"pb_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"pb_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pb_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(rv, bv64(6)), rv == _ERR_INV))
        st.regs[0] = rv
        return
    if target == "mako_psrv_delete_by_tee_signer":
        check_mem_access(st, st.regs[0], 512, True, obligations, f"dt_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, False, obligations, f"dt_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"dt_o_0x{st.pc:x}")
        p_o = st.regs[3]
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"dt_rv_{st.steps}", 64)
        st.mem = store_le(st.mem, p_o, z3.BitVec(f"dt_cnt_{st.steps}", 64), 8)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INV))
        st.regs[0] = rv
        return
    if target == "mako_psrv_get_proof":
        check_mem_access(st, st.regs[0], 512, False, obligations, f"gp_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"gp_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 128, True, obligations, f"gp_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"gp_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_NF, rv == _ERR_INV))
        st.regs[0] = rv
        return
    if target == "mako_rcache_init":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"ci_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 512, True, obligations, f"ci_e_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ci_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INV))
        st.regs[0] = rv
        return
    if target == "mako_rcache_check_reorg_and_put":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cr_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"cr_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"cr_o_0x{st.pc:x}")
        p_o = st.regs[2]
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"cr_rv_{st.steps}", 64)
        st.mem = store_le(st.mem, p_o, z3.BitVec(f"cr_rg_{st.steps}", 64), 8)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INV))
        st.regs[0] = rv
        return
    if target == "mako_rcache_get":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"cg_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"cg_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"cg_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_NF, rv == _ERR_INV))
        st.regs[0] = rv
        return
    if target == "mako_prng_seed":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ps_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_prng_next":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"pn_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"pn_v_{st.steps}", 64)
        return
    if target in (
        "mako_sim_reg_step_crl_reconcile",
        "mako_sim_reg_step_prover",
        "mako_sim_reg_step_rcache",
        "mako_sim_reg_run_round",
        "mako_sim_registrar_run",
    ):
        check_mem_access(st, st.regs[0], 128, True, obligations, f"st_0x{st.pc:x}")
        if target == "mako_sim_reg_step_crl_reconcile":
            check_mem_access(st, st.regs[4], 8, True, obligations, f"sc_o_0x{st.pc:x}")
            p_c = st.regs[4]
            clobber_caller_saved(st, tag)
            st.mem = store_le(st.mem, p_c, z3.BitVec(f"sc_cl_{st.steps}", 64), 8)
        else:
            clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"st_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_CRY, rv == _ERR_INV))
        st.regs[0] = rv
        return
    raise AssertionError(f"unexpected call target {target}")


# 1. mako_sim_reg_init
def _setup_st(st: SymState) -> None:
    st.regs[0] = _ST_BASE
    st.regions.append(MemRegion("st", _ST_BASE, bv64(128), writable=True))


register_spec(ProofSpec(
    name="mako_sim_reg_init",
    setup=_setup_st,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, _ST_BASE + bv64(0), 8) == e.regs[1],
        load_le(r.mem, _ST_BASE + bv64(_REGD_REVOKED_FINAL), 8) == bv64(0),
    ),
))

# 2. mako_sim_reg_mix
register_spec(ProofSpec(
    name="mako_sim_reg_mix",
    setup=_setup_st,
    postcond=lambda e, r: (
        load_le(r.mem, _ST_BASE + bv64(_REGD_REVOKED_FINAL), 8)
        == load_le(e.mem, _ST_BASE + bv64(_REGD_REVOKED_FINAL), 8)
    ),
))

# 3. mako_sim_reg_fill_certs
def _setup_certs(st: SymState) -> None:
    st.regs[0] = _BUF_BASE
    st.regions.append(MemRegion("certs", _BUF_BASE, bv64(192), writable=True))


register_spec(ProofSpec(
    name="mako_sim_reg_fill_certs",
    setup=_setup_certs,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, _BUF_BASE + bv64(32), 8) == bv64(2),
        load_le(r.mem, _BUF_BASE + bv64(128 + 32), 8) == bv64(0),
        load_le(r.mem, _BUF_BASE + bv64(40), 8) == z3.If(e.regs[1] != bv64(0), bv64(1), bv64(0)),
    ),
))

# 4. mako_sim_reg_fill_slots
def _setup_slots(st: SymState) -> None:
    st.regs[0] = _BUF_BASE
    st.regions.append(MemRegion("slots", _BUF_BASE, bv64(256), writable=True))


register_spec(ProofSpec(
    name="mako_sim_reg_fill_slots",
    setup=_setup_slots,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, _BUF_BASE + bv64(32), 8) == bv64(1),
        load_le(r.mem, _BUF_BASE + bv64(64 + 32), 8) == bv64(0),
        load_le(r.mem, _BUF_BASE + bv64(128 + 40), 8) == bv64(3),
    ),
))

# 5. mako_sim_reg_seed_signer20
def _setup_s20(st: SymState) -> None:
    st.regs[0] = _BUF_BASE
    st.regions.append(MemRegion("s20", _BUF_BASE, bv64(20), writable=True))


register_spec(ProofSpec(
    name="mako_sim_reg_seed_signer20",
    setup=_setup_s20,
    postcond=lambda e, r: (load_le(r.mem, _BUF_BASE, 1) & z3.BitVecVal(1, 8)) == z3.BitVecVal(1, 8),
))

# 6. mako_sim_reg_fill_blk
def _setup_blk(st: SymState) -> None:
    st.regs[0] = _BUF_BASE
    st.regions.append(MemRegion("blk", _BUF_BASE, bv64(128), writable=True))


register_spec(ProofSpec(
    name="mako_sim_reg_fill_blk",
    setup=_setup_blk,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, _BUF_BASE + bv64(0), 8) == e.regs[1],
        load_le(r.mem, _BUF_BASE + bv64(32), 8) == e.regs[2],
        load_le(r.mem, _BUF_BASE + bv64(64), 8) == e.regs[3],
    ),
))

# 7. mako_sim_reg_step_crl_reconcile
def _setup_step_crl(st: SymState) -> None:
    st.regs[0] = _ST_BASE
    st.regs[4] = _OUT_BASE
    st.regions.append(MemRegion("st", _ST_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("out_cl", _OUT_BASE, bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_sim_reg_step_crl_reconcile",
    stack_limit=640,
    setup=_setup_step_crl,
    call_handler=_regd_call,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_CRY),
        z3.Implies(
            r.regs[0] == _OK,
            load_le(r.mem, _ST_BASE + bv64(_REGD_REVOKED_FINAL), 8)
            == load_le(e.mem, _ST_BASE + bv64(_REGD_REVOKED_FINAL), 8),
        ),
    ),
))

# 8a. mako_sim_reg_purge_check
def _setup_purge(st: SymState) -> None:
    st.regs[0] = _ST_BASE
    st.regs[1] = _BUF_BASE
    st.regs[2] = _OUT_BASE
    st.regions.append(MemRegion("st", _ST_BASE, bv64(128), writable=True))
    st.regions.append(MemRegion("table", _BUF_BASE, bv64(512), writable=True))
    st.regions.append(MemRegion("sid", _OUT_BASE, bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_sim_reg_purge_check",
    stack_limit=288,
    setup=_setup_purge,
    call_handler=_regd_call,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_CRY),
        z3.Implies(
            r.regs[0] == _OK,
            load_le(r.mem, _ST_BASE + bv64(_REGD_REVOKED_FINAL), 8)
            == load_le(e.mem, _ST_BASE + bv64(_REGD_REVOKED_FINAL), 8),
        ),
    ),
))

# 8b. mako_sim_reg_step_prover
register_spec(ProofSpec(
    name="mako_sim_reg_step_prover",
    stack_limit=704,
    setup=_setup_st,
    call_handler=_regd_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_CRY),
))

# 9. mako_sim_reg_step_rcache
register_spec(ProofSpec(
    name="mako_sim_reg_step_rcache",
    stack_limit=960,
    setup=_setup_st,
    call_handler=_regd_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_CRY),
))

# 10. mako_sim_reg_run_round
register_spec(ProofSpec(
    name="mako_sim_reg_run_round",
    setup=_setup_st,
    call_handler=_regd_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_CRY, r.regs[0] == _ERR_INV),
))

# 11. mako_sim_registrar_run — proves safety theorem: OK => revoked_final == 0
register_spec(ProofSpec(
    name="mako_sim_registrar_run",
    setup=_setup_st,
    call_handler=_regd_call,
    loops=(
        LoopInvariant(
            label=".Lsrr_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 96, (19, 20, 21, 22)),
                st.regs[19] == _ST_BASE,
                z3.UGT(st.regs[21], bv64(0)),
                z3.ULE(st.regs[21], bv64(64)),
                z3.ULE(st.regs[22], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(0, 1, 2, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_INV, r.regs[0] == _ERR_CRY),
        z3.Implies(
            r.regs[0] == _OK,
            load_le(r.mem, _ST_BASE + bv64(_REGD_REVOKED_FINAL), 8) == bv64(0),
        ),
    ),
))

# 12. mako_sim_registrar_swarm
def _setup_swarm(st: SymState) -> None:
    st.regs[2] = _OUT_BASE
    st.regions.append(MemRegion("out_xor", _OUT_BASE, bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_sim_registrar_swarm",
    stack_limit=256,
    setup=_setup_swarm,
    call_handler=_regd_call,
    loops=(
        LoopInvariant(
            label=".Lsrs_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 192, (19, 20, 21, 22)),
                st.regs[21] == _OUT_BASE,
                z3.ULE(st.regs[20], bv64(256)),
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 19, 20, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_INV, r.regs[0] == _ERR_CRY),
))
