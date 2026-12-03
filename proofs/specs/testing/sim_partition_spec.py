"""100% formal machine-code proofs for src/testing/sim/partition_dst.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MAKO_OK = bv64(0)
_MAKO_ERR_INVALID = bv64(-1)
_MAKO_ERR_FULL = bv64(-14)
_MAKO_ERR_CRYPTO = bv64(-15)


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


def _in_buf(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = addr - reg.base
    return z3.Implies(
        length != bv64(0),
        z3.And(z3.ULE(off, reg.length), z3.ULE(length, reg.length - off)),
    )


def _part_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_sim_set_partition":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"sp_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"sp_{st.steps}")
        return
    if target == "mako_p2p_check_block_time":
        clobber_caller_saved(st, f"pbt_{st.steps}")
        res = z3.BitVec(f"pbt_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_p2p_check_sig_canon":
        check_mem_access(st, st.regs[0], 65, False, obligations, f"psc_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"psc_{st.steps}")
        res = z3.BitVec(f"psc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_CRYPTO))
        st.regs[0] = res
        return
    if target == "mako_sim_chain_root":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"cr_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cr_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"cr_{st.steps}")
        return
    if target == "mako_preimage_key_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"keq_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"keq_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"keq_{st.steps}")
        res = z3.BitVec(f"keq_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"k2_o_0x{st.pc:x}")
        n = z3.simplify(st.regs[2])
        if z3.is_bv_value(n):
            check_mem_access(st, st.regs[1], n.as_long(), False, obligations, f"k2_i_0x{st.pc:x}")
        clobber_caller_saved(st, f"k2_{st.steps}")
        return
    if target == "mako_preimage_copy_ret":
        n = z3.simplify(st.regs[2])
        if z3.is_bv_value(n):
            nb = n.as_long()
            check_mem_access(st, st.regs[1], nb, False, obligations, f"cp_s_0x{st.pc:x}")
            obligations.append((
                f"cp_d_0x{st.pc:x}",
                z3.Implies(pcond, _in_buf(st.regs[0], bv64(nb), st.regions[0])),
            ))
        ret_v = st.regs[3]
        clobber_caller_saved(st, f"cp_{st.steps}")
        st.regs[0] = ret_v
        return
    if target == "mako_sim_wal_verify_rec":
        obligations.append((
            f"wvr_r_0x{st.pc:x}",
            z3.Implies(pcond, _in_buf(st.regs[0], bv64(64), st.regions[0])),
        ))
        check_mem_access(st, st.regs[2], 128, True, obligations, f"wvr_n_0x{st.pc:x}")
        clobber_caller_saved(st, f"wvr_{st.steps}")
        res = z3.BitVec(f"wvr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_CRYPTO,
        ))
        st.regs[0] = res
        return
    if target == "mako_sim_verify_gossip_msg":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"vgm_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 48, False, obligations, f"vgm_m_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 65, False, obligations, f"vgm_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"vgm_{st.steps}")
        res = z3.BitVec(f"vgm_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_CRYPTO,
        ))
        st.regs[0] = res
        return
    if target == "mako_sim_world_init":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"wi_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 512, True, obligations, f"wi_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 2048, True, obligations, f"wi_q_0x{st.pc:x}")
        clobber_caller_saved(st, f"wi_{st.steps}")
        res = z3.BitVec(f"wi_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_run_scenario":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"rs_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"rs_{st.steps}")
        res = z3.BitVec(f"rs_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_wal_append":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"wa_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"wa_l_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 128, False, obligations, f"wa_n_0x{st.pc:x}")
        clobber_caller_saved(st, f"wa_{st.steps}")
        res = z3.BitVec(f"wa_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_FULL, res == _MAKO_ERR_INVALID,
        ))
        st.regs[0] = res
        return
    if target == "mako_sim_apply_asym_partition":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"aap_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"aap_{st.steps}")
        res = z3.BitVec(f"aap_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_inject_byzantine_pair":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"ibp_n_0x{st.pc:x}")
        clobber_caller_saved(st, f"ibp_{st.steps}")
        res = z3.BitVec(f"ibp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target in ("mako_sim_node_crash", "mako_sim_node_restart"):
        check_mem_access(st, st.regs[0], 160, True, obligations, f"nc_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"nc_{st.steps}")
        return
    if target == "mako_sim_wal_recover":
        check_mem_access(st, st.regs[0], 256, False, obligations, f"wr_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"wr_n_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"wr_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"wr_{st.steps}")
        st.regs[0] = _MAKO_OK
        return
    if target == "mako_sim_check_invariants":
        check_mem_access(st, st.regs[0], 160, False, obligations, f"ci_w_0x{st.pc:x}")
        clobber_caller_saved(st, f"ci_{st.steps}")
        res = z3.BitVec(f"ci_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == _MAKO_OK, res == _MAKO_ERR_INVALID))
        st.regs[0] = res
        return
    if target == "mako_sim_partition_phase_crash":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"ppc_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 256, True, obligations, f"ppc_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"ppc_l_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 128, True, obligations, f"ppc_v_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"ppc_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"ppc_{st.steps}")
        res = z3.BitVec(f"ppc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    if target == "mako_sim_partition_scenario":
        check_mem_access(st, st.regs[1], 8, True, obligations, f"ps_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"ps_{st.steps}")
        res = z3.BitVec(f"ps_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == _MAKO_OK, res == _MAKO_ERR_INVALID, res == _MAKO_ERR_FULL,
        ))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 1. mako_sim_apply_asym_partition ---

register_spec(ProofSpec(
    name="mako_sim_apply_asym_partition",
    setup=lambda st: st.regions.append(MemRegion("world", st.regs[0], bv64(160), writable=True)),
    call_handler=_part_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 2. mako_sim_verify_gossip_msg ---

register_spec(ProofSpec(
    name="mako_sim_verify_gossip_msg",
    setup=lambda st: (
        st.regions.append(MemRegion("node", st.regs[0], bv64(128), writable=False)),
        st.regions.append(MemRegion("msg", st.regs[1], bv64(48), writable=False)),
        st.regions.append(MemRegion("sig", st.regs[4], bv64(65), writable=False)),
    ),
    call_handler=_part_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


# --- 3. mako_sim_wal_append ---

register_spec(ProofSpec(
    name="mako_sim_wal_append",
    stack_limit=192,
    setup=lambda st: (
        st.regions.append(MemRegion("wal", st.regs[0], st.regs[1], writable=True)),
        st.regions.append(MemRegion("wlen", st.regs[2], bv64(8), writable=True)),
        st.regions.append(MemRegion("node", st.regs[3], bv64(128), writable=False)),
    ),
    precond=lambda st: z3.ULE(st.regs[1], bv64(1 << 20)),
    call_handler=_part_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_FULL, r.regs[0] == _MAKO_ERR_INVALID,
    ),
))


# --- 4. mako_sim_wal_verify_rec ---

register_spec(ProofSpec(
    name="mako_sim_wal_verify_rec",
    setup=lambda st: (
        st.regions.append(MemRegion("rec", st.regs[0], bv64(64), writable=False)),
        st.regions.append(MemRegion("node", st.regs[2], bv64(128), writable=True)),
    ),
    call_handler=_part_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_CRYPTO,
    ),
))


# --- 5. mako_sim_wal_recover ---

register_spec(ProofSpec(
    name="mako_sim_wal_recover",
    setup=lambda st: (
        st.regions.append(MemRegion("wal", st.regs[0], st.regs[1], writable=False)),
        st.regions.append(MemRegion("node", st.regs[2], bv64(128), writable=True)),
        st.regions.append(MemRegion("out_rep", st.regs[3], bv64(8), writable=True)),
    ),
    precond=lambda st: z3.ULE(st.regs[1], bv64(1 << 20)),
    call_handler=_part_call,
    loops=(
        LoopInvariant(
            label=".Lswr_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == z3.LShR(e.regs[1], bv64(6)),
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], st.regs[20]),
            ),
            variant=lambda e, st: st.regs[20] - st.regs[23],
            havoc_regs=(0, 1, 2, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: r.regs[0] == _MAKO_OK,
))


# --- 6. mako_sim_inject_byzantine_pair ---

register_spec(ProofSpec(
    name="mako_sim_inject_byzantine_pair",
    stack_limit=128,
    setup=lambda st: st.regions.append(MemRegion("node", st.regs[0], bv64(128), writable=False)),
    call_handler=_part_call,
    postcond=lambda e, r: z3.Or(r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID),
))


# --- 6b. mako_sim_partition_phase_crash ---

register_spec(ProofSpec(
    name="mako_sim_partition_phase_crash",
    setup=lambda st: (
        st.regions.append(MemRegion("world", st.regs[0], bv64(160), writable=True)),
        st.regions.append(MemRegion("wal", st.regs[1], bv64(256), writable=True)),
        st.regions.append(MemRegion("wlen", st.regs[2], bv64(8), writable=True)),
        st.regions.append(MemRegion("victim", st.regs[3], bv64(128), writable=True)),
        st.regions.append(MemRegion("out_rep", st.regs[4], bv64(8), writable=True)),
    ),
    call_handler=_part_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_FULL,
    ),
))


# --- 7. mako_sim_partition_scenario ---

register_spec(ProofSpec(
    name="mako_sim_partition_scenario",
    stack_limit=3328,
    setup=lambda st: st.regions.append(MemRegion("out_dig", st.regs[1], bv64(8), writable=True)),
    call_handler=_part_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_FULL,
    ),
))


# --- 8. mako_sim_partition_swarm ---

register_spec(ProofSpec(
    name="mako_sim_partition_swarm",
    setup=lambda st: st.regions.append(MemRegion("out_xor", st.regs[2], bv64(8), writable=True)),
    call_handler=_part_call,
    loops=(
        LoopInvariant(
            label=".Lspsw_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22)),
                z3.ULE(st.regs[20], e.regs[1]),
                st.regs[21] == e.regs[2],
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 3, 19, 20, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _MAKO_OK, r.regs[0] == _MAKO_ERR_INVALID, r.regs[0] == _MAKO_ERR_FULL,
    ),
))
