"""100% formal machine-code proofs for src/consensus/service/node.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_IO_VT_SIZE = 64
_BINFO_SIZE = 80
_L2BINFO_SIZE = 128
_RCFG_SIZE = 320
_SBATCH_SIZE = 96
_OPRPC_CTX_SIZE = 80
_ENG_SIZE = 576
_SEQ_SIZE = 256
_PT_SIZE = 1552
_SEEN_SIZE = 2576
_SDB_SIZE = 5136
_BQ_SIZE = 7040
_DPIPE_SIZE = 20656
_CNODE_SIZE = 38576

_CNODE_CFG = 0
_CNODE_IO = 8
_CNODE_MODE = 16
_CNODE_ADMIN_EN = 24
_CNODE_NEXT_PAYLOAD_ID = 32
_CNODE_STEPS = 40
_CNODE_DERIVED_COUNT = 48
_CNODE_P2P_ACCEPTED = 56
_CNODE_P2P_REJECTED = 64
_CNODE_RESETS = 72
_CNODE_HAS_L1_FIN = 80
_CNODE_SIGNER_ADDR = 96
_CNODE_HEAD_L1 = 128
_CNODE_FIN_L1 = 208
_CNODE_RPC_CTX = 704
_CNODE_ENG = 784
_CNODE_SEQ = 1360
_CNODE_PEERS = 1616
_CNODE_SEEN = 3168
_CNODE_SAFEDB = 5744
_CNODE_BQ = 10880
_CNODE_PIPE = 17920

_ENG_PHASE = 520
_ENG_NEED_RESET = 536
_ENG_L1_FINALIZED_NUM = 552
_SEQ_HAS_NEXT_L1 = 160
_SEQ_STATE = 192
_SEQ_ACTIVE_PAYLOAD_ID = 200
_BQ_HOLOCENE_STRICT = 16
_OPRPC_CTX_CUR_L1 = 0
_OPRPC_CTX_HEAD_L1 = 8
_OPRPC_CTX_ENG = 16
_OPRPC_CTX_CFG = 24
_OPRPC_CTX_SAFEDB = 32
_OPRPC_CTX_SEQ = 40
_OPRPC_CTX_OUT_STATE = 48
_OPRPC_CTX_OUT_BRIDGE = 56
_OPRPC_CTX_OUT_BLK = 64
_OPRPC_CTX_ADMIN_EN = 72

_MAX_BUF = 1 << 40


def _disjoint(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _check_slice(
    st: SymState,
    addr: z3.BitVecRef,
    sym_len: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    """Symbolic-length memory safety check across stack and registered MemRegions."""
    stack_base = st.stack_top - bv64(st.stack_limit)
    s_len = bv64(st.stack_limit)
    choices = [
        z3.And(
            z3.UGE(addr, stack_base),
            z3.ULE(sym_len, s_len),
            z3.ULE(addr - stack_base, s_len - sym_len),
        )
    ]
    for r in st.regions:
        if writable and not r.writable:
            continue
        choices.append(
            z3.And(
                z3.UGE(addr, r.base),
                z3.ULE(sym_len, r.length),
                z3.ULE(addr - r.base, r.length - sym_len),
            )
        )
    pc_cond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    in_bounds = z3.Or(sym_len == bv64(0), *choices) if choices else (sym_len == bv64(0))
    obligations.append((f"{tag}_slice", z3.Implies(pc_cond, in_bounds)))


def _service_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_binfo_copy80":
        check_mem_access(st, st.regs[0], _BINFO_SIZE, True, obligations, f"bc_d_0x{pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"bc_s_0x{pc:x}")
        clobber_caller_saved(st, f"bc_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_l2binfo_copy128":
        check_mem_access(st, st.regs[0], _L2BINFO_SIZE, True, obligations, f"l2c_d_0x{pc:x}")
        check_mem_access(st, st.regs[1], _L2BINFO_SIZE, False, obligations, f"l2c_s_0x{pc:x}")
        clobber_caller_saved(st, f"l2c_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_engine_init":
        check_mem_access(st, st.regs[0], _ENG_SIZE, True, obligations, f"ei_e_0x{pc:x}")
        check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, f"ei_c_0x{pc:x}")
        clobber_caller_saved(st, f"ei_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target in ("mako_engine_promote_unsafe", "mako_engine_promote_safe",
                  "mako_engine_promote_finalized"):
        check_mem_access(st, st.regs[0], _ENG_SIZE, True, obligations, f"ep_e_0x{pc:x}")
        check_mem_access(st, st.regs[1], _L2BINFO_SIZE, False, obligations, f"ep_b_0x{pc:x}")
        tag = f"ep_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_engine_reorg_reset":
        check_mem_access(st, st.regs[0], _ENG_SIZE, True, obligations, f"err_e_0x{pc:x}")
        check_mem_access(st, st.regs[1], _L2BINFO_SIZE, False, obligations, f"err_s_0x{pc:x}")
        check_mem_access(st, st.regs[2], _L2BINFO_SIZE, False, obligations, f"err_f_0x{pc:x}")
        tag = f"err_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_seq_init":
        check_mem_access(st, st.regs[0], _SEQ_SIZE, True, obligations, f"si_s_0x{pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"si_l_0x{pc:x}")
        clobber_caller_saved(st, f"si_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_seq_stop":
        check_mem_access(st, st.regs[0], _SEQ_SIZE, True, obligations, f"ss_s_0x{pc:x}")
        clobber_caller_saved(st, f"ss_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_seq_set_next_l1":
        check_mem_access(st, st.regs[0], _SEQ_SIZE, True, obligations, f"snl_s_0x{pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"snl_l_0x{pc:x}")
        tag = f"snl_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_seq_should_seal":
        check_mem_access(st, st.regs[0], _SEQ_SIZE, False, obligations, f"shs_s_0x{pc:x}")
        check_mem_access(st, st.regs[1], _IO_VT_SIZE, False, obligations, f"shs_io_0x{pc:x}")
        tag = f"shs_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_seq_tick_build":
        check_mem_access(st, st.regs[0], _SEQ_SIZE, True, obligations, f"stb_s_0x{pc:x}")
        check_mem_access(st, st.regs[1], _ENG_SIZE, True, obligations, f"stb_e_0x{pc:x}")
        check_mem_access(st, st.regs[2], _IO_VT_SIZE, False, obligations, f"stb_io_0x{pc:x}")
        check_mem_access(st, st.regs[3], _RCFG_SIZE, False, obligations, f"stb_c_0x{pc:x}")
        pc_c = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append(
            (f"stb_pid_nz_0x{pc:x}", z3.Implies(pc_c, st.regs[4] != bv64(0)))
        )
        tag = f"stb_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(
            z3.Or(ret == bv64(0), ret == bv64(-1), ret == bv64(-2), ret == bv64(-13))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_seq_seal_and_handover":
        check_mem_access(st, st.regs[0], _SEQ_SIZE, True, obligations, f"sah_s_0x{pc:x}")
        check_mem_access(st, st.regs[1], _ENG_SIZE, True, obligations, f"sah_e_0x{pc:x}")
        check_mem_access(st, st.regs[2], _L2BINFO_SIZE, False, obligations, f"sah_b_0x{pc:x}")
        tag = f"sah_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1), ret == bv64(-13)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_peer_table_init":
        check_mem_access(st, st.regs[0], _PT_SIZE, True, obligations, f"pti_0x{pc:x}")
        clobber_caller_saved(st, f"pti_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_peer_table_upsert":
        check_mem_access(st, st.regs[0], _PT_SIZE, True, obligations, f"ptu_p_0x{pc:x}")
        check_mem_access(st, st.regs[1], 16, False, obligations, f"ptu_id_0x{pc:x}")
        tag = f"ptu_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(z3.ULT(ret, bv64(32)), ret == bv64(-14)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_peer_is_allowed":
        check_mem_access(st, st.regs[0], _PT_SIZE, False, obligations, f"pia_p_0x{pc:x}")
        tag = f"pia_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_peer_apply_score":
        check_mem_access(st, st.regs[0], _PT_SIZE, True, obligations, f"pas_p_0x{pc:x}")
        tag = f"pas_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_r", 64)
        return
    if target == "mako_p2p_seen_init":
        check_mem_access(st, st.regs[0], _SEEN_SIZE, True, obligations, f"sni_0x{pc:x}")
        clobber_caller_saved(st, f"sni_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_p2p_seen_check_and_insert":
        check_mem_access(st, st.regs[0], _SEEN_SIZE, True, obligations, f"snc_s_0x{pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"snc_h_0x{pc:x}")
        tag = f"snc_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1), ret == bv64(-14)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_p2p_check_block_time":
        tag = f"pbt_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_snappy_decode_raw":
        dst, dst_cap, src, src_len = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _check_slice(st, dst, dst_cap, True, obligations, f"snd_d_0x{pc:x}")
        _check_slice(st, src, src_len, False, obligations, f"snd_s_0x{pc:x}")
        tag = f"snd_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(
            z3.Or(z3.ULE(ret, dst_cap), ret == bv64(-1), ret == bv64(-4))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_p2p_envelope_split":
        env, decomp, dlen = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, env, 24, True, obligations, f"pes_e_0x{pc:x}")
        _check_slice(st, decomp, dlen, False, obligations, f"pes_d_0x{pc:x}")
        tag = f"pes_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-4), ret == bv64(-15)))
        st.path_conds.append(z3.Implies(ret == bv64(0), z3.UGE(dlen, bv64(66))))
        plen = z3.If(z3.UGE(dlen, bv64(66)), dlen - bv64(65), bv64(0))
        st.mem = st.mem.store(env, decomp, 8)
        st.mem = st.mem.store(env + bv64(8), decomp + bv64(65), 8)
        st.mem = st.mem.store(env + bv64(16), plen, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_p2p_verify_envelope":
        check_mem_access(st, st.regs[0], 65, False, obligations, f"pve_sig_0x{pc:x}")
        _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"pve_pl_0x{pc:x}")
        check_mem_access(st, st.regs[4], 20, False, obligations, f"pve_sgn_0x{pc:x}")
        tag = f"pve_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-15)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_slot_now_ns":
        check_mem_access(st, st.regs[0], _IO_VT_SIZE, False, obligations, f"sn_io_0x{pc:x}")
        tag = f"sn_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_r", 64)
        return
    if target in ("mako_time_ns_to_ms", "mako_cnode_ms_to_sec"):
        tag = f"tm_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_r", 64)
        return
    if target == "mako_cnode_wire_rpc_ctx":
        check_mem_access(st, st.regs[0], _CNODE_SIZE, True, obligations, f"wrc_0x{pc:x}")
        clobber_caller_saved(st, f"wrc_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_cnode_p2p_verify_frame":
        check_mem_access(st, st.regs[0], _CNODE_SIZE, False, obligations, f"pvf_n_0x{pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"pvf_c_0x{pc:x}")
        _check_slice(st, st.regs[3], st.regs[4], True, obligations, f"pvf_d_0x{pc:x}")
        tag = f"pvf_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(
            z3.Or(ret == bv64(0), ret == bv64(-1), ret == bv64(-4), ret == bv64(-15))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_cnode_step_sequencer":
        check_mem_access(st, st.regs[0], _CNODE_SIZE, True, obligations, f"csq_n_0x{pc:x}")
        tag = f"csq_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(2), ret == bv64(4)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_safedb_init":
        check_mem_access(st, st.regs[0], _SDB_SIZE, True, obligations, f"sdi_0x{pc:x}")
        clobber_caller_saved(st, f"sdi_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_safedb_record":
        check_mem_access(st, st.regs[0], _SDB_SIZE, True, obligations, f"sdr_d_0x{pc:x}")
        check_mem_access(st, st.regs[1], 40, False, obligations, f"sdr_l_0x{pc:x}")
        check_mem_access(st, st.regs[2], 40, False, obligations, f"sdr_s_0x{pc:x}")
        tag = f"sdr_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-1), ret == bv64(-14)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_bq_init":
        check_mem_access(st, st.regs[0], _BQ_SIZE, True, obligations, f"bqi_0x{pc:x}")
        clobber_caller_saved(st, f"bqi_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_bq_reset":
        check_mem_access(st, st.regs[0], _BQ_SIZE, True, obligations, f"bqr_b_0x{pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"bqr_o_0x{pc:x}")
        clobber_caller_saved(st, f"bqr_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_bq_l1_append":
        check_mem_access(st, st.regs[0], _BQ_SIZE, True, obligations, f"bqa_b_0x{pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"bqa_l_0x{pc:x}")
        tag = f"bqa_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-14)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_pipe_init":
        check_mem_access(st, st.regs[0], _DPIPE_SIZE, True, obligations, f"pi_p_0x{pc:x}")
        check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, f"pi_c_0x{pc:x}")
        check_mem_access(st, st.regs[2], _BINFO_SIZE, False, obligations, f"pi_o_0x{pc:x}")
        clobber_caller_saved(st, f"pi_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_pipe_reset":
        check_mem_access(st, st.regs[0], _DPIPE_SIZE, True, obligations, f"pr_p_0x{pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"pr_o_0x{pc:x}")
        clobber_caller_saved(st, f"pr_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_pipe_advance_l1":
        check_mem_access(st, st.regs[0], _DPIPE_SIZE, True, obligations, f"pa_p_0x{pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"pa_l_0x{pc:x}")
        tag = f"pa_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1), ret == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_pipe_ingest_frame_data":
        check_mem_access(st, st.regs[0], _DPIPE_SIZE, True, obligations, f"pif_p_0x{pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"pif_d_0x{pc:x}")
        tag = f"pif_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_r", 64)
        return
    if target == "mako_pipe_pull_channel":
        check_mem_access(st, st.regs[0], _DPIPE_SIZE, True, obligations, f"ppc_p_0x{pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], True, obligations, f"ppc_c_0x{pc:x}")
        _check_slice(st, st.regs[3], st.regs[4], True, obligations, f"ppc_r_0x{pc:x}")
        tag = f"ppc_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(z3.ULE(ret, st.regs[4]), ret == bv64(-13), ret == bv64(-4)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_pipe_next_valid_batch":
        check_mem_access(st, st.regs[0], _DPIPE_SIZE, True, obligations, f"pnb_p_0x{pc:x}")
        check_mem_access(st, st.regs[1], _SBATCH_SIZE, True, obligations, f"pnb_o_0x{pc:x}")
        check_mem_access(st, st.regs[2], _L2BINFO_SIZE, False, obligations, f"pnb_s_0x{pc:x}")
        tag = f"pnb_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-13)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_oprpc_handle_request":
        check_mem_access(st, st.regs[0], _OPRPC_CTX_SIZE, False, obligations, f"ohr_ctx_0x{pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"ohr_req_0x{pc:x}")
        _check_slice(st, st.regs[3], st.regs[4], True, obligations, f"ohr_rsp_0x{pc:x}")
        _check_slice(st, st.regs[5], st.regs[6], True, obligations, f"ohr_scr_0x{pc:x}")
        tag = f"ohr_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(z3.ULE(ret, st.regs[4]), ret == bv64(-4)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    raise ValueError(f"Unmodeled call in service_spec: {target}")


# 1. mako_cnode_ms_to_sec
register_spec(
    ProofSpec(
        name="mako_cnode_ms_to_sec",
        postcond=lambda e, x: x.regs[0] == z3.UDiv(e.regs[0], bv64(1000)),
    )
)


# 2. mako_cnode_wire_rpc_ctx
def _setup_wire_rpc_ctx(st: SymState) -> None:
    n = st.regs[0]
    st.regions.append(MemRegion("node", n, bv64(_CNODE_SIZE), writable=True))
    st.path_conds.append(z3.And(z3.UGE(n, bv64(0x10000)), z3.ULE(n, bv64(1 << 48))))


def _post_wire_rpc_ctx(e: SymState, x: SymState) -> z3.BoolRef:
    n = e.regs[0]
    ctx = n + bv64(_CNODE_RPC_CTX)
    cfg = load_le(e.mem, n + bv64(_CNODE_CFG), 8)
    adm = load_le(e.mem, n + bv64(_CNODE_ADMIN_EN), 8)
    return z3.And(
        x.regs[0] == bv64(0),
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_CUR_L1), 8) == n + bv64(_CNODE_PIPE + 8),
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_HEAD_L1), 8) == n + bv64(_CNODE_HEAD_L1),
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_ENG), 8) == n + bv64(_CNODE_ENG),
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_CFG), 8) == cfg,
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_SAFEDB), 8) == n + bv64(_CNODE_SAFEDB),
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_SEQ), 8) == n + bv64(_CNODE_SEQ),
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_OUT_STATE), 8) == bv64(0),
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_OUT_BRIDGE), 8) == bv64(0),
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_OUT_BLK), 8) == bv64(0),
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_ADMIN_EN), 8) == adm,
    )


register_spec(
    ProofSpec(
        name="mako_cnode_wire_rpc_ctx",
        setup=_setup_wire_rpc_ctx,
        postcond=_post_wire_rpc_ctx,
    )
)


# 3. mako_cnode_set_signer
def _setup_set_signer(st: SymState) -> None:
    n, sgn = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("signer", sgn, bv64(20), writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(sgn, bv64(0x10000)),
            z3.ULE(sgn, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), sgn, bv64(20)),
        )
    )


def _post_set_signer(e: SymState, x: SymState) -> z3.BoolRef:
    n, sgn = e.regs[0], e.regs[1]
    return z3.And(
        x.regs[0] == bv64(0),
        load_le(x.mem, n + bv64(_CNODE_SIGNER_ADDR), 8) == load_le(e.mem, sgn, 8),
        load_le(x.mem, n + bv64(_CNODE_SIGNER_ADDR + 8), 8) == load_le(e.mem, sgn + bv64(8), 8),
        load_le(x.mem, n + bv64(_CNODE_SIGNER_ADDR + 16), 4) == load_le(e.mem, sgn + bv64(16), 4),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_set_signer",
        setup=_setup_set_signer,
        postcond=_post_set_signer,
    )
)


# 4. mako_cnode_set_output_roots
def _setup_set_output_roots(st: SymState) -> None:
    n = st.regs[0]
    st.regions.append(MemRegion("node", n, bv64(_CNODE_SIZE), writable=True))
    st.path_conds.append(z3.And(z3.UGE(n, bv64(0x10000)), z3.ULE(n, bv64(1 << 48))))


def _post_set_output_roots(e: SymState, x: SymState) -> z3.BoolRef:
    ctx = e.regs[0] + bv64(_CNODE_RPC_CTX)
    return z3.And(
        x.regs[0] == bv64(0),
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_OUT_STATE), 8) == e.regs[1],
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_OUT_BRIDGE), 8) == e.regs[2],
        load_le(x.mem, ctx + bv64(_OPRPC_CTX_OUT_BLK), 8) == e.regs[3],
    )


register_spec(
    ProofSpec(
        name="mako_cnode_set_output_roots",
        setup=_setup_set_output_roots,
        postcond=_post_set_output_roots,
    )
)


# 5. mako_cnode_init
def _setup_cnode_init(st: SymState) -> None:
    n, cfg, io, l1 = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
        MemRegion("io", io, bv64(_IO_VT_SIZE), writable=False),
        MemRegion("init_l1", l1, bv64(_BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(cfg, bv64(0x10000)),
            z3.ULE(cfg, bv64(1 << 48)),
            z3.UGE(io, bv64(0x10000)),
            z3.ULE(io, bv64(1 << 48)),
            z3.UGE(l1, bv64(0x10000)),
            z3.ULE(l1, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), cfg, bv64(_RCFG_SIZE)),
            _disjoint(n, bv64(_CNODE_SIZE), io, bv64(_IO_VT_SIZE)),
            _disjoint(n, bv64(_CNODE_SIZE), l1, bv64(_BINFO_SIZE)),
        )
    )


def _post_cnode_init(e: SymState, x: SymState) -> z3.BoolRef:
    n, mode = e.regs[0], e.regs[4]
    bad = z3.UGT(mode, bv64(1))
    return z3.And(
        z3.Implies(bad, x.regs[0] == bv64(-1)),
        z3.Implies(
            z3.Not(bad),
            z3.And(
                x.regs[0] == bv64(0),
                load_le(x.mem, n + bv64(_CNODE_CFG), 8) == e.regs[1],
                load_le(x.mem, n + bv64(_CNODE_IO), 8) == e.regs[2],
                load_le(x.mem, n + bv64(_CNODE_MODE), 8) == mode,
                load_le(x.mem, n + bv64(_CNODE_ADMIN_EN), 8) == mode,
                load_le(x.mem, n + bv64(_CNODE_NEXT_PAYLOAD_ID), 8) == bv64(1),
                load_le(x.mem, n + bv64(_CNODE_STEPS), 8) == bv64(0),
                load_le(x.mem, n + bv64(_CNODE_RESETS), 8) == bv64(0),
                load_le(x.mem, n + bv64(_CNODE_HAS_L1_FIN), 8) == bv64(0),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_init",
        setup=_setup_cnode_init,
        postcond=_post_cnode_init,
        call_handler=_service_call_handler,
    )
)


# 6. mako_cnode_on_l1_head
def _setup_on_l1_head(st: SymState) -> None:
    n, nxt = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("next_l1", nxt, bv64(_BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(nxt, bv64(0x10000)),
            z3.ULE(nxt, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), nxt, bv64(_BINFO_SIZE)),
        )
    )


def _post_on_l1_head(e: SymState, x: SymState) -> z3.BoolRef:
    n = e.regs[0]
    r = x.regs[0]
    return z3.And(
        z3.Or(r == bv64(0), r == bv64(1), r == bv64(-1)),
        z3.Implies(
            r == bv64(-1),
            z3.And(
                load_le(x.mem, n + bv64(_CNODE_ENG + _ENG_PHASE), 8) == bv64(4),
                load_le(x.mem, n + bv64(_CNODE_ENG + _ENG_NEED_RESET), 8) == bv64(1),
            ),
        ),
        z3.Implies(
            r == bv64(1),
            load_le(x.mem, n + bv64(_CNODE_BQ + _BQ_HOLOCENE_STRICT), 8) == bv64(1),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_on_l1_head",
        setup=_setup_on_l1_head,
        postcond=_post_on_l1_head,
        call_handler=_service_call_handler,
    )
)


# 7. mako_cnode_on_l1_finalized
def _setup_on_l1_fin(st: SymState) -> None:
    n, fin = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("fin_l1", fin, bv64(_BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(fin, bv64(0x10000)),
            z3.ULE(fin, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), fin, bv64(_BINFO_SIZE)),
        )
    )


def _post_on_l1_fin(e: SymState, x: SymState) -> z3.BoolRef:
    n, fin = e.regs[0], e.regs[1]
    has_fin = load_le(e.mem, n + bv64(_CNODE_HAS_L1_FIN), 8)
    old_num = load_le(e.mem, n + bv64(_CNODE_FIN_L1 + 64), 8)
    new_num = load_le(e.mem, fin + bv64(64), 8)
    regress = z3.And(has_fin != bv64(0), z3.ULT(new_num, old_num))
    return z3.And(
        z3.Implies(regress, x.regs[0] == bv64(-1)),
        z3.Implies(
            z3.Not(regress),
            z3.And(
                x.regs[0] == bv64(0),
                load_le(x.mem, n + bv64(_CNODE_HAS_L1_FIN), 8) == bv64(1),
                load_le(x.mem, n + bv64(_CNODE_ENG + _ENG_L1_FINALIZED_NUM), 8) == new_num,
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_on_l1_finalized",
        setup=_setup_on_l1_fin,
        postcond=_post_on_l1_fin,
        call_handler=_service_call_handler,
    )
)


# 8. mako_cnode_promote_finalized
def _setup_promote_fin(st: SymState) -> None:
    n, fin = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("new_fin", fin, bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(fin, bv64(0x10000)),
            z3.ULE(fin, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), fin, bv64(_L2BINFO_SIZE)),
        )
    )


def _post_promote_fin(e: SymState, x: SymState) -> z3.BoolRef:
    n, fin = e.regs[0], e.regs[1]
    has_fin = load_le(e.mem, n + bv64(_CNODE_HAS_L1_FIN), 8)
    l1_fin = load_le(e.mem, n + bv64(_CNODE_ENG + _ENG_L1_FINALIZED_NUM), 8)
    blk_l1 = load_le(e.mem, fin + bv64(112), 8)
    blocked = z3.Or(has_fin == bv64(0), z3.UGT(blk_l1, l1_fin))
    return z3.And(
        z3.Or(x.regs[0] == bv64(0), x.regs[0] == bv64(-1)),
        z3.Implies(blocked, x.regs[0] == bv64(-1)),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_promote_finalized",
        setup=_setup_promote_fin,
        postcond=_post_promote_fin,
        call_handler=_service_call_handler,
    )
)


# 9. mako_cnode_reset
def _setup_cnode_reset(st: SymState) -> None:
    n, l1a, sa, fa = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("l1_anc", l1a, bv64(_BINFO_SIZE), writable=False),
        MemRegion("safe_anc", sa, bv64(_L2BINFO_SIZE), writable=False),
        MemRegion("fin_anc", fa, bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(l1a, bv64(0x10000)),
            z3.ULE(l1a, bv64(1 << 48)),
            z3.UGE(sa, bv64(0x10000)),
            z3.ULE(sa, bv64(1 << 48)),
            z3.UGE(fa, bv64(0x10000)),
            z3.ULE(fa, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), l1a, bv64(_BINFO_SIZE)),
            _disjoint(n, bv64(_CNODE_SIZE), sa, bv64(_L2BINFO_SIZE)),
            _disjoint(n, bv64(_CNODE_SIZE), fa, bv64(_L2BINFO_SIZE)),
        )
    )


def _post_cnode_reset(e: SymState, x: SymState) -> z3.BoolRef:
    n = e.regs[0]
    old_resets = load_le(e.mem, n + bv64(_CNODE_RESETS), 8)
    old_seq_st = load_le(e.mem, n + bv64(_CNODE_SEQ + _SEQ_STATE), 8)
    r = x.regs[0]
    return z3.And(
        z3.Or(r == bv64(0), r == bv64(-1)),
        z3.Implies(r == bv64(-1), load_le(x.mem, n + bv64(_CNODE_RESETS), 8) == old_resets),
        z3.Implies(
            r == bv64(0),
            z3.And(
                load_le(x.mem, n + bv64(_CNODE_RESETS), 8) == old_resets + bv64(1),
                load_le(x.mem, n + bv64(_CNODE_SEQ + _SEQ_HAS_NEXT_L1), 8) == bv64(0),
                z3.Implies(
                    old_seq_st == bv64(2),
                    z3.And(
                        load_le(x.mem, n + bv64(_CNODE_SEQ + _SEQ_STATE), 8) == bv64(1),
                        load_le(x.mem, n + bv64(_CNODE_SEQ + _SEQ_ACTIVE_PAYLOAD_ID), 8)
                        == bv64(0),
                    ),
                ),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_reset",
        setup=_setup_cnode_reset,
        postcond=_post_cnode_reset,
        call_handler=_service_call_handler,
    )
)


# 10. mako_cnode_p2p_verify_frame
def _setup_p2p_verify_frame(st: SymState) -> None:
    n, comp, clen, decomp, dcap = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    )
    io_ptr = z3.BitVec("cnode_io_ptr", 64)
    cfg_ptr = z3.BitVec("cnode_cfg_ptr", 64)
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=False),
        MemRegion("io", io_ptr, bv64(_IO_VT_SIZE), writable=False),
        MemRegion("cfg", cfg_ptr, bv64(_RCFG_SIZE), writable=False),
        MemRegion("comp", comp, clen, writable=False),
        MemRegion("decomp", decomp, dcap, writable=True),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(io_ptr, bv64(0x10000)),
            z3.ULE(io_ptr, bv64(1 << 48)),
            z3.UGE(cfg_ptr, bv64(0x10000)),
            z3.ULE(cfg_ptr, bv64(1 << 48)),
            z3.UGE(comp, bv64(0x10000)),
            z3.ULE(comp, bv64(1 << 48)),
            z3.ULE(clen, bv64(_MAX_BUF)),
            z3.UGE(decomp, bv64(0x10000)),
            z3.ULE(decomp, bv64(1 << 48)),
            z3.ULE(dcap, bv64(_MAX_BUF)),
            _disjoint(n, bv64(_CNODE_SIZE), decomp, dcap),
            _disjoint(comp, clen, decomp, dcap),
            _disjoint(io_ptr, bv64(_IO_VT_SIZE), decomp, dcap),
            _disjoint(cfg_ptr, bv64(_RCFG_SIZE), decomp, dcap),
        )
    )
    st.path_conds.append(load_le(st.mem, n + bv64(_CNODE_IO), 8) == io_ptr)
    st.path_conds.append(load_le(st.mem, n + bv64(_CNODE_CFG), 8) == cfg_ptr)


def _post_p2p_verify_frame(e: SymState, x: SymState) -> z3.BoolRef:
    r = x.regs[0]
    return z3.Or(r == bv64(0), r == bv64(-1), r == bv64(-4), r == bv64(-15))


register_spec(
    ProofSpec(
        name="mako_cnode_p2p_verify_frame",
        setup=_setup_p2p_verify_frame,
        postcond=_post_p2p_verify_frame,
        call_handler=_service_call_handler,
    )
)


# 11. mako_cnode_on_p2p_block
def _setup_on_p2p_block(st: SymState) -> None:
    n, pid, comp, clen, decomp, dcap, blk = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
    )
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("peer_id", pid, bv64(16), writable=False),
        MemRegion("comp", comp, clen, writable=False),
        MemRegion("decomp", decomp, dcap, writable=True),
        MemRegion("blk", blk, bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(pid, bv64(0x10000)),
            z3.ULE(pid, bv64(1 << 48)),
            z3.UGE(comp, bv64(0x10000)),
            z3.ULE(comp, bv64(1 << 48)),
            z3.ULE(clen, bv64(_MAX_BUF)),
            z3.UGE(decomp, bv64(0x10000)),
            z3.ULE(decomp, bv64(1 << 48)),
            z3.ULE(dcap, bv64(_MAX_BUF)),
            z3.UGE(blk, bv64(0x10000)),
            z3.ULE(blk, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), pid, bv64(16)),
            _disjoint(n, bv64(_CNODE_SIZE), comp, clen),
            _disjoint(n, bv64(_CNODE_SIZE), decomp, dcap),
            _disjoint(n, bv64(_CNODE_SIZE), blk, bv64(_L2BINFO_SIZE)),
            _disjoint(decomp, dcap, blk, bv64(_L2BINFO_SIZE)),
        )
    )


def _post_on_p2p_block(e: SymState, x: SymState) -> z3.BoolRef:
    n = e.regs[0]
    r = x.regs[0]
    acc0 = load_le(e.mem, n + bv64(_CNODE_P2P_ACCEPTED), 8)
    rej0 = load_le(e.mem, n + bv64(_CNODE_P2P_REJECTED), 8)
    acc1 = load_le(x.mem, n + bv64(_CNODE_P2P_ACCEPTED), 8)
    rej1 = load_le(x.mem, n + bv64(_CNODE_P2P_REJECTED), 8)
    return z3.And(
        z3.Or(r == bv64(0), r == bv64(-1), r == bv64(-4), r == bv64(-14), r == bv64(-15)),
        z3.Implies(r == bv64(0), z3.And(acc1 == acc0 + bv64(1), rej1 == rej0)),
        z3.Implies(
            r != bv64(0),
            z3.And(acc1 == acc0, z3.Or(rej1 == rej0, rej1 == rej0 + bv64(1))),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_on_p2p_block",
        setup=_setup_on_p2p_block,
        postcond=_post_on_p2p_block,
        call_handler=_service_call_handler,
    )
)


# 12. mako_cnode_ingest_da_frames
def _setup_ingest_da(st: SymState) -> None:
    n, data, dlen = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("v0", data, dlen, writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(data, bv64(0x10000)),
            z3.ULE(data, bv64(1 << 48)),
            z3.ULE(dlen, bv64(_MAX_BUF)),
            _disjoint(n, bv64(_CNODE_SIZE), data, dlen),
        )
    )


register_spec(
    ProofSpec(
        name="mako_cnode_ingest_da_frames",
        setup=_setup_ingest_da,
        postcond=lambda e, x: z3.BoolVal(True),
        call_handler=_service_call_handler,
    )
)


# 13. mako_cnode_derive_next_batch
def _setup_derive_next(st: SymState) -> None:
    n, comp, ccap, rlp, rcap, out = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
    )
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("comp", comp, ccap, writable=True),
        MemRegion("rlp", rlp, rcap, writable=True),
        MemRegion("out", out, bv64(_SBATCH_SIZE), writable=True),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(comp, bv64(0x10000)),
            z3.ULE(comp, bv64(1 << 48)),
            z3.ULE(ccap, bv64(_MAX_BUF)),
            z3.UGE(rlp, bv64(0x10000)),
            z3.ULE(rlp, bv64(1 << 48)),
            z3.ULE(rcap, bv64(_MAX_BUF)),
            z3.UGE(out, bv64(0x10000)),
            z3.ULE(out, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), comp, ccap),
            _disjoint(n, bv64(_CNODE_SIZE), rlp, rcap),
            _disjoint(n, bv64(_CNODE_SIZE), out, bv64(_SBATCH_SIZE)),
        )
    )


register_spec(
    ProofSpec(
        name="mako_cnode_derive_next_batch",
        setup=_setup_derive_next,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(0), x.regs[0] == bv64(-4), x.regs[0] == bv64(-13)
        ),
        call_handler=_service_call_handler,
    )
)


# 14. mako_cnode_commit_safe_block
def _setup_commit_safe(st: SymState) -> None:
    n, blk = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("blk", blk, bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(blk, bv64(0x10000)),
            z3.ULE(blk, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), blk, bv64(_L2BINFO_SIZE)),
        )
    )


def _post_commit_safe(e: SymState, x: SymState) -> z3.BoolRef:
    n = e.regs[0]
    cnt0 = load_le(e.mem, n + bv64(_CNODE_DERIVED_COUNT), 8)
    cnt1 = load_le(x.mem, n + bv64(_CNODE_DERIVED_COUNT), 8)
    r = x.regs[0]
    return z3.And(
        z3.Or(r == bv64(0), r == bv64(-1)),
        z3.Implies(r == bv64(0), cnt1 == cnt0 + bv64(1)),
        z3.Implies(r == bv64(-1), cnt1 == cnt0),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_commit_safe_block",
        setup=_setup_commit_safe,
        postcond=_post_commit_safe,
        call_handler=_service_call_handler,
    )
)


# 15. mako_cnode_step_sequencer
def _setup_step_seq(st: SymState) -> None:
    n = st.regs[0]
    io_ptr = z3.BitVec("seq_io_ptr", 64)
    cfg_ptr = z3.BitVec("seq_cfg_ptr", 64)
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("io", io_ptr, bv64(_IO_VT_SIZE), writable=False),
        MemRegion("cfg", cfg_ptr, bv64(_RCFG_SIZE), writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(io_ptr, bv64(0x10000)),
            z3.ULE(io_ptr, bv64(1 << 48)),
            z3.UGE(cfg_ptr, bv64(0x10000)),
            z3.ULE(cfg_ptr, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), io_ptr, bv64(_IO_VT_SIZE)),
            _disjoint(n, bv64(_CNODE_SIZE), cfg_ptr, bv64(_RCFG_SIZE)),
        )
    )
    st.path_conds.append(load_le(st.mem, n + bv64(_CNODE_IO), 8) == io_ptr)
    st.path_conds.append(load_le(st.mem, n + bv64(_CNODE_CFG), 8) == cfg_ptr)


def _post_step_seq(e: SymState, x: SymState) -> z3.BoolRef:
    n = e.regs[0]
    mode = load_le(e.mem, n + bv64(_CNODE_MODE), 8)
    seq_st = load_le(e.mem, n + bv64(_CNODE_SEQ + _SEQ_STATE), 8)
    r = x.regs[0]
    next_pid = load_le(x.mem, n + bv64(_CNODE_NEXT_PAYLOAD_ID), 8)
    return z3.And(
        z3.Or(r == bv64(0), r == bv64(2), r == bv64(4)),
        z3.Implies(mode != bv64(1), r == bv64(0)),
        z3.Implies(z3.And(mode == bv64(1), seq_st == bv64(0)), r == bv64(0)),
        z3.Implies(r == bv64(2), next_pid != bv64(0)),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_step_sequencer",
        setup=_setup_step_seq,
        postcond=_post_step_seq,
        call_handler=_service_call_handler,
    )
)


# 16. mako_cnode_seal_sequencer
def _setup_seal_seq(st: SymState) -> None:
    n, blk = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("blk", blk, bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(blk, bv64(0x10000)),
            z3.ULE(blk, bv64(1 << 48)),
            _disjoint(n, bv64(_CNODE_SIZE), blk, bv64(_L2BINFO_SIZE)),
        )
    )


register_spec(
    ProofSpec(
        name="mako_cnode_seal_sequencer",
        setup=_setup_seal_seq,
        postcond=lambda e, x: z3.Or(
            x.regs[0] == bv64(0), x.regs[0] == bv64(-1), x.regs[0] == bv64(-13)
        ),
        call_handler=_service_call_handler,
    )
)


# 17. mako_cnode_step
def _setup_cnode_step(st: SymState) -> None:
    n = st.regs[0]
    st.regions.append(MemRegion("node", n, bv64(_CNODE_SIZE), writable=True))
    st.path_conds.append(z3.And(z3.UGE(n, bv64(0x10000)), z3.ULE(n, bv64(1 << 48))))


def _post_cnode_step(e: SymState, x: SymState) -> z3.BoolRef:
    n = e.regs[0]
    steps0 = load_le(e.mem, n + bv64(_CNODE_STEPS), 8)
    need_reset = load_le(e.mem, n + bv64(_CNODE_ENG + _ENG_NEED_RESET), 8)
    r = x.regs[0]
    return z3.And(
        load_le(x.mem, n + bv64(_CNODE_STEPS), 8) == steps0 + bv64(1),
        z3.Implies(need_reset != bv64(0), r == bv64(1)),
        z3.Implies(
            need_reset == bv64(0),
            z3.Or(r == bv64(0), r == bv64(2), r == bv64(4)),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_step",
        setup=_setup_cnode_step,
        postcond=_post_cnode_step,
        call_handler=_service_call_handler,
    )
)


# 18. mako_cnode_handle_rpc
def _setup_handle_rpc(st: SymState) -> None:
    n, req, rlen, resp, rcap, scr, scap = (
        st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
    )
    st.regions.extend([
        MemRegion("node", n, bv64(_CNODE_SIZE), writable=True),
        MemRegion("req", req, rlen, writable=False),
        MemRegion("resp", resp, rcap, writable=True),
        MemRegion("scr", scr, scap, writable=True),
    ])
    st.path_conds.append(
        z3.And(
            z3.UGE(n, bv64(0x10000)),
            z3.ULE(n, bv64(1 << 48)),
            z3.UGE(req, bv64(0x10000)),
            z3.ULE(req, bv64(1 << 48)),
            z3.ULE(rlen, bv64(_MAX_BUF)),
            z3.UGE(resp, bv64(0x10000)),
            z3.ULE(resp, bv64(1 << 48)),
            z3.ULE(rcap, bv64(_MAX_BUF)),
            z3.UGE(scr, bv64(0x10000)),
            z3.ULE(scr, bv64(1 << 48)),
            z3.ULE(scap, bv64(_MAX_BUF)),
            _disjoint(n, bv64(_CNODE_SIZE), resp, rcap),
            _disjoint(n, bv64(_CNODE_SIZE), scr, scap),
        )
    )


def _post_handle_rpc(e: SymState, x: SymState) -> z3.BoolRef:
    n = e.regs[0]
    adm = load_le(e.mem, n + bv64(_CNODE_ADMIN_EN), 8)
    r = x.regs[0]
    return z3.And(
        load_le(x.mem, n + bv64(_CNODE_RPC_CTX + _OPRPC_CTX_ADMIN_EN), 8) == adm,
        z3.Or(z3.ULE(r, e.regs[4]), r == bv64(-4)),
    )


register_spec(
    ProofSpec(
        name="mako_cnode_handle_rpc",
        setup=_setup_handle_rpc,
        postcond=_post_handle_rpc,
        call_handler=_service_call_handler,
    )
)
