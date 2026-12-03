"""100% formal machine-code proofs for src/consensus/derive/pipeline.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_CBCH_SIZE = 1088
_BINFO_SIZE = 80
_L2BINFO_SIZE = 128
_RCFG_SIZE = 320
_SBATCH_SIZE = 96
_DPIPE_SIZE = 20656
_DPIPE_CFG = 0
_DPIPE_TRAV = 8
_DPIPE_RET = 120
_DPIPE_FQ = 232
_DPIPE_CB = 2816
_DPIPE_CURSOR = 20384
_DPIPE_L1_WIN = 20400
_DPIPE_L1_COUNT = 20560
_DPIPE_INCL = 20568
_MAX_BUF = 1 << 48


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _saved(e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for i, rg in enumerate(regs):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + i * 8), 8) == e.regs[rg])
    return z3.And(*eqs)


def _pipe_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_ch_is_ready":
        check_mem_access(st, st.regs[0], _CBCH_SIZE, False, obligations, f"chir_0x{st.pc:x}")
        tag = f"chir_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_batcher_memcpy":
        clobber_caller_saved(st, f"mcpy_{st.steps}")
        return
    if target == "mako_l1trav_reset":
        check_mem_access(st, st.regs[0], 112, True, obligations, f"trr_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"trro_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _RCFG_SIZE, False, obligations, f"trrc_0x{st.pc:x}")
        clobber_caller_saved(st, f"trr_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_l1ret_clear":
        check_mem_access(st, st.regs[0], 112, True, obligations, f"rc_0x{st.pc:x}")
        clobber_caller_saved(st, f"rc_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_fq_init":
        check_mem_access(st, st.regs[0], 2584, True, obligations, f"fqi_0x{st.pc:x}")
        clobber_caller_saved(st, f"fqi_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_rollup_max_rlp_bytes":
        check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"mcb_0x{st.pc:x}")
        tag = f"mcb_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_r", 64)
        return
    if target == "mako_rollup_fork_active":
        check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"rfa_0x{st.pc:x}")
        tag = f"rfa_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_rollup_channel_timeout":
        check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"rct_0x{st.pc:x}")
        tag = f"rct_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_r", 64)
        return
    if target == "mako_cb_init":
        check_mem_access(st, st.regs[0], 17568, True, obligations, f"cbi_0x{st.pc:x}")
        clobber_caller_saved(st, f"cbi_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_binfo_copy80":
        check_mem_access(st, st.regs[0], _BINFO_SIZE, True, obligations, f"bc_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"bc_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"bc_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_pipe_init":
        check_mem_access(st, st.regs[0], _DPIPE_SIZE, True, obligations, f"pi_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, f"pi_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _BINFO_SIZE, False, obligations, f"pi_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"pi_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_l1trav_advance":
        check_mem_access(st, st.regs[0], 112, True, obligations, f"tra_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"tran_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _RCFG_SIZE, False, obligations, f"trac_0x{st.pc:x}")
        tag = f"tra_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(
            z3.Or(ret == bv64(0), ret == bv64(1), ret == bv64(-1), ret == bv64(-13))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_l1ret_open_block":
        check_mem_access(st, st.regs[0], 112, True, obligations, f"lro_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"lrob_0x{st.pc:x}")
        clobber_caller_saved(st, f"lro_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_pipe_push_l1_win":
        check_mem_access(st, st.regs[0], _DPIPE_SIZE, True, obligations, f"ppw_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _BINFO_SIZE, False, obligations, f"ppwb_0x{st.pc:x}")
        tag = f"ppw_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(1), ret == bv64(2)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_fq_load_v0":
        check_mem_access(st, st.regs[0], 2584, True, obligations, f"fql_0x{st.pc:x}")
        tag = f"fql_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.ULE(ret, bv64(64)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_fq_pop":
        check_mem_access(st, st.regs[0], 2584, True, obligations, f"fqp_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 40, True, obligations, f"fqpo_0x{st.pc:x}")
        tag = f"fqp_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(-13)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_cb_ingest_frame":
        check_mem_access(st, st.regs[0], 17568, True, obligations, f"cbif_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 40, False, obligations, f"cbiff_0x{st.pc:x}")
        clobber_caller_saved(st, f"cbif_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_cb_find_ready":
        check_mem_access(st, st.regs[0], 17568, True, obligations, f"cbfr_0x{st.pc:x}")
        tag = f"cbfr_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(z3.ULT(ret, bv64(16)), ret == bv64(-13)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_ch_assemble":
        check_mem_access(st, st.regs[0], _CBCH_SIZE, False, obligations, f"cha_c_0x{st.pc:x}")
        tag = f"cha_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        cap = st.regs[2]
        st.path_conds.append(z3.Or(z3.ULE(ret, cap), ret == bv64(-4), ret == bv64(-13)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_cb_evict_at":
        check_mem_access(st, st.regs[0], 17568, True, obligations, f"cbe_0x{st.pc:x}")
        clobber_caller_saved(st, f"cbe_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_chread_decompress":
        rcap = st.regs[3]
        tag = f"crd_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(
            z3.Or(z3.ULE(ret, rcap), ret == bv64(-4), ret == bv64(-1), ret == bv64(-12))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_chread_next_batch":
        cur_p, out_p = st.regs[0], st.regs[1]
        check_mem_access(st, cur_p, 16, True, obligations, f"cnb_c_0x{st.pc:x}")
        check_mem_access(st, out_p, 16, True, obligations, f"cnb_o_0x{st.pc:x}")
        old_len = load_le(st.mem, cur_p + bv64(8), 8)
        tag = f"cnb_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        new_len = z3.BitVec(f"{tag}_nl", 64)
        ok = z3.And(ret == bv64(0), z3.ULT(new_len, old_len))
        err = z3.And(z3.Or(ret == bv64(-13), ret == bv64(-6), ret == bv64(-4)), new_len == old_len)
        st.path_conds.append(z3.Or(ok, err))
        st.mem = store_le(st.mem, cur_p + bv64(8), new_len, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_single_batch_decode":
        check_mem_access(st, st.regs[0], _SBATCH_SIZE, True, obligations, f"sbd_0x{st.pc:x}")
        tag = f"sbd_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(
            z3.Or(z3.UGE(ret, bv64(1)), ret == bv64(-1), ret == bv64(-4), ret == bv64(-6))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_batch_validate_single":
        check_mem_access(st, st.regs[0], _SBATCH_SIZE, False, obligations, f"bvs_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, f"bvs_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], _L2BINFO_SIZE, False, obligations, f"bvs_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], _BINFO_SIZE, False, obligations, f"bvs_i_0x{st.pc:x}")
        tag = f"bvs_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.ULE(ret, bv64(4)))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_pipe_try_next_batch":
        check_mem_access(st, st.regs[0], _DPIPE_SIZE, True, obligations, f"ptnb_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _SBATCH_SIZE, True, obligations, f"ptnb_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _L2BINFO_SIZE, False, obligations, f"ptnb_s_0x{st.pc:x}")
        tag = f"ptnb_{st.steps}"
        ret = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(0),
                ret == bv64(1),
                ret == bv64(-13),
                ret == bv64(-6),
                ret == bv64(-4),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


def _cha_inv(e: SymState, st: SymState) -> z3.BoolRef:
    ch, dst, cap = e.regs[0], e.regs[1], e.regs[2]
    nframes, i, off = st.regs[22], st.regs[23], st.regs[24]
    return z3.And(
        _saved(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
        st.regs[19] == ch,
        st.regs[20] == dst,
        st.regs[21] == cap,
        st.regs[25] == ch + bv64(56),
        z3.UGE(nframes, bv64(1)),
        z3.ULE(nframes, bv64(64)),
        z3.ULE(i, nframes),
        z3.ULE(off, cap),
    )


def _pif_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved(e, st, 112, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[24], bv64(64)),
    )


def _pnvb_inv(e: SymState, st: SymState) -> z3.BoolRef:
    p, out_b, safe = e.regs[0], e.regs[1], e.regs[2]
    return z3.And(
        _saved(e, st, 48, (19, 20, 21, 22)),
        st.regs[19] == p,
        st.regs[20] == out_b,
        st.regs[21] == safe,
        z3.ULE(st.regs[22], bv64(4096)),
    )


def _setup_pipe_cfg(st: SymState) -> z3.BitVecRef:
    cfg = z3.BitVec("pipe_cfg_ptr", 64)
    st.regions.extend([
        MemRegion("p", st.regs[0], bv64(_DPIPE_SIZE), writable=True),
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), cfg, bv64(_RCFG_SIZE)))
    return cfg


register_spec(ProofSpec(
    name="mako_ch_assemble",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("ch", st.regs[0], bv64(_CBCH_SIZE), writable=False),
            MemRegion("dst", st.regs[1], st.regs[2], writable=True),
        ]),
        st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_BUF))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_CBCH_SIZE), st.regs[1], st.regs[2])),
    ),
    call_handler=_pipe_call_handler,
    loops=(
        LoopInvariant(
            label=".Lcha_loop",
            invariant=_cha_inv,
            variant=lambda e, st: st.regs[22] - st.regs[23],
            havoc_regs=(0, 1, 2, 4, 5, 19, 20, 21, 22, 23, 24, 25, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[2]), r.regs[0] == bv64(-4), r.regs[0] == bv64(-13)
    ),
))
register_spec(ProofSpec(
    name="mako_pipe_init",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("p", st.regs[0], bv64(_DPIPE_SIZE), writable=True),
            MemRegion("cfg", st.regs[1], bv64(_RCFG_SIZE), writable=False),
            MemRegion("orig", st.regs[2], bv64(_BINFO_SIZE), writable=False),
        ]),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[1], bv64(_RCFG_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[2], bv64(_BINFO_SIZE))
        ),
    ),
    call_handler=_pipe_call_handler,
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_DPIPE_L1_COUNT), 8) == bv64(1),
    ),
))
register_spec(ProofSpec(
    name="mako_pipe_reset",
    setup=lambda st: (
        st.regions.append(MemRegion("orig", st.regs[1], bv64(_BINFO_SIZE), writable=False)),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[1], bv64(_BINFO_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(st.regs[1], bv64(_BINFO_SIZE), _setup_pipe_cfg(st), bv64(_RCFG_SIZE))
        ),
    ),
    precond=lambda st: (
        load_le(st.mem, st.regs[0] + bv64(_DPIPE_CFG), 8) == z3.BitVec("pipe_cfg_ptr", 64)
    ),
    call_handler=_pipe_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
register_spec(ProofSpec(
    name="mako_pipe_push_l1_win",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("p", st.regs[0], bv64(_DPIPE_SIZE), writable=True),
            MemRegion("next", st.regs[1], bv64(_BINFO_SIZE), writable=False),
        ]),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[1], bv64(_BINFO_SIZE))
        ),
    ),
    call_handler=_pipe_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(1), r.regs[0] == bv64(2)),
        load_le(r.mem, e.regs[0] + bv64(_DPIPE_L1_COUNT), 8) == r.regs[0],
    ),
))
register_spec(ProofSpec(
    name="mako_pipe_advance_l1",
    setup=lambda st: (
        st.regions.append(MemRegion("next", st.regs[1], bv64(_BINFO_SIZE), writable=False)),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[1], bv64(_BINFO_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(st.regs[1], bv64(_BINFO_SIZE), _setup_pipe_cfg(st), bv64(_RCFG_SIZE))
        ),
    ),
    precond=lambda st: (
        load_le(st.mem, st.regs[0] + bv64(_DPIPE_CFG), 8) == z3.BitVec("pipe_cfg_ptr", 64)
    ),
    call_handler=_pipe_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(-1), r.regs[0] == bv64(-13)
    ),
))
register_spec(ProofSpec(
    name="mako_pipe_ingest_frame_data",
    setup=lambda st: (
        st.regions.append(MemRegion("v0", st.regs[1], st.regs[2], writable=False)),
        st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_BUF))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[1], st.regs[2])),
        st.path_conds.append(
            _disjoint_dyn(st.regs[1], st.regs[2], _setup_pipe_cfg(st), bv64(_RCFG_SIZE))
        ),
    ),
    precond=lambda st: (
        load_le(st.mem, st.regs[0] + bv64(_DPIPE_CFG), 8) == z3.BitVec("pipe_cfg_ptr", 64)
    ),
    call_handler=_pipe_call_handler,
    loops=(
        LoopInvariant(
            label=".Lpif_loop",
            invariant=_pif_inv,
            variant=lambda e, st: bv64(64) - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(64)),
))
register_spec(ProofSpec(
    name="mako_pipe_pull_channel",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("comp", st.regs[1], st.regs[2], writable=True),
            MemRegion("rlp", st.regs[3], st.regs[4], writable=True),
        ]),
        st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_BUF))),
        st.path_conds.append(z3.ULE(st.regs[4], bv64(_MAX_BUF))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[1], st.regs[2])),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[3], st.regs[4])),
        st.path_conds.append(_disjoint_dyn(st.regs[1], st.regs[2], st.regs[3], st.regs[4])),
        st.path_conds.append(
            _disjoint_dyn(st.regs[1], st.regs[2], _setup_pipe_cfg(st), bv64(_RCFG_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(
                st.regs[3], st.regs[4], z3.BitVec("pipe_cfg_ptr", 64), bv64(_RCFG_SIZE)
            )
        ),
    ),
    precond=lambda st: (
        load_le(st.mem, st.regs[0] + bv64(_DPIPE_CFG), 8) == z3.BitVec("pipe_cfg_ptr", 64)
    ),
    call_handler=_pipe_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[4]),
        r.regs[0] == bv64(-13),
        r.regs[0] == bv64(-4),
        r.regs[0] == bv64(-1),
        r.regs[0] == bv64(-12),
    ),
))
register_spec(ProofSpec(
    name="mako_pipe_try_next_batch",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("out_b", st.regs[1], bv64(_SBATCH_SIZE), writable=True),
            MemRegion("safe", st.regs[2], bv64(_L2BINFO_SIZE), writable=False),
        ]),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[1], bv64(_SBATCH_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[2], bv64(_L2BINFO_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(st.regs[1], bv64(_SBATCH_SIZE), st.regs[2], bv64(_L2BINFO_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(st.regs[1], bv64(_SBATCH_SIZE), _setup_pipe_cfg(st), bv64(_RCFG_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(
                st.regs[2], bv64(_L2BINFO_SIZE), z3.BitVec("pipe_cfg_ptr", 64), bv64(_RCFG_SIZE)
            )
        ),
    ),
    precond=lambda st: (
        load_le(st.mem, st.regs[0] + bv64(_DPIPE_CFG), 8) == z3.BitVec("pipe_cfg_ptr", 64)
    ),
    call_handler=_pipe_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(1),
        r.regs[0] == bv64(-13),
        r.regs[0] == bv64(-6),
        r.regs[0] == bv64(-4),
    ),
))
register_spec(ProofSpec(
    name="mako_pipe_next_valid_batch",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("p", st.regs[0], bv64(_DPIPE_SIZE), writable=True),
            MemRegion("out_b", st.regs[1], bv64(_SBATCH_SIZE), writable=True),
            MemRegion("safe", st.regs[2], bv64(_L2BINFO_SIZE), writable=False),
        ]),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[1], bv64(_SBATCH_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_DPIPE_SIZE), st.regs[2], bv64(_L2BINFO_SIZE))
        ),
        st.path_conds.append(
            _disjoint_dyn(st.regs[1], bv64(_SBATCH_SIZE), st.regs[2], bv64(_L2BINFO_SIZE))
        ),
    ),
    call_handler=_pipe_call_handler,
    loops=(
        LoopInvariant(
            label=".Lpnvb_loop",
            invariant=_pnvb_inv,
            variant=lambda e, st: st.regs[22],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(-13), r.regs[0] == bv64(-6), r.regs[0] == bv64(-4)
    ),
))
