"""100% formal machine-code proofs for src/consensus/derive/stages5_7.S."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_RCFG_SIZE = 320
_BINFO_SIZE = 80
_L2BINFO_SIZE = 128
_SBATCH_SIZE = 96
_L1INFO_SIZE = 192
_DLOG_SIZE = 144
_PATTR_SIZE = 64
_SLICE_SIZE = 16
_RLPH_SIZE = 32
_MAX_BUF = 1 << 56

_FORK_ACT = z3.Function("s57_fork_active", BV64, BV64, BV64, z3.BoolSort())
_U256_EQ = z3.Function("s57_u256_eq", BV64, BV64, z3.BoolSort())


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _s57_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_rollup_max_rlp_bytes":
        check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"mrlp_0x{st.pc:x}")
        tag = f"mrlp_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(10_000_000), res == bv64(100_000_000)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_rollup_fork_active":
        cfg, fid, ts = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"fa_cfg_0x{st.pc:x}")
        clobber_caller_saved(st, f"fa_{st.steps}")
        st.regs[0] = z3.If(_FORK_ACT(cfg, fid, ts), bv64(1), bv64(0))
        return
    if target in ("mako_zlib_decompress", "mako_brotli_channel_decompress"):
        cap = st.regs[3]
        tag = f"dec_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        ok = z3.ULE(res, cap)
        err = z3.Or(res == bv64(-1), res == bv64(-4), res == bv64(-14), res == bv64(-16))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_batch_rlp_hdr":
        out_p, buf_p, blen = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, out_p, _RLPH_SIZE, True, obligations, f"rh_o_0x{st.pc:x}")
        tag = f"rh_{st.steps}"
        ret = z3.BitVec(f"{tag}_ret", 64)
        plen = z3.BitVec(f"{tag}_plen", 64)
        hlen = z3.BitVec(f"{tag}_hlen", 64)
        isl = z3.BitVec(f"{tag}_isl", 64)
        st.mem = (
            store_le(st.mem, out_p + bv64(0), buf_p + hlen, 8)
            .store(out_p + bv64(8), plen, 8)
            .store(out_p + bv64(16), hlen, 8)
            .store(out_p + bv64(24), isl, 8)
        )
        ok = z3.And(
            z3.UGE(ret, bv64(1)),
            z3.ULE(ret, blen),
            z3.ULE(hlen, ret),
            z3.ULE(plen, blen),
            ret == hlen + plen,
            z3.Or(isl == bv64(0), isl == bv64(1)),
        )
        err = z3.Or(ret == bv64(-4), ret == bv64(-6))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = ret
        return
    if target == "mako_batch_check_timestamp":
        tag = f"bct_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.ULE(res, bv64(4)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_u256_eq":
        a, b = st.regs[0], st.regs[1]
        check_mem_access(st, a, 32, False, obligations, f"ueq_a_0x{st.pc:x}")
        check_mem_access(st, b, 32, False, obligations, f"ueq_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"ueq_{st.steps}")
        st.regs[0] = z3.If(_U256_EQ(a, b), bv64(1), bv64(0))
        return
    if target == "mako_rollup_max_seq_drift":
        check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"msd_0x{st.pc:x}")
        tag = f"msd_{st.steps}"
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"{tag}_res", 64)
        return
    if target == "mako_batch_check_drift":
        check_mem_access(st, st.regs[3], _BINFO_SIZE, False, obligations, f"bcd_o_0x{st.pc:x}")
        tag = f"bcd_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1), res == bv64(2)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_batch_select_origin":
        cnt = st.regs[4]
        tag = f"bso_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        ok = z3.Or(
            z3.And(res == bv64(0), z3.UGE(cnt, bv64(1))),
            z3.And(res == bv64(1), z3.UGE(cnt, bv64(2))),
        )
        err = z3.Or(res == bv64(-1), res == bv64(-13))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_deposit_check_topics":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"dct_0x{st.pc:x}")
        tag = f"dct_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_l1info_copy64":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"c64_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"c64_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"c64_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_l1info_build_deposit_tx":
        cap = st.regs[1]
        check_mem_access(st, st.regs[2], _L1INFO_SIZE, False, obligations, f"bdt_i_0x{st.pc:x}")
        tag = f"bdt_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        ok = z3.And(z3.UGE(res, bv64(250)), z3.ULE(res, bv64(360)), z3.ULE(res, cap))
        err = z3.Or(res == bv64(-4), res == bv64(-1))
        st.path_conds.append(z3.Or(ok, err))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_chread_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ch", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], st.regs[3], writable=True),
        MemRegion("cfg", st.regs[4], bv64(_RCFG_SIZE), writable=False),
    ])


def _pre_chread_dec(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[3], bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[2], st.regs[3], st.regs[0], st.regs[1]),
        _disjoint_dyn(st.regs[2], st.regs[3], st.regs[4], bv64(_RCFG_SIZE)),
    )


def _post_chread_dec(e: SymState, r: SymState) -> z3.BoolRef:
    cap, ret = e.regs[3], r.regs[0]
    ok = z3.And(z3.ULE(ret, cap), z3.ULE(ret, bv64(100_000_000)))
    err = z3.Or(ret == bv64(-1), ret == bv64(-4), ret == bv64(-14), ret == bv64(-16))
    return z3.Or(ok, err)


def _setup_chread_next(st: SymState) -> None:
    cur_ptr = load_le(st.mem, st.regs[0] + bv64(0), 8)
    cur_rem = load_le(st.mem, st.regs[0] + bv64(8), 8)
    st.regions.extend([
        MemRegion("cursor", st.regs[0], bv64(_SLICE_SIZE), writable=True),
        MemRegion("out", st.regs[1], bv64(_SLICE_SIZE), writable=True),
        MemRegion("stream", cur_ptr, cur_rem, writable=False),
    ])


def _pre_chread_next(st: SymState) -> z3.BoolRef:
    cur_rem = load_le(st.mem, st.regs[0] + bv64(8), 8)
    return z3.And(
        z3.ULE(cur_rem, bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[0], bv64(_SLICE_SIZE), st.regs[1], bv64(_SLICE_SIZE)),
    )


def _post_chread_next(e: SymState, r: SymState) -> z3.BoolRef:
    ret = r.regs[0]
    err = z3.Or(ret == bv64(-13), ret == bv64(-4), ret == bv64(-5), ret == bv64(-6))
    return z3.Or(ret == bv64(0), err)


def _post_check_ts(e: SymState, r: SymState) -> z3.BoolRef:
    bts, nts, cfg, its = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    hol = _FORK_ACT(cfg, bv64(7), its)
    exp = z3.If(
        bts == nts,
        bv64(1),
        z3.If(
            z3.UGT(bts, nts),
            z3.If(hol, bv64(0), bv64(3)),
            z3.If(hol, bv64(4), bv64(0)),
        ),
    )
    return r.regs[0] == exp


def _setup_check_drift(st: SymState) -> None:
    st.regions.extend([
        MemRegion("origin", st.regs[3], bv64(_BINFO_SIZE), writable=False),
        MemRegion(
            "l1s", st.regs[4], (st.regs[5] << bv64(6)) + (st.regs[5] << bv64(4)), writable=False
        ),
    ])


def _pre_check_drift(st: SymState) -> z3.BoolRef:
    return z3.And(z3.UGE(st.regs[5], bv64(1)), z3.ULE(st.regs[5], bv64(1024)))


def _post_check_drift(e: SymState, r: SymState) -> z3.BoolRef:
    bts, tlen, same_ep, org, l1s, cnt, mdrift = (
        e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5], e.regs[6]
    )
    ots = load_le(e.mem, org + bv64(72), 8)
    ovf = z3.ULT(ots + mdrift, ots)
    max_ts = ots + mdrift
    past_drift = z3.UGT(bts, max_ts)
    nxt_ts = load_le(e.mem, l1s + bv64(_BINFO_SIZE + 72), 8)
    exp = z3.If(
        z3.Or(z3.ULT(bts, ots), ovf),
        bv64(0),
        z3.If(
            z3.Not(past_drift),
            bv64(1),
            z3.If(
                tlen != bv64(0),
                bv64(0),
                z3.If(
                    same_ep == bv64(0),
                    bv64(1),
                    z3.If(
                        z3.ULT(cnt, bv64(2)),
                        bv64(2),
                        z3.If(z3.UGE(bts, nxt_ts), bv64(0), bv64(1)),
                    ),
                ),
            ),
        ),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _setup_validate_single(st: SymState) -> None:
    st.regions.extend([
        MemRegion("batch", st.regs[0], bv64(_SBATCH_SIZE), writable=False),
        MemRegion("cfg", st.regs[1], bv64(_RCFG_SIZE), writable=False),
        MemRegion(
            "l1s", st.regs[2], (st.regs[3] << bv64(6)) + (st.regs[3] << bv64(4)), writable=False
        ),
        MemRegion("safe", st.regs[4], bv64(_L2BINFO_SIZE), writable=False),
        MemRegion("incl", st.regs[5], bv64(_BINFO_SIZE), writable=False),
    ])


def _setup_dep_topics(st: SymState) -> None:
    t0 = z3.BitVec("sym_L_deposit_topic0", 64)
    st.sym_addrs["L_deposit_topic0"] = t0
    st.regions.extend([
        MemRegion("topics", st.regs[0], bv64(128), writable=False),
        MemRegion("topic0_ro", t0, bv64(32), writable=False),
    ])


def _setup_dep_parse(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_DLOG_SIZE), writable=True),
        MemRegion("topics", st.regs[1], bv64(128), writable=False),
        MemRegion("data", st.regs[2], st.regs[3], writable=False),
    ])


def _pre_dep_parse(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[3], bv64(_MAX_BUF)),
        _disjoint_dyn(st.regs[0], bv64(_DLOG_SIZE), st.regs[1], bv64(128)),
        _disjoint_dyn(st.regs[0], bv64(_DLOG_SIZE), st.regs[2], st.regs[3]),
    )


def _setup_attrq(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_PATTR_SIZE), writable=True),
        MemRegion("batch", st.regs[1], bv64(_SBATCH_SIZE), writable=False),
        MemRegion("parent", st.regs[2], bv64(_L2BINFO_SIZE), writable=False),
        MemRegion("l1_info", st.regs[3], bv64(_L1INFO_SIZE), writable=False),
        MemRegion("cfg", st.regs[4], bv64(_RCFG_SIZE), writable=False),
        MemRegion("l1_tx", st.regs[5], st.regs[6], writable=True),
    ])


def _pre_attrq(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[6], bv64(1 << 30)),
        _disjoint_dyn(st.regs[0], bv64(_PATTR_SIZE), st.regs[1], bv64(_SBATCH_SIZE)),
        _disjoint_dyn(st.regs[0], bv64(_PATTR_SIZE), st.regs[2], bv64(_L2BINFO_SIZE)),
        _disjoint_dyn(st.regs[0], bv64(_PATTR_SIZE), st.regs[5], st.regs[6]),
    )


def _post_attrq(e: SymState, r: SymState) -> z3.BoolRef:
    out, ret = e.regs[0], r.regs[0]
    err = z3.Or(ret == bv64(-1), ret == bv64(-4))
    if z3.is_bv_value(z3.simplify(ret)) and z3.simplify(ret).as_long() in (
        0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFC
    ):
        return err
    ok = z3.And(
        z3.UGE(ret, bv64(250)),
        z3.ULE(ret, bv64(360)),
        load_le(r.mem, out + bv64(40), 8) == bv64(1),  # no_tx_pool == 1 always!
    )
    return z3.Or(ok, err)


register_spec(ProofSpec(
    name="mako_chread_decompress",
    setup=_setup_chread_dec,
    precond=_pre_chread_dec,
    call_handler=_s57_call_handler,
    postcond=_post_chread_dec,
))
register_spec(ProofSpec(
    name="mako_chread_next_batch",
    setup=_setup_chread_next,
    precond=_pre_chread_next,
    call_handler=_s57_call_handler,
    postcond=_post_chread_next,
))
register_spec(ProofSpec(
    name="mako_batch_check_timestamp",
    setup=lambda st: st.regions.append(
        MemRegion("cfg", st.regs[2], bv64(_RCFG_SIZE), writable=False)
    ),
    call_handler=_s57_call_handler,
    postcond=_post_check_ts,
))
register_spec(ProofSpec(
    name="mako_batch_check_drift",
    setup=_setup_check_drift,
    precond=_pre_check_drift,
    postcond=_post_check_drift,
))
register_spec(ProofSpec(
    name="mako_batch_select_origin",
    setup=lambda st: st.regions.append(
        MemRegion(
            "l1s", st.regs[3], (st.regs[4] << bv64(6)) + (st.regs[4] << bv64(4)), writable=False
        )
    ),
    precond=lambda st: z3.ULE(st.regs[4], bv64(1024)),
    postcond=lambda e, r: z3.And(
        z3.Or(
            z3.And(r.regs[0] == bv64(0), z3.UGE(e.regs[4], bv64(1))),
            z3.And(r.regs[0] == bv64(1), z3.UGE(e.regs[4], bv64(2))),
            r.regs[0] == bv64(-1),
            r.regs[0] == bv64(-13),
        ),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_batch_validate_single",
    setup=_setup_validate_single,
    precond=lambda st: z3.ULE(st.regs[3], bv64(1024)),
    call_handler=_s57_call_handler,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(4)),
))
register_spec(ProofSpec(
    name="mako_deposit_check_topics",
    setup=_setup_dep_topics,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1)), r.mem.eq_mem(e.mem)
    ),
))
register_spec(ProofSpec(
    name="mako_deposit_parse_log",
    setup=_setup_dep_parse,
    precond=_pre_dep_parse,
    call_handler=_s57_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-4), r.regs[0] == bv64(-1)),
))
register_spec(ProofSpec(
    name="mako_attrq_prepare",
    setup=_setup_attrq,
    precond=_pre_attrq,
    call_handler=_s57_call_handler,
    postcond=_post_attrq,
))
