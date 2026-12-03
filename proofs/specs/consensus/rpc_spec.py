"""100% formal machine-code proofs for src/consensus/rpc/optimism_rpc.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_EPOCH_SIZE = 40
_BINFO_SIZE = 80
_L2BINFO_SIZE = 128
_RCFG_SIZE = 320
_ENG_SIZE = 576
_SDB_CAP = 64
_SDB_ENTRY = 80
_SDB_SIZE = 5136
_JW_SIZE = 24


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _rpc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"k256_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"k256_i_0x{st.pc:x}")
        clobber_caller_saved(st, f"k256_{st.steps}")
        return
    if target == "mako_output_root_v0":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"or0_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"or0_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"or0_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"or0_h_0x{st.pc:x}")
        clobber_caller_saved(st, f"or0_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_batch_copy40":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"c40_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 40, False, obligations, f"c40_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"c40_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_oprpc_bytes_eq":
        tag = f"beq_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_hex_encode_u64":
        check_mem_access(st, st.regs[1], 16, True, obligations, f"hex_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"hex_{st.steps}")
        st.regs[0] = bv64(16)
        return
    if target in (
        "mako_json_w_raw",
        "mako_json_w_byte",
        "mako_json_w_u64",
        "mako_oprpc_write_b256",
        "mako_oprpc_write_epoch",
        "mako_oprpc_write_binfo",
        "mako_oprpc_write_kv_u64",
    ):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jw_0x{st.pc:x}")
        tag = f"jw_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-4)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_safedb_query":
        check_mem_access(st, st.regs[0], _SDB_SIZE, False, obligations, f"sdq_db_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _EPOCH_SIZE, True, obligations, f"sdq_l1_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _EPOCH_SIZE, True, obligations, f"sdq_sh_0x{st.pc:x}")
        tag = f"sdq_{st.steps}"
        res = z3.BitVec(f"{tag}_res", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-13)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


def _sdq_inv(e: SymState, st: SymState) -> z3.BoolRef:
    db = e.regs[0]
    cnt = load_le(e.mem, db + bv64(0), 8)
    return z3.And(
        st.regs[0] == db,
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[4] == cnt,
        st.regs[5] == db + bv64(16),
        st.regs[6] == bv64(_SDB_ENTRY),
        z3.UGE(cnt, bv64(1)),
        z3.ULE(cnt, bv64(_SDB_CAP)),
        z3.ULE(st.regs[7], cnt),
        z3.Or(st.regs[8] == bv64(-1), z3.ULT(st.regs[8], cnt)),
        st.mem.eq_mem(e.mem),
    )


def _obe_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.ULE(st.regs[3], e.regs[2]),
        st.mem.eq_mem(e.mem),
    )


def _ok_or_bounds(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-4))


register_spec(ProofSpec(
    name="mako_output_root_v0",
    setup=lambda st: st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("sr", st.regs[1], bv64(32), writable=False),
        MemRegion("br", st.regs[2], bv64(32), writable=False),
        MemRegion("bh", st.regs[3], bv64(32), writable=False),
    ]),
    call_handler=_rpc_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
register_spec(ProofSpec(
    name="mako_safedb_init",
    setup=lambda st: st.regions.append(
        MemRegion("db", st.regs[0], bv64(_SDB_SIZE), writable=True)
    ),
    postcond=lambda e, r: z3.And(
        r.regs[0] == bv64(0), load_le(r.mem, e.regs[0], 8) == bv64(0)
    ),
))
register_spec(ProofSpec(
    name="mako_safedb_record",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("db", st.regs[0], bv64(_SDB_SIZE), writable=True),
            MemRegion("l1", st.regs[1], bv64(_EPOCH_SIZE), writable=False),
            MemRegion("sh", st.regs[2], bv64(_EPOCH_SIZE), writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SDB_SIZE), st.regs[1], bv64(40))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SDB_SIZE), st.regs[2], bv64(40))),
    ),
    call_handler=_rpc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-14)
    ),
))
register_spec(ProofSpec(
    name="mako_safedb_query",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("db", st.regs[0], bv64(_SDB_SIZE), writable=False),
            MemRegion("ol1", st.regs[2], bv64(_EPOCH_SIZE), writable=True),
            MemRegion("osh", st.regs[3], bv64(_EPOCH_SIZE), writable=True),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SDB_SIZE), st.regs[2], bv64(40))),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_SDB_SIZE), st.regs[3], bv64(40))),
    ),
    call_handler=_rpc_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsdq_loop",
            invariant=_sdq_inv,
            variant=lambda e, st: st.regs[4] - st.regs[7],
            havoc_regs=(7, 8, 9, 10),
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-13)),
))
register_spec(ProofSpec(
    name="mako_oprpc_bytes_eq",
    setup=lambda st: st.regions.extend([
        MemRegion("a", st.regs[0], st.regs[2], writable=False),
        MemRegion("b", st.regs[1], st.regs[2], writable=False),
    ]),
    loops=(
        LoopInvariant(
            label=".Lobe_loop",
            invariant=_obe_inv,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)), r.mem.eq_mem(e.mem)
    ),
))
register_spec(ProofSpec(
    name="mako_oprpc_method_id",
    setup=lambda st: st.regions.append(MemRegion("name", st.regs[0], st.regs[1], writable=False)),
    call_handler=_rpc_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(4))),
        r.regs[0] == bv64(-13),
    ),
))
register_spec(ProofSpec(
    name="mako_oprpc_write_b256",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True),
            MemRegion("b", st.regs[1], bv64(32), writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_JW_SIZE), st.regs[1], bv64(32))),
    ),
    call_handler=_rpc_call_handler,
    postcond=_ok_or_bounds,
))
register_spec(ProofSpec(
    name="mako_oprpc_write_epoch",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True),
            MemRegion("ep", st.regs[1], bv64(_EPOCH_SIZE), writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_JW_SIZE), st.regs[1], bv64(40))),
    ),
    call_handler=_rpc_call_handler,
    postcond=_ok_or_bounds,
))
register_spec(ProofSpec(
    name="mako_oprpc_write_binfo",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True),
            MemRegion("bi", st.regs[1], bv64(_BINFO_SIZE), writable=False),
        ]),
        st.path_conds.append(_disjoint_dyn(st.regs[0], bv64(_JW_SIZE), st.regs[1], bv64(80))),
    ),
    call_handler=_rpc_call_handler,
    postcond=_ok_or_bounds,
))
register_spec(ProofSpec(
    name="mako_oprpc_write_kv_u64",
    setup=lambda st: st.regions.append(
        MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True)
    ),
    call_handler=_rpc_call_handler,
    postcond=_ok_or_bounds,
))
register_spec(ProofSpec(
    name="mako_oprpc_sync_status",
    setup=lambda st: st.regions.extend([
        MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True),
        MemRegion("cur", st.regs[1], bv64(_BINFO_SIZE), writable=False),
        MemRegion("hd", st.regs[2], bv64(_BINFO_SIZE), writable=False),
        MemRegion("eng", st.regs[3], bv64(_ENG_SIZE), writable=False),
    ]),
    call_handler=_rpc_call_handler,
    postcond=_ok_or_bounds,
))
register_spec(ProofSpec(
    name="mako_oprpc_rollup_config",
    setup=lambda st: (
        st.regions.extend([
            MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True),
            MemRegion("cfg", st.regs[1], bv64(_RCFG_SIZE), writable=False),
        ]),
        st.path_conds.append(
            _disjoint_dyn(st.regs[0], bv64(_JW_SIZE), st.regs[1], bv64(_RCFG_SIZE))
        ),
    ),
    call_handler=_rpc_call_handler,
    postcond=_ok_or_bounds,
))
register_spec(ProofSpec(
    name="mako_oprpc_output_at_block",
    setup=lambda st: st.regions.extend([
        MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True),
        MemRegion("sr", st.regs[1], bv64(32), writable=False),
        MemRegion("br", st.regs[2], bv64(32), writable=False),
        MemRegion("blk", st.regs[3], bv64(_L2BINFO_SIZE), writable=False),
    ]),
    call_handler=_rpc_call_handler,
    postcond=_ok_or_bounds,
))
register_spec(ProofSpec(
    name="mako_oprpc_safe_head_at_l1",
    setup=lambda st: st.regions.extend([
        MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True),
        MemRegion("db", st.regs[1], bv64(_SDB_SIZE), writable=False),
    ]),
    call_handler=_rpc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(-4), r.regs[0] == bv64(-13)
    ),
))
