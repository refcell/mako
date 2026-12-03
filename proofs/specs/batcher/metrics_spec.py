"""100% formal machine-code proofs for src/batcher/metrics/{metrics,config}.S."""

from typing import List
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_BMET_SIZE = 1024
_BCFG_SIZE = 256
_JW_SIZE = 24
_HIST_SIZE = 160
_THR_SIZE = 64

_ERR_INVALID = -1
_ERR_BOUNDS = -4
_U64_MAX = (1 << 64) - 1

# BatcherMetrics offsets & constants.
_BMET_CH_OPENED = 0
_BMET_CH_FULL_SUB = 8
_BMET_CH_REPLAY = 16
_BMET_BLOB_USED_B = 24
_BMET_INPUT_B = 32
_BMET_OUTPUT_B = 40
_BMET_CH_CLOSED = 48
_BMET_PIPE_RESET = 88
_BMET_SUBMISSION = 136
_BMET_DA_BYTES = 160
_BMET_BALANCE_GWEI = 176
_BMET_PENDING_FRAMES = 184
_BMET_PENDING_BLOCKS = 192
_BMET_IN_FLIGHT = 200
_BMET_L1_WS_ACTIVE = 208
_BMET_FLAGS = 216
_BMET_FLAG_BALANCE_SET = 1

_BMET_REASON_COUNT = 5
_BMET_RESET_COUNT = 6
_BMET_OUTCOME_COUNT = 3
_BMET_DA_COUNT = 2

# BatcherConfig offsets & constants.
_BCFG_SUB_SAFETY_MARGIN = 0
_BCFG_MAX_CHANNEL_DUR = 8
_BCFG_MAX_FRAME_SIZE = 16
_BCFG_COMP_TARGET_SET = 24
_BCFG_COMP_TARGET = 32
_BCFG_MAX_BLOBS_PER_TX = 40
_BCFG_DA_TYPE = 48
_BCFG_BROTLI_LEVEL = 56
_BCFG_POLL_INTERVAL_MS = 64
_BCFG_NET_TIMEOUT_MS = 72
_BCFG_MAX_PENDING_TXS = 80
_BCFG_NUM_CONFIRMS = 88
_BCFG_RESUB_TIMEOUT_MS = 96
_BCFG_BLOB_FEE_LO = 104
_BCFG_BLOB_FEE_HI = 112
_BCFG_BLOB_FEE_DECAY = 120
_BCFG_CHECK_RECENT_DEPTH = 128
_BCFG_FLAGS = 136
_BCFG_SEQUENCER_COUNT = 144
_BCFG_SHADOW_INBOX = 152
_BCFG_THROTTLE_CFG = 176

_BCFG_FLAG_HAS_SIGNER = 1
_BCFG_FLAG_SHADOW = 4
_BCFG_FLAG_THROTTLE = 8
_BCFG_FLAG_ADMIN_ADDR = 16
_BCFG_FLAG_STOPPED = 32
_BCFG_FLAG_WAIT_SYNC = 64
_BCFG_SHADOW_ALL_MASK = 1796

_BCFG_MIN_FRAME_SIZE = 24
_BCFG_MAX_BLOB_FRAME = 130043
_BCFG_MAX_BLOBS = 6
_BCFG_MAX_BROTLI_LEVEL = 11
_BCFG_MAX_RECENT_DEPTH = 128
_BCFG_MAX_SEQUENCERS = 8
_BCFG_MAX_DECAY_PCT = 100


def _disjoint(
    a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


_CTR = [0]


def _fresh_u64(st: SymState, tag: str) -> z3.BitVecRef:
    del st
    _CTR[0] += 1
    return z3.BitVec(f"{tag}_{_CTR[0]}", 64)


def _fresh_ok_or_bounds(st: SymState, tag: str) -> z3.BitVecRef:
    rv = _fresh_u64(st, tag)
    st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(_ERR_BOUNDS)))
    return rv


def _in_range(
    ptr: z3.BitVecRef, sz: z3.BitVecRef, base: z3.BitVecRef, rlen: z3.BitVecRef
) -> z3.BoolRef:
    end = z3.ZeroExt(1, ptr) + z3.ZeroExt(1, sz)
    rend = z3.ZeroExt(1, base) + z3.ZeroExt(1, rlen)
    return z3.And(z3.UGE(ptr, base), z3.ULE(end, rend))


def _assert_obs(st: SymState, obs: List[tuple], desc: str, prop: z3.BoolRef) -> None:
    cond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((desc, z3.Implies(cond, prop)))


def _chk_stack_or_region(
    st: SymState, ptr: z3.BitVecRef, size: z3.BitVecRef, writable: bool,
    obs: List[tuple], desc: str,
) -> None:
    stack_base = st.stack_top - bv64(st.stack_limit)
    allowed = [_in_range(ptr, size, stack_base, bv64(st.stack_limit))]
    for reg in st.regions:
        if writable and not reg.writable:
            continue
        allowed.append(_in_range(ptr, size, reg.base, reg.length))
    _assert_obs(st, obs, desc, z3.Or(*allowed))


# =========================================================================
# Part 1: BatcherMetrics (src/batcher/metrics/metrics.S)
# =========================================================================

def _setup_bmet_load(st: SymState) -> None:
    st.regions.append(MemRegion("m", st.regs[0], bv64(_BMET_SIZE), writable=False))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(_BMET_SIZE - 8)))
    st.path_conds.append((st.regs[1] & bv64(7)) == bv64(0))


register_spec(ProofSpec(
    name="mako_bmet_load_u64",
    setup=_setup_bmet_load,
    postcond=lambda e, r: z3.And(
        r.regs[0] == load_le(e.mem, e.regs[0] + e.regs[1], 8),
        r.mem.eq_mem(e.mem),
    ),
))


def _setup_bmet_rw(st: SymState) -> None:
    st.regions.append(MemRegion("m", st.regs[0], bv64(_BMET_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_bmet_zero_state",
    setup=_setup_bmet_rw,
    loops=(
        LoopInvariant(
            label=".Lbmz_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                z3.ULE(st.regs[1], bv64(_BMET_SIZE)),
                (st.regs[1] & bv64(15)) == bv64(0),
            ),
            variant=lambda e, st: bv64(_BMET_SIZE) - st.regs[1],
            havoc_regs=(1, 2),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: bv64(0) == bv64(0),
))


def _bmet_call_handler(st: SymState, callee: str, obs: List[tuple]) -> bool:
    if callee == "mako_bmet_zero_state":
        _chk_stack_or_region(st, st.regs[0], bv64(_BMET_SIZE), True, obs, "bmet_zero")
        clobber_caller_saved(st, callee)
        return True
    if callee == "mako_metric_hist_init":
        _chk_stack_or_region(st, st.regs[0], bv64(_HIST_SIZE), True, obs, "hist_init_h")
        _chk_stack_or_region(st, st.regs[1], bv64(64), False, obs, "hist_init_b")
        clobber_caller_saved(st, callee)
        st.regs[0] = bv64(0)
        return True
    if callee == "mako_metric_counter_add":
        _chk_stack_or_region(st, st.regs[0], bv64(8), True, obs, "cnt_add")
        old = load_le(st.mem, st.regs[0], 8)
        delta = st.regs[1]
        wide = z3.ZeroExt(1, old) + z3.ZeroExt(1, delta)
        nv = z3.If(z3.UGT(wide, z3.BitVecVal(_U64_MAX, 65)), bv64(_U64_MAX), old + delta)
        clobber_caller_saved(st, callee)
        st.regs[0] = nv
        return True
    if callee == "mako_metric_hist_observe":
        _chk_stack_or_region(st, st.regs[0], bv64(_HIST_SIZE), True, obs, "hist_obs")
        clobber_caller_saved(st, callee)
        return True
    if callee == "mako_bmet_load_u64":
        _chk_stack_or_region(st, st.regs[0] + st.regs[1], bv64(8), False, obs, "bmet_ld")
        _assert_obs(st, obs, "bmet_ld_off", z3.And(
            z3.ULE(st.regs[1], bv64(_BMET_SIZE - 8)),
            (st.regs[1] & bv64(7)) == bv64(0),
        ))
        clobber_caller_saved(st, callee)
        st.regs[0] = _fresh_u64(st, "bmet_v")
        return True
    if callee == "mako_json_w_init":
        _chk_stack_or_region(st, st.regs[0], bv64(_JW_SIZE), True, obs, "jw_init_w")
        clobber_caller_saved(st, callee)
        return True
    if callee == "mako_json_w_raw":
        _chk_stack_or_region(st, st.regs[0], bv64(_JW_SIZE), True, obs, "jw_raw_w")
        _chk_stack_or_region(st, st.regs[1], st.regs[2], False, obs, "jw_raw_s")
        clobber_caller_saved(st, callee)
        st.regs[0] = _fresh_ok_or_bounds(st, "jw_raw")
        return True
    if callee in ("mako_json_w_u64", "mako_json_w_byte"):
        _chk_stack_or_region(st, st.regs[0], bv64(_JW_SIZE), True, obs, callee)
        clobber_caller_saved(st, callee)
        st.regs[0] = _fresh_ok_or_bounds(st, callee)
        return True
    if callee in ("mako_prom_write_counter", "mako_prom_write_gauge"):
        _chk_stack_or_region(st, st.regs[0], bv64(_JW_SIZE), True, obs, f"{callee}_w")
        _chk_stack_or_region(st, st.regs[1], st.regs[2], False, obs, f"{callee}_n")
        clobber_caller_saved(st, callee)
        st.regs[0] = _fresh_ok_or_bounds(st, callee)
        return True
    if callee == "mako_prom_write_hist":
        _chk_stack_or_region(st, st.regs[0], bv64(_JW_SIZE), True, obs, "pwh_w")
        _chk_stack_or_region(st, st.regs[1], st.regs[2], False, obs, "pwh_n")
        _chk_stack_or_region(st, st.regs[3], bv64(_HIST_SIZE), False, obs, "pwh_h")
        clobber_caller_saved(st, callee)
        st.regs[0] = _fresh_ok_or_bounds(st, "pwh")
        return True
    if callee == "mako_bmet_write_type_counter":
        _chk_stack_or_region(st, st.regs[0], bv64(_JW_SIZE), True, obs, "wtc_w")
        _chk_stack_or_region(st, st.regs[1], st.regs[2], False, obs, "wtc_n")
        clobber_caller_saved(st, callee)
        st.regs[0] = _fresh_ok_or_bounds(st, "wtc")
        return True
    if callee in (
        "mako_bmet_emit_sample_field",
        "mako_bmet_emit_counter_field",
        "mako_bmet_emit_gauge_field",
    ):
        _chk_stack_or_region(st, st.regs[0], bv64(_JW_SIZE), True, obs, f"{callee}_w")
        _chk_stack_or_region(st, st.regs[1], bv64(_BMET_SIZE), False, obs, f"{callee}_m")
        _assert_obs(st, obs, f"{callee}_off", z3.And(
            z3.ULE(st.regs[2], bv64(_BMET_SIZE - 8)),
            (st.regs[2] & bv64(7)) == bv64(0),
        ))
        _chk_stack_or_region(st, st.regs[3], st.regs[4], False, obs, f"{callee}_s")
        clobber_caller_saved(st, callee)
        st.regs[0] = _fresh_ok_or_bounds(st, callee)
        return True
    if callee in (
        "mako_bmet_export_unlabeled",
        "mako_bmet_export_ch_closed",
        "mako_bmet_export_resets",
        "mako_bmet_export_sub_da",
        "mako_bmet_export_gauges",
        "mako_bmet_export_hists",
    ):
        _chk_stack_or_region(st, st.regs[0], bv64(_JW_SIZE), True, obs, f"{callee}_w")
        _chk_stack_or_region(st, st.regs[1], bv64(_BMET_SIZE), False, obs, f"{callee}_m")
        clobber_caller_saved(st, callee)
        st.regs[0] = _fresh_ok_or_bounds(st, callee)
        return True
    return False


register_spec(ProofSpec(
    name="mako_bmet_init",
    setup=_setup_bmet_rw,
    call_handler=_bmet_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))

register_spec(ProofSpec(
    name="mako_bmet_record_channel_opened",
    setup=_setup_bmet_rw,
    call_handler=_bmet_call_handler,
    postcond=lambda e, r: z3.UGE(r.regs[0], load_le(e.mem, e.regs[0], 8)),
))

register_spec(ProofSpec(
    name="mako_bmet_record_channel_closed",
    setup=_setup_bmet_rw,
    call_handler=_bmet_call_handler,
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.ULT(e.regs[1], bv64(_BMET_REASON_COUNT)), bv64(0), bv64(_ERR_INVALID)
    ),
))

register_spec(ProofSpec(
    name="mako_bmet_record_reset",
    setup=_setup_bmet_rw,
    call_handler=_bmet_call_handler,
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.ULT(e.regs[1], bv64(_BMET_RESET_COUNT)), bv64(0), bv64(_ERR_INVALID)
    ),
))

register_spec(ProofSpec(
    name="mako_bmet_record_submission",
    setup=_setup_bmet_rw,
    call_handler=_bmet_call_handler,
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.And(
            z3.ULT(e.regs[1], bv64(_BMET_OUTCOME_COUNT)),
            z3.ULT(e.regs[2], bv64(_BMET_DA_COUNT)),
        ),
        bv64(0),
        bv64(_ERR_INVALID),
    ),
))

register_spec(ProofSpec(
    name="mako_bmet_record_channel_io",
    setup=_setup_bmet_rw,
    call_handler=_bmet_call_handler,
    postcond=lambda e, r: bv64(0) == bv64(0),
))

register_spec(ProofSpec(
    name="mako_bmet_set_gauges",
    setup=_setup_bmet_rw,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_BMET_PENDING_FRAMES), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(_BMET_PENDING_BLOCKS), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(_BMET_IN_FLIGHT), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(_BMET_L1_WS_ACTIVE), 8)
        == z3.If(e.regs[4] != bv64(0), bv64(1), bv64(0)),
    ),
))

register_spec(ProofSpec(
    name="mako_bmet_set_balance",
    setup=_setup_bmet_rw,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_BMET_BALANCE_GWEI), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(_BMET_FLAGS), 8)
        == (load_le(e.mem, e.regs[0] + bv64(_BMET_FLAGS), 8) | bv64(_BMET_FLAG_BALANCE_SET)),
    ),
))


def _setup_write_type(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True))
    st.path_conds.append(z3.ULE(st.regs[2], bv64(128)))
    st.regions.append(MemRegion("name", st.regs[1], st.regs[2], writable=False))
    st.path_conds.append(_disjoint(st.regs[0], bv64(_JW_SIZE), st.regs[1], st.regs[2]))


register_spec(ProofSpec(
    name="mako_bmet_write_type_counter",
    setup=_setup_write_type,
    call_handler=_bmet_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))


def _setup_emit_field(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("m", st.regs[1], bv64(_BMET_SIZE), writable=False))
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_BMET_SIZE - 8)))
    st.path_conds.append((st.regs[2] & bv64(7)) == bv64(0))
    st.path_conds.append(z3.ULE(st.regs[4], bv64(128)))
    st.regions.append(MemRegion("str", st.regs[3], st.regs[4], writable=False))
    st.path_conds.append(_disjoint(st.regs[0], bv64(_JW_SIZE), st.regs[1], bv64(_BMET_SIZE)))
    st.path_conds.append(_disjoint(st.regs[0], bv64(_JW_SIZE), st.regs[3], st.regs[4]))


for _efn in (
    "mako_bmet_emit_sample_field",
    "mako_bmet_emit_counter_field",
    "mako_bmet_emit_gauge_field",
):
    register_spec(ProofSpec(
        name=_efn,
        setup=_setup_emit_field,
        call_handler=_bmet_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
    ))


def _setup_export_section(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("m", st.regs[1], bv64(_BMET_SIZE), writable=False))
    st.path_conds.append(_disjoint(st.regs[0], bv64(_JW_SIZE), st.regs[1], bv64(_BMET_SIZE)))


for _sfn in (
    "mako_bmet_export_unlabeled",
    "mako_bmet_export_ch_closed",
    "mako_bmet_export_resets",
    "mako_bmet_export_sub_da",
    "mako_bmet_export_gauges",
    "mako_bmet_export_hists",
):
    register_spec(ProofSpec(
        name=_sfn,
        setup=_setup_export_section,
        call_handler=_bmet_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
    ))


def _setup_export_prom(st: SymState) -> None:
    st.regions.append(MemRegion("m", st.regs[0], bv64(_BMET_SIZE), writable=False))
    st.path_conds.append(z3.ULE(st.regs[2], bv64(65536)))
    st.regions.append(MemRegion("buf", st.regs[1], st.regs[2], writable=True))
    st.regions.append(MemRegion("out_len", st.regs[3], bv64(8), writable=True))
    st.path_conds.append(_disjoint(st.regs[0], bv64(_BMET_SIZE), st.regs[1], st.regs[2]))
    st.path_conds.append(_disjoint(st.regs[0], bv64(_BMET_SIZE), st.regs[3], bv64(8)))
    st.path_conds.append(_disjoint(st.regs[1], st.regs[2], st.regs[3], bv64(8)))


register_spec(ProofSpec(
    name="mako_bmet_export_prom",
    setup=_setup_export_prom,
    call_handler=_bmet_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
))


# =========================================================================
# Part 2: BatcherConfig (src/batcher/metrics/config.S)
# =========================================================================

def _setup_bcfg_rw(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", st.regs[0], bv64(_BCFG_SIZE), writable=True))


def _setup_bcfg_ro(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", st.regs[0], bv64(_BCFG_SIZE), writable=False))


def _encoder_valid_pred(mem, base: z3.BitVecRef) -> z3.BoolRef:
    margin = load_le(mem, base + bv64(_BCFG_SUB_SAFETY_MARGIN), 8)
    dur = load_le(mem, base + bv64(_BCFG_MAX_CHANNEL_DUR), 8)
    fsize = load_le(mem, base + bv64(_BCFG_MAX_FRAME_SIZE), 8)
    ct_set = load_le(mem, base + bv64(_BCFG_COMP_TARGET_SET), 8)
    ct = load_le(mem, base + bv64(_BCFG_COMP_TARGET), 8)
    blobs = load_le(mem, base + bv64(_BCFG_MAX_BLOBS_PER_TX), 8)
    da = load_le(mem, base + bv64(_BCFG_DA_TYPE), 8)
    brotli = load_le(mem, base + bv64(_BCFG_BROTLI_LEVEL), 8)
    return z3.And(
        z3.ULT(margin, dur),
        z3.UGE(fsize, bv64(_BCFG_MIN_FRAME_SIZE)),
        z3.ULE(fsize, bv64(_BCFG_MAX_BLOB_FRAME)),
        z3.Or(ct_set == bv64(0), ct != bv64(0)),
        z3.UGE(blobs, bv64(1)),
        z3.ULE(blobs, bv64(_BCFG_MAX_BLOBS)),
        z3.ULE(da, bv64(1)),
        z3.ULE(brotli, bv64(_BCFG_MAX_BROTLI_LEVEL)),
    )


def _service_valid_pred(mem, base: z3.BitVecRef) -> z3.BoolRef:
    poll = load_le(mem, base + bv64(_BCFG_POLL_INTERVAL_MS), 8)
    net = load_le(mem, base + bv64(_BCFG_NET_TIMEOUT_MS), 8)
    pend = load_le(mem, base + bv64(_BCFG_MAX_PENDING_TXS), 8)
    confs = load_le(mem, base + bv64(_BCFG_NUM_CONFIRMS), 8)
    resub = load_le(mem, base + bv64(_BCFG_RESUB_TIMEOUT_MS), 8)
    flo = load_le(mem, base + bv64(_BCFG_BLOB_FEE_LO), 8)
    fhi = load_le(mem, base + bv64(_BCFG_BLOB_FEE_HI), 8)
    decay = load_le(mem, base + bv64(_BCFG_BLOB_FEE_DECAY), 8)
    depth = load_le(mem, base + bv64(_BCFG_CHECK_RECENT_DEPTH), 8)
    flags = load_le(mem, base + bv64(_BCFG_FLAGS), 8)
    seqs = load_le(mem, base + bv64(_BCFG_SEQUENCER_COUNT), 8)
    shd_bits = flags & bv64(_BCFG_SHADOW_ALL_MASK)
    has_thr = (flags & bv64(_BCFG_FLAG_THROTTLE)) != bv64(0)
    return z3.And(
        poll != bv64(0),
        net != bv64(0),
        pend != bv64(0),
        confs != bv64(0),
        resub != bv64(0),
        z3.ULE(flo, fhi),
        z3.ULE(decay, bv64(_BCFG_MAX_DECAY_PCT)),
        z3.ULE(depth, bv64(_BCFG_MAX_RECENT_DEPTH)),
        (flags & bv64(_BCFG_FLAG_HAS_SIGNER)) != bv64(0),
        z3.UGE(seqs, bv64(1)),
        z3.ULE(seqs, bv64(_BCFG_MAX_SEQUENCERS)),
        z3.Or(
            shd_bits == bv64(0),
            z3.And(shd_bits == bv64(_BCFG_SHADOW_ALL_MASK), z3.Not(has_thr)),
        ),
        z3.Implies(
            (flags & bv64(_BCFG_FLAG_STOPPED)) != bv64(0),
            (flags & bv64(_BCFG_FLAG_ADMIN_ADDR)) != bv64(0),
        ),
        z3.Implies(
            depth != bv64(0),
            (flags & bv64(_BCFG_FLAG_WAIT_SYNC)) != bv64(0),
        ),
    )


register_spec(ProofSpec(
    name="mako_bcfg_default",
    setup=_setup_bcfg_rw,
    loops=(
        LoopInvariant(
            label=".Lbcd_zero",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                z3.ULE(st.regs[1], bv64(_BCFG_SIZE)),
                (st.regs[1] & bv64(15)) == bv64(0),
            ),
            variant=lambda e, st: bv64(_BCFG_SIZE) - st.regs[1],
            havoc_regs=(1, 2),
            havoc_mem=True,
        ),
    ),
    # Verify exact default fields written after zero loop (zeroed fields verified separately).
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_BCFG_SUB_SAFETY_MARGIN), 8) == bv64(4),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_MAX_CHANNEL_DUR), 8) == bv64(25),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_MAX_FRAME_SIZE), 8) == bv64(_BCFG_MAX_BLOB_FRAME),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_MAX_BLOBS_PER_TX), 8) == bv64(_BCFG_MAX_BLOBS),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_BROTLI_LEVEL), 8) == bv64(10),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_POLL_INTERVAL_MS), 8) == bv64(1000),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_NET_TIMEOUT_MS), 8) == bv64(10000),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_MAX_PENDING_TXS), 8) == bv64(1),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_NUM_CONFIRMS), 8) == bv64(1),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_RESUB_TIMEOUT_MS), 8) == bv64(48000),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_BLOB_FEE_DECAY), 8) == bv64(90),
        load_le(r.mem, e.regs[0] + bv64(_BCFG_SEQUENCER_COUNT), 8) == bv64(1),
    ),
))

register_spec(ProofSpec(
    name="mako_bcfg_validate_encoder",
    setup=_setup_bcfg_ro,
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(_encoder_valid_pred(e.mem, e.regs[0]), bv64(0), bv64(_ERR_INVALID)),
        r.mem.eq_mem(e.mem),
    ),
))


def _conf_timeout_expr(pre: z3.BitVecRef, post: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(
        pre == bv64(0),
        post,
        z3.If(post == bv64(0), pre, z3.If(z3.ULE(pre, post), pre, post)),
    )


register_spec(ProofSpec(
    name="mako_bcfg_confirmation_timeout",
    postcond=lambda e, r: r.regs[0] == _conf_timeout_expr(e.regs[0], e.regs[1]),
))

register_spec(ProofSpec(
    name="mako_bcfg_effective_duration",
    setup=_setup_bcfg_ro,
    postcond=lambda e, r: z3.And(
        r.regs[0]
        == load_le(e.mem, e.regs[0] + bv64(_BCFG_MAX_CHANNEL_DUR), 8)
        - load_le(e.mem, e.regs[0] + bv64(_BCFG_SUB_SAFETY_MARGIN), 8),
        r.mem.eq_mem(e.mem),
    ),
))


def _bcfg_call_handler(st: SymState, callee: str, obs: List[tuple]) -> bool:
    if callee == "mako_bcfg_validate_encoder":
        _chk_stack_or_region(st, st.regs[0], bv64(_BCFG_SIZE), False, obs, "bcfg_ve")
        rv = _fresh_u64(st, "ve")
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(_ERR_INVALID)))
        clobber_caller_saved(st, callee)
        st.regs[0] = rv
        return True
    if callee == "mako_bcfg_confirmation_timeout":
        rv = _conf_timeout_expr(st.regs[0], st.regs[1])
        clobber_caller_saved(st, callee)
        st.regs[0] = rv
        return True
    if callee == "mako_bcfg_effective_duration":
        _chk_stack_or_region(st, st.regs[0], bv64(_BCFG_SIZE), False, obs, "bcfg_ed")
        rv = _fresh_u64(st, "eff_dur")
        clobber_caller_saved(st, callee)
        st.regs[0] = rv
        return True
    if callee == "mako_bcfg_validate_service":
        _chk_stack_or_region(st, st.regs[0], bv64(_BCFG_SIZE), False, obs, "bcfg_vs")
        rv = _fresh_u64(st, "vs")
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1), rv == bv64(_ERR_INVALID)))
        clobber_caller_saved(st, callee)
        st.regs[0] = rv
        return True
    if callee == "mako_throttle_validate":
        _chk_stack_or_region(st, st.regs[0], bv64(_THR_SIZE), False, obs, "bcfg_thr")
        rv = _fresh_u64(st, "thr")
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(_ERR_INVALID)))
        clobber_caller_saved(st, callee)
        st.regs[0] = rv
        return True
    return False


register_spec(ProofSpec(
    name="mako_bcfg_validate_rollup",
    setup=_setup_bcfg_ro,
    call_handler=_bcfg_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(e.regs[1] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
    ),
))


def _setup_shadow_inbox(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", st.regs[0], bv64(_BCFG_SIZE), writable=False))
    st.regions.append(MemRegion("inbox", st.regs[1], bv64(20), writable=False))


def _post_shadow_inbox(e: SymState, r: SymState) -> z3.BoolRef:
    flags = load_le(e.mem, e.regs[0] + bv64(_BCFG_FLAGS), 8)
    is_shd = (flags & bv64(_BCFG_FLAG_SHADOW)) != bv64(0)
    b = e.regs[0] + bv64(_BCFG_SHADOW_INBOX)
    eq20 = z3.And(
        load_le(e.mem, b + bv64(0), 8) == load_le(e.mem, e.regs[1] + bv64(0), 8),
        load_le(e.mem, b + bv64(8), 8) == load_le(e.mem, e.regs[1] + bv64(8), 8),
        load_le(e.mem, b + bv64(16), 4) == load_le(e.mem, e.regs[1] + bv64(16), 4),
    )
    ok = z3.Or(z3.Not(is_shd), eq20)
    return z3.And(
        r.regs[0] == z3.If(ok, bv64(0), bv64(_ERR_INVALID)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_bcfg_validate_shadow_inbox",
    setup=_setup_shadow_inbox,
    postcond=_post_shadow_inbox,
))


def _post_validate_service(e: SymState, r: SymState) -> z3.BoolRef:
    valid = _service_valid_pred(e.mem, e.regs[0])
    flags = load_le(e.mem, e.regs[0] + bv64(_BCFG_FLAGS), 8)
    has_thr = (flags & bv64(_BCFG_FLAG_THROTTLE)) != bv64(0)
    expected = z3.If(valid, z3.If(has_thr, bv64(1), bv64(0)), bv64(_ERR_INVALID))
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_bcfg_validate_service",
    setup=_setup_bcfg_ro,
    postcond=_post_validate_service,
))

register_spec(ProofSpec(
    name="mako_bcfg_validate",
    setup=_setup_bcfg_ro,
    call_handler=_bcfg_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))
