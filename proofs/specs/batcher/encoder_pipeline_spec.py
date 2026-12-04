"""Formal Z3 machine-code specifications for src/batcher/encoder/pipeline.S (38 functions)."""
from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_FULL = (1 << 64) - 14

BPIPE_STEP_IDLE = 0
BPIPE_STEP_BLOCK_ENCODED = 1
BPIPE_STEP_CHANNEL_CLOSED = 2

BPIPE_RECON_CONSISTENT = 0
BPIPE_RECON_SAFE_MISMATCH = 1
BPIPE_RECON_STALLED_CHANNEL = 2

BPIPE_DA_CALLDATA = 1
BPIPE_DA_BLOB = 2

BPIPE_MAX_BLOCKS = 64
BPIPE_MAX_CHANNELS = 8
BPIPE_HDR_SIZE = 256
BPIPE_CHANNELS = 256
BPIPE_BLOCKS = 896
BPIPE_SIZE = 7040
BPIPC_SIZE = 80
BPIPB_SIZE = 96
BPIPCFG_SIZE = 80

BPIPE_LEDGER_PTR = 56
BPIPE_SHADOW_PTR = 64
BPIPE_METRICS_PTR = 72
BPIPCFG_LEDGER_PTR = 56
BPIPCFG_SHADOW_PTR = 64
BPIPCFG_METRICS_PTR = 72

BLEA_CAP = 32
BLEA_MAX_LEASE = 6
BLEA_ENTRIES = 48
BLEE_SIZE = 48
BLEA_SIZE = 1584
BSHD_SIZE = 64
BMET_SIZE = 1024

_PIPE = z3.BitVecVal(0x100000, 64)
_CFG = z3.BitVecVal(0x110000, 64)
_LEDGER = z3.BitVecVal(0x120000, 64)
_SHADOW = z3.BitVecVal(0x130000, 64)
_MET = z3.BitVecVal(0x140000, 64)
_BLK = z3.BitVecVal(0x150000, 64)
_HASH_A = z3.BitVecVal(0x160000, 64)
_HASH_B = z3.BitVecVal(0x170000, 64)
_OUT_IDS = z3.BitVecVal(0x180000, 64)
_OUT_SUB = z3.BitVecVal(0x190000, 64)

_FRESH = 0


def bv64(v: int) -> z3.BitVecRef:
    return z3.BitVecVal(v & ((1 << 64) - 1), 64)


def _fresh(tag: str) -> z3.BitVecRef:
    global _FRESH
    _FRESH += 1
    return z3.BitVec(f"bpipe_{tag}_{_FRESH}", 64)


def _in_reg(reg: MemRegion, ptr: z3.BitVecRef, sz: int) -> z3.BoolRef:
    end = ptr + bv64(sz)
    reg_end = reg.base + bv64(reg.length)
    return z3.And(z3.UGE(end, ptr), z3.UGE(ptr, reg.base), z3.ULE(end, reg_end))


def _chk(st: SymState, ptr: z3.BitVecRef, sz: int, writable: bool, obs: list, tag: str) -> None:
    ok_cases = [
        _in_reg(r, ptr, sz) for r in st.regions if (not writable or r.writable)
    ]
    cond = z3.Or(*ok_cases) if ok_cases else z3.BoolVal(False)
    obs.append((tag, z3.Implies(z3.And(*st.path_conds), cond)))


def _std_regions(st: SymState) -> None:
    specs = [
        ("pipe", 0x100000, BPIPE_SIZE, True),
        ("cfg", 0x110000, BPIPCFG_SIZE, False),
        ("ledger", 0x120000, BLEA_SIZE, True),
        ("shadow", 0x130000, BSHD_SIZE, True),
        ("met", 0x140000, BMET_SIZE, True),
        ("blk", 0x150000, BPIPB_SIZE, False),
        ("hash_a", 0x160000, 32, True),
        ("hash_b", 0x170000, 32, False),
        ("out_ids", 0x180000, 48, True),
        ("out_sub", 0x190000, 8, True),
    ]
    for name, addr, length, writable in specs:
        st.regions.append(MemRegion(name=name, base=bv64(addr), length=length, writable=writable))


def _frame_eqs(init: SymState, st: SymState, frame_sz: int, saved: tuple[int, ...]) -> list:
    eqs = [
        st.sp == init.sp - bv64(frame_sz),
        st.regs[29] == st.sp,
        st.mem.load(st.sp, 8) == init.regs[29],
        st.mem.load(st.sp + bv64(8), 8) == init.regs[30],
    ]
    for k, reg in enumerate(saved):
        eqs.append(st.mem.load(st.sp + bv64(16 + 8 * k), 8) == init.regs[reg])
    return eqs


def _make_call_handler(metrics_nullable: bool = True):
    def _handler(st: SymState, callee: str, obs: list) -> bool:
        a0, a1, a2, a3, a4 = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]

        if callee == "mako_channel_load_u64":
            _chk(st, a0 + a1, 8, False, obs, "load_u64")
            clobber_caller_saved(st, "load_u64")
            # Return canonical pointers when loading pointer slots from pipe or cfg.
            is_pipe_or_cfg = z3.Or(a0 == _PIPE, a0 == _CFG)
            is_ledger_slot = z3.And(is_pipe_or_cfg, a1 == bv64(BPIPE_LEDGER_PTR))
            is_shadow_slot = z3.And(is_pipe_or_cfg, a1 == bv64(BPIPE_SHADOW_PTR))
            is_met_slot = z3.And(is_pipe_or_cfg, a1 == bv64(BPIPE_METRICS_PTR))
            val = _fresh("ld")
            met_val = z3.If(_fresh("mflag") == bv64(0), bv64(0), _MET) if metrics_nullable else _MET
            st.regs[0] = z3.If(
                is_ledger_slot,
                z3.If(_fresh("lflag") == bv64(0), bv64(0), _LEDGER) if a0 == _CFG else _LEDGER,
                z3.If(
                    is_shadow_slot,
                    z3.If(_fresh("sflag") == bv64(0), bv64(0), _SHADOW) if a0 == _CFG else _SHADOW,
                    z3.If(is_met_slot, met_val, val),
                ),
            )
            return True

        if callee == "mako_channel_store_u64":
            _chk(st, a0 + a1, 8, True, obs, "store_u64")
            clobber_caller_saved(st, "store_u64")
            return True

        if callee == "mako_bpipe_zero_hdr":
            _chk(st, a0, BPIPE_HDR_SIZE, True, obs, "zero_hdr")
            clobber_caller_saved(st, "zero_hdr")
            return True

        if callee == "mako_bpipe_eq32":
            _chk(st, a0, 32, False, obs, "eq32_a")
            _chk(st, a1, 32, False, obs, "eq32_b")
            clobber_caller_saved(st, "eq32")
            r = _fresh("eq32")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_copy32":
            _chk(st, a0, 32, True, obs, "copy32_dst")
            _chk(st, a1, 32, False, obs, "copy32_src")
            clobber_caller_saved(st, "copy32")
            return True

        if callee == "mako_bpipe_copy96":
            _chk(st, a0, 96, True, obs, "copy96_dst")
            _chk(st, a1, 96, False, obs, "copy96_src")
            clobber_caller_saved(st, "copy96")
            return True

        if callee == "mako_bpipe_block_ptr":
            _chk(st, a0, BPIPE_SIZE, False, obs, "blk_ptr")
            idx = _fresh("bidx") & bv64(63)
            clobber_caller_saved(st, "blk_ptr")
            st.regs[0] = a0 + bv64(BPIPE_BLOCKS) + idx * bv64(BPIPB_SIZE)
            return True

        if callee == "mako_bpipe_chan_ptr":
            _chk(st, a0, BPIPE_SIZE, False, obs, "chan_ptr")
            idx = a1 & bv64(7)
            clobber_caller_saved(st, "chan_ptr")
            st.regs[0] = a0 + bv64(BPIPE_CHANNELS) + idx * bv64(BPIPC_SIZE)
            return True

        if callee == "mako_bpipe_effective_da_type":
            _chk(st, a0, BPIPE_HDR_SIZE, False, obs, "eff_da")
            clobber_caller_saved(st, "eff_da")
            r = _fresh("da")
            st.path_conds.append(z3.ULE(r, bv64(2)))
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_ceil_frames":
            clobber_caller_saved(st, "ceil_f")
            r = _fresh("cf")
            st.path_conds.append(z3.UGE(r, bv64(1)))
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_validate_cfg":
            _chk(st, a0, BPIPCFG_SIZE, False, obs, "val_cfg")
            clobber_caller_saved(st, "val_cfg")
            r = _fresh("vcfg")
            st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_INVALID)))
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_emit_artifacts":
            _chk(st, a0, BPIPE_SIZE, True, obs, "emit_art")
            clobber_caller_saved(st, "emit_art")
            r = _fresh("emit")
            st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_FULL)))
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_close_chan":
            _chk(st, a0, BPIPE_SIZE, True, obs, "close_ch")
            clobber_caller_saved(st, "close_ch")
            r = _fresh("close")
            st.path_conds.append(z3.Or(r == bv64(MAKO_OK), r == bv64(MAKO_ERR_FULL)))
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_open_chan":
            _chk(st, a0, BPIPE_SIZE, True, obs, "open_ch")
            clobber_caller_saved(st, "open_ch")
            r = _fresh("open")
            st.path_conds.append(
                z3.Or(z3.ULT(r, bv64(BPIPE_MAX_CHANNELS)), r == bv64(MAKO_ERR_FULL))
            )
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_ensure_open_chan":
            _chk(st, a0, BPIPE_SIZE, True, obs, "ens_open")
            clobber_caller_saved(st, "ens_open")
            r = _fresh("eopen")
            st.path_conds.append(
                z3.Or(z3.ULT(r, bv64(BPIPE_MAX_CHANNELS)), r == bv64(MAKO_ERR_FULL))
            )
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_check_timeout":
            _chk(st, a0, BPIPE_SIZE, True, obs, "chk_to")
            clobber_caller_saved(st, "chk_to")
            r = _fresh("cto")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1), r == bv64(MAKO_ERR_FULL)))
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_step_accept":
            _chk(st, a0, BPIPE_SIZE, True, obs, "step_acc_p")
            _chk(st, a2, BPIPC_SIZE, True, obs, "step_acc_ch")
            clobber_caller_saved(st, "step_acc")
            r = _fresh("sacc")
            st.path_conds.append(
                z3.Or(
                    r == bv64(BPIPE_STEP_BLOCK_ENCODED),
                    r == bv64(BPIPE_STEP_CHANNEL_CLOSED),
                    r == bv64(MAKO_ERR_FULL),
                )
            )
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_step_reject":
            _chk(st, a0, BPIPE_SIZE, True, obs, "step_rej_p")
            _chk(st, a2, BPIPC_SIZE, True, obs, "step_rej_ch")
            clobber_caller_saved(st, "step_rej")
            r = _fresh("srej")
            st.path_conds.append(
                z3.Or(
                    r == bv64(BPIPE_STEP_CHANNEL_CLOSED),
                    r == bv64(MAKO_ERR_BOUNDS),
                    r == bv64(MAKO_ERR_FULL),
                )
            )
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_ledger_has_sub_chan":
            _chk(st, a0, BLEA_SIZE, False, obs, "has_sub")
            clobber_caller_saved(st, "has_sub")
            r = _fresh("hsub")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_chans_share_sub":
            _chk(st, a0, BLEA_SIZE, False, obs, "share_sub")
            clobber_caller_saved(st, "share_sub")
            r = _fresh("ssub")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_confirm_chan":
            _chk(st, a0, BPIPE_SIZE, True, obs, "conf_ch_p")
            _chk(st, a1, BLEA_SIZE, False, obs, "conf_ch_l")
            _chk(st, a2, BPIPC_SIZE, True, obs, "conf_ch_c")
            clobber_caller_saved(st, "conf_ch")
            return True

        if callee == "mako_bpipe_find_replay_idx":
            _chk(st, a0, BPIPE_SIZE, False, obs, "find_rep")
            clobber_caller_saved(st, "find_rep")
            r = _fresh("ridx")
            st.path_conds.append(z3.ULE(r, a1))
            st.regs[0] = r
            return True

        if callee == "mako_bpipe_invalidate_from":
            _chk(st, a0, BPIPE_SIZE, True, obs, "inv_from")
            clobber_caller_saved(st, "inv_from")
            st.regs[0] = bv64(MAKO_OK)
            return True

        if callee == "mako_bpipe_shift_chans":
            _chk(st, a0, BPIPE_SIZE, True, obs, "shift_ch")
            clobber_caller_saved(st, "shift_ch")
            return True

        if callee == "mako_bpipe_rebase_chans":
            _chk(st, a0, BPIPE_SIZE, True, obs, "rebase_ch")
            clobber_caller_saved(st, "rebase_ch")
            return True

        if callee == "mako_bpipe_prune_chans":
            _chk(st, a0, BPIPE_SIZE, True, obs, "prune_ch")
            clobber_caller_saved(st, "prune_ch")
            return True

        if callee == "mako_bpipe_drain_blocks":
            _chk(st, a0, BPIPE_SIZE, True, obs, "drain_blk_p")
            _chk(st, a3, 32, False, obs, "drain_blk_h")
            clobber_caller_saved(st, "drain_blk")
            return True

        if callee == "mako_bpipe_prune_safe":
            _chk(st, a0, BPIPE_SIZE, True, obs, "prune_sf_p")
            _chk(st, a2, 32, False, obs, "prune_sf_h")
            clobber_caller_saved(st, "prune_sf")
            r = _fresh("psf")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
            return True

        # External verified batcher sub-components (lease_shadow & metrics)
        if callee == "mako_blease_init":
            _chk(st, a0, BLEA_SIZE, True, obs, "blea_init")
            clobber_caller_saved(st, "blea_init")
            st.regs[0] = bv64(MAKO_OK)
            return True

        if callee == "mako_blease_clear":
            _chk(st, a0, BLEA_SIZE, True, obs, "blea_clr")
            clobber_caller_saved(st, "blea_clr")
            return True

        if callee == "mako_blease_push":
            _chk(st, a0, BLEA_SIZE, True, obs, "blea_push")
            clobber_caller_saved(st, "blea_push")
            r = _fresh("bpush")
            st.path_conds.append(z3.Or(r >= bv64(0), r == bv64(MAKO_ERR_FULL)))
            st.regs[0] = r
            return True

        if callee == "mako_blease_lease":
            _chk(st, a0, BLEA_SIZE, True, obs, "blea_ls_l")
            _chk(st, a2, 48, True, obs, "blea_ls_ids")
            _chk(st, a3, 8, True, obs, "blea_ls_sub")
            clobber_caller_saved(st, "blea_ls")
            r = _fresh("bls")
            st.path_conds.append(z3.ULE(r, bv64(BLEA_MAX_LEASE)))
            st.regs[0] = r
            return True

        if callee == "mako_blease_confirm_sub":
            _chk(st, a0, BLEA_SIZE, True, obs, "blea_conf")
            clobber_caller_saved(st, "blea_conf")
            r = _fresh("bconf")
            st.path_conds.append(z3.ULE(r, bv64(BLEA_CAP)))
            st.regs[0] = r
            return True

        if callee == "mako_blease_requeue_sub":
            _chk(st, a0, BLEA_SIZE, True, obs, "blea_req")
            clobber_caller_saved(st, "blea_req")
            st.regs[0] = _fresh("breq")
            return True

        if callee == "mako_blease_all_confirmed_for":
            _chk(st, a0, BLEA_SIZE, False, obs, "blea_allc")
            clobber_caller_saved(st, "blea_allc")
            r = _fresh("ballc")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
            return True

        if callee == "mako_blease_prune_channel":
            _chk(st, a0, BLEA_SIZE, True, obs, "blea_prn")
            clobber_caller_saved(st, "blea_prn")
            st.regs[0] = _fresh("bprn")
            return True

        if callee == "mako_bshd_init":
            _chk(st, a0, BSHD_SIZE, True, obs, "bshd_init")
            clobber_caller_saved(st, "bshd_init")
            st.regs[0] = bv64(MAKO_OK)
            return True

        if callee == "mako_bshd_add_block":
            _chk(st, a0, BSHD_SIZE, True, obs, "bshd_add")
            clobber_caller_saved(st, "bshd_add")
            st.regs[0] = _fresh("bsadd")
            return True

        if callee == "mako_bshd_should_close":
            _chk(st, a0, BSHD_SIZE, False, obs, "bshd_sc")
            clobber_caller_saved(st, "bshd_sc")
            r = _fresh("bssc")
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
            return True

        if callee == "mako_bshd_record_actual":
            _chk(st, a0, BSHD_SIZE, True, obs, "bshd_rec")
            clobber_caller_saved(st, "bshd_rec")
            st.regs[0] = _fresh("bsrec")
            return True

        if callee in (
            "mako_bmet_record_channel_opened",
            "mako_bmet_record_channel_closed",
            "mako_bmet_record_channel_io",
        ):
            _chk(st, a0, BMET_SIZE, True, obs, callee)
            clobber_caller_saved(st, callee)
            st.regs[0] = bv64(MAKO_OK)
            return True

        return False

    return _handler


_CALL = _make_call_handler()


# ========================================================================= #
# 1..12: Leaf helpers                                                       #
# ========================================================================= #

register_spec(ProofSpec(
    name="mako_bpipe_zero_hdr",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Lbzh_lp",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _PIPE,
                z3.ULE(st.regs[1], bv64(BPIPE_HDR_SIZE)),
                (st.regs[1] & bv64(15)) == bv64(0),
            ),
            variant=lambda init, st: bv64(BPIPE_HDR_SIZE) - st.regs[1],
            havoc_regs=(1, 2),
            havoc_mem=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bpipe_eq32",
    setup=_std_regions,
    precond=lambda st: z3.And(st.regs[0] == _HASH_A, st.regs[1] == _HASH_B),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bpipe_copy32",
    setup=_std_regions,
    precond=lambda st: z3.And(st.regs[0] == _HASH_A, st.regs[1] == _HASH_B),
    postcond=lambda init, ret: z3.And(
        ret.mem.load(_HASH_A, 8) == init.mem.load(_HASH_B, 8),
        ret.mem.load(_HASH_A + bv64(24), 8) == init.mem.load(_HASH_B + bv64(24), 8),
    ),
))

register_spec(ProofSpec(
    name="mako_bpipe_copy96",
    setup=_std_regions,
    precond=lambda st: z3.And(st.regs[0] == _PIPE + bv64(BPIPE_BLOCKS), st.regs[1] == _BLK),
    postcond=lambda init, ret: z3.And(
        ret.mem.load(_PIPE + bv64(BPIPE_BLOCKS), 8) == init.mem.load(_BLK, 8),
        ret.mem.load(_PIPE + bv64(BPIPE_BLOCKS + 88), 8) == init.mem.load(_BLK + bv64(88), 8),
    ),
))

register_spec(ProofSpec(
    name="mako_bpipe_block_ptr",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.And(
        z3.UGE(ret.regs[0], _PIPE + bv64(BPIPE_BLOCKS)),
        z3.ULE(ret.regs[0] + bv64(BPIPB_SIZE), _PIPE + bv64(BPIPE_SIZE)),
    ),
))

register_spec(ProofSpec(
    name="mako_bpipe_chan_ptr",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: ret.regs[0]
    == _PIPE + bv64(BPIPE_CHANNELS) + (init.regs[1] & bv64(7)) * bv64(BPIPC_SIZE),
))

register_spec(ProofSpec(
    name="mako_bpipe_effective_da_type",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: ret.regs[0]
    == z3.If(
        z3.And(
            init.mem.load(_PIPE + bv64(0), 8) == bv64(BPIPE_DA_CALLDATA),
            init.mem.load(_PIPE + bv64(136), 8) != bv64(0),
        ),
        bv64(BPIPE_DA_BLOB),
        init.mem.load(_PIPE + bv64(0), 8),
    ),
))

register_spec(ProofSpec(
    name="mako_bpipe_set_blob_override",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: ret.mem.load(_PIPE + bv64(136), 8)
    == z3.If(init.regs[1] != bv64(0), bv64(1), bv64(0)),
))

register_spec(ProofSpec(
    name="mako_bpipe_ceil_frames",
    setup=_std_regions,
    precond=lambda st: z3.BoolVal(True),
    postcond=lambda init, ret: z3.UGE(ret.regs[0], bv64(1)),
))

register_spec(ProofSpec(
    name="mako_bpipe_ledger_has_sub_chan",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _LEDGER,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] == bv64(1)),
    loops=(
        LoopInvariant(
            label=".Lblh_lp",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _LEDGER,
                st.regs[1] == init.regs[1],
                st.regs[2] == init.regs[2],
                z3.ULE(st.regs[3], bv64(BLEA_CAP)),
                z3.ULE(st.regs[6], st.regs[3]),
                st.regs[5] == _LEDGER + bv64(BLEA_ENTRIES) + st.regs[6] * bv64(BLEE_SIZE),
            ),
            variant=lambda init, st: st.regs[3] - st.regs[6],
            havoc_regs=(5, 6, 7, 8),
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bpipe_chans_share_sub",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _LEDGER,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] == bv64(1)),
    loops=(
        LoopInvariant(
            label=".Lbcs_outer",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _LEDGER,
                st.regs[1] == init.regs[1],
                st.regs[2] == init.regs[2],
                z3.ULE(st.regs[3], bv64(BLEA_CAP)),
                z3.ULE(st.regs[6], st.regs[3]),
                st.regs[5] == _LEDGER + bv64(BLEA_ENTRIES) + st.regs[6] * bv64(BLEE_SIZE),
            ),
            variant=lambda init, st: st.regs[3] - st.regs[6],
            havoc_regs=(5, 6, 7, 8, 9, 10, 11, 12),
        ),
        LoopInvariant(
            label=".Lbcs_inner",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _LEDGER,
                st.regs[1] == init.regs[1],
                st.regs[2] == init.regs[2],
                z3.ULE(st.regs[3], bv64(BLEA_CAP)),
                z3.ULT(st.regs[6], st.regs[3]),
                st.regs[5] == _LEDGER + bv64(BLEA_ENTRIES) + st.regs[6] * bv64(BLEE_SIZE),
                z3.ULE(st.regs[10], st.regs[3]),
                st.regs[9] == _LEDGER + bv64(BLEA_ENTRIES) + st.regs[10] * bv64(BLEE_SIZE),
            ),
            variant=lambda init, st: st.regs[3] - st.regs[10],
            havoc_regs=(9, 10, 11, 12),
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bpipe_shift_chans",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Lbsc_lp",
            invariant=lambda init, st: z3.And(
                st.regs[0] == _PIPE,
                z3.ULE(st.regs[2], bv64(BPIPE_MAX_CHANNELS)),
                z3.ULT(st.regs[1], st.regs[2]),
                st.regs[4] == st.regs[2] - st.regs[1],
                z3.ULE(st.regs[7], st.regs[4]),
                st.regs[5] == _PIPE + bv64(BPIPE_CHANNELS) + st.regs[7] * bv64(BPIPC_SIZE),
                st.regs[6]
                == _PIPE + bv64(BPIPE_CHANNELS) + (st.regs[1] + st.regs[7]) * bv64(BPIPC_SIZE),
            ),
            variant=lambda init, st: st.regs[4] - st.regs[7],
            havoc_regs=(5, 6, 7, 8, 9),
            havoc_mem=True,
        ),
    ),
))


# ========================================================================= #
# 13..38: Compositional non-leaf pipeline functions                         #
# ========================================================================= #

register_spec(ProofSpec(
    name="mako_bpipe_validate_cfg",
    setup=_std_regions,
    precond=lambda st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == _CFG),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(MAKO_OK),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_init",
    setup=_std_regions,
    precond=lambda st: z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == _PIPE),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == _CFG),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(MAKO_OK),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_reset",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_add_block",
    setup=_std_regions,
    precond=lambda st: z3.And(st.regs[0] == _PIPE, st.regs[1] == _BLK),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(MAKO_OK),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_open_chan",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.Or(
        z3.ULT(ret.regs[0], bv64(BPIPE_MAX_CHANNELS)),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_emit_artifacts",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(MAKO_OK),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
    ),
    loops=(
        LoopInvariant(
            label=".Lbea_lp",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
                st.regs[19] == _PIPE,
                st.regs[22] == _LEDGER,
                st.regs[24] == bv64(130044),
                z3.UGE(st.regs[25], bv64(1)),
                z3.ULE(st.regs[25], bv64(BLEA_MAX_LEASE)),
                z3.ULE(st.regs[26], st.regs[25]),
            ),
            variant=lambda init, st: st.regs[25] - st.regs[26],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_close_chan",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(MAKO_OK),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_check_timeout",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(0),
        ret.regs[0] == bv64(1),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_step_accept",
    setup=_std_regions,
    precond=lambda st: z3.And(
        st.regs[0] == _PIPE,
        st.regs[2] == _PIPE + bv64(BPIPE_CHANNELS),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(BPIPE_STEP_BLOCK_ENCODED),
        ret.regs[0] == bv64(BPIPE_STEP_CHANNEL_CLOSED),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_step_reject",
    setup=_std_regions,
    precond=lambda st: z3.And(
        st.regs[0] == _PIPE,
        st.regs[2] == _PIPE + bv64(BPIPE_CHANNELS),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(BPIPE_STEP_CHANNEL_CLOSED),
        ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_ensure_open_chan",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.Or(
        z3.ULT(ret.regs[0], bv64(BPIPE_MAX_CHANNELS)),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_step",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(BPIPE_STEP_IDLE),
        ret.regs[0] == bv64(BPIPE_STEP_BLOCK_ENCODED),
        ret.regs[0] == bv64(BPIPE_STEP_CHANNEL_CLOSED),
        ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_flush",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(MAKO_OK),
        ret.regs[0] == bv64(MAKO_ERR_FULL),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_next_submission",
    setup=_std_regions,
    precond=lambda st: z3.And(
        st.regs[0] == _PIPE,
        st.regs[1] == _OUT_IDS,
        st.regs[2] == _OUT_SUB,
    ),
    postcond=lambda init, ret: z3.ULE(ret.regs[0], bv64(BLEA_MAX_LEASE)),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_requeue",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_confirm_chan",
    setup=_std_regions,
    precond=lambda st: z3.And(
        st.regs[0] == _PIPE,
        st.regs[1] == _LEDGER,
        st.regs[2] == _PIPE + bv64(BPIPE_CHANNELS),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_confirm",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.ULE(ret.regs[0], bv64(BLEA_CAP)),
    loops=(
        LoopInvariant(
            label=".Lbcf_lp",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27)),
                st.regs[19] == _PIPE,
                st.regs[22] == _LEDGER,
                z3.ULE(st.regs[23], bv64(BLEA_CAP)),
                z3.ULE(st.regs[24], bv64(BPIPE_MAX_CHANNELS)),
                z3.ULE(st.regs[25], st.regs[24]),
            ),
            variant=lambda init, st: st.regs[24] - st.regs[25],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 24, 25, 26, 27, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_find_replay_idx",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.ULE(ret.regs[0], bv64(BPIPE_MAX_CHANNELS)),
    loops=(
        LoopInvariant(
            label=".Lbfr_back",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, (19, 20, 21, 22, 23, 24, 25)),
                st.regs[19] == _PIPE,
                st.regs[22] == _LEDGER,
                z3.ULE(st.regs[21], bv64(BPIPE_MAX_CHANNELS)),
                z3.ULE(st.regs[20], st.regs[21]),
            ),
            variant=lambda init, st: st.regs[20],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 24, 25, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lbfr_scan",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, (19, 20, 21, 22, 23, 24, 25)),
                st.regs[19] == _PIPE,
                st.regs[22] == _LEDGER,
                z3.ULE(st.regs[21], bv64(BPIPE_MAX_CHANNELS)),
                z3.UGE(st.regs[20], bv64(1)),
                z3.ULE(st.regs[20], st.regs[24]),
                z3.ULE(st.regs[24], st.regs[21]),
            ),
            variant=lambda init, st: st.regs[21] - st.regs[24],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 24, 25, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_invalidate_from",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: ret.regs[0] == bv64(MAKO_OK),
    loops=(
        LoopInvariant(
            label=".Lbiv_lp",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, (19, 20, 21, 22, 23, 24, 25)),
                st.regs[19] == _PIPE,
                st.regs[23] == _LEDGER,
                z3.ULE(st.regs[21], bv64(BPIPE_MAX_CHANNELS)),
                z3.ULT(st.regs[20], st.regs[21]),
                z3.ULE(st.regs[20], st.regs[24]),
                z3.ULE(st.regs[24], st.regs[21]),
            ),
            variant=lambda init, st: st.regs[21] - st.regs[24],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 24, 25, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_advance_l1_head",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: ret.regs[0] == bv64(MAKO_OK),
    loops=(
        LoopInvariant(
            label=".Lbal_lp",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
                st.regs[19] == _PIPE,
                z3.ULE(st.regs[22], bv64(BPIPE_MAX_CHANNELS)),
                z3.ULE(st.regs[23], st.regs[22]),
            ),
            variant=lambda init, st: st.regs[22] - st.regs[23],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_rebase_chans",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Lbrc_lp",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == _PIPE,
                z3.ULE(st.regs[21], bv64(BPIPE_MAX_CHANNELS)),
                z3.ULE(st.regs[22], st.regs[21]),
            ),
            variant=lambda init, st: st.regs[21] - st.regs[22],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_prune_chans",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Lbpc_lp",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == _PIPE,
                st.regs[22] == _LEDGER,
                z3.ULE(st.regs[21], bv64(BPIPE_MAX_CHANNELS)),
                z3.ULE(st.regs[23], st.regs[21]),
            ),
            variant=lambda init, st: st.regs[21] - st.regs[23],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_drain_blocks",
    setup=_std_regions,
    precond=lambda st: z3.And(st.regs[0] == _PIPE, st.regs[3] == _HASH_B),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_prune_safe",
    setup=_std_regions,
    precond=lambda st: z3.And(st.regs[0] == _PIPE, st.regs[2] == _HASH_B),
    postcond=lambda init, ret: z3.Or(ret.regs[0] == bv64(0), ret.regs[0] == bv64(1)),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_reconcile",
    setup=_std_regions,
    precond=lambda st: z3.And(st.regs[0] == _PIPE, st.regs[2] == _HASH_B),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == bv64(BPIPE_RECON_CONSISTENT),
        ret.regs[0] == bv64(BPIPE_RECON_SAFE_MISMATCH),
        ret.regs[0] == bv64(BPIPE_RECON_STALLED_CHANNEL),
    ),
    loops=(
        LoopInvariant(
            label=".Lbpr_lp",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
                st.regs[19] == _PIPE,
                z3.ULE(st.regs[22], bv64(BPIPE_MAX_CHANNELS)),
                z3.ULE(st.regs[24], st.regs[22]),
            ),
            variant=lambda init, st: st.regs[22] - st.regs[24],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_CALL,
))

register_spec(ProofSpec(
    name="mako_bpipe_da_backlog_bytes",
    setup=_std_regions,
    precond=lambda st: st.regs[0] == _PIPE,
    postcond=lambda init, ret: z3.BoolVal(True),
    loops=(
        LoopInvariant(
            label=".Lbdb_blk_lp",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == _PIPE,
                z3.ULE(st.regs[22], bv64(BPIPE_MAX_BLOCKS)),
            ),
            variant=lambda init, st: z3.If(
                z3.ULT(st.regs[21], st.regs[22]), st.regs[22] - st.regs[21], bv64(0)
            ),
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lbdb_ch_lp",
            invariant=lambda init, st: z3.And(
                *_frame_eqs(init, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == _PIPE,
                z3.ULE(st.regs[22], bv64(BPIPE_MAX_CHANNELS)),
                z3.ULE(st.regs[21], st.regs[22]),
            ),
            variant=lambda init, st: st.regs[22] - st.regs[21],
            havoc_regs=tuple(range(19)) + (19, 20, 21, 22, 23, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_CALL,
))
