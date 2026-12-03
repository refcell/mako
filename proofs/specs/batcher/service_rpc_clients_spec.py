"""Formal Z3 specifications for pure-ASM ThrottlePusher and RollupNode RPC clients.

Covers all 14 functions in src/batcher/service/rpc_clients.S:
  - ThrottlePusher (6): mako_btp_{init,publish,needs_push,build_req,apply_outcome,classify_resp}
  - RollupNode (8): mako_brn_{init,select_target,build_sync_status_req,hex_qty_to_u64,
    parse_hex32_str,parse_u64_field,parse_block_info,parse_sync_status}
"""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_NOT_FOUND = -13

BTP_DEFAULT_REFRESH_MS = 10000
BTP_RES_APPLIED = 1
BTP_RES_REFUSED = 2
BTP_RES_FATAL_UNSUP = 3
BTP_RES_TRANSIENT = 4

BTP_MAX_TX_SIZE = 0
BTP_MAX_BLK_SIZE = 8
BTP_REFRESH_INT = 16
BTP_NEXT_PUSH = 24
BTP_DIRTY = 32
BTP_FATAL = 40
BTP_APPLIED = 48
BTP_REFUSED = 56
BTP_TRANSIENT = 64
BTP_SEQ_ID = 72
BTP_SIZE = 80

BRN_MODE = 0
BRN_ACTIVE_IDX = 8
BRN_POLLS_OK = 16
BRN_POLLS_ERR = 24
BRN_SEQ_ID = 32
BRN_SIZE = 40

BSEQ_LEADER = 8
BSEQ_SIZE = 192

BSRC_BLK_SIZE = 48
BSRC_SNAP_SIZE = 96

JSON_W_LEN = 16
RPC_RESP_RESULT_OFF = 16
RPC_RESP_RESULT_LEN = 24
RPC_RESP_ERR_CODE = 32
RPC_RESP_FLAGS = 56
RPC_RESP_FLAG_OK = 1
RPC_RESP_FLAG_ERR = 2

U64_MAX = z3.BitVecVal((1 << 64) - 1, 64)


def _sat_add(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), U64_MAX, s)


def _load64(mem: SymMem, base: z3.BitVecRef, off: int) -> z3.BitVecRef:
    return mem.load(base + bv64(off), 8)


def _add_reg(
    st: SymState, idx: int, name: str, base: int, size: z3.BitVecRef | int, writable: bool
) -> None:
    b = bv64(base)
    sz = bv64(size) if isinstance(size, int) else size
    st.regs[idx] = b
    st.regions.append(MemRegion(name, b, sz, writable=writable))


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
    reg_name: str = "",
) -> None:
    allowed = []
    if reg_name == "stack":
        sbase = st.stack_top - bv64(st.stack_limit)
        slen = bv64(st.stack_limit)
        allowed.append(
            z3.And(
                z3.UGE(ptr, sbase),
                z3.ULE(length, slen),
                z3.ULE(ptr - sbase, slen - length),
            )
        )
    for reg in st.regions:
        if reg_name and reg.name != reg_name:
            continue
        if (not writable) or reg.writable:
            allowed.append(
                z3.And(
                    z3.UGE(ptr, reg.base),
                    z3.ULE(length, reg.length),
                    z3.ULE(ptr - reg.base, reg.length - length),
                )
            )
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc(st: SymState, frame_size: int) -> None:
    sw = []
    cov = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            sw.append((wa, wv, wl))
            if wl == 8:
                cov.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in cov:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"rpc_mem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(sw),
        st.mem.bv_conds,
    )


def _rpc_call_handler(
    st: SymState,
    callee: str,
    obs: List[Tuple[str, z3.BoolRef]],
    *,
    frame: int = 96,
    st_reg: str = "st",
    buf_reg: str = "buf",
    out_reg: str = "out",
    w_off: int = -1,
    resp_off: int = -1,
    buf_len: z3.BitVecRef | None = None,
) -> bool:
    tag = f"{callee}_{st.steps}"
    if callee == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, tag, st_reg)
        v = z3.BitVec(f"ld64_{st.steps}", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = v
        return True
    if callee == "mako_channel_store_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag)
        _havoc(st, frame)
        clobber_caller_saved(st, tag)
        return True
    if callee == "mako_json_w_init":
        _chk(st, st.regs[0], bv64(24), True, obs, f"{tag}_w", "stack")
        _chk(st, st.regs[1], st.regs[2], True, obs, f"{tag}_b", out_reg)
        wptr = st.regs[0]
        st.mem = st.mem.store(wptr + bv64(JSON_W_LEN), bv64(0), 8)
        clobber_caller_saved(st, tag)
        return True
    if callee in ("mako_json_w_raw", "mako_json_w_u64", "mako_json_w_hex_u64", "mako_json_w_byte"):
        _chk(st, st.regs[0], bv64(24), True, obs, f"{tag}_w", "stack")
        wptr = st.regs[0]
        rc = z3.BitVec(f"wrc_{st.steps}", 64)
        new_len = z3.BitVec(f"wlen_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_BOUNDS)))
        st.path_conds.append(z3.ULE(new_len, bv64(0x10000)))
        st.mem = st.mem.store(wptr + bv64(JSON_W_LEN), new_len, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return True
    if callee == "mako_json_skip_ws":
        _chk(st, st.regs[0], st.regs[2], False, obs, tag, buf_reg)
        pos, blen = st.regs[1], st.regs[2]
        np = z3.BitVec(f"ws_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(np, pos), z3.ULE(np, blen)))
        clobber_caller_saved(st, tag)
        st.regs[0] = np
        return True
    if callee == "mako_json_peek_byte":
        _chk(st, st.regs[0], st.regs[2], False, obs, tag, buf_reg)
        ch = z3.BitVec(f"pk_{st.steps}", 64)
        st.path_conds.append(z3.Or(ch == bv64(-1), z3.ULE(ch, bv64(255))))
        clobber_caller_saved(st, tag)
        st.regs[0] = ch
        return True
    if callee == "mako_json_bytes_eq":
        _chk(st, st.regs[0], st.regs[2], False, obs, f"{tag}_a", buf_reg)
        v = z3.BitVec(f"beq_{st.steps}", 64)
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = v
        return True
    if callee == "mako_rpc_parse_resp":
        _chk(st, st.regs[0], st.regs[2], False, obs, f"{tag}_b", buf_reg)
        _chk(st, st.regs[3], bv64(64), True, obs, f"{tag}_r", "stack")
        blen = st.regs[2]
        rptr = st.regs[3]
        rc = z3.BitVec(f"rrc_{st.steps}", 64)
        fl = z3.BitVec(f"rfl_{st.steps}", 64)
        ro = z3.BitVec(f"rro_{st.steps}", 64)
        rl = z3.BitVec(f"rrl_{st.steps}", 64)
        ec = z3.BitVec(f"rec_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        st.path_conds.append(z3.Or(fl == bv64(RPC_RESP_FLAG_OK), fl == bv64(RPC_RESP_FLAG_ERR)))
        st.path_conds.append(z3.And(z3.ULE(ro, blen), z3.ULE(rl, blen - ro)))
        st.mem = st.mem.store(rptr + bv64(RPC_RESP_RESULT_OFF), ro, 8)
        st.mem = st.mem.store(rptr + bv64(RPC_RESP_RESULT_LEN), rl, 8)
        st.mem = st.mem.store(rptr + bv64(RPC_RESP_ERR_CODE), ec, 8)
        st.mem = st.mem.store(rptr + bv64(RPC_RESP_FLAGS), fl, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return True
    if callee == "mako_btp_apply_outcome":
        _chk(st, st.regs[0], bv64(BTP_SIZE), True, obs, tag, st_reg)
        outc = st.regs[1]
        _havoc(st, frame)
        clobber_caller_saved(st, tag)
        st.regs[0] = outc
        return True
    if callee == "mako_hex_decode":
        _chk(st, st.regs[0], bv64(32), True, obs, f"{tag}_d", out_reg)
        _chk(st, st.regs[1], st.regs[2], False, obs, f"{tag}_s", buf_reg)
        rc = z3.BitVec(f"hd_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(32), rc == bv64(MAKO_ERR_INVALID)))
        _havoc(st, frame)
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return True
    if callee in ("mako_dec_to_u64", "mako_brn_hex_qty_to_u64"):
        _chk(st, st.regs[0], st.regs[1], False, obs, f"{tag}_s", buf_reg)
        _chk(st, st.regs[2], bv64(8), True, obs, f"{tag}_o", out_reg)
        rc = z3.BitVec(f"u64rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        _havoc(st, frame)
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return True
    if callee == "mako_json_obj_get":
        _chk(st, st.regs[0], st.regs[2], False, obs, f"{tag}_b", buf_reg)
        _chk(st, st.regs[5], bv64(8), True, obs, f"{tag}_vo", "stack")
        _chk(st, st.regs[6], bv64(8), True, obs, f"{tag}_vl", "stack")
        blen = st.regs[2]
        vop, vlp = st.regs[5], st.regs[6]
        rc = z3.BitVec(f"jrc_{st.steps}", 64)
        vo = z3.BitVec(f"jvo_{st.steps}", 64)
        vl = z3.BitVec(f"jvl_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                rc == bv64(MAKO_OK),
                rc == bv64(MAKO_ERR_NOT_FOUND),
                rc == bv64(MAKO_ERR_INVALID),
            )
        )
        st.path_conds.append(z3.And(z3.ULE(vo, blen), z3.ULE(vl, blen - vo)))
        st.mem = st.mem.store(vop, vo, 8)
        st.mem = st.mem.store(vlp, vl, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return True
    if callee == "mako_brn_parse_hex32_str":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"{tag}_s", buf_reg)
        _chk(st, st.regs[2], bv64(32), True, obs, f"{tag}_d", out_reg)
        rc = z3.BitVec(f"h32rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        _havoc(st, frame)
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return True
    if callee == "mako_brn_parse_u64_field":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"{tag}_s", buf_reg)
        _chk(st, st.regs[2], bv64(8), True, obs, f"{tag}_d", "stack")
        val = z3.BitVec(f"u64v_{st.steps}", 64)
        rc = z3.BitVec(f"u64f_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        st.mem = st.mem.store(st.regs[2], val, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return True
    if callee == "mako_brn_parse_block_info":
        _chk(st, st.regs[0], st.regs[2], False, obs, f"{tag}_b", buf_reg)
        _chk(st, st.regs[3], bv64(BSRC_BLK_SIZE), True, obs, f"{tag}_o", out_reg)
        rc = z3.BitVec(f"birc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(MAKO_OK), rc == bv64(MAKO_ERR_INVALID)))
        _havoc(st, frame)
        clobber_caller_saved(st, tag)
        st.regs[0] = rc
        return True
    if callee == "mako_brn_bump_poll":
        _chk(st, st.regs[0], bv64(BRN_SIZE), True, obs, tag, st_reg)
        is_ok = st.regs[1]
        _havoc(st, frame)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(is_ok != bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    return False


# ---------------------------------------------------------------------------
# 1. ThrottlePusher (6 specs)
# ---------------------------------------------------------------------------


def _spec_btp_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "st", 0x2000_0000, BTP_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s = init.regs[0]
        exp_ref = z3.If(init.regs[3] == bv64(0), bv64(BTP_DEFAULT_REFRESH_MS), init.regs[3])
        return z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            _load64(ret.mem, s, BTP_MAX_TX_SIZE) == init.regs[1],
            _load64(ret.mem, s, BTP_MAX_BLK_SIZE) == init.regs[2],
            _load64(ret.mem, s, BTP_REFRESH_INT) == exp_ref,
            _load64(ret.mem, s, BTP_NEXT_PUSH) == init.regs[4],
            _load64(ret.mem, s, BTP_DIRTY) == bv64(1),
            _load64(ret.mem, s, BTP_FATAL) == bv64(0),
            _load64(ret.mem, s, BTP_APPLIED) == bv64(0),
            _load64(ret.mem, s, BTP_REFUSED) == bv64(0),
            _load64(ret.mem, s, BTP_TRANSIENT) == bv64(0),
            _load64(ret.mem, s, BTP_SEQ_ID) == bv64(1),
        )

    return ProofSpec(name="mako_btp_init", setup=setup, postcond=post)


def _spec_btp_publish() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "st", 0x2000_0000, BTP_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s = init.regs[0]
        otx = _load64(init.mem, s, BTP_MAX_TX_SIZE)
        obk = _load64(init.mem, s, BTP_MAX_BLK_SIZE)
        odirty = _load64(init.mem, s, BTP_DIRTY)
        same = z3.And(otx == init.regs[1], obk == init.regs[2])
        return z3.If(
            same,
            z3.And(ret.regs[0] == bv64(0), _load64(ret.mem, s, BTP_DIRTY) == odirty),
            z3.And(
                ret.regs[0] == bv64(1),
                _load64(ret.mem, s, BTP_MAX_TX_SIZE) == init.regs[1],
                _load64(ret.mem, s, BTP_MAX_BLK_SIZE) == init.regs[2],
                _load64(ret.mem, s, BTP_DIRTY) == bv64(1),
            ),
        )

    return ProofSpec(name="mako_btp_publish", setup=setup, postcond=post)


def _spec_btp_needs_push() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "st", 0x2000_0000, BTP_SIZE, False)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s = init.regs[0]
        fat = _load64(init.mem, s, BTP_FATAL)
        drt = _load64(init.mem, s, BTP_DIRTY)
        nxt = _load64(init.mem, s, BTP_NEXT_PUSH)
        due = z3.Or(drt != bv64(0), z3.UGE(init.regs[1], nxt))
        exp = z3.If(fat != bv64(0), bv64(0), z3.If(due, bv64(1), bv64(0)))
        return ret.regs[0] == exp

    return ProofSpec(name="mako_btp_needs_push", setup=setup, postcond=post)


def _spec_btp_build_req() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "st", 0x2000_0000, BTP_SIZE, True)
        cap = z3.BitVec("out_cap", 64)
        st.regs[2] = cap
        _add_reg(st, 1, "out", 0x3000_0000, cap, True)

    return ProofSpec(
        name="mako_btp_build_req",
        setup=setup,
        precond=lambda st: z3.ULE(st.regs[2], bv64(0x10000)),
        postcond=lambda _i, r: z3.Or(
            r.regs[0] == bv64(MAKO_ERR_BOUNDS), z3.ULE(r.regs[0], bv64(0x10000))
        ),
        call_handler=lambda st, c, o: _rpc_call_handler(
            st, c, o, frame=96, st_reg="st", out_reg="out"
        ),
    )


def _spec_btp_apply_outcome() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "st", 0x2000_0000, BTP_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        s, outc, now = init.regs[0], init.regs[1], init.regs[2]
        ref = _load64(init.mem, s, BTP_REFRESH_INT)
        ofat = _load64(init.mem, s, BTP_FATAL)
        oapp = _load64(init.mem, s, BTP_APPLIED)
        oref = _load64(init.mem, s, BTP_REFUSED)
        otra = _load64(init.mem, s, BTP_TRANSIENT)
        base = z3.And(
            _load64(ret.mem, s, BTP_NEXT_PUSH) == _sat_add(now, ref),
            z3.Implies(ofat != bv64(0), _load64(ret.mem, s, BTP_FATAL) != bv64(0)),
        )
        return z3.And(
            base,
            z3.If(
                outc == bv64(BTP_RES_FATAL_UNSUP),
                z3.And(
                    ret.regs[0] == bv64(BTP_RES_FATAL_UNSUP),
                    _load64(ret.mem, s, BTP_FATAL) == bv64(1),
                    _load64(ret.mem, s, BTP_DIRTY) == bv64(0),
                ),
                z3.If(
                    outc == bv64(BTP_RES_APPLIED),
                    z3.And(
                        ret.regs[0] == bv64(BTP_RES_APPLIED),
                        _load64(ret.mem, s, BTP_DIRTY) == bv64(0),
                        _load64(ret.mem, s, BTP_APPLIED) == _sat_add(oapp, bv64(1)),
                    ),
                    z3.If(
                        outc == bv64(BTP_RES_REFUSED),
                        z3.And(
                            ret.regs[0] == bv64(BTP_RES_REFUSED),
                            _load64(ret.mem, s, BTP_DIRTY) == bv64(0),
                            _load64(ret.mem, s, BTP_REFUSED) == _sat_add(oref, bv64(1)),
                        ),
                        z3.And(
                            ret.regs[0] == bv64(BTP_RES_TRANSIENT),
                            _load64(ret.mem, s, BTP_TRANSIENT) == _sat_add(otra, bv64(1)),
                        ),
                    ),
                ),
            ),
        )

    return ProofSpec(name="mako_btp_apply_outcome", setup=setup, postcond=post)


def _spec_btp_classify_resp() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "st", 0x2000_0000, BTP_SIZE, True)
        rlen = z3.BitVec("resp_len", 64)
        st.regs[2] = rlen
        _add_reg(st, 1, "buf", 0x3000_0000, rlen, False)

    return ProofSpec(
        name="mako_btp_classify_resp",
        setup=setup,
        precond=lambda st: z3.ULE(st.regs[2], bv64(0x10000)),
        postcond=lambda _i, r: z3.Or(
            r.regs[0] == bv64(BTP_RES_APPLIED),
            r.regs[0] == bv64(BTP_RES_REFUSED),
            r.regs[0] == bv64(BTP_RES_FATAL_UNSUP),
            r.regs[0] == bv64(BTP_RES_TRANSIENT),
        ),
        call_handler=lambda st, c, o: _rpc_call_handler(
            st, c, o, frame=128, st_reg="st", buf_reg="buf"
        ),
    )


# ---------------------------------------------------------------------------
# 2. RollupNode (8 specs)
# ---------------------------------------------------------------------------


def _spec_brn_init() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "rn", 0x2000_0000, BRN_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        r = init.regs[0]
        sh = init.regs[1] != bv64(0)
        return z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            _load64(ret.mem, r, BRN_MODE) == z3.If(sh, bv64(1), bv64(0)),
            _load64(ret.mem, r, BRN_ACTIVE_IDX) == z3.If(sh, U64_MAX, bv64(0)),
            _load64(ret.mem, r, BRN_POLLS_OK) == bv64(0),
            _load64(ret.mem, r, BRN_POLLS_ERR) == bv64(0),
            _load64(ret.mem, r, BRN_SEQ_ID) == bv64(1),
        )

    return ProofSpec(name="mako_brn_init", setup=setup, postcond=post)


def _spec_brn_select_target() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "rn", 0x2000_0000, BRN_SIZE, True)
        _add_reg(st, 1, "seq", 0x3000_0000, BSEQ_SIZE, False)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        r, sq = init.regs[0], init.regs[1]
        mode = _load64(init.mem, r, BRN_MODE)
        ldr = _load64(init.mem, sq, BSEQ_LEADER)
        exp = z3.If(mode != bv64(0), U64_MAX, ldr)
        return z3.And(ret.regs[0] == exp, _load64(ret.mem, r, BRN_ACTIVE_IDX) == exp)

    return ProofSpec(name="mako_brn_select_target", setup=setup, postcond=post)


def _spec_brn_build_sync_status_req() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "rn", 0x2000_0000, BRN_SIZE, True)
        cap = z3.BitVec("out_cap", 64)
        st.regs[2] = cap
        _add_reg(st, 1, "out", 0x3000_0000, cap, True)

    return ProofSpec(
        name="mako_brn_build_sync_status_req",
        setup=setup,
        precond=lambda st: z3.ULE(st.regs[2], bv64(0x10000)),
        postcond=lambda _i, r: z3.Or(
            r.regs[0] == bv64(MAKO_ERR_BOUNDS), z3.ULE(r.regs[0], bv64(0x10000))
        ),
        call_handler=lambda st, c, o: _rpc_call_handler(
            st, c, o, frame=80, st_reg="rn", out_reg="out"
        ),
    )


def _spec_brn_hex_qty_to_u64() -> ProofSpec:
    def setup(st: SymState) -> None:
        slen = z3.BitVec("slen", 64)
        st.regs[1] = slen
        _add_reg(st, 0, "src", 0x2000_0000, slen, False)
        _add_reg(st, 2, "out", 0x3000_0000, 8, True)

    loop = LoopInvariant(
        label=".Lbrn_hq_loop",
        invariant=lambda init, st: z3.And(
            st.regs[0] == init.regs[0],
            st.regs[1] == init.regs[1],
            st.regs[2] == init.regs[2],
            st.regs[10] == bv64(MAKO_ERR_INVALID),
            z3.UGT(init.regs[1], bv64(0)),
            z3.ULE(init.regs[1], bv64(16)),
            z3.ULE(st.regs[4], init.regs[1]),
        ),
        variant=lambda init, st: init.regs[1] - st.regs[4],
        havoc_regs=(3, 4, 5, 6, 7, 8, 9),
    )

    return ProofSpec(
        name="mako_brn_hex_qty_to_u64",
        setup=setup,
        precond=lambda st: z3.ULE(st.regs[1], bv64(0x10000)),
        postcond=lambda _i, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
        loops=(loop,),
    )


def _spec_brn_parse_hex32_str() -> ProofSpec:
    def setup(st: SymState) -> None:
        vlen = z3.BitVec("vlen", 64)
        st.regs[1] = vlen
        _add_reg(st, 0, "buf", 0x2000_0000, vlen, False)
        _add_reg(st, 2, "out", 0x3000_0000, 32, True)

    return ProofSpec(
        name="mako_brn_parse_hex32_str",
        setup=setup,
        precond=lambda st: z3.ULE(st.regs[1], bv64(0x10000)),
        postcond=lambda _i, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
        call_handler=lambda st, c, o: _rpc_call_handler(
            st, c, o, frame=48, buf_reg="buf", out_reg="out"
        ),
    )


def _spec_brn_parse_u64_field() -> ProofSpec:
    def setup(st: SymState) -> None:
        vlen = z3.BitVec("vlen", 64)
        st.regs[1] = vlen
        _add_reg(st, 0, "buf", 0x2000_0000, vlen, False)
        _add_reg(st, 2, "out", 0x3000_0000, 8, True)

    return ProofSpec(
        name="mako_brn_parse_u64_field",
        setup=setup,
        precond=lambda st: z3.ULE(st.regs[1], bv64(0x10000)),
        postcond=lambda _i, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
        call_handler=lambda st, c, o: _rpc_call_handler(
            st, c, o, frame=48, buf_reg="buf", out_reg="out"
        ),
    )


def _spec_brn_parse_block_info() -> ProofSpec:
    def setup(st: SymState) -> None:
        blen = z3.BitVec("blen", 64)
        st.regs[2] = blen
        _add_reg(st, 0, "buf", 0x2000_0000, blen, False)
        _add_reg(st, 3, "out", 0x3000_0000, BSRC_BLK_SIZE, True)

    return ProofSpec(
        name="mako_brn_parse_block_info",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(st.regs[2], bv64(0x10000)), z3.ULE(st.regs[1], st.regs[2])
        ),
        postcond=lambda _i, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
        call_handler=lambda st, c, o: _rpc_call_handler(
            st, c, o, frame=96, st_reg="out", buf_reg="buf", out_reg="out"
        ),
    )


def _spec_brn_parse_sync_status() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "rn", 0x2000_0000, BRN_SIZE, True)
        rlen = z3.BitVec("rlen", 64)
        st.regs[2] = rlen
        _add_reg(st, 1, "buf", 0x3000_0000, rlen, False)
        _add_reg(st, 3, "out", 0x4000_0000, BSRC_SNAP_SIZE, True)

    return ProofSpec(
        name="mako_brn_parse_sync_status",
        setup=setup,
        precond=lambda st: z3.ULE(st.regs[2], bv64(0x10000)),
        postcond=lambda _i, r: z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)
        ),
        call_handler=lambda st, c, o: _rpc_call_handler(
            st, c, o, frame=144, st_reg="rn", buf_reg="buf", out_reg="out"
        ),
    )


def _spec_brn_bump_poll() -> ProofSpec:
    def setup(st: SymState) -> None:
        _add_reg(st, 0, "rn", 0x2000_0000, BRN_SIZE, True)

    def post(init: SymState, ret: SymState) -> z3.BoolRef:
        r = init.regs[0]
        ook = _load64(init.mem, r, BRN_POLLS_OK)
        oer = _load64(init.mem, r, BRN_POLLS_ERR)
        return z3.If(
            init.regs[1] != bv64(0),
            z3.And(
                ret.regs[0] == bv64(MAKO_OK),
                _load64(ret.mem, r, BRN_POLLS_OK) == _sat_add(ook, bv64(1)),
                _load64(ret.mem, r, BRN_POLLS_ERR) == oer,
            ),
            z3.And(
                ret.regs[0] == bv64(MAKO_ERR_INVALID),
                _load64(ret.mem, r, BRN_POLLS_OK) == ook,
                _load64(ret.mem, r, BRN_POLLS_ERR) == _sat_add(oer, bv64(1)),
            ),
        )

    return ProofSpec(name="mako_brn_bump_poll", setup=setup, postcond=post)


for _spec in [
    _spec_btp_init(),
    _spec_btp_publish(),
    _spec_btp_needs_push(),
    _spec_btp_build_req(),
    _spec_btp_apply_outcome(),
    _spec_btp_classify_resp(),
    _spec_brn_init(),
    _spec_brn_select_target(),
    _spec_brn_build_sync_status_req(),
    _spec_brn_hex_qty_to_u64(),
    _spec_brn_parse_hex32_str(),
    _spec_brn_parse_u64_field(),
    _spec_brn_parse_block_info(),
    _spec_brn_bump_poll(),
    _spec_brn_parse_sync_status(),
]:
    register_spec(_spec)
