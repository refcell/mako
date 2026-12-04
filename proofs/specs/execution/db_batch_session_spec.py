"""Formal verification specs for MakoBatchSession (src/execution/db/batch_session.S).

Machine-checked Z3 proofs over assembled AArch64 machine words for all 26 functions:
  - mako_kv_batch_init, mako_kv_batch_reset, mako_kv_batch_set_block,
  - mako_kv_batch_savepoint, mako_kv_batch_rollback, mako_kv_batch_abort,
  - mako_kv_batch_find_latest, mako_kv_batch_is_latest,
  - mako_kv_batch_put, mako_kv_batch_delete,
  - mako_kv_batch_read_stage_val, mako_kv_batch_read_base_slot,
  - mako_kv_batch_get, mako_kv_batch_exists, mako_kv_batch_count_new_keys,
  - mako_kv_batch_validate_entry, mako_kv_batch_validate_commit,
  - mako_kv_batch_apply_one, mako_kv_batch_commit, mako_kv_batch_live_delta,
  - mako_kv_batch_put_ver, mako_kv_batch_del_ver, mako_kv_batch_match_ver,
  - mako_kv_batch_best_stage_ver, mako_kv_batch_best_base_ver, mako_kv_batch_version_at.
"""
from __future__ import annotations

import z3
from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# Error codes (include/mako/errno.inc)
_MAKO_OK = 0
_MAKO_ERR_INVALID = (1 << 64) - 1
_MAKO_ERR_BOUNDS = (1 << 64) - 4
_MAKO_ERR_IO = (1 << 64) - 12
_MAKO_ERR_NOT_FOUND = (1 << 64) - 13
_MAKO_ERR_FULL = (1 << 64) - 14

# MakoKvStore & MakoKvIdxEntry layout (src/execution/db/db.inc)
_KV_VT = 0
_KV_IDX_PTR = 8
_KV_IDX_CAP = 16
_KV_IDX_LEN = 24
_KV_WAL_OFF = 32
_KV_SEQ = 40
_KV_STORE_SIZE = 64

_KV_IDX_KLEN = 0
_KV_IDX_VAL_OFF = 8
_KV_IDX_VAL_LEN = 16
_KV_IDX_FLAGS = 24
_KV_IDX_KEY = 64
_KV_IDX_SIZE = 128
_KV_MAX_KEY = 64
_KV_MAX_VAL = 4096

# MakoKvCursor layout (160 bytes)
_KVC_KV = 0
_KVC_ORDER_PTR = 8
_KVC_ORDER_CAP = 16
_KVC_ORDER_LEN = 24
_KVC_SIZE = 160
_KVC_MAX_BASE_KEY = 56

# MakoBatchEntry (128B), MakoBatchSavepoint (32B), MakoBatchSession (128B)
_KVB_ENT_OP = 0
_KVB_ENT_KLEN = 8
_KVB_ENT_VAL_OFF = 16
_KVB_ENT_VAL_LEN = 24
_KVB_ENT_SEQ = 32
_KVB_ENT_FLAGS = 40
_KVB_ENT_KEY = 64
_KVB_ENT_SIZE = 128

_KVB_OP_PUT = 1
_KVB_OP_DEL = 2

_KVB_SP_ENT_LEN = 0
_KVB_SP_VAL_USED = 8
_KVB_SP_STAGE_SEQ = 16
_KVB_SP_BLOCK_NUM = 24
_KVB_SP_SIZE = 32

_KVB_KV = 0
_KVB_ENT_PTR = 8
_KVB_ENT_CAP = 16
_KVB_ENT_LEN = 24
_KVB_VAL_BUF = 32
_KVB_VAL_CAP = 40
_KVB_VAL_USED = 48
_KVB_STATE = 56
_KVB_STAGE_SEQ = 64
_KVB_PUTS_STAGED = 72
_KVB_DELS_STAGED = 80
_KVB_COMMITS = 88
_KVB_READ_HITS_STAGE = 96
_KVB_READ_HITS_BASE = 104
_KVB_BLOCK_NUM = 112
_KVB_BASE_SEQ = 120
_KVB_SIZE = 128

_KVB_STATE_OPEN = 0
_KVB_STATE_COMMITTED = 1
_KVB_STATE_ABORTED = 2

_IO_VT_SIZE = 64

_MAX_ENT = 1024
_MAX_IDX = 1024
_MAX_ORDER = 1024
_MAX_VAL_CAP = 16384
_MAX_BUF = 4096

_SEQ = 0


def _fresh(prefix: str, bits: int = 64) -> z3.BitVecRef:
    global _SEQ
    _SEQ += 1
    return z3.BitVec(f"{prefix}_{_SEQ}", bits)


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _add_ob(
    st: SymState, obs: list[tuple[str, z3.BoolRef]], name: str, cond: z3.BoolRef
) -> None:
    obs.append((name, z3.Implies(z3.And(*st.path_conds), cond)))


def _saved_frame(
    st: SymState, entry: SymState, save_qwords: int, frame_size: int
) -> list[z3.BoolRef]:
    conds = [st.sp == entry.sp - bv64(frame_size)]
    conds.append(load_le(st.mem, st.sp, 8) == entry.regs[29])
    conds.append(load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30])
    for i in range(save_qwords):
        conds.append(load_le(st.mem, st.sp + bv64(16 + 8 * i), 8) == entry.regs[19 + i])
    return conds


def _havoc_preserve_stack(
    st: SymState,
    tag: str,
    save_bytes: int,
    extra_addrs: list[tuple[z3.BitVecRef, int]] | None = None,
) -> None:
    saved: list[tuple[z3.BitVecRef, z3.BitVecRef]] = []
    for off in range(0, save_bytes, 8):
        addr = st.sp + bv64(off)
        saved.append((addr, load_le(st.mem, addr, 8)))
    if extra_addrs:
        for addr, nbytes in extra_addrs:
            saved.append((addr, load_le(st.mem, addr, nbytes)))
    st.mem = SymMem(z3.Array(f"{tag}_{st.steps}_{_fresh('m').decl().name()}", BV64, BV8))
    for addr, val in saved:
        st.mem = store_le(st.mem, addr, val, val.size() // 8)


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


def _setup_sess_env(
    st: SymState,
    box: dict,
    *,
    sess_writable: bool = False,
    kv_writable: bool = False,
    ents_writable: bool = False,
    vbuf_writable: bool = False,
    with_idx: bool = False,
    with_vt: bool = False,
) -> None:
    r_sess = MemRegion("sess", bv64(0x1000_0000), bv64(_KVB_SIZE), writable=sess_writable)
    r_kv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=kv_writable)
    r_ents = MemRegion(
        "ents", bv64(0x3000_0000), bv64(_MAX_ENT * _KVB_ENT_SIZE), writable=ents_writable
    )
    r_vbuf = MemRegion("vbuf", bv64(0x4000_0000), bv64(_MAX_VAL_CAP), writable=vbuf_writable)
    st.regions.extend([r_sess, r_kv, r_ents, r_vbuf])
    box.update(r_sess=r_sess, r_kv=r_kv, r_ents=r_ents, r_vbuf=r_vbuf)

    kv_seq = _fresh("kv_seq")
    ent_cap = _fresh("ent_cap")
    ent_len = _fresh("ent_len")
    val_cap = _fresh("val_cap")
    val_used = _fresh("val_used")
    state = _fresh("state")
    stage_seq = _fresh("stage_seq")
    puts_staged = _fresh("puts_staged")
    dels_staged = _fresh("dels_staged")
    commits = _fresh("commits")
    hits_stage = _fresh("hits_stage")
    hits_base = _fresh("hits_base")
    block_num = _fresh("block_num")
    base_seq = _fresh("base_seq")

    st.mem = store_le(st.mem, r_kv.base + bv64(_KV_SEQ), kv_seq, 8)
    if with_vt:
        r_vt = MemRegion("vt", bv64(0x2100_0000), bv64(_IO_VT_SIZE), writable=False)
        st.regions.append(r_vt)
        st.mem = store_le(st.mem, r_kv.base + bv64(_KV_VT), r_vt.base, 8)
        box["r_vt"] = r_vt
    if with_idx:
        r_idx = MemRegion("idx", bv64(0x2200_0000), bv64(_MAX_IDX * _KV_IDX_SIZE), writable=False)
        st.regions.append(r_idx)
        idx_cap = _fresh("idx_cap")
        idx_len = _fresh("idx_len")
        st.mem = store_le(st.mem, r_kv.base + bv64(_KV_IDX_PTR), r_idx.base, 8)
        st.mem = store_le(st.mem, r_kv.base + bv64(_KV_IDX_CAP), idx_cap, 8)
        st.mem = store_le(st.mem, r_kv.base + bv64(_KV_IDX_LEN), idx_len, 8)
        box.update(r_idx=r_idx, idx_cap=idx_cap, idx_len=idx_len)

    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_KV), r_kv.base, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_ENT_PTR), r_ents.base, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_ENT_CAP), ent_cap, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_ENT_LEN), ent_len, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_VAL_BUF), r_vbuf.base, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_VAL_CAP), val_cap, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_VAL_USED), val_used, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_STATE), state, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_STAGE_SEQ), stage_seq, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_PUTS_STAGED), puts_staged, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_DELS_STAGED), dels_staged, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_COMMITS), commits, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_READ_HITS_STAGE), hits_stage, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_READ_HITS_BASE), hits_base, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_BLOCK_NUM), block_num, 8)
    st.mem = store_le(st.mem, r_sess.base + bv64(_KVB_BASE_SEQ), base_seq, 8)

    box.update(
        kv_seq=kv_seq,
        ent_cap=ent_cap,
        ent_len=ent_len,
        val_cap=val_cap,
        val_used=val_used,
        state=state,
        stage_seq=stage_seq,
        puts_staged=puts_staged,
        dels_staged=dels_staged,
        commits=commits,
        hits_stage=hits_stage,
        hits_base=hits_base,
        block_num=block_num,
        base_seq=base_seq,
    )


# ---------------------------------------------------------------------------
# 1. mako_kv_batch_init
# ---------------------------------------------------------------------------
def _spec_init() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_sess = MemRegion("sess", bv64(0x1000_0000), bv64(_KVB_SIZE), writable=True)
        r_kv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=False)
        st.regions.extend([r_sess, r_kv])
        kv_seq = _fresh("kv_seq")
        st.mem = store_le(st.mem, r_kv.base + bv64(_KV_SEQ), kv_seq, 8)
        st.regs[0] = r_sess.base
        st.regs[1] = r_kv.base
        box.update(r_sess=r_sess, r_kv=r_kv, kv_seq=kv_seq)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        s = box["r_sess"].base
        m = final.mem
        return z3.And(
            load_le(m, s + bv64(_KVB_KV), 8) == entry.regs[1],
            load_le(m, s + bv64(_KVB_ENT_PTR), 8) == entry.regs[2],
            load_le(m, s + bv64(_KVB_ENT_CAP), 8) == entry.regs[3],
            load_le(m, s + bv64(_KVB_ENT_LEN), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_VAL_BUF), 8) == entry.regs[4],
            load_le(m, s + bv64(_KVB_VAL_CAP), 8) == entry.regs[5],
            load_le(m, s + bv64(_KVB_VAL_USED), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_STATE), 8) == bv64(_KVB_STATE_OPEN),
            load_le(m, s + bv64(_KVB_STAGE_SEQ), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_PUTS_STAGED), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_DELS_STAGED), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_COMMITS), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_READ_HITS_STAGE), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_READ_HITS_BASE), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_BLOCK_NUM), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_BASE_SEQ), 8) == box["kv_seq"],
        )

    return ProofSpec(name="mako_kv_batch_init", setup=setup, precond=precond, postcond=postcond)


# ---------------------------------------------------------------------------
# 2. mako_kv_batch_reset
# ---------------------------------------------------------------------------
def _spec_reset() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, sess_writable=True)
        st.regs[0] = box["r_sess"].base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        s = box["r_sess"].base
        m = final.mem
        return z3.And(
            load_le(m, s + bv64(_KVB_ENT_LEN), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_VAL_USED), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_STATE), 8) == bv64(_KVB_STATE_OPEN),
            load_le(m, s + bv64(_KVB_STAGE_SEQ), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_BASE_SEQ), 8) == box["kv_seq"],
            load_le(m, s + bv64(_KVB_COMMITS), 8) == box["commits"],
        )

    return ProofSpec(name="mako_kv_batch_reset", setup=setup, precond=precond, postcond=postcond)


# ---------------------------------------------------------------------------
# 3. mako_kv_batch_set_block
# ---------------------------------------------------------------------------
def _spec_set_block() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, sess_writable=True)
        st.regs[0] = box["r_sess"].base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        s = box["r_sess"].base
        m = final.mem
        return z3.If(
            box["state"] == bv64(_KVB_STATE_OPEN),
            z3.And(
                final.regs[0] == bv64(_MAKO_OK),
                load_le(m, s + bv64(_KVB_BLOCK_NUM), 8) == entry.regs[1],
            ),
            z3.And(
                final.regs[0] == bv64(_MAKO_ERR_INVALID),
                load_le(m, s + bv64(_KVB_BLOCK_NUM), 8) == box["block_num"],
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_set_block", setup=setup, precond=precond, postcond=postcond
    )


# ---------------------------------------------------------------------------
# 4. mako_kv_batch_savepoint
# ---------------------------------------------------------------------------
def _spec_savepoint() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, sess_writable=False)
        r_sp = MemRegion("sp_out", bv64(0x5000_0000), bv64(_KVB_SP_SIZE), writable=True)
        st.regions.append(r_sp)
        st.regs[0] = box["r_sess"].base
        st.regs[1] = r_sp.base
        box["r_sp"] = r_sp

    def precond(st: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        sp = box["r_sp"].base
        m = final.mem
        return z3.If(
            box["state"] == bv64(_KVB_STATE_OPEN),
            z3.And(
                final.regs[0] == bv64(_MAKO_OK),
                load_le(m, sp + bv64(_KVB_SP_ENT_LEN), 8) == box["ent_len"],
                load_le(m, sp + bv64(_KVB_SP_VAL_USED), 8) == box["val_used"],
                load_le(m, sp + bv64(_KVB_SP_STAGE_SEQ), 8) == box["stage_seq"],
                load_le(m, sp + bv64(_KVB_SP_BLOCK_NUM), 8) == box["block_num"],
            ),
            final.regs[0] == bv64(_MAKO_ERR_INVALID),
        )

    return ProofSpec(
        name="mako_kv_batch_savepoint", setup=setup, precond=precond, postcond=postcond
    )


# ---------------------------------------------------------------------------
# 5. mako_kv_batch_rollback
# ---------------------------------------------------------------------------
def _spec_rollback() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, sess_writable=True)
        r_sp = MemRegion("sp_in", bv64(0x5000_0000), bv64(_KVB_SP_SIZE), writable=False)
        st.regions.append(r_sp)
        sp_el, sp_vu, sp_sq, sp_bn = (
            _fresh("sp_el"), _fresh("sp_vu"), _fresh("sp_sq"), _fresh("sp_bn")
        )
        st.mem = store_le(st.mem, r_sp.base + bv64(_KVB_SP_ENT_LEN), sp_el, 8)
        st.mem = store_le(st.mem, r_sp.base + bv64(_KVB_SP_VAL_USED), sp_vu, 8)
        st.mem = store_le(st.mem, r_sp.base + bv64(_KVB_SP_STAGE_SEQ), sp_sq, 8)
        st.mem = store_le(st.mem, r_sp.base + bv64(_KVB_SP_BLOCK_NUM), sp_bn, 8)
        st.regs[0] = box["r_sess"].base
        st.regs[1] = r_sp.base
        box.update(r_sp=r_sp, sp_el=sp_el, sp_vu=sp_vu, sp_sq=sp_sq, sp_bn=sp_bn)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        s = box["r_sess"].base
        m = final.mem
        valid = z3.And(
            box["state"] == bv64(_KVB_STATE_OPEN),
            z3.ULE(box["sp_el"], box["ent_len"]),
            z3.ULE(box["sp_vu"], box["val_used"]),
            z3.ULE(box["sp_sq"], box["stage_seq"]),
        )
        return z3.If(
            valid,
            z3.And(
                final.regs[0] == bv64(_MAKO_OK),
                load_le(m, s + bv64(_KVB_ENT_LEN), 8) == box["sp_el"],
                load_le(m, s + bv64(_KVB_VAL_USED), 8) == box["sp_vu"],
                load_le(m, s + bv64(_KVB_STAGE_SEQ), 8) == box["sp_sq"],
                load_le(m, s + bv64(_KVB_BLOCK_NUM), 8) == box["sp_bn"],
            ),
            z3.And(
                final.regs[0] == bv64(_MAKO_ERR_INVALID),
                load_le(m, s + bv64(_KVB_ENT_LEN), 8) == box["ent_len"],
                load_le(m, s + bv64(_KVB_VAL_USED), 8) == box["val_used"],
            ),
        )

    return ProofSpec(name="mako_kv_batch_rollback", setup=setup, precond=precond, postcond=postcond)


# ---------------------------------------------------------------------------
# 6. mako_kv_batch_abort
# ---------------------------------------------------------------------------
def _spec_abort() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, sess_writable=True)
        st.regs[0] = box["r_sess"].base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        s = box["r_sess"].base
        m = final.mem
        return z3.And(
            load_le(m, s + bv64(_KVB_ENT_LEN), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_VAL_USED), 8) == bv64(0),
            load_le(m, s + bv64(_KVB_STATE), 8) == bv64(_KVB_STATE_ABORTED),
        )

    return ProofSpec(name="mako_kv_batch_abort", setup=setup, precond=precond, postcond=postcond)


# ---------------------------------------------------------------------------
# 7. mako_kv_batch_find_latest
# ---------------------------------------------------------------------------
def _spec_find_latest() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box)
        r_key = MemRegion("key", bv64(0x5000_0000), bv64(_KV_MAX_KEY), writable=False)
        st.regions.append(r_key)
        klen = _fresh("klen")
        st.regs[0] = box["r_sess"].base
        st.regs[1] = r_key.base
        st.regs[2] = klen
        box.update(r_key=r_key, klen=klen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ent_len"], bv64(_MAX_ENT))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_bytes_eq":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "fl_eq_a", _in_reg(st.regs[0], st.regs[2], box["r_ents"]))
        _add_ob(st, obs, "fl_eq_b", _in_reg(st.regs[1], st.regs[2], box["r_key"]))
        clobber_caller_saved(st, "fl_eq")
        rv = _fresh("eq")
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        conds = _saved_frame(st, entry, 6, 64)
        conds.extend(
            [
                st.regs[19] == box["r_ents"].base,
                st.regs[21] == box["r_key"].base,
                st.regs[22] == box["klen"],
                z3.ULE(box["klen"], bv64(_KV_MAX_KEY)),
                z3.ULE(st.regs[20], box["ent_len"]),
                z3.ULE(box["ent_len"], bv64(_MAX_ENT)),
            ]
        )
        return z3.And(*conds)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        bad = z3.Or(box["ent_len"] == bv64(0), z3.UGT(box["klen"], bv64(_KV_MAX_KEY)))
        return z3.If(
            bad,
            final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            z3.Or(
                final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
                z3.ULT(final.regs[0], box["ent_len"]),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_find_latest",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Lkvb_fl_loop",
                invariant=inv,
                variant=lambda _e, st: st.regs[20],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 20, 23, 24,
                ),
                havoc_sp=True,
                havoc_mem=False,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 8. mako_kv_batch_is_latest
# ---------------------------------------------------------------------------
def _spec_is_latest() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box)
        idx = _fresh("idx")
        st.regs[0] = box["r_sess"].base
        st.regs[1] = idx
        box["idx"] = idx

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ent_len"], bv64(_MAX_ENT))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_batch_find_latest":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "il_sess", st.regs[0] == box["r_sess"].base)
        _add_ob(st, obs, "il_key", _in_reg(st.regs[1], st.regs[2], box["r_ents"]))
        _add_ob(st, obs, "il_klen", z3.ULE(st.regs[2], bv64(_KV_MAX_KEY)))
        clobber_caller_saved(st, "il_fl")
        st.regs[0] = _fresh("il_fl")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        return z3.If(
            z3.UGE(box["idx"], box["ent_len"]),
            final.regs[0] == bv64(0),
            z3.Or(final.regs[0] == bv64(0), final.regs[0] == bv64(1)),
        )

    return ProofSpec(
        name="mako_kv_batch_is_latest",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 9. mako_kv_batch_put
# ---------------------------------------------------------------------------
def _spec_put() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, sess_writable=True, ents_writable=True, vbuf_writable=True)
        r_key = MemRegion("key", bv64(0x5000_0000), bv64(_KV_MAX_KEY), writable=False)
        r_val = MemRegion("val", bv64(0x6000_0000), bv64(_KV_MAX_VAL), writable=False)
        st.regions.extend([r_key, r_val])
        klen, vlen = _fresh("klen"), _fresh("vlen")
        st.regs[0] = box["r_sess"].base
        st.regs[1] = r_key.base
        st.regs[2] = klen
        st.regs[3] = r_val.base
        st.regs[4] = vlen
        box.update(r_key=r_key, r_val=r_val, klen=klen, vlen=vlen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["ent_cap"], bv64(_MAX_ENT)),
            z3.ULE(box["val_cap"], bv64(_MAX_VAL_CAP)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_memcpy":
            raise AssertionError(f"unexpected call {target}")
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        in_ek = z3.And(_in_reg(dst, n, box["r_ents"]), _in_reg(src, n, box["r_key"]))
        in_vb = z3.And(_in_reg(dst, n, box["r_vbuf"]), _in_reg(src, n, box["r_val"]))
        _add_ob(st, obs, "put_memcpy_in_bounds", z3.Or(in_ek, in_vb))
        _havoc_preserve_stack(st, "put_cpy", 96)
        clobber_caller_saved(st, "put_cpy")
        st.regs[0] = n

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        s = box["r_sess"].base
        m = final.mem
        klen, vlen = box["klen"], box["vlen"]
        el, ec = box["ent_len"], box["ent_cap"]
        vu, vc = box["val_used"], box["val_cap"]
        ep = box["r_ents"].base + (el << bv64(7))
        if_inv = box["state"] != bv64(_KVB_STATE_OPEN)
        if_bnd = z3.Or(
            klen == bv64(0), z3.UGT(klen, bv64(_KV_MAX_KEY)), z3.UGT(vlen, bv64(_KV_MAX_VAL))
        )
        if_full = z3.Or(z3.UGE(el, ec), z3.UGT(vu, vc), z3.UGT(vlen, vc - vu))
        return z3.If(
            if_inv,
            final.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.If(
                if_bnd,
                final.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                z3.If(
                    if_full,
                    final.regs[0] == bv64(_MAKO_ERR_FULL),
                    z3.And(
                        final.regs[0] == bv64(_MAKO_OK),
                        load_le(m, ep + bv64(_KVB_ENT_OP), 8) == bv64(_KVB_OP_PUT),
                        load_le(m, ep + bv64(_KVB_ENT_KLEN), 8) == klen,
                        load_le(m, ep + bv64(_KVB_ENT_VAL_OFF), 8) == vu,
                        load_le(m, ep + bv64(_KVB_ENT_VAL_LEN), 8) == vlen,
                        load_le(m, ep + bv64(_KVB_ENT_SEQ), 8) == box["stage_seq"] + bv64(1),
                        load_le(m, ep + bv64(_KVB_ENT_FLAGS), 8) == bv64(0),
                        load_le(m, s + bv64(_KVB_ENT_LEN), 8) == el + bv64(1),
                        load_le(m, s + bv64(_KVB_VAL_USED), 8) == vu + vlen,
                        load_le(m, s + bv64(_KVB_STAGE_SEQ), 8) == box["stage_seq"] + bv64(1),
                        load_le(m, s + bv64(_KVB_PUTS_STAGED), 8) == box["puts_staged"] + bv64(1),
                    ),
                ),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_put",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 10. mako_kv_batch_delete
# ---------------------------------------------------------------------------
def _spec_delete() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, sess_writable=True, ents_writable=True)
        r_key = MemRegion("key", bv64(0x5000_0000), bv64(_KV_MAX_KEY), writable=False)
        st.regions.append(r_key)
        klen = _fresh("klen")
        st.regs[0] = box["r_sess"].base
        st.regs[1] = r_key.base
        st.regs[2] = klen
        box.update(r_key=r_key, klen=klen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ent_cap"], bv64(_MAX_ENT))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_memcpy":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "del_dst", _in_reg(st.regs[0], st.regs[2], box["r_ents"]))
        _add_ob(st, obs, "del_src", _in_reg(st.regs[1], st.regs[2], box["r_key"]))
        _havoc_preserve_stack(st, "del_cpy", 64)
        clobber_caller_saved(st, "del_cpy")
        st.regs[0] = st.regs[2]

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        s = box["r_sess"].base
        m = final.mem
        klen, el, ec = box["klen"], box["ent_len"], box["ent_cap"]
        ep = box["r_ents"].base + (el << bv64(7))
        return z3.If(
            box["state"] != bv64(_KVB_STATE_OPEN),
            final.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.If(
                z3.Or(klen == bv64(0), z3.UGT(klen, bv64(_KV_MAX_KEY))),
                final.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                z3.If(
                    z3.UGE(el, ec),
                    final.regs[0] == bv64(_MAKO_ERR_FULL),
                    z3.And(
                        final.regs[0] == bv64(_MAKO_OK),
                        load_le(m, ep + bv64(_KVB_ENT_OP), 8) == bv64(_KVB_OP_DEL),
                        load_le(m, ep + bv64(_KVB_ENT_KLEN), 8) == klen,
                        load_le(m, ep + bv64(_KVB_ENT_VAL_OFF), 8) == bv64(0),
                        load_le(m, ep + bv64(_KVB_ENT_VAL_LEN), 8) == bv64(0),
                        load_le(m, ep + bv64(_KVB_ENT_SEQ), 8) == box["stage_seq"] + bv64(1),
                        load_le(m, ep + bv64(_KVB_ENT_FLAGS), 8) == bv64(0),
                        load_le(m, s + bv64(_KVB_ENT_LEN), 8) == el + bv64(1),
                        load_le(m, s + bv64(_KVB_STAGE_SEQ), 8) == box["stage_seq"] + bv64(1),
                        load_le(m, s + bv64(_KVB_DELS_STAGED), 8) == box["dels_staged"] + bv64(1),
                    ),
                ),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_delete",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 11. mako_kv_batch_read_stage_val
# ---------------------------------------------------------------------------
def _spec_read_stage_val() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box)
        r_out = MemRegion("out_val", bv64(0x7000_0000), bv64(_MAX_BUF), writable=True)
        st.regions.append(r_out)
        idx, out_cap = _fresh("idx"), _fresh("out_cap")
        st.regs[0] = box["r_sess"].base
        st.regs[1] = idx
        st.regs[2] = r_out.base
        st.regs[3] = out_cap
        box.update(r_out=r_out, idx=idx, out_cap=out_cap)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["ent_len"], bv64(_MAX_ENT)),
            z3.ULE(box["val_cap"], bv64(_MAX_VAL_CAP)),
            z3.ULE(box["out_cap"], bv64(_MAX_BUF)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_memcpy":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "rsv_dst", _in_reg(st.regs[0], st.regs[2], box["r_out"]))
        _add_ob(st, obs, "rsv_src", _in_reg(st.regs[1], st.regs[2], box["r_vbuf"]))
        _havoc_preserve_stack(st, "rsv_cpy", 32)
        clobber_caller_saved(st, "rsv_cpy")
        st.regs[0] = st.regs[2]

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        idx = box["idx"]
        ep = box["r_ents"].base + (idx << bv64(7))
        op = load_le(entry.mem, ep + bv64(_KVB_ENT_OP), 8)
        voff = load_le(entry.mem, ep + bv64(_KVB_ENT_VAL_OFF), 8)
        vlen = load_le(entry.mem, ep + bv64(_KVB_ENT_VAL_LEN), 8)
        vc = box["val_cap"]
        return z3.If(
            z3.UGE(idx, box["ent_len"]),
            final.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.If(
                op == bv64(_KVB_OP_DEL),
                final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
                z3.If(
                    op != bv64(_KVB_OP_PUT),
                    final.regs[0] == bv64(_MAKO_ERR_INVALID),
                    z3.If(
                        z3.Or(
                            z3.UGT(vlen, box["out_cap"]),
                            z3.UGT(voff, vc),
                            z3.UGT(vlen, vc - voff),
                        ),
                        final.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                        final.regs[0] == vlen,
                    ),
                ),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_read_stage_val",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 12. mako_kv_batch_read_base_slot
# ---------------------------------------------------------------------------
def _spec_read_base_slot() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_kv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=False)
        r_vt = MemRegion("vt", bv64(0x2100_0000), bv64(_IO_VT_SIZE), writable=False)
        r_idx = MemRegion("idx", bv64(0x2200_0000), bv64(_MAX_IDX * _KV_IDX_SIZE), writable=False)
        r_out = MemRegion("out_val", bv64(0x7000_0000), bv64(_MAX_BUF), writable=True)
        st.regions.extend([r_kv, r_vt, r_idx, r_out])
        idx_len, slot, out_cap = _fresh("idx_len"), _fresh("slot"), _fresh("out_cap")
        st.mem = store_le(st.mem, r_kv.base + bv64(_KV_VT), r_vt.base, 8)
        st.mem = store_le(st.mem, r_kv.base + bv64(_KV_IDX_PTR), r_idx.base, 8)
        st.mem = store_le(st.mem, r_kv.base + bv64(_KV_IDX_LEN), idx_len, 8)
        st.regs[0] = r_kv.base
        st.regs[1] = slot
        st.regs[2] = r_out.base
        st.regs[3] = out_cap
        box.update(
            r_kv=r_kv, r_vt=r_vt, r_idx=r_idx, r_out=r_out,
            idx_len=idx_len, slot=slot, out_cap=out_cap,
        )

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)), z3.ULE(box["out_cap"], bv64(_MAX_BUF))
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_io_disk_read":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "rbs_vt", st.regs[0] == box["r_vt"].base)
        _add_ob(st, obs, "rbs_out", _in_reg(st.regs[2], st.regs[3], box["r_out"]))
        _havoc_preserve_stack(st, "rbs_dr", 32)
        clobber_caller_saved(st, "rbs_dr")
        st.regs[0] = _fresh("dr_ret")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        slot = box["slot"]
        ep = box["r_idx"].base + (slot << bv64(7))
        flags = load_le(entry.mem, ep + bv64(_KV_IDX_FLAGS), 8)
        vlen = load_le(entry.mem, ep + bv64(_KV_IDX_VAL_LEN), 8)
        return z3.If(
            z3.UGE(slot, box["idx_len"]),
            final.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.If(
                (flags & bv64(1)) == bv64(0),
                final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
                z3.If(
                    z3.UGT(vlen, box["out_cap"]),
                    final.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                    z3.If(
                        vlen == bv64(0),
                        final.regs[0] == bv64(0),
                        z3.Or(final.regs[0] == vlen, final.regs[0] == bv64(_MAKO_ERR_IO)),
                    ),
                ),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_read_base_slot",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 13. mako_kv_batch_get
# ---------------------------------------------------------------------------
def _spec_get() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, sess_writable=True)
        r_key = MemRegion("key", bv64(0x5000_0000), bv64(_KV_MAX_KEY), writable=False)
        r_out = MemRegion("out_val", bv64(0x7000_0000), bv64(_MAX_BUF), writable=True)
        st.regions.extend([r_key, r_out])
        klen, out_cap = _fresh("klen"), _fresh("out_cap")
        st.regs[0] = box["r_sess"].base
        st.regs[1] = r_key.base
        st.regs[2] = klen
        st.regs[3] = r_out.base
        st.regs[4] = out_cap
        box.update(r_key=r_key, r_out=r_out, klen=klen, out_cap=out_cap)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["out_cap"], bv64(_MAX_BUF))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_batch_find_latest":
            _add_ob(st, obs, "get_fl_sess", st.regs[0] == box["r_sess"].base)
            _add_ob(
                st, obs, "get_fl_klen",
                z3.And(st.regs[2] != bv64(0), z3.ULE(st.regs[2], bv64(_KV_MAX_KEY))),
            )
            clobber_caller_saved(st, "get_fl")
            st.regs[0] = _fresh("get_idx")
            return
        if target == "mako_kv_batch_read_stage_val":
            _add_ob(st, obs, "get_rsv_sess", st.regs[0] == box["r_sess"].base)
            _add_ob(st, obs, "get_rsv_out", st.regs[2] == box["r_out"].base)
            _havoc_preserve_stack(st, "get_rsv", 80)
            clobber_caller_saved(st, "get_rsv")
            rv = _fresh("rsv_rv")
            st.path_conds.append(
                z3.Or(
                    z3.ULE(rv, bv64(_MAX_BUF)),
                    rv == bv64(_MAKO_ERR_NOT_FOUND),
                    rv == bv64(_MAKO_ERR_BOUNDS),
                    rv == bv64(_MAKO_ERR_INVALID),
                )
            )
            st.regs[0] = rv
            return
        if target == "mako_kv_get":
            _add_ob(st, obs, "get_kv", st.regs[0] == box["r_kv"].base)
            _add_ob(st, obs, "get_kv_out", st.regs[3] == box["r_out"].base)
            _havoc_preserve_stack(st, "get_kv", 80)
            clobber_caller_saved(st, "get_kv")
            rv = _fresh("kvget_rv")
            st.path_conds.append(
                z3.Or(
                    z3.ULE(rv, bv64(_MAX_BUF)),
                    rv == bv64(_MAKO_ERR_NOT_FOUND),
                    rv == bv64(_MAKO_ERR_BOUNDS),
                    rv == bv64(_MAKO_ERR_IO),
                )
            )
            st.regs[0] = rv
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        s = box["r_sess"].base
        m = final.mem
        hs0, hb0 = box["hits_stage"], box["hits_base"]
        hs1 = load_le(m, s + bv64(_KVB_READ_HITS_STAGE), 8)
        hb1 = load_le(m, s + bv64(_KVB_READ_HITS_BASE), 8)
        bad = z3.Or(box["klen"] == bv64(0), z3.UGT(box["klen"], bv64(_KV_MAX_KEY)))
        r0 = final.regs[0]
        valid_ret = z3.Or(
            z3.ULE(r0, bv64(_MAX_BUF)),
            r0 == bv64(_MAKO_ERR_NOT_FOUND),
            r0 == bv64(_MAKO_ERR_BOUNDS),
            r0 == bv64(_MAKO_ERR_IO),
            r0 == bv64(_MAKO_ERR_INVALID),
        )
        hits_ok = z3.Or(
            z3.And(hs1 == hs0 + bv64(1), hb1 == hb0),
            z3.And(hs1 == hs0, hb1 == hb0 + bv64(1)),
            z3.And(hs1 == hs0, hb1 == hb0),
        )
        return z3.If(bad, r0 == bv64(_MAKO_ERR_BOUNDS), z3.And(valid_ret, hits_ok))

    return ProofSpec(
        name="mako_kv_batch_get",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 14. mako_kv_batch_exists
# ---------------------------------------------------------------------------
def _spec_exists() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, with_idx=True)
        r_key = MemRegion("key", bv64(0x5000_0000), bv64(_KV_MAX_KEY), writable=False)
        st.regions.append(r_key)
        klen = _fresh("klen")
        st.regs[0] = box["r_sess"].base
        st.regs[1] = r_key.base
        st.regs[2] = klen
        box.update(r_key=r_key, klen=klen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["ent_len"], bv64(_MAX_ENT)),
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_batch_find_latest":
            _add_ob(st, obs, "ex_fl_sess", st.regs[0] == box["r_sess"].base)
            clobber_caller_saved(st, "ex_fl")
            st.regs[0] = _fresh("ex_fl_rv")
            return
        if target == "mako_kv_index_find":
            _add_ob(st, obs, "ex_if_kv", st.regs[0] == box["r_kv"].base)
            clobber_caller_saved(st, "ex_if")
            st.regs[0] = _fresh("ex_if_rv")
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        bad = z3.Or(box["klen"] == bv64(0), z3.UGT(box["klen"], bv64(_KV_MAX_KEY)))
        return z3.If(
            bad,
            final.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.Or(final.regs[0] == bv64(0), final.regs[0] == bv64(1)),
        )

    return ProofSpec(
        name="mako_kv_batch_exists",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 15. mako_kv_batch_count_new_keys
# ---------------------------------------------------------------------------
def _spec_count_new_keys() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box)
        st.regs[0] = box["r_sess"].base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ent_len"], bv64(_MAX_ENT))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_batch_is_latest":
            _add_ob(st, obs, "cnk_il_sess", st.regs[0] == box["r_sess"].base)
            clobber_caller_saved(st, "cnk_il")
            rv = _fresh("cnk_il")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
            st.regs[0] = rv
            return
        if target == "mako_kv_index_find":
            _add_ob(st, obs, "cnk_if_kv", st.regs[0] == box["r_kv"].base)
            _add_ob(st, obs, "cnk_if_key", _in_reg(st.regs[1], st.regs[2], box["r_ents"]))
            clobber_caller_saved(st, "cnk_if")
            st.regs[0] = _fresh("cnk_slot")
            return
        raise AssertionError(f"unexpected call {target}")

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        conds = _saved_frame(st, entry, 6, 64)
        conds.extend(
            [
                st.regs[19] == box["r_sess"].base,
                st.regs[20] == box["r_kv"].base,
                st.regs[21] == box["r_ents"].base,
                st.regs[22] == box["ent_len"],
                z3.ULE(st.regs[23], box["ent_len"]),
                z3.ULE(st.regs[24], st.regs[23]),
                z3.ULE(box["ent_len"], bv64(_MAX_ENT)),
            ]
        )
        return z3.And(*conds)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        return z3.ULE(final.regs[0], box["ent_len"])

    return ProofSpec(
        name="mako_kv_batch_count_new_keys",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Lkvb_cnk_loop",
                invariant=inv,
                variant=lambda _e, st: st.regs[22] - st.regs[23],
                havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 23, 24),
                havoc_sp=True,
                havoc_mem=False,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 16. mako_kv_batch_validate_entry
# ---------------------------------------------------------------------------
def _spec_validate_entry() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box)
        idx = _fresh("idx")
        st.regs[0] = box["r_sess"].base
        st.regs[1] = idx
        box["idx"] = idx

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ent_len"], bv64(_MAX_ENT))

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        idx = box["idx"]
        ep = box["r_ents"].base + (idx << bv64(7))
        op = load_le(entry.mem, ep + bv64(_KVB_ENT_OP), 8)
        klen = load_le(entry.mem, ep + bv64(_KVB_ENT_KLEN), 8)
        voff = load_le(entry.mem, ep + bv64(_KVB_ENT_VAL_OFF), 8)
        vlen = load_le(entry.mem, ep + bv64(_KVB_ENT_VAL_LEN), 8)
        vc = box["val_cap"]
        return z3.If(
            z3.UGE(idx, box["ent_len"]),
            final.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.If(
                z3.Or(klen == bv64(0), z3.UGT(klen, bv64(_KV_MAX_KEY))),
                final.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                z3.If(
                    op == bv64(_KVB_OP_DEL),
                    final.regs[0] == bv64(_MAKO_OK),
                    z3.If(
                        op != bv64(_KVB_OP_PUT),
                        final.regs[0] == bv64(_MAKO_ERR_INVALID),
                        z3.If(
                            z3.Or(
                                z3.UGT(vlen, bv64(_KV_MAX_VAL)),
                                z3.UGT(voff, vc),
                                z3.UGT(vlen, vc - voff),
                            ),
                            final.regs[0] == bv64(_MAKO_ERR_BOUNDS),
                            final.regs[0] == bv64(_MAKO_OK),
                        ),
                    ),
                ),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_validate_entry", setup=setup, precond=precond, postcond=postcond
    )


# ---------------------------------------------------------------------------
# 17. mako_kv_batch_validate_commit
# ---------------------------------------------------------------------------
def _spec_validate_commit() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, with_idx=True)
        st.regs[0] = box["r_sess"].base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ent_cap"], bv64(_MAX_ENT))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_batch_is_latest":
            _add_ob(st, obs, "vc_il_sess", st.regs[0] == box["r_sess"].base)
            clobber_caller_saved(st, "vc_il")
            rv = _fresh("vc_il")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
            st.regs[0] = rv
            return
        if target == "mako_kv_batch_validate_entry":
            _add_ob(st, obs, "vc_ve_sess", st.regs[0] == box["r_sess"].base)
            clobber_caller_saved(st, "vc_ve")
            rv = _fresh("vc_ve")
            st.path_conds.append(
                z3.Or(
                    rv == bv64(_MAKO_OK),
                    rv == bv64(_MAKO_ERR_BOUNDS),
                    rv == bv64(_MAKO_ERR_INVALID),
                )
            )
            st.regs[0] = rv
            return
        if target == "mako_kv_batch_count_new_keys":
            _add_ob(st, obs, "vc_cnk_sess", st.regs[0] == box["r_sess"].base)
            clobber_caller_saved(st, "vc_cnk")
            st.regs[0] = _fresh("vc_nk")
            return
        raise AssertionError(f"unexpected call {target}")

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        conds = _saved_frame(st, entry, 4, 48)
        conds.extend(
            [
                st.regs[19] == box["r_sess"].base,
                st.regs[20] == box["ent_len"],
                st.regs[21] == box["idx_cap"] - box["idx_len"],
                z3.ULE(st.regs[22], box["ent_len"]),
                z3.ULE(box["ent_len"], bv64(_MAX_ENT)),
                box["state"] == bv64(_KVB_STATE_OPEN),
                z3.ULE(box["ent_len"], box["ent_cap"]),
                z3.ULE(box["val_used"], box["val_cap"]),
                box["kv_seq"] == box["base_seq"],
                z3.ULE(box["idx_len"], box["idx_cap"]),
            ]
        )
        return z3.And(*conds)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        bad_hdr = z3.Or(
            box["state"] != bv64(_KVB_STATE_OPEN),
            z3.UGT(box["ent_len"], box["ent_cap"]),
            z3.UGT(box["val_used"], box["val_cap"]),
            box["kv_seq"] != box["base_seq"],
            z3.UGT(box["idx_len"], box["idx_cap"]),
        )
        r0 = final.regs[0]
        return z3.If(
            bad_hdr,
            r0 == bv64(_MAKO_ERR_INVALID),
            z3.Or(
                r0 == bv64(_MAKO_OK),
                r0 == bv64(_MAKO_ERR_FULL),
                r0 == bv64(_MAKO_ERR_BOUNDS),
                r0 == bv64(_MAKO_ERR_INVALID),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_validate_commit",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Lkvb_vc_loop",
                invariant=inv,
                variant=lambda _e, st: st.regs[20] - st.regs[22],
                havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 22),
                havoc_sp=True,
                havoc_mem=False,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 18. mako_kv_batch_apply_one
# ---------------------------------------------------------------------------
def _spec_apply_one() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, kv_writable=True)
        idx = _fresh("idx")
        st.regs[0] = box["r_sess"].base
        st.regs[1] = idx
        box["idx"] = idx

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["ent_len"], bv64(_MAX_ENT)),
            z3.ULE(box["val_cap"], bv64(_MAX_VAL_CAP)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_batch_is_latest":
            _add_ob(st, obs, "ao_il_sess", st.regs[0] == box["r_sess"].base)
            clobber_caller_saved(st, "ao_il")
            rv = _fresh("ao_il")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
            st.regs[0] = rv
            return
        if target == "mako_kv_put":
            _add_ob(st, obs, "ao_put_kv", st.regs[0] == box["r_kv"].base)
            _add_ob(st, obs, "ao_put_key", _in_reg(st.regs[1], st.regs[2], box["r_ents"]))
            _add_ob(st, obs, "ao_put_val", _in_reg(st.regs[3], st.regs[4], box["r_vbuf"]))
            _havoc_preserve_stack(st, "ao_put", 64)
            clobber_caller_saved(st, "ao_put")
            rv = _fresh("ao_put")
            st.path_conds.append(
                z3.Or(
                    rv == bv64(_MAKO_OK),
                    rv == bv64(_MAKO_ERR_BOUNDS),
                    rv == bv64(_MAKO_ERR_FULL),
                    rv == bv64(_MAKO_ERR_IO),
                )
            )
            st.regs[0] = rv
            return
        if target == "mako_kv_delete":
            _add_ob(st, obs, "ao_del_kv", st.regs[0] == box["r_kv"].base)
            _add_ob(st, obs, "ao_del_key", _in_reg(st.regs[1], st.regs[2], box["r_ents"]))
            _havoc_preserve_stack(st, "ao_del", 64)
            clobber_caller_saved(st, "ao_del")
            rv = _fresh("ao_del")
            st.path_conds.append(
                z3.Or(rv == bv64(_MAKO_OK), rv == bv64(_MAKO_ERR_BOUNDS), rv == bv64(_MAKO_ERR_IO))
            )
            st.regs[0] = rv
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        return z3.If(
            z3.UGE(box["idx"], box["ent_len"]),
            r0 == bv64(_MAKO_ERR_BOUNDS),
            z3.Or(
                r0 == bv64(_MAKO_OK),
                r0 == bv64(_MAKO_ERR_BOUNDS),
                r0 == bv64(_MAKO_ERR_INVALID),
                r0 == bv64(_MAKO_ERR_FULL),
                r0 == bv64(_MAKO_ERR_IO),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_apply_one",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 19. mako_kv_batch_commit
# ---------------------------------------------------------------------------
def _spec_commit() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, sess_writable=True, kv_writable=True)
        st.regs[0] = box["r_sess"].base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ent_len"], bv64(_MAX_ENT))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_batch_validate_commit":
            _add_ob(st, obs, "cm_vc_sess", st.regs[0] == box["r_sess"].base)
            clobber_caller_saved(st, "cm_vc")
            rv = _fresh("cm_vc")
            st.path_conds.append(
                z3.Or(
                    rv == bv64(_MAKO_OK),
                    rv == bv64(_MAKO_ERR_INVALID),
                    rv == bv64(_MAKO_ERR_BOUNDS),
                    rv == bv64(_MAKO_ERR_FULL),
                )
            )
            st.regs[0] = rv
            return
        if target == "mako_kv_batch_apply_one":
            _add_ob(st, obs, "cm_ao_sess", st.regs[0] == box["r_sess"].base)
            _havoc_preserve_stack(st, "cm_ao", 64)
            clobber_caller_saved(st, "cm_ao")
            rv = _fresh("cm_ao")
            st.path_conds.append(
                z3.Or(
                    rv == bv64(_MAKO_OK),
                    rv == bv64(_MAKO_ERR_BOUNDS),
                    rv == bv64(_MAKO_ERR_INVALID),
                    rv == bv64(_MAKO_ERR_FULL),
                    rv == bv64(_MAKO_ERR_IO),
                )
            )
            st.regs[0] = rv
            return
        raise AssertionError(f"unexpected call {target}")

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        conds = _saved_frame(st, entry, 5, 64)
        conds.extend(
            [
                st.regs[19] == box["r_sess"].base,
                st.regs[20] == box["r_kv"].base,
                st.regs[21] == box["ent_len"],
                st.regs[22] == box["commits"],
                z3.ULE(st.regs[23], box["ent_len"]),
                z3.ULE(box["ent_len"], bv64(_MAX_ENT)),
            ]
        )
        return z3.And(*conds)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        s = box["r_sess"].base
        kv = box["r_kv"].base
        m = final.mem
        r0 = final.regs[0]
        ok_post = z3.And(
            r0 == bv64(_MAKO_OK),
            load_le(m, s + bv64(_KVB_STATE), 8) == bv64(_KVB_STATE_COMMITTED),
            load_le(m, s + bv64(_KVB_COMMITS), 8) == box["commits"] + bv64(1),
            load_le(m, s + bv64(_KVB_BASE_SEQ), 8) == load_le(m, kv + bv64(_KV_SEQ), 8),
        )
        err_post = z3.Or(
            r0 == bv64(_MAKO_ERR_INVALID),
            r0 == bv64(_MAKO_ERR_BOUNDS),
            r0 == bv64(_MAKO_ERR_FULL),
            r0 == bv64(_MAKO_ERR_IO),
        )
        return z3.Or(ok_post, err_post)

    return ProofSpec(
        name="mako_kv_batch_commit",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Lkvb_cm_loop",
                invariant=inv,
                variant=lambda _e, st: st.regs[21] - st.regs[23],
                havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 23),
                havoc_sp=True,
                havoc_mem=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 20. mako_kv_batch_live_delta
# ---------------------------------------------------------------------------
def _spec_live_delta() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, with_idx=True)
        st.regs[0] = box["r_sess"].base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["ent_len"], bv64(_MAX_ENT)),
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_batch_is_latest":
            _add_ob(st, obs, "ld_il_sess", st.regs[0] == box["r_sess"].base)
            clobber_caller_saved(st, "ld_il")
            rv = _fresh("ld_il")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
            st.regs[0] = rv
            return
        if target == "mako_kv_index_find":
            _add_ob(st, obs, "ld_if_kv", st.regs[0] == box["r_kv"].base)
            _add_ob(st, obs, "ld_if_key", _in_reg(st.regs[1], st.regs[2], box["r_ents"]))
            clobber_caller_saved(st, "ld_if")
            st.regs[0] = _fresh("ld_slot")
            return
        raise AssertionError(f"unexpected call {target}")

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        i = st.regs[23]
        delta = st.regs[24]
        conds = _saved_frame(st, entry, 8, 80)
        conds.extend(
            [
                st.regs[19] == box["r_sess"].base,
                st.regs[20] == box["r_kv"].base,
                st.regs[21] == box["r_ents"].base,
                st.regs[22] == box["ent_len"],
                st.regs[25] == box["r_idx"].base,
                st.regs[26] == box["idx_len"],
                z3.ULE(i, box["ent_len"]),
                z3.ULE(box["ent_len"], bv64(_MAX_ENT)),
                z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
                delta <= i,
                -i <= delta,
            ]
        )
        return z3.And(*conds)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        el = box["ent_len"]
        return z3.And(final.regs[0] <= el, -el <= final.regs[0])

    return ProofSpec(
        name="mako_kv_batch_live_delta",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Lkvb_ld_loop",
                invariant=inv,
                variant=lambda _e, st: st.regs[22] - st.regs[23],
                havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 23, 24),
                havoc_sp=True,
                havoc_mem=False,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 21. mako_kv_batch_put_ver
# ---------------------------------------------------------------------------
def _spec_put_ver() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_sess = MemRegion("sess", bv64(0x1000_0000), bv64(_KVB_SIZE), writable=True)
        r_bkey = MemRegion("bkey", bv64(0x5000_0000), bv64(_KVC_MAX_BASE_KEY), writable=False)
        r_val = MemRegion("val", bv64(0x6000_0000), bv64(_KV_MAX_VAL), writable=False)
        st.regions.extend([r_sess, r_bkey, r_val])
        blen = _fresh("blen")
        st.regs[0] = r_sess.base
        st.regs[1] = r_bkey.base
        st.regs[2] = blen
        st.regs[4] = r_val.base
        box.update(r_sess=r_sess, r_bkey=r_bkey, r_val=r_val, blen=blen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_memcpy":
            _add_ob(st, obs, "pv_dst", st.regs[0] == st.sp + bv64(64))
            _add_ob(st, obs, "pv_src", _in_reg(st.regs[1], st.regs[2], box["r_bkey"]))
            _add_ob(st, obs, "pv_len", z3.ULE(st.regs[2], bv64(_KVC_MAX_BASE_KEY)))
            _havoc_preserve_stack(st, "pv_cpy", 64)
            clobber_caller_saved(st, "pv_cpy")
            st.regs[0] = st.regs[2]
            return
        if target == "mako_kv_batch_put":
            _add_ob(st, obs, "pv_put_sess", st.regs[0] == box["r_sess"].base)
            _add_ob(st, obs, "pv_put_key", st.regs[1] == st.sp + bv64(64))
            _add_ob(
                st, obs, "pv_put_klen",
                z3.And(z3.UGE(st.regs[2], bv64(8)), z3.ULE(st.regs[2], bv64(64))),
            )
            _havoc_preserve_stack(st, "pv_put", 64)
            clobber_caller_saved(st, "pv_put")
            rv = _fresh("pv_rv")
            st.path_conds.append(
                z3.Or(
                    rv == bv64(_MAKO_OK),
                    rv == bv64(_MAKO_ERR_INVALID),
                    rv == bv64(_MAKO_ERR_BOUNDS),
                    rv == bv64(_MAKO_ERR_FULL),
                )
            )
            st.regs[0] = rv
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        return z3.If(
            z3.UGT(box["blen"], bv64(_KVC_MAX_BASE_KEY)),
            r0 == bv64(_MAKO_ERR_BOUNDS),
            z3.Or(
                r0 == bv64(_MAKO_OK),
                r0 == bv64(_MAKO_ERR_INVALID),
                r0 == bv64(_MAKO_ERR_BOUNDS),
                r0 == bv64(_MAKO_ERR_FULL),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_put_ver",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 22. mako_kv_batch_del_ver
# ---------------------------------------------------------------------------
def _spec_del_ver() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_sess = MemRegion("sess", bv64(0x1000_0000), bv64(_KVB_SIZE), writable=True)
        r_bkey = MemRegion("bkey", bv64(0x5000_0000), bv64(_KVC_MAX_BASE_KEY), writable=False)
        st.regions.extend([r_sess, r_bkey])
        blen = _fresh("blen")
        st.regs[0] = r_sess.base
        st.regs[1] = r_bkey.base
        st.regs[2] = blen
        box.update(r_sess=r_sess, r_bkey=r_bkey, blen=blen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_memcpy":
            _add_ob(st, obs, "dv_dst", st.regs[0] == st.sp + bv64(48))
            _add_ob(st, obs, "dv_src", _in_reg(st.regs[1], st.regs[2], box["r_bkey"]))
            _add_ob(st, obs, "dv_len", z3.ULE(st.regs[2], bv64(_KVC_MAX_BASE_KEY)))
            _havoc_preserve_stack(st, "dv_cpy", 48)
            clobber_caller_saved(st, "dv_cpy")
            st.regs[0] = st.regs[2]
            return
        if target == "mako_kv_batch_delete":
            _add_ob(st, obs, "dv_del_sess", st.regs[0] == box["r_sess"].base)
            _add_ob(st, obs, "dv_del_key", st.regs[1] == st.sp + bv64(48))
            _add_ob(
                st, obs, "dv_del_klen",
                z3.And(z3.UGE(st.regs[2], bv64(8)), z3.ULE(st.regs[2], bv64(64))),
            )
            _havoc_preserve_stack(st, "dv_del", 48)
            clobber_caller_saved(st, "dv_del")
            rv = _fresh("dv_rv")
            st.path_conds.append(
                z3.Or(
                    rv == bv64(_MAKO_OK),
                    rv == bv64(_MAKO_ERR_INVALID),
                    rv == bv64(_MAKO_ERR_BOUNDS),
                    rv == bv64(_MAKO_ERR_FULL),
                )
            )
            st.regs[0] = rv
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        return z3.If(
            z3.UGT(box["blen"], bv64(_KVC_MAX_BASE_KEY)),
            r0 == bv64(_MAKO_ERR_BOUNDS),
            z3.Or(
                r0 == bv64(_MAKO_OK),
                r0 == bv64(_MAKO_ERR_INVALID),
                r0 == bv64(_MAKO_ERR_BOUNDS),
                r0 == bv64(_MAKO_ERR_FULL),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_del_ver",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 23. mako_kv_batch_match_ver
# ---------------------------------------------------------------------------
def _spec_match_ver() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_key = MemRegion("key", bv64(0x4000_0000), bv64(_KV_MAX_KEY), writable=False)
        r_bkey = MemRegion("bkey", bv64(0x5000_0000), bv64(_KVC_MAX_BASE_KEY), writable=False)
        r_out = MemRegion("out_blk", bv64(0x7000_0000), bv64(8), writable=True)
        st.regions.extend([r_key, r_bkey, r_out])
        klen, blen = _fresh("klen"), _fresh("blen")
        st.regs[0] = r_key.base
        st.regs[1] = klen
        st.regs[2] = r_bkey.base
        st.regs[3] = blen
        st.regs[4] = r_out.base
        box.update(r_key=r_key, r_bkey=r_bkey, r_out=r_out, klen=klen, blen=blen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_bytes_eq":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "mv_a", _in_reg(st.regs[0], st.regs[2], box["r_key"]))
        _add_ob(st, obs, "mv_b", _in_reg(st.regs[1], st.regs[2], box["r_bkey"]))
        clobber_caller_saved(st, "mv_eq")
        rv = _fresh("mv_eq")
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        blen, klen = box["blen"], box["klen"]
        bad = z3.Or(z3.UGT(blen, bv64(_KVC_MAX_BASE_KEY)), klen != blen + bv64(8))
        expected = _bswap64(load_le(entry.mem, box["r_key"].base + blen, 8))
        return z3.If(
            bad,
            final.regs[0] == bv64(0),
            z3.Or(
                final.regs[0] == bv64(0),
                z3.And(
                    final.regs[0] == bv64(1),
                    load_le(final.mem, box["r_out"].base, 8) == expected,
                ),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_match_ver",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 24. mako_kv_batch_best_stage_ver
# ---------------------------------------------------------------------------
def _spec_best_stage_ver() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box)
        r_bkey = MemRegion("bkey", bv64(0x5000_0000), bv64(_KVC_MAX_BASE_KEY), writable=False)
        r_out = MemRegion("out_blk", bv64(0x7000_0000), bv64(8), writable=True)
        st.regions.extend([r_bkey, r_out])
        blen, max_blk = _fresh("blen"), _fresh("max_blk")
        st.regs[0] = box["r_sess"].base
        st.regs[1] = r_bkey.base
        st.regs[2] = blen
        st.regs[3] = max_blk
        st.regs[4] = r_out.base
        box.update(r_bkey=r_bkey, r_out=r_out, blen=blen, max_blk=max_blk)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ent_len"], bv64(_MAX_ENT))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_batch_is_latest":
            _add_ob(st, obs, "bsv_il_sess", st.regs[0] == box["r_sess"].base)
            clobber_caller_saved(st, "bsv_il")
            rv = _fresh("bsv_il")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
            st.regs[0] = rv
            return
        if target == "mako_kv_batch_match_ver":
            _add_ob(st, obs, "bsv_mv_key", _in_reg(st.regs[0], st.regs[1], box["r_ents"]))
            _add_ob(st, obs, "bsv_mv_bkey", _in_reg(st.regs[2], st.regs[3], box["r_bkey"]))
            _add_ob(st, obs, "bsv_mv_out", st.regs[4] == st.sp + bv64(96))
            out_p = st.regs[4]
            clobber_caller_saved(st, "bsv_mv")
            rv = _fresh("bsv_mv")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
            st.mem = store_le(st.mem, out_p, _fresh("bsv_blk"), 8)
            st.regs[0] = rv
            return
        raise AssertionError(f"unexpected call {target}")

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        conds = _saved_frame(st, entry, 10, 112)
        conds.extend(
            [
                st.regs[19] == box["r_sess"].base,
                st.regs[20] == box["r_ents"].base,
                st.regs[21] == box["ent_len"],
                st.regs[22] == box["r_bkey"].base,
                st.regs[23] == box["blen"],
                st.regs[24] == box["max_blk"],
                st.regs[25] == box["r_out"].base,
                z3.ULE(box["blen"], bv64(_KVC_MAX_BASE_KEY)),
                z3.ULE(st.regs[26], box["ent_len"]),
                z3.ULE(box["ent_len"], bv64(_MAX_ENT)),
                z3.Or(
                    st.regs[27] == bv64(_MAKO_ERR_NOT_FOUND),
                    z3.And(z3.ULT(st.regs[27], st.regs[26]), z3.ULE(st.regs[28], box["max_blk"])),
                ),
            ]
        )
        return z3.And(*conds)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        bad = z3.Or(z3.UGT(box["blen"], bv64(_KVC_MAX_BASE_KEY)), box["ent_len"] == bv64(0))
        return z3.If(
            bad,
            final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            z3.Or(
                final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
                z3.And(
                    z3.ULT(final.regs[0], box["ent_len"]),
                    z3.ULE(load_le(final.mem, box["r_out"].base, 8), box["max_blk"]),
                ),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_best_stage_ver",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Lkvb_bsv_loop",
                invariant=inv,
                variant=lambda _e, st: st.regs[21] - st.regs[26],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 26, 27, 28,
                ),
                havoc_sp=True,
                havoc_mem=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 25. mako_kv_batch_best_base_ver
# ---------------------------------------------------------------------------
def _spec_best_base_ver() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, with_idx=True)
        r_cur = MemRegion("cur", bv64(0x1800_0000), bv64(_KVC_SIZE), writable=False)
        r_ord = MemRegion("ord", bv64(0x2800_0000), bv64(_MAX_ORDER * 8), writable=False)
        r_bkey = MemRegion("bkey", bv64(0x5000_0000), bv64(_KVC_MAX_BASE_KEY), writable=False)
        r_out = MemRegion("out_blk", bv64(0x7000_0000), bv64(8), writable=True)
        st.regions.extend([r_cur, r_ord, r_bkey, r_out])
        ord_len, blen, max_blk = _fresh("ord_len"), _fresh("blen"), _fresh("max_blk")
        st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_KV), box["r_kv"].base, 8)
        st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_ORDER_PTR), r_ord.base, 8)
        st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_ORDER_LEN), ord_len, 8)
        st.regs[0] = box["r_sess"].base
        st.regs[1] = r_cur.base
        st.regs[2] = r_bkey.base
        st.regs[3] = blen
        st.regs[4] = max_blk
        st.regs[5] = r_out.base
        box.update(
            r_cur=r_cur, r_ord=r_ord, r_bkey=r_bkey, r_out=r_out,
            ord_len=ord_len, blen=blen, max_blk=max_blk,
        )

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["ord_len"], bv64(_MAX_ORDER)),
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_cursor_match_ver":
            _add_ob(st, obs, "bbv_mv_kv", st.regs[0] == box["r_kv"].base)
            _add_ob(st, obs, "bbv_mv_bkey", _in_reg(st.regs[2], st.regs[3], box["r_bkey"]))
            _add_ob(st, obs, "bbv_mv_out", st.regs[4] == st.sp + bv64(136))
            out_p = st.regs[4]
            clobber_caller_saved(st, "bbv_mv")
            rv = _fresh("bbv_mv")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
            st.mem = store_le(st.mem, out_p, _fresh("bbv_blk"), 8)
            st.regs[0] = rv
            return
        if target == "mako_kv_batch_find_latest":
            _add_ob(st, obs, "bbv_fl_sess", st.regs[0] == box["r_sess"].base)
            _add_ob(st, obs, "bbv_fl_key", _in_reg(st.regs[1], st.regs[2], box["r_idx"]))
            clobber_caller_saved(st, "bbv_fl")
            st.regs[0] = _fresh("bbv_fl")
            return
        raise AssertionError(f"unexpected call {target}")

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        conds = _saved_frame(st, entry, 10, 144)
        conds.extend(
            [
                load_le(st.mem, st.sp + bv64(96), 8) == box["r_kv"].base,
                load_le(st.mem, st.sp + bv64(104), 8) == box["r_ord"].base,
                load_le(st.mem, st.sp + bv64(112), 8) == box["r_idx"].base,
                load_le(st.mem, st.sp + bv64(120), 8) == box["idx_len"],
                load_le(st.mem, st.sp + bv64(128), 8) == box["r_out"].base,
                st.regs[19] == box["r_sess"].base,
                st.regs[20] == box["ord_len"],
                st.regs[21] == box["r_bkey"].base,
                st.regs[22] == box["blen"],
                st.regs[23] == box["max_blk"],
                z3.ULE(box["blen"], bv64(_KVC_MAX_BASE_KEY)),
                z3.ULE(st.regs[24], box["ord_len"]),
                z3.ULE(box["ord_len"], bv64(_MAX_ORDER)),
                z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
                z3.Implies(st.regs[24] == bv64(0), st.regs[25] == bv64(_MAKO_ERR_NOT_FOUND)),
                z3.Or(
                    st.regs[25] == bv64(_MAKO_ERR_NOT_FOUND),
                    z3.And(
                        z3.ULT(st.regs[25], box["idx_len"]),
                        z3.ULE(st.regs[26], box["max_blk"]),
                    ),
                ),
            ]
        )
        return z3.And(*conds)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        bad = z3.Or(z3.UGT(box["blen"], bv64(_KVC_MAX_BASE_KEY)), box["ord_len"] == bv64(0))
        return z3.If(
            bad,
            final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            z3.Or(
                final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
                z3.And(
                    z3.ULT(final.regs[0], box["idx_len"]),
                    z3.ULE(load_le(final.mem, box["r_out"].base, 8), box["max_blk"]),
                ),
            ),
        )

    return ProofSpec(
        name="mako_kv_batch_best_base_ver",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Lkvb_bbv_loop",
                invariant=inv,
                variant=lambda _e, st: st.regs[20] - st.regs[24],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                    24, 25, 26, 27, 28,
                ),
                havoc_sp=True,
                havoc_mem=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 26. mako_kv_batch_version_at
# ---------------------------------------------------------------------------
def _spec_version_at() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _setup_sess_env(st, box, sess_writable=True)
        r_cur = MemRegion("cur", bv64(0x1800_0000), bv64(_KVC_SIZE), writable=False)
        r_bkey = MemRegion("bkey", bv64(0x5000_0000), bv64(_KVC_MAX_BASE_KEY), writable=False)
        r_out = MemRegion("out_val", bv64(0x7000_0000), bv64(_MAX_BUF), writable=True)
        st.regions.extend([r_cur, r_bkey, r_out])
        blen, max_blk, out_cap = _fresh("blen"), _fresh("max_blk"), _fresh("out_cap")
        st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_KV), box["r_kv"].base, 8)
        st.regs[0] = box["r_sess"].base
        st.regs[1] = r_cur.base
        st.regs[2] = r_bkey.base
        st.regs[3] = blen
        st.regs[4] = max_blk
        st.regs[5] = r_out.base
        st.regs[6] = out_cap
        box.update(
            r_cur=r_cur, r_bkey=r_bkey, r_out=r_out, blen=blen, max_blk=max_blk, out_cap=out_cap
        )

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["out_cap"], bv64(_MAX_BUF))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_batch_best_stage_ver":
            _add_ob(st, obs, "va_bsv_sess", st.regs[0] == box["r_sess"].base)
            _add_ob(st, obs, "va_bsv_out", st.regs[4] == st.sp + bv64(112))
            out_p = st.regs[4]
            clobber_caller_saved(st, "va_bsv")
            st.mem = store_le(st.mem, out_p, _fresh("va_sblk"), 8)
            st.regs[0] = _fresh("va_sidx")
            return
        if target == "mako_kv_batch_best_base_ver":
            _add_ob(st, obs, "va_bbv_sess", st.regs[0] == box["r_sess"].base)
            _add_ob(st, obs, "va_bbv_cur", st.regs[1] == box["r_cur"].base)
            _add_ob(st, obs, "va_bbv_out", st.regs[5] == st.sp + bv64(120))
            out_p = st.regs[5]
            clobber_caller_saved(st, "va_bbv")
            st.mem = store_le(st.mem, out_p, _fresh("va_bblk"), 8)
            st.regs[0] = _fresh("va_bslot")
            return
        if target == "mako_kv_batch_read_stage_val":
            _add_ob(st, obs, "va_rsv_sess", st.regs[0] == box["r_sess"].base)
            _add_ob(st, obs, "va_rsv_out", st.regs[2] == box["r_out"].base)
            _havoc_preserve_stack(st, "va_rsv", 112)
            clobber_caller_saved(st, "va_rsv")
            rv = _fresh("va_rsv_rv")
            st.path_conds.append(
                z3.Or(
                    z3.ULE(rv, bv64(_MAX_BUF)),
                    rv == bv64(_MAKO_ERR_NOT_FOUND),
                    rv == bv64(_MAKO_ERR_BOUNDS),
                    rv == bv64(_MAKO_ERR_INVALID),
                )
            )
            st.regs[0] = rv
            return
        if target == "mako_kv_batch_read_base_slot":
            _add_ob(st, obs, "va_rbs_kv", st.regs[0] == box["r_kv"].base)
            _add_ob(st, obs, "va_rbs_out", st.regs[2] == box["r_out"].base)
            _havoc_preserve_stack(st, "va_rbs", 112)
            clobber_caller_saved(st, "va_rbs")
            rv = _fresh("va_rbs_rv")
            st.path_conds.append(
                z3.Or(
                    z3.ULE(rv, bv64(_MAX_BUF)),
                    rv == bv64(_MAKO_ERR_NOT_FOUND),
                    rv == bv64(_MAKO_ERR_BOUNDS),
                    rv == bv64(_MAKO_ERR_IO),
                )
            )
            st.regs[0] = rv
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        s = box["r_sess"].base
        m = final.mem
        hs0, hb0 = box["hits_stage"], box["hits_base"]
        hs1 = load_le(m, s + bv64(_KVB_READ_HITS_STAGE), 8)
        hb1 = load_le(m, s + bv64(_KVB_READ_HITS_BASE), 8)
        r0 = final.regs[0]
        valid_ret = z3.Or(
            z3.ULE(r0, bv64(_MAX_BUF)),
            r0 == bv64(_MAKO_ERR_NOT_FOUND),
            r0 == bv64(_MAKO_ERR_BOUNDS),
            r0 == bv64(_MAKO_ERR_IO),
            r0 == bv64(_MAKO_ERR_INVALID),
        )
        hits_ok = z3.Or(
            z3.And(hs1 == hs0 + bv64(1), hb1 == hb0),
            z3.And(hs1 == hs0, hb1 == hb0 + bv64(1)),
            z3.And(hs1 == hs0, hb1 == hb0),
        )
        return z3.If(
            z3.UGT(box["blen"], bv64(_KVC_MAX_BASE_KEY)),
            r0 == bv64(_MAKO_ERR_BOUNDS),
            z3.And(valid_ret, hits_ok),
        )

    return ProofSpec(
        name="mako_kv_batch_version_at",
        setup=setup,
        precond=precond,
        postcond=postcond,
        call_handler=call_handler,
    )


for _fn in (
    _spec_init,
    _spec_reset,
    _spec_set_block,
    _spec_savepoint,
    _spec_rollback,
    _spec_abort,
    _spec_find_latest,
    _spec_is_latest,
    _spec_put,
    _spec_delete,
    _spec_read_stage_val,
    _spec_read_base_slot,
    _spec_get,
    _spec_exists,
    _spec_count_new_keys,
    _spec_validate_entry,
    _spec_validate_commit,
    _spec_apply_one,
    _spec_commit,
    _spec_live_delta,
    _spec_put_ver,
    _spec_del_ver,
    _spec_match_ver,
    _spec_best_stage_ver,
    _spec_best_base_ver,
    _spec_version_at,
):
    register_spec(_fn())
