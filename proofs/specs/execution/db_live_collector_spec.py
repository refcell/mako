"""Formal verification specs for LiveTrieCollector block-stream driver (live_collector.S).

Machine-checked Z3 proofs over assembled AArch64 machine words for all 18 functions:
  - mako_db_live_eq32, mako_db_live_init, mako_db_live_save_head, mako_db_live_load_head,
  - mako_db_live_persist_range, mako_db_live_validate_next, mako_db_live_prune,
  - mako_db_live_needs_compact, mako_db_live_compact, mako_db_live_bootstrap_genesis,
  - mako_db_live_commit_persist, mako_db_live_commit_block, mako_db_live_restore_acc,
  - mako_db_live_restore_slot, mako_db_live_materialize_db, mako_db_live_purge_kv_state,
  - mako_db_live_unwind, mako_db_live_recover.
"""
from __future__ import annotations

import z3
from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# Error codes (include/mako/errno.inc)
_MAKO_OK = 0
_MAKO_ERR_INVALID = (1 << 64) - 1
_MAKO_ERR_OVERFLOW = (1 << 64) - 2
_MAKO_ERR_BOUNDS = (1 << 64) - 4
_MAKO_ERR_CRYPTO = (1 << 64) - 15

# MakoLiveCollector offsets (src/execution/db/db.inc)
_DB_LIVE_DB = 0
_DB_LIVE_INCR = 8
_DB_LIVE_HIST = 16
_DB_LIVE_KV = 24
_DB_LIVE_RETENTION = 32
_DB_LIVE_COMPACT_THR = 40
_DB_LIVE_HAS_HEAD = 48
_DB_LIVE_HEAD_BLK = 56
_DB_LIVE_HEAD_HASH = 64
_DB_LIVE_HEAD_ROOT = 96
_DB_LIVE_SIZE = 128

# MakoLiveBlockMeta offsets
_DB_LMETA_BLKNUM = 0
_DB_LMETA_FLAGS = 8
_DB_LMETA_HASH = 32
_DB_LMETA_PARENT = 64
_DB_LMETA_ROOT = 96
_DB_LMETA_SIZE = 128

# Live flags & "LHED" marker
_DB_LIVE_F_VERIFY_ROOT = 1
_DB_LIVE_F_FULL_ARCHIVE = 2
_DB_LIVE_F_SKIP_FINAL = 4
_DB_LIVE_HEAD_KLEN = 4
_DB_LIVE_HEAD_VLEN = 72
_LHED_LE32 = 0x4445484C

# StateDB / ProofHistory / KvStore / Persist constants
_DB_ACC_PTR = 0
_DB_ACC_CAP = 8
_DB_ACC_LEN = 16
_DB_SLOT_PTR = 24
_DB_SLOT_CAP = 32
_DB_SLOT_LEN = 40
_DB_TS_LEN = 64
_DB_JRN_LEN = 120
_DB_SNAP_DEPTH = 128
_DB_STATE_SIZE = 256

_DB_ACC_FLAGS = 20
_DB_ACC_NONCE = 24
_DB_ACC_SIZE = 128
_DB_ACC_F_LIVE = 1

_DB_SLOT_FLAGS = 52
_DB_SLOT_VAL = 56
_DB_SLOT_ORIG = 88
_DB_SLOT_SIZE = 128
_DB_SLOT_F_LIVE = 1

_HIST_ENTRIES = 0
_HIST_LEN = 16
_HIST_EARLIEST = 24
_HIST_LATEST = 32
_HIST_HAS_WIN = 40
_HIST_STORE_SIZE = 64
_HIST_ENT_SIZE = 256

_KV_IDX_PTR = 8
_KV_IDX_LEN = 24
_KV_STORE_SIZE = 4416
_KV_IDX_SIZE = 128

_DB_INCR_SIZE = 64
_DB_P_ACC_KLEN = 21
_DB_P_ACC_VLEN = 104
_DB_P_SLOT_KLEN = 53

_MAX_LEN = 1024
_MAX_CAP = 1024

_SEQ = 0


def _fresh(prefix: str, bits: int = 64) -> z3.BitVecRef:
    global _SEQ
    _SEQ += 1
    return z3.BitVec(f"{prefix}_{_SEQ}", bits)


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _in_any(addr: z3.BitVecRef, length: z3.BitVecRef, regs: list[MemRegion]) -> z3.BoolRef:
    return z3.Or(*[_in_reg(addr, length, r) for r in regs])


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


def _add_ob(
    st: SymState, obs: list[tuple[str, z3.BoolRef]], name: str, cond: z3.BoolRef
) -> None:
    obs.append((name, z3.Implies(z3.And(*st.path_conds), cond)))


def _ret_err_or_ok(r0: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(r0 == bv64(_MAKO_OK), r0 < bv64(0))


# ---------------------------------------------------------------------------
# 1. mako_db_live_eq32(a, b) -> 1 iff 32 bytes equal else 0
# ---------------------------------------------------------------------------
def _spec_eq32() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("a", bv64(0x1000_0000), bv64(32), writable=False)
        rb = MemRegion("b", bv64(0x2000_0000), bv64(32), writable=False)
        st.regions.extend([ra, rb])
        st.regs[0] = ra.base
        st.regs[1] = rb.base
        box.update(ra=ra, rb=rb)

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        eq = z3.And(*[
            load_le(e.mem, box["ra"].base + bv64(8 * i), 8)
            == load_le(e.mem, box["rb"].base + bv64(8 * i), 8)
            for i in range(4)
        ])
        return r.regs[0] == z3.If(eq, bv64(1), bv64(0))

    return ProofSpec(name="mako_db_live_eq32", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 2. mako_db_live_init(lc, db, incr, hist, kv, retention, compact_thr)
# ---------------------------------------------------------------------------
def _spec_init() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=True)
        st.regions.append(rlc)
        st.regs[0] = rlc.base
        for i in range(1, 7):
            st.regs[i] = z3.BitVec(f"arg_{i}", 64)
        box["rlc"] = rlc

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        rlc = box["rlc"]
        bad = z3.Or(e.regs[1] == bv64(0), e.regs[2] == bv64(0), e.regs[3] == bv64(0))
        ok_stores = z3.And(
            r.regs[0] == bv64(_MAKO_OK),
            load_le(r.mem, rlc.base + bv64(_DB_LIVE_DB), 8) == e.regs[1],
            load_le(r.mem, rlc.base + bv64(_DB_LIVE_INCR), 8) == e.regs[2],
            load_le(r.mem, rlc.base + bv64(_DB_LIVE_HIST), 8) == e.regs[3],
            load_le(r.mem, rlc.base + bv64(_DB_LIVE_KV), 8) == e.regs[4],
            load_le(r.mem, rlc.base + bv64(_DB_LIVE_RETENTION), 8) == e.regs[5],
            load_le(r.mem, rlc.base + bv64(_DB_LIVE_COMPACT_THR), 8) == e.regs[6],
            load_le(r.mem, rlc.base + bv64(_DB_LIVE_HAS_HEAD), 8) == bv64(0),
            load_le(r.mem, rlc.base + bv64(_DB_LIVE_HEAD_BLK), 8) == bv64(0),
            *[
                load_le(r.mem, rlc.base + bv64(_DB_LIVE_HEAD_HASH + 8 * i), 8) == bv64(0)
                for i in range(8)
            ],
        )
        return z3.If(bad, r.regs[0] == bv64(_MAKO_ERR_INVALID), ok_stores)

    return ProofSpec(name="mako_db_live_init", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 3. mako_db_live_save_head(kv, lc) -> mako_kv_put(kv, "LHED", 4, val72, 72)
# ---------------------------------------------------------------------------
def _spec_save_head() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rkv = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=True)
        rlc = MemRegion("lc", bv64(0x2000_0000), bv64(_DB_LIVE_SIZE), writable=False)
        st.regions.extend([rkv, rlc])
        st.regs[0] = rkv.base
        st.regs[1] = rlc.base
        box.update(rkv=rkv, rlc=rlc, put_ret=z3.BitVec("sh_put_ret", 64))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_copy32":
            _add_ob(st, obs, "cp_src", _in_reg(st.regs[1], bv64(32), box["rlc"]))
            _add_ob(
                st,
                obs,
                "cp_dst",
                z3.And(
                    z3.UGE(st.regs[0], st.sp + bv64(56)),
                    z3.ULE(st.regs[0] + bv64(32), st.sp + bv64(120)),
                ),
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "sh_cp", 56)
        elif target == "mako_kv_put":
            _add_ob(st, obs, "put_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "put_klen", st.regs[2] == bv64(_DB_LIVE_HEAD_KLEN))
            _add_ob(
                st, obs, "put_key", load_le(st.mem, st.regs[1], 4) == z3.BitVecVal(_LHED_LE32, 32)
            )
            _add_ob(st, obs, "put_vptr", st.regs[3] == st.sp + bv64(48))
            _add_ob(st, obs, "put_vlen", st.regs[4] == bv64(_DB_LIVE_HEAD_VLEN))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "sh_put", 56)
            st.regs[0] = box["put_ret"]
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        return z3.And(
            r.regs[0] == box["put_ret"],
            load_le(r.mem, e.sp - bv64(96), 8)
            == load_le(e.mem, box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8),
        )

    return ProofSpec(
        name="mako_db_live_save_head", setup=setup, postcond=post, call_handler=call_handler
    )


# ---------------------------------------------------------------------------
# 4. mako_db_live_load_head(kv, out_blk, out_hash, out_root) -> OK|INV|err
# ---------------------------------------------------------------------------
def _spec_load_head() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rkv = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=False)
        rblk = MemRegion("out_blk", bv64(0x2000_0000), bv64(8), writable=True)
        rhash = MemRegion("out_hash", bv64(0x2100_0000), bv64(32), writable=True)
        rroot = MemRegion("out_root", bv64(0x2200_0000), bv64(32), writable=True)
        st.regions.extend([rkv, rblk, rhash, rroot])
        st.regs[0] = rkv.base
        st.regs[1] = rblk.base
        st.regs[2] = rhash.base
        st.regs[3] = rroot.base
        box.update(
            rkv=rkv,
            rblk=rblk,
            rhash=rhash,
            rroot=rroot,
            get_ret=z3.BitVec("lh_get_ret", 64),
            blk_val=z3.BitVec("lh_blk_val", 64),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_get":
            _add_ob(st, obs, "get_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "get_klen", st.regs[2] == bv64(_DB_LIVE_HEAD_KLEN))
            _add_ob(
                st, obs, "get_key", load_le(st.mem, st.regs[1], 4) == z3.BitVecVal(_LHED_LE32, 32)
            )
            _add_ob(st, obs, "get_vcap", st.regs[4] == bv64(_DB_LIVE_HEAD_VLEN))
            dst = st.regs[3]
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "lh_get", 48)
            st.mem = store_le(st.mem, dst, box["blk_val"], 8)
            st.regs[0] = box["get_ret"]
        elif target == "mako_db_copy32":
            _add_ob(st, obs, "cp_dst", _in_any(st.regs[0], bv64(32), [box["rhash"], box["rroot"]]))
            _add_ob(
                st,
                obs,
                "cp_src",
                z3.And(
                    z3.UGE(st.regs[1], st.sp + bv64(72)),
                    z3.ULE(st.regs[1] + bv64(32), st.sp + bv64(136)),
                ),
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "lh_cp", 48, [(box["rblk"].base, 8)])
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        get_ret = box["get_ret"]
        neg = z3.Extract(63, 63, get_ret) == z3.BitVecVal(1, 1)
        exact = get_ret == bv64(_DB_LIVE_HEAD_VLEN)
        return z3.If(
            neg,
            r.regs[0] == get_ret,
            z3.If(
                exact,
                z3.And(
                    r.regs[0] == bv64(_MAKO_OK),
                    load_le(r.mem, box["rblk"].base, 8) == box["blk_val"],
                ),
                r.regs[0] == bv64(_MAKO_ERR_INVALID),
            ),
        )

    return ProofSpec(
        name="mako_db_live_load_head", setup=setup, postcond=post, call_handler=call_handler
    )


# ---------------------------------------------------------------------------
# 5. mako_db_live_persist_range(kv, hist, start_idx) -> MAKO_OK | err
# ---------------------------------------------------------------------------
def _spec_persist_range() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rkv = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=True)
        rhist = MemRegion("hist", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=False)
        rents = MemRegion(
            "entries", bv64(0x3000_0000), bv64(_MAX_LEN * _HIST_ENT_SIZE), writable=False
        )
        st.regions.extend([rkv, rhist, rents])
        st.regs[0] = rkv.base
        st.regs[1] = rhist.base
        st.regs[2] = z3.BitVec("start_idx", 64)
        st.mem = store_le(st.mem, rhist.base + bv64(_HIST_ENTRIES), rents.base, 8)
        hlen = z3.BitVec("h_len", 64)
        st.mem = store_le(st.mem, rhist.base + bv64(_HIST_LEN), hlen, 8)
        box.update(rkv=rkv, rhist=rhist, rents=rents, hlen=hlen)

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["hlen"], bv64(_MAX_LEN))

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 5, 64),
            st.regs[19] == box["rkv"].base,
            st.regs[20] == box["rhist"].base,
            st.regs[21] == box["rents"].base,
            st.regs[22] == box["hlen"],
            z3.ULE(st.regs[23], st.regs[22]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_hist_save_entry":
            _add_ob(st, obs, "se_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "se_ent", _in_reg(st.regs[1], bv64(_HIST_ENT_SIZE), box["rents"]))
        elif target == "mako_db_hist_save_window":
            _add_ob(st, obs, "sw_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "sw_hist", st.regs[1] == box["rhist"].base)
        else:
            raise AssertionError(f"unexpected call {target}")
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "pr", 64)
        res = _fresh("pr_rc")
        st.path_conds.append(_ret_err_or_ok(res))
        st.regs[0] = res

    return ProofSpec(
        name="mako_db_live_persist_range",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Ldlpr_loop",
                invariant=loop_inv,
                variant=lambda _e, st: st.regs[22] - st.regs[23],
                havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 19, 20, 21, 22, 23, 29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 6. mako_db_live_validate_next(lc, meta) -> OK | INV | BOUNDS | OVERFLOW
# ---------------------------------------------------------------------------
def _spec_validate_next() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=False)
        rmeta = MemRegion("meta", bv64(0x2000_0000), bv64(_DB_LMETA_SIZE), writable=False)
        st.regions.extend([rlc, rmeta])
        st.regs[0] = rlc.base
        st.regs[1] = rmeta.base
        box.update(rlc=rlc, rmeta=rmeta, eq_ret=z3.BitVec("vn_eq_ret", 64))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_db_live_eq32", f"unexpected call {target}"
        _add_ob(st, obs, "eq_h", st.regs[0] == box["rlc"].base + bv64(_DB_LIVE_HEAD_HASH))
        _add_ob(st, obs, "eq_p", st.regs[1] == box["rmeta"].base + bv64(_DB_LMETA_PARENT))
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "vn_eq", 16)
        st.regs[0] = box["eq_ret"]

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        has_head = load_le(e.mem, box["rlc"].base + bv64(_DB_LIVE_HAS_HEAD), 8)
        head_blk = load_le(e.mem, box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8)
        blk_num = load_le(e.mem, box["rmeta"].base + bv64(_DB_LMETA_BLKNUM), 8)
        max_u64 = bv64((1 << 64) - 1)
        expected = z3.If(
            has_head == bv64(0),
            bv64(_MAKO_ERR_INVALID),
            z3.If(
                head_blk == max_u64,
                bv64(_MAKO_ERR_OVERFLOW),
                z3.If(
                    blk_num != head_blk + bv64(1),
                    bv64(_MAKO_ERR_BOUNDS),
                    z3.If(box["eq_ret"] == bv64(1), bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID)),
                ),
            ),
        )
        return r.regs[0] == expected

    return ProofSpec(
        name="mako_db_live_validate_next", setup=setup, postcond=post, call_handler=call_handler
    )


# ---------------------------------------------------------------------------
# 7. mako_db_live_prune(lc) -> pruned_count | err
# ---------------------------------------------------------------------------
def _spec_prune() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=False)
        rhist = MemRegion("hist", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x3000_0000), bv64(_KV_STORE_SIZE), writable=True)
        st.regions.extend([rlc, rhist, rkv])
        st.regs[0] = rlc.base
        kv_ptr = z3.BitVec("pr_kv_ptr", 64)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_HIST), rhist.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_KV), kv_ptr, 8)
        box.update(
            rlc=rlc,
            rhist=rhist,
            rkv=rkv,
            kv_ptr=kv_ptr,
            p_ret=z3.BitVec("pr_p_ret", 64),
            m_ret=z3.BitVec("pr_m_ret", 64),
        )

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.Or(box["kv_ptr"] == bv64(0), box["kv_ptr"] == box["rkv"].base)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_hist_persist_prune_before":
            _add_ob(st, obs, "pp_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "pp_hist", st.regs[1] == box["rhist"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "pp", 16)
            st.regs[0] = box["p_ret"]
        elif target == "mako_hist_prune_before":
            _add_ob(st, obs, "mp_hist", st.regs[0] == box["rhist"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "mp", 16)
            st.regs[0] = box["m_ret"]
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        ret_b = load_le(e.mem, box["rlc"].base + bv64(_DB_LIVE_RETENTION), 8)
        has_h = load_le(e.mem, box["rlc"].base + bv64(_DB_LIVE_HAS_HEAD), 8)
        head_b = load_le(e.mem, box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8)
        noop = z3.Or(has_h == bv64(0), ret_b == bv64(0), z3.ULE(head_b, ret_b))
        expected = z3.If(
            noop, bv64(0), z3.If(box["kv_ptr"] != bv64(0), box["p_ret"], box["m_ret"])
        )
        return r.regs[0] == expected

    return ProofSpec(
        name="mako_db_live_prune",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 8. mako_db_live_needs_compact(lc) -> 1 | 0
# ---------------------------------------------------------------------------
def _spec_needs_compact() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=False)
        rkv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=False)
        st.regions.extend([rlc, rkv])
        st.regs[0] = rlc.base
        kv_ptr = z3.BitVec("nc_kv_ptr", 64)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_KV), kv_ptr, 8)
        box.update(rlc=rlc, rkv=rkv, kv_ptr=kv_ptr, dead=z3.BitVec("nc_dead", 64))

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.Or(box["kv_ptr"] == bv64(0), box["kv_ptr"] == box["rkv"].base)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_kv_dead_bytes", f"unexpected call {target}"
        _add_ob(st, obs, "db_kv", st.regs[0] == box["rkv"].base)
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "nc", 32)
        st.regs[0] = box["dead"]

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        thr = load_le(e.mem, box["rlc"].base + bv64(_DB_LIVE_COMPACT_THR), 8)
        want = z3.And(box["kv_ptr"] != bv64(0), thr != bv64(0), z3.UGE(box["dead"], thr))
        return r.regs[0] == z3.If(want, bv64(1), bv64(0))

    return ProofSpec(
        name="mako_db_live_needs_compact",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 9. mako_db_live_compact(lc, dst_kv, buf_a, buf_b, buf_cap) -> live_cnt | err
# ---------------------------------------------------------------------------
def _spec_compact() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=True)
        rsrc = MemRegion("src_kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=False)
        rdst = MemRegion("dst_kv", bv64(0x3000_0000), bv64(_KV_STORE_SIZE), writable=True)
        st.regions.extend([rlc, rsrc, rdst])
        src_ptr = z3.BitVec("cm_src_ptr", 64)
        dst_ptr = z3.BitVec("cm_dst_ptr", 64)
        st.regs[0] = rlc.base
        st.regs[1] = dst_ptr
        st.regs[2] = z3.BitVec("buf_a", 64)
        st.regs[3] = z3.BitVec("buf_b", 64)
        st.regs[4] = z3.BitVec("buf_cap", 64)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_KV), src_ptr, 8)
        box.update(
            rlc=rlc,
            rsrc=rsrc,
            rdst=rdst,
            src_ptr=src_ptr,
            dst_ptr=dst_ptr,
            cmp_ret=z3.BitVec("cm_cmp_ret", 64),
            ver_ret=z3.BitVec("cm_ver_ret", 64),
        )

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.Or(box["src_ptr"] == bv64(0), box["src_ptr"] == box["rsrc"].base),
            z3.Or(box["dst_ptr"] == bv64(0), box["dst_ptr"] == box["rdst"].base),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        _add_ob(st, obs, f"{target}_src", st.regs[0] == box["rsrc"].base)
        _add_ob(st, obs, f"{target}_dst", st.regs[1] == box["rdst"].base)
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(
            st, "cm", 72, [(box["rlc"].base + bv64(_DB_LIVE_KV), 8)]
        )
        if target == "mako_kv_compact":
            st.regs[0] = box["cmp_ret"]
        elif target == "mako_kv_verify_eq":
            st.regs[0] = box["ver_ret"]
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        src_ptr = box["src_ptr"]
        dst_ptr = box["dst_ptr"]
        cmp_ret = box["cmp_ret"]
        ver_ret = box["ver_ret"]
        inv = z3.Or(src_ptr == bv64(0), dst_ptr == bv64(0))
        cmp_neg = z3.Extract(63, 63, cmp_ret) == z3.BitVecVal(1, 1)
        ver_neg = z3.Extract(63, 63, ver_ret) == z3.BitVecVal(1, 1)
        ver_ok = ver_ret == bv64(1)
        new_kv = load_le(r.mem, box["rlc"].base + bv64(_DB_LIVE_KV), 8)
        return z3.If(
            inv,
            z3.And(r.regs[0] == bv64(_MAKO_ERR_INVALID), new_kv == src_ptr),
            z3.If(
                cmp_neg,
                z3.And(r.regs[0] == cmp_ret, new_kv == src_ptr),
                z3.If(
                    ver_neg,
                    z3.And(r.regs[0] == ver_ret, new_kv == src_ptr),
                    z3.If(
                        ver_ok,
                        z3.And(r.regs[0] == cmp_ret, new_kv == box["rdst"].base),
                        z3.And(r.regs[0] == bv64(_MAKO_ERR_CRYPTO), new_kv == src_ptr),
                    ),
                ),
            ),
        )

    return ProofSpec(
        name="mako_db_live_compact",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 10. mako_db_live_bootstrap_genesis(lc, genesis_block, genesis_hash, out_root)
# ---------------------------------------------------------------------------
def _spec_bootstrap_genesis() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=True)
        rdb = MemRegion("db", bv64(0x2000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rincr = MemRegion("incr", bv64(0x2100_0000), bv64(_DB_INCR_SIZE), writable=True)
        rhist = MemRegion("hist", bv64(0x2200_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x3000_0000), bv64(_KV_STORE_SIZE), writable=True)
        rhash = MemRegion("ghash", bv64(0x4000_0000), bv64(32), writable=False)
        rroot = MemRegion("oroot", bv64(0x4100_0000), bv64(32), writable=True)
        st.regions.extend([rlc, rdb, rincr, rhist, rkv, rhash, rroot])
        st.regs[0] = rlc.base
        st.regs[1] = z3.BitVec("genesis_block", 64)
        st.regs[2] = rhash.base
        st.regs[3] = rroot.base
        kv_ptr = z3.BitVec("bg_kv_ptr", 64)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_DB), rdb.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_INCR), rincr.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_HIST), rhist.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_KV), kv_ptr, 8)
        box.update(
            rlc=rlc, rdb=rdb, rincr=rincr, rhist=rhist, rkv=rkv, rroot=rroot, kv_ptr=kv_ptr
        )

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.Or(box["kv_ptr"] == bv64(0), box["kv_ptr"] == box["rkv"].base)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        keep = [
            (box["rlc"].base + bv64(_DB_LIVE_HAS_HEAD), 8),
            (box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8),
        ]
        if target == "mako_db_incr_sync_root":
            _add_ob(st, obs, "bg_sync_incr", st.regs[0] == box["rincr"].base)
            _add_ob(st, obs, "bg_sync_db", st.regs[1] == box["rdb"].base)
            _add_ob(st, obs, "bg_sync_full", st.regs[2] == bv64(1))
        elif target == "mako_db_hist_archive_block":
            _add_ob(st, obs, "bg_arch_hist", st.regs[0] == box["rhist"].base)
            _add_ob(st, obs, "bg_arch_db", st.regs[2] == box["rdb"].base)
            _add_ob(st, obs, "bg_arch_full", st.regs[3] == bv64(0))
        elif target == "mako_db_copy32":
            _add_ob(st, obs, "bg_cp_dst", _in_any(st.regs[0], bv64(32), [box["rlc"], box["rroot"]]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "bg_cp", 88, keep)
            return
        elif target == "mako_db_finalize_block":
            _add_ob(st, obs, "bg_fin_db", st.regs[0] == box["rdb"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "bg_fin", 88, keep)
            st.regs[0] = bv64(0)
            return
        elif target in (
            "mako_db_hist_persist_save",
            "mako_db_checkpoint_save",
            "mako_db_live_save_head",
        ):
            _add_ob(st, obs, f"{target}_kv", st.regs[0] == box["rkv"].base)
        else:
            raise AssertionError(f"unexpected call {target}")
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "bg", 88, keep)
        res = _fresh("bg_rc")
        st.path_conds.append(_ret_err_or_ok(res))
        st.regs[0] = res

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        has_h = load_le(e.mem, box["rlc"].base + bv64(_DB_LIVE_HAS_HEAD), 8)
        return z3.And(
            z3.Implies(has_h != bv64(0), r.regs[0] == bv64(_MAKO_ERR_INVALID)),
            z3.Implies(
                z3.And(has_h == bv64(0), r.regs[0] == bv64(_MAKO_OK)),
                z3.And(
                    load_le(r.mem, box["rlc"].base + bv64(_DB_LIVE_HAS_HEAD), 8) == bv64(1),
                    load_le(r.mem, box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8) == e.regs[1],
                ),
            ),
        )

    return ProofSpec(
        name="mako_db_live_bootstrap_genesis",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 11a. mako_db_live_commit_persist(lc, meta, hist_start, root) -> OK | err
# ---------------------------------------------------------------------------
def _spec_commit_persist() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=True)
        rmeta = MemRegion("meta", bv64(0x2000_0000), bv64(_DB_LMETA_SIZE), writable=False)
        rroot = MemRegion("root", bv64(0x2100_0000), bv64(32), writable=False)
        rdb = MemRegion("db", bv64(0x3000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rhist = MemRegion("hist", bv64(0x3100_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x4000_0000), bv64(_KV_STORE_SIZE), writable=True)
        st.regions.extend([rlc, rmeta, rroot, rdb, rhist, rkv])
        st.regs[0] = rlc.base
        st.regs[1] = rmeta.base
        st.regs[2] = z3.BitVec("hist_start", 64)
        st.regs[3] = rroot.base
        kv_ptr = z3.BitVec("cp_kv_ptr", 64)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_DB), rdb.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_HIST), rhist.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_KV), kv_ptr, 8)
        box.update(
            rlc=rlc, rmeta=rmeta, rroot=rroot, rdb=rdb, rhist=rhist, rkv=rkv, kv_ptr=kv_ptr
        )

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.Or(box["kv_ptr"] == bv64(0), box["kv_ptr"] == box["rkv"].base)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        keep = [
            (box["rlc"].base + bv64(_DB_LIVE_HAS_HEAD), 8),
            (box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8),
        ]
        if target == "mako_db_copy32":
            _add_ob(st, obs, "cp_dst", _in_reg(st.regs[0], bv64(32), box["rlc"]))
            _add_ob(st, obs, "cp_src", _in_any(st.regs[1], bv64(32), [box["rmeta"], box["rroot"]]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cp_c32", 96, keep)
            return
        elif target == "mako_db_finalize_block":
            _add_ob(st, obs, "cp_fin_db", st.regs[0] == box["rdb"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cp_fin", 96, keep)
            st.regs[0] = bv64(0)
            return
        elif target == "mako_db_live_prune":
            _add_ob(st, obs, "cp_pn_lc", st.regs[0] == box["rlc"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cp_pn", 96, keep)
            st.regs[0] = _fresh("cp_pn_rc")
            return
        elif target in (
            "mako_db_live_persist_range",
            "mako_db_checkpoint_save",
            "mako_db_live_save_head",
        ):
            _add_ob(st, obs, f"{target}_kv", st.regs[0] == box["rkv"].base)
        else:
            raise AssertionError(f"unexpected call {target}")
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "cp", 96, keep)
        res = _fresh("cp_rc")
        st.path_conds.append(_ret_err_or_ok(res))
        st.regs[0] = res

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        blk = load_le(e.mem, box["rmeta"].base + bv64(_DB_LMETA_BLKNUM), 8)
        return z3.Implies(
            r.regs[0] == bv64(_MAKO_OK),
            z3.And(
                load_le(r.mem, box["rlc"].base + bv64(_DB_LIVE_HAS_HEAD), 8) == bv64(1),
                load_le(r.mem, box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8) == blk,
            ),
        )

    return ProofSpec(
        name="mako_db_live_commit_persist",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 11b. mako_db_live_commit_block(lc, meta, out_root) -> OK | err
# ---------------------------------------------------------------------------
def _spec_commit_block() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=True)
        rmeta = MemRegion("meta", bv64(0x2000_0000), bv64(_DB_LMETA_SIZE), writable=False)
        roroot = MemRegion("oroot", bv64(0x2100_0000), bv64(32), writable=True)
        rdb = MemRegion("db", bv64(0x3000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rincr = MemRegion("incr", bv64(0x3100_0000), bv64(_DB_INCR_SIZE), writable=True)
        rhist = MemRegion("hist", bv64(0x3200_0000), bv64(_HIST_STORE_SIZE), writable=True)
        st.regions.extend([rlc, rmeta, roroot, rdb, rincr, rhist])
        st.regs[0] = rlc.base
        st.regs[1] = rmeta.base
        st.regs[2] = roroot.base
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_DB), rdb.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_INCR), rincr.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_HIST), rhist.base, 8)
        box.update(
            rlc=rlc,
            rmeta=rmeta,
            roroot=roroot,
            rdb=rdb,
            rincr=rincr,
            rhist=rhist,
            val_rc=z3.BitVec("cb_val_rc", 64),
            sync_rc=z3.BitVec("cb_sync_rc", 64),
            eq_rc=z3.BitVec("cb_eq_rc", 64),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_live_validate_next":
            _add_ob(st, obs, "cb_vn_lc", st.regs[0] == box["rlc"].base)
            _add_ob(st, obs, "cb_vn_meta", st.regs[1] == box["rmeta"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cb_vn", 96)
            st.regs[0] = box["val_rc"]
        elif target == "mako_db_incr_sync_root":
            _add_ob(st, obs, "cb_sync_incr", st.regs[0] == box["rincr"].base)
            _add_ob(st, obs, "cb_sync_db", st.regs[1] == box["rdb"].base)
            _add_ob(st, obs, "cb_sync_incr_mode", st.regs[2] == bv64(0))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cb_sync", 96)
            st.regs[0] = box["sync_rc"]
        elif target == "mako_db_live_eq32":
            _add_ob(st, obs, "cb_eq_exp", st.regs[1] == box["rmeta"].base + bv64(_DB_LMETA_ROOT))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cb_eq", 96)
            st.regs[0] = box["eq_rc"]
        elif target == "mako_db_hist_archive_block":
            _add_ob(st, obs, "cb_arch_hist", st.regs[0] == box["rhist"].base)
            _add_ob(st, obs, "cb_arch_db", st.regs[2] == box["rdb"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cb_arch", 96)
            st.regs[0] = _fresh("cb_arch_rc")
        elif target == "mako_db_live_commit_persist":
            _add_ob(st, obs, "cb_cp_lc", st.regs[0] == box["rlc"].base)
            _add_ob(st, obs, "cb_cp_meta", st.regs[1] == box["rmeta"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cb_cp", 96)
            st.regs[0] = _fresh("cb_cp_rc")
        elif target == "mako_db_copy32":
            _add_ob(st, obs, "cb_c32_dst", st.regs[0] == box["roroot"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cb_c32", 96)
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        flags = load_le(e.mem, box["rmeta"].base + bv64(_DB_LMETA_FLAGS), 8)
        want_verify = (flags & bv64(_DB_LIVE_F_VERIFY_ROOT)) != bv64(0)
        return z3.And(
            z3.Implies(box["val_rc"] != bv64(0), r.regs[0] == box["val_rc"]),
            z3.Implies(
                z3.And(box["val_rc"] == bv64(0), box["sync_rc"] != bv64(0)),
                r.regs[0] == box["sync_rc"],
            ),
            z3.Implies(
                z3.And(
                    box["val_rc"] == bv64(0),
                    box["sync_rc"] == bv64(0),
                    want_verify,
                    box["eq_rc"] == bv64(0),
                ),
                r.regs[0] == bv64(_MAKO_ERR_CRYPTO),
            ),
        )

    return ProofSpec(
        name="mako_db_live_commit_block", setup=setup, postcond=post, call_handler=call_handler
    )


# ---------------------------------------------------------------------------
# 12. mako_db_live_restore_acc(db, hist, target_blk, addr) -> OK | err
# ---------------------------------------------------------------------------
def _spec_restore_acc() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rdb = MemRegion("db", bv64(0x1000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rhist = MemRegion("hist", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=False)
        raddr = MemRegion("addr", bv64(0x3000_0000), bv64(20), writable=False)
        raccs = MemRegion(
            "accs", bv64(0x4000_0000), bv64(_MAX_CAP * _DB_ACC_SIZE), writable=True
        )
        st.regions.extend([rdb, rhist, raddr, raccs])
        st.regs[0] = rdb.base
        st.regs[1] = rhist.base
        st.regs[2] = z3.BitVec("target_blk", 64)
        st.regs[3] = raddr.base
        acc_cap = z3.BitVec("ra_acc_cap", 64)
        st.mem = store_le(st.mem, rdb.base + bv64(_DB_ACC_PTR), raccs.base, 8)
        st.mem = store_le(st.mem, rdb.base + bv64(_DB_ACC_CAP), acc_cap, 8)
        box.update(
            rdb=rdb,
            rhist=rhist,
            raddr=raddr,
            raccs=raccs,
            acc_cap=acc_cap,
            find_rc=z3.BitVec("ra_find_rc", 64),
            get_rc=z3.BitVec("ra_get_rc", 64),
            goc_rc=z3.BitVec("ra_goc_rc", 64),
        )

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["acc_cap"], bv64(_MAX_CAP))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_find_account":
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ra_f", 72)
            st.regs[0] = box["find_rc"]
        elif target == "mako_db_hist_get_account_at":
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ra_g", 72)
            st.regs[0] = box["get_rc"]
        elif target == "mako_db_get_or_create_account":
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ra_c", 72)
            st.regs[0] = box["goc_rc"]
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "ra_mc_dst", _in_reg(st.regs[0], bv64(_DB_P_ACC_VLEN), box["raccs"]))
            _add_ob(st, obs, "ra_mc_len", st.regs[2] == bv64(_DB_P_ACC_VLEN))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ra_mc", 72)
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        f_neg = z3.Extract(63, 63, box["find_rc"]) == z3.BitVecVal(1, 1)
        g_neg = z3.Extract(63, 63, box["get_rc"]) == z3.BitVecVal(1, 1)
        c_neg = z3.Extract(63, 63, box["goc_rc"]) == z3.BitVecVal(1, 1)
        expected = z3.If(
            z3.Not(f_neg),
            bv64(_MAKO_OK),
            z3.If(
                g_neg,
                box["get_rc"],
                z3.If(
                    box["get_rc"] == bv64(0),
                    bv64(_MAKO_OK),
                    z3.If(
                        c_neg,
                        box["goc_rc"],
                        z3.If(
                            z3.UGE(box["goc_rc"], box["acc_cap"]),
                            bv64(_MAKO_ERR_BOUNDS),
                            bv64(_MAKO_OK),
                        ),
                    ),
                ),
            ),
        )
        return r.regs[0] == expected

    return ProofSpec(
        name="mako_db_live_restore_acc",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 13. mako_db_live_restore_slot(db, hist, target_blk, addr, slot) -> OK | err
# ---------------------------------------------------------------------------
def _spec_restore_slot() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rdb = MemRegion("db", bv64(0x1000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rhist = MemRegion("hist", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=False)
        raddr = MemRegion("addr", bv64(0x3000_0000), bv64(20), writable=False)
        rslot = MemRegion("slot", bv64(0x3100_0000), bv64(32), writable=False)
        rslots = MemRegion(
            "slots", bv64(0x4000_0000), bv64(_MAX_CAP * _DB_SLOT_SIZE), writable=True
        )
        st.regions.extend([rdb, rhist, raddr, rslot, rslots])
        st.regs[0] = rdb.base
        st.regs[1] = rhist.base
        st.regs[2] = z3.BitVec("target_blk", 64)
        st.regs[3] = raddr.base
        st.regs[4] = rslot.base
        slot_cap = z3.BitVec("rs_slot_cap", 64)
        st.mem = store_le(st.mem, rdb.base + bv64(_DB_SLOT_PTR), rslots.base, 8)
        st.mem = store_le(st.mem, rdb.base + bv64(_DB_SLOT_CAP), slot_cap, 8)
        box.update(
            rdb=rdb,
            rhist=rhist,
            raddr=raddr,
            rslot=rslot,
            rslots=rslots,
            slot_cap=slot_cap,
            find_rc=z3.BitVec("rs_find_rc", 64),
            get_rc=z3.BitVec("rs_get_rc", 64),
            z_rc=z3.BitVec("rs_zero_rc", 64),
            goc_rc=z3.BitVec("rs_goc_rc", 64),
        )

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["slot_cap"], bv64(_MAX_CAP))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_find_slot_entry":
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rs_f", 80)
            st.regs[0] = box["find_rc"]
        elif target == "mako_db_hist_get_slot_at":
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rs_g", 80)
            st.regs[0] = box["get_rc"]
        elif target == "mako_u256_is_zero":
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rs_z", 80)
            st.regs[0] = box["z_rc"]
        elif target == "mako_db_get_or_create_slot":
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rs_c", 80)
            st.regs[0] = box["goc_rc"]
        elif target == "mako_db_copy32":
            _add_ob(st, obs, "rs_c32_dst", _in_reg(st.regs[0], bv64(32), box["rslots"]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rs_c32", 80)
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        f_neg = z3.Extract(63, 63, box["find_rc"]) == z3.BitVecVal(1, 1)
        g_neg = z3.Extract(63, 63, box["get_rc"]) == z3.BitVecVal(1, 1)
        c_neg = z3.Extract(63, 63, box["goc_rc"]) == z3.BitVecVal(1, 1)
        expected = z3.If(
            z3.Not(f_neg),
            bv64(_MAKO_OK),
            z3.If(
                g_neg,
                box["get_rc"],
                z3.If(
                    z3.Or(box["get_rc"] == bv64(0), box["z_rc"] != bv64(0)),
                    bv64(_MAKO_OK),
                    z3.If(
                        c_neg,
                        box["goc_rc"],
                        z3.If(
                            z3.UGE(box["goc_rc"], box["slot_cap"]),
                            bv64(_MAKO_ERR_BOUNDS),
                            bv64(_MAKO_OK),
                        ),
                    ),
                ),
            ),
        )
        return r.regs[0] == expected

    return ProofSpec(
        name="mako_db_live_restore_slot",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 14. mako_db_live_materialize_db(db, hist, target_blk) -> MAKO_OK | err
# ---------------------------------------------------------------------------
def _spec_materialize_db() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rdb = MemRegion("db", bv64(0x1000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rhist = MemRegion("hist", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=False)
        rents = MemRegion(
            "entries", bv64(0x3000_0000), bv64(_MAX_LEN * _HIST_ENT_SIZE), writable=False
        )
        st.regions.extend([rdb, rhist, rents])
        st.regs[0] = rdb.base
        st.regs[1] = rhist.base
        st.regs[2] = z3.BitVec("target_blk", 64)
        st.mem = store_le(st.mem, rhist.base + bv64(_HIST_ENTRIES), rents.base, 8)
        hlen = z3.BitVec("md_h_len", 64)
        st.mem = store_le(st.mem, rhist.base + bv64(_HIST_LEN), hlen, 8)
        box.update(rdb=rdb, rhist=rhist, rents=rents, hlen=hlen)

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["hlen"], bv64(_MAX_LEN))

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 7, 80),
            st.regs[19] == box["rdb"].base,
            st.regs[20] == box["rhist"].base,
            st.regs[21] == entry.regs[2],
            st.regs[22] == box["rents"].base,
            st.regs[23] == box["hlen"],
            z3.ULE(st.regs[24], st.regs[23]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_live_restore_acc":
            _add_ob(st, obs, "ra_db", st.regs[0] == box["rdb"].base)
            _add_ob(st, obs, "ra_hist", st.regs[1] == box["rhist"].base)
            _add_ob(st, obs, "ra_addr", _in_reg(st.regs[3], bv64(20), box["rents"]))
        elif target == "mako_db_live_restore_slot":
            _add_ob(st, obs, "rs_db", st.regs[0] == box["rdb"].base)
            _add_ob(st, obs, "rs_hist", st.regs[1] == box["rhist"].base)
            _add_ob(st, obs, "rs_addr", _in_reg(st.regs[3], bv64(20), box["rents"]))
            _add_ob(st, obs, "rs_slot", _in_reg(st.regs[4], bv64(32), box["rents"]))
        else:
            raise AssertionError(f"unexpected call {target}")
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "md", 72)
        res = _fresh("md_rc")
        st.path_conds.append(_ret_err_or_ok(res))
        st.regs[0] = res

    return ProofSpec(
        name="mako_db_live_materialize_db",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Ldlmd_loop",
                invariant=loop_inv,
                variant=lambda _e, st: st.regs[23] - st.regs[24],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12,
                    19, 20, 21, 22, 23, 24, 25, 29, 30,
                ),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 15. mako_db_live_purge_kv_state(kv) -> MAKO_OK | err
# ---------------------------------------------------------------------------
def _spec_purge_kv_state() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rkv = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=True)
        ridx = MemRegion(
            "idx", bv64(0x3000_0000), bv64(_MAX_LEN * _KV_IDX_SIZE), writable=False
        )
        st.regions.extend([rkv, ridx])
        st.regs[0] = rkv.base
        st.mem = store_le(st.mem, rkv.base + bv64(_KV_IDX_PTR), ridx.base, 8)
        ilen = z3.BitVec("pk_idx_len", 64)
        st.mem = store_le(st.mem, rkv.base + bv64(_KV_IDX_LEN), ilen, 8)
        box.update(rkv=rkv, ridx=ridx, ilen=ilen)

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ilen"], bv64(_MAX_LEN))

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 6, 128),
            st.regs[19] == box["rkv"].base,
            st.regs[20] == box["ridx"].base,
            st.regs[21] == box["ilen"],
            z3.ULE(st.regs[22], st.regs[21]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_memcpy":
            _add_ob(st, obs, "pk_mc_dst", st.regs[0] == st.sp + bv64(64))
            _add_ob(st, obs, "pk_mc_src", _in_reg(st.regs[1], st.regs[2], box["ridx"]))
            _add_ob(
                st,
                obs,
                "pk_mc_len",
                z3.Or(st.regs[2] == bv64(_DB_P_ACC_KLEN), st.regs[2] == bv64(_DB_P_SLOT_KLEN)),
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "pk_mc", 64)
        elif target == "mako_kv_delete":
            _add_ob(st, obs, "pk_del_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "pk_del_k", st.regs[1] == st.sp + bv64(64))
            _add_ob(
                st,
                obs,
                "pk_del_len",
                z3.Or(st.regs[2] == bv64(_DB_P_ACC_KLEN), st.regs[2] == bv64(_DB_P_SLOT_KLEN)),
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "pk_del", 64)
            res = _fresh("pk_del_rc")
            st.path_conds.append(_ret_err_or_ok(res))
            st.regs[0] = res
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_live_purge_kv_state",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Ldlpk_loop",
                invariant=loop_inv,
                variant=lambda _e, st: st.regs[21] - st.regs[22],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12,
                    19, 20, 21, 22, 23, 24, 29, 30,
                ),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 16. mako_db_live_unwind(lc, keep_block, keep_hash, out_root) -> OK | err
# ---------------------------------------------------------------------------
def _spec_unwind() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=True)
        rdb = MemRegion("db", bv64(0x2000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rincr = MemRegion("incr", bv64(0x2100_0000), bv64(_DB_INCR_SIZE), writable=True)
        rhist = MemRegion("hist", bv64(0x2200_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x3000_0000), bv64(_KV_STORE_SIZE), writable=True)
        rkhash = MemRegion("khash", bv64(0x4000_0000), bv64(32), writable=False)
        roroot = MemRegion("oroot", bv64(0x4100_0000), bv64(32), writable=True)
        st.regions.extend([rlc, rdb, rincr, rhist, rkv, rkhash, roroot])
        st.regs[0] = rlc.base
        st.regs[1] = z3.BitVec("keep_block", 64)
        st.regs[2] = rkhash.base
        st.regs[3] = roroot.base
        kv_ptr = z3.BitVec("uw_kv_ptr", 64)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_DB), rdb.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_INCR), rincr.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_HIST), rhist.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_KV), kv_ptr, 8)
        box.update(
            rlc=rlc, rdb=rdb, rincr=rincr, rhist=rhist, rkv=rkv, roroot=roroot, kv_ptr=kv_ptr
        )

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.Or(box["kv_ptr"] == bv64(0), box["kv_ptr"] == box["rkv"].base)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        keep = [(box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8)]
        if target == "mako_db_incr_sync_root":
            _add_ob(st, obs, "uw_sync_incr", st.regs[0] == box["rincr"].base)
            _add_ob(st, obs, "uw_sync_db", st.regs[1] == box["rdb"].base)
            _add_ob(st, obs, "uw_sync_full", st.regs[2] == bv64(1))
        elif target == "mako_db_copy32":
            _add_ob(
                st, obs, "uw_cp_dst", _in_any(st.regs[0], bv64(32), [box["rlc"], box["roroot"]])
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "uw_cp", 80, keep)
            return
        elif target in (
            "mako_db_hist_persist_unwind_above",
            "mako_db_hist_unwind_above",
            "mako_db_live_materialize_db",
            "mako_db_live_purge_kv_state",
            "mako_db_checkpoint_save",
            "mako_db_live_save_head",
        ):
            pass
        else:
            raise AssertionError(f"unexpected call {target}")
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "uw", 80, keep)
        st.regs[0] = _fresh("uw_rc")

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        has_h = load_le(e.mem, box["rlc"].base + bv64(_DB_LIVE_HAS_HEAD), 8)
        head_b = load_le(e.mem, box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8)
        h_win = load_le(e.mem, box["rhist"].base + bv64(_HIST_HAS_WIN), 8)
        h_earl = load_le(e.mem, box["rhist"].base + bv64(_HIST_EARLIEST), 8)
        keep_b = e.regs[1]
        in_range = z3.And(
            has_h != bv64(0), z3.ULE(keep_b, head_b), h_win != bv64(0), z3.UGE(keep_b, h_earl)
        )
        return z3.And(
            z3.Implies(has_h == bv64(0), r.regs[0] == bv64(_MAKO_ERR_INVALID)),
            z3.Implies(
                z3.And(has_h != bv64(0), z3.UGT(keep_b, head_b)),
                r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            ),
            z3.Implies(
                z3.And(has_h != bv64(0), z3.ULE(keep_b, head_b), h_win == bv64(0)),
                r.regs[0] == bv64(_MAKO_ERR_INVALID),
            ),
            z3.Implies(
                z3.And(
                    has_h != bv64(0),
                    z3.ULE(keep_b, head_b),
                    h_win != bv64(0),
                    z3.ULT(keep_b, h_earl),
                ),
                r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            ),
            z3.Implies(
                z3.And(in_range, r.regs[0] == bv64(_MAKO_OK)),
                load_le(r.mem, box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8) == keep_b,
            ),
        )

    return ProofSpec(
        name="mako_db_live_unwind",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 17. mako_db_live_recover(lc, scratch) -> MAKO_OK | err
# ---------------------------------------------------------------------------
def _spec_recover() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=True)
        rdb = MemRegion("db", bv64(0x2000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rincr = MemRegion("incr", bv64(0x2100_0000), bv64(_DB_INCR_SIZE), writable=True)
        rhist = MemRegion("hist", bv64(0x2200_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x3000_0000), bv64(_KV_STORE_SIZE), writable=False)
        rscr = MemRegion("scratch", bv64(0x4000_0000), bv64(4096), writable=True)
        st.regions.extend([rlc, rdb, rincr, rhist, rkv, rscr])
        st.regs[0] = rlc.base
        st.regs[1] = rscr.base
        kv_ptr = z3.BitVec("rc_kv_ptr", 64)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_DB), rdb.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_INCR), rincr.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_HIST), rhist.base, 8)
        st.mem = store_le(st.mem, rlc.base + bv64(_DB_LIVE_KV), kv_ptr, 8)
        box.update(
            rlc=rlc,
            rdb=rdb,
            rincr=rincr,
            rhist=rhist,
            rkv=rkv,
            kv_ptr=kv_ptr,
            head_blk=z3.BitVec("rc_head_blk", 64),
            meta_blk=z3.BitVec("rc_meta_blk", 64),
            h_has_win=z3.BitVec("rc_h_has_win", 64),
            h_latest=z3.BitVec("rc_h_latest", 64),
        )

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.Or(box["kv_ptr"] == bv64(0), box["kv_ptr"] == box["rkv"].base)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        keep = [
            (box["rlc"].base + bv64(_DB_LIVE_HAS_HEAD), 8),
            (box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8),
        ]
        if target == "mako_db_live_load_head":
            _add_ob(st, obs, "rc_lh_kv", st.regs[0] == box["rkv"].base)
            dst_blk = st.regs[1]
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rc_lh", 80, keep)
            st.mem = store_le(st.mem, dst_blk, box["head_blk"], 8)
            st.regs[0] = _fresh("rc_lh_rc")
        elif target == "mako_db_persist_load_meta":
            _add_ob(st, obs, "rc_lm_kv", st.regs[0] == box["rkv"].base)
            dst_blk = st.regs[1]
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rc_lm", 80, keep)
            st.mem = store_le(st.mem, dst_blk, box["meta_blk"], 8)
            st.regs[0] = _fresh("rc_lm_rc")
        elif target == "mako_db_hist_persist_load":
            _add_ob(st, obs, "rc_hl_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "rc_hl_hist", st.regs[1] == box["rhist"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rc_hl", 80, keep)
            st.mem = store_le(st.mem, box["rhist"].base + bv64(_HIST_HAS_WIN), box["h_has_win"], 8)
            st.mem = store_le(st.mem, box["rhist"].base + bv64(_HIST_LATEST), box["h_latest"], 8)
            st.regs[0] = _fresh("rc_hl_rc")
        elif target == "mako_db_incr_sync_root":
            _add_ob(st, obs, "rc_sync_incr", st.regs[0] == box["rincr"].base)
            _add_ob(st, obs, "rc_sync_db", st.regs[1] == box["rdb"].base)
            _add_ob(st, obs, "rc_sync_full", st.regs[2] == bv64(1))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rc_sync", 80, keep)
            st.regs[0] = _fresh("rc_sync_rc")
        elif target == "mako_db_copy32":
            _add_ob(st, obs, "rc_cp_dst", _in_reg(st.regs[0], bv64(32), box["rlc"]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rc_cp", 80, keep)
        elif target in ("mako_db_live_eq32", "mako_db_checkpoint_load"):
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rc_o", 80, keep)
            st.regs[0] = _fresh("rc_o_rc")
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.And(
            z3.Implies(box["kv_ptr"] == bv64(0), r.regs[0] == bv64(_MAKO_ERR_INVALID)),
            z3.Implies(
                z3.And(box["kv_ptr"] != bv64(0), r.regs[0] == bv64(_MAKO_OK)),
                z3.And(
                    box["head_blk"] == box["meta_blk"],
                    box["h_has_win"] != bv64(0),
                    box["h_latest"] == box["head_blk"],
                    load_le(r.mem, box["rlc"].base + bv64(_DB_LIVE_HAS_HEAD), 8) == bv64(1),
                    load_le(r.mem, box["rlc"].base + bv64(_DB_LIVE_HEAD_BLK), 8)
                    == box["head_blk"],
                ),
            ),
        )

    return ProofSpec(
        name="mako_db_live_recover",
        stack_limit=320,
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


def register_all() -> None:
    for fn in (
        _spec_eq32,
        _spec_init,
        _spec_save_head,
        _spec_load_head,
        _spec_persist_range,
        _spec_validate_next,
        _spec_prune,
        _spec_needs_compact,
        _spec_compact,
        _spec_bootstrap_genesis,
        _spec_commit_persist,
        _spec_commit_block,
        _spec_restore_acc,
        _spec_restore_slot,
        _spec_materialize_db,
        _spec_purge_kv_state,
        _spec_unwind,
        _spec_recover,
    ):
        register_spec(fn())


register_all()
