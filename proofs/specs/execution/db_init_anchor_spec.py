"""Formal verification specs for Resumable InitialStateAnchor snapshot importer (init_anchor.S).

Machine-checked Z3 proofs over assembled AArch64 machine words for all 21 functions:
  - mako_db_init_anchor_reset, mako_db_init_save_anchor, mako_db_init_load_anchor,
  - mako_db_init_validate_block, mako_db_init_begin, mako_db_init_set_totals,
  - mako_db_init_progress_bps, mako_db_init_hist_upsert, mako_db_init_apply_account,
  - mako_db_init_apply_slot, mako_db_init_apply_code, mako_db_init_apply_branch,
  - mako_db_init_ingest_accounts_chunk, mako_db_init_ingest_slots_chunk,
  - mako_db_init_ingest_codes_chunk, mako_db_init_ingest_branches_chunk,
  - mako_db_init_reload_chunked_codes, mako_db_init_reload_partial,
  - mako_db_init_seal_window, mako_db_init_seal_live_head, mako_db_init_commit.
"""
from __future__ import annotations

import z3
from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# Error codes (include/mako/errno.inc)
_MAKO_OK = 0
_MAKO_ERR_INVALID = (1 << 64) - 1
_MAKO_ERR_BOUNDS = (1 << 64) - 4
_MAKO_ERR_NOT_FOUND = (1 << 64) - 13
_MAKO_ERR_CRYPTO = (1 << 64) - 15

# MakoInitAnchor layout (src/execution/db/db.inc, 256 bytes = 1 << 8)
_DB_INIT_STATUS = 0
_DB_INIT_BLKNUM = 8
_DB_INIT_FLAGS = 16
_DB_INIT_STAGE_MASK = 24
_DB_INIT_BLKHASH = 32
_DB_INIT_EXPROOT = 64
_DB_INIT_ACCT_CUR = 96
_DB_INIT_ACCT_TOT = 104
_DB_INIT_SLOT_CUR = 112
_DB_INIT_SLOT_TOT = 120
_DB_INIT_CODE_CUR = 128
_DB_INIT_CODE_TOT = 136
_DB_INIT_BRANCH_CUR = 144
_DB_INIT_BRANCH_TOT = 152
_DB_INIT_LAST_ACCT = 160
_DB_INIT_LAST_SLOT = 192
_DB_INIT_CHUNKS = 224
_DB_INIT_WRITTEN = 232
_DB_INIT_SIZE = 256

_DB_INIT_ST_NOT_STARTED = 0
_DB_INIT_ST_IN_PROGRESS = 1
_DB_INIT_ST_COMPLETED = 2

_DB_INIT_F_VERIFY_ROOT = 1
_DB_INIT_STAGE_ACCTS = 1
_DB_INIT_STAGE_SLOTS = 2
_DB_INIT_STAGE_CODES = 4
_DB_INIT_STAGE_BRANCHES = 8
_DB_INIT_STAGE_ALL = 15

_DB_INIT_KV_KLEN = 4
_DB_INIT_KV_VLEN = 256
_INIT_LE32 = 0x54494E49

# StateDB, ProofHistory, KvStore, LiveCollector, CodeChunks constants
_DB_ACC_PTR = 0
_DB_ACC_CAP = 8
_DB_ACC_LEN = 16
_DB_SLOT_LEN = 40
_DB_TS_LEN = 64
_DB_CODE_PTR = 72
_DB_CODE_LEN_F = 88
_DB_CODE_BUF = 96
_DB_CODE_BUF_LEN = 112
_DB_JRN_LEN = 136
_DB_SNAP_DEPTH = 144
_DB_STATE_SIZE = 160

_DB_ACC_FLAGS = 20
_DB_ACC_NONCE = 24
_DB_ACC_SIZE = 128
_DB_ACC_F_LIVE = 1
_DB_ACC_F_TOUCHED = 2
_DB_ACC_F_DESTROYED = 8

_DB_SLOT_FLAGS = 20
_DB_SLOT_KEY = 32
_DB_SLOT_VAL = 64
_DB_SLOT_SIZE = 128
_DB_SLOT_F_LIVE = 1

_DB_CODE_OFF = 32
_DB_CODE_LEN = 40
_DB_CODE_SIZE = 64
_DB_MAX_CODE_SIZE = 24576

_HIST_ENTRIES = 0
_HIST_CAP = 8
_HIST_LEN = 16
_HIST_EARLIEST = 24
_HIST_LATEST = 32
_HIST_HAS_WIN = 40
_HIST_PRUNED = 48
_HIST_STORE_SIZE = 64

_HIST_ENT_BLOCK = 0
_HIST_ENT_KLEN = 8
_HIST_ENT_VLEN = 16
_HIST_ENT_KEY = 32
_HIST_ENT_VAL = 96
_HIST_ENT_SIZE = 256
_HIST_ENT_MAX_KEY = 64
_HIST_ENT_MAX_VAL = 160

_KV_IDX_PTR = 8
_KV_IDX_LEN = 24
_KV_STORE_SIZE = 4416
_KV_IDX_SIZE = 128
_KV_MAX_VAL = 4096

_DB_P_TAG_ACC = 0x41
_DB_P_TAG_SLOT = 0x53
_DB_P_ACC_KLEN = 21
_DB_P_ACC_VLEN = 104
_DB_P_SLOT_KLEN = 53
_DB_P_SLOT_VLEN = 32

_DB_INCR_SIZE = 64
_DB_LIVE_HAS_HEAD = 48
_DB_LIVE_HEAD_BLK = 56
_DB_LIVE_HEAD_HASH = 64
_DB_LIVE_HEAD_ROOT = 96
_DB_LIVE_SIZE = 128

_MAX_LEN = 1024
_MAX_CAP = 1024
_MAX_CBUF = 65536

_SEQ = 0


def _fresh(prefix: str, bits: int = 64) -> z3.BitVecRef:
    global _SEQ
    _SEQ += 1
    return z3.BitVec(f"{prefix}_{_SEQ}", bits)


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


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


def _sat_add64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), bv64((1 << 64) - 1), s)


# ---------------------------------------------------------------------------
# 1. mako_db_init_anchor_reset(MakoInitAnchor *a)
# ---------------------------------------------------------------------------
def _spec_anchor_reset() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=True)
        st.regions.append(ra)
        st.regs[0] = ra.base
        box["ra"] = ra

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        base = box["ra"].base
        return z3.And(*[
            load_le(r.mem, base + bv64(off), 8) == bv64(0)
            for off in range(0, _DB_INIT_SIZE, 8)
        ])

    return ProofSpec(name="mako_db_init_anchor_reset", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 2. mako_db_init_save_anchor(MakoKvStore *kv, const MakoInitAnchor *a)
# ---------------------------------------------------------------------------
def _spec_save_anchor() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rkv = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=True)
        ra = MemRegion("anchor", bv64(0x2000_0000), bv64(_DB_INIT_SIZE), writable=False)
        st.regions.extend([rkv, ra])
        st.regs[0] = rkv.base
        st.regs[1] = ra.base
        box.update(rkv=rkv, ra=ra, put_ret=_fresh("ia_put_ret"))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_put":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "put_kv", st.regs[0] == box["rkv"].base)
        _add_ob(st, obs, "put_key", load_le(st.mem, st.regs[1], 4) == z3.BitVecVal(_INIT_LE32, 32))
        _add_ob(st, obs, "put_klen", st.regs[2] == bv64(_DB_INIT_KV_KLEN))
        _add_ob(st, obs, "put_val", st.regs[3] == box["ra"].base)
        _add_ob(st, obs, "put_vlen", st.regs[4] == bv64(_DB_INIT_KV_VLEN))
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "sa_put", 16)
        st.regs[0] = box["put_ret"]

    return ProofSpec(
        name="mako_db_init_save_anchor",
        setup=setup,
        postcond=lambda _e, r: r.regs[0] == box["put_ret"],
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 3. mako_db_init_load_anchor(const MakoKvStore *kv, MakoInitAnchor *a)
# ---------------------------------------------------------------------------
def _spec_load_anchor() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rkv = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=False)
        ra = MemRegion("anchor", bv64(0x2000_0000), bv64(_DB_INIT_SIZE), writable=True)
        st.regions.extend([rkv, ra])
        st.regs[0] = rkv.base
        st.regs[1] = ra.base
        box.update(
            rkv=rkv, ra=ra,
            get_ret=_fresh("la_get_ret"),
            ld_st=_fresh("la_st"),
            ld_mask=_fresh("la_mask"),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_get":
            _add_ob(st, obs, "get_kv", st.regs[0] == box["rkv"].base)
            _add_ob(
                st, obs, "get_key",
                load_le(st.mem, st.regs[1], 4) == z3.BitVecVal(_INIT_LE32, 32),
            )
            _add_ob(st, obs, "get_klen", st.regs[2] == bv64(_DB_INIT_KV_KLEN))
            _add_ob(st, obs, "get_vcap", st.regs[4] == bv64(_DB_INIT_KV_VLEN))
            dst = st.regs[3]
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "la_get", 32)
            st.mem = store_le(st.mem, dst + bv64(_DB_INIT_STATUS), box["ld_st"], 8)
            st.mem = store_le(st.mem, dst + bv64(_DB_INIT_STAGE_MASK), box["ld_mask"], 8)
            st.regs[0] = box["get_ret"]
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "cp_dst", st.regs[0] == box["ra"].base)
            _add_ob(st, obs, "cp_src", st.regs[1] == st.sp + bv64(48))
            _add_ob(st, obs, "cp_len", st.regs[2] == bv64(_DB_INIT_KV_VLEN))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "la_cp", 32)
            st.regs[0] = box["ra"].base
        elif target == "mako_db_init_anchor_reset":
            _add_ob(st, obs, "rst_a", st.regs[0] == box["ra"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "la_rst", 32)
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        gr = box["get_ret"]
        nf = gr == bv64(_MAKO_ERR_NOT_FOUND)
        neg = z3.Extract(63, 63, gr) == z3.BitVecVal(1, 1)
        valid = z3.And(
            gr == bv64(_DB_INIT_KV_VLEN),
            z3.ULE(box["ld_st"], bv64(_DB_INIT_ST_COMPLETED)),
            (box["ld_mask"] & bv64(~_DB_INIT_STAGE_ALL & ((1 << 64) - 1))) == bv64(0),
        )
        return z3.If(
            nf,
            r.regs[0] == bv64(_MAKO_OK),
            z3.If(
                neg,
                r.regs[0] == gr,
                z3.If(valid, r.regs[0] == bv64(_MAKO_OK), r.regs[0] == bv64(_MAKO_ERR_INVALID)),
            ),
        )

    return ProofSpec(
        name="mako_db_init_load_anchor",
        stack_limit=384,
        setup=setup,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 4. mako_db_init_validate_block(const MakoInitAnchor *a, u64 blk_num, const u8 blk_hash[32])
# ---------------------------------------------------------------------------
def _spec_validate_block() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=False)
        rh = MemRegion("blk_hash", bv64(0x2000_0000), bv64(32), writable=False)
        st.regions.extend([ra, rh])
        st.regs[0] = ra.base
        st.regs[1] = _fresh("vb_blk")
        st.regs[2] = rh.base
        box.update(ra=ra, rh=rh, eq_ret=_fresh("vb_eq"))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_db_live_eq32":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "eq_a", st.regs[0] == box["ra"].base + bv64(_DB_INIT_BLKHASH))
        _add_ob(st, obs, "eq_b", st.regs[1] == box["rh"].base)
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "vb_eq", 16)
        st.regs[0] = box["eq_ret"]

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        a_blk = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_BLKNUM), 8)
        ok = z3.And(a_blk == e.regs[1], box["eq_ret"] == bv64(1))
        return r.regs[0] == z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))

    return ProofSpec(
        name="mako_db_init_validate_block",
        setup=setup,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 5. mako_db_init_begin(a, kv_opt, blk_num, blk_hash, exp_root, flags)
# ---------------------------------------------------------------------------
def _spec_begin() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=True)
        rbh = MemRegion("blk_hash", bv64(0x3000_0000), bv64(32), writable=False)
        rer = MemRegion("exp_root", bv64(0x3100_0000), bv64(32), writable=False)
        st.regions.extend([ra, rkv, rbh, rer])
        has_kv = z3.Bool("bg_has_kv")
        st.regs[0] = ra.base
        st.regs[1] = z3.If(has_kv, rkv.base, bv64(0))
        st.regs[2] = _fresh("bg_blk")
        st.regs[3] = rbh.base
        st.regs[4] = rer.base
        st.regs[5] = _fresh("bg_flags")
        box.update(
            ra=ra, rkv=rkv, rbh=rbh, rer=rer, has_kv=has_kv,
            load_ret=_fresh("bg_ld_ret"),
            loaded_st=_fresh("bg_ld_st"),
            val_ret=_fresh("bg_val_ret"),
            eq_ret=_fresh("bg_eq_ret"),
            save_ret=_fresh("bg_sv_ret"),
        )

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.And(
            _ret_err_or_ok(box["load_ret"]),
            _ret_err_or_ok(box["val_ret"]),
            _ret_err_or_ok(box["save_ret"]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        a = box["ra"].base
        if target == "mako_db_init_load_anchor":
            _add_ob(st, obs, "ld_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "ld_a", st.regs[1] == a)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "bg_ld", 64)
            st.mem = store_le(st.mem, a + bv64(_DB_INIT_STATUS), box["loaded_st"], 8)
            st.regs[0] = box["load_ret"]
        elif target == "mako_db_init_validate_block":
            _add_ob(st, obs, "vb_a", st.regs[0] == a)
            _add_ob(st, obs, "vb_hash", st.regs[2] == box["rbh"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "bg_vb", 64, [(a + bv64(_DB_INIT_STATUS), 8)])
            st.regs[0] = box["val_ret"]
        elif target == "mako_db_live_eq32":
            _add_ob(st, obs, "eq_a", st.regs[0] == a + bv64(_DB_INIT_EXPROOT))
            _add_ob(st, obs, "eq_b", st.regs[1] == box["rer"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "bg_eq", 64)
            st.regs[0] = box["eq_ret"]
        elif target == "mako_db_init_anchor_reset":
            _add_ob(st, obs, "rst_a", st.regs[0] == a)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "bg_rst", 64)
        elif target == "mako_db_copy32":
            _add_ob(
                st, obs, "cp_dst",
                z3.Or(st.regs[0] == a + bv64(_DB_INIT_BLKHASH),
                      st.regs[0] == a + bv64(_DB_INIT_EXPROOT)),
            )
            _add_ob(
                st, obs, "cp_src",
                z3.Or(st.regs[1] == box["rbh"].base, st.regs[1] == box["rer"].base),
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "bg_cp", 64, [(a, 8), (a + bv64(8), 8), (a + bv64(16), 8)])
        elif target == "mako_db_init_save_anchor":
            _add_ob(st, obs, "sv_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "sv_a", st.regs[1] == a)
            _add_ob(
                st, obs, "sv_st",
                load_le(st.mem, a + bv64(_DB_INIT_STATUS), 8) == bv64(_DB_INIT_ST_IN_PROGRESS),
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "bg_sv", 64)
            st.regs[0] = box["save_ret"]
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_init_begin",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 6. mako_db_init_set_totals(a, acct_tot, slot_tot, code_tot, branch_tot)
# ---------------------------------------------------------------------------
def _spec_set_totals() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=True)
        st.regions.append(ra)
        st.regs[0] = ra.base
        for i in range(1, 5):
            st.regs[i] = _fresh(f"st_t{i}")
        box["ra"] = ra

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        a = box["ra"].base
        return z3.And(
            load_le(r.mem, a + bv64(_DB_INIT_ACCT_TOT), 8) == e.regs[1],
            load_le(r.mem, a + bv64(_DB_INIT_SLOT_TOT), 8) == e.regs[2],
            load_le(r.mem, a + bv64(_DB_INIT_CODE_TOT), 8) == e.regs[3],
            load_le(r.mem, a + bv64(_DB_INIT_BRANCH_TOT), 8) == e.regs[4],
        )

    return ProofSpec(name="mako_db_init_set_totals", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 7. mako_db_init_progress_bps(const MakoInitAnchor *a) -> 0..10000
# ---------------------------------------------------------------------------
def _spec_progress_bps() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=False)
        st.regions.append(ra)
        st.regs[0] = ra.base
        box["ra"] = ra

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        a = box["ra"].base
        status = load_le(e.mem, a + bv64(_DB_INIT_STATUS), 8)
        ac = load_le(e.mem, a + bv64(_DB_INIT_ACCT_CUR), 8)
        at = load_le(e.mem, a + bv64(_DB_INIT_ACCT_TOT), 8)
        sc = load_le(e.mem, a + bv64(_DB_INIT_SLOT_CUR), 8)
        st_t = load_le(e.mem, a + bv64(_DB_INIT_SLOT_TOT), 8)
        cc = load_le(e.mem, a + bv64(_DB_INIT_CODE_CUR), 8)
        ct = load_le(e.mem, a + bv64(_DB_INIT_CODE_TOT), 8)
        bc = load_le(e.mem, a + bv64(_DB_INIT_BRANCH_CUR), 8)
        bt = load_le(e.mem, a + bv64(_DB_INIT_BRANCH_TOT), 8)
        done = _sat_add64(_sat_add64(_sat_add64(ac, sc), cc), bc)
        tot = _sat_add64(_sat_add64(_sat_add64(at, st_t), ct), bt)
        return z3.And(
            z3.ULE(r.regs[0], bv64(10000)),
            z3.Implies(status == bv64(_DB_INIT_ST_COMPLETED), r.regs[0] == bv64(10000)),
            z3.Implies(
                z3.And(status != bv64(_DB_INIT_ST_COMPLETED), tot == bv64(0)),
                r.regs[0] == bv64(0),
            ),
            z3.Implies(
                z3.And(status != bv64(_DB_INIT_ST_COMPLETED), tot != bv64(0), z3.UGE(done, tot)),
                r.regs[0] == bv64(10000),
            ),
        )

    return ProofSpec(name="mako_db_init_progress_bps", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 8. mako_db_init_hist_upsert(h, kv_opt, blk_num, key, klen, val, vlen)
# ---------------------------------------------------------------------------
def _spec_hist_upsert() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rh = MemRegion("hist", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rents = MemRegion(
            "ents", bv64(0x1100_0000), bv64(_MAX_CAP * _HIST_ENT_SIZE), writable=True
        )
        rkv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=True)
        rkey = MemRegion("key", bv64(0x3000_0000), bv64(_HIST_ENT_MAX_KEY), writable=False)
        rval = MemRegion("val", bv64(0x3100_0000), bv64(_HIST_ENT_MAX_VAL), writable=False)
        st.regions.extend([rh, rents, rkv, rkey, rval])
        has_kv = z3.Bool("hu_has_kv")
        st.mem = store_le(st.mem, rh.base + bv64(_HIST_ENTRIES), rents.base, 8)
        st.regs[0] = rh.base
        st.regs[1] = z3.If(has_kv, rkv.base, bv64(0))
        st.regs[2] = _fresh("hu_blk")
        st.regs[3] = rkey.base
        st.regs[4] = _fresh("hu_klen")
        st.regs[5] = rval.base
        st.regs[6] = _fresh("hu_vlen")
        box.update(rh=rh, rents=rents, rkv=rkv, rkey=rkey, rval=rval)

    def precond(st: SymState) -> z3.BoolRef:
        cap = load_le(st.mem, box["rh"].base + bv64(_HIST_CAP), 8)
        hlen = load_le(st.mem, box["rh"].base + bv64(_HIST_LEN), 8)
        return z3.And(z3.ULE(cap, bv64(_MAX_CAP)), z3.ULE(hlen, cap))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_hist_find_latest_le":
            _add_ob(st, obs, "fl_h", st.regs[0] == box["rh"].base)
            _add_ob(st, obs, "fl_key", st.regs[2] == box["rkey"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "hu_fl", 96)
            st.regs[0] = _fresh("hu_fidx")
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "cp_src", st.regs[1] == box["rval"].base)
            _add_ob(st, obs, "cp_len", z3.ULE(st.regs[2], bv64(_HIST_ENT_MAX_VAL)))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "hu_cp", 96)
        elif target == "mako_hist_append":
            _add_ob(st, obs, "ap_h", st.regs[0] == box["rh"].base)
            _add_ob(st, obs, "ap_key", st.regs[2] == box["rkey"].base)
            _add_ob(st, obs, "ap_val", st.regs[4] == box["rval"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "hu_ap", 96)
            rc = _fresh("hu_ap_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_hist_save_entry":
            _add_ob(st, obs, "se_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "se_ent", _in_reg(st.regs[1], bv64(_HIST_ENT_SIZE), box["rents"]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "hu_se", 96)
            rc = _fresh("hu_se_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_init_hist_upsert",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 9. mako_db_init_apply_account(dst_db, dst_hist, kv, blk_num, src_acc)
# ---------------------------------------------------------------------------
def _spec_apply_account() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rdb = MemRegion("dst_db", bv64(0x1000_0000), bv64(_DB_STATE_SIZE), writable=True)
        raccs = MemRegion(
            "dst_accs", bv64(0x1100_0000), bv64(_MAX_CAP * _DB_ACC_SIZE), writable=True
        )
        rh = MemRegion("dst_hist", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2100_0000), bv64(_KV_STORE_SIZE), writable=True)
        racc = MemRegion("src_acc", bv64(0x3000_0000), bv64(_DB_ACC_SIZE), writable=False)
        st.regions.extend([rdb, raccs, rh, rkv, racc])
        st.mem = store_le(st.mem, rdb.base + bv64(_DB_ACC_PTR), raccs.base, 8)
        st.regs[0] = rdb.base
        st.regs[1] = z3.If(z3.Bool("aa_has_h"), rh.base, bv64(0))
        st.regs[2] = z3.If(z3.Bool("aa_has_kv"), rkv.base, bv64(0))
        st.regs[3] = _fresh("aa_blk")
        st.regs[4] = racc.base
        box.update(rdb=rdb, raccs=raccs, rh=rh, rkv=rkv, racc=racc)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(load_le(st.mem, box["rdb"].base + bv64(_DB_ACC_CAP), 8), bv64(_MAX_CAP))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target in ("mako_db_get_or_create_account", "mako_db_find_account"):
            _add_ob(st, obs, "lkp_db", st.regs[0] == box["rdb"].base)
            _add_ob(st, obs, "lkp_acc", st.regs[1] == box["racc"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "aa_lkp", 80)
            st.regs[0] = _fresh("aa_idx")
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "cp_src", st.regs[1] == box["racc"].base + bv64(_DB_ACC_NONCE))
            _add_ob(st, obs, "cp_len", st.regs[2] == bv64(_DB_P_ACC_VLEN))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "aa_cp", 80)
        elif target == "mako_db_persist_save_account":
            _add_ob(st, obs, "kv_ptr", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "kv_acc", st.regs[1] == box["racc"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "aa_kv", 80)
            rc = _fresh("aa_kv_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_copy20":
            _add_ob(st, obs, "cp20_dst", st.regs[0] == st.sp + bv64(81))
            _add_ob(st, obs, "cp20_src", st.regs[1] == box["racc"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "aa_c20", 80, [(st.sp + bv64(80), 1)])
        elif target == "mako_db_init_hist_upsert":
            _add_ob(st, obs, "hu_h", st.regs[0] == box["rh"].base)
            _add_ob(
                st, obs, "hu_tag",
                load_le(st.mem, st.regs[3], 1) == z3.BitVecVal(_DB_P_TAG_ACC, 8),
            )
            _add_ob(st, obs, "hu_klen", st.regs[4] == bv64(_DB_P_ACC_KLEN))
            _add_ob(st, obs, "hu_val", st.regs[5] == box["racc"].base + bv64(_DB_ACC_NONCE))
            _add_ob(
                st, obs, "hu_vlen",
                z3.Or(st.regs[6] == bv64(0), st.regs[6] == bv64(_DB_P_ACC_VLEN)),
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "aa_hu", 80)
            rc = _fresh("aa_hu_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_init_apply_account",
        stack_limit=192,
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 10. mako_db_init_apply_slot(dst_db, dst_hist, kv, blk_num, src_slot)
# ---------------------------------------------------------------------------
def _spec_apply_slot() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rdb = MemRegion("dst_db", bv64(0x1000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rh = MemRegion("dst_hist", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2100_0000), bv64(_KV_STORE_SIZE), writable=True)
        rsl = MemRegion("src_slot", bv64(0x3000_0000), bv64(_DB_SLOT_SIZE), writable=False)
        st.regions.extend([rdb, rh, rkv, rsl])
        st.regs[0] = rdb.base
        st.regs[1] = z3.If(z3.Bool("as_has_h"), rh.base, bv64(0))
        st.regs[2] = z3.If(z3.Bool("as_has_kv"), rkv.base, bv64(0))
        st.regs[3] = _fresh("as_blk")
        st.regs[4] = rsl.base
        box.update(rdb=rdb, rh=rh, rkv=rkv, rsl=rsl)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_sstore":
            _add_ob(st, obs, "ss_db", st.regs[0] == box["rdb"].base)
            _add_ob(st, obs, "ss_addr", st.regs[1] == box["rsl"].base)
            _add_ob(st, obs, "ss_key", st.regs[2] == box["rsl"].base + bv64(_DB_SLOT_KEY))
            _add_ob(st, obs, "ss_val", st.regs[3] == box["rsl"].base + bv64(_DB_SLOT_VAL))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "as_ss", 64)
            rc = _fresh("as_ss_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_persist_save_slot":
            _add_ob(st, obs, "kv_ptr", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "kv_sl", st.regs[1] == box["rsl"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "as_kv", 64)
            rc = _fresh("as_kv_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_u256_is_zero":
            _add_ob(st, obs, "isz_p", st.regs[0] == box["rsl"].base + bv64(_DB_SLOT_VAL))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "as_iz", 64)
            st.regs[0] = _fresh("as_iz_rc")
        elif target == "mako_db_copy20":
            _add_ob(st, obs, "c20_dst", st.regs[0] == st.sp + bv64(65))
            _add_ob(st, obs, "c20_src", st.regs[1] == box["rsl"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "as_c20", 64, [(st.sp + bv64(64), 1)])
        elif target == "mako_db_copy32":
            _add_ob(st, obs, "c32_dst", st.regs[0] == st.sp + bv64(85))
            _add_ob(st, obs, "c32_src", st.regs[1] == box["rsl"].base + bv64(_DB_SLOT_KEY))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "as_c32", 64, [(st.sp + bv64(64), 1)])
        elif target == "mako_db_init_hist_upsert":
            _add_ob(st, obs, "hu_h", st.regs[0] == box["rh"].base)
            _add_ob(
                st, obs, "hu_tag",
                load_le(st.mem, st.regs[3], 1) == z3.BitVecVal(_DB_P_TAG_SLOT, 8),
            )
            _add_ob(st, obs, "hu_klen", st.regs[4] == bv64(_DB_P_SLOT_KLEN))
            _add_ob(st, obs, "hu_val", st.regs[5] == box["rsl"].base + bv64(_DB_SLOT_VAL))
            _add_ob(
                st, obs, "hu_vlen",
                z3.Or(st.regs[6] == bv64(0), st.regs[6] == bv64(_DB_P_SLOT_VLEN)),
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "as_hu", 64)
            rc = _fresh("as_hu_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_init_apply_slot",
        stack_limit=192,
        setup=setup,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 11. mako_db_init_apply_code(dst_db, kv, src_db, code_idx)
# ---------------------------------------------------------------------------
def _spec_apply_code() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rdst = MemRegion("dst_db", bv64(0x1000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=True)
        rsrc = MemRegion("src_db", bv64(0x3000_0000), bv64(_DB_STATE_SIZE), writable=False)
        rcodes = MemRegion(
            "src_codes", bv64(0x3100_0000), bv64(_MAX_CAP * _DB_CODE_SIZE), writable=False
        )
        rcbuf = MemRegion("src_cbuf", bv64(0x3200_0000), bv64(_MAX_CBUF), writable=False)
        st.regions.extend([rdst, rkv, rsrc, rcodes, rcbuf])
        st.mem = store_le(st.mem, rsrc.base + bv64(_DB_CODE_PTR), rcodes.base, 8)
        st.mem = store_le(st.mem, rsrc.base + bv64(_DB_CODE_BUF), rcbuf.base, 8)
        st.regs[0] = rdst.base
        st.regs[1] = z3.If(z3.Bool("ac_has_kv"), rkv.base, bv64(0))
        st.regs[2] = rsrc.base
        st.regs[3] = _fresh("ac_idx")
        box.update(rdst=rdst, rkv=rkv, rsrc=rsrc, rcodes=rcodes, rcbuf=rcbuf)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(load_le(st.mem, box["rsrc"].base + bv64(_DB_CODE_LEN_F), 8), bv64(_MAX_CAP)),
            z3.ULE(load_le(st.mem, box["rsrc"].base + bv64(_DB_CODE_BUF_LEN), 8), bv64(_MAX_CBUF)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_put_code":
            _add_ob(st, obs, "pc_db", st.regs[0] == box["rdst"].base)
            _add_ob(st, obs, "pc_buf", _in_reg(st.regs[1], st.regs[2], box["rcbuf"]))
            _add_ob(st, obs, "pc_len", z3.ULE(st.regs[2], bv64(_DB_MAX_CODE_SIZE)))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ac_pc", 64)
            rc = _fresh("ac_pc_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_live_eq32":
            _add_ob(st, obs, "eq_got", st.regs[0] == st.sp + bv64(64))
            _add_ob(st, obs, "eq_ce", _in_reg(st.regs[1], bv64(32), box["rcodes"]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ac_eq", 64)
            st.regs[0] = _fresh("ac_eq_rc")
        elif target == "mako_db_persist_save_code":
            _add_ob(st, obs, "sf_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "sf_ce", _in_reg(st.regs[1], bv64(_DB_CODE_SIZE), box["rcodes"]))
            _add_ob(st, obs, "sf_buf", st.regs[2] == box["rcbuf"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ac_sf", 64)
            rc = _fresh("ac_sf_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_code_save_chunked":
            _add_ob(st, obs, "sc_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "sc_h", _in_reg(st.regs[1], bv64(32), box["rcodes"]))
            _add_ob(st, obs, "sc_buf", _in_reg(st.regs[2], st.regs[3], box["rcbuf"]))
            _add_ob(st, obs, "sc_len", z3.UGT(st.regs[3], bv64(_KV_MAX_VAL)))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ac_sc", 64)
            rc = _fresh("ac_sc_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_init_apply_code",
        stack_limit=192,
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 12. mako_db_init_apply_branch(dst_hist, kv, blk_num, src_ent)
# ---------------------------------------------------------------------------
def _spec_apply_branch() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rh = MemRegion("dst_hist", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=True)
        rent = MemRegion("src_ent", bv64(0x3000_0000), bv64(_HIST_ENT_SIZE), writable=False)
        st.regions.extend([rh, rkv, rent])
        has_h = z3.Bool("ab_has_h")
        st.regs[0] = z3.If(has_h, rh.base, bv64(0))
        st.regs[1] = z3.If(z3.Bool("ab_has_kv"), rkv.base, bv64(0))
        st.regs[2] = _fresh("ab_blk")
        st.regs[3] = rent.base
        box.update(rh=rh, rkv=rkv, rent=rent, has_h=has_h, up_ret=_fresh("ab_up_ret"))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_db_init_hist_upsert":
            raise AssertionError(f"unexpected call {target}")
        ent = box["rent"].base
        _add_ob(st, obs, "up_h", st.regs[0] == box["rh"].base)
        _add_ob(st, obs, "up_key", st.regs[3] == ent + bv64(_HIST_ENT_KEY))
        _add_ob(st, obs, "up_klen", st.regs[4] == load_le(st.mem, ent + bv64(_HIST_ENT_KLEN), 8))
        _add_ob(st, obs, "up_val", st.regs[5] == ent + bv64(_HIST_ENT_VAL))
        _add_ob(st, obs, "up_vlen", st.regs[6] == load_le(st.mem, ent + bv64(_HIST_ENT_VLEN), 8))
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "ab_up", 16)
        st.regs[0] = box["up_ret"]

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return r.regs[0] == z3.If(box["has_h"], box["up_ret"], bv64(_MAKO_OK))

    return ProofSpec(
        name="mako_db_init_apply_branch",
        setup=setup,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 12b. mako_db_init_bump_chunk(a, cur_off, new_cur, total, cnt, stage_bit)
# ---------------------------------------------------------------------------
def _spec_bump_chunk() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=True)
        st.regions.append(ra)
        st.regs[0] = ra.base
        st.regs[1] = _fresh("bc_off")
        st.regs[2] = _fresh("bc_cur")
        st.regs[3] = _fresh("bc_tot")
        st.regs[4] = _fresh("bc_cnt")
        st.regs[5] = _fresh("bc_bit")
        box["ra"] = ra

    def precond(st: SymState) -> z3.BoolRef:
        return z3.Or(
            st.regs[1] == bv64(_DB_INIT_ACCT_CUR),
            st.regs[1] == bv64(_DB_INIT_SLOT_CUR),
            st.regs[1] == bv64(_DB_INIT_CODE_CUR),
            st.regs[1] == bv64(_DB_INIT_BRANCH_CUR),
        )

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        a = box["ra"].base
        off, cur, tot, cnt, bit = e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5]
        old_c = load_le(e.mem, a + bv64(_DB_INIT_CHUNKS), 8)
        old_w = load_le(e.mem, a + bv64(_DB_INIT_WRITTEN), 8)
        old_m = load_le(e.mem, a + bv64(_DB_INIT_STAGE_MASK), 8)
        empty = cnt == bv64(0)
        mark = z3.Or(empty, z3.UGE(cur, tot))
        return z3.And(
            load_le(r.mem, a + off + bv64(8), 8) == tot,
            z3.Implies(z3.Not(empty), load_le(r.mem, a + off, 8) == cur),
            z3.Implies(z3.Not(empty), load_le(r.mem, a + bv64(_DB_INIT_CHUNKS), 8) == old_c + 1),
            z3.Implies(
                z3.Not(empty), load_le(r.mem, a + bv64(_DB_INIT_WRITTEN), 8) == old_w + cnt
            ),
            load_le(r.mem, a + bv64(_DB_INIT_STAGE_MASK), 8) == z3.If(mark, old_m | bit, old_m),
        )

    return ProofSpec(
        name="mako_db_init_bump_chunk", setup=setup, precond=precond, postcond=post
    )


# ---------------------------------------------------------------------------
# 13. mako_db_init_ingest_accounts_chunk(a, dst_db, dst_hist, kv, src_accs, src_len, batch_max)
# ---------------------------------------------------------------------------
def _spec_ingest_accounts() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=True)
        rdb = MemRegion("dst_db", bv64(0x2000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rh = MemRegion("dst_hist", bv64(0x2100_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2200_0000), bv64(_KV_STORE_SIZE), writable=True)
        rsrc = MemRegion(
            "src_accs", bv64(0x3000_0000), bv64(_MAX_LEN * _DB_ACC_SIZE), writable=False
        )
        st.regions.extend([ra, rdb, rh, rkv, rsrc])
        st.regs[0] = ra.base
        st.regs[1] = rdb.base
        st.regs[2] = z3.If(z3.Bool("ia_has_h"), rh.base, bv64(0))
        st.regs[3] = z3.If(z3.Bool("ia_has_kv"), rkv.base, bv64(0))
        st.regs[4] = rsrc.base
        st.regs[5] = _fresh("ia_slen")
        st.regs[6] = _fresh("ia_bmax")
        box.update(ra=ra, rdb=rdb, rh=rh, rkv=rkv, rsrc=rsrc)

    def precond(st: SymState) -> z3.BoolRef:
        start = load_le(st.mem, box["ra"].base + bv64(_DB_INIT_ACCT_CUR), 8)
        return z3.And(z3.ULE(st.regs[5], bv64(_MAX_LEN)), z3.ULE(start, bv64(_MAX_LEN)))

    def loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
        start = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_ACCT_CUR), 8)
        blk = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_BLKNUM), 8)
        slen, bmax = e.regs[5], e.regs[6]
        rem = slen - start
        cnt = z3.If(z3.ULE(rem, bmax), rem, bmax)
        end = start + cnt
        return z3.And(
            *_saved_frame(st, e, 10, 96),
            st.regs[19] == box["ra"].base,
            st.regs[20] == box["rdb"].base,
            st.regs[21] == e.regs[2],
            st.regs[22] == e.regs[3],
            st.regs[23] == box["rsrc"].base,
            st.regs[24] == slen,
            st.regs[25] == blk,
            st.regs[27] == end,
            st.regs[28] == cnt,
            z3.ULT(start, slen),
            z3.UGT(cnt, bv64(0)),
            z3.UGE(st.regs[26], start),
            z3.ULE(st.regs[26], end),
            z3.ULE(end, bv64(_MAX_LEN)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_init_apply_account":
            _add_ob(st, obs, "aa_db", st.regs[0] == box["rdb"].base)
            _add_ob(st, obs, "aa_src", _in_reg(st.regs[4], bv64(_DB_ACC_SIZE), box["rsrc"]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ia_aa", 96)
            rc = _fresh("ia_aa_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_keccak256":
            _add_ob(st, obs, "kc_out", st.regs[0] == box["ra"].base + bv64(_DB_INIT_LAST_ACCT))
            _add_ob(st, obs, "kc_in", _in_reg(st.regs[1], bv64(20), box["rsrc"]))
            _add_ob(st, obs, "kc_len", st.regs[2] == bv64(20))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ia_kc", 96)
        elif target == "mako_db_init_bump_chunk":
            _add_ob(st, obs, "bc_a", st.regs[0] == box["ra"].base)
            _add_ob(st, obs, "bc_off", st.regs[1] == bv64(_DB_INIT_ACCT_CUR))
            _add_ob(st, obs, "bc_bit", st.regs[5] == bv64(_DB_INIT_STAGE_ACCTS))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ia_bc", 96)
        elif target == "mako_db_init_save_anchor":
            _add_ob(st, obs, "sv_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "sv_a", st.regs[1] == box["ra"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ia_sv", 96)
            rc = _fresh("ia_sv_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(z3.ULE(r.regs[0], bv64(_MAX_LEN)), r.regs[0] < bv64(0))

    return ProofSpec(
        name="mako_db_init_ingest_accounts_chunk",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
        loops=(LoopInvariant(
            label=".Ldia_loop",
            invariant=loop_inv,
            variant=lambda _e, st: st.regs[27] - st.regs[26],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12,
                        19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),),
    )


# ---------------------------------------------------------------------------
# 14. mako_db_init_ingest_slots_chunk(a, dst_db, dst_hist, kv, src_slots, src_len, batch_max)
# ---------------------------------------------------------------------------
def _spec_ingest_slots() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=True)
        rdb = MemRegion("dst_db", bv64(0x2000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rh = MemRegion("dst_hist", bv64(0x2100_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2200_0000), bv64(_KV_STORE_SIZE), writable=True)
        rsrc = MemRegion(
            "src_slots", bv64(0x3000_0000), bv64(_MAX_LEN * _DB_SLOT_SIZE), writable=False
        )
        st.regions.extend([ra, rdb, rh, rkv, rsrc])
        st.regs[0] = ra.base
        st.regs[1] = rdb.base
        st.regs[2] = z3.If(z3.Bool("is_has_h"), rh.base, bv64(0))
        st.regs[3] = z3.If(z3.Bool("is_has_kv"), rkv.base, bv64(0))
        st.regs[4] = rsrc.base
        st.regs[5] = _fresh("is_slen")
        st.regs[6] = _fresh("is_bmax")
        box.update(ra=ra, rdb=rdb, rh=rh, rkv=rkv, rsrc=rsrc)

    def precond(st: SymState) -> z3.BoolRef:
        start = load_le(st.mem, box["ra"].base + bv64(_DB_INIT_SLOT_CUR), 8)
        return z3.And(z3.ULE(st.regs[5], bv64(_MAX_LEN)), z3.ULE(start, bv64(_MAX_LEN)))

    def loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
        start = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_SLOT_CUR), 8)
        blk = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_BLKNUM), 8)
        slen, bmax = e.regs[5], e.regs[6]
        rem = slen - start
        cnt = z3.If(z3.ULE(rem, bmax), rem, bmax)
        end = start + cnt
        return z3.And(
            *_saved_frame(st, e, 10, 160),
            st.regs[19] == box["ra"].base,
            st.regs[20] == box["rdb"].base,
            st.regs[21] == e.regs[2],
            st.regs[22] == e.regs[3],
            st.regs[23] == box["rsrc"].base,
            st.regs[24] == slen,
            st.regs[25] == blk,
            st.regs[27] == end,
            st.regs[28] == cnt,
            z3.ULT(start, slen),
            z3.UGT(cnt, bv64(0)),
            z3.UGE(st.regs[26], start),
            z3.ULE(st.regs[26], end),
            z3.ULE(end, bv64(_MAX_LEN)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_init_apply_slot":
            _add_ob(st, obs, "as_db", st.regs[0] == box["rdb"].base)
            _add_ob(st, obs, "as_src", _in_reg(st.regs[4], bv64(_DB_SLOT_SIZE), box["rsrc"]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "is_as", 96)
            rc = _fresh("is_as_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_copy20":
            _add_ob(st, obs, "c20_dst", st.regs[0] == st.sp + bv64(96))
            _add_ob(st, obs, "c20_src", _in_reg(st.regs[1], bv64(20), box["rsrc"]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "is_c20", 96)
        elif target == "mako_db_copy32":
            _add_ob(st, obs, "c32_dst", st.regs[0] == st.sp + bv64(116))
            _add_ob(st, obs, "c32_src", _in_reg(st.regs[1], bv64(32), box["rsrc"]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "is_c32", 96)
        elif target == "mako_keccak256":
            _add_ob(st, obs, "kc_out", st.regs[0] == box["ra"].base + bv64(_DB_INIT_LAST_SLOT))
            _add_ob(st, obs, "kc_in", st.regs[1] == st.sp + bv64(96))
            _add_ob(st, obs, "kc_len", st.regs[2] == bv64(52))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "is_kc", 96)
        elif target == "mako_db_init_bump_chunk":
            _add_ob(st, obs, "bc_a", st.regs[0] == box["ra"].base)
            _add_ob(st, obs, "bc_off", st.regs[1] == bv64(_DB_INIT_SLOT_CUR))
            _add_ob(st, obs, "bc_bit", st.regs[5] == bv64(_DB_INIT_STAGE_SLOTS))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "is_bc", 96)
        elif target == "mako_db_init_save_anchor":
            _add_ob(st, obs, "sv_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "sv_a", st.regs[1] == box["ra"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "is_sv", 96)
            rc = _fresh("is_sv_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(z3.ULE(r.regs[0], bv64(_MAX_LEN)), r.regs[0] < bv64(0))

    return ProofSpec(
        name="mako_db_init_ingest_slots_chunk",
        stack_limit=224,
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
        loops=(LoopInvariant(
            label=".Ldis_loop",
            invariant=loop_inv,
            variant=lambda _e, st: st.regs[27] - st.regs[26],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12,
                        19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),),
    )


# ---------------------------------------------------------------------------
# 15. mako_db_init_ingest_codes_chunk(a, dst_db, kv, src_db, batch_max)
# ---------------------------------------------------------------------------
def _spec_ingest_codes() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=True)
        rdst = MemRegion("dst_db", bv64(0x2000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2100_0000), bv64(_KV_STORE_SIZE), writable=True)
        rsrc = MemRegion("src_db", bv64(0x3000_0000), bv64(_DB_STATE_SIZE), writable=False)
        st.regions.extend([ra, rdst, rkv, rsrc])
        st.regs[0] = ra.base
        st.regs[1] = rdst.base
        st.regs[2] = z3.If(z3.Bool("ic_has_kv"), rkv.base, bv64(0))
        st.regs[3] = rsrc.base
        st.regs[4] = _fresh("ic_bmax")
        box.update(ra=ra, rdst=rdst, rkv=rkv, rsrc=rsrc)

    def precond(st: SymState) -> z3.BoolRef:
        start = load_le(st.mem, box["ra"].base + bv64(_DB_INIT_CODE_CUR), 8)
        slen = load_le(st.mem, box["rsrc"].base + bv64(_DB_CODE_LEN_F), 8)
        return z3.And(z3.ULE(slen, bv64(_MAX_LEN)), z3.ULE(start, bv64(_MAX_LEN)))

    def loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
        start = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_CODE_CUR), 8)
        slen = load_le(e.mem, box["rsrc"].base + bv64(_DB_CODE_LEN_F), 8)
        bmax = e.regs[4]
        rem = slen - start
        cnt = z3.If(z3.ULE(rem, bmax), rem, bmax)
        end = start + cnt
        return z3.And(
            *_saved_frame(st, e, 8, 96),
            st.regs[19] == box["ra"].base,
            st.regs[20] == box["rdst"].base,
            st.regs[21] == e.regs[2],
            st.regs[22] == box["rsrc"].base,
            st.regs[23] == slen,
            st.regs[25] == end,
            st.regs[26] == cnt,
            z3.ULT(start, slen),
            z3.UGT(cnt, bv64(0)),
            z3.UGE(st.regs[24], start),
            z3.ULE(st.regs[24], end),
            z3.ULE(end, bv64(_MAX_LEN)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_init_apply_code":
            _add_ob(st, obs, "ac_dst", st.regs[0] == box["rdst"].base)
            _add_ob(st, obs, "ac_src", st.regs[2] == box["rsrc"].base)
            _add_ob(st, obs, "ac_idx", z3.ULT(st.regs[3], bv64(_MAX_LEN)))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ic_ac", 80)
            rc = _fresh("ic_ac_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_init_bump_chunk":
            _add_ob(st, obs, "bc_a", st.regs[0] == box["ra"].base)
            _add_ob(st, obs, "bc_off", st.regs[1] == bv64(_DB_INIT_CODE_CUR))
            _add_ob(st, obs, "bc_bit", st.regs[5] == bv64(_DB_INIT_STAGE_CODES))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ic_bc", 80)
        elif target == "mako_db_init_save_anchor":
            _add_ob(st, obs, "sv_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "sv_a", st.regs[1] == box["ra"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ic_sv", 80)
            rc = _fresh("ic_sv_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(z3.ULE(r.regs[0], bv64(_MAX_LEN)), r.regs[0] < bv64(0))

    return ProofSpec(
        name="mako_db_init_ingest_codes_chunk",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
        loops=(LoopInvariant(
            label=".Ldic_loop",
            invariant=loop_inv,
            variant=lambda _e, st: st.regs[25] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12,
                        19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),),
    )


# ---------------------------------------------------------------------------
# 16. mako_db_init_ingest_branches_chunk(a, dst_hist, kv, src_ents, src_len, batch_max)
# ---------------------------------------------------------------------------
def _spec_ingest_branches() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=True)
        rh = MemRegion("dst_hist", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2100_0000), bv64(_KV_STORE_SIZE), writable=True)
        rsrc = MemRegion(
            "src_ents", bv64(0x3000_0000), bv64(_MAX_LEN * _HIST_ENT_SIZE), writable=False
        )
        st.regions.extend([ra, rh, rkv, rsrc])
        st.regs[0] = ra.base
        st.regs[1] = z3.If(z3.Bool("ib_has_h"), rh.base, bv64(0))
        st.regs[2] = z3.If(z3.Bool("ib_has_kv"), rkv.base, bv64(0))
        st.regs[3] = rsrc.base
        st.regs[4] = _fresh("ib_slen")
        st.regs[5] = _fresh("ib_bmax")
        box.update(ra=ra, rh=rh, rkv=rkv, rsrc=rsrc)

    def precond(st: SymState) -> z3.BoolRef:
        start = load_le(st.mem, box["ra"].base + bv64(_DB_INIT_BRANCH_CUR), 8)
        return z3.And(z3.ULE(st.regs[4], bv64(_MAX_LEN)), z3.ULE(start, bv64(_MAX_LEN)))

    def loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
        start = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_BRANCH_CUR), 8)
        blk = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_BLKNUM), 8)
        slen, bmax = e.regs[4], e.regs[5]
        rem = slen - start
        cnt = z3.If(z3.ULE(rem, bmax), rem, bmax)
        end = start + cnt
        return z3.And(
            *_saved_frame(st, e, 9, 96),
            st.regs[19] == box["ra"].base,
            st.regs[20] == e.regs[1],
            st.regs[21] == e.regs[2],
            st.regs[22] == box["rsrc"].base,
            st.regs[23] == slen,
            st.regs[24] == blk,
            st.regs[26] == end,
            st.regs[27] == cnt,
            z3.ULT(start, slen),
            z3.UGT(cnt, bv64(0)),
            z3.UGE(st.regs[25], start),
            z3.ULE(st.regs[25], end),
            z3.ULE(end, bv64(_MAX_LEN)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_init_apply_branch":
            _add_ob(st, obs, "ab_src", _in_reg(st.regs[3], bv64(_HIST_ENT_SIZE), box["rsrc"]))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ib_ab", 88)
            rc = _fresh("ib_ab_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_init_bump_chunk":
            _add_ob(st, obs, "bc_a", st.regs[0] == box["ra"].base)
            _add_ob(st, obs, "bc_off", st.regs[1] == bv64(_DB_INIT_BRANCH_CUR))
            _add_ob(st, obs, "bc_bit", st.regs[5] == bv64(_DB_INIT_STAGE_BRANCHES))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ib_bc", 88)
        elif target == "mako_db_init_save_anchor":
            _add_ob(st, obs, "sv_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "sv_a", st.regs[1] == box["ra"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "ib_sv", 88)
            rc = _fresh("ib_sv_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(z3.ULE(r.regs[0], bv64(_MAX_LEN)), r.regs[0] < bv64(0))

    return ProofSpec(
        name="mako_db_init_ingest_branches_chunk",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
        loops=(LoopInvariant(
            label=".Ldib_loop",
            invariant=loop_inv,
            variant=lambda _e, st: st.regs[26] - st.regs[25],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12,
                        19, 20, 21, 22, 23, 24, 25, 26, 27, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),),
    )


# ---------------------------------------------------------------------------
# 17. mako_db_init_reload_chunked_codes(kv, dst_db, scratch, scratch_cap)
# ---------------------------------------------------------------------------
def _spec_reload_chunked_codes() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rkv = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=False)
        ridx = MemRegion("idx", bv64(0x1100_0000), bv64(_MAX_LEN * _KV_IDX_SIZE), writable=False)
        rdb = MemRegion("dst_db", bv64(0x2000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rscr = MemRegion("scratch", bv64(0x3000_0000), bv64(_DB_MAX_CODE_SIZE), writable=True)
        st.regions.extend([rkv, ridx, rdb, rscr])
        st.mem = store_le(st.mem, rkv.base + bv64(_KV_IDX_PTR), ridx.base, 8)
        st.regs[0] = rkv.base
        st.regs[1] = rdb.base
        st.regs[2] = rscr.base
        st.regs[3] = _fresh("rc_scap")
        box.update(rkv=rkv, ridx=ridx, rdb=rdb, rscr=rscr)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(load_le(st.mem, box["rkv"].base + bv64(_KV_IDX_LEN), 8), bv64(_MAX_LEN))

    def loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
        ilen = load_le(e.mem, box["rkv"].base + bv64(_KV_IDX_LEN), 8)
        return z3.And(
            *_saved_frame(st, e, 7, 80),
            st.regs[19] == box["rkv"].base,
            st.regs[20] == box["rdb"].base,
            st.regs[21] == box["rscr"].base,
            st.regs[22] == e.regs[3],
            st.regs[23] == box["ridx"].base,
            st.regs[24] == ilen,
            z3.ULE(st.regs[25], ilen),
            z3.ULE(ilen, bv64(_MAX_LEN)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_db_code_load_to_db":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "cc_db", st.regs[0] == box["rdb"].base)
        _add_ob(st, obs, "cc_kv", st.regs[1] == box["rkv"].base)
        _add_ob(st, obs, "cc_hash", _in_reg(st.regs[2], bv64(32), box["ridx"]))
        _add_ob(st, obs, "cc_scr", st.regs[3] == box["rscr"].base)
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "rcc_ld", 72)
        st.regs[0] = _fresh("rcc_rc")

    return ProofSpec(
        name="mako_db_init_reload_chunked_codes",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
        loops=(LoopInvariant(
            label=".Ldircc_loop",
            invariant=loop_inv,
            variant=lambda _e, st: st.regs[24] - st.regs[25],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12,
                        19, 20, 21, 22, 23, 24, 25, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),),
    )


# ---------------------------------------------------------------------------
# 18. mako_db_init_reload_partial(kv, dst_db, dst_hist, a, scratch, scratch_cap)
# ---------------------------------------------------------------------------
def _spec_reload_partial() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rkv = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=False)
        ridx = MemRegion("idx", bv64(0x1100_0000), bv64(_MAX_LEN * _KV_IDX_SIZE), writable=False)
        rdb = MemRegion("dst_db", bv64(0x2000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rh = MemRegion("dst_hist", bv64(0x2100_0000), bv64(_HIST_STORE_SIZE), writable=True)
        ra = MemRegion("anchor", bv64(0x2200_0000), bv64(_DB_INIT_SIZE), writable=False)
        rscr = MemRegion("scratch", bv64(0x3000_0000), bv64(_DB_MAX_CODE_SIZE), writable=True)
        st.regions.extend([rkv, ridx, rdb, rh, ra, rscr])
        st.mem = store_le(st.mem, rkv.base + bv64(_KV_IDX_PTR), ridx.base, 8)
        st.regs[0] = rkv.base
        st.regs[1] = rdb.base
        st.regs[2] = z3.If(z3.Bool("rp_has_h"), rh.base, bv64(0))
        st.regs[3] = ra.base
        st.regs[4] = rscr.base
        st.regs[5] = _fresh("rp_scap")
        box.update(rkv=rkv, ridx=ridx, rdb=rdb, rh=rh, ra=ra, rscr=rscr)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(load_le(st.mem, box["rkv"].base + bv64(_KV_IDX_LEN), 8), bv64(_MAX_LEN))

    def loop_inv(e: SymState, st: SymState) -> z3.BoolRef:
        ilen = load_le(e.mem, box["rkv"].base + bv64(_KV_IDX_LEN), 8)
        status = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_STATUS), 8)
        blk = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_BLKNUM), 8)
        return z3.And(
            *_saved_frame(st, e, 10, 96),
            st.regs[19] == box["rkv"].base,
            st.regs[20] == box["rdb"].base,
            st.regs[21] == box["rh"].base,
            st.regs[22] == box["rscr"].base,
            st.regs[23] == e.regs[5],
            st.regs[24] == box["ridx"].base,
            st.regs[25] == ilen,
            st.regs[26] == status,
            st.regs[27] == blk,
            z3.ULE(st.regs[28], ilen),
            z3.ULE(ilen, bv64(_MAX_LEN)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_checkpoint_load":
            _add_ob(st, obs, "ck_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "ck_db", st.regs[1] == box["rdb"].base)
            _add_ob(st, obs, "ck_scr", st.regs[2] == box["rscr"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rp_ck", 96)
            rc = _fresh("rp_ck_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_init_reload_chunked_codes":
            _add_ob(st, obs, "cc_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "cc_db", st.regs[1] == box["rdb"].base)
            _add_ob(st, obs, "cc_scr", st.regs[2] == box["rscr"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rp_cc", 96)
            rc = _fresh("rp_cc_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_hist_load_kv_entry":
            _add_ob(st, obs, "he_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "he_idx", _in_reg(st.regs[1], bv64(_KV_IDX_SIZE), box["ridx"]))
            _add_ob(st, obs, "he_h", st.regs[2] == box["rh"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rp_he", 96)
            st.regs[0] = _fresh("rp_he_rc")
        elif target == "mako_db_hist_sort_entries":
            _add_ob(st, obs, "srt_h", st.regs[0] == box["rh"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "rp_srt", 96)
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_init_reload_partial",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
        loops=(LoopInvariant(
            label=".Ldirp_hloop",
            invariant=loop_inv,
            variant=lambda _e, st: st.regs[25] - st.regs[28],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12,
                        19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),),
    )


# ---------------------------------------------------------------------------
# 19. mako_db_init_seal_window(dst_hist, kv_opt, blk_num)
# ---------------------------------------------------------------------------
def _spec_seal_window() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rh = MemRegion("dst_hist", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=True)
        st.regions.extend([rh, rkv])
        has_kv = z3.Bool("sw_has_kv")
        st.regs[0] = rh.base
        st.regs[1] = z3.If(has_kv, rkv.base, bv64(0))
        st.regs[2] = _fresh("sw_blk")
        box.update(rh=rh, rkv=rkv, has_kv=has_kv, sw_ret=_fresh("sw_ret"))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_db_hist_save_window":
            raise AssertionError(f"unexpected call {target}")
        h = box["rh"].base
        _add_ob(st, obs, "sw_kv", st.regs[0] == box["rkv"].base)
        _add_ob(st, obs, "sw_h", st.regs[1] == h)
        _add_ob(st, obs, "sw_win", load_le(st.mem, h + bv64(_HIST_HAS_WIN), 8) == bv64(1))
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(
            st, "sw_sv", 16,
            [(h + bv64(_HIST_EARLIEST), 8), (h + bv64(_HIST_LATEST), 8),
             (h + bv64(_HIST_HAS_WIN), 8)],
        )
        st.regs[0] = box["sw_ret"]

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        h = box["rh"].base
        return z3.And(
            load_le(r.mem, h + bv64(_HIST_EARLIEST), 8) == e.regs[2],
            load_le(r.mem, h + bv64(_HIST_LATEST), 8) == e.regs[2],
            load_le(r.mem, h + bv64(_HIST_HAS_WIN), 8) == bv64(1),
            r.regs[0] == z3.If(box["has_kv"], box["sw_ret"], bv64(_MAKO_OK)),
        )

    return ProofSpec(
        name="mako_db_init_seal_window",
        setup=setup,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 20. mako_db_init_seal_live_head(lc, kv_opt, a, root)
# ---------------------------------------------------------------------------
def _spec_seal_live_head() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rlc = MemRegion("lc", bv64(0x1000_0000), bv64(_DB_LIVE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=True)
        ra = MemRegion("anchor", bv64(0x3000_0000), bv64(_DB_INIT_SIZE), writable=False)
        rrt = MemRegion("root", bv64(0x3100_0000), bv64(32), writable=False)
        st.regions.extend([rlc, rkv, ra, rrt])
        has_kv = z3.Bool("sl_has_kv")
        st.regs[0] = rlc.base
        st.regs[1] = z3.If(has_kv, rkv.base, bv64(0))
        st.regs[2] = ra.base
        st.regs[3] = rrt.base
        box.update(rlc=rlc, rkv=rkv, ra=ra, rrt=rrt, has_kv=has_kv, sh_ret=_fresh("sl_ret"))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        lc = box["rlc"].base
        if target == "mako_db_copy32":
            _add_ob(
                st, obs, "cp_dst",
                z3.Or(st.regs[0] == lc + bv64(_DB_LIVE_HEAD_HASH),
                      st.regs[0] == lc + bv64(_DB_LIVE_HEAD_ROOT)),
            )
            _add_ob(
                st, obs, "cp_src",
                z3.Or(st.regs[1] == box["ra"].base + bv64(_DB_INIT_BLKHASH),
                      st.regs[1] == box["rrt"].base),
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "sl_cp", 48)
        elif target == "mako_db_live_save_head":
            _add_ob(st, obs, "sh_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "sh_lc", st.regs[1] == lc)
            _add_ob(st, obs, "sh_has", load_le(st.mem, lc + bv64(_DB_LIVE_HAS_HEAD), 8) == bv64(1))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(
                st, "sl_sh", 48,
                [(lc + bv64(_DB_LIVE_HAS_HEAD), 8), (lc + bv64(_DB_LIVE_HEAD_BLK), 8)],
            )
            st.regs[0] = box["sh_ret"]
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        lc = box["rlc"].base
        blk = load_le(e.mem, box["ra"].base + bv64(_DB_INIT_BLKNUM), 8)
        return z3.And(
            load_le(r.mem, lc + bv64(_DB_LIVE_HAS_HEAD), 8) == bv64(1),
            load_le(r.mem, lc + bv64(_DB_LIVE_HEAD_BLK), 8) == blk,
            r.regs[0] == z3.If(box["has_kv"], box["sh_ret"], bv64(_MAKO_OK)),
        )

    return ProofSpec(
        name="mako_db_init_seal_live_head",
        setup=setup,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 20b. mako_db_init_seal_outputs(a, dst_hist, kv, lc_opt, blk_num, calc_root)
# ---------------------------------------------------------------------------
def _spec_seal_outputs() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=False)
        rh = MemRegion("dst_hist", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2100_0000), bv64(_KV_STORE_SIZE), writable=True)
        rlc = MemRegion("lc", bv64(0x2200_0000), bv64(_DB_LIVE_SIZE), writable=True)
        rrt = MemRegion("calc_root", bv64(0x3000_0000), bv64(32), writable=False)
        st.regions.extend([ra, rh, rkv, rlc, rrt])
        st.regs[0] = ra.base
        st.regs[1] = z3.If(z3.Bool("so_has_h"), rh.base, bv64(0))
        st.regs[2] = z3.If(z3.Bool("so_has_kv"), rkv.base, bv64(0))
        st.regs[3] = z3.If(z3.Bool("so_has_lc"), rlc.base, bv64(0))
        st.regs[4] = _fresh("so_blk")
        st.regs[5] = rrt.base
        box.update(ra=ra, rh=rh, rkv=rkv, rlc=rlc, rrt=rrt)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_init_seal_window":
            _add_ob(st, obs, "sw_h", st.regs[0] == box["rh"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "so_sw", 64)
            rc = _fresh("so_sw_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_persist_save_meta":
            _add_ob(st, obs, "mt_kv", st.regs[0] == box["rkv"].base)
            _add_ob(st, obs, "mt_rt", st.regs[2] == box["rrt"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "so_mt", 64)
            rc = _fresh("so_mt_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_init_seal_live_head":
            _add_ob(st, obs, "sl_lc", st.regs[0] == box["rlc"].base)
            _add_ob(st, obs, "sl_a", st.regs[2] == box["ra"].base)
            _add_ob(st, obs, "sl_rt", st.regs[3] == box["rrt"].base)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "so_sl", 64)
            rc = _fresh("so_sl_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_init_seal_outputs",
        setup=setup,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 20c. mako_db_init_finalize_anchor(a, kv_opt) -> OK|err (atomic status rollback)
# ---------------------------------------------------------------------------
def _spec_finalize_anchor() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=True)
        st.regions.extend([ra, rkv])
        has_kv = z3.Bool("fa_has_kv")
        st.regs[0] = ra.base
        st.regs[1] = z3.If(has_kv, rkv.base, bv64(0))
        box.update(ra=ra, rkv=rkv, has_kv=has_kv, sa_ret=_fresh("fa_sa_ret"))

    def precond(_st: SymState) -> z3.BoolRef:
        return _ret_err_or_ok(box["sa_ret"])

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_db_init_save_anchor":
            raise AssertionError(f"unexpected call {target}")
        a = box["ra"].base
        _add_ob(st, obs, "sa_kv", st.regs[0] == box["rkv"].base)
        _add_ob(st, obs, "sa_a", st.regs[1] == a)
        _add_ob(
            st, obs, "sa_done",
            load_le(st.mem, a + bv64(_DB_INIT_STATUS), 8) == bv64(_DB_INIT_ST_COMPLETED),
        )
        clobber_caller_saved(st, f"{target}_{st.steps}")
        _havoc_preserve_stack(st, "fa_sa", 24, [(a + bv64(_DB_INIT_STATUS), 8)])
        st.regs[0] = box["sa_ret"]

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        a = box["ra"].base
        st_out = load_le(r.mem, a + bv64(_DB_INIT_STATUS), 8)
        ok_ret = z3.If(box["has_kv"], box["sa_ret"], bv64(_MAKO_OK))
        return z3.And(
            r.regs[0] == ok_ret,
            z3.Implies(r.regs[0] == bv64(_MAKO_OK), st_out == bv64(_DB_INIT_ST_COMPLETED)),
            z3.Implies(r.regs[0] != bv64(_MAKO_OK), st_out == bv64(_DB_INIT_ST_IN_PROGRESS)),
        )

    return ProofSpec(
        name="mako_db_init_finalize_anchor",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


# ---------------------------------------------------------------------------
# 21. mako_db_init_commit(a, dst_db, incr, dst_hist, kv, lc_opt, out_root)
# ---------------------------------------------------------------------------
def _spec_commit() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("anchor", bv64(0x1000_0000), bv64(_DB_INIT_SIZE), writable=True)
        rdb = MemRegion("dst_db", bv64(0x2000_0000), bv64(_DB_STATE_SIZE), writable=True)
        rinc = MemRegion("incr", bv64(0x2100_0000), bv64(_DB_INCR_SIZE), writable=True)
        rh = MemRegion("dst_hist", bv64(0x2200_0000), bv64(_HIST_STORE_SIZE), writable=True)
        rkv = MemRegion("kv", bv64(0x2300_0000), bv64(_KV_STORE_SIZE), writable=True)
        rlc = MemRegion("lc", bv64(0x2400_0000), bv64(_DB_LIVE_SIZE), writable=True)
        rout = MemRegion("out_root", bv64(0x3000_0000), bv64(32), writable=True)
        st.regions.extend([ra, rdb, rinc, rh, rkv, rlc, rout])
        st.regs[0] = ra.base
        st.regs[1] = rdb.base
        st.regs[2] = rinc.base
        st.regs[3] = z3.If(z3.Bool("cm_has_h"), rh.base, bv64(0))
        st.regs[4] = z3.If(z3.Bool("cm_has_kv"), rkv.base, bv64(0))
        st.regs[5] = z3.If(z3.Bool("cm_has_lc"), rlc.base, bv64(0))
        st.regs[6] = rout.base
        box.update(ra=ra, rdb=rdb, rinc=rinc, rh=rh, rkv=rkv, rlc=rlc, rout=rout)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        a = box["ra"].base
        if target == "mako_db_incr_sync_root":
            _add_ob(st, obs, "sy_inc", st.regs[0] == box["rinc"].base)
            _add_ob(st, obs, "sy_db", st.regs[1] == box["rdb"].base)
            _add_ob(st, obs, "sy_full", st.regs[2] == bv64(1))
            _add_ob(st, obs, "sy_out", st.regs[3] == st.sp + bv64(80))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cm_sy", 80, [(a, 8)])
            rc = _fresh("cm_sy_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_live_eq32":
            _add_ob(st, obs, "eq_calc", st.regs[0] == st.sp + bv64(80))
            _add_ob(st, obs, "eq_exp", st.regs[1] == a + bv64(_DB_INIT_EXPROOT))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cm_eq", 80, [(a, 8)])
            st.regs[0] = _fresh("cm_eq_rc")
        elif target == "mako_db_copy32":
            _add_ob(
                st, obs, "cp_dst",
                z3.Or(st.regs[0] == box["rout"].base, st.regs[0] == a + bv64(_DB_INIT_EXPROOT)),
            )
            _add_ob(
                st, obs, "cp_src",
                z3.Or(st.regs[1] == st.sp + bv64(80), st.regs[1] == a + bv64(_DB_INIT_EXPROOT)),
            )
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cm_cp", 80, [(a, 8)])
        elif target == "mako_db_init_seal_outputs":
            _add_ob(st, obs, "so_a", st.regs[0] == a)
            _add_ob(st, obs, "so_rt", st.regs[5] == st.sp + bv64(80))
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cm_so", 80, [(a, 8)])
            rc = _fresh("cm_so_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.regs[0] = rc
        elif target == "mako_db_init_finalize_anchor":
            _add_ob(st, obs, "fa_a", st.regs[0] == a)
            clobber_caller_saved(st, f"{target}_{st.steps}")
            _havoc_preserve_stack(st, "cm_fa", 80)
            rc = _fresh("cm_fa_rc")
            st.path_conds.append(_ret_err_or_ok(rc))
            st.mem = store_le(
                st.mem, a + bv64(_DB_INIT_STATUS),
                z3.If(rc == bv64(_MAKO_OK), bv64(_DB_INIT_ST_COMPLETED),
                      bv64(_DB_INIT_ST_IN_PROGRESS)), 8,
            )
            st.regs[0] = rc
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        a = box["ra"].base
        return z3.And(
            _ret_err_or_ok(r.regs[0]),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_ERR_CRYPTO),
                load_le(r.mem, a + bv64(_DB_INIT_STATUS), 8) == bv64(_DB_INIT_ST_IN_PROGRESS),
            ),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                load_le(r.mem, a + bv64(_DB_INIT_STATUS), 8) == bv64(_DB_INIT_ST_COMPLETED),
            ),
        )

    return ProofSpec(
        name="mako_db_init_commit",
        stack_limit=192,
        setup=setup,
        postcond=post,
        call_handler=call_handler,
    )


for _fn in (
    _spec_anchor_reset,
    _spec_save_anchor,
    _spec_load_anchor,
    _spec_validate_block,
    _spec_begin,
    _spec_set_totals,
    _spec_progress_bps,
    _spec_hist_upsert,
    _spec_apply_account,
    _spec_apply_slot,
    _spec_apply_code,
    _spec_apply_branch,
    _spec_bump_chunk,
    _spec_ingest_accounts,
    _spec_ingest_slots,
    _spec_ingest_codes,
    _spec_ingest_branches,
    _spec_reload_chunked_codes,
    _spec_reload_partial,
    _spec_seal_window,
    _spec_seal_live_head,
    _spec_seal_outputs,
    _spec_finalize_anchor,
    _spec_commit,
):
    register_spec(_fn())
