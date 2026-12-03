"""Formal verification specs for persistent ProofHistory WAL backing (hist_persist.S).

Machine-checked Z3 proofs over assembled AArch64 machine words for all 15 functions:
  - mako_db_hist_make_kv_key, mako_db_hist_save_window, mako_db_hist_load_window,
  - mako_db_hist_save_entry, mako_db_hist_persist_save, mako_db_hist_persist_append,
  - mako_db_hist_decode_entry_val, mako_db_hist_load_kv_entry,
  - mako_db_hist_insert_sorted, mako_db_hist_sort_entries, mako_db_hist_persist_load,
  - mako_db_hist_entry_disk_obsolete, mako_db_hist_persist_prune_before,
  - mako_db_hist_clamp_window_floor, mako_db_hist_persist_unwind_above.
"""
from __future__ import annotations

import z3
from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, register_spec

# Error codes (include/mako/errno.inc)
_MAKO_OK = 0
_MAKO_ERR_INVALID = (1 << 64) - 1
_MAKO_ERR_BOUNDS = (1 << 64) - 4
_MAKO_ERR_IO = (1 << 64) - 12
_MAKO_ERR_NOT_FOUND = (1 << 64) - 13
_MAKO_ERR_FULL = (1 << 64) - 14
_MAKO_ERR_CRYPTO = (1 << 64) - 15

# Struct offsets & constants (src/execution/db/db.inc)
_KV_VT = 0
_KV_IDX_PTR = 8
_KV_IDX_CAP = 16
_KV_IDX_LEN = 24
_KV_STORE_SIZE = 4416
_KV_IDX_KLEN = 0
_KV_IDX_VAL_OFF = 8
_KV_IDX_VAL_LEN = 16
_KV_IDX_FLAGS = 24
_KV_IDX_KEY = 64
_KV_IDX_SIZE = 128
_KV_IDX_SHIFT = 7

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
_HIST_ENT_FLAGS = 24
_HIST_ENT_KEY = 32
_HIST_ENT_VAL = 96
_HIST_ENT_MAX_KEY = 64
_HIST_ENT_MAX_VAL = 128
_HIST_ENT_SIZE = 256
_HIST_ENT_SHIFT = 8

_DB_HP_TAG_ENT = 0x56
_DB_HP_ENT_KLEN = 41
_DB_HP_ENT_HDR = 16
_DB_HP_ENT_MAX_VLEN = 208
_DB_HP_WIN_KLEN = 4
_DB_HP_WIN_VLEN = 32
_HWIN_LE32 = 0x4E495748

_MAX_LEN = 1024
_MAX_IDX = 1024


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _in_any(addr: z3.BitVecRef, length: z3.BitVecRef, regs: list[MemRegion]) -> z3.BoolRef:
    return z3.Or(*[_in_reg(addr, length, r) for r in regs])


def _bswap64(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, x) for i in range(8)])


def _saved_frame(
    st: SymState, entry: SymState, save_qwords: int, frame_size: int
) -> list[z3.BoolRef]:
    conds = [st.sp == entry.sp - bv64(frame_size)]
    conds.append(load_le(st.mem, st.sp, 8) == entry.regs[29])
    conds.append(load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30])
    for i in range(save_qwords):
        conds.append(load_le(st.mem, st.sp + bv64(16 + i * 8), 8) == entry.regs[19 + i])
    return conds


def _havoc_preserve_stack(
    st: SymState,
    tag: str,
    save_bytes: int,
    extra_addrs: list[tuple[z3.BitVecRef, int]] | None = None,
) -> None:
    """Havoc memory while preserving callee-saved stack slots [sp..sp+save_bytes) and extras."""
    saved: list[tuple[z3.BitVecRef, z3.BitVecRef]] = []
    for off in range(0, save_bytes, 8):
        addr = st.sp + bv64(off)
        saved.append((addr, load_le(st.mem, addr, 8)))
    if extra_addrs:
        for addr, nbytes in extra_addrs:
            saved.append((addr, load_le(st.mem, addr, nbytes)))
    st.mem = SymMem(z3.Array(f"{tag}_{st.steps}", BV64, BV8))
    for addr, val in saved:
        st.mem = store_le(st.mem, addr, val, val.size() // 8)


def _add_ob(
    st: SymState, obligations: list[tuple[str, z3.BoolRef]], name: str, cond: z3.BoolRef
) -> None:
    obligations.append((name, z3.Implies(z3.And(*st.path_conds), cond)))


def _ret_err_or_ok(r0: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(r0 == bv64(_MAKO_OK), r0 < bv64(0))


def _spec_make_kv_key() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        out_r = MemRegion("out_key", bv64(0x1000_0000), bv64(_DB_HP_ENT_KLEN), writable=True)
        key_r = MemRegion("key", bv64(0x2000_0000), bv64(_HIST_ENT_MAX_KEY), writable=False)
        st.regions.extend([out_r, key_r])
        st.regs[0] = out_r.base
        st.regs[1] = z3.BitVec("block_num", 64)
        st.regs[2] = key_r.base
        st.regs[3] = z3.BitVec("klen", 64)
        box.update(out_r=out_r, key_r=key_r)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_keccak256", f"unexpected call {target}"
        _add_ob(st, obs, "keccak_out", st.regs[0] == box["out_r"].base + bv64(9))
        _add_ob(st, obs, "keccak_in", st.regs[1] == box["key_r"].base)
        _add_ob(
            st, obs, "keccak_len",
            z3.And(z3.UGT(st.regs[2], bv64(0)), z3.ULE(st.regs[2], bv64(_HIST_ENT_MAX_KEY))),
        )
        _havoc_preserve_stack(
            st, "kec", 16, [(box["out_r"].base, 1), (box["out_r"].base + bv64(1), 8)]
        )

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        ok = z3.And(z3.UGT(e.regs[3], bv64(0)), z3.ULE(e.regs[3], bv64(_HIST_ENT_MAX_KEY)))
        return z3.If(
            ok,
            z3.And(
                r.regs[0] == bv64(_MAKO_OK),
                load_le(r.mem, box["out_r"].base, 1) == z3.BitVecVal(_DB_HP_TAG_ENT, 8),
                load_le(r.mem, box["out_r"].base + bv64(1), 8) == _bswap64(e.regs[1]),
            ),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
        )

    return ProofSpec(
        name="mako_db_hist_make_kv_key", setup=setup, postcond=post, call_handler=call_handler
    )


def _spec_save_window() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        kv_r = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=True)
        h_r = MemRegion("h", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=False)
        st.regions.extend([kv_r, h_r])
        st.regs[0] = kv_r.base
        st.regs[1] = h_r.base
        box.update(kv_r=kv_r, h_r=h_r, e_mem=st.mem)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_kv_put", f"unexpected call {target}"
        _add_ob(st, obs, "put_kv", st.regs[0] == box["kv_r"].base)
        _add_ob(st, obs, "put_klen", st.regs[2] == bv64(_DB_HP_WIN_KLEN))
        _add_ob(st, obs, "put_vlen", st.regs[4] == bv64(_DB_HP_WIN_VLEN))
        _add_ob(st, obs, "put_hwin", load_le(st.mem, st.regs[1], 4) == z3.BitVecVal(_HWIN_LE32, 32))
        for i, off in enumerate((_HIST_EARLIEST, _HIST_LATEST, _HIST_HAS_WIN, _HIST_PRUNED)):
            _add_ob(
                st, obs, f"put_w{i}",
                load_le(st.mem, st.regs[3] + bv64(i * 8), 8)
                == load_le(box["e_mem"], box["h_r"].base + bv64(off), 8),
            )
        _havoc_preserve_stack(st, "kvput", 16)
        res = z3.BitVec(f"put_res_{st.steps}", 64)
        st.path_conds.append(_ret_err_or_ok(res))
        st.regs[0] = res

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        return _ret_err_or_ok(r.regs[0])

    return ProofSpec(
        name="mako_db_hist_save_window", setup=setup, postcond=post, call_handler=call_handler
    )


def _spec_load_window() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        kv_r = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=False)
        out_r = MemRegion("out_win", bv64(0x2000_0000), bv64(32), writable=True)
        st.regions.extend([kv_r, out_r])
        st.regs[0] = kv_r.base
        st.regs[1] = out_r.base
        box.update(kv_r=kv_r, out_r=out_r)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_kv_get", f"unexpected call {target}"
        _add_ob(st, obs, "get_kv", st.regs[0] == box["kv_r"].base)
        _add_ob(st, obs, "get_klen", st.regs[2] == bv64(_DB_HP_WIN_KLEN))
        _add_ob(st, obs, "get_vcap", st.regs[4] == bv64(_DB_HP_WIN_VLEN))
        _add_ob(st, obs, "get_hwin", load_le(st.mem, st.regs[1], 4) == z3.BitVecVal(_HWIN_LE32, 32))
        _havoc_preserve_stack(st, "kvget", 32)
        res = z3.BitVec(f"get_res_{st.steps}", 64)
        st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, bv64(_DB_HP_WIN_VLEN))))
        st.regs[0] = res

    def post(_e: SymState, r: SymState) -> z3.BoolRef:
        e_blk = load_le(r.mem, box["out_r"].base + bv64(0), 8)
        l_blk = load_le(r.mem, box["out_r"].base + bv64(8), 8)
        h_win = load_le(r.mem, box["out_r"].base + bv64(16), 8)
        valid_win = z3.And(
            z3.ULE(h_win, bv64(1)), z3.Implies(h_win == bv64(1), z3.ULE(e_blk, l_blk))
        )
        return z3.Or(r.regs[0] < bv64(0), z3.And(r.regs[0] == bv64(_MAKO_OK), valid_win))

    return ProofSpec(
        name="mako_db_hist_load_window", setup=setup, postcond=post, call_handler=call_handler
    )


def _spec_save_entry() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        kv_r = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=True)
        ent_r = MemRegion("ent", bv64(0x2000_0000), bv64(_HIST_ENT_SIZE), writable=False)
        st.regions.extend([kv_r, ent_r])
        st.regs[0] = kv_r.base
        st.regs[1] = ent_r.base
        box.update(kv_r=kv_r, ent_r=ent_r)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        stk = MemRegion("stk", st.sp, bv64(304), writable=True)
        if target == "mako_db_hist_make_kv_key":
            _add_ob(st, obs, "mk_out", _in_reg(st.regs[0], bv64(_DB_HP_ENT_KLEN), stk))
            _add_ob(st, obs, "mk_key", _in_reg(st.regs[2], st.regs[3], box["ent_r"]))
            _havoc_preserve_stack(st, "mk", 48)
            res = z3.BitVec(f"mk_{st.steps}", 64)
            st.path_conds.append(_ret_err_or_ok(res))
            st.regs[0] = res
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "cp_dst", _in_reg(st.regs[0], st.regs[2], stk))
            _add_ob(st, obs, "cp_src", _in_reg(st.regs[1], st.regs[2], box["ent_r"]))
            _havoc_preserve_stack(st, "cp", 48)
            st.regs[0] = st.regs[2]
        elif target == "mako_kv_put":
            _add_ob(st, obs, "put_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "put_k", _in_reg(st.regs[1], st.regs[2], stk))
            _add_ob(st, obs, "put_klen", st.regs[2] == bv64(_DB_HP_ENT_KLEN))
            _add_ob(st, obs, "put_v", _in_reg(st.regs[3], st.regs[4], stk))
            _add_ob(st, obs, "put_vlen", z3.ULE(st.regs[4], bv64(_DB_HP_ENT_MAX_VLEN)))
            _havoc_preserve_stack(st, "put", 48)
            res = z3.BitVec(f"put_{st.steps}", 64)
            st.path_conds.append(_ret_err_or_ok(res))
            st.regs[0] = res
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        klen = load_le(e.mem, box["ent_r"].base + bv64(_HIST_ENT_KLEN), 8)
        vlen = load_le(e.mem, box["ent_r"].base + bv64(_HIST_ENT_VLEN), 8)
        bad_k = z3.Or(klen == bv64(0), z3.UGT(klen, bv64(_HIST_ENT_MAX_KEY)))
        bad_v = z3.UGT(vlen, bv64(_HIST_ENT_MAX_VAL))
        return z3.If(
            bad_k,
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.If(bad_v, r.regs[0] == bv64(_MAKO_ERR_BOUNDS), _ret_err_or_ok(r.regs[0])),
        )

    return ProofSpec(
        name="mako_db_hist_save_entry",
        stack_limit=512,
        setup=setup,
        postcond=post,
        call_handler=call_handler,
    )


def _spec_persist_save() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        kv_r = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=True)
        h_r = MemRegion("h", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=False)
        ents_r = MemRegion(
            "ents", bv64(0x3000_0000), bv64(_MAX_LEN * _HIST_ENT_SIZE), writable=False
        )
        st.regions.extend([kv_r, h_r, ents_r])
        st.regs[0] = kv_r.base
        st.regs[1] = h_r.base
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_ENTRIES), ents_r.base, 8)
        h_len = z3.BitVec("h_len", 64)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_LEN), h_len, 8)
        box.update(kv_r=kv_r, h_r=h_r, ents_r=ents_r, h_len=h_len)

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["h_len"], bv64(_MAX_LEN))

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 5, 64),
            st.regs[19] == box["kv_r"].base,
            st.regs[20] == box["h_r"].base,
            st.regs[21] == box["ents_r"].base,
            st.regs[22] == box["h_len"],
            z3.ULE(st.regs[23], st.regs[22]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_db_hist_save_entry":
            _add_ob(st, obs, "se_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "se_ent", _in_reg(st.regs[1], bv64(_HIST_ENT_SIZE), box["ents_r"]))
        elif target == "mako_db_hist_save_window":
            _add_ob(st, obs, "sw_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "sw_h", st.regs[1] == box["h_r"].base)
        else:
            raise AssertionError(f"unexpected call {target}")
        _havoc_preserve_stack(st, "ps", 64)
        res = z3.BitVec(f"ps_{st.steps}", 64)
        st.path_conds.append(_ret_err_or_ok(res))
        st.regs[0] = res

    return ProofSpec(
        name="mako_db_hist_persist_save",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Ldhps_loop",
                invariant=loop_inv,
                variant=lambda _e, st: st.regs[22] - st.regs[23],
                havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 19, 20, 21, 22, 23, 29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


def _spec_persist_append() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        kv_r = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=True)
        h_r = MemRegion("h", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        ents_r = MemRegion(
            "ents", bv64(0x3000_0000), bv64(_MAX_LEN * _HIST_ENT_SIZE), writable=True
        )
        key_r = MemRegion("key", bv64(0x4000_0000), bv64(_HIST_ENT_MAX_KEY), writable=False)
        val_r = MemRegion("val", bv64(0x5000_0000), bv64(_HIST_ENT_MAX_VAL), writable=False)
        st.regions.extend([kv_r, h_r, ents_r, key_r, val_r])
        st.regs[0] = kv_r.base
        st.regs[1] = h_r.base
        st.regs[2] = z3.BitVec("block_num", 64)
        st.regs[3] = key_r.base
        st.regs[4] = z3.BitVec("klen", 64)
        st.regs[5] = val_r.base
        st.regs[6] = z3.BitVec("vlen", 64)
        h_len = z3.BitVec("h_len", 64)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_ENTRIES), ents_r.base, 8)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_LEN), h_len, 8)
        box.update(kv_r=kv_r, h_r=h_r, ents_r=ents_r, key_r=key_r, val_r=val_r, h_len=h_len)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULT(box["h_len"], bv64(_MAX_LEN)),
            z3.ULE(st.regs[4], bv64(_HIST_ENT_MAX_KEY)),
            z3.ULE(st.regs[6], bv64(_HIST_ENT_MAX_VAL)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_hist_append":
            _add_ob(st, obs, "app_h", st.regs[0] == box["h_r"].base)
            _add_ob(st, obs, "app_k", st.regs[2] == box["key_r"].base)
            _add_ob(st, obs, "app_v", st.regs[4] == box["val_r"].base)
        elif target == "mako_db_hist_save_entry":
            _add_ob(st, obs, "se_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "se_ent", _in_reg(st.regs[1], bv64(_HIST_ENT_SIZE), box["ents_r"]))
        elif target == "mako_db_hist_save_window":
            _add_ob(st, obs, "sw_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "sw_h", st.regs[1] == box["h_r"].base)
        else:
            raise AssertionError(f"unexpected call {target}")
        _havoc_preserve_stack(st, "pa", 48)
        res = z3.BitVec(f"pa_{st.steps}", 64)
        st.path_conds.append(_ret_err_or_ok(res))
        st.regs[0] = res

    return ProofSpec(
        name="mako_db_hist_persist_append",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
    )


def _spec_decode_entry_val() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        vb_r = MemRegion("vbuf", bv64(0x1000_0000), bv64(_DB_HP_ENT_MAX_VLEN), writable=False)
        eh_r = MemRegion("ehash", bv64(0x2000_0000), bv64(32), writable=False)
        dst_r = MemRegion("dst", bv64(0x3000_0000), bv64(_HIST_ENT_SIZE), writable=True)
        st.regions.extend([vb_r, eh_r, dst_r])
        st.regs[0] = vb_r.base
        st.regs[1] = z3.BitVec("val_len", 64)
        st.regs[2] = eh_r.base
        st.regs[3] = dst_r.base
        st.regs[4] = z3.BitVec("block_num", 64)
        box.update(vb_r=vb_r, eh_r=eh_r, dst_r=dst_r)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        stk = MemRegion("stk", st.sp, bv64(112), writable=True)
        if target == "mako_keccak256":
            _add_ob(st, obs, "kec_out", _in_reg(st.regs[0], bv64(32), stk))
            _add_ob(st, obs, "kec_in", _in_reg(st.regs[1], st.regs[2], box["vb_r"]))
            _havoc_preserve_stack(st, "dkec", 80)
        elif target == "mako_trie_eq32":
            _add_ob(st, obs, "eq_a", _in_reg(st.regs[0], bv64(32), stk))
            _add_ob(st, obs, "eq_b", st.regs[1] == box["eh_r"].base)
            eq = z3.BitVec(f"eq_{st.steps}", 64)
            st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
            st.regs[0] = eq
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "cp_dst", _in_reg(st.regs[0], st.regs[2], box["dst_r"]))
            _add_ob(st, obs, "cp_src", _in_reg(st.regs[1], st.regs[2], box["vb_r"]))
            _havoc_preserve_stack(st, "dcp", 80)
            st.regs[0] = st.regs[2]
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        vlen_tot = e.regs[1]
        klen = load_le(e.mem, box["vb_r"].base, 8)
        vlen = load_le(e.mem, box["vb_r"].base + bv64(8), 8)
        valid = z3.And(
            z3.UGE(vlen_tot, bv64(_DB_HP_ENT_HDR)),
            z3.ULE(vlen_tot, bv64(_DB_HP_ENT_MAX_VLEN)),
            z3.UGT(klen, bv64(0)),
            z3.ULE(klen, bv64(_HIST_ENT_MAX_KEY)),
            z3.ULE(vlen, bv64(_HIST_ENT_MAX_VAL)),
            klen + vlen + bv64(_DB_HP_ENT_HDR) == vlen_tot,
        )
        ok_post = z3.And(
            r.regs[0] == bv64(_MAKO_OK),
            load_le(r.mem, box["dst_r"].base + bv64(_HIST_ENT_BLOCK), 8) == e.regs[4],
            load_le(r.mem, box["dst_r"].base + bv64(_HIST_ENT_KLEN), 8) == klen,
            load_le(r.mem, box["dst_r"].base + bv64(_HIST_ENT_VLEN), 8) == vlen,
            load_le(r.mem, box["dst_r"].base + bv64(_HIST_ENT_FLAGS), 8) == bv64(1),
        )
        return z3.If(
            z3.Not(valid),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.Or(ok_post, r.regs[0] == bv64(_MAKO_ERR_CRYPTO)),
        )

    return ProofSpec(
        name="mako_db_hist_decode_entry_val", setup=setup, postcond=post, call_handler=call_handler
    )


def _spec_load_kv_entry() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        kv_r = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=False)
        vt_r = MemRegion("vt", bv64(0x1800_0000), bv64(128), writable=False)
        idx_r = MemRegion("idx", bv64(0x2000_0000), bv64(_KV_IDX_SIZE), writable=False)
        h_r = MemRegion("h", bv64(0x3000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        ents_r = MemRegion(
            "ents", bv64(0x4000_0000), bv64(_MAX_LEN * _HIST_ENT_SIZE), writable=True
        )
        st.regions.extend([kv_r, vt_r, idx_r, h_r, ents_r])
        st.regs[0] = kv_r.base
        st.regs[1] = idx_r.base
        st.regs[2] = h_r.base
        st.regs[3] = z3.BitVec("max_block", 64)
        h_cap = z3.BitVec("h_cap", 64)
        h_len = z3.BitVec("h_len", 64)
        st.mem = store_le(st.mem, kv_r.base + bv64(_KV_VT), vt_r.base, 8)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_ENTRIES), ents_r.base, 8)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_CAP), h_cap, 8)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_LEN), h_len, 8)
        box.update(
            kv_r=kv_r, vt_r=vt_r, idx_r=idx_r, h_r=h_r, ents_r=ents_r, h_cap=h_cap, h_len=h_len
        )

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.And(z3.ULE(box["h_cap"], bv64(_MAX_LEN)), z3.ULE(box["h_len"], box["h_cap"]))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        stk = MemRegion("stk", st.sp, bv64(288), writable=True)
        if target == "mako_io_disk_read":
            _add_ob(st, obs, "dr_vt", st.regs[0] == box["vt_r"].base)
            _add_ob(st, obs, "dr_buf", _in_reg(st.regs[2], st.regs[3], stk))
            _havoc_preserve_stack(st, "dr", 64)
            st.regs[0] = z3.BitVec(f"dr_{st.steps}", 64)
        elif target == "mako_db_hist_decode_entry_val":
            _add_ob(st, obs, "dv_buf", _in_reg(st.regs[0], st.regs[1], stk))
            _add_ob(st, obs, "dv_eh", st.regs[2] == box["idx_r"].base + bv64(_KV_IDX_KEY + 9))
            _add_ob(st, obs, "dv_dst", _in_reg(st.regs[3], bv64(_HIST_ENT_SIZE), box["ents_r"]))
            _havoc_preserve_stack(st, "dv", 64)
            res = z3.BitVec(f"dv_{st.steps}", 64)
            st.path_conds.append(_ret_err_or_ok(res))
            st.regs[0] = res
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        return z3.Or(
            r.regs[0] == bv64(0),
            r.regs[0] < bv64(0),
            z3.And(
                r.regs[0] == bv64(1),
                load_le(r.mem, box["h_r"].base + bv64(_HIST_LEN), 8) == box["h_len"] + bv64(1),
            ),
        )

    return ProofSpec(
        name="mako_db_hist_load_kv_entry",
        stack_limit=512,
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
    )


def _spec_insert_sorted() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ents_r = MemRegion(
            "ents", bv64(0x1000_0000), bv64(_MAX_LEN * _HIST_ENT_SIZE), writable=True
        )
        st.regions.append(ents_r)
        st.regs[0] = ents_r.base
        idx = z3.BitVec("idx", 64)
        st.regs[1] = idx
        box.update(ents_r=ents_r, idx=idx)

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULT(box["idx"], bv64(_MAX_LEN))

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 3, 304),
            st.regs[19] == box["ents_r"].base,
            z3.ULE(st.regs[20], box["idx"]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_trie_memcpy", f"unexpected call {target}"
        stk = MemRegion("stk", st.sp, bv64(304), writable=True)
        _add_ob(st, obs, "cp_len", st.regs[2] == bv64(_HIST_ENT_SIZE))
        _add_ob(st, obs, "cp_dst", _in_any(st.regs[0], st.regs[2], [stk, box["ents_r"]]))
        _add_ob(st, obs, "cp_src", _in_any(st.regs[1], st.regs[2], [stk, box["ents_r"]]))
        _havoc_preserve_stack(st, "iscp", 48)
        st.regs[0] = st.regs[2]

    return ProofSpec(
        name="mako_db_hist_insert_sorted",
        stack_limit=512,
        setup=setup,
        precond=precond,
        postcond=lambda _e, _r: z3.BoolVal(True),
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Ldhis_loop",
                invariant=loop_inv,
                variant=lambda _e, st: st.regs[20],
                havoc_regs=(0, 1, 2, 9, 10, 11, 19, 20, 21, 29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


def _spec_sort_entries() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        h_r = MemRegion("h", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=False)
        ents_r = MemRegion(
            "ents", bv64(0x2000_0000), bv64(_MAX_LEN * _HIST_ENT_SIZE), writable=True
        )
        st.regions.extend([h_r, ents_r])
        st.regs[0] = h_r.base
        h_len = z3.BitVec("h_len", 64)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_ENTRIES), ents_r.base, 8)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_LEN), h_len, 8)
        box.update(h_r=h_r, ents_r=ents_r, h_len=h_len)

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["h_len"], bv64(_MAX_LEN))

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 3, 48),
            st.regs[19] == box["ents_r"].base,
            st.regs[20] == box["h_len"],
            z3.UGE(st.regs[21], bv64(1)),
            z3.ULE(st.regs[21], st.regs[20]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_db_hist_insert_sorted", f"unexpected call {target}"
        _add_ob(st, obs, "is_ents", st.regs[0] == box["ents_r"].base)
        _add_ob(st, obs, "is_idx", z3.ULT(st.regs[1], box["h_len"]))
        _havoc_preserve_stack(st, "se", 48)

    return ProofSpec(
        name="mako_db_hist_sort_entries",
        setup=setup,
        precond=precond,
        postcond=lambda _e, _r: z3.BoolVal(True),
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Ldhse_sort_loop",
                invariant=loop_inv,
                variant=lambda _e, st: st.regs[20] - st.regs[21],
                havoc_regs=(0, 1, 9, 10, 19, 20, 21, 29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


def _spec_persist_load() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        kv_r = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=False)
        idx_r = MemRegion("idx", bv64(0x2000_0000), bv64(_MAX_IDX * _KV_IDX_SIZE), writable=False)
        h_r = MemRegion("h", bv64(0x3000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        st.regions.extend([kv_r, idx_r, h_r])
        st.regs[0] = kv_r.base
        st.regs[1] = h_r.base
        idx_len = z3.BitVec("idx_len", 64)
        st.mem = store_le(st.mem, kv_r.base + bv64(_KV_IDX_PTR), idx_r.base, 8)
        st.mem = store_le(st.mem, kv_r.base + bv64(_KV_IDX_LEN), idx_len, 8)
        box.update(kv_r=kv_r, idx_r=idx_r, h_r=h_r, idx_len=idx_len)

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["idx_len"], bv64(_MAX_IDX))

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 8, 112),
            st.regs[19] == box["kv_r"].base,
            st.regs[20] == box["h_r"].base,
            st.regs[21] == box["idx_r"].base,
            st.regs[22] == box["idx_len"],
            z3.ULE(st.regs[23], st.regs[24]),
            z3.ULE(st.regs[25], st.regs[22]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        stk = MemRegion("stk", st.sp, bv64(112), writable=True)
        if target == "mako_db_hist_load_window":
            _add_ob(st, obs, "lw_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "lw_out", _in_reg(st.regs[1], bv64(32), stk))
            _havoc_preserve_stack(st, "lw", 80)
            w_e = z3.BitVec(f"we_{st.steps}", 64)
            w_l = z3.BitVec(f"wl_{st.steps}", 64)
            w_h = z3.BitVec(f"wh_{st.steps}", 64)
            w_p = z3.BitVec(f"wp_{st.steps}", 64)
            st.mem = store_le(st.mem, st.regs[1], w_e, 8)
            st.mem = store_le(st.mem, st.regs[1] + bv64(8), w_l, 8)
            st.mem = store_le(st.mem, st.regs[1] + bv64(16), w_h, 8)
            st.mem = store_le(st.mem, st.regs[1] + bv64(24), w_p, 8)
            res = z3.BitVec(f"lw_res_{st.steps}", 64)
            st.path_conds.append(
                z3.Or(
                    res < bv64(0),
                    z3.And(
                        res == bv64(_MAKO_OK),
                        z3.ULE(w_h, bv64(1)),
                        z3.Implies(w_h == bv64(1), z3.ULE(w_e, w_l)),
                    ),
                )
            )
            st.regs[0] = res
        elif target == "mako_db_hist_load_kv_entry":
            _add_ob(st, obs, "lk_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "lk_idx", _in_reg(st.regs[1], bv64(_KV_IDX_SIZE), box["idx_r"]))
            _add_ob(st, obs, "lk_h", st.regs[2] == box["h_r"].base)
            _havoc_preserve_stack(st, "lk", 80)
            res = z3.BitVec(f"lk_res_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1), res < bv64(0)))
            st.regs[0] = res
        elif target == "mako_db_hist_sort_entries":
            _add_ob(st, obs, "se_h", st.regs[0] == box["h_r"].base)
            _havoc_preserve_stack(st, "se", 80)
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_hist_persist_load",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: _ret_err_or_ok(r.regs[0]),
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Ldhpl_loop",
                invariant=loop_inv,
                variant=lambda _e, st: st.regs[22] - st.regs[25],
                havoc_regs=(0, 1, 2, 3, 9, 10, 19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


def _spec_entry_disk_obsolete() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        h_r = MemRegion("h", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=False)
        ents_r = MemRegion(
            "ents", bv64(0x2000_0000), bv64(_MAX_LEN * _HIST_ENT_SIZE), writable=False
        )
        st.regions.extend([h_r, ents_r])
        st.regs[0] = h_r.base
        idx = z3.BitVec("idx", 64)
        st.regs[1] = idx
        st.regs[2] = z3.BitVec("min_block", 64)
        h_len = z3.BitVec("h_len", 64)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_ENTRIES), ents_r.base, 8)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_LEN), h_len, 8)
        box.update(h_r=h_r, ents_r=ents_r, h_len=h_len, idx=idx)

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.And(z3.ULE(box["h_len"], bv64(_MAX_LEN)), z3.ULT(box["idx"], box["h_len"]))

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 8, 80),
            st.regs[19] == box["ents_r"].base,
            st.regs[20] == box["h_len"],
            st.regs[21] == entry.regs[2],
            st.regs[22]
            == box["ents_r"].base + (box["idx"] << bv64(_HIST_ENT_SHIFT)) + bv64(_HIST_ENT_KEY),
            z3.ULE(st.regs[23], bv64(_HIST_ENT_MAX_KEY)),
            z3.UGE(st.regs[24], box["idx"] + bv64(1)),
            z3.ULE(st.regs[24], st.regs[20]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_kv_bytes_eq", f"unexpected call {target}"
        _add_ob(st, obs, "eq_a", _in_reg(st.regs[0], st.regs[2], box["ents_r"]))
        _add_ob(st, obs, "eq_b", _in_reg(st.regs[1], st.regs[2], box["ents_r"]))
        eq = z3.BitVec(f"eq_{st.steps}", 64)
        st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
        st.regs[0] = eq

    return ProofSpec(
        name="mako_db_hist_entry_disk_obsolete",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Ldhdo_loop",
                invariant=loop_inv,
                variant=lambda _e, st: st.regs[20] - st.regs[24],
                havoc_regs=(0, 1, 2, 9, 10, 19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
                havoc_mem=False,
                havoc_sp=True,
            ),
        ),
    )


def _spec_persist_prune_before() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        kv_r = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=True)
        h_r = MemRegion("h", bv64(0x2000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        ents_r = MemRegion(
            "ents", bv64(0x3000_0000), bv64(_MAX_LEN * _HIST_ENT_SIZE), writable=True
        )
        st.regions.extend([kv_r, h_r, ents_r])
        st.regs[0] = kv_r.base
        st.regs[1] = h_r.base
        st.regs[2] = z3.BitVec("min_block", 64)
        h_len = z3.BitVec("h_len", 64)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_ENTRIES), ents_r.base, 8)
        st.mem = store_le(st.mem, h_r.base + bv64(_HIST_LEN), h_len, 8)
        box.update(kv_r=kv_r, h_r=h_r, ents_r=ents_r, h_len=h_len)

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["h_len"], bv64(_MAX_LEN))

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        earliest = load_le(entry.mem, box["h_r"].base + bv64(_HIST_EARLIEST), 8)
        latest = load_le(entry.mem, box["h_r"].base + bv64(_HIST_LATEST), 8)
        has_win = load_le(entry.mem, box["h_r"].base + bv64(_HIST_HAS_WIN), 8)
        return z3.And(
            *_saved_frame(st, entry, 8, 128),
            has_win != bv64(0),
            z3.ULE(entry.regs[2], latest),
            z3.UGT(entry.regs[2], earliest),
            st.regs[19] == box["kv_r"].base,
            st.regs[20] == box["h_r"].base,
            st.regs[21] == entry.regs[2],
            st.regs[22] == box["ents_r"].base,
            st.regs[23] == box["h_len"],
            z3.ULE(st.regs[24], st.regs[23]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        stk = MemRegion("stk", st.sp, bv64(128), writable=True)
        if target == "mako_db_hist_entry_disk_obsolete":
            _add_ob(st, obs, "obs_h", st.regs[0] == box["h_r"].base)
            _add_ob(st, obs, "obs_idx", z3.ULT(st.regs[1], box["h_len"]))
            res = z3.BitVec(f"obs_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
        elif target == "mako_db_hist_make_kv_key":
            _add_ob(st, obs, "mk_out", _in_reg(st.regs[0], bv64(_DB_HP_ENT_KLEN), stk))
            _havoc_preserve_stack(st, "mk", 80)
            res = z3.BitVec(f"mk_{st.steps}", 64)
            st.path_conds.append(_ret_err_or_ok(res))
            st.regs[0] = res
        elif target == "mako_kv_delete":
            _add_ob(st, obs, "del_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "del_k", _in_reg(st.regs[1], st.regs[2], stk))
            _add_ob(st, obs, "del_kl", st.regs[2] == bv64(_DB_HP_ENT_KLEN))
            _havoc_preserve_stack(st, "del", 80)
            res = z3.BitVec(f"del_{st.steps}", 64)
            st.path_conds.append(_ret_err_or_ok(res))
            st.regs[0] = res
        elif target == "mako_hist_prune_before":
            _add_ob(st, obs, "mp_h", st.regs[0] == box["h_r"].base)
            _havoc_preserve_stack(st, "mp", 80)
            res = z3.BitVec(f"mp_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, box["h_len"])))
            st.regs[0] = res
        elif target == "mako_db_hist_save_window":
            _add_ob(st, obs, "sw_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "sw_h", st.regs[1] == box["h_r"].base)
            _havoc_preserve_stack(st, "sw", 80)
            res = z3.BitVec(f"sw_{st.steps}", 64)
            st.path_conds.append(_ret_err_or_ok(res))
            st.regs[0] = res
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        earliest = load_le(e.mem, box["h_r"].base + bv64(_HIST_EARLIEST), 8)
        latest = load_le(e.mem, box["h_r"].base + bv64(_HIST_LATEST), 8)
        has_win = load_le(e.mem, box["h_r"].base + bv64(_HIST_HAS_WIN), 8)
        min_blk = e.regs[2]
        return z3.If(
            z3.Or(has_win == bv64(0), z3.UGT(min_blk, latest)),
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.If(
                z3.ULE(min_blk, earliest),
                r.regs[0] == bv64(0),
                z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], box["h_len"])),
            ),
        )

    return ProofSpec(
        name="mako_db_hist_persist_prune_before",
        setup=setup,
        precond=precond,
        postcond=post,
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Ldhpp_loop",
                invariant=loop_inv,
                variant=lambda _e, st: st.regs[23] - st.regs[24],
                havoc_regs=(0, 1, 2, 3, 9, 10, 19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


def _spec_clamp_window_floor() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        h_r = MemRegion("h", bv64(0x1000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        st.regions.append(h_r)
        st.regs[0] = h_r.base
        st.regs[1] = z3.BitVec("floor_blk", 64)
        st.regs[2] = z3.BitVec("keep_blk", 64)
        box["h_r"] = h_r

    def post(e: SymState, r: SymState) -> z3.BoolRef:
        hb = box["h_r"].base
        e0 = load_le(e.mem, hb + bv64(_HIST_EARLIEST), 8)
        l0 = load_le(e.mem, hb + bv64(_HIST_LATEST), 8)
        w0 = load_le(e.mem, hb + bv64(_HIST_HAS_WIN), 8)
        e1 = load_le(r.mem, hb + bv64(_HIST_EARLIEST), 8)
        l1 = load_le(r.mem, hb + bv64(_HIST_LATEST), 8)
        flr, keep = e.regs[1], e.regs[2]
        do_clamp = z3.And(z3.ULE(flr, keep), w0 != bv64(0), z3.ULT(e0, flr))
        return z3.And(
            e1 == z3.If(do_clamp, flr, e0),
            l1 == z3.If(z3.And(do_clamp, z3.ULT(l0, flr)), flr, l0),
        )

    return ProofSpec(name="mako_db_hist_clamp_window_floor", setup=setup, postcond=post)


def _spec_persist_unwind_above() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        kv_r = MemRegion("kv", bv64(0x1000_0000), bv64(_KV_STORE_SIZE), writable=True)
        idx_r = MemRegion("idx", bv64(0x2000_0000), bv64(_MAX_IDX * _KV_IDX_SIZE), writable=True)
        h_r = MemRegion("h", bv64(0x3000_0000), bv64(_HIST_STORE_SIZE), writable=True)
        st.regions.extend([kv_r, idx_r, h_r])
        st.regs[0] = kv_r.base
        st.regs[1] = h_r.base
        st.regs[2] = z3.BitVec("keep_block", 64)
        idx_len = z3.BitVec("idx_len", 64)
        st.mem = store_le(st.mem, kv_r.base + bv64(_KV_IDX_PTR), idx_r.base, 8)
        st.mem = store_le(st.mem, kv_r.base + bv64(_KV_IDX_LEN), idx_len, 8)
        box.update(kv_r=kv_r, idx_r=idx_r, h_r=h_r, idx_len=idx_len)

    def precond(_st: SymState) -> z3.BoolRef:
        return z3.ULE(box["idx_len"], bv64(_MAX_IDX))

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 10, 144),
            st.regs[19] == box["kv_r"].base,
            st.regs[20] == box["h_r"].base,
            st.regs[21] == entry.regs[2],
            st.regs[22] == box["idx_r"].base,
            st.regs[23] == box["idx_len"],
            z3.ULE(st.regs[24], st.regs[23]),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        stk = MemRegion("stk", st.sp, bv64(144), writable=True)
        if target == "mako_trie_memcpy":
            _add_ob(st, obs, "cp_dst", _in_reg(st.regs[0], st.regs[2], stk))
            _add_ob(st, obs, "cp_src", _in_reg(st.regs[1], st.regs[2], box["idx_r"]))
            _add_ob(st, obs, "cp_len", st.regs[2] == bv64(_DB_HP_ENT_KLEN))
            _havoc_preserve_stack(st, "ucp", 96)
            st.regs[0] = st.regs[2]
        elif target == "mako_kv_delete":
            _add_ob(st, obs, "del_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "del_k", _in_reg(st.regs[1], st.regs[2], stk))
            _add_ob(st, obs, "del_kl", st.regs[2] == bv64(_DB_HP_ENT_KLEN))
            _havoc_preserve_stack(st, "udel", 96)
            res = z3.BitVec(f"udel_{st.steps}", 64)
            st.path_conds.append(_ret_err_or_ok(res))
            st.regs[0] = res
        elif target == "mako_db_hist_unwind_above":
            _add_ob(st, obs, "ua_h", st.regs[0] == box["h_r"].base)
            _havoc_preserve_stack(st, "ua", 96)
            cnt = z3.BitVec(f"ua_{st.steps}", 64)
            st.path_conds.append(z3.ULE(cnt, bv64(_MAX_LEN)))
            st.regs[0] = cnt
        elif target == "mako_db_hist_clamp_window_floor":
            _add_ob(st, obs, "cf_h", st.regs[0] == box["h_r"].base)
            _havoc_preserve_stack(st, "cf", 96)
        elif target == "mako_db_hist_save_window":
            _add_ob(st, obs, "sw_kv", st.regs[0] == box["kv_r"].base)
            _add_ob(st, obs, "sw_h", st.regs[1] == box["h_r"].base)
            _havoc_preserve_stack(st, "usw", 96)
            res = z3.BitVec(f"usw_{st.steps}", 64)
            st.path_conds.append(_ret_err_or_ok(res))
            st.regs[0] = res
        else:
            raise AssertionError(f"unexpected call {target}")

    return ProofSpec(
        name="mako_db_hist_persist_unwind_above",
        setup=setup,
        precond=precond,
        postcond=lambda _e, r: z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], bv64(_MAX_LEN))),
        call_handler=call_handler,
        loops=(
            LoopInvariant(
                label=".Ldhpu_loop",
                invariant=loop_inv,
                variant=lambda _e, st: st.regs[23] - st.regs[24],
                havoc_regs=(0, 1, 2, 9, 10, 11, 12, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )


for _spec in (
    _spec_make_kv_key(),
    _spec_save_window(),
    _spec_load_window(),
    _spec_save_entry(),
    _spec_persist_save(),
    _spec_persist_append(),
    _spec_decode_entry_val(),
    _spec_load_kv_entry(),
    _spec_insert_sorted(),
    _spec_sort_entries(),
    _spec_persist_load(),
    _spec_entry_disk_obsolete(),
    _spec_persist_prune_before(),
    _spec_clamp_window_floor(),
    _spec_persist_unwind_above(),
):
    register_spec(_spec)
