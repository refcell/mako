"""Formal verification specs for MakoKvCursor (src/execution/db/kv_cursor.S).

Machine-checked Z3 proofs over assembled AArch64 machine words for all 24 functions:
  - mako_kv_key_cmp, mako_kv_has_prefix,
  - mako_kv_cursor_init, mako_kv_cursor_set_prefix, mako_kv_cursor_clear_prefix,
  - mako_kv_cursor_entry_lt, mako_kv_cursor_collect_live, mako_kv_cursor_insert_step,
  - mako_kv_cursor_sort_order, mako_kv_cursor_snapshot,
  - mako_kv_cursor_lower_bound, mako_kv_cursor_seek, mako_kv_cursor_seek_exact,
  - mako_kv_cursor_first, mako_kv_cursor_last, mako_kv_cursor_next, mako_kv_cursor_prev,
  - mako_kv_cursor_current, mako_kv_cursor_read_key, mako_kv_cursor_read_val,
  - mako_kv_cursor_match_exact, mako_kv_cursor_match_ver, mako_kv_cursor_version_at,
  - mako_kv_cursor_count_range.
"""
from __future__ import annotations

import z3
from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# Error codes (include/mako/errno.inc)
_MAKO_OK = 0
_MAKO_ERR_BOUNDS = (1 << 64) - 4
_MAKO_ERR_IO = (1 << 64) - 12
_MAKO_ERR_NOT_FOUND = (1 << 64) - 13
_MAKO_ERR_FULL = (1 << 64) - 14
_NEG1 = (1 << 64) - 1

# MakoKvStore & MakoKvIdxEntry layout (src/execution/db/db.inc)
_KV_VT = 0
_KV_IDX_PTR = 8
_KV_IDX_CAP = 16
_KV_IDX_LEN = 24
_KV_LOG_END = 32
_KV_SEQ = 40
_KV_STORE_SIZE = 64

_KV_IDX_KLEN = 0
_KV_IDX_VAL_OFF = 8
_KV_IDX_VAL_LEN = 16
_KV_IDX_FLAGS = 24
_KV_IDX_KEY = 64
_KV_IDX_SIZE = 128
_KV_MAX_KEY = 64

# MakoKvCursor layout (src/execution/db/db.inc, 160 bytes)
_KVC_KV = 0
_KVC_ORDER_PTR = 8
_KVC_ORDER_CAP = 16
_KVC_ORDER_LEN = 24
_KVC_POS = 32
_KVC_POSITIONED = 40
_KVC_PREFIX_LEN = 48
_KVC_SNAP_SEQ = 56
_KVC_TOMB_SKIPPED = 64
_KVC_SEEKS = 72
_KVC_NEXTS = 80
_KVC_RESERVED0 = 88
_KVC_PREFIX = 96
_KVC_SIZE = 160
_KVC_MAX_BASE_KEY = 56

_IO_VT_SIZE = 64

_MAX_IDX = 1024
_MAX_ORDER = 1024
_MAX_BUF = 4096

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


def _setup_kv_and_cur(
    st: SymState,
    box: dict,
    *,
    cur_writable: bool = True,
    order_writable: bool = True,
) -> tuple[MemRegion, MemRegion, MemRegion, MemRegion, MemRegion]:
    r_cur = MemRegion("cur", bv64(0x1000_0000), bv64(_KVC_SIZE), writable=cur_writable)
    r_kv = MemRegion("kv", bv64(0x2000_0000), bv64(_KV_STORE_SIZE), writable=False)
    r_vt = MemRegion("vt", bv64(0x2100_0000), bv64(_IO_VT_SIZE), writable=False)
    r_idx = MemRegion("idx", bv64(0x3000_0000), bv64(_MAX_IDX * _KV_IDX_SIZE), writable=False)
    r_ord = MemRegion("ord", bv64(0x4000_0000), bv64(_MAX_ORDER * 8), writable=order_writable)
    st.regions.extend([r_cur, r_kv, r_vt, r_idx, r_ord])

    idx_cap = _fresh("idx_cap")
    idx_len = _fresh("idx_len")
    kv_seq = _fresh("kv_seq")
    ord_cap = _fresh("ord_cap")
    ord_len = _fresh("ord_len")
    pos = _fresh("pos")
    positioned = _fresh("positioned")
    pfx_len = _fresh("pfx_len")
    seeks = _fresh("seeks")
    nexts = _fresh("nexts")

    st.mem = store_le(st.mem, r_kv.base + bv64(_KV_VT), r_vt.base, 8)
    st.mem = store_le(st.mem, r_kv.base + bv64(_KV_IDX_PTR), r_idx.base, 8)
    st.mem = store_le(st.mem, r_kv.base + bv64(_KV_IDX_CAP), idx_cap, 8)
    st.mem = store_le(st.mem, r_kv.base + bv64(_KV_IDX_LEN), idx_len, 8)
    st.mem = store_le(st.mem, r_kv.base + bv64(_KV_SEQ), kv_seq, 8)

    st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_KV), r_kv.base, 8)
    st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_ORDER_PTR), r_ord.base, 8)
    st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_ORDER_CAP), ord_cap, 8)
    st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_ORDER_LEN), ord_len, 8)
    st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_POS), pos, 8)
    st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_POSITIONED), positioned, 8)
    st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_PREFIX_LEN), pfx_len, 8)
    st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_SEEKS), seeks, 8)
    st.mem = store_le(st.mem, r_cur.base + bv64(_KVC_NEXTS), nexts, 8)

    box.update(
        r_cur=r_cur,
        r_kv=r_kv,
        r_vt=r_vt,
        r_idx=r_idx,
        r_ord=r_ord,
        idx_cap=idx_cap,
        idx_len=idx_len,
        kv_seq=kv_seq,
        ord_cap=ord_cap,
        ord_len=ord_len,
        pos=pos,
        positioned=positioned,
        pfx_len=pfx_len,
        seeks=seeks,
        nexts=nexts,
    )
    return r_cur, r_kv, r_vt, r_idx, r_ord


# ---------------------------------------------------------------------------
# 1. mako_kv_key_cmp(a, alen, b, blen) -> -1 | 0 | +1
# ---------------------------------------------------------------------------
def _spec_key_cmp() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        ra = MemRegion("a", bv64(0x1000_0000), bv64(_MAX_BUF), writable=False)
        rb = MemRegion("b", bv64(0x2000_0000), bv64(_MAX_BUF), writable=False)
        st.regions.extend([ra, rb])
        alen = _fresh("alen")
        blen = _fresh("blen")
        st.regs[0] = ra.base
        st.regs[1] = alen
        st.regs[2] = rb.base
        st.regs[3] = blen
        box.update(ra=ra, rb=rb, alen=alen, blen=blen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(z3.ULE(box["alen"], bv64(_MAX_BUF)), z3.ULE(box["blen"], bv64(_MAX_BUF)))

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        mlen = z3.If(z3.ULT(box["alen"], box["blen"]), box["alen"], box["blen"])
        return z3.And(
            st.sp == entry.sp,
            st.regs[0] == box["ra"].base,
            st.regs[1] == box["alen"],
            st.regs[2] == box["rb"].base,
            st.regs[3] == box["blen"],
            st.regs[4] == mlen,
            z3.ULE(st.regs[5], mlen),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return st.regs[4] - st.regs[5]

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        valid = z3.Or(r0 == bv64(_NEG1), r0 == bv64(0), r0 == bv64(1))
        eq_len = z3.Implies(r0 == bv64(0), box["alen"] == box["blen"])
        both_empty = z3.Implies(
            z3.And(box["alen"] == bv64(0), box["blen"] == bv64(0)), r0 == bv64(0)
        )
        return z3.And(valid, eq_len, both_empty)

    return ProofSpec(
        name="mako_kv_key_cmp",
        setup=setup,
        precond=precond,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Lkvc_cmp_loop",
                invariant=inv,
                variant=var,
                havoc_regs=(4, 5, 6, 7),
                havoc_mem=False,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 2. mako_kv_has_prefix(key, klen, pfx, plen) -> 1 | 0
# ---------------------------------------------------------------------------
def _spec_has_prefix() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        rk = MemRegion("key", bv64(0x1000_0000), bv64(_MAX_BUF), writable=False)
        rp = MemRegion("pfx", bv64(0x2000_0000), bv64(_MAX_BUF), writable=False)
        st.regions.extend([rk, rp])
        klen = _fresh("klen")
        plen = _fresh("plen")
        st.regs[0] = rk.base
        st.regs[1] = klen
        st.regs[2] = rp.base
        st.regs[3] = plen
        box.update(rk=rk, rp=rp, klen=klen, plen=plen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(z3.ULE(box["klen"], bv64(_MAX_BUF)), z3.ULE(box["plen"], bv64(_MAX_BUF)))

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            st.sp == entry.sp,
            st.regs[0] == box["rk"].base,
            st.regs[1] == box["klen"],
            st.regs[2] == box["rp"].base,
            st.regs[3] == box["plen"],
            z3.ULE(box["plen"], box["klen"]),
            z3.ULE(st.regs[4], box["plen"]),
        )

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return box["plen"] - st.regs[4]

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        return z3.And(
            z3.Or(r0 == bv64(0), r0 == bv64(1)),
            z3.Implies(z3.ULT(box["klen"], box["plen"]), r0 == bv64(0)),
            z3.Implies(box["plen"] == bv64(0), r0 == bv64(1)),
        )

    return ProofSpec(
        name="mako_kv_has_prefix",
        setup=setup,
        precond=precond,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Lkvc_pfx_loop",
                invariant=inv,
                variant=var,
                havoc_regs=(4, 5, 6),
                havoc_mem=False,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 3. mako_kv_cursor_init(cur, kv, order_ptr, order_cap)
# ---------------------------------------------------------------------------
def _spec_cursor_init() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur = MemRegion("cur", bv64(0x1000_0000), bv64(_KVC_SIZE), writable=True)
        st.regions.append(r_cur)
        kv_ptr = _fresh("kv_ptr")
        ord_ptr = _fresh("ord_ptr")
        ord_cap = _fresh("ord_cap")
        st.regs[0] = r_cur.base
        st.regs[1] = kv_ptr
        st.regs[2] = ord_ptr
        st.regs[3] = ord_cap
        box.update(r_cur=r_cur, kv_ptr=kv_ptr, ord_ptr=ord_ptr, ord_cap=ord_cap)

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        b = box["r_cur"].base
        m = final.mem
        return z3.And(
            load_le(m, b + bv64(_KVC_KV), 8) == box["kv_ptr"],
            load_le(m, b + bv64(_KVC_ORDER_PTR), 8) == box["ord_ptr"],
            load_le(m, b + bv64(_KVC_ORDER_CAP), 8) == box["ord_cap"],
            load_le(m, b + bv64(_KVC_ORDER_LEN), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_PREFIX_LEN), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_SNAP_SEQ), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_TOMB_SKIPPED), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_SEEKS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_NEXTS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_RESERVED0), 8) == bv64(0),
        )

    return ProofSpec(name="mako_kv_cursor_init", setup=setup, postcond=postcond)


# ---------------------------------------------------------------------------
# 4. mako_kv_cursor_set_prefix(cur, pfx, plen) -> MAKO_OK | MAKO_ERR_BOUNDS
# ---------------------------------------------------------------------------
def _spec_set_prefix() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur = MemRegion("cur", bv64(0x1000_0000), bv64(_KVC_SIZE), writable=True)
        r_pfx = MemRegion("pfx", bv64(0x2000_0000), bv64(_KV_MAX_KEY), writable=False)
        st.regions.extend([r_cur, r_pfx])
        plen = _fresh("plen")
        st.regs[0] = r_cur.base
        st.regs[1] = r_pfx.base
        st.regs[2] = plen
        box.update(r_cur=r_cur, r_pfx=r_pfx, plen=plen)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_trie_memcpy":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(
            st,
            obs,
            "memcpy_dst_in_prefix",
            z3.And(
                st.regs[0] == box["r_cur"].base + bv64(_KVC_PREFIX),
                z3.ULE(st.regs[2], bv64(_KV_MAX_KEY)),
            ),
        )
        _add_ob(st, obs, "memcpy_src_in_pfx", _in_reg(st.regs[1], st.regs[2], box["r_pfx"]))
        _havoc_preserve_stack(st, "setpfx_mc", 48)
        clobber_caller_saved(st, "setpfx_mc")
        return

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        b = box["r_cur"].base
        m = final.mem
        too_big = z3.UGT(box["plen"], bv64(_KV_MAX_KEY))
        ok_post = z3.And(
            final.regs[0] == bv64(_MAKO_OK),
            load_le(m, b + bv64(_KVC_PREFIX_LEN), 8) == box["plen"],
            load_le(m, b + bv64(_KVC_POS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(0),
        )
        return z3.If(too_big, final.regs[0] == bv64(_MAKO_ERR_BOUNDS), ok_post)

    return ProofSpec(
        name="mako_kv_cursor_set_prefix",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


# ---------------------------------------------------------------------------
# 5. mako_kv_cursor_clear_prefix(cur)
# ---------------------------------------------------------------------------
def _spec_clear_prefix() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur = MemRegion("cur", bv64(0x1000_0000), bv64(_KVC_SIZE), writable=True)
        st.regions.append(r_cur)
        st.regs[0] = r_cur.base
        box["r_cur"] = r_cur

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        b = box["r_cur"].base
        m = final.mem
        return z3.And(
            load_le(m, b + bv64(_KVC_PREFIX_LEN), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(0),
        )

    return ProofSpec(name="mako_kv_cursor_clear_prefix", setup=setup, postcond=postcond)


# ---------------------------------------------------------------------------
# 6. mako_kv_cursor_entry_lt(kv, idx_a, idx_b) -> 1 | 0
# ---------------------------------------------------------------------------
def _spec_entry_lt() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _, r_kv, _, r_idx, _ = _setup_kv_and_cur(st, box, cur_writable=False, order_writable=False)
        ia = _fresh("idx_a")
        ib = _fresh("idx_b")
        st.regs[0] = r_kv.base
        st.regs[1] = ia
        st.regs[2] = ib
        box.update(ia=ia, ib=ib)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["idx_len"], bv64(_MAX_IDX))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_key_cmp":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "cmp_a_in_idx", _in_reg(st.regs[0], st.regs[1], box["r_idx"]))
        _add_ob(st, obs, "cmp_b_in_idx", _in_reg(st.regs[2], st.regs[3], box["r_idx"]))
        clobber_caller_saved(st, "elt_cmp")
        rv = _fresh("cmp_rv")
        st.path_conds.append(z3.Or(rv == bv64(_NEG1), rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        box["cmp_rv"] = rv
        return

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        oob = z3.Or(z3.UGE(box["ia"], box["idx_len"]), z3.UGE(box["ib"], box["idx_len"]))
        return z3.And(
            z3.Or(r0 == bv64(0), r0 == bv64(1)),
            z3.Implies(oob, r0 == bv64(0)),
        )

    return ProofSpec(
        name="mako_kv_cursor_entry_lt",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
    )


# ---------------------------------------------------------------------------
# 7. mako_kv_cursor_collect_live(cur) -> live_count | MAKO_ERR_FULL
# ---------------------------------------------------------------------------
def _spec_collect_live() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box)
        st.regs[0] = r_cur.base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
            z3.ULE(box["ord_cap"], bv64(_MAX_ORDER)),
            z3.ULE(box["pfx_len"], bv64(_KV_MAX_KEY)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_has_prefix":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "pfx_key_in_idx", _in_reg(st.regs[0], st.regs[1], box["r_idx"]))
        _add_ob(st, obs, "pfx_buf_in_cur", _in_reg(st.regs[2], st.regs[3], box["r_cur"]))
        clobber_caller_saved(st, "cl_pfx")
        rv = _fresh("pfx_rv")
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        conds = _saved_frame(st, entry, 10, 112)
        conds.extend(
            [
                load_le(st.mem, st.sp + bv64(104), 8) == box["kv_seq"],
                st.regs[19] == box["r_cur"].base,
                st.regs[20] == box["r_ord"].base,
                st.regs[21] == box["ord_cap"],
                st.regs[22] == box["pfx_len"],
                st.regs[23] == box["r_idx"].base,
                st.regs[27] == box["r_cur"].base + bv64(_KVC_PREFIX),
                st.regs[28] == box["idx_len"],
                z3.ULE(st.regs[24], box["idx_len"]),
                z3.ULE(st.regs[25], box["ord_cap"]),
                z3.ULE(st.regs[25], st.regs[24]),
                z3.ULE(st.regs[26], st.regs[24]),
            ]
        )
        return z3.And(*conds)

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return box["idx_len"] - st.regs[24]

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        b = box["r_cur"].base
        m = final.mem
        ok = z3.And(
            z3.ULE(r0, box["ord_cap"]),
            z3.ULE(r0, box["idx_len"]),
            load_le(m, b + bv64(_KVC_ORDER_LEN), 8) == r0,
            load_le(m, b + bv64(_KVC_POS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_SNAP_SEQ), 8) == box["kv_seq"],
            z3.ULE(load_le(m, b + bv64(_KVC_TOMB_SKIPPED), 8), box["idx_len"]),
        )
        return z3.Or(r0 == bv64(_MAKO_ERR_FULL), ok)

    return ProofSpec(
        name="mako_kv_cursor_collect_live",
        stack_limit=384,
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Lkvc_cl_loop",
                invariant=inv,
                variant=var,
                havoc_regs=tuple(range(31)),
                havoc_sp=True,
                havoc_mem=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 8. mako_kv_cursor_insert_step(kv, order_ptr, i)
# ---------------------------------------------------------------------------
def _spec_insert_step() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _, r_kv, _, _, r_ord = _setup_kv_and_cur(st, box, cur_writable=False, order_writable=True)
        idx_i = _fresh("i")
        st.regs[0] = r_kv.base
        st.regs[1] = r_ord.base
        st.regs[2] = idx_i
        box["idx_i"] = idx_i

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULT(box["idx_i"], bv64(_MAX_ORDER))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_cursor_entry_lt":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "entry_lt_kv", st.regs[0] == box["r_kv"].base)
        clobber_caller_saved(st, "ins_lt")
        rv = _fresh("lt_rv")
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        conds = _saved_frame(st, entry, 5, 64)
        conds.extend(
            [
                st.regs[19] == box["r_kv"].base,
                st.regs[20] == box["r_ord"].base,
                z3.ULE(st.regs[21], box["idx_i"]),
            ]
        )
        return z3.And(*conds)

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return st.regs[21]

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    return ProofSpec(
        name="mako_kv_cursor_insert_step",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Lkvc_ins_loop",
                invariant=inv,
                variant=var,
                havoc_regs=tuple(range(24)) + (29, 30),
                havoc_sp=True,
                havoc_mem=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 9. mako_kv_cursor_sort_order(cur)
# ---------------------------------------------------------------------------
def _spec_sort_order() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=False, order_writable=True)
        st.regs[0] = r_cur.base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ord_len"], bv64(_MAX_ORDER))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_cursor_insert_step":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "ins_kv", st.regs[0] == box["r_kv"].base)
        _add_ob(st, obs, "ins_ord", st.regs[1] == box["r_ord"].base)
        _add_ob(st, obs, "ins_i_bound", z3.ULT(st.regs[2], box["ord_len"]))
        _havoc_preserve_stack(st, "so_ins", 48)
        clobber_caller_saved(st, "so_ins")
        return

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        conds = _saved_frame(st, entry, 4, 48)
        conds.extend(
            [
                st.regs[19] == box["r_kv"].base,
                st.regs[20] == box["r_ord"].base,
                st.regs[21] == box["ord_len"],
                z3.UGE(box["ord_len"], bv64(2)),
                z3.UGE(st.regs[22], bv64(1)),
                z3.ULE(st.regs[22], box["ord_len"]),
            ]
        )
        return z3.And(*conds)

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return box["ord_len"] - st.regs[22]

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        return z3.BoolVal(True)

    return ProofSpec(
        name="mako_kv_cursor_sort_order",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Lkvc_so_loop",
                invariant=inv,
                variant=var,
                havoc_regs=tuple(range(23)) + (29, 30),
                havoc_sp=True,
                havoc_mem=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 10. mako_kv_cursor_snapshot(cur) -> live_count | MAKO_ERR_FULL
# ---------------------------------------------------------------------------
def _spec_snapshot() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur = MemRegion("cur", bv64(0x1000_0000), bv64(_KVC_SIZE), writable=True)
        st.regions.append(r_cur)
        st.regs[0] = r_cur.base
        box["r_cur"] = r_cur

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_cursor_collect_live":
            _add_ob(st, obs, "cl_cur", st.regs[0] == box["r_cur"].base)
            _havoc_preserve_stack(st, "snap_cl", 32)
            clobber_caller_saved(st, "snap_cl")
            rv = _fresh("cl_rv")
            st.path_conds.append(z3.Or(rv == bv64(_MAKO_ERR_FULL), z3.ULE(rv, bv64(_MAX_ORDER))))
            st.regs[0] = rv
            box["cl_rv"] = rv
            return
        if target == "mako_kv_cursor_sort_order":
            _add_ob(st, obs, "so_cur", st.regs[0] == box["r_cur"].base)
            _havoc_preserve_stack(st, "snap_so", 32)
            clobber_caller_saved(st, "snap_so")
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        return final.regs[0] == box["cl_rv"]

    return ProofSpec(
        name="mako_kv_cursor_snapshot",
        setup=setup,
        call_handler=call_handler,
        postcond=postcond,
    )


# ---------------------------------------------------------------------------
# 11. mako_kv_cursor_lower_bound(cur, key, klen) -> lo in [0, order_len]
# ---------------------------------------------------------------------------
def _spec_lower_bound() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=False, order_writable=False)
        r_key = MemRegion("key", bv64(0x5000_0000), bv64(_MAX_BUF), writable=False)
        st.regions.append(r_key)
        klen = _fresh("klen")
        st.regs[0] = r_cur.base
        st.regs[1] = r_key.base
        st.regs[2] = klen
        box.update(r_key=r_key, klen=klen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
            z3.ULE(box["ord_len"], bv64(_MAX_ORDER)),
            z3.ULE(box["klen"], bv64(_MAX_BUF)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_key_cmp":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "lb_ent_in_idx", _in_reg(st.regs[0], st.regs[1], box["r_idx"]))
        _add_ob(st, obs, "lb_key_in_key", _in_reg(st.regs[2], st.regs[3], box["r_key"]))
        clobber_caller_saved(st, "lb_cmp")
        rv = _fresh("lb_cmp_rv")
        st.path_conds.append(z3.Or(rv == bv64(_NEG1), rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    def inv(entry: SymState, st: SymState) -> z3.BoolRef:
        conds = _saved_frame(st, entry, 8, 80)
        conds.extend(
            [
                st.regs[19] == box["r_ord"].base,
                st.regs[20] == box["r_idx"].base,
                st.regs[21] == box["r_key"].base,
                st.regs[22] == box["klen"],
                st.regs[26] == box["idx_len"],
                z3.ULE(st.regs[23], st.regs[24]),
                z3.ULE(st.regs[24], box["ord_len"]),
            ]
        )
        return z3.And(*conds)

    def var(entry: SymState, st: SymState) -> z3.BitVecRef:
        return st.regs[24] - st.regs[23]

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        return z3.ULE(final.regs[0], box["ord_len"])

    return ProofSpec(
        name="mako_kv_cursor_lower_bound",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
        loops=(
            LoopInvariant(
                label=".Lkvc_lb_loop",
                invariant=inv,
                variant=var,
                havoc_regs=tuple(range(27)) + (29, 30),
                havoc_sp=True,
                havoc_mem=True,
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 12. mako_kv_cursor_seek(cur, key, klen) -> slot | MAKO_ERR_NOT_FOUND
# ---------------------------------------------------------------------------
def _spec_seek() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=True, order_writable=False)
        r_key = MemRegion("key", bv64(0x5000_0000), bv64(_MAX_BUF), writable=False)
        st.regions.append(r_key)
        klen = _fresh("klen")
        st.regs[0] = r_cur.base
        st.regs[1] = r_key.base
        st.regs[2] = klen
        box.update(r_key=r_key, klen=klen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["ord_len"], bv64(_MAX_ORDER)),
            z3.ULE(box["klen"], bv64(_MAX_BUF)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_cursor_lower_bound":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "sk_cur", st.regs[0] == box["r_cur"].base)
        clobber_caller_saved(st, "sk_lb")
        lo = _fresh("lo")
        st.path_conds.append(z3.ULE(lo, box["ord_len"]))
        st.regs[0] = lo
        box["lo"] = lo
        return

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        b = box["r_cur"].base
        m = final.mem
        lo = box["lo"]
        found = z3.ULT(lo, box["ord_len"])
        slot = load_le(entry.mem, box["r_ord"].base + lo * bv64(8), 8)
        hit = z3.And(
            final.regs[0] == slot,
            load_le(m, b + bv64(_KVC_POS), 8) == lo,
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(1),
        )
        miss = z3.And(
            final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            load_le(m, b + bv64(_KVC_POS), 8) == box["ord_len"],
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(0),
        )
        return z3.And(
            load_le(m, b + bv64(_KVC_SEEKS), 8) == box["seeks"] + bv64(1),
            z3.If(found, hit, miss),
        )

    return ProofSpec(
        name="mako_kv_cursor_seek",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
    )


# ---------------------------------------------------------------------------
# 13. mako_kv_cursor_seek_exact(cur, key, klen) -> slot | MAKO_ERR_NOT_FOUND
# ---------------------------------------------------------------------------
def _spec_seek_exact() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=True, order_writable=False)
        r_key = MemRegion("key", bv64(0x5000_0000), bv64(_MAX_BUF), writable=False)
        st.regions.append(r_key)
        klen = _fresh("klen")
        st.regs[0] = r_cur.base
        st.regs[1] = r_key.base
        st.regs[2] = klen
        box.update(r_key=r_key, klen=klen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
            z3.ULE(box["ord_len"], bv64(_MAX_ORDER)),
            z3.ULE(box["klen"], bv64(_MAX_BUF)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_cursor_lower_bound":
            _add_ob(st, obs, "se_lb_cur", st.regs[0] == box["r_cur"].base)
            clobber_caller_saved(st, "se_lb")
            lo = _fresh("lo")
            st.path_conds.append(z3.ULE(lo, box["ord_len"]))
            st.regs[0] = lo
            box["lo"] = lo
            return
        if target == "mako_kv_key_cmp":
            _add_ob(st, obs, "se_ent_in_idx", _in_reg(st.regs[0], st.regs[1], box["r_idx"]))
            _add_ob(st, obs, "se_key_in_key", _in_reg(st.regs[2], st.regs[3], box["r_key"]))
            clobber_caller_saved(st, "se_cmp")
            rv = _fresh("se_cmp_rv")
            st.path_conds.append(z3.Or(rv == bv64(_NEG1), rv == bv64(0), rv == bv64(1)))
            st.regs[0] = rv
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        b = box["r_cur"].base
        m = final.mem
        pos = load_le(m, b + bv64(_KVC_POS), 8)
        is_pos = load_le(m, b + bv64(_KVC_POSITIONED), 8)
        hit = z3.And(
            z3.ULT(final.regs[0], box["idx_len"]), z3.ULT(pos, box["ord_len"]), is_pos == bv64(1)
        )
        miss = z3.And(
            final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            pos == box["ord_len"],
            is_pos == bv64(0),
        )
        return z3.And(
            load_le(m, b + bv64(_KVC_SEEKS), 8) == box["seeks"] + bv64(1),
            z3.Or(hit, miss),
        )

    return ProofSpec(
        name="mako_kv_cursor_seek_exact",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
    )


# ---------------------------------------------------------------------------
# 14. mako_kv_cursor_first(cur) -> slot | MAKO_ERR_NOT_FOUND
# ---------------------------------------------------------------------------
def _spec_first() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=True, order_writable=False)
        st.regs[0] = r_cur.base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ord_len"], bv64(_MAX_ORDER))

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        b = box["r_cur"].base
        m = final.mem
        empty = box["ord_len"] == bv64(0)
        slot0 = load_le(entry.mem, box["r_ord"].base, 8)
        hit = z3.And(
            final.regs[0] == slot0,
            load_le(m, b + bv64(_KVC_POS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(1),
        )
        miss = z3.And(
            final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            load_le(m, b + bv64(_KVC_POS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(0),
        )
        return z3.If(empty, miss, hit)

    return ProofSpec(
        name="mako_kv_cursor_first", setup=setup, precond=precond, postcond=postcond
    )


# ---------------------------------------------------------------------------
# 15. mako_kv_cursor_last(cur) -> slot | MAKO_ERR_NOT_FOUND
# ---------------------------------------------------------------------------
def _spec_last() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=True, order_writable=False)
        st.regs[0] = r_cur.base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ord_len"], bv64(_MAX_ORDER))

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        b = box["r_cur"].base
        m = final.mem
        empty = box["ord_len"] == bv64(0)
        last_pos = box["ord_len"] - bv64(1)
        slot_last = load_le(entry.mem, box["r_ord"].base + last_pos * bv64(8), 8)
        hit = z3.And(
            final.regs[0] == slot_last,
            load_le(m, b + bv64(_KVC_POS), 8) == last_pos,
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(1),
        )
        miss = z3.And(
            final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            load_le(m, b + bv64(_KVC_POS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(0),
        )
        return z3.If(empty, miss, hit)

    return ProofSpec(
        name="mako_kv_cursor_last", setup=setup, precond=precond, postcond=postcond
    )


# ---------------------------------------------------------------------------
# 16. mako_kv_cursor_next(cur) -> slot | MAKO_ERR_NOT_FOUND
# ---------------------------------------------------------------------------
def _spec_next() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=True, order_writable=False)
        st.regs[0] = r_cur.base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["ord_len"], bv64(_MAX_ORDER)),
            z3.ULE(box["pos"], box["ord_len"]),
        )

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        b = box["r_cur"].base
        m = final.mem
        ord_len = box["ord_len"]
        pos = box["pos"]
        positioned = box["positioned"]
        nexts = box["nexts"]
        nf = z3.And(
            final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            load_le(m, b + bv64(_KVC_POS), 8) == ord_len,
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(0),
        )
        first = z3.And(
            final.regs[0] == load_le(entry.mem, box["r_ord"].base, 8),
            load_le(m, b + bv64(_KVC_POS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(1),
            load_le(m, b + bv64(_KVC_NEXTS), 8) == nexts + bv64(1),
        )
        npos = pos + bv64(1)
        adv = z3.And(
            final.regs[0] == load_le(entry.mem, box["r_ord"].base + npos * bv64(8), 8),
            load_le(m, b + bv64(_KVC_POS), 8) == npos,
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(1),
            load_le(m, b + bv64(_KVC_NEXTS), 8) == nexts + bv64(1),
        )
        return z3.If(
            ord_len == bv64(0),
            nf,
            z3.If(positioned == bv64(0), first, z3.If(z3.ULT(npos, ord_len), adv, nf)),
        )

    return ProofSpec(
        name="mako_kv_cursor_next", setup=setup, precond=precond, postcond=postcond
    )


# ---------------------------------------------------------------------------
# 17. mako_kv_cursor_prev(cur) -> slot | MAKO_ERR_NOT_FOUND
# ---------------------------------------------------------------------------
def _spec_prev() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=True, order_writable=False)
        st.regs[0] = r_cur.base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["ord_len"], bv64(_MAX_ORDER)),
            z3.ULE(box["pos"], box["ord_len"]),
        )

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        b = box["r_cur"].base
        m = final.mem
        ord_len = box["ord_len"]
        pos = box["pos"]
        positioned = box["positioned"]
        nexts = box["nexts"]
        nf = z3.And(
            final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            load_le(m, b + bv64(_KVC_POS), 8) == bv64(0),
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(0),
        )
        lpos = ord_len - bv64(1)
        last = z3.And(
            final.regs[0] == load_le(entry.mem, box["r_ord"].base + lpos * bv64(8), 8),
            load_le(m, b + bv64(_KVC_POS), 8) == lpos,
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(1),
            load_le(m, b + bv64(_KVC_NEXTS), 8) == nexts + bv64(1),
        )
        ppos = pos - bv64(1)
        step = z3.And(
            final.regs[0] == load_le(entry.mem, box["r_ord"].base + ppos * bv64(8), 8),
            load_le(m, b + bv64(_KVC_POS), 8) == ppos,
            load_le(m, b + bv64(_KVC_POSITIONED), 8) == bv64(1),
            load_le(m, b + bv64(_KVC_NEXTS), 8) == nexts + bv64(1),
        )
        return z3.If(
            ord_len == bv64(0),
            nf,
            z3.If(
                positioned == bv64(0),
                last,
                z3.If(z3.And(pos != bv64(0), z3.ULT(ppos, ord_len)), step, nf),
            ),
        )

    return ProofSpec(
        name="mako_kv_cursor_prev", setup=setup, precond=precond, postcond=postcond
    )


# ---------------------------------------------------------------------------
# 18. mako_kv_cursor_current(cur) -> slot | MAKO_ERR_NOT_FOUND
# ---------------------------------------------------------------------------
def _spec_current() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=False, order_writable=False)
        st.regs[0] = r_cur.base

    def precond(st: SymState) -> z3.BoolRef:
        return z3.ULE(box["ord_len"], bv64(_MAX_ORDER))

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        valid = z3.And(box["positioned"] != bv64(0), z3.ULT(box["pos"], box["ord_len"]))
        slot = load_le(entry.mem, box["r_ord"].base + box["pos"] * bv64(8), 8)
        return z3.If(valid, final.regs[0] == slot, final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND))

    return ProofSpec(
        name="mako_kv_cursor_current", setup=setup, precond=precond, postcond=postcond
    )


# ---------------------------------------------------------------------------
# 19. mako_kv_cursor_read_key(cur, out_key, cap) -> klen | NOT_FOUND | BOUNDS
# ---------------------------------------------------------------------------
def _spec_read_key() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=False, order_writable=False)
        r_out = MemRegion("out_key", bv64(0x5000_0000), bv64(_MAX_BUF), writable=True)
        st.regions.append(r_out)
        cap = _fresh("cap")
        st.regs[0] = r_cur.base
        st.regs[1] = r_out.base
        st.regs[2] = cap
        box.update(r_out=r_out, cap=cap)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
            z3.ULE(box["cap"], bv64(_MAX_BUF)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_cursor_current":
            _add_ob(st, obs, "rk_cur", st.regs[0] == box["r_cur"].base)
            clobber_caller_saved(st, "rk_cur")
            rv = _fresh("cur_rv")
            st.regs[0] = rv
            return
        if target == "mako_trie_memcpy":
            _add_ob(st, obs, "rk_dst", _in_reg(st.regs[0], st.regs[2], box["r_out"]))
            _add_ob(st, obs, "rk_src", _in_reg(st.regs[1], st.regs[2], box["r_idx"]))
            _havoc_preserve_stack(st, "rk_mc", 64)
            clobber_caller_saved(st, "rk_mc")
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        return z3.Or(
            r0 < bv64(0),
            z3.And(z3.ULE(r0, bv64(_KV_MAX_KEY)), z3.ULE(r0, box["cap"])),
        )

    return ProofSpec(
        name="mako_kv_cursor_read_key",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
    )


# ---------------------------------------------------------------------------
# 20. mako_kv_cursor_read_val(cur, out_val, cap) -> vlen | NOT_FOUND | BOUNDS | IO
# ---------------------------------------------------------------------------
def _spec_read_val() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=False, order_writable=False)
        r_out = MemRegion("out_val", bv64(0x5000_0000), bv64(_MAX_BUF), writable=True)
        st.regions.append(r_out)
        cap = _fresh("cap")
        st.regs[0] = r_cur.base
        st.regs[1] = r_out.base
        st.regs[2] = cap
        box.update(r_out=r_out, cap=cap)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
            z3.ULE(box["cap"], bv64(_MAX_BUF)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_kv_cursor_current":
            _add_ob(st, obs, "rv_cur", st.regs[0] == box["r_cur"].base)
            clobber_caller_saved(st, "rv_cur")
            rv = _fresh("cur_rv")
            st.regs[0] = rv
            return
        if target == "mako_io_disk_read":
            _add_ob(st, obs, "rv_vt", st.regs[0] == box["r_vt"].base)
            _add_ob(st, obs, "rv_out", _in_reg(st.regs[2], st.regs[3], box["r_out"]))
            _havoc_preserve_stack(st, "rv_io", 64)
            clobber_caller_saved(st, "rv_io")
            st.regs[0] = _fresh("io_rv")
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        return z3.Or(r0 < bv64(0), z3.ULE(r0, box["cap"]))

    return ProofSpec(
        name="mako_kv_cursor_read_val",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
    )


# ---------------------------------------------------------------------------
# 21. mako_kv_cursor_match_exact(kv, slot, probe, plen) -> 1 | 0
# ---------------------------------------------------------------------------
def _spec_match_exact() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _, r_kv, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=False, order_writable=False)
        r_probe = MemRegion("probe", bv64(0x5000_0000), bv64(_KV_MAX_KEY), writable=False)
        st.regions.append(r_probe)
        slot = _fresh("slot")
        plen = _fresh("plen")
        st.regs[0] = r_kv.base
        st.regs[1] = slot
        st.regs[2] = r_probe.base
        st.regs[3] = plen
        box.update(r_probe=r_probe, slot=slot, plen=plen)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
            z3.ULE(box["plen"], bv64(_KV_MAX_KEY)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_key_cmp":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "me_ent_in_idx", _in_reg(st.regs[0], st.regs[1], box["r_idx"]))
        _add_ob(st, obs, "me_probe", _in_reg(st.regs[2], st.regs[3], box["r_probe"]))
        clobber_caller_saved(st, "me_cmp")
        rv = _fresh("me_cmp_rv")
        st.path_conds.append(z3.Or(rv == bv64(_NEG1), rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        return z3.And(
            z3.Or(r0 == bv64(0), r0 == bv64(1)),
            z3.Implies(z3.UGE(box["slot"], box["idx_len"]), r0 == bv64(0)),
        )

    return ProofSpec(
        name="mako_kv_cursor_match_exact",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
    )


# ---------------------------------------------------------------------------
# 22. mako_kv_cursor_match_ver(kv, slot, base_key, base_len, out_block) -> 1 | 0
# ---------------------------------------------------------------------------
def _spec_match_ver() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        _, r_kv, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=False, order_writable=False)
        r_base = MemRegion("base_key", bv64(0x5000_0000), bv64(_KVC_MAX_BASE_KEY), writable=False)
        r_oblk = MemRegion("out_blk", bv64(0x6000_0000), bv64(8), writable=True)
        st.regions.extend([r_base, r_oblk])
        slot = _fresh("slot")
        blen = _fresh("base_len")
        out_ptr = _fresh("out_ptr")
        st.regs[0] = r_kv.base
        st.regs[1] = slot
        st.regs[2] = r_base.base
        st.regs[3] = blen
        st.regs[4] = out_ptr
        box.update(r_base=r_base, r_oblk=r_oblk, slot=slot, blen=blen, out_ptr=out_ptr)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
            z3.Or(box["out_ptr"] == bv64(0), box["out_ptr"] == box["r_oblk"].base),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_has_prefix":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "mv_ent_in_idx", _in_reg(st.regs[0], st.regs[1], box["r_idx"]))
        _add_ob(st, obs, "mv_base", _in_reg(st.regs[2], st.regs[3], box["r_base"]))
        clobber_caller_saved(st, "mv_pfx")
        rv = _fresh("mv_pfx_rv")
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        r0 = final.regs[0]
        bad = z3.Or(
            z3.UGT(box["blen"], bv64(_KVC_MAX_BASE_KEY)),
            z3.UGE(box["slot"], box["idx_len"]),
        )
        return z3.And(
            z3.Or(r0 == bv64(0), r0 == bv64(1)),
            z3.Implies(bad, r0 == bv64(0)),
        )

    return ProofSpec(
        name="mako_kv_cursor_match_ver",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
    )


# ---------------------------------------------------------------------------
# 23. mako_kv_cursor_version_at(cur, base_key, base_len, max_block, out_block)
# ---------------------------------------------------------------------------
def _spec_version_at() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=True, order_writable=False)
        r_base = MemRegion("base_key", bv64(0x5000_0000), bv64(_KVC_MAX_BASE_KEY), writable=False)
        r_oblk = MemRegion("out_blk", bv64(0x6000_0000), bv64(8), writable=True)
        st.regions.extend([r_base, r_oblk])
        blen = _fresh("base_len")
        mblk = _fresh("max_blk")
        out_ptr = _fresh("out_ptr")
        st.regs[0] = r_cur.base
        st.regs[1] = r_base.base
        st.regs[2] = blen
        st.regs[3] = mblk
        st.regs[4] = out_ptr
        box.update(r_base=r_base, r_oblk=r_oblk, blen=blen, mblk=mblk, out_ptr=out_ptr)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["idx_len"], bv64(_MAX_IDX)),
            z3.ULE(box["ord_len"], bv64(_MAX_ORDER)),
            z3.Or(box["out_ptr"] == bv64(0), box["out_ptr"] == box["r_oblk"].base),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_memcpy":
            _add_ob(st, obs, "va_mc_dst", st.regs[0] == st.sp + bv64(96))
            _add_ob(st, obs, "va_mc_src", _in_reg(st.regs[1], st.regs[2], box["r_base"]))
            _havoc_preserve_stack(st, "va_mc", 96)
            clobber_caller_saved(st, "va_mc")
            return
        if target == "mako_kv_cursor_lower_bound":
            _add_ob(st, obs, "va_lb_cur", st.regs[0] == box["r_cur"].base)
            _add_ob(st, obs, "va_lb_probe", st.regs[1] == st.sp + bv64(96))
            _add_ob(st, obs, "va_lb_plen", st.regs[2] == box["blen"] + bv64(8))
            clobber_caller_saved(st, "va_lb")
            lo = _fresh("lo")
            st.path_conds.append(z3.ULE(lo, box["ord_len"]))
            st.regs[0] = lo
            return
        if target == "mako_kv_cursor_match_exact":
            _add_ob(st, obs, "va_me_kv", st.regs[0] == box["r_kv"].base)
            _add_ob(st, obs, "va_me_probe", st.regs[2] == st.sp + bv64(96))
            _add_ob(st, obs, "va_me_plen", st.regs[3] == box["blen"] + bv64(8))
            clobber_caller_saved(st, "va_me")
            rv = _fresh("me_rv")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
            st.regs[0] = rv
            return
        if target == "mako_kv_cursor_match_ver":
            _add_ob(st, obs, "va_mv_kv", st.regs[0] == box["r_kv"].base)
            _add_ob(st, obs, "va_mv_base", st.regs[2] == box["r_base"].base)
            _add_ob(st, obs, "va_mv_blen", st.regs[3] == box["blen"])
            _add_ob(st, obs, "va_mv_out", st.regs[4] == box["out_ptr"])
            _havoc_preserve_stack(st, "va_mv", 96)
            clobber_caller_saved(st, "va_mv")
            rv = _fresh("mv_rv")
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
            st.regs[0] = rv
            return
        raise AssertionError(f"unexpected call {target}")

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        b = box["r_cur"].base
        m = final.mem
        bad = z3.Or(box["blen"] == bv64(0), z3.UGT(box["blen"], bv64(_KVC_MAX_BASE_KEY)))
        pos = load_le(m, b + bv64(_KVC_POS), 8)
        is_pos = load_le(m, b + bv64(_KVC_POSITIONED), 8)
        hit = z3.And(z3.ULT(pos, box["ord_len"]), is_pos == bv64(1))
        miss = z3.And(
            final.regs[0] == bv64(_MAKO_ERR_NOT_FOUND),
            pos == box["ord_len"],
            is_pos == bv64(0),
        )
        ok = z3.And(
            load_le(m, b + bv64(_KVC_SEEKS), 8) == box["seeks"] + bv64(1),
            z3.Or(hit, miss),
        )
        return z3.If(bad, final.regs[0] == bv64(_MAKO_ERR_BOUNDS), ok)

    return ProofSpec(
        name="mako_kv_cursor_version_at",
        stack_limit=384,
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
    )


# ---------------------------------------------------------------------------
# 24. mako_kv_cursor_count_range(cur, lo_key, lo_len, hi_key, hi_len) -> u64
# ---------------------------------------------------------------------------
def _spec_count_range() -> ProofSpec:
    box: dict = {}

    def setup(st: SymState) -> None:
        r_cur, _, _, _, _ = _setup_kv_and_cur(st, box, cur_writable=False, order_writable=False)
        r_lo = MemRegion("lo_key", bv64(0x5000_0000), bv64(_MAX_BUF), writable=False)
        r_hi = MemRegion("hi_key", bv64(0x6000_0000), bv64(_MAX_BUF), writable=False)
        st.regions.extend([r_lo, r_hi])
        lo_len = _fresh("lo_len")
        hi_len = _fresh("hi_len")
        st.regs[0] = r_cur.base
        st.regs[1] = r_lo.base
        st.regs[2] = lo_len
        st.regs[3] = r_hi.base
        st.regs[4] = hi_len
        box.update(r_lo=r_lo, r_hi=r_hi, lo_len=lo_len, hi_len=hi_len, call_n=0)

    def precond(st: SymState) -> z3.BoolRef:
        return z3.And(
            z3.ULE(box["ord_len"], bv64(_MAX_ORDER)),
            z3.ULE(box["lo_len"], bv64(_MAX_BUF)),
            z3.ULE(box["hi_len"], bv64(_MAX_BUF)),
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target != "mako_kv_cursor_lower_bound":
            raise AssertionError(f"unexpected call {target}")
        _add_ob(st, obs, "cr_cur", st.regs[0] == box["r_cur"].base)
        clobber_caller_saved(st, "cr_lb")
        box["call_n"] += 1
        rv = _fresh(f"cr_lb_{box['call_n']}")
        st.path_conds.append(z3.ULE(rv, box["ord_len"]))
        st.regs[0] = rv
        if box["call_n"] == 1:
            box["a"] = rv
        else:
            box["b"] = rv
        return

    def postcond(entry: SymState, final: SymState) -> z3.BoolRef:
        a = box["a"]
        b = box["b"]
        expected = z3.If(z3.UGT(b, a), b - a, bv64(0))
        return z3.And(final.regs[0] == expected, z3.ULE(final.regs[0], box["ord_len"]))

    return ProofSpec(
        name="mako_kv_cursor_count_range",
        setup=setup,
        precond=precond,
        call_handler=call_handler,
        postcond=postcond,
    )


for _fn in (
    _spec_key_cmp,
    _spec_has_prefix,
    _spec_cursor_init,
    _spec_set_prefix,
    _spec_clear_prefix,
    _spec_entry_lt,
    _spec_collect_live,
    _spec_insert_step,
    _spec_sort_order,
    _spec_snapshot,
    _spec_lower_bound,
    _spec_seek,
    _spec_seek_exact,
    _spec_first,
    _spec_last,
    _spec_next,
    _spec_prev,
    _spec_current,
    _spec_read_key,
    _spec_read_val,
    _spec_match_exact,
    _spec_match_ver,
    _spec_version_at,
    _spec_count_range,
):
    register_spec(_fn())
