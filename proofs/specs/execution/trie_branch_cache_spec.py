"""Formal verification specs for BranchNodeCompact codec, cache, and TrieCursor (branch_cache.S).

Machine-checked Z3 proofs over assembled AArch64 machine words for all 23 functions:
  - mako_trie_bnode_popcount16, mako_trie_bnode_validate, mako_trie_bnode_child_hash,
  - mako_trie_bnode_encode, mako_trie_bnode_decode, mako_trie_nib_cmp,
  - mako_trie_bcache_init, mako_trie_bcache_entry_cmp, mako_trie_bcache_lower_bound,
  - mako_trie_bcache_write_entry, mako_trie_bcache_upsert, mako_trie_bcache_delete,
  - mako_trie_bnode_mpt_child_is_tree, mako_trie_bnode_from_mpt, mako_trie_bcache_dfs_enter,
  - mako_trie_bcache_emit_branch, mako_trie_bcache_dfs_init_root, mako_trie_bcache_extract_mpt,
  - mako_trie_cursor_init, mako_trie_cursor_in_scope, mako_trie_cursor_seek_exact,
  - mako_trie_cursor_seek, mako_trie_cursor_next.
"""
from __future__ import annotations

import z3
from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, register_spec

# Error codes (include/mako/errno.inc)
_MAKO_OK = 0
_MAKO_ERR_INVALID = (1 << 64) - 1
_MAKO_ERR_BOUNDS = (1 << 64) - 4
_MAKO_ERR_FULL = (1 << 64) - 14

# Struct offsets & sizes (src/execution/trie/trie.inc)
_TRIE_MAX_NIBBLES = 64
_TRIE_MAX_DEPTH = 65

_MPT_NODES_PTR = 0
_MPT_MAX_NODES = 8
_MPT_SIZE = 5552
_MPT_NODE_SIZE = 512

_BNODE_STATE_MASK = 0
_BNODE_TREE_MASK = 2
_BNODE_HASH_MASK = 4
_BNODE_HAS_ROOT = 6
_BNODE_HASH_COUNT = 7
_BNODE_SIZE = 576
_BNODE_HDR_WIRE = 6

_BC_ENT_PLEN = 0
_BC_ENT_FLAGS = 8
_BC_ENT_FLAG_LIVE = 1
_BC_ENT_FLAG_STORAGE = 2
_BC_ENT_SIZE = 1024

_BC_ENTRIES = 0
_BC_CAP = 8
_BC_LEN = 16
_BC_SIZE = 32

_TCUR_CACHE = 0
_TCUR_POS = 8
_TCUR_IS_STORAGE = 16
_TCUR_SIZE = 64

_MAX_CAP = 1024
_MAX_NODES = 1024


def _popcount16(mask: z3.BitVecRef) -> z3.BitVecRef:
    """Exact mathematical population count of the low 16 bits of a 64-bit BV."""
    return sum(z3.ZeroExt(63, z3.Extract(i, i, mask)) for i in range(16))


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
        conds.append(load_le(st.mem, st.sp + bv64(16 + i * 8), 8) == entry.regs[19 + i])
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
    st.mem = SymMem(z3.Array(f"{tag}_{st.steps}", BV64, BV8))
    for addr, val in saved:
        st.mem = store_le(st.mem, addr, val, val.size() // 8)


def _add_ob(
    st: SymState, obs: list[tuple[str, z3.BoolRef]], name: str, cond: z3.BoolRef
) -> None:
    guard = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((name, z3.Implies(guard, cond)))


# ---------------------------------------------------------------------------
# 1. mako_trie_bnode_popcount16
# ---------------------------------------------------------------------------
def _spec_popcount16() -> ProofSpec:
    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        expected = _popcount16(entry.regs[0])
        return z3.And(st.regs[0] == expected, z3.ULE(st.regs[0], bv64(16)))

    return ProofSpec(name="mako_trie_bnode_popcount16", postcond=post)


# ---------------------------------------------------------------------------
# 2. mako_trie_bnode_validate
# ---------------------------------------------------------------------------
def _spec_bnode_validate() -> ProofSpec:
    NODE = bv64(0x1000_0000)

    def setup(st: SymState) -> None:
        st.regs[0] = NODE
        st.regions.append(MemRegion("bnode", NODE, bv64(_BNODE_SIZE), writable=False))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_trie_bnode_popcount16", f"unexpected call {target}"
        st.regs[0] = _popcount16(st.regs[0])

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        sm = load_le(entry.mem, NODE + bv64(_BNODE_STATE_MASK), 2)
        tm = load_le(entry.mem, NODE + bv64(_BNODE_TREE_MASK), 2)
        hm = load_le(entry.mem, NODE + bv64(_BNODE_HASH_MASK), 2)
        hr = load_le(entry.mem, NODE + bv64(_BNODE_HAS_ROOT), 1)
        hc = load_le(entry.mem, NODE + bv64(_BNODE_HASH_COUNT), 1)
        valid = z3.And(
            (tm & ~sm) == z3.BitVecVal(0, 16),
            (hm & ~sm) == z3.BitVecVal(0, 16),
            z3.ULE(hr, z3.BitVecVal(1, 8)),
            z3.ZeroExt(56, hc) == _popcount16(z3.ZeroExt(48, hm)),
        )
        return st.regs[0] == z3.If(valid, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))

    return ProofSpec(
        name="mako_trie_bnode_validate", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 3. mako_trie_bnode_child_hash
# ---------------------------------------------------------------------------
def _spec_bnode_child_hash() -> ProofSpec:
    NODE = bv64(0x1000_0000)
    OUT = bv64(0x2000_0000)
    r_node = MemRegion("bnode", NODE, bv64(_BNODE_SIZE), writable=False)
    r_out = MemRegion("out32", OUT, bv64(32), writable=True)

    def setup(st: SymState) -> None:
        st.regs[0] = NODE
        st.regs[2] = OUT
        st.regions.extend([r_node, r_out])

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_bnode_popcount16":
            st.regs[0] = _popcount16(st.regs[0])
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "memcpy_dst_out", _in_reg(st.regs[0], st.regs[2], r_out))
            _add_ob(st, obs, "memcpy_src_bnode", _in_reg(st.regs[1], st.regs[2], r_node))
            _add_ob(st, obs, "memcpy_len_32", st.regs[2] == bv64(32))
            _havoc_preserve_stack(st, "ch_mc", 32)
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        nib = entry.regs[1]
        hm = z3.ZeroExt(48, load_le(entry.mem, NODE + bv64(_BNODE_HASH_MASK), 2))
        bit = z3.LShR(hm, nib) & bv64(1)
        expected = z3.If(
            z3.UGE(nib, bv64(16)),
            bv64(_MAKO_ERR_INVALID),
            z3.If(bit == bv64(0), bv64(0), bv64(1)),
        )
        return st.regs[0] == expected

    return ProofSpec(
        name="mako_trie_bnode_child_hash", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 4. mako_trie_bnode_encode
# ---------------------------------------------------------------------------
def _spec_bnode_encode() -> ProofSpec:
    NODE = bv64(0x1000_0000)
    OUT = bv64(0x2000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        cap = z3.BitVec("cap", 64)
        r_node = MemRegion("bnode", NODE, bv64(_BNODE_SIZE), writable=False)
        r_out = MemRegion("out", OUT, cap, writable=True)
        st.regs[0] = NODE
        st.regs[1] = OUT
        st.regs[2] = cap
        st.regions.extend([r_node, r_out])
        st.path_conds.append(z3.ULE(cap, bv64(4096)))
        box.update(r_node=r_node, r_out=r_out)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_bnode_validate":
            _add_ob(st, obs, "val_node_ptr", st.regs[0] == NODE)
            sm = load_le(st.mem, NODE + bv64(_BNODE_STATE_MASK), 2)
            tm = load_le(st.mem, NODE + bv64(_BNODE_TREE_MASK), 2)
            hm = load_le(st.mem, NODE + bv64(_BNODE_HASH_MASK), 2)
            hr = load_le(st.mem, NODE + bv64(_BNODE_HAS_ROOT), 1)
            hc = load_le(st.mem, NODE + bv64(_BNODE_HASH_COUNT), 1)
            ok = z3.And(
                (tm & ~sm) == z3.BitVecVal(0, 16),
                (hm & ~sm) == z3.BitVecVal(0, 16),
                z3.ULE(hr, z3.BitVecVal(1, 8)),
                z3.ULE(hc, z3.BitVecVal(16, 8)),
            )
            st.regs[0] = z3.If(ok, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "enc_dst_in_out", _in_reg(st.regs[0], st.regs[2], box["r_out"]))
            _add_ob(st, obs, "enc_src_in_node", _in_reg(st.regs[1], st.regs[2], box["r_node"]))
            _havoc_preserve_stack(st, "enc_mc", 64)
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        hr = z3.ZeroExt(56, load_le(entry.mem, NODE + bv64(_BNODE_HAS_ROOT), 1))
        hc = z3.ZeroExt(56, load_le(entry.mem, NODE + bv64(_BNODE_HASH_COUNT), 1))
        wlen = bv64(_BNODE_HDR_WIRE) + ((hr + hc) << 5)
        res = st.regs[0]
        return z3.Or(
            res == bv64(_MAKO_ERR_INVALID),
            res == bv64(_MAKO_ERR_BOUNDS),
            z3.And(res == wlen, z3.UGE(res, bv64(6)), z3.ULE(res, bv64(550))),
        )

    return ProofSpec(
        name="mako_trie_bnode_encode", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 5. mako_trie_bnode_decode
# ---------------------------------------------------------------------------
def _spec_bnode_decode() -> ProofSpec:
    IN = bv64(0x1000_0000)
    OUT = bv64(0x2000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        in_len = z3.BitVec("in_len", 64)
        r_in = MemRegion("wire", IN, in_len, writable=False)
        r_out = MemRegion("bnode", OUT, bv64(_BNODE_SIZE), writable=True)
        st.regs[0] = IN
        st.regs[1] = in_len
        st.regs[2] = OUT
        st.regions.extend([r_in, r_out])
        st.path_conds.append(z3.ULE(in_len, bv64(4096)))
        box.update(r_in=r_in, r_out=r_out)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_bnode_popcount16":
            pc = z3.BitVec(f"pc_{st.steps}", 64)
            st.path_conds.append(z3.ULE(pc, bv64(16)))
            st.regs[0] = pc
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "dec_dst_in_out", _in_reg(st.regs[0], st.regs[2], box["r_out"]))
            _add_ob(st, obs, "dec_src_in_wire", _in_reg(st.regs[1], st.regs[2], box["r_in"]))
            _havoc_preserve_stack(st, "dec_mc", 80)
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        ok = res == bv64(_MAKO_OK)
        sm = load_le(st.mem, OUT + bv64(_BNODE_STATE_MASK), 2)
        tm = load_le(st.mem, OUT + bv64(_BNODE_TREE_MASK), 2)
        hm = load_le(st.mem, OUT + bv64(_BNODE_HASH_MASK), 2)
        hr = load_le(st.mem, OUT + bv64(_BNODE_HAS_ROOT), 1)
        hc = load_le(st.mem, OUT + bv64(_BNODE_HASH_COUNT), 1)
        return z3.And(
            z3.Or(ok, res == bv64(_MAKO_ERR_INVALID)),
            z3.Implies(
                ok,
                z3.And(
                    (tm & ~sm) == z3.BitVecVal(0, 16),
                    (hm & ~sm) == z3.BitVecVal(0, 16),
                    z3.ULE(hr, z3.BitVecVal(1, 8)),
                    z3.ULE(hc, z3.BitVecVal(16, 8)),
                ),
            ),
        )

    return ProofSpec(
        name="mako_trie_bnode_decode", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 6. mako_trie_nib_cmp
# ---------------------------------------------------------------------------
def _spec_nib_cmp() -> ProofSpec:
    A = bv64(0x1000_0000)
    B = bv64(0x2000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        alen = z3.BitVec("alen", 64)
        blen = z3.BitVec("blen", 64)
        st.regs[0] = A
        st.regs[1] = alen
        st.regs[2] = B
        st.regs[3] = blen
        st.regions.extend(
            [MemRegion("a", A, alen, writable=False), MemRegion("b", B, blen, writable=False)]
        )
        st.path_conds.extend([z3.ULE(alen, bv64(64)), z3.ULE(blen, bv64(64))])
        box.update(alen=alen, blen=blen)

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        alen, blen = box["alen"], box["blen"]
        mlen = z3.If(z3.ULT(alen, blen), alen, blen)
        return z3.And(
            st.regs[0] == A,
            st.regs[1] == alen,
            st.regs[2] == B,
            st.regs[3] == blen,
            st.regs[4] == mlen,
            z3.ULE(st.regs[5], mlen),
        )

    def variant(entry: SymState, st: SymState) -> z3.BitVecRef:
        return st.regs[4] - st.regs[5]

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.Or(res == bv64(0), res == bv64(1), res == bv64((1 << 64) - 1))

    return ProofSpec(
        name="mako_trie_nib_cmp",
        setup=setup,
        loops=[
            LoopInvariant(
                label=".Lnc_loop", invariant=loop_inv, variant=variant, havoc_regs=(5, 6, 7)
            )
        ],
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 7. mako_trie_bcache_init
# ---------------------------------------------------------------------------
def _spec_bcache_init() -> ProofSpec:
    CACHE = bv64(0x1000_0000)

    def setup(st: SymState) -> None:
        st.regs[0] = CACHE
        st.regions.append(MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=True))

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            load_le(st.mem, CACHE + bv64(_BC_ENTRIES), 8) == entry.regs[1],
            load_le(st.mem, CACHE + bv64(_BC_CAP), 8) == entry.regs[2],
            load_le(st.mem, CACHE + bv64(_BC_LEN), 8) == bv64(0),
        )

    return ProofSpec(name="mako_trie_bcache_init", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 8. mako_trie_bcache_entry_cmp
# ---------------------------------------------------------------------------
def _spec_bcache_entry_cmp() -> ProofSpec:
    ENT = bv64(0x1000_0000)
    ADDR = bv64(0x2000_0000)
    PATH = bv64(0x3000_0000)
    r_ent = MemRegion("ent", ENT, bv64(_BC_ENT_SIZE), writable=False)
    r_addr = MemRegion("addr", ADDR, bv64(32), writable=False)
    r_path = MemRegion("path", PATH, bv64(_TRIE_MAX_NIBBLES), writable=False)

    def setup(st: SymState) -> None:
        plen = z3.BitVec("plen", 64)
        st.regs[0] = ENT
        st.regs[2] = ADDR
        st.regs[3] = PATH
        st.regs[4] = plen
        st.regions.extend([r_ent, r_addr, r_path])
        e_plen = load_le(st.mem, ENT + bv64(_BC_ENT_PLEN), 8)
        st.path_conds.extend(
            [z3.ULE(plen, bv64(_TRIE_MAX_NIBBLES)), z3.ULE(e_plen, bv64(_TRIE_MAX_NIBBLES))]
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_trie_nib_cmp", f"unexpected call {target}"
        _add_ob(st, obs, "cmp_a_in_ent", _in_reg(st.regs[0], st.regs[1], r_ent))
        _add_ob(st, obs, "cmp_b_in_arg", _in_any(st.regs[2], st.regs[3], [r_addr, r_path]))
        r = z3.BitVec(f"nc_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1), r == bv64((1 << 64) - 1)))
        st.regs[0] = r

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.Or(res == bv64(0), res == bv64(1), res == bv64((1 << 64) - 1))

    return ProofSpec(
        name="mako_trie_bcache_entry_cmp", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 9. mako_trie_bcache_lower_bound
# ---------------------------------------------------------------------------
def _spec_bcache_lower_bound() -> ProofSpec:
    CACHE = bv64(0x1000_0000)
    ENTS = bv64(0x2000_0000)
    ADDR = bv64(0x3000_0000)
    PATH = bv64(0x4000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        clen = z3.BitVec("clen", 64)
        plen = z3.BitVec("plen", 64)
        r_cache = MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=False)
        r_ents = MemRegion("ents", ENTS, bv64(_MAX_CAP * _BC_ENT_SIZE), writable=False)
        r_addr = MemRegion("addr", ADDR, bv64(32), writable=False)
        r_path = MemRegion("path", PATH, bv64(_TRIE_MAX_NIBBLES), writable=False)
        st.regs[0] = CACHE
        st.regs[2] = ADDR
        st.regs[3] = PATH
        st.regs[4] = plen
        st.regions.extend([r_cache, r_ents, r_addr, r_path])
        st.mem = store_le(st.mem, CACHE + bv64(_BC_ENTRIES), ENTS, 8)
        st.mem = store_le(st.mem, CACHE + bv64(_BC_LEN), clen, 8)
        st.path_conds.extend([z3.ULE(clen, bv64(_MAX_CAP)), z3.ULE(plen, bv64(_TRIE_MAX_NIBBLES))])
        box.update(clen=clen, plen=plen, r_ents=r_ents)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_trie_bcache_entry_cmp", f"unexpected call {target}"
        _add_ob(st, obs, "lb_ent_in_ents", _in_reg(st.regs[0], bv64(_BC_ENT_SIZE), box["r_ents"]))
        r = z3.BitVec(f"ec_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1), r == bv64((1 << 64) - 1)))
        st.regs[0] = r

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 8, 80),
            st.regs[19] == ENTS,
            st.regs[20] == entry.regs[1],
            st.regs[21] == ADDR,
            st.regs[22] == PATH,
            st.regs[23] == box["plen"],
            z3.ULE(st.regs[24], st.regs[25]),
            z3.ULE(st.regs[25], box["clen"]),
        )

    def variant(entry: SymState, st: SymState) -> z3.BitVecRef:
        return st.regs[25] - st.regs[24]

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.ULE(st.regs[0], box["clen"])

    return ProofSpec(
        name="mako_trie_bcache_lower_bound",
        setup=setup,
        call_handler=call_handler,
        loops=[
            LoopInvariant(
                label=".Lbclb_loop",
                invariant=loop_inv,
                variant=variant,
                havoc_regs=(0, 1, 2, 3, 4, 9, 19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
                havoc_sp=True,
            )
        ],
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 10. mako_trie_bcache_write_entry
# ---------------------------------------------------------------------------
def _spec_bcache_write_entry() -> ProofSpec:
    DST = bv64(0x1000_0000)
    ADDR = bv64(0x2000_0000)
    PATH = bv64(0x3000_0000)
    NODE = bv64(0x4000_0000)
    r_dst = MemRegion("dst", DST, bv64(_BC_ENT_SIZE), writable=True)
    r_addr = MemRegion("addr", ADDR, bv64(32), writable=False)
    r_path = MemRegion("path", PATH, bv64(_TRIE_MAX_NIBBLES), writable=False)
    r_node = MemRegion("node", NODE, bv64(_BNODE_SIZE), writable=False)
    box: dict = {}

    def setup(st: SymState) -> None:
        plen = z3.BitVec("plen", 64)
        st.regs[0] = DST
        st.regs[2] = ADDR
        st.regs[3] = PATH
        st.regs[4] = plen
        st.regs[5] = NODE
        st.regions.extend([r_dst, r_addr, r_path, r_node])
        st.path_conds.append(z3.ULE(plen, bv64(_TRIE_MAX_NIBBLES)))
        box.update(plen=plen)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_trie_memcpy", f"unexpected call {target}"
        _add_ob(st, obs, "we_dst_in_ent", _in_reg(st.regs[0], st.regs[2], r_dst))
        _add_ob(
            st, obs, "we_src_valid", _in_any(st.regs[1], st.regs[2], [r_addr, r_path, r_node])
        )
        _havoc_preserve_stack(st, "we_mc", 64)

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        exp_flags = z3.If(
            entry.regs[1] != bv64(0),
            bv64(_BC_ENT_FLAG_LIVE | _BC_ENT_FLAG_STORAGE),
            bv64(_BC_ENT_FLAG_LIVE),
        )
        return z3.And(
            load_le(st.mem, DST + bv64(_BC_ENT_PLEN), 8) == box["plen"],
            load_le(st.mem, DST + bv64(_BC_ENT_FLAGS), 8) == exp_flags,
        )

    return ProofSpec(
        name="mako_trie_bcache_write_entry", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 11. mako_trie_bcache_upsert
# ---------------------------------------------------------------------------
def _spec_bcache_upsert() -> ProofSpec:
    CACHE = bv64(0x1000_0000)
    ENTS = bv64(0x2000_0000)
    ADDR = bv64(0x3000_0000)
    PATH = bv64(0x4000_0000)
    NODE = bv64(0x5000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        cap = z3.BitVec("cap", 64)
        clen = z3.BitVec("clen", 64)
        plen = z3.BitVec("plen", 64)
        r_cache = MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=True)
        r_ents = MemRegion("ents", ENTS, bv64(_MAX_CAP * _BC_ENT_SIZE), writable=True)
        r_addr = MemRegion("addr", ADDR, bv64(32), writable=False)
        r_path = MemRegion("path", PATH, bv64(_TRIE_MAX_NIBBLES), writable=False)
        r_node = MemRegion("node", NODE, bv64(_BNODE_SIZE), writable=False)
        st.regs[0] = CACHE
        st.regs[2] = ADDR
        st.regs[3] = PATH
        st.regs[4] = plen
        st.regs[5] = NODE
        st.regions.extend([r_cache, r_ents, r_addr, r_path, r_node])
        st.mem = store_le(st.mem, CACHE + bv64(_BC_ENTRIES), ENTS, 8)
        st.mem = store_le(st.mem, CACHE + bv64(_BC_CAP), cap, 8)
        st.mem = store_le(st.mem, CACHE + bv64(_BC_LEN), clen, 8)
        st.path_conds.extend([z3.ULE(clen, cap), z3.ULE(cap, bv64(_MAX_CAP))])
        box.update(cap=cap, clen=clen, plen=plen, r_ents=r_ents)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_bnode_validate":
            r = z3.BitVec(f"val_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(_MAKO_OK), r == bv64(_MAKO_ERR_INVALID)))
            st.regs[0] = r
        elif target == "mako_trie_bcache_lower_bound":
            idx = z3.BitVec(f"lb_{st.steps}", 64)
            st.path_conds.append(z3.ULE(idx, box["clen"]))
            st.regs[0] = idx
        elif target == "mako_trie_bcache_entry_cmp":
            _add_ob(
                st, obs, "up_cmp_in_ents", _in_reg(st.regs[0], bv64(_BC_ENT_SIZE), box["r_ents"])
            )
            r = z3.BitVec(f"cmp_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1), r == bv64((1 << 64) - 1)))
            st.regs[0] = r
        elif target == "mako_trie_bcache_write_entry":
            _add_ob(
                st, obs, "up_we_in_ents", _in_reg(st.regs[0], bv64(_BC_ENT_SIZE), box["r_ents"])
            )
            _havoc_preserve_stack(st, "up_we", 96)
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "up_sh_dst", _in_reg(st.regs[0], st.regs[2], box["r_ents"]))
            _add_ob(st, obs, "up_sh_src", _in_reg(st.regs[1], st.regs[2], box["r_ents"]))
            _havoc_preserve_stack(st, "up_sh", 96)
        else:
            raise AssertionError(f"unexpected call {target}")

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        clen, cap = box["clen"], box["cap"]
        return z3.And(
            *_saved_frame(st, entry, 10, 96),
            st.regs[19] == CACHE,
            st.regs[20] == entry.regs[1],
            st.regs[21] == ADDR,
            st.regs[22] == PATH,
            st.regs[23] == box["plen"],
            st.regs[24] == NODE,
            st.regs[25] == ENTS,
            st.regs[27] == clen,
            z3.ULT(clen, cap),
            z3.ULE(st.regs[28], clen),
            z3.ULE(st.regs[28], st.regs[26]),
            z3.ULE(st.regs[26], clen),
        )

    def variant(entry: SymState, st: SymState) -> z3.BitVecRef:
        return st.regs[26] - st.regs[28]

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.Or(
            res == bv64(_MAKO_OK),
            res == bv64(_MAKO_ERR_INVALID),
            res == bv64(_MAKO_ERR_FULL),
        )

    return ProofSpec(
        name="mako_trie_bcache_upsert",
        setup=setup,
        call_handler=call_handler,
        loops=[
            LoopInvariant(
                label=".Lbcu_shift",
                invariant=loop_inv,
                variant=variant,
                havoc_regs=(0, 1, 2, 9, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 12. mako_trie_bcache_delete
# ---------------------------------------------------------------------------
def _spec_bcache_delete() -> ProofSpec:
    CACHE = bv64(0x1000_0000)
    ENTS = bv64(0x2000_0000)
    ADDR = bv64(0x3000_0000)
    PATH = bv64(0x4000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        clen = z3.BitVec("clen", 64)
        plen = z3.BitVec("plen", 64)
        r_cache = MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=True)
        r_ents = MemRegion("ents", ENTS, bv64(_MAX_CAP * _BC_ENT_SIZE), writable=True)
        r_addr = MemRegion("addr", ADDR, bv64(32), writable=False)
        r_path = MemRegion("path", PATH, bv64(_TRIE_MAX_NIBBLES), writable=False)
        st.regs[0] = CACHE
        st.regs[2] = ADDR
        st.regs[3] = PATH
        st.regs[4] = plen
        st.regions.extend([r_cache, r_ents, r_addr, r_path])
        st.mem = store_le(st.mem, CACHE + bv64(_BC_ENTRIES), ENTS, 8)
        st.mem = store_le(st.mem, CACHE + bv64(_BC_LEN), clen, 8)
        st.path_conds.append(z3.ULE(clen, bv64(_MAX_CAP)))
        box.update(clen=clen, r_ents=r_ents)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_bcache_lower_bound":
            idx = z3.BitVec(f"lb_{st.steps}", 64)
            st.path_conds.append(z3.ULE(idx, box["clen"]))
            st.regs[0] = idx
        elif target == "mako_trie_bcache_entry_cmp":
            _add_ob(
                st, obs, "del_cmp_in_ents", _in_reg(st.regs[0], bv64(_BC_ENT_SIZE), box["r_ents"])
            )
            r = z3.BitVec(f"cmp_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1), r == bv64((1 << 64) - 1)))
            st.regs[0] = r
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "del_sh_dst", _in_reg(st.regs[0], st.regs[2], box["r_ents"]))
            _add_ob(st, obs, "del_sh_src", _in_reg(st.regs[1], st.regs[2], box["r_ents"]))
            _havoc_preserve_stack(st, "del_sh", 80)
        else:
            raise AssertionError(f"unexpected call {target}")

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        clen = box["clen"]
        return z3.And(
            *_saved_frame(st, entry, 8, 80),
            st.regs[19] == CACHE,
            st.regs[20] == ENTS,
            z3.UGT(clen, bv64(0)),
            st.regs[21] == clen - bv64(1),
            z3.ULE(st.regs[26], st.regs[21]),
        )

    def variant(entry: SymState, st: SymState) -> z3.BitVecRef:
        return st.regs[21] - st.regs[26]

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.And(
            z3.Or(res == bv64(0), res == bv64(1), res == bv64(_MAKO_ERR_INVALID)),
            z3.Implies(
                res == bv64(1),
                load_le(st.mem, CACHE + bv64(_BC_LEN), 8) == box["clen"] - bv64(1),
            ),
        )

    return ProofSpec(
        name="mako_trie_bcache_delete",
        setup=setup,
        call_handler=call_handler,
        loops=[
            LoopInvariant(
                label=".Lbcd_shift",
                invariant=loop_inv,
                variant=variant,
                havoc_regs=(0, 1, 2, 9, 19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 13. mako_trie_bnode_mpt_child_is_tree
# ---------------------------------------------------------------------------
def _spec_mpt_child_is_tree() -> ProofSpec:
    NODES = bv64(0x1000_0000)
    CH = bv64(0x2000_0000)

    def setup(st: SymState) -> None:
        maxn = z3.BitVec("max_nodes", 64)
        st.regs[0] = NODES
        st.regs[1] = maxn
        st.regs[2] = CH
        st.regions.extend(
            [
                MemRegion("nodes", NODES, bv64(_MAX_NODES * _MPT_NODE_SIZE), writable=False),
                MemRegion("ch", CH, bv64(_MPT_NODE_SIZE), writable=False),
            ]
        )
        st.path_conds.append(z3.ULE(maxn, bv64(_MAX_NODES)))

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1))

    return ProofSpec(name="mako_trie_bnode_mpt_child_is_tree", setup=setup, postcond=post)


# ---------------------------------------------------------------------------
# 14. mako_trie_bnode_from_mpt
# ---------------------------------------------------------------------------
def _spec_bnode_from_mpt() -> ProofSpec:
    MPT = bv64(0x1000_0000)
    NODES = bv64(0x2000_0000)
    OUT = bv64(0x3000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        maxn = z3.BitVec("max_nodes", 64)
        r_mpt = MemRegion("mpt", MPT, bv64(_MPT_SIZE), writable=False)
        r_nodes = MemRegion("nodes", NODES, bv64(_MAX_NODES * _MPT_NODE_SIZE), writable=False)
        r_out = MemRegion("out", OUT, bv64(_BNODE_SIZE), writable=True)
        st.regs[0] = MPT
        st.regs[3] = OUT
        st.regions.extend([r_mpt, r_nodes, r_out])
        st.mem = store_le(st.mem, MPT + bv64(_MPT_NODES_PTR), NODES, 8)
        st.mem = store_le(st.mem, MPT + bv64(_MPT_MAX_NODES), maxn, 8)
        st.path_conds.append(z3.ULE(maxn, bv64(_MAX_NODES)))
        box.update(maxn=maxn, r_mpt=r_mpt, r_nodes=r_nodes, r_out=r_out)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_bnode_mpt_child_is_tree":
            _add_ob(
                st,
                obs,
                "tree_ch_in_nodes",
                _in_reg(st.regs[2], bv64(_MPT_NODE_SIZE), box["r_nodes"]),
            )
            r = z3.BitVec(f"ist_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_memcpy":
            _add_ob(st, obs, "bfm_dst_out", _in_reg(st.regs[0], st.regs[2], box["r_out"]))
            _add_ob(
                st,
                obs,
                "bfm_src_valid",
                _in_any(st.regs[1], st.regs[2], [box["r_nodes"], box["r_mpt"]]),
            )
            _havoc_preserve_stack(st, "bfm_mc", 96)
        else:
            raise AssertionError(f"unexpected call {target}")

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        sm = z3.Extract(15, 0, st.regs[25])
        tm = z3.Extract(31, 16, st.regs[25])
        hm = z3.Extract(47, 32, st.regs[25])
        return z3.And(
            *_saved_frame(st, entry, 10, 96),
            st.regs[19] == MPT,
            st.regs[20] == NODES,
            st.regs[21] == box["maxn"],
            _in_reg(st.regs[22], bv64(_MPT_NODE_SIZE), box["r_nodes"]),
            st.regs[23] == OUT,
            z3.Or(st.regs[24] == bv64(0), st.regs[24] == bv64(1)),
            z3.ULE(st.regs[27], bv64(16)),
            z3.ULE(st.regs[26], st.regs[27]),
            (tm & ~sm) == z3.BitVecVal(0, 16),
            (hm & ~sm) == z3.BitVecVal(0, 16),
        )

    def variant(entry: SymState, st: SymState) -> z3.BitVecRef:
        return bv64(16) - st.regs[27]

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        ok = res == bv64(_MAKO_OK)
        sm = load_le(st.mem, OUT + bv64(_BNODE_STATE_MASK), 2)
        tm = load_le(st.mem, OUT + bv64(_BNODE_TREE_MASK), 2)
        hm = load_le(st.mem, OUT + bv64(_BNODE_HASH_MASK), 2)
        hr = load_le(st.mem, OUT + bv64(_BNODE_HAS_ROOT), 1)
        hc = load_le(st.mem, OUT + bv64(_BNODE_HASH_COUNT), 1)
        return z3.And(
            z3.Or(ok, res == bv64(_MAKO_ERR_INVALID)),
            z3.Implies(
                ok,
                z3.And(
                    (tm & ~sm) == z3.BitVecVal(0, 16),
                    (hm & ~sm) == z3.BitVecVal(0, 16),
                    z3.ULE(hr, z3.BitVecVal(1, 8)),
                    z3.ULE(hc, z3.BitVecVal(16, 8)),
                ),
            ),
        )

    return ProofSpec(
        name="mako_trie_bnode_from_mpt",
        setup=setup,
        call_handler=call_handler,
        loops=[
            LoopInvariant(
                label=".Lbfm_loop",
                invariant=loop_inv,
                variant=variant,
                havoc_regs=(
                    0, 1, 2, 9, 10, 11, 12, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30
                ),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 15. mako_trie_bcache_dfs_enter
# ---------------------------------------------------------------------------
def _spec_bcache_dfs_enter() -> ProofSpec:
    MPT = bv64(0x1000_0000)
    NODES = bv64(0x2000_0000)
    PATH = bv64(0x3000_0000)
    IO_PLEN = bv64(0x4000_0000)
    OUT_BIDX = bv64(0x5000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        maxn = z3.BitVec("max_nodes", 64)
        r_mpt = MemRegion("mpt", MPT, bv64(_MPT_SIZE), writable=False)
        r_nodes = MemRegion("nodes", NODES, bv64(_MAX_NODES * _MPT_NODE_SIZE), writable=False)
        r_path = MemRegion("path", PATH, bv64(_TRIE_MAX_NIBBLES), writable=True)
        r_plen = MemRegion("plen", IO_PLEN, bv64(8), writable=True)
        r_bidx = MemRegion("bidx", OUT_BIDX, bv64(8), writable=True)
        st.regs[0] = MPT
        st.regs[2] = PATH
        st.regs[3] = IO_PLEN
        st.regs[4] = OUT_BIDX
        st.regions.extend([r_mpt, r_nodes, r_path, r_plen, r_bidx])
        st.mem = store_le(st.mem, MPT + bv64(_MPT_NODES_PTR), NODES, 8)
        st.mem = store_le(st.mem, MPT + bv64(_MPT_MAX_NODES), maxn, 8)
        st.path_conds.append(z3.ULE(maxn, bv64(_MAX_NODES)))
        box.update(maxn=maxn, r_nodes=r_nodes, r_path=r_path)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_trie_memcpy", f"unexpected call {target}"
        _add_ob(st, obs, "enter_dst_path", _in_reg(st.regs[0], st.regs[2], box["r_path"]))
        _add_ob(st, obs, "enter_src_nodes", _in_reg(st.regs[1], st.regs[2], box["r_nodes"]))
        _havoc_preserve_stack(st, "de_mc", 48)

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.And(
            z3.Or(res == bv64(0), res == bv64(1)),
            z3.Implies(res == bv64(1), z3.ULT(load_le(st.mem, OUT_BIDX, 8), box["maxn"])),
        )

    return ProofSpec(
        name="mako_trie_bcache_dfs_enter", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 16. mako_trie_bcache_emit_branch
# ---------------------------------------------------------------------------
def _spec_bcache_emit_branch() -> ProofSpec:
    CACHE = bv64(0x1000_0000)
    MPT = bv64(0x2000_0000)
    ADDR = bv64(0x3000_0000)
    PATH = bv64(0x4000_0000)

    def setup(st: SymState) -> None:
        st.regs[0] = CACHE
        st.regs[1] = MPT
        st.regs[5] = ADDR
        st.regs[6] = PATH
        st.regions.extend(
            [
                MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=True),
                MemRegion("mpt", MPT, bv64(_MPT_SIZE), writable=False),
                MemRegion("addr", ADDR, bv64(32), writable=False),
                MemRegion("path", PATH, bv64(_TRIE_MAX_NIBBLES), writable=False),
            ]
        )

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        stk = MemRegion("stk", st.sp, bv64(640), writable=True)
        if target == "mako_trie_bnode_from_mpt":
            _add_ob(st, obs, "emit_out_on_stk", _in_reg(st.regs[3], bv64(_BNODE_SIZE), stk))
            r = z3.BitVec(f"bfm_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(_MAKO_OK), r == bv64(_MAKO_ERR_INVALID)))
            st.regs[0] = r
        elif target == "mako_trie_bcache_upsert":
            _add_ob(st, obs, "emit_node_on_stk", _in_reg(st.regs[5], bv64(_BNODE_SIZE), stk))
            r = z3.BitVec(f"ups_{st.steps}", 64)
            st.path_conds.append(
                z3.Or(
                    r == bv64(_MAKO_OK),
                    r == bv64(_MAKO_ERR_INVALID),
                    r == bv64(_MAKO_ERR_FULL),
                )
            )
            st.regs[0] = r
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.Or(
            res == bv64(_MAKO_OK),
            res == bv64(_MAKO_ERR_INVALID),
            res == bv64(_MAKO_ERR_FULL),
        )

    return ProofSpec(
        name="mako_trie_bcache_emit_branch",
        stack_limit=768,
        setup=setup,
        call_handler=call_handler,
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 17. mako_trie_bcache_dfs_init_root
# ---------------------------------------------------------------------------
def _spec_bcache_dfs_init_root() -> ProofSpec:
    CACHE = bv64(0x1000_0000)
    MPT = bv64(0x2000_0000)
    ADDR = bv64(0x3000_0000)
    PATH = bv64(0x4000_0000)
    FRAME0 = bv64(0x5000_0000)

    def setup(st: SymState) -> None:
        maxn = z3.BitVec("max_nodes", 64)
        st.regs[0] = CACHE
        st.regs[1] = MPT
        st.regs[3] = ADDR
        st.regs[4] = PATH
        st.regs[5] = FRAME0
        st.regions.extend(
            [
                MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=True),
                MemRegion("mpt", MPT, bv64(_MPT_SIZE), writable=True),
                MemRegion("addr", ADDR, bv64(32), writable=False),
                MemRegion("path", PATH, bv64(_TRIE_MAX_NIBBLES), writable=True),
                MemRegion("frame0", FRAME0, bv64(16), writable=True),
            ]
        )
        st.mem = store_le(st.mem, MPT + bv64(_MPT_MAX_NODES), maxn, 8)
        st.path_conds.append(z3.ULE(maxn, bv64(_MAX_NODES)))

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_mpt_root":
            stk = MemRegion("stk", st.sp, bv64(112), writable=True)
            _add_ob(st, obs, "root_buf_stk", _in_reg(st.regs[1], bv64(32), stk))
            r = z3.BitVec(f"mr_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(_MAKO_OK), r < bv64(0)))
            st.regs[0] = r
        elif target == "mako_trie_bcache_dfs_enter":
            r = z3.BitVec(f"de_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_bcache_emit_branch":
            r = z3.BitVec(f"eb_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(_MAKO_OK), r < bv64(0)))
            st.regs[0] = r
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.Or(res == bv64(0), res == bv64(1), res < bv64(0))

    return ProofSpec(
        name="mako_trie_bcache_dfs_init_root",
        setup=setup,
        call_handler=call_handler,
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 18. mako_trie_bcache_extract_mpt
# ---------------------------------------------------------------------------
def _spec_bcache_extract_mpt() -> ProofSpec:
    CACHE = bv64(0x1000_0000)
    MPT = bv64(0x2000_0000)
    NODES = bv64(0x3000_0000)
    ADDR = bv64(0x4000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        maxn = z3.BitVec("max_nodes", 64)
        st.regs[0] = CACHE
        st.regs[1] = MPT
        st.regs[3] = ADDR
        st.regions.extend(
            [
                MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=True),
                MemRegion("mpt", MPT, bv64(_MPT_SIZE), writable=True),
                MemRegion("nodes", NODES, bv64(_MAX_NODES * _MPT_NODE_SIZE), writable=False),
                MemRegion("addr", ADDR, bv64(32), writable=False),
            ]
        )
        st.mem = store_le(st.mem, MPT + bv64(_MPT_NODES_PTR), NODES, 8)
        st.mem = store_le(st.mem, MPT + bv64(_MPT_MAX_NODES), maxn, 8)
        st.path_conds.append(z3.ULE(maxn, bv64(_MAX_NODES)))
        box.update(maxn=maxn)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        stk = MemRegion("stk", st.sp, bv64(1216), writable=True)
        if target == "mako_trie_bcache_dfs_init_root":
            _add_ob(st, obs, "ir_path_stk", _in_reg(st.regs[4], bv64(_TRIE_MAX_NIBBLES), stk))
            _add_ob(st, obs, "ir_frame0_stk", _in_reg(st.regs[5], bv64(16), stk))
            r = z3.BitVec(f"ir_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1), r < bv64(0)))
            st.regs[0] = r
        elif target == "mako_trie_bcache_dfs_enter":
            _add_ob(st, obs, "ex_path_stk", _in_reg(st.regs[2], bv64(_TRIE_MAX_NIBBLES), stk))
            _add_ob(st, obs, "ex_plen_stk", _in_reg(st.regs[3], bv64(8), stk))
            _add_ob(st, obs, "ex_bidx_stk", _in_reg(st.regs[4], bv64(8), stk))
            r = z3.BitVec(f"de_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        elif target == "mako_trie_bcache_emit_branch":
            _add_ob(st, obs, "eb_path_stk", _in_reg(st.regs[6], bv64(_TRIE_MAX_NIBBLES), stk))
            r = z3.BitVec(f"eb_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(_MAKO_OK), r < bv64(0)))
            st.regs[0] = r
        else:
            raise AssertionError(f"unexpected call {target}")

    def loop_inv(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.And(
            *_saved_frame(st, entry, 10, 1216),
            st.regs[19] == CACHE,
            st.regs[20] == MPT,
            st.regs[21] == entry.regs[2],
            st.regs[22] == ADDR,
            st.regs[23] == NODES,
            st.regs[24] == box["maxn"],
            z3.ULE(st.regs[25], bv64(_TRIE_MAX_DEPTH)),
            z3.ULE(st.regs[26], bv64(17 * _MAX_NODES + 66)),
            z3.ULE(st.regs[27], bv64(17 * _MAX_NODES + 65)),
            z3.ULE(st.regs[26] + st.regs[27], bv64(17 * _MAX_NODES + 66)),
        )

    def variant(entry: SymState, st: SymState) -> z3.BitVecRef:
        return st.regs[27]

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.Or(res < bv64(0), z3.ULE(res, bv64(17 * _MAX_NODES + 66)))

    return ProofSpec(
        name="mako_trie_bcache_extract_mpt",
        stack_limit=1408,
        setup=setup,
        call_handler=call_handler,
        loops=[
            LoopInvariant(
                label=".Lbex_loop",
                invariant=loop_inv,
                variant=variant,
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15,
                    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
                ),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=post,
    )


# ---------------------------------------------------------------------------
# 19. mako_trie_cursor_init
# ---------------------------------------------------------------------------
def _spec_cursor_init() -> ProofSpec:
    CUR = bv64(0x1000_0000)
    CACHE = bv64(0x2000_0000)
    ADDR = bv64(0x3000_0000)
    r_cur = MemRegion("cur", CUR, bv64(_TCUR_SIZE), writable=True)
    r_cache = MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=False)
    r_addr = MemRegion("addr", ADDR, bv64(32), writable=False)

    def setup(st: SymState) -> None:
        st.regs[0] = CUR
        st.regs[1] = CACHE
        st.regs[3] = ADDR
        st.regions.extend([r_cur, r_cache, r_addr])

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_memcpy":
            _add_ob(st, obs, "ci_dst_cur", _in_reg(st.regs[0], st.regs[2], r_cur))
            _add_ob(st, obs, "ci_src_addr", _in_reg(st.regs[1], st.regs[2], r_addr))
            _havoc_preserve_stack(st, "ci_mc", 48)
        elif target == "mako_trie_bcache_lower_bound":
            pos = z3.BitVec(f"pos_{st.steps}", 64)
            st.path_conds.append(z3.ULE(pos, bv64(_MAX_CAP)))
            st.regs[0] = pos
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        exp_stor = z3.If(entry.regs[2] != bv64(0), bv64(1), bv64(0))
        return z3.And(
            load_le(st.mem, CUR + bv64(_TCUR_CACHE), 8) == CACHE,
            load_le(st.mem, CUR + bv64(_TCUR_IS_STORAGE), 8) == exp_stor,
        )

    return ProofSpec(
        name="mako_trie_cursor_init", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 20. mako_trie_cursor_in_scope
# ---------------------------------------------------------------------------
def _spec_cursor_in_scope() -> ProofSpec:
    CUR = bv64(0x1000_0000)
    ENT = bv64(0x2000_0000)
    r_cur = MemRegion("cur", CUR, bv64(_TCUR_SIZE), writable=False)
    r_ent = MemRegion("ent", ENT, bv64(_BC_ENT_SIZE), writable=False)

    def setup(st: SymState) -> None:
        st.regs[0] = CUR
        st.regs[1] = ENT
        st.regions.extend([r_cur, r_ent])

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_trie_eq32", f"unexpected call {target}"
        _add_ob(st, obs, "eq_a_cur", _in_reg(st.regs[0], bv64(32), r_cur))
        _add_ob(st, obs, "eq_b_ent", _in_reg(st.regs[1], bv64(32), r_ent))
        r = z3.BitVec(f"eq_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        return z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1))

    return ProofSpec(
        name="mako_trie_cursor_in_scope", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 21. mako_trie_cursor_seek_exact
# ---------------------------------------------------------------------------
def _spec_cursor_seek_exact() -> ProofSpec:
    CUR = bv64(0x1000_0000)
    CACHE = bv64(0x2000_0000)
    ENTS = bv64(0x3000_0000)
    PATH = bv64(0x4000_0000)
    OUT = bv64(0x5000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        clen = z3.BitVec("clen", 64)
        plen = z3.BitVec("plen", 64)
        r_ents = MemRegion("ents", ENTS, bv64(_MAX_CAP * _BC_ENT_SIZE), writable=False)
        st.regs[0] = CUR
        st.regs[1] = PATH
        st.regs[2] = plen
        st.regs[3] = OUT
        st.regions.extend(
            [
                MemRegion("cur", CUR, bv64(_TCUR_SIZE), writable=True),
                MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=False),
                r_ents,
                MemRegion("path", PATH, bv64(_TRIE_MAX_NIBBLES), writable=False),
                MemRegion("out", OUT, bv64(8), writable=True),
            ]
        )
        st.mem = store_le(st.mem, CUR + bv64(_TCUR_CACHE), CACHE, 8)
        st.mem = store_le(st.mem, CACHE + bv64(_BC_ENTRIES), ENTS, 8)
        st.mem = store_le(st.mem, CACHE + bv64(_BC_LEN), clen, 8)
        st.path_conds.append(z3.ULE(clen, bv64(_MAX_CAP)))
        box.update(clen=clen, r_ents=r_ents)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_bcache_lower_bound":
            idx = z3.BitVec(f"lb_{st.steps}", 64)
            st.path_conds.append(z3.ULE(idx, box["clen"]))
            st.regs[0] = idx
        elif target == "mako_trie_bcache_entry_cmp":
            _add_ob(
                st, obs, "se_ent_in_ents", _in_reg(st.regs[0], bv64(_BC_ENT_SIZE), box["r_ents"])
            )
            r = z3.BitVec(f"cmp_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1), r == bv64((1 << 64) - 1)))
            st.regs[0] = r
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.And(
            z3.Or(res == bv64(0), res == bv64(1), res == bv64(_MAKO_ERR_INVALID)),
            z3.Implies(
                z3.Or(res == bv64(0), res == bv64(1)),
                z3.ULE(load_le(st.mem, CUR + bv64(_TCUR_POS), 8), box["clen"]),
            ),
        )

    return ProofSpec(
        name="mako_trie_cursor_seek_exact", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 22. mako_trie_cursor_seek
# ---------------------------------------------------------------------------
def _spec_cursor_seek() -> ProofSpec:
    CUR = bv64(0x1000_0000)
    CACHE = bv64(0x2000_0000)
    ENTS = bv64(0x3000_0000)
    PATH = bv64(0x4000_0000)
    OUT = bv64(0x5000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        clen = z3.BitVec("clen", 64)
        plen = z3.BitVec("plen", 64)
        r_ents = MemRegion("ents", ENTS, bv64(_MAX_CAP * _BC_ENT_SIZE), writable=False)
        st.regs[0] = CUR
        st.regs[1] = PATH
        st.regs[2] = plen
        st.regs[3] = OUT
        st.regions.extend(
            [
                MemRegion("cur", CUR, bv64(_TCUR_SIZE), writable=True),
                MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=False),
                r_ents,
                MemRegion("path", PATH, bv64(_TRIE_MAX_NIBBLES), writable=False),
                MemRegion("out", OUT, bv64(8), writable=True),
            ]
        )
        st.mem = store_le(st.mem, CUR + bv64(_TCUR_CACHE), CACHE, 8)
        st.mem = store_le(st.mem, CACHE + bv64(_BC_ENTRIES), ENTS, 8)
        st.mem = store_le(st.mem, CACHE + bv64(_BC_LEN), clen, 8)
        st.path_conds.append(z3.ULE(clen, bv64(_MAX_CAP)))
        box.update(clen=clen, r_ents=r_ents)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_trie_bcache_lower_bound":
            idx = z3.BitVec(f"lb_{st.steps}", 64)
            st.path_conds.append(z3.ULE(idx, box["clen"]))
            st.regs[0] = idx
        elif target == "mako_trie_cursor_in_scope":
            _add_ob(
                st, obs, "sk_ent_in_ents", _in_reg(st.regs[1], bv64(_BC_ENT_SIZE), box["r_ents"])
            )
            r = z3.BitVec(f"sc_{st.steps}", 64)
            st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
            st.regs[0] = r
        else:
            raise AssertionError(f"unexpected call {target}")

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.And(
            z3.Or(res == bv64(0), res == bv64(1), res == bv64(_MAKO_ERR_INVALID)),
            z3.Implies(
                z3.Or(res == bv64(0), res == bv64(1)),
                z3.ULE(load_le(st.mem, CUR + bv64(_TCUR_POS), 8), box["clen"]),
            ),
        )

    return ProofSpec(
        name="mako_trie_cursor_seek", setup=setup, call_handler=call_handler, postcond=post
    )


# ---------------------------------------------------------------------------
# 23. mako_trie_cursor_next
# ---------------------------------------------------------------------------
def _spec_cursor_next() -> ProofSpec:
    CUR = bv64(0x1000_0000)
    CACHE = bv64(0x2000_0000)
    ENTS = bv64(0x3000_0000)
    OUT = bv64(0x4000_0000)
    box: dict = {}

    def setup(st: SymState) -> None:
        clen = z3.BitVec("clen", 64)
        pos = z3.BitVec("pos", 64)
        r_ents = MemRegion("ents", ENTS, bv64(_MAX_CAP * _BC_ENT_SIZE), writable=False)
        st.regs[0] = CUR
        st.regs[1] = OUT
        st.regions.extend(
            [
                MemRegion("cur", CUR, bv64(_TCUR_SIZE), writable=True),
                MemRegion("cache", CACHE, bv64(_BC_SIZE), writable=False),
                r_ents,
                MemRegion("out", OUT, bv64(8), writable=True),
            ]
        )
        st.mem = store_le(st.mem, CUR + bv64(_TCUR_CACHE), CACHE, 8)
        st.mem = store_le(st.mem, CUR + bv64(_TCUR_POS), pos, 8)
        st.mem = store_le(st.mem, CACHE + bv64(_BC_ENTRIES), ENTS, 8)
        st.mem = store_le(st.mem, CACHE + bv64(_BC_LEN), clen, 8)
        st.path_conds.append(z3.ULE(clen, bv64(_MAX_CAP)))
        box.update(pos=pos, r_ents=r_ents)

    def call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
        assert target == "mako_trie_cursor_in_scope", f"unexpected call {target}"
        _add_ob(st, obs, "nx_ent_in_ents", _in_reg(st.regs[1], bv64(_BC_ENT_SIZE), box["r_ents"]))
        r = z3.BitVec(f"sc_{st.steps}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r

    def post(entry: SymState, st: SymState) -> z3.BoolRef:
        res = st.regs[0]
        return z3.And(
            z3.Or(res == bv64(0), res == bv64(1)),
            z3.Implies(
                res == bv64(1),
                load_le(st.mem, CUR + bv64(_TCUR_POS), 8) == box["pos"] + bv64(1),
            ),
        )

    return ProofSpec(
        name="mako_trie_cursor_next", setup=setup, call_handler=call_handler, postcond=post
    )


for _spec in [
    _spec_popcount16(),
    _spec_bnode_validate(),
    _spec_bnode_child_hash(),
    _spec_bnode_encode(),
    _spec_bnode_decode(),
    _spec_nib_cmp(),
    _spec_bcache_init(),
    _spec_bcache_entry_cmp(),
    _spec_bcache_lower_bound(),
    _spec_bcache_write_entry(),
    _spec_bcache_upsert(),
    _spec_bcache_delete(),
    _spec_mpt_child_is_tree(),
    _spec_bnode_from_mpt(),
    _spec_bcache_dfs_enter(),
    _spec_bcache_emit_branch(),
    _spec_bcache_dfs_init_root(),
    _spec_bcache_extract_mpt(),
    _spec_cursor_init(),
    _spec_cursor_in_scope(),
    _spec_cursor_seek_exact(),
    _spec_cursor_seek(),
    _spec_cursor_next(),
]:
    register_spec(_spec)
