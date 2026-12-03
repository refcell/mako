"""100% formal machine-code proofs for OP Stack ChannelBuilder & frame-size bounds."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

CH_SIZE = 144
CH_OVERHEAD = 23
CH_MAX_LEN = 1_000_000
CH_MAX_FRAMES = 65535


def _disjoint(
    p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _check_region_contained(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
    region_name: str = "",
) -> None:
    allowed = []
    for reg in st.regions:
        if region_name and reg.name != region_name:
            continue
        if (not writable) or reg.writable:
            allowed.append(z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            ))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc_heap_keep_frame(st: SymState, frame_size: int) -> None:
    stack_writes = []
    covered = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            stack_writes.append((wa, wv, wl))
            if wl == 8:
                covered.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in covered:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"cmem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(stack_writes),
        st.mem.bv_conds,
    )


# ---------------------------------------------------------------------------
# 1. Pure Leaf Specs: deadline, is_timed_out, frame_data_cap, rlp_hdr_len, write_rlp_hdr
# ---------------------------------------------------------------------------
def _post_deadline(e: SymState, r: SymState) -> z3.BoolRef:
    opened, dur, margin = e.regs[0], e.regs[1], e.regs[2]
    eff = z3.If(z3.UGE(dur, margin), dur - margin, bv64(0))
    sum65 = z3.ZeroExt(1, opened) + z3.ZeroExt(1, eff)
    sat = z3.If(
        z3.Extract(64, 64, sum65) == z3.BitVecVal(1, 1),
        bv64(-1),
        z3.Extract(63, 0, sum65),
    )
    return z3.And(r.regs[0] == sat, r.mem.eq_mem(e.mem))


def _post_is_timed_out(e: SymState, r: SymState) -> z3.BoolRef:
    head, dl, dur = e.regs[0], e.regs[1], e.regs[2]
    exp = z3.If(z3.And(dur != bv64(0), z3.UGE(head, dl)), bv64(1), bv64(0))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _post_frame_data_cap(e: SymState, r: SymState) -> z3.BoolRef:
    tf = e.regs[0]
    ok = z3.And(z3.UGE(tf, bv64(CH_OVERHEAD + 1)), z3.ULE(tf, bv64(CH_MAX_LEN)))
    return z3.And(
        z3.Implies(ok, z3.And(
            r.regs[0] == tf - bv64(CH_OVERHEAD),
            z3.UGE(r.regs[0], bv64(1)),
            z3.ULE(r.regs[0] + bv64(CH_OVERHEAD), bv64(CH_MAX_LEN)),
        )),
        z3.Implies(z3.Not(ok), r.regs[0] == bv64(-1)),
        r.mem.eq_mem(e.mem),
    )


def _rlp_hdr_len_spec(plen: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(
        z3.ULE(plen, bv64(55)),
        bv64(1),
        z3.If(
            z3.ULE(plen, bv64(255)),
            bv64(2),
            z3.If(
                z3.ULE(plen, bv64(65535)),
                bv64(3),
                z3.If(z3.ULE(plen, bv64(0xFFFFFF)), bv64(4), bv64(5)),
            ),
        ),
    )


def _post_rlp_hdr_len(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(r.regs[0] == _rlp_hdr_len_spec(e.regs[0]), r.mem.eq_mem(e.mem))


def _setup_write_rlp_hdr(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(5), writable=True))


def _pre_write_rlp_hdr(st: SymState) -> z3.BoolRef:
    return z3.And(z3.UGE(st.regs[1], bv64(2)), z3.ULE(st.regs[1], bv64(0xFFFFFFFF)))


def _post_write_rlp_hdr(e: SymState, r: SymState) -> z3.BoolRef:
    dst, plen = e.regs[0], e.regs[1]
    b0 = load_le(r.mem, dst + bv64(0), 1)
    b1 = load_le(r.mem, dst + bv64(1), 1)
    b2 = load_le(r.mem, dst + bv64(2), 1)
    b3 = load_le(r.mem, dst + bv64(3), 1)
    b4 = load_le(r.mem, dst + bv64(4), 1)
    return z3.And(
        r.regs[0] == _rlp_hdr_len_spec(plen),
        z3.Implies(z3.ULE(plen, bv64(55)), b0 == z3.Extract(7, 0, plen + bv64(0x80))),
        z3.Implies(
            z3.And(z3.UGT(plen, bv64(55)), z3.ULE(plen, bv64(255))),
            z3.And(b0 == z3.BitVecVal(0xB8, 8), b1 == z3.Extract(7, 0, plen)),
        ),
        z3.Implies(
            z3.And(z3.UGT(plen, bv64(255)), z3.ULE(plen, bv64(65535))),
            z3.And(
                b0 == z3.BitVecVal(0xB9, 8),
                b1 == z3.Extract(15, 8, plen),
                b2 == z3.Extract(7, 0, plen),
            ),
        ),
        z3.Implies(
            z3.And(z3.UGT(plen, bv64(65535)), z3.ULE(plen, bv64(0xFFFFFF))),
            z3.And(
                b0 == z3.BitVecVal(0xBA, 8),
                b1 == z3.Extract(23, 16, plen),
                b2 == z3.Extract(15, 8, plen),
                b3 == z3.Extract(7, 0, plen),
            ),
        ),
        z3.Implies(
            z3.UGT(plen, bv64(0xFFFFFF)),
            z3.And(
                b0 == z3.BitVecVal(0xBB, 8),
                b1 == z3.Extract(31, 24, plen),
                b2 == z3.Extract(23, 16, plen),
                b3 == z3.Extract(15, 8, plen),
                b4 == z3.Extract(7, 0, plen),
            ),
        ),
    )


# ---------------------------------------------------------------------------
# 2. Raw OP Stack Frame Encoder & Field Helpers
# ---------------------------------------------------------------------------
def _setup_encode_frame_raw(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[4] + bv64(CH_OVERHEAD), writable=True),
        MemRegion("id16", st.regs[1], bv64(16), writable=False),
        MemRegion("data", st.regs[3], st.regs[4], writable=False),
    ])


def _pre_encode_frame_raw(st: SymState) -> z3.BoolRef:
    dlen = st.regs[4]
    wlen = dlen + bv64(CH_OVERHEAD)
    return z3.And(
        z3.ULE(dlen, bv64(CH_MAX_LEN - CH_OVERHEAD)),
        _disjoint(st.regs[0], wlen, st.regs[1], bv64(16)),
        _disjoint(st.regs[0], wlen, st.regs[3], dlen),
    )


def _inv_encode_frame_raw(e: SymState, st: SymState) -> z3.BoolRef:
    dst, id16, fnum, dlen = e.regs[0], e.regs[1], e.regs[2], e.regs[4]
    return z3.And(
        st.regs[0] == dst,
        st.regs[1] == id16,
        st.regs[2] == fnum,
        st.regs[3] == e.regs[3],
        st.regs[4] == dlen,
        st.regs[5] == e.regs[5],
        st.regs[9] == dst + bv64(22),
        z3.ULE(st.regs[10], dlen),
        load_le(st.mem, dst + bv64(0), 8) == load_le(e.mem, id16 + bv64(0), 8),
        load_le(st.mem, dst + bv64(8), 8) == load_le(e.mem, id16 + bv64(8), 8),
        load_le(st.mem, dst + bv64(16), 1) == z3.Extract(15, 8, fnum),
        load_le(st.mem, dst + bv64(17), 1) == z3.Extract(7, 0, fnum),
        load_le(st.mem, dst + bv64(18), 1) == z3.Extract(31, 24, dlen),
        load_le(st.mem, dst + bv64(19), 1) == z3.Extract(23, 16, dlen),
        load_le(st.mem, dst + bv64(20), 1) == z3.Extract(15, 8, dlen),
        load_le(st.mem, dst + bv64(21), 1) == z3.Extract(7, 0, dlen),
    )


def _var_encode_frame_raw(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[4] - st.regs[10]


def _post_encode_frame_raw(e: SymState, r: SymState) -> z3.BoolRef:
    dst, id16, fnum, dlen, is_last = e.regs[0], e.regs[1], e.regs[2], e.regs[4], e.regs[5]
    return z3.And(
        r.regs[0] == dlen + bv64(CH_OVERHEAD),
        z3.UGE(r.regs[0], bv64(CH_OVERHEAD)),
        z3.ULE(r.regs[0], bv64(CH_MAX_LEN)),
        load_le(r.mem, dst + bv64(0), 8) == load_le(e.mem, id16 + bv64(0), 8),
        load_le(r.mem, dst + bv64(8), 8) == load_le(e.mem, id16 + bv64(8), 8),
        load_le(r.mem, dst + bv64(16), 1) == z3.Extract(15, 8, fnum),
        load_le(r.mem, dst + bv64(17), 1) == z3.Extract(7, 0, fnum),
        load_le(r.mem, dst + bv64(18), 1) == z3.Extract(31, 24, dlen),
        load_le(r.mem, dst + bv64(19), 1) == z3.Extract(23, 16, dlen),
        load_le(r.mem, dst + bv64(20), 1) == z3.Extract(15, 8, dlen),
        load_le(r.mem, dst + bv64(21), 1) == z3.Extract(7, 0, dlen),
        load_le(r.mem, dst + bv64(22) + dlen, 1) == z3.Extract(7, 0, is_last & bv64(1)),
    )


def _setup_u64_rd(st: SymState) -> None:
    st.regions.append(MemRegion("p", st.regs[0] + st.regs[1], bv64(8), writable=False))


def _post_u64_rd(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(r.regs[0] == load_le(e.mem, e.regs[0] + e.regs[1], 8), r.mem.eq_mem(e.mem))


def _setup_u64_wr(st: SymState) -> None:
    st.regions.append(MemRegion("p", st.regs[0] + st.regs[1], bv64(8), writable=True))


def _post_u64_wr(e: SymState, r: SymState) -> z3.BoolRef:
    return load_le(r.mem, e.regs[0] + e.regs[1], 8) == e.regs[2]


# ---------------------------------------------------------------------------
# 3. ChannelBuilder Lifecycle: init, set_timing, add_batch, close, next_frame, v0_tx
# ---------------------------------------------------------------------------
def _setup_ch_init(st: SymState) -> None:
    st.regions.extend([
        MemRegion("cb", st.regs[0], bv64(CH_SIZE), writable=True),
        MemRegion("id16", st.regs[1], bv64(16), writable=False),
    ])


def _pre_ch_init(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], bv64(CH_SIZE), st.regs[1], bv64(16))


def _post_ch_init(e: SymState, r: SymState) -> z3.BoolRef:
    cb, tf = e.regs[0], e.regs[6]
    ok = z3.And(z3.UGE(tf, bv64(CH_OVERHEAD + 1)), z3.ULE(tf, bv64(CH_MAX_LEN)))
    return z3.And(
        z3.Implies(z3.Not(ok), r.regs[0] == bv64(-1)),
        z3.Implies(ok, z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, cb + bv64(32), 8) == bv64(0),
            load_le(r.mem, cb + bv64(56), 8) == bv64(0),
            load_le(r.mem, cb + bv64(64), 8) == bv64(0),
            load_le(r.mem, cb + bv64(72), 8) == tf,
            load_le(r.mem, cb + bv64(104), 8) == bv64(0),
            load_le(r.mem, cb + bv64(112), 8) == bv64(0),
        )),
    )


def _setup_ch_timing(st: SymState) -> None:
    st.regions.append(MemRegion("cb", st.regs[0], bv64(CH_SIZE), writable=True))


def _ch_timing_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_channel_deadline":
        raise AssertionError(f"unexpected call {target}")
    opened, dur, margin = st.regs[0], st.regs[1], st.regs[2]
    clobber_caller_saved(st, f"dl_{st.steps}")
    eff = z3.If(z3.UGE(dur, margin), dur - margin, bv64(0))
    sum65 = z3.ZeroExt(1, opened) + z3.ZeroExt(1, eff)
    st.regs[0] = z3.If(
        z3.Extract(64, 64, sum65) == z3.BitVecVal(1, 1),
        bv64(-1),
        z3.Extract(63, 0, sum65),
    )


def _post_ch_timing(e: SymState, r: SymState) -> z3.BoolRef:
    cb = e.regs[0]
    return z3.And(
        load_le(r.mem, cb + bv64(88), 8) == e.regs[1],
        load_le(r.mem, cb + bv64(96), 8) == r.regs[0],
    )


_CB_RAW_BUF = z3.BitVec("cb_raw_buf", 64)
_CB_RAW_CAP = z3.BitVec("cb_raw_cap", 64)
_CB_RAW_LEN = z3.BitVec("cb_raw_len", 64)
_CB_COMP_BUF = z3.BitVec("cb_comp_buf", 64)
_CB_COMP_CAP = z3.BitVec("cb_comp_cap", 64)
_CB_COMP_LEN = z3.BitVec("cb_comp_len", 64)
_CB_COMP_POS = z3.BitVec("cb_comp_pos", 64)
_CB_TARGET_F = z3.BitVec("cb_target_frame", 64)
_CB_MAX_RLP = z3.BitVec("cb_max_rlp", 64)
_CB_FLAGS = z3.BitVec("cb_flags", 64)
_CB_FNUM = z3.BitVec("cb_fnum", 64)
_CB_BLOCKS = z3.BitVec("cb_blocks", 64)


def _cb_field_lookup(off: z3.BitVecRef) -> z3.BitVecRef:
    mapping = {
        16: _CB_RAW_BUF, 24: _CB_RAW_CAP, 32: _CB_RAW_LEN,
        40: _CB_COMP_BUF, 48: _CB_COMP_CAP, 56: _CB_COMP_LEN,
        64: _CB_COMP_POS, 72: _CB_TARGET_F, 80: _CB_MAX_RLP,
        104: _CB_BLOCKS, 112: _CB_FNUM, 120: _CB_FLAGS,
    }
    res = bv64(0)
    for k, v in mapping.items():
        res = z3.If(off == bv64(k), v, res)
    return res


def _setup_add_batch(st: SymState) -> None:
    st.regions.extend([
        MemRegion("cb", st.regs[0], bv64(CH_SIZE), writable=True),
        MemRegion("raw", _CB_RAW_BUF, _CB_RAW_CAP, writable=True),
        MemRegion("batch", st.regs[2], st.regs[3], writable=False),
    ])


def _pre_add_batch(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], bv64(CH_SIZE), _CB_RAW_BUF, _CB_RAW_CAP),
        _disjoint(st.regs[0], bv64(CH_SIZE), st.regs[2], st.regs[3]),
        _disjoint(_CB_RAW_BUF, _CB_RAW_CAP, st.regs[2], st.regs[3]),
        z3.ULE(_CB_RAW_CAP, bv64(1 << 30)),
        z3.ULE(_CB_RAW_LEN, _CB_RAW_CAP),
        z3.ULE(_CB_MAX_RLP, bv64(1 << 30)),
        z3.ULE(_CB_RAW_LEN, _CB_MAX_RLP),
        z3.ULE(st.regs[3], bv64(1 << 30)),
    )


_RLP_HLEN_UF = z3.Function("rlp_hdr_len_uf", BV64, BV64)


def _ch_add_batch(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_channel_load_u64":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(8), False, obligations, f"ab_ld_0x{st.pc:x}", "cb"
        )
        off = st.regs[1]
        clobber_caller_saved(st, f"abld_{st.steps}")
        st.regs[0] = _cb_field_lookup(off)
    elif target == "mako_channel_store_u64":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(8), True, obligations, f"ab_st_0x{st.pc:x}", "cb"
        )
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"abst_{st.steps}")
    elif target == "mako_channel_rlp_hdr_len":
        plen = st.regs[0]
        clobber_caller_saved(st, f"abhl_{st.steps}")
        hl = _RLP_HLEN_UF(plen)
        st.path_conds.append(z3.And(z3.UGE(hl, bv64(1)), z3.ULE(hl, bv64(5))))
        st.regs[0] = hl
    elif target == "mako_channel_write_rlp_hdr":
        dst_p, plen = st.regs[0], st.regs[1]
        hl = _RLP_HLEN_UF(plen)
        _check_region_contained(st, dst_p, hl, True, obligations, f"ab_wh_0x{st.pc:x}", "raw")
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"abwh_{st.steps}")
        st.regs[0] = hl
    elif target == "mako_batcher_store_u8":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(1), True, obligations, f"ab_s8_0x{st.pc:x}", "raw"
        )
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"abs8_{st.steps}")
    elif target == "mako_batcher_memcpy":
        _check_region_contained(
            st, st.regs[0], st.regs[2], True, obligations, f"ab_d_0x{st.pc:x}", "raw"
        )
        _check_region_contained(
            st, st.regs[1], st.regs[2], False, obligations, f"ab_s_0x{st.pc:x}", "batch"
        )
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"abcp_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_add_batch(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.UGT(r.regs[0], _CB_RAW_LEN),
            z3.ULE(r.regs[0], _CB_RAW_CAP),
            z3.ULE(r.regs[0], _CB_MAX_RLP),
        ),
    )


def _setup_ch_close(st: SymState) -> None:
    st.regions.extend([
        MemRegion("cb", st.regs[0], bv64(CH_SIZE), writable=True),
        MemRegion("raw", _CB_RAW_BUF, _CB_RAW_CAP, writable=False),
        MemRegion("comp", _CB_COMP_BUF, _CB_COMP_CAP, writable=True),
    ])


def _pre_ch_close(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], bv64(CH_SIZE), _CB_RAW_BUF, _CB_RAW_CAP),
        _disjoint(st.regs[0], bv64(CH_SIZE), _CB_COMP_BUF, _CB_COMP_CAP),
        _disjoint(_CB_RAW_BUF, _CB_RAW_CAP, _CB_COMP_BUF, _CB_COMP_CAP),
        z3.ULE(_CB_RAW_CAP, bv64(1 << 30)),
        z3.ULE(_CB_RAW_LEN, _CB_RAW_CAP),
        z3.ULE(_CB_COMP_CAP, bv64(1 << 30)),
    )


def _ch_close_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_channel_load_u64":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(8), False, obligations, f"cl_ld_0x{st.pc:x}"
        )
        off = st.regs[1]
        clobber_caller_saved(st, f"clld_{st.steps}")
        st.regs[0] = _cb_field_lookup(off)
    elif target == "mako_channel_store_u64":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(8), True, obligations, f"cl_st_0x{st.pc:x}"
        )
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"clst_{st.steps}")
    elif target in ("mako_zlib_compress", "mako_brotli_channel_compress"):
        _check_region_contained(st, st.regs[0], st.regs[1], False, obligations, f"cl_s_0x{st.pc:x}")
        _check_region_contained(st, st.regs[2], st.regs[3], True, obligations, f"cl_d_0x{st.pc:x}")
        cap = st.regs[3]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"clc_{st.steps}")
        ok = z3.Bool(f"clc_ok_{st.steps}")
        clen = z3.BitVec(f"clc_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(clen, cap))
        st.regs[0] = z3.If(ok, clen, bv64(-14))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_ch_close(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], _CB_COMP_CAP))


def _setup_next_frame(st: SymState) -> None:
    st.regions.extend([
        MemRegion("cb", st.regs[0], bv64(CH_SIZE), writable=True),
        MemRegion("out", st.regs[1], st.regs[2], writable=True),
        MemRegion("comp", _CB_COMP_BUF, _CB_COMP_CAP, writable=False),
    ])


def _pre_next_frame(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], bv64(CH_SIZE), st.regs[1], st.regs[2]),
        _disjoint(st.regs[0], bv64(CH_SIZE), _CB_COMP_BUF, _CB_COMP_CAP),
        _disjoint(st.regs[1], st.regs[2], _CB_COMP_BUF, _CB_COMP_CAP),
        z3.ULE(st.regs[2], bv64(1 << 30)),
        z3.ULE(_CB_COMP_CAP, bv64(1 << 30)),
        z3.ULE(_CB_COMP_LEN, _CB_COMP_CAP),
        z3.ULE(_CB_COMP_POS, _CB_COMP_LEN),
        z3.UGE(_CB_TARGET_F, bv64(CH_OVERHEAD + 1)),
        z3.ULE(_CB_TARGET_F, bv64(CH_MAX_LEN)),
    )


def _ch_next_frame(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_channel_load_u64":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(8), False, obligations, f"nf_ld_0x{st.pc:x}", "cb"
        )
        off = st.regs[1]
        clobber_caller_saved(st, f"nfld_{st.steps}")
        st.regs[0] = _cb_field_lookup(off)
    elif target == "mako_channel_store_u64":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(8), True, obligations, f"nf_st_0x{st.pc:x}", "cb"
        )
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"nfst_{st.steps}")
    elif target == "mako_channel_frame_data_cap":
        tf = st.regs[0]
        ok = z3.And(z3.UGE(tf, bv64(CH_OVERHEAD + 1)), z3.ULE(tf, bv64(CH_MAX_LEN)))
        clobber_caller_saved(st, f"nfdc_{st.steps}")
        st.regs[0] = z3.If(ok, tf - bv64(CH_OVERHEAD), bv64(-1))
    elif target == "mako_channel_encode_frame_raw":
        dst_p, id_p, data_p, dlen = st.regs[0], st.regs[1], st.regs[3], st.regs[4]
        wlen = dlen + bv64(CH_OVERHEAD)
        _check_region_contained(st, dst_p, wlen, True, obligations, f"nf_ed_0x{st.pc:x}", "out")
        _check_region_contained(st, id_p, bv64(16), False, obligations, f"nf_ei_0x{st.pc:x}", "cb")
        _check_region_contained(st, data_p, dlen, False, obligations, f"nf_es_0x{st.pc:x}", "comp")
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"nf_efr_bound_0x{st.pc:x}",
            z3.Implies(pcond, z3.ULE(wlen, _CB_TARGET_F)),
        ))
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"nfef_{st.steps}")
        st.regs[0] = wlen
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_next_frame(e: SymState, r: SymState) -> z3.BoolRef:
    """Universal Z3 proof: every emitted OP Stack frame obeys 23 <= wire_len <= target <= 1MB."""
    ret = r.regs[0]
    return z3.Or(
        ret < bv64(0),
        ret == bv64(0),
        z3.And(
            z3.UGE(ret, bv64(CH_OVERHEAD)),
            z3.ULE(ret, _CB_TARGET_F),
            z3.ULE(ret, bv64(CH_MAX_LEN)),
            z3.ULE(ret, e.regs[2]),
        ),
    )


def _setup_v0_tx(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("frames", st.regs[2], st.regs[3], writable=False),
    ])


def _pre_v0_tx(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        z3.ULE(st.regs[3], bv64(1 << 30)),
    )


def _ch_v0_tx(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_batcher_store_u8":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(1), True, obligations, f"v0_s8_0x{st.pc:x}"
        )
        _havoc_heap_keep_frame(st, 48)
        clobber_caller_saved(st, f"v0s8_{st.steps}")
    elif target == "mako_batcher_memcpy":
        _check_region_contained(st, st.regs[0], st.regs[2], True, obligations, f"v0_d_0x{st.pc:x}")
        _check_region_contained(st, st.regs[1], st.regs[2], False, obligations, f"v0_s_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 48)
        clobber_caller_saved(st, f"v0cp_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_v0_tx(e: SymState, r: SymState) -> z3.BoolRef:
    dcap, flen = e.regs[1], e.regs[3]
    valid = flen != bv64(0)
    fits = z3.And(z3.UGE(dcap, bv64(1)), z3.ULE(flen, dcap - bv64(1)))
    return z3.And(
        z3.Implies(z3.Not(valid), r.regs[0] == bv64(-1)),
        z3.Implies(z3.And(valid, z3.Not(fits)), r.regs[0] == bv64(-14)),
        z3.Implies(z3.And(valid, fits), r.regs[0] == flen + bv64(1)),
    )


# ---------------------------------------------------------------------------
# Spec Registrations
# ---------------------------------------------------------------------------
register_spec(ProofSpec(name="mako_channel_deadline", postcond=_post_deadline))
register_spec(ProofSpec(name="mako_channel_is_timed_out", postcond=_post_is_timed_out))
register_spec(ProofSpec(name="mako_channel_frame_data_cap", postcond=_post_frame_data_cap))
register_spec(ProofSpec(name="mako_channel_rlp_hdr_len", postcond=_post_rlp_hdr_len))
register_spec(ProofSpec(
    name="mako_channel_write_rlp_hdr",
    setup=_setup_write_rlp_hdr,
    precond=_pre_write_rlp_hdr,
    postcond=_post_write_rlp_hdr,
))
register_spec(ProofSpec(
    name="mako_channel_encode_frame_raw",
    setup=_setup_encode_frame_raw,
    precond=_pre_encode_frame_raw,
    loops=(LoopInvariant(
        ".Lcefr_cp", _inv_encode_frame_raw, _var_encode_frame_raw, (10, 11), havoc_mem=True
    ),),
    postcond=_post_encode_frame_raw,
))
register_spec(ProofSpec(name="mako_channel_load_u64", setup=_setup_u64_rd, postcond=_post_u64_rd))
register_spec(ProofSpec(name="mako_channel_store_u64", setup=_setup_u64_wr, postcond=_post_u64_wr))
register_spec(ProofSpec(
    name="mako_channel_init",
    setup=_setup_ch_init,
    precond=_pre_ch_init,
    postcond=_post_ch_init,
))
register_spec(ProofSpec(
    name="mako_channel_set_timing",
    setup=_setup_ch_timing,
    call_handler=_ch_timing_handler,
    postcond=_post_ch_timing,
))
register_spec(ProofSpec(
    name="mako_channel_add_batch",
    setup=_setup_add_batch,
    precond=_pre_add_batch,
    call_handler=_ch_add_batch,
    postcond=_post_add_batch,
))
register_spec(ProofSpec(
    name="mako_channel_close",
    setup=_setup_ch_close,
    precond=_pre_ch_close,
    call_handler=_ch_close_handler,
    postcond=_post_ch_close,
))
register_spec(ProofSpec(
    name="mako_channel_next_frame",
    setup=_setup_next_frame,
    precond=_pre_next_frame,
    call_handler=_ch_next_frame,
    postcond=_post_next_frame,
))
register_spec(ProofSpec(
    name="mako_channel_encode_v0_tx",
    setup=_setup_v0_tx,
    precond=_pre_v0_tx,
    call_handler=_ch_v0_tx,
    postcond=_post_v0_tx,
))
