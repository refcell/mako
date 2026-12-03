"""100% formal machine-code proofs for OP Stack Delta+ SpanBatch encoder."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAX_SPAN_ELEMS = 10_000_000
SBI_SIZE = 64
SPFX_SIZE = 56


def _disjoint(
    p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
    rname: str,
) -> None:
    allowed = []
    for reg in st.regions:
        if reg.name != rname:
            continue
        if (not writable) or reg.writable:
            allowed.append(z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            ))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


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
        z3.Array(f"sbmem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(stack_writes),
        st.mem.bv_conds,
    )


def _frame_saved_eqs(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> List[z3.BoolRef]:
    base = e.sp - bv64(frame)
    eqs = [
        st.sp == base,
        load_le(st.mem, base + bv64(0), 8) == e.regs[29],
        load_le(st.mem, base + bv64(8), 8) == e.regs[30],
    ]
    for idx, r in enumerate(regs):
        eqs.append(load_le(st.mem, base + bv64(16 + idx * 8), 8) == e.regs[r])
    return eqs


# ---------------------------------------------------------------------------
# 1. mako_batcher_memzero
# ---------------------------------------------------------------------------
def _setup_memzero(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))


def _inv_memzero(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        z3.ULE(st.regs[2], e.regs[1]),
    )


def _var_memzero(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[2]


# ---------------------------------------------------------------------------
# 2. mako_span_builder_encode_origins
# ---------------------------------------------------------------------------
def _setup_enc_orgs(st: SymState) -> None:
    st.regions.extend([
        MemRegion("orgs", st.regs[0], st.regs[1] << bv64(3), writable=False),
        MemRegion("bits", st.regs[3], st.regs[4], writable=True),
    ])


def _pre_enc_orgs(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 28)),
        z3.ULE(st.regs[4], bv64(1 << 28)),
        _disjoint(st.regs[0], st.regs[1] << bv64(3), st.regs[3], st.regs[4]),
    )


def _ch_enc_orgs(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_span_bits_byte_len":
        n = st.regs[0]
        clobber_caller_saved(st, f"sbl_{st.steps}")
        blen = z3.LShR(n + bv64(7), bv64(3))
        st.regs[0] = blen
    elif target == "mako_batcher_memzero":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"bo_z_0x{pc:x}", "bits")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"boz_{st.steps}")
    elif target == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"bo_ld_0x{pc:x}", "orgs")
        clobber_caller_saved(st, f"bold_{st.steps}")
        st.regs[0] = z3.BitVec(f"bold_v_{st.steps}", 64)
    elif target == "mako_span_bits_set":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"bo_st_0x{pc:x}", "bits")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"bost_{st.steps}")
        st.regs[0] = bv64(0)
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_enc_orgs(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.UGE(e.regs[1], bv64(1)),
        z3.ULE(e.regs[1], bv64(MAX_SPAN_ELEMS)),
        st.regs[24] == z3.LShR(e.regs[1] + bv64(7), bv64(3)),
        z3.ULE(st.regs[24], e.regs[4]),
        z3.ULE(st.regs[25], e.regs[1]),
    )


def _var_enc_orgs(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[25]


def _post_enc_orgs(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[4]))


# ---------------------------------------------------------------------------
# 3. mako_span_builder_encode_tx_counts
# ---------------------------------------------------------------------------
def _setup_enc_txc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("counts", st.regs[0], st.regs[1] << bv64(3), writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
    ])


def _pre_enc_txc(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 28)),
        z3.ULE(st.regs[3], bv64(1 << 28)),
        _disjoint(st.regs[0], st.regs[1] << bv64(3), st.regs[2], st.regs[3]),
    )


def _ch_enc_txc(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"tc_ld_0x{pc:x}", "counts")
        clobber_caller_saved(st, f"tcld_{st.steps}")
        st.regs[0] = z3.BitVec(f"tcld_v_{st.steps}", 64)
    elif target == "mako_uvarint_encode":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"tc_uv_0x{pc:x}", "dst")
        cap = st.regs[1]
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"tcuv_{st.steps}")
        ok = z3.Bool(f"tcuv_ok_{st.steps}")
        nb = z3.BitVec(f"tcuv_n_{st.steps}", 64)
        st.path_conds.append(z3.Implies(
            ok, z3.And(z3.UGE(nb, bv64(1)), z3.ULE(nb, bv64(10)), z3.ULE(nb, cap))
        ))
        st.regs[0] = z3.If(ok, nb, bv64(-4))
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_enc_txc(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[23], e.regs[1]),
        z3.ULE(st.regs[24], e.regs[3]),
    )


def _var_enc_txc(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[23]


def _post_enc_txc(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[3]))


# ---------------------------------------------------------------------------
# 4. mako_span_builder_encode
# ---------------------------------------------------------------------------
_SB_PFX = z3.BitVec("sb_pfx", 64)
_SB_ORGS = z3.BitVec("sb_orgs", 64)
_SB_PORG = z3.BitVec("sb_porg", 64)
_SB_TXC = z3.BitVec("sb_txc", 64)
_SB_BCNT = z3.BitVec("sb_bcnt", 64)
_SB_TXD = z3.BitVec("sb_txd", 64)
_SB_TXL = z3.BitVec("sb_txl", 64)


def _sbi_field(off: z3.BitVecRef) -> z3.BitVecRef:
    tbl = {
        0: _SB_PFX, 8: _SB_ORGS, 16: _SB_PORG, 24: _SB_TXC,
        32: _SB_BCNT, 40: _SB_TXD, 48: _SB_TXL,
    }
    res = bv64(0)
    for k, v in tbl.items():
        res = z3.If(off == bv64(k), v, res)
    return res


def _setup_span_hdr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("in", st.regs[0], bv64(SBI_SIZE), writable=False),
        MemRegion("dst", st.regs[1], st.regs[2], writable=True),
        MemRegion("pfx", _SB_PFX, bv64(SPFX_SIZE), writable=False),
    ])


def _pre_span_hdr(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[2], bv64(1 << 28))


def _ch_span_hdr(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_batcher_store_u8":
        _chk(st, st.regs[0] + st.regs[1], bv64(1), True, obs, f"sh_b0_0x{pc:x}", "dst")
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"shb0_{st.steps}")
    elif target == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"sh_ld_0x{pc:x}", "in")
        off = st.regs[1]
        clobber_caller_saved(st, f"shld_{st.steps}")
        st.regs[0] = _sbi_field(off)
    elif target == "mako_span_prefix_encode":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"sh_pd_0x{pc:x}", "dst")
        _chk(st, st.regs[2], bv64(SPFX_SIZE), False, obs, f"sh_ps_0x{pc:x}", "pfx")
        cap = st.regs[1]
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"shp_{st.steps}")
        ok = z3.Bool(f"shp_ok_{st.steps}")
        nb = z3.BitVec(f"shp_n_{st.steps}", 64)
        st.path_conds.append(z3.Implies(ok, z3.ULE(nb, cap)))
        st.regs[0] = z3.If(ok, nb, bv64(-4))
    elif target == "mako_uvarint_encode":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"sh_uv_0x{pc:x}", "dst")
        cap = st.regs[1]
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"shuv_{st.steps}")
        ok = z3.Bool(f"shuv_ok_{st.steps}")
        nb = z3.BitVec(f"shuv_n_{st.steps}", 64)
        st.path_conds.append(z3.Implies(ok, z3.ULE(nb, cap)))
        st.regs[0] = z3.If(ok, nb, bv64(-4))
    else:
        raise AssertionError(f"unexpected call {target}")


def _setup_span_body(st: SymState) -> None:
    st.regions.extend([
        MemRegion("in", st.regs[0], bv64(SBI_SIZE), writable=False),
        MemRegion("dst", st.regs[1], st.regs[2], writable=True),
        MemRegion("orgs", _SB_ORGS, _SB_BCNT << bv64(3), writable=False),
        MemRegion("txc", _SB_TXC, _SB_BCNT << bv64(3), writable=False),
        MemRegion("txd", _SB_TXD, _SB_TXL, writable=False),
    ])


def _pre_span_body(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], bv64(1 << 28)),
        z3.ULE(_SB_BCNT, bv64(MAX_SPAN_ELEMS)),
        z3.ULE(_SB_TXL, bv64(1 << 28)),
    )


def _ch_span_body(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"sb_ld_0x{pc:x}", "in")
        off = st.regs[1]
        clobber_caller_saved(st, f"sbld_{st.steps}")
        st.regs[0] = _sbi_field(off)
    elif target == "mako_span_builder_encode_origins":
        _chk(st, st.regs[0], st.regs[1] << bv64(3), False, obs, f"sb_os_0x{pc:x}", "orgs")
        _chk(st, st.regs[3], st.regs[4], True, obs, f"sb_od_0x{pc:x}", "dst")
        cap = st.regs[4]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"sbo_{st.steps}")
        ok = z3.Bool(f"sbo_ok_{st.steps}")
        nb = z3.BitVec(f"sbo_n_{st.steps}", 64)
        st.path_conds.append(z3.Implies(ok, z3.ULE(nb, cap)))
        st.regs[0] = z3.If(ok, nb, bv64(-4))
    elif target == "mako_span_builder_encode_tx_counts":
        _chk(st, st.regs[0], st.regs[1] << bv64(3), False, obs, f"sb_ts_0x{pc:x}", "txc")
        _chk(st, st.regs[2], st.regs[3], True, obs, f"sb_td_0x{pc:x}", "dst")
        cap = st.regs[3]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"sbtc_{st.steps}")
        ok = z3.Bool(f"sbtc_ok_{st.steps}")
        nb = z3.BitVec(f"sbtc_n_{st.steps}", 64)
        st.path_conds.append(z3.Implies(ok, z3.ULE(nb, cap)))
        st.regs[0] = z3.If(ok, nb, bv64(-4))
    elif target == "mako_batcher_memcpy":
        _chk(st, st.regs[0], st.regs[2], True, obs, f"sb_cd_0x{pc:x}", "dst")
        _chk(st, st.regs[1], st.regs[2], False, obs, f"sb_cs_0x{pc:x}", "txd")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"sbcp_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _setup_span_top(st: SymState) -> None:
    st.regions.extend([
        MemRegion("in", st.regs[0], bv64(SBI_SIZE), writable=False),
        MemRegion("dst", st.regs[1], st.regs[2], writable=True),
    ])


def _ch_span_top(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target in ("mako_span_builder_encode_hdr", "mako_span_builder_encode_body"):
        _chk(st, st.regs[0], bv64(SBI_SIZE), False, obs, f"st_i_0x{pc:x}", "in")
        _chk(st, st.regs[1], st.regs[2], True, obs, f"st_d_0x{pc:x}", "dst")
        cap = st.regs[2]
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"st_{st.steps}")
        ok = z3.Bool(f"st_ok_{st.steps}")
        nb = z3.BitVec(f"st_n_{st.steps}", 64)
        st.path_conds.append(z3.Implies(ok, z3.ULE(nb, cap)))
        st.regs[0] = z3.If(ok, nb, bv64(-4))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_span_enc(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[2]))


register_spec(ProofSpec(
    name="mako_batcher_memzero",
    setup=_setup_memzero,
    loops=(LoopInvariant(".Lbmz_loop", _inv_memzero, _var_memzero, (2,), havoc_mem=True),),
))
register_spec(ProofSpec(
    name="mako_span_builder_encode_origins",
    setup=_setup_enc_orgs,
    precond=_pre_enc_orgs,
    call_handler=_ch_enc_orgs,
    loops=(LoopInvariant(
        ".Lsbo_loop", _inv_enc_orgs, _var_enc_orgs,
        (0, 1, 2, 3, 21, 25, 26), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_enc_orgs,
))
register_spec(ProofSpec(
    name="mako_span_builder_encode_tx_counts",
    setup=_setup_enc_txc,
    precond=_pre_enc_txc,
    call_handler=_ch_enc_txc,
    loops=(LoopInvariant(
        ".Lsbt_loop", _inv_enc_txc, _var_enc_txc,
        (0, 1, 2, 23, 24), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_enc_txc,
))
register_spec(ProofSpec(
    name="mako_span_builder_encode_hdr",
    setup=_setup_span_hdr,
    precond=_pre_span_hdr,
    call_handler=_ch_span_hdr,
    postcond=_post_span_enc,
))
register_spec(ProofSpec(
    name="mako_span_builder_encode_body",
    setup=_setup_span_body,
    precond=_pre_span_body,
    call_handler=_ch_span_body,
    postcond=_post_span_enc,
))
register_spec(ProofSpec(
    name="mako_span_builder_encode",
    setup=_setup_span_top,
    precond=_pre_span_hdr,
    call_handler=_ch_span_top,
    postcond=_post_span_enc,
))
