"""100% formal machine-code proofs for O(1) 32KiB hash-table LZ77 DEFLATE encoder."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv32, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

HT_BYTES = 65536
HT_ENTRIES = 16384
LZ77_MAX_DIST = 32768
LZ77_MAX_LEN = 258


def _disjoint(
    p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _buf_fits_nbits(buf: z3.BitVecRef, nb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(*[z3.And(nb == bv64(k), z3.ULT(buf, bv64(1 << k))) for k in range(8)])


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
        z3.Array(f"htmem_{st.steps}", BV64, BV8),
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
# 1. Pure Leaf Helpers: hash3, ht_init, ht_swap
# ---------------------------------------------------------------------------
def _setup_hash3(st: SymState) -> None:
    st.regions.append(MemRegion("p", st.regs[0], bv64(3), writable=False))


def _post_hash3(e: SymState, r: SymState) -> z3.BoolRef:
    b0 = z3.ZeroExt(24, load_le(e.mem, e.regs[0] + bv64(0), 1))
    b1 = z3.ZeroExt(24, load_le(e.mem, e.regs[0] + bv64(1), 1))
    b2 = z3.ZeroExt(24, load_le(e.mem, e.regs[0] + bv64(2), 1))
    v = b0 | (b1 << bv32(8)) | (b2 << bv32(16))
    h = z3.ZeroExt(32, z3.LShR(v * bv32(0x1E35A7BD), bv32(18)))
    return z3.And(r.regs[0] == h, z3.ULT(r.regs[0], bv64(HT_ENTRIES)), r.mem.eq_mem(e.mem))


def _setup_ht(st: SymState) -> None:
    st.regions.append(MemRegion("ht", st.regs[0], bv64(HT_BYTES), writable=True))


_HT_K = z3.BitVec("hti_k_probe", 64)
_ALL_FF_128 = z3.BitVecVal((1 << 128) - 1, 128)


def _inv_ht_init(e: SymState, st: SymState) -> z3.BoolRef:
    done = st.regs[1] - e.regs[0]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[2] == e.regs[0] + bv64(HT_BYTES),
        z3.UGE(st.regs[1], e.regs[0]),
        z3.ULE(done, bv64(HT_BYTES)),
        (done & bv64(63)) == bv64(0),
        st.vregs[0] == _ALL_FF_128,
        st.vregs[1] == _ALL_FF_128,
        st.vregs[2] == _ALL_FF_128,
        st.vregs[3] == _ALL_FF_128,
        z3.Implies(
            z3.ULT(_HT_K, done),
            load_le(st.mem, e.regs[0] + _HT_K, 1) == z3.BitVecVal(0xFF, 8),
        ),
    )


def _var_ht_init(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[2] - st.regs[1]


def _post_ht_init(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Implies(
        z3.ULT(_HT_K, bv64(HT_BYTES)),
        load_le(r.mem, e.regs[0] + _HT_K, 1) == z3.BitVecVal(0xFF, 8),
    )


def _pre_ht_swap(st: SymState) -> z3.BoolRef:
    return z3.ULT(st.regs[1], bv64(HT_ENTRIES))


def _post_ht_swap(e: SymState, r: SymState) -> z3.BoolRef:
    addr = e.regs[0] + (e.regs[1] << bv64(2))
    return z3.And(
        r.regs[0] == z3.ZeroExt(32, load_le(e.mem, addr, 4)),
        load_le(r.mem, addr, 4) == z3.Extract(31, 0, e.regs[2]),
    )


# ---------------------------------------------------------------------------
# 2. mako_deflate_find_match_ht & mako_deflate_fixed_encode_fast
# ---------------------------------------------------------------------------
def _setup_fmh(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[2], writable=False),
        MemRegion("ht", st.regs[3], bv64(HT_BYTES), writable=True),
    ])


def _pre_fmh(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], st.regs[2]),
        z3.ULE(st.regs[2], bv64(1 << 30)),
        _disjoint(st.regs[0], st.regs[2], st.regs[3], bv64(HT_BYTES)),
    )


def _ch_fmh(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_deflate_hash3":
        _chk(st, st.regs[0], bv64(3), False, obs, f"fmh_h3_0x{pc:x}", "src")
        clobber_caller_saved(st, f"fmhh3_{st.steps}")
        b = z3.BitVec(f"fmhh3_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(HT_ENTRIES)))
        st.regs[0] = b
    elif target == "mako_deflate_ht_swap":
        _chk(st, st.regs[0], bv64(HT_BYTES), True, obs, f"fmh_sw_0x{pc:x}", "ht")
        pcond = z3.And(*st.path_conds)
        obs.append((
            f"fmh_sw_idx_0x{pc:x}", z3.Implies(pcond, z3.ULT(st.regs[1], bv64(HT_ENTRIES)))
        ))
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"fmhsw_{st.steps}")
        old = z3.BitVec(f"fmhsw_{st.steps}", 64)
        st.path_conds.append(z3.ULT(old, bv64(1 << 32)))
        st.regs[0] = old
    elif target == "mako_batcher_match3":
        _chk(st, st.regs[0], bv64(3), False, obs, f"fmh_m3a_0x{pc:x}", "src")
        _chk(st, st.regs[1], bv64(3), False, obs, f"fmh_m3b_0x{pc:x}", "src")
        clobber_caller_saved(st, f"fmhm3_{st.steps}")
        eq = z3.Bool(f"fmhm3_{st.steps}")
        st.regs[0] = z3.If(eq, bv64(1), bv64(0))
    elif target == "mako_deflate_match_len":
        mx = st.regs[2]
        _chk(st, st.regs[0], mx, False, obs, f"fmh_mla_0x{pc:x}", "src")
        _chk(st, st.regs[1], mx, False, obs, f"fmh_mlb_0x{pc:x}", "src")
        clobber_caller_saved(st, f"fmhml_{st.steps}")
        ml = z3.BitVec(f"fmhml_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ml, mx))
        st.regs[0] = ml
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_fmh(e: SymState, r: SymState) -> z3.BoolRef:
    mlen = z3.LShR(r.regs[0], bv64(16))
    mdist = r.regs[0] & bv64(0xFFFF)
    return z3.Or(
        z3.And(mlen == bv64(0), mdist == bv64(0)),
        z3.And(
            z3.UGE(mlen, bv64(3)),
            z3.ULE(mlen, bv64(LZ77_MAX_LEN)),
            z3.ULE(mlen, e.regs[2] - e.regs[1]),
            z3.UGE(mdist, bv64(1)),
            z3.ULE(mdist, e.regs[1]),
            z3.ULE(mdist, bv64(LZ77_MAX_DIST)),
        ),
    )


def _setup_fef(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
        MemRegion("ht", st.regs[4], bv64(HT_BYTES), writable=True),
    ])


def _pre_fef(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 30)),
        z3.ULE(st.regs[3], bv64(1 << 30)),
        _disjoint(st.regs[0], st.regs[1], st.regs[2], st.regs[3]),
        _disjoint(st.regs[0], st.regs[1], st.regs[4], bv64(HT_BYTES)),
        _disjoint(st.regs[2], st.regs[3], st.regs[4], bv64(HT_BYTES)),
    )


def _ch_fef(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_deflate_ht_init":
        _chk(st, st.regs[0], bv64(HT_BYTES), True, obs, f"fef_hi_0x{pc:x}", "ht")
        _havoc_heap_keep_frame(st, 112)
        clobber_caller_saved(st, f"fefhi_{st.steps}")
    elif target == "mako_deflate_find_match_ht":
        src_p, pos, slen, ht_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(st, src_p, slen, False, obs, f"fef_fms_0x{pc:x}", "src")
        _chk(st, ht_p, bv64(HT_BYTES), True, obs, f"fef_fmh_0x{pc:x}", "ht")
        _havoc_heap_keep_frame(st, 112)
        clobber_caller_saved(st, f"feffm_{st.steps}")
        ml = z3.BitVec(f"feffm_l_{st.steps}", 64)
        md = z3.BitVec(f"feffm_d_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(ml == bv64(0), md == bv64(0)),
            z3.And(
                z3.UGE(ml, bv64(3)), z3.ULE(ml, bv64(LZ77_MAX_LEN)), z3.ULE(ml, slen - pos),
                z3.UGE(md, bv64(1)), z3.ULE(md, pos), z3.ULE(md, bv64(LZ77_MAX_DIST)),
            ),
        ))
        st.regs[0] = (ml << bv64(16)) | md
    elif target in ("mako_deflate_emit_match", "mako_bw_put_bits"):
        dst_p, cap, pos = st.regs[0], st.regs[1], st.regs[2]
        _chk(st, dst_p, cap, True, obs, f"fef_bw_0x{pc:x}", "dst")
        _havoc_heap_keep_frame(st, 112)
        clobber_caller_saved(st, f"fefbw_{st.steps}")
        ok = z3.Bool(f"fefbw_ok_{st.steps}")
        p1 = z3.BitVec(f"fefbw_p_{st.steps}", 64)
        b1 = z3.BitVec(f"fefbw_b_{st.steps}", 64)
        n1 = z3.BitVec(f"fefbw_n_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(p1, pos), z3.ULE(p1, cap), _buf_fits_nbits(b1, n1)))
        st.regs[0] = z3.If(ok, p1, bv64(-14))
        st.regs[1], st.regs[2] = b1, n1
    elif target == "mako_batcher_load_u8":
        _chk(st, st.regs[0] + st.regs[1], bv64(1), False, obs, f"fef_u8_0x{pc:x}", "src")
        clobber_caller_saved(st, f"fefu8_{st.steps}")
        b = z3.BitVec(f"fefu8_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target == "mako_deflate_fixed_encode_sym":
        clobber_caller_saved(st, f"fefs_{st.steps}")
        nb = z3.BitVec(f"fefs_n_{st.steps}", 64)
        cd = z3.BitVec(f"fefs_c_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGE(nb, bv64(7)), z3.ULE(nb, bv64(9)), z3.ULT(cd, bv64(512))
        ))
        st.regs[0] = (nb << bv64(16)) | cd
    elif target == "mako_bw_flush":
        dst_p, cap, pos = st.regs[0], st.regs[1], st.regs[2]
        _chk(st, dst_p, cap, True, obs, f"fef_fl_0x{pc:x}", "dst")
        _havoc_heap_keep_frame(st, 112)
        clobber_caller_saved(st, f"feffl_{st.steps}")
        ok = z3.Bool(f"feffl_ok_{st.steps}")
        p1 = z3.BitVec(f"feffl_p_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(p1, pos), z3.ULE(p1, cap)))
        st.regs[0] = z3.If(ok, p1, bv64(-14))
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_fef(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 112, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        load_le(st.mem, e.sp - bv64(16), 8) == e.regs[4],
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[23], e.regs[3]),
        _buf_fits_nbits(st.regs[24], st.regs[25]),
        z3.ULE(st.regs[26], e.regs[1]),
    )


def _var_fef(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[26]


def _post_fef(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[3]))


register_spec(ProofSpec(
    name="mako_deflate_hash3",
    setup=_setup_hash3,
    postcond=_post_hash3,
))
register_spec(ProofSpec(
    name="mako_deflate_ht_init",
    setup=_setup_ht,
    loops=(LoopInvariant(".Lhti_loop", _inv_ht_init, _var_ht_init, (1,), havoc_mem=True),),
    postcond=_post_ht_init,
))
register_spec(ProofSpec(
    name="mako_deflate_ht_swap",
    setup=_setup_ht,
    precond=_pre_ht_swap,
    postcond=_post_ht_swap,
))
register_spec(ProofSpec(
    name="mako_deflate_find_match_ht",
    setup=_setup_fmh,
    precond=_pre_fmh,
    call_handler=_ch_fmh,
    postcond=_post_fmh,
))
def _ch_zcht(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_batcher_store_u8":
        _chk(st, st.regs[0] + st.regs[1], bv64(1), True, obs, f"zcht_s8_0x{pc:x}", "dst")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"zchts8_{st.steps}")
    elif target == "mako_deflate_fixed_encode_fast":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"zcht_s_0x{pc:x}", "src")
        _chk(st, st.regs[2], st.regs[3], True, obs, f"zcht_d_0x{pc:x}", "dst")
        _chk(st, st.regs[4], bv64(HT_BYTES), True, obs, f"zcht_h_0x{pc:x}", "ht")
        cap = st.regs[3]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"zchtf_{st.steps}")
        ok = z3.Bool(f"zchtf_ok_{st.steps}")
        dl = z3.BitVec(f"zchtf_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(dl, cap))
        st.regs[0] = z3.If(ok, dl, bv64(-14))
    elif target == "mako_adler32":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"zcht_a_0x{pc:x}", "src")
        clobber_caller_saved(st, f"zchta_{st.steps}")
        st.regs[0] = z3.BitVec(f"zchta_{st.steps}", 64) & bv64(0xFFFFFFFF)
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_zlib_compress_ht",
    setup=_setup_fef,
    precond=_pre_fef,
    call_handler=_ch_zcht,
    postcond=_post_fef,
))
register_spec(ProofSpec(
    name="mako_deflate_fixed_encode_fast",
    setup=_setup_fef,
    precond=_pre_fef,
    call_handler=_ch_fef,
    loops=(LoopInvariant(
        ".Lfef_loop", _inv_fef, _var_fef,
        (0, 1, 2, 3, 4, 5, 6, 23, 24, 25, 26, 27, 28), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_fef,
))
