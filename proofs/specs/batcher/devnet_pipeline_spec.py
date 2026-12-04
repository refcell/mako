"""100% formal machine-code proofs for src/batcher/devnet/pipeline.S."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

BLOB_BYTES = 131072
BLOB_MAX_DATA = 130044
BLOB_RAW_SIZE = 130048
FRAME_SIZE = 40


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
        z3.Array(f"dpmem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(stack_writes),
        st.mem.bv_conds,
    )


def _setup_verify_roots(st: SymState) -> None:
    st.regions.extend([
        MemRegion("r0", st.regs[0], bv64(32), writable=False),
        MemRegion("r1", st.regs[1], bv64(32), writable=False),
        MemRegion("h0", st.regs[2], bv64(32), writable=False),
        MemRegion("h1", st.regs[3], bv64(32), writable=False),
    ])


def _post_verify_roots(e: SymState, r: SymState) -> z3.BoolRef:
    eqs = []
    for off in (0, 8, 16, 24):
        o = bv64(off)
        eqs.append(load_le(e.mem, e.regs[0] + o, 8) == load_le(e.mem, e.regs[1] + o, 8))
        eqs.append(load_le(e.mem, e.regs[2] + o, 8) == load_le(e.mem, e.regs[3] + o, 8))
    return z3.And(r.regs[0] == z3.If(z3.And(*eqs), bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _setup_pack(st: SymState) -> None:
    st.regions.extend([
        MemRegion("id16", st.regs[0], bv64(16), writable=False),
        MemRegion("raw", st.regs[1], st.regs[2], writable=False),
        MemRegion("blob", st.regs[3], bv64(BLOB_BYTES), writable=True),
        MemRegion("scratch", st.regs[4], st.regs[5], writable=True),
    ])


def _pre_pack(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], bv64(16), st.regs[4], st.regs[5]),
        _disjoint(st.regs[1], st.regs[2], st.regs[4], st.regs[5]),
        _disjoint(st.regs[3], bv64(BLOB_BYTES), st.regs[4], st.regs[5]),
        z3.ULE(st.regs[2], bv64(1 << 30)),
        z3.ULE(st.regs[5], bv64(1 << 30)),
    )


def _ch_pack(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_brotli_channel_compress":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"pk_r_0x{pc:x}", "raw")
        _chk(st, st.regs[2], st.regs[3], True, obs, f"pk_c_0x{pc:x}", "scratch")
        cap = st.regs[3]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"pkc_{st.steps}")
        ok = z3.Bool(f"pkc_ok_{st.steps}")
        clen = z3.BitVec(f"pkc_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(clen, cap))
        st.regs[0] = z3.If(ok, clen, bv64(-14))
    elif target == "mako_batcher_store_u8":
        _chk(st, st.regs[0] + st.regs[1], bv64(1), True, obs, f"pk_v0_0x{pc:x}", "scratch")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"pkv0_{st.steps}")
    elif target == "mako_channel_encode_frame_raw":
        dlen = st.regs[4]
        wlen = dlen + bv64(23)
        _chk(st, st.regs[0], wlen, True, obs, f"pk_fd_0x{pc:x}", "scratch")
        _chk(st, st.regs[1], bv64(16), False, obs, f"pk_fi_0x{pc:x}", "id16")
        _chk(st, st.regs[3], dlen, False, obs, f"pk_fs_0x{pc:x}", "scratch")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"pkf_{st.steps}")
        st.regs[0] = wlen
    elif target == "mako_batcher_blob_encode":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"pk_bs_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], bv64(BLOB_BYTES), True, obs, f"pk_bd_0x{pc:x}", "blob")
        slen = st.regs[1]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"pkb_{st.steps}")
        st.regs[0] = z3.If(z3.ULE(slen, bv64(BLOB_MAX_DATA)), bv64(BLOB_BYTES), bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_pack(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), r.regs[0] == bv64(BLOB_BYTES))


def _setup_unpack(st: SymState) -> None:
    st.regions.extend([
        MemRegion("blob", st.regs[0], bv64(BLOB_BYTES), writable=False),
        MemRegion("out", st.regs[1], st.regs[2], writable=True),
        MemRegion("scratch", st.regs[3], st.regs[4], writable=True),
    ])


def _pre_unpack(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], bv64(BLOB_BYTES), st.regs[3], st.regs[4]),
        _disjoint(st.regs[1], st.regs[2], st.regs[3], st.regs[4]),
        z3.ULE(st.regs[2], bv64(1 << 30)),
        z3.ULE(st.regs[4], bv64(1 << 30)),
    )


_UNPACK_DATA_PTR = z3.BitVec("unpack_data_ptr", 64)
_UNPACK_DATA_LEN = z3.BitVec("unpack_data_len", 64)


def _ch_unpack(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_blob_decode":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"up_d_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], bv64(BLOB_BYTES), False, obs, f"up_b_0x{pc:x}", "blob")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"upb_{st.steps}")
        ok = z3.Bool(f"upb_ok_{st.steps}")
        plen = z3.BitVec(f"upb_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(plen, bv64(BLOB_MAX_DATA)))
        st.regs[0] = z3.If(ok, plen, bv64(-1))
    elif target == "mako_frame_parse_v0":
        fv_len = st.regs[1] * bv64(FRAME_SIZE)
        _chk(st, st.regs[0], fv_len, True, obs, f"up_fv_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], st.regs[3], False, obs, f"up_fp_0x{pc:x}", "scratch")
        buf_p, buf_l = st.regs[2], st.regs[3]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"upf_{st.steps}")
        cnt = z3.BitVec(f"upf_c_{st.steps}", 64)
        st.path_conds.append(z3.Implies(
            cnt == bv64(1),
            z3.And(
                z3.UGE(_UNPACK_DATA_PTR, buf_p),
                z3.ULE(_UNPACK_DATA_LEN, buf_l),
                z3.ULE(_UNPACK_DATA_PTR - buf_p, buf_l - _UNPACK_DATA_LEN),
            ),
        ))
        st.regs[0] = cnt
    elif target == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"up_ld_0x{pc:x}", "scratch")
        off = st.regs[1]
        clobber_caller_saved(st, f"upld_{st.steps}")
        st.regs[0] = z3.If(off == bv64(BLOB_RAW_SIZE + 16), _UNPACK_DATA_PTR, _UNPACK_DATA_LEN)
    elif target == "mako_brotli_channel_decompress":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"up_cs_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], st.regs[3], True, obs, f"up_cd_0x{pc:x}", "out")
        ocap = st.regs[3]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"updc_{st.steps}")
        ok = z3.Bool(f"updc_ok_{st.steps}")
        olen = z3.BitVec(f"updc_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(olen, ocap))
        st.regs[0] = z3.If(ok, olen, bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_unpack(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[2]))


register_spec(ProofSpec(
    name="mako_devnet_verify_roots",
    setup=_setup_verify_roots,
    postcond=_post_verify_roots,
))
register_spec(ProofSpec(
    name="mako_devnet_pack_blob_batch",
    setup=_setup_pack,
    precond=_pre_pack,
    call_handler=_ch_pack,
    postcond=_post_pack,
))
register_spec(ProofSpec(
    name="mako_devnet_unpack_blob_batch",
    setup=_setup_unpack,
    precond=_pre_unpack,
    call_handler=_ch_unpack,
    postcond=_post_unpack,
))
def _ch_pack_zlib(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_zlib_compress_ht":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"pz_r_0x{pc:x}", "raw")
        _chk(st, st.regs[2], st.regs[3], True, obs, f"pz_c_0x{pc:x}", "scratch")
        _chk(st, st.regs[4], bv64(65536), True, obs, f"pz_h_0x{pc:x}", "scratch")
        cap = st.regs[3]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"pzc_{st.steps}")
        ok = z3.Bool(f"pzc_ok_{st.steps}")
        clen = z3.BitVec(f"pzc_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(clen, cap))
        st.regs[0] = z3.If(ok, clen, bv64(-14))
    else:
        _ch_pack(st, target, obs)


def _ch_unpack_auto(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_blob_decode":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"ua_d_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], bv64(BLOB_BYTES), False, obs, f"ua_b_0x{pc:x}", "blob")
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"uab_{st.steps}")
        ok = z3.Bool(f"uab_ok_{st.steps}")
        plen = z3.BitVec(f"uab_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(plen, bv64(BLOB_MAX_DATA)))
        st.regs[0] = z3.If(ok, plen, bv64(-1))
    elif target == "mako_frame_parse_v0":
        fv_len = st.regs[1] * bv64(FRAME_SIZE)
        _chk(st, st.regs[0], fv_len, True, obs, f"ua_fv_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], st.regs[3], False, obs, f"ua_fp_0x{pc:x}", "scratch")
        buf_p, buf_l = st.regs[2], st.regs[3]
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"uaf_{st.steps}")
        cnt = z3.BitVec(f"uaf_c_{st.steps}", 64)
        st.path_conds.append(z3.Implies(
            cnt == bv64(1),
            z3.And(
                z3.UGE(_UNPACK_DATA_PTR, buf_p),
                z3.ULE(_UNPACK_DATA_LEN, buf_l),
                z3.ULE(_UNPACK_DATA_PTR - buf_p, buf_l - _UNPACK_DATA_LEN),
            ),
        ))
        st.regs[0] = cnt
    elif target == "mako_channel_load_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), False, obs, f"ua_ld_0x{pc:x}", "scratch")
        off = st.regs[1]
        clobber_caller_saved(st, f"uald_{st.steps}")
        st.regs[0] = z3.If(off == bv64(BLOB_RAW_SIZE + 16), _UNPACK_DATA_PTR, _UNPACK_DATA_LEN)
    elif target == "mako_batcher_load_u8":
        _chk(st, st.regs[0] + st.regs[1], bv64(1), False, obs, f"ua_l8_0x{pc:x}", "scratch")
        clobber_caller_saved(st, f"ual8_{st.steps}")
        b = z3.BitVec(f"ual8_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target in ("mako_brotli_channel_decompress", "mako_zlib_decompress"):
        _chk(st, st.regs[0], st.regs[1], False, obs, f"ua_cs_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], st.regs[3], True, obs, f"ua_cd_0x{pc:x}", "out")
        ocap = st.regs[3]
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"uadc_{st.steps}")
        ok = z3.Bool(f"uadc_ok_{st.steps}")
        olen = z3.BitVec(f"uadc_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(olen, ocap))
        st.regs[0] = z3.If(ok, olen, bv64(-1))
    elif target == "mako_brotli_channel_decompress_huff":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"ua_hs_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], st.regs[3], True, obs, f"ua_hd_0x{pc:x}", "out")
        _chk(st, st.regs[4], bv64(16384), True, obs, f"ua_hw_0x{pc:x}", "scratch")
        ocap = st.regs[3]
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"uahd_{st.steps}")
        ok = z3.Bool(f"uahd_ok_{st.steps}")
        olen = z3.BitVec(f"uahd_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(olen, ocap))
        st.regs[0] = z3.If(ok, olen, bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_devnet_pack_zlib_blob",
    setup=_setup_pack,
    precond=_pre_pack,
    call_handler=_ch_pack_zlib,
    postcond=_post_pack,
))
register_spec(ProofSpec(
    name="mako_devnet_unpack_channel_auto",
    setup=_setup_unpack,
    precond=_pre_unpack,
    call_handler=_ch_unpack_auto,
    postcond=_post_unpack,
))


def _ch_pack_bhuff(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_brotli_channel_compress_huff":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"pbh_r_0x{pc:x}", "raw")
        _chk(st, st.regs[2], st.regs[3], True, obs, f"pbh_c_0x{pc:x}", "scratch")
        _chk(st, st.regs[4], bv64(16384), True, obs, f"pbh_w_0x{pc:x}", "scratch")
        cap = st.regs[3]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"pbhc_{st.steps}")
        ok = z3.Bool(f"pbhc_ok_{st.steps}")
        clen = z3.BitVec(f"pbhc_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(clen, cap))
        st.regs[0] = z3.If(ok, clen, bv64(-14))
    else:
        _ch_pack(st, target, obs)


def _ch_pack_zdyn(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_zlib_compress_dyn":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"pzd_r_0x{pc:x}", "raw")
        _chk(st, st.regs[2], st.regs[3], True, obs, f"pzd_c_0x{pc:x}", "scratch")
        _chk(st, st.regs[4], bv64(65536), True, obs, f"pzd_h_0x{pc:x}", "scratch")
        _chk(st, st.regs[5], bv64(11008), True, obs, f"pzd_w_0x{pc:x}", "scratch")
        cap = st.regs[3]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"pzdc_{st.steps}")
        ok = z3.Bool(f"pzdc_ok_{st.steps}")
        clen = z3.BitVec(f"pzdc_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(clen, cap))
        st.regs[0] = z3.If(ok, clen, bv64(-14))
    else:
        _ch_pack(st, target, obs)


register_spec(ProofSpec(
    name="mako_devnet_pack_brotli_huff_blob",
    setup=_setup_pack,
    precond=_pre_pack,
    call_handler=_ch_pack_bhuff,
    postcond=_post_pack,
))
register_spec(ProofSpec(
    name="mako_devnet_pack_zlib_dyn_blob",
    setup=_setup_pack,
    precond=_pre_pack,
    call_handler=_ch_pack_zdyn,
    postcond=_post_pack,
))
