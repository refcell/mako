"""100% formal machine-code proofs for src/consensus/derive/da_providers.S (14 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_BOUNDS = bv64(-4)
_ERR_NOT_FOUND = bv64(-13)

_CDEPTH_HEAD, _CDEPTH_DEPTH, _CDEPTH_FILT, _CDEPTH_SIZE = 0, 8, 16, 24
_BINFO_NUMBER, _BINFO_SIZE = 64, 80
_BSIDE_PTR, _BSIDE_COMMIT, _BSIDE_SIZE = 0, 16, 112
_MAX_BLOBS = 64
_KZG_VER = 1
_VHASH_LEN = 32

_BV_ALLOW = z3.BitVec("dp_allow", 64)
_BV_CHK = z3.BitVec("dp_chk", 64)
_BV_EQ = z3.BitVec("dp_eq", 64)
_BV_VH = z3.BitVec("dp_vh", 64)
_BV_FM = z3.BitVec("dp_fm", 64)
_BV_BPTR = z3.BitVec("dp_bptr", 64)
_BV_BDEC = z3.BitVec("dp_bdec", 64)


def _check_slice(
    st: SymState,
    addr: z3.BitVecRef,
    size: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    lo = st.stack_top - bv64(st.stack_limit)
    in_stk = z3.And(z3.UGE(addr, lo), z3.ULE(addr + size, st.stack_top))
    conds = [in_stk]
    for reg in st.regions:
        if writable and not reg.writable:
            continue
        conds.append(z3.And(z3.UGE(addr, reg.base), z3.ULE(addr + size, reg.base + reg.length)))
    cond = z3.Or(size == bv64(0), z3.Or(*conds))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((tag, z3.Implies(pcond, cond)))


def _make_call_handler():
    def _handler(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_confdepth_allow_number":
            check_mem_access(st, st.regs[0], _CDEPTH_SIZE, False, obligations, "cd_allow")
            res = _BV_ALLOW
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            clobber_caller_saved(st, f"cdal_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_confdepth_check_number":
            check_mem_access(st, st.regs[0], _CDEPTH_SIZE, True, obligations, "cd_chk")
            res = _BV_CHK
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_NOT_FOUND))
            clobber_caller_saved(st, f"cdch_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_eip4844_kzg_to_versioned_hash":
            check_mem_access(st, st.regs[0], 32, True, obligations, "kzg_out")
            check_mem_access(st, st.regs[1], 48, False, obligations, "kzg_in")
            clobber_caller_saved(st, f"kzg_{st.steps}")
            return
        if target == "mako_u256_eq":
            check_mem_access(st, st.regs[0], 32, False, obligations, "eq_a")
            check_mem_access(st, st.regs[1], 32, False, obligations, "eq_b")
            res = _BV_EQ
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            clobber_caller_saved(st, f"eq_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_blob_sidecar_verify_hash":
            check_mem_access(st, st.regs[0], _BSIDE_SIZE, False, obligations, "vh_sc")
            check_mem_access(st, st.regs[1], _VHASH_LEN, False, obligations, "vh_exp")
            res = _BV_VH
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
            clobber_caller_saved(st, f"vh_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_blob_sidecar_find_match":
            cnt = st.regs[1]
            rd_sz = z3.If(z3.ULE(cnt, bv64(_MAX_BLOBS)), cnt * bv64(_BSIDE_SIZE), bv64(0))
            _check_slice(st, st.regs[0], rd_sz, False, obligations, "fm_scs")
            check_mem_access(st, st.regs[2], _VHASH_LEN, False, obligations, "fm_exp")
            res = _BV_FM
            st.path_conds.append(
                z3.Or(z3.ULT(res, cnt), res == _ERR_NOT_FOUND, res == _ERR_INVALID)
            )
            clobber_caller_saved(st, f"fm_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_blob_sidecar_get_ptr":
            cnt = st.regs[1]
            rd_sz = z3.If(z3.ULE(cnt, bv64(_MAX_BLOBS)), cnt * bv64(_BSIDE_SIZE), bv64(0))
            _check_slice(st, st.regs[0], rd_sz, False, obligations, "gp_scs")
            clobber_caller_saved(st, f"gp_{st.steps}")
            st.regs[0] = _BV_BPTR
            return
        if target == "mako_blob_decode":
            _check_slice(st, st.regs[0], st.regs[1], True, obligations, "bdec_out")
            res = _BV_BDEC
            st.path_conds.append(
                z3.Or(z3.ULE(res, bv64(130044)), res == _ERR_INVALID, res == _ERR_BOUNDS)
            )
            clobber_caller_saved(st, f"bdec_{st.steps}")
            st.regs[0] = res
            return
        raise AssertionError(f"unexpected call target: {target}")

    return _handler


# ==============================================================================
# 1-7. ConfDepth L1 confirmation-depth filter
# ==============================================================================


def _setup_cd_w(st: SymState) -> None:
    cd = bv64(0x10000000)
    st.regs[0] = cd
    st.regions.append(MemRegion("cd", cd, bv64(_CDEPTH_SIZE), writable=True))


def _setup_cd_ro(st: SymState) -> None:
    cd = bv64(0x10000000)
    st.regs[0] = cd
    st.regions.append(MemRegion("cd", cd, bv64(_CDEPTH_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_confdepth_init",
    setup=_setup_cd_w,
    postcond=lambda e, st: z3.And(
        st.regs[0] == _OK,
        load_le(st.mem, e.regs[0] + bv64(_CDEPTH_HEAD), 8) == bv64(0),
        load_le(st.mem, e.regs[0] + bv64(_CDEPTH_DEPTH), 8) == e.regs[1],
        load_le(st.mem, e.regs[0] + bv64(_CDEPTH_FILT), 8) == bv64(0),
    ),
))

register_spec(ProofSpec(
    name="mako_confdepth_set_head",
    setup=_setup_cd_w,
    postcond=lambda e, st: z3.And(
        st.regs[0] == _OK,
        load_le(st.mem, e.regs[0] + bv64(_CDEPTH_HEAD), 8) == e.regs[1],
    ),
))

register_spec(ProofSpec(
    name="mako_confdepth_set_depth",
    setup=_setup_cd_w,
    postcond=lambda e, st: z3.And(
        st.regs[0] == _OK,
        load_le(st.mem, e.regs[0] + bv64(_CDEPTH_DEPTH), 8) == e.regs[1],
    ),
))


def _post_safe_tip(e: SymState, st: SymState) -> z3.BoolRef:
    h = load_le(e.mem, e.regs[0] + bv64(_CDEPTH_HEAD), 8)
    d = load_le(e.mem, e.regs[0] + bv64(_CDEPTH_DEPTH), 8)
    return st.regs[0] == z3.If(z3.Or(h == bv64(0), z3.ULT(h, d)), bv64(0), h - d)


register_spec(ProofSpec(
    name="mako_confdepth_safe_tip",
    setup=_setup_cd_ro,
    postcond=_post_safe_tip,
))


def _post_allow_num(e: SymState, st: SymState) -> z3.BoolRef:
    h = load_le(e.mem, e.regs[0] + bv64(_CDEPTH_HEAD), 8)
    d = load_le(e.mem, e.regs[0] + bv64(_CDEPTH_DEPTH), 8)
    n = e.regs[1]
    allow = z3.Or(d == bv64(0), h == bv64(0), z3.And(z3.UGE(h, n), z3.UGE(h - n, d)))
    return st.regs[0] == z3.If(allow, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_confdepth_allow_number",
    setup=_setup_cd_ro,
    postcond=_post_allow_num,
))


def _post_chk_num(e: SymState, st: SymState) -> z3.BoolRef:
    f0 = load_le(e.mem, e.regs[0] + bv64(_CDEPTH_FILT), 8)
    f1 = load_le(st.mem, e.regs[0] + bv64(_CDEPTH_FILT), 8)
    return z3.Or(
        z3.And(st.regs[0] == _OK, f1 == f0),
        z3.And(st.regs[0] == _ERR_NOT_FOUND, f1 == f0 + bv64(1)),
    )


register_spec(ProofSpec(
    name="mako_confdepth_check_number",
    setup=_setup_cd_w,
    postcond=_post_chk_num,
    call_handler=_make_call_handler(),
))


def _setup_cd_blk(st: SymState) -> None:
    cd, blk = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = cd, blk
    st.regions.append(MemRegion("cd", cd, bv64(_CDEPTH_SIZE), writable=True))
    st.regions.append(MemRegion("blk", blk, bv64(_BINFO_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_confdepth_check_block",
    setup=_setup_cd_blk,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_NOT_FOUND),
    call_handler=_make_call_handler(),
))


# ==============================================================================
# 8-14. Beacon slot & EIP-4844 Blob Sidecar KZG versioned-hash validation
# ==============================================================================


def _post_beacon_slot(e: SymState, st: SymState) -> z3.BoolRef:
    gen, intv, ts = e.regs[0], e.regs[1], e.regs[2]
    bad = z3.Or(intv == bv64(0), z3.ULT(ts, gen))
    return z3.And(
        z3.Implies(bad, z3.And(st.regs[0] == _ERR_INVALID, st.regs[1] == bv64(0))),
        z3.Implies(
            z3.Not(bad),
            z3.And(st.regs[0] == _OK, st.regs[1] == z3.UDiv(ts - gen, intv)),
        ),
    )


register_spec(ProofSpec(
    name="mako_beacon_slot_for_time",
    setup=lambda st: None,
    postcond=_post_beacon_slot,
))


def _setup_vhash(st: SymState) -> None:
    vh = bv64(0x10000000)
    st.regs[0] = vh
    st.regions.append(MemRegion("vhash", vh, bv64(_VHASH_LEN), writable=False))


register_spec(ProofSpec(
    name="mako_blob_vhash_is_kzg",
    setup=_setup_vhash,
    postcond=lambda e, st: st.regs[0] == z3.If(
        load_le(e.mem, e.regs[0], 1) == z3.BitVecVal(_KZG_VER, 8), bv64(1), bv64(0)
    ),
))


def _setup_verify_hash(st: SymState) -> None:
    sc, exp = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = sc, exp
    st.regions.append(MemRegion("sidecar", sc, bv64(_BSIDE_SIZE), writable=False))
    st.regions.append(MemRegion("expected", exp, bv64(_VHASH_LEN), writable=False))


register_spec(ProofSpec(
    name="mako_blob_sidecar_verify_hash",
    setup=_setup_verify_hash,
    postcond=lambda e, st: z3.And(
        z3.Implies(
            load_le(e.mem, e.regs[1], 1) != z3.BitVecVal(_KZG_VER, 8),
            st.regs[0] == _ERR_INVALID,
        ),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
    ),
    call_handler=_make_call_handler(),
))


def _setup_get_ptr(st: SymState) -> None:
    scs = bv64(0x10000000)
    st.regs[0] = scs
    st.regions.append(MemRegion("sidecars", scs, bv64(_MAX_BLOBS * _BSIDE_SIZE), writable=False))


def _post_get_ptr(e: SymState, st: SymState) -> z3.BoolRef:
    scs, cnt, idx = e.regs[0], e.regs[1], e.regs[2]
    valid = z3.And(z3.ULE(cnt, bv64(_MAX_BLOBS)), z3.ULT(idx, cnt))
    return z3.And(
        z3.Implies(z3.Not(valid), st.regs[0] == bv64(0)),
        z3.Implies(valid, st.regs[0] == load_le(e.mem, scs + idx * bv64(_BSIDE_SIZE), 8)),
    )


register_spec(ProofSpec(
    name="mako_blob_sidecar_get_ptr",
    setup=_setup_get_ptr,
    postcond=_post_get_ptr,
))


def _setup_find_match(st: SymState) -> None:
    scs, exp = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[2] = scs, exp
    st.regions.append(MemRegion("sidecars", scs, bv64(_MAX_BLOBS * _BSIDE_SIZE), writable=False))
    st.regions.append(MemRegion("expected", exp, bv64(_VHASH_LEN), writable=False))


def _inv_find_match(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.sp - bv64(64)
    idx = st.regs[22]
    return z3.And(
        st.sp == sp_f,
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(e.regs[1], bv64(_MAX_BLOBS)),
        load_le(e.mem, e.regs[2], 1) == z3.BitVecVal(_KZG_VER, 8),
        z3.ULE(idx, e.regs[1]),
        st.regs[23] == e.regs[0] + idx * bv64(_BSIDE_SIZE),
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp_f + bv64(48), 8) == e.regs[23],
    )


def _post_find_match(e: SymState, st: SymState) -> z3.BoolRef:
    cnt = e.regs[1]
    b0 = load_le(e.mem, e.regs[2], 1)
    ok = z3.And(z3.ULE(cnt, bv64(_MAX_BLOBS)), b0 == z3.BitVecVal(_KZG_VER, 8))
    return z3.And(
        z3.Implies(z3.UGT(cnt, bv64(_MAX_BLOBS)), st.regs[0] == _ERR_BOUNDS),
        z3.Implies(
            z3.And(z3.ULE(cnt, bv64(_MAX_BLOBS)), b0 != z3.BitVecVal(_KZG_VER, 8)),
            st.regs[0] == _ERR_INVALID,
        ),
        z3.Implies(ok, z3.Or(z3.ULT(st.regs[0], cnt), st.regs[0] == _ERR_NOT_FOUND)),
    )


register_spec(ProofSpec(
    name="mako_blob_sidecar_find_match",
    setup=_setup_find_match,
    postcond=_post_find_match,
    call_handler=_make_call_handler(),
    loops=(
        LoopInvariant(
            label=".Lbsfm_loop",
            invariant=_inv_find_match,
            variant=lambda e, st: e.regs[1] - st.regs[22],
            havoc_regs=tuple(list(range(19)) + [22, 23]),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_filter(st: SymState) -> None:
    out, scs, hashes = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[3] = out, scs, hashes
    st.regions.append(MemRegion("out_blobs", out, bv64(_MAX_BLOBS * 8), writable=True))
    st.regions.append(MemRegion("sidecars", scs, bv64(_MAX_BLOBS * _BSIDE_SIZE), writable=False))
    st.regions.append(MemRegion("hashes", hashes, bv64(_MAX_BLOBS * _VHASH_LEN), writable=False))


def _inv_filter(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.sp - bv64(80)
    j = st.regs[24]
    return z3.And(
        st.sp == sp_f,
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.ULE(e.regs[2], bv64(_MAX_BLOBS)),
        z3.ULE(e.regs[4], bv64(_MAX_BLOBS)),
        z3.ULE(j, e.regs[4]),
        st.regs[25] == e.regs[0] + (j << 3),
        st.regs[26] == e.regs[3] + (j << 5),
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp_f + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp_f + bv64(56), 8) == e.regs[24],
        load_le(st.mem, sp_f + bv64(64), 8) == e.regs[25],
        load_le(st.mem, sp_f + bv64(72), 8) == e.regs[26],
    )


def _post_filter(e: SymState, st: SymState) -> z3.BoolRef:
    oob = z3.Or(
        z3.UGT(e.regs[2], bv64(_MAX_BLOBS)),
        z3.UGT(e.regs[4], bv64(_MAX_BLOBS)),
    )
    ok_res = z3.Or(
        st.regs[0] == e.regs[4],
        st.regs[0] == _ERR_NOT_FOUND,
        st.regs[0] == _ERR_INVALID,
    )
    return z3.And(
        z3.Implies(oob, st.regs[0] == _ERR_BOUNDS),
        z3.Implies(z3.Not(oob), ok_res),
    )


register_spec(ProofSpec(
    name="mako_blob_filter_and_validate",
    setup=_setup_filter,
    postcond=_post_filter,
    call_handler=_make_call_handler(),
    loops=(
        LoopInvariant(
            label=".Lbfv_loop",
            invariant=_inv_filter,
            variant=lambda e, st: e.regs[4] - st.regs[24],
            havoc_regs=tuple(list(range(19)) + [24, 25, 26]),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_sidecar_dec(st: SymState) -> None:
    out, cap, sc, exp = bv64(0x10000000), st.regs[1], bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[2], st.regs[3] = out, sc, exp
    st.path_conds.append(z3.ULE(cap, bv64(1 << 20)))
    st.regions.append(MemRegion("out_raw", out, cap, writable=True))
    st.regions.append(MemRegion("sidecar", sc, bv64(_BSIDE_SIZE), writable=False))
    st.regions.append(MemRegion("expected", exp, bv64(_VHASH_LEN), writable=False))


register_spec(ProofSpec(
    name="mako_blob_sidecar_decode",
    setup=_setup_sidecar_dec,
    postcond=lambda e, st: z3.Or(
        z3.ULE(st.regs[0], bv64(130044)),
        st.regs[0] == _ERR_INVALID,
        st.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_make_call_handler(),
))
