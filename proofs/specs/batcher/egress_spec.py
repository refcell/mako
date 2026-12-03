"""100% formal machine-code proofs for multi-blob EIP-4844 DA Egress & fee selector."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

BLOB_CAP = 130043
BLOB_BYTES = 131072
BLOB_MAX_DATA = 130044
BLOB_RAW_SIZE = 130048
MAX_BLOBS = 6
BASE_GAS = 21000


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
        z3.Array(f"emem_{st.steps}", BV64, BV8),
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
# 1. Calldata Gas, 128-bit Arithmetic, Blobs Needed, DA Selector
# ---------------------------------------------------------------------------
def _setup_cd_gas(st: SymState) -> None:
    st.regions.append(MemRegion("data", st.regs[0], st.regs[1], writable=False))


def _pre_cd_gas(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[1], bv64(1 << 30))


def _inv_cd_gas(e: SymState, st: SymState) -> z3.BoolRef:
    i = st.regs[3]
    g = st.regs[2]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        z3.ULE(i, e.regs[1]),
        z3.UGE(g, bv64(BASE_GAS) + i * bv64(4)),
        z3.ULE(g, bv64(BASE_GAS) + i * bv64(16)),
        st.mem.eq_mem(e.mem),
    )


def _var_cd_gas(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[3]


def _post_cd_gas(e: SymState, r: SymState) -> z3.BoolRef:
    n = e.regs[1]
    return z3.And(
        z3.UGE(r.regs[0], bv64(BASE_GAS) + n * bv64(4)),
        z3.ULE(r.regs[0], bv64(BASE_GAS) + n * bv64(16)),
        r.mem.eq_mem(e.mem),
    )


def _post_mul128(e: SymState, r: SymState) -> z3.BoolRef:
    prod = z3.ZeroExt(64, e.regs[0]) * z3.ZeroExt(64, e.regs[1])
    return z3.And(
        r.regs[0] == z3.Extract(63, 0, prod),
        r.regs[1] == z3.Extract(127, 64, prod),
        r.mem.eq_mem(e.mem),
    )


def _post_u128_le(e: SymState, r: SymState) -> z3.BoolRef:
    a = z3.Concat(e.regs[1], e.regs[0])
    b = z3.Concat(e.regs[3], e.regs[2])
    return z3.And(r.regs[0] == z3.If(z3.ULE(a, b), bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _post_blobs_needed(e: SymState, r: SymState) -> z3.BoolRef:
    p, mx = e.regs[0], e.regs[1]
    valid_mx = z3.And(z3.UGE(mx, bv64(1)), z3.ULE(mx, bv64(MAX_BLOBS)))
    max_cap = mx * bv64(BLOB_CAP)
    return z3.And(
        z3.Implies(z3.Not(valid_mx), r.regs[0] == bv64(-1)),
        z3.Implies(z3.And(valid_mx, p == bv64(0)), r.regs[0] == bv64(0)),
        z3.Implies(z3.And(valid_mx, z3.UGT(p, max_cap)), r.regs[0] == bv64(-14)),
        z3.Implies(
            z3.And(valid_mx, z3.UGT(p, bv64(0)), z3.ULE(p, max_cap)),
            z3.And(
                z3.UGE(r.regs[0], bv64(1)),
                z3.ULE(r.regs[0], mx),
                z3.ULE(p, r.regs[0] * bv64(BLOB_CAP)),
                z3.UGT(p, (r.regs[0] - bv64(1)) * bv64(BLOB_CAP)),
            ),
        ),
        r.mem.eq_mem(e.mem),
    )


_M128_LO = z3.Function("eg_mul128_lo", BV64, BV64, BV64)
_M128_HI = z3.Function("eg_mul128_hi", BV64, BV64, BV64)


def _ch_choose_da(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_egress_blobs_needed":
        mx = st.regs[1]
        clobber_caller_saved(st, f"bn_{st.steps}")
        ok = z3.Bool(f"bn_ok_{st.steps}")
        nb = z3.BitVec(f"bn_n_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(nb, bv64(1)), z3.ULE(nb, bv64(MAX_BLOBS))))
        st.regs[0] = z3.If(ok, nb, bv64(-14))
    elif target == "mako_egress_u64_mul128":
        a, b = st.regs[0], st.regs[1]
        clobber_caller_saved(st, f"m128_{st.steps}")
        st.regs[0] = _M128_LO(a, b)
        st.regs[1] = _M128_HI(a, b)
    elif target == "mako_egress_u128_le":
        a = z3.Concat(st.regs[1], st.regs[0])
        b = z3.Concat(st.regs[3], st.regs[2])
        clobber_caller_saved(st, f"le128_{st.steps}")
        st.regs[0] = z3.If(z3.ULE(a, b), bv64(1), bv64(0))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_choose_da(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1))


# ---------------------------------------------------------------------------
# 2. Multi-Blob EIP-4844 Packer & Unpacker
# ---------------------------------------------------------------------------
def _setup_pack_mb(st: SymState) -> None:
    st.regions.extend([
        MemRegion("frames", st.regs[0], st.regs[1], writable=False),
        MemRegion("blobs", st.regs[2], st.regs[3] * bv64(BLOB_BYTES), writable=True),
        MemRegion("scratch", st.regs[4], bv64(BLOB_BYTES), writable=True),
    ])


def _pre_pack_mb(st: SymState) -> z3.BoolRef:
    blen = st.regs[3] * bv64(BLOB_BYTES)
    return z3.And(
        z3.UGE(st.regs[3], bv64(1)),
        z3.ULE(st.regs[3], bv64(MAX_BLOBS)),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        _disjoint(st.regs[0], st.regs[1], st.regs[2], blen),
        _disjoint(st.regs[0], st.regs[1], st.regs[4], bv64(BLOB_BYTES)),
        _disjoint(st.regs[2], blen, st.regs[4], bv64(BLOB_BYTES)),
    )


def _ch_pack_mb(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_egress_blobs_needed":
        p, mx = st.regs[0], st.regs[1]
        clobber_caller_saved(st, f"pmbn_{st.steps}")
        ok = z3.Bool(f"pmbn_ok_{st.steps}")
        nb = z3.BitVec(f"pmbn_n_{st.steps}", 64)
        st.path_conds.append(z3.Implies(
            ok,
            z3.And(z3.ULE(nb, mx), z3.ULE(p, nb * bv64(BLOB_CAP))),
        ))
        st.regs[0] = z3.If(ok, nb, bv64(-14))
    elif target == "mako_channel_encode_v0_tx":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"pm_v0d_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], st.regs[3], False, obs, f"pm_v0s_0x{pc:x}", "frames")
        flen = st.regs[3]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"pmv0_{st.steps}")
        st.regs[0] = flen + bv64(1)
    elif target == "mako_batcher_blob_encode":
        _chk(st, st.regs[0], st.regs[1], False, obs, f"pm_bs_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], bv64(BLOB_BYTES), True, obs, f"pm_bd_0x{pc:x}", "blobs")
        slen = st.regs[1]
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"pmbe_{st.steps}")
        st.regs[0] = z3.If(z3.ULE(slen, bv64(BLOB_MAX_DATA)), bv64(BLOB_BYTES), bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_pack_mb(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.ULE(st.regs[24], e.regs[1]),
        z3.ULE(st.regs[25], e.regs[3]),
    )


def _var_pack_mb(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[24]


def _post_pack_mb(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[3]))


def _setup_unpack_mb(st: SymState) -> None:
    st.regions.extend([
        MemRegion("blobs", st.regs[0], st.regs[1] * bv64(BLOB_BYTES), writable=False),
        MemRegion("out", st.regs[2], st.regs[3], writable=True),
        MemRegion("scratch", st.regs[4], bv64(BLOB_BYTES), writable=True),
    ])


def _pre_unpack_mb(st: SymState) -> z3.BoolRef:
    blen = st.regs[1] * bv64(BLOB_BYTES)
    return z3.And(
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(MAX_BLOBS)),
        z3.ULE(st.regs[3], bv64(1 << 30)),
        _disjoint(st.regs[0], blen, st.regs[2], st.regs[3]),
        _disjoint(st.regs[0], blen, st.regs[4], bv64(BLOB_BYTES)),
        _disjoint(st.regs[2], st.regs[3], st.regs[4], bv64(BLOB_BYTES)),
    )


def _ch_unpack_mb(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    pc = st.pc
    if target == "mako_blob_decode":
        _chk(st, st.regs[0], st.regs[1], True, obs, f"um_d_0x{pc:x}", "scratch")
        _chk(st, st.regs[2], bv64(BLOB_BYTES), False, obs, f"um_b_0x{pc:x}", "blobs")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"umb_{st.steps}")
        ok = z3.Bool(f"umb_ok_{st.steps}")
        plen = z3.BitVec(f"umb_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(plen, bv64(BLOB_MAX_DATA)))
        st.regs[0] = z3.If(ok, plen, bv64(-1))
    elif target == "mako_batcher_load_u8":
        _chk(st, st.regs[0] + st.regs[1], bv64(1), False, obs, f"um_u8_0x{pc:x}", "scratch")
        clobber_caller_saved(st, f"umu8_{st.steps}")
        b = z3.BitVec(f"umu8_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target == "mako_batcher_memcpy":
        _chk(st, st.regs[0], st.regs[2], True, obs, f"um_cd_0x{pc:x}", "out")
        _chk(st, st.regs[1], st.regs[2], False, obs, f"um_cs_0x{pc:x}", "scratch")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"umcp_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_unpack_mb(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.ULE(st.regs[24], e.regs[1]),
        z3.ULE(st.regs[25], e.regs[3]),
    )


def _var_unpack_mb(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[24]


def _post_unpack_mb(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], e.regs[3]))


# ---------------------------------------------------------------------------
# Spec Registrations
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_egress_calldata_gas",
    setup=_setup_cd_gas,
    precond=_pre_cd_gas,
    loops=(LoopInvariant(".Lecdg_loop", _inv_cd_gas, _var_cd_gas, (2, 3, 4, 5, 6)),),
    postcond=_post_cd_gas,
))
register_spec(ProofSpec(name="mako_egress_u64_mul128", postcond=_post_mul128))
register_spec(ProofSpec(name="mako_egress_u128_le", postcond=_post_u128_le))
register_spec(ProofSpec(
    name="mako_egress_blobs_needed",
    postcond=_post_blobs_needed,
))
register_spec(ProofSpec(
    name="mako_egress_choose_da_type",
    call_handler=_ch_choose_da,
    postcond=_post_choose_da,
))
register_spec(ProofSpec(
    name="mako_egress_pack_multi_blob",
    setup=_setup_pack_mb,
    precond=_pre_pack_mb,
    call_handler=_ch_pack_mb,
    loops=(LoopInvariant(
        ".Lepmb_loop", _inv_pack_mb, _var_pack_mb,
        (0, 1, 2, 3, 5, 24, 25, 26), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_pack_mb,
))
register_spec(ProofSpec(
    name="mako_egress_unpack_multi_blob",
    setup=_setup_unpack_mb,
    precond=_pre_unpack_mb,
    call_handler=_ch_unpack_mb,
    loops=(LoopInvariant(
        ".Leumb_loop", _inv_unpack_mb, _var_unpack_mb,
        (0, 1, 2, 5, 24, 25, 26), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_unpack_mb,
))
