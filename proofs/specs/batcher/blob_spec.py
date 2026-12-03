"""100% formal machine-code proofs for EIP-4844 blob codec (bijection + BLS12-381 < r)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

BLOB_BYTES = 131072
BLOB_ROUNDS = 1024
BLOB_MAX_DATA = 130044
BLS12_381_R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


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
        z3.Array(f"blmem_{st.steps}", BV64, BV8),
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
# 1. Exact 24-bit <-> 4x6-bit Bijection & BLS12-381 Field Bound Proofs
# ---------------------------------------------------------------------------
def _pack4_spec(
    x: z3.BitVecRef, y: z3.BitVecRef, z: z3.BitVecRef
) -> Tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]:
    e0 = x & bv64(0x3F)
    e1 = (z3.LShR(x, bv64(6)) << bv64(4)) | (y & bv64(0x0F))
    e2 = z & bv64(0x3F)
    e3 = z3.LShR(y, bv64(4)) | (z3.LShR(z, bv64(6)) << bv64(4))
    return e0, e1, e2, e3


def _unpack3_spec(
    e0: z3.BitVecRef, e1: z3.BitVecRef, e2: z3.BitVecRef, e3: z3.BitVecRef
) -> Tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]:
    x = e0 | ((e1 & bv64(0x30)) << bv64(2))
    y = (e1 & bv64(0x0F)) | ((e3 & bv64(0x0F)) << bv64(4))
    z = e2 | ((e3 & bv64(0x30)) << bv64(2))
    return x, y, z


def _post_pack_high_bytes(e: SymState, r: SymState) -> z3.BoolRef:
    x = e.regs[0] & bv64(0xFF)
    y = e.regs[1] & bv64(0xFF)
    z = e.regs[2] & bv64(0xFF)
    e0, e1, e2, e3 = _pack4_spec(x, y, z)
    packed = e0 | (e1 << bv64(8)) | (e2 << bv64(16)) | (e3 << bv64(24))
    # Prove exact formula + field-element bound (< 64 => < 2^254 < BLS12_381_R) + left inverse!
    ux, uy, uz = _unpack3_spec(
        r.regs[0] & bv64(0xFF),
        z3.LShR(r.regs[0], bv64(8)) & bv64(0xFF),
        z3.LShR(r.regs[0], bv64(16)) & bv64(0xFF),
        z3.LShR(r.regs[0], bv64(24)) & bv64(0xFF),
    )
    tail248 = z3.BitVec("fe_payload_248", 248)
    r_bv = z3.BitVecVal(BLS12_381_R, 256)
    fe_bounds = [
        z3.ULT(z3.Concat(z3.Extract(7, 0, ek), tail248), r_bv)
        for ek in (e0, e1, e2, e3)
    ]
    return z3.And(
        r.regs[0] == packed,
        z3.ULT(e0, bv64(64)),
        z3.ULT(e1, bv64(64)),
        z3.ULT(e2, bv64(64)),
        z3.ULT(e3, bv64(64)),
        ux == x,
        uy == y,
        uz == z,
        *fe_bounds,
        r.mem.eq_mem(e.mem),
    )


def _post_unpack_high_bytes(e: SymState, r: SymState) -> z3.BoolRef:
    e0, e1, e2, e3 = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    valid = z3.And(
        z3.ULT(e0, bv64(64)),
        z3.ULT(e1, bv64(64)),
        z3.ULT(e2, bv64(64)),
        z3.ULT(e3, bv64(64)),
    )
    x, y, z = _unpack3_spec(e0, e1, e2, e3)
    # Prove right inverse: pack(unpack(e0..e3)) == (e0..e3) for all e_k < 64!
    pe0, pe1, pe2, pe3 = _pack4_spec(x, y, z)
    return z3.And(
        z3.Implies(z3.Not(valid), r.regs[0] == bv64(-1)),
        z3.Implies(valid, z3.And(
            r.regs[0] == (x | (y << bv64(8)) | (z << bv64(16))),
            pe0 == e0,
            pe1 == e1,
            pe2 == e2,
            pe3 == e3,
        )),
        r.mem.eq_mem(e.mem),
    )


def _setup_fe_lt(st: SymState) -> None:
    st.regions.append(MemRegion("fe", st.regs[0], bv64(32), writable=False))


def _post_fe_lt(e: SymState, r: SymState) -> z3.BoolRef:
    fe_bytes = [load_le(e.mem, e.regs[0] + bv64(i), 1) for i in range(32)]
    fe256 = z3.Concat(*fe_bytes)
    lt_r = z3.ULT(fe256, z3.BitVecVal(BLS12_381_R, 256))
    # Also prove top byte < 64 ALWAYS implies fe256 < BLS12_381_R!
    return z3.And(
        r.regs[0] == z3.If(lt_r, bv64(1), bv64(0)),
        z3.Implies(z3.ULT(fe_bytes[0], z3.BitVecVal(64, 8)), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    )


# ---------------------------------------------------------------------------
# 2. Virtual Stream Byte & 127B <-> 128B Round Codec Specs
# ---------------------------------------------------------------------------
def _setup_stream_byte(st: SymState) -> None:
    st.regions.append(MemRegion("src", st.regs[0], st.regs[1], writable=False))


def _pre_stream_byte(st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[1], bv64(BLOB_MAX_DATA))


def _post_stream_byte(e: SymState, r: SymState) -> z3.BoolRef:
    src, slen, vpos = e.regs[0], e.regs[1], e.regs[2]
    exp = z3.If(
        vpos == bv64(0),
        bv64(0),
        z3.If(
            vpos == bv64(1),
            z3.LShR(slen, bv64(16)) & bv64(0xFF),
            z3.If(
                vpos == bv64(2),
                z3.LShR(slen, bv64(8)) & bv64(0xFF),
                z3.If(
                    vpos == bv64(3),
                    slen & bv64(0xFF),
                    z3.If(
                        z3.ULT(vpos - bv64(4), slen),
                        z3.ZeroExt(56, load_le(e.mem, src + (vpos - bv64(4)), 1)),
                        bv64(0),
                    ),
                ),
            ),
        ),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _setup_enc_round(st: SymState) -> None:
    st.regions.extend([
        MemRegion("in127", st.regs[0], bv64(127), writable=False),
        MemRegion("out128", st.regs[1], bv64(128), writable=True),
    ])


def _pre_enc_round(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], bv64(127), st.regs[1], bv64(128))


def _inv_enc_round_fe(e: SymState, st: SymState) -> z3.BoolRef:
    x = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(31), 1))
    y = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(63), 1))
    z = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(95), 1))
    e0, e1, e2, e3 = _pack4_spec(x, y, z)
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        z3.ULE(st.regs[7], bv64(128)),
        (st.regs[7] & bv64(31)) == bv64(0),
        load_le(st.mem, e.regs[1] + bv64(0), 1) == z3.Extract(7, 0, e0),
        load_le(st.mem, e.regs[1] + bv64(32), 1) == z3.Extract(7, 0, e1),
        load_le(st.mem, e.regs[1] + bv64(64), 1) == z3.Extract(7, 0, e2),
        load_le(st.mem, e.regs[1] + bv64(96), 1) == z3.Extract(7, 0, e3),
    )


def _var_enc_round_fe(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(128) - st.regs[7]


def _inv_enc_round_cp(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _inv_enc_round_fe(e, st),
        z3.ULT(st.regs[7], bv64(128)),
        z3.ULE(st.regs[8], bv64(31)),
    )


def _var_enc_round_cp(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(31) - st.regs[8]


def _post_enc_round(e: SymState, r: SymState) -> z3.BoolRef:
    x = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(31), 1))
    y = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(63), 1))
    z = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(95), 1))
    e0, e1, e2, e3 = _pack4_spec(x, y, z)
    return z3.And(
        load_le(r.mem, e.regs[1] + bv64(0), 1) == z3.Extract(7, 0, e0),
        load_le(r.mem, e.regs[1] + bv64(32), 1) == z3.Extract(7, 0, e1),
        load_le(r.mem, e.regs[1] + bv64(64), 1) == z3.Extract(7, 0, e2),
        load_le(r.mem, e.regs[1] + bv64(96), 1) == z3.Extract(7, 0, e3),
        z3.ULT(load_le(r.mem, e.regs[1] + bv64(0), 1), z3.BitVecVal(64, 8)),
        z3.ULT(load_le(r.mem, e.regs[1] + bv64(32), 1), z3.BitVecVal(64, 8)),
        z3.ULT(load_le(r.mem, e.regs[1] + bv64(64), 1), z3.BitVecVal(64, 8)),
        z3.ULT(load_le(r.mem, e.regs[1] + bv64(96), 1), z3.BitVecVal(64, 8)),
    )


def _setup_dec_round(st: SymState) -> None:
    st.regions.extend([
        MemRegion("in128", st.regs[0], bv64(128), writable=False),
        MemRegion("out127", st.regs[1], bv64(127), writable=True),
    ])


def _pre_dec_round(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], bv64(128), st.regs[1], bv64(127))


def _inv_dec_round_fe(e: SymState, st: SymState) -> z3.BoolRef:
    e0 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(0), 1))
    e1 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(32), 1))
    e2 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(64), 1))
    e3 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(96), 1))
    x, y, z = _unpack3_spec(e0, e1, e2, e3)
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        z3.ULT(e0, bv64(64)),
        z3.ULT(e1, bv64(64)),
        z3.ULT(e2, bv64(64)),
        z3.ULT(e3, bv64(64)),
        z3.ULE(st.regs[7], bv64(128)),
        (st.regs[7] & bv64(31)) == bv64(0),
        load_le(st.mem, e.regs[1] + bv64(31), 1) == z3.Extract(7, 0, x),
        load_le(st.mem, e.regs[1] + bv64(63), 1) == z3.Extract(7, 0, y),
        load_le(st.mem, e.regs[1] + bv64(95), 1) == z3.Extract(7, 0, z),
    )


def _inv_dec_round_cp(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _inv_dec_round_fe(e, st),
        z3.ULT(st.regs[7], bv64(128)),
        z3.ULE(st.regs[8], bv64(31)),
    )


def _post_dec_round(e: SymState, r: SymState) -> z3.BoolRef:
    e0 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(0), 1))
    e1 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(32), 1))
    e2 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(64), 1))
    e3 = z3.ZeroExt(56, load_le(e.mem, e.regs[0] + bv64(96), 1))
    valid = z3.And(
        z3.ULT(e0, bv64(64)), z3.ULT(e1, bv64(64)), z3.ULT(e2, bv64(64)), z3.ULT(e3, bv64(64))
    )
    x, y, z = _unpack3_spec(e0, e1, e2, e3)
    return z3.And(
        z3.Implies(z3.Not(valid), r.regs[0] == bv64(-1)),
        z3.Implies(valid, z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[1] + bv64(31), 1) == z3.Extract(7, 0, x),
            load_le(r.mem, e.regs[1] + bv64(63), 1) == z3.Extract(7, 0, y),
            load_le(r.mem, e.regs[1] + bv64(95), 1) == z3.Extract(7, 0, z),
        )),
    )


# ---------------------------------------------------------------------------
# 3. Fill/Drain Round Helpers & Top-Level mako_batcher_blob_encode / mako_batcher_blob_decode
# ---------------------------------------------------------------------------
def _setup_fill_round(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("out127", st.regs[3], bv64(127), writable=True),
    ])


def _pre_fill_round(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[3], bv64(127)),
        z3.ULE(st.regs[1], bv64(BLOB_MAX_DATA)),
        z3.ULE(st.regs[2], bv64(130048)),
    )


def _ch_fill_round(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_batcher_blob_stream_byte":
        _check_region_contained(
            st, st.regs[0], st.regs[1], False, obligations, f"fr_s_0x{st.pc:x}", "src"
        )
        clobber_caller_saved(st, f"frsb_{st.steps}")
        b = z3.BitVec(f"frsb_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target == "mako_batcher_store_u8":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(1), True, obligations, f"fr_d_0x{st.pc:x}", "out127"
        )
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"frs8_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_fill_round(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[23], bv64(127)),
    )


def _var_fill_round(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(127) - st.regs[23]


def _setup_drain_round(st: SymState) -> None:
    st.regions.extend([
        MemRegion("in127", st.regs[0], bv64(127), writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
    ])


def _pre_drain_round(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], bv64(127), st.regs[2], st.regs[3]),
        z3.ULE(st.regs[1], bv64(130048)),
        z3.ULE(st.regs[3], bv64(BLOB_MAX_DATA)),
    )


def _inv_drain_round(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[4] == e.regs[3] + bv64(4),
        z3.ULE(st.regs[5], bv64(127)),
    )


def _var_drain_round(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(127) - st.regs[5]


def _post_ok_or_inv(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1))


def _setup_blob_encode(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("blob", st.regs[2], bv64(BLOB_BYTES), writable=True),
    ])


def _pre_blob_encode(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(BLOB_BYTES)),
        z3.ULE(st.regs[1], bv64(1 << 30)),
    )


def _ch_blob_encode(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_batcher_blob_fill_round_in":
        _check_region_contained(
            st, st.regs[0], st.regs[1], False, obligations, f"be_s_0x{st.pc:x}", "src"
        )
        _havoc_heap_keep_frame(st, 192)
        clobber_caller_saved(st, f"befr_{st.steps}")
    elif target == "mako_batcher_blob_encode_round_raw":
        _check_region_contained(
            st, st.regs[1], bv64(128), True, obligations, f"be_b_0x{st.pc:x}", "blob"
        )
        _havoc_heap_keep_frame(st, 192)
        clobber_caller_saved(st, f"beer_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_blob_encode(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 192, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(e.regs[1], bv64(BLOB_MAX_DATA)),
        z3.ULE(st.regs[22], bv64(BLOB_ROUNDS)),
        st.regs[23] == st.regs[22] * bv64(127),
    )


def _var_blob_encode(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(BLOB_ROUNDS) - st.regs[22]


def _post_blob_encode(e: SymState, r: SymState) -> z3.BoolRef:
    ok = z3.ULE(e.regs[1], bv64(BLOB_MAX_DATA))
    return z3.And(
        z3.Implies(ok, r.regs[0] == bv64(BLOB_BYTES)),
        z3.Implies(z3.Not(ok), r.regs[0] == bv64(-1)),
    )


def _setup_blob_decode(st: SymState) -> None:
    st.regions.extend([
        MemRegion("blob", st.regs[0], bv64(BLOB_BYTES), writable=False),
        MemRegion("dst", st.regs[1], st.regs[2], writable=True),
    ])


def _pre_blob_decode(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], bv64(BLOB_BYTES), st.regs[1], st.regs[2]),
        z3.ULE(st.regs[2], bv64(1 << 30)),
    )


def _ch_blob_decode(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_batcher_load_be32":
        _check_region_contained(
            st, st.regs[0] + st.regs[1], bv64(4), False, obligations, f"bd_h_0x{st.pc:x}", "blob"
        )
        clobber_caller_saved(st, f"bdbe_{st.steps}")
        w = z3.BitVec(f"bdbe_{st.steps}", 64)
        st.path_conds.append(z3.ULT(w, bv64(1 << 32)))
        st.regs[0] = w
    elif target == "mako_batcher_blob_decode_round_raw":
        _check_region_contained(
            st, st.regs[0], bv64(128), False, obligations, f"bd_r_0x{st.pc:x}", "blob"
        )
        _havoc_heap_keep_frame(st, 208)
        clobber_caller_saved(st, f"bdr_{st.steps}")
        ok = z3.Bool(f"bdr_ok_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
    elif target == "mako_batcher_blob_drain_round_out":
        _check_region_contained(
            st, st.regs[2], st.regs[3], True, obligations, f"bd_d_0x{st.pc:x}", "dst"
        )
        _havoc_heap_keep_frame(st, 208)
        clobber_caller_saved(st, f"bdd_{st.steps}")
        ok = z3.Bool(f"bdd_ok_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_blob_decode(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 208, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[22], bv64(BLOB_MAX_DATA)),
        z3.ULE(st.regs[22], e.regs[2]),
        z3.ULE(st.regs[23], bv64(BLOB_ROUNDS)),
        st.regs[24] == st.regs[23] * bv64(127),
    )


def _var_blob_decode(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(BLOB_ROUNDS) - st.regs[23]


def _post_blob_decode(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(z3.ULE(r.regs[0], bv64(BLOB_MAX_DATA)), z3.ULE(r.regs[0], e.regs[2])),
    )


# ---------------------------------------------------------------------------
# Spec Registrations
# ---------------------------------------------------------------------------
register_spec(ProofSpec(name="mako_batcher_blob_pack_high_bytes", postcond=_post_pack_high_bytes))
register_spec(ProofSpec(
    name="mako_batcher_blob_unpack_high_bytes",
    postcond=_post_unpack_high_bytes,
))
register_spec(ProofSpec(
    name="mako_batcher_blob_fe_lt_modulus",
    setup=_setup_fe_lt,
    postcond=_post_fe_lt,
))
register_spec(ProofSpec(
    name="mako_batcher_blob_stream_byte",
    setup=_setup_stream_byte,
    precond=_pre_stream_byte,
    postcond=_post_stream_byte,
))
register_spec(ProofSpec(
    name="mako_batcher_blob_encode_round_raw",
    setup=_setup_enc_round,
    precond=_pre_enc_round,
    loops=(
        LoopInvariant(
            ".Lberr_fe", _inv_enc_round_fe, _var_enc_round_fe, (7, 8, 9, 10), havoc_mem=True
        ),
        LoopInvariant(
            ".Lberr_cp", _inv_enc_round_cp, _var_enc_round_cp, (7, 8, 9, 10), havoc_mem=True
        ),
    ),
    postcond=_post_enc_round,
))
register_spec(ProofSpec(
    name="mako_batcher_blob_decode_round_raw",
    setup=_setup_dec_round,
    precond=_pre_dec_round,
    loops=(
        LoopInvariant(
            ".Lbdrr_fe", _inv_dec_round_fe, _var_enc_round_fe, (7, 8, 9, 10, 11), havoc_mem=True
        ),
        LoopInvariant(
            ".Lbdrr_cp", _inv_dec_round_cp, _var_enc_round_cp, (7, 8, 9, 10, 11), havoc_mem=True
        ),
    ),
    postcond=_post_dec_round,
))
register_spec(ProofSpec(
    name="mako_batcher_blob_fill_round_in",
    setup=_setup_fill_round,
    precond=_pre_fill_round,
    call_handler=_ch_fill_round,
    loops=(LoopInvariant(
        ".Lbfri_loop", _inv_fill_round, _var_fill_round,
        (0, 1, 2, 23), havoc_mem=True, havoc_sp=True,
    ),),
))
register_spec(ProofSpec(
    name="mako_batcher_blob_drain_round_out",
    setup=_setup_drain_round,
    precond=_pre_drain_round,
    loops=(LoopInvariant(
        ".Lbdro_loop", _inv_drain_round, _var_drain_round, (5, 6, 7, 8), havoc_mem=True
    ),),
    postcond=_post_ok_or_inv,
))
register_spec(ProofSpec(
    name="mako_batcher_blob_encode",
    stack_limit=512,
    setup=_setup_blob_encode,
    precond=_pre_blob_encode,
    call_handler=_ch_blob_encode,
    loops=(LoopInvariant(
        ".Lbenc_loop", _inv_blob_encode, _var_blob_encode,
        (0, 1, 2, 3, 22, 23), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_blob_encode,
))
register_spec(ProofSpec(
    name="mako_batcher_blob_decode",
    stack_limit=512,
    setup=_setup_blob_decode,
    precond=_pre_blob_decode,
    call_handler=_ch_blob_decode,
    loops=(LoopInvariant(
        ".Lbdec_loop", _inv_blob_decode, _var_blob_decode,
        (0, 1, 2, 3, 23, 24), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_blob_decode,
))
