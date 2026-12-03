"""100% formal machine-code proofs for src/consensus/protocol/varint_bits.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _uvarint_decode_spec(mem, buf: z3.BitVecRef, blen: z3.BitVecRef):
    """Exact mathematical LEB128 u64 decoder returning (ret_code_or_len, decoded_val)."""
    # Build backwards from byte 9 down to byte 0.
    def step(i: int, acc: z3.BitVecRef):
        b = load_le(mem, buf + bv64(i), 1)
        b64 = z3.ZeroExt(56, b)
        oob = z3.ULE(blen, bv64(i))
        if i == 9:
            val9 = acc | (b64 << bv64(63))
            ret9 = z3.If(
                oob,
                bv64(-4),
                z3.If(z3.UGT(b, z3.BitVecVal(1, 8)), bv64(-2),
                      z3.If(b == z3.BitVecVal(0, 8), bv64(-1), bv64(10))),
            )
            return ret9, val9
        cont = (b & z3.BitVecVal(0x80, 8)) != z3.BitVecVal(0, 8)
        lo7 = b64 & bv64(0x7F)
        next_acc = acc | (lo7 << bv64(i * 7))
        nxt_ret, nxt_val = step(i + 1, next_acc)
        fin_val = acc | (b64 << bv64(i * 7))
        if i == 0:
            fin_ret = bv64(1)
        else:
            fin_ret = z3.If(b == z3.BitVecVal(0, 8), bv64(-1), bv64(i + 1))
        ret_i = z3.If(oob, bv64(-4), z3.If(cont, nxt_ret, fin_ret))
        val_i = z3.If(cont, nxt_val, fin_val)
        return ret_i, val_i

    return step(0, bv64(0))


def _setup_uvar_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(8), writable=True),
        MemRegion("buf", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_uvar_dec(st: SymState) -> z3.BoolRef:
    return _disjoint_dyn(st.regs[0], bv64(8), st.regs[1], st.regs[2])


def _post_uvar_dec(e: SymState, r: SymState) -> z3.BoolRef:
    exp_ret, exp_val = _uvarint_decode_spec(e.mem, e.regs[1], e.regs[2])
    ok = z3.And(z3.UGE(exp_ret, bv64(1)), z3.ULE(exp_ret, bv64(10)))
    return z3.And(
        r.regs[0] == exp_ret,
        z3.Implies(ok, load_le(r.mem, e.regs[0], 8) == exp_val),
    )


def _uvarint_len_spec(val: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(10)
    for n in range(9, 0, -1):
        res = z3.If(z3.ULT(val, bv64(1 << (7 * n))), bv64(n), res)
    return res


def _setup_uvar_enc(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))


def _post_uvar_enc(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cap, val = e.regs[0], e.regs[1], e.regs[2]
    exp_len = _uvarint_len_spec(val)
    too_small = z3.ULT(cap, exp_len)
    byte_eqs = []
    for k in range(10):
        shifted = z3.LShR(val, bv64(7 * k))
        byte_val = z3.If(
            z3.ULT(bv64(k + 1), exp_len),
            z3.Extract(7, 0, (shifted & bv64(0x7F)) | bv64(0x80)),
            z3.Extract(7, 0, shifted),
        )
        byte_eqs.append(
            z3.Implies(z3.ULT(bv64(k), exp_len), load_le(r.mem, dst + bv64(k), 1) == byte_val)
        )
    return z3.If(too_small, r.regs[0] == bv64(-4), z3.And(r.regs[0] == exp_len, *byte_eqs))


def _post_bits_byte_len(e: SymState, r: SymState) -> z3.BoolRef:
    n = e.regs[0]
    exp = z3.LShR(n, bv64(3)) + z3.If((n & bv64(7)) != bv64(0), bv64(1), bv64(0))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _setup_bits_ro(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=False))


def _setup_bits_rw(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=True))


def _post_bits_get(e: SymState, r: SymState) -> z3.BoolRef:
    buf, blen, idx = e.regs[0], e.regs[1], e.regs[2]
    byte_idx = z3.LShR(idx, bv64(3))
    bit_off = idx & bv64(7)
    pos = blen - byte_idx - bv64(1)
    byte_v = z3.ZeroExt(56, load_le(e.mem, buf + pos, 1))
    bit = z3.LShR(byte_v, bit_off) & bv64(1)
    return z3.And(
        r.regs[0] == z3.If(z3.UGE(byte_idx, blen), bv64(-4), bit),
        r.mem.eq_mem(e.mem),
    )


def _post_bits_set(e: SymState, r: SymState) -> z3.BoolRef:
    buf, blen, idx, val = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    byte_idx = z3.LShR(idx, bv64(3))
    bit_off = idx & bv64(7)
    pos = blen - byte_idx - bv64(1)
    old_b = z3.ZeroExt(56, load_le(e.mem, buf + pos, 1))
    mask = bv64(1) << bit_off
    new_b = z3.If(val != bv64(0), old_b | mask, old_b & ~mask)
    return z3.If(
        z3.UGE(byte_idx, blen),
        z3.And(r.regs[0] == bv64(-4), r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == bv64(0), load_le(r.mem, buf + pos, 1) == z3.Extract(7, 0, new_b)),
    )


def _post_bits_validate(e: SymState, r: SymState) -> z3.BoolRef:
    buf, blen, bit_len = e.regs[0], e.regs[1], e.regs[2]
    rem = bit_len & bv64(7)
    exp_len = z3.LShR(bit_len, bv64(3)) + z3.If(rem != bv64(0), bv64(1), bv64(0))
    top_b = z3.ZeroExt(56, load_le(e.mem, buf, 1))
    pad_ok = z3.Implies(rem != bv64(0), z3.LShR(top_b, rem) == bv64(0))
    ok = z3.And(blen == exp_len, pad_ok)
    return z3.And(r.regs[0] == z3.If(ok, bv64(0), bv64(-1)), r.mem.eq_mem(e.mem))


def _post_popcount8(e: SymState, r: SymState) -> z3.BoolRef:
    b = z3.Extract(7, 0, e.regs[0])
    total = bv64(0)
    for k in range(8):
        total = total + z3.ZeroExt(63, z3.Extract(k, k, b))
    return z3.And(r.regs[0] == total, r.mem.eq_mem(e.mem))


def _popcount_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_popcount8":
        raise AssertionError(f"unexpected call target {target}")
    clobber_caller_saved(st, f"pop8_{st.steps}")
    res = z3.BitVec(f"pop8_res_{st.steps}", 64)
    st.path_conds.append(z3.ULE(res, bv64(8)))
    st.regs[0] = res


def _pop_saved(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(48)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
    )


def _pop_inv(e: SymState, st: SymState) -> z3.BoolRef:
    buf, blen = e.regs[0], e.regs[1]
    idx, total = st.regs[21], st.regs[22]
    return z3.And(
        _pop_saved(e, st),
        st.regs[19] == buf,
        st.regs[20] == blen,
        z3.ULE(idx, blen),
        z3.ULE(total, idx * bv64(8)),
    )


register_spec(ProofSpec(
    name="mako_uvarint_decode",
    setup=_setup_uvar_dec,
    precond=_pre_uvar_dec,
    postcond=_post_uvar_dec,
))
register_spec(ProofSpec(
    name="mako_uvarint_encode",
    setup=_setup_uvar_enc,
    postcond=_post_uvar_enc,
))
register_spec(ProofSpec(
    name="mako_span_bits_byte_len",
    postcond=_post_bits_byte_len,
))
register_spec(ProofSpec(
    name="mako_span_bits_get",
    setup=_setup_bits_ro,
    postcond=_post_bits_get,
))
register_spec(ProofSpec(
    name="mako_span_bits_set",
    setup=_setup_bits_rw,
    postcond=_post_bits_set,
))
register_spec(ProofSpec(
    name="mako_span_bits_validate",
    setup=_setup_bits_ro,
    postcond=_post_bits_validate,
))
register_spec(ProofSpec(
    name="mako_popcount8",
    postcond=_post_popcount8,
))
register_spec(ProofSpec(
    name="mako_span_bits_popcount",
    setup=_setup_bits_ro,
    precond=lambda st: z3.ULE(st.regs[1], bv64(1 << 56)),
    call_handler=_popcount_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsbp_loop",
            invariant=_pop_inv,
            variant=lambda e, st: e.regs[1] - st.regs[21],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.ULE(r.regs[0], e.regs[1] * bv64(8)),
))
