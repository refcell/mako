"""100% formal machine-code proofs for src/utilities/fmt/u256_fmt.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_MAX_LEN = 1 << 40


def _clz64_z3(x: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(64)
    for i in range(64):
        res = z3.If(z3.Extract(i, i, x) == z3.BitVecVal(1, 1), bv64(63 - i), res)
    return res


def _u256_digits_z3(w0, w1, w2, w3) -> z3.BitVecRef:
    d3 = bv64(64) - z3.LShR(_clz64_z3(w3), bv64(2))
    d2 = bv64(48) - z3.LShR(_clz64_z3(w2), bv64(2))
    d1 = bv64(32) - z3.LShR(_clz64_z3(w1), bv64(2))
    d0 = bv64(16) - z3.LShR(_clz64_z3(w0), bv64(2))
    return z3.If(
        w3 != bv64(0), d3,
        z3.If(w2 != bv64(0), d2, z3.If(w1 != bv64(0), d1, z3.If(w0 != bv64(0), d0, bv64(1)))),
    )


def _u256_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_hex_encode":
        n = st.regs[2]
        clobber_caller_saved(st, f"he_{st.steps}")
        st.regs[0] = n << bv64(1)
        return
    if target == "mako_hex_decode":
        slen = st.regs[2]
        clobber_caller_saved(st, f"hd_{st.steps}")
        rc = z3.BitVec(f"hd_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == z3.LShR(slen, bv64(1)), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in u256_fmt_spec: {target}")


# --- 1. mako_hex_nibble_ascii ---

def _post_nib_ascii(e: SymState, r: SymState) -> z3.BoolRef:
    n = e.regs[0] & bv64(0xF)
    want = z3.If(z3.ULT(n, bv64(10)), n + bv64(48), n + bv64(87))
    return z3.And(r.regs[0] == want, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_hex_nibble_ascii",
    postcond=_post_nib_ascii,
))


# --- 2. mako_u256_hex_digits ---

def _setup_u256_ro(st: SymState) -> None:
    st.regions.append(MemRegion("u256", st.regs[0], bv64(32), writable=False))


def _post_u256_digits(e: SymState, r: SymState) -> z3.BoolRef:
    base = e.regs[0]
    w0 = load_le(e.mem, base + bv64(0), 8)
    w1 = load_le(e.mem, base + bv64(8), 8)
    w2 = load_le(e.mem, base + bv64(16), 8)
    w3 = load_le(e.mem, base + bv64(24), 8)
    want = _u256_digits_z3(w0, w1, w2, w3)
    return z3.And(
        r.regs[0] == want,
        z3.UGE(r.regs[0], bv64(1)),
        z3.ULE(r.regs[0], bv64(64)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_u256_hex_digits",
    setup=_setup_u256_ro,
    postcond=_post_u256_digits,
))


# --- 3. mako_u256_to_hex_qty (pure leaf + inductive loop) ---

def _setup_u256_to_hex(st: SymState) -> None:
    u, dst, cap = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(cap, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("u256", u, bv64(32), writable=False),
        MemRegion("dst", dst, cap, writable=True),
    ])


def _inv_u2h(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.stack_top,
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.UGE(st.regs[8], bv64(1)),
        z3.ULE(st.regs[8], bv64(64)),
        st.regs[14] == st.regs[8] + bv64(2),
        z3.UGE(st.regs[2], st.regs[14]),
        z3.ULE(st.regs[15], st.regs[8]),
    )


def _post_u2h(e: SymState, r: SymState) -> z3.BoolRef:
    ok = z3.And(
        z3.UGE(r.regs[0], bv64(3)),
        z3.ULE(r.regs[0], bv64(66)),
        z3.ULE(r.regs[0], e.regs[2]),
    )
    return z3.Or(ok, r.regs[0] == bv64(_ERR_BOUNDS))


register_spec(ProofSpec(
    name="mako_u256_to_hex_qty",
    setup=_setup_u256_to_hex,
    loops=(
        LoopInvariant(
            label=".Lu2h_loop",
            invariant=_inv_u2h,
            variant=lambda e, st: st.regs[8] - st.regs[15],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
            havoc_mem=True,
        ),
    ),
    postcond=_post_u2h,
))


# --- 4. mako_hex_qty_to_u256 (pure leaf + inductive loop) ---

def _setup_hex_to_u256(st: SymState) -> None:
    src, slen, out = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(slen, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("src", src, slen, writable=False),
        MemRegion("out", out, bv64(32), writable=True),
    ])


def _inv_h2u(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.stack_top,
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[9] == bv64(_ERR_INVALID),
        z3.UGE(st.regs[1], bv64(3)),
        z3.ULE(st.regs[1], bv64(66)),
        z3.UGE(st.regs[8], bv64(2)),
        z3.ULE(st.regs[8], st.regs[1]),
    )


def _post_h2u(e: SymState, r: SymState) -> z3.BoolRef:
    valid_len = z3.And(z3.UGE(e.regs[1], bv64(3)), z3.ULE(e.regs[1], bv64(66)))
    return z3.Or(
        z3.And(r.regs[0] == bv64(0), valid_len),
        r.regs[0] == bv64(_ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_hex_qty_to_u256",
    setup=_setup_hex_to_u256,
    loops=(
        LoopInvariant(
            label=".Lhq2u_loop",
            invariant=_inv_h2u,
            variant=lambda e, st: st.regs[1] - st.regs[8],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10, 11, 12, 13),
        ),
    ),
    postcond=_post_h2u,
))


# --- 5. mako_b256_to_hex ---

def _setup_b256_to_hex(st: SymState) -> None:
    src, dst, cap = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(cap, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("b256", src, bv64(32), writable=False),
        MemRegion("dst", dst, cap, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_fmt_b256_0x",
    setup=_setup_b256_to_hex,
    call_handler=_u256_call_handler,
    postcond=lambda e, r: z3.If(
        z3.ULT(e.regs[2], bv64(66)),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(66),
    ),
))


# --- 6. mako_hex_to_b256 ---

def _setup_hex_to_b256(st: SymState) -> None:
    src, slen, out = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(slen, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("src", src, slen, writable=False),
        MemRegion("b256", out, bv64(32), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_fmt_parse_b256_0x",
    setup=_setup_hex_to_b256,
    call_handler=_u256_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), e.regs[1] == bv64(66)),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 7. mako_addr_to_hex ---

def _setup_addr_to_hex(st: SymState) -> None:
    src, dst, cap = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(cap, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("addr", src, bv64(20), writable=False),
        MemRegion("dst", dst, cap, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_fmt_addr_0x",
    setup=_setup_addr_to_hex,
    call_handler=_u256_call_handler,
    postcond=lambda e, r: z3.If(
        z3.ULT(e.regs[2], bv64(42)),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(42),
    ),
))


# --- 8. mako_hex_to_addr ---

def _setup_hex_to_addr(st: SymState) -> None:
    src, slen, out = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(slen, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("src", src, slen, writable=False),
        MemRegion("addr", out, bv64(20), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_fmt_parse_addr_0x",
    setup=_setup_hex_to_addr,
    call_handler=_u256_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), e.regs[1] == bv64(42)),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))
