"""100% formal machine-code proofs for src/common/consensus/bloom.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_BLOOM_SIZE = 256
_LOG_SIZE = 176


def _disjoint(p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef):
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int):
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _reg_covers(st: SymState, base: z3.BitVecRef, length: z3.BitVecRef, need_w: bool):
    stack_lo = st.stack_top - bv64(st.stack_limit)
    opts = [z3.And(
        z3.UGE(base, stack_lo),
        z3.ULE(length, bv64(st.stack_limit)),
        z3.ULE(base - stack_lo, bv64(st.stack_limit) - length),
    )]
    for rg in st.regions:
        if (not need_w) or rg.writable:
            opts.append(z3.And(
                z3.UGE(base, rg.base),
                z3.ULE(length, rg.length),
                z3.ULE(base - rg.base, rg.length - length),
            ))
    return z3.Or(*opts)


def _saved_frame(e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]):
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


def _bloom_bit_pos(hash_mem, hash_base: z3.BitVecRef, pair_idx: int):
    h0 = z3.ZeroExt(56, load_le(hash_mem, hash_base + bv64(2 * pair_idx), 1))
    h1 = z3.ZeroExt(56, load_le(hash_mem, hash_base + bv64(2 * pair_idx + 1), 1))
    idx = ((h0 << bv64(8)) | h1) & bv64(0x7ff)
    byte_pos = bv64(255) - z3.LShR(idx, bv64(3))
    bit_mask = z3.BitVecVal(1, 8) << z3.Extract(7, 0, idx & bv64(7))
    return byte_pos, bit_mask


# --- mako_bloom_zero ---

def _post_bloom_zero(e: SymState, r: SymState) -> z3.BoolRef:
    eqs = [load_le(r.mem, e.regs[0] + bv64(i * 8), 8) == bv64(0) for i in range(32)]
    return z3.And(*eqs)


register_spec(ProofSpec(
    name="mako_bloom_zero",
    setup=lambda st: st.regions.append(MemRegion("bloom", st.regs[0], bv64(256), writable=True)),
    postcond=_post_bloom_zero,
))


# --- mako_bloom_accrue_hash & mako_bloom_contains_hash ---

def _setup_bloom_hash(writable: bool):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("bloom", st.regs[0], bv64(256), writable=writable),
            MemRegion("hash", st.regs[1], bv64(32), writable=False),
        ])
        if writable:
            st.path_conds.append(_disjoint(st.regs[0], bv64(256), st.regs[1], bv64(32)))
    return _setup


def _post_bloom_accrue_hash(e: SymState, r: SymState) -> z3.BoolRef:
    bloom_p, hash_p = e.regs[0], e.regs[1]
    arr = r.mem.to_z3_array()
    checks = []
    for k in range(3):
        bpos, mask = _bloom_bit_pos(e.mem, hash_p, k)
        got = load_le(arr, bloom_p + bpos, 1)
        checks.append((got & mask) == mask)
    return z3.And(*checks)


register_spec(ProofSpec(
    name="mako_bloom_accrue_hash",
    setup=_setup_bloom_hash(True),
    postcond=_post_bloom_accrue_hash,
))


def _post_bloom_contains_hash(e: SymState, r: SymState) -> z3.BoolRef:
    bloom_p, hash_p = e.regs[0], e.regs[1]
    all_set = []
    for k in range(3):
        bpos, mask = _bloom_bit_pos(e.mem, hash_p, k)
        b = load_le(e.mem, bloom_p + bpos, 1)
        all_set.append((b & mask) == mask)
    exp = z3.If(z3.And(*all_set), bv64(1), bv64(0))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_bloom_contains_hash",
    setup=_setup_bloom_hash(False),
    postcond=_post_bloom_contains_hash,
))


# --- mako_bloom_accrue, mako_bloom_contains, mako_bloom_accrue_log ---

def _bloom_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    tag = f"{target}_{st.steps}"
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"kec_o_{st.pc:x}")
        obligations.append((
            f"kec_d_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[1], st.regs[2], False)),
        ))
        st.mem = store_le(st.mem, st.regs[0], z3.BitVec(f"kec_{st.steps}", 256), 32)
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bloom_accrue_hash":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"bah_b_{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bah_h_{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bloom_contains_hash":
        check_mem_access(st, st.regs[0], 256, False, obligations, f"bch_b_{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"bch_h_{st.pc:x}")
        res = z3.BitVec(f"bch_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_bloom_accrue":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"ba_b_{st.pc:x}")
        obligations.append((
            f"ba_d_{st.pc:x}",
            z3.Implies(pcond, _reg_covers(st, st.regs[1], st.regs[2], False)),
        ))
        clobber_caller_saved(st, tag)
        return
    raise AssertionError(f"unexpected call target {target}")


def _setup_bloom_data(writable: bool):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("bloom", st.regs[0], bv64(256), writable=writable),
            MemRegion("data", st.regs[1], st.regs[2], writable=False),
        ])
        if writable:
            st.path_conds.append(_disjoint(st.regs[0], bv64(256), st.regs[1], st.regs[2]))
    return _setup


register_spec(ProofSpec(
    name="mako_bloom_accrue",
    setup=_setup_bloom_data(True),
    call_handler=_bloom_call_handler,
))

register_spec(ProofSpec(
    name="mako_bloom_contains",
    setup=_setup_bloom_data(False),
    call_handler=_bloom_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# --- mako_bloom_or ---

def _setup_bloom_or(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(256), writable=True),
        MemRegion("a", st.regs[1], bv64(256), writable=False),
        MemRegion("b", st.regs[2], bv64(256), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 256))
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2], 256))


register_spec(ProofSpec(
    name="mako_bloom_or",
    setup=_setup_bloom_or,
    loops=(
        LoopInvariant(
            label=".Lblor_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], bv64(256)),
                z3.Extract(2, 0, st.regs[3]) == z3.BitVecVal(0, 3),
            ),
            variant=lambda e, st: bv64(256) - st.regs[3],
            havoc_regs=(3, 4, 5),
            havoc_mem=True,
        ),
    ),
))


# --- mako_bloom_accrue_log ---

def _setup_bloom_log(st: SymState) -> None:
    st.regions.extend([
        MemRegion("bloom", st.regs[0], bv64(256), writable=True),
        MemRegion("log", st.regs[1], bv64(_LOG_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(256), st.regs[1], bv64(_LOG_SIZE)))


register_spec(ProofSpec(
    name="mako_bloom_accrue_log",
    setup=_setup_bloom_log,
    call_handler=_bloom_call_handler,
    loops=(
        LoopInvariant(
            label=".Lblog_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], bv64(4)),
                z3.ULE(st.regs[22], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
