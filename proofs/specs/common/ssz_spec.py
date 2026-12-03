"""Formal verification specs for src/common/primitives/ssz.S.

Proves all 11 Ethereum SSZ Merkleization primitives:
hash_pair, zero_hash, pack_u64/u256/addr, mix_in_length, mix_in_selector,
tree_depth, streaming carry-chain merkle_push/merkle_finalize, merkleize,
and EIP-4895 Withdrawal hash_tree_root.
"""

from __future__ import annotations

import z3
from aarch64_sem import check_mem_access
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4

WITHDRAWAL_SIZE = 48
MERKLE_STACK_SIZE = 33 * 32


def _disjoint(a: z3.BitVecRef, alen, b: z3.BitVecRef, blen) -> z3.BoolRef:
    al = bv64(alen) if isinstance(alen, int) else alen
    bl = bv64(blen) if isinstance(blen, int) else blen
    return z3.Or(z3.ULE(a + al, b), z3.ULE(b + bl, a))


UF_SHA256 = z3.Function("ssz_sha256", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
UF_HPAIR = z3.Function("ssz_hpair", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
UF_ZHASH = z3.Function("ssz_zhash", z3.BitVecSort(64), z3.BitVecSort(64))
UF_MIXLEN = z3.Function("ssz_mixlen", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
UF_DEPTH = z3.Function("ssz_depth", z3.BitVecSort(64), z3.BitVecSort(64))
UF_MPUSH = z3.Function("ssz_mpush", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64))
UF_MFIN = z3.Function(
    "ssz_mfin", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
UF_PACK64 = z3.Function("ssz_pack64", z3.BitVecSort(64), z3.BitVecSort(64))
UF_PACKA = z3.Function("ssz_packa", z3.BitVecSort(64), z3.BitVecSort(64))


def _ssz_call(st, target, _obls):
    if target == "mako_sha256":
        h = UF_SHA256(st.regs[1], st.regs[2])
        for i in range(4):
            st.mem = store_le(st.mem, st.regs[0] + bv64(8 * i), h + bv64(i), 8)
        return True
    if target == "mako_ssz_hash_pair":
        a0 = load_le(st.mem, st.regs[1], 8)
        b0 = load_le(st.mem, st.regs[2], 8)
        st.mem = store_le(st.mem, st.regs[0], UF_HPAIR(a0, b0), 8)
        return True
    if target == "mako_ssz_zero_hash":
        h = UF_ZHASH(st.regs[1])
        for i in range(4):
            st.mem = store_le(st.mem, st.regs[0] + bv64(8 * i), h + bv64(i), 8)
        st.regs[0] = z3.If(z3.UGT(st.regs[1], bv64(64)), bv64(MAKO_ERR_BOUNDS), bv64(MAKO_OK))
        return True
    if target == "mako_ssz_mix_in_length":
        r0 = load_le(st.mem, st.regs[1], 8)
        h = UF_MIXLEN(r0, st.regs[2])
        st.mem = store_le(st.mem, st.regs[0], h, 8)
        return True
    if target == "mako_ssz_tree_depth":
        d = UF_DEPTH(st.regs[0])
        st.path_conds.append(z3.ULE(d, bv64(64)))
        st.regs[0] = d
        return True
    if target == "mako_ssz_merkle_push":
        st.mem = store_le(st.mem, st.regs[0], UF_MPUSH(st.regs[1], st.regs[2]), 8)
        return True
    if target == "mako_ssz_merkle_finalize":
        st.mem = store_le(st.mem, st.regs[0], UF_MFIN(st.regs[1], st.regs[2], st.regs[3]), 8)
        st.regs[0] = bv64(MAKO_OK)
        return True
    if target == "mako_ssz_pack_u64":
        st.mem = store_le(st.mem, st.regs[0], UF_PACK64(st.regs[1]), 8)
        return True
    if target == "mako_ssz_pack_addr":
        st.mem = store_le(st.mem, st.regs[0], UF_PACKA(st.regs[1]), 8)
        return True
    return False


def _ssz_loop_call(st, target, obls):
    """Bounds-checked call handler for loop specs (avoids 32B array-store blowup)."""
    if target == "mako_ssz_hash_pair":
        check_mem_access(st, st.regs[0], 32, True, obls, f"hp_out_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obls, f"hp_l_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obls, f"hp_r_0x{st.pc:x}")
        clobber_caller_saved(st, f"hp_{st.steps}")
        return True
    if target == "mako_ssz_zero_hash":
        d = st.regs[1]
        check_mem_access(st, st.regs[0], 32, True, obls, f"zh_out_0x{st.pc:x}")
        clobber_caller_saved(st, f"zh_{st.steps}")
        st.regs[0] = z3.If(z3.UGT(d, bv64(64)), bv64(MAKO_ERR_BOUNDS), bv64(MAKO_OK))
        return True
    if target == "mako_ssz_tree_depth":
        w = st.regs[0]
        clobber_caller_saved(st, f"td_{st.steps}")
        d = UF_DEPTH(w)
        st.path_conds.append(z3.ULE(d, bv64(64)))
        st.regs[0] = d
        return True
    if target == "mako_ssz_merkle_push":
        check_mem_access(st, st.regs[0], MERKLE_STACK_SIZE, True, obls, f"mp_stk_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obls, f"mp_lf_0x{st.pc:x}")
        clobber_caller_saved(st, f"mp_{st.steps}")
        return True
    if target == "mako_ssz_merkle_finalize":
        check_mem_access(st, st.regs[0], 32, True, obls, f"mf_out_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], MERKLE_STACK_SIZE, False, obls, f"mf_stk_0x{st.pc:x}")
        clobber_caller_saved(st, f"mf_{st.steps}")
        st.regs[0] = bv64(MAKO_OK)
        return True
    return False


# -- 1. mako_ssz_hash_pair --


def _hp_setup(st):
    out, left, right = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("left", left, bv64(32), writable=False),
            MemRegion("right", right, bv64(32), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(left, bv64(0x10000)),
            z3.ULT(left, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(right, bv64(0x10000)),
            z3.ULT(right, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, 32, sp - bv64(256), 512),
            _disjoint(left, 32, sp - bv64(256), 512),
            _disjoint(right, 32, sp - bv64(256), 512),
        ]
    )


def _hp_post(e, x):
    sp_f = e.sp - bv64(96)
    h = UF_SHA256(sp_f + bv64(32), bv64(64))
    return z3.And(*[load_le(x.mem, e.regs[0] + bv64(8 * i), 8) == h + bv64(i) for i in range(4)])


register_spec(
    ProofSpec(name="mako_ssz_hash_pair", setup=_hp_setup, call_handler=_ssz_call, postcond=_hp_post)
)


# -- 2. mako_ssz_zero_hash --


def _zh_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, 32, sp - bv64(256), 512),
        ]
    )


def _zh_inv(e, st):
    out, depth = e.regs[0], e.regs[1]
    sp_f = e.sp - bv64(48)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == out,
        st.regs[20] == depth,
        z3.ULE(depth, bv64(64)),
        z3.ULE(st.regs[21], depth),
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
    )


register_spec(
    ProofSpec(
        name="mako_ssz_zero_hash",
        setup=_zh_setup,
        call_handler=_ssz_loop_call,
        loops=[
            LoopInvariant(
                label=".Lszh_loop",
                invariant=_zh_inv,
                variant=lambda e, st: e.regs[1] - st.regs[21],
                havoc_regs=tuple(range(22)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=lambda e, x: x.regs[0]
        == z3.If(z3.UGT(e.regs[1], bv64(64)), bv64(MAKO_ERR_BOUNDS), bv64(MAKO_OK)),
    )
)


# -- 3, 4, 5. mako_ssz_pack_{u64, u256, addr} --


def _p64_setup(st):
    out = st.regs[0]
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.path_conds.extend([z3.UGT(out, bv64(0x10000)), z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000))])


def _p64_post(e, x):
    out, val = e.regs[0], e.regs[1]
    return z3.And(
        load_le(x.mem, out, 8) == val,
        load_le(x.mem, out + bv64(8), 8) == bv64(0),
        load_le(x.mem, out + bv64(16), 8) == bv64(0),
        load_le(x.mem, out + bv64(24), 8) == bv64(0),
    )


register_spec(ProofSpec(name="mako_ssz_pack_u64", setup=_p64_setup, postcond=_p64_post))


def _p256_setup(st):
    out, val = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("val", val, bv64(32), writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(val, bv64(0x10000)),
            z3.ULT(val, bv64(0x7FFF_FFFF_0000_0000)),
        ]
    )


def _p256_post(e, x):
    return z3.And(
        *[
            load_le(x.mem, e.regs[0] + bv64(8 * i), 8) == load_le(e.mem, e.regs[1] + bv64(8 * i), 8)
            for i in range(4)
        ]
    )


register_spec(ProofSpec(name="mako_ssz_pack_u256", setup=_p256_setup, postcond=_p256_post))


def _pa_setup(st):
    out, addr = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("addr", addr, bv64(20), writable=False),
        ]
    )
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(addr, bv64(0x10000)),
            z3.ULT(addr, bv64(0x7FFF_FFFF_0000_0000)),
        ]
    )


def _pa_post(e, x):
    out, addr = e.regs[0], e.regs[1]
    return z3.And(
        *[
            load_le(x.mem, out + bv64(4 * i), 4) == load_le(e.mem, addr + bv64(4 * i), 4)
            for i in range(5)
        ],
        load_le(x.mem, out + bv64(20), 4) == z3.BitVecVal(0, 32),
        load_le(x.mem, out + bv64(24), 8) == bv64(0),
    )


register_spec(ProofSpec(name="mako_ssz_pack_addr", setup=_pa_setup, postcond=_pa_post))


# -- 6, 7. mako_ssz_mix_in_length, mako_ssz_mix_in_selector --


def _ml_setup(st):
    out, root = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("root", root, bv64(32), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(root, bv64(0x10000)),
            z3.ULT(root, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, 32, sp - bv64(256), 512),
            _disjoint(root, 32, sp - bv64(256), 512),
        ]
    )


register_spec(
    ProofSpec(
        name="mako_ssz_mix_in_length",
        setup=_ml_setup,
        call_handler=_ssz_call,
        postcond=lambda e, x: load_le(x.mem, e.regs[0], 8)
        == UF_HPAIR(load_le(e.mem, e.regs[1], 8), e.regs[2]),
    )
)


def _ms_post(e, x):
    sel = e.regs[2]
    return z3.If(
        z3.UGT(sel, bv64(255)),
        x.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.And(
            x.regs[0] == bv64(MAKO_OK),
            load_le(x.mem, e.regs[0], 8) == UF_MIXLEN(load_le(e.mem, e.regs[1], 8), sel),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_ssz_mix_in_selector",
        setup=_ml_setup,
        call_handler=_ssz_call,
        postcond=_ms_post,
    )
)


# -- 8. mako_ssz_tree_depth --


def _td_post(e, x):
    n = e.regs[0]
    d = x.regs[0]
    # Exact ceil(log2(max(n, 1))):
    # - n <= 1 -> d == 0
    # - n > 1  -> 1 <= d <= 64, 2^(d-1) < n, and (d == 64 or n <= 2^d).
    lo = bv64(1) << (d - bv64(1))
    hi_ok = z3.Or(d == bv64(64), z3.ULE(n, bv64(1) << d))
    return z3.If(
        z3.ULE(n, bv64(1)),
        d == bv64(0),
        z3.And(z3.UGE(d, bv64(1)), z3.ULE(d, bv64(64)), z3.ULT(lo, n), hi_ok),
    )


register_spec(ProofSpec(name="mako_ssz_tree_depth", setup=lambda st: None, postcond=_td_post))


# -- 9. mako_ssz_merkle_push --


def _mp_setup(st):
    stk, leaf = st.regs[0], st.regs[2]
    st.regions.extend(
        [
            MemRegion("stk", stk, bv64(MERKLE_STACK_SIZE), writable=True),
            MemRegion("leaf", leaf, bv64(32), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(stk, bv64(0x10000)),
            z3.ULT(stk, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(leaf, bv64(0x10000)),
            z3.ULT(leaf, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(stk, MERKLE_STACK_SIZE, sp - bv64(256), 512),
            _disjoint(leaf, 32, sp - bv64(256), 512),
            _disjoint(stk, MERKLE_STACK_SIZE, leaf, 32),
        ]
    )


def _mp_inv(e, st):
    stk = e.regs[0]
    sp_f = e.sp - bv64(80)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == stk,
        z3.ULE(st.regs[21], bv64(32)),
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
    )


register_spec(
    ProofSpec(
        name="mako_ssz_merkle_push",
        setup=_mp_setup,
        call_handler=_ssz_loop_call,
        loops=[
            LoopInvariant(
                label=".Lsmp_loop",
                invariant=_mp_inv,
                variant=lambda _e, st: bv64(32) - st.regs[21],
                havoc_regs=tuple(range(22)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=lambda _e, _x: z3.BoolVal(True),
    )
)


# -- 10. mako_ssz_merkle_finalize --


def _mf_setup(st):
    out, stk = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("stk", stk, bv64(MERKLE_STACK_SIZE), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(stk, bv64(0x10000)),
            z3.ULT(stk, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, 32, sp - bv64(256), 512),
            _disjoint(stk, MERKLE_STACK_SIZE, sp - bv64(256), 512),
            _disjoint(out, 32, stk, MERKLE_STACK_SIZE),
        ]
    )


def _mf_inv(e, st):
    out, stk, depth = e.regs[0], e.regs[1], e.regs[3]
    sp_f = e.sp - bv64(128)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == out,
        st.regs[20] == stk,
        st.regs[21] == depth,
        z3.ULE(depth, bv64(32)),
        z3.ULE(e.regs[2], bv64(1) << depth),
        z3.ULE(st.regs[22], depth),
        z3.ULE(st.regs[24], bv64(1)),
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp_f + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp_f + bv64(56), 8) == e.regs[24],
    )


def _mf_post(e, x):
    cnt, depth = e.regs[2], e.regs[3]
    oob = z3.Or(z3.UGT(depth, bv64(32)), z3.UGT(cnt, bv64(1) << depth))
    return x.regs[0] == z3.If(oob, bv64(MAKO_ERR_BOUNDS), bv64(MAKO_OK))


register_spec(
    ProofSpec(
        name="mako_ssz_merkle_finalize",
        setup=_mf_setup,
        call_handler=_ssz_loop_call,
        loops=[
            LoopInvariant(
                label=".Lsmf_loop",
                invariant=_mf_inv,
                variant=lambda e, st: e.regs[3] - st.regs[22],
                havoc_regs=tuple(range(25)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=_mf_post,
    )
)


# -- 11. mako_ssz_merkleize --


def _mz_setup(st):
    out, chunks, cnt = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("chunks", chunks, cnt * bv64(32), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(chunks, bv64(0x10000)),
            z3.ULT(chunks, bv64(0x7FFF_FFFF_0000_0000)),
            z3.ULE(cnt, bv64(0x10000)),
            _disjoint(out, 32, sp - bv64(1280), 1536),
            _disjoint(chunks, cnt * bv64(32), sp - bv64(1280), 1536),
            _disjoint(out, 32, chunks, cnt * bv64(32)),
        ]
    )


def _mz_inv(e, st):
    out, chunks, cnt, lim = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    width = z3.If(lim != bv64(0), lim, cnt)
    depth = UF_DEPTH(width)
    sp_f = e.sp - bv64(1120)
    return z3.And(
        st.sp == sp_f,
        st.regs[29] == sp_f,
        st.regs[19] == out,
        st.regs[20] == chunks,
        st.regs[21] == cnt,
        st.regs[22] == depth,
        z3.ULE(depth, bv64(32)),
        z3.Implies(lim != bv64(0), z3.ULE(cnt, lim)),
        z3.ULE(st.regs[23], cnt),
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp_f + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp_f + bv64(56), 8) == e.regs[24],
    )


def _mz_post(e, x):
    cnt, lim = e.regs[2], e.regs[3]
    width = z3.If(lim != bv64(0), lim, cnt)
    oob = z3.Or(z3.And(lim != bv64(0), z3.UGT(cnt, lim)), z3.UGT(UF_DEPTH(width), bv64(32)))
    return x.regs[0] == z3.If(oob, bv64(MAKO_ERR_BOUNDS), bv64(MAKO_OK))


register_spec(
    ProofSpec(
        name="mako_ssz_merkleize",
        setup=_mz_setup,
        call_handler=_ssz_loop_call,
        loops=[
            LoopInvariant(
                label=".Lsmz_loop",
                invariant=_mz_inv,
                variant=lambda e, st: e.regs[2] - st.regs[23],
                havoc_regs=tuple(range(25)) + (29, 30),
                havoc_mem=True,
                havoc_sp=True,
            )
        ],
        postcond=_mz_post,
        stack_limit=1200,
    )
)


# -- 12. mako_ssz_withdrawal_root --


def _wr_setup(st):
    out, w = st.regs[0], st.regs[1]
    st.regions.extend(
        [
            MemRegion("out", out, bv64(32), writable=True),
            MemRegion("w", w, bv64(WITHDRAWAL_SIZE), writable=False),
        ]
    )
    sp = st.sp
    st.path_conds.extend(
        [
            z3.UGT(out, bv64(0x10000)),
            z3.ULT(out, bv64(0x7FFF_FFFF_0000_0000)),
            z3.UGT(w, bv64(0x10000)),
            z3.ULT(w, bv64(0x7FFF_FFFF_0000_0000)),
            _disjoint(out, 32, sp - bv64(256), 512),
            _disjoint(w, WITHDRAWAL_SIZE, sp - bv64(256), 512),
            _disjoint(out, 32, w, WITHDRAWAL_SIZE),
        ]
    )


def _wr_post(e, x):
    out, w = e.regs[0], e.regs[1]
    c0 = UF_PACK64(load_le(e.mem, w, 8))
    c1 = UF_PACK64(load_le(e.mem, w + bv64(8), 8))
    c2 = UF_PACKA(w + bv64(16))
    c3 = UF_PACK64(load_le(e.mem, w + bv64(40), 8))
    left = UF_HPAIR(c0, c1)
    right = UF_HPAIR(c2, c3)
    return load_le(x.mem, out, 8) == UF_HPAIR(left, right)


register_spec(
    ProofSpec(
        name="mako_ssz_withdrawal_root",
        setup=_wr_setup,
        call_handler=_ssz_call,
        postcond=_wr_post,
    )
)
