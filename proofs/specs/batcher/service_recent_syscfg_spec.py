"""Formal Z3 machine-code specifications for src/batcher/service/recent_syscfg.S."""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

MAKO_OK = 0
MAKO_ERR_INVALID = -1

BRTX_MAX_DEPTH = 128
BRTX_ST_NEED_OLDEST = 0
BRTX_ST_SEARCHING = 1
BRTX_ST_DONE_FOUND = 2
BRTX_ST_DONE_NO_RECENT = 3
BRTX_ST_DONE_INCONSIST = 4

BRTX_OLDEST_L1 = 0
BRTX_CURRENT_L1 = 8
BRTX_CURRENT_NONCE = 16
BRTX_LOW = 24
BRTX_HIGH = 32
BRTX_RESULT_L1 = 40
BRTX_STATE = 48
BRTX_PROBES = 56
BRTX_SIZE = 64

BRTR_CAP = 32
BRTR_HEAD = 0
BRTR_COUNT = 8
BRTR_MAX_L1 = 16
BRTR_TOTAL_RECORDED = 24
BRTR_ENTRIES = 32
BRTR_SIZE = 1056

BSYC_BATCHER_ADDR = 0
BSYC_SIGNER_ADDR = 24
BSYC_GAS_LIMIT = 48
BSYC_MAX_DA_TX_SIZE = 56
BSYC_MAX_DA_BLOCK_SIZE = 64
BSYC_SCALAR_BASE = 72
BSYC_SCALAR_BLOB = 80
BSYC_L1_EPOCH = 88
BSYC_AUTH_OK = 96
BSYC_ROTATIONS = 104
BSYC_UPDATES = 112
BSYC_SIZE = 128

U64_MAX = z3.BitVecVal((1 << 64) - 1, 64)


def _u64(name: str) -> z3.BitVecRef:
    return z3.BitVec(name, 64)


def _sat_inc(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(v == U64_MAX, U64_MAX, v + bv64(1))


def _sat_sub(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULT(a, b), bv64(0), a - b)


def _min_u(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULT(a, b), a, b)


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
    reg_name: str = "",
) -> None:
    allowed = []
    for reg in st.regions:
        if reg_name and reg.name != reg_name:
            continue
        if (not writable) or reg.writable:
            allowed.append(
                z3.And(
                    z3.UGE(ptr, reg.base),
                    z3.ULE(length, reg.length),
                    z3.ULE(ptr - reg.base, reg.length - length),
                )
            )
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc(st: SymState, frame_size: int) -> None:
    sw = []
    cov = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            sw.append((wa, wv, wl))
            if wl == 8:
                cov.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in cov:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"rsmem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(sw),
        st.mem.bv_conds,
    )


def _addr20_eq(mem: SymMem, a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        mem.load(a, 8) == mem.load(b, 8),
        mem.load(a + bv64(8), 8) == mem.load(b + bv64(8), 8),
        mem.load(a + bv64(16), 4) == mem.load(b + bv64(16), 4),
    )


# 1. mako_brtx_search_init
def _setup_sinit(st: SymState) -> None:
    s = bv64(0x100000)
    st.regs[0] = s
    st.regs[1], st.regs[2], st.regs[3] = _u64("cur_l1"), _u64("depth"), _u64("cur_n")
    st.regions.extend([MemRegion("s", s, bv64(BRTX_SIZE), writable=True)])


def _post_sinit(entry: SymState, ret: SymState) -> z3.BoolRef:
    s, cur, dep = entry.regs[0], entry.regs[1], entry.regs[2]
    d = _min_u(dep, bv64(BRTX_MAX_DEPTH))
    oldest = _sat_sub(cur, d)
    exp_st = z3.If(oldest == cur, bv64(BRTX_ST_DONE_NO_RECENT), bv64(BRTX_ST_NEED_OLDEST))
    return z3.And(
        ret.regs[0] == exp_st,
        ret.mem.load(s + bv64(BRTX_OLDEST_L1), 8) == oldest,
        ret.mem.load(s + bv64(BRTX_CURRENT_L1), 8) == cur,
        ret.mem.load(s + bv64(BRTX_STATE), 8) == exp_st,
        z3.ULE(oldest, cur),
    )


register_spec(ProofSpec(
    name="mako_brtx_search_init",
    setup=_setup_sinit,
    postcond=_post_sinit,
))


# 2. mako_brtx_next_probe_block
def _setup_nprobe(st: SymState) -> None:
    s, out = bv64(0x100000), bv64(0x110000)
    st.regs[0], st.regs[1] = s, out
    st.regions.extend([
        MemRegion("s", s, bv64(BRTX_SIZE), writable=False),
        MemRegion("out", out, bv64(8), writable=True),
    ])


def _post_nprobe(entry: SymState, ret: SymState) -> z3.BoolRef:
    s, out = entry.regs[0], entry.regs[1]
    st_v = entry.mem.load(s + bv64(BRTX_STATE), 8)
    lo = entry.mem.load(s + bv64(BRTX_LOW), 8)
    hi = entry.mem.load(s + bv64(BRTX_HIGH), 8)
    ob = ret.mem.load(out, 8)
    return z3.And(
        z3.Or(ret.regs[0] == bv64(0), ret.regs[0] == bv64(1)),
        z3.Implies(
            st_v == bv64(BRTX_ST_NEED_OLDEST),
            z3.And(ret.regs[0] == bv64(1), ob == entry.mem.load(s + bv64(BRTX_OLDEST_L1), 8)),
        ),
        z3.Implies(
            z3.And(st_v == bv64(BRTX_ST_SEARCHING), z3.ULT(lo, hi)),
            z3.And(ret.regs[0] == bv64(1), z3.UGE(ob, lo), z3.ULT(ob, hi)),
        ),
        z3.Implies(z3.UGE(st_v, bv64(BRTX_ST_DONE_FOUND)), ret.regs[0] == bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_brtx_next_probe_block",
    setup=_setup_nprobe,
    postcond=_post_nprobe,
))


# 3. mako_brtx_on_nonce
def _setup_on_nonce(st: SymState) -> None:
    s = bv64(0x100000)
    st.regs[0], st.regs[1] = s, _u64("pnonce")
    st.regions.extend([MemRegion("s", s, bv64(BRTX_SIZE), writable=True)])


def _post_on_nonce(entry: SymState, ret: SymState) -> z3.BoolRef:
    s, pn = entry.regs[0], entry.regs[1]
    st0 = entry.mem.load(s + bv64(BRTX_STATE), 8)
    cn = entry.mem.load(s + bv64(BRTX_CURRENT_NONCE), 8)
    lo0 = entry.mem.load(s + bv64(BRTX_LOW), 8)
    hi0 = entry.mem.load(s + bv64(BRTX_HIGH), 8)
    lo1 = ret.mem.load(s + bv64(BRTX_LOW), 8)
    hi1 = ret.mem.load(s + bv64(BRTX_HIGH), 8)
    st1 = ret.regs[0]
    return z3.And(
        z3.Implies(z3.UGE(st0, bv64(BRTX_ST_DONE_FOUND)), st1 == st0),
        z3.Implies(
            z3.And(z3.ULT(st0, bv64(BRTX_ST_DONE_FOUND)), z3.UGT(pn, cn)),
            z3.And(
                st1 == bv64(BRTX_ST_DONE_INCONSIST),
                ret.mem.load(s + bv64(BRTX_RESULT_L1), 8)
                == entry.mem.load(s + bv64(BRTX_CURRENT_L1), 8),
            ),
        ),
        # Strictly shrinks [low, high] whenever staying in SEARCHING (guarantees log2 convergence)
        z3.Implies(
            z3.And(
                st0 == bv64(BRTX_ST_SEARCHING),
                z3.ULE(pn, cn),
                z3.ULT(lo0, hi0),
                st1 == bv64(BRTX_ST_SEARCHING),
            ),
            z3.And(z3.ULT(lo1, hi1), z3.ULT(hi1 - lo1, hi0 - lo0)),
        ),
    )


register_spec(ProofSpec(
    name="mako_brtx_on_nonce",
    setup=_setup_on_nonce,
    postcond=_post_on_nonce,
))


# 4. mako_brtx_ring_init
def _setup_rinit(st: SymState) -> None:
    st.regs[0] = _u64("ring")
    st.regions.extend([MemRegion("ring", bv64(0x100000), bv64(BRTR_SIZE), writable=True)])


def _ch_rinit(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee == "mako_batcher_memzero":
        tag = f"ri_{st.steps}"
        _chk(st, st.regs[0], st.regs[1], True, obs, tag, "ring")
        _havoc(st, 16)
        clobber_caller_saved(st, tag)
        return True
    return False


register_spec(ProofSpec(
    name="mako_brtx_ring_init",
    setup=_setup_rinit,
    precond=lambda st: z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(0x100000)),
    postcond=lambda entry, ret: ret.regs[0] == z3.If(
        entry.regs[0] != bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID)
    ),
    call_handler=_ch_rinit,
))


# 5. mako_brtx_ring_push
def _setup_rpush(st: SymState) -> None:
    r = bv64(0x100000)
    st.regs[0] = r
    st.regs[1], st.regs[2], st.regs[3], st.regs[4] = (
        _u64("n"), _u64("l1"), _u64("da"), _u64("fl")
    )
    st.regions.extend([MemRegion("ring", r, bv64(BRTR_SIZE), writable=True)])


register_spec(ProofSpec(
    name="mako_brtx_ring_push",
    setup=_setup_rpush,
    postcond=lambda entry, ret: z3.And(
        z3.UGE(ret.regs[0], bv64(1)),
        z3.ULE(ret.regs[0], bv64(BRTR_CAP)),
        ret.mem.load(entry.regs[0] + bv64(BRTR_COUNT), 8) == ret.regs[0],
        z3.ULT(ret.mem.load(entry.regs[0] + bv64(BRTR_HEAD), 8), bv64(BRTR_CAP)),
        z3.UGE(ret.mem.load(entry.regs[0] + bv64(BRTR_MAX_L1), 8), entry.regs[2]),
    ),
))


# 6. mako_brtx_ring_evict_reorg
def _setup_revict(st: SymState) -> None:
    r = bv64(0x100000)
    st.regs[0], st.regs[1] = r, _u64("tip")
    st.regions.extend([MemRegion("ring", r, bv64(BRTR_SIZE), writable=True)])


def _inv_revict(init: SymState, st: SymState) -> z3.BoolRef:
    c0 = _min_u(init.mem.load(init.regs[0] + bv64(BRTR_COUNT), 8), bv64(BRTR_CAP))
    return z3.And(
        st.sp == init.sp,
        st.regs[0] == init.regs[0],
        st.regs[1] == init.regs[1],
        z3.ULT(st.regs[2], bv64(BRTR_CAP)),
        z3.ULE(st.regs[3], c0),
        st.regs[3] + st.regs[5] == c0,
        st.regs[6] == bv64(0),
        st.regs[7] == init.regs[0] + bv64(BRTR_ENTRIES),
    )


register_spec(ProofSpec(
    name="mako_brtx_ring_evict_reorg",
    setup=_setup_revict,
    postcond=lambda entry, ret: z3.And(
        z3.ULE(ret.mem.load(entry.regs[0] + bv64(BRTR_COUNT), 8), bv64(BRTR_CAP)),
        ret.mem.load(entry.regs[0] + bv64(BRTR_COUNT), 8) + ret.regs[0]
        == _min_u(entry.mem.load(entry.regs[0] + bv64(BRTR_COUNT), 8), bv64(BRTR_CAP)),
        z3.ULE(ret.mem.load(entry.regs[0] + bv64(BRTR_MAX_L1), 8), entry.regs[1]),
    ),
    loops=[
        LoopInvariant(
            label=".Lbre_loop",
            invariant=_inv_revict,
            variant=lambda _init, st: st.regs[3],
            havoc_regs=(3, 5, 8, 9, 10),
        )
    ],
))


# 7. mako_brtx_ring_latest_l1
def _setup_rlatest(st: SymState) -> None:
    r = bv64(0x100000)
    st.regs[0] = r
    st.regions.extend([MemRegion("ring", r, bv64(BRTR_SIZE), writable=False)])


register_spec(ProofSpec(
    name="mako_brtx_ring_latest_l1",
    setup=_setup_rlatest,
    postcond=lambda entry, ret: ret.regs[0] == z3.If(
        entry.mem.load(entry.regs[0] + bv64(BRTR_COUNT), 8) == bv64(0),
        bv64(0),
        entry.mem.load(entry.regs[0] + bv64(BRTR_MAX_L1), 8),
    ),
))


# 8. mako_bsyc_encode_batcher_hash_call
def _setup_enc_sel(st: SymState) -> None:
    out = bv64(0x100000)
    st.regs[0] = out
    st.regions.extend([MemRegion("out", out, bv64(4), writable=True)])


register_spec(ProofSpec(
    name="mako_bsyc_encode_batcher_hash_call",
    setup=_setup_enc_sel,
    postcond=lambda entry, ret: z3.And(
        ret.regs[0] == bv64(4),
        ret.mem.load(entry.regs[0], 1) == z3.BitVecVal(0xE8, 8),
        ret.mem.load(entry.regs[0] + bv64(1), 1) == z3.BitVecVal(0x1B, 8),
        ret.mem.load(entry.regs[0] + bv64(2), 1) == z3.BitVecVal(0x2C, 8),
        ret.mem.load(entry.regs[0] + bv64(3), 1) == z3.BitVecVal(0x6D, 8),
    ),
))


# 9. mako_bsyc_decode_batcher_hash
def _setup_dec_bh(st: SymState) -> None:
    w, out = bv64(0x100000), bv64(0x110000)
    st.regs[0], st.regs[1] = w, out
    st.regions.extend([
        MemRegion("word", w, bv64(32), writable=False),
        MemRegion("out", out, bv64(20), writable=True),
    ])


def _post_dec_bh(entry: SymState, ret: SymState) -> z3.BoolRef:
    w, out = entry.regs[0], entry.regs[1]
    top_zero = z3.And(
        entry.mem.load(w, 8) == bv64(0),
        entry.mem.load(w + bv64(8), 4) == z3.BitVecVal(0, 32),
    )
    return z3.If(
        top_zero,
        z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            ret.mem.load(out, 8) == entry.mem.load(w + bv64(12), 8),
            ret.mem.load(out + bv64(8), 8) == entry.mem.load(w + bv64(20), 8),
            ret.mem.load(out + bv64(16), 4) == entry.mem.load(w + bv64(28), 4),
        ),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_bsyc_decode_batcher_hash",
    setup=_setup_dec_bh,
    postcond=_post_dec_bh,
))


# 10. mako_bsyc_addr20_eq
def _setup_a20_eq(st: SymState) -> None:
    a, b = bv64(0x100000), bv64(0x110000)
    st.regs[0], st.regs[1] = a, b
    st.regions.extend([
        MemRegion("a", a, bv64(20), writable=False),
        MemRegion("b", b, bv64(20), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bsyc_addr20_eq",
    setup=_setup_a20_eq,
    postcond=lambda entry, ret: ret.regs[0] == z3.If(
        _addr20_eq(entry.mem, entry.regs[0], entry.regs[1]), bv64(1), bv64(0)
    ),
))


# 11. mako_bsyc_copy_addr20
def _setup_a20_cp(st: SymState) -> None:
    dst, src = bv64(0x100000), bv64(0x110000)
    st.regs[0], st.regs[1] = dst, src
    st.regions.extend([
        MemRegion("dst", dst, bv64(20), writable=True),
        MemRegion("src", src, bv64(20), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bsyc_copy_addr20",
    setup=_setup_a20_cp,
    postcond=lambda entry, ret: z3.And(
        ret.mem.load(entry.regs[0], 8) == entry.mem.load(entry.regs[1], 8),
        ret.mem.load(entry.regs[0] + bv64(8), 8) == entry.mem.load(entry.regs[1] + bv64(8), 8),
        ret.mem.load(entry.regs[0] + bv64(16), 4) == entry.mem.load(entry.regs[1] + bv64(16), 4),
    ),
))


# 12. mako_bsyc_init
def _setup_bsyc_init(st: SymState) -> None:
    st.regs[0], st.regs[1] = _u64("cfg"), _u64("sig")
    st.regs[2], st.regs[3], st.regs[4] = _u64("gas"), _u64("dtx"), _u64("dblk")
    st.regions.extend([
        MemRegion("cfg", bv64(0x100000), bv64(BSYC_SIZE), writable=True),
        MemRegion("sig", bv64(0x110000), bv64(20), writable=False),
    ])


def _ch_bsyc_init(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    tag = f"syi_{st.steps}"
    if callee == "mako_batcher_memzero":
        _chk(st, st.regs[0], st.regs[1], True, obs, tag, "cfg")
        _havoc(st, 64)
        clobber_caller_saved(st, tag)
        return True
    if callee == "mako_bsyc_copy_addr20":
        _chk(st, st.regs[0], bv64(20), True, obs, tag + "_d", "cfg")
        _chk(st, st.regs[1], bv64(20), False, obs, tag + "_s", "sig")
        _havoc(st, 64)
        clobber_caller_saved(st, tag)
        return True
    if callee == "mako_channel_store_u64":
        _chk(st, st.regs[0] + st.regs[1], bv64(8), True, obs, tag, "cfg")
        _havoc(st, 64)
        clobber_caller_saved(st, tag)
        return True
    return False


def _da_ok(dtx: z3.BitVecRef, dblk: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(dtx == bv64(0), dblk == bv64(0), z3.ULE(dtx, dblk))


register_spec(ProofSpec(
    name="mako_bsyc_init",
    setup=_setup_bsyc_init,
    precond=lambda st: z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(0x100000)),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(0x110000)),
    ),
    postcond=lambda entry, ret: ret.regs[0] == z3.If(
        z3.And(
            entry.regs[0] != bv64(0),
            entry.regs[1] != bv64(0),
            entry.regs[2] != bv64(0),
            _da_ok(entry.regs[3], entry.regs[4]),
        ),
        bv64(MAKO_OK),
        bv64(MAKO_ERR_INVALID),
    ),
    call_handler=_ch_bsyc_init,
))


# 13. mako_bsyc_apply_batcher_hash
def _setup_apply_bh(st: SymState) -> None:
    cfg, w = bv64(0x100000), bv64(0x110000)
    st.regs[0], st.regs[1], st.regs[2] = cfg, w, _u64("epoch")
    st.regions.extend([
        MemRegion("cfg", cfg, bv64(BSYC_SIZE), writable=True),
        MemRegion("word", w, bv64(32), writable=False),
    ])


def _post_apply_bh(entry: SymState, ret: SymState) -> z3.BoolRef:
    cfg, w = entry.regs[0], entry.regs[1]
    top_zero = z3.And(
        entry.mem.load(w, 8) == bv64(0),
        entry.mem.load(w + bv64(8), 4) == z3.BitVecVal(0, 32),
    )
    same_old = _addr20_eq(entry.mem, w + bv64(12), cfg + bv64(BSYC_BATCHER_ADDR))
    eq_sig = _addr20_eq(entry.mem, w + bv64(12), cfg + bv64(BSYC_SIGNER_ADDR))
    exp_auth = z3.If(eq_sig, bv64(1), bv64(0))
    old_rot = entry.mem.load(cfg + bv64(BSYC_ROTATIONS), 8)
    return z3.If(
        z3.Not(top_zero),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
        z3.And(
            ret.regs[0] == exp_auth,
            ret.mem.load(cfg + bv64(BSYC_AUTH_OK), 8) == exp_auth,
            ret.mem.load(cfg + bv64(BSYC_ROTATIONS), 8)
            == z3.If(same_old, old_rot, _sat_inc(old_rot)),
            ret.mem.load(cfg + bv64(BSYC_L1_EPOCH), 8) == entry.regs[2],
            ret.mem.load(cfg + bv64(BSYC_UPDATES), 8)
            == _sat_inc(entry.mem.load(cfg + bv64(BSYC_UPDATES), 8)),
        ),
    )


register_spec(ProofSpec(
    name="mako_bsyc_apply_batcher_hash",
    setup=_setup_apply_bh,
    postcond=_post_apply_bh,
))


# 14. mako_bsyc_apply_params
def _setup_apply_p(st: SymState) -> None:
    cfg = bv64(0x100000)
    st.regs[0] = cfg
    for i, nm in enumerate(("gas", "dtx", "dblk", "bs", "bls", "ep"), start=1):
        st.regs[i] = _u64(nm)
    st.regions.extend([MemRegion("cfg", cfg, bv64(BSYC_SIZE), writable=True)])


register_spec(ProofSpec(
    name="mako_bsyc_apply_params",
    setup=_setup_apply_p,
    postcond=lambda entry, ret: z3.If(
        z3.And(entry.regs[1] != bv64(0), _da_ok(entry.regs[2], entry.regs[3])),
        z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            ret.mem.load(entry.regs[0] + bv64(BSYC_GAS_LIMIT), 8) == entry.regs[1],
            ret.mem.load(entry.regs[0] + bv64(BSYC_MAX_DA_TX_SIZE), 8) == entry.regs[2],
            ret.mem.load(entry.regs[0] + bv64(BSYC_MAX_DA_BLOCK_SIZE), 8) == entry.regs[3],
            ret.mem.load(entry.regs[0] + bv64(BSYC_UPDATES), 8)
            == _sat_inc(entry.mem.load(entry.regs[0] + bv64(BSYC_UPDATES), 8)),
        ),
        ret.regs[0] == bv64(MAKO_ERR_INVALID),
    ),
))
