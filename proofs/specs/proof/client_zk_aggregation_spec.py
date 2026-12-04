"""Formal Z3 specifications for SP1 range & aggregation proof codec & collector."""

import z3
from aarch64_sem import (
    MemRegion,
    bv64,
    check_mem_access,
    load_le,
    store_le,
)
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

MAKO_OK = bv64(0)
MAKO_ERR_INVALID = bv64(-1)
MAKO_ERR_BOUNDS = bv64(-4)
MAKO_ERR_NOT_FOUND = bv64(-13)
MAKO_ERR_FULL = bv64(-14)
MAKO_ERR_CRYPTO = bv64(-15)

ZKAGG_MAX_RANGES = 32
ZKAGG_MAX_L1_HDRS = 64
ZKAGG_MAX_TOTAL_ROOTS = 256
ZKAGG_PACKED_FIXED = 228

ZKRB_SIZE = 256
ZKRB_L1_HEAD = 0
ZKRB_L2_PRE_ROOT = 32
ZKRB_L2_POST_ROOT = 64
ZKRB_ROLLUP_CFG_HASH = 96
ZKRB_SCHEDULE_ID = 128
ZKRB_L2_PRE_BLOCK = 160
ZKRB_L2_POST_BLOCK = 168
ZKRB_INTERVAL = 176
ZKRB_ROOTS_PTR = 184
ZKRB_ROOTS_COUNT = 192

ZKAH_SIZE = 64
ZKAH_BLOCK_HASH = 0
ZKAH_PARENT_HASH = 32

ZKAO_SIZE = 256
ZKAO_PROVER_ADDR = 0
ZKAO_START_L2_SEQ = 24
ZKAO_L1_HEAD = 32
ZKAO_L2_PRE_ROOT = 64
ZKAO_L2_POST_ROOT = 96
ZKAO_ROLLUP_CFG_HASH = 128
ZKAO_IMAGE_HASH = 160
ZKAO_SCHEDULE_ID = 192
ZKAO_END_L2_SEQ = 224
ZKAO_ROOTS_PTR = 232
ZKAO_ROOTS_COUNT = 240

WSTORE_SIZE = 48

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4010_0000)
_C_BASE = bv64(0x4020_0000)
_D_BASE = bv64(0x4030_0000)
_E_BASE = bv64(0x4040_0000)


def _bswap64(v):
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


def _in_buf(base, cap, addr, n):
    end = addr + n
    return z3.And(
        z3.UGE(addr, base),
        z3.UGE(end, addr),
        z3.ULE(end, base + cap),
    )


def _frame_inv(entry, st, frame_sz, save_regs):
    conds = [
        st.sp == entry.sp - bv64(frame_sz),
        load_le(st.mem, st.sp, 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
    ]
    for off, reg in save_regs:
        conds.append(load_le(st.mem, st.sp + bv64(off), 8) == entry.regs[reg])
    return conds


# ---------------------------------------------------------------------------
# 1. mako_zkagg_vkey_to_b256
# ---------------------------------------------------------------------------
def _setup_vkey(st):
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("out", _A_BASE, bv64(32), True))
    st.regions.append(MemRegion("vkey", _B_BASE, bv64(32), False))


def _inv_vkey(entry, st):
    return z3.And(
        st.regs[0] == _A_BASE,
        st.regs[1] == _B_BASE,
        z3.ULE(st.regs[2], bv64(8)),
    )


register_spec(ProofSpec(
    name="mako_zkagg_vkey_to_b256",
    setup=_setup_vkey,
    loops=[LoopInvariant(
        label=".Lzv_loop",
        invariant=_inv_vkey,
        variant=lambda entry, st: bv64(8) - st.regs[2],
        havoc_regs=[2, 3],
        havoc_mem=True,
    )],
    postcond=lambda entry, st: st.regs[0] == MAKO_OK,
))


# ---------------------------------------------------------------------------
# 2. mako_zkagg_validate_range
# ---------------------------------------------------------------------------
def _setup_val_range(st):
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("range", _A_BASE, bv64(ZKRB_SIZE), False))


def _post_val_range(entry, st):
    iv = load_le(entry.mem, _A_BASE + bv64(ZKRB_INTERVAL), 8)
    pre = load_le(entry.mem, _A_BASE + bv64(ZKRB_L2_PRE_BLOCK), 8)
    post = load_le(entry.mem, _A_BASE + bv64(ZKRB_L2_POST_BLOCK), 8)
    rc = load_le(entry.mem, _A_BASE + bv64(ZKRB_ROOTS_COUNT), 8)
    exp = z3.If(
        z3.Or(iv == bv64(0), z3.ULT(post, pre)),
        MAKO_ERR_INVALID,
        z3.If(z3.UGT(rc, bv64(ZKAGG_MAX_TOTAL_ROOTS)), MAKO_ERR_BOUNDS, MAKO_OK),
    )
    return st.regs[0] == exp


register_spec(ProofSpec(
    name="mako_zkagg_validate_range",
    setup=_setup_val_range,
    postcond=_post_val_range,
))


# ---------------------------------------------------------------------------
# 3. mako_zkagg_check_pair
# ---------------------------------------------------------------------------
def _setup_check_pair(st):
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("prev", _A_BASE, bv64(ZKRB_SIZE), False))
    st.regions.append(MemRegion("curr", _B_BASE, bv64(ZKRB_SIZE), False))


def _call_check_pair(st, target, obligations):
    if target == "mako_bytes_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, "pair_eq_a")
        check_mem_access(st, st.regs[1], 32, False, obligations, "pair_eq_b")
        clobber_caller_saved(st, "peq")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)))
        return True
    return False


def _post_check_pair(entry, st):
    iv_p = load_le(entry.mem, _A_BASE + bv64(ZKRB_INTERVAL), 8)
    iv_c = load_le(entry.mem, _B_BASE + bv64(ZKRB_INTERVAL), 8)
    post_p = load_le(entry.mem, _A_BASE + bv64(ZKRB_L2_POST_BLOCK), 8)
    pre_c = load_le(entry.mem, _B_BASE + bv64(ZKRB_L2_PRE_BLOCK), 8)
    return z3.And(
        z3.Implies(iv_p == bv64(0), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(st.regs[0] == MAKO_OK, z3.And(
            iv_p != bv64(0),
            iv_p == iv_c,
            post_p == pre_c,
        )),
        z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_CRYPTO,
            st.regs[0] == MAKO_ERR_INVALID,
        ),
    )


register_spec(ProofSpec(
    name="mako_zkagg_check_pair",
    setup=_setup_check_pair,
    call_handler=_call_check_pair,
    postcond=_post_check_pair,
))


# ---------------------------------------------------------------------------
# 4. mako_zkagg_verify_continuity
# ---------------------------------------------------------------------------
def _setup_verify_cont(st):
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("ranges", _A_BASE, bv64(ZKAGG_MAX_RANGES * ZKRB_SIZE), False))


def _call_verify_cont(st, target, obligations):
    if target == "mako_zkagg_validate_range":
        check_mem_access(st, st.regs[0], ZKRB_SIZE, False, obligations, "cont_val_r")
        clobber_caller_saved(st, "cval")
        st.path_conds.append(z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_INVALID,
            st.regs[0] == MAKO_ERR_BOUNDS,
        ))
        return True
    if target == "mako_zkagg_check_pair":
        check_mem_access(st, st.regs[0], ZKRB_SIZE, False, obligations, "cont_pair_a")
        check_mem_access(st, st.regs[1], ZKRB_SIZE, False, obligations, "cont_pair_b")
        clobber_caller_saved(st, "cpair")
        st.path_conds.append(z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_CRYPTO,
            st.regs[0] == MAKO_ERR_INVALID,
        ))
        return True
    return False


def _inv_verify_cont(entry, st):
    cnt = entry.regs[1]
    return z3.And(
        *_frame_inv(entry, st, 48, [(16, 19), (24, 20), (32, 21)]),
        st.regs[19] == _A_BASE,
        st.regs[20] == cnt,
        cnt != bv64(0),
        z3.ULE(cnt, bv64(ZKAGG_MAX_RANGES)),
        z3.UGE(st.regs[21], bv64(1)),
        z3.ULE(st.regs[21], cnt),
    )


def _post_verify_cont(entry, st):
    cnt = entry.regs[1]
    return z3.And(
        z3.Implies(cnt == bv64(0), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(z3.UGT(cnt, bv64(ZKAGG_MAX_RANGES)), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_INVALID,
            st.regs[0] == MAKO_ERR_BOUNDS,
            st.regs[0] == MAKO_ERR_CRYPTO,
        ),
    )


register_spec(ProofSpec(
    name="mako_zkagg_verify_continuity",
    setup=_setup_verify_cont,
    call_handler=_call_verify_cont,
    loops=[LoopInvariant(
        label=".Lzvc_loop",
        invariant=_inv_verify_cont,
        variant=lambda entry, st: st.regs[20] - st.regs[21],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 21],
        havoc_sp=True,
        havoc_mem=True,
    )],
    postcond=_post_verify_cont,
))


# ---------------------------------------------------------------------------
# 5. mako_zkagg_verify_l1_chain
# ---------------------------------------------------------------------------
def _setup_verify_l1_chain(st):
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("hdrs", _A_BASE, bv64(ZKAGG_MAX_L1_HDRS * ZKAH_SIZE), False))
    st.regions.append(MemRegion("head", _B_BASE, bv64(32), False))


def _call_verify_l1_chain(st, target, obligations):
    if target == "mako_bytes_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, "l1c_eq_a")
        check_mem_access(st, st.regs[1], 32, False, obligations, "l1c_eq_b")
        clobber_caller_saved(st, "l1eq")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)))
        return True
    return False


def _inv_verify_l1_chain(entry, st):
    cnt = entry.regs[1]
    exp_ok = z3.Or(
        st.regs[21] == _B_BASE,
        _in_buf(_A_BASE, bv64(ZKAGG_MAX_L1_HDRS * ZKAH_SIZE), st.regs[21], bv64(32)),
    )
    return z3.And(
        *_frame_inv(entry, st, 48, [(16, 19), (24, 20), (32, 21), (40, 22)]),
        st.regs[19] == _A_BASE,
        cnt != bv64(0),
        z3.ULE(cnt, bv64(ZKAGG_MAX_L1_HDRS)),
        z3.ULE(st.regs[20], cnt),
        exp_ok,
    )


def _post_verify_l1_chain(entry, st):
    cnt = entry.regs[1]
    return z3.And(
        z3.Implies(cnt == bv64(0), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(z3.UGT(cnt, bv64(ZKAGG_MAX_L1_HDRS)), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_INVALID,
            st.regs[0] == MAKO_ERR_BOUNDS,
            st.regs[0] == MAKO_ERR_CRYPTO,
        ),
    )


register_spec(ProofSpec(
    name="mako_zkagg_verify_l1_chain",
    setup=_setup_verify_l1_chain,
    call_handler=_call_verify_l1_chain,
    loops=[LoopInvariant(
        label=".Lzl1_loop",
        invariant=_inv_verify_l1_chain,
        variant=lambda entry, st: st.regs[20],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 20, 21, 22],
        havoc_sp=True,
        havoc_mem=True,
    )],
    postcond=_post_verify_l1_chain,
))


# ---------------------------------------------------------------------------
# 6. mako_zkagg_head_in_chain
# ---------------------------------------------------------------------------
def _setup_head_in_chain(st):
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("hdrs", _A_BASE, bv64(ZKAGG_MAX_L1_HDRS * ZKAH_SIZE), False))
    st.regions.append(MemRegion("target", _B_BASE, bv64(32), False))


def _inv_head_in_chain(entry, st):
    cnt = entry.regs[1]
    return z3.And(
        *_frame_inv(entry, st, 48, [(16, 19), (24, 20), (32, 21), (40, 22)]),
        st.regs[19] == _A_BASE,
        st.regs[20] == cnt,
        st.regs[21] == _B_BASE,
        z3.ULE(cnt, bv64(ZKAGG_MAX_L1_HDRS)),
        z3.ULE(st.regs[22], cnt),
    )


register_spec(ProofSpec(
    name="mako_zkagg_head_in_chain",
    setup=_setup_head_in_chain,
    call_handler=_call_verify_l1_chain,
    loops=[LoopInvariant(
        label=".Lzhc_loop",
        invariant=_inv_head_in_chain,
        variant=lambda entry, st: st.regs[20] - st.regs[22],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 22],
        havoc_sp=True,
        havoc_mem=True,
    )],
    postcond=lambda entry, st: z3.And(
        z3.Implies(z3.UGT(entry.regs[1], bv64(ZKAGG_MAX_L1_HDRS)), st.regs[0] == bv64(0)),
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
    ),
))


# ---------------------------------------------------------------------------
# 7. mako_zkagg_verify_all_l1_heads
# ---------------------------------------------------------------------------
def _setup_verify_all_heads(st):
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[4] = _C_BASE
    st.regions.append(MemRegion("ranges", _A_BASE, bv64(ZKAGG_MAX_RANGES * ZKRB_SIZE), False))
    st.regions.append(MemRegion("hdrs", _B_BASE, bv64(ZKAGG_MAX_L1_HDRS * ZKAH_SIZE), False))
    st.regions.append(MemRegion("head", _C_BASE, bv64(32), False))


def _call_verify_all_heads(st, target, obligations):
    if target == "mako_zkagg_verify_l1_chain":
        check_mem_access(st, st.regs[2], 32, False, obligations, "allh_latest")
        clobber_caller_saved(st, "vl1c")
        st.path_conds.append(z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_CRYPTO,
            st.regs[0] == MAKO_ERR_INVALID,
            st.regs[0] == MAKO_ERR_BOUNDS,
        ))
        return True
    if target == "mako_zkagg_head_in_chain":
        check_mem_access(st, st.regs[2], 32, False, obligations, "allh_rh")
        clobber_caller_saved(st, "hic")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)))
        return True
    return False


def _inv_verify_all_heads(entry, st):
    rcnt, hcnt = entry.regs[1], entry.regs[3]
    return z3.And(
        *_frame_inv(entry, st, 64, [(16, 19), (24, 20), (32, 21), (40, 22), (48, 23)]),
        st.regs[19] == _A_BASE,
        st.regs[20] == rcnt,
        st.regs[21] == _B_BASE,
        st.regs[22] == hcnt,
        rcnt != bv64(0),
        z3.ULE(rcnt, bv64(ZKAGG_MAX_RANGES)),
        hcnt != bv64(0),
        z3.ULE(hcnt, bv64(ZKAGG_MAX_L1_HDRS)),
        z3.ULE(st.regs[23], rcnt),
    )


def _post_verify_all_heads(entry, st):
    rcnt, hcnt = entry.regs[1], entry.regs[3]
    return z3.And(
        z3.Implies(z3.Or(rcnt == bv64(0), hcnt == bv64(0)),
                   z3.Or(st.regs[0] == MAKO_ERR_INVALID, st.regs[0] == MAKO_ERR_BOUNDS)),
        z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_INVALID,
            st.regs[0] == MAKO_ERR_BOUNDS,
            st.regs[0] == MAKO_ERR_CRYPTO,
            st.regs[0] == MAKO_ERR_NOT_FOUND,
        ),
    )


register_spec(ProofSpec(
    name="mako_zkagg_verify_all_l1_heads",
    setup=_setup_verify_all_heads,
    call_handler=_call_verify_all_heads,
    loops=[LoopInvariant(
        label=".Lzah_loop",
        invariant=_inv_verify_all_heads,
        variant=lambda entry, st: st.regs[20] - st.regs[23],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 23],
        havoc_sp=True,
        havoc_mem=True,
    )],
    postcond=_post_verify_all_heads,
))


# ---------------------------------------------------------------------------
# 8. mako_zkagg_concat_roots
# ---------------------------------------------------------------------------
def _setup_concat_roots(st):
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[4] = _C_BASE
    cap = st.regs[1]
    st.regions.append(MemRegion("out_roots", _A_BASE, bv64(ZKAGG_MAX_TOTAL_ROOTS * 32), True))
    st.regions.append(MemRegion("ranges", _B_BASE, bv64(ZKAGG_MAX_RANGES * ZKRB_SIZE), False))
    st.regions.append(MemRegion("out_tot", _C_BASE, bv64(8), True))
    st.path_conds.append(z3.ULE(cap, bv64(ZKAGG_MAX_TOTAL_ROOTS + 8)))


def _call_concat_roots(st, target, obligations):
    if target == "mako_bytes_copy":
        dst, n = st.regs[0], st.regs[2]
        cap_bytes = st.regs[20] << 5
        obligations.append((
            "concat_dst_bounds",
            z3.Implies(z3.And(*st.path_conds), _in_buf(_A_BASE, cap_bytes, dst, n)),
        ))
        clobber_caller_saved(st, "ccpy")
        return True
    return False


def _inv_concat_roots(entry, st):
    cap, rcnt = entry.regs[1], entry.regs[3]
    return z3.And(
        *_frame_inv(entry, st, 80, [
            (16, 19), (24, 20), (32, 21), (40, 22), (48, 23), (56, 24), (64, 25),
        ]),
        st.regs[19] == _A_BASE,
        st.regs[20] == cap,
        st.regs[21] == _B_BASE,
        st.regs[22] == rcnt,
        st.regs[25] == _C_BASE,
        rcnt != bv64(0),
        z3.ULE(rcnt, bv64(ZKAGG_MAX_RANGES)),
        z3.ULE(cap, bv64(ZKAGG_MAX_TOTAL_ROOTS)),
        z3.ULE(st.regs[23], rcnt),
        z3.ULE(st.regs[24], cap),
    )


def _post_concat_roots(entry, st):
    cap, rcnt = entry.regs[1], entry.regs[3]
    tot = load_le(st.mem, _C_BASE, 8)
    return z3.And(
        z3.Implies(rcnt == bv64(0), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(st.regs[0] == MAKO_OK, z3.ULE(tot, cap)),
        z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_INVALID,
            st.regs[0] == MAKO_ERR_BOUNDS,
        ),
    )


register_spec(ProofSpec(
    name="mako_zkagg_concat_roots",
    setup=_setup_concat_roots,
    call_handler=_call_concat_roots,
    loops=[LoopInvariant(
        label=".Lzcr_loop",
        invariant=_inv_concat_roots,
        variant=lambda entry, st: st.regs[22] - st.regs[23],
        havoc_regs=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 23, 24],
        havoc_sp=True,
        havoc_mem=True,
    )],
    postcond=_post_concat_roots,
))


# ---------------------------------------------------------------------------
# 9. mako_zkagg_encode_packed_outputs
# ---------------------------------------------------------------------------
def _setup_encode_packed(st):
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    cap = st.regs[1]
    st.path_conds.append(z3.ULE(cap, bv64(16384)))
    st.mem = store_le(st.mem, _B_BASE + bv64(ZKAO_ROOTS_PTR), _C_BASE, 8)
    st.regions.append(MemRegion("out", _A_BASE, cap, True))
    st.regions.append(MemRegion("agg", _B_BASE, bv64(ZKAO_SIZE), False))
    st.regions.append(MemRegion("roots", _C_BASE, bv64(ZKAGG_MAX_TOTAL_ROOTS * 32), False))


def _call_encode_packed(st, target, obligations):
    if target == "mako_bytes_copy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        cap = st.regions[0].length
        obligations.append((
            "packed_copy_dst",
            z3.Implies(z3.And(*st.path_conds), _in_buf(_A_BASE, cap, dst, n)),
        ))
        obligations.append((
            "packed_copy_src",
            z3.Implies(z3.And(*st.path_conds), z3.Or(
                _in_buf(_B_BASE, bv64(ZKAO_SIZE), src, n),
                _in_buf(_C_BASE, bv64(ZKAGG_MAX_TOTAL_ROOTS * 32), src, n),
            )),
        ))
        clobber_caller_saved(st, "epcpy")
        return True
    return False


def _post_encode_packed(entry, st):
    cap = entry.regs[1]
    rc = load_le(entry.mem, _B_BASE + bv64(ZKAO_ROOTS_COUNT), 8)
    need = (rc << 5) + bv64(ZKAGG_PACKED_FIXED)
    ok = z3.And(z3.ULE(rc, bv64(ZKAGG_MAX_TOTAL_ROOTS)), z3.UGE(cap, need))
    start_seq = load_le(entry.mem, _B_BASE + bv64(ZKAO_START_L2_SEQ), 8)
    end_seq = load_le(entry.mem, _B_BASE + bv64(ZKAO_END_L2_SEQ), 8)
    return z3.And(
        z3.Implies(z3.Not(ok), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Implies(ok, z3.And(
            st.regs[0] == need,
            load_le(st.mem, _A_BASE + bv64(84), 8) == _bswap64(start_seq),
            load_le(st.mem, _A_BASE + bv64(124), 8) == _bswap64(end_seq),
        )),
    )


register_spec(ProofSpec(
    name="mako_zkagg_encode_packed_outputs",
    setup=_setup_encode_packed,
    call_handler=_call_encode_packed,
    postcond=_post_encode_packed,
))


# ---------------------------------------------------------------------------
# 10. mako_zkagg_commit_digest
# ---------------------------------------------------------------------------
def _setup_commit_digest(st):
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[3] = _C_BASE
    cap = st.regs[2]
    st.path_conds.append(z3.ULE(cap, bv64(16384)))
    st.regions.append(MemRegion("digest", _A_BASE, bv64(32), True))
    st.regions.append(MemRegion("scratch", _B_BASE, cap, True))
    st.regions.append(MemRegion("agg", _C_BASE, bv64(ZKAO_SIZE), False))


def _call_commit_digest(st, target, obligations):
    if target == "mako_zkagg_encode_packed_outputs":
        check_mem_access(st, st.regs[2], ZKAO_SIZE, False, obligations, "cdig_agg")
        cap = st.regions[1].length
        clobber_caller_saved(st, "cdenc")
        st.path_conds.append(z3.Or(
            st.regs[0] == MAKO_ERR_BOUNDS,
            z3.And(z3.UGE(st.regs[0], bv64(ZKAGG_PACKED_FIXED)), z3.ULE(st.regs[0], cap)),
        ))
        return True
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, "cdig_out")
        cap = st.regions[1].length
        obligations.append((
            "cdig_in_bounds",
            z3.Implies(z3.And(*st.path_conds), _in_buf(_B_BASE, cap, st.regs[1], st.regs[2])),
        ))
        clobber_caller_saved(st, "cdkec")
        return True
    return False


register_spec(ProofSpec(
    name="mako_zkagg_commit_digest",
    setup=_setup_commit_digest,
    call_handler=_call_commit_digest,
    postcond=lambda entry, st: z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_BOUNDS),
))


# ---------------------------------------------------------------------------
# 11. mako_zkagg_witness_collect
# ---------------------------------------------------------------------------
def _setup_witness_collect(st):
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[2] = _C_BASE
    st.regs[4] = _D_BASE
    vlen = st.regs[3]
    st.path_conds.append(z3.ULE(vlen, bv64(4096)))
    st.regions.append(MemRegion("store", _A_BASE, bv64(WSTORE_SIZE), True))
    st.regions.append(MemRegion("key", _B_BASE, bv64(32), False))
    st.regions.append(MemRegion("val", _C_BASE, vlen, False))
    st.regions.append(MemRegion("out_dedup", _D_BASE, bv64(8), True))


def _call_witness_collect(st, target, obligations):
    if target == "mako_mpt_store_get":
        check_mem_access(st, st.regs[0], WSTORE_SIZE, False, obligations, "wc_get_st")
        check_mem_access(st, st.regs[1], 32, False, obligations, "wc_get_key")
        check_mem_access(st, st.regs[2], 8, True, obligations, "wc_get_oval")
        check_mem_access(st, st.regs[3], 8, True, obligations, "wc_get_olen")
        clobber_caller_saved(st, "wcget")
        st.path_conds.append(z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_NOT_FOUND))
        return True
    if target == "mako_mpt_store_put":
        check_mem_access(st, st.regs[0], WSTORE_SIZE, True, obligations, "wc_put_st")
        check_mem_access(st, st.regs[1], 32, False, obligations, "wc_put_key")
        vlen = st.regions[2].length
        obligations.append((
            "wc_put_val",
            z3.Implies(z3.And(*st.path_conds), _in_buf(_C_BASE, vlen, st.regs[2], st.regs[3])),
        ))
        clobber_caller_saved(st, "wcput")
        st.path_conds.append(z3.Or(
            st.regs[0] == MAKO_OK,
            st.regs[0] == MAKO_ERR_INVALID,
            st.regs[0] == MAKO_ERR_FULL,
        ))
        return True
    return False


def _post_witness_collect(entry, st):
    dedup = load_le(st.mem, _D_BASE, 8)
    return z3.And(
        z3.Implies(st.regs[0] == MAKO_OK, z3.Or(dedup == bv64(0), dedup == bv64(1))),
        z3.Or(st.regs[0] == MAKO_OK, st.regs[0] == MAKO_ERR_INVALID, st.regs[0] == MAKO_ERR_FULL),
    )


register_spec(ProofSpec(
    name="mako_zkagg_witness_collect",
    setup=_setup_witness_collect,
    call_handler=_call_witness_collect,
    postcond=_post_witness_collect,
))
