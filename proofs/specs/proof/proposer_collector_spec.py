"""100% formal machine-code proofs for src/proof/proposer/collector.S (11 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = bv64(0)
MAKO_ERR_INVALID = bv64(-1)
MAKO_ERR_BOUNDS = bv64(-4)
MAKO_ERR_NOT_FOUND = bv64(-13)
MAKO_ERR_FULL = bv64(-14)
MAKO_ERR_CRYPTO = bv64(-15)

_A = bv64(0x4000_0000)
_B = bv64(0x4001_0000)
_C = bv64(0x4002_0000)
_D = bv64(0x4003_0000)


def _in_buf(
    st: SymState,
    ptr: z3.BitVecRef,
    ln: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    label: str,
) -> None:
    """Proves [ptr, ptr+ln) lies inside one accessible region (no overflow)."""
    conds = []
    for r in st.regions:
        if writable and not r.writable:
            continue
        off = ptr - r.base
        conds.append(z3.And(
            z3.UGE(ptr, r.base),
            z3.ULE(off, r.length),
            z3.ULE(ln, r.length - off),
        ))
    ok = z3.Or(*conds) if conds else z3.BoolVal(False)
    guard = z3.And(*st.path_conds, ln != bv64(0)) if st.path_conds else (ln != bv64(0))
    obligations.append((label, z3.Implies(guard, ok)))


def _col_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_bytes_copy":
        _in_buf(st, st.regs[0], st.regs[2], True, obligations, f"cc_cp0_0x{st.pc:x}")
        _in_buf(st, st.regs[1], st.regs[2], False, obligations, f"cc_cp1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bytes_zero":
        _in_buf(st, st.regs[0], st.regs[1], True, obligations, f"cc_zr_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_dgf_write_dyn_bytes":
        ln = st.regs[2]
        pad = (ln + bv64(31)) & bv64(~31)
        tot = bv64(32) + pad
        _in_buf(st, st.regs[0], tot, True, obligations, f"cc_db0_0x{st.pc:x}")
        _in_buf(st, st.regs[1], ln, False, obligations, f"cc_db1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = tot
        return
    if target == "mako_bytes_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"cc_eq0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cc_eq1_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(
            z3.BitVec(f"eq_{st.steps}", 1) == z3.BitVecVal(1, 1),
            bv64(1), bv64(0),
        )
        return
    raise AssertionError(f"unexpected target {target}")


# 1. mako_dgf_game_lookup_count
def _setup_glc(st: SymState) -> None:
    st.regs[2] = _A
    st.regions.append(MemRegion("out", _A, bv64(8), True))


def _post_glc(e: SymState, st: SymState) -> z3.BoolRef:
    bi, ii = e.regs[0], e.regs[1]
    nz = z3.And(bi != bv64(0), ii != bv64(0))
    q = z3.UDiv(bi, ii)
    rem = bi - q * ii
    return z3.And(
        z3.Implies(z3.Not(nz), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(z3.And(nz, rem != bv64(0)), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(
            z3.And(nz, rem == bv64(0), z3.UGT(q, bv64(32))),
            st.regs[0] == MAKO_ERR_BOUNDS,
        ),
        z3.Implies(
            z3.And(nz, rem == bv64(0), z3.ULE(q, bv64(32))),
            z3.And(st.regs[0] == MAKO_OK, load_le(st.mem, _A, 8) == q),
        ),
    )


register_spec(ProofSpec(
    name="mako_dgf_game_lookup_count",
    setup=_setup_glc,
    postcond=_post_glc,
))


# 2. mako_dgf_encode_extra_data
def _setup_eed(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[3] = _B
    st.regs[4] = _C
    st.regs[6] = _D
    cap = st.regs[1]
    st.path_conds.append(z3.ULE(cap, bv64(2048)))
    st.regions.extend([
        MemRegion("out", _A, cap, True),
        MemRegion("parent", _B, bv64(20), False),
        MemRegion("roots", _C, bv64(32 * 32), False),
        MemRegion("out_len", _D, bv64(8), True),
    ])


def _post_eed(e: SymState, st: SymState) -> z3.BoolRef:
    cap, rc = e.regs[1], e.regs[5]
    need = bv64(52) + (rc << 5)
    ok = z3.And(z3.ULE(rc, bv64(32)), z3.UGE(cap, need))
    return z3.If(
        ok,
        z3.And(st.regs[0] == MAKO_OK, load_le(st.mem, _D, 8) == need),
        st.regs[0] == MAKO_ERR_BOUNDS,
    )


register_spec(ProofSpec(
    name="mako_dgf_encode_extra_data",
    setup=_setup_eed,
    call_handler=_col_call,
    postcond=_post_eed,
))


# 3. mako_dgf_write_dyn_bytes
def _setup_wdb(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[1] = _B
    ln = st.regs[2]
    st.path_conds.append(z3.ULE(ln, bv64(2048)))
    pad = (ln + bv64(31)) & bv64(~31)
    st.regions.extend([
        MemRegion("dst", _A, bv64(32) + pad, True),
        MemRegion("src", _B, ln, False),
    ])


def _post_wdb(e: SymState, st: SymState) -> z3.BoolRef:
    ln = e.regs[2]
    pad = (ln + bv64(31)) & bv64(~31)
    return st.regs[0] == bv64(32) + pad


register_spec(ProofSpec(
    name="mako_dgf_write_dyn_bytes",
    setup=_setup_wdb,
    call_handler=_col_call,
    postcond=_post_wdb,
))


# 4. mako_dgf_encode_create_calldata
def _setup_ecc(st: SymState) -> None:
    st.regs[0] = _A
    st.regs[3] = _B
    st.regs[4] = _C
    st.regs[6] = _D
    cap = st.regs[1]
    st.path_conds.append(z3.ULE(cap, bv64(4096)))
    st.regions.extend([
        MemRegion("out", _A, cap, True),
        MemRegion("claim", _B, bv64(32), False),
        MemRegion("extra", _C, bv64(1076), False),
        MemRegion("init", _D, bv64(512), False),
    ])


def _post_ecc(e: SymState, st: SymState) -> z3.BoolRef:
    cap, gt, el, il = e.regs[1], e.regs[2], e.regs[5], e.regs[7]
    pe = (el + bv64(31)) & bv64(~31)
    pi = (il + bv64(31)) & bv64(~31)
    tot = bv64(196) + pe + pi
    gt_ok = z3.LShR(gt, 32) == bv64(0)
    sz_ok = z3.And(z3.ULE(el, bv64(1076)), z3.ULE(il, bv64(512)), z3.UGE(cap, tot))
    return z3.And(
        z3.Implies(z3.Not(gt_ok), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(z3.And(gt_ok, z3.Not(sz_ok)), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Implies(
            z3.And(gt_ok, sz_ok),
            z3.And(
                st.regs[0] == tot,
                load_le(st.mem, _A, 4) == z3.BitVecVal(0x77F31110, 32),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_dgf_encode_create_calldata",
    setup=_setup_ecc,
    call_handler=_col_call,
    postcond=_post_ecc,
))


# 5. mako_disp_select_l1_head
def _setup_slh(st: SymState) -> None:
    st.regs[5] = _A
    st.regs[6] = _B
    st.regions.extend([
        MemRegion("h1", _A, bv64(32), False),
        MemRegion("h2", _B, bv64(32), False),
    ])


def _post_slh(e: SymState, st: SymState) -> z3.BoolRef:
    tgt, fl2, orig, fl1, rl1 = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    return z3.And(
        z3.Implies(z3.UGT(tgt, fl2), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Implies(z3.And(z3.ULE(tgt, fl2), z3.ULT(fl1, orig)), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(
            z3.And(z3.ULE(tgt, fl2), z3.UGE(fl1, orig), rl1 != fl1),
            st.regs[0] == MAKO_ERR_CRYPTO,
        ),
        z3.Implies(
            st.regs[0] == MAKO_OK,
            z3.And(z3.ULE(tgt, fl2), z3.UGE(fl1, orig), rl1 == fl1),
        ),
    )


register_spec(ProofSpec(
    name="mako_disp_select_l1_head",
    setup=_setup_slh,
    call_handler=_col_call,
    postcond=_post_slh,
))


# 6. mako_disp_classify_outcome (PSRV_ST: EMPTY=0,QUEUED=1,RUNNING=2,SUCCEEDED=3,FAILED=4,CANC=5)
def _post_dco(e: SymState, st: SymState) -> z3.BoolRef:
    outc, sst, rst, l1c = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    return z3.And(
        z3.ULE(st.regs[0], bv64(2)),
        z3.Implies(z3.ULE(outc, bv64(2)), st.regs[0] == bv64(0)),
        z3.Implies(z3.And(outc == bv64(6), l1c != bv64(0)), st.regs[0] == bv64(0)),
        z3.Implies(
            z3.And(outc == bv64(4), rst == bv64(0), sst == bv64(4)),
            st.regs[0] == bv64(1),
        ),
        z3.Implies(
            z3.And(outc == bv64(4), sst == bv64(5)),
            st.regs[0] == bv64(2),
        ),
        z3.Implies(
            z3.And(outc == bv64(4), rst != bv64(0)),
            st.regs[0] == bv64(2),
        ),
    )


register_spec(ProofSpec(name="mako_disp_classify_outcome", postcond=_post_dco))


# 7. mako_col_classify_poll (PSRV_ST: QUEUED=1, RUNNING=2, SUCCEEDED=3)
def _post_ccp(e: SymState, st: SymState) -> z3.BoolRef:
    rc, sst, has_r, val_r, disp = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    ready = z3.And(rc == MAKO_OK, sst == bv64(3), has_r != bv64(0), val_r != bv64(0))
    return z3.And(
        z3.ULE(st.regs[0], bv64(2)),
        (st.regs[0] == bv64(1)) == ready,
        z3.Implies(z3.And(rc == MAKO_ERR_NOT_FOUND, disp == bv64(0)), st.regs[0] == bv64(0)),
        z3.Implies(z3.And(rc == MAKO_ERR_NOT_FOUND, disp != bv64(0)), st.regs[0] == bv64(2)),
    )


register_spec(ProofSpec(name="mako_col_classify_poll", postcond=_post_ccp))


# 8. mako_col_classify_submit
def _post_ccs(e: SymState, st: SymState) -> z3.BoolRef:
    canc, tout, rc, rev = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    return z3.And(
        z3.ULE(st.regs[0], bv64(4)),
        z3.Implies(canc != bv64(0), st.regs[0] == bv64(1)),
        z3.Implies(z3.And(canc == bv64(0), tout != bv64(0)), st.regs[0] == bv64(2)),
        z3.Implies(z3.And(canc == bv64(0), tout == bv64(0), rc == MAKO_OK), st.regs[0] == bv64(0)),
        z3.Implies(
            z3.And(canc == bv64(0), tout == bv64(0), rc != MAKO_OK, rev == bv64(5)),
            st.regs[0] == bv64(4),
        ),
        z3.Implies(
            z3.And(
                canc == bv64(0), tout == bv64(0), rc != MAKO_OK,
                z3.Or(rev == bv64(6), rev == bv64(7)),
            ),
            st.regs[0] == bv64(3),
        ),
    )


register_spec(ProofSpec(name="mako_col_classify_submit", postcond=_post_ccs))


# 9. mako_pwin_init
def _setup_pwi(st: SymState) -> None:
    st.regs[0] = _A
    st.regions.append(MemRegion("w", _A, bv64(64), True))


def _post_pwi(e: SymState, st: SymState) -> z3.BoolRef:
    anc, lag, inf = e.regs[1], e.regs[2], e.regs[3]
    ok = z3.And(lag != bv64(0), inf != bv64(0), z3.ULE(inf, bv64(32)))
    return z3.If(
        ok,
        z3.And(
            st.regs[0] == MAKO_OK,
            load_le(st.mem, _A + bv64(0), 8) == anc,
            load_le(st.mem, _A + bv64(8), 8) == anc,
            load_le(st.mem, _A + bv64(16), 8) == anc,
            load_le(st.mem, _A + bv64(40), 8) == bv64(0),
        ),
        st.regs[0] == MAKO_ERR_INVALID,
    )


register_spec(ProofSpec(name="mako_pwin_init", setup=_setup_pwi, postcond=_post_pwi))


# 10. mako_pwin_try_dispatch
def _setup_pwd(st: SymState) -> None:
    st.regs[0] = _A
    st.regions.append(MemRegion("w", _A, bv64(64), True))


def _post_pwd(e: SymState, st: SymState) -> z3.BoolRef:
    tgt, fin = e.regs[1], e.regs[2]
    anc = load_le(e.mem, _A + bv64(0), 8)
    disp = load_le(e.mem, _A + bv64(16), 8)
    mlag = load_le(e.mem, _A + bv64(24), 8)
    minf = load_le(e.mem, _A + bv64(32), 8)
    inf = load_le(e.mem, _A + bv64(40), 8)
    bnd_ok = z3.And(z3.UGT(tgt, disp), z3.ULE(tgt, fin), z3.UGE(tgt, anc))
    cap_ok = z3.And(z3.ULE(tgt - anc, mlag), z3.ULT(inf, minf))
    return z3.And(
        z3.Implies(z3.Not(bnd_ok), st.regs[0] == MAKO_ERR_BOUNDS),
        z3.Implies(z3.And(bnd_ok, z3.Not(cap_ok)), st.regs[0] == MAKO_ERR_FULL),
        z3.Implies(
            z3.And(bnd_ok, cap_ok),
            z3.And(
                st.regs[0] == MAKO_OK,
                load_le(st.mem, _A + bv64(16), 8) == tgt,
                load_le(st.mem, _A + bv64(40), 8) == inf + bv64(1),
                z3.ULE(load_le(st.mem, _A + bv64(16), 8) - anc, mlag),
                z3.ULE(load_le(st.mem, _A + bv64(40), 8), minf),
            ),
        ),
    )


register_spec(ProofSpec(name="mako_pwin_try_dispatch", setup=_setup_pwd, postcond=_post_pwd))


# 11. mako_pwin_apply_collect
def _setup_pwc(st: SymState) -> None:
    st.regs[0] = _A
    st.regions.append(MemRegion("w", _A, bv64(64), True))


def _post_pwc(e: SymState, st: SymState) -> z3.BoolRef:
    tgt, outc, nanc = e.regs[1], e.regs[2], e.regs[3]
    anc = load_le(e.mem, _A + bv64(0), 8)
    sub = load_le(e.mem, _A + bv64(8), 8)
    disp = load_le(e.mem, _A + bv64(16), 8)
    anc2 = z3.If(z3.UGT(nanc, anc), nanc, anc)
    return z3.And(
        z3.Implies(z3.UGT(outc, bv64(4)), st.regs[0] == MAKO_ERR_INVALID),
        z3.Implies(
            st.regs[0] == MAKO_OK,
            z3.And(
                load_le(st.mem, _A + bv64(0), 8) == anc2,
                z3.UGE(load_le(st.mem, _A + bv64(0), 8), anc),
            ),
        ),
        z3.Implies(
            z3.And(outc == bv64(0), z3.UGT(tgt, sub), z3.ULE(tgt, disp)),
            z3.And(
                st.regs[0] == MAKO_OK,
                load_le(st.mem, _A + bv64(8), 8) == tgt,
            ),
        ),
        z3.Implies(
            z3.And(z3.UGE(outc, bv64(2)), z3.ULE(outc, bv64(4))),
            z3.And(
                st.regs[0] == MAKO_OK,
                load_le(st.mem, _A + bv64(40), 8) == bv64(0),
            ),
        ),
    )


register_spec(ProofSpec(name="mako_pwin_apply_collect", setup=_setup_pwc, postcond=_post_pwc))
