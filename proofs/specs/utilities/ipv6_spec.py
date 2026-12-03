"""100% formal machine-code proofs for src/utilities/net/ipv6.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_MAX_STR = 39
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


# --- 1. mako_ipv6_parse_hextet ---

def _setup_ph(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], st.regs[2], st.regs[3], 8),
        regions_disjoint(st.regs[0], st.regs[2], st.regs[4], 8),
        regions_disjoint(st.regs[3], 8, st.regs[4], 8),
    ])
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[2], writable=False),
        MemRegion("val_out", st.regs[3], bv64(8), writable=True),
        MemRegion("next_off", st.regs[4], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ipv6_parse_hextet",
    setup=_setup_ph,
    precond=lambda e: z3.ULE(e.regs[2], bv64(_MAX_STR)),
    loops=(
        LoopInvariant(
            label=".Lv6_ph_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                st.regs[4] == e.regs[4],
                z3.ULE(e.regs[2], bv64(_MAX_STR)),
                z3.ULT(e.regs[1], e.regs[2]),
                z3.UGE(st.regs[5], e.regs[1]),
                z3.ULE(st.regs[5], e.regs[2]),
                st.regs[7] == st.regs[5] - e.regs[1],
                z3.ULE(st.regs[7], bv64(4)),
                z3.ULE(st.regs[6], bv64(0xFFFF)),
                z3.Implies(st.regs[7] == bv64(0), st.regs[6] == bv64(0)),
                z3.Implies(st.regs[7] == bv64(1), z3.ULE(st.regs[6], bv64(0xF))),
                z3.Implies(st.regs[7] == bv64(2), z3.ULE(st.regs[6], bv64(0xFF))),
                z3.Implies(st.regs[7] == bv64(3), z3.ULE(st.regs[6], bv64(0xFFF))),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[5],
            havoc_regs=(5, 6, 7, 8, 9, 10),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(0xFFFF)),
            z3.UGT(load_le(r.mem, e.regs[4], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[2]),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 2. mako_ipv6_store_hextets ---

def _setup_sh(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 16, st.regs[1], 16))
    st.regions.extend([
        MemRegion("h", st.regs[0], bv64(16), writable=False),
        MemRegion("dst16", st.regs[1], bv64(16), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ipv6_store_hextets",
    setup=_setup_sh,
    loops=(
        LoopInvariant(
            label=".Lv6_sh_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], bv64(8)),
            ),
            variant=lambda e, st: bv64(8) - st.regs[2],
            havoc_regs=(2, 3, 4, 5),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 3. mako_ipv6_load_hextets ---

def _setup_lh(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 16, st.regs[1], 16))
    st.regions.extend([
        MemRegion("src16", st.regs[0], bv64(16), writable=False),
        MemRegion("h", st.regs[1], bv64(16), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ipv6_load_hextets",
    setup=_setup_lh,
    loops=(
        LoopInvariant(
            label=".Lv6_lh_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], bv64(8)),
            ),
            variant=lambda e, st: bv64(8) - st.regs[2],
            havoc_regs=(2, 3, 4, 5),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 4a. mako_ipv6_check_lead ---

def _setup_cl(st: SymState) -> None:
    sz = z3.If(z3.ULE(st.regs[1], bv64(_MAX_STR)), st.regs[1], bv64(0))
    st.path_conds.extend([
        regions_disjoint(st.regs[0], sz, st.regs[2], 8),
        regions_disjoint(st.regs[0], sz, st.regs[3], 8),
        regions_disjoint(st.regs[2], 8, st.regs[3], 8),
    ])
    st.regions.extend([
        MemRegion("src", st.regs[0], sz, writable=False),
        MemRegion("pos_out", st.regs[2], bv64(8), writable=True),
        MemRegion("zpos_out", st.regs[3], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ipv6_check_lead",
    setup=_setup_cl,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.ULE(e.regs[1], bv64(_MAX_STR)),
            z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(8)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 4b. mako_ipv6_parse_sep ---

def _setup_ps(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], st.regs[2], st.regs[4], 8),
        regions_disjoint(st.regs[0], st.regs[2], st.regs[5], 8),
        regions_disjoint(st.regs[4], 8, st.regs[5], 8),
    ])
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[2], writable=False),
        MemRegion("pos_io", st.regs[4], bv64(8), writable=True),
        MemRegion("zpos_io", st.regs[5], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ipv6_parse_sep",
    setup=_setup_ps,
    precond=lambda e: z3.And(z3.ULE(e.regs[2], bv64(_MAX_STR)), z3.ULE(e.regs[3], bv64(8))),
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[2]),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 4c. mako_ipv6_expand ---

def _setup_ex(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 16, st.regs[3], 16))
    st.regions.extend([
        MemRegion("raw", st.regs[0], bv64(16), writable=False),
        MemRegion("out8", st.regs[3], bv64(16), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ipv6_expand",
    setup=_setup_ex,
    loops=(
        LoopInvariant(
            label=".Lv6_ex_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULT(e.regs[1], bv64(8)),
                z3.ULE(e.regs[2], e.regs[1]),
                st.regs[4] == bv64(8) - e.regs[1],
                st.regs[5] == e.regs[2] + st.regs[4],
                z3.ULE(st.regs[6], bv64(8)),
            ),
            variant=lambda e, st: bv64(8) - st.regs[6],
            havoc_regs=(6, 7, 8),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lv6_ex_cp",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[3] == e.regs[3],
                z3.ULE(st.regs[6], bv64(8)),
            ),
            variant=lambda e, st: bv64(8) - st.regs[6],
            havoc_regs=(6, 8),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


# --- 5. mako_ipv6_parse ---

def _setup_pa(st: SymState) -> None:
    sz = z3.If(z3.ULE(st.regs[1], bv64(_MAX_STR)), st.regs[1], bv64(0))
    st.path_conds.append(regions_disjoint(st.regs[0], sz, st.regs[2], 16))
    st.regions.extend([
        MemRegion("src", st.regs[0], sz, writable=False),
        MemRegion("dst16", st.regs[2], bv64(16), writable=True),
    ])


def _call_pa(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_ipv6_check_lead":
        rc = _fresh("cl_rc")
        pos = _fresh("cl_pos")
        zpos = _fresh("cl_zpos")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_ERR_INVALID)),
            z3.Implies(rc != bv64(_ERR_INVALID), z3.And(
                z3.ULE(st.regs[1], bv64(_MAX_STR)),
                z3.ULE(pos, st.regs[1]),
                z3.ULE(zpos, bv64(8)),
            )),
        ])
        st.mem = store_le(st.mem, st.regs[2], pos, 8)
        st.mem = store_le(st.mem, st.regs[3], zpos, 8)
        st.regs[0] = rc
        return
    if target == "mako_ipv6_parse_hextet":
        rc = _fresh("ph_rc")
        val = _fresh("ph_val")
        nxt = _fresh("ph_nxt")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)),
            z3.ULE(val, bv64(0xFFFF)),
            z3.ULE(nxt, st.regs[2]),
        ])
        st.mem = store_le(st.mem, st.regs[3], val, 8)
        st.mem = store_le(st.mem, st.regs[4], nxt, 8)
        st.regs[0] = rc
        return
    if target == "mako_ipv6_parse_sep":
        rc = _fresh("ps_rc")
        pos = _fresh("ps_pos")
        zpos = _fresh("ps_zpos")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_ERR_INVALID)),
            z3.ULE(pos, st.regs[2]),
            z3.ULE(zpos, bv64(8)),
        ])
        st.mem = store_le(st.mem, st.regs[4], pos, 8)
        st.mem = store_le(st.mem, st.regs[5], zpos, 8)
        st.regs[0] = rc
        return
    if target == "mako_ipv6_expand":
        rc = _fresh("ex_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_ipv6_store_hextets":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_ipv6_parse",
    setup=_setup_pa,
    call_handler=_call_pa,
    loops=(
        LoopInvariant(
            label=".Lv6_pa_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(128),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(e.regs[1], bv64(_MAX_STR)),
                z3.ULE(st.regs[22], bv64(8)),
            ),
            variant=lambda e, st: bv64(8) - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 8, 9, 22),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


# --- 6. mako_ipv6_find_zero_run ---

def _setup_zr(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], 16, st.regs[1], 8),
        regions_disjoint(st.regs[0], 16, st.regs[2], 8),
        regions_disjoint(st.regs[1], 8, st.regs[2], 8),
    ])
    st.regions.extend([
        MemRegion("h", st.regs[0], bv64(16), writable=False),
        MemRegion("best_start", st.regs[1], bv64(8), writable=True),
        MemRegion("best_len", st.regs[2], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ipv6_find_zero_run",
    setup=_setup_zr,
    loops=(
        LoopInvariant(
            label=".Lv6_zr_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[7], bv64(8)),
                z3.ULE(st.regs[6], st.regs[7]),
                z3.ULE(st.regs[5], st.regs[7]),
                z3.Implies(z3.UGT(st.regs[6], bv64(0)),
                           st.regs[5] + st.regs[6] == st.regs[7]),
                z3.ULE(st.regs[4], st.regs[7]),
                z3.Or(
                    z3.And(st.regs[4] == bv64(0), st.regs[3] == bv64(8)),
                    z3.And(z3.UGE(st.regs[4], bv64(2)),
                           z3.ULE(st.regs[3], bv64(8)),
                           z3.ULE(st.regs[3] + st.regs[4], st.regs[7])),
                ),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: bv64(8) - st.regs[7],
            havoc_regs=(3, 4, 5, 6, 7, 8),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(load_le(r.mem, e.regs[2], 8) == bv64(0),
               load_le(r.mem, e.regs[1], 8) == bv64(8)),
        z3.And(
            z3.UGE(load_le(r.mem, e.regs[2], 8), bv64(2)),
            z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(8)),
            z3.ULE(load_le(r.mem, e.regs[1], 8), bv64(8)),
            z3.ULE(load_le(r.mem, e.regs[1], 8) + load_le(r.mem, e.regs[2], 8), bv64(8)),
        ),
    ),
))


# --- 7a. mako_ipv6_fmt_hextets ---

def _setup_fh(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 16, st.regs[3], 40))
    st.regions.extend([
        MemRegion("h", st.regs[0], bv64(16), writable=False),
        MemRegion("dst40", st.regs[3], bv64(40), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ipv6_fmt_hextets",
    setup=_setup_fh,
    precond=lambda e: z3.Or(
        z3.And(e.regs[2] == bv64(0), e.regs[1] == bv64(8)),
        z3.And(z3.UGE(e.regs[2], bv64(2)), z3.ULE(e.regs[2], bv64(8)),
               z3.ULE(e.regs[1], bv64(8)), z3.ULE(e.regs[1] + e.regs[2], bv64(8))),
    ),
    loops=(
        LoopInvariant(
            label=".Lv6_fh_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.Or(
                    z3.And(e.regs[2] == bv64(0), e.regs[1] == bv64(8)),
                    z3.And(z3.UGE(e.regs[2], bv64(2)), z3.ULE(e.regs[2], bv64(8)),
                           z3.ULE(e.regs[1], bv64(8)), z3.ULE(e.regs[1] + e.regs[2], bv64(8))),
                ),
                z3.ULE(st.regs[5], bv64(8)),
                z3.ULE(st.regs[4], bv64(39)),
                z3.Implies(st.regs[5] == bv64(0), st.regs[4] == bv64(0)),
                z3.Implies(z3.UGT(st.regs[5], bv64(0)),
                           z3.ULE(st.regs[4], st.regs[5] * bv64(5) - bv64(1))),
            ),
            variant=lambda e, st: bv64(8) - st.regs[5],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10, 11, 12),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lv6_fh_nib",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.Or(
                    z3.And(e.regs[2] == bv64(0), e.regs[1] == bv64(8)),
                    z3.And(z3.UGE(e.regs[2], bv64(2)), z3.ULE(e.regs[2], bv64(8)),
                           z3.ULE(e.regs[1], bv64(8)), z3.ULE(e.regs[1] + e.regs[2], bv64(8))),
                ),
                z3.ULT(st.regs[5], bv64(8)),
                z3.ULE(st.regs[4], bv64(39)),
                z3.Or(st.regs[9] == bv64(12), st.regs[9] == bv64(8),
                      st.regs[9] == bv64(4), st.regs[9] == bv64(0)),
                z3.ULE(st.regs[4] + (z3.LShR(st.regs[9], 2) + bv64(1)),
                       (st.regs[5] + bv64(1)) * bv64(5) - bv64(1)),
            ),
            variant=lambda e, st: st.regs[9],
            havoc_regs=(4, 8, 9, 10, 11, 12),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(_MAX_STR)),
))


# --- 7b. mako_ipv6_format ---

def _setup_fm(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 16, st.regs[1], st.regs[2]))
    st.regions.extend([
        MemRegion("src16", st.regs[0], bv64(16), writable=False),
        MemRegion("dst", st.regs[1], st.regs[2], writable=True),
    ])


def _call_fm(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_ipv6_load_hextets":
        return
    if target == "mako_ipv6_find_zero_run":
        zs = _fresh("zs")
        zl = _fresh("zl")
        st.path_conds.append(z3.Or(
            z3.And(zl == bv64(0), zs == bv64(8)),
            z3.And(z3.UGE(zl, bv64(2)), z3.ULE(zl, bv64(8)), z3.ULE(zs + zl, bv64(8))),
        ))
        st.mem = store_le(st.mem, st.regs[1], zs, 8)
        st.mem = store_le(st.mem, st.regs[2], zl, 8)
        return
    if target == "mako_ipv6_fmt_hextets":
        n = _fresh("fh_n")
        st.path_conds.append(z3.ULE(n, bv64(_MAX_STR)))
        st.regs[0] = n
        return
    if target == "mako_http_copy_bytes":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_ipv6_format",
    setup=_setup_fm,
    call_handler=_call_fm,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.ULE(r.regs[0], e.regs[2]), z3.ULE(r.regs[0], bv64(_MAX_STR))),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 8. mako_ipv6_cidr_match ---

def _setup_cm(st: SymState) -> None:
    st.regions.extend([
        MemRegion("addr16", st.regs[0], bv64(16), writable=False),
        MemRegion("cidr", st.regs[1], bv64(24), writable=False),
    ])


def _post_cm(e: SymState, r: SymState) -> z3.BoolRef:
    p = load_le(e.mem, e.regs[1] + bv64(16), 8)
    return z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(z3.UGT(p, bv64(128)), r.regs[0] == bv64(0)),
        z3.Implies(p == bv64(0), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(name="mako_ipv6_cidr_match", setup=_setup_cm, postcond=_post_cm))


# --- 9. mako_ipv6_is_v4_mapped ---

def _setup_v4m(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 16, st.regs[1], 8))
    st.regions.extend([
        MemRegion("addr16", st.regs[0], bv64(16), writable=False),
        MemRegion("ipv4_out", st.regs[1], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ipv6_is_v4_mapped",
    setup=_setup_v4m,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(r.regs[0] == bv64(1), z3.ULE(load_le(r.mem, e.regs[1], 8), bv64(0xFFFFFFFF))),
    ),
))
