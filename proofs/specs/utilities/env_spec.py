"""100% formal machine-code proofs for src/utilities/cli/env.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_MAX_KEY = 64
_MAX_VAL = 256
_MAX_LINES = 256
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


# --- 1. mako_env_is_key_char ---

def _post_kc(e: SymState, r: SymState) -> z3.BoolRef:
    c, first = e.regs[0], e.regs[1]
    is_alpha = z3.Or(
        z3.And(z3.UGE(c, bv64(ord("A"))), z3.ULE(c, bv64(ord("Z")))),
        z3.And(z3.UGE(c, bv64(ord("a"))), z3.ULE(c, bv64(ord("z")))),
        c == bv64(ord("_")),
    )
    is_dig = z3.And(z3.UGE(c, bv64(ord("0"))), z3.ULE(c, bv64(ord("9"))))
    ok = z3.Or(is_alpha, z3.And(first == bv64(0), is_dig))
    return z3.And(r.regs[0] == z3.If(ok, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_env_is_key_char", postcond=_post_kc))


# --- 2 & 3. mako_env_parse_bool / mako_env_parse_log_level ---

def _call_mw(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_cli_match_word":
        m = _fresh("mw")
        st.path_conds.append(z3.Or(m == bv64(0), m == bv64(1)))
        st.regs[0] = m
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_env_parse_bool",
    setup=lambda st: st.regions.append(MemRegion("s", st.regs[0], st.regs[1], writable=False)),
    call_handler=_call_mw,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(_ERR_INVALID),
    ),
))

register_spec(ProofSpec(
    name="mako_env_parse_log_level",
    setup=lambda st: st.regions.append(MemRegion("s", st.regs[0], st.regs[1], writable=False)),
    call_handler=_call_mw,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], bv64(4)), r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 4. mako_env_parse_port ---

def _setup_pp(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], st.regs[1], st.regs[2], 8))
    st.regions.extend([
        MemRegion("s", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(8), writable=True),
    ])


def _call_dec(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_dec_to_u64":
        rc = _fresh("dec_rc")
        val = _fresh("dec_v")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.mem = store_le(st.mem, st.regs[2], val, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_env_parse_port",
    setup=_setup_pp,
    call_handler=_call_dec,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGE(load_le(r.mem, e.regs[2], 8), bv64(1)),
            z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(65535)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 5. mako_env_find_eol ---

register_spec(ProofSpec(
    name="mako_env_find_eol",
    setup=lambda st: st.regions.append(MemRegion("buf", st.regs[0], st.regs[1], writable=False)),
    precond=lambda e: z3.ULE(e.regs[2], e.regs[1]),
    loops=(
        LoopInvariant(
            label=".Lev_fe_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.UGE(st.regs[3], e.regs[2]),
                z3.ULE(st.regs[3], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[3],
            havoc_regs=(3, 4),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.UGE(r.regs[0], e.regs[2]),
        z3.ULE(r.regs[0], e.regs[1]),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_env_skip_ws",
    setup=lambda st: st.regions.append(MemRegion("buf", st.regs[0], st.regs[2], writable=False)),
    precond=lambda e: z3.ULE(e.regs[1], e.regs[2]),
    loops=(
        LoopInvariant(
            label=".Lev_sw_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[2] == e.regs[2],
                z3.UGE(st.regs[3], e.regs[1]),
                z3.ULE(st.regs[3], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.UGE(r.regs[0], e.regs[1]),
        z3.ULE(r.regs[0], e.regs[2]),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_env_trim_cr",
    setup=lambda st: st.regions.append(MemRegion("buf", st.regs[0], st.regs[2], writable=False)),
    precond=lambda e: z3.ULE(e.regs[1], e.regs[2]),
    postcond=lambda e, r: z3.And(
        z3.UGE(r.regs[0], e.regs[1]),
        z3.ULE(r.regs[0], e.regs[2]),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_env_is_comment",
    setup=lambda st: st.regions.append(MemRegion("buf", st.regs[0], st.regs[2], writable=False)),
    precond=lambda e: z3.ULE(e.regs[1], e.regs[2]),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(e.regs[1] == e.regs[2], r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 6. mako_env_parse_val ---

def _setup_pv(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], st.regs[2], st.regs[3], 8),
        regions_disjoint(st.regs[0], st.regs[2], st.regs[4], 8),
        regions_disjoint(st.regs[3], 8, st.regs[4], 8),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[2], writable=False),
        MemRegion("voff", st.regs[3], bv64(8), writable=True),
        MemRegion("vlen", st.regs[4], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_env_parse_val",
    setup=_setup_pv,
    precond=lambda e: z3.ULE(e.regs[1], e.regs[2]),
    loops=(
        LoopInvariant(
            label=".Lev_pv_lws",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0], st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3], st.regs[4] == e.regs[4],
                z3.UGE(st.regs[5], e.regs[1]), z3.ULE(st.regs[5], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[5],
            havoc_regs=(5, 6),
        ),
        LoopInvariant(
            label=".Lev_pv_rws",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0], st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3], st.regs[4] == e.regs[4],
                z3.UGE(st.regs[5], e.regs[1]), z3.ULE(st.regs[5], st.regs[7]),
                z3.ULE(st.regs[7], e.regs[2]),
            ),
            variant=lambda e, st: st.regs[7] - st.regs[5],
            havoc_regs=(6, 7, 8),
        ),
        LoopInvariant(
            label=".Lev_pv_ctl",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0], st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3], st.regs[4] == e.regs[4],
                z3.UGE(st.regs[5], e.regs[1]), z3.ULE(st.regs[5], st.regs[7]),
                z3.ULE(st.regs[7], e.regs[2]),
                st.regs[8] == st.regs[7] - st.regs[5],
                z3.ULE(st.regs[8], bv64(_MAX_VAL)),
                z3.UGE(st.regs[9], st.regs[5]), z3.ULE(st.regs[9], st.regs[7]),
            ),
            variant=lambda e, st: st.regs[7] - st.regs[9],
            havoc_regs=(6, 9),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGE(load_le(r.mem, e.regs[3], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[4], 8), bv64(_MAX_VAL)),
            z3.ULE(load_le(r.mem, e.regs[3], 8) + load_le(r.mem, e.regs[4], 8), e.regs[2]),
        ),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
    ),
))


# --- 7. mako_env_parse_key ---

def _setup_pk(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], st.regs[2], st.regs[3], 8))
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[2], writable=False),
        MemRegion("klen", st.regs[3], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_env_parse_key",
    setup=_setup_pk,
    precond=lambda e: z3.ULE(e.regs[1], e.regs[2]),
    loops=(
        LoopInvariant(
            label=".Lev_pk_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0], st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2], st.regs[3] == e.regs[3],
                z3.UGE(st.regs[4], e.regs[1]), z3.ULE(st.regs[4], e.regs[2]),
                z3.ULE(st.regs[4] - e.regs[1], bv64(_MAX_KEY)),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[4],
            havoc_regs=(4, 5, 6, 7),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.UGT(r.regs[0], e.regs[1]),
            z3.ULT(r.regs[0], e.regs[2]),
            load_le(r.mem, e.regs[3], 8) == r.regs[0] - e.regs[1],
            z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(_MAX_KEY)),
        ),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
    ),
))


# --- 8. mako_env_parse_line ---

def _setup_pl(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], st.regs[1], st.regs[3], 32),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[4], 8),
        regions_disjoint(st.regs[3], 32, st.regs[4], 8),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[3], bv64(32), writable=True),
        MemRegion("next_out", st.regs[4], bv64(8), writable=True),
    ])


def _call_pl(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_env_find_eol":
        eol = _fresh("eol")
        st.path_conds.extend([z3.UGE(eol, st.regs[2]), z3.ULE(eol, st.regs[1])])
        st.regs[0] = eol
        return
    if target == "mako_env_skip_ws":
        pos = _fresh("sw")
        st.path_conds.extend([z3.UGE(pos, st.regs[1]), z3.ULE(pos, st.regs[2])])
        st.regs[0] = pos
        return
    if target == "mako_env_trim_cr":
        end = _fresh("tc")
        st.path_conds.extend([z3.UGE(end, st.regs[1]), z3.ULE(end, st.regs[2])])
        st.regs[0] = end
        return
    if target == "mako_env_is_comment":
        ic = _fresh("ic")
        st.path_conds.extend([
            z3.Or(ic == bv64(0), ic == bv64(1)),
            z3.Implies(st.regs[1] == st.regs[2], ic == bv64(1)),
        ])
        st.regs[0] = ic
        return
    if target == "mako_env_parse_key":
        eq = _fresh("eq")
        kl = _fresh("kl")
        st.path_conds.extend([
            z3.Or(
                eq == bv64(_ERR_INVALID),
                z3.And(z3.UGT(eq, st.regs[1]), z3.ULT(eq, st.regs[2]),
                       kl == eq - st.regs[1], z3.ULE(kl, bv64(_MAX_KEY))),
            ),
        ])
        st.mem = store_le(st.mem, st.regs[3], kl, 8)
        st.regs[0] = eq
        return
    if target == "mako_env_parse_val":
        rc = _fresh("pv_rc")
        vo = _fresh("vo")
        vl = _fresh("vl")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)),
            z3.Implies(rc == bv64(0), z3.And(
                z3.UGE(vo, st.regs[1]), z3.ULE(vl, bv64(_MAX_VAL)),
                z3.ULE(vo + vl, st.regs[2]),
            )),
        ])
        st.mem = store_le(st.mem, st.regs[3], vo, 8)
        st.mem = store_le(st.mem, st.regs[4], vl, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_env_parse_line",
    setup=_setup_pl,
    call_handler=_call_pl,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.UGT(load_le(r.mem, e.regs[4], 8), e.regs[2]),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[1]),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 9, 10, 11. mako_env_apply_num_kv / str_kv / apply_kv ---

def _setup_kv(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], 96, st.regs[1], st.regs[2]),
        regions_disjoint(st.regs[0], 96, st.regs[3], st.regs[4]),
    ])
    st.regions.extend([
        MemRegion("cfg", st.regs[0], bv64(96), writable=True),
        MemRegion("k", st.regs[1], st.regs[2], writable=False),
        MemRegion("v", st.regs[3], st.regs[4], writable=False),
    ])


def _call_kv(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_cli_match_word":
        m = _fresh("mw")
        st.path_conds.append(z3.Or(m == bv64(0), m == bv64(1)))
        st.regs[0] = m
        return
    if target in ("mako_dec_to_u64", "mako_env_parse_port"):
        rc = _fresh("np_rc")
        val = _fresh("np_v")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.mem = store_le(st.mem, st.regs[2], val, 8)
        st.regs[0] = rc
        return
    if target == "mako_env_parse_log_level":
        lv = _fresh("lv")
        st.path_conds.append(z3.Or(z3.ULE(lv, bv64(4)), lv == bv64(_ERR_INVALID)))
        st.regs[0] = lv
        return
    if target == "mako_env_parse_bool":
        bv = _fresh("bv")
        st.path_conds.append(z3.Or(bv == bv64(0), bv == bv64(1), bv == bv64(_ERR_INVALID)))
        st.regs[0] = bv
        return
    if target in ("mako_env_apply_num_kv", "mako_env_apply_str_kv", "mako_env_apply_flag_kv"):
        rc = _fresh("ak_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


for _fn in ("mako_env_apply_num_kv", "mako_env_apply_str_kv",
            "mako_env_apply_flag_kv", "mako_env_apply_kv"):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_kv,
        call_handler=_call_kv,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(_ERR_INVALID),
        ),
    ))


# --- 12. mako_env_file_step ---

def _setup_fs(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], st.regs[1], st.regs[3], 96),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[4], 8),
        regions_disjoint(st.regs[3], 96, st.regs[4], 8),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[1], writable=False),
        MemRegion("cfg", st.regs[3], bv64(96), writable=True),
        MemRegion("next_out", st.regs[4], bv64(8), writable=True),
    ])


def _call_fs(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_env_parse_line":
        rc = _fresh("pl_rc")
        nxt = _fresh("pl_nxt")
        ko, kl, vo, vl = _fresh("ko"), _fresh("kl"), _fresh("vo"), _fresh("vl")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_ERR_INVALID)),
            z3.Implies(z3.Or(rc == bv64(0), rc == bv64(1)), z3.And(
                z3.UGT(nxt, st.regs[2]), z3.ULE(nxt, st.regs[1]),
            )),
            z3.Implies(rc == bv64(1), z3.And(
                z3.ULE(ko + kl, st.regs[1]), z3.ULE(vo + vl, st.regs[1]),
            )),
        ])
        st.mem = store_le(st.mem, st.regs[3] + bv64(0), ko, 8)
        st.mem = store_le(st.mem, st.regs[3] + bv64(8), kl, 8)
        st.mem = store_le(st.mem, st.regs[3] + bv64(16), vo, 8)
        st.mem = store_le(st.mem, st.regs[3] + bv64(24), vl, 8)
        st.mem = store_le(st.mem, st.regs[4], nxt, 8)
        st.regs[0] = rc
        return
    if target == "mako_env_apply_kv":
        rc = _fresh("ak_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_env_file_step",
    setup=_setup_fs,
    call_handler=_call_fs,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.UGT(load_le(r.mem, e.regs[4], 8), e.regs[2]),
            z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[1]),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 13. mako_env_parse_file ---

def _setup_pf(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], st.regs[1], st.regs[2], 96),
        regions_disjoint(st.regs[0], st.regs[1], st.regs[3], 8),
        regions_disjoint(st.regs[2], 96, st.regs[3], 8),
    ])
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[1], writable=False),
        MemRegion("cfg", st.regs[2], bv64(96), writable=True),
        MemRegion("applied_out", st.regs[3], bv64(8), writable=True),
    ])


def _call_pf(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_env_file_step":
        rc = _fresh("fs_rc")
        nxt = _fresh("fs_nxt")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_ERR_INVALID)),
            z3.Implies(z3.Or(rc == bv64(0), rc == bv64(1)), z3.And(
                z3.UGT(nxt, st.regs[2]), z3.ULE(nxt, st.regs[1]),
            )),
        ])
        st.mem = store_le(st.mem, st.regs[4], nxt, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_env_parse_file",
    setup=_setup_pf,
    call_handler=_call_pf,
    loops=(
        LoopInvariant(
            label=".Lev_pf_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(80),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], e.regs[1]),
                z3.ULE(load_le(st.mem, st.sp + bv64(72), 8), bv64(_MAX_LINES)),
                z3.ULE(st.regs[24], load_le(st.mem, st.sp + bv64(72), 8)),
            ),
            variant=lambda e, st: bv64(_MAX_LINES) - load_le(st.mem, st.sp + bv64(72), 8),
            havoc_regs=(0, 1, 2, 3, 4, 8, 23, 24),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(_MAX_LINES))),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))
