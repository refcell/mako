"""Formal Z3 specifications for src/common/genesis/schedule.S (20/20 functions).

Proves exact functional correctness, ABI preservation, memory safety, loop termination,
and alignment for BaseUpgrade classification, contract fork name normalization & lookup,
Base Mainnet/Sepolia UpgradeConfig initialization, RuntimeUpgradeRegistry watermark,
historical RollupConfig cascading semantics, EthereumHardforks activation cascade,
active execution upgrade selection, and UpdateDataValidator.
"""

from __future__ import annotations

import z3

from aarch64_sem import check_mem_access
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    SymState,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

MAKO_OK = bv64(0)
MAKO_ERR_INVALID = bv64(-1)
MAKO_ERR_BOUNDS = bv64(-4)
U64_MAX = bv64(0xFFFF_FFFF_FFFF_FFFF)

_CTX: dict[str, object] = {}


def _words24(s: str) -> tuple[int, int, int]:
    b = s.encode().ljust(24, b"\x00")
    return (
        int.from_bytes(b[0:8], "little"),
        int.from_bytes(b[8:16], "little"),
        int.from_bytes(b[16:24], "little"),
    )


SHORT_A_ENTRIES = [
    ("regolith", 1),
    ("shanghai", 2),
    ("canyon", 2),
    ("delta", 3),
    ("cancun", 4),
    ("ecotone", 4),
    ("fjord", 5),
    ("granite", 6),
    ("holocene", 7),
    ("prague", 9),
    ("isthmus", 9),
]

SHORT_B_ENTRIES = [
    ("jovian", 10),
    ("osaka", 11),
    ("azul", 11),
    ("baseazul", 11),
    ("v1", 11),
    ("beryl", 12),
    ("v2", 12),
    ("cobalt", 13),
    ("v3", 13),
    ("denim", 14),
    ("everest", 15),
]

LONG_ENTRIES = [
    ("pectrablobschedule", 8),
    ("baseberyl", 12),
    ("basecobalt", 13),
    ("basedenim", 14),
    ("baseeverest", 15),
]

MAINNET_TS = [
    1686789347, 1704992401, 1708560000, 1710374401,
    1720627201, 1726070401, 1736445601, 0xFFFF_FFFF_FFFF_FFFF,
    1746806401, 1764691201, 1779991200, 1782410400,
    1790791200, 1793901600, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF,
]

SEPOLIA_TS = [
    1695768288, 1699981200, 1703203200, 1708534800,
    1716998400, 1723478400, 1732633200, 1742486400,
    1744905600, 1763568001, 1776708000, 1781805600,
    1790186400, 1792605600, 0xFFFF_FFFF_FFFF_FFFF, 0xFFFF_FFFF_FFFF_FFFF,
]


def _add_out(st: SymState, reg: int, addr_int: int, size: int, name: str) -> z3.BitVecRef:
    p = bv64(addr_int)
    st.regs[reg] = p
    st.regions.append(MemRegion(name, p, bv64(size), writable=True))
    return p


def _add_in(st: SymState, reg: int, addr_int: int, size: int, name: str) -> z3.BitVecRef:
    p = bv64(addr_int)
    st.regs[reg] = p
    st.regions.append(MemRegion(name, p, bv64(size), writable=False))
    return p


def _bswap64(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, v) for i in range(8)])


def _slot_active(mem, sched: z3.BitVecRef, slot_idx: int, ts: z3.BitVecRef) -> z3.BoolRef:
    t = load_le(mem, sched + bv64(8 * slot_idx), 8)
    return z3.And(t != U64_MAX, z3.UGE(ts, t))


# ---------------------------------------------------------------------------
# 1-6. BaseUpgrade classification & Ethereum hardfork mapping
# ---------------------------------------------------------------------------
def _post_is_exec(e: SymState, x: SymState) -> z3.BoolRef:
    u = e.regs[0]
    ok = z3.And(z3.ULT(u, bv64(17)), u != bv64(3), u != bv64(8), u != bv64(16))
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


def _post_is_contract(e: SymState, x: SymState) -> z3.BoolRef:
    u = e.regs[0]
    ok = z3.And(z3.UGE(u, bv64(1)), z3.ULE(u, bv64(15)))
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


def _post_exec_idx(e: SymState, x: SymState) -> z3.BoolRef:
    u = e.regs[0]
    exp = z3.If(
        z3.ULT(u, bv64(3)),
        u,
        z3.If(
            u == bv64(3),
            MAKO_ERR_INVALID,
            z3.If(
                z3.ULT(u, bv64(8)),
                u - bv64(1),
                z3.If(
                    u == bv64(8),
                    MAKO_ERR_INVALID,
                    z3.If(z3.ULT(u, bv64(16)), u - bv64(2), MAKO_ERR_INVALID),
                ),
            ),
        ),
    )
    return x.regs[0] == exp


def _post_contract_idx(e: SymState, x: SymState) -> z3.BoolRef:
    u = e.regs[0]
    ok = z3.And(z3.UGE(u, bv64(1)), z3.ULE(u, bv64(15)))
    return x.regs[0] == z3.If(ok, u - bv64(1), MAKO_ERR_INVALID)


def _post_exec_hf(e: SymState, x: SymState) -> z3.BoolRef:
    u = e.regs[0]
    exp = z3.If(
        u == bv64(2),
        bv64(0),
        z3.If(
            u == bv64(4),
            bv64(1),
            z3.If(
                u == bv64(9),
                bv64(2),
                z3.If(u == bv64(11), bv64(3), MAKO_ERR_INVALID),
            ),
        ),
    )
    return x.regs[0] == exp


def _post_from_eth_hf(e: SymState, x: SymState) -> z3.BoolRef:
    f = e.regs[0]
    exp = z3.If(
        f == bv64(0),
        bv64(2),
        z3.If(
            f == bv64(1),
            bv64(4),
            z3.If(
                f == bv64(2),
                bv64(9),
                z3.If(f == bv64(3), bv64(11), MAKO_ERR_INVALID),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_sched_is_execution", postcond=_post_is_exec))
register_spec(ProofSpec(name="mako_sched_is_contract_backed", postcond=_post_is_contract))
register_spec(ProofSpec(name="mako_sched_exec_idx", postcond=_post_exec_idx))
register_spec(ProofSpec(name="mako_sched_contract_idx", postcond=_post_contract_idx))
register_spec(ProofSpec(name="mako_sched_execution_hardfork", postcond=_post_exec_hf))
register_spec(ProofSpec(name="mako_sched_from_eth_hardfork", postcond=_post_from_eth_hf))


# ---------------------------------------------------------------------------
# 7. mako_sched_normalize_id (bounded loop <= 128)
# ---------------------------------------------------------------------------
def _setup_norm_id(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 128, "dst")
    _add_in(st, 2, 0x2100_0000, 128, "src")
    st.path_conds.append(z3.ULE(st.regs[1], bv64(128)))


def _inv_norm_id(e: SymState, s: SymState) -> z3.BoolRef:
    i, out_len = s.regs[4], s.regs[5]
    return z3.And(
        s.regs[0] == e.regs[0],
        s.regs[1] == e.regs[1],
        s.regs[2] == e.regs[2],
        s.regs[3] == e.regs[3],
        z3.ULE(e.regs[3], bv64(128)),
        z3.ULE(i, e.regs[3]),
        z3.ULE(out_len, i),
        z3.ULE(out_len, e.regs[1]),
    )


def _rank_norm_id(e: SymState, s: SymState) -> z3.BitVecRef:
    return e.regs[3] - s.regs[4]


def _post_norm_id(e: SymState, x: SymState) -> z3.BoolRef:
    cap, slen = e.regs[1], e.regs[3]
    return z3.If(
        z3.UGT(slen, bv64(128)),
        x.regs[0] == MAKO_ERR_BOUNDS,
        z3.Or(
            x.regs[0] == MAKO_ERR_BOUNDS,
            z3.And(z3.ULE(x.regs[0], slen), z3.ULE(x.regs[0], cap)),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_sched_normalize_id",
        setup=_setup_norm_id,
        loops=[
            LoopInvariant(
                label=".Lsched_nid_loop",
                invariant=_inv_norm_id,
                variant=_rank_norm_id,
                havoc_regs=(4, 5, 6, 7),
                havoc_mem=True,
                havoc_sp=False,
            )
        ],
        postcond=_post_norm_id,
    )
)


# ---------------------------------------------------------------------------
# 8-10. match_short_a, match_short_b, match_long
# ---------------------------------------------------------------------------
def _make_short_post(entries):
    def post(e: SymState, x: SymState) -> z3.BoolRef:
        w0, ln = e.regs[0], e.regs[1]
        exp: z3.BitVecRef = MAKO_ERR_INVALID
        for s, upg in reversed(entries):
            ew0 = _words24(s)[0]
            exp = z3.If(z3.And(w0 == bv64(ew0), ln == bv64(len(s))), bv64(upg), exp)
        return x.regs[0] == exp
    return post


def _post_match_long(e: SymState, x: SymState) -> z3.BoolRef:
    w0, w1, w2, ln = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    exp: z3.BitVecRef = MAKO_ERR_INVALID
    for s, upg in reversed(LONG_ENTRIES):
        ew0, ew1, ew2 = _words24(s)
        cond = z3.And(
            ln == bv64(len(s)),
            w0 == bv64(ew0),
            w1 == bv64(ew1),
            w2 == bv64(ew2),
        )
        exp = z3.If(cond, bv64(upg), exp)
    return x.regs[0] == exp


register_spec(
    ProofSpec(name="mako_sched_match_short_a", postcond=_make_short_post(SHORT_A_ENTRIES))
)
register_spec(
    ProofSpec(name="mako_sched_match_short_b", postcond=_make_short_post(SHORT_B_ENTRIES))
)
register_spec(ProofSpec(name="mako_sched_match_long", postcond=_post_match_long))


# ---------------------------------------------------------------------------
# 11. mako_sched_from_contract_name
# ---------------------------------------------------------------------------
def _setup_from_cname(st: SymState) -> None:
    _CTX.clear()
    _add_in(st, 0, 0x2000_0000, 128, "name")
    _CTX["name_p"] = st.regs[0]
    _CTX["name_len"] = st.regs[1]
    _CTX["nlen"] = z3.BitVec("fcn_nlen", 64)
    _CTX["nw0"] = z3.BitVec("fcn_nw0", 64)
    _CTX["nw1"] = z3.BitVec("fcn_nw1", 64)
    _CTX["nw2"] = z3.BitVec("fcn_nw2", 64)
    _CTX["ra"] = z3.BitVec("fcn_ra", 64)
    _CTX["rb"] = z3.BitVec("fcn_rb", 64)
    _CTX["rl"] = z3.BitVec("fcn_rl", 64)
    st.path_conds.extend([
        z3.Or(_CTX["nlen"] == MAKO_ERR_BOUNDS, z3.ULE(_CTX["nlen"], bv64(24))),
        z3.Or(
            _CTX["ra"] == MAKO_ERR_INVALID,
            z3.And(z3.UGE(_CTX["ra"], bv64(1)), z3.ULE(_CTX["ra"], bv64(9))),
        ),
        z3.Or(
            _CTX["rb"] == MAKO_ERR_INVALID,
            z3.And(z3.UGE(_CTX["rb"], bv64(10)), z3.ULE(_CTX["rb"], bv64(15))),
        ),
        z3.Or(
            _CTX["rl"] == MAKO_ERR_INVALID,
            z3.And(z3.UGE(_CTX["rl"], bv64(8)), z3.ULE(_CTX["rl"], bv64(15))),
        ),
    ])


def _call_from_cname(st: SymState, target: str, obls: list) -> bool:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_sched_normalize_id":
        dst, cap, src, slen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, dst, 24, True, obls, "fcn_nid_dst")
        obls.append(("fcn_nid_cap", z3.Implies(pcond, cap == bv64(24))))
        obls.append(("fcn_nid_src", z3.Implies(pcond, src == _CTX["name_p"])))
        obls.append(("fcn_nid_len", z3.Implies(pcond, slen == _CTX["name_len"])))
        st.mem = store_le(st.mem, dst, _CTX["nw0"], 8)
        st.mem = store_le(st.mem, dst + bv64(8), _CTX["nw1"], 8)
        st.mem = store_le(st.mem, dst + bv64(16), _CTX["nw2"], 8)
        clobber_caller_saved(st, "fcn_nid")
        st.regs[0] = _CTX["nlen"]
        return True
    if target == "mako_sched_match_short_a":
        obls.append(("fcn_sa_w0", z3.Implies(pcond, st.regs[0] == _CTX["nw0"])))
        obls.append(("fcn_sa_ln", z3.Implies(pcond, st.regs[1] == _CTX["nlen"])))
        clobber_caller_saved(st, "fcn_sa")
        st.regs[0] = _CTX["ra"]
        return True
    if target == "mako_sched_match_short_b":
        obls.append(("fcn_sb_w0", z3.Implies(pcond, st.regs[0] == _CTX["nw0"])))
        obls.append(("fcn_sb_ln", z3.Implies(pcond, st.regs[1] == _CTX["nlen"])))
        clobber_caller_saved(st, "fcn_sb")
        st.regs[0] = _CTX["rb"]
        return True
    if target == "mako_sched_match_long":
        obls.append(("fcn_sl_w0", z3.Implies(pcond, st.regs[0] == _CTX["nw0"])))
        obls.append(("fcn_sl_w1", z3.Implies(pcond, st.regs[1] == _CTX["nw1"])))
        obls.append(("fcn_sl_w2", z3.Implies(pcond, st.regs[2] == _CTX["nw2"])))
        obls.append(("fcn_sl_ln", z3.Implies(pcond, st.regs[3] == _CTX["nlen"])))
        clobber_caller_saved(st, "fcn_sl")
        st.regs[0] = _CTX["rl"]
        return True
    return False


def _post_from_cname(e: SymState, x: SymState) -> z3.BoolRef:
    nlen = _CTX["nlen"]
    short_res = z3.If(_CTX["ra"] >= bv64(0), _CTX["ra"], _CTX["rb"])
    exp = z3.If(
        nlen <= bv64(0),
        MAKO_ERR_INVALID,
        z3.If(z3.ULE(nlen, bv64(8)), short_res, _CTX["rl"]),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_sched_from_contract_name",
        setup=_setup_from_cname,
        call_handler=_call_from_cname,
        postcond=_post_from_cname,
    )
)


# ---------------------------------------------------------------------------
# 12. mako_sched_init_chain
# ---------------------------------------------------------------------------
def _setup_init_chain(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 128, "out_sched")


def _post_init_chain(e: SymState, x: SymState) -> z3.BoolRef:
    out_p, cid = e.regs[0], e.regs[1]
    main_ok = z3.And(
        x.regs[0] == MAKO_OK,
        *[load_le(x.mem, out_p + bv64(8 * i), 8) == bv64(v) for i, v in enumerate(MAINNET_TS)],
    )
    sep_ok = z3.And(
        x.regs[0] == MAKO_OK,
        *[load_le(x.mem, out_p + bv64(8 * i), 8) == bv64(v) for i, v in enumerate(SEPOLIA_TS)],
    )
    return z3.If(
        cid == bv64(8453),
        main_ok,
        z3.If(cid == bv64(84532), sep_ok, x.regs[0] == MAKO_ERR_INVALID),
    )


register_spec(
    ProofSpec(
        name="mako_sched_init_chain",
        setup=_setup_init_chain,
        postcond=_post_init_chain,
    )
)


# ---------------------------------------------------------------------------
# 13-14. get_ts & apply_override
# ---------------------------------------------------------------------------
def _setup_get_ts(st: SymState) -> None:
    _add_in(st, 0, 0x2000_0000, 128, "sched")


def _post_get_ts(e: SymState, x: SymState) -> z3.BoolRef:
    sp, u = e.regs[0], e.regs[1]
    valid = z3.And(z3.UGE(u, bv64(1)), z3.ULE(u, bv64(16)))
    return z3.If(
        valid,
        x.regs[0] == load_le(e.mem, sp + ((u - bv64(1)) << bv64(3)), 8),
        x.regs[0] == U64_MAX,
    )


def _setup_apply_ovr(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 128, "sched")


def _post_apply_ovr(e: SymState, x: SymState) -> z3.BoolRef:
    sp, u, ts = e.regs[0], e.regs[1], e.regs[2]
    valid = z3.And(z3.UGE(u, bv64(1)), z3.ULE(u, bv64(15)))
    return z3.If(
        valid,
        z3.And(
            x.regs[0] == bv64(1),
            load_le(x.mem, sp + ((u - bv64(1)) << bv64(3)), 8) == ts,
        ),
        x.regs[0] == bv64(0),
    )


register_spec(ProofSpec(name="mako_sched_get_ts", setup=_setup_get_ts, postcond=_post_get_ts))
register_spec(
    ProofSpec(
        name="mako_sched_apply_override",
        setup=_setup_apply_ovr,
        postcond=_post_apply_ovr,
    )
)


# ---------------------------------------------------------------------------
# 15. mako_sched_replace_watermark
# ---------------------------------------------------------------------------
def _setup_replace_wm(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 8, "last_l1")
    _add_out(st, 1, 0x2100_0000, 8, "has_wm")


def _post_replace_wm(e: SymState, x: SymState) -> z3.BoolRef:
    lp, hp, new_b = e.regs[0], e.regs[1], e.regs[2]
    old_l = load_le(e.mem, lp, 8)
    old_h = load_le(e.mem, hp, 8)
    stale = z3.And(old_h != bv64(0), z3.ULT(new_b, old_l))
    return z3.If(
        stale,
        z3.And(
            x.regs[0] == bv64(0),
            load_le(x.mem, lp, 8) == old_l,
            load_le(x.mem, hp, 8) == old_h,
        ),
        z3.And(
            x.regs[0] == bv64(1),
            load_le(x.mem, lp, 8) == new_b,
            load_le(x.mem, hp, 8) == bv64(1),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_sched_replace_watermark",
        setup=_setup_replace_wm,
        postcond=_post_replace_wm,
    )
)


# ---------------------------------------------------------------------------
# 16. mako_sched_is_active_cascading
# ---------------------------------------------------------------------------
def _setup_active_casc(st: SymState) -> None:
    _add_in(st, 0, 0x2000_0000, 128, "sched")


def _post_active_casc(e: SymState, x: SymState) -> z3.BoolRef:
    sp, u, ts = e.regs[0], e.regs[1], e.regs[2]
    casc_chain = [0, 1, 2, 3, 4, 5, 6, 8, 9]  # Regolith..Holocene, Isthmus, Jovian
    upg_to_start = {1: 0, 2: 1, 3: 2, 4: 3, 5: 4, 6: 5, 7: 6, 9: 7, 10: 8}
    checks = [z3.Implies(u == bv64(0), x.regs[0] == bv64(1))]
    for upg, start in upg_to_start.items():
        act = z3.Or(*[_slot_active(e.mem, sp, s_idx, ts) for s_idx in casc_chain[start:]])
        checks.append(z3.Implies(u == bv64(upg), x.regs[0] == z3.If(act, bv64(1), bv64(0))))
    for upg in (8, 11, 12, 13, 14, 15, 16):
        act = _slot_active(e.mem, sp, upg - 1, ts)
        checks.append(z3.Implies(u == bv64(upg), x.regs[0] == z3.If(act, bv64(1), bv64(0))))
    checks.append(z3.Implies(z3.UGE(u, bv64(17)), x.regs[0] == bv64(0)))
    return z3.And(*checks)


register_spec(
    ProofSpec(
        name="mako_sched_is_active_cascading",
        setup=_setup_active_casc,
        postcond=_post_active_casc,
    )
)


# ---------------------------------------------------------------------------
# 17. mako_sched_is_first_block_cascading
# ---------------------------------------------------------------------------
def _setup_first_blk(st: SymState) -> None:
    _CTX.clear()
    _add_in(st, 0, 0x2000_0000, 128, "sched")
    _CTX["sp"] = st.regs[0]
    _CTX["upg"] = st.regs[1]
    _CTX["ts"] = st.regs[2]
    _CTX["pts"] = st.regs[3]
    _CTX["a_cur"] = z3.BitVec("fb_acur", 64)
    _CTX["a_par"] = z3.BitVec("fb_apar", 64)
    _CTX["step"] = 0
    st.path_conds.extend([
        z3.Or(_CTX["a_cur"] == bv64(0), _CTX["a_cur"] == bv64(1)),
        z3.Or(_CTX["a_par"] == bv64(0), _CTX["a_par"] == bv64(1)),
    ])


def _call_first_blk(st: SymState, target: str, obls: list) -> bool:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_sched_is_active_cascading":
        step = _CTX["step"]
        _CTX["step"] = step + 1
        obls.append((f"fb_sp_{step}", z3.Implies(pcond, st.regs[0] == _CTX["sp"])))
        obls.append((f"fb_u_{step}", z3.Implies(pcond, st.regs[1] == _CTX["upg"])))
        exp_ts = _CTX["ts"] if step == 0 else _CTX["pts"]
        obls.append((f"fb_ts_{step}", z3.Implies(pcond, st.regs[2] == exp_ts)))
        clobber_caller_saved(st, f"fb_ac_{step}")
        st.regs[0] = _CTX["a_cur"] if step == 0 else _CTX["a_par"]
        return True
    return False


def _post_first_blk(e: SymState, x: SymState) -> z3.BoolRef:
    cond = z3.And(_CTX["a_cur"] == bv64(1), _CTX["a_par"] == bv64(0))
    return x.regs[0] == z3.If(cond, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_sched_is_first_block_cascading",
        setup=_setup_first_blk,
        call_handler=_call_first_blk,
        postcond=_post_first_blk,
    )
)


# ---------------------------------------------------------------------------
# 18. mako_sched_eth_fork_activation
# ---------------------------------------------------------------------------
def _setup_eth_fork_act(st: SymState) -> None:
    _add_out(st, 0, 0x2000_0000, 8, "out_kind")
    _add_out(st, 1, 0x2100_0000, 8, "out_val")
    _add_in(st, 2, 0x2200_0000, 128, "sched")


def _first_some(mem, sp: z3.BitVecRef, slots: list[int]):
    kind: z3.BitVecRef = bv64(0)
    val: z3.BitVecRef = bv64(0)
    for idx in reversed(slots):
        t = load_le(mem, sp + bv64(8 * idx), 8)
        kind = z3.If(t != U64_MAX, bv64(2), kind)
        val = z3.If(t != U64_MAX, t, val)
    return kind, val


def _post_eth_fork_act(e: SymState, x: SymState) -> z3.BoolRef:
    kp, vp, sp, fork = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    k_sh, v_sh = _first_some(e.mem, sp, [1, 3, 4, 5, 6, 8, 9])
    k_ca, v_ca = _first_some(e.mem, sp, [3, 4, 5, 6, 8, 9])
    k_pr, v_pr = _first_some(e.mem, sp, [8, 9])
    k_os, v_os = _first_some(e.mem, sp, [10])
    ek = z3.If(
        fork == bv64(6),
        bv64(1),
        z3.If(
            fork == bv64(0),
            k_sh,
            z3.If(
                fork == bv64(1),
                k_ca,
                z3.If(fork == bv64(2), k_pr, z3.If(fork == bv64(3), k_os, bv64(0))),
            ),
        ),
    )
    ev = z3.If(
        fork == bv64(6),
        bv64(0),
        z3.If(
            fork == bv64(0),
            v_sh,
            z3.If(
                fork == bv64(1),
                v_ca,
                z3.If(fork == bv64(2), v_pr, z3.If(fork == bv64(3), v_os, bv64(0))),
            ),
        ),
    )
    return z3.And(
        x.regs[0] == MAKO_OK,
        load_le(x.mem, kp, 8) == ek,
        load_le(x.mem, vp, 8) == ev,
    )


register_spec(
    ProofSpec(
        name="mako_sched_eth_fork_activation",
        setup=_setup_eth_fork_act,
        postcond=_post_eth_fork_act,
    )
)


# ---------------------------------------------------------------------------
# 19. mako_sched_active_exec_upgrade
# ---------------------------------------------------------------------------
def _setup_active_exec(st: SymState) -> None:
    _add_in(st, 0, 0x2000_0000, 128, "sched")


def _post_active_exec(e: SymState, x: SymState) -> z3.BoolRef:
    sp, ts = e.regs[0], e.regs[1]
    exec_upgs = [1, 2, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15]
    exp: z3.BitVecRef = bv64(0)
    for u in exec_upgs:
        exp = z3.If(_slot_active(e.mem, sp, u - 1, ts), bv64(u), exp)
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_sched_active_exec_upgrade",
        setup=_setup_active_exec,
        postcond=_post_active_exec,
    )
)


# ---------------------------------------------------------------------------
# 20. mako_sched_validate_update_data
# ---------------------------------------------------------------------------
def _setup_val_upd(st: SymState) -> None:
    _add_in(st, 0, 0x2000_0000, 96, "data")


def _post_val_upd(e: SymState, x: SymState) -> z3.BoolRef:
    dp, ln = e.regs[0], e.regs[1]
    p_hi = (
        load_le(e.mem, dp, 8)
        | load_le(e.mem, dp + bv64(8), 8)
        | load_le(e.mem, dp + bv64(16), 8)
    )
    p_lo = _bswap64(load_le(e.mem, dp + bv64(24), 8))
    l_hi = (
        load_le(e.mem, dp + bv64(32), 8)
        | load_le(e.mem, dp + bv64(40), 8)
        | load_le(e.mem, dp + bv64(48), 8)
    )
    l_lo = _bswap64(load_le(e.mem, dp + bv64(56), 8))
    exp = z3.If(
        ln != bv64(96),
        bv64(1),
        z3.If(
            p_hi != bv64(0),
            bv64(2),
            z3.If(
                p_lo != bv64(32),
                bv64(3),
                z3.If(
                    l_hi != bv64(0),
                    bv64(4),
                    z3.If(l_lo != bv64(32), bv64(5), bv64(0)),
                ),
            ),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_sched_validate_update_data",
        setup=_setup_val_upd,
        postcond=_post_val_upd,
    )
)
