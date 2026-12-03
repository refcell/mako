"""100% formal machine-code proofs for src/utilities/proxy/proxy.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_NOT_FOUND = (1 << 64) - 13
_ERR_FULL = (1 << 64) - 14
_MAX_LEN = 1 << 40
_PROXY_SIZE = 272
_PROXY_MAX = 16


def _proxy_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_proxy_parse_octet":
        pos, slen, out_p = st.regs[1], st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"ppo_{st.steps}")
        rc = z3.BitVec(f"ppo_rc_{st.steps}", 64)
        nxt = z3.BitVec(f"ppo_nxt_{st.steps}", 64)
        ok = z3.And(z3.ULE(rc, bv64(255)), z3.UGT(nxt, pos), z3.ULE(nxt, slen))
        st.path_conds.append(z3.Or(ok, rc == bv64(_ERR_INVALID)))
        st.mem = store_le(st.mem, out_p, nxt, 8)
        st.regs[0] = rc
        return
    if target == "mako_proxy_check_byte":
        pos, slen = st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"pcb_{st.steps}")
        rc = z3.BitVec(f"pcb_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(1), z3.ULT(pos, slen)),
            rc == bv64(0),
        ))
        st.regs[0] = rc
        return
    if target == "mako_proxy_find_slash":
        slen = st.regs[1]
        clobber_caller_saved(st, f"pfs_{st.steps}")
        rc = z3.BitVec(f"pfs_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(rc, slen), rc == bv64(_ERR_NOT_FOUND)))
        st.regs[0] = rc
        return
    if target == "mako_proxy_parse_ipv4":
        out_p = st.regs[2]
        clobber_caller_saved(st, f"pi4_{st.steps}")
        rc = z3.BitVec(f"pi4_rc_{st.steps}", 64)
        ip = z3.BitVec(f"pi4_ip_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ip, bv64(0xFFFFFFFF)))
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.mem = store_le(st.mem, out_p, ip, 8)
        st.regs[0] = rc
        return
    if target == "mako_proxy_is_trusted":
        clobber_caller_saved(st, f"pit_{st.steps}")
        rc = z3.BitVec(f"pit_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_proxy_prev_seg":
        end, s_out, e_out = st.regs[1], st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"pps_{st.steps}")
        nxt = z3.BitVec(f"pps_nxt_{st.steps}", 64)
        ss = z3.BitVec(f"pps_ss_{st.steps}", 64)
        se = z3.BitVec(f"pps_se_{st.steps}", 64)
        st.path_conds.extend([
            z3.ULT(nxt, end),
            z3.ULE(ss, se),
            z3.ULE(se, end),
        ])
        st.mem = store_le(st.mem, s_out, ss, 8)
        st.mem = store_le(st.mem, e_out, se, 8)
        st.regs[0] = nxt
        return
    if target == "mako_proxy_forwarded_ip":
        out_p = st.regs[3]
        clobber_caller_saved(st, f"pfi_{st.steps}")
        rc = z3.BitVec(f"pfi_rc_{st.steps}", 64)
        ip = z3.BitVec(f"pfi_ip_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ip, bv64(0xFFFFFFFF)))
        st.path_conds.append(z3.Or(
            rc == bv64(0), rc == bv64(_ERR_NOT_FOUND), rc == bv64(_ERR_INVALID),
        ))
        st.mem = store_le(st.mem, out_p, ip, 8)
        st.regs[0] = rc
        return
    if target == "mako_proxy_try_client_ip":
        out_p = st.regs[4]
        clobber_caller_saved(st, f"ptc_{st.steps}")
        rc = z3.BitVec(f"ptc_rc_{st.steps}", 64)
        ip = z3.BitVec(f"ptc_ip_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ip, bv64(0xFFFFFFFF)))
        st.path_conds.append(z3.Or(
            rc == bv64(0), rc == bv64(_ERR_NOT_FOUND), rc == bv64(_ERR_INVALID),
        ))
        st.mem = store_le(st.mem, out_p, ip, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in proxy_spec: {target}")


# --- 1. mako_proxy_parse_octet ---

def _setup_ppo(st: SymState) -> None:
    src, pos, slen, out_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.path_conds.extend([z3.ULE(slen, bv64(_MAX_LEN)), z3.ULE(pos, slen)])
    st.regions.extend([
        MemRegion("src", src, slen, writable=False),
        MemRegion("next_out", out_p, bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_proxy_parse_octet",
    setup=_setup_ppo,
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.ULE(r.regs[0], bv64(255)),
            z3.UGT(load_le(r.mem, e.regs[3], 8), e.regs[1]),
            z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2]),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 2. mako_proxy_check_byte ---

def _setup_pcb(st: SymState) -> None:
    src, pos, slen = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.extend([z3.ULE(slen, bv64(_MAX_LEN)), z3.ULE(pos, slen)])
    st.regions.append(MemRegion("src", src, slen, writable=False))


def _post_pcb(e: SymState, r: SymState) -> z3.BoolRef:
    src, pos, slen, ch = e.regs[0], e.regs[1], e.regs[2], e.regs[3] & bv64(0xFF)
    hit = z3.And(z3.ULT(pos, slen), z3.ZeroExt(56, load_le(e.mem, src + pos, 1)) == ch)
    return z3.And(r.regs[0] == z3.If(hit, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_proxy_check_byte",
    setup=_setup_pcb,
    postcond=_post_pcb,
))


# --- 3. mako_proxy_parse_ipv4 ---

def _setup_pi4(st: SymState) -> None:
    src, slen, out_p = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(slen, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("src", src, slen, writable=False),
        MemRegion("ip_out", out_p, bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_proxy_parse_ipv4",
    setup=_setup_pi4,
    call_handler=_proxy_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(0xFFFFFFFF))),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 4. mako_proxy_find_slash ---

def _setup_pfs(st: SymState) -> None:
    src, slen = st.regs[0], st.regs[1]
    st.path_conds.append(z3.ULE(slen, bv64(_MAX_LEN)))
    st.regions.append(MemRegion("src", src, slen, writable=False))


register_spec(ProofSpec(
    name="mako_proxy_find_slash",
    setup=_setup_pfs,
    loops=(
        LoopInvariant(
            label=".Lpfs_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top,
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 8),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(z3.ULT(r.regs[0], e.regs[1]), r.regs[0] == bv64(_ERR_NOT_FOUND)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 5. mako_proxy_parse_cidr ---

def _setup_pcidr(st: SymState) -> None:
    src, slen, out_p = st.regs[0], st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(slen, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("src", src, slen, writable=False),
        MemRegion("cidr_out", out_p, bv64(16), writable=True),
    ])


def _post_pcidr(e: SymState, r: SymState) -> z3.BoolRef:
    net = load_le(r.mem, e.regs[2] + bv64(0), 8)
    mask = load_le(r.mem, e.regs[2] + bv64(8), 8)
    ok = z3.And(
        r.regs[0] == bv64(0),
        z3.ULE(mask, bv64(0xFFFFFFFF)),
        (net & mask) == net,
    )
    return z3.Or(ok, r.regs[0] == bv64(_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_proxy_parse_cidr",
    setup=_setup_pcidr,
    call_handler=_proxy_call_handler,
    postcond=_post_pcidr,
))


# --- 6. mako_proxy_init ---

def _setup_cfg_rw(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", st.regs[0], bv64(_PROXY_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_proxy_init",
    setup=_setup_cfg_rw,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 8) == bv64(0),
))


# --- 7. mako_proxy_add_cidr ---

def _post_add_cidr(e: SymState, r: SymState) -> z3.BoolRef:
    cnt0 = load_le(e.mem, e.regs[0], 8)
    cnt1 = load_le(r.mem, e.regs[0], 8)
    return z3.If(
        z3.UGE(cnt0, bv64(_PROXY_MAX)),
        z3.And(r.regs[0] == bv64(_ERR_FULL), cnt1 == cnt0),
        z3.And(r.regs[0] == bv64(0), cnt1 == cnt0 + bv64(1)),
    )


register_spec(ProofSpec(
    name="mako_proxy_add_cidr",
    setup=_setup_cfg_rw,
    postcond=_post_add_cidr,
))


# --- 8. mako_proxy_is_trusted ---

def _setup_cfg_ro(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", st.regs[0], bv64(_PROXY_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_proxy_is_trusted",
    setup=_setup_cfg_ro,
    loops=(
        LoopInvariant(
            label=".Lpit_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top,
                st.regs[0] == e.regs[0],
                z3.ULE(st.regs[8], bv64(_PROXY_MAX)),
                z3.ULE(st.regs[9], st.regs[8]),
            ),
            variant=lambda e, st: st.regs[8] - st.regs[9],
            havoc_regs=(1, 8, 9, 10, 11, 12, 13, 14),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 9. mako_proxy_prev_seg (3 sequential leaf loops!) ---

def _setup_pps(st: SymState) -> None:
    buf, end, s_out, e_out = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.path_conds.extend([
        z3.UGT(end, bv64(0)),
        z3.ULE(end, bv64(_MAX_LEN)),
        z3.Or(z3.ULE(s_out + bv64(8), e_out), z3.ULE(e_out + bv64(8), s_out)),
    ])
    st.regions.extend([
        MemRegion("buf", buf, end, writable=False),
        MemRegion("s_out", s_out, bv64(8), writable=True),
        MemRegion("e_out", e_out, bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_proxy_prev_seg",
    setup=_setup_pps,
    loops=(
        LoopInvariant(
            label=".Lpps_comma",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top,
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULE(st.regs[4], e.regs[1]),
            ),
            variant=lambda e, st: st.regs[4],
            havoc_regs=(4, 5, 8),
        ),
        LoopInvariant(
            label=".Lpps_trim_l",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top,
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULE(st.regs[4], st.regs[1]),
                z3.ULT(st.regs[6], e.regs[1]),
            ),
            variant=lambda e, st: st.regs[1] - st.regs[4],
            havoc_regs=(4, 5, 6, 8),
        ),
        LoopInvariant(
            label=".Lpps_trim_r",
            invariant=lambda e, st: z3.And(
                st.sp == e.stack_top,
                st.regs[0] == e.regs[0],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.ULE(st.regs[4], st.regs[1]),
                z3.ULE(st.regs[1], e.regs[1]),
                z3.ULT(st.regs[6], e.regs[1]),
            ),
            variant=lambda e, st: st.regs[1] - st.regs[4],
            havoc_regs=(1, 4, 5, 6, 8),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULT(r.regs[0], e.regs[1]),
        z3.ULE(load_le(r.mem, e.regs[2], 8), load_le(r.mem, e.regs[3], 8)),
        z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[1]),
    ),
))


# --- 10. mako_proxy_forwarded_ip ---

def _setup_pfi(st: SymState) -> None:
    cfg, xff, xlen, out_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.path_conds.append(z3.ULE(xlen, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("cfg", cfg, bv64(_PROXY_SIZE), writable=False),
        MemRegion("xff", xff, xlen, writable=False),
        MemRegion("ip_out", out_p, bv64(8), writable=True),
    ])


def _inv_pfi(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(96)
    return z3.And(
        st.sp == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_f + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_f + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_f + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_f + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp_f + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp_f + bv64(56), 8) == e.regs[24],
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[21], e.regs[2]),
        z3.Or(st.regs[23] == bv64(0), st.regs[23] == bv64(1)),
        z3.ULE(st.regs[24], bv64(0xFFFFFFFF)),
    )


register_spec(ProofSpec(
    name="mako_proxy_forwarded_ip",
    setup=_setup_pfi,
    call_handler=_proxy_call_handler,
    loops=(
        LoopInvariant(
            label=".Lpfi_loop",
            invariant=_inv_pfi,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                        19, 20, 21, 22, 23, 24),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(0xFFFFFFFF))),
        r.regs[0] == bv64(_ERR_NOT_FOUND),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 11. mako_proxy_try_client_ip ---

def _setup_ptc(st: SymState) -> None:
    cfg, xff, xlen, out_p = st.regs[0], st.regs[2], st.regs[3], st.regs[4]
    st.path_conds.append(z3.ULE(xlen, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("cfg", cfg, bv64(_PROXY_SIZE), writable=False),
        MemRegion("xff", xff, xlen, writable=False),
        MemRegion("ip_out", out_p, bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_proxy_try_client_ip",
    setup=_setup_ptc,
    call_handler=_proxy_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), z3.ULE(load_le(r.mem, e.regs[4], 8), bv64(0xFFFFFFFF))),
        r.regs[0] == bv64(_ERR_NOT_FOUND),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 12. mako_proxy_client_ip ---

def _setup_pcl(st: SymState) -> None:
    cfg, xff, xlen = st.regs[0], st.regs[2], st.regs[3]
    st.path_conds.append(z3.ULE(xlen, bv64(_MAX_LEN)))
    st.regions.extend([
        MemRegion("cfg", cfg, bv64(_PROXY_SIZE), writable=False),
        MemRegion("xff", xff, xlen, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_proxy_client_ip",
    setup=_setup_pcl,
    call_handler=_proxy_call_handler,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFFFFFF)),
))
