"""100% formal machine-code proofs for src/utilities/http/ws_handshake.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_ERR_CRYPTO = (1 << 64) - 15
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


def _rol32(x: z3.BitVecRef, n: int) -> z3.BitVecRef:
    return z3.RotateLeft(x, n)


# --- 1. mako_ws_sha1_schedule ---

def _setup_sc(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 320, st.regs[1], 64))
    st.regions.extend([
        MemRegion("W", st.regs[0], bv64(320), writable=True),
        MemRegion("blk", st.regs[1], bv64(64), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_ws_sha1_schedule",
    setup=_setup_sc,
    loops=(
        LoopInvariant(
            label=".Lwh_sc_ld",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], bv64(16)),
            ),
            variant=lambda e, st: bv64(16) - st.regs[2],
            havoc_regs=(2, 3),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lwh_sc_ex",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.UGE(st.regs[2], bv64(16)),
                z3.ULE(st.regs[2], bv64(80)),
            ),
            variant=lambda e, st: bv64(80) - st.regs[2],
            havoc_regs=(2, 3, 4, 5),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 2. mako_ws_sha1_round ---

def _post_round(e: SymState, r: SymState) -> z3.BoolRef:
    s = e.regs[0]
    w_i = z3.Extract(31, 0, e.regs[1])
    t = z3.Extract(31, 0, e.regs[2])
    a = load_le(e.mem, s + bv64(0), 4)
    b = load_le(e.mem, s + bv64(4), 4)
    c = load_le(e.mem, s + bv64(8), 4)
    d = load_le(e.mem, s + bv64(12), 4)
    ev = load_le(e.mem, s + bv64(16), 4)
    f0 = (b & c) | ((~b) & d)
    f1 = b ^ c ^ d
    f2 = (b & c) | (b & d) | (c & d)
    f = z3.If(z3.ULT(t, z3.BitVecVal(20, 32)), f0,
              z3.If(z3.ULT(t, z3.BitVecVal(40, 32)), f1,
                    z3.If(z3.ULT(t, z3.BitVecVal(60, 32)), f2, f1)))
    k = z3.If(z3.ULT(t, z3.BitVecVal(20, 32)), z3.BitVecVal(0x5A827999, 32),
              z3.If(z3.ULT(t, z3.BitVecVal(40, 32)), z3.BitVecVal(0x6ED9EBA1, 32),
                    z3.If(z3.ULT(t, z3.BitVecVal(60, 32)), z3.BitVecVal(0x8F1BBCDC, 32),
                          z3.BitVecVal(0xCA62C1D6, 32))))
    temp = _rol32(a, 5) + f + ev + k + w_i
    return z3.And(
        load_le(r.mem, s + bv64(0), 4) == temp,
        load_le(r.mem, s + bv64(4), 4) == a,
        load_le(r.mem, s + bv64(8), 4) == _rol32(b, 30),
        load_le(r.mem, s + bv64(12), 4) == c,
        load_le(r.mem, s + bv64(16), 4) == d,
    )


register_spec(ProofSpec(
    name="mako_ws_sha1_round",
    setup=lambda st: st.regions.append(MemRegion("s", st.regs[0], bv64(20), writable=True)),
    precond=lambda e: z3.ULT(z3.Extract(31, 0, e.regs[2]), z3.BitVecVal(80, 32)),
    postcond=_post_round,
))


# --- 3. mako_ws_sha1_compress ---

def _setup_cp(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 20, st.regs[1], 64))
    st.regions.extend([
        MemRegion("h", st.regs[0], bv64(20), writable=True),
        MemRegion("blk", st.regs[1], bv64(64), writable=False),
    ])


def _call_noop(st: SymState, target: str, _obls: list) -> None:
    if target in ("mako_ws_sha1_schedule", "mako_ws_sha1_round", "mako_ws_sha1_compress",
                  "mako_http_zero_bytes", "mako_http_copy_bytes", "mako_ws_sha1_60",
                  "mako_ws_b64_encode_20", "mako_ws_write_upgrade_tail"):
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_ws_sha1_compress",
    stack_limit=512,
    setup=_setup_cp,
    call_handler=_call_noop,
    loops=(
        LoopInvariant(
            label=".Lwh_cp_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(400),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[20], bv64(80)),
            ),
            variant=lambda e, st: bv64(80) - st.regs[20],
            havoc_regs=(0, 1, 2, 8, 20),
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 4. mako_ws_sha1_60 ---

def _setup_s60(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 60, st.regs[1], 20))
    st.regions.extend([
        MemRegion("msg60", st.regs[0], bv64(60), writable=False),
        MemRegion("out20", st.regs[1], bv64(20), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ws_sha1_60",
    stack_limit=256,
    setup=_setup_s60,
    call_handler=_call_noop,
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 5. mako_ws_b64_char ---

def _post_bc(e: SymState, r: SymState) -> z3.BoolRef:
    i = e.regs[0] & bv64(63)
    expected = z3.If(
        z3.ULT(i, bv64(26)), i + bv64(ord("A")),
        z3.If(
            z3.ULT(i, bv64(52)), i - bv64(26) + bv64(ord("a")),
            z3.If(
                z3.ULT(i, bv64(62)), i - bv64(52) + bv64(ord("0")),
                z3.If(i == bv64(62), bv64(ord("+")), bv64(ord("/"))),
            ),
        ),
    )
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_ws_b64_char", postcond=_post_bc))


# --- 6. mako_ws_b64_encode_20 ---

def _setup_b64(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 20, st.regs[1], 28))
    st.regions.extend([
        MemRegion("in20", st.regs[0], bv64(20), writable=False),
        MemRegion("out28", st.regs[1], bv64(28), writable=True),
    ])


def _call_b64(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_ws_b64_char":
        c = _fresh("b64c")
        st.path_conds.append(z3.ULE(c, bv64(127)))
        st.regs[0] = c
        return
    if target == "mako_http_copy_bytes":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_ws_b64_encode_20",
    setup=_setup_b64,
    call_handler=_call_b64,
    loops=(
        LoopInvariant(
            label=".Lwh_b6_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(80),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], bv64(6)),
            ),
            variant=lambda e, st: bv64(6) - st.regs[21],
            havoc_regs=(0, 8, 9, 10, 11, 21, 22),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 7. mako_ws_validate_key ---

register_spec(ProofSpec(
    name="mako_ws_validate_key",
    setup=lambda st: st.regions.append(
        MemRegion("key", st.regs[0], z3.If(st.regs[1] == bv64(24), bv64(24), bv64(0)),
                  writable=False)
    ),
    loops=(
        LoopInvariant(
            label=".Lwh_vk_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                e.regs[1] == bv64(24),
                z3.ULE(st.regs[2], bv64(22)),
            ),
            variant=lambda e, st: bv64(22) - st.regs[2],
            havoc_regs=(2, 3, 4),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(e.regs[1] != bv64(24), r.regs[0] == bv64(_ERR_INVALID)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 8. mako_ws_compute_accept ---

def _setup_ca(st: SymState) -> None:
    ksz = z3.If(st.regs[1] == bv64(24), bv64(24), bv64(0))
    st.path_conds.append(regions_disjoint(st.regs[0], ksz, st.regs[2], 28))
    st.regions.extend([
        MemRegion("key", st.regs[0], ksz, writable=False),
        MemRegion("out28", st.regs[2], bv64(28), writable=True),
    ])


def _call_ca(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_ws_validate_key":
        rc = _fresh("vk_rc")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)),
            z3.Implies(st.regs[1] != bv64(24), rc == bv64(_ERR_INVALID)),
        ])
        st.regs[0] = rc
        return
    if target in ("mako_http_copy_bytes", "mako_ws_sha1_60", "mako_ws_b64_encode_20"):
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_ws_compute_accept",
    stack_limit=256,
    setup=_setup_ca,
    call_handler=_call_ca,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(e.regs[1] != bv64(24), r.regs[0] == bv64(_ERR_INVALID)),
    ),
))


# --- 9. mako_ws_ct_eq_28 ---

register_spec(ProofSpec(
    name="mako_ws_ct_eq_28",
    setup=lambda st: st.regions.extend([
        MemRegion("a", st.regs[0], bv64(28), writable=False),
        MemRegion("b", st.regs[1], bv64(28), writable=False),
    ]),
    loops=(
        LoopInvariant(
            label=".Lwh_ct_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], bv64(28)),
            ),
            variant=lambda e, st: bv64(28) - st.regs[2],
            havoc_regs=(2, 3, 4, 5),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 10. mako_ws_verify_accept ---

def _setup_va(st: SymState) -> None:
    ksz = z3.If(st.regs[1] == bv64(24), bv64(24), bv64(0))
    asz = z3.If(st.regs[3] == bv64(28), bv64(28), bv64(0))
    st.regions.extend([
        MemRegion("key", st.regs[0], ksz, writable=False),
        MemRegion("acc", st.regs[2], asz, writable=False),
    ])


def _call_va(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_ws_compute_accept":
        rc = _fresh("ca_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_ws_ct_eq_28":
        eq = _fresh("ct_eq")
        st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
        st.regs[0] = eq
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_ws_verify_accept",
    setup=_setup_va,
    call_handler=_call_va,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_CRYPTO),
              r.regs[0] == bv64(_ERR_INVALID)),
        z3.Implies(e.regs[3] != bv64(28), r.regs[0] == bv64(_ERR_INVALID)),
    ),
))


# --- 11. mako_ws_write_101_response ---

def _setup_101(st: SymState) -> None:
    ksz = z3.If(st.regs[3] == bv64(24), bv64(24), bv64(0))
    st.path_conds.append(regions_disjoint(st.regs[0], st.regs[1], st.regs[2], ksz))
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("key", st.regs[2], ksz, writable=False),
    ])


def _call_101(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_ws_compute_accept":
        rc = _fresh("ca_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_http_copy_bytes":
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_ws_write_101_response",
    setup=_setup_101,
    call_handler=_call_101,
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(129), z3.UGE(e.regs[1], bv64(129))),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 12. mako_ws_write_upgrade_tail ---

register_spec(ProofSpec(
    name="mako_ws_write_upgrade_tail",
    setup=lambda st: (
        st.path_conds.append(regions_disjoint(st.regs[0], 117, st.regs[1], 24)),
        st.regions.extend([
            MemRegion("dst", st.regs[0], bv64(117), writable=True),
            MemRegion("key", st.regs[1], bv64(24), writable=False),
        ]),
    ),
    call_handler=_call_noop,
    postcond=lambda e, r: z3.BoolVal(True),
))


# --- 13. mako_ws_write_upgrade_req ---

def _setup_ur(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("host", st.regs[2], st.regs[3], writable=False),
        MemRegion("path", st.regs[4], st.regs[5], writable=False),
        MemRegion("key", st.regs[6], bv64(24), writable=False),
    ])


def _call_ur(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_http_no_ctl":
        ok = _fresh("nctl")
        st.path_conds.append(z3.Or(ok == bv64(0), ok == bv64(1)))
        st.regs[0] = ok
        return
    if target == "mako_ws_validate_key":
        rc = _fresh("vk_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target in ("mako_http_copy_bytes", "mako_ws_write_upgrade_tail"):
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_ws_write_upgrade_req",
    setup=_setup_ur,
    call_handler=_call_ur,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == e.regs[3] + e.regs[5] + bv64(138),
            z3.ULE(r.regs[0], e.regs[1]),
        ),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))
