"""100% formal machine-code proofs for src/utilities/io/bufio.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    regions_disjoint,
    register_spec,
)

_MAKO_OK = 0
_MAKO_ERR_INVALID = (1 << 64) - 1
_MAKO_ERR_BOUNDS = (1 << 64) - 4
_MAKO_ERR_IO = (1 << 64) - 12
_MAKO_ERR_NOT_FOUND = (1 << 64) - 13

_BUFIO_MAX_CAP = 65536
_BUFIO_MAX_RETRIES = 64

_BUFR_VT = 0
_BUFR_BUF = 8
_BUFR_CAP = 16
_BUFR_POS = 24
_BUFR_LEN = 32
_BUFR_EOF = 40
_BUFR_SIZE = 48

_BUFW_VT = 0
_BUFW_BUF = 8
_BUFW_CAP = 16
_BUFW_LEN = 24
_BUFW_WRITTEN = 32
_BUFW_SIZE = 40


def _bufr_valid(st: SymState, r_addr: z3.BitVecRef) -> z3.BoolRef:
    cap = load_le(st.mem, r_addr + bv64(_BUFR_CAP), 8)
    pos = load_le(st.mem, r_addr + bv64(_BUFR_POS), 8)
    rlen = load_le(st.mem, r_addr + bv64(_BUFR_LEN), 8)
    return z3.And(
        z3.UGE(cap, bv64(1)),
        z3.ULE(cap, bv64(_BUFIO_MAX_CAP)),
        z3.ULE(pos, rlen),
        z3.ULE(rlen, cap),
    )


def _bufw_valid(st: SymState, w_addr: z3.BitVecRef) -> z3.BoolRef:
    cap = load_le(st.mem, w_addr + bv64(_BUFW_CAP), 8)
    wlen = load_le(st.mem, w_addr + bv64(_BUFW_LEN), 8)
    return z3.And(
        z3.UGE(cap, bv64(1)),
        z3.ULE(cap, bv64(_BUFIO_MAX_CAP)),
        z3.ULE(wlen, cap),
    )


def _bufio_call_handler(st: SymState, target: str, obs: list) -> None:
    if target == "mako_bufio_copy":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        obs.append(("bufio_copy_bound", z3.Implies(
            z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True),
            z3.ULE(n, bv64(_BUFIO_MAX_CAP)),
        )))
        clobber_caller_saved(st, f"copy_{st.pc}")
        return
    if target == "mako_bufio_find_lf":
        n = st.regs[1]
        idx = z3.BitVec(f"lf_idx_{st.pc}", 64)
        st.path_conds.append(z3.ULE(idx, n))
        clobber_caller_saved(st, f"lf_{st.pc}")
        st.regs[0] = idx
        return
    if target in ("mako_io_read", "mako_io_write"):
        n = st.regs[2]
        res = z3.BitVec(f"{target}_res_{st.pc}", 64)
        st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, n + bv64(1))))
        clobber_caller_saved(st, f"{target}_{st.pc}")
        st.regs[0] = res
        return
    if target == "mako_bufr_compact":
        check_mem_access(st, st.regs[0], _BUFR_SIZE, True, obs, "bufr_compact_r")
        clobber_caller_saved(st, f"cmp_{st.pc}")
        return
    if target == "mako_bufr_fill":
        check_mem_access(st, st.regs[0], _BUFR_SIZE, True, obs, "bufr_fill_r")
        res = z3.BitVec(f"fill_res_{st.pc}", 64)
        st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, bv64(_BUFIO_MAX_CAP))))
        clobber_caller_saved(st, f"fill_{st.pc}")
        st.regs[0] = res
        return
    if target == "mako_bufr_take":
        want = st.regs[2]
        check_mem_access(st, st.regs[0], _BUFR_SIZE, True, obs, "bufr_take_r")
        taken = z3.BitVec(f"taken_{st.pc}", 64)
        st.path_conds.append(z3.ULE(taken, want))
        clobber_caller_saved(st, f"take_{st.pc}")
        st.regs[0] = taken
        return
    if target == "mako_bufr_exact_step":
        check_mem_access(st, st.regs[0], _BUFR_SIZE, True, obs, "exact_step_r")
        check_mem_access(st, st.regs[3], 8, True, obs, "exact_step_off")
        rc = z3.BitVec(f"es_rc_{st.pc}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc < bv64(0)))
        clobber_caller_saved(st, f"es_{st.pc}")
        st.regs[0] = rc
        return
    if target == "mako_bufr_line_step":
        check_mem_access(st, st.regs[0], _BUFR_SIZE, True, obs, "line_step_r")
        check_mem_access(st, st.regs[3], 8, True, obs, "line_step_w")
        rc = z3.BitVec(f"ls_rc_{st.pc}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc < bv64(0)))
        clobber_caller_saved(st, f"ls_{st.pc}")
        st.regs[0] = rc
        return
    if target == "mako_bufio_write_all":
        rc = z3.BitVec(f"wa_rc_{st.pc}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc < bv64(0)))
        clobber_caller_saved(st, f"wa_{st.pc}")
        st.regs[0] = rc
        return
    if target == "mako_bufw_flush":
        check_mem_access(st, st.regs[0], _BUFW_SIZE, True, obs, "bufw_flush_w")
        rc = z3.BitVec(f"fl_rc_{st.pc}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc < bv64(0)))
        clobber_caller_saved(st, f"fl_{st.pc}")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target: {target}")


# 1. mako_bufio_copy
def _setup_copy(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(_BUFIO_MAX_CAP), writable=True))
    st.regions.append(MemRegion("src", st.regs[1], bv64(_BUFIO_MAX_CAP), writable=False))


register_spec(ProofSpec(
    name="mako_bufio_copy",
    setup=_setup_copy,
    precond=lambda st: z3.ULE(st.regs[2], bv64(_BUFIO_MAX_CAP)),
    postcond=lambda e, r: z3.BoolVal(True),
    loops=[
        LoopInvariant(
            label=".Lbioc_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(st.regs[3], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
        )
    ],
))


# 2. mako_bufio_find_lf
def _setup_find_lf(st: SymState) -> None:
    st.regions.append(MemRegion("buf", st.regs[0], bv64(_BUFIO_MAX_CAP), writable=False))


register_spec(ProofSpec(
    name="mako_bufio_find_lf",
    setup=_setup_find_lf,
    precond=lambda st: z3.ULE(st.regs[1], bv64(_BUFIO_MAX_CAP)),
    postcond=lambda e, r: z3.ULE(r.regs[0], e.regs[1]),
    loops=[
        LoopInvariant(
            label=".Lbiof_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
        )
    ],
))


# 3. mako_bufio_write_all
def _setup_write_all(st: SymState) -> None:
    st.regions.append(MemRegion("vt", st.regs[0], bv64(64), writable=False))
    st.regions.append(MemRegion("src", st.regs[1], bv64(_BUFIO_MAX_CAP), writable=False))


def _inv_write_all(e: SymState, st: SymState) -> z3.BoolRef:
    cap = z3.If(z3.ULT(e.regs[3], bv64(_BUFIO_MAX_RETRIES)), e.regs[3], bv64(_BUFIO_MAX_RETRIES))
    return z3.And(
        st.sp == e.sp - bv64(64),
        st.regs[29] == e.sp - bv64(64),
        load_le(st.mem, st.sp, 8) == e.regs[29],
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
        st.regs[22] == cap,
        z3.ULE(st.regs[23], e.regs[2]),
        z3.ULE(st.regs[24], cap),
    )


register_spec(ProofSpec(
    name="mako_bufio_write_all",
    setup=_setup_write_all,
    precond=lambda st: z3.BoolVal(True),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
    call_handler=_bufio_call_handler,
    loops=[
        LoopInvariant(
            label=".Lbiowa_loop",
            invariant=_inv_write_all,
            variant=lambda e, st: st.regs[22] - st.regs[24],
            havoc_sp=True,
        )
    ],
))


# 4. mako_bufr_init
def _setup_bufr_init(st: SymState) -> None:
    st.regions.append(MemRegion("r", st.regs[0], bv64(_BUFR_SIZE), writable=True))


def _post_bufr_init(e: SymState, r: SymState) -> z3.BoolRef:
    valid = z3.And(z3.UGE(e.regs[3], bv64(1)), z3.ULE(e.regs[3], bv64(_BUFIO_MAX_CAP)))
    ok_st = z3.And(
        r.regs[0] == bv64(_MAKO_OK),
        load_le(r.mem, e.regs[0] + bv64(_BUFR_VT), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(_BUFR_BUF), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(_BUFR_CAP), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(_BUFR_POS), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_BUFR_LEN), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_BUFR_EOF), 8) == bv64(0),
    )
    return z3.If(valid, ok_st, r.regs[0] == bv64(_MAKO_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_bufr_init",
    setup=_setup_bufr_init,
    precond=lambda st: z3.BoolVal(True),
    postcond=_post_bufr_init,
))


# 5. mako_bufr_buffered
def _setup_bufr_ro(st: SymState) -> None:
    st.regions.append(MemRegion("r", st.regs[0], bv64(_BUFR_SIZE), writable=False))


def _post_bufr_buffered(e: SymState, r: SymState) -> z3.BoolRef:
    pos = load_le(e.mem, e.regs[0] + bv64(_BUFR_POS), 8)
    rlen = load_le(e.mem, e.regs[0] + bv64(_BUFR_LEN), 8)
    return r.regs[0] == z3.If(z3.UGE(rlen, pos), rlen - pos, bv64(0))


register_spec(ProofSpec(
    name="mako_bufr_buffered",
    setup=_setup_bufr_ro,
    precond=lambda st: z3.BoolVal(True),
    postcond=_post_bufr_buffered,
))


# 6. mako_bufr_compact
def _setup_bufr_rw(st: SymState) -> None:
    st.regions.append(MemRegion("r", st.regs[0], bv64(_BUFR_SIZE), writable=True))


def _post_bufr_compact(e: SymState, r: SymState) -> z3.BoolRef:
    pos = load_le(e.mem, e.regs[0] + bv64(_BUFR_POS), 8)
    rlen = load_le(e.mem, e.regs[0] + bv64(_BUFR_LEN), 8)
    rem = z3.If(z3.UGE(rlen, pos), rlen - pos, bv64(0))
    return z3.And(
        load_le(r.mem, e.regs[0] + bv64(_BUFR_POS), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_BUFR_LEN), 8) == rem,
    )


register_spec(ProofSpec(
    name="mako_bufr_compact",
    setup=_setup_bufr_rw,
    precond=lambda st: _bufr_valid(st, st.regs[0]),
    postcond=_post_bufr_compact,
    call_handler=_bufio_call_handler,
))


# 7. mako_bufr_fill
register_spec(ProofSpec(
    name="mako_bufr_fill",
    setup=_setup_bufr_rw,
    precond=lambda st: _bufr_valid(st, st.regs[0]),
    postcond=lambda e, r: z3.Or(r.regs[0] < bv64(0), z3.ULE(r.regs[0], bv64(_BUFIO_MAX_CAP))),
    call_handler=_bufio_call_handler,
))


# 8. mako_bufr_take
def _setup_bufr_take(st: SymState) -> None:
    st.regions.append(MemRegion("r", st.regs[0], bv64(_BUFR_SIZE), writable=True))
    st.regions.append(MemRegion("dst", st.regs[1], bv64(_BUFIO_MAX_CAP), writable=True))


register_spec(ProofSpec(
    name="mako_bufr_take",
    setup=_setup_bufr_take,
    precond=lambda st: z3.And(
        _bufr_valid(st, st.regs[0]),
        z3.ULE(st.regs[2], bv64(_BUFIO_MAX_CAP)),
        regions_disjoint(st.regs[0], bv64(_BUFR_SIZE), st.regs[1], bv64(_BUFIO_MAX_CAP)),
    ),
    postcond=lambda e, r: z3.ULE(r.regs[0], e.regs[2]),
    call_handler=_bufio_call_handler,
))


# 9. mako_bufr_exact_step
def _setup_exact_step(st: SymState) -> None:
    st.regions.append(MemRegion("r", st.regs[0], bv64(_BUFR_SIZE), writable=True))
    st.regions.append(MemRegion("dst", st.regs[1], bv64(_BUFIO_MAX_CAP), writable=True))
    st.regions.append(MemRegion("off", st.regs[3], bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_bufr_exact_step",
    setup=_setup_exact_step,
    precond=lambda st: z3.And(
        _bufr_valid(st, st.regs[0]),
        z3.ULE(st.regs[2], bv64(_BUFIO_MAX_CAP)),
        z3.ULE(load_le(st.mem, st.regs[3], 8), st.regs[2]),
        regions_disjoint(st.regs[0], bv64(_BUFR_SIZE), st.regs[3], bv64(8)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] < bv64(0)),
    call_handler=_bufio_call_handler,
))


# 10. mako_bufr_read_exact
def _setup_read_exact(st: SymState) -> None:
    st.regions.append(MemRegion("r", st.regs[0], bv64(_BUFR_SIZE), writable=True))
    st.regions.append(MemRegion("dst", st.regs[1], bv64(_BUFIO_MAX_CAP), writable=True))


def _inv_read_exact(e: SymState, st: SymState) -> z3.BoolRef:
    cap = z3.If(z3.ULT(e.regs[3], bv64(_BUFIO_MAX_RETRIES)), e.regs[3], bv64(_BUFIO_MAX_RETRIES))
    return z3.And(
        st.sp == e.sp - bv64(80),
        st.regs[29] == e.sp - bv64(80),
        load_le(st.mem, st.sp, 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == cap,
        z3.ULE(st.regs[23], cap),
    )


register_spec(ProofSpec(
    name="mako_bufr_read_exact",
    setup=_setup_read_exact,
    precond=lambda st: _bufr_valid(st, st.regs[0]),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
    call_handler=_bufio_call_handler,
    loops=[
        LoopInvariant(
            label=".Lbrre_loop",
            invariant=_inv_read_exact,
            variant=lambda e, st: st.regs[22] - st.regs[23],
            havoc_sp=True,
        )
    ],
))


# 11. mako_bufr_line_step
def _setup_line_step(st: SymState) -> None:
    st.regions.append(MemRegion("r", st.regs[0], bv64(_BUFR_SIZE), writable=True))
    st.regions.append(MemRegion("dst", st.regs[1], bv64(_BUFIO_MAX_CAP), writable=True))
    st.regions.append(MemRegion("w_io", st.regs[3], bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_bufr_line_step",
    setup=_setup_line_step,
    precond=lambda st: z3.And(
        _bufr_valid(st, st.regs[0]),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(_BUFIO_MAX_CAP)),
        z3.ULE(load_le(st.mem, st.regs[3], 8), st.regs[2]),
        regions_disjoint(st.regs[0], bv64(_BUFR_SIZE), st.regs[3], bv64(8)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] < bv64(0)),
    call_handler=_bufio_call_handler,
))


# 12. mako_bufr_read_line
def _setup_read_line(st: SymState) -> None:
    st.regions.append(MemRegion("r", st.regs[0], bv64(_BUFR_SIZE), writable=True))
    st.regions.append(MemRegion("dst", st.regs[1], bv64(_BUFIO_MAX_CAP), writable=True))
    st.regions.append(MemRegion("out_len", st.regs[3], bv64(8), writable=True))


def _inv_read_line(e: SymState, st: SymState) -> z3.BoolRef:
    cap = z3.If(z3.ULT(e.regs[4], bv64(_BUFIO_MAX_RETRIES)), e.regs[4], bv64(_BUFIO_MAX_RETRIES))
    return z3.And(
        st.sp == e.sp - bv64(80),
        st.regs[29] == e.sp - bv64(80),
        load_le(st.mem, st.sp, 8) == e.regs[29],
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
        st.regs[23] == cap,
        z3.ULE(st.regs[24], cap),
    )


register_spec(ProofSpec(
    name="mako_bufr_read_line",
    setup=_setup_read_line,
    precond=lambda st: z3.And(
        _bufr_valid(st, st.regs[0]),
        regions_disjoint(st.regs[0], bv64(_BUFR_SIZE), st.regs[3], bv64(8)),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
    call_handler=_bufio_call_handler,
    loops=[
        LoopInvariant(
            label=".Lbrrl_loop",
            invariant=_inv_read_line,
            variant=lambda e, st: st.regs[23] - st.regs[24],
            havoc_sp=True,
        )
    ],
))


# 13. mako_bufw_init
def _setup_bufw_init(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(_BUFW_SIZE), writable=True))


def _post_bufw_init(e: SymState, r: SymState) -> z3.BoolRef:
    valid = z3.And(z3.UGE(e.regs[3], bv64(1)), z3.ULE(e.regs[3], bv64(_BUFIO_MAX_CAP)))
    ok_st = z3.And(
        r.regs[0] == bv64(_MAKO_OK),
        load_le(r.mem, e.regs[0] + bv64(_BUFW_VT), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(_BUFW_BUF), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(_BUFW_CAP), 8) == e.regs[3],
        load_le(r.mem, e.regs[0] + bv64(_BUFW_LEN), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(_BUFW_WRITTEN), 8) == bv64(0),
    )
    return z3.If(valid, ok_st, r.regs[0] == bv64(_MAKO_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_bufw_init",
    setup=_setup_bufw_init,
    precond=lambda st: z3.BoolVal(True),
    postcond=_post_bufw_init,
))


# 14. mako_bufw_flush
def _setup_bufw_rw(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(_BUFW_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_bufw_flush",
    setup=_setup_bufw_rw,
    precond=lambda st: _bufw_valid(st, st.regs[0]),
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(_MAKO_OK),
               load_le(r.mem, e.regs[0] + bv64(_BUFW_LEN), 8) == bv64(0)),
        r.regs[0] < bv64(0),
    ),
    call_handler=_bufio_call_handler,
))


# 15. mako_bufw_write
def _setup_bufw_write(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(_BUFW_SIZE), writable=True))
    st.regions.append(MemRegion("src", st.regs[1], bv64(_BUFIO_MAX_CAP), writable=False))


register_spec(ProofSpec(
    name="mako_bufw_write",
    setup=_setup_bufw_write,
    precond=lambda st: _bufw_valid(st, st.regs[0]),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_MAKO_OK), r.regs[0] < bv64(0)),
    call_handler=_bufio_call_handler,
))
