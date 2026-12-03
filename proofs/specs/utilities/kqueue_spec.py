"""100% formal machine-code proofs for src/utilities/io/kqueue.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_IO = (1 << 64) - 12

_KEV_SIZE = 32
_KEV_IDENT = 0
_KEV_FILTER = 8
_KEV_FLAGS = 10
_KEV_UDATA = 24

_REV_FD = 0
_REV_UDATA = 8
_REV_FLAGS = 16
_REV_SIZE = 24


def _kq_call_handler(st: SymState, target: str, _obligations) -> None:
    if target in (
        "mako_os_kqueue",
        "mako_os_fcntl",
        "mako_os_kevent",
        "mako_os_socket",
        "mako_os_setsockopt",
        "mako_os_bind",
        "mako_os_listen",
        "mako_os_getsockname",
        "mako_os_close",
    ):
        clobber_caller_saved(st, f"os_{st.steps}")
        st.regs[0] = z3.BitVec(f"os_rc_{st.steps}", 64)
        return
    if target == "mako_kqueue_arm_fd":
        clobber_caller_saved(st, f"kqa_{st.steps}")
        rc = z3.BitVec(f"kqa_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID), rc == bv64(_ERR_IO)))
        st.regs[0] = rc
        return
    if target == "mako_kqueue_set_nonblock":
        clobber_caller_saved(st, f"kqnb_{st.steps}")
        rc = z3.BitVec(f"kqnb_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID), rc == bv64(_ERR_IO)))
        st.regs[0] = rc
        return
    if target == "mako_kqueue_decode_event":
        clobber_caller_saved(st, f"kqd_{st.steps}")
        return
    if target == "mako_net_sockaddr_ipv4":
        clobber_caller_saved(st, f"sa4_{st.steps}")
        st.regs[0] = bv64(16)
        return
    if target == "mako_net_sockaddr_parse":
        clobber_caller_saved(st, f"sap_{st.steps}")
        rc = z3.BitVec(f"sap_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in kqueue_spec: {target}")


# --- 1. mako_kqueue_open ---

register_spec(ProofSpec(
    name="mako_kqueue_open",
    call_handler=_kq_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] >= bv64(0), r.regs[0] == bv64(_ERR_IO)),
))


# --- 2. mako_kqueue_set_nonblock ---

register_spec(ProofSpec(
    name="mako_kqueue_set_nonblock",
    call_handler=_kq_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_IO),
    ),
))


# --- 3. mako_kqueue_arm_fd ---

register_spec(ProofSpec(
    name="mako_kqueue_arm_fd",
    call_handler=_kq_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_IO),
    ),
))


# --- 4. mako_kqueue_arm_read (tail-call wrapper -> mako_kqueue_arm_fd) ---

register_spec(ProofSpec(
    name="mako_kqueue_arm_read",
    call_handler=_kq_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_IO),
    ),
))


# --- 5. mako_kqueue_decode_event (exact bit-for-bit functional proof) ---

def _setup_decode(st: SymState) -> None:
    kev, out = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("kev", kev, bv64(_KEV_SIZE), writable=False))
    st.regions.append(MemRegion("rev_out", out, bv64(_REV_SIZE), writable=True))
    st.path_conds.append(z3.Or(z3.ULE(kev + bv64(_KEV_SIZE), out),
                               z3.ULE(out + bv64(_REV_SIZE), kev)))


def _post_decode(e: SymState, r: SymState) -> z3.BoolRef:
    kev, out = e.regs[0], e.regs[1]
    ident = load_le(e.mem, kev + bv64(_KEV_IDENT), 8)
    udata = load_le(e.mem, kev + bv64(_KEV_UDATA), 8)
    filt = z3.SignExt(48, load_le(e.mem, kev + bv64(_KEV_FILTER), 2))
    flgs = z3.ZeroExt(48, load_le(e.mem, kev + bv64(_KEV_FLAGS), 2))
    exp_f = (
        z3.If(filt == bv64((1 << 64) - 1), bv64(1), bv64(0))
        | z3.If(filt == bv64((1 << 64) - 2), bv64(2), bv64(0))
        | z3.If((flgs & bv64(0x8000)) != bv64(0), bv64(4), bv64(0))
        | z3.If((flgs & bv64(0x4000)) != bv64(0), bv64(8), bv64(0))
    )
    return z3.And(
        load_le(r.mem, out + bv64(_REV_FD), 8) == ident,
        load_le(r.mem, out + bv64(_REV_UDATA), 8) == udata,
        load_le(r.mem, out + bv64(_REV_FLAGS), 8) == exp_f,
    )


register_spec(ProofSpec(
    name="mako_kqueue_decode_event",
    setup=_setup_decode,
    postcond=_post_decode,
))


# --- 6. mako_kqueue_poll (inductive loop over decoded events, stack_limit=768) ---

def _setup_poll(st: SymState) -> None:
    out, max_ev = st.regs[1], st.regs[2]
    st.path_conds.append(z3.ULE(max_ev, bv64(1 << 40)))
    st.regions.append(MemRegion("rev_arr", out, bv64(16 * _REV_SIZE), writable=True))


def _inv_poll(e: SymState, st: SymState) -> z3.BoolRef:
    sp_frame = e.stack_top - bv64(64)
    return z3.And(
        st.sp == e.stack_top - bv64(608),
        load_le(st.mem, sp_frame + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_frame + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp_frame + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp_frame + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp_frame + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp_frame + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp_frame + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp_frame + bv64(56), 8) == e.regs[24],
        st.regs[19] == e.regs[1],
        z3.ULE(st.regs[20], bv64(16)),
        z3.ULE(st.regs[21], st.regs[20]),
        z3.ULE(st.regs[22], st.regs[21]),
    )


register_spec(ProofSpec(
    name="mako_kqueue_poll",
    stack_limit=768,
    setup=_setup_poll,
    call_handler=_kq_call_handler,
    loops=(
        LoopInvariant(
            label=".Lkqp_loop",
            invariant=_inv_poll,
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 19, 20, 21, 22),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], bv64(16)),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_IO),
    ),
))


# --- 7. mako_net_tcp_listen_os ---

def _setup_listen(st: SymState) -> None:
    port_out = st.regs[3]
    st.regions.append(MemRegion("port_out", port_out, bv64(2), writable=True))


register_spec(ProofSpec(
    name="mako_net_tcp_listen_os",
    call_handler=_kq_call_handler,
    setup=_setup_listen,
    postcond=lambda e, r: z3.Or(
        r.regs[0] >= bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        r.regs[0] == bv64(_ERR_IO),
    ),
))
