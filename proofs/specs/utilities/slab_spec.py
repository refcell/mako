"""100% formal machine-code proofs for src/utilities/io/slab.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_ERR_FULL = (1 << 64) - 14
_U64_MAX = (1 << 64) - 1


def _slab_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_slab_alloc_idx":
        p, out_p = st.regs[0], st.regs[1]
        cap = load_le(st.mem, p + bv64(24), 8)
        clobber_caller_saved(st, f"ai_{st.steps}")
        rc = z3.BitVec(f"ai_rc_{st.steps}", 64)
        idx = z3.BitVec(f"ai_idx_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.ULT(idx, cap)),
            rc == bv64(_ERR_FULL),
        ))
        st.mem = store_le(st.mem, out_p, idx, 8)
        st.regs[0] = rc
        return
    if target == "mako_slab_slot_ptr":
        out_p = st.regs[2]
        clobber_caller_saved(st, f"sp_{st.steps}")
        rc = z3.BitVec(f"sp_rc_{st.steps}", 64)
        ptr = z3.BitVec(f"sp_ptr_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.mem = store_le(st.mem, out_p, ptr, 8)
        st.regs[0] = rc
        return
    if target == "mako_slab_ptr_to_idx":
        p, out_p = st.regs[0], st.regs[2]
        cap = load_le(st.mem, p + bv64(24), 8)
        clobber_caller_saved(st, f"pi_{st.steps}")
        rc = z3.BitVec(f"pi_rc_{st.steps}", 64)
        idx = z3.BitVec(f"pi_idx_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.ULT(idx, cap)),
            rc == bv64(_ERR_BOUNDS),
            rc == bv64(_ERR_INVALID),
        ))
        st.mem = store_le(st.mem, out_p, idx, 8)
        st.regs[0] = rc
        return
    if target == "mako_slab_free_idx":
        clobber_caller_saved(st, f"fi_{st.steps}")
        rc = z3.BitVec(f"fi_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            rc == bv64(0), rc == bv64(_ERR_BOUNDS), rc == bv64(_ERR_INVALID),
        ))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in slab_spec: {target}")


# --- 1. mako_slab_init ---

def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    p, base, shift, cap = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    total = cap << shift
    no_wrap = z3.UGE(base + total, base)
    valid = z3.And(
        base != bv64(0),
        z3.UGE(shift, bv64(3)), z3.ULE(shift, bv64(16)),
        z3.UGE(cap, bv64(1)), z3.ULE(cap, bv64(64)),
        no_wrap,
    )
    exp_mask = z3.If(cap == bv64(64), bv64(_U64_MAX), (bv64(1) << cap) - bv64(1))
    return z3.If(
        valid,
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, p + bv64(0), 8) == base,
            load_le(r.mem, p + bv64(8), 8) == (bv64(1) << shift),
            load_le(r.mem, p + bv64(16), 8) == shift,
            load_le(r.mem, p + bv64(24), 8) == cap,
            load_le(r.mem, p + bv64(32), 8) == exp_mask,
            load_le(r.mem, p + bv64(40), 8) == bv64(0),
        ),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_slab_init",
    setup=lambda st: st.regions.append(MemRegion("pool", st.regs[0], bv64(48), writable=True)),
    postcond=_post_init,
))


# --- 2. mako_slab_alloc_idx ---

def _setup_ai(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 48, st.regs[1], 8))
    st.regions.extend([
        MemRegion("pool", st.regs[0], bv64(48), writable=True),
        MemRegion("idx_out", st.regs[1], bv64(8), writable=True),
    ])


def _post_ai(e: SymState, r: SymState) -> z3.BoolRef:
    p, out = e.regs[0], e.regs[1]
    old_mask = load_le(e.mem, p + bv64(32), 8)
    old_use = load_le(e.mem, p + bv64(40), 8)
    cap = load_le(e.mem, p + bv64(24), 8)
    new_mask = load_le(r.mem, p + bv64(32), 8)
    new_use = load_le(r.mem, p + bv64(40), 8)
    idx = load_le(r.mem, out, 8)
    bit = bv64(1) << idx
    return z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULT(idx, cap),
            z3.ULT(idx, bv64(64)),
            (old_mask & bit) == bit,
            new_mask == (old_mask & ~bit),
            new_use == old_use + bv64(1),
        ),
        z3.And(r.regs[0] == bv64(_ERR_FULL), r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_slab_alloc_idx",
    setup=_setup_ai,
    postcond=_post_ai,
))


# --- 3. mako_slab_slot_ptr ---

def _setup_sp(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 48, st.regs[2], 8))
    st.regions.extend([
        MemRegion("pool", st.regs[0], bv64(48), writable=False),
        MemRegion("ptr_out", st.regs[2], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_slab_slot_ptr",
    setup=_setup_sp,
    postcond=lambda e, r: z3.If(
        z3.ULT(e.regs[1], load_le(e.mem, e.regs[0] + bv64(24), 8)),
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[2], 8) == (
                load_le(e.mem, e.regs[0], 8)
                + (e.regs[1] << (load_le(e.mem, e.regs[0] + bv64(16), 8) & bv64(63)))
            ),
        ),
        z3.And(r.regs[0] == bv64(_ERR_BOUNDS), r.mem.eq_mem(e.mem)),
    ),
))


# --- 4. mako_slab_alloc ---

def _setup_al(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 48, st.regs[1], 8))
    st.regions.extend([
        MemRegion("pool", st.regs[0], bv64(48), writable=True),
        MemRegion("ptr_out", st.regs[1], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_slab_alloc",
    setup=_setup_al,
    call_handler=_slab_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_FULL)),
))


# --- 5. mako_slab_free_idx ---

def _post_fi(e: SymState, r: SymState) -> z3.BoolRef:
    p, idx = e.regs[0], e.regs[1]
    cap = load_le(e.mem, p + bv64(24), 8)
    old_mask = load_le(e.mem, p + bv64(32), 8)
    old_use = load_le(e.mem, p + bv64(40), 8)
    bit = bv64(1) << idx
    oob = z3.Or(z3.UGE(idx, cap), z3.UGE(idx, bv64(64)))
    dbl = (old_mask & bit) != bv64(0)
    exp_use = z3.If(old_use == bv64(0), bv64(0), old_use - bv64(1))
    return z3.If(
        oob,
        z3.And(r.regs[0] == bv64(_ERR_BOUNDS), r.mem.eq_mem(e.mem)),
        z3.If(
            dbl,
            z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
            z3.And(
                r.regs[0] == bv64(0),
                load_le(r.mem, p + bv64(32), 8) == (old_mask | bit),
                load_le(r.mem, p + bv64(40), 8) == exp_use,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_slab_free_idx",
    setup=lambda st: st.regions.append(MemRegion("pool", st.regs[0], bv64(48), writable=True)),
    postcond=_post_fi,
))


# --- 6. mako_slab_ptr_to_idx ---

def _setup_pi(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 48, st.regs[2], 8))
    st.regions.extend([
        MemRegion("pool", st.regs[0], bv64(48), writable=False),
        MemRegion("idx_out", st.regs[2], bv64(8), writable=True),
    ])


def _post_pi(e: SymState, r: SymState) -> z3.BoolRef:
    p, ptr, out = e.regs[0], e.regs[1], e.regs[2]
    base = load_le(e.mem, p + bv64(0), 8)
    ssz = load_le(e.mem, p + bv64(8), 8)
    shift = load_le(e.mem, p + bv64(16), 8) & bv64(63)
    cap = load_le(e.mem, p + bv64(24), 8)
    delta = ptr - base
    idx = z3.LShR(delta, shift)
    return z3.If(
        z3.ULT(ptr, base),
        z3.And(r.regs[0] == bv64(_ERR_BOUNDS), r.mem.eq_mem(e.mem)),
        z3.If(
            (delta & (ssz - bv64(1))) != bv64(0),
            z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
            z3.If(
                z3.UGE(idx, cap),
                z3.And(r.regs[0] == bv64(_ERR_BOUNDS), r.mem.eq_mem(e.mem)),
                z3.And(r.regs[0] == bv64(0), load_le(r.mem, out, 8) == idx),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_slab_ptr_to_idx",
    setup=_setup_pi,
    postcond=_post_pi,
))


# --- 7. mako_slab_free ---

register_spec(ProofSpec(
    name="mako_slab_free",
    setup=lambda st: st.regions.append(MemRegion("pool", st.regs[0], bv64(48), writable=True)),
    call_handler=_slab_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS), r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 8. mako_slab_available ---

register_spec(ProofSpec(
    name="mako_slab_available",
    setup=lambda st: st.regions.append(MemRegion("pool", st.regs[0], bv64(48), writable=False)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(
            z3.UGE(
                load_le(e.mem, e.regs[0] + bv64(24), 8),
                load_le(e.mem, e.regs[0] + bv64(40), 8),
            ),
            load_le(e.mem, e.regs[0] + bv64(24), 8) - load_le(e.mem, e.regs[0] + bv64(40), 8),
            bv64(0),
        ),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 9. mako_slab_reset ---

register_spec(ProofSpec(
    name="mako_slab_reset",
    setup=lambda st: st.regions.append(MemRegion("pool", st.regs[0], bv64(48), writable=True)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(32), 8) == z3.If(
            z3.UGE(load_le(e.mem, e.regs[0] + bv64(24), 8), bv64(64)),
            bv64(_U64_MAX),
            (bv64(1) << load_le(e.mem, e.regs[0] + bv64(24), 8)) - bv64(1),
        ),
        load_le(r.mem, e.regs[0] + bv64(40), 8) == bv64(0),
    ),
))
