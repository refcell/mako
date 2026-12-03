"""100% formal machine-code proofs for BatcherSubmitter state machine over IoVtable."""

from typing import List, Tuple
import z3

from aarch64_sem import BV64, BV8, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

SUB_SIZE = 1648
SUB_SLOTS_OFF = 112
SUB_MAX_SLOTS = 16
SUB_TX_SIZE = 96


def _check_region_contained(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
    region_name: str = "",
) -> None:
    allowed = []
    for reg in st.regions:
        if region_name and reg.name != region_name:
            continue
        if (not writable) or reg.writable:
            allowed.append(z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            ))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc_heap_keep_frame(st: SymState, frame_size: int) -> None:
    stack_writes = []
    covered = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            stack_writes.append((wa, wv, wl))
            if wl == 8:
                covered.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in covered:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"smem_{st.steps}", BV64, BV8),
        tuple(saved) + tuple(stack_writes),
        st.mem.bv_conds,
    )


def _frame_saved_eqs(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> List[z3.BoolRef]:
    base = e.sp - bv64(frame)
    eqs = [
        st.sp == base,
        load_le(st.mem, base + bv64(0), 8) == e.regs[29],
        load_le(st.mem, base + bv64(8), 8) == e.regs[30],
    ]
    for idx, r in enumerate(regs):
        eqs.append(load_le(st.mem, base + bv64(16 + idx * 8), 8) == e.regs[r])
    return eqs


# ---------------------------------------------------------------------------
# 1. Pure Leaf Specs: bump_fee, is_stalled, slot_offset, init
# ---------------------------------------------------------------------------
def _post_bump_fee(e: SymState, r: SymState) -> z3.BoolRef:
    cur, cap = e.regs[0], e.regs[1]
    inc = z3.If(z3.LShR(cur, bv64(3)) == bv64(0), bv64(1), z3.LShR(cur, bv64(3)))
    sum65 = z3.ZeroExt(1, cur) + z3.ZeroExt(1, inc)
    ovf = z3.Extract(64, 64, sum65) == z3.BitVecVal(1, 1)
    raw = z3.Extract(63, 0, sum65)
    exp = z3.If(
        z3.UGE(cur, cap),
        cap,
        z3.If(z3.Or(ovf, z3.UGT(raw, cap)), cap, raw),
    )
    return z3.And(
        r.regs[0] == exp,
        z3.ULE(r.regs[0], cap),
        z3.Implies(z3.ULT(cur, cap), z3.UGT(r.regs[0], cur)),
        r.mem.eq_mem(e.mem),
    )


def _post_is_stalled(e: SymState, r: SymState) -> z3.BoolRef:
    now_ns, sent_ns, stall_ns = e.regs[0], e.regs[1], e.regs[2]
    stalled = z3.And(
        stall_ns != bv64(0),
        z3.UGE(now_ns, sent_ns),
        z3.UGE(now_ns - sent_ns, stall_ns),
    )
    return z3.And(r.regs[0] == z3.If(stalled, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


def _pre_slot_offset(st: SymState) -> z3.BoolRef:
    return z3.ULT(st.regs[0], bv64(SUB_MAX_SLOTS))


def _post_slot_offset(e: SymState, r: SymState) -> z3.BoolRef:
    exp = bv64(SUB_SLOTS_OFF) + e.regs[0] * bv64(SUB_TX_SIZE)
    return z3.And(
        r.regs[0] == exp,
        z3.UGE(r.regs[0], bv64(SUB_SLOTS_OFF)),
        z3.ULE(r.regs[0] + bv64(SUB_TX_SIZE), bv64(SUB_SIZE)),
        r.mem.eq_mem(e.mem),
    )


def _setup_sub_only(st: SymState) -> None:
    st.regions.append(MemRegion("sub", st.regs[0], bv64(SUB_SIZE), writable=True))


def _inv_init_clr(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[8] == e.regs[0] + bv64(SUB_SLOTS_OFF),
        z3.UGE(e.regs[3], bv64(1)),
        z3.ULE(e.regs[3], bv64(SUB_MAX_SLOTS)),
        z3.ULE(st.regs[9], bv64(1536)),
        (st.regs[9] & bv64(7)) == bv64(0),
    )


def _var_init_clr(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(1536) - st.regs[9]


def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    ok = z3.And(z3.UGE(e.regs[3], bv64(1)), z3.ULE(e.regs[3], bv64(SUB_MAX_SLOTS)))
    return z3.And(
        z3.Implies(ok, r.regs[0] == bv64(0)),
        z3.Implies(z3.Not(ok), r.regs[0] == bv64(-1)),
    )


# ---------------------------------------------------------------------------
# 2. Submitter State-Machine Call Handlers & Proofs
# ---------------------------------------------------------------------------
def _make_sub_call_handler(frame: int):
    def _handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        if target == "mako_submit_slot_offset":
            idx = st.regs[0]
            pcond = z3.And(*st.path_conds)
            obligations.append((
                f"sub_sidx_0x{st.pc:x}",
                z3.Implies(pcond, z3.ULT(idx, bv64(SUB_MAX_SLOTS))),
            ))
            clobber_caller_saved(st, f"soff_{st.steps}")
            st.regs[0] = bv64(SUB_SLOTS_OFF) + idx * bv64(SUB_TX_SIZE)
        elif target == "mako_channel_load_u64":
            _check_region_contained(
                st, st.regs[0] + st.regs[1], bv64(8), False, obligations, f"sld_0x{st.pc:x}", "sub"
            )
            clobber_caller_saved(st, f"sld_{st.steps}")
            st.regs[0] = z3.BitVec(f"sld_v_{st.steps}", 64)
        elif target == "mako_channel_store_u64":
            _check_region_contained(
                st, st.regs[0] + st.regs[1], bv64(8), True, obligations, f"sst_0x{st.pc:x}", "sub"
            )
            _havoc_heap_keep_frame(st, frame)
            clobber_caller_saved(st, f"sst_{st.steps}")
        elif target == "mako_submit_bump_fee":
            cur, cap = st.regs[0], st.regs[1]
            clobber_caller_saved(st, f"bf_{st.steps}")
            bf = z3.BitVec(f"bf_v_{st.steps}", 64)
            st.path_conds.append(z3.ULE(bf, cap))
            st.regs[0] = bf
        elif target == "mako_submit_is_stalled":
            clobber_caller_saved(st, f"st_{st.steps}")
            b = z3.Bool(f"st_b_{st.steps}")
            st.regs[0] = z3.If(b, bv64(1), bv64(0))
        elif target == "mako_io_clock_ns":
            clobber_caller_saved(st, f"clk_{st.steps}")
            st.regs[0] = z3.BitVec(f"clk_v_{st.steps}", 64)
        elif target == "mako_io_net_send":
            plen = st.regs[3]
            _havoc_heap_keep_frame(st, frame)
            clobber_caller_saved(st, f"ns_{st.steps}")
            ok = z3.Bool(f"ns_ok_{st.steps}")
            n = z3.BitVec(f"ns_n_{st.steps}", 64)
            st.path_conds.append(z3.ULE(n, plen))
            st.regs[0] = z3.If(ok, n, bv64(-12))
        elif target == "mako_submit_write_slot_meta":
            _check_region_contained(
                st, st.regs[0] + st.regs[1], bv64(SUB_TX_SIZE), True,
                obligations, f"swm_0x{st.pc:x}", "sub"
            )
            _havoc_heap_keep_frame(st, frame)
            clobber_caller_saved(st, f"swm_{st.steps}")
        elif target == "mako_submit_bump_slot_fees":
            _check_region_contained(
                st, st.regs[0] + st.regs[1], bv64(SUB_TX_SIZE), True,
                obligations, f"sbf_0x{st.pc:x}", "sub"
            )
            _havoc_heap_keep_frame(st, frame)
            clobber_caller_saved(st, f"sbf_{st.steps}")
        else:
            raise AssertionError(f"unexpected call {target}")
    return _handler


def _inv_enqueue(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.ULE(st.regs[24], bv64(SUB_MAX_SLOTS)),
    )


def _var_enqueue(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(SUB_MAX_SLOTS) - st.regs[24]


def _post_enqueue(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), z3.ULT(r.regs[0], bv64(SUB_MAX_SLOTS)))


def _post_bump_if_stalled(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] < bv64(0), r.regs[0] == bv64(0), r.regs[0] == bv64(1))


def _inv_reorg(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        z3.ULE(st.regs[21], bv64(SUB_MAX_SLOTS)),
        z3.ULE(st.regs[22], st.regs[21]),
    )


def _var_reorg(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(SUB_MAX_SLOTS) - st.regs[21]


def _post_count_le_slots(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.ULE(r.regs[0], bv64(SUB_MAX_SLOTS))


def _inv_gc(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_frame_saved_eqs(e, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        z3.ULE(st.regs[21], bv64(SUB_MAX_SLOTS)),
        z3.ULE(st.regs[22], st.regs[21]),
    )


# ---------------------------------------------------------------------------
# Spec Registrations
# ---------------------------------------------------------------------------
register_spec(ProofSpec(name="mako_submit_bump_fee", postcond=_post_bump_fee))
register_spec(ProofSpec(name="mako_submit_is_stalled", postcond=_post_is_stalled))
register_spec(ProofSpec(
    name="mako_submit_slot_offset",
    precond=_pre_slot_offset,
    postcond=_post_slot_offset,
))
register_spec(ProofSpec(
    name="mako_submit_init",
    setup=_setup_sub_only,
    loops=(LoopInvariant(".Lsi_clr", _inv_init_clr, _var_init_clr, (9,), havoc_mem=True),),
    postcond=_post_init,
))

def _pre_slot_off_arg(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.UGE(st.regs[1], bv64(SUB_SLOTS_OFF)),
        z3.ULE(st.regs[1], bv64(SUB_SIZE - SUB_TX_SIZE)),
    )


register_spec(ProofSpec(
    name="mako_submit_write_slot_meta",
    setup=_setup_sub_only,
    precond=_pre_slot_off_arg,
))

register_spec(ProofSpec(
    name="mako_submit_bump_slot_fees",
    setup=_setup_sub_only,
    precond=_pre_slot_off_arg,
    call_handler=_make_sub_call_handler(48),
))
register_spec(ProofSpec(
    name="mako_submit_enqueue",
    setup=_setup_sub_only,
    call_handler=_make_sub_call_handler(80),
    loops=(LoopInvariant(
        ".Lse_scan", _inv_enqueue, _var_enqueue,
        (0, 1, 2, 24, 25, 26), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_enqueue,
))
register_spec(ProofSpec(
    name="mako_submit_send_slot",
    setup=_setup_sub_only,
    call_handler=_make_sub_call_handler(96),
))
register_spec(ProofSpec(
    name="mako_submit_on_receipt",
    setup=_setup_sub_only,
    call_handler=_make_sub_call_handler(80),
))
register_spec(ProofSpec(
    name="mako_submit_bump_if_stalled",
    setup=_setup_sub_only,
    call_handler=_make_sub_call_handler(96),
    postcond=_post_bump_if_stalled,
))
register_spec(ProofSpec(
    name="mako_submit_on_l1_reorg",
    setup=_setup_sub_only,
    call_handler=_make_sub_call_handler(80),
    loops=(LoopInvariant(
        ".Lsrg_loop", _inv_reorg, _var_reorg,
        (0, 1, 2, 21, 22, 23, 24), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_count_le_slots,
))
register_spec(ProofSpec(
    name="mako_submit_gc_finalized",
    setup=_setup_sub_only,
    call_handler=_make_sub_call_handler(64),
    loops=(LoopInvariant(
        ".Lsgc_loop", _inv_gc, _var_reorg,
        (0, 1, 2, 21, 22, 23), havoc_mem=True, havoc_sp=True,
    ),),
    postcond=_post_count_le_slots,
))
