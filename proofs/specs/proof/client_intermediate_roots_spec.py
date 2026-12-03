"""100% formal machine-code proofs for src/proof/client/intermediate_roots.S (7 functions)."""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

ERR_INVALID = bv64(-1)
ERR_NOT_FOUND = bv64(-13)
ERR_CRYPTO = bv64(-15)

OUT_BASE = bv64(0x1000_0000)
TS_BASE = bv64(0x2000_0000)
CUR_BASE = bv64(0x3000_0000)
SLOTS_BASE = bv64(0x4000_0000)
TIP_BASE = bv64(0x5000_0000)
SAMP_BASE = bv64(0x6000_0000)
ROOTS_BASE = bv64(0x7000_0000)
BATCH_BASE = bv64(0x7100_0000)


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


def _ir_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    step = st.steps
    if target == "mako_proof_schedule_pinned_count":
        cnt = st.regs[1]
        st.path_conds.append(z3.ULE(cnt, bv64(32)))
        clobber_caller_saved(st, f"spc_{step}")
        pc = z3.BitVec(f"spc_res_{step}", 64)
        st.path_conds.append(z3.ULE(pc, cnt))
        st.regs[0] = pc
        return
    if target == "mako_proof_schedule_pin":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"spin_out_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[0], z3.BitVec(f"spin_id_{step}", 256), 32)
        clobber_caller_saved(st, f"spin_{step}")
        return
    if target == "mako_pcur_advance":
        check_mem_access(st, st.regs[0], 48, True, obligations, f"pca_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"pca_t_0x{st.pc:x}")
        clobber_caller_saved(st, f"pca_{step}")
        rc = z3.BitVec(f"pca_rc_{step}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == ERR_INVALID))
        st.regs[0] = rc
        return
    if target == "mako_proof_sampler_push":
        check_mem_access(st, st.regs[0], 40, True, obligations, f"psp_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"psp_r_0x{st.pc:x}")
        clobber_caller_saved(st, f"psp_{step}")
        st.regs[0] = z3.BitVec(f"psp_rc_{step}", 64)
        return
    if target == "mako_proof_sampler_finish":
        check_mem_access(st, st.regs[0], 40, False, obligations, f"psf_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, True, obligations, f"psf_o_0x{st.pc:x}")
        cnt = z3.BitVec(f"psf_cnt_{step}", 64)
        st.mem = st.mem.store(st.regs[1], cnt, 8)
        clobber_caller_saved(st, f"psf_{step}")
        rc = z3.BitVec(f"psf_rc_{step}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == ERR_INVALID))
        st.regs[0] = rc
        return
    if target == "mako_preimage_key_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"keq_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"keq_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"keq_{step}")
        eq = z3.BitVec(f"keq_r_{step}", 64)
        st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
        st.regs[0] = eq
        return
    raise AssertionError(f"unexpected call target: {target}")


# 1. mako_schedule_normalize_and_pin
def _setup_snp(st: SymState) -> None:
    st.regs[0] = OUT_BASE
    st.regs[1] = TS_BASE
    st.regions.append(MemRegion("out_id", OUT_BASE, bv64(32), True))
    st.regions.append(MemRegion("ts", TS_BASE, bv64(32 * 8), True))


register_spec(ProofSpec(
    name="mako_schedule_normalize_and_pin",
    setup=_setup_snp,
    call_handler=_ir_call,
    loops=(
        LoopInvariant(
            label=".Lsnp_norm",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                e.regs[3] != bv64(0),
                z3.ULE(e.regs[2], bv64(32)),
                st.regs[19] == OUT_BASE,
                st.regs[20] == TS_BASE,
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[4],
                st.regs[3] == e.regs[3],
                z3.ULE(st.regs[9], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[9],
            havoc_regs=(9, 10, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lsnp_clr",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                e.regs[3] != bv64(0),
                z3.ULE(e.regs[2], bv64(32)),
                st.regs[19] == OUT_BASE,
                st.regs[20] == TS_BASE,
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[4],
                st.regs[10] == bv64(-1),
                z3.ULE(st.regs[9], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[9],
            havoc_regs=(9, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.If(
        z3.Or(e.regs[3] == bv64(0), z3.UGT(e.regs[2], bv64(32))),
        st.regs[0] == ERR_INVALID,
        st.regs[0] == bv64(0),
    ),
))


# 2. mako_pcur_init
def _setup_pcur_init(st: SymState) -> None:
    st.regs[0] = CUR_BASE
    st.regs[1] = SLOTS_BASE
    st.regions.append(MemRegion("cur", CUR_BASE, bv64(48), True))


def _post_pcur_init(e: SymState, st: SymState) -> z3.BoolRef:
    bad = z3.Or(e.regs[2] == bv64(0), z3.UGT(e.regs[2], bv64(16)))
    return z3.If(
        bad,
        st.regs[0] == ERR_INVALID,
        z3.And(
            st.regs[0] == bv64(0),
            load_le(st.mem, CUR_BASE + bv64(0), 8) == SLOTS_BASE,
            load_le(st.mem, CUR_BASE + bv64(8), 8) == e.regs[2],
            load_le(st.mem, CUR_BASE + bv64(16), 8) == bv64(0),
            load_le(st.mem, CUR_BASE + bv64(24), 8) == bv64(0),
            load_le(st.mem, CUR_BASE + bv64(32), 8) == bv64(0),
            load_le(st.mem, CUR_BASE + bv64(40), 8) == bv64(0),
        ),
    )


register_spec(ProofSpec(
    name="mako_pcur_init",
    setup=_setup_pcur_init,
    postcond=_post_pcur_init,
))


# 3. mako_pcur_advance
def _setup_pcur_adv(st: SymState) -> None:
    st.regs[0] = CUR_BASE
    st.regs[1] = TIP_BASE
    st.regions.append(MemRegion("cur", CUR_BASE, bv64(48), True))
    st.regions.append(MemRegion("slots", SLOTS_BASE, bv64(16 * 64), True))
    st.regions.append(MemRegion("tip", TIP_BASE, bv64(64), False))
    st.path_conds.append(load_le(st.mem, CUR_BASE + bv64(0), 8) == SLOTS_BASE)


def _post_pcur_adv(e: SymState, st: SymState) -> z3.BoolRef:
    cap = load_le(e.mem, CUR_BASE + bv64(8), 8)
    clen = load_le(e.mem, CUR_BASE + bv64(16), 8)
    head = load_le(e.mem, CUR_BASE + bv64(24), 8)
    tail = load_le(e.mem, CUR_BASE + bv64(32), 8)
    bad_meta = z3.Or(
        cap == bv64(0),
        z3.UGT(cap, bv64(16)),
        z3.UGT(clen, cap),
        z3.UGE(head, cap),
        z3.UGE(tail, cap),
    )
    new_len = load_le(st.mem, CUR_BASE + bv64(16), 8)
    new_head = load_le(st.mem, CUR_BASE + bv64(24), 8)
    new_tail = load_le(st.mem, CUR_BASE + bv64(32), 8)
    invariants = z3.And(
        z3.UGE(new_len, bv64(1)),
        z3.ULE(new_len, cap),
        z3.ULT(new_head, cap),
        z3.ULT(new_tail, cap),
    )
    return z3.If(
        bad_meta,
        st.regs[0] == ERR_INVALID,
        z3.Or(
            st.regs[0] == ERR_INVALID,
            z3.And(st.regs[0] == bv64(0), invariants),
        ),
    )


register_spec(ProofSpec(
    name="mako_pcur_advance",
    setup=_setup_pcur_adv,
    postcond=_post_pcur_adv,
))


# 4. mako_pcur_tip
def _setup_pcur_tip(st: SymState) -> None:
    st.regs[0] = CUR_BASE
    st.regs[1] = TIP_BASE
    st.regions.append(MemRegion("cur", CUR_BASE, bv64(48), False))
    st.regions.append(MemRegion("slots", SLOTS_BASE, bv64(16 * 64), False))
    st.regions.append(MemRegion("out_tip", TIP_BASE, bv64(64), True))
    st.path_conds.append(load_le(st.mem, CUR_BASE + bv64(0), 8) == SLOTS_BASE)


def _post_pcur_tip(e: SymState, st: SymState) -> z3.BoolRef:
    cap = load_le(e.mem, CUR_BASE + bv64(8), 8)
    clen = load_le(e.mem, CUR_BASE + bv64(16), 8)
    tail = load_le(e.mem, CUR_BASE + bv64(32), 8)
    bad_cap = z3.Or(cap == bv64(0), z3.UGT(cap, bv64(16)))
    return z3.If(
        bad_cap,
        st.regs[0] == ERR_INVALID,
        z3.If(
            clen == bv64(0),
            st.regs[0] == ERR_NOT_FOUND,
            z3.If(
                z3.UGE(tail, cap),
                st.regs[0] == ERR_INVALID,
                st.regs[0] == bv64(0),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_pcur_tip",
    setup=_setup_pcur_tip,
    postcond=_post_pcur_tip,
))


# 5. mako_ir_verify_range
def _setup_vrange(st: SymState) -> None:
    st.regs[3] = OUT_BASE
    st.regions.append(MemRegion("out", OUT_BASE, bv64(8), True))


def _post_vrange(e: SymState, st: SymState) -> z3.BoolRef:
    start, target, iv = e.regs[0], e.regs[1], e.regs[2]
    span = target - start
    q = z3.If(iv == bv64(0), bv64(0), z3.UDiv(span, iv))
    rem = span - q * iv
    bad = z3.Or(iv == bv64(0), z3.ULE(target, start), rem != bv64(0))
    return z3.If(
        bad,
        st.regs[0] == ERR_INVALID,
        z3.And(st.regs[0] == bv64(0), load_le(st.mem, OUT_BASE, 8) == q),
    )


register_spec(ProofSpec(
    name="mako_ir_verify_range",
    setup=_setup_vrange,
    postcond=_post_vrange,
))


# 6. mako_ir_accumulate_batch
def _setup_acc(st: SymState) -> None:
    st.regs[0] = CUR_BASE
    st.regs[1] = SAMP_BASE
    st.regs[2] = BATCH_BASE
    st.regions.append(MemRegion("cur", CUR_BASE, bv64(48), True))
    st.regions.append(MemRegion("samp", SAMP_BASE, bv64(40), True))
    st.regions.append(MemRegion("entries", BATCH_BASE, bv64(64 * 64), False))


register_spec(ProofSpec(
    name="mako_ir_accumulate_batch",
    setup=_setup_acc,
    call_handler=_ir_call,
    loops=(
        LoopInvariant(
            label=".Liab_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                z3.ULE(e.regs[3], bv64(64)),
                st.regs[19] == CUR_BASE,
                st.regs[20] == SAMP_BASE,
                st.regs[21] == BATCH_BASE,
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], e.regs[3]),
            ),
            variant=lambda e, st: e.regs[3] - st.regs[23],
            havoc_regs=(0, 1, 2, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.Implies(z3.UGT(e.regs[3], bv64(64)), st.regs[0] == ERR_INVALID),
))


# 7. mako_ir_finalize_and_verify_claim
def _setup_fin(st: SymState) -> None:
    st.regs[0] = SAMP_BASE
    st.regs[1] = TIP_BASE
    st.regs[2] = OUT_BASE
    st.regions.append(MemRegion("samp", SAMP_BASE, bv64(40), False))
    st.regions.append(MemRegion("roots", ROOTS_BASE, bv64(64 * 32), False))
    st.regions.append(MemRegion("claimed", TIP_BASE, bv64(32), False))
    st.regions.append(MemRegion("out_cnt", OUT_BASE, bv64(8), True))
    st.path_conds.append(load_le(st.mem, SAMP_BASE + bv64(16), 8) == ROOTS_BASE)
    st.path_conds.append(z3.ULE(load_le(st.mem, SAMP_BASE + bv64(24), 8), bv64(64)))


register_spec(ProofSpec(
    name="mako_ir_finalize_and_verify_claim",
    setup=_setup_fin,
    call_handler=_ir_call,
    postcond=lambda e, st: z3.Or(
        st.regs[0] == bv64(0),
        st.regs[0] == ERR_INVALID,
        st.regs[0] == ERR_CRYPTO,
    ),
))
