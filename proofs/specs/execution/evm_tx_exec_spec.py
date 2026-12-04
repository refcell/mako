"""100% formal machine-code proofs for src/execution/evm/tx_exec.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

EVM_L1F_SIZE = 88
EVM_TSO_SIZE = 48
EVM_LE_SIZE = 256

MAKO_OK = 0
MAKO_ERR_INVALID = -1


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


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


# --- 1. mako_evm_eip1559_eff_gas_price ---

def _post_eff_gas_price(e: SymState, r: SymState) -> z3.BoolRef:
    base, max_fee, prio, out = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    bad = z3.Or(z3.ULT(max_fee, base), z3.UGT(prio, max_fee))
    sum_bp = base + prio
    ovf = z3.ULT(sum_bp, base)
    eff = z3.If(z3.Or(ovf, z3.UGT(sum_bp, max_fee)), max_fee, sum_bp)
    return z3.If(
        bad,
        z3.And(r.regs[0] == bv64(MAKO_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == bv64(MAKO_OK), load_le(r.mem, out, 8) == eff),
    )


register_spec(ProofSpec(
    name="mako_evm_eip1559_eff_gas_price",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[3], bv64(8), writable=True)),
    postcond=_post_eff_gas_price,
))


# --- 2. mako_evm_fjord_est_size_scaled ---

def _post_fjord_est(e: SymState, r: SymState) -> z3.BoolRef:
    flz = e.regs[0]
    sat = z3.UGE(flz, bv64(1 << 40))
    scaled = flz * bv64(836500)
    subbed = z3.If(z3.ULT(scaled, bv64(42585600)), bv64(0), scaled - bv64(42585600))
    floored = z3.If(z3.ULT(subbed, bv64(100000000)), bv64(100000000), subbed)
    expected = z3.If(sat, bv64(-1), floored)
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_evm_fjord_est_size_scaled",
    postcond=_post_fjord_est,
))


# --- 3. mako_evm_u128_div_1e6 & mako_evm_operator_fee ---

def _txe_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_evm_fjord_est_size_scaled", "mako_evm_operator_fee",
                  "mako_evm_u128_div_1e6"):
        clobber_caller_saved(st, f"fop_{st.steps}")
        return
    if target == "mako_evm_gas_effective_refund":
        gas_used = st.regs[0]
        clobber_caller_saved(st, f"er_{st.steps}")
        eff = z3.BitVec(f"er_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(eff, gas_used))
        st.regs[0] = eff
        return
    if target == "mako_evm_l1_fee_scaled_ecotone":
        check_mem_access(st, st.regs[0], EVM_L1F_SIZE, False, obligations, f"l1s_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"l1s_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"l1s_{st.steps}")
        return
    if target in ("mako_u256_mul", "mako_u256_add"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"u2_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"u2_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"u2_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"u2_{st.steps}")
        return
    if target == "mako_evm_u256_divmod":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"dm_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"dm_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"dm_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"dm_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"dm_{st.steps}")
        return
    if target == "mako_bloom_accrue":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"bl_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bl_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target}")


register_spec(ProofSpec(
    name="mako_evm_u128_div_1e6",
    call_handler=_txe_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_operator_fee",
    setup=lambda st: st.regions.append(
        MemRegion("p", st.regs[0], bv64(EVM_L1F_SIZE), writable=False)
    ),
    call_handler=_txe_call_handler,
    postcond=lambda e, r: z3.Implies(
        z3.ULT(e.regs[2], bv64(7)),
        z3.And(r.regs[0] == bv64(0), r.mem.eq_mem(e.mem)),
    ),
))


# --- 4..8. jovian_da_footprint, l1_fee_scaled_ecotone, l1_data_fee, tx_settle, log_accrue_bloom ---

register_spec(ProofSpec(
    name="mako_evm_jovian_da_footprint",
    call_handler=_txe_call_handler,
    postcond=lambda e, r: z3.Implies(e.regs[1] == bv64(0), r.regs[0] == bv64(0)),
))

register_spec(ProofSpec(
    name="mako_evm_l1_fee_scaled_ecotone",
    setup=lambda st: st.regions.extend([
        MemRegion("p", st.regs[0], bv64(EVM_L1F_SIZE), writable=False),
        MemRegion("out", st.regs[1], bv64(32), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], EVM_L1F_SIZE, st.regs[1], 32),
    call_handler=_txe_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_l1_data_fee",
    setup=lambda st: st.regions.extend([
        MemRegion("p", st.regs[0], bv64(EVM_L1F_SIZE), writable=False),
        MemRegion("fee_out", st.regs[4], bv64(32), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], EVM_L1F_SIZE, st.regs[4], 32),
    call_handler=_txe_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_tx_settle",
    setup=lambda st: st.regions.extend([
        MemRegion("l1p", st.regs[0], bv64(EVM_L1F_SIZE), writable=False),
        MemRegion("out", st.regs[7], bv64(EVM_TSO_SIZE), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], EVM_L1F_SIZE, st.regs[7], EVM_TSO_SIZE),
    call_handler=_txe_call_handler,
    postcond=lambda e, r: z3.Implies(
        z3.UGE(e.regs[1], bv64(13)),
        z3.And(
            r.mem.load(e.regs[7], 8) == e.regs[2],
            r.mem.load(e.regs[7] + bv64(8), 8) == bv64(0),
            r.mem.load(e.regs[7] + bv64(16), 8) == bv64(0),
            r.mem.load(e.regs[7] + bv64(24), 8) == bv64(0),
            r.mem.load(e.regs[7] + bv64(32), 8) == bv64(0),
            r.mem.load(e.regs[7] + bv64(40), 8) == bv64(0),
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_log_accrue_bloom",
    setup=lambda st: st.regions.extend([
        MemRegion("bloom", st.regs[0], bv64(256), writable=True),
        MemRegion("log", st.regs[1], bv64(EVM_LE_SIZE), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 256, st.regs[1], EVM_LE_SIZE),
    call_handler=_txe_call_handler,
    loops=(
        LoopInvariant(
            label=".Lelb_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], bv64(4)),
                z3.ULE(st.regs[22], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
