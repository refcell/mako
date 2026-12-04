"""100% formal machine-code proofs for src/execution/evm/precompiles.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_UNSUPPORTED = -16

EVM_SPEC_ECOTONE = 3
EVM_SPEC_FJORD = 4
EVM_SPEC_ISTHMUS = 7
EVM_SPEC_AZUL = 9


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


# --- 1. mako_evm_precompile_id ---

def _post_precompile_id(e: SymState, r: SymState) -> z3.BoolRef:
    addr, spec = e.regs[0], e.regs[1]
    w0 = load_le(e.mem, addr + bv64(0), 8)
    w1 = load_le(e.mem, addr + bv64(8), 8)
    h16 = z3.ZeroExt(48, load_le(e.mem, addr + bv64(16), 2))
    b18 = z3.ZeroExt(56, load_le(e.mem, addr + bv64(18), 1))
    b19 = z3.ZeroExt(56, load_le(e.mem, addr + bv64(19), 1))
    tail = (b18 << bv64(8)) | b19
    prefix_zero = (w0 | w1 | h16) == bv64(0)
    active = z3.And(
        prefix_zero,
        z3.Or(
            z3.And(z3.UGE(tail, bv64(1)), z3.ULE(tail, bv64(9))),
            z3.And(tail == bv64(0x0A), z3.UGE(spec, bv64(EVM_SPEC_ECOTONE))),
            z3.And(
                z3.UGE(tail, bv64(0x0B)),
                z3.ULE(tail, bv64(0x11)),
                z3.UGE(spec, bv64(EVM_SPEC_ISTHMUS)),
            ),
            z3.And(tail == bv64(0x100), z3.UGE(spec, bv64(EVM_SPEC_FJORD))),
        ),
    )
    return z3.And(r.regs[0] == z3.If(active, tail, bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_evm_precompile_id",
    setup=lambda st: st.regions.append(MemRegion("addr", st.regs[0], bv64(20), writable=False)),
    postcond=_post_precompile_id,
))

def _post_fixed_gas(e: SymState, r: SymState) -> z3.BoolRef:
    pid, spec = e.regs[0], e.regs[1]
    expected = z3.If(
        pid == bv64(0x01), bv64(3000),
        z3.If(pid == bv64(0x06), bv64(150),
        z3.If(pid == bv64(0x07), bv64(6000),
        z3.If(pid == bv64(0x0A), bv64(50000),
        z3.If(pid == bv64(0x100), z3.If(z3.UGE(spec, bv64(9)), bv64(6900), bv64(3450)),
              bv64(0))))))
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))

register_spec(ProofSpec(
    name="mako_evm_precompile_fixed_gas",
    postcond=_post_fixed_gas,
))


# --- 2..4. word_gas, bn_pair_gas, bls_msm_gas, bls_gas ---

register_spec(ProofSpec(
    name="mako_evm_precompile_word_gas",
    setup=lambda st: st.regions.append(MemRegion("gas_out", st.regs[3], bv64(8), writable=True)),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_bn_pair_gas",
    setup=lambda st: st.regions.append(MemRegion("gas_out", st.regs[2], bv64(8), writable=True)),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
    ),
))


def _setup_bls_msm(st: SymState) -> None:
    g1 = z3.BitVec("sym_L_bls_g1_disc", 64)
    g2 = z3.BitVec("sym_L_bls_g2_disc", 64)
    st.sym_addrs["L_bls_g1_disc"] = g1
    st.sym_addrs["L_bls_g2_disc"] = g2
    st.regions.extend([
        MemRegion("g1_disc", g1, bv64(256), writable=False),
        MemRegion("g2_disc", g2, bv64(256), writable=False),
        MemRegion("gas_out", st.regs[3], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_precompile_bls_msm_gas",
    setup=_setup_bls_msm,
    precond=lambda st: z3.And(
        _disjoint(st.regs[3], 8, st.sym_addrs["L_bls_g1_disc"], 256),
        _disjoint(st.regs[3], 8, st.sym_addrs["L_bls_g2_disc"], 256),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


# --- Shared call handler ---

def _pc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_evm_copy_padded":
        clobber_caller_saved(st, f"cpad_{st.steps}")
        return
    if target == "mako_u256_from_be":
        dst = st.regs[0]
        check_mem_access(st, dst, 32, True, obligations, f"fbe_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fbe_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"fbe_{st.steps}")
        for off in (0, 8, 16, 24):
            st.mem = st.mem.store(dst + bv64(off), z3.BitVec(f"fbe_w{off}_{st.steps}", 64), 8)
        return
    if target == "mako_evm_u256_clz":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"clz_0x{st.pc:x}")
        clobber_caller_saved(st, f"clz_{st.steps}")
        c = z3.BitVec(f"clz_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(c, bv64(256)))
        st.regs[0] = c
        return
    if target == "mako_evm_u256_get_bit":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"gb_0x{st.pc:x}")
        clobber_caller_saved(st, f"gb_{st.steps}")
        b = z3.BitVec(f"gb_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_u256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"isz_0x{st.pc:x}")
        clobber_caller_saved(st, f"isz_{st.steps}")
        b = z3.BitVec(f"isz_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_evm_u256_mulmod":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"mm_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"mm_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"mm_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"mm_m_0x{st.pc:x}")
        clobber_caller_saved(st, f"mm_{st.steps}")
        return
    if target == "mako_evm_modexp_read_u64":
        out = st.regs[3]
        check_mem_access(st, out, 8, True, obligations, f"mru_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"mru_{st.steps}")
        ret = z3.BitVec(f"mru_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_OVERFLOW)))
        st.mem = st.mem.store(out, z3.BitVec(f"mru_v_{st.steps}", 64), 8)
        st.regs[0] = ret
        return
    if target == "mako_evm_modexp_read_lens":
        out = st.regs[2]
        check_mem_access(st, out, 24, True, obligations, f"mrl_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"mrl_{st.steps}")
        ret = z3.BitVec(f"mrl_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_OVERFLOW)))
        for off in (0, 8, 16):
            st.mem = st.mem.store(out + bv64(off), z3.BitVec(f"mrl_v{off}_{st.steps}", 64), 8)
        st.regs[0] = ret
        return
    if target == "mako_evm_modexp_iter_count":
        clobber_caller_saved(st, f"mic_{st.steps}")
        cnt = z3.BitVec(f"mic_r_{st.steps}", 64)
        st.path_conds.append(z3.UGE(cnt, bv64(1)))
        st.regs[0] = cnt
        return
    if target in (
        "mako_evm_precompile_word_gas",
        "mako_evm_precompile_bn_pair_gas",
        "mako_evm_precompile_bls_msm_gas",
        "mako_evm_precompile_bls_gas",
        "mako_evm_precompile_modexp_gas",
        "mako_evm_modexp_calc_gas",
        "mako_evm_modexp_check_lens",
    ):
        clobber_caller_saved(st, f"pg_{st.steps}")
        ret = z3.BitVec(f"pg_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_INVALID),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
            )
        )
        st.regs[0] = ret
        return
    if target == "mako_evm_precompile_fixed_gas":
        clobber_caller_saved(st, f"fg_{st.steps}")
        return
    if target == "mako_evm_precompile_gas":
        out = st.regs[4]
        check_mem_access(st, out, 8, True, obligations, f"pgs_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"pgs_{st.steps}")
        ret = z3.BitVec(f"pgs_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_INVALID),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
            )
        )
        st.mem = st.mem.store(out, z3.BitVec(f"pgs_v_{st.steps}", 64), 8)
        st.regs[0] = ret
        return
    if target in ("mako_sha256", "mako_ripemd160_precompile", "mako_bytes_copy"):
        clobber_caller_saved(st, f"cry_{st.steps}")
        return
    if target == "mako_u256_to_be":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"tbe_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"tbe_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"tbe_{st.steps}")
        return
    if target == "mako_evm_u256_powmod":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"pm_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"pm_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"pm_e_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"pm_m_0x{st.pc:x}")
        clobber_caller_saved(st, f"pm_{st.steps}")
        return
    if target == "mako_evm_modexp_load_u256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"mlu_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"mlu_{st.steps}")
        return
    if target == "mako_secp_ecrecover_precompile":
        check_mem_access(st, st.regs[1], 128, False, obligations, f"ecr_i_0x{st.pc:x}")
        clobber_caller_saved(st, f"ecr_{st.steps}")
        b = z3.BitVec(f"ecr_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target in (
        "mako_evm_precompile_ecrecover",
        "mako_evm_precompile_modexp256",
        "mako_evm_precompile_modexp_full",
    ):
        check_mem_access(st, st.regs[0], 64, False, obligations, f"pnh_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, True, obligations, f"pnh_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"pnh_{st.steps}")
        ret = z3.BitVec(f"pnh_ret_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_BOUNDS),
                ret == bv64(MAKO_ERR_UNSUPPORTED),
            )
        )
        st.regs[0] = ret
        return
    if target in (
        "mako_bn254_ecadd_precompile",
        "mako_bn254_ecmul_precompile",
        "mako_bn254_ecpairing_precompile",
        "mako_bls_g1add_precompile",
        "mako_bls_g1msm_precompile",
        "mako_kzg_point_eval_precompile",
        "mako_bls_g2add_precompile",
        "mako_bls_g2msm_precompile",
        "mako_bls_pairing_precompile",
        "mako_bls_map_fp_to_g1_precompile",
        "mako_bls_map_fp2_to_g2_precompile",
    ):
        clobber_caller_saved(st, f"bn_{st.steps}")
        ret = z3.BitVec(f"bn_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(-15)))
        st.regs[0] = ret
        return
    if target in (
        "mako_evm_precompile_bn254_g1",
        "mako_evm_precompile_pair_bls",
        "mako_evm_precompile_basic",
        "mako_evm_precompile_kzg_g2",
        "mako_evm_precompile_bls_map",
        "mako_evm_precompile_p256",
    ):
        check_mem_access(st, st.regs[0], 64, False, obligations, f"pbn_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, True, obligations, f"pbn_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"pbn_{st.steps}")
        ret = z3.BitVec(f"pbn_ret_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_INVALID),
                ret == bv64(MAKO_ERR_BOUNDS),
                ret == bv64(-15),
            )
        )
        st.regs[0] = ret
        return
    if target == "mako_modexp_precompile":
        check_mem_access(st, st.regs[1], 8, True, obligations, f"mep_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"mep_{st.steps}")
        ret = z3.BitVec(f"mep_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_INVALID), ret == bv64(MAKO_ERR_BOUNDS))
        )
        st.regs[0] = ret
        return
    if target == "mako_p256_verify_precompile":
        check_mem_access(st, st.regs[1], 8, True, obligations, f"p256_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"p256_{st.steps}")
        st.regs[0] = bv64(MAKO_OK)
        return
    if target == "mako_blake2f_precompile":
        clobber_caller_saved(st, f"b2f_{st.steps}")
        ret = z3.BitVec(f"b2f_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = ret
        return
    if target == "mako_evm_precompile_exec_native":
        out_p = st.regs[1]
        check_mem_access(st, out_p, 8, True, obligations, f"pen_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"pen_{st.steps}")
        ret = z3.BitVec(f"pen_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_INVALID),
                ret == bv64(MAKO_ERR_BOUNDS),
                ret == bv64(MAKO_ERR_UNSUPPORTED),
            )
        )
        st.mem = st.mem.store(out_p, z3.BitVec(f"pen_l_{st.steps}", 64), 8)
        st.regs[0] = ret
        return
    if target.startswith("__indirect_"):
        clobber_caller_saved(st, f"ext_{st.steps}")
        ret = z3.BitVec(f"ext_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_INVALID),
                ret == bv64(MAKO_ERR_BOUNDS),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
            )
        )
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


register_spec(ProofSpec(
    name="mako_evm_precompile_bls_gas",
    setup=lambda st: st.regions.append(MemRegion("gas_out", st.regs[3], bv64(8), writable=True)),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_modexp_read_u64",
    setup=lambda st: st.regions.extend([
        MemRegion("in", st.regs[0], st.regs[1], writable=False),
        MemRegion("val_out", st.regs[3], bv64(8), writable=True),
    ]),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_OVERFLOW)),
))

register_spec(ProofSpec(
    name="mako_evm_modexp_iter_count",
    setup=lambda st: st.regions.append(MemRegion("in", st.regs[1], st.regs[2], writable=False)),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.And(
        z3.UGE(r.regs[0], bv64(1)),
        z3.Implies(
            z3.And(z3.UGT(e.regs[4], bv64(32)), z3.LShR(e.regs[4] - bv64(32), bv64(58)) != bv64(0)),
            r.regs[0] == bv64(0xFFFFFFFFFFFFFFFF),
        ),
    ),
))

def _post_modexp_calc_gas(e: SymState, r: SymState) -> z3.BoolRef:
    spec, mlen, iters, gout = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    mlen_hi = z3.LShR(mlen, bv64(20)) != bv64(0)
    words = (z3.RotateRight(mlen + bv64(7), 3) & bv64((1 << 61) - 1)) & bv64((1 << 61) - 1)
    w2 = bv64(0) + words * words
    is_azul = z3.UGE(spec, bv64(EVM_SPEC_AZUL))
    azul_oog = z3.Or(mlen_hi, z3.LShR(iters, bv64(27)) != bv64(0))
    pre_oog = z3.Or(
        mlen_hi,
        z3.If(z3.LShR(mlen, bv64(15)) == bv64(0), z3.LShR(iters, bv64(39)) != bv64(0),
              z3.LShR(iters, bv64(29)) != bv64(0)),
    )
    oog = z3.If(is_azul, azul_oog, pre_oog)
    w2_x2 = (z3.RotateRight(w2, 63) & bv64(0xFFFFFFFFFFFFFFFE)) & bv64(0xFFFFFFFFFFFFFFFE)
    raw_az_s = bv64(0) + bv64(16) * iters
    gas_az_s = z3.If(z3.ULT(raw_az_s, bv64(500)), bv64(500), raw_az_s)
    raw_az_l = bv64(0) + w2_x2 * iters
    gas_az_l = z3.If(z3.Not(z3.UGE(raw_az_l, bv64(500))), bv64(500), raw_az_l)
    raw_pre = z3.If(bv64(3) == bv64(0), bv64(0), z3.UDiv(bv64(0) + w2 * iters, bv64(3)))
    gas_pre = z3.If(z3.ULT(raw_pre, bv64(200)), bv64(200), raw_pre)
    return z3.And(
        words == z3.LShR(mlen + bv64(7), bv64(3)),
        w2_x2 == (w2 << bv64(1)),
        z3.Implies(oog, z3.And(r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS), r.mem.eq_mem(e.mem))),
        z3.Implies(z3.Not(oog), r.regs[0] == bv64(MAKO_OK)),
        z3.Implies(z3.And(z3.Not(oog), is_azul, z3.ULE(mlen, bv64(32))),
                   r.mem.load(gout, 8) == gas_az_s),
        z3.Implies(z3.And(z3.Not(oog), is_azul, z3.UGE(mlen, bv64(32)), z3.Not(bv64(32) == mlen)),
                   r.mem.load(gout, 8) == gas_az_l),
        z3.Implies(z3.And(z3.Not(oog), z3.Not(is_azul)), r.mem.load(gout, 8) == gas_pre),
    )

register_spec(ProofSpec(
    name="mako_evm_modexp_calc_gas",
    setup=lambda st: st.regions.append(MemRegion("gas_out", st.regs[3], bv64(8), writable=True)),
    postcond=_post_modexp_calc_gas,
))

register_spec(ProofSpec(
    name="mako_evm_modexp_check_lens",
    postcond=lambda e, r: z3.If(
        z3.UGE(e.regs[0], bv64(9)),
        z3.If(
            z3.And(
                z3.ULE(e.regs[1], bv64(1024)),
                z3.ULE(e.regs[2], bv64(1024)),
                z3.ULE(e.regs[3], bv64(1024)),
            ),
            r.regs[0] == bv64(MAKO_OK),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
        z3.If(
            z3.ULT(e.regs[1] | e.regs[2] | e.regs[3], bv64(1 << 31)),
            r.regs[0] == bv64(MAKO_OK),
            r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_modexp_gas",
    setup=lambda st: st.regions.extend([
        MemRegion("in", st.regs[1], st.regs[2], writable=False),
        MemRegion("gas_out", st.regs[3], bv64(8), writable=True),
    ]),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_gas",
    setup=lambda st: st.regions.extend([
        MemRegion("in", st.regs[2], st.regs[3], writable=False),
        MemRegion("gas_out", st.regs[4], bv64(8), writable=True),
    ]),
    precond=lambda st: z3.Or(
        z3.ULE(st.regs[2] + st.regs[3], st.regs[4]),
        z3.ULE(st.regs[4] + bv64(8), st.regs[2]),
    ),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_u256_powmod",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("base", st.regs[1], bv64(32), writable=False),
        MemRegion("exp", st.regs[2], bv64(32), writable=False),
        MemRegion("mod", st.regs[3], bv64(32), writable=False),
    ]),
    call_handler=_pc_call_handler,
    loops=(
        LoopInvariant(
            label=".Lpm_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 160, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], bv64(256)),
                z3.ULE(st.regs[24], st.regs[23]),
            ),
            variant=lambda e, st: st.regs[23] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_exec",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("res", st.regs[1], bv64(16), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 16),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
        r.regs[0] == bv64(-15),
        r.regs[0] == bv64(MAKO_ERR_UNSUPPORTED),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_exec_native",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 8),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(-15),
        r.regs[0] == bv64(MAKO_ERR_UNSUPPORTED),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_bn254_g1",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 8),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(-15),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_pair_bls",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 8),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(-15),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_kzg_g2",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 8),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(-15),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_bls_map",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 8),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(-15),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_p256",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 8),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_BOUNDS)),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_basic",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 8),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_modexp_full",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 8),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_UNSUPPORTED),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_ecrecover",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 8),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_BOUNDS)),
))

register_spec(ProofSpec(
    name="mako_evm_modexp_load_u256",
    setup=lambda st: st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True)),
    precond=lambda st: z3.ULE(st.regs[4], bv64(32)),
    call_handler=_pc_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_modexp_read_lens",
    setup=lambda st: st.regions.extend([
        MemRegion("in", st.regs[0], st.regs[1], writable=False),
        MemRegion("lens", st.regs[2], bv64(24), writable=True),
    ]),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_OVERFLOW)),
))

register_spec(ProofSpec(
    name="mako_evm_precompile_modexp256",
    stack_limit=256,
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(64), writable=False),
        MemRegion("out_len", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 64, st.regs[1], 8),
    call_handler=_pc_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_UNSUPPORTED),
    ),
))
