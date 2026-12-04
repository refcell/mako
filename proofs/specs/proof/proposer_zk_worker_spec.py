"""100% formal machine-code proofs for src/proof/proposer/zk_worker.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4001_0000)
_C_BASE = bv64(0x4002_0000)
_D_BASE = bv64(0x4003_0000)

_MAKO_OK = bv64(0)
_ERR_INVALID = bv64((1 << 64) - 1)
_ERR_OVERFLOW = bv64((1 << 64) - 2)
_ERR_BOUNDS = bv64((1 << 64) - 4)
_ERR_FULL = bv64((1 << 64) - 14)
_ERR_CRYPTO = bv64((1 << 64) - 15)
_ERR_UNSUP = bv64((1 << 64) - 16)


def _setup_plonk(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[3] = _B_BASE
    st.regs[4] = _C_BASE
    st.regs[7] = _D_BASE
    st.regions.append(MemRegion("out", _A_BASE, bv64(1029), True))
    st.regions.append(MemRegion("vkey", _B_BASE, bv64(32), False))
    st.regions.append(MemRegion("proof", _C_BASE, bv64(1024), False))
    st.regions.append(MemRegion("out_len", _D_BASE, bv64(8), True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(1029)))


def _post_plonk(e: SymState, st: SymState) -> z3.BoolRef:
    ok = z3.And(
        e.regs[2] == bv64(2),
        e.regs[6] == bv64(0),
        e.regs[5] != bv64(0),
        z3.ULE(e.regs[5], bv64(1024)),
        z3.UGE(e.regs[1], e.regs[5] + bv64(5)),
    )
    return z3.If(
        ok,
        z3.And(
            st.regs[0] == _MAKO_OK,
            load_le(st.mem, _D_BASE, 8) == e.regs[5] + bv64(5),
        ),
        st.regs[0] != _MAKO_OK,
    )


def _zk_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"zk_k0_0x{st.pc:x}")
        clobber_caller_saved(st, f"k_{st.steps}")
        return
    if target == "mako_zk_tx_fee_bump":
        check_mem_access(st, st.regs[4], 8, True, obligations, f"zk_fb4_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"zk_fb5_0x{st.pc:x}")
        clobber_caller_saved(st, f"fb_{st.steps}")
        return
    if target == "mako_subm_classify_revert":
        check_mem_access(st, st.regs[0], 4, False, obligations, f"zk_cr_0x{st.pc:x}")
        clobber_caller_saved(st, f"rev_{st.steps}")
        return
    if target == "mako_subm_revert_action":
        clobber_caller_saved(st, f"act_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _setup_ver_jrn(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("jrn", _A_BASE, bv64(4096), False))
    st.regions.append(MemRegion("exp", _B_BASE, bv64(32), False))


def _post_ver_jrn(e: SymState, st: SymState) -> z3.BoolRef:
    len_ok = z3.And(z3.UGE(e.regs[1], bv64(196)), z3.ULE(e.regs[1], bv64(4096)))
    return z3.If(
        len_ok,
        z3.Or(st.regs[0] == _MAKO_OK, st.regs[0] == _ERR_CRYPTO),
        st.regs[0] == _ERR_INVALID,
    )


def _setup_lease(st: SymState) -> None:
    st.regs[3] = _A_BASE
    st.regs[4] = _B_BASE
    st.regs[5] = _C_BASE
    st.regions.append(MemRegion("iv", _A_BASE, bv64(8), True))
    st.regions.append(MemRegion("ls", _B_BASE, bv64(8), True))
    st.regions.append(MemRegion("mf", _C_BASE, bv64(8), True))


def _post_lease(e: SymState, st: SymState) -> z3.BoolRef:
    exp_iv = z3.If(z3.ULT(e.regs[0], bv64(1)), bv64(1), e.regs[0])
    exp_ls = z3.If(e.regs[1] == bv64(0), bv64(300), e.regs[1])
    exp_mf = z3.If(e.regs[2] == bv64(0), bv64(1), e.regs[2])
    return z3.And(
        load_le(st.mem, _A_BASE, 8) == exp_iv,
        load_le(st.mem, _B_BASE, 8) == exp_ls,
        load_le(st.mem, _C_BASE, 8) == exp_mf,
    )


def _setup_job_init(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[6] = _B_BASE
    st.regions.append(MemRegion("job", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("jhash", _B_BASE, bv64(32), False))


def _post_job_init(e: SymState, st: SymState) -> z3.BoolRef:
    ok = z3.And(
        e.regs[1] != bv64(0),
        z3.UGT(e.regs[3], e.regs[2]),
        e.regs[4] != bv64(0),
        z3.ULE(e.regs[4], bv64(16)),
        z3.ULE(e.regs[5], bv64(1)),
    )
    return z3.If(
        ok,
        z3.And(
            st.regs[0] == _MAKO_OK,
            load_le(st.mem, _A_BASE + bv64(24), 8) == bv64(0),
            load_le(st.mem, _A_BASE + bv64(64), 8) == bv64(0),
            load_le(st.mem, _A_BASE + bv64(72), 8) == e.regs[4],
        ),
        st.regs[0] == _ERR_INVALID,
    )


def _setup_job_only(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("job", _A_BASE, bv64(128), True))


def _post_job_claim(e: SymState, st: SymState) -> z3.BoolRef:
    att = load_le(e.mem, _A_BASE + bv64(64), 8)
    max_att = load_le(e.mem, _A_BASE + bv64(72), 8)
    status = load_le(e.mem, _A_BASE + bv64(24), 8)
    exp = load_le(e.mem, _A_BASE + bv64(48), 8)
    no_ovf = z3.UGE(e.regs[3] + e.regs[4], e.regs[3])
    claimable = z3.Or(
        status == bv64(0),
        status == bv64(4),
        z3.And(status == bv64(1), z3.UGE(e.regs[3], exp)),
    )
    ok = z3.And(
        e.regs[1] != bv64(0),
        e.regs[2] != bv64(0),
        e.regs[4] != bv64(0),
        no_ovf,
        z3.ULT(att, max_att),
        claimable,
    )
    return z3.If(
        ok,
        z3.And(
            st.regs[0] == _MAKO_OK,
            load_le(st.mem, _A_BASE + bv64(24), 8) == bv64(1),
            load_le(st.mem, _A_BASE + bv64(32), 8) == e.regs[1],
            load_le(st.mem, _A_BASE + bv64(40), 8) == e.regs[2],
            load_le(st.mem, _A_BASE + bv64(64), 8) == att + bv64(1),
        ),
        st.regs[0] != _MAKO_OK,
    )


def _post_job_hb(e: SymState, st: SymState) -> z3.BoolRef:
    status = load_le(e.mem, _A_BASE + bv64(24), 8)
    wid = load_le(e.mem, _A_BASE + bv64(32), 8)
    lid = load_le(e.mem, _A_BASE + bv64(40), 8)
    owner = z3.And(
        e.regs[4] != bv64(0),
        e.regs[6] != bv64(0),
        status == bv64(1),
        wid == e.regs[1],
        lid == e.regs[2],
    )
    return z3.Implies(z3.Not(owner), st.regs[0] == _ERR_INVALID)


def _setup_job_comp(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[4] = _B_BASE
    st.regions.append(MemRegion("job", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("digest", _B_BASE, bv64(32), False))


def _post_job_comp(e: SymState, st: SymState) -> z3.BoolRef:
    status = load_le(e.mem, _A_BASE + bv64(24), 8)
    wid = load_le(e.mem, _A_BASE + bv64(32), 8)
    lid = load_le(e.mem, _A_BASE + bv64(40), 8)
    owner = z3.And(status == bv64(1), wid == e.regs[1], lid == e.regs[2])
    same_h = z3.And(
        load_le(e.mem, _A_BASE + bv64(96), 8) == load_le(e.mem, _B_BASE + bv64(0), 8),
        load_le(e.mem, _A_BASE + bv64(104), 8) == load_le(e.mem, _B_BASE + bv64(8), 8),
        load_le(e.mem, _A_BASE + bv64(112), 8) == load_le(e.mem, _B_BASE + bv64(16), 8),
        load_le(e.mem, _A_BASE + bv64(120), 8) == load_le(e.mem, _B_BASE + bv64(24), 8),
    )
    return z3.And(
        z3.Implies(z3.Not(owner), st.regs[0] == _ERR_INVALID),
        z3.Implies(
            z3.And(owner, e.regs[3] != bv64(0), z3.Not(same_h)),
            z3.And(
                st.regs[0] == _ERR_CRYPTO,
                load_le(st.mem, _A_BASE + bv64(24), 8) == bv64(1),
            ),
        ),
        z3.Implies(
            z3.And(owner, e.regs[3] != bv64(0), same_h),
            z3.And(
                st.regs[0] == _MAKO_OK,
                load_le(st.mem, _A_BASE + bv64(24), 8) == bv64(2),
            ),
        ),
    )


def _setup_fee_bump(st: SymState) -> None:
    st.regs[4] = _A_BASE
    st.regs[5] = _B_BASE
    st.regions.append(MemRegion("omf", _A_BASE, bv64(8), True))
    st.regions.append(MemRegion("opf", _B_BASE, bv64(8), True))


def _post_fee_bump(e: SymState, st: SymState) -> z3.BoolRef:
    nm = load_le(st.mem, _A_BASE, 8)
    np = load_le(st.mem, _B_BASE, 8)
    return z3.Implies(
        st.regs[0] == _MAKO_OK,
        z3.And(
            z3.UGT(nm, e.regs[0]),
            z3.ULE(nm, e.regs[3]),
            z3.ULE(np, nm),
        ),
    )


def _setup_tx_step(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("sub", _A_BASE, bv64(64), True))


register_spec(ProofSpec(
    name="mako_zk_encode_plonk_seal",
    setup=_setup_plonk,
    loops=(
        LoopInvariant(
            label=".Lzep_copy",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _A_BASE,
                st.regs[4] == _C_BASE,
                st.regs[7] == _D_BASE,
                st.regs[5] == e.regs[5],
                st.regs[8] == e.regs[5] + bv64(5),
                e.regs[2] == bv64(2),
                e.regs[6] == bv64(0),
                e.regs[5] != bv64(0),
                z3.ULE(st.regs[5], bv64(1024)),
                z3.UGE(e.regs[1], e.regs[5] + bv64(5)),
                z3.ULE(st.regs[11], st.regs[5]),
            ),
            variant=lambda e, st: st.regs[5] - st.regs[11],
            havoc_regs=(11, 12, 13),
            havoc_mem=True,
        ),
    ),
    postcond=_post_plonk,
))
register_spec(ProofSpec(
    name="mako_zk_verify_receipt_journal",
    setup=_setup_ver_jrn,
    call_handler=_zk_call,
    postcond=_post_ver_jrn,
))
register_spec(ProofSpec(
    name="mako_zk_worker_lease_params",
    setup=_setup_lease,
    postcond=_post_lease,
))
register_spec(ProofSpec(
    name="mako_zk_job_init",
    setup=_setup_job_init,
    postcond=_post_job_init,
))
register_spec(ProofSpec(
    name="mako_zk_job_claim",
    setup=_setup_job_only,
    postcond=_post_job_claim,
))
register_spec(ProofSpec(
    name="mako_zk_job_heartbeat",
    setup=_setup_job_only,
    postcond=_post_job_hb,
))
register_spec(ProofSpec(
    name="mako_zk_job_complete",
    setup=_setup_job_comp,
    postcond=_post_job_comp,
))
register_spec(ProofSpec(
    name="mako_zk_tx_fee_bump",
    setup=_setup_fee_bump,
    postcond=_post_fee_bump,
))
register_spec(ProofSpec(
    name="mako_zk_tx_submit_step",
    setup=_setup_tx_step,
    call_handler=_zk_call,
))
