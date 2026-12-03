"""100% formal machine-code proofs for src/proof/proposer/tee_prover.S (7 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

ERR_INVALID = bv64(-1)
ERR_CRYPTO = bv64(-15)

A_BASE = bv64(0x1000_0000)
B_BASE = bv64(0x2000_0000)
C_BASE = bv64(0x3000_0000)
D_BASE = bv64(0x4000_0000)


def _tee_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"tee_ko_0x{st.pc:x}")
        ln = st.regs[2]
        check_mem_access(st, st.regs[1], 1, False, obligations, f"tee_ki0_0x{st.pc:x}")
        check_mem_access(
            st, st.regs[1] + ln - bv64(1), 1, False, obligations, f"tee_ki1_0x{st.pc:x}"
        )
        obligations.append((
            f"tee_kln_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.UGT(ln, bv64(0)), z3.ULE(ln, bv64(4096)))),
        ))
        clobber_caller_saved(st, f"kec_{st.steps}")
        return
    if target == "mako_preimage_key_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"tee_eq0_0x{st.pc:x}")
        clobber_caller_saved(st, f"eq_{st.steps}")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)))
        return
    if target == "mako_secp_ecrecover_raw":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"tee_ec0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"tee_ec1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"tee_ec2_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"tee_ec3_0x{st.pc:x}")
        obligations.append((
            f"tee_ec_args_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(st.regs[4], bv64(1)), st.regs[5] == bv64(1))),
        ))
        clobber_caller_saved(st, f"ecr_{st.steps}")
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)))
        return
    raise AssertionError(f"unexpected target {target}")


# 1. mako_tee_pcr0_image_hash
def _setup_pcr0(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regions.append(MemRegion("out", A_BASE, bv64(32), writable=True))
    st.regions.append(MemRegion("pcr0", B_BASE, bv64(48), writable=False))


def _post_pcr0(e: SymState, st: SymState) -> z3.BoolRef:
    w = [load_le(e.mem, B_BASE + bv64(i * 8), 8) for i in range(6)]
    is_zero = (w[0] | w[1] | w[2] | w[3] | w[4] | w[5]) == bv64(0)
    return st.regs[0] == z3.If(is_zero, ERR_CRYPTO, bv64(0))


register_spec(ProofSpec(
    name="mako_tee_pcr0_image_hash",
    setup=_setup_pcr0,
    postcond=_post_pcr0,
    call_handler=_tee_call,
))


# 2. mako_tee_signer_from_pubkey
def _setup_signer(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regions.append(MemRegion("addr", A_BASE, bv64(20), writable=True))
    st.regions.append(MemRegion("pub", B_BASE, bv64(65), writable=False))


def _post_signer(e: SymState, st: SymState) -> z3.BoolRef:
    prefix = load_le(e.mem, B_BASE, 1)
    x_or = (
        load_le(e.mem, B_BASE + bv64(1), 8)
        | load_le(e.mem, B_BASE + bv64(9), 8)
        | load_le(e.mem, B_BASE + bv64(17), 8)
        | load_le(e.mem, B_BASE + bv64(25), 8)
    )
    y_or = (
        load_le(e.mem, B_BASE + bv64(33), 8)
        | load_le(e.mem, B_BASE + bv64(41), 8)
        | load_le(e.mem, B_BASE + bv64(49), 8)
        | load_le(e.mem, B_BASE + bv64(57), 8)
    )
    ok = z3.And(prefix == z3.BitVecVal(4, 8), x_or != bv64(0), y_or != bv64(0))
    return st.regs[0] == z3.If(ok, bv64(0), ERR_CRYPTO)


register_spec(ProofSpec(
    name="mako_tee_signer_from_pubkey",
    setup=_setup_signer,
    postcond=_post_signer,
    call_handler=_tee_call,
))


# 3. mako_tee_cert_revocation_id
def _setup_revid(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regs[3] = C_BASE
    st.regions.append(MemRegion("out", A_BASE, bv64(32), writable=True))
    st.regions.append(MemRegion("issuer", B_BASE, bv64(1024), writable=False))
    st.regions.append(MemRegion("serial", C_BASE, bv64(64), writable=False))


def _post_revid(e: SymState, st: SymState) -> z3.BoolRef:
    ok = z3.And(
        z3.UGT(e.regs[2], bv64(0)),
        z3.ULE(e.regs[2], bv64(1024)),
        z3.UGT(e.regs[4], bv64(0)),
        z3.ULE(e.regs[4], bv64(64)),
    )
    return st.regs[0] == z3.If(ok, bv64(0), ERR_INVALID)


register_spec(ProofSpec(
    name="mako_tee_cert_revocation_id",
    setup=_setup_revid,
    postcond=_post_revid,
    call_handler=_tee_call,
))


# 4. mako_tee_validate_attestation_meta
def _setup_meta(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regions.append(MemRegion("meta", A_BASE, bv64(64), writable=False))


def _post_meta(e: SymState, st: SymState) -> z3.BoolRef:
    ts = load_le(e.mem, A_BASE + bv64(0), 8)
    mod_len = load_le(e.mem, A_BASE + bv64(8), 8)
    ca_cnt = load_le(e.mem, A_BASE + bv64(16), 8)
    pcr_cnt = load_le(e.mem, A_BASE + bv64(24), 8)
    leaf_len = load_le(e.mem, A_BASE + bv64(32), 8)
    pub_len = load_le(e.mem, A_BASE + bv64(40), 8)
    ud_len = load_le(e.mem, A_BASE + bv64(48), 8)
    nn_len = load_le(e.mem, A_BASE + bv64(56), 8)
    now_ms, max_age = e.regs[1], e.regs[2]
    ok = z3.And(
        ts != bv64(0),
        z3.ULE(ts, now_ms),
        z3.ULE(now_ms - ts, max_age),
        z3.UGT(mod_len, bv64(0)),
        z3.ULE(mod_len, bv64(256)),
        z3.UGE(ca_cnt, bv64(2)),
        z3.ULE(ca_cnt, bv64(32)),
        z3.UGT(pcr_cnt, bv64(0)),
        z3.ULE(pcr_cnt, bv64(32)),
        z3.UGT(leaf_len, bv64(0)),
        z3.ULE(leaf_len, bv64(1024)),
        pub_len == bv64(65),
        z3.ULE(ud_len, bv64(512)),
        z3.ULE(nn_len, bv64(512)),
    )
    return st.regs[0] == z3.If(ok, bv64(0), ERR_INVALID)


register_spec(ProofSpec(
    name="mako_tee_validate_attestation_meta",
    setup=_setup_meta,
    postcond=_post_meta,
))


# 5. mako_tee_check_root_cert_pin
def _setup_rpin(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regions.append(MemRegion("der", A_BASE, bv64(2048), writable=False))


def _post_rpin(e: SymState, st: SymState) -> z3.BoolRef:
    in_rng = z3.And(z3.UGT(e.regs[1], bv64(0)), z3.ULE(e.regs[1], bv64(2048)))
    return z3.If(
        in_rng,
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == ERR_CRYPTO),
        st.regs[0] == ERR_INVALID,
    )


register_spec(ProofSpec(
    name="mako_tee_check_root_cert_pin",
    setup=_setup_rpin,
    postcond=_post_rpin,
    call_handler=_tee_call,
))


# 6. mako_tee_verify_proposal_sig
def _setup_psig(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regs[3] = C_BASE
    st.regions.append(MemRegion("exp_signer", A_BASE, bv64(20), writable=False))
    st.regions.append(MemRegion("journal", B_BASE, bv64(4096), writable=False))
    st.regions.append(MemRegion("sig", C_BASE, bv64(65), writable=False))


def _post_psig(e: SymState, st: SymState) -> z3.BoolRef:
    jok = z3.And(z3.UGE(e.regs[2], bv64(196)), z3.ULE(e.regs[2], bv64(4096)))
    v = z3.ZeroExt(56, load_le(e.mem, C_BASE + bv64(64), 1))
    vok = z3.Or(v == bv64(0), v == bv64(1), v == bv64(27), v == bv64(28))
    return z3.If(
        z3.Not(jok),
        st.regs[0] == ERR_INVALID,
        z3.If(
            z3.Not(vok),
            st.regs[0] == ERR_CRYPTO,
            z3.Or(st.regs[0] == bv64(0), st.regs[0] == ERR_CRYPTO),
        ),
    )


register_spec(ProofSpec(
    name="mako_tee_verify_proposal_sig",
    setup=_setup_psig,
    postcond=_post_psig,
    call_handler=_tee_call,
))


# 7. mako_tee_verify_dual_proof
def _setup_dual(st: SymState) -> None:
    st.regs[0] = A_BASE
    st.regs[1] = B_BASE
    st.regions.append(MemRegion("tee_root", A_BASE, bv64(32), writable=False))
    st.regions.append(MemRegion("zk_root", B_BASE, bv64(32), writable=False))


def _post_dual(e: SymState, st: SymState) -> z3.BoolRef:
    tv, zv = e.regs[2], e.regs[3]
    bad = z3.Or(z3.UGT(tv, bv64(1)), z3.UGT(zv, bv64(1)))
    eq_roots = z3.And(
        *[
            load_le(e.mem, A_BASE + bv64(i * 8), 8) == load_le(e.mem, B_BASE + bv64(i * 8), 8)
            for i in range(4)
        ]
    )
    return st.regs[0] == z3.If(
        bad,
        ERR_INVALID,
        z3.If(
            z3.And(tv == bv64(0), zv == bv64(0)),
            ERR_CRYPTO,
            z3.If(
                z3.And(tv == bv64(1), zv == bv64(0)),
                bv64(2),
                z3.If(
                    z3.And(tv == bv64(0), zv == bv64(1)),
                    bv64(3),
                    z3.If(eq_roots, bv64(0), bv64(1)),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_tee_verify_dual_proof",
    setup=_setup_dual,
    postcond=_post_dual,
))
