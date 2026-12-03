"""100% formal machine-code proofs for src/common/crypto/bip32.S
(BIP-32 secp256k1 HD key derivation, BIP-39 mnemonic-to-seed, Ethereum account keygen).
"""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_CRYPTO = (1 << 64) - 15


def _disjoint(a: z3.BitVecRef, al: z3.BitVecRef, b: z3.BitVecRef, bl: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(a + al <= b, b + bl <= a)


def _in_sym_region(
    addr: z3.BitVecRef, size_bv: z3.BitVecRef, base: z3.BitVecRef, length: z3.BitVecRef
) -> z3.BoolRef:
    return z3.And(
        z3.UGE(addr, base),
        z3.ULE(size_bv, length),
        z3.ULE(addr - base, length - size_bv),
    )


def _check_sym_access(
    st: SymState,
    addr: z3.BitVecRef,
    size_bv: z3.BitVecRef,
    write: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    stack_base = st.stack_top - bv64(st.stack_limit)
    allowed: List[z3.BoolRef] = [
        size_bv == bv64(0),
        _in_sym_region(addr, size_bv, stack_base, bv64(st.stack_limit)),
    ]
    for reg in st.regions:
        if write and not reg.writable:
            continue
        allowed.append(_in_sym_region(addr, size_bv, reg.base, reg.length))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((tag, z3.Implies(pcond, z3.Or(*allowed))))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    conds: List[z3.BoolRef] = [
        st.sp == sp_f,
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        conds.append(load_le(st.mem, sp_f + bv64(16 + i * 8), 8) == e.regs[r])
    return z3.And(*conds)


def _bip32_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_u256_to_be", "mako_u256_from_be"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b32_u256d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"b32_u256s_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_u256_{st.steps}")
        return
    if target in ("mako_secp_fn_is_valid_scalar", "mako_secp_fn_is_canonical"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"b32_fnchk_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_fnchk_{st.steps}")
        return
    if target == "mako_secp_fn_add":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b32_addd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"b32_adda_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"b32_addb_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_add_{st.steps}")
        return
    if target == "mako_secp_scalar_mul_g":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"b32_muld_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"b32_mulk_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_mul_{st.steps}")
        return
    if target == "mako_secp_jac_to_affine":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b32_affd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"b32_affs_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_aff_{st.steps}")
        return
    if target == "mako_secp_pub_to_addr":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"b32_addrd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"b32_addrs_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_addr_{st.steps}")
        return
    if target == "mako_bip32_compress_pub":
        check_mem_access(st, st.regs[0], 33, True, obligations, f"b32_cpubo_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"b32_cpubi_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_cpub_{st.steps}")
        return
    if target == "mako_bip32_priv_to_pub33":
        check_mem_access(st, st.regs[0], 33, True, obligations, f"b32_p2po_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"b32_p2pi_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_p2p_{st.steps}")
        return
    if target == "mako_hmac_sha512":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b32_hmo_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"b32_hmk_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"b32_hmm_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_hm_{st.steps}")
        return
    if target == "mako_pbkdf2_hmac_sha512":
        _check_sym_access(st, st.regs[0], st.regs[1], True, obligations, f"b32_pbd_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"b32_pbp_0x{st.pc:x}")
        _check_sym_access(st, st.regs[4], st.regs[5], False, obligations, f"b32_pbs_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_pb_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        _check_sym_access(st, st.regs[0], st.regs[2], True, obligations, f"b32_cpd_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"b32_cps_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_cp_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        _check_sym_access(st, st.regs[0], st.regs[1], True, obligations, f"b32_zb_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_zb_{st.steps}")
        return
    if target == "mako_bip32_master_from_seed":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b32_mk_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"b32_mc_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"b32_ms_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_m_{st.steps}")
        return
    if target == "mako_bip32_ckd_priv":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b32_ckok_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"b32_ckoc_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"b32_ckpk_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"b32_ckpc_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_ck_{st.steps}")
        return
    if target == "mako_bip32_derive_path":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"b32_dpok_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"b32_dpoc_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"b32_dps_0x{st.pc:x}")
        _check_sym_access(
            st, st.regs[4], st.regs[5] * bv64(4), False, obligations, f"b32_dpp_0x{st.pc:x}"
        )
        clobber_caller_saved(st, f"b32_dp_{st.steps}")
        return
    if target == "mako_bip39_mnemonic_to_seed":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"b32_b39s_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"b32_b39m_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"b32_b39p_0x{st.pc:x}")
        clobber_caller_saved(st, f"b32_b39_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in bip32.S")


# --- 1. mako_bip32_compress_pub ---------------------------------------------

def _setup_compress_pub(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out33", st.regs[0], bv64(33), writable=True),
        MemRegion("pub", st.regs[1], bv64(64), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(33), st.regs[1], bv64(64)))


def _post_compress_pub(e: SymState, r: SymState) -> z3.BoolRef:
    y0 = load_le(e.mem, e.regs[1] + bv64(32), 8)
    expected_prefix = z3.Extract(7, 0, (y0 & bv64(1)) | bv64(2))
    return load_le(r.mem, e.regs[0], 1) == expected_prefix


register_spec(ProofSpec(
    name="mako_bip32_compress_pub",
    stack_limit=64,
    setup=_setup_compress_pub,
    call_handler=_bip32_call_handler,
    postcond=_post_compress_pub,
))


# --- 2. mako_bip32_priv_to_pub33 --------------------------------------------

def _setup_priv_to_pub33(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out33", st.regs[0], bv64(33), writable=True),
        MemRegion("priv32", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint(st.regs[0], bv64(33), st.regs[1], bv64(32)))


register_spec(ProofSpec(
    name="mako_bip32_priv_to_pub33",
    stack_limit=288,
    setup=_setup_priv_to_pub33,
    call_handler=_bip32_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
))


# --- 3. mako_bip32_master_from_seed -----------------------------------------

def _setup_master(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_k", st.regs[0], bv64(32), writable=True),
        MemRegion("out_c", st.regs[1], bv64(32), writable=True),
        MemRegion("seed", st.regs[2], st.regs[3], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[3], bv64(1 << 20)),
        _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(32)),
        _disjoint(st.regs[0], bv64(32), st.regs[2], st.regs[3]),
        _disjoint(st.regs[1], bv64(32), st.regs[2], st.regs[3]),
    ])


register_spec(ProofSpec(
    name="mako_bip32_master_from_seed",
    stack_limit=224,
    setup=_setup_master,
    call_handler=_bip32_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
        z3.Implies(
            z3.Or(z3.ULT(e.regs[3], bv64(16)), z3.UGT(e.regs[3], bv64(64))),
            r.regs[0] == bv64(MAKO_ERR_CRYPTO),
        ),
    ),
))


# --- 4. mako_bip32_ckd_priv -------------------------------------------------

def _setup_ckd_priv(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_k", st.regs[0], bv64(32), writable=True),
        MemRegion("out_c", st.regs[1], bv64(32), writable=True),
        MemRegion("par_k", st.regs[2], bv64(32), writable=False),
        MemRegion("par_c", st.regs[3], bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_bip32_ckd_priv",
    stack_limit=352,
    setup=_setup_ckd_priv,
    call_handler=_bip32_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
))


# --- 5. mako_bip32_derive_path ----------------------------------------------

def _setup_derive_path(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_k", st.regs[0], bv64(32), writable=True),
        MemRegion("out_c", st.regs[1], bv64(32), writable=True),
        MemRegion("seed", st.regs[2], st.regs[3], writable=False),
        MemRegion("path", st.regs[4], st.regs[5] * bv64(4), writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[3], bv64(1 << 20)),
        z3.ULE(st.regs[5], bv64(1 << 20)),
    ])


def _inv_derive_path(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        _saved_frame(e, st, 144, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[4],
        st.regs[22] == e.regs[5],
        z3.ULE(st.regs[23], e.regs[5]),
    )


register_spec(ProofSpec(
    name="mako_bip32_derive_path",
    stack_limit=224,
    setup=_setup_derive_path,
    call_handler=_bip32_call_handler,
    loops=(
        LoopInvariant(
            label=".Lb32_dp_loop",
            invariant=_inv_derive_path,
            variant=lambda e, st: e.regs[5] - st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 6. mako_bip39_mnemonic_to_seed -----------------------------------------

def _setup_mnemonic_to_seed(st: SymState) -> None:
    st.regions.extend([
        MemRegion("seed64", st.regs[0], bv64(64), writable=True),
        MemRegion("mn", st.regs[1], st.regs[2], writable=False),
        MemRegion("pp", st.regs[3], st.regs[4], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(1 << 20)),
        z3.ULE(st.regs[4], bv64(1 << 20)),
    ])


register_spec(ProofSpec(
    name="mako_bip39_mnemonic_to_seed",
    stack_limit=416,
    setup=_setup_mnemonic_to_seed,
    call_handler=_bip32_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
        z3.Implies(z3.UGT(e.regs[4], bv64(256)), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
        z3.Implies(z3.ULE(e.regs[4], bv64(256)), r.regs[0] == bv64(MAKO_OK)),
    ),
))


# --- 7. mako_bip39_eth_account ----------------------------------------------

def _setup_eth_account(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_priv", st.regs[0], bv64(32), writable=True),
        MemRegion("out_addr", st.regs[1], bv64(20), writable=True),
        MemRegion("mn", st.regs[2], st.regs[3], writable=False),
        MemRegion("pp", st.regs[4], st.regs[5], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[3], bv64(1 << 20)),
        z3.ULE(st.regs[5], bv64(1 << 20)),
    ])


register_spec(ProofSpec(
    name="mako_bip39_eth_account",
    stack_limit=480,
    setup=_setup_eth_account,
    call_handler=_bip32_call_handler,
))
