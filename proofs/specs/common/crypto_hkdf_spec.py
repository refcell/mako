"""100% formal machine-code proofs for src/common/crypto/hkdf.S
(RFC 5869 HKDF-SHA256/512, RLPx ECIES Concat KDF, and secp256k1 ECDH)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_CRYPTO = -15


def _saved_frame(e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    cs = [
        st.sp == sp_f,
        load_le(st.mem, sp_f, 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        cs.append(load_le(st.mem, sp_f + bv64(16 + i * 8), 8) == e.regs[r])
    return z3.And(*cs)


def _in_sym_region(addr: z3.BitVecRef, size_bv: z3.BitVecRef,
                   base: z3.BitVecRef, rlen: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.UGE(addr, base),
        z3.UGE(addr + size_bv, addr),
        z3.ULE(addr + size_bv, base + rlen),
    )


def _check_sym_access(
    st: SymState,
    addr: z3.BitVecRef,
    size_bv: z3.BitVecRef,
    is_write: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    stack_lo = st.stack_top - bv64(st.stack_limit)
    opts = [_in_sym_region(addr, size_bv, stack_lo, bv64(st.stack_limit))]
    for r in st.regions:
        if is_write and not r.writable:
            continue
        opts.append(_in_sym_region(addr, size_bv, r.base, r.length))
    obligations.append((tag, z3.Implies(
        z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True),
        z3.Or(size_bv == bv64(0), *opts),
    )))


def _hkdf_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_hmac_sha256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"hk_hm256o_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"hk_hm256k_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"hk_hm256m_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_hm256_{st.steps}")
        return
    if target == "mako_hmac_sha512":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"hk_hm512o_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"hk_hm512k_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"hk_hm512m_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_hm512_{st.steps}")
        return
    if target == "mako_hmac_sha512_init_pads":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"hk_ip_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"hk_op_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"hk_pk_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_pads_{st.steps}")
        return
    if target == "mako_sha256_init":
        check_mem_access(st, st.regs[0], 112, True, obligations, f"hk_s256i_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_s256i_{st.steps}")
        return
    if target == "mako_sha256_update":
        check_mem_access(st, st.regs[0], 112, True, obligations, f"hk_s256uc_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"hk_s256ud_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_s256u_{st.steps}")
        return
    if target == "mako_sha256_final":
        check_mem_access(st, st.regs[0], 112, True, obligations, f"hk_s256fc_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"hk_s256fo_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_s256f_{st.steps}")
        return
    if target == "mako_sha512_update":
        check_mem_access(st, st.regs[0], 208, True, obligations, f"hk_s512uc_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"hk_s512ud_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_s512u_{st.steps}")
        return
    if target == "mako_sha512_final":
        check_mem_access(st, st.regs[0], 208, True, obligations, f"hk_s512fc_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, True, obligations, f"hk_s512fo_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_s512f_{st.steps}")
        return
    if target == "mako_sha256_copy_bytes":
        _check_sym_access(st, st.regs[0], st.regs[2], True, obligations, f"hk_cpd_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"hk_cps_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_cp_{st.steps}")
        return
    if target == "mako_sha256_zero_bytes":
        _check_sym_access(st, st.regs[0], st.regs[1], True, obligations, f"hk_zb_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_zb_{st.steps}")
        return
    if target == "mako_hkdf_sha256_extract":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"hk_e256p_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"hk_e256s_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"hk_e256i_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_e256_{st.steps}")
        return
    if target == "mako_hkdf_sha256_block":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"hk_b256o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"hk_b256p_0x{st.pc:x}")
        _check_sym_access(st, st.regs[2], st.regs[3], False, obligations, f"hk_b256pv_0x{st.pc:x}")
        _check_sym_access(st, st.regs[4], st.regs[5], False, obligations, f"hk_b256in_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_b256_{st.steps}")
        return
    if target == "mako_hkdf_sha256_expand":
        _check_sym_access(st, st.regs[0], st.regs[1], True, obligations, f"hk_x256o_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"hk_x256p_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"hk_x256i_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_x256_{st.steps}")
        ret = z3.BitVec(f"hk_x256_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_CRYPTO)))
        st.regs[0] = ret
        return
    if target == "mako_hkdf_sha512_extract":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"hk_e512p_0x{st.pc:x}")
        _check_sym_access(st, st.regs[1], st.regs[2], False, obligations, f"hk_e512s_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"hk_e512i_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_e512_{st.steps}")
        return
    if target == "mako_hkdf_sha512_block":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"hk_b512o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"hk_b512ip_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"hk_b512op_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"hk_b512pv_0x{st.pc:x}")
        _check_sym_access(st, st.regs[5], st.regs[6], False, obligations, f"hk_b512in_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_b512_{st.steps}")
        return
    if target == "mako_hkdf_sha512_expand":
        _check_sym_access(st, st.regs[0], st.regs[1], True, obligations, f"hk_x512o_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 64, False, obligations, f"hk_x512p_0x{st.pc:x}")
        _check_sym_access(st, st.regs[3], st.regs[4], False, obligations, f"hk_x512i_0x{st.pc:x}")
        clobber_caller_saved(st, f"hk_x512_{st.steps}")
        ret = z3.BitVec(f"hk_x512_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_CRYPTO)))
        st.regs[0] = ret
        return
    if target in ("mako_u256_from_be", "mako_u256_to_be", "mako_secp_fp_sqr"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ec_u2d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ec_u2s_0x{st.pc:x}")
        clobber_caller_saved(st, f"ec_u2_{st.steps}")
        return
    if target in ("mako_secp_fp_mul", "mako_secp_fp_add"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ec_fpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ec_fpa_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"ec_fpb_0x{st.pc:x}")
        clobber_caller_saved(st, f"ec_fp_{st.steps}")
        return
    if target in ("mako_secp_fp_is_canonical", "mako_secp_fn_is_valid_scalar"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ec_chk_0x{st.pc:x}")
        clobber_caller_saved(st, f"ec_chk_{st.steps}")
        v = z3.BitVec(f"ec_chk_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        st.regs[0] = v
        return
    if target == "mako_u256_cmp":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ec_cmpa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ec_cmpb_0x{st.pc:x}")
        clobber_caller_saved(st, f"ec_cmp_{st.steps}")
        return
    if target == "mako_secp_point_on_curve":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ec_ocx_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ec_ocy_0x{st.pc:x}")
        clobber_caller_saved(st, f"ec_oc_{st.steps}")
        v = z3.BitVec(f"ec_oc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        st.regs[0] = v
        return
    if target == "mako_secp_scalar_mul":
        check_mem_access(st, st.regs[0], 96, True, obligations, f"ec_smd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ec_smk_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, False, obligations, f"ec_smp_0x{st.pc:x}")
        clobber_caller_saved(st, f"ec_sm_{st.steps}")
        return
    if target == "mako_secp_jac_to_affine":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"ec_jad_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 96, False, obligations, f"ec_jas_0x{st.pc:x}")
        clobber_caller_saved(st, f"ec_ja_{st.steps}")
        v = z3.BitVec(f"ec_ja_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(v == bv64(0), v == bv64(1)))
        st.regs[0] = v
        return
    raise AssertionError(f"unexpected call target {target} in hkdf.S")


# --- 1. mako_hkdf_sha256_extract & mako_hkdf_sha512_extract -----------------

def _setup_extract(hlen: int):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("prk", st.regs[0], bv64(hlen), writable=True),
            MemRegion("salt", st.regs[1], st.regs[2], writable=False),
            MemRegion("ikm", st.regs[3], st.regs[4], writable=False),
        ])
        st.path_conds.extend([
            z3.ULE(st.regs[2], bv64(1 << 20)),
            z3.ULE(st.regs[4], bv64(1 << 20)),
            z3.UGE(st.regs[1] + st.regs[2], st.regs[1]),
            z3.UGE(st.regs[3] + st.regs[4], st.regs[3]),
        ])
    return _setup


register_spec(ProofSpec(
    name="mako_hkdf_sha256_extract",
    stack_limit=64,
    setup=_setup_extract(32),
    call_handler=_hkdf_call_handler,
))

register_spec(ProofSpec(
    name="mako_hkdf_sha512_extract",
    stack_limit=96,
    setup=_setup_extract(64),
    call_handler=_hkdf_call_handler,
))


# --- 2. mako_hkdf_sha256_block & mako_hkdf_sha512_block ---------------------

def _setup_blk256(st: SymState) -> None:
    st.regions.extend([
        MemRegion("t_out", st.regs[0], bv64(32), writable=True),
        MemRegion("prk", st.regs[1], bv64(32), writable=False),
        MemRegion("prev", st.regs[2], st.regs[3], writable=False),
        MemRegion("info", st.regs[4], st.regs[5], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[3], bv64(32)),
        z3.ULE(st.regs[5], bv64(1 << 20)),
        z3.UGE(st.regs[2] + st.regs[3], st.regs[2]),
        z3.UGE(st.regs[4] + st.regs[5], st.regs[4]),
    ])


register_spec(ProofSpec(
    name="mako_hkdf_sha256_block",
    stack_limit=336,
    setup=_setup_blk256,
    call_handler=_hkdf_call_handler,
))


def _setup_blk512(st: SymState) -> None:
    st.regions.extend([
        MemRegion("t_out", st.regs[0], bv64(64), writable=True),
        MemRegion("ipad_st", st.regs[1], bv64(64), writable=False),
        MemRegion("opad_st", st.regs[2], bv64(64), writable=False),
        MemRegion("prev", st.regs[3], st.regs[4], writable=False),
        MemRegion("info", st.regs[5], st.regs[6], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[4], bv64(64)),
        z3.ULE(st.regs[6], bv64(1 << 20)),
        z3.UGE(st.regs[3] + st.regs[4], st.regs[3]),
        z3.UGE(st.regs[5] + st.regs[6], st.regs[5]),
    ])


register_spec(ProofSpec(
    name="mako_hkdf_sha512_block",
    stack_limit=400,
    setup=_setup_blk512,
    call_handler=_hkdf_call_handler,
))


# --- 3. mako_hkdf_sha256_expand & mako_hkdf_sha512_expand -------------------

def _setup_expand(hlen: int):
    def _setup(st: SymState) -> None:
        st.regions.extend([
            MemRegion("okm", st.regs[0], st.regs[1], writable=True),
            MemRegion("prk", st.regs[2], bv64(hlen), writable=False),
            MemRegion("info", st.regs[3], st.regs[4], writable=False),
        ])
        st.path_conds.extend([
            z3.ULE(st.regs[1], bv64(1 << 20)),
            z3.ULE(st.regs[4], bv64(1 << 20)),
            z3.UGE(st.regs[0] + st.regs[1], st.regs[0]),
            z3.UGE(st.regs[3] + st.regs[4], st.regs[3]),
        ])
    return _setup


def _inv_exp256(e: SymState, st: SymState) -> z3.BoolRef:
    done = e.regs[1] - st.regs[20]
    return z3.And(
        _saved_frame(e, st, 112, (19, 20, 21, 22, 23, 24, 25, 26)),
        z3.ULE(e.regs[1], bv64(8160)),
        z3.ULE(st.regs[20], e.regs[1]),
        st.regs[19] == e.regs[0] + done,
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.Or(st.regs[25] == bv64(0), st.regs[25] == bv64(32)),
    )


register_spec(ProofSpec(
    name="mako_hkdf_sha256_expand",
    stack_limit=144,
    setup=_setup_expand(32),
    call_handler=_hkdf_call_handler,
    loops=(
        LoopInvariant(
            label=".Lhk256_exp_loop",
            invariant=_inv_exp256,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 24, 25, 26,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.If(
        z3.UGT(e.regs[1], bv64(8160)),
        r.regs[0] == bv64(MAKO_ERR_CRYPTO),
        r.regs[0] == bv64(MAKO_OK),
    ),
))


def _inv_exp512(e: SymState, st: SymState) -> z3.BoolRef:
    done = e.regs[1] - st.regs[20]
    return z3.And(
        _saved_frame(e, st, 272, (19, 20, 21, 22, 23, 24, 25, 26)),
        z3.ULE(e.regs[1], bv64(16320)),
        z3.ULE(st.regs[20], e.regs[1]),
        st.regs[19] == e.regs[0] + done,
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.Or(st.regs[25] == bv64(0), st.regs[25] == bv64(64)),
    )


register_spec(ProofSpec(
    name="mako_hkdf_sha512_expand",
    stack_limit=304,
    setup=_setup_expand(64),
    call_handler=_hkdf_call_handler,
    loops=(
        LoopInvariant(
            label=".Lhk512_exp_loop",
            invariant=_inv_exp512,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 24, 25, 26,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.If(
        z3.UGT(e.regs[1], bv64(16320)),
        r.regs[0] == bv64(MAKO_ERR_CRYPTO),
        r.regs[0] == bv64(MAKO_OK),
    ),
))


# --- 4. mako_hkdf_sha256 & mako_hkdf_sha512 one-shot ------------------------

def _setup_oneshot(st: SymState) -> None:
    st.regions.extend([
        MemRegion("okm", st.regs[0], st.regs[1], writable=True),
        MemRegion("salt", st.regs[2], st.regs[3], writable=False),
        MemRegion("ikm", st.regs[4], st.regs[5], writable=False),
        MemRegion("info", st.regs[6], st.regs[7], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(1 << 20)),
        z3.ULE(st.regs[3], bv64(1 << 20)),
        z3.ULE(st.regs[5], bv64(1 << 20)),
        z3.ULE(st.regs[7], bv64(1 << 20)),
        z3.UGE(st.regs[0] + st.regs[1], st.regs[0]),
        z3.UGE(st.regs[2] + st.regs[3], st.regs[2]),
        z3.UGE(st.regs[4] + st.regs[5], st.regs[4]),
        z3.UGE(st.regs[6] + st.regs[7], st.regs[6]),
    ])


register_spec(ProofSpec(
    name="mako_hkdf_sha256",
    stack_limit=128,
    setup=_setup_oneshot,
    call_handler=_hkdf_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
))

register_spec(ProofSpec(
    name="mako_hkdf_sha512",
    stack_limit=160,
    setup=_setup_oneshot,
    call_handler=_hkdf_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
))


# --- 5. mako_rlpx_concat_kdf_sha256 -----------------------------------------

def _setup_ckdf(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], st.regs[1], writable=True),
        MemRegion("z", st.regs[2], st.regs[3], writable=False),
        MemRegion("s1", st.regs[4], st.regs[5], writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(1 << 20)),
        z3.ULE(st.regs[3], bv64(1 << 20)),
        z3.ULE(st.regs[5], bv64(1 << 20)),
        z3.UGE(st.regs[0] + st.regs[1], st.regs[0]),
        z3.UGE(st.regs[2] + st.regs[3], st.regs[2]),
        z3.UGE(st.regs[4] + st.regs[5], st.regs[4]),
    ])


def _inv_ckdf(e: SymState, st: SymState) -> z3.BoolRef:
    done = e.regs[1] - st.regs[20]
    return z3.And(
        _saved_frame(e, st, 240, (19, 20, 21, 22, 23, 24, 25, 26)),
        z3.ULE(e.regs[1], bv64(8160)),
        z3.ULE(st.regs[20], e.regs[1]),
        st.regs[19] == e.regs[0] + done,
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        st.regs[24] == e.regs[5],
    )


register_spec(ProofSpec(
    name="mako_rlpx_concat_kdf_sha256",
    stack_limit=272,
    setup=_setup_ckdf,
    call_handler=_hkdf_call_handler,
    loops=(
        LoopInvariant(
            label=".Lckdf_loop",
            invariant=_inv_ckdf,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 25, 26,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.If(
        z3.UGT(e.regs[1], bv64(8160)),
        r.regs[0] == bv64(MAKO_ERR_CRYPTO),
        r.regs[0] == bv64(MAKO_OK),
    ),
))


# --- 6. mako_secp_point_on_curve & mako_secp_ecdh ---------------------------

def _setup_on_curve(st: SymState) -> None:
    st.regions.extend([
        MemRegion("x", st.regs[0], bv64(32), writable=False),
        MemRegion("y", st.regs[1], bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_secp_point_on_curve",
    stack_limit=176,
    setup=_setup_on_curve,
    call_handler=_hkdf_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_ecdh(st: SymState) -> None:
    st.regions.extend([
        MemRegion("shared_x", st.regs[0], bv64(32), writable=True),
        MemRegion("priv32", st.regs[1], bv64(32), writable=False),
        MemRegion("peer_pub64", st.regs[2], bv64(64), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_secp_ecdh",
    stack_limit=368,
    setup=_setup_ecdh,
    call_handler=_hkdf_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_CRYPTO)),
))
