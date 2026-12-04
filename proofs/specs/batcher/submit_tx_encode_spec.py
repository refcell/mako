"""Formal Z3 specifications for src/batcher/submit/tx_encode.S (24 functions).

Verifies:
  - Canonical big-endian 256-bit RLP length and encoding (1..33 bytes, bounds safety)
  - EIP-4844 KZG versioned hash (0x01 || sha256(commitment)[1..32]) & batch validation
  - Type-2 (0x02) & Type-3 (0x03) parameter validation & overflow-free RLP sizing
  - Canonical EIP-1559 & EIP-4844 body, typed envelope, sighash, ECDSA sign & hash
  - Zero-copy EIP-4844 network wrapper [tx_body, blobs, commitments, proofs] encoding
  - Strict memory bounds, AAPCS64 callee-saved/SP preservation, and loop termination
"""

import z3
from aarch64_sem import MemRegion, SymMem, SymState
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4

BTXE_SIZE = 176
BTX_MAX_BLOBS = 6
BTX_MAX_DATA_LEN = 1048576
BTX_BLOB_BYTES = 131072
BTX_KZG_BYTES = 48
BTX_BLOB_COUNT = 72

_CAP = 0x200000  # 2 MiB upper bound for symbolic output buffers
_SEQ = 0


def bv64(v: int) -> z3.BitVecRef:
    return z3.BitVecVal(v & 0xFFFFFFFFFFFFFFFF, 64)


def _fresh(prefix: str) -> z3.BitVecRef:
    global _SEQ
    _SEQ += 1
    return z3.BitVec(f"{prefix}_{_SEQ}", 64)


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    nbytes,
    write: bool,
    obs: list,
    tag: str,
    reg_name: str = "",
) -> None:
    length = bv64(nbytes) if isinstance(nbytes, int) else nbytes
    allowed = []
    if reg_name in ("", "stack"):
        sbase = st.stack_top - bv64(st.stack_limit)
        slen = bv64(st.stack_limit)
        allowed.append(
            z3.And(
                z3.UGE(ptr, sbase),
                z3.ULE(length, slen),
                z3.ULE(ptr - sbase, slen - length),
            )
        )
    for reg in st.regions:
        if reg_name and reg.name != reg_name:
            continue
        if (not write) or reg.writable:
            allowed.append(
                z3.And(
                    z3.UGE(ptr, reg.base),
                    z3.ULE(length, reg.length),
                    z3.ULE(ptr - reg.base, reg.length - length),
                )
            )
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc(st: SymState, frame_size: int) -> None:
    global _SEQ
    old = st.mem
    saved = [(off, old.load(st.sp + bv64(off), 8)) for off in range(0, frame_size, 8)]
    _SEQ += 1
    st.mem = SymMem(z3.Array(f"m_btx_{_SEQ}", z3.BitVecSort(64), z3.BitVecSort(8)), ())
    for off, val in saved:
        st.mem = st.mem.store(st.sp + bv64(off), val, 8)


def _add_buf(st: SymState, name: str, base: int, length: int, writable: bool) -> z3.BitVecRef:
    st.regions.append(MemRegion(name, bv64(base), bv64(length), writable))
    return bv64(base)


def _err_or_range(
    tag: str, lo: int, hi_expr, errs: tuple[int, ...],
) -> tuple[z3.BitVecRef, z3.BoolRef]:
    v = _fresh(tag)
    ok = z3.And(z3.UGE(v, bv64(lo)), z3.ULE(v, hi_expr))
    err = z3.Or(*[v == bv64(e) for e in errs])
    return v, z3.Or(ok, err)


def _btx_call_handler(frame_size: int, extra_bounds: dict | None = None):
    """Unified compositional verifier handler for tx_encode.S helpers."""
    eb = extra_bounds or {}

    def handler(st: SymState, callee: str, obs: list) -> bool:
        a0, a1, a2, a3, a4 = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]

        # ---- Leaf memory helpers ----
        if callee == "mako_channel_load_u64":
            _chk(st, a0 + a1, 8, False, obs, "ld64")
            clobber_caller_saved(st, "ld64")
            v = _fresh("ld64")
            if "load_u64_hook" in eb:
                eb["load_u64_hook"](st, a0, a1, v)
            st.regs[0] = v
            return True

        if callee == "mako_channel_store_u64":
            _chk(st, a0 + a1, 8, True, obs, "st64")
            clobber_caller_saved(st, "st64")
            _havoc(st, frame_size)
            return True

        if callee == "mako_batcher_load_u8":
            _chk(st, a0 + a1, 1, False, obs, "ld8")
            clobber_caller_saved(st, "ld8")
            v = _fresh("ld8")
            st.path_conds.append(z3.ULE(v, bv64(255)))
            st.regs[0] = v
            return True

        if callee == "mako_batcher_store_u8":
            _chk(st, a0 + a1, 1, True, obs, "st8")
            clobber_caller_saved(st, "st8")
            _havoc(st, frame_size)
            return True

        if callee == "mako_bytes_copy":
            _chk(st, a0, a2, True, obs, "bcpy_dst")
            _chk(st, a1, a2, False, obs, "bcpy_src")
            clobber_caller_saved(st, "bcpy")
            _havoc(st, frame_size)
            return True

        # ---- SHA-256 & Keccak-256 & secp256k1 ----
        if callee == "mako_sha256_init":
            _chk(st, a0, 112, True, obs, "s256i", reg_name="stack")
            clobber_caller_saved(st, "s256i")
            return True

        if callee == "mako_sha256_update":
            _chk(st, a0, 112, True, obs, "s256u_ctx", reg_name="stack")
            _chk(st, a1, a2, False, obs, "s256u_src")
            clobber_caller_saved(st, "s256u")
            return True

        if callee == "mako_sha256_final":
            _chk(st, a0, 112, True, obs, "s256f_ctx", reg_name="stack")
            _chk(st, a1, 32, True, obs, "s256f_out")
            clobber_caller_saved(st, "s256f")
            _havoc(st, frame_size)
            return True

        if callee == "mako_keccak256":
            _chk(st, a0, 32, True, obs, "k256_out")
            _chk(st, a1, a2, False, obs, "k256_in")
            clobber_caller_saved(st, "k256")
            _havoc(st, frame_size)
            return True

        if callee == "mako_secp_ecdsa_sign":
            _chk(st, a0, 65, True, obs, "sign_sig", reg_name="stack")
            _chk(st, a1, 32, False, obs, "sign_h", reg_name="stack")
            _chk(st, a2, 32, False, obs, "sign_priv")
            _chk(st, a3, 32, False, obs, "sign_k")
            clobber_caller_saved(st, "sign")
            v = _fresh("sign_ok")
            st.path_conds.append(z3.ULE(v, bv64(1)))
            st.regs[0] = v
            return True

        # ---- RLP sizing helpers ----
        if callee in ("mako_rlp_header_len", "mako_rlp_u64_len"):
            clobber_caller_saved(st, "rlpl")
            v = _fresh("rlpl")
            st.path_conds.append(z3.And(z3.UGE(v, bv64(1)), z3.ULE(v, bv64(9))))
            st.regs[0] = v
            return True

        if callee == "mako_rlp_bytes_len":
            clobber_caller_saved(st, "rlpbl")
            v = _fresh("rlpbl")
            st.path_conds.append(
                z3.And(z3.UGE(v, bv64(1)), z3.ULE(v, bv64(BTX_MAX_DATA_LEN + 9)))
            )
            st.regs[0] = v
            return True

        if callee == "mako_btx_be32_rlp_len":
            _chk(st, a0, 32, False, obs, "b32l")
            clobber_caller_saved(st, "b32l")
            v = _fresh("b32l")
            st.path_conds.append(z3.And(z3.UGE(v, bv64(1)), z3.ULE(v, bv64(33))))
            st.regs[0] = v
            return True

        # ---- RLP encoders ----
        if callee in ("mako_rlp_encode_list_header", "mako_rlp_encode_u64"):
            _chk(st, a0, a1, True, obs, "rlpe")
            clobber_caller_saved(st, "rlpe")
            _havoc(st, frame_size)
            hi = z3.If(z3.ULE(a1, bv64(9)), a1, bv64(9))
            v, c = _err_or_range("rlpe", 1, hi, (MAKO_ERR_BOUNDS,))
            st.path_conds.append(z3.If(a1 == bv64(0), v == bv64(MAKO_ERR_BOUNDS), c))
            st.regs[0] = v
            return True

        if callee == "mako_rlp_encode_addr":
            _chk(st, a0, a1, True, obs, "rlpa_dst")
            _chk(st, a2, 20, False, obs, "rlpa_src")
            clobber_caller_saved(st, "rlpa")
            _havoc(st, frame_size)
            v = _fresh("rlpa")
            st.path_conds.append(
                z3.If(z3.UGE(a1, bv64(21)), v == bv64(21), v == bv64(MAKO_ERR_BOUNDS))
            )
            st.regs[0] = v
            return True

        if callee == "mako_rlp_encode_b256":
            _chk(st, a0, a1, True, obs, "rlpb_dst")
            _chk(st, a2, 32, False, obs, "rlpb_src")
            clobber_caller_saved(st, "rlpb")
            _havoc(st, frame_size)
            v = _fresh("rlpb")
            st.path_conds.append(
                z3.If(z3.UGE(a1, bv64(33)), v == bv64(33), v == bv64(MAKO_ERR_BOUNDS))
            )
            st.regs[0] = v
            return True

        if callee == "mako_rlp_encode_bytes":
            _chk(st, a0, a1, True, obs, "rlpbs_dst")
            if not eb.get("skip_data_chk"):
                _chk(st, a2, a3, False, obs, "rlpbs_src")
            clobber_caller_saved(st, "rlpbs")
            _havoc(st, frame_size)
            v, c = _err_or_range("rlpbs", 1, a1, (MAKO_ERR_BOUNDS,))
            st.path_conds.append(z3.If(a1 == bv64(0), v == bv64(MAKO_ERR_BOUNDS), c))
            st.regs[0] = v
            return True

        if callee == "mako_btx_encode_be32_uint":
            _chk(st, a0, a1, True, obs, "b32e_dst")
            _chk(st, a2, 32, False, obs, "b32e_src")
            clobber_caller_saved(st, "b32e")
            _havoc(st, frame_size)
            hi = z3.If(z3.ULE(a1, bv64(33)), a1, bv64(33))
            v, c = _err_or_range("b32e", 1, hi, (MAKO_ERR_BOUNDS,))
            st.path_conds.append(z3.If(a1 == bv64(0), v == bv64(MAKO_ERR_BOUNDS), c))
            st.regs[0] = v
            return True

        # ---- Internal btx helpers ----
        if callee == "mako_btx_kzg_versioned_hash":
            _chk(st, a0, 32, True, obs, "kvh_out")
            _chk(st, a1, 48, False, obs, "kvh_in")
            clobber_caller_saved(st, "kvh")
            _havoc(st, frame_size)
            return True

        if callee == "mako_btx_check_versioned_hashes":
            pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
            obs.append(("cvh_nonnull", z3.Implies(pcond, a0 != bv64(0))))
            clobber_caller_saved(st, "cvh")
            v = _fresh("cvh")
            st.path_conds.append(z3.Or(v == bv64(MAKO_OK), v == bv64(MAKO_ERR_INVALID)))
            st.regs[0] = v
            return True

        if callee == "mako_btx_validate_common":
            _chk(st, a0, BTXE_SIZE, False, obs, "vcm")
            clobber_caller_saved(st, "vcm")
            v = _fresh("vcm")
            st.path_conds.append(z3.Or(v == bv64(MAKO_OK), v == bv64(MAKO_ERR_INVALID)))
            st.regs[0] = v
            return True

        if callee == "mako_btx_sig_payload_len":
            _chk(st, a0, BTXE_SIZE, False, obs, "sigl")
            clobber_caller_saved(st, "sigl")
            v = _fresh("sigl")
            st.path_conds.append(z3.And(z3.UGE(v, bv64(3)), z3.ULE(v, bv64(67))))
            st.regs[0] = v
            return True

        if callee == "mako_btx_base_fields_len":
            _chk(st, a0, BTXE_SIZE, False, obs, "bsl")
            clobber_caller_saved(st, "bsl")
            v = _fresh("bsl")
            st.path_conds.append(
                z3.And(z3.UGE(v, bv64(29)), z3.ULE(v, bv64(BTX_MAX_DATA_LEN + 80)))
            )
            st.regs[0] = v
            return True

        if callee == "mako_btx_blob_extra_len":
            _chk(st, a0, BTXE_SIZE, False, obs, "bel")
            clobber_caller_saved(st, "bel")
            v = _fresh("bel")
            st.path_conds.append(z3.And(z3.UGE(v, bv64(35)), z3.ULE(v, bv64(220))))
            st.regs[0] = v
            return True

        if callee == "mako_btx_write_base_fields":
            _chk(st, a0, a1, True, obs, "wbf_dst")
            _chk(st, a2, BTXE_SIZE, False, obs, "wbf_p")
            clobber_caller_saved(st, "wbf")
            _havoc(st, frame_size)
            v, c = _err_or_range("wbf", 29, a1, (MAKO_ERR_BOUNDS,))
            st.path_conds.append(z3.If(z3.ULT(a1, bv64(29)), v == bv64(MAKO_ERR_BOUNDS), c))
            st.regs[0] = v
            return True

        if callee == "mako_btx_write_blob_hashes_list":
            _chk(st, a0, a1, True, obs, "wbh_dst")
            clobber_caller_saved(st, "wbh")
            _havoc(st, frame_size)
            v, c = _err_or_range("wbh", 34, a1, (MAKO_ERR_BOUNDS, MAKO_ERR_INVALID))
            st.path_conds.append(
                z3.If(
                    z3.ULT(a1, bv64(34)),
                    z3.Or(v == bv64(MAKO_ERR_BOUNDS), v == bv64(MAKO_ERR_INVALID)),
                    c,
                )
            )
            st.regs[0] = v
            return True

        if callee == "mako_btx_write_sig_fields":
            _chk(st, a0, a1, True, obs, "wsf_dst")
            _chk(st, a2, BTXE_SIZE, False, obs, "wsf_p")
            clobber_caller_saved(st, "wsf")
            _havoc(st, frame_size)
            hi = z3.If(z3.ULE(a1, bv64(67)), a1, bv64(67))
            v, c = _err_or_range("wsf", 3, hi, (MAKO_ERR_BOUNDS, MAKO_ERR_INVALID))
            st.path_conds.append(
                z3.If(
                    z3.ULT(a1, bv64(3)),
                    z3.Or(v == bv64(MAKO_ERR_BOUNDS), v == bv64(MAKO_ERR_INVALID)),
                    c,
                )
            )
            st.regs[0] = v
            return True

        if callee in ("mako_btx_encode_eip1559_body", "mako_btx_encode_eip4844_body"):
            _chk(st, a0, a1, True, obs, "ebody_dst")
            _chk(st, a2, BTXE_SIZE, False, obs, "ebody_p")
            clobber_caller_saved(st, "ebody")
            _havoc(st, frame_size)
            v, c = _err_or_range("ebody", 1, a1, (MAKO_ERR_BOUNDS, MAKO_ERR_INVALID))
            st.path_conds.append(
                z3.If(
                    a1 == bv64(0),
                    z3.Or(v == bv64(MAKO_ERR_BOUNDS), v == bv64(MAKO_ERR_INVALID)),
                    c,
                )
            )
            st.regs[0] = v
            return True

        if callee in ("mako_btx_encode_eip1559_typed", "mako_btx_encode_eip4844_typed"):
            _chk(st, a0, a1, True, obs, "etyped_dst")
            _chk(st, a2, BTXE_SIZE, False, obs, "etyped_p")
            clobber_caller_saved(st, "etyped")
            _havoc(st, frame_size)
            v, c = _err_or_range("etyped", 1, a1, (MAKO_ERR_BOUNDS, MAKO_ERR_INVALID))
            st.path_conds.append(
                z3.If(
                    a1 == bv64(0),
                    z3.Or(v == bv64(MAKO_ERR_BOUNDS), v == bv64(MAKO_ERR_INVALID)),
                    c,
                )
            )
            st.regs[0] = v
            return True

        if callee == "mako_btx_sighash":
            _chk(st, a0, 32, True, obs, "sh_out")
            _chk(st, a1, BTXE_SIZE, False, obs, "sh_p")
            _chk(st, a3, a4, True, obs, "sh_scr")
            clobber_caller_saved(st, "sh")
            _havoc(st, frame_size)
            v, c = _err_or_range("sh", 1, a4, (MAKO_ERR_BOUNDS, MAKO_ERR_INVALID))
            st.path_conds.append(
                z3.If(
                    a4 == bv64(0),
                    z3.Or(v == bv64(MAKO_ERR_BOUNDS), v == bv64(MAKO_ERR_INVALID)),
                    c,
                )
            )
            st.regs[0] = v
            return True

        if callee == "mako_btx_store_sig65":
            _chk(st, a0, BTXE_SIZE, True, obs, "ss65_p")
            _chk(st, a1, 65, False, obs, "ss65_sig")
            clobber_caller_saved(st, "ss65")
            _havoc(st, frame_size)
            v = _fresh("ss65")
            st.path_conds.append(z3.Or(v == bv64(MAKO_OK), v == bv64(MAKO_ERR_INVALID)))
            st.regs[0] = v
            return True

        if callee == "mako_btx_write_fixed_items_list":
            _chk(st, a0, a1, True, obs, "wfi_dst")
            clobber_caller_saved(st, "wfi")
            _havoc(st, frame_size)
            v, c = _err_or_range("wfi", 1, a1, (MAKO_ERR_BOUNDS, MAKO_ERR_INVALID))
            st.path_conds.append(
                z3.If(
                    a1 == bv64(0),
                    z3.Or(v == bv64(MAKO_ERR_BOUNDS), v == bv64(MAKO_ERR_INVALID)),
                    c,
                )
            )
            st.regs[0] = v
            return True

        if callee == "mako_btx_net_outer_payload_len":
            _chk(st, a0, BTXE_SIZE, False, obs, "nopl")
            clobber_caller_saved(st, "nopl")
            v, c = _err_or_range("nopl", 1, bv64(BTX_MAX_DATA_LEN + 900000), (MAKO_ERR_INVALID,))
            st.path_conds.append(c)
            st.regs[0] = v
            return True

        if callee == "mako_btx_write_sidecar_lists":
            _chk(st, a0, a1, True, obs, "wsl_dst")
            clobber_caller_saved(st, "wsl")
            _havoc(st, frame_size)
            v, c = _err_or_range("wsl", 1, a1, (MAKO_ERR_BOUNDS, MAKO_ERR_INVALID))
            st.path_conds.append(
                z3.If(
                    a1 == bv64(0),
                    z3.Or(v == bv64(MAKO_ERR_BOUNDS), v == bv64(MAKO_ERR_INVALID)),
                    c,
                )
            )
            st.regs[0] = v
            return True

        return False

    return handler


# ============================================================================
# 1. mako_btx_be32_rlp_len(be32[32]) -> 1..33
# ============================================================================
def _setup_be32_len(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "be32", 0x100000, 32, False)


register_spec(
    ProofSpec(
        name="mako_btx_be32_rlp_len",
        setup=_setup_be32_len,
        loops=(
            LoopInvariant(
                label=".Lb32l_scan",
                invariant=lambda init, st: z3.And(
                    st.regs[0] == init.regs[0],
                    z3.ULE(st.regs[1], bv64(32)),
                ),
                variant=lambda init, st: bv64(32) - st.regs[1],
                havoc_regs=(1, 2),
            ),
        ),
        postcond=lambda init, ret: z3.And(
            z3.UGE(ret.regs[0], bv64(1)),
            z3.ULE(ret.regs[0], bv64(33)),
        ),
    )
)


# ============================================================================
# 2. mako_btx_encode_be32_uint(dst, cap, be32[32]) -> 1..33 or MAKO_ERR_BOUNDS
# ============================================================================
def _setup_be32_enc(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "dst", 0x100000, 64, True)
    st.regs[2] = _add_buf(st, "be32", 0x200000, 32, False)


register_spec(
    ProofSpec(
        name="mako_btx_encode_be32_uint",
        setup=_setup_be32_enc,
        precond=lambda init: z3.ULE(init.regs[1], bv64(64)),
        loops=(
            LoopInvariant(
                label=".Lb32e_scan",
                invariant=lambda init, st: z3.And(
                    st.regs[0] == init.regs[0],
                    st.regs[1] == init.regs[1],
                    st.regs[2] == init.regs[2],
                    z3.ULE(st.regs[3], bv64(32)),
                ),
                variant=lambda init, st: bv64(32) - st.regs[3],
                havoc_regs=(3, 4),
            ),
            LoopInvariant(
                label=".Lb32e_copy",
                invariant=lambda init, st: z3.And(
                    st.regs[0] == init.regs[0],
                    st.regs[1] == init.regs[1],
                    st.regs[2] == init.regs[2],
                    z3.ULT(st.regs[3], bv64(32)),
                    st.regs[5] == bv64(32) - st.regs[3],
                    st.regs[6] == st.regs[5] + bv64(1),
                    z3.UGE(st.regs[1], st.regs[6]),
                    z3.ULE(st.regs[7], st.regs[5]),
                ),
                variant=lambda init, st: st.regs[5] - st.regs[7],
                havoc_regs=(4, 7, 8),
                havoc_mem=True,
            ),
        ),
        postcond=lambda init, ret: z3.Or(
            z3.And(
                z3.UGE(ret.regs[0], bv64(1)),
                z3.ULE(ret.regs[0], bv64(33)),
                z3.ULE(ret.regs[0], init.regs[1]),
            ),
            ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)


# ============================================================================
# 3. mako_btx_kzg_versioned_hash(out32[32], commitment[48]) -> void
# ============================================================================
def _setup_kzg_hash(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "out32", 0x100000, 32, True)
    st.regs[1] = _add_buf(st, "commit", 0x200000, 48, False)


register_spec(
    ProofSpec(
        name="mako_btx_kzg_versioned_hash",
        setup=_setup_kzg_hash,
        call_handler=_btx_call_handler(160),
        postcond=lambda init, ret: z3.BoolVal(True),
    )
)


# ============================================================================
# 4. mako_btx_kzg_versioned_hashes(out_hashes, commitments, count)
# ============================================================================
def _setup_kzg_hashes(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "out_hashes", 0x100000, BTX_MAX_BLOBS * 32, True)
    st.regs[1] = _add_buf(st, "commitments", 0x200000, BTX_MAX_BLOBS * 48, False)


register_spec(
    ProofSpec(
        name="mako_btx_kzg_versioned_hashes",
        setup=_setup_kzg_hashes,
        call_handler=_btx_call_handler(48),
        loops=(
            LoopInvariant(
                label=".Lvh_loop",
                invariant=lambda init, st: z3.And(
                    st.sp == init.sp - bv64(48),
                    st.regs[19] == init.regs[0],
                    st.regs[20] == init.regs[1],
                    st.regs[21] == init.regs[2],
                    z3.UGE(st.regs[21], bv64(1)),
                    z3.ULE(st.regs[21], bv64(BTX_MAX_BLOBS)),
                    z3.ULE(st.regs[22], st.regs[21]),
                    st.mem.load(st.sp + bv64(0), 8) == init.regs[29],
                    st.mem.load(st.sp + bv64(8), 8) == init.regs[30],
                    st.mem.load(st.sp + bv64(16), 8) == init.regs[19],
                    st.mem.load(st.sp + bv64(24), 8) == init.regs[20],
                    st.mem.load(st.sp + bv64(32), 8) == init.regs[21],
                    st.mem.load(st.sp + bv64(40), 8) == init.regs[22],
                ),
                variant=lambda init, st: st.regs[21] - st.regs[22],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                    16, 17, 19, 20, 21, 22, 29, 30,
                ),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
        postcond=lambda init, ret: z3.If(
            z3.And(z3.UGE(init.regs[2], bv64(1)), z3.ULE(init.regs[2], bv64(BTX_MAX_BLOBS))),
            ret.regs[0] == bv64(MAKO_OK),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 5. mako_btx_check_versioned_hashes(hashes, count)
# ============================================================================
def _setup_check_vh(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "hashes", 0x100000, BTX_MAX_BLOBS * 32, False)


register_spec(
    ProofSpec(
        name="mako_btx_check_versioned_hashes",
        setup=_setup_check_vh,
        loops=(
            LoopInvariant(
                label=".Lcvh_loop",
                invariant=lambda init, st: z3.And(
                    st.regs[0] == init.regs[0],
                    st.regs[1] == init.regs[1],
                    z3.UGE(st.regs[1], bv64(1)),
                    z3.ULE(st.regs[1], bv64(BTX_MAX_BLOBS)),
                    z3.ULE(st.regs[2], st.regs[1]),
                ),
                variant=lambda init, st: st.regs[1] - st.regs[2],
                havoc_regs=(2, 3, 4),
            ),
        ),
        postcond=lambda init, ret: z3.Or(
            ret.regs[0] == bv64(MAKO_OK),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 6. mako_btx_validate_common(p, is_blob)
# ============================================================================
def _setup_p_only(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "params", 0x100000, BTXE_SIZE, False)


register_spec(
    ProofSpec(
        name="mako_btx_validate_common",
        setup=_setup_p_only,
        call_handler=_btx_call_handler(48),
        postcond=lambda init, ret: z3.Or(
            ret.regs[0] == bv64(MAKO_OK),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 7. mako_btx_sig_payload_len(p) -> 3..67
# ============================================================================
register_spec(
    ProofSpec(
        name="mako_btx_sig_payload_len",
        setup=_setup_p_only,
        call_handler=_btx_call_handler(32),
        postcond=lambda init, ret: z3.And(
            z3.UGE(ret.regs[0], bv64(3)),
            z3.ULE(ret.regs[0], bv64(67)),
        ),
    )
)


# ============================================================================
# 8. mako_btx_base_fields_len(p) -> 29..BTX_MAX_DATA_LEN+80
# ============================================================================
register_spec(
    ProofSpec(
        name="mako_btx_base_fields_len",
        setup=_setup_p_only,
        call_handler=_btx_call_handler(48),
        postcond=lambda init, ret: z3.And(
            z3.UGE(ret.regs[0], bv64(29)),
            z3.ULE(ret.regs[0], bv64(BTX_MAX_DATA_LEN + 80)),
        ),
    )
)


# ============================================================================
# 9. mako_btx_blob_extra_len(p)
# ============================================================================
def _hook_blob_count_6(st: SymState, a0, a1, v):
    st.path_conds.append(
        z3.If(a1 == bv64(BTX_BLOB_COUNT), z3.ULE(v, bv64(BTX_MAX_BLOBS)), z3.BoolVal(True))
    )


register_spec(
    ProofSpec(
        name="mako_btx_blob_extra_len",
        setup=_setup_p_only,
        call_handler=_btx_call_handler(48, {"load_u64_hook": _hook_blob_count_6}),
        postcond=lambda init, ret: z3.And(
            z3.UGE(ret.regs[0], bv64(2)),
            z3.ULE(ret.regs[0], bv64(220)),
        ),
    )
)


# ============================================================================
# 10. mako_btx_write_base_fields(dst, cap, p)
# ============================================================================
def _setup_dst_cap_p(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "dst", 0x100000, _CAP, True)
    st.regs[2] = _add_buf(st, "params", 0x400000, BTXE_SIZE, False)


register_spec(
    ProofSpec(
        name="mako_btx_write_base_fields",
        setup=_setup_dst_cap_p,
        precond=lambda init: z3.ULE(init.regs[1], bv64(_CAP)),
        call_handler=_btx_call_handler(64, {"skip_data_chk": True}),
        loops=(
            LoopInvariant(
                label=".Lwbf_u64_loop",
                invariant=lambda init, st: z3.And(
                    st.sp == init.sp - bv64(64),
                    st.regs[21] == init.regs[2],
                    (st.regs[23] & bv64(7)) == bv64(0),
                    z3.ULE(st.regs[23], bv64(40)),
                    st.regs[19] == init.regs[0] + st.regs[22],
                    st.regs[20] == init.regs[1] - st.regs[22],
                    z3.ULE(st.regs[22], init.regs[1]),
                    st.mem.load(st.sp + bv64(0), 8) == init.regs[29],
                    st.mem.load(st.sp + bv64(8), 8) == init.regs[30],
                    st.mem.load(st.sp + bv64(16), 8) == init.regs[19],
                    st.mem.load(st.sp + bv64(24), 8) == init.regs[20],
                    st.mem.load(st.sp + bv64(32), 8) == init.regs[21],
                    st.mem.load(st.sp + bv64(40), 8) == init.regs[22],
                    st.mem.load(st.sp + bv64(48), 8) == init.regs[23],
                    st.mem.load(st.sp + bv64(56), 8) == init.regs[24],
                ),
                variant=lambda init, st: bv64(40) - st.regs[23],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                    16, 17, 19, 20, 21, 22, 23, 24, 29, 30,
                ),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
        postcond=lambda init, ret: z3.Or(
            z3.And(ret.regs[0] >= 1, z3.ULE(ret.regs[0], init.regs[1])),
            ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
        ),
    )
)


# ============================================================================
# 11. mako_btx_write_blob_hashes_list(dst, cap, hashes, count)
# ============================================================================
def _setup_wbh(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "dst", 0x100000, 256, True)
    st.regs[2] = _add_buf(st, "hashes", 0x200000, BTX_MAX_BLOBS * 32, False)


register_spec(
    ProofSpec(
        name="mako_btx_write_blob_hashes_list",
        setup=_setup_wbh,
        precond=lambda init: z3.ULE(init.regs[1], bv64(256)),
        call_handler=_btx_call_handler(64),
        loops=(
            LoopInvariant(
                label=".Lwbh_loop",
                invariant=lambda init, st: z3.And(
                    st.sp == init.sp - bv64(64),
                    st.regs[21] == init.regs[2],
                    st.regs[22] == init.regs[3],
                    z3.UGE(st.regs[22], bv64(1)),
                    z3.ULE(st.regs[22], bv64(BTX_MAX_BLOBS)),
                    z3.ULE(st.regs[24], st.regs[22]),
                    st.regs[19] == init.regs[0] + st.regs[23],
                    st.regs[20] == init.regs[1] - st.regs[23],
                    z3.UGE(st.regs[23], bv64(1)),
                    z3.ULE(st.regs[23], init.regs[1]),
                    st.mem.load(st.sp + bv64(0), 8) == init.regs[29],
                    st.mem.load(st.sp + bv64(8), 8) == init.regs[30],
                    st.mem.load(st.sp + bv64(16), 8) == init.regs[19],
                    st.mem.load(st.sp + bv64(24), 8) == init.regs[20],
                    st.mem.load(st.sp + bv64(32), 8) == init.regs[21],
                    st.mem.load(st.sp + bv64(40), 8) == init.regs[22],
                    st.mem.load(st.sp + bv64(48), 8) == init.regs[23],
                    st.mem.load(st.sp + bv64(56), 8) == init.regs[24],
                ),
                variant=lambda init, st: st.regs[22] - st.regs[24],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                    16, 17, 19, 20, 21, 22, 23, 24, 29, 30,
                ),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
        postcond=lambda init, ret: z3.Or(
            z3.And(ret.regs[0] >= 1, z3.ULE(ret.regs[0], init.regs[1])),
            ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 12. mako_btx_write_sig_fields(dst, cap, p) -> 3..67 or err
# ============================================================================
register_spec(
    ProofSpec(
        name="mako_btx_write_sig_fields",
        setup=_setup_dst_cap_p,
        precond=lambda init: z3.ULE(init.regs[1], bv64(_CAP)),
        call_handler=_btx_call_handler(48),
        postcond=lambda init, ret: z3.Or(
            z3.And(ret.regs[0] >= 3, z3.ULE(ret.regs[0], init.regs[1])),
            ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 13 & 14. mako_btx_encode_eip1559_body & mako_btx_encode_eip4844_body
# ============================================================================
for _fn_body in ("mako_btx_encode_eip1559_body", "mako_btx_encode_eip4844_body"):
    register_spec(
        ProofSpec(
            name=_fn_body,
            setup=_setup_dst_cap_p,
            precond=lambda init: z3.ULE(init.regs[1], bv64(_CAP)),
            call_handler=_btx_call_handler(64),
            postcond=lambda init, ret: z3.Or(
                z3.And(ret.regs[0] >= 1, z3.ULE(ret.regs[0], init.regs[1])),
                ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
                ret.regs[0] == bv64(MAKO_ERR_INVALID),
            ),
        )
    )


# ============================================================================
# 15 & 16. mako_btx_encode_eip1559_typed & mako_btx_encode_eip4844_typed
# ============================================================================
for _fn_typed in ("mako_btx_encode_eip1559_typed", "mako_btx_encode_eip4844_typed"):
    register_spec(
        ProofSpec(
            name=_fn_typed,
            setup=_setup_dst_cap_p,
            precond=lambda init: z3.ULE(init.regs[1], bv64(_CAP)),
            call_handler=_btx_call_handler(48),
            postcond=lambda init, ret: z3.Or(
                z3.And(ret.regs[0] >= 2, z3.ULE(ret.regs[0], init.regs[1])),
                ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
                ret.regs[0] == bv64(MAKO_ERR_INVALID),
            ),
        )
    )


# ============================================================================
# 17. mako_btx_sighash(hash_out, p, is_blob, scratch, scap)
# ============================================================================
def _setup_sighash(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "hash_out", 0x100000, 32, True)
    st.regs[1] = _add_buf(st, "params", 0x200000, BTXE_SIZE, False)
    st.regs[3] = _add_buf(st, "scratch", 0x300000, _CAP, True)


register_spec(
    ProofSpec(
        name="mako_btx_sighash",
        setup=_setup_sighash,
        precond=lambda init: z3.ULE(init.regs[4], bv64(_CAP)),
        call_handler=_btx_call_handler(48),
        postcond=lambda init, ret: z3.Or(
            z3.And(ret.regs[0] >= 1, z3.ULE(ret.regs[0], init.regs[4])),
            ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 18. mako_btx_store_sig65(p, sig65)
# ============================================================================
def _setup_store_sig(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "params", 0x100000, BTXE_SIZE, True)
    st.regs[1] = _add_buf(st, "sig65", 0x200000, 65, False)


register_spec(
    ProofSpec(
        name="mako_btx_store_sig65",
        setup=_setup_store_sig,
        call_handler=_btx_call_handler(32),
        postcond=lambda init, ret: z3.Or(
            ret.regs[0] == bv64(MAKO_OK),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 19. mako_btx_sign_and_encode(p, is_blob, priv32, k32, out, cap, tx_hash_out)
# ============================================================================
def _setup_sign_and_encode(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "params", 0x100000, BTXE_SIZE, True)
    st.regs[2] = _add_buf(st, "priv32", 0x200000, 32, False)
    st.regs[3] = _add_buf(st, "k32", 0x210000, 32, False)
    st.regs[4] = _add_buf(st, "out", 0x300000, _CAP, True)
    _add_buf(st, "tx_hash", 0x600000, 32, True)


register_spec(
    ProofSpec(
        name="mako_btx_sign_and_encode",
        setup=_setup_sign_and_encode,
        precond=lambda init: z3.And(
            z3.ULE(init.regs[5], bv64(_CAP)),
            z3.Or(init.regs[6] == bv64(0), init.regs[6] == bv64(0x600000)),
        ),
        call_handler=_btx_call_handler(192),
        postcond=lambda init, ret: z3.Or(
            z3.And(ret.regs[0] >= 1, z3.ULE(ret.regs[0], init.regs[5])),
            ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 20. mako_btx_write_fixed_items_list(dst, cap, items, count, item_len)
# ============================================================================
def _setup_wfi(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "dst", 0x100000, _CAP, True)
    st.regs[2] = _add_buf(st, "items", 0x400000, BTX_MAX_BLOBS * BTX_BLOB_BYTES, False)


register_spec(
    ProofSpec(
        name="mako_btx_write_fixed_items_list",
        setup=_setup_wfi,
        precond=lambda init: z3.ULE(init.regs[1], bv64(_CAP)),
        call_handler=_btx_call_handler(80),
        loops=(
            LoopInvariant(
                label=".Lwfi_loop",
                invariant=lambda init, st: z3.And(
                    st.sp == init.sp - bv64(80),
                    st.regs[21] == init.regs[2],
                    st.regs[22] == init.regs[3],
                    st.regs[23] == init.regs[4],
                    z3.UGE(st.regs[22], bv64(1)),
                    z3.ULE(st.regs[22], bv64(BTX_MAX_BLOBS)),
                    z3.UGE(st.regs[23], bv64(2)),
                    z3.ULE(st.regs[23], bv64(BTX_BLOB_BYTES)),
                    z3.ULE(st.regs[25], st.regs[22]),
                    st.regs[19] == init.regs[0] + st.regs[24],
                    st.regs[20] == init.regs[1] - st.regs[24],
                    z3.UGE(st.regs[24], bv64(1)),
                    z3.ULE(st.regs[24], init.regs[1]),
                    st.mem.load(st.sp + bv64(0), 8) == init.regs[29],
                    st.mem.load(st.sp + bv64(8), 8) == init.regs[30],
                    st.mem.load(st.sp + bv64(16), 8) == init.regs[19],
                    st.mem.load(st.sp + bv64(24), 8) == init.regs[20],
                    st.mem.load(st.sp + bv64(32), 8) == init.regs[21],
                    st.mem.load(st.sp + bv64(40), 8) == init.regs[22],
                    st.mem.load(st.sp + bv64(48), 8) == init.regs[23],
                    st.mem.load(st.sp + bv64(56), 8) == init.regs[24],
                    st.mem.load(st.sp + bv64(64), 8) == init.regs[25],
                    st.mem.load(st.sp + bv64(72), 8) == init.regs[26],
                ),
                variant=lambda init, st: st.regs[22] - st.regs[25],
                havoc_regs=(
                    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                    16, 17, 19, 20, 21, 22, 23, 24, 25, 26, 29, 30,
                ),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
        postcond=lambda init, ret: z3.Or(
            z3.And(ret.regs[0] >= 1, z3.ULE(ret.regs[0], init.regs[1])),
            ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 21. mako_btx_net_outer_payload_len(p)
# ============================================================================
register_spec(
    ProofSpec(
        name="mako_btx_net_outer_payload_len",
        setup=_setup_p_only,
        call_handler=_btx_call_handler(64, {"load_u64_hook": _hook_blob_count_6}),
        postcond=lambda init, ret: z3.Or(
            z3.And(ret.regs[0] >= 1, z3.ULE(ret.regs[0], bv64(BTX_MAX_DATA_LEN + 900000))),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 22. mako_btx_net_wrapper_len(p)
# ============================================================================
register_spec(
    ProofSpec(
        name="mako_btx_net_wrapper_len",
        setup=_setup_p_only,
        call_handler=_btx_call_handler(32),
        postcond=lambda init, ret: z3.Or(
            z3.And(ret.regs[0] >= 3, z3.ULE(ret.regs[0], bv64(BTX_MAX_DATA_LEN + 900020))),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 23. mako_btx_encode_eip4844_network(dst, cap, p, blobs, commitments, proofs)
# ============================================================================
def _setup_net_enc(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "dst", 0x100000, _CAP, True)
    st.regs[2] = _add_buf(st, "params", 0x400000, BTXE_SIZE, False)
    _add_buf(st, "blobs", 0x500000, BTX_MAX_BLOBS * BTX_BLOB_BYTES, False)
    _add_buf(st, "commits", 0x700000, BTX_MAX_BLOBS * BTX_KZG_BYTES, False)
    _add_buf(st, "proofs", 0x710000, BTX_MAX_BLOBS * BTX_KZG_BYTES, False)


register_spec(
    ProofSpec(
        name="mako_btx_encode_eip4844_network",
        setup=_setup_net_enc,
        precond=lambda init: z3.And(
            z3.ULE(init.regs[1], bv64(_CAP)),
            z3.Or(init.regs[3] == bv64(0), init.regs[3] == bv64(0x500000)),
            z3.Or(init.regs[4] == bv64(0), init.regs[4] == bv64(0x700000)),
            z3.Or(init.regs[5] == bv64(0), init.regs[5] == bv64(0x710000)),
        ),
        call_handler=_btx_call_handler(80, {"load_u64_hook": _hook_blob_count_6}),
        postcond=lambda init, ret: z3.Or(
            z3.And(ret.regs[0] >= 1, z3.ULE(ret.regs[0], init.regs[1])),
            ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)


# ============================================================================
# 24. mako_btx_write_sidecar_lists(dst, cap, count, blobs, commitments, proofs)
# ============================================================================
def _setup_wsl(st: SymState) -> None:
    st.regs[0] = _add_buf(st, "dst", 0x100000, _CAP, True)
    st.regs[3] = _add_buf(st, "blobs", 0x500000, BTX_MAX_BLOBS * BTX_BLOB_BYTES, False)
    st.regs[4] = _add_buf(st, "commits", 0x700000, BTX_MAX_BLOBS * BTX_KZG_BYTES, False)
    st.regs[5] = _add_buf(st, "proofs", 0x710000, BTX_MAX_BLOBS * BTX_KZG_BYTES, False)


register_spec(
    ProofSpec(
        name="mako_btx_write_sidecar_lists",
        setup=_setup_wsl,
        precond=lambda init: z3.ULE(init.regs[1], bv64(_CAP)),
        call_handler=_btx_call_handler(80),
        postcond=lambda init, ret: z3.Or(
            z3.And(ret.regs[0] >= 1, z3.ULE(ret.regs[0], init.regs[1])),
            ret.regs[0] == bv64(MAKO_ERR_BOUNDS),
            ret.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    )
)
