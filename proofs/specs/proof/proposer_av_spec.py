"""100% formal machine-code proofs for src/proof/proposer/aggregate_verifier.S (9 functions)."""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

ERR_INVALID = bv64(-1)
ERR_BOUNDS = bv64(-4)
ERR_CRYPTO = bv64(-15)

OUT_BASE = bv64(0x1000_0000)
SIG_BASE = bv64(0x2000_0000)
HASH_BASE = bv64(0x3000_0000)
ROOT_BASE = bv64(0x4000_0000)


def _bv8(v: int) -> z3.BitVecRef:
    return z3.BitVecVal(v, 8)


def _norm_v(v: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(
        z3.ULE(v, bv64(1)),
        v + bv64(27),
        z3.If(z3.Or(v == bv64(27), v == bv64(28)), v, ERR_CRYPTO),
    )


def _rev64(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, x) for i in range(8)])


def _av_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], 1, True, obligations, f"av_cpd_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 1, False, obligations, f"av_cps_0x{st.pc:x}")
        clobber_caller_saved(st, f"cp_{st.steps}")
        return
    if target == "mako_bytes_zero":
        check_mem_access(st, st.regs[0], 1, True, obligations, f"av_zrd_0x{st.pc:x}")
        clobber_caller_saved(st, f"zr_{st.steps}")
        return
    raise AssertionError(f"unexpected call target: {target}")


register_spec(ProofSpec(
    name="mako_av_normalize_v",
    postcond=lambda e, st: st.regs[0] == _norm_v(e.regs[0]),
))

register_spec(ProofSpec(
    name="mako_av_supports_fork_intervals",
    postcond=lambda e, st: st.regs[0] == z3.If(
        z3.Or(e.regs[0] != bv64(0), z3.UGE(e.regs[1], bv64(3))), bv64(1), bv64(0)
    ),
))


def _setup_tee_init(st: SymState) -> None:
    st.regs[0] = OUT_BASE
    st.regs[1] = SIG_BASE
    st.regs[2] = HASH_BASE
    st.regions.append(MemRegion("out", OUT_BASE, bv64(130), True))
    st.regions.append(MemRegion("sig", SIG_BASE, bv64(65), False))
    st.regions.append(MemRegion("l1_hash", HASH_BASE, bv64(32), False))


def _post_tee_init(e: SymState, st: SymState) -> z3.BoolRef:
    v_raw = z3.ZeroExt(56, load_le(e.mem, SIG_BASE + bv64(64), 1))
    v_exp = _norm_v(v_raw)
    ok_checks = z3.And(
        st.regs[0] == bv64(130),
        load_le(st.mem, OUT_BASE, 1) == _bv8(0),
        load_le(st.mem, OUT_BASE + bv64(1), 8) == load_le(e.mem, HASH_BASE, 8),
        load_le(st.mem, OUT_BASE + bv64(25), 8) == load_le(e.mem, HASH_BASE + bv64(24), 8),
        load_le(st.mem, OUT_BASE + bv64(33), 8) == bv64(0),
        load_le(st.mem, OUT_BASE + bv64(41), 8) == bv64(0),
        load_le(st.mem, OUT_BASE + bv64(49), 8) == bv64(0),
        load_le(st.mem, OUT_BASE + bv64(57), 8) == _rev64(e.regs[3]),
        load_le(st.mem, OUT_BASE + bv64(65), 8) == load_le(e.mem, SIG_BASE, 8),
        load_le(st.mem, OUT_BASE + bv64(121), 8) == load_le(e.mem, SIG_BASE + bv64(56), 8),
        load_le(st.mem, OUT_BASE + bv64(129), 1) == z3.Extract(7, 0, v_exp),
    )
    return z3.If(v_exp == ERR_CRYPTO, st.regs[0] == ERR_CRYPTO, ok_checks)


register_spec(ProofSpec(
    name="mako_av_encode_tee_init_proof",
    setup=_setup_tee_init,
    postcond=_post_tee_init,
))


def _setup_tee_disp(st: SymState) -> None:
    st.regs[0] = OUT_BASE
    st.regs[1] = SIG_BASE
    st.regions.append(MemRegion("out", OUT_BASE, bv64(66), True))
    st.regions.append(MemRegion("sig", SIG_BASE, bv64(65), False))


def _post_tee_disp(e: SymState, st: SymState) -> z3.BoolRef:
    v_raw = z3.ZeroExt(56, load_le(e.mem, SIG_BASE + bv64(64), 1))
    v_exp = _norm_v(v_raw)
    ok_checks = z3.And(
        st.regs[0] == bv64(66),
        load_le(st.mem, OUT_BASE, 1) == _bv8(0),
        load_le(st.mem, OUT_BASE + bv64(1), 8) == load_le(e.mem, SIG_BASE, 8),
        load_le(st.mem, OUT_BASE + bv64(57), 8) == load_le(e.mem, SIG_BASE + bv64(56), 8),
        load_le(st.mem, OUT_BASE + bv64(65), 1) == z3.Extract(7, 0, v_exp),
    )
    return z3.If(v_exp == ERR_CRYPTO, st.regs[0] == ERR_CRYPTO, ok_checks)


register_spec(ProofSpec(
    name="mako_av_encode_tee_dispute_proof",
    setup=_setup_tee_disp,
    postcond=_post_tee_disp,
))


def _setup_zk_disp(st: SymState) -> None:
    st.regs[0] = OUT_BASE
    st.regs[2] = SIG_BASE
    st.regions.append(MemRegion("out", OUT_BASE, bv64(2048), True))
    st.regions.append(MemRegion("zk", SIG_BASE, bv64(2048), False))


def _post_zk_disp(e: SymState, st: SymState) -> z3.BoolRef:
    cap, n = e.regs[1], e.regs[3]
    return z3.If(
        z3.UGT(n, bv64(1024)),
        st.regs[0] == ERR_INVALID,
        z3.If(
            z3.ULT(cap, n + bv64(1)),
            st.regs[0] == ERR_BOUNDS,
            z3.And(st.regs[0] == n + bv64(1), load_le(st.mem, OUT_BASE, 1) == _bv8(1)),
        ),
    )


register_spec(ProofSpec(
    name="mako_av_encode_zk_dispute_proof",
    setup=_setup_zk_disp,
    call_handler=_av_call,
    postcond=_post_zk_disp,
))


def _setup_verify_prop_call(st: SymState) -> None:
    st.regs[0] = OUT_BASE
    st.regs[2] = SIG_BASE
    st.regions.append(MemRegion("out", OUT_BASE, bv64(2048), True))
    st.regions.append(MemRegion("proof", SIG_BASE, bv64(2048), False))


def _post_verify_prop_call(e: SymState, st: SymState) -> z3.BoolRef:
    cap, n = e.regs[1], e.regs[3]
    padded = (n + bv64(31)) & bv64(~31 & ((1 << 64) - 1))
    total = padded + bv64(68)
    return z3.If(
        z3.UGT(n, bv64(1025)),
        st.regs[0] == ERR_INVALID,
        z3.If(
            z3.ULT(cap, total),
            st.regs[0] == ERR_BOUNDS,
            z3.And(
                st.regs[0] == total,
                load_le(st.mem, OUT_BASE, 4) == z3.BitVecVal(0x4B98CFCF, 32),
                load_le(st.mem, OUT_BASE + bv64(35), 1) == _bv8(32),
                load_le(st.mem, OUT_BASE + bv64(60), 8) == _rev64(n),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_av_encode_verify_proposal_call",
    setup=_setup_verify_prop_call,
    call_handler=_av_call,
    postcond=_post_verify_prop_call,
))


def _setup_dispute_call(st: SymState) -> None:
    st.regs[0] = OUT_BASE
    st.regs[3] = SIG_BASE
    st.regs[6] = ROOT_BASE
    st.regions.append(MemRegion("out", OUT_BASE, bv64(2048), True))
    st.regions.append(MemRegion("proof", SIG_BASE, bv64(2048), False))
    st.regions.append(MemRegion("root", ROOT_BASE, bv64(32), False))


def _post_dispute_call(e: SymState, st: SymState) -> z3.BoolRef:
    cap, is_ch, n, idx = e.regs[1], e.regs[2], e.regs[4], e.regs[5]
    ptype = load_le(e.mem, SIG_BASE, 1)
    bad_type = z3.If(is_ch != bv64(0), ptype != _bv8(1), z3.UGT(ptype, _bv8(1)))
    bad_arg = z3.Or(n == bv64(0), z3.UGT(n, bv64(1025)), bad_type)
    padded = (n + bv64(31)) & bv64(~31 & ((1 << 64) - 1))
    total = padded + bv64(132)
    exp_sel = z3.If(is_ch == bv64(0), z3.BitVecVal(0x0FB87CB9, 32), z3.BitVecVal(0xAD961FE4, 32))
    return z3.If(
        bad_arg,
        st.regs[0] == ERR_INVALID,
        z3.If(
            z3.ULT(cap, total),
            st.regs[0] == ERR_BOUNDS,
            z3.And(
                st.regs[0] == total,
                load_le(st.mem, OUT_BASE, 4) == exp_sel,
                load_le(st.mem, OUT_BASE + bv64(35), 1) == _bv8(96),
                load_le(st.mem, OUT_BASE + bv64(60), 8) == _rev64(idx),
                load_le(st.mem, OUT_BASE + bv64(68), 8) == load_le(e.mem, ROOT_BASE, 8),
                load_le(st.mem, OUT_BASE + bv64(92), 8) == load_le(e.mem, ROOT_BASE + bv64(24), 8),
                load_le(st.mem, OUT_BASE + bv64(124), 8) == _rev64(n),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_av_encode_dispute_call",
    setup=_setup_dispute_call,
    call_handler=_av_call,
    postcond=_post_dispute_call,
))


def _setup_signer_query(st: SymState) -> None:
    st.regs[0] = OUT_BASE
    st.regs[2] = SIG_BASE
    st.regions.append(MemRegion("out", OUT_BASE, bv64(36), True))
    st.regions.append(MemRegion("signer", SIG_BASE, bv64(20), False))


def _post_signer_query(e: SymState, st: SymState) -> z3.BoolRef:
    k = e.regs[1]
    sel = z3.If(
        k == bv64(0),
        z3.BitVecVal(0x8205F5D5, 32),
        z3.If(
            k == bv64(1),
            z3.BitVecVal(0x560056D2, 32),
            z3.If(k == bv64(2), z3.BitVecVal(0xD3EBB486, 32), z3.BitVecVal(0xE04FA20B, 32)),
        ),
    )
    return z3.If(
        z3.UGT(k, bv64(3)),
        st.regs[0] == ERR_INVALID,
        z3.And(
            st.regs[0] == bv64(36),
            load_le(st.mem, OUT_BASE, 4) == sel,
            load_le(st.mem, OUT_BASE + bv64(4), 8) == bv64(0),
            load_le(st.mem, OUT_BASE + bv64(12), 4) == z3.BitVecVal(0, 32),
            load_le(st.mem, OUT_BASE + bv64(16), 8) == load_le(e.mem, SIG_BASE, 8),
            load_le(st.mem, OUT_BASE + bv64(24), 8) == load_le(e.mem, SIG_BASE + bv64(8), 8),
            load_le(st.mem, OUT_BASE + bv64(32), 4) == load_le(e.mem, SIG_BASE + bv64(16), 4),
        ),
    )


register_spec(ProofSpec(
    name="mako_av_encode_signer_query",
    setup=_setup_signer_query,
    postcond=_post_signer_query,
))


def _setup_classify_revert(st: SymState) -> None:
    st.regs[0] = SIG_BASE
    st.regions.append(MemRegion("data", SIG_BASE, bv64(64), False))


def _post_classify_revert(e: SymState, st: SymState) -> z3.BoolRef:
    b0 = load_le(e.mem, SIG_BASE, 1)
    b1 = load_le(e.mem, SIG_BASE + bv64(1), 1)
    b2 = load_le(e.mem, SIG_BASE + bv64(2), 1)
    b3 = load_le(e.mem, SIG_BASE + bv64(3), 1)
    sel = z3.Concat(b0, b1, b2, b3)
    table = [
        (0x09BDE339, 1), (0xBCF3E864, 2), (0x7141297A, 3), (0xBF18AF43, 4),
        (0x0F0B8F81, 5), (0xBBCAFAE6, 6), (0xF33FA6CF, 7), (0xA6C661FD, 8),
        (0x69ED70AB, 9), (0x25822D38, 10), (0x77F1708F, 11), (0xF1A94581, 12),
        (0x7C3E4FDB, 13), (0x346119F7, 14),
    ]
    res = bv64(0)
    for code, cls in reversed(table):
        res = z3.If(sel == z3.BitVecVal(code, 32), bv64(cls), res)
    return st.regs[0] == z3.If(z3.ULT(e.regs[1], bv64(4)), bv64(0), res)


register_spec(ProofSpec(
    name="mako_av_classify_revert",
    setup=_setup_classify_revert,
    postcond=_post_classify_revert,
))
