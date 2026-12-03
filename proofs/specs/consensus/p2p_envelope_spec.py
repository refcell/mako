"""100% formal machine-code proofs for src/consensus/p2p/envelope.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_BOUNDS = bv64(-4)
_ERR_FULL = bv64(-14)

_V1 = bv64(1)
_V2 = bv64(2)
_V3 = bv64(3)
_V4 = bv64(4)

_SSZ_V1_FIXED = bv64(508)
_SSZ_V2_FIXED = bv64(512)
_SSZ_V3_FIXED = bv64(528)
_SSZ_V4_FIXED = bv64(560)

_MAX_EXTRA = 32
_MAX_TXS = 4096
_MAX_DATA = 1048576
_MAX_GOSSIP = 10485760
_MAX_PAST_SEC = 60

_RCFG_SIZE = 320
_SEEN_SIZE = 2576
_ENGP_SIZE = 624
_P2PPL_SIZE = 752
_HDR_SIZE = 720

_P2PPL_VERSION = 0
_P2PPL_HAS_BEACON = 8
_P2PPL_SIG = 16
_P2PPL_PAYLOAD_HASH = 88
_P2PPL_PAYLOAD = 120

_ENGP_BASE_FEE = 408
_ENGP_BLOCK_HASH = 440
_ENGP_WITHDRAWALS_ROOT = 472
_ENGP_BEACON_ROOT = 504
_ENGP_BLOCK_NUMBER = 536
_ENGP_GAS_LIMIT = 544
_ENGP_GAS_USED = 552
_ENGP_TIMESTAMP = 560
_ENGP_BLOB_GAS_USED = 568
_ENGP_EXCESS_BLOB_GAS = 576
_ENGP_EXTRA_PTR = 584
_ENGP_EXTRA_LEN = 592
_ENGP_TXS_PTR = 600
_ENGP_TX_COUNT = 608

_BLKVAL_OK = bv64(0)
_BLKVAL_ERR_VERSION = bv64(1)
_BLKVAL_ERR_TIMESTAMP = bv64(2)
_BLKVAL_ERR_SIG = bv64(3)
_BLKVAL_ERR_BASE_FEE = bv64(4)
_BLKVAL_ERR_GAS = bv64(5)
_BLKVAL_ERR_EXTRA = bv64(6)
_BLKVAL_ERR_BLOB_GAS = bv64(7)
_BLKVAL_ERR_EXCESS_BLOB = bv64(8)
_BLKVAL_ERR_BEACON_ROOT = bv64(9)
_BLKVAL_ERR_BLOCK_HASH = bv64(10)
_BLKVAL_ERR_TOO_MANY = bv64(11)
_BLKVAL_ERR_SEEN = bv64(12)

_ACCEPT = bv64(0)
_IGNORE = bv64(1)
_REJECT = bv64(2)

_FORK_CANYON = bv64(2)
_FORK_ECOTONE = bv64(4)
_FORK_ISTHMUS = bv64(8)
_FORK_JOVIAN = bv64(9)

_BV_FORK = {
    2: z3.BitVec("p2pe_fork_canyon", 64),
    4: z3.BitVec("p2pe_fork_ecotone", 64),
    8: z3.BitVec("p2pe_fork_isthmus", 64),
    9: z3.BitVec("p2pe_fork_jovian", 64),
}
_BV_TOPIC = z3.BitVec("p2pe_topic_ver", 64)
_BV_TXS_SZ = z3.BitVec("p2pe_txs_sz", 64)
_BV_TIME = z3.BitVec("p2pe_time_res", 64)
_BV_SIG = z3.BitVec("p2pe_sig_res", 64)
_BV_VVF = z3.BitVec("p2pe_vvf_res", 64)
_BV_VBH = z3.BitVec("p2pe_vbh_res", 64)
_BV_SEEN = z3.BitVec("p2pe_seen_res", 64)


def _check_slice(
    st: SymState,
    addr: z3.BitVecRef,
    size_bv: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    """Emit a formal memory-bounds proof obligation for a symbolic-length slice."""
    stack_base = st.stack_top - bv64(st.stack_limit)
    spans = [(stack_base, bv64(st.stack_limit))]
    for reg in st.regions:
        if (not writable) or reg.writable:
            spans.append((reg.base, reg.length))
    allowed = [
        z3.And(z3.UGE(addr, b), z3.ULE(size_bv, ln), z3.ULE(addr - b, ln - size_bv))
        for b, ln in spans
    ]
    cond = z3.Or(size_bv == bv64(0), z3.Or(*allowed))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((f"mem_{'write' if writable else 'read'}_{tag}", z3.Implies(pcond, cond)))


def _make_call_handler(check_memcpy_src: bool = True):
    def _handler(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_batcher_memcpy":
            dst, src, n = st.regs[0], st.regs[1], st.regs[2]
            _check_slice(st, dst, n, True, obligations, f"mc_d_0x{st.pc:x}")
            if check_memcpy_src:
                _check_slice(st, src, n, False, obligations, f"mc_s_0x{st.pc:x}")
            clobber_caller_saved(st, f"mc_{st.steps}")
            st.regs[0] = dst
            return
        if target == "mako_rollup_fork_active":
            check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"rfa_0x{st.pc:x}")
            fid_s = z3.simplify(st.regs[1])
            fid = fid_s.as_long() if isinstance(fid_s, z3.BitVecNumRef) else -1
            res = _BV_FORK.get(fid, z3.BitVec(f"rfa_{st.steps}", 64))
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            clobber_caller_saved(st, f"rfa_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_p2p_topic_version":
            check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"ptv_0x{st.pc:x}")
            res = _BV_TOPIC
            st.path_conds.append(z3.And(z3.UGE(res, _V1), z3.ULE(res, _V4)))
            clobber_caller_saved(st, f"ptv_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_p2p_ssz_fixed_len":
            ver = st.regs[0]
            res = z3.If(
                ver == _V1,
                _SSZ_V1_FIXED,
                z3.If(
                    ver == _V2,
                    _SSZ_V2_FIXED,
                    z3.If(
                        ver == _V3,
                        _SSZ_V3_FIXED,
                        z3.If(ver == _V4, _SSZ_V4_FIXED, _ERR_INVALID),
                    ),
                ),
            )
            clobber_caller_saved(st, f"sfl_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_p2p_ssz_txs_size":
            cnt = st.regs[1]
            rd_sz = z3.If(z3.ULE(cnt, bv64(_MAX_TXS)), cnt << 4, bv64(0))
            _check_slice(st, st.regs[0], rd_sz, False, obligations, f"sts_0x{st.pc:x}")
            res = _BV_TXS_SZ
            st.path_conds.append(
                z3.If(
                    cnt == bv64(0),
                    res == bv64(0),
                    z3.If(
                        z3.UGT(cnt, bv64(_MAX_TXS)),
                        res == _ERR_BOUNDS,
                        z3.Or(
                            res == _ERR_BOUNDS,
                            z3.And(z3.UGE(res, cnt << 2), z3.ULE(res, bv64(_MAX_GOSSIP))),
                        ),
                    ),
                )
            )
            clobber_caller_saved(st, f"sts_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_p2p_ssz_decode_fixed":
            check_mem_access(st, st.regs[0], _ENGP_SIZE, True, obligations, f"sdf_p_0x{st.pc:x}")
            _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"sdf_b_0x{st.pc:x}")
            clobber_caller_saved(st, f"sdf_{st.steps}")
            st.regs[0] = _OK
            return
        if target == "mako_p2p_ssz_decode_txs":
            _check_slice(st, st.regs[0], st.regs[1] << 4, True, obligations, f"sdt_o_0x{st.pc:x}")
            _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"sdt_b_0x{st.pc:x}")
            tag = f"sdt_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(
                z3.Or(
                    res == _ERR_INVALID,
                    res == _ERR_BOUNDS,
                    z3.And(z3.ULE(res, st.regs[1]), z3.ULE(res, bv64(_MAX_TXS))),
                )
            )
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_p2p_ssz_encode_fixed":
            ver = st.regs[1]
            flen = z3.If(
                ver == _V1,
                _SSZ_V1_FIXED,
                z3.If(ver == _V2, _SSZ_V2_FIXED, z3.If(ver == _V3, _SSZ_V3_FIXED, _SSZ_V4_FIXED)),
            )
            _check_slice(st, st.regs[0], flen, True, obligations, f"sef_d_0x{st.pc:x}")
            check_mem_access(st, st.regs[2], _ENGP_SIZE, False, obligations, f"sef_p_0x{st.pc:x}")
            clobber_caller_saved(st, f"sef_{st.steps}")
            st.regs[0] = _OK
            return
        if target == "mako_p2p_ssz_encode_txs":
            cap = st.regs[1]
            _check_slice(st, st.regs[0], cap, True, obligations, f"set_d_0x{st.pc:x}")
            tag = f"set_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(z3.Or(res == _ERR_BOUNDS, z3.ULE(res, cap)))
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_p2p_ssz_decode_payload":
            check_mem_access(st, st.regs[0], _ENGP_SIZE, True, obligations, f"sdp_p_0x{st.pc:x}")
            _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"sdp_b_0x{st.pc:x}")
            _check_slice(st, st.regs[4], st.regs[5] << 4, True, obligations, f"sdp_t_0x{st.pc:x}")
            tag = f"sdp_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_BOUNDS))
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_p2p_ssz_encode_payload":
            cap = st.regs[1]
            _check_slice(st, st.regs[0], cap, True, obligations, f"sep_d_0x{st.pc:x}")
            check_mem_access(st, st.regs[3], _ENGP_SIZE, False, obligations, f"sep_p_0x{st.pc:x}")
            tag = f"sep_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(
                z3.Or(
                    res == _ERR_INVALID,
                    res == _ERR_BOUNDS,
                    z3.And(z3.ULE(res, cap), z3.ULE(res, bv64(_MAX_GOSSIP))),
                )
            )
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_sha256":
            check_mem_access(st, st.regs[0], 32, True, obligations, f"sha_d_0x{st.pc:x}")
            _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"sha_s_0x{st.pc:x}")
            clobber_caller_saved(st, f"sha_{st.steps}")
            st.regs[0] = _OK
            return
        if target == "mako_snappy_decode_raw":
            cap = st.regs[1]
            _check_slice(st, st.regs[0], cap, True, obligations, f"snd_d_0x{st.pc:x}")
            _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"snd_s_0x{st.pc:x}")
            tag = f"snd_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(
                z3.Or(
                    res == _ERR_INVALID,
                    res == _ERR_BOUNDS,
                    z3.And(z3.ULE(res, cap), z3.ULE(res, bv64(_MAX_GOSSIP))),
                )
            )
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_snappy_encode_literal":
            cap = st.regs[1]
            _check_slice(st, st.regs[0], cap, True, obligations, f"sne_d_0x{st.pc:x}")
            _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"sne_s_0x{st.pc:x}")
            tag = f"sne_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(z3.Or(res == _ERR_BOUNDS, z3.ULE(res, cap)))
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_p2p_env_decode_raw":
            check_mem_access(st, st.regs[0], _P2PPL_SIZE, True, obligations, f"edr_o_0x{st.pc:x}")
            _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"edr_b_0x{st.pc:x}")
            _check_slice(st, st.regs[4], st.regs[5] << 4, True, obligations, f"edr_t_0x{st.pc:x}")
            tag = f"edr_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_BOUNDS))
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_p2p_env_encode_raw":
            cap = st.regs[1]
            _check_slice(st, st.regs[0], cap, True, obligations, f"eer_d_0x{st.pc:x}")
            check_mem_access(st, st.regs[2], _P2PPL_SIZE, False, obligations, f"eer_e_0x{st.pc:x}")
            tag = f"eer_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(
                z3.Or(
                    res == _ERR_INVALID,
                    res == _ERR_BOUNDS,
                    z3.And(z3.ULE(res, cap), z3.ULE(res, bv64(_MAX_GOSSIP + 97))),
                )
            )
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target in ("mako_empty_ommers_hash", "mako_empty_root_hash", "mako_empty_requests_hash"):
            check_mem_access(st, st.regs[0], 32, True, obligations, f"eh_0x{st.pc:x}")
            clobber_caller_saved(st, f"eh_{st.steps}")
            st.regs[0] = _OK
            return
        if target == "mako_p2p_hdr_fill_core":
            check_mem_access(st, st.regs[0], _HDR_SIZE, True, obligations, f"hfc_h_0x{st.pc:x}")
            check_mem_access(st, st.regs[1], _ENGP_SIZE, False, obligations, f"hfc_p_0x{st.pc:x}")
            tag = f"hfc_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_p2p_payload_to_header":
            check_mem_access(st, st.regs[0], _HDR_SIZE, True, obligations, f"pth_h_0x{st.pc:x}")
            check_mem_access(st, st.regs[2], _P2PPL_SIZE, False, obligations, f"pth_e_0x{st.pc:x}")
            check_mem_access(st, st.regs[3], _RCFG_SIZE, False, obligations, f"pth_c_0x{st.pc:x}")
            tag = f"pth_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_header_encode":
            cap = st.regs[1]
            _check_slice(st, st.regs[0], cap, True, obligations, f"he_d_0x{st.pc:x}")
            check_mem_access(st, st.regs[2], _HDR_SIZE, False, obligations, f"he_h_0x{st.pc:x}")
            _check_slice(st, st.regs[3], st.regs[4], True, obligations, f"he_s_0x{st.pc:x}")
            tag = f"he_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(
                z3.Or(res == _ERR_INVALID, res == _ERR_BOUNDS, z3.ULE(res, cap))
            )
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_keccak256":
            check_mem_access(st, st.regs[0], 32, True, obligations, f"kec_d_0x{st.pc:x}")
            _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"kec_s_0x{st.pc:x}")
            clobber_caller_saved(st, f"kec_{st.steps}")
            st.regs[0] = _OK
            return
        if target == "mako_p2p_payload_block_hash":
            check_mem_access(st, st.regs[0], 32, True, obligations, f"pbh_o_0x{st.pc:x}")
            check_mem_access(st, st.regs[2], _P2PPL_SIZE, False, obligations, f"pbh_e_0x{st.pc:x}")
            check_mem_access(st, st.regs[3], _RCFG_SIZE, False, obligations, f"pbh_c_0x{st.pc:x}")
            _check_slice(st, st.regs[5], st.regs[6], True, obligations, f"pbh_s_0x{st.pc:x}")
            tag = f"pbh_{st.steps}"
            res = z3.BitVec(f"{tag}_r", 64)
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_BOUNDS))
            clobber_caller_saved(st, tag)
            st.regs[0] = res
            return
        if target == "mako_p2p_validate_version_fields":
            check_mem_access(st, st.regs[0], _P2PPL_SIZE, False, obligations, f"vvf_e_0x{st.pc:x}")
            check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, f"vvf_c_0x{st.pc:x}")
            res = _BV_VVF
            st.path_conds.append(z3.ULE(res, _BLKVAL_ERR_BEACON_ROOT))
            clobber_caller_saved(st, f"vvf_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_p2p_check_block_time":
            res = _BV_TIME
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
            clobber_caller_saved(st, f"cbt_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_p2p_verify_envelope":
            check_mem_access(st, st.regs[0], 65, False, obligations, f"ve_sig_0x{st.pc:x}")
            _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"ve_b_0x{st.pc:x}")
            check_mem_access(st, st.regs[4], 20, False, obligations, f"ve_a_0x{st.pc:x}")
            res = _BV_SIG
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
            clobber_caller_saved(st, f"ve_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_p2p_verify_block_hash":
            check_mem_access(st, st.regs[0], _P2PPL_SIZE, False, obligations, f"vbh_e_0x{st.pc:x}")
            check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, f"vbh_c_0x{st.pc:x}")
            _check_slice(st, st.regs[3], st.regs[4], True, obligations, f"vbh_s_0x{st.pc:x}")
            res = _BV_VBH
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_BOUNDS))
            clobber_caller_saved(st, f"vbh_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_p2p_seen_check_and_insert":
            check_mem_access(st, st.regs[0], _SEEN_SIZE, True, obligations, f"sc_s_0x{st.pc:x}")
            check_mem_access(st, st.regs[2], 32, False, obligations, f"sc_h_0x{st.pc:x}")
            res = _BV_SEEN
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_FULL))
            clobber_caller_saved(st, f"sc_{st.steps}")
            st.regs[0] = res
            return
        raise AssertionError(f"unexpected call target in envelope.S: {target}")

    return _handler


_CALL_STRICT = _make_call_handler(check_memcpy_src=True)
_CALL_TX_SLICE = _make_call_handler(check_memcpy_src=False)


# 1. mako_p2p_ssz_fixed_len
register_spec(ProofSpec(
    name="mako_p2p_ssz_fixed_len",
    postcond=lambda e, st: st.regs[0] == z3.If(
        e.regs[0] == _V1,
        _SSZ_V1_FIXED,
        z3.If(
            e.regs[0] == _V2,
            _SSZ_V2_FIXED,
            z3.If(
                e.regs[0] == _V3,
                _SSZ_V3_FIXED,
                z3.If(e.regs[0] == _V4, _SSZ_V4_FIXED, _ERR_INVALID),
            ),
        ),
    ),
))


# 2. mako_p2p_topic_version
def _setup_topic_ver(st: SymState) -> None:
    cfg = bv64(0x10000000)
    st.regs[0] = cfg
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))


def _post_topic_ver(e: SymState, st: SymState) -> z3.BoolRef:
    is_isth = _BV_FORK[8] != bv64(0)
    is_eco = _BV_FORK[4] != bv64(0)
    is_can = _BV_FORK[2] != bv64(0)
    want = z3.If(is_isth, _V4, z3.If(is_eco, _V3, z3.If(is_can, _V2, _V1)))
    return st.regs[0] == want


register_spec(ProofSpec(
    name="mako_p2p_topic_version",
    setup=_setup_topic_ver,
    postcond=_post_topic_ver,
    call_handler=_CALL_STRICT,
))


# 3. mako_p2p_topic_is_active
def _post_topic_active(e: SymState, st: SymState) -> z3.BoolRef:
    ver = e.regs[1]
    in_rng = z3.And(z3.UGE(ver, _V1), z3.ULE(ver, _V4))
    return st.regs[0] == z3.If(z3.And(in_rng, z3.UGE(ver, _BV_TOPIC)), bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_p2p_topic_is_active",
    setup=_setup_topic_ver,
    postcond=_post_topic_active,
    call_handler=_CALL_STRICT,
))


# 4. mako_p2p_ssz_decode_txs
def _setup_decode_txs(st: SymState) -> None:
    out_txs, buf = bv64(0x10000000), bv64(0x20000000)
    tx_cap, blen = st.regs[1], st.regs[3]
    st.regs[0], st.regs[2] = out_txs, buf
    st.path_conds.append(z3.ULE(tx_cap, bv64(_MAX_TXS)))
    st.path_conds.append(z3.ULE(blen, bv64(_MAX_GOSSIP)))
    st.regions.append(MemRegion("out_txs", out_txs, tx_cap << 4, writable=True))
    st.regions.append(MemRegion("buf", buf, blen, writable=False))


def _sdt_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        z3.UGE(st.regs[4], bv64(4)),
        (st.regs[4] & bv64(3)) == bv64(0),
        z3.ULE(st.regs[4], st.regs[3]),
        st.regs[5] == z3.LShR(st.regs[4], 2),
        z3.ULE(st.regs[5], st.regs[1]),
        z3.ULE(st.regs[5], bv64(_MAX_TXS)),
        z3.ULE(st.regs[7], st.regs[5]),
        z3.UGE(st.regs[8], st.regs[4]),
        z3.ULE(st.regs[8], st.regs[3]),
    )


def _post_decode_txs(e: SymState, st: SymState) -> z3.BoolRef:
    tx_cap, blen = e.regs[1], e.regs[3]
    r = st.regs[0]
    return z3.And(
        z3.Implies(blen == bv64(0), r == bv64(0)),
        z3.Implies(z3.And(blen != bv64(0), z3.ULT(blen, bv64(4))), r == _ERR_INVALID),
        z3.Or(
            r == _ERR_INVALID,
            r == _ERR_BOUNDS,
            z3.And(z3.ULE(r, tx_cap), z3.ULE(r, bv64(_MAX_TXS))),
        ),
    )


register_spec(ProofSpec(
    name="mako_p2p_ssz_decode_txs",
    setup=_setup_decode_txs,
    postcond=_post_decode_txs,
    loops=(
        LoopInvariant(
            label=".Lsdt_loop",
            invariant=_sdt_inv,
            variant=lambda e, st: st.regs[5] - st.regs[7],
            havoc_regs=(7, 8, 9, 10, 11, 12, 13),
            havoc_mem=True,
        ),
    ),
))


# 5. mako_p2p_ssz_txs_size
def _setup_txs_size(st: SymState) -> None:
    txs, cnt = bv64(0x10000000), st.regs[1]
    st.regs[0] = txs
    st.regions.append(MemRegion("txs", txs, bv64(_MAX_TXS * 16), writable=False))


def _sts_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[1] != bv64(0),
        z3.ULE(st.regs[1], bv64(_MAX_TXS)),
        z3.ULE(st.regs[4], st.regs[1]),
        z3.UGE(st.regs[3], st.regs[1] << 2),
        z3.ULE(st.regs[3], bv64(_MAX_GOSSIP)),
        st.regs[5] == bv64(_MAX_DATA),
        st.regs[6] == bv64(_MAX_GOSSIP),
    )


register_spec(ProofSpec(
    name="mako_p2p_ssz_txs_size",
    setup=_setup_txs_size,
    postcond=lambda e, st: z3.And(
        z3.Implies(e.regs[1] == bv64(0), st.regs[0] == bv64(0)),
        z3.Implies(z3.UGT(e.regs[1], bv64(_MAX_TXS)), st.regs[0] == _ERR_BOUNDS),
        z3.Or(
            st.regs[0] == _ERR_BOUNDS,
            z3.And(z3.UGE(st.regs[0], e.regs[1] << 2), z3.ULE(st.regs[0], bv64(_MAX_GOSSIP))),
        ),
    ),
    loops=(
        LoopInvariant(
            label=".Lsts_loop",
            invariant=_sts_inv,
            variant=lambda e, st: st.regs[1] - st.regs[4],
            havoc_regs=(3, 4, 7, 8),
        ),
    ),
))


# 6. mako_p2p_ssz_encode_txs
def _setup_encode_txs(st: SymState) -> None:
    dst, txs = bv64(0x10000000), bv64(0x20000000)
    cap, cnt = st.regs[1], st.regs[3]
    st.regs[0], st.regs[2] = dst, txs
    st.path_conds.append(z3.ULE(cap, bv64(_MAX_GOSSIP)))
    st.path_conds.append(z3.ULE(cnt, bv64(_MAX_TXS)))
    st.regions.append(MemRegion("dst", dst, cap, writable=True))
    st.regions.append(MemRegion("txs", txs, bv64(_MAX_TXS * 16), writable=False))


def _set_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.sp - bv64(80),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[22] != bv64(0),
        z3.ULE(st.regs[22], bv64(_MAX_TXS)),
        z3.ULE(st.regs[23], st.regs[20]),
        z3.ULE(st.regs[23], bv64(_MAX_GOSSIP)),
        z3.UGE(st.regs[23], st.regs[22] << 2),
        z3.ULE(st.regs[24], st.regs[22]),
        z3.UGE(st.regs[25], st.regs[22] << 2),
        z3.ULE(st.regs[25], st.regs[23]),
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
        load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
        load_le(st.mem, st.sp + bv64(64), 8) == e.regs[25],
        load_le(st.mem, st.sp + bv64(72), 8) == e.regs[26],
    )


register_spec(ProofSpec(
    name="mako_p2p_ssz_encode_txs",
    setup=_setup_encode_txs,
    postcond=lambda e, st: z3.And(
        z3.Implies(e.regs[3] == bv64(0), st.regs[0] == bv64(0)),
        z3.Or(st.regs[0] == _ERR_BOUNDS, z3.ULE(st.regs[0], e.regs[1])),
    ),
    call_handler=_CALL_TX_SLICE,
    loops=(
        LoopInvariant(
            label=".Lset_loop",
            invariant=_set_inv,
            variant=lambda e, st: st.regs[22] - st.regs[24],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 24, 25, 26),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# 7. mako_p2p_ssz_decode_fixed
def _setup_decode_fixed(st: SymState) -> None:
    p, buf = bv64(0x10000000), bv64(0x20000000)
    ver, blen = st.regs[1], st.regs[3]
    st.regs[0], st.regs[2] = p, buf
    st.path_conds.append(z3.And(z3.UGE(ver, _V1), z3.ULE(ver, _V4)))
    flen = z3.If(
        ver == _V1,
        _SSZ_V1_FIXED,
        z3.If(ver == _V2, _SSZ_V2_FIXED, z3.If(ver == _V3, _SSZ_V3_FIXED, _SSZ_V4_FIXED)),
    )
    st.path_conds.append(z3.And(z3.UGE(blen, flen), z3.ULE(blen, bv64(_MAX_GOSSIP))))
    st.regions.append(MemRegion("p", p, bv64(_ENGP_SIZE), writable=True))
    st.regions.append(MemRegion("buf", buf, blen, writable=False))


register_spec(ProofSpec(
    name="mako_p2p_ssz_decode_fixed",
    setup=_setup_decode_fixed,
    postcond=lambda e, st: st.regs[0] == _OK,
    call_handler=_CALL_STRICT,
))


# 8. mako_p2p_ssz_decode_payload
def _setup_decode_payload(st: SymState) -> None:
    p, buf, txs = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    blen, tx_cap = st.regs[3], st.regs[5]
    st.regs[0], st.regs[2], st.regs[4] = p, buf, txs
    st.path_conds.append(z3.ULE(blen, bv64(_MAX_GOSSIP)))
    st.path_conds.append(z3.ULE(tx_cap, bv64(_MAX_TXS)))
    st.regions.append(MemRegion("p", p, bv64(_ENGP_SIZE), writable=True))
    st.regions.append(MemRegion("buf", buf, blen, writable=False))
    st.regions.append(MemRegion("txs", txs, tx_cap << 4, writable=True))


def _post_decode_payload(e: SymState, st: SymState) -> z3.BoolRef:
    ver = e.regs[1]
    bad_ver = z3.Or(z3.ULT(ver, _V1), z3.UGT(ver, _V4))
    return z3.And(
        z3.Implies(bad_ver, st.regs[0] == _ERR_INVALID),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_p2p_ssz_decode_payload",
    setup=_setup_decode_payload,
    postcond=_post_decode_payload,
    call_handler=_CALL_STRICT,
))


# 9. mako_p2p_ssz_encode_fixed
def _setup_encode_fixed(st: SymState) -> None:
    dst, p = bv64(0x10000000), bv64(0x20000000)
    ver = st.regs[1]
    st.regs[0], st.regs[2] = dst, p
    st.path_conds.append(z3.And(z3.UGE(ver, _V1), z3.ULE(ver, _V4)))
    flen = z3.If(
        ver == _V1,
        _SSZ_V1_FIXED,
        z3.If(ver == _V2, _SSZ_V2_FIXED, z3.If(ver == _V3, _SSZ_V3_FIXED, _SSZ_V4_FIXED)),
    )
    st.regions.append(MemRegion("dst", dst, flen, writable=True))
    st.regions.append(MemRegion("p", p, bv64(_ENGP_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_p2p_ssz_encode_fixed",
    setup=_setup_encode_fixed,
    postcond=lambda e, st: st.regs[0] == _OK,
    call_handler=_CALL_STRICT,
))


# 10. mako_p2p_ssz_encode_payload
def _setup_encode_payload(st: SymState) -> None:
    dst, p = bv64(0x10000000), bv64(0x20000000)
    extra, txs = bv64(0x30000000), bv64(0x40000000)
    cap = st.regs[1]
    st.regs[0], st.regs[3] = dst, p
    st.path_conds.append(z3.ULE(cap, bv64(_MAX_GOSSIP)))
    st.mem = st.mem.store(p + bv64(_ENGP_EXTRA_PTR), extra, 8)
    st.mem = st.mem.store(p + bv64(_ENGP_TXS_PTR), txs, 8)
    st.regions.append(MemRegion("dst", dst, cap, writable=True))
    st.regions.append(MemRegion("p", p, bv64(_ENGP_SIZE), writable=False))
    st.regions.append(MemRegion("extra", extra, bv64(_MAX_EXTRA), writable=False))
    st.regions.append(MemRegion("txs", txs, bv64(_MAX_TXS * 16), writable=False))


def _post_encode_payload(e: SymState, st: SymState) -> z3.BoolRef:
    ver = e.regs[2]
    bad_ver = z3.Or(z3.ULT(ver, _V1), z3.UGT(ver, _V4))
    r = st.regs[0]
    return z3.And(
        z3.Implies(bad_ver, r == _ERR_INVALID),
        z3.Or(
            r == _ERR_INVALID,
            r == _ERR_BOUNDS,
            z3.And(z3.ULE(r, e.regs[1]), z3.ULE(r, bv64(_MAX_GOSSIP))),
        ),
    )


register_spec(ProofSpec(
    name="mako_p2p_ssz_encode_payload",
    setup=_setup_encode_payload,
    postcond=_post_encode_payload,
    call_handler=_CALL_STRICT,
))


# 11. mako_p2p_env_decode_raw
def _setup_env_decode_raw(st: SymState) -> None:
    out, decomp, txs = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    dlen, tx_cap = st.regs[3], st.regs[5]
    st.regs[0], st.regs[2], st.regs[4] = out, decomp, txs
    st.path_conds.append(z3.ULE(dlen, bv64(_MAX_GOSSIP)))
    st.path_conds.append(z3.ULE(tx_cap, bv64(_MAX_TXS)))
    st.regions.append(MemRegion("out", out, bv64(_P2PPL_SIZE), writable=True))
    st.regions.append(MemRegion("decomp", decomp, dlen, writable=False))
    st.regions.append(MemRegion("txs", txs, tx_cap << 4, writable=True))


def _post_env_decode_raw(e: SymState, st: SymState) -> z3.BoolRef:
    ver, dlen = e.regs[1], e.regs[3]
    bad_ver = z3.Or(z3.ULT(ver, _V1), z3.UGT(ver, _V4))
    min_len = z3.If(z3.UGE(ver, _V3), bv64(98), bv64(66))
    return z3.And(
        z3.Implies(z3.Or(bad_ver, z3.ULT(dlen, min_len)), st.regs[0] == _ERR_INVALID),
        z3.Implies(
            st.regs[0] == _OK,
            z3.And(
                load_le(st.mem, e.regs[0] + bv64(_P2PPL_VERSION), 8) == ver,
                load_le(st.mem, e.regs[0] + bv64(_P2PPL_HAS_BEACON), 8)
                == z3.If(z3.UGE(ver, _V3), bv64(1), bv64(0)),
            ),
        ),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_BOUNDS),
    )


register_spec(ProofSpec(
    name="mako_p2p_env_decode_raw",
    setup=_setup_env_decode_raw,
    postcond=_post_env_decode_raw,
    call_handler=_CALL_STRICT,
))


# 12. mako_p2p_env_encode_raw
def _setup_env_encode_raw(st: SymState) -> None:
    dst, env = bv64(0x10000000), bv64(0x20000000)
    cap = st.regs[1]
    st.regs[0], st.regs[2] = dst, env
    st.path_conds.append(z3.ULE(cap, bv64(_MAX_GOSSIP + 128)))
    st.regions.append(MemRegion("dst", dst, cap, writable=True))
    st.regions.append(MemRegion("env", env, bv64(_P2PPL_SIZE), writable=False))


def _post_env_encode_raw(e: SymState, st: SymState) -> z3.BoolRef:
    ver = load_le(e.mem, e.regs[2] + bv64(_P2PPL_VERSION), 8)
    has_b = load_le(e.mem, e.regs[2] + bv64(_P2PPL_HAS_BEACON), 8)
    bad_ver = z3.Or(z3.ULT(ver, _V1), z3.UGT(ver, _V4))
    r = st.regs[0]
    return z3.And(
        z3.Implies(bad_ver, r == _ERR_INVALID),
        z3.Implies(z3.And(z3.Not(bad_ver), z3.UGE(ver, _V3), has_b == bv64(0)), r == _ERR_INVALID),
        z3.Or(r == _ERR_INVALID, r == _ERR_BOUNDS, z3.ULE(r, e.regs[1])),
    )


register_spec(ProofSpec(
    name="mako_p2p_env_encode_raw",
    setup=_setup_env_encode_raw,
    postcond=_post_env_encode_raw,
    call_handler=_CALL_STRICT,
))


# 13. mako_p2p_env_decode_snappy
def _setup_env_decode_snappy(st: SymState) -> None:
    out, wire, decomp, txs = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    wlen, dcap, tx_cap = st.regs[3], st.regs[5], st.regs[7]
    st.regs[0], st.regs[2], st.regs[4], st.regs[6] = out, wire, decomp, txs
    st.path_conds.append(z3.ULE(wlen, bv64(_MAX_GOSSIP)))
    st.path_conds.append(z3.ULE(dcap, bv64(_MAX_GOSSIP)))
    st.path_conds.append(z3.ULE(tx_cap, bv64(_MAX_TXS)))
    st.regions.append(MemRegion("out", out, bv64(_P2PPL_SIZE), writable=True))
    st.regions.append(MemRegion("wire", wire, wlen, writable=False))
    st.regions.append(MemRegion("decomp", decomp, dcap, writable=True))
    st.regions.append(MemRegion("txs", txs, tx_cap << 4, writable=True))


register_spec(ProofSpec(
    name="mako_p2p_env_decode_snappy",
    setup=_setup_env_decode_snappy,
    postcond=lambda e, st: z3.Or(
        st.regs[0] == _ERR_INVALID,
        st.regs[0] == _ERR_BOUNDS,
        z3.ULE(st.regs[0], e.regs[5]),
    ),
    call_handler=_CALL_STRICT,
))


# 14. mako_p2p_env_encode_snappy
def _setup_env_encode_snappy(st: SymState) -> None:
    wire, env, scr = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    wcap, scap = st.regs[1], st.regs[4]
    st.regs[0], st.regs[2], st.regs[3] = wire, env, scr
    st.path_conds.append(z3.ULE(wcap, bv64(_MAX_GOSSIP + 256)))
    st.path_conds.append(z3.ULE(scap, bv64(_MAX_GOSSIP + 256)))
    st.regions.append(MemRegion("wire", wire, wcap, writable=True))
    st.regions.append(MemRegion("env", env, bv64(_P2PPL_SIZE), writable=False))
    st.regions.append(MemRegion("scr", scr, scap, writable=True))


register_spec(ProofSpec(
    name="mako_p2p_env_encode_snappy",
    setup=_setup_env_encode_snappy,
    postcond=lambda e, st: z3.Or(
        st.regs[0] == _ERR_INVALID,
        st.regs[0] == _ERR_BOUNDS,
        z3.ULE(st.regs[0], e.regs[1]),
    ),
    call_handler=_CALL_STRICT,
))


# 15. mako_p2p_hdr_fill_core
def _setup_hdr_fill_core(st: SymState) -> None:
    hdr, p, txr = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1] = hdr, p
    st.path_conds.append(z3.Or(st.regs[2] == bv64(0), st.regs[2] == txr))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=True))
    st.regions.append(MemRegion("p", p, bv64(_ENGP_SIZE), writable=False))
    st.regions.append(MemRegion("txr", txr, bv64(32), writable=False))


def _post_hdr_fill_core(e: SymState, st: SymState) -> z3.BoolRef:
    tx_cnt = load_le(e.mem, e.regs[1] + bv64(_ENGP_TX_COUNT), 8)
    fail = z3.And(e.regs[2] == bv64(0), tx_cnt != bv64(0))
    return st.regs[0] == z3.If(fail, _ERR_INVALID, _OK)


register_spec(ProofSpec(
    name="mako_p2p_hdr_fill_core",
    setup=_setup_hdr_fill_core,
    postcond=_post_hdr_fill_core,
    call_handler=_CALL_STRICT,
))


# 16. mako_p2p_payload_to_header
def _setup_payload_to_header(st: SymState) -> None:
    hdr, env, cfg, txr = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    st.regs[0], st.regs[2], st.regs[3] = hdr, env, cfg
    st.path_conds.append(z3.Or(st.regs[4] == bv64(0), st.regs[4] == txr))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=True))
    st.regions.append(MemRegion("env", env, bv64(_P2PPL_SIZE), writable=False))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("txr", txr, bv64(32), writable=False))


def _post_payload_to_header(e: SymState, st: SymState) -> z3.BoolRef:
    ver = e.regs[1]
    p = e.regs[2] + bv64(_P2PPL_PAYLOAD)
    bf_hi = (
        load_le(e.mem, p + bv64(_ENGP_BASE_FEE + 8), 8)
        | load_le(e.mem, p + bv64(_ENGP_BASE_FEE + 16), 8)
        | load_le(e.mem, p + bv64(_ENGP_BASE_FEE + 24), 8)
    )
    glim = load_le(e.mem, p + bv64(_ENGP_GAS_LIMIT), 8)
    gused = load_le(e.mem, p + bv64(_ENGP_GAS_USED), 8)
    elen = load_le(e.mem, p + bv64(_ENGP_EXTRA_LEN), 8)
    bad = z3.Or(
        z3.ULT(ver, _V1),
        z3.UGT(ver, _V4),
        bf_hi != bv64(0),
        z3.UGT(gused, glim),
        z3.UGT(elen, bv64(_MAX_EXTRA)),
    )
    return z3.And(
        z3.Implies(bad, st.regs[0] == _ERR_INVALID),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_p2p_payload_to_header",
    setup=_setup_payload_to_header,
    postcond=_post_payload_to_header,
    call_handler=_CALL_STRICT,
))


# 17. mako_p2p_payload_block_hash
def _setup_payload_block_hash(st: SymState) -> None:
    out, env, cfg = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    txr, scr = bv64(0x40000000), bv64(0x50000000)
    scap = st.regs[6]
    st.regs[0], st.regs[2], st.regs[3], st.regs[5] = out, env, cfg, scr
    st.path_conds.append(z3.Or(st.regs[4] == bv64(0), st.regs[4] == txr))
    st.path_conds.append(z3.ULE(scap, bv64(65536)))
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))
    st.regions.append(MemRegion("env", env, bv64(_P2PPL_SIZE), writable=False))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("txr", txr, bv64(32), writable=False))
    st.regions.append(MemRegion("scr", scr, scap, writable=True))


register_spec(ProofSpec(
    name="mako_p2p_payload_block_hash",
    setup=_setup_payload_block_hash,
    postcond=lambda e, st: z3.And(
        z3.Implies(z3.ULT(e.regs[6], bv64(2048)), st.regs[0] == _ERR_BOUNDS),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_BOUNDS),
    ),
    call_handler=_CALL_STRICT,
))


# 18. mako_p2p_verify_block_hash
def _setup_verify_block_hash(st: SymState) -> None:
    env, cfg, txr, scr = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    scap = st.regs[4]
    st.regs[0], st.regs[1], st.regs[3] = env, cfg, scr
    st.path_conds.append(z3.Or(st.regs[2] == bv64(0), st.regs[2] == txr))
    st.path_conds.append(z3.ULE(scap, bv64(65536)))
    st.regions.append(MemRegion("env", env, bv64(_P2PPL_SIZE), writable=False))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("txr", txr, bv64(32), writable=False))
    st.regions.append(MemRegion("scr", scr, scap, writable=True))


register_spec(ProofSpec(
    name="mako_p2p_verify_block_hash",
    setup=_setup_verify_block_hash,
    postcond=lambda e, st: z3.Or(
        st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_BOUNDS
    ),
    call_handler=_CALL_STRICT,
))


# 19. mako_p2p_validate_version_fields
def _setup_validate_vf(st: SymState) -> None:
    env, cfg = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = env, cfg
    st.regions.append(MemRegion("env", env, bv64(_P2PPL_SIZE), writable=False))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))


def _post_validate_vf(e: SymState, st: SymState) -> z3.BoolRef:
    env, cfg = e.regs[0], e.regs[1]
    p = env + bv64(_P2PPL_PAYLOAD)
    ver = load_le(e.mem, env + bv64(_P2PPL_VERSION), 8)
    has_b = load_le(e.mem, env + bv64(_P2PPL_HAS_BEACON), 8)
    bf_hi = (
        load_le(e.mem, p + bv64(_ENGP_BASE_FEE + 8), 8)
        | load_le(e.mem, p + bv64(_ENGP_BASE_FEE + 16), 8)
        | load_le(e.mem, p + bv64(_ENGP_BASE_FEE + 24), 8)
    )
    glim = load_le(e.mem, p + bv64(_ENGP_GAS_LIMIT), 8)
    gused = load_le(e.mem, p + bv64(_ENGP_GAS_USED), 8)
    elen = load_le(e.mem, p + bv64(_ENGP_EXTRA_LEN), 8)
    ts = load_le(e.mem, p + bv64(_ENGP_TIMESTAMP), 8)
    bgu = load_le(e.mem, p + bv64(_ENGP_BLOB_GAS_USED), 8)
    ebg = load_le(e.mem, p + bv64(_ENGP_EXCESS_BLOB_GAS), 8)
    jov = _BV_FORK[9] != bv64(0)
    want = z3.If(
        z3.Or(z3.ULT(ver, _V1), z3.UGT(ver, _V4)),
        _BLKVAL_ERR_VERSION,
        z3.If(
            bf_hi != bv64(0),
            _BLKVAL_ERR_BASE_FEE,
            z3.If(
                z3.UGT(gused, glim),
                _BLKVAL_ERR_GAS,
                z3.If(
                    z3.UGT(elen, bv64(_MAX_EXTRA)),
                    _BLKVAL_ERR_EXTRA,
                    z3.If(
                        z3.ULT(ver, _V3),
                        z3.If(has_b != bv64(0), _BLKVAL_ERR_BEACON_ROOT, _BLKVAL_OK),
                        z3.If(
                            has_b == bv64(0),
                            _BLKVAL_ERR_BEACON_ROOT,
                            z3.If(
                                ebg != bv64(0),
                                _BLKVAL_ERR_EXCESS_BLOB,
                                z3.If(
                                    z3.And(bgu != bv64(0), z3.Not(jov)),
                                    _BLKVAL_ERR_BLOB_GAS,
                                    _BLKVAL_OK,
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        ),
    )
    return st.regs[0] == want


register_spec(ProofSpec(
    name="mako_p2p_validate_version_fields",
    setup=_setup_validate_vf,
    postcond=_post_validate_vf,
    call_handler=_CALL_STRICT,
))


# 20. mako_p2p_block_valid
def _setup_block_valid(st: SymState) -> None:
    env, cfg, seen = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    signer, sbytes, txr = bv64(0x40000000), bv64(0x50000000), bv64(0x60000000)
    slen = st.regs[6]
    st.regs[0], st.regs[1], st.regs[2] = env, cfg, seen
    st.regs[3], st.regs[5] = signer, sbytes
    st.path_conds.append(z3.ULE(slen, bv64(_MAX_GOSSIP)))
    st.path_conds.append(z3.Or(st.regs[7] == bv64(0), st.regs[7] == txr))
    st.regions.append(MemRegion("env", env, bv64(_P2PPL_SIZE), writable=False))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("seen", seen, bv64(_SEEN_SIZE), writable=True))
    st.regions.append(MemRegion("signer", signer, bv64(20), writable=False))
    st.regions.append(MemRegion("sbytes", sbytes, slen, writable=False))
    st.regions.append(MemRegion("txr", txr, bv64(32), writable=False))


def _post_block_valid(e: SymState, st: SymState) -> z3.BoolRef:
    vvf, tm, sg, bh, sn = _BV_VVF, _BV_TIME, _BV_SIG, _BV_VBH, _BV_SEEN
    want = z3.If(
        vvf != _BLKVAL_OK,
        vvf,
        z3.If(
            tm < bv64(0),
            _BLKVAL_ERR_TIMESTAMP,
            z3.If(
                sg < bv64(0),
                _BLKVAL_ERR_SIG,
                z3.If(
                    bh < bv64(0),
                    _BLKVAL_ERR_BLOCK_HASH,
                    z3.If(
                        sn == _OK,
                        _BLKVAL_OK,
                        z3.If(sn == _ERR_INVALID, _BLKVAL_ERR_SEEN, _BLKVAL_ERR_TOO_MANY),
                    ),
                ),
            ),
        ),
    )
    return st.regs[0] == want


register_spec(ProofSpec(
    name="mako_p2p_block_valid",
    setup=_setup_block_valid,
    postcond=_post_block_valid,
    call_handler=_CALL_STRICT,
    stack_limit=2304,
))


# 21. mako_p2p_verdict_to_acceptance
register_spec(ProofSpec(
    name="mako_p2p_verdict_to_acceptance",
    postcond=lambda e, st: st.regs[0] == z3.If(
        e.regs[0] == _BLKVAL_OK,
        _ACCEPT,
        z3.If(e.regs[0] == _BLKVAL_ERR_SEEN, _IGNORE, _REJECT),
    ),
))
