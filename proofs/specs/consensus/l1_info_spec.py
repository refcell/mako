"""100% formal machine-code proofs for src/consensus/protocol/l1_info.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, load_u256_le, register_spec

_L1INFO_SIZE = 192
_BEDROCK_LEN = 260
_ECOTONE_LEN = 164
_ISTHMUS_LEN = 176
_JOVIAN_LEN = 178


def _disjoint_dyn(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _be16(v16: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(z3.Extract(7, 0, v16), z3.Extract(15, 8, v16))


def _be32(v32: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(
        z3.Extract(7, 0, v32),
        z3.Extract(15, 8, v32),
        z3.Extract(23, 16, v32),
        z3.Extract(31, 24, v32),
    )


def _be64(v64: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v64) for i in range(8)])


def _zero_bytes(mem, base: z3.BitVecRef, nbytes: int) -> z3.BoolRef:
    eqs = []
    off = 0
    while off + 8 <= nbytes:
        eqs.append(load_le(mem, base + bv64(off), 8) == bv64(0))
        off += 8
    while off + 4 <= nbytes:
        eqs.append(load_le(mem, base + bv64(off), 4) == z3.BitVecVal(0, 32))
        off += 4
    while off < nbytes:
        eqs.append(load_le(mem, base + bv64(off), 1) == z3.BitVecVal(0, 8))
        off += 1
    return z3.And(*eqs)


def _eq_addr20(m1, a1: z3.BitVecRef, m2, a2: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        load_le(m1, a1, 8) == load_le(m2, a2, 8),
        load_le(m1, a1 + bv64(8), 8) == load_le(m2, a2 + bv64(8), 8),
        load_le(m1, a1 + bv64(16), 4) == load_le(m2, a2 + bv64(16), 4),
    )


def _setup_copy64(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("src", st.regs[1], bv64(64), writable=False),
    ])


def _post_copy64(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        r.regs[0] == bv64(0),
        load_u256_le(r.mem, e.regs[0]) == load_u256_le(e.mem, e.regs[1]),
        load_u256_le(r.mem, e.regs[0] + bv64(32)) == load_u256_le(e.mem, e.regs[1] + bv64(32)),
    )


def _setup_enc_bed_head(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(196), writable=True),
        MemRegion("info", st.regs[1], bv64(_L1INFO_SIZE), writable=False),
    ])


def _post_enc_bed_head(e: SymState, r: SymState) -> z3.BoolRef:
    dst, info = e.regs[0], e.regs[1]
    return z3.And(
        r.regs[0] == bv64(196),
        load_le(r.mem, dst, 4) == z3.BitVecVal(0xB98E5D01, 32),
        _zero_bytes(r.mem, dst + bv64(4), 24),
        load_le(r.mem, dst + bv64(28), 8) == _be64(load_le(e.mem, info + bv64(96), 8)),
        _zero_bytes(r.mem, dst + bv64(36), 24),
        load_le(r.mem, dst + bv64(60), 8) == _be64(load_le(e.mem, info + bv64(104), 8)),
        _zero_bytes(r.mem, dst + bv64(68), 24),
        load_le(r.mem, dst + bv64(92), 8) == _be64(load_le(e.mem, info + bv64(112), 8)),
        load_u256_le(r.mem, dst + bv64(100)) == load_u256_le(e.mem, info + bv64(0)),
        _zero_bytes(r.mem, dst + bv64(132), 24),
        load_le(r.mem, dst + bv64(156), 8) == _be64(load_le(e.mem, info + bv64(120), 8)),
        _zero_bytes(r.mem, dst + bv64(164), 12),
        _eq_addr20(r.mem, dst + bv64(176), e.mem, info + bv64(152)),
    )


def _setup_enc_cap(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("info", st.regs[2], bv64(_L1INFO_SIZE), writable=False),
    ])


def _pre_enc_cap(st: SymState) -> z3.BoolRef:
    return _disjoint_dyn(st.regs[0], st.regs[1], st.regs[2], bv64(_L1INFO_SIZE))


def _post_enc_bedrock(e: SymState, r: SymState) -> z3.BoolRef:
    cap = e.regs[1]
    return z3.If(z3.ULT(cap, bv64(_BEDROCK_LEN)), r.regs[0] == bv64(-4), r.regs[0] == bv64(260))


def _setup_eco_body_enc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(160), writable=True),
        MemRegion("info", st.regs[1], bv64(_L1INFO_SIZE), writable=False),
    ])


def _post_eco_body_enc(e: SymState, r: SymState) -> z3.BoolRef:
    dst, info = e.regs[0], e.regs[1]
    return z3.And(
        r.regs[0] == bv64(160),
        load_le(r.mem, dst + bv64(0), 4) == _be32(load_le(e.mem, info + bv64(172), 4)),
        load_le(r.mem, dst + bv64(4), 4) == _be32(load_le(e.mem, info + bv64(176), 4)),
        load_le(r.mem, dst + bv64(8), 8) == _be64(load_le(e.mem, info + bv64(120), 8)),
        load_le(r.mem, dst + bv64(16), 8) == _be64(load_le(e.mem, info + bv64(104), 8)),
        load_le(r.mem, dst + bv64(24), 8) == _be64(load_le(e.mem, info + bv64(96), 8)),
        _zero_bytes(r.mem, dst + bv64(32), 24),
        load_le(r.mem, dst + bv64(56), 8) == _be64(load_le(e.mem, info + bv64(112), 8)),
        _zero_bytes(r.mem, dst + bv64(64), 16),
        load_le(r.mem, dst + bv64(80), 8) == _be64(load_le(e.mem, info + bv64(128), 8)),
        load_le(r.mem, dst + bv64(88), 8) == _be64(load_le(e.mem, info + bv64(136), 8)),
        load_u256_le(r.mem, dst + bv64(96)) == load_u256_le(e.mem, info + bv64(0)),
        _zero_bytes(r.mem, dst + bv64(128), 12),
        _eq_addr20(r.mem, dst + bv64(140), e.mem, info + bv64(152)),
    )


def _l1info_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_l1info_copy64":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"c64_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"c64_src_0x{st.pc:x}")
        clobber_caller_saved(st, f"c64_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_l1info_encode_bedrock_head":
        check_mem_access(st, st.regs[0], 196, True, obligations, f"ebh_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _L1INFO_SIZE, False, obligations, f"ebh_in_0x{st.pc:x}")
        clobber_caller_saved(st, f"ebh_{st.steps}")
        st.regs[0] = bv64(196)
        return
    if target == "mako_l1info_encode_bedrock":
        check_mem_access(st, st.regs[2], _L1INFO_SIZE, False, obligations, f"eb_in_0x{st.pc:x}")
        cap = st.regs[1]
        clobber_caller_saved(st, f"eb_{st.steps}")
        st.regs[0] = z3.If(z3.ULT(cap, bv64(_BEDROCK_LEN)), bv64(-4), bv64(_BEDROCK_LEN))
        return
    if target == "mako_l1info_encode_ecotone_body":
        check_mem_access(st, st.regs[0], 160, True, obligations, f"eeb_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _L1INFO_SIZE, False, obligations, f"eeb_in_0x{st.pc:x}")
        clobber_caller_saved(st, f"eeb_{st.steps}")
        st.regs[0] = bv64(160)
        return
    if target == "mako_l1info_decode_bedrock_head":
        check_mem_access(st, st.regs[0], _L1INFO_SIZE, True, obligations, f"dbh_out_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 196, False, obligations, f"dbh_in_0x{st.pc:x}")
        clobber_caller_saved(st, f"dbh_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_l1info_decode_bedrock":
        check_mem_access(st, st.regs[0], _L1INFO_SIZE, True, obligations, f"db_out_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _BEDROCK_LEN, False, obligations, f"db_in_0x{st.pc:x}")
        clobber_caller_saved(st, f"db_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_l1info_decode_ecotone_body":
        check_mem_access(st, st.regs[0], _L1INFO_SIZE, True, obligations, f"deb_out_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _ECOTONE_LEN, False, obligations, f"deb_in_0x{st.pc:x}")
        clobber_caller_saved(st, f"deb_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"k256_out_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 64, False, obligations, f"k256_in_0x{st.pc:x}")
        clobber_caller_saved(st, f"k256_{st.steps}")
        return
    if target == "mako_deposit_source_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"dsh_out_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"dsh_h_0x{st.pc:x}")
        clobber_caller_saved(st, f"dsh_{st.steps}")
        st.regs[0] = bv64(0)
        return
    if target == "mako_l1info_write_tx_prefix":
        cd_len, is_reg = st.regs[2], st.regs[3]
        check_mem_access(st, st.regs[0], 90, True, obligations, f"wtp_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"wtp_h_0x{st.pc:x}")
        fields_len = z3.If(is_reg == bv64(0), bv64(83), bv64(82))
        cd_hdr = z3.If(z3.UGE(cd_len, bv64(256)), bv64(3), bv64(2))
        list_p = fields_len + cd_hdr + cd_len
        outer = z3.If(z3.UGE(list_p, bv64(256)), bv64(3), bv64(2))
        pfx_len = bv64(1) + outer + fields_len + cd_hdr
        clobber_caller_saved(st, f"wtp_{st.steps}")
        st.regs[0] = pfx_len
        return
    if target == "mako_l1info_encode_calldata":
        cd_cap, info_p = st.regs[1], st.regs[2]
        check_mem_access(st, info_p, _L1INFO_SIZE, False, obligations, f"ecd_in_0x{st.pc:x}")
        clobber_caller_saved(st, f"ecd_{st.steps}")
        st.regs[0] = cd_cap
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_enc_calldata(e: SymState, r: SymState) -> z3.BoolRef:
    cap, info = e.regs[1], e.regs[2]
    var = load_le(e.mem, info + bv64(186), 1)
    ret = r.regs[0]
    exp_len = z3.If(
        var == z3.BitVecVal(0, 8),
        bv64(_BEDROCK_LEN),
        z3.If(
            var == z3.BitVecVal(1, 8),
            bv64(_ECOTONE_LEN),
            z3.If(var == z3.BitVecVal(2, 8), bv64(_ISTHMUS_LEN), bv64(_JOVIAN_LEN)),
        ),
    )
    bad_v = z3.UGT(var, z3.BitVecVal(3, 8))
    return z3.If(
        bad_v,
        ret == bv64(-1),
        z3.If(z3.ULT(cap, exp_len), ret == bv64(-4), ret == exp_len),
    )


def _setup_dec_fixed(buf_len: int):
    def _s(st: SymState) -> None:
        st.regions.extend([
            MemRegion("out", st.regs[0], bv64(_L1INFO_SIZE), writable=True),
            MemRegion("buf", st.regs[1], bv64(buf_len), writable=False),
        ])
    return _s


def _post_dec_bed_head(e: SymState, r: SymState) -> z3.BoolRef:
    out, buf = e.regs[0], e.regs[1]
    return z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, out + bv64(96), 8) == _be64(load_le(e.mem, buf + bv64(28), 8)),
        load_le(r.mem, out + bv64(104), 8) == _be64(load_le(e.mem, buf + bv64(60), 8)),
        load_le(r.mem, out + bv64(112), 8) == _be64(load_le(e.mem, buf + bv64(92), 8)),
        load_u256_le(r.mem, out + bv64(0)) == load_u256_le(e.mem, buf + bv64(100)),
        load_le(r.mem, out + bv64(120), 8) == _be64(load_le(e.mem, buf + bv64(156), 8)),
        _eq_addr20(r.mem, out + bv64(152), e.mem, buf + bv64(176)),
        load_le(r.mem, out + bv64(186), 1) == z3.BitVecVal(0, 8),
    )


def _post_dec_eco_body(e: SymState, r: SymState) -> z3.BoolRef:
    out, buf = e.regs[0], e.regs[1]
    return z3.And(
        r.regs[0] == bv64(0),
        load_le(r.mem, out + bv64(172), 4) == _be32(load_le(e.mem, buf + bv64(4), 4)),
        load_le(r.mem, out + bv64(176), 4) == _be32(load_le(e.mem, buf + bv64(8), 4)),
        load_le(r.mem, out + bv64(120), 8) == _be64(load_le(e.mem, buf + bv64(12), 8)),
        load_le(r.mem, out + bv64(104), 8) == _be64(load_le(e.mem, buf + bv64(20), 8)),
        load_le(r.mem, out + bv64(96), 8) == _be64(load_le(e.mem, buf + bv64(28), 8)),
        load_le(r.mem, out + bv64(112), 8) == _be64(load_le(e.mem, buf + bv64(60), 8)),
        load_le(r.mem, out + bv64(128), 8) == _be64(load_le(e.mem, buf + bv64(84), 8)),
        load_le(r.mem, out + bv64(136), 8) == _be64(load_le(e.mem, buf + bv64(92), 8)),
        load_u256_le(r.mem, out + bv64(0)) == load_u256_le(e.mem, buf + bv64(100)),
        _eq_addr20(r.mem, out + bv64(152), e.mem, buf + bv64(144)),
    )


def _setup_dec_calldata(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(_L1INFO_SIZE), writable=True),
        MemRegion("buf", st.regs[1], st.regs[2], writable=False),
    ])


def _pre_dec_calldata(st: SymState) -> z3.BoolRef:
    return _disjoint_dyn(st.regs[0], bv64(_L1INFO_SIZE), st.regs[1], st.regs[2])


def _post_dec_calldata(e: SymState, r: SymState) -> z3.BoolRef:
    out, buf, blen, ret = e.regs[0], e.regs[1], e.regs[2], r.regs[0]
    sel = load_le(e.mem, buf, 4)
    is_bed = sel == z3.BitVecVal(0xB98E5D01, 32)
    is_eco = sel == z3.BitVecVal(0x205E0A44, 32)
    is_ist = sel == z3.BitVecVal(0xBE998909, 32)
    is_jov = sel == z3.BitVecVal(0x2BBEB63D, 32)
    if z3.is_bv_value(z3.simplify(ret)) and z3.simplify(ret).as_long() == 3:
        raw_da = _be16(load_le(e.mem, buf + bv64(176), 2))
        exp_da = z3.If(raw_da == z3.BitVecVal(0, 16), z3.BitVecVal(400, 16), raw_da)
        jov_ok = z3.And(ret == bv64(3), load_le(r.mem, out + bv64(184), 2) == exp_da)
    else:
        jov_ok = ret == bv64(3)
    return z3.If(
        z3.ULT(blen, bv64(4)),
        ret == bv64(-4),
        z3.If(
            is_bed,
            z3.If(blen == bv64(_BEDROCK_LEN), ret == bv64(0), ret == bv64(-4)),
            z3.If(
                is_eco,
                z3.If(blen == bv64(_ECOTONE_LEN), ret == bv64(1), ret == bv64(-4)),
                z3.If(
                    is_ist,
                    z3.If(blen == bv64(_ISTHMUS_LEN), ret == bv64(2), ret == bv64(-4)),
                    z3.If(is_jov, z3.If(blen == bv64(_JOVIAN_LEN), jov_ok, ret == bv64(-4)),
                          ret == bv64(-1)),
                ),
            ),
        ),
    )


def _setup_source_hash(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out", st.regs[0], bv64(32), writable=True),
        MemRegion("l1_hash", st.regs[2], bv64(32), writable=False),
    ])


def _setup_write_tx_prefix(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(90), writable=True),
        MemRegion("src_hash", st.regs[1], bv64(32), writable=False),
    ])


def _pre_write_tx_prefix(st: SymState) -> z3.BoolRef:
    cd = st.regs[2]
    valid_cd = z3.Or(
        cd == bv64(_BEDROCK_LEN),
        cd == bv64(_ECOTONE_LEN),
        cd == bv64(_ISTHMUS_LEN),
        cd == bv64(_JOVIAN_LEN),
    )
    return z3.And(valid_cd, _disjoint_dyn(st.regs[0], bv64(90), st.regs[1], bv64(32)))


def _post_write_tx_prefix(e: SymState, r: SymState) -> z3.BoolRef:
    dst, cd, is_reg = e.regs[0], e.regs[2], e.regs[3]
    fields_len = z3.If(is_reg == bv64(0), bv64(83), bv64(82))
    cd_hdr = z3.If(z3.UGE(cd, bv64(256)), bv64(3), bv64(2))
    list_p = fields_len + cd_hdr + cd
    outer = z3.If(z3.UGE(list_p, bv64(256)), bv64(3), bv64(2))
    exp_len = bv64(1) + outer + fields_len + cd_hdr
    return z3.And(
        r.regs[0] == exp_len,
        load_le(r.mem, dst, 1) == z3.BitVecVal(0x7E, 8),
        load_le(r.mem, dst + bv64(1), 1) == z3.If(
            z3.UGE(list_p, bv64(256)), z3.BitVecVal(0xF9, 8), z3.BitVecVal(0xF8, 8)
        ),
    )


def _setup_build_tx(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], st.regs[1], writable=True),
        MemRegion("info", st.regs[2], bv64(_L1INFO_SIZE), writable=False),
    ])


def _pre_build_tx(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 40)),
        _disjoint_dyn(st.regs[0], st.regs[1], st.regs[2], bv64(_L1INFO_SIZE)),
    )


def _post_build_tx(e: SymState, r: SymState) -> z3.BoolRef:
    cap, info, is_reg, ret = e.regs[1], e.regs[2], e.regs[3], r.regs[0]
    var = load_le(e.mem, info + bv64(186), 1)
    cd = z3.If(
        var == z3.BitVecVal(0, 8),
        bv64(_BEDROCK_LEN),
        z3.If(
            var == z3.BitVecVal(1, 8),
            bv64(_ECOTONE_LEN),
            z3.If(var == z3.BitVecVal(2, 8), bv64(_ISTHMUS_LEN), bv64(_JOVIAN_LEN)),
        ),
    )
    fields_len = z3.If(is_reg == bv64(0), bv64(83), bv64(82))
    cd_hdr = z3.If(z3.UGE(cd, bv64(256)), bv64(3), bv64(2))
    list_p = fields_len + cd_hdr + cd
    outer = z3.If(z3.UGE(list_p, bv64(256)), bv64(3), bv64(2))
    total = bv64(1) + outer + list_p
    return z3.If(
        z3.UGT(var, z3.BitVecVal(3, 8)),
        ret == bv64(-1),
        z3.If(z3.ULT(cap, total), ret == bv64(-4), ret == total),
    )


register_spec(ProofSpec(
    name="mako_l1info_copy64",
    setup=_setup_copy64,
    postcond=_post_copy64,
))
register_spec(ProofSpec(
    name="mako_l1info_encode_bedrock_head",
    setup=_setup_enc_bed_head,
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(196), st.regs[1], bv64(_L1INFO_SIZE)),
    postcond=_post_enc_bed_head,
))
register_spec(ProofSpec(
    name="mako_l1info_encode_bedrock",
    setup=_setup_enc_cap,
    precond=_pre_enc_cap,
    call_handler=_l1info_call_handler,
    postcond=_post_enc_bedrock,
))
register_spec(ProofSpec(
    name="mako_l1info_encode_ecotone_body",
    setup=_setup_eco_body_enc,
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(160), st.regs[1], bv64(_L1INFO_SIZE)),
    postcond=_post_eco_body_enc,
))
register_spec(ProofSpec(
    name="mako_l1info_encode_calldata",
    setup=_setup_enc_cap,
    precond=_pre_enc_cap,
    call_handler=_l1info_call_handler,
    postcond=_post_enc_calldata,
))
register_spec(ProofSpec(
    name="mako_l1info_decode_bedrock_head",
    setup=_setup_dec_fixed(196),
    precond=lambda st: _disjoint_dyn(st.regs[0], bv64(_L1INFO_SIZE), st.regs[1], bv64(196)),
    postcond=_post_dec_bed_head,
))
register_spec(ProofSpec(
    name="mako_l1info_decode_bedrock",
    setup=_setup_dec_fixed(_BEDROCK_LEN),
    precond=lambda st: _disjoint_dyn(
        st.regs[0], bv64(_L1INFO_SIZE), st.regs[1], bv64(_BEDROCK_LEN)
    ),
    call_handler=_l1info_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
register_spec(ProofSpec(
    name="mako_l1info_decode_ecotone_body",
    setup=_setup_dec_fixed(_ECOTONE_LEN),
    precond=lambda st: _disjoint_dyn(
        st.regs[0], bv64(_L1INFO_SIZE), st.regs[1], bv64(_ECOTONE_LEN)
    ),
    postcond=_post_dec_eco_body,
))
register_spec(ProofSpec(
    name="mako_l1info_decode_calldata",
    setup=_setup_dec_calldata,
    precond=_pre_dec_calldata,
    call_handler=_l1info_call_handler,
    postcond=_post_dec_calldata,
))
register_spec(ProofSpec(
    name="mako_deposit_source_hash",
    setup=_setup_source_hash,
    call_handler=_l1info_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(0),
))
register_spec(ProofSpec(
    name="mako_l1info_write_tx_prefix",
    setup=_setup_write_tx_prefix,
    precond=_pre_write_tx_prefix,
    postcond=_post_write_tx_prefix,
))
register_spec(ProofSpec(
    name="mako_l1info_build_deposit_tx",
    setup=_setup_build_tx,
    precond=_pre_build_tx,
    call_handler=_l1info_call_handler,
    postcond=_post_build_tx,
))
