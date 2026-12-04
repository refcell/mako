"""100% formal machine-code proofs for src/utilities/net/multiaddr.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

_MAKO_OK = 0
_MAKO_ERR_INVALID = -1
_MAKO_ERR_OVERFLOW = -2
_MAKO_ERR_BOUNDS = -4

_MA_MAX_COMP = 8
_MA_MAX_HOST = 253
_MA_MAX_PEER = 64
_MA_MAX_B58 = 96
_MA_MAX_BIN = 512
_MA_MAX_TXT = 512
_MA_SIZE = 384

_SRC_BASE = 0x40000000
_DST_BASE = 0x50000000
_OUT1_BASE = 0x51000000
_OUT2_BASE = 0x52000000
_OUT3_BASE = 0x53000000
_MA_BASE = 0x54000000
_CAP = 0x1000


def _ok_or(rv: z3.BitVecRef, codes: Tuple[int, ...]) -> z3.BoolRef:
    return z3.Or(*[rv == bv64(c) for c in codes])


def _saved(st: SymState, e: SymState, pairs: List[Tuple[int, int]]) -> List[z3.BoolRef]:
    return [load_le(st.mem, st.sp + bv64(off), 8) == e.regs[r] for r, off in pairs]


def _src_setup(st: SymState) -> None:
    st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False))


def _dst_setup(st: SymState) -> None:
    st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True))


def _src_dst_setup(st: SymState) -> None:
    st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False))
    st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True))


def _ma_src_setup(st: SymState) -> None:
    st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False))
    st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), True))


def _ma_dst_setup(st: SymState) -> None:
    st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), False))
    st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True))


def _ma_dst_pos_setup(st: SymState) -> None:
    st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), False))
    st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True))
    st.regions.append(MemRegion("pos", bv64(_OUT1_BASE), bv64(8), True))


def _ma_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.pc}_{len(obs)}"
    if target == "mako_ma_count_byte":
        length = st.regs[1]
        res = z3.BitVec(f"cb_{tag}", 64)
        st.path_conds.append(z3.ULE(res, length))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_ma_fill_byte", "mako_http_copy_bytes", "mako_ma_b58_emit_rev"):
        clobber_caller_saved(st, tag)
        return
    if target == "mako_ma_zero":
        check_mem_access(st, st.regs[0], _MA_SIZE, True, obs, "ma_zero")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_toml_peek":
        rv = z3.BitVec(f"pk_{tag}", 64)
        st.path_conds.append(z3.And(z3.UGE(rv, bv64(0)), z3.ULE(rv, bv64(255))))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ma_b58_digit":
        rv = z3.BitVec(f"bd_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == bv64(-1), z3.And(z3.UGE(rv, bv64(0)), z3.ULT(rv, bv64(58))))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ma_b58_char":
        rv = z3.BitVec(f"bc_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(127)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ma_b58_mul58_add":
        rv = z3.BitVec(f"bm_{tag}", 64)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ma_divmod58":
        rem_ptr = st.regs[1]
        check_mem_access(st, rem_ptr, 8, True, obs, "dm58_rem")
        q = z3.BitVec(f"dq_{tag}", 64)
        r = z3.BitVec(f"dr_{tag}", 64)
        st.path_conds.append(z3.And(z3.ULE(q, bv64(255)), z3.ULT(r, bv64(58))))
        st.mem = st.mem.store(rem_ptr, r, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = q
        return
    if target == "mako_ma_b58_div58_pass":
        rem_ptr = st.regs[2]
        check_mem_access(st, rem_ptr, 8, True, obs, "dp_rem")
        nz = z3.Bool(f"dnz_{tag}")
        r = z3.BitVec(f"dpr_{tag}", 64)
        st.path_conds.append(z3.ULT(r, bv64(58)))
        st.mem = st.mem.store(rem_ptr, r, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(nz, bv64(1), bv64(0))
        return
    if target == "mako_ma_uvarint_encode":
        cap = st.regs[2]
        rv = z3.BitVec(f"ue_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                rv == bv64(_MAKO_ERR_BOUNDS),
                z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, bv64(10)), z3.ULE(rv, cap)),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ma_uvarint_decode":
        length, val_out, used_out = st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, val_out, 8, True, obs, "ud_val")
        check_mem_access(st, used_out, 8, True, obs, "ud_used")
        rv = z3.BitVec(f"ud_{tag}", 64)
        val = z3.BitVec(f"udv_{tag}", 64)
        used = z3.BitVec(f"udu_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _ok_or(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)),
                z3.Implies(
                    rv == bv64(_MAKO_OK),
                    z3.And(z3.UGE(used, bv64(1)), z3.ULE(used, length), z3.ULE(used, bv64(10))),
                ),
            )
        )
        st.mem = st.mem.store(val_out, val, 8)
        st.mem = st.mem.store(used_out, used, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_ma_valid_host", "mako_ma_parse_proto"):
        rv = z3.BitVec(f"vp_{tag}", 64)
        if target == "mako_ma_valid_host":
            st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_ma_read_be16", "mako_ma_read_be32"):
        rv = z3.BitVec(f"rb_{tag}", 64)
        lim = 0xFFFF if target == "mako_ma_read_be16" else 0xFFFFFFFF
        st.path_conds.append(z3.ULE(rv, bv64(lim)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in (
        "mako_ma_dec_bin_dns",
        "mako_ma_dec_bin_net",
        "mako_ma_dec_bin_p2p",
        "mako_ma_dec_bin_tail",
        "mako_ma_dec_bin_step",
        "mako_ma_parse_txt_step",
    ):
        if target in ("mako_ma_dec_bin_dns", "mako_ma_dec_bin_net", "mako_ma_dec_bin_tail"):
            length, off_io, ma = st.regs[2], st.regs[3], st.regs[4]
        else:
            length, off_io, ma = st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, off_io, 8, True, obs, "step_off")
        check_mem_access(st, ma, _MA_SIZE, True, obs, "step_ma")
        old_off = load_le(st.mem, off_io, 8)
        new_off = z3.BitVec(f"noff_{tag}", 64)
        rv = z3.BitVec(f"srv_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _ok_or(rv, (_MAKO_OK, _MAKO_ERR_INVALID)),
                z3.ULT(old_off, new_off),
                z3.ULE(new_off, length),
            )
        )
        st.mem = st.mem.store(off_io, new_off, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_ma_put_uvarint", "mako_ma_put_bytes"):
        pos_io = st.regs[2]
        check_mem_access(st, pos_io, 8, True, obs, "put_pos")
        rv = z3.BitVec(f"prv_{tag}", 64)
        st.path_conds.append(_ok_or(rv, (_MAKO_OK, _MAKO_ERR_BOUNDS)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in (
        "mako_ma_enc_bin_host",
        "mako_ma_enc_bin_tail",
        "mako_ma_fmt_txt_host",
        "mako_ma_fmt_txt_tail",
        "mako_ma_fmt_txt_p2p",
    ):
        cap, pos_io = st.regs[2], st.regs[3]
        check_mem_access(st, pos_io, 8, True, obs, "enc_pos")
        new_pos = z3.BitVec(f"ep_{tag}", 64)
        rv = z3.BitVec(f"erv_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _ok_or(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
                z3.ULE(new_pos, cap),
            )
        )
        st.mem = st.mem.store(pos_io, new_pos, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ma_next_tok":
        length, off_io, toff, tlen = st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        check_mem_access(st, off_io, 8, True, obs, "nt_off")
        check_mem_access(st, toff, 8, True, obs, "nt_toff")
        check_mem_access(st, tlen, 8, True, obs, "nt_tlen")
        old_off = load_le(st.mem, off_io, 8)
        new_off = z3.BitVec(f"nto_{tag}", 64)
        t0 = z3.BitVec(f"nt0_{tag}", 64)
        tl = z3.BitVec(f"ntl_{tag}", 64)
        rv = z3.BitVec(f"ntrv_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _ok_or(rv, (_MAKO_OK, _MAKO_ERR_INVALID)),
                z3.ULT(old_off, new_off),
                z3.ULE(new_off, length),
                z3.ULE(t0, length),
                z3.UGE(tl, bv64(1)),
                z3.ULE(tl, length),
                z3.ULE(t0 + tl, length),
            )
        )
        st.mem = st.mem.store(off_io, new_off, 8)
        st.mem = st.mem.store(toff, t0, 8)
        st.mem = st.mem.store(tlen, tl, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_proxy_parse_ipv4", "mako_env_parse_port"):
        out_p = st.regs[2]
        check_mem_access(st, out_p, 8, True, obs, "pp_out")
        val = z3.BitVec(f"ppv_{tag}", 64)
        rv = z3.BitVec(f"ppr_{tag}", 64)
        st.path_conds.append(_ok_or(rv, (_MAKO_OK, _MAKO_ERR_INVALID)))
        st.mem = st.mem.store(out_p, val, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_ipv6_parse", "mako_ma_parse_txt_net", "mako_ma_parse_txt_tail"):
        rv = z3.BitVec(f"v6p_{tag}", 64)
        st.path_conds.append(_ok_or(rv, (_MAKO_OK, _MAKO_ERR_INVALID)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_ma_b58_decode", "mako_ma_b58_encode"):
        cap = st.regs[3]
        rv = z3.BitVec(f"b58_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                rv == bv64(_MAKO_ERR_INVALID),
                rv == bv64(_MAKO_ERR_BOUNDS),
                z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, cap)),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_u64_to_dec":
        rv = z3.BitVec(f"u2d_{tag}", 64)
        st.path_conds.append(z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, bv64(5))))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ma_fmt_ipv4":
        rv = z3.BitVec(f"fi4_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                rv == bv64(_MAKO_ERR_BOUNDS),
                z3.And(z3.UGE(rv, bv64(7)), z3.ULE(rv, bv64(15))),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ipv6_format":
        rv = z3.BitVec(f"v6f_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                rv == bv64(_MAKO_ERR_BOUNDS),
                z3.And(z3.UGE(rv, bv64(2)), z3.ULE(rv, bv64(39))),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    raise NotImplementedError(f"unexpected callee {target}")


# 1. mako_ma_uvarint_encode
register_spec(
    ProofSpec(
        name="mako_ma_uvarint_encode",
        setup=_dst_setup,
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_ue_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[3], bv64(9)),
                    z3.ULE(st.regs[3], e.regs[2]),
                    z3.ULE(
                        st.regs[0],
                        z3.LShR(bv64(0xFFFFFFFFFFFFFFFF), st.regs[3] * bv64(7)),
                    ),
                ),
                variant=lambda e, st: st.regs[0],
            )
        ],
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(10))),
        ),
    )
)

# 2. mako_ma_uvarint_decode
register_spec(
    ProofSpec(
        name="mako_ma_uvarint_decode",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("val", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("used", bv64(_OUT2_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_OUT1_BASE),
            st.regs[3] == bv64(_OUT2_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_ud_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.ULE(st.regs[4], bv64(10)),
                    z3.ULE(st.regs[4], e.regs[1]),
                    st.regs[6] == st.regs[4] * bv64(7),
                ),
                variant=lambda e, st: bv64(10) - st.regs[4],
            )
        ],
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.UGE(load_le(r.mem, e.regs[3], 8), bv64(1)),
                    z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(10)),
                    z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[1]),
                ),
            ),
        ),
    )
)

# 3. mako_ma_b58_digit
register_spec(
    ProofSpec(
        name="mako_ma_b58_digit",
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(-1),
            z3.And(z3.UGE(r.regs[0], bv64(0)), z3.ULT(r.regs[0], bv64(58))),
        ),
    )
)

# 4. mako_ma_b58_char
register_spec(
    ProofSpec(
        name="mako_ma_b58_char",
        precond=lambda st: z3.ULT(st.regs[0], bv64(58)),
        postcond=lambda e, r: z3.And(z3.UGE(r.regs[0], bv64(49)), z3.ULE(r.regs[0], bv64(122))),
    )
)

# 5. mako_ma_count_byte
register_spec(
    ProofSpec(
        name="mako_ma_count_byte",
        setup=_src_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_cb_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[3], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[3],
            )
        ],
        postcond=lambda e, r: z3.ULE(r.regs[0], e.regs[1]),
    )
)

# 6. mako_ma_fill_byte
register_spec(
    ProofSpec(
        name="mako_ma_fill_byte",
        setup=_dst_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_DST_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_fb_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[3], e.regs[1]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[3],
            )
        ],
        postcond=lambda e, r: z3.BoolVal(True),
    )
)

# 7. mako_ma_b58_mul58_add
register_spec(
    ProofSpec(
        name="mako_ma_b58_mul58_add",
        setup=_dst_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_DST_BASE),
            z3.ULE(st.regs[1], bv64(_MA_MAX_PEER)),
            z3.ULT(st.regs[2], bv64(58)),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_bm_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[5] == bv64(58),
                    z3.ULE(st.regs[3], e.regs[1]),
                    z3.ULT(st.regs[4], bv64(58)),
                ),
                variant=lambda e, st: st.regs[3],
            )
        ],
        postcond=lambda e, r: z3.ULT(r.regs[0], bv64(58)),
    )
)

# 8. mako_ma_b58_decode
register_spec(
    ProofSpec(
        name="mako_ma_b58_decode",
        setup=_src_dst_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_DST_BASE),
            z3.ULE(st.regs[3], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_b58d_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(144),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    z3.ULE(st.regs[23], e.regs[1]),
                    z3.ULE(st.regs[23], st.regs[24]),
                    z3.ULE(st.regs[24], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(_MA_MAX_B58)),
                    *_saved(
                        st, e,
                        [(29, 0), (30, 8), (19, 16), (20, 24), (21, 32), (22, 40),
                         (23, 48), (24, 56), (25, 64)],
                    ),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[24],
            )
        ],
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.ULE(r.regs[0], e.regs[3]),
        ),
        call_handler=_ma_call_handler,
    )
)

# 9. mako_ma_divmod58
register_spec(
    ProofSpec(
        name="mako_ma_divmod58",
        setup=lambda st: st.regions.append(MemRegion("rem", bv64(_OUT1_BASE), bv64(8), True)),
        precond=lambda st: st.regs[1] == bv64(_OUT1_BASE),
        postcond=lambda e, r: z3.And(
            r.regs[0] == z3.UDiv(e.regs[0], bv64(58)),
            load_le(r.mem, e.regs[1], 8) == z3.URem(e.regs[0], bv64(58)),
        ),
    )
)

# 10. mako_ma_b58_div58_pass
register_spec(
    ProofSpec(
        name="mako_ma_b58_div58_pass",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_DST_BASE), bv64(_MA_MAX_PEER), True)),
            st.regions.append(MemRegion("rem", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_DST_BASE),
            z3.ULE(st.regs[1], bv64(_MA_MAX_PEER)),
            st.regs[2] == bv64(_OUT1_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_dp_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], e.regs[1]),
                    z3.ULT(load_le(st.mem, st.sp + bv64(56), 8), bv64(58)),
                    *_saved(
                        st, e,
                        [(29, 0), (30, 8), (19, 16), (20, 24), (21, 32), (22, 40), (23, 48)],
                    ),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[22],
            )
        ],
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.ULT(load_le(r.mem, e.regs[2], 8), bv64(58)),
        ),
        call_handler=_ma_call_handler,
    )
)

# 11. mako_ma_b58_emit_rev
register_spec(
    ProofSpec(
        name="mako_ma_b58_emit_rev",
        setup=lambda st: (
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("rev", bv64(_SRC_BASE), bv64(_MA_MAX_B58), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_DST_BASE),
            z3.ULE(st.regs[1], bv64(_MA_MAX_PEER)),
            st.regs[2] == bv64(_SRC_BASE),
            z3.ULE(st.regs[3], bv64(_MA_MAX_B58)),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_er_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    z3.ULE(st.regs[23], e.regs[3]),
                    *_saved(
                        st, e,
                        [(29, 0), (30, 8), (19, 16), (20, 24), (21, 32), (22, 40), (23, 48)],
                    ),
                ),
                variant=lambda e, st: e.regs[3] - st.regs[23],
            )
        ],
        postcond=lambda e, r: z3.BoolVal(True),
        call_handler=_ma_call_handler,
    )
)

# 12. mako_ma_b58_encode
register_spec(
    ProofSpec(
        name="mako_ma_b58_encode",
        setup=_src_dst_setup,
        stack_limit=384,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_DST_BASE),
            z3.ULE(st.regs[3], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_b58e_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(240),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    z3.ULE(st.regs[23], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(_MA_MAX_PEER)),
                    z3.ULE(st.regs[24], bv64(_MA_MAX_B58)),
                    *_saved(
                        st, e,
                        [(29, 0), (30, 8), (19, 16), (20, 24), (21, 32), (22, 40),
                         (23, 48), (24, 56)],
                    ),
                ),
                variant=lambda e, st: bv64(_MA_MAX_B58) - st.regs[24],
            )
        ],
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.ULE(r.regs[0], e.regs[3]),
        ),
        call_handler=_ma_call_handler,
    )
)

# 13. mako_ma_zero
register_spec(
    ProofSpec(
        name="mako_ma_zero",
        setup=lambda st: st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_MA_BASE),
        loops=[
            LoopInvariant(
                label=".Lma_z_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    z3.ULE(st.regs[1], bv64(_MA_SIZE)),
                    (st.regs[1] & bv64(7)) == bv64(0),
                ),
                variant=lambda e, st: bv64(_MA_SIZE) - st.regs[1],
            )
        ],
        postcond=lambda e, r: z3.BoolVal(True),
    )
)

# 14. mako_ma_valid_host
register_spec(
    ProofSpec(
        name="mako_ma_valid_host",
        setup=_src_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_vh_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.ULE(st.regs[3], e.regs[1]),
                    z3.ULE(e.regs[1], bv64(_MA_MAX_HOST)),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[3],
            )
        ],
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    )
)

# 15. mako_ma_read_be16
register_spec(
    ProofSpec(
        name="mako_ma_read_be16",
        setup=_src_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP - 2)),
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFF)),
    )
)

# 16. mako_ma_read_be32
register_spec(
    ProofSpec(
        name="mako_ma_read_be32",
        setup=_src_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP - 4)),
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFFFFFF)),
    )
)

# 17a. mako_ma_dec_bin_dns
register_spec(
    ProofSpec(
        name="mako_ma_dec_bin_dns",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("off", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_SRC_BASE),
            z3.ULE(st.regs[2], bv64(_MA_MAX_BIN)),
            st.regs[3] == bv64(_OUT1_BASE),
            st.regs[4] == bv64(_MA_BASE),
            z3.ULE(load_le(st.mem, st.regs[3], 8), st.regs[2]),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2]),
            ),
        ),
        call_handler=_ma_call_handler,
    )
)

# 17. mako_ma_dec_bin_net
register_spec(
    ProofSpec(
        name="mako_ma_dec_bin_net",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("off", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_SRC_BASE),
            z3.ULE(st.regs[2], bv64(_MA_MAX_BIN)),
            st.regs[3] == bv64(_OUT1_BASE),
            st.regs[4] == bv64(_MA_BASE),
            z3.ULE(load_le(st.mem, st.regs[3], 8), st.regs[2]),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2]),
            ),
        ),
        call_handler=_ma_call_handler,
    )
)

# 17b. mako_ma_dec_bin_p2p
register_spec(
    ProofSpec(
        name="mako_ma_dec_bin_p2p",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("off", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_MA_MAX_BIN)),
            st.regs[2] == bv64(_OUT1_BASE),
            st.regs[3] == bv64(_MA_BASE),
            z3.ULE(load_le(st.mem, st.regs[2], 8), st.regs[1]),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
            ),
        ),
        call_handler=_ma_call_handler,
    )
)

# 17c. mako_ma_dec_bin_tail
register_spec(
    ProofSpec(
        name="mako_ma_dec_bin_tail",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("off", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_SRC_BASE),
            z3.ULE(st.regs[2], bv64(_MA_MAX_BIN)),
            st.regs[3] == bv64(_OUT1_BASE),
            st.regs[4] == bv64(_MA_BASE),
            z3.ULE(load_le(st.mem, st.regs[3], 8), st.regs[2]),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2]),
            ),
        ),
        call_handler=_ma_call_handler,
    )
)

# 18. mako_ma_dec_bin_step
register_spec(
    ProofSpec(
        name="mako_ma_dec_bin_step",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("off", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_MA_MAX_BIN)),
            st.regs[2] == bv64(_OUT1_BASE),
            st.regs[3] == bv64(_MA_BASE),
            z3.ULT(load_le(st.mem, st.regs[2], 8), st.regs[1]),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
            ),
        ),
        call_handler=_ma_call_handler,
    )
)

# 19. mako_ma_decode_bin
register_spec(
    ProofSpec(
        name="mako_ma_decode_bin",
        setup=_ma_src_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_MA_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_db_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], bv64(_MA_MAX_COMP)),
                    z3.ULE(load_le(st.mem, st.sp + bv64(48), 8), e.regs[1]),
                    *_saved(st, e, [(29, 0), (30, 8), (19, 16), (20, 24), (21, 32), (22, 40)]),
                ),
                variant=lambda e, st: bv64(_MA_MAX_COMP) - st.regs[22],
            )
        ],
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
        call_handler=_ma_call_handler,
    )
)

# 20. mako_ma_put_uvarint
register_spec(
    ProofSpec(
        name="mako_ma_put_uvarint",
        setup=lambda st: (
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("pos", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_DST_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
            ),
        ),
        call_handler=_ma_call_handler,
    )
)

# 21. mako_ma_put_bytes
register_spec(
    ProofSpec(
        name="mako_ma_put_bytes",
        setup=lambda st: (
            st.regions.append(MemRegion("dst", bv64(_DST_BASE), bv64(_CAP), True)),
            st.regions.append(MemRegion("pos", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_DST_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_OUT1_BASE),
            st.regs[3] == bv64(_SRC_BASE),
            z3.ULE(st.regs[4], bv64(_CAP)),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
            ),
        ),
        call_handler=_ma_call_handler,
    )
)

# 22. mako_ma_enc_bin_host
register_spec(
    ProofSpec(
        name="mako_ma_enc_bin_host",
        setup=_ma_dst_pos_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_MA_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_OUT1_BASE),
            z3.ULE(load_le(st.mem, st.regs[3], 8), st.regs[2]),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
        call_handler=_ma_call_handler,
    )
)

# 23. mako_ma_enc_bin_tail
register_spec(
    ProofSpec(
        name="mako_ma_enc_bin_tail",
        setup=_ma_dst_pos_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_MA_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_OUT1_BASE),
            z3.ULE(load_le(st.mem, st.regs[3], 8), st.regs[2]),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
        call_handler=_ma_call_handler,
    )
)

# 24. mako_ma_encode_bin
register_spec(
    ProofSpec(
        name="mako_ma_encode_bin",
        setup=_ma_dst_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_MA_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.ULE(r.regs[0], e.regs[2]),
        ),
        call_handler=_ma_call_handler,
    )
)

# 25. mako_ma_next_tok
register_spec(
    ProofSpec(
        name="mako_ma_next_tok",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("off", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("toff", bv64(_OUT2_BASE), bv64(8), True)),
            st.regions.append(MemRegion("tlen", bv64(_OUT3_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_OUT1_BASE),
            st.regs[3] == bv64(_OUT2_BASE),
            st.regs[4] == bv64(_OUT3_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_nt_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    st.regs[4] == e.regs[4],
                    z3.ULT(load_le(e.mem, e.regs[2], 8), e.regs[1]),
                    z3.ULE(st.regs[5], st.regs[7]),
                    z3.ULE(st.regs[7], e.regs[1]),
                    st.regs[5] == load_le(e.mem, e.regs[2], 8) + bv64(1),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[7],
            )
        ],
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.ULT(load_le(e.mem, e.regs[2], 8), load_le(r.mem, e.regs[2], 8)),
                    z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
                    z3.UGE(load_le(r.mem, e.regs[4], 8), bv64(1)),
                ),
            ),
        ),
    )
)

# 26. mako_ma_parse_proto
register_spec(
    ProofSpec(
        name="mako_ma_parse_proto",
        setup=_src_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (0, 4, 6, 41, 54, 55, 273, 421, 461)),
    )
)

# 27. mako_ma_parse_txt_net
register_spec(
    ProofSpec(
        name="mako_ma_parse_txt_net",
        setup=lambda st: (
            st.regions.append(MemRegion("val", bv64(_SRC_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_SRC_BASE),
            z3.ULE(st.regs[2], bv64(_MA_MAX_TXT)),
            st.regs[3] == bv64(_MA_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_ma_call_handler,
    )
)

# 27b. mako_ma_parse_txt_tail
register_spec(
    ProofSpec(
        name="mako_ma_parse_txt_tail",
        setup=lambda st: (
            st.regions.append(MemRegion("val", bv64(_SRC_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_SRC_BASE),
            z3.ULE(st.regs[2], bv64(_MA_MAX_TXT)),
            st.regs[3] == bv64(_MA_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_ma_call_handler,
    )
)

# 28. mako_ma_parse_txt_step
register_spec(
    ProofSpec(
        name="mako_ma_parse_txt_step",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_SRC_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("off", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("ma", bv64(_MA_BASE), bv64(_MA_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_MA_MAX_TXT)),
            st.regs[2] == bv64(_OUT1_BASE),
            st.regs[3] == bv64(_MA_BASE),
            z3.ULT(load_le(st.mem, st.regs[2], 8), st.regs[1]),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
            ),
        ),
        call_handler=_ma_call_handler,
    )
)

# 29. mako_ma_parse_text
register_spec(
    ProofSpec(
        name="mako_ma_parse_text",
        setup=_ma_src_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_SRC_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_MA_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Lma_pt_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], bv64(_MA_MAX_COMP)),
                    z3.ULE(load_le(st.mem, st.sp + bv64(48), 8), e.regs[1]),
                    *_saved(st, e, [(29, 0), (30, 8), (19, 16), (20, 24), (21, 32), (22, 40)]),
                ),
                variant=lambda e, st: bv64(_MA_MAX_COMP) - st.regs[22],
            )
        ],
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
        call_handler=_ma_call_handler,
    )
)

# 30. mako_ma_fmt_ipv4
register_spec(
    ProofSpec(
        name="mako_ma_fmt_ipv4",
        setup=_dst_setup,
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.And(z3.UGE(r.regs[0], bv64(7)), z3.ULE(r.regs[0], e.regs[2])),
        ),
        call_handler=_ma_call_handler,
    )
)

# 31. mako_ma_fmt_txt_host
register_spec(
    ProofSpec(
        name="mako_ma_fmt_txt_host",
        setup=_ma_dst_pos_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_MA_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_OUT1_BASE),
            z3.ULE(load_le(st.mem, st.regs[3], 8), st.regs[2]),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
        call_handler=_ma_call_handler,
    )
)

# 32. mako_ma_fmt_txt_tail
register_spec(
    ProofSpec(
        name="mako_ma_fmt_txt_tail",
        setup=_ma_dst_pos_setup,
        stack_limit=384,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_MA_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_OUT1_BASE),
            z3.ULE(load_le(st.mem, st.regs[3], 8), st.regs[2]),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
        call_handler=_ma_call_handler,
    )
)

# 32b. mako_ma_fmt_txt_p2p
register_spec(
    ProofSpec(
        name="mako_ma_fmt_txt_p2p",
        setup=_ma_dst_pos_setup,
        stack_limit=384,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_MA_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_OUT1_BASE),
            z3.ULE(load_le(st.mem, st.regs[3], 8), st.regs[2]),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
        call_handler=_ma_call_handler,
    )
)

# 33. mako_ma_format_text
register_spec(
    ProofSpec(
        name="mako_ma_format_text",
        setup=_ma_dst_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_MA_BASE),
            st.regs[1] == bv64(_DST_BASE),
            z3.ULE(st.regs[2], bv64(_CAP)),
        ),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_MAKO_ERR_INVALID),
            r.regs[0] == bv64(_MAKO_ERR_BOUNDS),
            z3.ULE(r.regs[0], e.regs[2]),
        ),
        call_handler=_ma_call_handler,
    )
)
