"""Formal Z3 specifications for src/utilities/rpc/filter.S (all 28 routines)."""

import z3
from aarch64_sem import MemRegion, bv64, check_mem_access, load_le, store_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

_MAKO_OK = 0
_MAKO_ERR_INVALID = (1 << 64) - 1
_MAKO_ERR_BOUNDS = (1 << 64) - 4
_MAKO_ERR_NOT_FOUND = (1 << 64) - 13
_MAKO_ERR_FULL = (1 << 64) - 14

_FLT_SIZE = 1520
_FLT_MAX_ADDRS = 16
_FLT_MAX_TOPIC_POS = 4
_FLT_MAX_TOPIC_OR = 8
_FLT_ADDR_STRIDE = 24
_FLT_MAX_JSON = 16384
_FLT_FLAGS = 0
_FLT_NUM_ADDRS = 72
_FLT_TOPIC_CNT = 80
_FLT_ADDRS = 112
_FLT_TOPICS = 496

_FLT_REG_MAX_SLOTS = 16
_FLT_SLOT_SIZE = 48
_FLT_REG_SLOTS = 16
_FLT_REG_SIZE = 784

_LOG_SIZE = 176
_BLOOM_SIZE = 256

_BUF_BASE = 0x50000000
_FLT_BASE = 0x51000000
_LOG_BASE = 0x52000000
_BLM_BASE = 0x53000000
_REG_BASE = 0x54000000
_OUT1_BASE = 0x55000000
_OUT2_BASE = 0x56000000
_OUT3_BASE = 0x57000000
_KEY_BASE = 0x58000000
_CAP = 16384


def _ok_or(val, codes):
    return z3.Or(*(val == bv64(c) for c in codes))


def _bool_ret(val):
    return z3.Or(val == bv64(0), val == bv64(1))


def _add_ob(st, obligations, label, cond):
    obligations.append((label, z3.Implies(z3.And(*st.path_conds), cond)))


def _check_slice(st, addr, length, obligations, label):
    preds = [length == bv64(0)]
    for reg in st.regions:
        preds.append(
            z3.And(
                z3.UGE(addr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(addr - reg.base, reg.length - length),
            )
        )
    _add_ob(st, obligations, label, z3.Or(*preds))


def _flt_call_handler(st, target, obligations):
    tag = f"{target}_{st.pc}_{len(obligations)}"
    if target == "mako_flt_zero":
        check_mem_access(st, st.regs[0], _FLT_SIZE, True, obligations, "flt_zero_dst")
        clobber_caller_saved(st, tag)
        return

    if target == "mako_flt_eq20":
        check_mem_access(st, st.regs[0], 20, False, obligations, "eq20_a")
        check_mem_access(st, st.regs[1], 20, False, obligations, "eq20_b")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_bool_ret(st.regs[0]))
        return

    if target == "mako_flt_eq32":
        check_mem_access(st, st.regs[0], 32, False, obligations, "eq32_a")
        check_mem_access(st, st.regs[1], 32, False, obligations, "eq32_b")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_bool_ret(st.regs[0]))
        return

    if target == "mako_flt_is_null_tok":
        _check_slice(st, st.regs[0], st.regs[1], obligations, "is_null_p")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_bool_ret(st.regs[0]))
        return

    if target == "mako_flt_strip_quotes":
        p, length, ilen_out = st.regs[0], st.regs[1], st.regs[2]
        _check_slice(st, p, length, obligations, "strip_p")
        check_mem_access(st, ilen_out, 8, True, obligations, "strip_out")
        clobber_caller_saved(st, tag)
        res = st.regs[0]
        st.path_conds.append(_ok_or(res, (_MAKO_OK, _MAKO_ERR_INVALID)))
        st.path_conds.append(z3.Implies(res == bv64(_MAKO_OK), z3.UGE(length, bv64(2))))
        st.mem = store_le(st.mem, ilen_out, length - bv64(2), 8)
        return

    if target == "mako_flt_resolve_tag":
        clobber_caller_saved(st, tag)
        return

    if target == "mako_flt_match_addr_list":
        check_mem_access(st, st.regs[0], _FLT_SIZE, False, obligations, "mal_f")
        check_mem_access(st, st.regs[1], 20, False, obligations, "mal_a")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_bool_ret(st.regs[0]))
        return

    if target == "mako_flt_match_topic_slot":
        check_mem_access(st, st.regs[0], _FLT_SIZE, False, obligations, "mts_f")
        check_mem_access(st, st.regs[2], 32, False, obligations, "mts_t")
        _add_ob(st, obligations, "mts_pos", z3.ULT(st.regs[1], bv64(_FLT_MAX_TOPIC_POS)))
        clobber_caller_saved(st, tag)
        st.path_conds.append(_bool_ret(st.regs[0]))
        return

    if target == "mako_bloom_contains":
        check_mem_access(st, st.regs[0], _BLOOM_SIZE, False, obligations, "bc_blm")
        _check_slice(st, st.regs[1], st.regs[2], obligations, "bc_dat")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_bool_ret(st.regs[0]))
        return

    if target == "mako_flt_bloom_addr":
        check_mem_access(st, st.regs[0], _FLT_SIZE, False, obligations, "ba_f")
        check_mem_access(st, st.regs[1], _BLOOM_SIZE, False, obligations, "ba_blm")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_bool_ret(st.regs[0]))
        return

    if target == "mako_flt_bloom_topic_slot":
        check_mem_access(st, st.regs[0], _FLT_SIZE, False, obligations, "bt_f")
        check_mem_access(st, st.regs[2], _BLOOM_SIZE, False, obligations, "bt_blm")
        _add_ob(st, obligations, "bt_pos", z3.ULT(st.regs[1], bv64(_FLT_MAX_TOPIC_POS)))
        clobber_caller_saved(st, tag)
        st.path_conds.append(_bool_ret(st.regs[0]))
        return

    if target == "mako_cors_bytes_eq":
        _check_slice(st, st.regs[0], st.regs[2], obligations, "beq_a")
        _check_slice(st, st.regs[1], st.regs[2], obligations, "beq_b")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_bool_ret(st.regs[0]))
        return

    if target == "mako_flt_parse_tag_name":
        _check_slice(st, st.regs[0], st.regs[1], obligations, "ptn_s")
        clobber_caller_saved(st, tag)
        res = st.regs[0]
        st.path_conds.append(z3.Or(z3.ULE(res, bv64(4)), res == bv64(255)))
        return

    if target == "mako_json_parse_hex_u64":
        src, n, out = st.regs[0], st.regs[1], st.regs[2]
        _check_slice(st, src, n, obligations, "jph_src")
        check_mem_access(st, out, 8, True, obligations, "jph_out")
        num = z3.BitVec(f"jph_num_{tag}", 64)
        clobber_caller_saved(st, tag)
        st.path_conds.append(_ok_or(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)))
        st.mem = store_le(st.mem, out, num, 8)
        return

    if target == "mako_fmt_parse_addr_0x":
        _check_slice(st, st.regs[0], st.regs[1], obligations, "fpa_src")
        check_mem_access(st, st.regs[2], 20, True, obligations, "fpa_out")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_ok_or(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)))
        return

    if target == "mako_fmt_parse_b256_0x":
        _check_slice(st, st.regs[0], st.regs[1], obligations, "fpb_src")
        check_mem_access(st, st.regs[2], 32, True, obligations, "fpb_out")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_ok_or(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)))
        return

    if target == "mako_json_arr_next":
        buf, end, cur_io, eoff_out, elen_out = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        )
        _check_slice(st, buf, end, obligations, "jan_buf")
        check_mem_access(st, cur_io, 8, True, obligations, "jan_cur")
        check_mem_access(st, eoff_out, 8, True, obligations, "jan_eoff")
        check_mem_access(st, elen_out, 8, True, obligations, "jan_elen")
        new_cur = z3.BitVec(f"jan_cur_{tag}", 64)
        eoff = z3.BitVec(f"jan_eoff_{tag}", 64)
        elen = z3.BitVec(f"jan_elen_{tag}", 64)
        clobber_caller_saved(st, tag)
        res = st.regs[0]
        st.path_conds.append(_ok_or(res, (0, 1, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)))
        st.path_conds.append(z3.ULE(new_cur, end))
        st.path_conds.append(
            z3.Implies(
                res == bv64(1),
                z3.And(z3.ULE(eoff, end), z3.ULE(elen, end), z3.ULE(eoff + elen, end)),
            )
        )
        st.mem = store_le(st.mem, cur_io, new_cur, 8)
        st.mem = store_le(st.mem, eoff_out, eoff, 8)
        st.mem = store_le(st.mem, elen_out, elen, 8)
        return

    if target == "mako_flt_parse_addr_item":
        _check_slice(st, st.regs[0], st.regs[1], obligations, "pai_val")
        check_mem_access(st, st.regs[2], _FLT_SIZE, True, obligations, "pai_f")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_ok_or(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)))
        return

    if target == "mako_flt_parse_topic_item":
        _check_slice(st, st.regs[0], st.regs[1], obligations, "pti_val")
        check_mem_access(st, st.regs[3], _FLT_SIZE, True, obligations, "pti_f")
        _add_ob(st, obligations, "pti_pos", z3.ULT(st.regs[2], bv64(_FLT_MAX_TOPIC_POS)))
        clobber_caller_saved(st, tag)
        st.path_conds.append(_ok_or(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)))
        return

    if target == "mako_flt_parse_topic_slot":
        buf, off, vlen, pos, f = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        _check_slice(st, buf + off, vlen, obligations, "pts_buf")
        check_mem_access(st, f, _FLT_SIZE, True, obligations, "pts_f")
        _add_ob(st, obligations, "pts_pos", z3.ULT(pos, bv64(_FLT_MAX_TOPIC_POS)))
        clobber_caller_saved(st, tag)
        st.path_conds.append(_ok_or(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)))
        return

    if target in ("mako_flt_parse_addr_field", "mako_flt_parse_topics_field"):
        buf, off, vlen, f = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _check_slice(st, buf + off, vlen, obligations, f"{target}_buf")
        check_mem_access(st, f, _FLT_SIZE, True, obligations, f"{target}_f")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_ok_or(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)))
        return

    if target == "mako_json_obj_get":
        buf, length, key, klen, voff_o, vlen_o = (
            st.regs[0], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
        )
        _check_slice(st, buf, length, obligations, "jog_buf")
        _check_slice(st, key, klen, obligations, "jog_key")
        check_mem_access(st, voff_o, 8, True, obligations, "jog_vo")
        check_mem_access(st, vlen_o, 8, True, obligations, "jog_vl")
        voff = z3.BitVec(f"jog_vo_{tag}", 64)
        vlen = z3.BitVec(f"jog_vl_{tag}", 64)
        clobber_caller_saved(st, tag)
        res = st.regs[0]
        st.path_conds.append(
            _ok_or(res, (_MAKO_OK, _MAKO_ERR_NOT_FOUND, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS))
        )
        st.path_conds.append(
            z3.Implies(
                res == bv64(_MAKO_OK),
                z3.And(z3.ULE(voff, length), z3.ULE(vlen, length), z3.ULE(voff + vlen, length)),
            )
        )
        st.mem = store_le(st.mem, voff_o, voff, 8)
        st.mem = store_le(st.mem, vlen_o, vlen, 8)
        return

    if target == "mako_flt_parse_block_param":
        val, vlen, tag_o, num_o = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _check_slice(st, val, vlen, obligations, "pbp_val")
        check_mem_access(st, tag_o, 8, True, obligations, "pbp_tag")
        check_mem_access(st, num_o, 8, True, obligations, "pbp_num")
        btag = z3.BitVec(f"pbp_t_{tag}", 64)
        bnum = z3.BitVec(f"pbp_n_{tag}", 64)
        clobber_caller_saved(st, tag)
        st.path_conds.append(_ok_or(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)))
        st.path_conds.append(z3.ULE(btag, bv64(5)))
        st.mem = store_le(st.mem, tag_o, btag, 8)
        st.mem = store_le(st.mem, num_o, bnum, 8)
        return

    if target == "mako_flt_parse_opt_blk":
        buf, length, key, klen, tag_o, num_o, fnd_o = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5], st.regs[6]
        )
        _check_slice(st, buf, length, obligations, "pob_buf")
        _check_slice(st, key, klen, obligations, "pob_key")
        check_mem_access(st, tag_o, 8, True, obligations, "pob_tag")
        check_mem_access(st, num_o, 8, True, obligations, "pob_num")
        check_mem_access(st, fnd_o, 8, True, obligations, "pob_fnd")
        btag = z3.BitVec(f"pob_t_{tag}", 64)
        bnum = z3.BitVec(f"pob_n_{tag}", 64)
        bfnd = z3.BitVec(f"pob_f_{tag}", 64)
        clobber_caller_saved(st, tag)
        st.path_conds.append(_ok_or(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)))
        st.path_conds.append(_bool_ret(bfnd))
        st.mem = store_le(st.mem, tag_o, btag, 8)
        st.mem = store_le(st.mem, num_o, bnum, 8)
        st.mem = store_le(st.mem, fnd_o, bfnd, 8)
        return

    if target in ("mako_flt_parse_block_hash", "mako_flt_parse_blocks"):
        _check_slice(st, st.regs[0], st.regs[1], obligations, f"{target}_buf")
        check_mem_access(st, st.regs[2], _FLT_SIZE, True, obligations, f"{target}_f")
        clobber_caller_saved(st, tag)
        st.path_conds.append(_ok_or(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)))
        return

    raise AssertionError(f"unexpected call target: {target}")


# 1. mako_flt_zero
register_spec(
    ProofSpec(
        name="mako_flt_zero",
        setup=lambda st: st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_FLT_BASE),
        postcond=lambda e, r: z3.BoolVal(True),
        loops=[
            LoopInvariant(
                label=".Lflt_z_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    z3.ULE(st.regs[1], bv64(_FLT_SIZE)),
                    (st.regs[1] & bv64(7)) == bv64(0),
                ),
                variant=lambda e, st: bv64(_FLT_SIZE) - st.regs[1],
            )
        ],
    )
)

# 2. mako_flt_eq20
register_spec(
    ProofSpec(
        name="mako_flt_eq20",
        setup=lambda st: (
            st.regions.append(MemRegion("a", bv64(_BUF_BASE), bv64(20), False)),
            st.regions.append(MemRegion("b", bv64(_FLT_BASE), bv64(20), False)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_BUF_BASE), st.regs[1] == bv64(_FLT_BASE)),
        postcond=lambda e, r: _bool_ret(r.regs[0]),
    )
)

# 3. mako_flt_eq32
register_spec(
    ProofSpec(
        name="mako_flt_eq32",
        setup=lambda st: (
            st.regions.append(MemRegion("a", bv64(_BUF_BASE), bv64(32), False)),
            st.regions.append(MemRegion("b", bv64(_FLT_BASE), bv64(32), False)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_BUF_BASE), st.regs[1] == bv64(_FLT_BASE)),
        postcond=lambda e, r: _bool_ret(r.regs[0]),
    )
)

# 4. mako_flt_is_null_tok
register_spec(
    ProofSpec(
        name="mako_flt_is_null_tok",
        setup=lambda st: st.regions.append(MemRegion("p", bv64(_BUF_BASE), bv64(_CAP), False)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_BUF_BASE), z3.ULE(st.regs[1], bv64(_CAP))),
        postcond=lambda e, r: _bool_ret(r.regs[0]),
    )
)

# 5. mako_flt_strip_quotes
register_spec(
    ProofSpec(
        name="mako_flt_strip_quotes",
        setup=lambda st: (
            st.regions.append(MemRegion("p", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("out", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.UGE(e.regs[1], bv64(2)),
                    load_le(r.mem, e.regs[2], 8) == e.regs[1] - bv64(2),
                ),
            ),
        ),
    )
)

# 6. mako_flt_resolve_tag
register_spec(
    ProofSpec(
        name="mako_flt_resolve_tag",
        precond=lambda st: z3.BoolVal(True),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == e.regs[1],
            r.regs[0] == bv64(0),
            r.regs[0] == e.regs[2],
            r.regs[0] == e.regs[3],
            r.regs[0] == e.regs[4],
        ),
    )
)

# 7. mako_flt_resolve_range
register_spec(
    ProofSpec(
        name="mako_flt_resolve_range",
        setup=lambda st: (
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), False)),
            st.regions.append(MemRegion("from_o", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("to_o", bv64(_OUT2_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_FLT_BASE),
            st.regs[5] == bv64(_OUT1_BASE),
            st.regs[6] == bv64(_OUT2_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_BOUNDS)),
            z3.Implies(
                r.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.ULE(load_le(r.mem, e.regs[5], 8), load_le(r.mem, e.regs[6], 8)),
                    z3.ULE(load_le(r.mem, e.regs[6], 8) - load_le(r.mem, e.regs[5], 8), e.regs[4]),
                ),
            ),
        ),
        call_handler=_flt_call_handler,
    )
)

# 8. mako_flt_match_addr_list
register_spec(
    ProofSpec(
        name="mako_flt_match_addr_list",
        setup=lambda st: (
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), False)),
            st.regions.append(MemRegion("addr", bv64(_BUF_BASE), bv64(20), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_FLT_BASE),
            st.regs[1] == bv64(_BUF_BASE),
        ),
        postcond=lambda e, r: _bool_ret(r.regs[0]),
        loops=[
            LoopInvariant(
                label=".Lflt_ma_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(48),
                    st.regs[29] == st.sp,
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    st.regs[20] == e.regs[1],
                    z3.ULE(st.regs[21], bv64(_FLT_MAX_ADDRS)),
                    z3.ULE(st.regs[22], st.regs[21]),
                    st.regs[19]
                    == e.regs[0] + bv64(_FLT_ADDRS) + st.regs[22] * bv64(_FLT_ADDR_STRIDE),
                ),
                variant=lambda e, st: st.regs[21] - st.regs[22],
            )
        ],
        call_handler=_flt_call_handler,
    )
)

# 9. mako_flt_match_topic_slot
register_spec(
    ProofSpec(
        name="mako_flt_match_topic_slot",
        setup=lambda st: (
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), False)),
            st.regions.append(MemRegion("topic", bv64(_BUF_BASE), bv64(32), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_FLT_BASE),
            st.regs[2] == bv64(_BUF_BASE),
        ),
        postcond=lambda e, r: _bool_ret(r.regs[0]),
        loops=[
            LoopInvariant(
                label=".Lflt_mt_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(48),
                    st.regs[29] == st.sp,
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    z3.ULT(e.regs[1], bv64(_FLT_MAX_TOPIC_POS)),
                    st.regs[20] == e.regs[2],
                    z3.ULE(st.regs[21], bv64(_FLT_MAX_TOPIC_OR)),
                    z3.ULE(st.regs[22], st.regs[21]),
                    st.regs[19]
                    == e.regs[0]
                    + bv64(_FLT_TOPICS)
                    + (e.regs[1] << bv64(8))
                    + (st.regs[22] << bv64(5)),
                ),
                variant=lambda e, st: st.regs[21] - st.regs[22],
            )
        ],
        call_handler=_flt_call_handler,
    )
)

# 10. mako_flt_matches_log
register_spec(
    ProofSpec(
        name="mako_flt_matches_log",
        setup=lambda st: (
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), False)),
            st.regions.append(MemRegion("log", bv64(_LOG_BASE), bv64(_LOG_SIZE), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_FLT_BASE),
            st.regs[1] == bv64(_LOG_BASE),
        ),
        postcond=lambda e, r: _bool_ret(r.regs[0]),
        loops=[
            LoopInvariant(
                label=".Lflt_ml_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(80),
                    st.regs[29] == st.sp,
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    z3.ULE(st.regs[22], bv64(_FLT_MAX_TOPIC_POS)),
                ),
                variant=lambda e, st: bv64(_FLT_MAX_TOPIC_POS) - st.regs[22],
            )
        ],
        call_handler=_flt_call_handler,
    )
)

# 11. mako_flt_bloom_addr
register_spec(
    ProofSpec(
        name="mako_flt_bloom_addr",
        setup=lambda st: (
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), False)),
            st.regions.append(MemRegion("bloom", bv64(_BLM_BASE), bv64(_BLOOM_SIZE), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_FLT_BASE),
            st.regs[1] == bv64(_BLM_BASE),
        ),
        postcond=lambda e, r: _bool_ret(r.regs[0]),
        loops=[
            LoopInvariant(
                label=".Lflt_ba_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(48),
                    st.regs[29] == st.sp,
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    st.regs[20] == e.regs[1],
                    z3.ULE(st.regs[21], bv64(_FLT_MAX_ADDRS)),
                    z3.ULE(st.regs[22], st.regs[21]),
                    st.regs[19]
                    == e.regs[0] + bv64(_FLT_ADDRS) + st.regs[22] * bv64(_FLT_ADDR_STRIDE),
                ),
                variant=lambda e, st: st.regs[21] - st.regs[22],
            )
        ],
        call_handler=_flt_call_handler,
    )
)

# 12. mako_flt_bloom_topic_slot
register_spec(
    ProofSpec(
        name="mako_flt_bloom_topic_slot",
        setup=lambda st: (
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), False)),
            st.regions.append(MemRegion("bloom", bv64(_BLM_BASE), bv64(_BLOOM_SIZE), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_FLT_BASE),
            st.regs[2] == bv64(_BLM_BASE),
        ),
        postcond=lambda e, r: _bool_ret(r.regs[0]),
        loops=[
            LoopInvariant(
                label=".Lflt_bt_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(48),
                    st.regs[29] == st.sp,
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    z3.ULT(e.regs[1], bv64(_FLT_MAX_TOPIC_POS)),
                    st.regs[20] == e.regs[2],
                    z3.ULE(st.regs[21], bv64(_FLT_MAX_TOPIC_OR)),
                    z3.ULE(st.regs[22], st.regs[21]),
                    st.regs[19]
                    == e.regs[0]
                    + bv64(_FLT_TOPICS)
                    + (e.regs[1] << bv64(8))
                    + (st.regs[22] << bv64(5)),
                ),
                variant=lambda e, st: st.regs[21] - st.regs[22],
            )
        ],
        call_handler=_flt_call_handler,
    )
)

# 13. mako_flt_matches_bloom
register_spec(
    ProofSpec(
        name="mako_flt_matches_bloom",
        setup=lambda st: (
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), False)),
            st.regions.append(MemRegion("bloom", bv64(_BLM_BASE), bv64(_BLOOM_SIZE), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_FLT_BASE),
            st.regs[1] == bv64(_BLM_BASE),
        ),
        postcond=lambda e, r: _bool_ret(r.regs[0]),
        loops=[
            LoopInvariant(
                label=".Lflt_mb_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(48),
                    st.regs[29] == st.sp,
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    z3.ULE(st.regs[21], bv64(_FLT_MAX_TOPIC_POS)),
                ),
                variant=lambda e, st: bv64(_FLT_MAX_TOPIC_POS) - st.regs[21],
            )
        ],
        call_handler=_flt_call_handler,
    )
)

# 14. mako_flt_parse_tag_name
register_spec(
    ProofSpec(
        name="mako_flt_parse_tag_name",
        setup=lambda st: st.regions.append(MemRegion("s", bv64(_BUF_BASE), bv64(_CAP), False)),
        precond=lambda st: z3.And(st.regs[0] == bv64(_BUF_BASE), z3.ULE(st.regs[1], bv64(_CAP))),
        postcond=lambda e, r: z3.Or(z3.ULE(r.regs[0], bv64(4)), r.regs[0] == bv64(255)),
        call_handler=_flt_call_handler,
    )
)

# 15. mako_flt_parse_block_param
register_spec(
    ProofSpec(
        name="mako_flt_parse_block_param",
        setup=lambda st: (
            st.regions.append(MemRegion("val", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("tag", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("num", bv64(_OUT2_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_OUT1_BASE),
            st.regs[3] == bv64(_OUT2_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(r.regs[0] == bv64(_MAKO_OK), z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(5))),
        ),
        call_handler=_flt_call_handler,
    )
)

# 16. mako_flt_parse_addr_item
register_spec(
    ProofSpec(
        name="mako_flt_parse_addr_item",
        setup=lambda st: (
            st.regions.append(MemRegion("val", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_FLT_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)),
        call_handler=_flt_call_handler,
    )
)

# 17. mako_flt_parse_addr_field
register_spec(
    ProofSpec(
        name="mako_flt_parse_addr_field",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            z3.ULE(st.regs[2], bv64(_CAP)),
            z3.ULE(st.regs[1] + st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_FLT_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)),
        loops=[
            LoopInvariant(
                label=".Lflt_af_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(96),
                    st.regs[29] == st.sp,
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                    st.regs[19] == e.regs[0],
                    st.regs[22] == e.regs[3],
                    st.regs[23] == e.regs[1] + e.regs[2],
                    z3.ULE(st.regs[23], bv64(_CAP)),
                    z3.ULE(st.regs[24], bv64(_FLT_MAX_ADDRS)),
                ),
                variant=lambda e, st: bv64(_FLT_MAX_ADDRS) - st.regs[24],
            )
        ],
        call_handler=_flt_call_handler,
    )
)

# 18. mako_flt_parse_topic_item
register_spec(
    ProofSpec(
        name="mako_flt_parse_topic_item",
        setup=lambda st: (
            st.regions.append(MemRegion("val", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[3] == bv64(_FLT_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)),
        call_handler=_flt_call_handler,
    )
)

# 19. mako_flt_parse_topic_slot
register_spec(
    ProofSpec(
        name="mako_flt_parse_topic_slot",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            z3.ULE(st.regs[2], bv64(_CAP)),
            z3.ULE(st.regs[1] + st.regs[2], bv64(_CAP)),
            st.regs[4] == bv64(_FLT_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)),
        loops=[
            LoopInvariant(
                label=".Lflt_ts_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(96),
                    st.regs[29] == st.sp,
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                    load_le(st.mem, st.sp + bv64(64), 8) == e.regs[25],
                    st.regs[19] == e.regs[0],
                    z3.ULT(st.regs[22], bv64(_FLT_MAX_TOPIC_POS)),
                    st.regs[23] == e.regs[4],
                    st.regs[24] == e.regs[1] + e.regs[2],
                    z3.ULE(st.regs[24], bv64(_CAP)),
                    z3.ULE(st.regs[25], bv64(_FLT_MAX_TOPIC_OR)),
                ),
                variant=lambda e, st: bv64(_FLT_MAX_TOPIC_OR) - st.regs[25],
            )
        ],
        call_handler=_flt_call_handler,
    )
)

# 20. mako_flt_parse_topics_field
register_spec(
    ProofSpec(
        name="mako_flt_parse_topics_field",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            z3.ULE(st.regs[2], bv64(_CAP)),
            z3.ULE(st.regs[1] + st.regs[2], bv64(_CAP)),
            st.regs[3] == bv64(_FLT_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)),
        loops=[
            LoopInvariant(
                label=".Lflt_tf_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(96),
                    st.regs[29] == st.sp,
                    load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                    st.regs[19] == e.regs[0],
                    st.regs[22] == e.regs[3],
                    st.regs[23] == e.regs[1] + e.regs[2],
                    z3.ULE(st.regs[23], bv64(_CAP)),
                    z3.ULE(st.regs[24], bv64(_FLT_MAX_TOPIC_POS)),
                ),
                variant=lambda e, st: bv64(_FLT_MAX_TOPIC_POS) - st.regs[24],
            )
        ],
        call_handler=_flt_call_handler,
    )
)

# 21. mako_flt_parse_opt_blk
register_spec(
    ProofSpec(
        name="mako_flt_parse_opt_blk",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("key", bv64(_KEY_BASE), bv64(32), False)),
            st.regions.append(MemRegion("tag", bv64(_OUT1_BASE), bv64(8), True)),
            st.regions.append(MemRegion("num", bv64(_OUT2_BASE), bv64(8), True)),
            st.regions.append(MemRegion("fnd", bv64(_OUT3_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_KEY_BASE),
            z3.ULE(st.regs[3], bv64(32)),
            st.regs[4] == bv64(_OUT1_BASE),
            st.regs[5] == bv64(_OUT2_BASE),
            st.regs[6] == bv64(_OUT3_BASE),
        ),
        postcond=lambda e, r: z3.And(
            _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(r.regs[0] == bv64(_MAKO_OK), _bool_ret(load_le(r.mem, e.regs[6], 8))),
        ),
        call_handler=_flt_call_handler,
    )
)

# 22. mako_flt_parse_block_hash
register_spec(
    ProofSpec(
        name="mako_flt_parse_block_hash",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_FLT_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_flt_call_handler,
    )
)

# 23. mako_flt_parse_blocks
register_spec(
    ProofSpec(
        name="mako_flt_parse_blocks",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_FLT_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_flt_call_handler,
    )
)

# 24. mako_flt_parse_json
register_spec(
    ProofSpec(
        name="mako_flt_parse_json",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_CAP), False)),
            st.regions.append(MemRegion("f", bv64(_FLT_BASE), bv64(_FLT_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_CAP)),
            st.regs[2] == bv64(_FLT_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)),
        call_handler=_flt_call_handler,
    )
)

# 25. mako_flt_reg_init
register_spec(
    ProofSpec(
        name="mako_flt_reg_init",
        setup=lambda st: st.regions.append(
            MemRegion("r", bv64(_REG_BASE), bv64(_FLT_REG_SIZE), True)
        ),
        precond=lambda st: st.regs[0] == bv64(_REG_BASE),
        postcond=lambda e, r: load_le(r.mem, e.regs[0], 8) == bv64(1),
        loops=[
            LoopInvariant(
                label=".Lflt_ri_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    z3.ULE(st.regs[1], bv64(_FLT_REG_SIZE)),
                    (st.regs[1] & bv64(7)) == bv64(0),
                ),
                variant=lambda e, st: bv64(_FLT_REG_SIZE) - st.regs[1],
            )
        ],
    )
)

# 26. mako_flt_reg_install
register_spec(
    ProofSpec(
        name="mako_flt_reg_install",
        setup=lambda st: (
            st.regions.append(MemRegion("r", bv64(_REG_BASE), bv64(_FLT_REG_SIZE), True)),
            st.regions.append(MemRegion("id_o", bv64(_OUT1_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_REG_BASE),
            st.regs[4] == bv64(_OUT1_BASE),
        ),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_FULL)),
        loops=[
            LoopInvariant(
                label=".Lflt_rins_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    st.regs[4] == e.regs[4],
                    z3.ULE(st.regs[5], bv64(_FLT_REG_MAX_SLOTS)),
                    st.regs[6]
                    == e.regs[0] + bv64(_FLT_REG_SLOTS) + st.regs[5] * bv64(_FLT_SLOT_SIZE),
                ),
                variant=lambda e, st: bv64(_FLT_REG_MAX_SLOTS) - st.regs[5],
            )
        ],
    )
)

# 27. mako_flt_reg_uninstall
register_spec(
    ProofSpec(
        name="mako_flt_reg_uninstall",
        setup=lambda st: st.regions.append(
            MemRegion("r", bv64(_REG_BASE), bv64(_FLT_REG_SIZE), True)
        ),
        precond=lambda st: st.regs[0] == bv64(_REG_BASE),
        postcond=lambda e, r: _ok_or(r.regs[0], (_MAKO_OK, _MAKO_ERR_NOT_FOUND)),
        loops=[
            LoopInvariant(
                label=".Lflt_ru_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.ULE(st.regs[2], bv64(_FLT_REG_MAX_SLOTS)),
                    st.regs[3]
                    == e.regs[0] + bv64(_FLT_REG_SLOTS) + st.regs[2] * bv64(_FLT_SLOT_SIZE),
                ),
                variant=lambda e, st: bv64(_FLT_REG_MAX_SLOTS) - st.regs[2],
            )
        ],
    )
)

# 28. mako_flt_reg_evict_stale
register_spec(
    ProofSpec(
        name="mako_flt_reg_evict_stale",
        setup=lambda st: st.regions.append(
            MemRegion("r", bv64(_REG_BASE), bv64(_FLT_REG_SIZE), True)
        ),
        precond=lambda st: st.regs[0] == bv64(_REG_BASE),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(_FLT_REG_MAX_SLOTS)),
        loops=[
            LoopInvariant(
                label=".Lflt_re_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[3], bv64(_FLT_REG_MAX_SLOTS)),
                    z3.ULE(st.regs[4], st.regs[3]),
                    st.regs[5]
                    == e.regs[0] + bv64(_FLT_REG_SLOTS) + st.regs[3] * bv64(_FLT_SLOT_SIZE),
                ),
                variant=lambda e, st: bv64(_FLT_REG_MAX_SLOTS) - st.regs[3],
            )
        ],
    )
)
