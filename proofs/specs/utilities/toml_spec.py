"""100% formal machine-code proofs for src/utilities/cli/toml.S."""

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

_TOML_MAX_KEY = 64
_TOML_MAX_VAL = 256
_TOML_MAX_LINES = 256
_TOML_MAX_SECT = 64

_TOML_KIND_NONE = 0
_TOML_KIND_SECTION = 1
_TOML_KIND_STRING = 2
_TOML_KIND_INT = 3
_TOML_KIND_BOOL = 4

_TOML_SECT_ROOT = 0
_TOML_SECT_RPC = 1
_TOML_SECT_METRICS = 2
_TOML_SECT_LOG = 3
_TOML_SECT_OTHER = 4

_TOML_E_KIND = 0
_TOML_E_KEY_OFF = 8
_TOML_E_KEY_LEN = 16
_TOML_E_VAL_OFF = 24
_TOML_E_VAL_LEN = 32
_TOML_E_NUM = 40
_TOML_E_SIZE = 48

_CLI_CFG_SIZE = 96

_BUF_BASE = 0x40000000
_OUT_BASE = 0x50000000
_OUT2_BASE = 0x51000000
_CFG_BASE = 0x52000000
_ENTRY_BASE = 0x53000000
_BUF_CAP = 0x10000


def _ok_or_err(rv: z3.BitVecRef, codes: Tuple[int, ...]) -> z3.BoolRef:
    return z3.Or(*[rv == bv64(c) for c in codes])


def _saved_regs_ok(st: SymState, e: SymState, pairs: List[Tuple[int, int]]) -> List[z3.BoolRef]:
    return [load_le(st.mem, st.sp + bv64(off), 8) == e.regs[r] for r, off in pairs]


def _buf_setup(st: SymState) -> None:
    st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_BUF_CAP), False))


def _buf_out_setup(size: int):
    def _s(st: SymState) -> None:
        st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_BUF_CAP), False))
        st.regions.append(MemRegion("out", bv64(_OUT_BASE), bv64(size), True))

    return _s


def _cfg_buf_e_setup(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_CLI_CFG_SIZE), True))
    st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_BUF_CAP), False))
    st.regions.append(MemRegion("e", bv64(_ENTRY_BASE), bv64(_TOML_E_SIZE), False))


def _toml_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.pc}_{len(obs)}"
    if target in ("mako_env_skip_ws", "mako_env_trim_cr", "mako_toml_trim_tail"):
        start, end = st.regs[1], st.regs[2]
        res = z3.BitVec(f"r_{tag}", 64)
        st.path_conds.append(z3.And(z3.ULE(start, res), z3.ULE(res, end)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_env_find_eol":
        length, off = st.regs[1], st.regs[2]
        res = z3.BitVec(f"eol_{tag}", 64)
        st.path_conds.append(z3.And(z3.ULE(off, res), z3.ULE(res, length)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_env_parse_log_level":
        rv = z3.BitVec(f"ll_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == bv64(_MAKO_ERR_INVALID), z3.And(rv >= bv64(0), rv <= bv64(4)))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_cli_match_word":
        ok = z3.Bool(f"mw_{tag}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, bv64(1), bv64(0))
        return
    if target == "mako_toml_peek":
        rv = z3.BitVec(f"pk_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == bv64(-1), z3.And(z3.UGE(rv, bv64(0)), z3.ULE(rv, bv64(255))))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_toml_scan_key", "mako_toml_scan_sect", "mako_toml_strip_comment"):
        start, end = st.regs[1], st.regs[2]
        res = z3.BitVec(f"sc_{tag}", 64)
        st.path_conds.append(z3.And(z3.ULE(start, res), z3.ULE(res, end)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_toml_scan_str":
        start, end = st.regs[1], st.regs[2]
        res = z3.BitVec(f"ss_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                res == bv64(_MAKO_ERR_INVALID),
                z3.And(z3.ULE(start, res), z3.ULT(res, end)),
            )
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_toml_check_trail":
        rv = z3.BitVec(f"ct_{tag}", 64)
        st.path_conds.append(_ok_or_err(rv, (_MAKO_OK, _MAKO_ERR_INVALID)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_toml_parse_bool":
        rv = z3.BitVec(f"pb_{tag}", 64)
        st.path_conds.append(_ok_or_err(rv, (_MAKO_ERR_INVALID, 0, 1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_toml_parse_int":
        out_ptr = st.regs[2]
        check_mem_access(st, out_ptr, 8, True, obs, "parse_int_out")
        rv = z3.BitVec(f"pi_{tag}", 64)
        val = z3.BitVec(f"piv_{tag}", 64)
        st.path_conds.append(_ok_or_err(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)))
        st.mem = st.mem.store(out_ptr, val, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_toml_parse_key":
        off, end, klen_out, voff_out = st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        check_mem_access(st, klen_out, 8, True, obs, "pk_klen")
        check_mem_access(st, voff_out, 8, True, obs, "pk_voff")
        rv = z3.BitVec(f"pk2_{tag}", 64)
        klen = z3.BitVec(f"pkl_{tag}", 64)
        voff = z3.BitVec(f"pvo_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _ok_or_err(rv, (_MAKO_OK, _MAKO_ERR_INVALID)),
                z3.UGE(klen, bv64(1)),
                z3.ULE(klen, bv64(_TOML_MAX_KEY)),
                z3.ULE(off, voff),
                z3.ULE(voff, end),
            )
        )
        st.mem = st.mem.store(klen_out, klen, 8)
        st.mem = st.mem.store(voff_out, voff, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_toml_parse_section", "mako_toml_parse_scalar"):
        out_ptr = st.regs[3]
        check_mem_access(st, out_ptr, _TOML_E_SIZE, True, obs, "ent_out")
        rv = z3.BitVec(f"ps_{tag}", 64)
        codes = (
            (_MAKO_OK, _MAKO_ERR_INVALID)
            if target == "mako_toml_parse_section"
            else (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)
        )
        st.path_conds.append(_ok_or_err(rv, codes))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_toml_parse_string":
        out_ptr = st.regs[4]
        check_mem_access(st, out_ptr, _TOML_E_SIZE, True, obs, "str_out")
        rv = z3.BitVec(f"str_{tag}", 64)
        st.path_conds.append(_ok_or_err(rv, (_MAKO_OK, _MAKO_ERR_INVALID)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_toml_parse_line":
        end, out_ptr = st.regs[2], st.regs[3]
        check_mem_access(st, out_ptr, _TOML_E_SIZE, True, obs, "pl_out")
        rv = z3.BitVec(f"pl_{tag}", 64)
        kind = z3.BitVec(f"plk_{tag}", 64)
        koff = z3.BitVec(f"plko_{tag}", 64)
        klen = z3.BitVec(f"plkl_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _ok_or_err(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)),
                z3.ULE(kind, bv64(_TOML_KIND_BOOL)),
                z3.ULE(koff, end),
                z3.ULE(klen, bv64(_TOML_MAX_KEY)),
                z3.ULE(koff + klen, end),
            )
        )
        st.mem = st.mem.store(out_ptr + bv64(_TOML_E_KIND), kind, 8)
        st.mem = st.mem.store(out_ptr + bv64(_TOML_E_KEY_OFF), koff, 8)
        st.mem = st.mem.store(out_ptr + bv64(_TOML_E_KEY_LEN), klen, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_toml_classify_section":
        rv = z3.BitVec(f"cs_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(_TOML_SECT_OTHER)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_toml_apply_port":
        check_mem_access(st, st.regs[0], 8, True, obs, "ap_fld")
        check_mem_access(st, st.regs[1], _TOML_E_SIZE, False, obs, "ap_e")
        rv = z3.BitVec(f"ap_{tag}", 64)
        st.path_conds.append(_ok_or_err(rv, (_MAKO_OK, _MAKO_ERR_INVALID)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_toml_apply_str":
        check_mem_access(st, st.regs[0], 16, True, obs, "astr_fld")
        check_mem_access(st, st.regs[2], _TOML_E_SIZE, False, obs, "astr_e")
        rv = z3.BitVec(f"astr_{tag}", 64)
        st.path_conds.append(_ok_or_err(rv, (_MAKO_OK, _MAKO_ERR_INVALID)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_toml_apply_flag", "mako_toml_apply_log_lvl"):
        check_mem_access(st, st.regs[0], 8, True, obs, "afl_fld")
        check_mem_access(st, st.regs[2], _TOML_E_SIZE, False, obs, "afl_e")
        rv = z3.BitVec(f"afl_{tag}", 64)
        st.path_conds.append(_ok_or_err(rv, (_MAKO_OK, _MAKO_ERR_INVALID)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_toml_apply_node_num":
        check_mem_access(st, st.regs[0], _CLI_CFG_SIZE, True, obs, "an_cfg")
        check_mem_access(st, st.regs[2], _TOML_E_SIZE, False, obs, "an_e")
        rv = z3.BitVec(f"an_{tag}", 64)
        st.path_conds.append(_ok_or_err(rv, (_MAKO_ERR_INVALID, 0, 1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in (
        "mako_toml_apply_node_misc",
        "mako_toml_apply_subsect",
        "mako_toml_apply_entry",
    ):
        check_mem_access(st, st.regs[0], _CLI_CFG_SIZE, True, obs, "ae_cfg")
        rv = z3.BitVec(f"ae_{tag}", 64)
        st.path_conds.append(_ok_or_err(rv, (_MAKO_OK, _MAKO_ERR_INVALID)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_toml_file_step":
        length, off_io, sect_io, cfg = st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        check_mem_access(st, off_io, 8, True, obs, "fs_off")
        check_mem_access(st, sect_io, 8, True, obs, "fs_sect")
        check_mem_access(st, cfg, _CLI_CFG_SIZE, True, obs, "fs_cfg")
        old_off = load_le(st.mem, off_io, 8)
        new_off = z3.BitVec(f"fso_{tag}", 64)
        new_sect = z3.BitVec(f"fss_{tag}", 64)
        rv = z3.BitVec(f"fs_{tag}", 64)
        st.path_conds.append(
            z3.And(
                _ok_or_err(rv, (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)),
                z3.ULT(old_off, new_off),
                z3.ULE(new_off, length),
                z3.ULE(new_sect, bv64(_TOML_SECT_OTHER)),
            )
        )
        st.mem = st.mem.store(off_io, new_off, 8)
        st.mem = st.mem.store(sect_io, new_sect, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    raise NotImplementedError(f"unexpected callee {target}")


# 1. mako_toml_peek
register_spec(
    ProofSpec(
        name="mako_toml_peek",
        setup=_buf_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
        ),
        postcond=lambda e, st: z3.If(
            z3.UGE(e.regs[1], e.regs[2]),
            st.regs[0] == bv64(-1),
            st.regs[0] == z3.ZeroExt(56, load_le(e.mem, e.regs[0] + e.regs[1], 1)),
        ),
    )
)

# 2. mako_toml_trim_tail
register_spec(
    ProofSpec(
        name="mako_toml_trim_tail",
        setup=_buf_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Ltm_tt_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(e.regs[1], st.regs[3]),
                    z3.ULE(st.regs[3], e.regs[2]),
                ),
                variant=lambda e, st: st.regs[3] - e.regs[1],
            )
        ],
        postcond=lambda e, st: z3.And(
            z3.ULE(e.regs[1], st.regs[0]),
            z3.ULE(st.regs[0], e.regs[2]),
        ),
    )
)

# 3. mako_toml_strip_comment
register_spec(
    ProofSpec(
        name="mako_toml_strip_comment",
        setup=_buf_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Ltm_sc_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(e.regs[1], st.regs[3]),
                    z3.ULE(st.regs[3], e.regs[2]),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[3],
            )
        ],
        postcond=lambda e, st: z3.And(
            z3.ULE(e.regs[1], st.regs[0]),
            z3.ULE(st.regs[0], e.regs[2]),
        ),
    )
)

# 4. mako_toml_check_trail
register_spec(
    ProofSpec(
        name="mako_toml_check_trail",
        setup=_buf_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
        ),
        postcond=lambda e, st: _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_toml_call_handler,
    )
)

# 5. mako_toml_scan_key
register_spec(
    ProofSpec(
        name="mako_toml_scan_key",
        setup=_buf_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Ltm_sk_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(e.regs[1], st.regs[3]),
                    z3.ULE(st.regs[3], e.regs[2]),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[3],
            )
        ],
        postcond=lambda e, st: z3.And(
            z3.ULE(e.regs[1], st.regs[0]),
            z3.ULE(st.regs[0], e.regs[2]),
        ),
    )
)

# 6. mako_toml_scan_sect
register_spec(
    ProofSpec(
        name="mako_toml_scan_sect",
        setup=_buf_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
        ),
        loops=[
            LoopInvariant(
                label=".Ltm_ss_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(e.regs[1], st.regs[3]),
                    z3.ULE(st.regs[3], e.regs[2]),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[3],
            )
        ],
        postcond=lambda e, st: z3.And(
            z3.ULE(e.regs[1], st.regs[0]),
            z3.ULE(st.regs[0], e.regs[2]),
        ),
    )
)

# 7. mako_toml_scan_str
register_spec(
    ProofSpec(
        name="mako_toml_scan_str",
        setup=_buf_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
            z3.Or(st.regs[3] == bv64(ord('"')), st.regs[3] == bv64(ord("'"))),
        ),
        loops=[
            LoopInvariant(
                label=".Ltm_st_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.ULE(e.regs[1], st.regs[4]),
                    z3.ULE(st.regs[4], e.regs[2]),
                ),
                variant=lambda e, st: e.regs[2] - st.regs[4],
            )
        ],
        postcond=lambda e, st: z3.Or(
            st.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.And(z3.ULE(e.regs[1], st.regs[0]), z3.ULT(st.regs[0], e.regs[2])),
        ),
    )
)

# 8. mako_toml_parse_bool
register_spec(
    ProofSpec(
        name="mako_toml_parse_bool",
        setup=_buf_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_TOML_MAX_VAL)),
        ),
        postcond=lambda e, st: _ok_or_err(st.regs[0], (_MAKO_ERR_INVALID, 0, 1)),
    )
)

# 9. mako_toml_parse_int
register_spec(
    ProofSpec(
        name="mako_toml_parse_int",
        setup=_buf_out_setup(8),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_TOML_MAX_VAL)),
            st.regs[2] == bv64(_OUT_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Ltm_pi_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[3], e.regs[1]),
                    z3.Or(st.regs[4] == bv64(0), st.regs[4] == bv64(1)),
                    st.regs[9] == bv64(0x0CCCCCCCCCCCCCCC),
                    st.regs[10] == st.regs[4] + bv64(7),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[3],
            )
        ],
        postcond=lambda e, st: _ok_or_err(
            st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)
        ),
    )
)

# 10. mako_toml_parse_section
register_spec(
    ProofSpec(
        name="mako_toml_parse_section",
        setup=_buf_out_setup(_TOML_E_SIZE),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULT(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
            st.regs[3] == bv64(_OUT_BASE),
        ),
        postcond=lambda e, st: z3.And(
            _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                st.regs[0] == bv64(_MAKO_OK),
                load_le(st.mem, e.regs[3] + bv64(_TOML_E_KIND), 8) == bv64(_TOML_KIND_SECTION),
            ),
        ),
        call_handler=_toml_call_handler,
    )
)

# 11. mako_toml_parse_key
register_spec(
    ProofSpec(
        name="mako_toml_parse_key",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_BUF_CAP), False)),
            st.regions.append(MemRegion("klen", bv64(_OUT_BASE), bv64(8), True)),
            st.regions.append(MemRegion("voff", bv64(_OUT2_BASE), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
            st.regs[3] == bv64(_OUT_BASE),
            st.regs[4] == bv64(_OUT2_BASE),
        ),
        postcond=lambda e, st: z3.And(
            _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                st.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.UGE(load_le(st.mem, e.regs[3], 8), bv64(1)),
                    z3.ULE(load_le(st.mem, e.regs[3], 8), bv64(_TOML_MAX_KEY)),
                    z3.ULE(load_le(st.mem, e.regs[4], 8), e.regs[2]),
                ),
            ),
        ),
        call_handler=_toml_call_handler,
    )
)

# 12. mako_toml_parse_string
register_spec(
    ProofSpec(
        name="mako_toml_parse_string",
        setup=_buf_out_setup(_TOML_E_SIZE),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULT(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
            z3.Or(st.regs[3] == bv64(ord('"')), st.regs[3] == bv64(ord("'"))),
            st.regs[4] == bv64(_OUT_BASE),
        ),
        postcond=lambda e, st: z3.And(
            _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                st.regs[0] == bv64(_MAKO_OK),
                load_le(st.mem, e.regs[4] + bv64(_TOML_E_KIND), 8) == bv64(_TOML_KIND_STRING),
            ),
        ),
        call_handler=_toml_call_handler,
    )
)

# 13. mako_toml_parse_scalar
register_spec(
    ProofSpec(
        name="mako_toml_parse_scalar",
        setup=_buf_out_setup(_TOML_E_SIZE),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
            st.regs[3] == bv64(_OUT_BASE),
        ),
        postcond=lambda e, st: z3.And(
            _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)),
            z3.Implies(
                st.regs[0] == bv64(_MAKO_OK),
                z3.Or(
                    load_le(st.mem, e.regs[3] + bv64(_TOML_E_KIND), 8) == bv64(_TOML_KIND_BOOL),
                    load_le(st.mem, e.regs[3] + bv64(_TOML_E_KIND), 8) == bv64(_TOML_KIND_INT),
                ),
            ),
        ),
        call_handler=_toml_call_handler,
    )
)

# 14. mako_toml_parse_line
register_spec(
    ProofSpec(
        name="mako_toml_parse_line",
        setup=_buf_out_setup(_TOML_E_SIZE),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], st.regs[2]),
            z3.ULE(st.regs[2], bv64(_BUF_CAP)),
            st.regs[3] == bv64(_OUT_BASE),
        ),
        postcond=lambda e, st: _ok_or_err(
            st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)
        ),
        call_handler=_toml_call_handler,
    )
)

# 15. mako_toml_classify_section
register_spec(
    ProofSpec(
        name="mako_toml_classify_section",
        setup=_buf_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_TOML_MAX_SECT)),
        ),
        postcond=lambda e, st: z3.ULE(st.regs[0], bv64(_TOML_SECT_OTHER)),
        call_handler=_toml_call_handler,
    )
)

# 16. mako_toml_apply_port
register_spec(
    ProofSpec(
        name="mako_toml_apply_port",
        setup=lambda st: (
            st.regions.append(MemRegion("fld", bv64(_OUT_BASE), bv64(8), True)),
            st.regions.append(MemRegion("e", bv64(_ENTRY_BASE), bv64(_TOML_E_SIZE), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_OUT_BASE),
            st.regs[1] == bv64(_ENTRY_BASE),
        ),
        postcond=lambda e, st: z3.And(
            _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
            z3.Implies(
                st.regs[0] == bv64(_MAKO_OK),
                z3.And(
                    z3.UGE(load_le(st.mem, e.regs[0], 8), bv64(1)),
                    z3.ULE(load_le(st.mem, e.regs[0], 8), bv64(65535)),
                ),
            ),
        ),
    )
)

# 17. mako_toml_apply_node_num
register_spec(
    ProofSpec(
        name="mako_toml_apply_node_num",
        setup=_cfg_buf_e_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CFG_BASE),
            st.regs[1] == bv64(_BUF_BASE),
            st.regs[2] == bv64(_ENTRY_BASE),
        ),
        postcond=lambda e, st: _ok_or_err(st.regs[0], (_MAKO_ERR_INVALID, 0, 1)),
        call_handler=_toml_call_handler,
    )
)

# 17b. mako_toml_apply_str
register_spec(
    ProofSpec(
        name="mako_toml_apply_str",
        setup=lambda st: (
            st.regions.append(MemRegion("pair", bv64(_OUT_BASE), bv64(16), True)),
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_BUF_CAP), False)),
            st.regions.append(MemRegion("e", bv64(_ENTRY_BASE), bv64(_TOML_E_SIZE), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_OUT_BASE),
            st.regs[1] == bv64(_BUF_BASE),
            st.regs[2] == bv64(_ENTRY_BASE),
        ),
        postcond=lambda e, st: _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
    )
)

# 17c. mako_toml_apply_flag
register_spec(
    ProofSpec(
        name="mako_toml_apply_flag",
        setup=lambda st: (
            st.regions.append(MemRegion("flags", bv64(_OUT_BASE), bv64(8), True)),
            st.regions.append(MemRegion("e", bv64(_ENTRY_BASE), bv64(_TOML_E_SIZE), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_OUT_BASE),
            st.regs[2] == bv64(_ENTRY_BASE),
        ),
        postcond=lambda e, st: _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
    )
)

# 17d. mako_toml_apply_log_lvl
register_spec(
    ProofSpec(
        name="mako_toml_apply_log_lvl",
        setup=lambda st: (
            st.regions.append(MemRegion("lvl", bv64(_OUT_BASE), bv64(8), True)),
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_BUF_CAP), False)),
            st.regions.append(MemRegion("e", bv64(_ENTRY_BASE), bv64(_TOML_E_SIZE), False)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_OUT_BASE),
            st.regs[1] == bv64(_BUF_BASE),
            st.regs[2] == bv64(_ENTRY_BASE),
        ),
        postcond=lambda e, st: _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_toml_call_handler,
    )
)

# 18. mako_toml_apply_node_misc
register_spec(
    ProofSpec(
        name="mako_toml_apply_node_misc",
        setup=_cfg_buf_e_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CFG_BASE),
            st.regs[1] == bv64(_BUF_BASE),
            st.regs[2] == bv64(_ENTRY_BASE),
        ),
        postcond=lambda e, st: _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_toml_call_handler,
    )
)

# 19. mako_toml_apply_subsect
register_spec(
    ProofSpec(
        name="mako_toml_apply_subsect",
        setup=_cfg_buf_e_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CFG_BASE),
            z3.ULE(st.regs[1], bv64(_TOML_SECT_OTHER)),
            st.regs[2] == bv64(_BUF_BASE),
            st.regs[3] == bv64(_ENTRY_BASE),
        ),
        postcond=lambda e, st: _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_toml_call_handler,
    )
)

# 20. mako_toml_apply_entry
register_spec(
    ProofSpec(
        name="mako_toml_apply_entry",
        setup=_cfg_buf_e_setup,
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_CFG_BASE),
            z3.ULE(st.regs[1], bv64(_TOML_SECT_OTHER)),
            st.regs[2] == bv64(_BUF_BASE),
            st.regs[3] == bv64(_ENTRY_BASE),
        ),
        postcond=lambda e, st: _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID)),
        call_handler=_toml_call_handler,
    )
)

# 21. mako_toml_file_step
register_spec(
    ProofSpec(
        name="mako_toml_file_step",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_BUF_CAP), False)),
            st.regions.append(MemRegion("off", bv64(_OUT_BASE), bv64(8), True)),
            st.regions.append(MemRegion("sect", bv64(_OUT2_BASE), bv64(8), True)),
            st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_CLI_CFG_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_BUF_CAP)),
            st.regs[2] == bv64(_OUT_BASE),
            st.regs[3] == bv64(_OUT2_BASE),
            st.regs[4] == bv64(_CFG_BASE),
            z3.ULT(load_le(st.mem, st.regs[2], 8), st.regs[1]),
            z3.ULE(load_le(st.mem, st.regs[3], 8), bv64(_TOML_SECT_OTHER)),
        ),
        postcond=lambda e, st: z3.And(
            _ok_or_err(st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW)),
            z3.ULT(load_le(e.mem, e.regs[2], 8), load_le(st.mem, e.regs[2], 8)),
            z3.ULE(load_le(st.mem, e.regs[2], 8), e.regs[1]),
        ),
        call_handler=_toml_call_handler,
    )
)

# 22. mako_toml_parse_file
register_spec(
    ProofSpec(
        name="mako_toml_parse_file",
        setup=lambda st: (
            st.regions.append(MemRegion("buf", bv64(_BUF_BASE), bv64(_BUF_CAP), False)),
            st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_CLI_CFG_SIZE), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_BUF_BASE),
            z3.ULE(st.regs[1], bv64(_BUF_CAP)),
            st.regs[2] == bv64(_CFG_BASE),
        ),
        loops=[
            LoopInvariant(
                label=".Ltm_pf_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    z3.ULE(st.regs[22], bv64(_TOML_MAX_LINES)),
                    z3.ULE(load_le(st.mem, st.sp + bv64(48), 8), e.regs[1]),
                    z3.ULE(load_le(st.mem, st.sp + bv64(56), 8), bv64(_TOML_SECT_OTHER)),
                    *_saved_regs_ok(
                        st, e, [(29, 0), (30, 8), (19, 16), (20, 24), (21, 32), (22, 40)]
                    ),
                ),
                variant=lambda e, st: bv64(_TOML_MAX_LINES) - st.regs[22],
            )
        ],
        postcond=lambda e, st: _ok_or_err(
            st.regs[0], (_MAKO_OK, _MAKO_ERR_INVALID, _MAKO_ERR_OVERFLOW, _MAKO_ERR_BOUNDS)
        ),
        call_handler=_toml_call_handler,
    )
)
