"""100% formal machine-code proofs for src/utilities/cli/{cli,log}.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_CLI_CFG_SIZE = 96
_CLI_MAX_ARGC = 64
_JW_SIZE = 24
_IO_VT_SIZE = 64
_ERR_INVALID = -1
_ERR_OVERFLOW = -2
_ERR_BOUNDS = -4
_ERR_IO = -12
_ERR_NOT_FOUND = -13


def _disjoint(
    a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


# --- 1. mako_cli_config_default ---


register_spec(ProofSpec(
    name="mako_cli_config_default",
    setup=lambda st: st.regions.append(
        MemRegion("cfg", st.regs[0], bv64(_CLI_CFG_SIZE), writable=True)
    ),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(8453),
        load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(8545),
        load_le(r.mem, e.regs[0] + bv64(24), 8) == bv64(8551),
        load_le(r.mem, e.regs[0] + bv64(32), 8) == bv64(9001),
        load_le(r.mem, e.regs[0] + bv64(40), 8) == bv64(2),
        load_le(r.mem, e.regs[0] + bv64(80), 8) == bv64(0),
    ),
))


# --- Shared call handler for CLI & logger ---


def _cli_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in ("mako_json_bytes_eq", "mako_cli_match_word"):
        clobber_caller_saved(st, f"cm_{st.steps}")
        rc = z3.BitVec(f"cm_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        st.regs[0] = rc
        return
    if target == "mako_dec_to_u64":
        out = st.regs[2]
        check_mem_access(st, out, 8, True, obligations, f"cdec_0x{st.pc:x}")
        clobber_caller_saved(st, f"cdec_{st.steps}")
        rc = z3.BitVec(f"cdec_rc_{st.steps}", 64)
        val = z3.BitVec(f"cdec_v_{st.steps}", 64)
        st.mem = st.mem.store(out, val, 8)
        st.path_conds.append(
            z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID), rc == bv64(_ERR_OVERFLOW))
        )
        st.regs[0] = rc
        return
    if target == "mako_http_find_byte":
        start, end = st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"cfb_{st.steps}")
        res = z3.BitVec(f"cfb_ret_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(z3.And(z3.UGE(res, start), z3.ULT(res, end)), res == bv64(_ERR_NOT_FOUND))
        )
        st.regs[0] = res
        return
    if target == "mako_cli_parse_num_flag":
        check_mem_access(st, st.regs[4], _CLI_CFG_SIZE, True, obligations, f"cn_0x{st.pc:x}")
        clobber_caller_saved(st, f"cn_{st.steps}")
        rc = z3.BitVec(f"cn_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_cli_config_default":
        check_mem_access(st, st.regs[0], _CLI_CFG_SIZE, True, obligations, f"cd_0x{st.pc:x}")
        clobber_caller_saved(st, f"cd_{st.steps}")
        return
    if target == "mako_cstr_len_bounded":
        mx = st.regs[1]
        clobber_caller_saved(st, f"cs_{st.steps}")
        ln = z3.BitVec(f"cs_ln_{st.steps}", 64)
        st.path_conds.append(z3.ULE(ln, mx))
        st.regs[0] = ln
        return
    if target in ("mako_cli_parse_cmd", "mako_cli_parse_meta_cmd"):
        clobber_caller_saved(st, f"ccmd_{st.steps}")
        rc = z3.BitVec(f"ccmd_rc_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(z3.And(z3.UGE(rc, bv64(1)), z3.ULE(rc, bv64(7))), rc == bv64(_ERR_INVALID))
        )
        st.regs[0] = rc
        return
    if target == "mako_cli_parse_flag":
        check_mem_access(st, st.regs[2], _CLI_CFG_SIZE, True, obligations, f"cfl_0x{st.pc:x}")
        clobber_caller_saved(st, f"cfl_{st.steps}")
        rc = z3.BitVec(f"cfl_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target in ("mako_json_w_raw", "mako_json_w_byte", "mako_json_w_u64"):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"lw_0x{st.pc:x}")
        clobber_caller_saved(st, f"lw_{st.steps}")
        rc = z3.BitVec(f"lw_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS)))
        st.regs[0] = rc
        return
    if target == "mako_json_w_str":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"lws_0x{st.pc:x}")
        clobber_caller_saved(st, f"lws_{st.steps}")
        rc = z3.BitVec(f"lws_rc_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(rc == bv64(0), rc == bv64(_ERR_BOUNDS), rc == bv64(_ERR_INVALID))
        )
        st.regs[0] = rc
        return
    if target == "mako_log_level_str":
        out = st.regs[1]
        check_mem_access(st, out, 8, True, obligations, f"lls_0x{st.pc:x}")
        clobber_caller_saved(st, f"lls_{st.steps}")
        p = z3.BitVec(f"lls_p_{st.steps}", 64)
        ln = z3.BitVec(f"lls_ln_{st.steps}", 64)
        st.mem = st.mem.store(out, p, 8)
        st.path_conds.append(z3.Or(ln == bv64(4), ln == bv64(5)))
        st.regs[0] = ln
        return
    if target == "mako_hex_encode_u64":
        check_mem_access(st, st.regs[1], 16, True, obligations, f"lhe_0x{st.pc:x}")
        clobber_caller_saved(st, f"lhe_{st.steps}")
        st.regs[0] = bv64(16)
        return
    if target == "mako_io_write":
        check_mem_access(st, st.regs[0], _IO_VT_SIZE, False, obligations, f"liow_0x{st.pc:x}")
        clobber_caller_saved(st, f"liow_{st.steps}")
        st.regs[0] = z3.BitVec(f"liow_rc_{st.steps}", 64)
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 2..6. CLI Parser functions ---


register_spec(ProofSpec(
    name="mako_cli_match_word",
    call_handler=_cli_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


register_spec(ProofSpec(
    name="mako_cli_parse_meta_cmd",
    call_handler=_cli_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(6), r.regs[0] == bv64(7), r.regs[0] == bv64(_ERR_INVALID)
    ),
))


register_spec(ProofSpec(
    name="mako_cli_parse_cmd",
    call_handler=_cli_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(7))),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


register_spec(ProofSpec(
    name="mako_cli_parse_num_flag",
    setup=lambda st: st.regions.append(
        MemRegion("cfg", st.regs[4], bv64(_CLI_CFG_SIZE), writable=True)
    ),
    call_handler=_cli_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


register_spec(ProofSpec(
    name="mako_cli_parse_flag",
    setup=lambda st: st.regions.append(
        MemRegion("cfg", st.regs[2], bv64(_CLI_CFG_SIZE), writable=True)
    ),
    call_handler=_cli_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
))


def _setup_parse_argv(st: SymState) -> None:
    argc, argv, cfg = st.regs[0], st.regs[1], st.regs[2]
    argv_bytes = argc << bv64(3)
    st.regions.extend([
        MemRegion("argv", argv, argv_bytes, writable=False),
        MemRegion("cfg", cfg, bv64(_CLI_CFG_SIZE), writable=True),
    ])
    st.path_conds.append(_disjoint(argv, argv_bytes, cfg, bv64(_CLI_CFG_SIZE)))


register_spec(ProofSpec(
    name="mako_cli_parse_argv",
    setup=_setup_parse_argv,
    call_handler=_cli_call_handler,
    loops=(
        LoopInvariant(
            label=".Lcpa_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(e.regs[0], bv64(_CLI_MAX_ARGC)),
                z3.UGE(st.regs[23], bv64(2)),
                z3.ULE(st.regs[23], e.regs[0]),
            ),
            variant=lambda e, st: e.regs[0] - st.regs[23],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 23, 24, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        z3.And(z3.UGT(e.regs[0], bv64(_CLI_MAX_ARGC)), r.regs[0] == bv64(_ERR_BOUNDS)),
    ),
))


# --- 7..12. Structured Logger functions (log.S) ---


register_spec(ProofSpec(
    name="mako_log_level_str",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[1], bv64(8), writable=True)),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(4), r.regs[0] == bv64(5)),
))


def _setup_log_w(st: SymState) -> None:
    st.regions.append(MemRegion("w", st.regs[0], bv64(_JW_SIZE), writable=True))


for _lfn in ("mako_log_begin", "mako_log_kv_str"):
    register_spec(ProofSpec(
        name=_lfn,
        setup=_setup_log_w,
        call_handler=_cli_call_handler,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS), r.regs[0] == bv64(_ERR_INVALID)
        ),
    ))


for _lfn in ("mako_log_kv_u64", "mako_log_kv_hex64"):
    register_spec(ProofSpec(
        name=_lfn,
        setup=_setup_log_w,
        call_handler=_cli_call_handler,
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_BOUNDS)),
    ))


def _setup_log_flush(st: SymState) -> None:
    w, vt = st.regs[0], st.regs[1]
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("vt", vt, bv64(_IO_VT_SIZE), writable=False),
    ])
    st.path_conds.append(_disjoint(w, bv64(_JW_SIZE), vt, bv64(_IO_VT_SIZE)))


register_spec(ProofSpec(
    name="mako_log_flush",
    setup=_setup_log_flush,
    call_handler=_cli_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.Extract(63, 63, r.regs[0]) == z3.BitVecVal(0, 1)),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_IO),
    ),
))
