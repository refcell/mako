"""Formal Z3 machine-code specifications for src/batcher/cli/cli.S.

Covers all 23 pure-ASM functions in the BatcherCli argv/flag parser & BatcherConfig builder:
  mako_bcli_{store_u64,store_pair,update_flags,mark_seen,zero_tail,init,count_csv,
    parse_gwei,parse_da_type,parse_throttle_strat,strip_0x_addr,parse_addr20,
    read_tbl_entry,lookup_flag,apply_str,apply_enum,apply_special_u64,apply_num,
    parse_arg,prepare_frame_limit,finalize,load_argv_item,parse_argv}.
"""

from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1

BCLI_SIZE = 512
BCFG_SIZE = 256
BCFG_MAX_FRAME_SIZE = 16
BCFG_DA_TYPE = 48
BCFG_FLAGS = 136
BCFG_SHADOW_INBOX = 152
BCFG_MAX_BLOB_FRAME = 130043
BCFG_MAX_SEQUENCERS = 8

BCLI_ADMIN_ADDR_LEN = 312
BCLI_METRICS_PORT = 328
BCLI_MAX_CALLDATA = 336
BCLI_WAIT_SYNC_TIMEOUT_MS = 344
BCLI_PUBLISH_RETRIES = 352
BCLI_SEEN_FLAGS = 408

BCLI_SEEN_REQUIRED_MASK = 3
BCLI_SEEN_MAX_CALLDATA = 4
BCLI_MAX_ARGC = 64
BCLI_MAX_ARG_LEN = 256
BCLI_FLAG_COUNT = 44
BCLI_MAX_GWEI_INT = 18_446_744_073

_FRESH_CTR = 0


def _fresh(prefix: str) -> z3.BitVecRef:
    global _FRESH_CTR
    _FRESH_CTR += 1
    return z3.BitVec(f"{prefix}_{_FRESH_CTR}", 64)


def _load64(mem: SymMem, base: z3.BitVecRef, off: int) -> z3.BitVecRef:
    return mem.load(base + bv64(off), 8)


def _add_reg(
    st: SymState, idx: int, name: str, base: int, size: z3.BitVecRef | int, writable: bool
) -> None:
    b = bv64(base)
    sz = bv64(size) if isinstance(size, int) else size
    st.regs[idx] = b
    st.regions.append(MemRegion(name, b, sz, writable=writable))


def _chk(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obs: List[Tuple[str, z3.BoolRef]],
    tag: str,
    reg_name: str = "",
) -> None:
    allowed = []
    if reg_name == "stack":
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
        if (not writable) or reg.writable:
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
    sw = []
    cov = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            sw.append((wa, wv, wl))
            if wl == 8:
                cov.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in cov:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    st.mem = SymMem(
        z3.Array(f"m_cli_{_fresh('h')}", z3.BitVecSort(64), z3.BitVecSort(8)),
        tuple(saved) + tuple(sw),
        st.mem.bv_conds,
    )


def _saved_regs(e: SymState, st: SymState, frame_size: int, n_pairs: int) -> z3.BoolRef:
    sp = e.stack_top - bv64(frame_size)
    conds = [
        st.sp == sp,
        st.mem.load(sp, 8) == e.regs[29],
        st.mem.load(sp + bv64(8), 8) == e.regs[30],
    ]
    for p in range(n_pairs):
        off = 16 + p * 16
        r0 = 19 + p * 2
        conds.append(st.mem.load(sp + bv64(off), 8) == e.regs[r0])
        conds.append(st.mem.load(sp + bv64(off + 8), 8) == e.regs[r0 + 1])
    return z3.And(*conds)


# =========================================================================
# 1-5: Leaf struct accessors and tail zero/default initializer
# =========================================================================

def _setup_cli(st: SymState, reg_idx: int = 0) -> None:
    _add_reg(st, reg_idx, "cli", 0x10000000, BCLI_SIZE, True)


register_spec(ProofSpec(
    name="mako_bcli_store_u64",
    setup=lambda st: _setup_cli(st, 0),
    postcond=lambda e, r: z3.And(
        z3.If(
            z3.And((e.regs[1] & bv64(7)) == bv64(0), z3.ULE(e.regs[1], bv64(BCLI_SIZE - 8))),
            z3.And(r.regs[0] == bv64(MAKO_OK), r.mem.load(e.regs[0] + e.regs[1], 8) == e.regs[2]),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_bcli_store_pair",
    setup=lambda st: _setup_cli(st, 0),
    postcond=lambda e, r: z3.If(
        z3.And((e.regs[1] & bv64(7)) == bv64(0), z3.ULE(e.regs[1], bv64(BCLI_SIZE - 16))),
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            r.mem.load(e.regs[0] + e.regs[1], 8) == e.regs[2],
            r.mem.load(e.regs[0] + e.regs[1] + bv64(8), 8) == e.regs[3],
        ),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
    ),
))

register_spec(ProofSpec(
    name="mako_bcli_update_flags",
    setup=lambda st: _setup_cli(st, 0),
    postcond=lambda e, r: _load64(r.mem, e.regs[0], BCFG_FLAGS)
    == ((_load64(e.mem, e.regs[0], BCFG_FLAGS) & ~e.regs[2]) | e.regs[1]),
))

register_spec(ProofSpec(
    name="mako_bcli_mark_seen",
    setup=lambda st: _setup_cli(st, 0),
    postcond=lambda e, r: _load64(r.mem, e.regs[0], BCLI_SEEN_FLAGS)
    == (_load64(e.mem, e.regs[0], BCLI_SEEN_FLAGS) | e.regs[1]),
))

register_spec(ProofSpec(
    name="mako_bcli_zero_tail",
    setup=lambda st: _setup_cli(st, 0),
    loops=(
        LoopInvariant(
            label=".Lbzt_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                z3.UGE(st.regs[1], bv64(256)),
                z3.ULE(st.regs[1], bv64(BCLI_SIZE)),
                (st.regs[1] & bv64(15)) == bv64(0),
            ),
            variant=lambda e, st: bv64(BCLI_SIZE) - st.regs[1],
            havoc_regs=(1, 2),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        _load64(r.mem, e.regs[0], BCLI_ADMIN_ADDR_LEN) == bv64(9),
        _load64(r.mem, e.regs[0], BCLI_METRICS_PORT) == bv64(9001),
        _load64(r.mem, e.regs[0], BCLI_WAIT_SYNC_TIMEOUT_MS) == bv64(600000),
        _load64(r.mem, e.regs[0], BCLI_PUBLISH_RETRIES) == bv64(10),
    ),
))


def _ch_init(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee == "mako_bcfg_default":
        _chk(st, st.regs[0], bv64(BCFG_SIZE), True, obs, "bcfg_def", "cli")
        _havoc(st, 32)
        clobber_caller_saved(st, "bcfg_def")
        return True
    if callee == "mako_bcli_zero_tail":
        _chk(st, st.regs[0], bv64(BCLI_SIZE), True, obs, "zero_tail", "cli")
        _havoc(st, 32)
        clobber_caller_saved(st, "zero_tail")
        return True
    return False


register_spec(ProofSpec(
    name="mako_bcli_init",
    setup=lambda st: _setup_cli(st, 0),
    call_handler=_ch_init,
    postcond=lambda e, r: z3.BoolVal(True),
))


# =========================================================================
# 7-13: CSV counter, Gwei decimal parser, enum & 20-byte address parsers
# =========================================================================

def _setup_buf_ro(st: SymState) -> None:
    _add_reg(st, 0, "buf", 0x20000000, st.regs[1], False)


register_spec(ProofSpec(
    name="mako_bcli_count_csv",
    setup=_setup_buf_ro,
    precond=lambda st: z3.ULE(st.regs[1], bv64(512)),
    loops=(
        LoopInvariant(
            label=".Lbcc_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.UGT(st.regs[1], bv64(0)),
                z3.ULE(st.regs[1], bv64(BCLI_MAX_ARG_LEN)),
                z3.ULE(st.regs[2], st.regs[1]),
                z3.UGE(st.regs[3], bv64(1)),
                z3.ULE(st.regs[3], bv64(BCFG_MAX_SEQUENCERS)),
                z3.ULE(st.regs[4], st.regs[2]),
            ),
            variant=lambda e, st: st.regs[1] - st.regs[2],
            havoc_regs=(2, 3, 4, 5),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(BCFG_MAX_SEQUENCERS))),
        ),
        z3.Implies(
            z3.Or(e.regs[1] == bv64(0), z3.UGT(e.regs[1], bv64(BCLI_MAX_ARG_LEN))),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    ),
))


def _setup_gwei(st: SymState) -> None:
    _add_reg(st, 0, "buf", 0x20000000, st.regs[1], False)
    _add_reg(st, 2, "out_wei", 0x30000000, 8, True)


register_spec(ProofSpec(
    name="mako_bcli_parse_gwei",
    setup=_setup_gwei,
    precond=lambda st: z3.ULE(st.regs[1], bv64(64)),
    loops=(
        LoopInvariant(
            label=".Lbpg_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.UGT(st.regs[1], bv64(0)),
                z3.ULE(st.regs[1], bv64(32)),
                z3.ULE(st.regs[3], st.regs[1]),
                z3.ULE(st.regs[4], bv64(BCLI_MAX_GWEI_INT)),
                z3.ULE(st.regs[6], bv64(9)),
                st.regs[9] == bv64(10),
                st.regs[10] == bv64(BCLI_MAX_GWEI_INT),
            ),
            variant=lambda e, st: st.regs[1] - st.regs[3],
            havoc_regs=(3, 4, 5, 6, 7, 8, 11, 12),
        ),
        LoopInvariant(
            label=".Lbpg_scale",
            invariant=lambda e, st: z3.And(
                st.regs[2] == e.regs[2],
                z3.UGT(e.regs[1], bv64(0)),
                z3.ULE(e.regs[1], bv64(32)),
                z3.ULE(st.regs[6], bv64(9)),
                st.regs[9] == bv64(10),
            ),
            variant=lambda e, st: bv64(9) - st.regs[6],
            havoc_regs=(5, 6),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(
            z3.Or(e.regs[1] == bv64(0), z3.UGT(e.regs[1], bv64(32))),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    ),
))


def _ch_match_word(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee == "mako_cli_match_word":
        _chk(st, st.regs[0], st.regs[1], False, obs, "mw_a", "buf")
        _chk(st, st.regs[2], st.regs[3], False, obs, "mw_b", "")
        clobber_caller_saved(st, "mw")
        m = _fresh("mw")
        st.regs[0] = z3.If((m & bv64(1)) == bv64(0), bv64(0), bv64(1))
        return True
    return False


register_spec(ProofSpec(
    name="mako_bcli_parse_da_type",
    setup=_setup_buf_ro,
    precond=lambda st: z3.ULE(st.regs[1], bv64(BCLI_MAX_ARG_LEN)),
    call_handler=_ch_match_word,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(1),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
    ),
))

register_spec(ProofSpec(
    name="mako_bcli_parse_throttle_strat",
    setup=_setup_buf_ro,
    precond=lambda st: z3.ULE(st.regs[1], bv64(BCLI_MAX_ARG_LEN)),
    call_handler=_ch_match_word,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(1),
        r.regs[0] == bv64(2),
        r.regs[0] == bv64(3),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
    ),
))


def _setup_strip_addr(st: SymState) -> None:
    _add_reg(st, 0, "buf", 0x20000000, st.regs[1], False)
    _add_reg(st, 2, "out_hex", 0x30000000, 8, True)


register_spec(ProofSpec(
    name="mako_bcli_strip_0x_addr",
    setup=_setup_strip_addr,
    precond=lambda st: z3.ULE(st.regs[1], bv64(BCLI_MAX_ARG_LEN)),
    postcond=lambda e, r: z3.If(
        e.regs[1] == bv64(40),
        z3.And(r.regs[0] == bv64(MAKO_OK), _load64(r.mem, e.regs[2], 0) == e.regs[0]),
        z3.If(
            z3.And(
                e.regs[1] == bv64(42),
                e.mem.load(e.regs[0], 1) == z3.BitVecVal(48, 8),
                (e.mem.load(e.regs[0] + bv64(1), 1) | z3.BitVecVal(0x20, 8))
                == z3.BitVecVal(120, 8),
            ),
            z3.And(
                r.regs[0] == bv64(MAKO_OK),
                _load64(r.mem, e.regs[2], 0) == e.regs[0] + bv64(2),
            ),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    ),
))


def _setup_parse_addr20(st: SymState) -> None:
    _add_reg(st, 0, "buf", 0x20000000, st.regs[1], False)
    _add_reg(st, 2, "out20", 0x30000000, 20, True)


def _ch_parse_addr20(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee == "mako_bcli_strip_0x_addr":
        _chk(st, st.regs[0], st.regs[1], False, obs, "sa_in", "buf")
        _chk(st, st.regs[2], bv64(8), True, obs, "sa_out", "stack")
        v, vlen, outp = st.regs[0], st.regs[1], st.regs[2]
        clobber_caller_saved(st, "sa")
        ok = z3.Or(vlen == bv64(40), vlen == bv64(42))
        hexp = z3.If(vlen == bv64(40), v, v + bv64(2))
        st.mem = st.mem.store(outp, hexp, 8)
        f = _fresh("sa_ok")
        st.regs[0] = z3.If(
            z3.And(ok, (f & bv64(1)) == bv64(0)), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID)
        )
        return True
    if callee == "mako_hex_decode":
        _chk(st, st.regs[0], bv64(20), True, obs, "hd_dst", "out20")
        _chk(st, st.regs[1], st.regs[2], False, obs, "hd_src", "buf")
        _havoc(st, 48)
        clobber_caller_saved(st, "hd")
        f = _fresh("hd_rc")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(20), bv64(MAKO_ERR_INVALID))
        return True
    return False


register_spec(ProofSpec(
    name="mako_bcli_parse_addr20",
    setup=_setup_parse_addr20,
    precond=lambda st: z3.ULE(st.regs[1], bv64(BCLI_MAX_ARG_LEN)),
    call_handler=_ch_parse_addr20,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


# =========================================================================
# 13-14: Table reader and flag lookup loop
# =========================================================================

def _setup_read_tbl(st: SymState) -> None:
    _add_reg(st, 1, "out4", 0x30000000, 32, True)


register_spec(ProofSpec(
    name="mako_bcli_read_tbl_entry",
    setup=_setup_read_tbl,
    precond=lambda st: z3.ULT(st.regs[0], bv64(BCLI_FLAG_COUNT)),
    postcond=lambda e, r: z3.And(
        z3.ULE(_load64(r.mem, e.regs[1], 0), bv64(0xFFFF)),
        z3.ULE(_load64(r.mem, e.regs[1], 8), bv64(0xFFFF)),
        z3.ULE(_load64(r.mem, e.regs[1], 16), bv64(0xFFFF)),
        z3.ULE(_load64(r.mem, e.regs[1], 24), bv64(0xFFFF)),
    ),
))


def _setup_lookup(st: SymState) -> None:
    _add_reg(st, 0, "buf", 0x20000000, st.regs[1], False)
    _add_reg(st, 2, "out_k", 0x30000000, 8, True)
    _add_reg(st, 3, "out_p", 0x31000000, 8, True)


def _ch_lookup(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee == "mako_bcli_read_tbl_entry":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append(("tbl_idx_bounds", z3.Implies(pcond, z3.ULT(st.regs[0], bv64(BCLI_FLAG_COUNT)))))
        _chk(st, st.regs[1], bv64(32), True, obs, "rte_out", "stack")
        outp = st.regs[1]
        clobber_caller_saved(st, "rte")
        st.mem = st.mem.store(outp, _fresh("t_off") & bv64(0xFFFF), 8)
        st.mem = st.mem.store(outp + bv64(8), _fresh("t_len") & bv64(0xFFFF), 8)
        st.mem = st.mem.store(outp + bv64(16), _fresh("t_kind") & bv64(0xFFFF), 8)
        st.mem = st.mem.store(outp + bv64(24), _fresh("t_param") & bv64(0xFFFF), 8)
        return True
    return _ch_match_word(st, callee, obs)


register_spec(ProofSpec(
    name="mako_bcli_lookup_flag",
    setup=_setup_lookup,
    precond=lambda st: z3.ULE(st.regs[1], bv64(BCLI_MAX_ARG_LEN)),
    call_handler=_ch_lookup,
    loops=(
        LoopInvariant(
            label=".Lblf_loop",
            invariant=lambda e, st: z3.And(
                _saved_regs(e, st, 96, 3),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[23], bv64(BCLI_FLAG_COUNT)),
            ),
            variant=lambda e, st: bv64(BCLI_FLAG_COUNT) - st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                        19, 20, 21, 22, 23, 24, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# =========================================================================
# 15-19: Flag applicators and single-arg dispatcher
# =========================================================================

def _ch_cli_helpers(
    st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]], frame: int
) -> bool:
    if callee == "mako_bcli_store_u64":
        _chk(st, st.regs[0], bv64(BCLI_SIZE), True, obs, "su64", "cli")
        _havoc(st, frame)
        clobber_caller_saved(st, "su64")
        f = _fresh("su64")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    if callee == "mako_bcli_store_pair":
        _chk(st, st.regs[0], bv64(BCLI_SIZE), True, obs, "spair", "cli")
        _havoc(st, frame)
        clobber_caller_saved(st, "spair")
        f = _fresh("spair")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    if callee == "mako_bcli_update_flags":
        _chk(st, st.regs[0], bv64(BCLI_SIZE), True, obs, "uflg", "cli")
        _havoc(st, frame)
        clobber_caller_saved(st, "uflg")
        return True
    if callee == "mako_bcli_mark_seen":
        _chk(st, st.regs[0], bv64(BCLI_SIZE), True, obs, "mseen", "cli")
        _havoc(st, frame)
        clobber_caller_saved(st, "mseen")
        return True
    return False


def _setup_apply_v(st: SymState, v_idx: int, vl_idx: int) -> None:
    _setup_cli(st, 0)
    _add_reg(st, v_idx, "val", 0x20000000, st.regs[vl_idx], False)


def _ch_apply_str(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if _ch_cli_helpers(st, callee, obs, 48):
        return True
    if callee == "mako_bcli_count_csv":
        _chk(st, st.regs[0], st.regs[1], False, obs, "csv", "val")
        clobber_caller_saved(st, "csv")
        f = _fresh("csv")
        st.regs[0] = z3.If(
            (f & bv64(1)) == bv64(0), bv64(1) + (f & bv64(7)), bv64(MAKO_ERR_INVALID)
        )
        return True
    return False


register_spec(ProofSpec(
    name="mako_bcli_apply_str",
    setup=lambda st: _setup_apply_v(st, 2, 3),
    precond=lambda st: z3.ULE(st.regs[3], bv64(BCLI_MAX_ARG_LEN)),
    call_handler=_ch_apply_str,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


def _ch_apply_enum(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if _ch_cli_helpers(st, callee, obs, 32):
        return True
    if callee in ("mako_bcli_parse_da_type", "mako_bcli_parse_throttle_strat"):
        _chk(st, st.regs[0], st.regs[1], False, obs, "penum", "val")
        clobber_caller_saved(st, "penum")
        f = _fresh("penum")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), f & bv64(3), bv64(MAKO_ERR_INVALID))
        return True
    if callee == "mako_bcli_parse_addr20":
        _chk(st, st.regs[0], st.regs[1], False, obs, "pa_v", "val")
        _chk(st, st.regs[2], bv64(20), True, obs, "pa_out", "cli")
        _havoc(st, 32)
        clobber_caller_saved(st, "pa20")
        f = _fresh("pa20")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    return False


register_spec(ProofSpec(
    name="mako_bcli_apply_enum",
    setup=lambda st: _setup_apply_v(st, 2, 3),
    precond=lambda st: z3.ULE(st.regs[3], bv64(BCLI_MAX_ARG_LEN)),
    call_handler=_ch_apply_enum,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))

register_spec(ProofSpec(
    name="mako_bcli_apply_special_u64",
    setup=lambda st: _setup_cli(st, 0),
    call_handler=lambda st, c, obs: _ch_cli_helpers(st, c, obs, 32),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


def _ch_apply_num(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if _ch_cli_helpers(st, callee, obs, 64):
        return True
    if callee in ("mako_dec_to_u64", "mako_bcli_parse_gwei"):
        _chk(st, st.regs[0], st.regs[1], False, obs, "pnum_v", "val")
        _chk(st, st.regs[2], bv64(8), True, obs, "pnum_o", "stack")
        outp = st.regs[2]
        clobber_caller_saved(st, "pnum")
        st.mem = st.mem.store(outp, _fresh("pnum_val"), 8)
        f = _fresh("pnum_rc")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    if callee == "mako_bcli_apply_special_u64":
        _chk(st, st.regs[0], bv64(BCLI_SIZE), True, obs, "spec_cli", "cli")
        _havoc(st, 64)
        clobber_caller_saved(st, "spec")
        f = _fresh("spec_rc")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    return False


register_spec(ProofSpec(
    name="mako_bcli_apply_num",
    setup=lambda st: _setup_apply_v(st, 3, 4),
    precond=lambda st: z3.ULE(st.regs[4], bv64(BCLI_MAX_ARG_LEN)),
    call_handler=_ch_apply_num,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


def _setup_parse_arg(st: SymState) -> None:
    _add_reg(st, 0, "arg", 0x20000000, st.regs[1], False)
    _setup_cli(st, 2)


def _ch_parse_arg(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if _ch_cli_helpers(st, callee, obs, 80):
        return True
    if callee == "mako_http_find_byte":
        _chk(st, st.regs[0], st.regs[2], False, obs, "fb", "arg")
        alen = st.regs[2]
        clobber_caller_saved(st, "fb")
        pos = _fresh("eq_pos")
        f = _fresh("eq_found")
        st.regs[0] = z3.If(
            z3.And((f & bv64(1)) == bv64(0), z3.ULT(pos, alen)),
            pos,
            bv64(-1),
        )
        return True
    if callee == "mako_bcli_lookup_flag":
        _chk(st, st.regs[0], st.regs[1], False, obs, "lk_k", "arg")
        _chk(st, st.regs[2], bv64(8), True, obs, "lk_o1", "stack")
        _chk(st, st.regs[3], bv64(8), True, obs, "lk_o2", "stack")
        o1, o2 = st.regs[2], st.regs[3]
        clobber_caller_saved(st, "lk")
        st.mem = st.mem.store(o1, _fresh("lk_kind") & bv64(7), 8)
        st.mem = st.mem.store(o2, _fresh("lk_param") & bv64(0xFFFF), 8)
        f = _fresh("lk_hit")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(1), bv64(0))
        return True
    if callee in ("mako_bcli_apply_str", "mako_bcli_apply_enum"):
        _chk(st, st.regs[0], bv64(BCLI_SIZE), True, obs, "ap_cli", "cli")
        _chk(st, st.regs[2], st.regs[3], False, obs, "ap_v", "arg")
        _havoc(st, 80)
        clobber_caller_saved(st, "ap")
        f = _fresh("ap_rc")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    if callee == "mako_bcli_apply_num":
        _chk(st, st.regs[0], bv64(BCLI_SIZE), True, obs, "an_cli", "cli")
        _chk(st, st.regs[3], st.regs[4], False, obs, "an_v", "arg")
        _havoc(st, 80)
        clobber_caller_saved(st, "an")
        f = _fresh("an_rc")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    return False


register_spec(ProofSpec(
    name="mako_bcli_parse_arg",
    setup=_setup_parse_arg,
    precond=lambda st: z3.ULE(st.regs[1], bv64(512)),
    call_handler=_ch_parse_arg,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(
            z3.Or(e.regs[1] == bv64(0), z3.UGT(e.regs[1], bv64(BCLI_MAX_ARG_LEN))),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
        ),
    ),
))


# =========================================================================
# 20-23: Finalize, argv loader, and top-level argv parser
# =========================================================================

def _expected_frame_limit(e: SymState) -> z3.BitVecRef:
    seen = _load64(e.mem, e.regs[0], BCLI_SEEN_FLAGS)
    da = _load64(e.mem, e.regs[0], BCFG_DA_TYPE)
    cd = _load64(e.mem, e.regs[0], BCLI_MAX_CALLDATA)
    cd_sub = z3.If(cd == bv64(0), bv64(0), cd - bv64(1))
    return z3.If(
        z3.Or(da == bv64(0), (seen & bv64(BCLI_SEEN_MAX_CALLDATA)) == bv64(0)),
        bv64(BCFG_MAX_BLOB_FRAME),
        cd_sub,
    )


register_spec(ProofSpec(
    name="mako_bcli_prepare_frame_limit",
    setup=lambda st: _setup_cli(st, 0),
    postcond=lambda e, r: z3.If(
        (_load64(e.mem, e.regs[0], BCLI_SEEN_FLAGS) & bv64(BCLI_SEEN_REQUIRED_MASK))
        == bv64(BCLI_SEEN_REQUIRED_MASK),
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            _load64(r.mem, e.regs[0], BCFG_MAX_FRAME_SIZE) == _expected_frame_limit(e),
        ),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
    ),
))


def _ch_finalize(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee in ("mako_bcli_prepare_frame_limit", "mako_bcfg_validate"):
        sz = BCLI_SIZE if callee == "mako_bcli_prepare_frame_limit" else BCFG_SIZE
        _chk(st, st.regs[0], bv64(sz), True, obs, callee, "cli")
        _havoc(st, 32)
        clobber_caller_saved(st, callee)
        f = _fresh("fin_rc")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    return False


register_spec(ProofSpec(
    name="mako_bcli_finalize",
    setup=lambda st: _setup_cli(st, 0),
    call_handler=_ch_finalize,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))


def _setup_load_item(st: SymState) -> None:
    _add_reg(st, 0, "ptrs", 0x20000000, BCLI_MAX_ARGC * 8, False)
    _add_reg(st, 1, "lens", 0x21000000, BCLI_MAX_ARGC * 8, False)
    _add_reg(st, 3, "out_p", 0x30000000, 8, True)
    _add_reg(st, 4, "out_l", 0x31000000, 8, True)


register_spec(ProofSpec(
    name="mako_bcli_load_argv_item",
    setup=_setup_load_item,
    precond=lambda st: z3.ULT(st.regs[2], bv64(BCLI_MAX_ARGC)),
    postcond=lambda e, r: z3.And(
        _load64(r.mem, e.regs[3], 0) == e.mem.load(e.regs[0] + (e.regs[2] << bv64(3)), 8),
        _load64(r.mem, e.regs[4], 0) == e.mem.load(e.regs[1] + (e.regs[2] << bv64(3)), 8),
    ),
))


def _setup_parse_argv(st: SymState) -> None:
    _add_reg(st, 0, "ptrs", 0x20000000, BCLI_MAX_ARGC * 8, False)
    _add_reg(st, 1, "lens", 0x21000000, BCLI_MAX_ARGC * 8, False)
    _setup_cli(st, 3)
    st.regions.append(
        MemRegion("arg_pool", bv64(0x40000000), bv64(BCLI_MAX_ARG_LEN), writable=False)
    )


def _ch_parse_argv(st: SymState, callee: str, obs: List[Tuple[str, z3.BoolRef]]) -> bool:
    if callee == "mako_bcli_init":
        _chk(st, st.regs[0], bv64(BCLI_SIZE), True, obs, "pa_init", "cli")
        _havoc(st, 80)
        clobber_caller_saved(st, "pa_init")
        return True
    if callee == "mako_bcli_load_argv_item":
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append(("argv_idx_bounds", z3.Implies(pcond, z3.ULT(st.regs[2], bv64(BCLI_MAX_ARGC)))))
        _chk(st, st.regs[0], bv64(BCLI_MAX_ARGC * 8), False, obs, "la_p", "ptrs")
        _chk(st, st.regs[1], bv64(BCLI_MAX_ARGC * 8), False, obs, "la_l", "lens")
        _chk(st, st.regs[3], bv64(8), True, obs, "la_op", "stack")
        _chk(st, st.regs[4], bv64(8), True, obs, "la_ol", "stack")
        op, ol = st.regs[3], st.regs[4]
        clobber_caller_saved(st, "la")
        st.mem = st.mem.store(op, bv64(0x40000000), 8)
        st.mem = st.mem.store(ol, _fresh("arg_len") & bv64(0xFF), 8)
        return True
    if callee == "mako_bcli_parse_arg":
        _chk(st, st.regs[0], st.regs[1], False, obs, "parg_a", "arg_pool")
        _chk(st, st.regs[2], bv64(BCLI_SIZE), True, obs, "parg_c", "cli")
        _havoc(st, 80)
        clobber_caller_saved(st, "parg")
        f = _fresh("parg_rc")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    if callee == "mako_bcli_finalize":
        _chk(st, st.regs[0], bv64(BCLI_SIZE), True, obs, "pfin", "cli")
        _havoc(st, 80)
        clobber_caller_saved(st, "pfin")
        f = _fresh("pfin_rc")
        st.regs[0] = z3.If((f & bv64(1)) == bv64(0), bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return True
    return False


register_spec(ProofSpec(
    name="mako_bcli_parse_argv",
    setup=_setup_parse_argv,
    call_handler=_ch_parse_argv,
    loops=(
        LoopInvariant(
            label=".Lbpar_loop",
            invariant=lambda e, st: z3.And(
                _saved_regs(e, st, 80, 3),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                z3.ULE(st.regs[21], bv64(BCLI_MAX_ARGC)),
                z3.ULE(st.regs[23], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                        19, 20, 21, 22, 23, 24, 29, 30),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.UGT(e.regs[2], bv64(BCLI_MAX_ARGC)), r.regs[0] == bv64(MAKO_ERR_INVALID)),
    ),
))
