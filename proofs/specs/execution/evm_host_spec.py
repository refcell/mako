"""100% formal machine-code proofs for src/execution/evm/host.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

EVM_HOST_SIZE = 128
EVM_HVT_SIZE = 128
EVM_STATE_SIZE = 128
EVM_FRAME_SIZE = 304
EVM_AE_SIZE = 128
EVM_ACCT_INFO_SIZE = 80
EVM_SD_INFO_SIZE = 32
EVM_CALL_PARAMS_SIZE = 128
EVM_CREATE_PARAMS_SIZE = 128
EVM_CALL_RESULT_SIZE = 64
EVM_CS_TOTAL_SIZE = 160
EVM_CHILD_ARENA_STRIDE = 49664

EVM_H_STATE_PTR = 0
EVM_H_ARENA_PTR = 24
EVM_H_ARENA_OFF = 32
EVM_H_ARENA_CAP = 40
EVM_H_CUR_CALLER = 80
EVM_H_CUR_ADDR = 88

EVM_ST_ACCTS_PTR = 0
EVM_ST_ACCTS_LEN = 8
EVM_ST_ACCTS_CAP = 16
EVM_ST_SLOTS_PTR = 24
EVM_ST_SLOTS_LEN = 32
EVM_SE_SIZE = 128
EVM_ST_LOGS_PTR = 96
EVM_ST_LOGS_LEN = 104
EVM_ST_LOGS_CAP = 112

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_UNDERFLOW = -3
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_FULL = -14


def _disjoint(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef,
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _saved_frame(e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]) -> z3.BoolRef:
    conds = [
        st.sp == e.sp - bv64(frame),
        st.mem.load(st.sp, 8) == e.regs[29],
        st.mem.load(st.sp + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        conds.append(st.mem.load(st.sp + bv64(16 + 8 * i), 8) == e.regs[r])
    return z3.And(*conds)


# --- 1..4. Leaf / simple host helpers ---

register_spec(ProofSpec(
    name="mako_evm_host_init",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("vt", st.regs[1], bv64(EVM_HVT_SIZE), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.regs[1], bv64(EVM_HVT_SIZE)),
))

register_spec(ProofSpec(
    name="mako_evm_host_bind_code_arena",
    setup=lambda st: st.regions.append(
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True)
    ),
))

register_spec(ProofSpec(
    name="mako_evm_log_set_meta",
    setup=lambda st: st.regions.append(MemRegion("log", st.regs[0], bv64(256), writable=True)),
))

register_spec(ProofSpec(
    name="mako_evm_host_set_arena_ctx",
    setup=lambda st: st.regions.append(
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True)
    ),
))

register_spec(ProofSpec(
    name="mako_evm_call_res_fail",
    setup=lambda st: st.regions.append(
        MemRegion("res", st.regs[0], bv64(EVM_CALL_RESULT_SIZE), writable=True)
    ),
))

register_spec(ProofSpec(
    name="mako_evm_call_res_clear_out",
    setup=lambda st: st.regions.append(
        MemRegion("res", st.regs[0], bv64(EVM_CALL_RESULT_SIZE), writable=True)
    ),
))

register_spec(ProofSpec(
    name="mako_evm_host_blockhash",
    setup=lambda st: st.regions.append(MemRegion("hash_out", st.regs[2], bv64(32), writable=True)),
    postcond=lambda e, r: r.regs[0] == bv64(MAKO_OK),
))

register_spec(ProofSpec(
    name="mako_evm_host_read_acct_info",
    setup=lambda st: st.regions.extend([
        MemRegion("ae", st.regs[0], bv64(EVM_AE_SIZE), writable=False),
        MemRegion("out", st.regs[2], bv64(EVM_ACCT_INFO_SIZE), writable=True),
    ]),
    precond=lambda st: _disjoint(
        st.regs[0], bv64(EVM_AE_SIZE), st.regs[2], bv64(EVM_ACCT_INFO_SIZE)
    ),
))

register_spec(ProofSpec(
    name="mako_evm_host_attach_child",
    setup=lambda st: st.regions.extend([
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("host", st.regs[1], bv64(EVM_HOST_SIZE), writable=False),
        MemRegion("cs", st.regs[2], bv64(EVM_CS_TOTAL_SIZE), writable=False),
    ]),
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], bv64(EVM_FRAME_SIZE), st.regs[1], bv64(EVM_HOST_SIZE)),
        _disjoint(st.regs[0], bv64(EVM_FRAME_SIZE), st.regs[2], bv64(EVM_CS_TOTAL_SIZE)),
    ),
))


# --- Shared call handler for host.S ---

def _host_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in (
        "mako_evm_state_sload", "mako_evm_state_sstore",
        "mako_evm_state_tload", "mako_evm_state_tstore",
        "mako_evm_state_warm_acct",
    ):
        clobber_caller_saved(st, f"fwd_{st.steps}")
        ret = z3.BitVec(f"fwd_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_FULL)))
        st.regs[0] = ret
        return
    if target in (
        "mako_keccak256", "mako_bytes_zero", "mako_bytes_copy",
        "mako_evm_copy_padded", "mako_evm_u256_copy", "mako_u256_to_be",
        "mako_u256_sub", "mako_u256_add",
        "mako_evm_create_addr", "mako_evm_create2_addr",
        "mako_evm_host_read_acct_info", "mako_evm_host_attach_child",
        "mako_evm_frame_set_call_ctx",
    ):
        clobber_caller_saved(st, f"vfn_{st.steps}")
        return
    if target in (
        "mako_evm_host_build_child_frame",
        "mako_evm_host_call_build_spec",
        "mako_evm_host_create_derive",
        "mako_evm_host_create_build_spec",
        "mako_evm_acct_bump_nonce",
        "mako_evm_host_create_copy_revert",
    ):
        clobber_caller_saved(st, f"hhlp_{st.steps}")
        return
    if target in (
        "mako_evm_log_set_meta",
        "mako_evm_host_set_arena_ctx",
        "mako_evm_call_res_fail",
        "mako_evm_call_res_clear_out",
    ):
        clobber_caller_saved(st, f"hmut_{st.steps}")
        return
    if target == "mako_evm_child_read_result":
        clobber_caller_saved(st, f"crr_{st.steps}")
        return
    if target in (
        "mako_evm_host_resolve_code",
        "mako_evm_state_prepare_create",
        "mako_evm_state_claim_created",
        "mako_evm_state_mark_selfdestruct",
    ):
        clobber_caller_saved(st, f"hrb_{st.steps}")
        ret = z3.BitVec(f"hrb_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_INVALID), ret == bv64(MAKO_ERR_FULL))
        )
        st.regs[0] = ret
        return
    if target in (
        "mako_evm_acct_init_created",
        "mako_evm_acct_can_create",
        "mako_evm_host_create_finish_deploy",
    ):
        clobber_caller_saved(st, f"hchk_{st.steps}")
        ret = z3.BitVec(f"hchk_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_INVALID),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
            )
        )
        st.regs[0] = ret
        return
    if target in ("mako_evm_frame_init", "mako_evm_analyze_jumpdests", "mako_evm_run"):
        clobber_caller_saved(st, f"run_{st.steps}")
        return
    if target in ("mako_evm_journal_checkpoint", "mako_evm_precompile_id"):
        clobber_caller_saved(st, f"u64_{st.steps}")
        return
    if target in ("mako_evm_journal_push", "mako_evm_journal_push_u64"):
        clobber_caller_saved(st, f"jp_{st.steps}")
        ret = z3.BitVec(f"jp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_FULL)))
        st.regs[0] = ret
        return
    if target == "mako_evm_journal_revert":
        clobber_caller_saved(st, f"jr_{st.steps}")
        return
    if target in (
        "mako_u256_is_zero", "mako_addr_eq", "mako_evm_eip7702_parse",
        "mako_evm_state_has_nonzero_storage",
    ):
        clobber_caller_saved(st, f"bool_{st.steps}")
        b = z3.BitVec(f"bool_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_u256_cmp":
        clobber_caller_saved(st, f"cmp_{st.steps}")
        c = z3.BitVec(f"cmp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(c == bv64(-1), c == bv64(0), c == bv64(1)))
        st.regs[0] = c
        return
    if target == "mako_evm_state_find_acct":
        clobber_caller_saved(st, f"fa_{st.steps}")
        idx = z3.BitVec(f"fa_i_{st.steps}", 64)
        ac = st.sym_addrs["ac"]
        st.path_conds.append(z3.Or(idx == bv64(MAKO_ERR_NOT_FOUND), z3.ULT(idx, ac)))
        st.regs[0] = idx
        return
    if target == "mako_evm_state_get_acct":
        out = st.regs[2]
        check_mem_access(st, out, 8, True, obligations, f"ga_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"ga_{st.steps}")
        ret = z3.BitVec(f"ga_r_{st.steps}", 64)
        idx = z3.BitVec(f"ga_i_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_FULL)))
        st.path_conds.append(z3.Implies(ret == bv64(MAKO_OK), z3.ULT(idx, st.sym_addrs["ac"])))
        st.mem = st.mem.store(out, idx, 8)
        st.regs[0] = ret
        return
    if target == "mako_evm_host_account_load":
        out = st.regs[2]
        check_mem_access(st, out, EVM_ACCT_INFO_SIZE, True, obligations, f"hal_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"hal_{st.steps}")
        ret = z3.BitVec(f"hal_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_FULL)))
        st.regs[0] = ret
        return
    if target == "mako_evm_host_transfer":
        clobber_caller_saved(st, f"tr_{st.steps}")
        ret = z3.BitVec(f"tr_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_UNDERFLOW), ret == bv64(MAKO_ERR_FULL))
        )
        st.regs[0] = ret
        return
    if target == "mako_evm_host_burn_balance":
        clobber_caller_saved(st, f"bb_{st.steps}")
        ret = z3.BitVec(f"bb_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_FULL)))
        st.regs[0] = ret
        return
    if target == "mako_addr_eq":
        clobber_caller_saved(st, f"aeq_{st.steps}")
        ret = z3.BitVec(f"aeq_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1)))
        st.regs[0] = ret
        return
    if target in (
        "mako_evm_precompile_exec",
        "mako_evm_host_call_precompile",
        "mako_evm_host_run_child",
        "mako_evm_validate_deployed_code",
    ):
        clobber_caller_saved(st, f"hc_{st.steps}")
        ret = z3.BitVec(f"hc_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_INVALID),
                ret == bv64(MAKO_ERR_BOUNDS),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
                ret == bv64(MAKO_ERR_FULL),
            )
        )
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


# --- Forwarding adapters ---

for _fwd_name in (
    "mako_evm_host_sload",
    "mako_evm_host_sstore",
    "mako_evm_host_tload",
    "mako_evm_host_tstore",
    "mako_evm_host_warm_acct",
    "mako_evm_host_keccak",
):
    register_spec(ProofSpec(
        name=_fwd_name,
        setup=lambda st: st.regions.append(
            MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=False)
        ),
        call_handler=_host_call_handler,
    ))


# --- Host state-backed callbacks ---

def _setup_host_accts(st: SymState, extras: Tuple[Tuple[int, int, bool], ...] = ()) -> None:
    h = st.regs[0]
    s = z3.BitVec("h_st", 64)
    ap, ac = z3.BitVec("h_ap", 64), z3.BitVec("h_ac", 64)
    st.sym_addrs.update({"s": s, "ap": ap, "ac": ac})
    st.mem = (
        st.mem.store(h + bv64(EVM_H_STATE_PTR), s, 8)
        .store(s + bv64(EVM_ST_ACCTS_PTR), ap, 8)
        .store(s + bv64(EVM_ST_ACCTS_CAP), ac, 8)
    )
    st.regions.extend([
        MemRegion("host", h, bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("st", s, bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("accts", ap, ac << bv64(7), writable=True),
    ])
    for r_idx, sz, w in extras:
        st.regions.append(MemRegion(f"arg{r_idx}", st.regs[r_idx], bv64(sz), writable=w))


def _pre_host_accts(st: SymState) -> z3.BoolRef:
    h, s, ap, ac = st.regs[0], st.sym_addrs["s"], st.sym_addrs["ap"], st.sym_addrs["ac"]
    return z3.And(
        z3.ULE(ac, bv64(1 << 20)),
        _disjoint(h, bv64(EVM_HOST_SIZE), s, bv64(EVM_STATE_SIZE)),
        _disjoint(h, bv64(EVM_HOST_SIZE), ap, ac << bv64(7)),
        _disjoint(s, bv64(EVM_STATE_SIZE), ap, ac << bv64(7)),
    )


register_spec(ProofSpec(
    name="mako_evm_host_account_load",
    setup=lambda st: _setup_host_accts(st, ((1, 20, False), (2, EVM_ACCT_INFO_SIZE, True))),
    precond=_pre_host_accts,
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_balance",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("bal", st.regs[2], bv64(32), writable=True),
        MemRegion("cold", st.regs[3], bv64(8), writable=True),
    ]),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_extcodesize",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("sz", st.regs[2], bv64(8), writable=True),
        MemRegion("cold", st.regs[3], bv64(8), writable=True),
    ]),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_extcodehash",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("h", st.regs[2], bv64(32), writable=True),
        MemRegion("cold", st.regs[3], bv64(8), writable=True),
    ]),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_extcodecopy",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("cold", st.regs[5], bv64(8), writable=True),
    ]),
    call_handler=_host_call_handler,
))


def _setup_host_log(st: SymState) -> None:
    h = st.regs[0]
    s = z3.BitVec("hl_st", 64)
    lp, ll, lc = z3.BitVec("hl_lp", 64), z3.BitVec("hl_ll", 64), z3.BitVec("hl_lc", 64)
    st.sym_addrs.update({"s": s, "lp": lp, "ll": ll, "lc": lc})
    st.mem = (
        st.mem.store(h + bv64(EVM_H_STATE_PTR), s, 8)
        .store(s + bv64(EVM_ST_LOGS_PTR), lp, 8)
        .store(s + bv64(EVM_ST_LOGS_LEN), ll, 8)
        .store(s + bv64(EVM_ST_LOGS_CAP), lc, 8)
    )
    st.regions.extend([
        MemRegion("host", h, bv64(EVM_HOST_SIZE), writable=False),
        MemRegion("st", s, bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("logs", lp, lc << bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_host_log",
    setup=_setup_host_log,
    precond=lambda st: z3.And(
        z3.ULE(st.sym_addrs["ll"], st.sym_addrs["lc"]),
        z3.ULE(st.sym_addrs["lc"], bv64(1 << 16)),
        _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.sym_addrs["s"], bv64(EVM_STATE_SIZE)),
        _disjoint(
            st.regs[0], bv64(EVM_HOST_SIZE), st.sym_addrs["lp"], st.sym_addrs["lc"] << bv64(8)
        ),
        _disjoint(
            st.sym_addrs["s"], bv64(EVM_STATE_SIZE),
            st.sym_addrs["lp"], st.sym_addrs["lc"] << bv64(8),
        ),
    ),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_transfer",
    setup=lambda st: _setup_host_accts(st, ((1, 20, False), (2, 20, False), (3, 32, False))),
    precond=_pre_host_accts,
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_burn_balance",
    setup=lambda st: _setup_host_accts(st, ((1, 20, False),)),
    precond=_pre_host_accts,
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_selfdestruct",
    stack_limit=256,
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("sd_out", st.regs[3], bv64(EVM_SD_INFO_SIZE), writable=True),
    ]),
    call_handler=_host_call_handler,
))


# --- Multi-frame child runner, call, create ---

register_spec(ProofSpec(
    name="mako_evm_host_run_child",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("cs", st.regs[1], bv64(EVM_CS_TOTAL_SIZE), writable=False),
        MemRegion("res", st.regs[2], bv64(EVM_CALL_RESULT_SIZE), writable=True),
    ]),
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.regs[1], bv64(EVM_CS_TOTAL_SIZE)),
        _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.regs[2], bv64(EVM_CALL_RESULT_SIZE)),
        _disjoint(st.regs[1], bv64(EVM_CS_TOTAL_SIZE), st.regs[2], bv64(EVM_CALL_RESULT_SIZE)),
    ),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_call_precompile",
    setup=lambda st: st.regions.extend([
        MemRegion("p", st.regs[1], bv64(EVM_CALL_PARAMS_SIZE), writable=False),
        MemRegion("res", st.regs[3], bv64(EVM_CALL_RESULT_SIZE), writable=True),
    ]),
    precond=lambda st: _disjoint(
        st.regs[1], bv64(EVM_CALL_PARAMS_SIZE), st.regs[3], bv64(EVM_CALL_RESULT_SIZE)
    ),
    call_handler=_host_call_handler,
))


def _post_host_exec_ret(e: SymState, r: SymState) -> z3.BoolRef:
    del e
    return z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_FULL),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
    )

register_spec(ProofSpec(
    name="mako_evm_host_call",
    stack_limit=352,
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("p", st.regs[1], bv64(EVM_CALL_PARAMS_SIZE), writable=False),
        MemRegion("res", st.regs[2], bv64(EVM_CALL_RESULT_SIZE), writable=True),
    ]),
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.regs[1], bv64(EVM_CALL_PARAMS_SIZE)),
        _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.regs[2], bv64(EVM_CALL_RESULT_SIZE)),
        _disjoint(st.regs[1], bv64(EVM_CALL_PARAMS_SIZE), st.regs[2], bv64(EVM_CALL_RESULT_SIZE)),
    ),
    call_handler=_host_call_handler,
    postcond=_post_host_exec_ret,
))

register_spec(ProofSpec(
    name="mako_evm_host_create",
    stack_limit=320,
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("p", st.regs[1], bv64(EVM_CREATE_PARAMS_SIZE), writable=False),
        MemRegion("res", st.regs[2], bv64(EVM_CALL_RESULT_SIZE), writable=True),
    ]),
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.regs[1], bv64(EVM_CREATE_PARAMS_SIZE)),
        _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.regs[2], bv64(EVM_CALL_RESULT_SIZE)),
        _disjoint(st.regs[1], bv64(EVM_CREATE_PARAMS_SIZE), st.regs[2], bv64(EVM_CALL_RESULT_SIZE)),
    ),
    call_handler=_host_call_handler,
    postcond=_post_host_exec_ret,
))

register_spec(ProofSpec(
    name="mako_evm_child_read_result",
    setup=lambda st: st.regions.extend([
        MemRegion("child", st.regs[0], bv64(EVM_FRAME_SIZE), writable=False),
        MemRegion("res", st.regs[4], bv64(EVM_CALL_RESULT_SIZE), writable=True),
    ]),
    precond=lambda st: _disjoint(
        st.regs[0], bv64(EVM_FRAME_SIZE), st.regs[4], bv64(EVM_CALL_RESULT_SIZE)
    ),
    call_handler=_host_call_handler,
    postcond=lambda e, r: r.mem.load(e.regs[4] + bv64(16), 8) == z3.If(
        z3.UGE(e.mem.load(e.regs[0] + bv64(192), 8), bv64(4)),
        bv64(0),
        e.mem.load(e.regs[0] + bv64(56), 8),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_host_resolve_code",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("acct", st.regs[3], bv64(EVM_ACCT_INFO_SIZE), writable=True),
    ]),
    precond=lambda st: _disjoint(
        st.regs[0], bv64(EVM_HOST_SIZE), st.regs[3], bv64(EVM_ACCT_INFO_SIZE)
    ),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_state_has_nonzero_storage",
    setup=lambda st: st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=False),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(EVM_STATE_SIZE), st.regs[1], bv64(20)),
    call_handler=_host_call_handler,
    loops=(
        LoopInvariant(
            label=".Lhnz_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                st.regs[21] == e.regs[1],
                z3.ULE(st.regs[22], st.regs[20]),
                st.regs[23] == bv64(0),
            ),
            variant=lambda e, st: st.regs[20] - st.regs[22],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))

register_spec(ProofSpec(
    name="mako_evm_acct_can_create",
    setup=lambda st: st.regions.extend([
        MemRegion("ae", st.regs[0], bv64(EVM_AE_SIZE), writable=False),
        MemRegion("flags_out", st.regs[1], bv64(8), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(EVM_AE_SIZE), st.regs[1], bv64(8)),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))

register_spec(ProofSpec(
    name="mako_evm_state_prepare_create",
    setup=lambda st: (
        st.sym_addrs.update({"ap": z3.BitVec("pc_ap", 64), "ac": z3.BitVec("pc_ac", 64)}),
        setattr(st, "mem", st.mem.store(st.regs[0], st.sym_addrs["ap"], 8)),
        st.regions.extend([
            MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
            MemRegion("caller", st.regs[1], bv64(20), writable=False),
            MemRegion("val", st.regs[2], bv64(32), writable=False),
            MemRegion("out", st.regs[3], bv64(8), writable=True),
            MemRegion("accts", st.sym_addrs["ap"], st.sym_addrs["ac"] << bv64(7), writable=True),
        ]),
    ) and None,
    precond=lambda st: z3.And(
        z3.ULE(st.sym_addrs["ac"], bv64(1 << 20)),
        _disjoint(
            st.regs[0], bv64(EVM_STATE_SIZE), st.sym_addrs["ap"], st.sym_addrs["ac"] << bv64(7)),
        _disjoint(st.regs[0], bv64(EVM_STATE_SIZE), st.regs[3], bv64(8)),
        _disjoint(st.sym_addrs["ap"], st.sym_addrs["ac"] << bv64(7), st.regs[3], bv64(8)),
    ),
    call_handler=_host_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_FULL),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_state_claim_created",
    setup=lambda st: (
        st.sym_addrs.update({"ap": z3.BitVec("cc_ap", 64), "ac": z3.BitVec("cc_ac", 64)}),
        setattr(st, "mem", st.mem.store(st.regs[0], st.sym_addrs["ap"], 8)),
        st.regions.extend([
            MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
            MemRegion("accts", st.sym_addrs["ap"], st.sym_addrs["ac"] << bv64(7), writable=True),
            MemRegion("out", st.regs[2], bv64(8), writable=True),
        ]),
    ) and None,
    precond=lambda st: z3.And(
        z3.ULE(st.sym_addrs["ac"], bv64(1 << 20)),
        _disjoint(
            st.regs[0], bv64(EVM_STATE_SIZE), st.sym_addrs["ap"], st.sym_addrs["ac"] << bv64(7)
        ),
    ),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_state_mark_selfdestruct",
    setup=lambda st: (
        st.sym_addrs.update({"ap": z3.BitVec("sd_ap", 64), "ac": z3.BitVec("sd_ac", 64)}),
        setattr(st, "mem", st.mem.store(st.regs[0], st.sym_addrs["ap"], 8)),
        st.regions.extend([
            MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
            MemRegion("accts", st.sym_addrs["ap"], st.sym_addrs["ac"] << bv64(7), writable=True),
        ]),
    ) and None,
    precond=lambda st: z3.And(
        z3.ULE(st.sym_addrs["ac"], bv64(1 << 20)),
        _disjoint(
            st.regs[0], bv64(EVM_STATE_SIZE), st.sym_addrs["ap"], st.sym_addrs["ac"] << bv64(7)
        ),
    ),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_build_child_frame",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=False),
        MemRegion("cs", st.regs[1], bv64(EVM_CS_TOTAL_SIZE), writable=False),
        MemRegion("base", st.regs[2], bv64(EVM_CHILD_ARENA_STRIDE), writable=True),
    ]),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_call_build_spec",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=False),
        MemRegion("p", st.regs[1], bv64(EVM_CALL_PARAMS_SIZE), writable=False),
        MemRegion("acct", st.regs[2], bv64(EVM_ACCT_INFO_SIZE), writable=False),
        MemRegion("cs", st.regs[3], bv64(EVM_CS_TOTAL_SIZE), writable=True),
    ]),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_create_derive",
    setup=lambda st: st.regions.extend([
        MemRegion("sender", st.regs[0], bv64(20), writable=False),
        MemRegion("p", st.regs[1], bv64(EVM_CREATE_PARAMS_SIZE), writable=False),
        MemRegion("out", st.regs[3], bv64(20), writable=True),
    ]),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_acct_init_created",
    setup=lambda st: st.regions.append(
        MemRegion("ae", st.regs[0], bv64(EVM_AE_SIZE), writable=True)
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_INVALID)),
))

register_spec(ProofSpec(
    name="mako_evm_acct_bump_nonce",
    setup=lambda st: st.regions.append(
        MemRegion("ae", st.regs[0], bv64(EVM_AE_SIZE), writable=True)
    ),
))

register_spec(ProofSpec(
    name="mako_evm_host_create_build_spec",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=False),
        MemRegion("p", st.regs[1], bv64(EVM_CREATE_PARAMS_SIZE), writable=False),
        MemRegion("addr", st.regs[2], bv64(20), writable=False),
        MemRegion("cs", st.regs[3], bv64(EVM_CS_TOTAL_SIZE), writable=True),
    ]),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_create_finish_deploy",
    setup=lambda st: _setup_host_accts(
        st, ((1, EVM_CREATE_PARAMS_SIZE, False), (3, 20, False), (5, EVM_CALL_RESULT_SIZE, True))
    ),
    precond=lambda st: z3.And(
        _pre_host_accts(st),
        z3.ULT(st.regs[2], st.sym_addrs["ac"]),
        _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.regs[1], bv64(EVM_CREATE_PARAMS_SIZE)),
        _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.regs[5], bv64(EVM_CALL_RESULT_SIZE)),
        _disjoint(
            st.sym_addrs["s"], bv64(EVM_STATE_SIZE), st.regs[1], bv64(EVM_CREATE_PARAMS_SIZE)
        ),
        _disjoint(st.sym_addrs["s"], bv64(EVM_STATE_SIZE), st.regs[5], bv64(EVM_CALL_RESULT_SIZE)),
        _disjoint(st.regs[1], bv64(EVM_CREATE_PARAMS_SIZE), st.regs[5], bv64(EVM_CALL_RESULT_SIZE)),
    ),
    call_handler=_host_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_host_create_copy_revert",
    setup=lambda st: st.regions.extend([
        MemRegion("p", st.regs[0], bv64(EVM_CREATE_PARAMS_SIZE), writable=False),
        MemRegion("res", st.regs[2], bv64(EVM_CALL_RESULT_SIZE), writable=False),
    ]),
    call_handler=_host_call_handler,
))
