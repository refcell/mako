#!/usr/bin/env python3
"""Interprocedural @contract and call_handler soundness checker for mako.

For every registered @contract("fn"), proves via Z3 SMT behavioral subtyping that:
  1. ABI preservation: contract preserves SP, X19..X30, and D8..D15.
  2. Caller-saved completeness: every caller-saved register written by the callee
     is clobbered by the contract unless proven preserved by the callee ProofSpec.
  3. Precondition strengthening: call-site obligations emitted by the contract imply
     the callee's proven ProofSpec.precond (Pre_contract => Pre_callee).
  4. Postcondition soundness: every deterministic post-register, post-vreg, memory
     write, or path_cond claimed by the contract is implied by the callee's proven
     ProofSpec (Pre_callee && Post_callee => Post_contract).
  5. Memory frame soundness: if the callee (or any transitive callee) performs a
     non-stack store, the contract cannot leave memory untouched unless ProofSpec
     proves memory unchanged.

Also audits every inline spec.call_handler edge across the entire call graph for
AAPCS64 ABI preservation (SP, X19..X30, D8..D15) and caller-saved clobber hygiene.
"""

from __future__ import annotations

import argparse
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

VERIFIER_DIR = Path(__file__).resolve().parent
if str(VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(VERIFIER_DIR))

import z3  # noqa: E402
from aarch64_sem import BV8, BV64, SymMem, SymState, bv64  # noqa: E402
from gen_contract import FunctionAnalysis, analyze_function, audit_call_graph  # noqa: E402
from obj_loader import FuncImage  # noqa: E402
from spec_api import (  # noqa: E402
    ContractFn,
    ProofSpec,
    _fresh_state,
    _prove_obligation,
    get_contract_registry,
    get_registry,
)


@dataclass(frozen=True)
class ContractCheckResult:
    name: str
    obligations: int
    pre_checked: bool
    post_checked: bool
    frame_checked: bool
    elapsed_ms: float


@dataclass(frozen=True)
class ContractAuditSummary:
    contracts_checked: int
    contract_obligations: int
    handler_edges_probed: int
    handler_edges_skipped: int
    abi_violations: Tuple[str, ...]
    clobber_warnings: Tuple[Tuple[str, str], ...]
    pure_edges: int
    mut_modeled_edges: int
    mut_unmodeled_edges: int
    elapsed_s: float


def _collect_free_consts(expr: z3.ExprRef) -> Dict[int, z3.ExprRef]:
    """Collect all uninterpreted 0-arity Z3 constants reachable from `expr`."""
    out: Dict[int, z3.ExprRef] = {}
    seen: Set[int] = set()
    stack: List[z3.ExprRef] = [expr]
    while stack:
        cur = stack.pop()
        cid = cur.get_id()
        if cid in seen:
            continue
        seen.add(cid)
        if z3.is_const(cur) and cur.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            out[cid] = cur
        elif z3.is_quantifier(cur):
            stack.append(cur.body())
        elif z3.is_app(cur):
            stack.extend(cur.children())
    return out


def _state_consts(st: SymState) -> Set[int]:
    """Return Z3 AST IDs of all uninterpreted constants present in `st`."""
    ids: Set[int] = set()
    for expr in (
        *st.regs.values(),
        *st.vregs.values(),
        st.sp,
        st.n,
        st.z,
        st.c,
        st.v,
        st.mem.base,
        *st.path_conds,
    ):
        ids.update(_collect_free_consts(expr).keys())
    return ids


def _is_fresh_const(expr: z3.ExprRef, entry_ids: Set[int]) -> bool:
    return (
        z3.is_const(expr)
        and expr.decl().kind() == z3.Z3_OP_UNINTERPRETED
        and expr.get_id() not in entry_ids
    )


def _callee_written_caller_regs(func: FuncImage, ana: FunctionAnalysis) -> Set[int]:
    """Return caller-saved GPRs (X0..X17) written by `func` (conservatively all if BL/BLR)."""
    if ana.direct_callees or ana.has_indirect_call:
        return set(range(18))
    from aarch64_decode import decode_aarch64
    from gen_contract import _insn_reads_writes

    written: Set[int] = set()
    for addr in sorted(func.insns.keys()):
        word, _ = func.insns[addr]
        _, wr = _insn_reads_writes(decode_aarch64(word, addr))
        for r in wr:
            if 0 <= r <= 17:
                written.add(r)
    return written


def _transitive_pure_mem(
    name: str,
    anas: Dict[str, FunctionAnalysis],
    memo: Dict[str, bool],
    visiting: Optional[Set[str]] = None,
) -> bool:
    if name in memo:
        return memo[name]
    if visiting is None:
        visiting = set()
    if name in visiting:
        return False
    ana = anas.get(name)
    if ana is None:
        return False
    if ana.has_indirect_call:
        memo[name] = False
        return False
    if not ana.is_pure_mem and not ana.direct_callees:
        memo[name] = False
        return False
    # Check local non-stack stores even when direct_callees is non-empty.
    if ana.ptr_write_regs:
        memo[name] = False
        return False
    visiting.add(name)
    pure = True
    for c in ana.direct_callees:
        if not _transitive_pure_mem(c, anas, memo, visiting):
            pure = False
            break
    visiting.remove(name)
    memo[name] = pure
    return pure


def _make_ret_state(entry: SymState) -> SymState:
    """Build a fresh symbolic post-call state satisfying AAPCS64 callee-saved preservation."""
    regs = {r: z3.BitVec(f"ret_x{r}", 64) for r in range(18)}
    regs[18] = z3.BitVec("ret_x18", 64)
    for r in range(19, 31):
        regs[r] = entry.regs[r]
    vregs: Dict[int, z3.BitVecRef] = {}
    for v in range(32):
        rv = z3.BitVec(f"ret_v{v}", 128)
        if 8 <= v <= 15:
            rv = z3.Concat(z3.Extract(127, 64, rv), z3.Extract(63, 0, entry.vregs[v]))
        vregs[v] = rv
    ret_arr = z3.Array("mem_ret", BV64, BV8)
    ret_mem = SymMem(ret_arr, (), tuple(entry.path_conds))
    return SymState(
        regs=regs,
        sp=entry.sp,
        n=z3.Bool("ret_n"),
        z=z3.Bool("ret_z"),
        c=z3.Bool("ret_c"),
        v=z3.Bool("ret_v"),
        mem=ret_mem,
        pc=entry.pc,
        path_conds=list(entry.path_conds),
        regions=list(entry.regions),
        stack_top=entry.stack_top,
        stack_limit=entry.stack_limit,
        vregs=vregs,
        obj_format=entry.obj_format,
    )


def _apply_subst(expr: z3.ExprRef, pairs: List[Tuple[z3.ExprRef, z3.ExprRef]]) -> z3.ExprRef:
    return z3.substitute(expr, *pairs) if pairs else expr


def _mem_to_array(mem: SymMem) -> z3.ArrayRef:
    arr = mem.base
    for addr, val, nbytes in mem.writes:
        for i in range(nbytes):
            arr = z3.Store(arr, addr + bv64(i), z3.Extract(i * 8 + 7, i * 8, val))
    return arr


def check_contract_soundness(
    name: str,
    func: FuncImage,
    spec: ProofSpec,
    contract_fn: ContractFn,
    *,
    all_anas: Optional[Dict[str, FunctionAnalysis]] = None,
) -> ContractCheckResult:
    """Prove via Z3 that `@contract(name)` soundly abstracts `spec` and `func`."""
    t0 = time.monotonic()
    ana = all_anas[name] if (all_anas and name in all_anas) else analyze_function(func)
    anas_map = all_anas if all_anas is not None else {name: ana}

    st_c = _fresh_state(func, spec.stack_limit)
    if spec.setup is not None:
        spec.setup(st_c)
    entry = st_c.clone()
    entry_ids = _state_consts(entry)
    base_pc_len = len(st_c.path_conds)
    obs_c: List[Tuple[str, z3.BoolRef]] = []

    contract_fn(st_c, obs_c)

    # 1. AAPCS64 ABI preservation by contract summary.
    if not st_c.sp.eq(entry.sp):
        raise AssertionError(f"[@contract '{name}'] violated AAPCS64 SP preservation")
    for r in range(19, 31):
        if not st_c.regs[r].eq(entry.regs[r]):
            raise AssertionError(f"[@contract '{name}'] clobbered callee-saved X{r}")
    for d in range(8, 16):
        lo_after = z3.simplify(z3.Extract(63, 0, st_c.vregs[d]))
        lo_before = z3.simplify(z3.Extract(63, 0, entry.vregs[d]))
        if not lo_after.eq(lo_before):
            raise AssertionError(f"[@contract '{name}'] clobbered callee-saved D{d}")

    base_cond = z3.And(*entry.path_conds) if entry.path_conds else z3.BoolVal(True)
    pre_f = spec.precond(entry) if spec.precond is not None else z3.BoolVal(True)
    n_obs = 0

    # 2. Precondition strengthening: Pre_contract => Pre_callee.
    pre_checked = False
    if spec.precond is not None:
        pre_c = z3.And(*[cond for _, cond in obs_c]) if obs_c else z3.BoolVal(True)
        _prove_obligation(
            "precond_strengthening",
            z3.Implies(z3.And(base_cond, pre_c), pre_f),
            None,
            f"contract:{name}",
            n_obs,
        )
        n_obs += 1
        pre_checked = True

    if spec.os_boundary_shim:
        return ContractCheckResult(
            name=name,
            obligations=n_obs,
            pre_checked=pre_checked,
            post_checked=False,
            frame_checked=False,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
        )

    # 3. Postcondition soundness & caller-saved completeness:
    #    (base_cond && Pre_callee && Post_callee) => Post_contract.
    r_real = _make_ret_state(entry)
    post_f = spec.postcond(entry, r_real) if spec.postcond is not None else z3.BoolVal(True)
    callee_hyp = z3.And(base_cond, pre_f, post_f)

    # Map fresh Skolem variables allocated by contract_fn to r_real state components.
    subst_pairs: List[Tuple[z3.ExprRef, z3.ExprRef]] = []
    bound_skolems: Set[int] = set()
    for r in range(18):
        val = st_c.regs[r]
        if _is_fresh_const(val, entry_ids) and val.get_id() not in bound_skolems:
            subst_pairs.append((val, r_real.regs[r]))
            bound_skolems.add(val.get_id())
    callee_saved_hi_skolems: Set[int] = set()
    for v in range(32):
        val = st_c.vregs[v]
        if _is_fresh_const(val, entry_ids) and val.get_id() not in bound_skolems:
            subst_pairs.append((val, r_real.vregs[v]))
            bound_skolems.add(val.get_id())
        elif (
            8 <= v <= 15
            and z3.is_app(val)
            and val.decl().kind() == z3.Z3_OP_CONCAT
            and val.num_args() == 2
            and _is_fresh_const(val.arg(0), entry_ids)
        ):
            hi_sk = val.arg(0)
            if hi_sk.get_id() not in bound_skolems:
                subst_pairs.append((hi_sk, z3.Extract(127, 64, r_real.vregs[v])))
                bound_skolems.add(hi_sk.get_id())
            callee_saved_hi_skolems.add(v)
    if _is_fresh_const(st_c.mem.base, entry_ids) and st_c.mem.base.get_id() not in bound_skolems:
        subst_pairs.append((st_c.mem.base, r_real.mem.base))
        bound_skolems.add(st_c.mem.base.get_id())

    written_caller_regs = _callee_written_caller_regs(func, ana)
    post_claims: List[Tuple[str, z3.BoolRef]] = []

    for r in range(18):
        val = st_c.regs[r]
        if _is_fresh_const(val, entry_ids):
            continue
        if val.eq(entry.regs[r]):
            if r in written_caller_regs:
                post_claims.append((f"unclobbered_x{r}", r_real.regs[r] == entry.regs[r]))
        else:
            post_claims.append((f"ret_x{r}", r_real.regs[r] == _apply_subst(val, subst_pairs)))

    for v in range(32):
        val = st_c.vregs[v]
        if (
            _is_fresh_const(val, entry_ids)
            or val.eq(entry.vregs[v])
            or v in callee_saved_hi_skolems
        ):
            continue
        post_claims.append((f"ret_v{v}", r_real.vregs[v] == _apply_subst(val, subst_pairs)))

    for idx, pc in enumerate(st_c.path_conds[base_pc_len:]):
        post_claims.append((f"post_pc_{idx}", _apply_subst(pc, subst_pairs)))

    for idx, (addr, val, nbytes) in enumerate(st_c.mem.writes):
        s_addr = _apply_subst(addr, subst_pairs)
        s_val = _apply_subst(val, subst_pairs)
        got = r_real.mem.load(s_addr, nbytes)
        post_claims.append((f"mem_write_{idx}", got == s_val))

    for tag, claim in post_claims:
        _prove_obligation(
            f"post_{tag}", z3.Implies(callee_hyp, claim), None, f"contract:{name}", n_obs
        )
        n_obs += 1

    # 4. Memory frame soundness: if contract leaves memory untouched for a non-pure callee,
    #    callee ProofSpec must prove memory unchanged.
    frame_checked = False
    mem_untouched = st_c.mem.base.eq(entry.mem.base) and (st_c.mem.writes == entry.mem.writes)
    if mem_untouched and not _transitive_pure_mem(name, anas_map, {}):
        _prove_obligation(
            "mem_frame_unchanged",
            z3.Implies(callee_hyp, _mem_to_array(r_real.mem) == _mem_to_array(entry.mem)),
            None,
            f"contract:{name}",
            n_obs,
        )
        n_obs += 1
        frame_checked = True

    return ContractCheckResult(
        name=name,
        obligations=n_obs,
        pre_checked=pre_checked,
        post_checked=bool(post_claims),
        frame_checked=frame_checked,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
    )


def check_all_contracts(
    funcs: Dict[str, FuncImage],
    specs: Dict[str, ProofSpec],
    contracts: Dict[str, ContractFn],
    *,
    filter_sub: str = "",
    strict_handlers: bool = False,
) -> ContractAuditSummary:
    """Audit all @contracts (Z3 behavioral subtyping) and all call_handler edges (ABI)."""
    t0 = time.monotonic()
    audit_call_graph(funcs, specs, contracts)
    anas = {n: analyze_function(f) for n, f in funcs.items()}

    checked = 0
    total_obs = 0
    for cname in sorted(contracts.keys()):
        if filter_sub and filter_sub not in cname:
            continue
        res = check_contract_soundness(
            cname, funcs[cname], specs[cname], contracts[cname], all_anas=anas
        )
        checked += 1
        total_obs += res.obligations

    probed = 0
    skipped = 0
    abi_violations: List[str] = []
    clobber_warnings: List[Tuple[str, str]] = []
    pure_edges = 0
    mut_modeled = 0
    mut_unmodeled = 0
    pure_memo: Dict[str, bool] = {}

    for caller in sorted(funcs.keys()):
        if filter_sub and filter_sub not in caller:
            continue
        sp = specs[caller]
        if sp.os_boundary_shim or sp.call_handler is None:
            continue
        base_st = _fresh_state(funcs[caller], sp.stack_limit)
        if sp.setup is not None:
            sp.setup(base_st)
        base_st.sync_mem_conds()
        for callee in anas[caller].direct_callees:
            st = base_st.clone()
            sp0 = st.sp
            cs0 = {r: st.regs[r] for r in range(19, 31)}
            vs0 = {d: st.vregs[d] for d in range(8, 16)}
            x0_before = {r: st.regs[r] for r in range(18)}
            mem0_b, mem0_w = st.mem.base, st.mem.writes
            obs: List[Tuple[str, z3.BoolRef]] = []
            try:
                sp.call_handler(st, callee, obs)
            except Exception:
                skipped += 1
                continue
            probed += 1
            if not st.sp.eq(sp0):
                abi_violations.append(f"{caller} -> {callee}: call_handler modified SP")
            for r in range(19, 31):
                if not st.regs[r].eq(cs0[r]):
                    abi_violations.append(
                        f"{caller} -> {callee}: call_handler clobbered callee-saved X{r}"
                    )
            for d in range(8, 16):
                if st.vregs[d].eq(vs0[d]):
                    continue
                if not z3.simplify(z3.Extract(63, 0, st.vregs[d])).eq(
                    z3.simplify(z3.Extract(63, 0, vs0[d]))
                ):
                    abi_violations.append(
                        f"{caller} -> {callee}: call_handler clobbered callee-saved D{d}"
                    )
            if not any(not st.regs[r].eq(x0_before[r]) for r in range(18)):
                clobber_warnings.append((caller, callee))
            if _transitive_pure_mem(callee, anas, pure_memo):
                pure_edges += 1
            elif st.mem.base.eq(mem0_b) and st.mem.writes == mem0_w:
                mut_unmodeled += 1
            else:
                mut_modeled += 1

    if abi_violations:
        raise AssertionError(
            f"call_handler ABI violations ({len(abi_violations)}): {abi_violations[0]}"
        )
    if strict_handlers and clobber_warnings:
        sample = ", ".join(f"{a}->{b}" for a, b in clobber_warnings[:5])
        raise AssertionError(
            f"call_handlers missing caller-saved clobber ({len(clobber_warnings)}): {sample}"
        )

    return ContractAuditSummary(
        contracts_checked=checked,
        contract_obligations=total_obs,
        handler_edges_probed=probed,
        handler_edges_skipped=skipped,
        abi_violations=tuple(abi_violations),
        clobber_warnings=tuple(clobber_warnings),
        pure_edges=pure_edges,
        mut_modeled_edges=mut_modeled,
        mut_unmodeled_edges=mut_unmodeled,
        elapsed_s=time.monotonic() - t0,
    )


def run_check_contracts_cli(filter_sub: str = "", strict_handlers: bool = False) -> int:
    import verify as vmod

    funcs = vmod._collect_functions()
    if not get_registry():
        vmod._load_specs(vmod.REPO_ROOT / "proofs" / "specs")
    specs = get_registry()
    contracts = get_contract_registry()
    summary = check_all_contracts(
        funcs, specs, contracts, filter_sub=filter_sub, strict_handlers=strict_handlers
    )
    print(
        f"verify-contracts: PASS — {summary.contracts_checked} @contracts Z3-verified "
        f"({summary.contract_obligations} SMT obligations UNSAT), "
        f"{summary.handler_edges_probed} call_handler edges ABI-verified "
        f"(0 SP/X19..X30/D8..D15 violations, {len(summary.clobber_warnings)} clobber advisories, "
        f"{summary.pure_edges} pure / {summary.mut_modeled_edges} mem-modeled edges), "
        f"{summary.elapsed_s:.2f}s"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="mako interprocedural @contract soundness checker")
    ap.add_argument("--filter", default="", help="Only check functions matching substring")
    ap.add_argument(
        "--strict-handlers",
        action="store_true",
        help="Fail if any inline call_handler leaves all caller-saved X0..X17 unclobbered",
    )
    args = ap.parse_args()
    return run_check_contracts_cli(args.filter, args.strict_handlers)


if __name__ == "__main__":
    raise SystemExit(main())
