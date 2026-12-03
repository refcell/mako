#!/usr/bin/env python3
"""Multi-function call-graph contract soundness auditor and @contract template generator.

Analyzes compiled AArch64 machine words across all object files in mako:
  1. Audits compositional soundness across the full call graph:
     - Every @contract has a matching compiled, formally verified ProofSpec.
     - Zero self or mutual recursion cycles across @contract and direct BL call graphs.
     - Every non-shim direct BL call is covered by either @contract or spec.call_handler.
     - Exact static stack frame bound & transitive call-DAG stack depth <= max_stack.
  2. Generates ready-to-use @contract("fn_name") templates from decoded AArch64 dataflow.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

VERIFIER_DIR = Path(__file__).resolve().parent
if str(VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(VERIFIER_DIR))

from aarch64_decode import Insn, decode_aarch64
from obj_loader import FuncImage
from spec_api import (
    ContractFn,
    ProofSpec,
    check_contract_cycles,
    direct_call_targets,
    get_contract_registry,
    get_registry,
)

_LOAD_OPS = frozenset((
    "LDR", "LDRB", "LDRH", "LDRSB", "LDRSH", "LDRSW", "LDP", "LDNP",
    "LDR_V", "LDP_V", "LDAR", "LDXR", "LDAXR", "LD1", "VLD1", "VLD2", "VLD3", "VLD4",
    "VLD1R", "VLD2R", "VLD3R", "VLD4R",
))
_STORE_OPS = frozenset((
    "STR", "STRB", "STRH", "STP", "STNP", "STR_V", "STP_V",
    "STLR", "STXR", "STLXR", "ST1", "VST1", "VST2", "VST3", "VST4", "CAS", "SWP",
    "LDADD", "LDCLR", "LDEOR", "LDSET", "LDSMAX", "LDSMIN", "LDUMAX", "LDUMIN",
))
_LSE_RMW_OPS = frozenset((
    "CAS", "SWP", "LDADD", "LDCLR", "LDEOR", "LDSET",
    "LDSMAX", "LDSMIN", "LDUMAX", "LDUMIN",
))
_BRANCH_OPS = frozenset(("B", "BL", "B_COND", "CBZ", "CBNZ", "TBZ", "TBNZ"))
_SIMD_PREFIXES = ("V", "Q", "F", "SHA", "AES", "PMULL", "SDOT", "UDOT", "LD1", "ST1")


@dataclass(frozen=True)
class FunctionAnalysis:
    name: str
    insn_count: int
    arg_regs: Tuple[int, ...]
    ret_regs: Tuple[int, ...]
    ptr_read_regs: Dict[int, Tuple[int, int]]
    ptr_write_regs: Dict[int, Tuple[int, int]]
    direct_callees: Tuple[str, ...]
    has_indirect_call: bool
    has_loops: bool
    stack_frame_bytes: int
    uses_simd: bool
    is_pure_mem: bool


@dataclass(frozen=True)
class AuditReport:
    total_funcs: int
    total_contracts: int
    direct_bl_edges: int
    contract_edges: int
    handler_funcs: int
    max_call_depth: int
    max_stack_bytes: int
    deepest_chain: Tuple[str, ...]
    heaviest_stack_chain: Tuple[str, ...]


def _access_bytes(insn: Insn) -> int:
    if insn.op in ("LDRB", "STRB", "LDRSB"):
        return 1
    if insn.op in ("LDRH", "STRH", "LDRSH"):
        return 2
    if insn.op in ("LDRSW",):
        return 4
    if insn.op in ("LDP", "STP", "LDNP", "STNP"):
        return 16 if insn.sf else 8
    ex = insn.extra if isinstance(insn.extra, dict) else {}
    vsz = insn.extra if isinstance(insn.extra, int) and insn.extra > 0 else 16
    if insn.op in ("LDR_V", "STR_V"):
        return max(1, int(ex.get("vsize", vsz)))
    if insn.op in ("LDP_V", "STP_V"):
        return 2 * max(1, int(ex.get("vsize", vsz)))
    if insn.op in ("LDAR", "STLR", "LDXR", "LDAXR", "STXR", "STLXR") or insn.op in _LSE_RMW_OPS:
        return int(ex.get("size", 8))
    return 8 if insn.sf else 4


def _insn_reads_writes(insn: Insn) -> Tuple[List[int], List[int]]:
    """Return conservative (gpr_reads, gpr_writes) for static signature inference."""
    reads: List[int] = []
    writes: List[int] = []
    op = insn.op
    if op in ("B", "BL", "B_COND", "NOP", "RET", "SVC", "BRK", "DMB", "DSB", "ISB", "CLREX",
              "BTI", "HINT", "PACIASP", "AUTIASP", "XPACLRI"):
        return reads, writes
    if op in ("CBZ", "CBNZ", "TBZ", "TBNZ"):
        if insn.rd is not None and insn.rd < 31:
            reads.append(insn.rd)
        return reads, writes
    if op in ("BR", "BLR"):
        if insn.rn is not None and insn.rn < 31:
            reads.append(insn.rn)
        return reads, writes
    if op in _STORE_OPS:
        for r in (insn.rd, insn.rt2, insn.rn, insn.rm, insn.ra):
            if r is not None and r < 31:
                reads.append(r)
        if op in ("STXR", "STLXR") and insn.rm is not None and insn.rm < 31:
            writes.append(insn.rm)
        elif op in _LSE_RMW_OPS and insn.rd is not None and insn.rd < 31:
            writes.append(insn.rd)
        return reads, writes
    if op in _LOAD_OPS:
        if insn.rn is not None and insn.rn < 31:
            reads.append(insn.rn)
        if insn.rm is not None and insn.rm < 31:
            reads.append(insn.rm)
        if op not in (
            "LDR_V", "LDP_V", "LD1", "VLD1", "VLD2", "VLD3", "VLD4",
            "VLD1R", "VLD2R", "VLD3R", "VLD4R",
        ):
            if insn.rd is not None and insn.rd < 31:
                writes.append(insn.rd)
            if insn.rt2 is not None and insn.rt2 < 31:
                writes.append(insn.rt2)
        return reads, writes
    for r in (insn.rn, insn.rm, insn.ra):
        if r is not None and r < 31:
            reads.append(r)
    if op in ("MOVK",):
        if insn.rd is not None and insn.rd < 31:
            reads.append(insn.rd)
    if insn.rd is not None and insn.rd < 31:
        writes.append(insn.rd)
    return reads, writes


def _update_span(spans: Dict[int, Tuple[int, int]], reg: int, lo: int, hi: int) -> None:
    if reg not in spans:
        spans[reg] = (lo, hi)
    else:
        cur_lo, cur_hi = spans[reg]
        spans[reg] = (min(cur_lo, lo), max(cur_hi, hi))


def analyze_function(func: FuncImage) -> FunctionAnalysis:
    """Infer ABI inputs, outputs, memory spans, stack frame, and call edges from machine code."""
    written_before: Set[int] = set()
    arg_regs: Set[int] = set()
    all_written: Set[int] = set()
    ptr_reads: Dict[int, Tuple[int, int]] = {}
    ptr_writes: Dict[int, Tuple[int, int]] = {}
    has_indirect = False
    has_loops = False
    has_nonstack_store = False
    uses_simd = False
    stack_cur = 0
    stack_max = 0

    for addr in sorted(func.insns.keys()):
        word, reloc = func.insns[addr]
        insn = decode_aarch64(word, addr)
        op = insn.op
        if op == "BLR":
            has_indirect = True
        if op in _BRANCH_OPS and reloc is None and insn.imm < 0:
            has_loops = True
        if op.endswith("_V") or any(op.startswith(p) for p in _SIMD_PREFIXES):
            uses_simd = True

        # Track SP frame allocation (SUB SP, SP, #imm and pre-indexed STP/STR [SP, #-imm]!).
        if op == "SUB_IMM" and insn.rd == 31 and insn.rn == 31:
            stack_cur += max(0, insn.imm)
            stack_max = max(stack_max, stack_cur)
        elif op == "ADD_IMM" and insn.rd == 31 and insn.rn == 31:
            stack_cur = max(0, stack_cur - max(0, insn.imm))
        elif op in ("STP", "STR", "STP_V", "STR_V") and insn.rn == 31:
            if getattr(insn, "mode", None) == "pre" and insn.imm < 0:
                stack_cur += -insn.imm
                stack_max = max(stack_max, stack_cur)
        elif op in ("LDP", "LDR", "LDP_V", "LDR_V") and insn.rn == 31:
            if getattr(insn, "mode", None) == "post" and insn.imm > 0:
                stack_cur = max(0, stack_cur - insn.imm)

        reads, writes = _insn_reads_writes(insn)
        for r in reads:
            if r <= 7 and r not in written_before:
                arg_regs.add(r)
        if op in _LOAD_OPS and insn.rn is not None and insn.rn <= 7:
            if insn.rn not in written_before:
                nbytes = _access_bytes(insn)
                off = insn.imm if insn.rm is None else 0
                _update_span(ptr_reads, insn.rn, off, off + nbytes)
        if op in _STORE_OPS:
            if insn.rn != 31:
                has_nonstack_store = True
            if insn.rn is not None and insn.rn <= 7 and insn.rn not in written_before:
                nbytes = _access_bytes(insn)
                off = insn.imm if insn.rm is None else 0
                _update_span(ptr_writes, insn.rn, off, off + nbytes)
        for r in writes:
            written_before.add(r)
            all_written.add(r)
        if op == "BL":
            # AAPCS64: callee may clobber X0..X17; stop attributing post-call reads to entry args.
            for r in range(18):
                written_before.add(r)

    callees = tuple(direct_call_targets(func))
    ret_regs_list = [0] if (0 in all_written or 0 in arg_regs) else []
    if 1 in all_written and 1 not in arg_regs:
        ret_regs_list.append(1)
    is_pure = (not has_nonstack_store) and (not callees) and (not has_indirect)
    return FunctionAnalysis(
        name=func.name,
        insn_count=len(func.insns),
        arg_regs=tuple(sorted(arg_regs)),
        ret_regs=tuple(ret_regs_list),
        ptr_read_regs=ptr_reads,
        ptr_write_regs=ptr_writes,
        direct_callees=callees,
        has_indirect_call=has_indirect,
        has_loops=has_loops,
        stack_frame_bytes=stack_max,
        uses_simd=uses_simd,
        is_pure_mem=is_pure,
    )


def audit_call_graph(
    funcs: Dict[str, FuncImage],
    specs: Dict[str, ProofSpec],
    contracts: Dict[str, ContractFn],
    max_stack: int = 65536,
) -> AuditReport:
    """Enforce compositional call-graph soundness invariants across all compiled functions."""
    missing = sorted(set(funcs.keys()) - set(specs.keys()))
    if missing:
        raise AssertionError(f"missing ProofSpecs for {len(missing)} funcs: {missing[:5]}")
    stale = sorted(set(specs.keys()) - set(funcs.keys()))
    if stale:
        raise AssertionError(f"stale ProofSpecs for {len(stale)} funcs: {stale[:5]}")
    orphans = sorted(set(contracts.keys()) - set(specs.keys()))
    if orphans:
        raise AssertionError(f"@contract without verified ProofSpec: {orphans[:5]}")

    # 1. Fail closed on any circular @contract recursion.
    check_contract_cycles(funcs, specs, contracts)

    # 2. Analyze every function and build the full internal direct call graph.
    analyses: Dict[str, FunctionAnalysis] = {}
    edges: Dict[str, List[str]] = {}
    direct_bl_edges = 0
    contract_edges = 0
    handler_funcs = 0

    for name, func in sorted(funcs.items()):
        sp = specs[name]
        if sp.os_boundary_shim:
            continue
        ana = analyze_function(func)
        analyses[name] = ana
        if ana.stack_frame_bytes > sp.stack_limit:
            raise AssertionError(
                f"[{name}] static stack frame {ana.stack_frame_bytes}B exceeds "
                f"spec.stack_limit={sp.stack_limit}B"
            )
        if sp.call_handler is not None:
            handler_funcs += 1
        internal_targets: List[str] = []
        for target in ana.direct_callees:
            direct_bl_edges += 1
            if target in contracts:
                contract_edges += 1
            elif sp.call_handler is None:
                raise AssertionError(
                    f"[{name}] direct call to '{target}' lacks both @contract and call_handler"
                )
            if target in funcs and not specs[target].os_boundary_shim:
                internal_targets.append(target)
        edges[name] = internal_targets

    # 3. Verify acyclicity + compute exact DAG max call depth & transitive stack depth.
    color: Dict[str, int] = {}
    depth_memo: Dict[str, Tuple[int, Tuple[str, ...]]] = {}
    stack_memo: Dict[str, Tuple[int, Tuple[str, ...]]] = {}
    active: List[str] = []

    def _dfs(u: str) -> Tuple[Tuple[int, Tuple[str, ...]], Tuple[int, Tuple[str, ...]]]:
        st_c = color.get(u, 0)
        if st_c == 1:
            cyc = active[active.index(u) :] + [u]
            raise AssertionError(f"recursive call cycle detected: {' -> '.join(cyc)}")
        if st_c == 2:
            return depth_memo[u], stack_memo[u]
        color[u] = 1
        active.append(u)
        own_stk = analyses[u].stack_frame_bytes
        best_d = (0, (u,))
        best_s = (own_stk, (u,))
        for v in edges.get(u, ()):
            (cd, cchain), (cs, schain) = _dfs(v)
            if cd + 1 > best_d[0]:
                best_d = (cd + 1, (u,) + cchain)
            if own_stk + cs > best_s[0]:
                best_s = (own_stk + cs, (u,) + schain)
        active.pop()
        color[u] = 2
        depth_memo[u] = best_d
        stack_memo[u] = best_s
        return best_d, best_s

    max_depth = (0, ())
    max_stk = (0, ())
    for node in sorted(analyses.keys()):
        d_res, s_res = _dfs(node)
        if d_res[0] > max_depth[0]:
            max_depth = d_res
        if s_res[0] > max_stk[0]:
            max_stk = s_res

    if max_stk[0] > max_stack:
        raise AssertionError(
            f"transitive call stack {max_stk[0]}B exceeds bound {max_stack}B "
            f"along {' -> '.join(max_stk[1])}"
        )

    return AuditReport(
        total_funcs=len(funcs),
        total_contracts=len(contracts),
        direct_bl_edges=direct_bl_edges,
        contract_edges=contract_edges,
        handler_funcs=handler_funcs,
        max_call_depth=max_depth[0],
        max_stack_bytes=max_stk[0],
        deepest_chain=max_depth[1],
        heaviest_stack_chain=max_stk[1],
    )


def generate_contract_template(func: FuncImage, spec: Optional[ProofSpec] = None) -> str:
    """Emit a ready-to-paste @contract + ProofSpec template inferred from machine code."""
    ana = analyze_function(func)
    short = func.name.removeprefix("mako_")
    lines: List[str] = [
        f'# Auto-generated @contract template for `{func.name}` ({ana.insn_count} insns)',
        f'# Inferred args: {[f"x{r}" for r in ana.arg_regs]} | '
        f'rets: {[f"x{r}" for r in ana.ret_regs]} | '
        f'stack: {ana.stack_frame_bytes}B | pure_mem: {ana.is_pure_mem}',
    ]
    if ana.direct_callees:
        lines.append(f"# Direct callees: {list(ana.direct_callees)}")
    lines.extend([
        f'@contract("{func.name}")',
        f"def _contract_{short}(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:",
    ])
    for r, (lo, hi) in sorted(ana.ptr_read_regs.items()):
        if r not in ana.ptr_write_regs:
            span = max(1, hi - lo)
            base_expr = f"st.regs[{r}] + bv64({lo})" if lo else f"st.regs[{r}]"
            lines.append(
                f'    check_mem_access(st, {base_expr}, {span}, False, "{short}_read_x{r}", obs)'
            )
    for r, (lo, hi) in sorted(ana.ptr_write_regs.items()):
        span = max(1, hi - lo)
        base_expr = f"st.regs[{r}] + bv64({lo})" if lo else f"st.regs[{r}]"
        lines.append(
            f'    check_mem_access(st, {base_expr}, {span}, True, "{short}_write_x{r}", obs)'
        )
    if ana.ptr_write_regs:
            lines.append("    # TODO: model postcondition bytes / havoc on mutated buffers")
    elif not ana.is_pure_mem:
        lines.append("    # TODO: model memory side effects of callees / dynamic stores")
    ret_arg = f'r0=z3.BitVec(f"{short}_r0_{{st.pc:#x}}", 64)'
    if 1 in ana.ret_regs:
        ret_arg += f', r1=z3.BitVec(f"{short}_r1_{{st.pc:#x}}", 64)'
    lines.append(f'    contract_return(st, "{short}", {ret_arg})')
    if spec is None:
        lines.extend([
            "",
            f"register_spec(ProofSpec(",
            f'    name="{func.name}",',
            f"    stack_limit={max(256, ana.stack_frame_bytes + 64)},",
            f"    # TODO: add setup / precond / loops / postcond",
            f"))",
        ])
    return "\n".join(lines)


def run_audit_cli() -> int:
    from verify import REPO_ROOT, _collect_functions, _load_specs

    specs_root = REPO_ROOT / "proofs" / "specs"
    _load_specs(specs_root)
    funcs = _collect_functions()
    specs = get_registry()
    contracts = get_contract_registry()
    try:
        rep = audit_call_graph(funcs, specs, contracts)
    except AssertionError as exc:
        print(f"gen_contract: AUDIT FAIL — {exc}", file=sys.stderr)
        return 1
    print(
        f"gen_contract: AUDIT PASS — {rep.total_funcs} funcs, {rep.total_contracts} @contracts, "
        f"{rep.direct_bl_edges} direct BL edges ({rep.contract_edges} via @contract, "
        f"{rep.handler_funcs} call_handler funcs), max DAG depth={rep.max_call_depth}, "
        f"max transitive stack={rep.max_stack_bytes}B, 0 cycles, 0 orphans"
    )
    if rep.deepest_chain:
        print(f"  deepest chain: {' -> '.join(rep.deepest_chain)}")
    if rep.heaviest_stack_chain:
        print(f"  heaviest stack ({rep.max_stack_bytes}B): {' -> '.join(rep.heaviest_stack_chain)}")
    return 0


def run_gen_cli(fn_name: str) -> int:
    from verify import REPO_ROOT, _collect_functions, _load_specs

    specs_root = REPO_ROOT / "proofs" / "specs"
    _load_specs(specs_root)
    funcs = _collect_functions()
    if fn_name not in funcs:
        matches = [k for k in sorted(funcs) if fn_name in k][:10]
        print(f"gen_contract: unknown function '{fn_name}'. Matches: {matches}", file=sys.stderr)
        return 1
    spec = get_registry().get(fn_name)
    print(generate_contract_template(funcs[fn_name], spec))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="mako call-graph auditor & @contract generator")
    ap.add_argument("--audit", action="store_true", help="Run full-repo call-graph soundness audit")
    ap.add_argument("fn_name", nargs="?", default="", help="Generate @contract template for fn")
    args = ap.parse_args()
    if args.audit or not args.fn_name:
        return run_audit_cli()
    return run_gen_cli(args.fn_name)


if __name__ == "__main__":
    raise SystemExit(main())
