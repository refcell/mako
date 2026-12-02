"""Declarative formal proof specification API and Hoare/symbolic proof engine."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
import z3

from aarch64_decode import decode_aarch64
from aarch64_sem import (
    BV64,
    BV8,
    CALLEE_SAVED,
    CALLER_CLOBBERED,
    CallHandler,
    MemRegion,
    SymMem,
    SymState,
    bv64,
    load_le,
    step_insn,
    store_le,
)
from obj_loader import FuncImage


def load_u256_le(mem: z3.ArrayRef, base: z3.BitVecRef) -> z3.BitVecRef:
    """Interpret 32 bytes at base as an exact 256-bit unsigned little-endian integer."""
    w0 = load_le(mem, base + bv64(0), 8)
    w1 = load_le(mem, base + bv64(8), 8)
    w2 = load_le(mem, base + bv64(16), 8)
    w3 = load_le(mem, base + bv64(24), 8)
    return z3.Concat(w3, w2, w1, w0)


@dataclasses.dataclass
class LoopInvariant:
    """Inductive Hoare loop invariant and nonnegative decreasing ranking measure."""

    label: str
    invariant: Callable[[SymState, SymState], z3.BoolRef]
    variant: Callable[[SymState, SymState], z3.BitVecRef]
    havoc_regs: Tuple[int, ...] = ()
    havoc_mem: bool = False
    havoc_sp: bool = False


@dataclasses.dataclass
class ProofSpec:
    name: str
    stack_limit: int = 256
    max_steps: int = 512
    setup: Optional[Callable[[SymState], None]] = None
    precond: Optional[Callable[[SymState], z3.BoolRef]] = None
    postcond: Optional[Callable[[SymState, SymState], z3.BoolRef]] = None
    loops: Tuple[LoopInvariant, ...] = ()
    call_handler: Optional[CallHandler] = None
    os_boundary_shim: bool = False
    expected_shim_targets: Tuple[str, ...] = ()


_REGISTRY: Dict[str, ProofSpec] = {}


def register_spec(spec: ProofSpec) -> ProofSpec:
    if spec.name in _REGISTRY:
        raise ValueError(f"duplicate proof spec for {spec.name}")
    _REGISTRY[spec.name] = spec
    return spec


def get_registry() -> Dict[str, ProofSpec]:
    return dict(_REGISTRY)


def _fresh_state(func: FuncImage, stack_limit: int) -> SymState:
    regs = {r: z3.BitVec(f"x{r}_0", 64) for r in range(31)}
    sp0 = z3.BitVec("sp_0", 64)
    pconds: List[z3.BoolRef] = [
        z3.Extract(3, 0, sp0) == z3.BitVecVal(0, 4),
        z3.UGE(sp0, bv64(0x10000000)),
        z3.ULE(sp0, bv64(0x7FFFFFFFFFFFFFF0)),
    ]
    mem0 = SymMem(z3.Array("mem_0", BV64, BV8), (), tuple(pconds))
    return SymState(
        regs=regs,
        sp=sp0,
        n=z3.Bool("n_0"),
        z=z3.Bool("z_0"),
        c=z3.Bool("c_0"),
        v=z3.Bool("v_0"),
        mem=mem0,
        pc=func.start_addr,
        path_conds=pconds,
        regions=[],
        stack_top=sp0,
        stack_limit=stack_limit,
    )


def _is_sat(conds: List[z3.BoolRef]) -> bool:
    s = z3.Solver()
    s.add(*conds)
    return s.check() == z3.sat


def _prove_obligation(
    name: str, prop: z3.BoolRef, emit_dir: Optional[Path], fn_name: str
) -> None:
    s = z3.SolverFor("QF_AUFBV")
    s.add(z3.Not(prop))
    if emit_dir is not None:
        emit_dir.mkdir(parents=True, exist_ok=True)
        smt_path = emit_dir / f"{fn_name}__{name}.smt2"
        smt_path.write_text(s.to_smt2() + "\n(check-sat)\n")
    res = s.check()
    if res != z3.unsat:
        model_info = ""
        if res == z3.sat:
            model_info = f" counterexample={s.model()}"
        raise AssertionError(f"[{fn_name}] proof obligation '{name}' FAILED ({res}){model_info}")


def _verify_os_shim(func: FuncImage, spec: ProofSpec) -> int:
    """Verify thin OS boundary shims contain ONLY direct branch + constant setup."""
    if len(func.insns) > 8:
        raise AssertionError(f"[{func.name}] OS shim exceeds max 8 instructions")
    seen_targets: List[str] = []
    for addr in sorted(func.insns.keys()):
        word, reloc = func.insns[addr]
        insn = decode_aarch64(word, addr)
        if insn.op == "B" and reloc is not None:
            seen_targets.append(reloc.target)
        elif insn.op in ("MOVZ", "MOVN", "MOVK", "SVC", "RET"):
            continue
        else:
            raise AssertionError(
                f"[{func.name}] OS shim contains non-shim instruction {insn.op} at 0x{addr:x}"
            )
    if spec.expected_shim_targets:
        for t in seen_targets:
            if t not in spec.expected_shim_targets:
                raise AssertionError(f"[{func.name}] unexpected OS shim target {t}")
    return max(1, len(func.insns))


def _resolve_label_addr(func: FuncImage, label: str) -> int:
    for addr, name in func.local_syms.items():
        if name == label:
            return addr
    raise ValueError(f"[{func.name}] loop invariant label '{label}' not found in {func.local_syms}")


def _make_havoc_loop_state(
    entry_state: SymState,
    loop: LoopInvariant,
    loop_pc: int,
    idx: int,
) -> SymState:
    st = entry_state.clone()
    st.pc = loop_pc
    st.path_conds = list(entry_state.path_conds)
    for r in loop.havoc_regs:
        st.regs[r] = z3.BitVec(f"loop{idx}_x{r}", 64)
    if loop.havoc_mem:
        st.mem = SymMem(z3.Array(f"loop{idx}_mem", BV64, BV8))
    if loop.havoc_sp:
        st.sp = z3.BitVec(f"loop{idx}_sp", 64)
    st.n = z3.Bool(f"loop{idx}_n")
    st.z = z3.Bool(f"loop{idx}_z")
    st.c = z3.Bool(f"loop{idx}_c")
    st.v = z3.Bool(f"loop{idx}_v")
    return st


def verify_function(
    func: FuncImage, spec: ProofSpec, emit_dir: Optional[Path] = None
) -> int:
    """Run full formal verification of one compiled AArch64 function. Returns obligation count."""
    if spec.os_boundary_shim:
        return _verify_os_shim(func, spec)

    entry = _fresh_state(func, spec.stack_limit)
    if spec.setup is not None:
        spec.setup(entry)
    if spec.precond is not None:
        entry.path_conds.append(spec.precond(entry))

    # Regions must not overlap the function's own stack frame [sp_0 - stack_limit, sp_0).
    stack_lo = entry.stack_top - bv64(entry.stack_limit)
    for reg in entry.regions:
        entry.path_conds.append(
            z3.Or(
                z3.ULE(reg.base + reg.length, stack_lo),
                z3.UGE(reg.base, entry.stack_top),
            )
        )
        # Region must not wrap 64-bit address space.
        entry.path_conds.append(z3.ULE(reg.base, reg.base + reg.length))
    entry.sync_mem_conds()

    loop_map: Dict[int, Tuple[int, LoopInvariant]] = {}
    for idx, lp in enumerate(spec.loops):
        laddr = _resolve_label_addr(func, lp.label)
        loop_map[laddr] = (idx, lp)

    obligations: List[Tuple[str, z3.BoolRef]] = []
    # Worklist items: (SymState, origin_loop_pc_or_None, variant_at_entry_or_None)
    worklist: List[Tuple[SymState, Optional[int], Optional[z3.BitVecRef]]] = [
        (entry.clone(), None, None)
    ]

    # Seed inductive step verification from each declared loop header!
    for laddr, (idx, lp) in loop_map.items():
        lst = _make_havoc_loop_state(entry, lp, laddr, idx)
        lst.path_conds.append(lp.invariant(entry, lst))
        v0 = lp.variant(entry, lst)
        lst.sync_mem_conds()
        worklist.append((lst, laddr, v0))

    completed_returns: List[SymState] = []

    while worklist:
        st, origin_loop, v0 = worklist.pop()
        if not _is_sat(st.path_conds):
            continue
        if st.steps > spec.max_steps:
            raise AssertionError(
                f"[{func.name}] symbolic execution exceeded max_steps={spec.max_steps} "
                f"(add a LoopInvariant for unbounded loops)"
            )
        if st.pc not in func.insns:
            raise AssertionError(f"[{func.name}] control flow left function at pc=0x{st.pc:x}")

        word, reloc = func.insns[st.pc]
        insn = decode_aarch64(word, st.pc)
        st.steps += 1
        nexts = step_insn(st, insn, reloc, func, spec.call_handler, obligations)

        for tag, nxt in nexts:
            if tag == "ret":
                completed_returns.append(nxt)
                continue
            if nxt.pc in loop_map:
                _, lp = loop_map[nxt.pc]
                pcond = z3.And(*nxt.path_conds)
                if origin_loop is None:
                    # Base case: reaching loop header establishes invariant.
                    obligations.append((
                        f"loop_base_{lp.label}_0x{nxt.pc:x}",
                        z3.Implies(pcond, lp.invariant(entry, nxt)),
                    ))
                elif origin_loop == nxt.pc:
                    # Inductive step: back-edge preserves invariant AND strictly decreases variant.
                    v1 = lp.variant(entry, nxt)
                    obligations.append((
                        f"loop_step_{lp.label}_0x{nxt.pc:x}",
                        z3.Implies(pcond, lp.invariant(entry, nxt)),
                    ))
                    obligations.append((
                        f"loop_rank_{lp.label}_0x{nxt.pc:x}",
                        z3.Implies(pcond, z3.ULT(v1, v0)),
                    ))
                else:
                    obligations.append((
                        f"loop_enter_{lp.label}_0x{nxt.pc:x}",
                        z3.Implies(pcond, lp.invariant(entry, nxt)),
                    ))
                continue
            worklist.append((nxt, origin_loop, v0))

    if not completed_returns:
        raise AssertionError(f"[{func.name}] no reachable return path found")

    for ridx, ret_st in enumerate(completed_returns):
        pcond = z3.And(*ret_st.path_conds) if ret_st.path_conds else z3.BoolVal(True)
        # Universal AAPCS64 ABI preservation: X19..X30 and SP must be unchanged on return!
        abi_eqs = [ret_st.sp == entry.sp] + [
            ret_st.regs[r] == entry.regs[r] for r in CALLEE_SAVED
        ]
        obligations.append((f"abi_preserve_path{ridx}", z3.Implies(pcond, z3.And(*abi_eqs))))
        if spec.postcond is not None:
            obligations.append((
                f"postcond_path{ridx}",
                z3.Implies(pcond, spec.postcond(entry, ret_st)),
            ))

    for oname, prop in obligations:
        _prove_obligation(oname, prop, emit_dir, func.name)

    return len(obligations)


def clobber_caller_saved(st: SymState, tag: str) -> None:
    """Havoc AAPCS64 caller-saved registers X0..X17 and NZCV flags after a BL."""
    for r in CALLER_CLOBBERED:
        st.regs[r] = z3.BitVec(f"{tag}_x{r}", 64)
    st.n = z3.Bool(f"{tag}_n")
    st.z = z3.Bool(f"{tag}_z")
    st.c = z3.Bool(f"{tag}_c")
    st.v = z3.Bool(f"{tag}_v")
